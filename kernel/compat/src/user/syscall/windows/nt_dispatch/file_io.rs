use super::*;

pub(super) fn nt_desired_access_wants_write(desired_access: u32) -> bool {
    // GENERIC_WRITE (0x4000_0000) | GENERIC_ALL (0x1000_0000) |
    // DELETE (0x0001_0000) | FILE_WRITE_DATA (0x2) | FILE_APPEND_DATA (0x4)
    desired_access & 0x5001_0006 != 0
}

pub(super) fn nt_open_or_create_file(frame: &SyscallFrame, is_create: bool) -> u64 {
    let (file_handle_ptr, desired_access, oa_ptr, io_status_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    if file_handle_ptr == 0 || oa_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let (root_dir, raw_name) = match read_object_attributes_unicode(oa_ptr) {
        Ok(name) => name,
        Err(status) => return status,
    };
    const AFD_PREFIX: &str = "\\device\\afd";
    if raw_name.as_bytes().get(..AFD_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(AFD_PREFIX.as_bytes()))
    {
        return net_socket::open_afd_device(file_handle_ptr, io_status_ptr);
    }
    if raw_name.eq_ignore_ascii_case("\\??\\nsi") || raw_name.eq_ignore_ascii_case("\\device\\nsi") {
        return net_socket::open_nsi_device(file_handle_ptr, io_status_ptr);
    }
    if root_dir == 0
        && let Some(pipe_key) = fs_object::normalize_pipe_path(&raw_name)
    {
        let cur_pid = multitask::current_user_process_id().unwrap_or(0);
        if let Some(status) =
            fs_object::open_pending_named_pipe(cur_pid, &pipe_key, file_handle_ptr, io_status_ptr)
        {
            return status;
        }
    }
    const FILE_DIRECTORY_FILE: u64 = 0x0000_0001;
    const FILE_SYNCHRONOUS_IO_ALERT: u64 = 0x0000_0010;
    const FILE_SYNCHRONOUS_IO_NONALERT: u64 = 0x0000_0020;
    const FILE_NON_DIRECTORY_FILE: u64 = 0x0000_0040;
    let (create_disposition, create_options) = if is_create {
        (
            (read_stack_arg(frame, 7).unwrap_or(1) as u32) as u64,
            (read_stack_arg(frame, 8).unwrap_or(0) as u32) as u64,
        )
    } else {
        (
            1, // FILE_OPEN
            (read_stack_arg(frame, 5).unwrap_or(0) as u32) as u64,
        )
    };
    let (primary, fallback) = resolve_nt_path_to_posix(root_dir, &raw_name);
    if platform::is_drive_c_path(&primary) {
        ensure_win_c_tree();
    }

    let is_dir_request = (create_options & FILE_DIRECTORY_FILE) != 0;
    let is_non_dir_request = (create_options & FILE_NON_DIRECTORY_FILE) != 0;
    let mut created_entry = false;
    if is_dir_request && is_create && matches!(create_disposition, 0 | 2 | 3 | 5) {
        const LINUX_EEXIST: i64 = 17;
        match vfs_meta::kernel_vfs_mkdir_path(&primary, 0o755) {
            Ok(()) => created_entry = true,
            Err(LINUX_EEXIST) if create_disposition != 2 => {}
            Err(errno) => {
                let status = linux_errno_to_ntstatus(errno);
                if errno != LINUX_EEXIST && multitask::current_user_process_id().unwrap_or(0) >= 120 {
                    nucleus_core::debug::println_serialized(format_args!(
                        "WIN_MKDIR_FAIL errno={errno} status={status:#x} path={primary}"
                    ));
                }
                write_io_status(io_status_ptr, status, 0);
                return status;
            }
        }
    }

    let wants_write = !is_dir_request && nt_desired_access_wants_write(desired_access as u32);
    let mut open_flags = if wants_write {
        linux_abi::O_RDWR
    } else {
        linux_abi::O_RDONLY
    };
    const LINUX_O_EXCL: u64 = 0o200;
    if !is_dir_request {
        match create_disposition {
            0 => open_flags |= linux_abi::O_CREAT | linux_abi::O_TRUNC, // FILE_SUPERSEDE
            2 => open_flags |= linux_abi::O_CREAT | LINUX_O_EXCL,       // FILE_CREATE
            3 => open_flags |= linux_abi::O_CREAT,                      // FILE_OPEN_IF
            4 => open_flags |= linux_abi::O_TRUNC,                      // FILE_OVERWRITE
            5 => open_flags |= linux_abi::O_CREAT | linux_abi::O_TRUNC, // FILE_OVERWRITE_IF
            _ => {}
        }
    }

    let existed_before = if !is_dir_request && create_disposition == 3 {
        vfs_meta::kernel_vfs_statx_path(&primary).is_ok()
            || fallback
                .as_deref()
                .is_some_and(|alt| vfs_meta::kernel_vfs_statx_path(alt).is_ok())
    } else {
        true
    };

    let is_dll_lookup = !is_create
        && !is_dir_request
        && create_disposition == 1
        && (primary.ends_with(".dll") || primary.ends_with(".DLL") || primary.ends_with(".drv"));
    let cur_pid = multitask::current_user_process_id().unwrap_or(0);
    if is_dll_lookup && dll_negative_cache_contains(cur_pid, &primary) {
        write_io_status(io_status_ptr, STATUS_OBJECT_NAME_NOT_FOUND, 0);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    let opened = open_vfs_with_fallback(&primary, fallback.as_deref(), open_flags);
    match opened {
        Ok((fd, used_path)) => {
            if is_create && !wants_write {
                // ignore
            } else if created_entry || (open_flags & linux_abi::O_CREAT) != 0 {
                dll_negative_cache_clear_pid(cur_pid);
            }
            let is_dir = vfs_meta::kernel_vfs_is_directory(fd);
            if is_dir_request && !is_dir {
                let _ = vfs_socket::syscall_linux_vfs_close(fd);
                let status = 0xc000_0103; // STATUS_NOT_A_DIRECTORY
                write_io_status(io_status_ptr, status, 0);
                return status;
            }
            if is_non_dir_request && is_dir {
                let _ = vfs_socket::syscall_linux_vfs_close(fd);
                let status = 0xc000_00ba; // STATUS_FILE_IS_A_DIRECTORY
                write_io_status(io_status_ptr, status, 0);
                return status;
            }
            if is_dir {
                let is_sync_dir = (create_options
                    & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT))
                    != 0;
                let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                    let objs = st.win32_objects_mut();
                    objs.dir_paths.retain(|(f, _)| *f != fd);
                    objs.dir_paths.push((fd, String::from(used_path)));
                    objs.sync_dir_fds.retain(|f| *f != fd);
                    if is_sync_dir {
                        objs.sync_dir_fds.push(fd);
                    }
                });
            }
            let win_handle = WIN32_FD_HANDLE_BASE + fd;
            if write_user_u64(file_handle_ptr, win_handle) != STATUS_SUCCESS {
                let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                    let objs = st.win32_objects_mut();
                    objs.dir_paths.retain(|(f, _)| *f != fd);
                    objs.sync_dir_fds.retain(|f| *f != fd);
                });
                let _ = vfs_socket::syscall_linux_vfs_close(fd);
                return STATUS_INVALID_PARAMETER;
            }
            let io_info = if created_entry
                || create_disposition == 2
                || (create_disposition == 3 && !existed_before)
            {
                2 // FILE_CREATED
            } else if matches!(create_disposition, 4 | 5) && !is_dir_request {
                3 // FILE_OVERWRITTEN
            } else if create_disposition == 0 && !is_dir_request {
                4 // FILE_SUPERSEDED
            } else {
                1 // FILE_OPENED
            };
            write_io_status(io_status_ptr, STATUS_SUCCESS, io_info);
            STATUS_SUCCESS
        }
        Err(status) => {
            if is_dll_lookup && status == STATUS_OBJECT_NAME_NOT_FOUND {
                dll_negative_cache_insert(cur_pid, &primary);
            }
            if (primary.ends_with(".dll") || primary.ends_with(".DLL") || primary.ends_with(".drv"))
                && !primary.starts_with("/apps/")
            {
                use core::sync::atomic::{AtomicU32, Ordering};
                static MISSING_DLL_LOG: AtomicU32 = AtomicU32::new(0);
                if MISSING_DLL_LOG.fetch_add(1, Ordering::Relaxed) < 48 {
                    nucleus_core::debug::println_serialized(format_args!(
                        "WIN_MISSING_DLL status={status:#x} path={primary}"
                    ));
                }
            } else if multitask::current_user_process_id().unwrap_or(0) >= 120
                && !primary.starts_with("/apps/")
                && !primary.ends_with(".manifest")
                && !primary.starts_with("/unix/bin")
                && !primary.ends_with(".cpl")
                && !primary.ends_with(".DRV")
            {
                use core::sync::atomic::{AtomicU32, Ordering};
                static FAIL_OPEN_LOG: AtomicU32 = AtomicU32::new(0);
                if FAIL_OPEN_LOG.fetch_add(1, Ordering::Relaxed) < 64 {
                    nucleus_core::debug::println_serialized(format_args!(
                        "WIN_FILE_FAIL status={status:#x} disp={create_disposition} opt={create_options:#x} path={primary}"
                    ));
                }
            }
            write_io_status(io_status_ptr, status, 0);
            status
        }
    }
}

pub(super) fn open_vfs_with_fallback<'a>(
    primary: &'a str,
    fallback: Option<&'a str>,
    flags: u64,
) -> Result<(u64, &'a str), u64> {
    match vfs_socket::syscall_linux_vfs_openat_str(linux_abi::AT_FDCWD as u64, primary, flags, 0o644)
    {
        Ok(fd) => Ok((fd, primary)),
        Err(errno) => {
            if let Some(alt) = fallback
                && let Ok(fd) = vfs_socket::syscall_linux_vfs_openat_str(
                    linux_abi::AT_FDCWD as u64,
                    alt,
                    flags,
                    0o644,
                )
            {
                return Ok((fd, alt));
            }
            Err(linux_errno_to_ntstatus(errno))
        }
    }
}

pub(in crate::user::syscall::windows) fn read_object_attributes_unicode(oa_ptr: u64) -> Result<(u64, String), u64> {
    let oa = usermem::read_current_user_struct::<ObjectAttributes64>(oa_ptr)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    if oa.object_name == 0 {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let us = usermem::read_current_user_struct::<UnicodeString64>(oa.object_name)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let byte_len = usize::from(us.length);
    if byte_len == 0 || us.buffer == 0 || (byte_len & 1) != 0 || byte_len > 2048 {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let mut raw = vec![0_u8; byte_len];
    usermem::copy_from_current_user_exact(us.buffer, &mut raw)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let u16s: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok((oa.root_directory, String::from_utf16_lossy(&u16s)))
}

pub(super) fn resolve_object_attributes_posix_path(oa_ptr: u64) -> Result<(String, Option<String>), u64> {
    let (root_dir, raw_name) = read_object_attributes_unicode(oa_ptr)?;
    Ok(resolve_nt_path_to_posix(root_dir, &raw_name))
}

pub(super) fn resolve_nt_path_to_posix(root_dir: u64, raw_name: &str) -> (String, Option<String>) {
    let mut normalized = raw_name.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();

    if let Some(rest) = lower
        .strip_prefix("/??/")
        .or_else(|| lower.strip_prefix("/dosdevices/"))
    {
        let tail = &normalized[normalized.len() - rest.len()..];
        return translate_dos_path(tail);
    }
    if lower.starts_with("/systemroot/") || lower == "/systemroot" {
        let tail = &normalized["/systemroot".len()..];
        return translate_systemroot_subpath(tail);
    }
    if root_dir >= WIN32_FD_HANDLE_BASE && root_dir < WIN32_SECTION_HANDLE_BASE {
        let dir_fd = root_dir - WIN32_FD_HANDLE_BASE;
        if let Some(base_dir) = multitask::with_current_user_process_state_mut(|_, _, st| {
            st.handles()
                .get(dir_fd)
                .and_then(|h| match h {
                    multitask::KernelHandle::RemoteVfs(r) => Some(String::from(r.path())),
                    multitask::KernelHandle::KernelVfs(k) => Some(String::from(k.path())),
                    _ => None,
                })
        })
        .flatten()
        {
            let trimmed = normalized.trim_start_matches('/');
            let base = base_dir.trim_end_matches('/');
            if trimmed.is_empty() {
                return (String::from(base), None);
            }
            if platform::is_drive_c_path(base) {
                return (format!("{base}/{}", trimmed.to_ascii_lowercase()), None);
            }
            let combined = format!("{base}/{trimmed}");
            let combined_lower = format!("{base}/{}", trimmed.to_ascii_lowercase());
            return (
                combined.clone(),
                (combined_lower != combined).then_some(combined_lower),
            );
        }
    }
    if !normalized.starts_with('/') {
        normalized.insert(0, '/');
    }
    let alt = format!(
        "{SYSTEM_IMAGE_ROOT}/System32/{}",
        normalized.trim_start_matches('/').to_ascii_lowercase()
    );
    (normalized, Some(alt))
}

/// Creates the directories of the published layout under the host root of
/// `C:` once (expanded by `syscalld`, created via `vfsd`).
pub(super) fn ensure_win_c_tree() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static INITIALIZED: AtomicBool = AtomicBool::new(false);
    if INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let Some(published) = platform::get() else {
        return;
    };
    const LINUX_EEXIST: i64 = 17;
    let encoded = published.encode();
    let Ok((_, raw_dirs)) = super::super::dispatch::call_win32_compat_bulk(
        rustos_user_abi::syscall::WIN32_COMPAT_OP_DRIVE_C_DIRS,
        0,
        0,
        0,
        &encoded,
    ) else {
        return;
    };
    let Ok(joined) = core::str::from_utf8(&raw_dirs) else {
        return;
    };
    let root = String::from(published.drive_c());
    let mut ready = true;
    for dir in joined.split('\0').filter(|s| !s.is_empty()) {
        match vfs_meta::kernel_vfs_mkdir_path(dir, 0o755) {
            Ok(()) | Err(LINUX_EEXIST) => {}
            // The drive root is a mount point vfsd owns (`/partitions/C`); a
            // filesystem refuses to create its own root, so its existence is
            // what counts.
            Err(_) if dir == root && vfs_meta::kernel_vfs_statx_path(dir).is_ok() => {}
            Err(errno) => {
                nucleus_core::debug::println_serialized(format_args!(
                    "WIN_C_TREE_FAIL errno={errno} dir={dir}"
                ));
                ready = false;
                break;
            }
        }
    }
    if ready {
        INITIALIZED.store(true, Ordering::Release);
    }
}

pub(in crate::user::syscall::windows) fn translate_dos_path(dos_path: &str) -> (String, Option<String>) {
    let drive_c = platform::drive_c();
    let lower = dos_path.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("c:/") {
        let orig_rest = &dos_path[3..];
        let trimmed = orig_rest.trim_start_matches('/');
        if trimmed.eq_ignore_ascii_case("windows/system32") {
            return (format!("{SYSTEM_IMAGE_ROOT}/System32"), None);
        }
        if rest.starts_with("windows/system32/") {
            let file_tail = &orig_rest["windows/system32/".len()..];
            let primary = format!("{SYSTEM_IMAGE_ROOT}/System32/{file_tail}");
            let lower_path = format!(
                "{SYSTEM_IMAGE_ROOT}/System32/{}",
                file_tail.to_ascii_lowercase()
            );
            return (
                primary.clone(),
                (lower_path != primary).then_some(lower_path),
            );
        }
        if trimmed.is_empty() {
            return (drive_c, None);
        }
        let writable = format!("{drive_c}/{}", trimmed.to_ascii_lowercase());
        if rest.starts_with("windows/")
            && !rest.starts_with("windows/temp")
            && !trimmed.eq_ignore_ascii_case("windows")
        {
            let tail = &orig_rest["windows/".len()..];
            let ro_alt = format!("{SYSTEM_IMAGE_ROOT}/{}", tail.to_ascii_lowercase());
            return (writable, Some(ro_alt));
        }
        return (writable, None);
    }
    if lower == "c:" {
        return (drive_c, None);
    }
    if lower.starts_with("z:/") {
        let orig_rest = &dos_path[2..];
        return (String::from(orig_rest), None);
    }
    // `D:` and later: the partitions vfsd mounts under `/partitions/<X>`. Which
    // volume a letter names is vfsd's decision; the kernel only rewrites the
    // syntax. FAT folds case itself, so the tail keeps the caller's spelling.
    if let Some((letter, tail)) = drive_letter_split(dos_path) {
        let root = layout::DRIVES_ROOT;
        let upper = letter.to_ascii_uppercase();
        let tail = tail.trim_start_matches('/');
        return (
            if tail.is_empty() { format!("{root}/{upper}") } else { format!("{root}/{upper}/{tail}") },
            None,
        );
    }
    let prefixed = format!("/{}", dos_path.trim_start_matches('/'));
    (prefixed, None)
}

/// `(lower-case letter, rest)` of a DOS path that starts with `X:` followed by
/// the end of the path or a `/`.
pub(super) fn drive_letter_split(dos_path: &str) -> Option<(char, &str)> {
    let bytes = dos_path.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    if bytes.len() > 2 && bytes[2] != b'/' {
        return None;
    }
    Some((char::from(bytes[0].to_ascii_lowercase()), &dos_path[2..]))
}

pub(super) fn translate_systemroot_subpath(tail: &str) -> (String, Option<String>) {
    let drive_c = platform::drive_c();
    let clean = tail.trim_start_matches('/');
    let lower = clean.to_ascii_lowercase();
    if lower == "system32" {
        return (format!("{SYSTEM_IMAGE_ROOT}/System32"), None);
    }
    if lower.starts_with("system32/") {
        let rest = &clean["system32/".len()..];
        let primary = format!("{SYSTEM_IMAGE_ROOT}/System32/{rest}");
        let lower_path = format!("{SYSTEM_IMAGE_ROOT}/System32/{}", rest.to_ascii_lowercase());
        return (
            primary.clone(),
            (lower_path != primary).then_some(lower_path),
        );
    }
    if clean.is_empty() {
        return (
            format!("{drive_c}/windows"),
            Some(String::from(SYSTEM_IMAGE_ROOT)),
        );
    }
    let writable = format!("{drive_c}/windows/{lower}");
    if lower == "temp" || lower.starts_with("temp/") {
        return (writable, None);
    }
    (writable, Some(format!("{SYSTEM_IMAGE_ROOT}/{lower}")))
}

pub(in crate::user::syscall::windows) fn map_win32_file_handle(handle: u64) -> Option<u64> {
    match handle {
        HANDLE_STDIN | STDIN_RAW_PSEUDO | STDIN_32_PSEUDO => Some(0),
        HANDLE_STDOUT | STDOUT_RAW_PSEUDO | STDOUT_32_PSEUDO => Some(1),
        HANDLE_STDERR | STDERR_RAW_PSEUDO | STDERR_32_PSEUDO => Some(2),
        h if h >= WIN32_FD_HANDLE_BASE && h < WIN32_SECTION_HANDLE_BASE => {
            Some(h - WIN32_FD_HANDLE_BASE)
        }
        _ => None,
    }
}

pub(super) fn nt_read_or_write_file(
    frame: &SyscallFrame,
    is_write: bool,
    buffer_ptr: u64,
    length: u64,
) -> u64 {
    let (file_handle, event_handle) = (frame.r10, frame.rdx);
    let io_status_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let byte_offset_ptr = read_stack_arg(frame, 7).unwrap_or(0);

    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let offset = if byte_offset_ptr != 0 {
        match usermem::read_current_user_struct::<i64>(byte_offset_ptr) {
            Ok(v) if v >= 0 => Some(v as u64),
            Ok(_) => None,
            Err(_) => return STATUS_INVALID_PARAMETER,
        }
    } else {
        None
    };

    let io_res = if is_write {
        vfs_socket::kernel_vfs_write_user(fd, buffer_ptr, length, offset)
    } else {
        vfs_socket::kernel_vfs_read_user(fd, buffer_ptr, length, offset)
    };
    if event_handle >= WIN32_EVENT_HANDLE_BASE && event_handle < WIN32_MUTANT_HANDLE_BASE {
        let _ = sync::nt_modify_event(event_handle, 0, true, false);
    }
    match io_res {
        Ok(0) if !is_write && length > 0 => {
            write_io_status(io_status_ptr, STATUS_END_OF_FILE, 0);
            STATUS_END_OF_FILE
        }
        Ok(bytes) => {
            write_io_status(io_status_ptr, STATUS_SUCCESS, bytes);
            STATUS_SUCCESS
        }
        Err(errno) => {
            let status = linux_errno_to_ntstatus(errno);
            // Unknown errnos all become STATUS_OBJECT_PATH_NOT_FOUND; the log
            // line is the only place the real cause survives.
            nucleus_core::debug::println_serialized(format_args!(
                "WIN_RW_FAIL write={is_write} errno={errno} status={status:#x} len={length}"
            ));
            write_io_status(io_status_ptr, status, 0);
            status
        }
    }
}

pub(super) fn nt_close(handle: u64) -> u64 {
    if matches!(
        handle,
        HANDLE_CURRENT_PROCESS
            | HANDLE_CURRENT_THREAD
            | HANDLE_STDIN
            | HANDLE_STDOUT
            | HANDLE_STDERR
            | STDIN_RAW_PSEUDO
            | STDOUT_RAW_PSEUDO
            | STDERR_RAW_PSEUDO
            | STDIN_32_PSEUDO
            | STDOUT_32_PSEUDO
            | STDERR_32_PSEUDO
    ) {
        return STATUS_SUCCESS;
    }
    if token::is_token_handle(handle) {
        return token::close_token(handle);
    }
    if net_socket::is_afd_handle(handle) || net_socket::is_nsi_handle(handle) {
        return net_socket::close_afd_or_nsi_handle(handle);
    }
    if handle >= WIN32_SECTION_HANDLE_BASE && handle < WIN32_EVENT_HANDLE_BASE {
        let removed_fd = multitask::with_current_user_process_state_mut(|_, _, st| {
            let secs = &mut st.win32_objects_mut().sections;
            let idx = secs.iter().position(|s| s.handle == handle)?;
            Some(secs.remove(idx).fd)
        })
        .flatten();
        return match removed_fd {
            Some(Some(fd)) => {
                let _ = vfs_socket::syscall_linux_vfs_close(fd);
                STATUS_SUCCESS
            }
            Some(None) => STATUS_SUCCESS,
            None => STATUS_INVALID_HANDLE,
        };
    }
    if handle >= WIN32_JOB_HANDLE_BASE && handle < WIN32_KEY_HANDLE_BASE {
        let closed_job_id = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            let idx = objs.jobs.iter().position(|j| j.handle == handle)?;
            Some(objs.jobs.remove(idx).job_id)
        })
        .flatten();
        return match closed_job_id {
            Some(job_id) => {
                job::release_job_handle_ref(job_id);
                STATUS_SUCCESS
            }
            None => STATUS_INVALID_HANDLE,
        };
    }
    if handle >= WIN32_EVENT_HANDLE_BASE && handle < WIN32_HANDLE_ALLOCATED_END {
        let removed = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            if handle < WIN32_THREAD_HANDLE_BASE {
                sync::close_sync_handle(objs, handle)?;
            } else if handle < WIN32_PROCESS_HANDLE_BASE {
                let idx = objs.threads.iter().position(|t| t.handle == handle)?;
                let closed = objs.threads.remove(idx);
                if !objs.threads.iter().any(|t| t.tid == closed.tid) {
                    objs.thread_exit_codes.remove(&closed.tid);
                }
            } else if handle < WIN32_JOB_HANDLE_BASE {
                let idx = objs.processes.iter().position(|p| p.handle == handle)?;
                objs.processes.remove(idx);
            } else if handle < WIN32_KEY_HANDLE_BASE {
                return None;
            } else if handle < WIN32_OBJ_DIR_HANDLE_BASE {
                let idx = objs.keys.iter().position(|k| k.handle == handle)?;
                objs.keys.remove(idx);
            } else if handle < WIN32_SYMLINK_HANDLE_BASE {
                let idx = objs.obj_dirs.iter().position(|d| d.handle == handle)?;
                objs.obj_dirs.remove(idx);
            } else if handle < WIN32_AFD_HANDLE_BASE {
                let idx = objs.symlinks.iter().position(|s| s.handle == handle)?;
                objs.symlinks.remove(idx);
            } else {
                return None;
            }
            Some(())
        })
        .flatten();
        return if removed.is_some() {
            STATUS_SUCCESS
        } else {
            STATUS_INVALID_HANDLE
        };
    }
    if let Some(fd) = map_win32_file_handle(handle) {
        let delete_target = take_delete_on_close_target(fd);
        release_all_file_range_locks_for_fd(current_win32_pid(), fd);
        let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            objs.dir_cursors.retain(|c| c.fd != fd);
            objs.dir_paths.retain(|(f, _)| *f != fd);
            objs.sync_dir_fds.retain(|f| *f != fd);
        });
        return if vfs_socket::kernel_vfs_result(vfs_socket::syscall_linux_vfs_close(fd)).is_ok() {
            if let Some((path, is_dir)) = delete_target {
                let flags = if is_dir {
                    linux_abi::AT_REMOVEDIR as u64
                } else {
                    0
                };
                let _ = vfs_meta::kernel_vfs_unlink_path(&path, flags);
            }
            STATUS_SUCCESS
        } else {
            STATUS_INVALID_HANDLE
        };
    }
    STATUS_INVALID_HANDLE
}

const DUPLICATE_CLOSE_SOURCE: u64 = 0x1;

pub(super) fn nt_duplicate_object(frame: &SyscallFrame) -> u64 {
    let (src_proc, src_handle, dst_proc, dst_handle_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    let options = read_stack_arg(frame, 6).unwrap_or(0);
    let close_source = (options & DUPLICATE_CLOSE_SOURCE) != 0;
    if src_proc != HANDLE_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE;
    }
    if dst_handle_ptr == 0 {
        return if close_source {
            nt_close(src_handle)
        } else {
            STATUS_INVALID_PARAMETER
        };
    }
    if dst_proc != HANDLE_CURRENT_PROCESS {
        if close_source {
            let _ = nt_close(src_handle);
        }
        return STATUS_INVALID_HANDLE;
    }
    let status = duplicate_object_same_process(src_handle, dst_handle_ptr);
    if close_source {
        let _ = nt_close(src_handle);
    }
    status
}

fn duplicate_object_same_process(src_handle: u64, dst_handle_ptr: u64) -> u64 {
    if matches!(
        src_handle,
        HANDLE_CURRENT_PROCESS
            | HANDLE_CURRENT_THREAD
            | HANDLE_STDIN
            | HANDLE_STDOUT
            | HANDLE_STDERR
    ) {
        return write_user_u64(dst_handle_ptr, src_handle);
    }
    if let Some(fd) = map_win32_file_handle(src_handle) {
        return match vfs_socket::kernel_vfs_dup(fd) {
            Ok(new_fd) => write_user_u64(dst_handle_ptr, WIN32_FD_HANDLE_BASE + new_fd),
            Err(errno) => linux_errno_to_ntstatus(errno),
        };
    }
    if src_handle >= WIN32_SECTION_HANDLE_BASE && src_handle < WIN32_EVENT_HANDLE_BASE {
        let cloned = multitask::with_current_user_process_state_mut(|_, _, st| {
            let obj = st
                .win32_objects()
                .sections
                .iter()
                .find(|s| s.handle == src_handle)?
                .clone();
            Some(obj)
        })
        .flatten();
        let Some(mut obj) = cloned else {
            return STATUS_INVALID_HANDLE;
        };
        if let Some(fd) = obj.fd {
            match vfs_socket::kernel_vfs_dup(fd) {
                Ok(new_fd) => obj.fd = Some(new_fd),
                Err(errno) => return linux_errno_to_ntstatus(errno),
            }
        }
        let new_h = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            let h = WIN32_SECTION_HANDLE_BASE + objs.next_section_seq + 1;
            objs.next_section_seq += 1;
            obj.handle = h;
            objs.sections.push(obj);
            h
        });
        return match new_h {
            Some(h) => write_user_u64(dst_handle_ptr, h),
            None => STATUS_NO_MEMORY,
        };
    }
    if src_handle >= WIN32_JOB_HANDLE_BASE && src_handle < WIN32_KEY_HANDLE_BASE {
        let Some(job_id) = job::resolve_job_id(src_handle) else {
            return STATUS_INVALID_HANDLE;
        };
        if !job::retain_job_handle_ref(job_id) {
            return STATUS_INVALID_HANDLE;
        }
        let new_h = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            objs.next_job_seq = objs.next_job_seq.saturating_add(1);
            let h = WIN32_JOB_HANDLE_BASE + objs.next_job_seq;
            objs.jobs.push(crate::user::process_state::Win32JobHandleObject { handle: h, job_id });
            h
        });
        let Some(h) = new_h else {
            job::release_job_handle_ref(job_id);
            return STATUS_NO_MEMORY;
        };
        if write_user_u64(dst_handle_ptr, h) != STATUS_SUCCESS {
            let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                let objs = st.win32_objects_mut();
                if let Some(pos) = objs.jobs.iter().position(|j| j.handle == h) {
                    objs.jobs.remove(pos);
                }
            });
            job::release_job_handle_ref(job_id);
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    }
    if src_handle >= WIN32_EVENT_HANDLE_BASE && src_handle < WIN32_AFD_HANDLE_BASE {
        let new_h = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            if src_handle < WIN32_THREAD_HANDLE_BASE {
                sync::duplicate_sync_handle(objs, src_handle)
            } else if src_handle < WIN32_PROCESS_HANDLE_BASE {
                let mut obj = objs.threads.iter().find(|t| t.handle == src_handle)?.clone();
                let h = WIN32_THREAD_HANDLE_BASE + objs.next_thread_seq + 1;
                objs.next_thread_seq += 1;
                obj.handle = h;
                objs.threads.push(obj);
                Some(h)
            } else if src_handle < WIN32_JOB_HANDLE_BASE {
                let mut obj = objs.processes.iter().find(|p| p.handle == src_handle)?.clone();
                let h = WIN32_PROCESS_HANDLE_BASE + objs.next_process_seq + 1;
                objs.next_process_seq += 1;
                obj.handle = h;
                objs.processes.push(obj);
                Some(h)
            } else if src_handle < WIN32_KEY_HANDLE_BASE {
                None
            } else if src_handle < WIN32_OBJ_DIR_HANDLE_BASE {
                let mut obj = objs.keys.iter().find(|k| k.handle == src_handle)?.clone();
                let h = WIN32_KEY_HANDLE_BASE + objs.next_key_seq + 1;
                objs.next_key_seq += 1;
                obj.handle = h;
                objs.keys.push(obj);
                Some(h)
            } else if src_handle < WIN32_SYMLINK_HANDLE_BASE {
                let mut obj = objs.obj_dirs.iter().find(|d| d.handle == src_handle)?.clone();
                let h = WIN32_OBJ_DIR_HANDLE_BASE + objs.next_obj_dir_seq + 1;
                objs.next_obj_dir_seq += 1;
                obj.handle = h;
                objs.obj_dirs.push(obj);
                Some(h)
            } else {
                let mut obj = objs.symlinks.iter().find(|s| s.handle == src_handle)?.clone();
                let h = WIN32_SYMLINK_HANDLE_BASE + objs.next_symlink_seq + 1;
                objs.next_symlink_seq += 1;
                obj.handle = h;
                objs.symlinks.push(obj);
                Some(h)
            }
        })
        .flatten();
        return match new_h {
            Some(h) => write_user_u64(dst_handle_ptr, h),
            None => STATUS_INVALID_HANDLE,
        };
    }
    let _ = WIN32_NSI_HANDLE_BASE;
    STATUS_INVALID_HANDLE
}

/// 100 ns ticks since 1601 for a Linux timestamp.
pub(super) fn timespec_to_filetime(ts: &linux_abi::LinuxTimespec) -> i64 {
    ts.tv_sec
        .saturating_mul(10_000_000)
        .saturating_add(ts.tv_nsec / 100)
        .saturating_add(FILE_EPOCH_BIAS_100NS)
}

/// What `FileAllInformation` reports about an open file.
pub(super) struct FileAllInfo {
    pub(super) times: [i64; 4], // creation, last access, last write, change
    pub(super) attributes: u32,
    pub(super) allocation_size: i64,
    pub(super) end_of_file: i64,
    pub(super) links: u32,
    pub(super) directory: bool,
    pub(super) index_number: i64,
    pub(super) position: i64,
}

/// `FILE_ALL_INFORMATION` without a name: Basic (0), Standard (40), Internal
/// (64), Ea (72), Access (76), Position (80), Mode (88), Alignment (92), then a
/// `FILE_NAME_INFORMATION` (96) whose length is zero. The executive keeps no
/// path per open file, so the name part stays empty.
pub(super) fn encode_file_all_information(info: &FileAllInfo) -> [u8; 104] {
    let mut out = [0_u8; 104];
    for (index, time) in info.times.iter().enumerate() {
        out[index * 8..index * 8 + 8].copy_from_slice(&time.to_le_bytes());
    }
    out[32..36].copy_from_slice(&info.attributes.to_le_bytes());
    out[40..48].copy_from_slice(&info.allocation_size.to_le_bytes());
    out[48..56].copy_from_slice(&info.end_of_file.to_le_bytes());
    out[56..60].copy_from_slice(&info.links.to_le_bytes());
    out[61] = u8::from(info.directory);
    out[64..72].copy_from_slice(&info.index_number.to_le_bytes());
    // EaInformation (72) stays zero.
    out[76..80].copy_from_slice(&0x001f_01ff_u32.to_le_bytes()); // FILE_ALL_ACCESS
    out[80..88].copy_from_slice(&info.position.to_le_bytes());
    out[88..92].copy_from_slice(&0x20_u32.to_le_bytes()); // FILE_SYNCHRONOUS_IO_NONALERT
    // AlignmentInformation (92) is FILE_BYTE_ALIGNMENT, zero.
    out
}

pub(super) fn nt_query_information_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr, info_ptr, length) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let info_class = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as u64;
    if info_class == 30 /* FileCompletionInformation */ && net_socket::is_afd_handle(file_handle) {
        if length < 16 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let stat = match vfs_meta::kernel_vfs_fstat(fd) {
        Ok(stat) => stat,
        Err(_) if fd <= 2 && multitask::current_user_snapshot().is_some_and(|s| s.console_session().raw() != 0) => {
            let mut stat = linux_abi::LinuxStat::default();
            stat.st_mode = 0o020_666;
            stat.st_nlink = 1;
            stat
        }
        Err(_) => return STATUS_INVALID_HANDLE,
    };
    let is_dir = ((stat.st_mode & 0o170_000) == 0o040_000) as u8;
    let file_size = stat.st_size.max(0);
    let alloc_size = file_size.min(i64::MAX - 4095).saturating_add(4095) & !4095;
    let mtime = timespec_to_filetime(&stat.st_mtim);
    let atime = timespec_to_filetime(&stat.st_atim);
    let ctime = timespec_to_filetime(&stat.st_ctim);
    let file_attributes: u32 = if is_dir != 0 { 0x10 } else { 0x80 };

    match info_class {
        4 /* FileBasicInformation */ => {
            if (length as usize) < size_of::<FileBasicInformation64>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = FileBasicInformation64 {
                creation_time: mtime,
                last_access_time: atime,
                last_write_time: mtime,
                change_time: ctime,
                file_attributes: if is_dir != 0 { 0x10 } else { 0x80 },
                _pad: 0,
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, size_of::<FileBasicInformation64>() as u64);
            STATUS_SUCCESS
        }
        5 /* FileStandardInformation */ => {
            if (length as usize) < size_of::<FileStandardInformation64>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = FileStandardInformation64 {
                allocation_size: alloc_size,
                end_of_file: file_size,
                number_of_links: 1,
                delete_pending: 0,
                directory: is_dir,
                _pad: 0,
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, size_of::<FileStandardInformation64>() as u64);
            STATUS_SUCCESS
        }
        14 /* FilePositionInformation */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let pos = vfs_socket::kernel_vfs_result(vfs_meta::syscall_linux_vfs_lseek(
                fd,
                0,
                linux_abi::SEEK_CUR,
            ))
            .unwrap_or(0) as i64;
            let status = write_user_i64(info_ptr, pos);
            if status == STATUS_SUCCESS {
                write_io_status(io_status_ptr, STATUS_SUCCESS, 8);
            }
            status
        }
        34 /* FileNetworkOpenInformation */ => {
            if (length as usize) < size_of::<FileNetworkOpenInformation64>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = FileNetworkOpenInformation64 {
                creation_time: mtime,
                last_access_time: atime,
                last_write_time: mtime,
                change_time: ctime,
                allocation_size: alloc_size,
                end_of_file: file_size,
                file_attributes,
                _pad: 0,
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, size_of::<FileNetworkOpenInformation64>() as u64);
            STATUS_SUCCESS
        }
        18 /* FileAllInformation */ => {
            if length < 96 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let position = vfs_socket::kernel_vfs_result(vfs_meta::syscall_linux_vfs_lseek(
                fd,
                0,
                linux_abi::SEEK_CUR,
            ))
            .unwrap_or(0) as i64;
            let bytes = encode_file_all_information(&FileAllInfo {
                times: [mtime, atime, mtime, ctime],
                attributes: file_attributes,
                allocation_size: alloc_size,
                end_of_file: file_size,
                links: stat.st_nlink.clamp(1, u64::from(u32::MAX)) as u32,
                directory: is_dir != 0,
                index_number: stat.st_ino as i64,
                position,
            });
            let written = (length as usize).min(bytes.len());
            if usermem::write_current_user_bytes(info_ptr, &bytes[..written]).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, written as u64);
            STATUS_SUCCESS
        }
        7 /* FileEaInformation */ | 8 /* FileAccessInformation */ | 16 /* FileModeInformation */
        | 17 /* FileAlignmentInformation */ => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let value: u32 = match info_class {
                8 => 0x001f_01ff, // FILE_ALL_ACCESS
                16 => 0x20,       // FILE_SYNCHRONOUS_IO_NONALERT
                _ => 0,           // no EAs; byte alignment
            };
            if usermem::write_current_user_bytes(info_ptr, &value.to_le_bytes()).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 4);
            STATUS_SUCCESS
        }
        6 /* FileInternalInformation: LARGE_INTEGER IndexNumber */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let status = write_user_i64(info_ptr, stat.st_ino as i64);
            if status == STATUS_SUCCESS {
                write_io_status(io_status_ptr, STATUS_SUCCESS, 8);
            }
            status
        }
        35 /* FileAttributeTagInformation: FileAttributes, ReparseTag */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut info = [0_u8; 8];
            info[0..4].copy_from_slice(&file_attributes.to_le_bytes());
            if usermem::write_current_user_bytes(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 8);
            STATUS_SUCCESS
        }
        59 /* FileIdInformation: VolumeSerialNumber, 128-bit FileId */ => {
            if length < 24 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut info = [0_u8; 24];
            info[0..8].copy_from_slice(&(stat.st_dev as u64).to_le_bytes());
            info[8..16].copy_from_slice(&(stat.st_ino as u64).to_le_bytes());
            if usermem::write_current_user_bytes(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 24);
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

const MAX_DELETE_ON_CLOSE_FDS: usize = 4096;

pub(super) static DELETE_ON_CLOSE_FDS: nucleus_core::util::lockdep::TrackedSpinLock<
    Vec<(u64, u64)>,
    { nucleus_core::util::lockdep::LockClass::Win32DeleteOnClose as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(Vec::new());

pub(in crate::user::syscall::windows) fn current_win32_pid() -> u64 {
    multitask::current_user_snapshot()
        .map(|s| s.process_id())
        .unwrap_or(0)
}

pub(super) fn set_delete_on_close_fd(fd: u64, delete: bool) -> Result<(), u64> {
    let pid = current_win32_pid();
    if !delete {
        DELETE_ON_CLOSE_FDS
            .lock()
            .retain(|&(p, f)| !(p == pid && f == fd));
        return Ok(());
    }
    let mut spare: Vec<(u64, u64)> = Vec::new();
    let result = loop {
        let attempt = {
            let mut guard = DELETE_ON_CLOSE_FDS.lock();
            guard.retain(|&(p, f)| !(p == pid && f == fd));
            if guard.len() >= MAX_DELETE_ON_CLOSE_FDS {
                Err(STATUS_NO_MEMORY)
            } else if guard.len() == guard.capacity() {
                if spare.capacity() <= guard.len() {
                    Ok(guard.len().saturating_mul(2).clamp(16, MAX_DELETE_ON_CLOSE_FDS))
                } else {
                    spare.clear();
                    spare.extend_from_slice(guard.as_slice());
                    core::mem::swap(&mut spare, &mut guard);
                    guard.push((pid, fd));
                    Ok(0)
                }
            } else {
                guard.push((pid, fd));
                Ok(0)
            }
        };
        match attempt {
            Ok(0) => break Ok(()),
            Err(status) => break Err(status),
            Ok(needed) => {
                if spare.try_reserve_exact(needed.saturating_sub(spare.len())).is_err() {
                    break Err(STATUS_NO_MEMORY);
                }
            }
        }
    };
    drop(spare);
    result
}

// Win32 byte-range lock table lives in Ring 3 `syscalld::win32_compat`.
pub(super) fn acquire_file_range_lock(
    path: &str,
    _pid: u64,
    fd: u64,
    start: u64,
    length: u64,
    exclusive: bool,
) -> Result<(), u64> {
    if length == 0 {
        return Ok(());
    }
    let path_bytes = path.as_bytes();
    if 17 + path_bytes.len() > rustos_user_abi::syscall::WIN32_COMPAT_PAYLOAD_CAPACITY {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut payload = Vec::with_capacity(17 + path_bytes.len());
    payload.extend_from_slice(&start.to_le_bytes());
    payload.extend_from_slice(&length.to_le_bytes());
    payload.push(u8::from(exclusive));
    payload.extend_from_slice(path_bytes);
    match super::super::dispatch::call_win32_compat_bulk(
        rustos_user_abi::syscall::WIN32_COMPAT_OP_LOCK_RANGE,
        fd,
        0,
        0,
        &payload,
    ) {
        Ok((hdr, _)) if hdr.ntstatus == STATUS_SUCCESS => Ok(()),
        Ok((hdr, _)) => Err(hdr.ntstatus),
        Err(status) => Err(status),
    }
}

pub(super) fn release_file_range_lock(_pid: u64, fd: u64, start: u64, length: u64) -> Result<(), u64> {
    if length == 0 {
        return Ok(());
    }
    let mut payload = [0_u8; 16];
    payload[0..8].copy_from_slice(&start.to_le_bytes());
    payload[8..16].copy_from_slice(&length.to_le_bytes());
    match super::super::dispatch::call_win32_compat_bulk(
        rustos_user_abi::syscall::WIN32_COMPAT_OP_UNLOCK_RANGE,
        fd,
        0,
        0,
        &payload,
    ) {
        Ok((hdr, _)) if hdr.ntstatus == STATUS_SUCCESS => Ok(()),
        Ok((hdr, _)) => Err(hdr.ntstatus),
        Err(status) => Err(status),
    }
}

pub(super) fn release_all_file_range_locks_for_fd(_pid: u64, fd: u64) {
    let _ = super::super::dispatch::call_win32_compat_bulk(
        rustos_user_abi::syscall::WIN32_COMPAT_OP_RELEASE_FD_LOCKS,
        fd,
        0,
        0,
        &[],
    );
}

pub(super) fn nt_lock_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, event_handle) = (frame.r10, frame.rdx);
    let io_status_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let byte_offset_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let length_ptr = read_stack_arg(frame, 6).unwrap_or(0);
    let exclusive = read_stack_arg(frame, 9).unwrap_or(0) != 0;
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some((path, _)) = current_vfs_path_and_is_dir(fd) else {
        return STATUS_INVALID_HANDLE;
    };
    if byte_offset_ptr == 0 || length_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(offset) = usermem::read_current_user_struct::<i64>(byte_offset_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(length) = usermem::read_current_user_struct::<i64>(length_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    if offset < 0 || length < 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let status = match acquire_file_range_lock(
        &path,
        current_win32_pid(),
        fd,
        offset as u64,
        length as u64,
        exclusive,
    ) {
        Ok(()) => {
            if event_handle >= WIN32_EVENT_HANDLE_BASE && event_handle < WIN32_MUTANT_HANDLE_BASE {
                let _ = sync::nt_modify_event(event_handle, 0, true, false);
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    };
    write_io_status(io_status_ptr, status, 0);
    status
}

pub(super) fn nt_unlock_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr, byte_offset_ptr, length_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if byte_offset_ptr == 0 || length_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(offset) = usermem::read_current_user_struct::<i64>(byte_offset_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(length) = usermem::read_current_user_struct::<i64>(length_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    if offset < 0 || length < 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let status = match release_file_range_lock(current_win32_pid(), fd, offset as u64, length as u64) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    };
    write_io_status(io_status_ptr, status, 0);
    status
}


pub(super) static DLL_NEGATIVE_CACHE: nucleus_core::util::lockdep::TrackedSpinLock<
    Vec<(u64, String)>,
    { nucleus_core::util::lockdep::LockClass::CompatWaitset as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(Vec::new());
pub(super) static DLL_NEGATIVE_CACHE_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
pub(super) const DLL_NEGATIVE_CACHE_MAX: usize = 128;

pub(super) fn dll_negative_cache_contains(pid: u64, path: &str) -> bool {
    if pid == 0 || DLL_NEGATIVE_CACHE_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return false;
    }
    DLL_NEGATIVE_CACHE
        .lock()
        .iter()
        .any(|(p, cached)| *p == pid && cached == path)
}

pub(super) fn dll_negative_cache_insert(pid: u64, path: &str) {
    if pid == 0 {
        return;
    }
    let mut entry = Some((pid, String::from(path)));
    let mut spare: Vec<(u64, String)> = Vec::new();
    let mut evicted: Option<(u64, String)> = None;
    loop {
        let needed = {
            let mut cache = DLL_NEGATIVE_CACHE.lock();
            if cache.iter().any(|(p, cached)| *p == pid && cached == path) {
                0
            } else if cache.len() >= DLL_NEGATIVE_CACHE_MAX {
                evicted = Some(cache.remove(0));
                if let Some(item) = entry.take() {
                    cache.push(item);
                }
                DLL_NEGATIVE_CACHE_COUNT
                    .store(cache.len(), core::sync::atomic::Ordering::Release);
                0
            } else if cache.len() == cache.capacity() {
                if spare.capacity() <= cache.len() {
                    cache
                        .len()
                        .saturating_mul(2)
                        .clamp(16, DLL_NEGATIVE_CACHE_MAX)
                } else {
                    spare.clear();
                    spare.append(&mut cache);
                    core::mem::swap(&mut spare, &mut cache);
                    if let Some(item) = entry.take() {
                        cache.push(item);
                    }
                    DLL_NEGATIVE_CACHE_COUNT
                        .store(cache.len(), core::sync::atomic::Ordering::Release);
                    0
                }
            } else {
                if let Some(item) = entry.take() {
                    cache.push(item);
                }
                DLL_NEGATIVE_CACHE_COUNT
                    .store(cache.len(), core::sync::atomic::Ordering::Release);
                0
            }
        };
        if needed == 0 {
            break;
        }
        if spare.try_reserve_exact(needed.saturating_sub(spare.len())).is_err() {
            break;
        }
    }
    drop(evicted);
    drop(spare);
    drop(entry);
}

pub(super) fn dll_negative_cache_clear_pid(pid: u64) {
    if pid == 0 || DLL_NEGATIVE_CACHE_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    loop {
        let mut removed: [Option<(u64, String)>; 32] = [const { None }; 32];
        let mut count = 0usize;
        let mut more = false;
        {
            let mut cache = DLL_NEGATIVE_CACHE.lock();
            let mut i = 0;
            while i < cache.len() {
                if cache[i].0 == pid {
                    if count == removed.len() {
                        more = true;
                        break;
                    }
                    removed[count] = Some(cache.swap_remove(i));
                    count += 1;
                } else {
                    i += 1;
                }
            }
            if count > 0 {
                DLL_NEGATIVE_CACHE_COUNT
                    .store(cache.len(), core::sync::atomic::Ordering::Release);
            }
        }
        drop(removed);
        if !more {
            break;
        }
    }
}

/// Drops every delete-on-close mark of an exiting process. A process that
/// exits without closing the marked descriptor (or is killed) never reaches
/// `take_delete_on_close_target`, so its entries would otherwise accumulate.
pub(in crate::user::syscall::windows) fn forget_delete_on_close_process(pid: u64) {
    DELETE_ON_CLOSE_FDS.lock().retain(|&(p, _)| p != pid);
    dll_negative_cache_clear_pid(pid);
    // Win32 byte-range lock cleanup runs in `syscalld::win32_compat` on LIFECYCLE_EVENT_EXIT.
}

pub(super) fn current_vfs_path_and_is_dir(fd: u64) -> Option<(String, bool)> {
    let path = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.handles().get(fd).and_then(|h| match h {
            multitask::KernelHandle::RemoteVfs(r) => Some(String::from(r.path())),
            multitask::KernelHandle::KernelVfs(k) => Some(String::from(k.path())),
            _ => None,
        })
    })
    .flatten()?;
    let is_dir = vfs_meta::kernel_vfs_fstat(fd)
        .is_ok_and(|stat| (stat.st_mode & 0o170_000) == 0o040_000);
    Some((path, is_dir))
}

pub(super) fn take_delete_on_close_target(fd: u64) -> Option<(String, bool)> {
    let pid = current_win32_pid();
    let marked = {
        let mut guard = DELETE_ON_CLOSE_FDS.lock();
        let pos = guard.iter().position(|&(p, f)| p == pid && f == fd);
        if let Some(idx) = pos {
            guard.remove(idx);
            true
        } else {
            false
        }
    };
    if !marked {
        return None;
    }
    current_vfs_path_and_is_dir(fd)
}

pub(super) fn nt_flush_buffers_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr) = (frame.r10, frame.rdx);
    if matches!(
        file_handle,
        HANDLE_STDIN
            | HANDLE_STDOUT
            | HANDLE_STDERR
            | STDIN_RAW_PSEUDO
            | STDOUT_RAW_PSEUDO
            | STDERR_RAW_PSEUDO
            | STDIN_32_PSEUDO
            | STDOUT_32_PSEUDO
            | STDERR_32_PSEUDO
    ) {
        write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    match vfs_socket::kernel_vfs_result(vfs_socket::syscall_linux_vfs_fsync(fd)) {
        Ok(_) => {
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        Err(e) => linux_errno_to_ntstatus(e),
    }
}

pub(super) fn parse_file_rename_info(bytes: &[u8]) -> Option<(bool, u64, String)> {
    if bytes.len() < 20 {
        return None;
    }
    let replace_if_exists = bytes[0] != 0;
    let root_dir = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let name_len = u32::from_le_bytes(bytes[16..20].try_into().ok()?) as usize;
    if name_len == 0 || name_len % 2 != 0 || 20usize.checked_add(name_len)? > bytes.len() {
        return None;
    }
    let mut u16s = Vec::with_capacity(name_len / 2);
    for chunk in bytes[20..20 + name_len].chunks_exact(2) {
        u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let name = String::from_utf16_lossy(&u16s);
    Some((replace_if_exists, root_dir, name))
}

pub(super) fn resolve_rename_target_posix(old_path: &str, root_dir: u64, raw_name: &str) -> String {
    let trimmed = raw_name.trim_matches('\0');
    let normalized = trimmed.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if root_dir == 0
        && !lower.starts_with("/??/")
        && !lower.starts_with("/dosdevices/")
        && !lower.starts_with("/systemroot")
        && !normalized.starts_with('/')
        && !(normalized.len() >= 2 && normalized.as_bytes()[1] == b':')
    {
        let rel = if platform::is_drive_c_path(old_path) {
            normalized.to_ascii_lowercase()
        } else {
            normalized
        };
        let parent = old_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if parent.is_empty() {
            format!("/{rel}")
        } else {
            format!("{parent}/{rel}")
        }
    } else {
        resolve_nt_path_to_posix(root_dir, trimmed).0
    }
}

pub(super) fn nt_set_information_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr, info_ptr, length) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let info_class = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as u64;
    if info_class == 30 /* FileCompletionInformation */ && net_socket::is_afd_handle(file_handle) {
        if length < 16 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    match info_class {
        10 /* FileRenameInformation */ => {
            if info_ptr == 0 || length < 20 || length > 4096 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut buf = alloc::vec![0u8; length as usize];
            if usermem::copy_from_current_user_exact(info_ptr, &mut buf).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            let Some((replace_if_exists, root_dir, raw_name)) = parse_file_rename_info(&buf) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some((old_path, _)) = current_vfs_path_and_is_dir(fd) else {
                return STATUS_INVALID_HANDLE;
            };
            let new_path = resolve_rename_target_posix(&old_path, root_dir, &raw_name);
            let flags = if replace_if_exists {
                0
            } else {
                linux_abi::RENAME_NOREPLACE as u64
            };
            match vfs_meta::kernel_vfs_rename_paths(&old_path, &new_path, flags) {
                Ok(()) => {
                    write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                    STATUS_SUCCESS
                }
                Err(e) => linux_errno_to_ntstatus(e),
            }
        }
        13 /* FileDispositionInformation */ => {
            if info_ptr == 0 || length < 1 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(delete_file) = usermem::read_current_user_struct::<u8>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if current_vfs_path_and_is_dir(fd).is_none() {
                return STATUS_INVALID_HANDLE;
            }
            if let Err(status) = set_delete_on_close_fd(fd, delete_file != 0) {
                return status;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        14 /* FilePositionInformation */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(pos) = usermem::read_current_user_struct::<i64>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if pos < 0 {
                return STATUS_INVALID_PARAMETER;
            }
            match vfs_socket::kernel_vfs_result(vfs_meta::syscall_linux_vfs_lseek(
                fd,
                pos,
                linux_abi::SEEK_SET,
            )) {
                Ok(_) => {
                    write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                    STATUS_SUCCESS
                }
                Err(e) => linux_errno_to_ntstatus(e),
            }
        }
        19 /* FileEndOfFileInformation */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(eof) = usermem::read_current_user_struct::<i64>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if eof < 0 {
                return STATUS_INVALID_PARAMETER;
            }
            match vfs_socket::kernel_vfs_result(vfs_meta::syscall_linux_vfs_ftruncate(
                fd,
                eof as u64,
            )) {
                Ok(_) => {
                    write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                    STATUS_SUCCESS
                }
                Err(e) => linux_errno_to_ntstatus(e),
            }
        }
        20 /* FileAllocationInformation */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(alloc_size) = usermem::read_current_user_struct::<i64>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if alloc_size < 0 {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        4 /* FileBasicInformation */ => {
            if (length as usize) < size_of::<FileBasicInformation64>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(info) = usermem::read_current_user_struct::<FileBasicInformation64>(info_ptr)
            else {
                return STATUS_INVALID_PARAMETER;
            };
            // Zero and -1 mean "leave unchanged". The VFS stores no creation time
            // or DOS attribute bits, so those fields are accepted but not kept.
            let to_unix = |ft: i64| -> Option<(i64, u32)> {
                if ft == 0 || ft == -1 {
                    return None;
                }
                let since_unix = ft.saturating_sub(FILE_EPOCH_BIAS_100NS);
                Some((
                    since_unix.div_euclid(10_000_000),
                    (since_unix.rem_euclid(10_000_000) as u32) * 100,
                ))
            };
            let atime = to_unix(info.last_access_time);
            let mtime = to_unix(info.last_write_time);
            if atime.is_none() && mtime.is_none() {
                write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                return STATUS_SUCCESS;
            }
            match super::super::super::linux::service_ops::file_ops::vfs_set_fd_times(fd, atime, mtime) {
                Ok(()) => {
                    write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                    STATUS_SUCCESS
                }
                Err(e) => linux_errno_to_ntstatus(e),
            }
        }
        16 /* FileModeInformation */ | 41 /* FileIoCompletionNotificationInformation */ => {
            // Both only tune completion behaviour; every operation here completes
            // synchronously, so there is no per-handle state to update.
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        64 /* FileDispositionInformationEx */ => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(flags) = usermem::read_current_user_struct::<u32>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if current_vfs_path_and_is_dir(fd).is_none() {
                return STATUS_INVALID_HANDLE;
            }
            if let Err(status) = set_delete_on_close_fd(fd, flags & 1 != 0) {
                return status;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `FILE_FS_VOLUME_INFORMATION` with an empty label: creation time, serial,
/// label length, `SupportsObjects`.
pub(super) fn encode_file_fs_volume_info(statfs: &rustos_user_abi::syscall::VfsStatFsWire) -> [u8; 24] {
    let mut out = [0_u8; 24];
    let serial = (statfs.f_fsid[0] as u32) ^ (statfs.f_fsid[1] as u32);
    out[8..12].copy_from_slice(&serial.to_le_bytes());
    out
}

/// `FILE_FS_FULL_SIZE_INFORMATION`: total, caller-available and actually
/// available allocation units, then sectors per unit and bytes per sector.
pub(super) fn encode_file_fs_full_size_info(statfs: &rustos_user_abi::syscall::VfsStatFsWire) -> [u8; 32] {
    let bsize = statfs.f_bsize.max(512) as u64;
    let bytes_per_sector = 512_u32;
    let sectors_per_unit = (bsize / u64::from(bytes_per_sector)).max(1) as u32;
    let mut out = [0_u8; 32];
    out[0..8].copy_from_slice(&statfs.f_blocks.to_le_bytes());
    out[8..16].copy_from_slice(&statfs.f_bavail.to_le_bytes());
    out[16..24].copy_from_slice(&statfs.f_bfree.to_le_bytes());
    out[24..28].copy_from_slice(&sectors_per_unit.to_le_bytes());
    out[28..32].copy_from_slice(&bytes_per_sector.to_le_bytes());
    out
}

pub(super) fn encode_file_fs_size_info(statfs: &rustos_user_abi::syscall::VfsStatFsWire) -> [u8; 24] {
    let bsize = statfs.f_bsize.max(512) as u64;
    let bytes_per_sector = 512_u32;
    let sectors_per_unit = (bsize / u64::from(bytes_per_sector)).max(1) as u32;
    let mut out = [0_u8; 24];
    out[0..8].copy_from_slice(&statfs.f_blocks.to_le_bytes());
    out[8..16].copy_from_slice(&statfs.f_bavail.to_le_bytes());
    out[16..20].copy_from_slice(&sectors_per_unit.to_le_bytes());
    out[20..24].copy_from_slice(&bytes_per_sector.to_le_bytes());
    out
}

pub(super) fn encode_file_fs_attribute_info(
    statfs: &rustos_user_abi::syscall::VfsStatFsWire,
    max_len: usize,
) -> Result<(Vec<u8>, bool), u64> {
    if max_len < 12 {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    const MSDOS_SUPER_MAGIC: i64 = 0x4d44;
    let (fs_name, attrs): (&str, u32) = if statfs.f_type == MSDOS_SUPER_MAGIC {
        ("FAT32", 0x0000_0006) // FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
    } else {
        ("VFS", 0x0000_0007) // FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
    };
    let name_bytes_len = fs_name.len() * 2;
    let max_comp = if statfs.f_namelen > 0 {
        statfs.f_namelen.min(i32::MAX as i64) as i32
    } else {
        255
    };
    let total_needed = 12 + name_bytes_len;
    let copy_len = total_needed.min(max_len);
    let mut out = alloc::vec![0_u8; copy_len];
    out[0..4].copy_from_slice(&attrs.to_le_bytes());
    out[4..8].copy_from_slice(&max_comp.to_le_bytes());
    out[8..12].copy_from_slice(&(name_bytes_len as u32).to_le_bytes());
    let mut idx = 12;
    for ch in fs_name.encode_utf16() {
        let le = ch.to_le_bytes();
        if idx + 2 <= copy_len {
            out[idx..idx + 2].copy_from_slice(&le);
            idx += 2;
        } else {
            break;
        }
    }
    Ok((out, copy_len < total_needed))
}

pub(super) fn nt_query_volume_information_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr, info_ptr, length) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let info_class = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as u64;
    if info_class == 4 /* FileFsDeviceInformation */ && length >= 8 {
        let is_console_or_char = map_win32_file_handle(file_handle).is_some_and(|fd| {
            // A regular file or directory cannot be a character device.
            // This common GetFileType query does not need fresh VFS metadata.
            if matches!(
                vfs_meta::kernel_vfs_remote_kind(fd),
                Some(multitask::RemoteVfsHandleKind::File | multitask::RemoteVfsHandleKind::Directory)
            ) {
                return false;
            }
            match vfs_meta::kernel_vfs_fstat(fd) {
                Ok(stat) => (stat.st_mode & 0o170_000) == 0o020_000,
                Err(_) => {
                    fd <= 2
                        && multitask::current_user_snapshot()
                            .is_some_and(|s| s.console_session().raw() != 0)
                }
            }
        });
        let (device_type, characteristics) = if is_console_or_char {
            (0x0000_0050_u32 /* FILE_DEVICE_CONSOLE */, 0_u32)
        } else {
            (0x0000_0008_u32 /* FILE_DEVICE_DISK_FILE_SYSTEM: what GetDriveType maps to DRIVE_FIXED */, 0x20_u32 /* FILE_DEVICE_IS_MOUNTED */)
        };
        let dev_info = [device_type, characteristics];
        let bytes: [u8; 8] = unsafe { core::mem::transmute(dev_info) };
        if usermem::write_current_user_bytes(info_ptr, &bytes).is_ok() {
            write_io_status(io_status_ptr, STATUS_SUCCESS, 8);
            return STATUS_SUCCESS;
        }
        return STATUS_INVALID_PARAMETER;
    }
    if matches!(info_class, 1 /* FileFsVolumeInformation */ | 7 /* FileFsFullSizeInformation */) {
        let statfs = match map_win32_file_handle(file_handle) {
            Some(fd) => vfs_meta::kernel_vfs_fstatfs(fd),
            None => return STATUS_INVALID_HANDLE,
        };
        let statfs = match statfs {
            Ok(s) => s,
            Err(e) => return linux_errno_to_ntstatus(e),
        };
        let bytes = if info_class == 1 {
            encode_file_fs_volume_info(&statfs).to_vec()
        } else {
            encode_file_fs_full_size_info(&statfs).to_vec()
        };
        // Volume information has a variable-length label tail; the fixed part
        // alone is the minimum a caller must offer.
        let minimum = if info_class == 1 { 18 } else { bytes.len() };
        if (length as usize) < minimum {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let written = (length as usize).min(bytes.len());
        if usermem::write_current_user_bytes(info_ptr, &bytes[..written]).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        write_io_status(io_status_ptr, STATUS_SUCCESS, written as u64);
        return STATUS_SUCCESS;
    }
    if matches!(info_class, 3 /* FileFsSizeInformation */ | 5 /* FileFsAttributeInformation */) {
        let statfs = match map_win32_file_handle(file_handle) {
            Some(fd) => vfs_meta::kernel_vfs_fstatfs(fd),
            None => return STATUS_INVALID_HANDLE,
        };
        let statfs = match statfs {
            Ok(s) => s,
            Err(e) => return linux_errno_to_ntstatus(e),
        };
        if info_class == 3 {
            if length < 24 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let bytes = encode_file_fs_size_info(&statfs);
            if usermem::write_current_user_bytes(info_ptr, &bytes).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 24);
            return STATUS_SUCCESS;
        }
        let (bytes, overflow) = match encode_file_fs_attribute_info(&statfs, length as usize) {
            Ok(res) => res,
            Err(status) => return status,
        };
        let written = bytes.len() as u64;
        if usermem::write_current_user_bytes(info_ptr, &bytes).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        let status = if overflow {
            rustos_user_abi::windows::STATUS_BUFFER_OVERFLOW
        } else {
            STATUS_SUCCESS
        };
        write_io_status(io_status_ptr, status, written);
        return status;
    }
    STATUS_INVALID_INFO_CLASS
}

pub(super) fn nt_query_attributes_file(oa_ptr: u64, info_ptr: u64, full: bool) -> u64 {
    if oa_ptr == 0 || info_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok((primary, fallback)) = resolve_object_attributes_posix_path(oa_ptr) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if platform::is_drive_c_path(&primary) {
        ensure_win_c_tree();
    }
    let statx = vfs_meta::kernel_vfs_statx_path(&primary).or_else(|_| {
        if let Some(alt) = fallback.as_deref() {
            vfs_meta::kernel_vfs_statx_path(alt)
        } else {
            Err(1)
        }
    });
    let Ok(st) = statx else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let is_dir = (st.stx_mode & 0o170_000) == 0o040_000;
    let mtime = st
        .stx_mtime
        .tv_sec
        .saturating_mul(10_000_000)
        .saturating_add(FILE_EPOCH_BIAS_100NS);
    let attrs = if is_dir { 0x10 } else { 0x80 };
    if full {
        let info = FileNetworkOpenInformation64 {
            creation_time: mtime,
            last_access_time: mtime,
            last_write_time: mtime,
            change_time: mtime,
            allocation_size: (st.stx_size.min(i64::MAX as u64 - 4095) as i64 + 4095) & !4095,
            end_of_file: st.stx_size.min(i64::MAX as u64) as i64,
            file_attributes: attrs,
            _pad: 0,
        };
        if usermem::write_current_user_struct(info_ptr, &info).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    } else {
        let info = FileBasicInformation64 {
            creation_time: mtime,
            last_access_time: mtime,
            last_write_time: mtime,
            change_time: mtime,
            file_attributes: attrs,
            _pad: 0,
        };
        if usermem::write_current_user_struct(info_ptr, &info).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    }
    STATUS_SUCCESS
}

