//! Address-space construction and immutable backing capture for prepared images.
//!
//! - **Owner:** `kernel-compat` converts validated prepare entries into a
//!   `ProcessAddressSpace` and metadata; `kernel-mm` owns immutable backing
//!   holds and page-table mappings.
//! - **Boundary:** Mapping entries come from loader-supplied ranges backed by
//!   terminally sealed memfds captured from the calling loader's FD table.
//! - **Lifecycle:** Capture immutable memfd → bind Job execution-memory policy →
//!   alias full immutable pages and copy partial/writable spans → map
//!   `KUSER_SHARED_DATA` for PE64 → report private ranges for post-spawn VMAs.
//! - **Concurrency:** Operates purely on a fresh unpublished address space and
//!   owned memfd handles; no broker registry lock is held here.
//! - **Failure:** Unsealed backings, truncated file copies, overflowed offsets,
//!   or Job W+X refusals abort before any process is published.
//! - **Forbidden:** No ring0 ELF/PE parsing, no mutable or unsealed file
//!   backings, no exposing partial bytes past `file_len`, and no silent zero
//!   tail on short reads.
//! - **Evidence:** `remote-file-map` and `proc_broker_ops/tests.rs`.

use super::*;

const FILE_COPY_CHUNK: usize = 64 * 1024;

pub(super) type PinnedFileBacking = MemfdHandle;

pub(super) fn prepare_linux_process_from_state(
    mappings: &[Box<MappingEntry>],
    linux_runtime: Option<(crate::user::linux::LinuxProcessImageInfo, u64)>,
    stack_top: u64,
    address_space: crate::memory::paging::ProcessAddressSpace,
    launch: crate::user::process::ProcessLaunchOptions<'_>,
) -> LinuxResult<crate::user::process::PreparedProcessImage> {
    // loaderd always populates `linux_runtime` before issuing commit/exec;
    // the bytes-image fallback that used to call into ring0 ELF parsing
    // was retired with the PE bytes path on 2026-05-20.
    let (mut info, actual_entry) = linux_runtime.ok_or(LINUX_EINVAL)?;
    info.image_mappings = initial_elf_mappings(mappings, &info, actual_entry);
    crate::user::process::prepare_linux_process_with_metadata(
        info,
        actual_entry,
        address_space,
        launch,
        stack_top,
    )
    .map_err(process_load_error_to_linux_errno)
}

/// Describe only the mappings actually installed from the loader's admitted
/// plan. Tie the ELF names to the pinned backing object of each entry point,
/// not a VA heuristic (a fixed ET_EXEC can be linked above the interpreter).
fn initial_elf_mappings(
    mappings: &[Box<MappingEntry>],
    info: &crate::user::linux::LinuxProcessImageInfo,
    actual_entry: u64,
) -> Vec<crate::user::linux::LinuxImageMapping> {
    use crate::user::linux::{LinuxImageMapping, LinuxImageMappingPathKind as Kind, LinuxVmaFlags};

    let file_at = |address| {
        mappings.iter().find_map(|mapping| match mapping.as_ref() {
            MappingEntry::File {
                backing,
                target_addr,
                file_len,
                ..
            } if address >= *target_addr && address - *target_addr < *file_len => {
                Some(backing.object_id())
            }
            _ => None,
        })
    };
    let executable = file_at(info.entry).or_else(|| file_at(info.program_headers));
    let interpreter = (info.interpreter_path.is_some() && info.interpreter_base != 0)
        .then(|| file_at(actual_entry))
        .flatten();
    mappings
        .iter()
        .flat_map(|mapping| {
            let (start, len, flags, file) = match mapping.as_ref() {
                MappingEntry::File {
                    backing,
                    file_offset,
                    file_len,
                    target_addr,
                    mem_len,
                    flags,
                } => {
                    let id = Some(backing.object_id());
                    let kind = if id == executable {
                        Kind::Executable
                    } else if id == interpreter {
                        Kind::Interpreter
                    } else {
                        Kind::None
                    };
                    let backed = (file_len.div_ceil(PAGE_SIZE) * PAGE_SIZE).min(*mem_len);
                    (*target_addr, *mem_len, *flags, Some((backed, *file_offset, kind)))
                }
                MappingEntry::Zeroed {
                    target_addr,
                    mem_len,
                    flags,
                }
                | MappingEntry::Data {
                    target_addr,
                    mem_len,
                    flags,
                    ..
                } => (*target_addr, *mem_len, *flags, None),
            };
            let flags = LinuxVmaFlags::private_anon(
                flags & PROC_BROKER_MAP_READ != 0,
                flags & PROC_BROKER_MAP_WRITE != 0,
                flags & PROC_BROKER_MAP_EXEC != 0,
            );
            let (backed, offset, path_kind) = file.unwrap_or((0, 0, Kind::None));
            [
                (backed != 0).then_some(LinuxImageMapping {
                    start,
                    end: start + backed,
                    offset,
                    flags,
                    path_kind,
                }),
                (backed < len).then_some(LinuxImageMapping {
                    start: start + backed,
                    end: start + len,
                    offset: 0,
                    flags,
                    path_kind: Kind::None,
                }),
            ]
            .into_iter()
            .flatten()
        })
        .collect()
}

/// Resident private ranges a new Linux image owns before it runs: its writable
/// segments and its eagerly committed initial stack. A fork can share a range
/// copy-on-write only when a VMA names it, so an unpublished 1 MiB stack would
/// be copied into every child.
pub(super) fn exec_private_ranges(
    mappings: &[Box<MappingEntry>],
    stack_top: u64,
) -> Vec<(u64, u64, u64)> {
    let mut ranges = exec_image_private_ranges(mappings);
    if rustos_user_abi::syscall::proc_broker_stack_top_valid(stack_top)
        && ranges.try_reserve(1).is_ok()
    {
        let (start, end) = crate::user::process::initial_stack_commit_range(stack_top);
        ranges.push((start, end, linux_abi::PROT_READ | linux_abi::PROT_WRITE));
    }
    ranges
}

/// `(start, end, linux prot)` of every exec-image range that
/// `address_space_from_mappings` made private and resident, in image order:
/// writable segments, bss and any file prefix that could not be aliased to the
/// immutable snapshot. Immutable aliases are tracked by the address space itself
/// and are not listed.
fn exec_image_private_ranges(mappings: &[Box<MappingEntry>]) -> Vec<(u64, u64, u64)> {
    let prot_of = |flags: u64| {
        (if flags & PROC_BROKER_MAP_READ != 0 {
            linux_abi::PROT_READ
        } else {
            0
        }) | (if flags & PROC_BROKER_MAP_WRITE != 0 {
            linux_abi::PROT_WRITE
        } else {
            0
        }) | (if flags & PROC_BROKER_MAP_EXEC != 0 {
            linux_abi::PROT_EXEC
        } else {
            0
        })
    };
    let mut ranges = Vec::new();
    for mapping in mappings {
        let (start, len, flags) = match mapping.as_ref() {
            MappingEntry::Zeroed {
                target_addr,
                mem_len,
                flags,
            }
            | MappingEntry::Data {
                target_addr,
                mem_len,
                flags,
                ..
            } => (*target_addr, *mem_len, *flags),
            MappingEntry::File {
                backing,
                file_offset,
                file_len,
                target_addr,
                mem_len,
                flags,
            } => {
                let shared = if executable_snapshot_is_immutable(backing) {
                    immutable_file_prefix(*file_offset, *file_len, *flags, backing.len() as u64)
                        .unwrap_or(0)
                } else {
                    0
                };
                (target_addr + shared, mem_len.saturating_sub(shared), *flags)
            }
        };
        let Some(end) = start.checked_add(len) else {
            continue;
        };
        if len != 0 && start.is_multiple_of(PAGE_SIZE) && end.is_multiple_of(PAGE_SIZE) {
            if ranges.try_reserve(1).is_err() {
                break;
            }
            ranges.push((start, end, prot_of(flags)));
        }
    }
    ranges
}

/// Builds the image's address space. It is bound to `job`'s execution-memory
/// class before any page is mapped, so a writable, executable section (a
/// packed PE) maps only into a Job that permits it and fails closed (EFAULT
/// from the protection check) in a strict one. The same class is re-bound at
/// publication, which requires it to be unchanged.
pub(super) fn address_space_from_mappings(
    mappings: &[Box<MappingEntry>],
    job: Option<multitask::JobId>,
) -> Result<crate::memory::paging::ProcessAddressSpace, i64> {
    let mut address_space = crate::memory::paging::ProcessAddressSpace::new()
        .map_err(address_space_error_to_linux_errno)?;
    if let Some(policy) = job.and_then(multitask::job_exec_memory_policy) {
        if !address_space.bind_exec_memory_policy(policy) {
            return Err(LINUX_EINVAL);
        }
    }
    let mut shared_bytes = 0u64;
    let mut copied_bytes = 0u64;
    for (index, mapping) in mappings.iter().enumerate() {
        match mapping.as_ref() {
            MappingEntry::Zeroed {
                target_addr,
                mem_len,
                flags,
            } => {
                map_zeroed(&mut address_space, *target_addr, *mem_len, *flags).inspect_err(
                    |errno| {
                        nucleus_core::debug::write_debugcon_only_line(
                            alloc::format!(
                                "proc-commit: mapping rejected stage=zeroed index={index} target={target_addr:#x} mem_len={mem_len:#x} errno={errno}"
                            )
                            .as_bytes(),
                        );
                    },
                )?;
            }
            MappingEntry::Data {
                target_addr,
                mem_len,
                flags,
                data_offset,
                data,
            } => {
                map_zeroed(&mut address_space, *target_addr, *mem_len, *flags).inspect_err(
                    |errno| {
                        nucleus_core::debug::write_debugcon_only_line(
                            alloc::format!(
                                "proc-commit: mapping rejected stage=data-map index={index} target={target_addr:#x} mem_len={mem_len:#x} data_offset={data_offset:#x} data_len={:#x} errno={errno}",
                                data.len()
                            )
                            .as_bytes(),
                        );
                    },
                )?;
                if !data.is_empty() {
                    let write_addr = target_addr.checked_add(*data_offset).ok_or_else(|| {
                        nucleus_core::debug::write_debugcon_only_line(
                            alloc::format!(
                                "proc-commit: mapping rejected stage=data-address index={index} target={target_addr:#x} data_offset={data_offset:#x}"
                            )
                            .as_bytes(),
                        );
                        LINUX_EOVERFLOW
                    })?;
                    address_space
                        .initialize_user_bytes(VirtAddr::new(write_addr), data)
                        .map_err(address_space_error_to_linux_errno)?;
                }
            }
            MappingEntry::File {
                backing,
                file_offset,
                file_len,
                target_addr,
                mem_len,
                flags,
            } => {
                // loaderd supplied ranges, not format policy. Share only full
                // immutable pages; partial file pages and zero-fill remain
                // private so no byte beyond the admitted range is exposed.
                let shared = if executable_snapshot_is_immutable(backing) {
                    immutable_file_prefix(*file_offset, *file_len, *flags, backing.len() as u64)?
                } else {
                    0
                };
                if shared != 0 {
                    let (frames, hold) = backing
                        .acquire_mapping(
                            usize::try_from(*file_offset).map_err(|_| LINUX_EOVERFLOW)?,
                            usize::try_from(shared).map_err(|_| LINUX_EOVERFLOW)?,
                            false,
                        )
                        .map_err(|err| match err {
                            crate::user::memfd::MemfdError::NoMemory => LINUX_ENOMEM,
                            _ => LINUX_EINVAL,
                        })?;
                    let backing = crate::memory::paging::ImmutableBacking::new(
                        hold.object_id(),
                        hold.resident_pages(),
                        alloc::sync::Arc::new(hold),
                    );
                    address_space
                        .map_immutable_user_pages_at(
                            VirtAddr::new(*target_addr),
                            &frames,
                            page_flags(*flags)?,
                            backing,
                        )
                        .map_err(address_space_error_to_linux_errno)?;
                }
                if *mem_len > shared {
                    map_zeroed(
                        &mut address_space,
                        *target_addr + shared,
                        *mem_len - shared,
                        *flags,
                    )
                    .inspect_err(|errno| {
                        nucleus_core::debug::write_debugcon_only_line(
                            alloc::format!(
                                "proc-commit: mapping rejected stage=file-map index={index} target={target_addr:#x} mem_len={mem_len:#x} file_offset={file_offset:#x} file_len={file_len:#x} errno={errno}"
                            )
                            .as_bytes(),
                        );
                    })?;
                }
                shared_bytes += shared;
                copied_bytes += *file_len - shared;
                copy_file_into_address_space(
                    &mut address_space,
                    backing,
                    *target_addr + shared,
                    *file_offset + shared,
                    *file_len - shared,
                )
                .inspect_err(|errno| {
                    nucleus_core::debug::write_debugcon_only_line(
                        alloc::format!(
                            "proc-commit: mapping rejected stage=file-copy index={index} target={target_addr:#x} file_offset={file_offset:#x} file_len={file_len:#x} errno={errno}"
                        )
                        .as_bytes(),
                    );
                })?;
            }
        }
    }
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Memory,
        "proc-image-bytes",
        shared_bytes,
        copied_bytes,
    );
    Ok(address_space)
}

/// Maps the kernel's live `KUSER_SHARED_DATA` page read-only at `address`,
/// which the loader published in `PEB.SharedData`. The frame is kernel-owned and
/// outlives every mapping, so the backing hold carries no resource.
pub(super) fn map_windows_kuser(
    address_space: &mut crate::memory::paging::ProcessAddressSpace,
    address: u64,
) -> Result<(), i64> {
    const FILE_EPOCH_BIAS_100NS: u64 = 116_444_736_000_000_000;
    let wall = super::super::service_ops::process_time::realtime_timespec();
    let wall_100ns = FILE_EPOCH_BIAS_100NS
        .saturating_add((wall.tv_sec.max(0) as u64).saturating_mul(10_000_000))
        .saturating_add((wall.tv_nsec.max(0) as u64) / 100);
    let frame = kernel_ps::user::windows_kuser::ensure(wall_100ns).ok_or(LINUX_ENOMEM)?;
    let backing = crate::memory::paging::ImmutableBacking::new(
        1,
        1,
        alloc::sync::Arc::new(kernel_ps::user::windows_kuser::PageHold),
    );
    address_space
        .map_immutable_user_pages_at(
            VirtAddr::new(address),
            &[frame],
            PageTableFlags::NO_EXECUTE,
            backing,
        )
        .map(|_| ())
        .map_err(address_space_error_to_linux_errno)
}

pub(super) fn immutable_file_prefix(
    file_offset: u64,
    file_len: u64,
    flags: u64,
    backing_len: u64,
) -> Result<u64, i64> {
    if file_offset
        .checked_add(file_len)
        .is_none_or(|end| end > backing_len)
    {
        return Err(LINUX_EIO);
    }
    if flags & PROC_BROKER_MAP_WRITE != 0 || !file_offset.is_multiple_of(PAGE_SIZE) {
        return Ok(0);
    }
    Ok(file_len / PAGE_SIZE * PAGE_SIZE)
}

fn copy_file_into_address_space(
    address_space: &mut crate::memory::paging::ProcessAddressSpace,
    backing: &PinnedFileBacking,
    target_addr: u64,
    file_offset: u64,
    file_len: u64,
) -> Result<(), i64> {
    let total = usize::try_from(file_len).map_err(|_| LINUX_EOVERFLOW)?;
    if total == 0 {
        return Ok(());
    }
    let mut chunk = Vec::new();
    let chunk_len = FILE_COPY_CHUNK.min(total);
    chunk.try_reserve_exact(chunk_len).map_err(|_| LINUX_ENOMEM)?;
    chunk.resize(chunk_len, 0);
    let mut copied = 0usize;
    while copied < total {
        let count = (total - copied).min(chunk.len());
        let off = usize::try_from(file_offset)
            .map_err(|_| LINUX_EINVAL)?
            .checked_add(copied)
            .ok_or(LINUX_EOVERFLOW)?;
        let read = backing.read_at(off, &mut chunk[..count]);
        if read == 0 {
            break;
        }
        address_space
            .initialize_user_bytes(VirtAddr::new(target_addr + copied as u64), &chunk[..read])
            .map_err(address_space_error_to_linux_errno)?;
        copied += read;
    }
    validate_complete_file_copy(total, copied)
}

pub(super) fn validate_complete_file_copy(expected: usize, copied: usize) -> Result<(), i64> {
    (copied == expected).then_some(()).ok_or(LINUX_EIO)
}

pub(super) fn validate_file_mapping_len(mem_len: u64, file_len: u64) -> Result<(), i64> {
    if file_len > mem_len {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub(super) fn pinned_file_backing_from_current(fd: u64) -> Result<PinnedFileBacking, i64> {
    let Some(result) = multitask::with_current_process_state(|_, process_state| {
        let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
        if !entry.rights().allows_read() {
            return Err(LINUX_EACCES);
        }
        match entry.handle() {
            KernelHandle::Memfd(memfd) if executable_snapshot_is_immutable(memfd) => {
                Ok(memfd.clone())
            }
            KernelHandle::Memfd(_) => Err(LINUX_EACCES),
            _ => Err(LINUX_EINVAL),
        }
    }) else {
        return Err(LINUX_ESRCH);
    };
    result
}

pub(super) fn executable_snapshot_is_immutable(memfd: &MemfdHandle) -> bool {
    let required = (linux_abi::F_SEAL_WRITE
        | linux_abi::F_SEAL_GROW
        | linux_abi::F_SEAL_SHRINK
        | linux_abi::F_SEAL_SEAL) as u32;
    memfd.seals() & required == required
}

fn map_zeroed(
    address_space: &mut crate::memory::paging::ProcessAddressSpace,
    target_addr: u64,
    mem_len: u64,
    flags: u64,
) -> Result<(), i64> {
    let page_count = usize::try_from(mem_len / PAGE_SIZE).map_err(|_| LINUX_EOVERFLOW)?;
    address_space
        .map_zeroed_user_pages_at(VirtAddr::new(target_addr), page_count, page_flags(flags)?)
        .map_err(address_space_error_to_linux_errno)?;
    Ok(())
}

fn page_flags(flags: u64) -> Result<PageTableFlags, i64> {
    let mut page_flags = PageTableFlags::empty();
    if flags & PROC_BROKER_MAP_WRITE != 0 {
        page_flags |= PageTableFlags::WRITABLE;
    }
    if flags & PROC_BROKER_MAP_EXEC == 0 {
        page_flags |= PageTableFlags::NO_EXECUTE;
    }
    Ok(page_flags)
}
