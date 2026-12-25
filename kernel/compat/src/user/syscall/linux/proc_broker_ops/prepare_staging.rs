//! Staging handlers that append validated mappings and runtimes to a prepare.
//!
//! - **Owner:** `loaderd` supplies parsed ELF/PE plans; `kernel-compat`
//!   validates bounds and pins immutable file snapshots into `PROC_PREPARES`.
//! - **Boundary:** Prepare handles, batch counts, offsets, flags, TLS ranges,
//!   and Windows runtime pointers are untrusted loader arguments.
//! - **Lifecycle:** Validate and allocate entries outside `PROC_PREPARES` →
//!   lock owned prepare → check aggregate capacity and non-empty slots →
//!   append atomically or reject without partial consumption.
//! - **Concurrency:** All payload allocations and file-handle captures finish
//!   before taking `PROC_PREPARES`; no allocator runs under the registry lock.
//! - **Failure:** Rejected batches, duplicate runtimes, bad TLS windows, or
//!   missing entries leave existing prepare state untouched.
//! - **Forbidden:** No ring0 ELF/PE parsing, no unsealed executable file
//!   backings, no partial batch consumption, and no allocation under registry
//!   spinlocks.
//! - **Evidence:** `loader-request-authority` and the unit tests below.

use super::*;
use image_mapping::{pinned_file_backing_from_current, validate_file_mapping_len};
use validation::{
    linux_tls_fields_valid, range_contains, user_span_in_window, validate_mapping_region,
    validate_user_range,
};

fn push_prepare_mappings(
    state: &mut ProcPrepareState,
    mappings: &mut [Option<Box<MappingEntry>>],
) -> LinuxResult<()> {
    if state
        .mappings
        .len()
        .checked_add(mappings.len())
        .is_none_or(|total| total > MAX_MAPPINGS_PER_PREPARE)
        || mappings.iter().any(Option::is_none)
    {
        return Err(LINUX_EINVAL);
    }
    for mapping in mappings {
        let Some(entry) = mapping.take() else {
            return Err(LINUX_EINVAL);
        };
        state.mappings.push(entry);
    }
    Ok(())
}

fn push_prepare_mapping(
    state: &mut ProcPrepareState,
    mapping: &mut Option<Box<MappingEntry>>,
) -> LinuxResult<()> {
    push_prepare_mappings(state, core::slice::from_mut(mapping))
}

fn build_file_mapping_entry(
    fd: u64,
    file_offset: u64,
    target_addr: u64,
    file_len: u64,
    mem_len: u64,
    flags: u64,
    reserved0: u64,
) -> LinuxResult<Box<MappingEntry>> {
    if reserved0 != 0 {
        return Err(LINUX_EINVAL);
    }
    validate_mapping_region(target_addr, mem_len, flags)?;
    validate_file_mapping_len(mem_len, file_len)?;
    let backing = pinned_file_backing_from_current(fd)?;
    Ok(Box::new(MappingEntry::File {
        backing,
        file_offset,
        file_len,
        target_addr,
        mem_len,
        flags,
    }))
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_map_file_broker(
    args_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let (loader_pid, args): (u64, RustosProcMapFileBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        let mut mapping = Some(build_file_mapping_entry(
            args.fd,
            args.file_offset,
            args.target_addr,
            args.file_len,
            args.mem_len,
            args.flags,
            args.reserved0,
        )?);
        with_owned_prepare_mut(args.prepare_handle, loader_pid, |state| {
            push_prepare_mapping(state, &mut mapping)
        })
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_map_file_batch_broker(
    args_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let Some(current_pid) = current_loader_process_id() else {
            nucleus_core::debug::println_serialized(format_args!(
                "proc-map-file-batch denied stage=capability pid={:?} preempt_depth={}",
                multitask::current_user_process_id(),
                nucleus_core::util::lockdep::preemption_depth()
            ));
            return Err(LINUX_EPERM);
        };
        let args: RustosProcMapFileBatchBrokerArgs = read_user_struct_as(args_ptr)?;
        let count = args.count as usize;
        if args.reserved0 != 0 || count == 0 || count > PROC_BROKER_BATCH_CAPACITY {
            return Err(LINUX_EINVAL);
        }
        // Resolve and allocate the entire batch before locking the registry.
        let mut mappings: [Option<Box<MappingEntry>>; PROC_BROKER_BATCH_CAPACITY] =
            [const { None }; PROC_BROKER_BATCH_CAPACITY];
        for (slot, entry) in mappings[..count].iter_mut().zip(&args.entries[..count]) {
            *slot = Some(build_file_mapping_entry(
                entry.fd,
                entry.file_offset,
                entry.target_addr,
                entry.file_len,
                entry.mem_len,
                entry.flags,
                entry.reserved0,
            )?);
        }
        with_owned_prepare_mut(args.prepare_handle, current_pid, |state| {
            push_prepare_mappings(state, &mut mappings[..count])
        })
        .inspect_err(|&errno| {
            if errno == LINUX_EPERM {
                nucleus_core::debug::println_serialized(format_args!(
                    "proc-map-file-batch denied stage=owner handle={} current_pid={}",
                    args.prepare_handle, current_pid
                ));
            }
        })?;
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "proc-map-file-batch",
            args.prepare_handle,
            count as u64,
        );
        Ok(())
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_set_linux_runtime_broker(
    args_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let (loader_pid, args): (u64, RustosProcSetLinuxRuntimeBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        if args.abi_version != PROC_BROKER_ABI_VERSION || args.reserved0 != 0 {
            return Err(LINUX_EINVAL);
        }
        let interp_path_len = args.interp_path_len as usize;
        if interp_path_len > PROC_BROKER_LINUX_INTERP_PATH_CAPACITY {
            return Err(LINUX_EINVAL);
        }
        // `actual_entry` becomes the first user RIP and the TLS fields become
        // `VirtAddr::new` operands during commit, which panics on a non-canonical
        // address. Reject anything outside the loader's user window here.
        if !user_span_in_window(args.actual_entry, 1) || !linux_tls_fields_valid(&args) {
            return Err(LINUX_EINVAL);
        }
        let initial_tls = (args.has_tls != 0).then_some(crate::user::linux::LinuxInitialTlsInfo {
            template_addr: args.tls_template_addr,
            template_size: args.tls_template_size,
            mem_size: args.tls_mem_size,
            align: args.tls_align,
            mapping_base: args.tls_mapping_base,
            mapping_size: args.tls_mapping_size,
            tls_block_base: args.tls_block_base,
            thread_pointer: args.tls_thread_pointer,
            tcb_base: args.tls_tcb_base,
            dtv_base: args.tls_dtv_base,
        });
        let interpreter_path = if interp_path_len > 0 {
            Some(String::from(
                core::str::from_utf8(&args.interp_path[..interp_path_len])
                    .map_err(|_| LINUX_EINVAL)?,
            ))
        } else {
            None
        };
        let info = crate::user::linux::LinuxProcessImageInfo {
            entry: args.entry,
            interpreter_base: args.interpreter_base,
            interpreter_path,
            program_headers: args.phdr_addr,
            program_header_entry_size: args.phent,
            program_header_count: args.phnum,
            brk_start: args.brk_start,
            bootstrap_heap_base: 0,
            bootstrap_heap_len: 0,
            initial_tls,
            image_mappings: Vec::new(),
            runtime_search_paths: Vec::new(),
        };
        with_owned_prepare_mut(args.prepare_handle, loader_pid, |state| {
            if state.format != PROC_BROKER_FORMAT_ELF64 || state.linux_runtime.is_some() {
                return Err(LINUX_EINVAL);
            }
            state.linux_runtime = Some((info, args.actual_entry));
            Ok(())
        })?;
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "proc-linux-runtime-published",
            args.prepare_handle,
            args.phnum,
        );
        Ok(())
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_map_zeroed_broker(
    args_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let (loader_pid, args): (u64, RustosProcMapZeroedBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        if args.reserved0 != 0 {
            return Err(LINUX_EINVAL);
        }
        validate_mapping_region(args.target_addr, args.mem_len, args.flags)?;
        let mut mapping = Some(Box::new(MappingEntry::Zeroed {
            target_addr: args.target_addr,
            mem_len: args.mem_len,
            flags: args.flags,
        }));
        with_owned_prepare_mut(args.prepare_handle, loader_pid, |state| {
            push_prepare_mapping(state, &mut mapping)
        })
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_map_data_broker(
    args_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let (loader_pid, args): (u64, RustosProcMapDataBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        let data_len = args.data_len as usize;
        if args.reserved0 != 0
            || data_len > args.data.len()
            || args
                .data_offset
                .checked_add(u64::from(args.data_len))
                .is_none_or(|end| end > args.mem_len)
        {
            return Err(LINUX_EINVAL);
        }
        validate_mapping_region(args.target_addr, args.mem_len, args.flags)?;
        let mut data = Vec::new();
        data.try_reserve_exact(data_len).map_err(|_| LINUX_ENOMEM)?;
        data.extend_from_slice(&args.data[..data_len]);
        let mut mapping = Some(Box::new(MappingEntry::Data {
            target_addr: args.target_addr,
            mem_len: args.mem_len,
            flags: args.flags,
            data_offset: args.data_offset,
            data,
        }));
        with_owned_prepare_mut(args.prepare_handle, loader_pid, |state| {
            push_prepare_mapping(state, &mut mapping)
        })
    })())
}

fn validate_windows_runtime_args(args: &RustosProcSetWindowsRuntimeBrokerArgs) -> LinuxResult<()> {
    if args.abi_version != PROC_BROKER_ABI_VERSION
        || args.reserved0 != 0
        || args.reserved1 != 0
        || args.reserved2 != 0
        || args.loader_module_count == 0
    {
        return Err(LINUX_EINVAL);
    }
    let runtime_base = args.runtime_base;
    let runtime_size = args.runtime_size;
    validate_user_range(runtime_base, runtime_size)?;
    validate_user_range(args.image_base, args.image_size)?;
    if !range_contains(args.image_base, args.image_size, args.entry_point, 1)
        || (args.bootstrap_entry_point != 0
            && !user_span_in_window(args.bootstrap_entry_point, 1))
        || (args.kuser_shared_data_address != 0
            && !range_contains(runtime_base, runtime_size, args.kuser_shared_data_address, 4096))
        || !range_contains(runtime_base, runtime_size, args.public_runtime_address, 1)
        || !range_contains(runtime_base, runtime_size, args.peb_address, 1)
        || !range_contains(runtime_base, runtime_size, args.teb_address, 1)
        || !range_contains(
            runtime_base,
            runtime_size,
            args.process_parameters_address,
            1,
        )
        || !range_contains(runtime_base, runtime_size, args.loader_data_address, 1)
        || !range_contains(
            runtime_base,
            runtime_size,
            args.loader_module_array_address,
            1,
        )
        || !range_contains(runtime_base, runtime_size, args.teb_process_id_ptr, 8)
        || !range_contains(runtime_base, runtime_size, args.teb_thread_id_ptr, 8)
    {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_set_windows_runtime_broker(
    args_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let (loader_pid, args): (u64, RustosProcSetWindowsRuntimeBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        validate_windows_runtime_args(&args)?;
        let allocation_base_hint = args
            .runtime_base
            .checked_add(args.runtime_size)
            .ok_or(LINUX_EINVAL)?;
        with_owned_prepare_mut(args.prepare_handle, loader_pid, |state| {
            if state.format != PROC_BROKER_FORMAT_PE64 || state.windows_runtime.is_some() {
                return Err(LINUX_EINVAL);
            }
            state.windows_runtime = Some(crate::user::process::WindowsProcessLoaderRuntime {
                entry_point: args.entry_point,
                runtime: crate::user::process_state::WindowsProcessRuntimeState {
                    image_base: args.image_base,
                    image_size: args.image_size,
                    allocation_base_hint,
                    public_runtime_address: args.public_runtime_address,
                    peb_address: args.peb_address,
                    teb_address: args.teb_address,
                    process_parameters_address: args.process_parameters_address,
                    loader_data_address: args.loader_data_address,
                    loader_module_array_address: args.loader_module_array_address,
                    loader_module_count: args.loader_module_count,
                    loader_reserved: 0,
                    main_module_entry_address: args.main_module_entry_address,
                    bootstrap_entry_point: args.bootstrap_entry_point,
                    kuser_shared_data_address: args.kuser_shared_data_address,
                    command_line_w_ptr: args.command_line_w_ptr,
                    command_line_a_ptr: args.command_line_a_ptr,
                    environment_w_ptr: args.environment_w_ptr,
                    environment_a_ptr: args.environment_a_ptr,
                    module_path_w_ptr: args.module_path_w_ptr,
                    module_path_a_ptr: args.module_path_a_ptr,
                    module_directory_w_ptr: args.module_directory_w_ptr,
                    module_directory_a_ptr: args.module_directory_a_ptr,
                    main_module_base_name_w_ptr: args.main_module_base_name_w_ptr,
                    main_module_base_name_a_ptr: args.main_module_base_name_a_ptr,
                    argc: args.argc,
                    argc_ptr: args.argc_ptr,
                    argv_ptr_ptr: args.argv_ptr_ptr,
                    environ_ptr_ptr: args.environ_ptr_ptr,
                    argv_ptr: args.argv_ptr,
                    environ_ptr: args.environ_ptr,
                    initial_narrow_environment_ptr: args.initial_narrow_environment_ptr,
                    initenv_ptr: args.initenv_ptr,
                    errno_ptr: args.errno_ptr,
                    last_error_ptr: args.last_error_ptr,
                    commode_ptr: args.commode_ptr,
                    fmode_ptr: args.fmode_ptr,
                    iob_array_ptr: args.iob_array_ptr,
                    stdin_file_ptr: args.stdin_file_ptr,
                    stdout_file_ptr: args.stdout_file_ptr,
                    stderr_file_ptr: args.stderr_file_ptr,
                    localeconv_ptr: args.localeconv_ptr,
                    strerror_einval_ptr: args.strerror_einval_ptr,
                    strerror_enomem_ptr: args.strerror_enomem_ptr,
                    strerror_eio_ptr: args.strerror_eio_ptr,
                    strerror_erange_ptr: args.strerror_erange_ptr,
                    strerror_unknown_ptr: args.strerror_unknown_ptr,
                    ki_user_exception_dispatcher: 0,
                },
            });
            Ok(())
        })
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_prepare_state() -> ProcPrepareState {
        ProcPrepareState {
            owner_pid: 1,
            format: PROC_BROKER_FORMAT_ELF64,
            stack_top: PROC_BROKER_USER_SPACE_END_EXCLUSIVE,
            exec_ticket: None,
            job: None,
            mappings: Vec::new(),
            windows_runtime: None,
            linux_runtime: None,
        }
    }

    fn zeroed_mapping(offset_pages: u64) -> Box<MappingEntry> {
        Box::new(MappingEntry::Zeroed {
            target_addr: PROC_BROKER_USER_SPACE_BASE + offset_pages * PAGE_SIZE,
            mem_len: PAGE_SIZE,
            flags: PROC_BROKER_MAP_READ | PROC_BROKER_MAP_PRIVATE,
        })
    }

    #[test]
    fn range_contains_rejects_range_overflow_and_out_of_bounds_pointers() {
        assert!(range_contains(0x1000, 0x1000, 0x1000, 8));
        assert!(range_contains(0x1000, 0x1000, 0x1ff8, 8));
        assert!(!range_contains(0x1000, 0x1000, 0x1ff9, 8));
        assert!(!range_contains(u64::MAX - 15, 32, u64::MAX - 8, 4));
        assert!(!range_contains(0x1000, 0x1000, u64::MAX - 3, 8));
    }

    #[test]
    fn validate_mapping_region_enforces_window_and_alignment() {
        let base = PROC_BROKER_USER_SPACE_BASE;
        assert_eq!(
            validate_mapping_region(
                base,
                PAGE_SIZE,
                PROC_BROKER_MAP_READ | PROC_BROKER_MAP_PRIVATE
            ),
            Ok(())
        );
        assert_eq!(
            validate_mapping_region(base, PAGE_SIZE, PROC_BROKER_MAP_READ),
            Err(LINUX_EINVAL)
        );
        // Writable plus executable is the address space's per-Job decision,
        // not this syntactic filter's.
        assert_eq!(
            validate_mapping_region(
                base,
                PAGE_SIZE,
                PROC_BROKER_MAP_PRIVATE | PROC_BROKER_MAP_WRITE | PROC_BROKER_MAP_EXEC
            ),
            Ok(())
        );
        assert_eq!(
            validate_mapping_region(base + 1, PAGE_SIZE, PROC_BROKER_MAP_PRIVATE),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            validate_mapping_region(
                PROC_BROKER_USER_SPACE_END_EXCLUSIVE,
                PAGE_SIZE,
                PROC_BROKER_MAP_PRIVATE
            ),
            Err(LINUX_EINVAL)
        );
    }

    #[test]
    fn push_prepare_mapping_and_batch_enforce_capacity_without_consuming_rejected_entries() {
        let mut state = empty_prepare_state();
        let mut single = Some(zeroed_mapping(0));
        assert_eq!(push_prepare_mapping(&mut state, &mut single), Ok(()));
        assert!(single.is_none());
        assert_eq!(state.mappings.len(), 1);

        while state.mappings.len() < MAX_MAPPINGS_PER_PREPARE - 1 {
            state.mappings.push(zeroed_mapping(1));
        }

        let mut batch = [Some(zeroed_mapping(2)), Some(zeroed_mapping(3))];
        assert_eq!(
            push_prepare_mappings(&mut state, &mut batch),
            Err(LINUX_EINVAL)
        );
        assert_eq!(state.mappings.len(), MAX_MAPPINGS_PER_PREPARE - 1);
        assert!(batch[0].is_some() && batch[1].is_some());

        let mut last = Some(zeroed_mapping(4));
        assert_eq!(push_prepare_mapping(&mut state, &mut last), Ok(()));
        assert!(last.is_none());
        assert_eq!(state.mappings.len(), MAX_MAPPINGS_PER_PREPARE);

        let mut extra = Some(zeroed_mapping(5));
        assert_eq!(
            push_prepare_mapping(&mut state, &mut extra),
            Err(LINUX_EINVAL)
        );
        assert!(extra.is_some());
    }

    #[test]
    fn validate_windows_runtime_args_checks_abi_ranges_and_optional_pointers() {
        let image_base = PROC_BROKER_USER_SPACE_BASE + 0x10_0000;
        let runtime_base = PROC_BROKER_USER_SPACE_BASE + 0x40_0000;
        let valid = RustosProcSetWindowsRuntimeBrokerArgs {
            abi_version: PROC_BROKER_ABI_VERSION,
            loader_module_count: 1,
            image_base,
            image_size: 0x10_000,
            entry_point: image_base + 0x1000,
            runtime_base,
            runtime_size: 0x10_000,
            public_runtime_address: runtime_base,
            peb_address: runtime_base + 0x100,
            teb_address: runtime_base + 0x200,
            process_parameters_address: runtime_base + 0x300,
            loader_data_address: runtime_base + 0x400,
            loader_module_array_address: runtime_base + 0x500,
            teb_process_id_ptr: runtime_base + 0x240,
            teb_thread_id_ptr: runtime_base + 0x248,
            ..RustosProcSetWindowsRuntimeBrokerArgs::default()
        };
        assert_eq!(validate_windows_runtime_args(&valid), Ok(()));

        let mut bad = valid;
        bad.abi_version = PROC_BROKER_ABI_VERSION - 1;
        assert_eq!(validate_windows_runtime_args(&bad), Err(LINUX_EINVAL));

        bad = valid;
        bad.reserved2 = 1;
        assert_eq!(validate_windows_runtime_args(&bad), Err(LINUX_EINVAL));

        bad = valid;
        bad.teb_thread_id_ptr = runtime_base + valid.runtime_size - 4;
        assert_eq!(validate_windows_runtime_args(&bad), Err(LINUX_EINVAL));

        bad = valid;
        bad.kuser_shared_data_address = runtime_base + valid.runtime_size - 2048;
        assert_eq!(validate_windows_runtime_args(&bad), Err(LINUX_EINVAL));
    }
}
