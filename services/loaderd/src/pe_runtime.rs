// SPDX-License-Identifier: MIT
//! Windows startup memory layout and PE runtime mapping helpers.

use super::LoadedPeModule;
use crate::{
    ENOEXEC, EOVERFLOW, ETIMEDOUT, open_immutable_file_snapshot_until, read_exact_at,
    syscall1,
};
use alloc::{format, vec};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::mem::size_of;
use rustos_user_abi::deadline::AbsoluteDeadline;
use rustos_user_abi::syscall::{
    PROC_BROKER_ABI_VERSION, PROC_BROKER_DATA_PAYLOAD_CAPACITY, PROC_BROKER_MAP_EXEC,
    PROC_BROKER_MAP_PRIVATE, PROC_BROKER_MAP_READ, PROC_BROKER_MAP_WRITE,
    RustosProcMapDataBrokerArgs, RustosProcMapZeroedBrokerArgs,
    RustosProcSetWindowsRuntimeBrokerArgs, SYS_RUSTOS_PROC_MAP_DATA_BROKER,
    SYS_RUSTOS_PROC_MAP_ZEROED_BROKER,
};

const WINDOWS_DLL_REGISTRY_PATH: &str = "system/registry/compat/windows-system-dlls.txt";
const WINDOWS_RUNTIME_STRING_LIMIT: usize = 64 * 1024;
const WINDOWS_FILE_STRUCT_SIZE: usize = 0x30;
const WINDOWS_LOCALE_UNSPECIFIED_CHAR: i8 = 127;
const HANDLE_PROCESS_HEAP: u64 = 0xffff_ffff_ffff_fff0;

pub(super) const BUILTIN_SYSTEM_DLL_ALIASES: &[(&str, &str)] = &[
    ("ntdll", "ntdll.dll"),
    ("kernelbase", "kernelbase.dll"),
    ("kernel32", "kernel32.dll"),
    ("msvcrt", "msvcrt.dll"),
    ("ucrtbase", "ucrtbase.dll"),
    ("vcruntime140", "vcruntime140.dll"),
    ("vcruntime140_1", "vcruntime140_1.dll"),
    ("nsi", "nsi.dll"),
    ("ws2_32", "ws2_32.dll"),
    ("wsock32", "ws2_32.dll"),
    ("user32", "user32.dll"),
    ("gdi32", "gdi32.dll"),
    ("imm32", "imm32.dll"),
    ("api-ms-win-core-console-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-errorhandling-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-file-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-handle-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-heap-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-libraryloader-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-libraryloader-l1-2-0", "kernelbase.dll"),
    ("api-ms-win-core-memory-l1-1-0", "kernelbase.dll"),
    (
        "api-ms-win-core-processenvironment-l1-1-0",
        "kernelbase.dll",
    ),
    ("api-ms-win-core-processthreads-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-string-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-synch-l1-1-0", "kernelbase.dll"),
    ("api-ms-win-core-synch-l1-2-0", "kernelbase.dll"),
    ("api-ms-win-crt-convert-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-environment-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-heap-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-locale-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-math-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-runtime-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-stdio-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-string-l1-1-0", "ucrtbase.dll"),
    ("api-ms-win-crt-utility-l1-1-0", "ucrtbase.dll"),
];
const PE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const PE_SCN_MEM_READ: u32 = 0x4000_0000;
const PE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Longest NUL-terminated name read from an untrusted PE image.
const PE_MAX_C_STRING_BYTES: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PebLite {
    reserved0: [u8; 0x10],
    image_base_address: u64,
    loader_data: u64,
    process_parameters: u64,
    subsystem_data: u64,
    process_heap: u64,
    reserved1: [u64; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TebLite {
    exception_list: u64,
    stack_base: u64,
    stack_limit: u64,
    subsystem_tib: u64,
    fiber_data: u64,
    arbitrary_user_pointer: u64,
    self_pointer: u64,
    environment_pointer: u64,
    client_id_unique_process: u64,
    client_id_unique_thread: u64,
    active_rpc_handle: u64,
    thread_local_storage_pointer: u64,
    process_environment_block: u64,
    reserved: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessParametersLite {
    image_path_name: u64,
    command_line: u64,
    environment: u64,
    reserved: [u64; 5],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PebLdrDataLite {
    module_count: u32,
    reserved: u32,
    module_array: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LdrDataTableEntryLite {
    dll_base: u64,
    entry_point: u64,
    size_of_image: u32,
    reserved: u32,
    full_dll_name_w: u64,
    base_dll_name_w: u64,
    full_dll_name_a: u64,
    base_dll_name_a: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RustosRuntimePublic {
    size: u32,
    version: u32,
    peb_address: u64,
    teb_address: u64,
    loader_data_address: u64,
    argc_ptr: u64,
    argv_ptr_ptr: u64,
    environ_ptr_ptr: u64,
    argv_ptr: u64,
    environ_ptr: u64,
    initial_narrow_environment_ptr: u64,
    command_line_a_ptr: u64,
    command_line_w_ptr: u64,
    environment_a_ptr: u64,
    environment_w_ptr: u64,
    module_path_a_ptr: u64,
    module_path_w_ptr: u64,
    module_directory_a_ptr: u64,
    module_directory_w_ptr: u64,
    main_module_base_name_a_ptr: u64,
    main_module_base_name_w_ptr: u64,
    errno_ptr: u64,
    last_error_ptr: u64,
    commode_ptr: u64,
    fmode_ptr: u64,
    iob_array_ptr: u64,
    stdin_file_ptr: u64,
    stdout_file_ptr: u64,
    stderr_file_ptr: u64,
    localeconv_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileLiteLayout {
    ptr: u64,
    cnt: i32,
    _cnt_padding: u32,
    base: u64,
    flag: i32,
    file: i32,
    charbuf: i32,
    bufsiz: i32,
    tmpfname: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LconvLite {
    decimal_point: u64,
    thousands_sep: u64,
    grouping: u64,
    int_curr_symbol: u64,
    currency_symbol: u64,
    mon_decimal_point: u64,
    mon_thousands_sep: u64,
    mon_grouping: u64,
    positive_sign: u64,
    negative_sign: u64,
    int_frac_digits: i8,
    frac_digits: i8,
    p_cs_precedes: i8,
    p_sep_by_space: i8,
    n_cs_precedes: i8,
    n_sep_by_space: i8,
    p_sign_posn: i8,
    n_sign_posn: i8,
    w_decimal_point: u64,
    w_thousands_sep: u64,
    w_int_curr_symbol: u64,
    w_currency_symbol: u64,
    w_mon_decimal_point: u64,
    w_mon_thousands_sep: u64,
    w_positive_sign: u64,
    w_negative_sign: u64,
}

struct RuntimeBlobBuilder {
    bytes: Vec<u8>,
}

impl RuntimeBlobBuilder {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    fn align(&mut self, align: usize) {
        debug_assert!(align.is_power_of_two());
        let aligned = (self.bytes.len() + align - 1) & !(align - 1);
        self.bytes.resize(aligned, 0);
    }

    fn reserve_struct<T>(&mut self) -> usize {
        self.align(core::mem::align_of::<T>());
        let offset = self.bytes.len();
        self.bytes.resize(offset + size_of::<T>(), 0);
        offset
    }

    fn overwrite(&mut self, offset: usize, bytes: &[u8]) {
        self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn push_u64(&mut self, value: u64) -> usize {
        self.align(8);
        let offset = self.bytes.len();
        self.bytes.extend_from_slice(&value.to_le_bytes());
        offset
    }

    fn push_i32(&mut self, value: i32) -> usize {
        self.align(4);
        let offset = self.bytes.len();
        self.bytes.extend_from_slice(&value.to_le_bytes());
        offset
    }

    fn push_bytes(&mut self, bytes: &[u8], align: usize) -> usize {
        self.align(align.max(1));
        let offset = self.bytes.len();
        self.bytes.extend_from_slice(bytes);
        offset
    }

    fn push_utf16_z(&mut self, value: &str) -> usize {
        self.align(2);
        let offset = self.bytes.len();
        for code_unit in value.encode_utf16() {
            self.bytes.extend_from_slice(&code_unit.to_le_bytes());
        }
        self.bytes.extend_from_slice(&0_u16.to_le_bytes());
        offset
    }

    fn push_ascii_z(&mut self, value: &str) -> usize {
        self.push_bytes(value.as_bytes(), 1);
        self.bytes.push(0);
        self.bytes.len() - value.len() - 1
    }
}

pub(super) fn build_windows_runtime_blob(
    prepare_handle: u64,
    main: &LoadedPeModule,
    modules: &[LoadedPeModule],
    exec_path: &str,
    argv: &[&str],
    env: &[&str],
    runtime_base_hint: u64,
    wine_bootstrap_entry: Option<u64>,
) -> Result<RustosProcSetWindowsRuntimeBrokerArgs, i32> {
    let default_argv = [exec_path];
    let argv_view = if argv.is_empty() {
        &default_argv[..]
    } else {
        argv
    };
    // The personality's machine facts (user, computer, paths) are the published
    // platform's; the request only overrides them by name.
    let platform = loaderd::windows_platform::platform()?;
    let default_env = loaderd::windows_platform::default_environment(&platform);
    let mut merged_env: Vec<&str> = env.to_vec();
    loaderd::windows_platform::merge_defaults(&mut merged_env, &default_env);
    let env = &merged_env[..];
    let command_line = loaderd::windows_strings::command_line(argv_view);
    let base_module_name = file_name_from_path(exec_path);
    let module_directory = directory_name_from_path(exec_path);

    let mut builder = RuntimeBlobBuilder::new();
    let peb_offset = builder.reserve_struct::<PebLite>();
    let teb_offset = builder.reserve_struct::<TebLite>();
    let params_offset = builder.reserve_struct::<ProcessParametersLite>();
    let ldr_data_offset = builder.reserve_struct::<PebLdrDataLite>();
    let loader_module_count = 1usize.checked_add(modules.len()).ok_or(EOVERFLOW)?;
    let mut ldr_entry_offsets = Vec::with_capacity(loader_module_count);
    for _ in 0..loader_module_count {
        ldr_entry_offsets.push(builder.reserve_struct::<LdrDataTableEntryLite>());
    }
    let argc_offset = builder.push_i32(i32::try_from(argv_view.len()).unwrap_or(i32::MAX));
    let argv_ptr_ptr_offset = builder.push_u64(0);
    let environ_ptr_ptr_offset = builder.push_u64(0);
    let errno_offset = builder.push_i32(0);
    let last_error_offset = builder.push_i32(0);
    let commode_offset = builder.push_i32(0);
    let fmode_offset = builder.push_i32(0);
    let module_path_a_offset = builder.push_ascii_z(exec_path);
    let module_path_w_offset = builder.push_utf16_z(exec_path);
    let module_directory_a_offset = builder.push_ascii_z(module_directory);
    let module_directory_w_offset = builder.push_utf16_z(module_directory);
    let base_name_a_offset = builder.push_ascii_z(base_module_name);
    let base_name_w_offset = builder.push_utf16_z(base_module_name);
    let command_line_a_offset = builder.push_ascii_z(command_line.as_str());
    let command_line_w_offset = builder.push_utf16_z(command_line.as_str());
    let environment_a_offset =
        loaderd::windows_strings::append_environment_ascii(&mut builder.bytes, env).start;
    builder.align(2);
    let environment_w =
        loaderd::windows_strings::append_environment_utf16(&mut builder.bytes, env);
    let environment_w_offset = environment_w.start;
    let decimal_point_a_offset = builder.push_ascii_z(".");
    let empty_a_offset = builder.push_ascii_z("");
    let decimal_point_w_offset = builder.push_utf16_z(".");
    let empty_w_offset = builder.push_utf16_z("");
    let strerror_einval_offset = builder.push_ascii_z("invalid argument");
    let strerror_enomem_offset = builder.push_ascii_z("not enough memory");
    let strerror_eio_offset = builder.push_ascii_z("i/o error");
    let strerror_erange_offset = builder.push_ascii_z("result out of range");
    let strerror_unknown_offset = builder.push_ascii_z("unknown error");
    let mut module_name_offsets = Vec::with_capacity(modules.len());
    for module in modules {
        module_name_offsets.push((
            builder.push_ascii_z(module.path.as_str()),
            builder.push_utf16_z(module.path.as_str()),
            builder.push_ascii_z(module.base_name.as_str()),
            builder.push_utf16_z(module.base_name.as_str()),
        ));
    }
    let localeconv_offset = builder.reserve_struct::<LconvLite>();
    let runtime_public_offset = builder.reserve_struct::<RustosRuntimePublic>();
    builder.align(8);
    let iob_array_offset = builder.bytes.len();
    builder
        .bytes
        .resize(iob_array_offset + WINDOWS_FILE_STRUCT_SIZE * 3, 0);

    let mut argv_string_offsets = Vec::with_capacity(argv_view.len());
    for arg in argv_view {
        argv_string_offsets.push(builder.push_ascii_z(arg));
    }
    builder.align(8);
    let argv_table_offset = builder.bytes.len();
    for _ in argv_view {
        builder.push_u64(0);
    }
    builder.push_u64(0);

    let mut env_string_offsets = Vec::with_capacity(env.len());
    for item in env {
        env_string_offsets.push(builder.push_ascii_z(item));
    }
    builder.align(8);
    let environ_table_offset = builder.bytes.len();
    for _ in env {
        builder.push_u64(0);
    }
    builder.push_u64(0);

    let (runtime_base, runtime_size) = loaderd::pe_runtime_bounds::runtime_blob_window(
        runtime_base_hint,
        builder.bytes.len(),
        WINDOWS_RUNTIME_STRING_LIMIT,
    )
    .map_err(pe_runtime_errno)?;
    let module_path_a_ptr = runtime_base + module_path_a_offset as u64;
    let module_path_w_ptr = runtime_base + module_path_w_offset as u64;
    let module_directory_a_ptr = runtime_base + module_directory_a_offset as u64;
    let module_directory_w_ptr = runtime_base + module_directory_w_offset as u64;
    let base_name_a_ptr = runtime_base + base_name_a_offset as u64;
    let base_name_w_ptr = runtime_base + base_name_w_offset as u64;
    let command_line_a_ptr = runtime_base + command_line_a_offset as u64;
    let command_line_w_ptr = runtime_base + command_line_w_offset as u64;
    let environment_a_ptr = runtime_base + environment_a_offset as u64;
    let environment_w_ptr = runtime_base + environment_w_offset as u64;
    let argc_ptr = runtime_base + argc_offset as u64;
    let argv_ptr_ptr = runtime_base + argv_ptr_ptr_offset as u64;
    let environ_ptr_ptr = runtime_base + environ_ptr_ptr_offset as u64;
    let errno_ptr = runtime_base + errno_offset as u64;
    let last_error_ptr = runtime_base + last_error_offset as u64;
    let commode_ptr = runtime_base + commode_offset as u64;
    let fmode_ptr = runtime_base + fmode_offset as u64;
    let argv_ptr = runtime_base + argv_table_offset as u64;
    let environ_ptr = runtime_base + environ_table_offset as u64;
    let process_parameters_address = runtime_base + params_offset as u64;
    let peb_address = runtime_base + peb_offset as u64;
    let teb_address = runtime_base + teb_offset as u64;
    let loader_data_address = runtime_base + ldr_data_offset as u64;
    let loader_module_array_address = runtime_base + ldr_entry_offsets[0] as u64;
    let public_runtime_address = runtime_base + runtime_public_offset as u64;
    let localeconv_ptr = runtime_base + localeconv_offset as u64;
    let iob_array_ptr = runtime_base + iob_array_offset as u64;
    let stdin_file_ptr = iob_array_ptr;
    let stdout_file_ptr = iob_array_ptr + WINDOWS_FILE_STRUCT_SIZE as u64;
    let stderr_file_ptr = iob_array_ptr + (WINDOWS_FILE_STRUCT_SIZE * 2) as u64;
    let decimal_point_a_ptr = runtime_base + decimal_point_a_offset as u64;
    let empty_a_ptr = runtime_base + empty_a_offset as u64;
    let decimal_point_w_ptr = runtime_base + decimal_point_w_offset as u64;
    let empty_w_ptr = runtime_base + empty_w_offset as u64;
    let strerror_einval_ptr = runtime_base + strerror_einval_offset as u64;
    let strerror_enomem_ptr = runtime_base + strerror_enomem_offset as u64;
    let strerror_eio_ptr = runtime_base + strerror_eio_offset as u64;
    let strerror_erange_ptr = runtime_base + strerror_erange_offset as u64;
    let strerror_unknown_ptr = runtime_base + strerror_unknown_offset as u64;

    for (index, offset) in argv_string_offsets.iter().copied().enumerate() {
        let ptr = runtime_base + offset as u64;
        builder.overwrite(
            argv_table_offset + index * size_of::<u64>(),
            &ptr.to_le_bytes(),
        );
    }
    for (index, offset) in env_string_offsets.iter().copied().enumerate() {
        let ptr = runtime_base + offset as u64;
        builder.overwrite(
            environ_table_offset + index * size_of::<u64>(),
            &ptr.to_le_bytes(),
        );
    }
    builder.overwrite(argv_ptr_ptr_offset, &argv_ptr.to_le_bytes());
    builder.overwrite(environ_ptr_ptr_offset, &environ_ptr.to_le_bytes());

    let peb = PebLite {
        image_base_address: main.load_base,
        loader_data: loader_data_address,
        process_parameters: process_parameters_address,
        process_heap: HANDLE_PROCESS_HEAP,
        ..PebLite::default()
    };
    builder.overwrite(peb_offset, as_bytes(&peb));
    let teb = TebLite {
        arbitrary_user_pointer: public_runtime_address,
        self_pointer: teb_address,
        process_environment_block: peb_address,
        ..TebLite::default()
    };
    builder.overwrite(teb_offset, as_bytes(&teb));
    let params = ProcessParametersLite {
        image_path_name: module_path_w_ptr,
        command_line: command_line_w_ptr,
        environment: environment_w_ptr,
        reserved: [0; 5],
    };
    builder.overwrite(params_offset, as_bytes(&params));
    let ldr_data = PebLdrDataLite {
        module_count: loader_module_count as u32,
        reserved: 0,
        module_array: loader_module_array_address,
    };
    builder.overwrite(ldr_data_offset, as_bytes(&ldr_data));
    let runtime_public = RustosRuntimePublic {
        size: size_of::<RustosRuntimePublic>() as u32,
        version: 1,
        peb_address,
        teb_address,
        loader_data_address,
        argc_ptr,
        argv_ptr_ptr,
        environ_ptr_ptr,
        argv_ptr,
        environ_ptr,
        initial_narrow_environment_ptr: environ_ptr,
        command_line_a_ptr,
        command_line_w_ptr,
        environment_a_ptr,
        environment_w_ptr,
        module_path_a_ptr,
        module_path_w_ptr,
        module_directory_a_ptr,
        module_directory_w_ptr,
        main_module_base_name_a_ptr: base_name_a_ptr,
        main_module_base_name_w_ptr: base_name_w_ptr,
        errno_ptr,
        last_error_ptr,
        commode_ptr,
        fmode_ptr,
        iob_array_ptr,
        stdin_file_ptr,
        stdout_file_ptr,
        stderr_file_ptr,
        localeconv_ptr,
    };
    builder.overwrite(runtime_public_offset, as_bytes(&runtime_public));
    let main_ldr = LdrDataTableEntryLite {
        dll_base: main.load_base,
        entry_point: main.entry_point,
        size_of_image: main.image_size as u32,
        full_dll_name_w: module_path_w_ptr,
        base_dll_name_w: base_name_w_ptr,
        full_dll_name_a: module_path_a_ptr,
        base_dll_name_a: base_name_a_ptr,
        ..LdrDataTableEntryLite::default()
    };
    builder.overwrite(ldr_entry_offsets[0], as_bytes(&main_ldr));
    for (index, module) in modules.iter().enumerate() {
        let (full_a, full_w, base_a, base_w) = module_name_offsets[index];
        let entry = LdrDataTableEntryLite {
            dll_base: module.load_base,
            entry_point: module.entry_point,
            size_of_image: module.image_size as u32,
            full_dll_name_w: runtime_base + full_w as u64,
            base_dll_name_w: runtime_base + base_w as u64,
            full_dll_name_a: runtime_base + full_a as u64,
            base_dll_name_a: runtime_base + base_a as u64,
            ..LdrDataTableEntryLite::default()
        };
        builder.overwrite(ldr_entry_offsets[index + 1], as_bytes(&entry));
    }
    let localeconv = LconvLite {
        decimal_point: decimal_point_a_ptr,
        thousands_sep: empty_a_ptr,
        grouping: empty_a_ptr,
        int_curr_symbol: empty_a_ptr,
        currency_symbol: empty_a_ptr,
        mon_decimal_point: decimal_point_a_ptr,
        mon_thousands_sep: empty_a_ptr,
        mon_grouping: empty_a_ptr,
        positive_sign: empty_a_ptr,
        negative_sign: empty_a_ptr,
        int_frac_digits: WINDOWS_LOCALE_UNSPECIFIED_CHAR,
        frac_digits: WINDOWS_LOCALE_UNSPECIFIED_CHAR,
        p_cs_precedes: WINDOWS_LOCALE_UNSPECIFIED_CHAR,
        p_sep_by_space: WINDOWS_LOCALE_UNSPECIFIED_CHAR,
        n_cs_precedes: WINDOWS_LOCALE_UNSPECIFIED_CHAR,
        n_sep_by_space: WINDOWS_LOCALE_UNSPECIFIED_CHAR,
        p_sign_posn: WINDOWS_LOCALE_UNSPECIFIED_CHAR,
        n_sign_posn: WINDOWS_LOCALE_UNSPECIFIED_CHAR,
        w_decimal_point: decimal_point_w_ptr,
        w_thousands_sep: empty_w_ptr,
        w_int_curr_symbol: empty_w_ptr,
        w_currency_symbol: empty_w_ptr,
        w_mon_decimal_point: decimal_point_w_ptr,
        w_mon_thousands_sep: empty_w_ptr,
        w_positive_sign: empty_w_ptr,
        w_negative_sign: empty_w_ptr,
    };
    builder.overwrite(localeconv_offset, as_bytes(&localeconv));
    builder.overwrite(
        iob_array_offset,
        as_bytes(&FileLiteLayout {
            flag: 0x0001,
            file: 0,
            ..FileLiteLayout::default()
        }),
    );
    builder.overwrite(
        iob_array_offset + WINDOWS_FILE_STRUCT_SIZE,
        as_bytes(&FileLiteLayout {
            flag: 0x0002,
            file: 1,
            ..FileLiteLayout::default()
        }),
    );
    builder.overwrite(
        iob_array_offset + WINDOWS_FILE_STRUCT_SIZE * 2,
        as_bytes(&FileLiteLayout {
            flag: 0x0002,
            file: 2,
            ..FileLiteLayout::default()
        }),
    );
    map_data_pages_from_image(
        prepare_handle,
        &builder.bytes,
        0,
        runtime_base,
        runtime_size,
        PROC_BROKER_MAP_PRIVATE | PROC_BROKER_MAP_READ | PROC_BROKER_MAP_WRITE,
    )?;

    let (
        final_runtime_size,
        final_peb_address,
        final_teb_address,
        final_params_address,
        final_teb_pid_ptr,
        final_teb_tid_ptr,
        bootstrap_entry_point,
        kuser_shared_data_address,
    ) = if let Some(bootstrap_entry) = wine_bootstrap_entry {
        let wine_addrs =
            loaderd::pe_runtime_bounds::wine_runtime_addresses(runtime_base, runtime_size)
                .map_err(pe_runtime_errno)?;
        let wine_peb_addr = wine_addrs.peb_addr;
        let wine_teb_addr = wine_addrs.teb_addr;
        let wine_kusd_addr = wine_addrs.kusd_addr;
        let wine_params_addr = wine_addrs.params_addr;

        let wine_dos_exec_path = windows_dos_path_for_exec(exec_path);
        let wine_dos_cmd = loaderd::windows_strings::command_line(
            &argv_view
                .iter()
                .enumerate()
                .map(|(i, s)| if i == 0 { wine_dos_exec_path.as_str() } else { *s })
                .collect::<Vec<_>>(),
        );
        let params_size = build_and_map_wine_process_parameters(
            prepare_handle,
            wine_params_addr,
            &wine_dos_exec_path,
            &wine_dos_cmd,
            &builder.bytes[environment_w],
        )?;
        let total_end = wine_params_addr.checked_add(params_size).ok_or(EOVERFLOW)?;
        build_and_map_wine_peb_teb(
            prepare_handle,
            wine_peb_addr,
            wine_teb_addr,
            wine_kusd_addr,
            wine_params_addr,
            main.load_base,
            public_runtime_address,
        )?;
        (
            total_end - runtime_base,
            wine_peb_addr,
            wine_teb_addr,
            wine_params_addr,
            wine_teb_addr + 0x40,
            wine_teb_addr + 0x48,
            bootstrap_entry,
            wine_kusd_addr,
        )
    } else {
        (
            runtime_size,
            peb_address,
            teb_address,
            process_parameters_address,
            teb_address + core::mem::offset_of!(TebLite, client_id_unique_process) as u64,
            teb_address + core::mem::offset_of!(TebLite, client_id_unique_thread) as u64,
            0,
            0,
        )
    };

    Ok(RustosProcSetWindowsRuntimeBrokerArgs {
        abi_version: PROC_BROKER_ABI_VERSION,
        loader_module_count: loader_module_count as u32,
        prepare_handle,
        entry_point: main.entry_point,
        image_base: main.load_base,
        image_size: main.image_size,
        runtime_base,
        runtime_size: final_runtime_size,
        public_runtime_address,
        peb_address: final_peb_address,
        teb_address: final_teb_address,
        process_parameters_address: final_params_address,
        loader_data_address,
        loader_module_array_address,
        main_module_entry_address: main.entry_point,
        command_line_w_ptr,
        command_line_a_ptr,
        environment_w_ptr,
        environment_a_ptr,
        module_path_w_ptr,
        module_path_a_ptr,
        module_directory_w_ptr,
        module_directory_a_ptr,
        main_module_base_name_w_ptr: base_name_w_ptr,
        main_module_base_name_a_ptr: base_name_a_ptr,
        argc: i32::try_from(argv_view.len()).unwrap_or(i32::MAX),
        argc_ptr,
        argv_ptr_ptr,
        environ_ptr_ptr,
        argv_ptr,
        environ_ptr,
        initial_narrow_environment_ptr: environ_ptr,
        initenv_ptr: environ_ptr_ptr,
        errno_ptr,
        last_error_ptr,
        commode_ptr,
        fmode_ptr,
        iob_array_ptr,
        stdin_file_ptr,
        stdout_file_ptr,
        stderr_file_ptr,
        localeconv_ptr,
        strerror_einval_ptr,
        strerror_enomem_ptr,
        strerror_eio_ptr,
        strerror_erange_ptr,
        strerror_unknown_ptr,
        teb_process_id_ptr: final_teb_pid_ptr,
        teb_thread_id_ptr: final_teb_tid_ptr,
        bootstrap_entry_point,
        kuser_shared_data_address,
        ..RustosProcSetWindowsRuntimeBrokerArgs::default()
    })
}

fn windows_dos_path_for_exec(exec_path: &str) -> String {
    if let Some(rest) = exec_path.strip_prefix("/compat/windows/System32/") {
        return format!("C:\\windows\\system32\\{}", rest.replace('/', "\\"));
    }
    if let Some(rest) = exec_path.strip_prefix("/compat/windows/") {
        return format!("C:\\{}", rest.replace('/', "\\"));
    }
    format!("Z:{}", exec_path.replace('/', "\\"))
}

fn pe_runtime_errno(error: loaderd::pe_runtime_bounds::PeRuntimeError) -> i32 {
    match error {
        loaderd::pe_runtime_bounds::PeRuntimeError::Malformed => ENOEXEC,
        loaderd::pe_runtime_bounds::PeRuntimeError::Overflow => EOVERFLOW,
    }
}

fn write_unicode_string(
    buf: &mut [u8],
    struct_off: usize,
    target_va: u64,
    text: &str,
    data_off: &mut usize,
) -> Result<(), i32> {
    *data_off = (*data_off + 1) & !1;
    let str_va = target_va
        .checked_add(*data_off as u64)
        .ok_or(EOVERFLOW)?;
    let mut unit_count = 0usize;
    for u in text.encode_utf16() {
        buf[*data_off..*data_off + 2].copy_from_slice(&u.to_le_bytes());
        *data_off += 2;
        unit_count += 1;
    }
    buf[*data_off..*data_off + 2].copy_from_slice(&0_u16.to_le_bytes());
    *data_off += 2;
    let (byte_len, max_len) =
        loaderd::pe_runtime_bounds::unicode_string_lengths(unit_count).map_err(pe_runtime_errno)?;
    buf[struct_off..struct_off + 2].copy_from_slice(&byte_len.to_le_bytes());
    buf[struct_off + 2..struct_off + 4].copy_from_slice(&max_len.to_le_bytes());
    buf[struct_off + 8..struct_off + 16].copy_from_slice(&str_va.to_le_bytes());
    Ok(())
}

fn build_and_map_wine_process_parameters(
    prepare_handle: u64,
    params_addr: u64,
    dos_image_path: &str,
    dos_command_line: &str,
    env_w_bytes: &[u8],
) -> Result<u64, i32> {
    let cur_dir = "C:\\windows\\system32\\";
    // Windows searches the application directory before the system directory.
    // Without it a bundled DLL next to the executable (KakaoTalk's Vox3.dll)
    // is never found and the process dies with STATUS_DLL_NOT_FOUND.
    let dll_path = match dos_image_path.rfind('\\') {
        Some(end) if end > 0 => format!("{};C:\\windows\\system32", &dos_image_path[..end]),
        _ => "C:\\windows\\system32".to_string(),
    };
    let dll_path = dll_path.as_str();
    let alloc_size = loaderd::pe_runtime_bounds::wine_process_params_alloc_size(
        params_addr,
        cur_dir.len(),
        dll_path.len(),
        dos_image_path.len(),
        dos_command_line.len(),
        env_w_bytes.len(),
    )
    .map_err(pe_runtime_errno)?;
    let mut buf = vec![0_u8; alloc_size as usize];
    let mut data_off = loaderd::pe_runtime_bounds::WINE_PARAMS_HEADER_BYTES;

    write_unicode_string(&mut buf, 56, params_addr, cur_dir, &mut data_off)?;
    write_unicode_string(&mut buf, 80, params_addr, dll_path, &mut data_off)?;
    write_unicode_string(&mut buf, 96, params_addr, dos_image_path, &mut data_off)?;
    write_unicode_string(&mut buf, 112, params_addr, dos_command_line, &mut data_off)?;

    data_off = (data_off + 7) & !7;
    let env_va = params_addr.checked_add(data_off as u64).ok_or(EOVERFLOW)?;
    buf[data_off..data_off + env_w_bytes.len()].copy_from_slice(env_w_bytes);

    buf[0..4].copy_from_slice(&(alloc_size as u32).to_le_bytes()); // AllocationSize
    buf[4..8].copy_from_slice(&1040_u32.to_le_bytes()); // Size
    buf[8..12].copy_from_slice(&1_u32.to_le_bytes()); // PROCESS_PARAMS_FLAG_NORMALIZED
    buf[16..24].copy_from_slice(&0_u64.to_le_bytes()); // ConsoleHandle = 0 (skip conhost)
    buf[32..40].copy_from_slice(&rustos_user_abi::windows::HANDLE_STDIN.to_le_bytes());
    buf[40..48].copy_from_slice(&rustos_user_abi::windows::HANDLE_STDOUT.to_le_bytes());
    buf[48..56].copy_from_slice(&rustos_user_abi::windows::HANDLE_STDERR.to_le_bytes());
    buf[128..136].copy_from_slice(&env_va.to_le_bytes());
    buf[1008..1016].copy_from_slice(&(env_w_bytes.len() as u64).to_le_bytes());

    map_data_pages_from_image(
        prepare_handle,
        &buf,
        0,
        params_addr,
        alloc_size,
        PROC_BROKER_MAP_PRIVATE | PROC_BROKER_MAP_READ | PROC_BROKER_MAP_WRITE,
    )?;
    Ok(alloc_size)
}

fn build_and_map_wine_peb_teb(
    prepare_handle: u64,
    peb_addr: u64,
    teb_addr: u64,
    kusd_addr: u64,
    params_addr: u64,
    image_base: u64,
    public_runtime_address: u64,
) -> Result<(), i32> {
    let mut peb = vec![0_u8; 4096];
    peb[16..24].copy_from_slice(&image_base.to_le_bytes()); // ImageBaseAddress
    // Leave LdrData = 0 so Wine's loader_init() sets peb->LdrData cleanly.
    peb[32..40].copy_from_slice(&params_addr.to_le_bytes()); // ProcessParameters
    peb[48..56].copy_from_slice(&HANDLE_PROCESS_HEAP.to_le_bytes()); // ProcessHeap
    peb[144..152].copy_from_slice(&kusd_addr.to_le_bytes()); // SharedData
    peb[184..188].copy_from_slice(&1_u32.to_le_bytes()); // NumberOfProcessors
    peb[280..284].copy_from_slice(&10_u32.to_le_bytes()); // OSMajorVersion
    peb[284..288].copy_from_slice(&0_u32.to_le_bytes()); // OSMinorVersion
    peb[288..290].copy_from_slice(&19045_u16.to_le_bytes()); // OSBuildNumber
    peb[292..296].copy_from_slice(&2_u32.to_le_bytes()); // OSPlatformId (VER_PLATFORM_WIN32_NT)
    peb[296..300].copy_from_slice(&3_u32.to_le_bytes()); // ImageSubSystem (CUI)
    map_data_pages_from_image(
        prepare_handle,
        &peb,
        0,
        peb_addr,
        4096,
        PROC_BROKER_MAP_PRIVATE | PROC_BROKER_MAP_READ | PROC_BROKER_MAP_WRITE,
    )?;

    let mut teb = vec![0_u8; 4 * 4096];
    teb[0x28..0x30].copy_from_slice(&public_runtime_address.to_le_bytes()); // ArbitraryUserPointer
    teb[0x30..0x38].copy_from_slice(&teb_addr.to_le_bytes()); // Tib.Self
    teb[0x60..0x68].copy_from_slice(&peb_addr.to_le_bytes()); // Peb
    // CurrentLocale (0x108) stays 0: `GetThreadLocale` then resolves it from the
    // user LCID, which is the published platform profile (no locale literal here).
    map_data_pages_from_image(
        prepare_handle,
        &teb,
        0,
        teb_addr,
        4 * 4096,
        PROC_BROKER_MAP_PRIVATE | PROC_BROKER_MAP_READ | PROC_BROKER_MAP_WRITE,
    )?;

    // KUSER_SHARED_DATA is not built here: the kernel maps its live page at
    // `kusd_addr` when the process is committed (`windows_kuser`).
    Ok(())
}

#[derive(Clone)]
pub(super) struct SystemDllEntry {
    pub(super) path: String,
    pub(super) base_name: String,
}

pub(super) fn load_system_dll_registry(deadline: AbsoluteDeadline) -> Result<Vec<SystemDllEntry>, i32> {
    let bytes = read_file_to_vec(WINDOWS_DLL_REGISTRY_PATH, deadline)?;
    let text = core::str::from_utf8(bytes.as_slice()).map_err(|_| ENOEXEC)?;
    let mut entries = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        entries.push(SystemDllEntry {
            path: line.to_string(),
            base_name: file_name_from_path(line).to_string(),
        });
    }
    if entries.is_empty() {
        return Err(ENOEXEC);
    }
    Ok(entries)
}

/// Hard bound on a registry-style text file; the only caller reads the system
/// DLL list, so anything larger is corrupt or hostile rather than useful.
const EFBIG_ERRNO: i32 = 27;
const READ_FILE_TO_VEC_MAX_BYTES: usize = 1 << 20;

fn read_file_to_vec(path: &str, deadline: AbsoluteDeadline) -> Result<Vec<u8>, i32> {
    let snapshot = open_immutable_file_snapshot_until(path, 0, 0, deadline)?;
    let len = usize::try_from(snapshot.file_bytes).map_err(|_| EOVERFLOW)?;
    if len > READ_FILE_TO_VEC_MAX_BYTES { return Err(EFBIG_ERRNO); }
    // The source is immutable and its exact length is already admitted. This
    // also accepts exactly the limit, unlike an extra speculative EOF window.
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| 12)?;
    out.resize(len, 0);
    if rustos_svc_runtime::syscall::monotonic_nanos() >= deadline.end_ns() { return Err(ETIMEDOUT); }
    read_exact_at(snapshot.fd, 0, &mut out)?;
    if rustos_svc_runtime::syscall::monotonic_nanos() >= deadline.end_ns() { return Err(ETIMEDOUT); }
    Ok(out) // RAII closes the snapshot on every exit, including allocation error.
}

pub(super) fn open_readonly(path: &str, deadline: AbsoluteDeadline) -> Result<i32, i32> {
    open_immutable_file_snapshot_until(path, 0, 0, deadline).map(|snapshot| snapshot.into_fd())
}

fn as_bytes<T>(value: &T) -> &[u8] {
    unsafe { core::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

pub(super) fn read_c_string_at_rva(image: &[u8], rva: u32) -> Result<&[u8], i32> {
    // Bounded scan: the untrusted table may point thousands of entries at one
    // long unterminated run, so an unbounded scan multiplies into a CPU DoS.
    let (start, end) = loaderd::pe_runtime_bounds::rva_c_string_window(
        image.len(),
        rva,
        PE_MAX_C_STRING_BYTES,
    )
    .ok_or(ENOEXEC)?;
    let window = &image[start..end];
    match window.iter().position(|byte| *byte == 0) {
        Some(len) => Ok(&window[..len]),
        None => Err(ENOEXEC),
    }
}

pub(super) fn read_import_name_at_rva(image: &[u8], rva: u32) -> Result<&[u8], i32> {
    let name_rva =
        loaderd::pe_runtime_bounds::rva_import_name_rva(image.len(), rva).map_err(pe_runtime_errno)?;
    read_c_string_at_rva(image, name_rva)
}

pub(super) fn write_u64_at_rva(image: &mut [u8], rva: u32, value: u64) -> Result<(), i32> {
    let (offset, end) =
        loaderd::pe_runtime_bounds::rva_u64_span(image.len(), rva).ok_or(ENOEXEC)?;
    image[offset..end].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

pub(super) fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    let mut value = 0_u32;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?;
        value = value.checked_add((byte - b'0') as u32)?;
    }
    Some(value)
}

pub(super) fn canonical_system_dll_name_bytes(name: &[u8]) -> Option<&'static str> {
    let trimmed = trim_dll_suffix(name);
    for (alias, target) in BUILTIN_SYSTEM_DLL_ALIASES {
        if dll_name_eq(trimmed, alias.as_bytes()) {
            return Some(*target);
        }
    }
    None
}

pub(super) fn dll_name_eq(actual: &[u8], expected_ascii_lower: &[u8]) -> bool {
    let actual = trim_dll_suffix(actual);
    let expected = trim_dll_suffix(expected_ascii_lower);
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected.iter())
            .all(|(&lhs, &rhs)| lhs.to_ascii_lowercase() == rhs)
}

fn trim_dll_suffix(name: &[u8]) -> &[u8] {
    let suffix = name.get(name.len().saturating_sub(4)..).unwrap_or_default();
    if suffix.len() == 4
        && suffix[0] == b'.'
        && suffix[1].eq_ignore_ascii_case(&b'd')
        && suffix[2].eq_ignore_ascii_case(&b'l')
        && suffix[3].eq_ignore_ascii_case(&b'l')
    {
        &name[..name.len() - 4]
    } else {
        name
    }
}

pub(super) fn file_name_from_path(path: &str) -> &str {
    let mut last = path;
    for (index, byte) in path.bytes().enumerate() {
        if matches!(byte, b'/' | b'\\') {
            last = &path[index + 1..];
        }
    }
    if last.is_empty() {
        path
    } else {
        last
    }
}

fn directory_name_from_path(path: &str) -> &str {
    let mut last_separator = None;
    for (index, byte) in path.bytes().enumerate() {
        if matches!(byte, b'/' | b'\\') {
            last_separator = Some(index);
        }
    }
    match last_separator {
        Some(0) => &path[..1],
        Some(index) => &path[..index],
        None => ".",
    }
}

pub(super) fn map_data_pages_from_image(
    prepare_handle: u64,
    image: &[u8],
    image_offset: u64,
    target_addr: u64,
    mem_len: u64,
    flags: u64,
) -> Result<(), i32> {
    // Pages with no initialized byte (bss, a packer's unpack arena, zero
    // padding) become one zero-fill mapping per contiguous run: a broker
    // mapping entry is the scarce resource, and an 80 MiB image of which
    // little is initialized would otherwise need one entry per 4 KiB page.
    let mut zero_run: Option<(u64, u64)> = None;
    let mut cursor = 0_u64;
    while cursor < mem_len {
        let plan = loaderd::pe_runtime_bounds::map_data_chunk_plan(
            image.len(),
            image_offset,
            target_addr,
            mem_len,
            cursor,
            PROC_BROKER_DATA_PAYLOAD_CAPACITY as u64,
        )
        .map_err(pe_runtime_errno)?;
        let initialized = plan
            .image_slice
            .map(|(start, end)| &image[start..end])
            .filter(|bytes| bytes.iter().any(|byte| *byte != 0));
        let page_addr = plan.page_addr;
        let page_span = plan.page_span;
        match initialized {
            None => {
                zero_run = Some(match zero_run {
                    Some((start, len)) => (start, len.checked_add(page_span).ok_or(EOVERFLOW)?),
                    None => (page_addr, page_span),
                });
            }
            Some(bytes) => {
                if let Some((start, len)) = zero_run.take() {
                    map_zeroed_pages(prepare_handle, start, len, flags)?;
                }
                let mut args = RustosProcMapDataBrokerArgs {
                    prepare_handle,
                    target_addr: page_addr,
                    mem_len: page_span,
                    flags,
                    data_offset: 0,
                    ..RustosProcMapDataBrokerArgs::default()
                };
                args.data[..bytes.len()].copy_from_slice(bytes);
                args.data_len = bytes.len() as u32;
                let status = syscall1(
                    SYS_RUSTOS_PROC_MAP_DATA_BROKER,
                    (&args as *const RustosProcMapDataBrokerArgs) as u64,
                );
                if status < 0 {
                    return Err((-status) as i32);
                }
            }
        }
        cursor = plan.next_cursor;
    }
    if let Some((start, len)) = zero_run {
        map_zeroed_pages(prepare_handle, start, len, flags)?;
    }
    Ok(())
}

fn map_zeroed_pages(prepare_handle: u64, target_addr: u64, mem_len: u64, flags: u64) -> Result<(), i32> {
    let args = RustosProcMapZeroedBrokerArgs {
        prepare_handle,
        target_addr,
        mem_len,
        flags,
        reserved0: 0,
    };
    let status = syscall1(
        SYS_RUSTOS_PROC_MAP_ZEROED_BROKER,
        (&args as *const RustosProcMapZeroedBrokerArgs) as u64,
    );
    if status < 0 {
        return Err((-status) as i32);
    }
    Ok(())
}

pub(super) fn pe_map_flags(characteristics: u32) -> Result<u64, i32> {
    let executable = characteristics & PE_SCN_MEM_EXECUTE != 0;
    let writable = characteristics & PE_SCN_MEM_WRITE != 0;
    let readable = characteristics & PE_SCN_MEM_READ != 0;
    // Writable and executable together is a packed image's unpack target. The
    // kernel maps it only into a Job whose execution-memory class permits it.
    if !executable && !writable && !readable {
        return Err(ENOEXEC);
    }
    let mut flags = PROC_BROKER_MAP_PRIVATE;
    if readable || executable {
        flags |= PROC_BROKER_MAP_READ;
    }
    if writable {
        flags |= PROC_BROKER_MAP_WRITE;
    }
    if executable {
        flags |= PROC_BROKER_MAP_EXEC;
    }
    Ok(flags)
}
