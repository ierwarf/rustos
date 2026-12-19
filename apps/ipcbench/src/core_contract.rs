//! Shared app/host vocabulary. Names describe actual operations, not errno paths.

pub const SYSCALL: &str = "core_syscalls";
pub const ABI: &str = "core_abi";
pub const ABI_PROBES: &[&str] = &[
    "abi_access", "abi_alarm", "abi_capget", "abi_clock_getres", "abi_clock_gettime",
    "abi_clock_nanosleep", "abi_dup", "abi_dup3", "abi_epoll_create1", "abi_epoll_ctl",
    "abi_epoll_pwait", "abi_epoll_pwait2", "abi_eventfd2", "abi_faccessat2", "abi_fadvise64",
    "abi_fcntl", "abi_fstat", "abi_fstatfs", "abi_flock", "abi_getcpu", "abi_getcwd",
    "abi_getdents64", "abi_getegid", "abi_geteuid", "abi_getgid", "abi_getgroups",
    "abi_getpgid", "abi_getpgrp", "abi_getppid", "abi_getpriority", "abi_getrandom",
    "abi_getresgid", "abi_getresuid", "abi_getrlimit", "abi_getrusage", "abi_getsid",
    "abi_gettimeofday", "abi_ioctl", "abi_lseek", "abi_madvise", "abi_membarrier",
    "abi_memfd_create", "abi_mincore", "abi_nanosleep", "abi_openat2", "abi_pidfd_open",
    "abi_poll", "abi_ppoll", "abi_prctl", "abi_pread64", "abi_prlimit64", "abi_pwrite64",
    "abi_readv", "abi_rt_sigaction", "abi_rt_sigpending", "abi_rt_sigprocmask",
    "abi_sched_getaffinity", "abi_sched_getparam", "abi_sched_getscheduler", "abi_sigaltstack",
    "abi_signalfd4", "abi_socket", "abi_socketpair", "abi_statfs", "abi_sysinfo",
    "abi_time", "abi_timerfd_create", "abi_times", "abi_uname", "abi_writev",
    "abi_mkdir", "abi_mkdirat", "abi_creat", "abi_rename", "abi_renameat", "abi_renameat2",
    "abi_unlink", "abi_unlinkat", "abi_utimensat", "abi_readlinkat", "abi_symlink", "abi_symlinkat",
    "abi_stat", "abi_lstat", "abi_open", "abi_close", "abi_faccessat", "abi_fsync", "abi_fdatasync",
    "abi_fallocate", "abi_ftruncate", "abi_fchmod", "abi_dup2", "abi_sendmsg", "abi_sendmmsg",
    "abi_recvfrom", "abi_recvmmsg", "abi_getsockopt", "abi_setsockopt", "abi_bind", "abi_listen",
    "abi_connect", "abi_accept", "abi_accept4", "abi_getsockname", "abi_getpeername", "abi_shutdown",
    "abi_kill", "abi_tkill", "abi_tgkill", "abi_arch_prctl", "abi_get_robust_list", "abi_set_robust_list",
    "abi_setpriority", "abi_sched_setaffinity",
];
pub const CHROME: &str = "core_chrome";
pub const CHROME_PROBES: &[&str] = &[
    "chrome_statx_path",
    "chrome_statx_missing",
    "chrome_statx_fd",
    "chrome_access",
    "chrome_readlink_nonsymlink",
    "chrome_close",
    "chrome_getpid",
    "chrome_gettid",
    "chrome_epoll_wait_ready",
    "chrome_recvmsg_seqpacket",
    "chrome_sendto_seqpacket",
];
pub const SEEK: &str = "core_seek";
pub const SEEK_IMMUTABLE_PATH: &core::ffi::CStr = c"/services/initd/initd.elf";
pub const SEEK_PROBES: &[&str] = &[
    "seek_set_zero", "seek_set_move", "seek_cur_move", "seek_cur_query", "seek_end",
    "seek_end_immutable", "seek_end_mutable", "seek_directory_page",
];
pub const MEMORY: &str = "core_memory";
pub const DATA: &str = "core_data";
pub const SOCKET_BUFFERED: &str = "core_socket_buffered";
pub const SOCKET_BUFFERED_PROBES: &[&str] = &[
    "socket_buffered_read_4k",
    "socket_buffered_read_32k",
];
pub const READINESS: &str = "core_readiness";
pub const READINESS_PROBES: &[&str] = &["epoll_pipe_write_to_event"];
pub const READINESS_PLACEMENT: &str = "core_readiness_placement";
pub const READINESS_PLACEMENT_PROBES: &[&str] = &[
    "epoll_pipe_write_to_event_reader0_writer0",
    "epoll_pipe_write_to_event_reader0_writer1",
    "epoll_pipe_write_to_event_reader1_writer0",
];
pub const READINESS_ITERS: usize = 1024;
pub const STATE: &str = "core_state";
pub const SCHEDULER: &str = "core_scheduler";
// GUI samples are owned by uiserver, not emulated in ipcbench/Linux stdout.
pub const GUI: &str = "core_gui";
/// Hardware-only diagnostics emitted in isolated runs, shared with the host
/// collector so it rejects missing, extra, skipped, or partial anchor rows.
pub const ISOLATED_HARDWARE_ANCHORS: [(&str, usize); 3] = [
    ("vmexit_cpuid", 50_000),
    ("anchor_alu_chain", 10_000),
    ("anchor_atomic_chain", 10_000),
];
pub const SCHEDULER_PROBES: &[&str] = &["sched_yield", "wake_to_run_futex", "smp_balance_futex"];
pub const LIFECYCLE: &str = "core_lifecycle";
pub const LIFECYCLE_PROBES: &[&str] = &[
    "fork_exit_wait",
    "fork_exec_exit_wait",
    "thread_clone_exit_join",
    "exec_replace_single_thread",
    "spawn_activation_to_first_turn",
    "exit_retire_to_reap",
    "fork_cow_private_write",
];
pub const ITERS: usize = 2_000;
pub const WARMUP: usize = 2_000;
pub const DATA_ITERS: usize = 128;
pub const DATA_WARMUP: usize = 8;

pub const SYSCALL_PROBES: &[&str] = &[
    "syscall_getuid",
    "syscall_read_memfd",
    "syscall_write_memfd",
    "syscall_openat",
    "syscall_stat",
    "syscall_pipe2",
    "syscall_epoll_wait_empty",
    "syscall_futex_wake_empty",
];
pub const MEMORY_PROBES: &[&str] = &[
    "mmap_reserve_only",
    "munmap_resident_page",
    "mprotect_readonly",
    "page_fault_first_write",
    "cow_first_write",
];
pub const DATA_PROBES: &[&str] = &[
    "file_read_4k",
    "file_read_64k",
    "file_read_1m",
    "file_write_4k",
    "file_write_64k",
    "file_write_1m",
    "file_open_close",
    "small_files_open_close_128",
    "pipe_latency_1b",
    "socket_latency_1b",
    "pipe_transfer_4k",
    "pipe_transfer_64k",
    "pipe_transfer_1m",
    "socket_transfer_4k",
    "socket_transfer_64k",
    "socket_transfer_1m",
];
pub const STATE_TRANSITIONS: &[&str] = &["fork", "exec", "exit", "signal", "mmap", "thread"];

pub fn probes(suite: &str) -> Option<&'static [&'static str]> {
    match suite {
        SYSCALL => Some(SYSCALL_PROBES),
        ABI => Some(ABI_PROBES),
        CHROME => Some(CHROME_PROBES),
        SEEK => Some(SEEK_PROBES),
        MEMORY => Some(MEMORY_PROBES),
        DATA => Some(DATA_PROBES),
        SOCKET_BUFFERED => Some(SOCKET_BUFFERED_PROBES),
        READINESS => Some(READINESS_PROBES),
        READINESS_PLACEMENT => Some(READINESS_PLACEMENT_PROBES),
        LIFECYCLE => Some(LIFECYCLE_PROBES),
        SCHEDULER => Some(SCHEDULER_PROBES),
        _ => None,
    }
}

pub fn is_suite(name: &str) -> bool {
    probes(name).is_some() || name == STATE
}
