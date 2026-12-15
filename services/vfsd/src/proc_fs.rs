//! Minimal `/proc` namespace owned by vfsd.
//!
//! vfsd serves exactly the nodes it can back with kernel-attested identity:
//!
//! * `/proc` - directory (`filesystems`, `meminfo`, `mounts`, `self`, `<caller pid>`).
//! * `/proc/meminfo` - kernel physical memory / swap counters from `SYS_SYSINFO`.
//! * `/proc/filesystems` - filesystems served by `vfsd`.
//! * `/proc/mounts`, `/proc/self/mounts`, `/proc/<pid>/mounts` - active VFS mounts.
//! * `/proc/self` - symlink whose target is the caller's decimal pid.
//! * `/proc/<pid>` and `/proc/self/` as a path prefix - directory, but only
//!   when `<pid>` is the caller's own pid.
//! * `/proc/<pid>/exe` - symlink to the caller's executable path. The path is
//!   the kernel's `UserProcessState::exec_path`, attached by the Ring0 Linux
//!   front-end to path-metadata requests (`VfsIpcRequest::payload`); vfsd never
//!   learns another process's path.
//!
//! * `/proc/<pid>/{maps,smaps,status,stat,statm,cmdline,environ,auxv,limits,comm,
//!   oom_score_adj}`, `fd`, `fd/<n>`, `task`, `task/<tid>` and
//!   `task/<tid>/{stat,comm,status}` - kernel-fact nodes (`ProcNode::Kernel`).
//!   vfsd owns their names and answers stat/access of the static ones, but
//!   their content (VMAs, fd table, threads, credentials) is Ring0's: vfsd
//!   answers `open` (and every operation on the fd/task subtrees) with a
//!   delegation marker (`rustos_user_abi::procfs::encode_delegate`) and the
//!   kernel completes it for the calling process.
//! * `/proc/<pid>/ns` and `ns/<kind>` - namespace links (`net:[id]`); RustOS has
//!   one namespace of each kind so the ids are constants.
//!
//! Every other name under `/proc`, including any other pid (live or not), is
//! ENOENT. Values that nothing can attest are not served: a fabricated value
//! would be a fake success path.
//!
//! Paths passed in must already be canonical (see
//! `path::normalize_absolute_path`), so `..`, `.`, empty components and
//! trailing slashes cannot reach the parser.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use rustos_user_abi::procfs::{
    self as abi_procfs, DT_DIR, DT_LNK, DT_REG, NS_LINKS, ProcKernelNode, SELF_FILE_NODES,
};
use rustos_user_abi::syscall::{LINUX_STATX_SIZE, LINUX_STAT_SIZE};

use crate::linux_types::{LinuxStat, LinuxStatx};
use crate::path::path_inode;
use crate::{EINVAL, ELOOP, ENOENT, ENOTDIR};

const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const O_ACCMODE: u64 = 3;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200_000;
const O_NOFOLLOW: u64 = 0o400_000;

pub const S_IFREG: u32 = 0o100_000;
pub const S_IFLNK: u32 = 0o120_000;
pub const S_IFDIR: u32 = 0o040_000;
const REG_READONLY_MODE: u32 = S_IFREG | 0o444;
const SYMLINK_MODE: u32 = S_IFLNK | 0o777;
const PID_DIR_MODE: u32 = S_IFDIR | 0o555;
const BLOCK_SIZE: u32 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InotifySysctlKind {
    MaxUserWatches,
    MaxUserInstances,
    MaxQueuedEvents,
}

/// Constant `/proc/sys/kernel/*` strings; they mirror the `uname(2)` fields
/// reported by the kernel (`local_utsname`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SysKernelKind {
    OsType,
    OsRelease,
    Hostname,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcNode {
    /// `/proc/self`: symlink to the caller's pid.
    SelfLink,
    /// `/proc/<caller pid>` (also reached through `/proc/self/`).
    PidDir,
    /// `/proc/<caller pid>/exe`: symlink to the caller's executable path.
    ExeLink,
    /// `/proc/cpuinfo`: processor inventory formatted per online CPU.
    CpuinfoFile,
    /// `/proc/meminfo`: kernel memory usage summary.
    MeminfoFile,
    /// `/proc/filesystems`: filesystem types implemented by `vfsd`.
    FilesystemsFile,
    /// `/proc/mounts` or `/proc/<caller pid>/mounts`: active mount table.
    MountsFile,
    /// `/proc/uptime`: monotonic uptime in seconds.
    UptimeFile,
    /// `/proc/sys`
    SysDir,
    /// `/proc/sys/kernel`
    SysKernelDir,
    /// `/proc/sys/kernel/{ostype,osrelease,hostname}`
    SysKernelFile(SysKernelKind),
    /// `/proc/<caller pid>/mountinfo`: mount table in mountinfo syntax.
    MountInfoFile,
    /// `/proc/<caller pid>/cgroup`: cgroup membership (no hierarchy mounted).
    CgroupFile,
    /// `/proc/sys/fs`
    SysFsDir,
    /// `/proc/sys/fs/inotify`
    SysFsInotifyDir,
    /// `/proc/sys/fs/inotify/{max_user_watches,max_user_instances,max_queued_events}`
    InotifySysctl(InotifySysctlKind),
    /// A node whose content is a kernel fact (see the module comment). The
    /// number is the fd or tid for `FdLink`/`Task*` nodes, or target pid for
    /// `/proc/<child>/oom_score_adj`, zero otherwise.
    Kernel(ProcKernelNode, u64),
    /// `/proc/<caller pid>/ns`
    NsDir,
    /// `/proc/<caller pid>/ns/<kind>`: index into `NS_LINKS`.
    NsLink(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SysFile {
    /// `/sys/devices/system/cpu/online`
    CpuOnline,
    /// `/sys/devices/system/cpu/possible`
    CpuPossible,
    /// `/sys/devices/system/cpu/present`
    CpuPresent,
    /// A file of the render-node identity tree (`crate::sys_render`); its
    /// bytes depend on the path, so readers pass the path along.
    RenderAttr,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemInfoSnapshot {
    pub mem_total_bytes: u64,
    pub mem_free_bytes: u64,
    pub buffers_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

/// Classifies a canonical absolute `path`.
///
/// `None`: not a procfs node handled here (outside `/proc`, or `/proc`
/// itself). `Some(Err(ENOENT))`: the name is under `/proc` but is not a
/// supported node of the caller.
pub fn lookup(path: &str, caller_pid: u64) -> Option<Result<ProcNode, i32>> {
    let rest = path.strip_prefix("/proc/")?;
    let mut parts = [""; 5];
    let mut count = 0;
    for part in rest.split('/') {
        if count == parts.len() {
            return Some(Err(ENOENT));
        }
        parts[count] = part;
        count += 1;
    }
    let first = parts[0];
    if count == 1 {
        match first {
            "self" => return Some(Ok(ProcNode::SelfLink)),
            "cpuinfo" => return Some(Ok(ProcNode::CpuinfoFile)),
            "meminfo" => return Some(Ok(ProcNode::MeminfoFile)),
            "filesystems" => return Some(Ok(ProcNode::FilesystemsFile)),
            "mounts" => return Some(Ok(ProcNode::MountsFile)),
            "uptime" => return Some(Ok(ProcNode::UptimeFile)),
            "sys" => return Some(Ok(ProcNode::SysDir)),
            _ => {}
        }
    }
    if first == "sys" {
        return Some(match &parts[1..count] {
            ["fs"] => Ok(ProcNode::SysFsDir),
            ["fs", "inotify"] => Ok(ProcNode::SysFsInotifyDir),
            ["fs", "inotify", "max_user_watches"] => {
                Ok(ProcNode::InotifySysctl(InotifySysctlKind::MaxUserWatches))
            }
            ["fs", "inotify", "max_user_instances"] => {
                Ok(ProcNode::InotifySysctl(InotifySysctlKind::MaxUserInstances))
            }
            ["fs", "inotify", "max_queued_events"] => {
                Ok(ProcNode::InotifySysctl(InotifySysctlKind::MaxQueuedEvents))
            }
            ["kernel"] => Ok(ProcNode::SysKernelDir),
            ["kernel", "ostype"] => Ok(ProcNode::SysKernelFile(SysKernelKind::OsType)),
            ["kernel", "osrelease"] => Ok(ProcNode::SysKernelFile(SysKernelKind::OsRelease)),
            ["kernel", "hostname"] => Ok(ProcNode::SysKernelFile(SysKernelKind::Hostname)),
            _ => Err(ENOENT),
        });
    }
    if first != "self" && parse_pid(first) != Some(caller_pid) {
        if let Some(target_pid) = parse_pid(first) {
            match &parts[1..count] {
                ["oom_score_adj"] => {
                    return Some(Ok(ProcNode::Kernel(
                        ProcKernelNode::OomScoreAdj,
                        target_pid,
                    )));
                }
                // Listing another process's threads (crashpad enumerates the
                // crashing process this way); Ring0 answers ENOENT for a pid
                // that is not live. `task/<tid>[/<file>]` carries the pid in the
                // node number; Ring0 checks the tid belongs to that live pid.
                ["task"] if target_pid != 0 => {
                    return Some(Ok(ProcNode::Kernel(ProcKernelNode::TaskDir, target_pid)));
                }
                ["task", tid] if target_pid != 0 => {
                    return Some(other_pid_task(target_pid, tid, None));
                }
                ["task", tid, name] if target_pid != 0 => {
                    return Some(other_pid_task(target_pid, tid, Some(name)));
                }
                _ => {}
            }
        }
        return Some(Err(ENOENT));
    }
    Some(lookup_in_pid_dir(&parts[1..count]))
}

/// `/proc/<other pid>/task/<tid>[/<file>]`: the pid rides in the node number.
fn other_pid_task(target_pid: u64, tid: &str, file: Option<&str>) -> Result<ProcNode, i32> {
    let tid = abi_procfs::parse_decimal(tid).ok_or(ENOENT)?;
    let node = match file {
        None => ProcKernelNode::TaskTidDir,
        Some(name) => ProcKernelNode::from_task_file_name(name).ok_or(ENOENT)?,
    };
    let number = abi_procfs::pack_task_number(target_pid, tid).ok_or(ENOENT)?;
    Ok(ProcNode::Kernel(node, number))
}

/// Resolves the components below `/proc/<caller pid>`.
fn lookup_in_pid_dir(parts: &[&str]) -> Result<ProcNode, i32> {
    let kernel = |node, number| Ok(ProcNode::Kernel(node, number));
    match parts {
        [] => Ok(ProcNode::PidDir),
        ["exe"] => Ok(ProcNode::ExeLink),
        ["mounts"] => Ok(ProcNode::MountsFile),
        ["mountinfo"] => Ok(ProcNode::MountInfoFile),
        ["cgroup"] => Ok(ProcNode::CgroupFile),
        ["fd"] => kernel(ProcKernelNode::FdDir, 0),
        ["fd", fd] => match abi_procfs::parse_decimal(fd) {
            Some(fd) => kernel(ProcKernelNode::FdLink, fd),
            None => Err(ENOENT),
        },
        ["task"] => kernel(ProcKernelNode::TaskDir, 0),
        ["task", tid] => match abi_procfs::parse_decimal(tid) {
            Some(tid) => kernel(ProcKernelNode::TaskTidDir, tid),
            None => Err(ENOENT),
        },
        ["task", tid, name] => {
            let tid = abi_procfs::parse_decimal(tid).ok_or(ENOENT)?;
            let node = ProcKernelNode::from_task_file_name(name).ok_or(ENOENT)?;
            kernel(node, tid)
        }
        ["ns"] => Ok(ProcNode::NsDir),
        ["ns", name] => NS_LINKS
            .iter()
            .position(|(candidate, _)| candidate == name)
            .map(ProcNode::NsLink)
            .ok_or(ENOENT),
        [name] => match ProcKernelNode::from_self_file_name(name) {
            Some(node) => kernel(node, 0),
            None => Err(ENOENT),
        },
        _ => Err(ENOENT),
    }
}

/// `aux` for an operation that only the kernel can complete (the fd and task
/// subtrees: existence, stat, readlink and open all depend on live tables).
/// `None` for nodes vfsd answers itself.
pub fn kernel_only_delegate(node: ProcNode) -> Option<u64> {
    match node {
        ProcNode::Kernel(kernel, number)
            if kernel.is_directory()
                || kernel.is_link()
                || kernel.takes_number()
                || (kernel == ProcKernelNode::OomScoreAdj && number != 0) =>
        {
            Some(abi_procfs::encode_delegate(kernel, number))
        }
        _ => None,
    }
}

/// Whether `kernel` is a `/proc/<pid>/*` node whose read-only text is formatted
/// in Ring3 `vfsd` from raw facts pulled via `SYS_RUSTOS_PROC_FACTS_BROKER`.
pub const fn is_ring3_formatted(kernel: ProcKernelNode) -> bool {
    matches!(
        kernel,
        ProcKernelNode::Maps
            | ProcKernelNode::Smaps
            | ProcKernelNode::SmapsRollup
            | ProcKernelNode::Status
            | ProcKernelNode::Stat
            | ProcKernelNode::Statm
            | ProcKernelNode::Comm
            | ProcKernelNode::OomScoreAdj
            | ProcKernelNode::TaskStat
            | ProcKernelNode::TaskComm
            | ProcKernelNode::TaskStatus
    )
}

/// `aux` for `open(flags)` when Ring0 must complete the open (`FdLink`,
/// `Cmdline`/`Environ`/`Auxv`, `Limits`, directory snapshots, or writable opens
/// of `comm`/`oom_score_adj`). Read-only opens of Ring3-formatted nodes return
/// `None` so `vfsd` pulls raw facts and formats them in Ring3.
pub fn open_delegate_for_flags(node: ProcNode, flags: u64) -> Option<u64> {
    let ProcNode::Kernel(kernel, number) = node else {
        return None;
    };
    if kernel == ProcKernelNode::OomScoreAdj && number != 0 {
        return Some(abi_procfs::encode_delegate(kernel, number));
    }
    if is_ring3_formatted(kernel) && (flags & O_ACCMODE == 0) {
        return None;
    }
    Some(abi_procfs::encode_delegate(kernel, number))
}

/// Errno for an `open(flags)` of a delegated node that can never succeed, or
/// `None` when the kernel should build the snapshot. Only `comm`,
/// `task/<tid>/comm` and `oom_score_adj` may be opened for writing or with
/// `O_TRUNC`; `O_CREAT|O_EXCL` fails with `EEXIST`; a regular file is not a directory;
/// a magic link is not followed under `O_NOFOLLOW`.
pub fn delegated_open_errno(node: ProcNode, flags: u64) -> Option<i32> {
    let ProcNode::Kernel(kernel, _) = node else {
        return None;
    };
    // Every node here already exists, so a plain `O_CREAT` open is an open of
    // the existing file (Chrome's `WriteFile` opens `oom_score_adj` with
    // `O_CREAT|O_TRUNC`); only `O_CREAT|O_EXCL` collides.
    if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
        return Some(EEXIST);
    }
    if !kernel.is_writable() && (flags & O_ACCMODE != 0 || flags & O_TRUNC != 0) {
        return Some(EACCES);
    }
    if kernel.is_link() && flags & O_NOFOLLOW != 0 {
        return Some(ELOOP);
    }
    if !kernel.is_directory() && !kernel.is_link() && flags & O_DIRECTORY != 0 {
        return Some(ENOTDIR);
    }
    None
}

/// Entries of `/proc/<caller pid>` as `(name, d_type)`.
pub fn pid_dir_entries() -> Vec<(&'static str, u8)> {
    let mut entries: Vec<(&'static str, u8)> = Vec::new();
    entries.push(("exe", DT_LNK));
    entries.push(("fd", DT_DIR));
    entries.push(("mounts", DT_REG));
    entries.push(("mountinfo", DT_REG));
    entries.push(("cgroup", DT_REG));
    entries.push(("ns", DT_DIR));
    entries.push(("task", DT_DIR));
    for (name, _) in SELF_FILE_NODES {
        entries.push((name, DT_REG));
    }
    entries.sort_unstable_by_key(|(name, _)| *name);
    entries
}

/// Entries of `/proc/<caller pid>/ns` as `(name, d_type)`.
pub fn ns_dir_entries() -> Vec<(&'static str, u8)> {
    NS_LINKS.iter().map(|(name, _)| (*name, DT_LNK)).collect()
}

pub fn is_virtual_file(node: ProcNode) -> bool {
    matches!(
        node,
        ProcNode::CpuinfoFile
            | ProcNode::MeminfoFile
            | ProcNode::FilesystemsFile
            | ProcNode::MountsFile
            | ProcNode::MountInfoFile
            | ProcNode::CgroupFile
            | ProcNode::SysKernelFile(_)
            | ProcNode::UptimeFile
            | ProcNode::InotifySysctl(_)
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CpuInfoSpec {
    pub vendor_id: String,
    pub cpu_family: u32,
    pub model: u32,
    pub model_name: String,
    pub stepping: u32,
    pub flags: String,
    pub clflush_size: u32,
    pub phys_bits: u32,
    pub virt_bits: u32,
}

#[cfg(target_arch = "x86_64")]
fn query_x86_cpu_spec() -> CpuInfoSpec {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let mut vendor = [0_u8; 12];
    vendor[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());
    let vendor_id = String::from(core::str::from_utf8(&vendor).unwrap_or("GenuineIntel"));

    let mut cpu_family = 6_u32;
    let mut model = 0_u32;
    let mut stepping = 0_u32;
    let mut clflush_size = 64_u32;
    let mut flags_list: Vec<&'static str> = Vec::new();
    if leaf0.eax >= 1 {
        let leaf1 = core::arch::x86_64::__cpuid(1);
        stepping = leaf1.eax & 0xf;
        let base_model = (leaf1.eax >> 4) & 0xf;
        let base_family = (leaf1.eax >> 8) & 0xf;
        let ext_model = (leaf1.eax >> 16) & 0xf;
        let ext_family = (leaf1.eax >> 20) & 0xff;
        cpu_family = if base_family == 0xf {
            base_family + ext_family
        } else {
            base_family
        };
        model = if base_family == 6 || base_family == 0xf {
            (ext_model << 4) | base_model
        } else {
            base_model
        };
        let line_words = (leaf1.ebx >> 8) & 0xff;
        if line_words != 0 {
            clflush_size = line_words * 8;
        }
        const EDX_FLAGS: [(u32, &str); 21] = [
            (0, "fpu"), (1, "vme"), (2, "de"), (3, "pse"), (4, "tsc"),
            (5, "msr"), (6, "pae"), (7, "mce"), (8, "cx8"), (9, "apic"),
            (11, "sep"), (12, "mtrr"), (13, "pge"), (14, "mca"), (15, "cmov"),
            (16, "pat"), (17, "pse36"), (19, "clflush"), (23, "mmx"), (24, "fxsr"),
            (25, "sse"),
        ];
        for (bit, name) in EDX_FLAGS {
            if (leaf1.edx >> bit) & 1 != 0 {
                flags_list.push(name);
            }
        }
        if (leaf1.edx >> 26) & 1 != 0 {
            flags_list.push("sse2");
        }
        const ECX_FLAGS: [(u32, &str); 14] = [
            (0, "pni"), (1, "pclmulqdq"), (9, "ssse3"), (12, "fma"), (13, "cx16"),
            (19, "sse4_1"), (20, "sse4_2"), (21, "x2apic"), (22, "movbe"),
            (23, "popcnt"), (25, "aes"), (26, "xsave"), (28, "avx"), (30, "rdrand"),
        ];
        for (bit, name) in ECX_FLAGS {
            if (leaf1.ecx >> bit) & 1 != 0 {
                flags_list.push(name);
            }
        }
        if (leaf1.ecx >> 31) & 1 != 0 {
            flags_list.push("hypervisor");
        }
    }

    let max_ext = core::arch::x86_64::__cpuid(0x8000_0000).eax;
    let mut model_name = String::new();
    if max_ext >= 0x8000_0004 {
        let mut brand = [0_u8; 48];
        for i in 0..3_u32 {
            let l = core::arch::x86_64::__cpuid(0x8000_0002 + i);
            let base = (i as usize) * 16;
            brand[base..base + 4].copy_from_slice(&l.eax.to_le_bytes());
            brand[base + 4..base + 8].copy_from_slice(&l.ebx.to_le_bytes());
            brand[base + 8..base + 12].copy_from_slice(&l.ecx.to_le_bytes());
            brand[base + 12..base + 16].copy_from_slice(&l.edx.to_le_bytes());
        }
        let end = brand.iter().position(|&b| b == 0).unwrap_or(brand.len());
        if let Ok(s) = core::str::from_utf8(&brand[..end]) {
            model_name.push_str(s.trim());
        }
    }
    if model_name.is_empty() {
        model_name.push_str("x86_64 CPU");
    }
    if max_ext >= 0x8000_0001 {
        let ext1 = core::arch::x86_64::__cpuid(0x8000_0001);
        if (ext1.edx >> 11) & 1 != 0 { flags_list.push("syscall"); }
        if (ext1.edx >> 20) & 1 != 0 { flags_list.push("nx"); }
        if (ext1.edx >> 29) & 1 != 0 { flags_list.push("lm"); }
    }
    let (mut phys_bits, mut virt_bits) = (40_u32, 48_u32);
    if max_ext >= 0x8000_0008 {
        let ext8 = core::arch::x86_64::__cpuid(0x8000_0008);
        if ext8.eax & 0xff != 0 { phys_bits = ext8.eax & 0xff; }
        if (ext8.eax >> 8) & 0xff != 0 { virt_bits = (ext8.eax >> 8) & 0xff; }
    }
    CpuInfoSpec {
        vendor_id,
        cpu_family,
        model,
        model_name,
        stepping,
        flags: flags_list.join(" "),
        clflush_size,
        phys_bits,
        virt_bits,
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn query_x86_cpu_spec() -> CpuInfoSpec {
    CpuInfoSpec {
        vendor_id: String::from("RustOS"),
        cpu_family: 6,
        model: 1,
        model_name: String::from("Generic CPU"),
        stepping: 0,
        flags: String::from("fpu tsc sse sse2 syscall nx lm"),
        clflush_size: 64,
        phys_bits: 40,
        virt_bits: 48,
    }
}

pub fn format_cpuinfo_from_spec(online_mask: u64, spec: &CpuInfoSpec) -> Vec<u8> {
    let mask = if online_mask == 0 { 1 } else { online_mask };
    let cpu_count = mask.count_ones().max(1);
    let mut out = String::new();
    for cpu in 0..64_u32 {
        if (mask >> cpu) & 1 == 0 {
            continue;
        }
        out.push_str(&format!(
            "processor\t: {cpu}\n\
             vendor_id\t: {}\n\
             cpu family\t: {}\n\
             model\t\t: {}\n\
             model name\t: {}\n\
             stepping\t: {}\n\
             physical id\t: 0\n\
             siblings\t: {cpu_count}\n\
             core id\t\t: {cpu}\n\
             cpu cores\t: {cpu_count}\n\
             fpu\t\t: yes\n\
             fpu_exception\t: yes\n\
             wp\t\t: yes\n\
             flags\t\t: {}\n\
             clflush size\t: {}\n\
             cache_alignment\t: {}\n\
             address sizes\t: {} bits physical, {} bits virtual\n\n",
            spec.vendor_id,
            spec.cpu_family,
            spec.model,
            spec.model_name,
            spec.stepping,
            spec.flags,
            spec.clflush_size,
            spec.clflush_size,
            spec.phys_bits,
            spec.virt_bits,
        ));
    }
    out.into_bytes()
}

pub fn format_cpuinfo(online_mask: u64) -> Vec<u8> {
    let spec = query_x86_cpu_spec();
    format_cpuinfo_from_spec(online_mask, &spec)
}

pub fn format_inotify_sysctl(kind: InotifySysctlKind) -> Vec<u8> {
    let val = match kind {
        InotifySysctlKind::MaxUserWatches => crate::inotify::MAX_USER_WATCHES,
        InotifySysctlKind::MaxUserInstances => crate::inotify::MAX_USER_INSTANCES,
        InotifySysctlKind::MaxQueuedEvents => crate::inotify::MAX_QUEUED_EVENTS,
    };
    format!("{val}\n").into_bytes()
}

pub fn proc_sys_dir_children(path: &str) -> Option<&'static [(&'static str, u8)]> {
    Some(match path {
        "/proc/sys" => &[("fs", DT_DIR), ("kernel", DT_DIR)],
        "/proc/sys/kernel" => &[
            ("hostname", DT_REG),
            ("osrelease", DT_REG),
            ("ostype", DT_REG),
        ],
        "/proc/sys/fs" => &[("inotify", DT_DIR)],
        "/proc/sys/fs/inotify" => &[
            ("max_queued_events", DT_REG),
            ("max_user_instances", DT_REG),
            ("max_user_watches", DT_REG),
        ],
        _ => return None,
    })
}

pub fn format_meminfo(snapshot: &MemInfoSnapshot) -> Vec<u8> {
    let total_kb = snapshot.mem_total_bytes / 1024;
    let free_kb = snapshot.mem_free_bytes / 1024;
    let buffers_kb = snapshot.buffers_bytes / 1024;
    let swap_total_kb = snapshot.swap_total_bytes / 1024;
    let swap_free_kb = snapshot.swap_free_bytes / 1024;
    // Fixed 8-digit right alignment keeps file byte length invariant across
    // open/read/replay for systems under ~95 GiB.
    format!(
        "MemTotal:       {:>8} kB\n\
         MemFree:        {:>8} kB\n\
         MemAvailable:   {:>8} kB\n\
         Buffers:        {:>8} kB\n\
         Cached:         {:>8} kB\n\
         SwapTotal:      {:>8} kB\n\
         SwapFree:       {:>8} kB\n",
        total_kb, free_kb, free_kb, buffers_kb, 0_u64, swap_total_kb, swap_free_kb
    )
    .into_bytes()
}

pub fn format_filesystems() -> &'static [u8] {
    b"nodev\tsysfs\nnodev\tproc\nnodev\tdevtmpfs\nnodev\ttmpfs\n\tvfat\n"
}

/// `/proc/mounts` from the live mount table: boot-volume mounts first, then
/// the fixed virtual filesystems, then the memory-filesystem mounts.
pub fn format_mounts(mounts: &[crate::mount_table::MountInfo<'_>]) -> Vec<u8> {
    let mut out = String::new();
    for row in mount_rows(mounts) {
        out.push_str(&format!(
            "{} {} {} {} 0 0\n",
            row.source, row.mount_point, row.fs_type, row.options
        ));
    }
    out.into_bytes()
}

struct MountRow<'a> {
    source: &'a str,
    mount_point: &'a str,
    fs_type: &'a str,
    options: &'static str,
    read_only: bool,
}

fn mount_rows<'a>(mounts: &'a [crate::mount_table::MountInfo<'a>]) -> Vec<MountRow<'a>> {
    let row = |info: &'a crate::mount_table::MountInfo<'a>| {
        let source = match (info.fs_type, info.mount_point) {
            ("vfat", "/") => "boot",
            ("vfat", _) => "data",
            (fs_type, _) => fs_type,
        };
        let options = match (info.fs_type, info.read_only) {
            ("vfat", true) => "ro",
            ("vfat", false) => "rw",
            (_, true) => "ro,nosuid,nodev",
            (_, false) => "rw,nosuid,nodev",
        };
        MountRow {
            source,
            mount_point: info.mount_point,
            fs_type: info.fs_type,
            options,
            read_only: info.read_only,
        }
    };
    let fixed = |source, mount_point, fs_type, options, read_only| MountRow {
        source,
        mount_point,
        fs_type,
        options,
        read_only,
    };
    let mut rows = Vec::new();
    rows.extend(mounts.iter().filter(|info| info.fs_type == "vfat").map(row));
    rows.push(fixed("devtmpfs", "/dev", "devtmpfs", "rw,nosuid", false));
    rows.push(fixed("proc", "/proc", "proc", "ro,nosuid,nodev,noexec", true));
    rows.push(fixed("sysfs", "/sys", "sysfs", "ro,nosuid,nodev,noexec", true));
    rows.extend(mounts.iter().filter(|info| info.fs_type != "vfat").map(row));
    rows
}

/// `/proc/<pid>/mountinfo` (proc(5)): `id parent major:minor root mount-point
/// options - fstype source super-options`. Ids are the row index plus one; every
/// mount is a child of the first (root) row, which is its own parent. The
/// minor number is the mount id (distinct anonymous devices).
pub fn format_mountinfo(mounts: &[crate::mount_table::MountInfo<'_>]) -> Vec<u8> {
    let mut out = String::new();
    for (index, row) in mount_rows(mounts).iter().enumerate() {
        let id = index + 1;
        let parent = if row.mount_point == "/" { id } else { 1 };
        let super_opts = if row.read_only { "ro" } else { "rw" };
        let per_mount = row.options.split(',').next().unwrap_or("rw");
        let rest = row.options.strip_prefix(per_mount).unwrap_or("");
        out.push_str(&format!(
            "{id} {parent} 0:{id} / {} {per_mount}{rest} - {} {} {super_opts}\n",
            row.mount_point, row.fs_type, row.source
        ));
    }
    out.into_bytes()
}

/// `/proc/<pid>/cgroup`: only the default (v2) hierarchy exists and every task
/// is in its root, which is the Linux output when no controller is mounted.
pub fn format_cgroup() -> Vec<u8> {
    b"0::/\n".to_vec()
}

pub fn format_sys_kernel(kind: SysKernelKind) -> Vec<u8> {
    let text: &[u8] = match kind {
        SysKernelKind::OsType => b"RustOS\n",
        SysKernelKind::OsRelease => b"6.6.0-rustos\n",
        SysKernelKind::Hostname => b"rustos\n",
    };
    text.to_vec()
}

/// Formats kernel monotonic uptime in `/proc/uptime` centisecond precision.
pub fn format_uptime(monotonic_nanos: u64) -> Vec<u8> {
    let cs = monotonic_nanos / 10_000_000;
    format!("{}.{:02} 0.00\n", cs / 100, cs % 100).into_bytes()
}

/// Formats an online/possible CPU bitmask into Linux sysfs cpulist syntax.
pub fn format_cpulist(cpu_mask: u64) -> Vec<u8> {
    let mut out = String::new();
    let mut bit = 0_u32;
    while bit < 64 {
        if (cpu_mask >> bit) & 1 == 0 {
            bit += 1;
            continue;
        }
        let start = bit;
        while bit + 1 < 64 && (cpu_mask >> (bit + 1)) & 1 != 0 {
            bit += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == bit {
            out.push_str(&format!("{start}"));
        } else {
            out.push_str(&format!("{start}-{bit}"));
        }
        bit += 1;
    }
    out.push('\n');
    out.into_bytes()
}

/// Classifies synthetic read-only `/sys` regular files.
pub fn sys_virtual_file(path: &str) -> Option<SysFile> {
    match path {
        "/sys/devices/system/cpu/online" => Some(SysFile::CpuOnline),
        "/sys/devices/system/cpu/possible" => Some(SysFile::CpuPossible),
        "/sys/devices/system/cpu/present" => Some(SysFile::CpuPresent),
        _ if crate::sys_render::is_file_path(path) => Some(SysFile::RenderAttr),
        _ => None,
    }
}

/// Returns whether `path` is a read-only synthetic `/sys` directory and its
/// static child entry names.
pub fn sys_dir_children(path: &str) -> Option<&'static [&'static str]> {
    Some(match path {
        "/sys" => &["bus", "class", "dev", "devices", "fs", "kernel"],
        "/sys/devices" => &["system"],
        "/sys/devices/system" => &["cpu"],
        "/sys/devices/system/cpu" => &["online", "possible", "present"],
        "/sys/class" | "/sys/fs" | "/sys/kernel" => &[],
        _ => return None,
    })
}

/// Strict decimal pid: no sign, no leading zeros, no empty string.
fn parse_pid(name: &str) -> Option<u64> {
    if name.is_empty() || (name.len() > 1 && name.starts_with('0')) {
        return None;
    }
    if !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse().ok()
}

/// Link target for a symlink node. `exec_path` is the kernel-attested path of
/// the caller; a non-absolute or empty value is reported as ENOENT instead of
/// returning a misleading target.
pub fn link_target(node: ProcNode, caller_pid: u64, exec_path: &[u8]) -> Result<Vec<u8>, i32> {
    match node {
        ProcNode::SelfLink => Ok(u64_decimal(caller_pid)),
        ProcNode::ExeLink => {
            if exec_path.first() != Some(&b'/') {
                return Err(ENOENT);
            }
            Ok(exec_path.to_vec())
        }
        ProcNode::NsLink(index) => {
            let (kind, id) = NS_LINKS[index];
            Ok(format!("{kind}:[{id}]").into_bytes())
        }
        ProcNode::PidDir
        | ProcNode::NsDir
        | ProcNode::SysDir
        | ProcNode::SysFsDir
        | ProcNode::SysFsInotifyDir
        | ProcNode::SysKernelDir
        | ProcNode::SysKernelFile(_)
        | ProcNode::MountInfoFile
        | ProcNode::CgroupFile
        | ProcNode::Kernel(..)
        | ProcNode::CpuinfoFile
        | ProcNode::MeminfoFile
        | ProcNode::FilesystemsFile
        | ProcNode::MountsFile
        | ProcNode::UptimeFile
        | ProcNode::InotifySysctl(_) => Err(EINVAL),
    }
}

/// Executable path attached by the kernel in a request payload: the bytes up
/// to the first NUL, bounded by `payload_len`.
pub fn attached_exec_path(payload: &[u8], payload_len: usize) -> &[u8] {
    let payload = &payload[..payload_len.min(payload.len())];
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    &payload[..end]
}

fn u64_decimal(mut value: u64) -> Vec<u8> {
    let mut digits = [0_u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    digits[at..].to_vec()
}

fn node_inode(node: ProcNode, caller_pid: u64) -> u64 {
    if let ProcNode::Kernel(kernel, number) = node {
        return abi_procfs::node_inode(caller_pid, kernel, number);
    }
    let pid = u64_decimal(caller_pid);
    let mut name = String::from("/proc/");
    match node {
        ProcNode::SelfLink => name.push_str("self"),
        ProcNode::PidDir => name.push_str(core::str::from_utf8(&pid).unwrap_or("")),
        ProcNode::ExeLink => {
            name.push_str(core::str::from_utf8(&pid).unwrap_or(""));
            name.push_str("/exe");
        }
        ProcNode::CpuinfoFile => name.push_str("cpuinfo"),
        ProcNode::MeminfoFile => name.push_str("meminfo"),
        ProcNode::FilesystemsFile => name.push_str("filesystems"),
        ProcNode::MountsFile => name.push_str("mounts"),
        ProcNode::UptimeFile => name.push_str("uptime"),
        ProcNode::SysDir => name.push_str("sys"),
        ProcNode::SysFsDir => name.push_str("sys/fs"),
        ProcNode::SysKernelDir => name.push_str("sys/kernel"),
        ProcNode::SysKernelFile(SysKernelKind::OsType) => name.push_str("sys/kernel/ostype"),
        ProcNode::SysKernelFile(SysKernelKind::OsRelease) => name.push_str("sys/kernel/osrelease"),
        ProcNode::SysKernelFile(SysKernelKind::Hostname) => name.push_str("sys/kernel/hostname"),
        ProcNode::MountInfoFile => {
            name.push_str(core::str::from_utf8(&pid).unwrap_or(""));
            name.push_str("/mountinfo");
        }
        ProcNode::CgroupFile => {
            name.push_str(core::str::from_utf8(&pid).unwrap_or(""));
            name.push_str("/cgroup");
        }
        ProcNode::SysFsInotifyDir => name.push_str("sys/fs/inotify"),
        ProcNode::InotifySysctl(InotifySysctlKind::MaxUserWatches) => {
            name.push_str("sys/fs/inotify/max_user_watches")
        }
        ProcNode::InotifySysctl(InotifySysctlKind::MaxUserInstances) => {
            name.push_str("sys/fs/inotify/max_user_instances")
        }
        ProcNode::InotifySysctl(InotifySysctlKind::MaxQueuedEvents) => {
            name.push_str("sys/fs/inotify/max_queued_events")
        }
        ProcNode::NsDir => {
            name.push_str(core::str::from_utf8(&pid).unwrap_or(""));
            name.push_str("/ns");
        }
        ProcNode::NsLink(index) => {
            name.push_str(core::str::from_utf8(&pid).unwrap_or(""));
            name.push_str("/ns/");
            name.push_str(NS_LINKS[index].0);
        }
        ProcNode::Kernel(..) => {}
    }
    path_inode(name.as_bytes())
}

fn node_mode(node: ProcNode) -> u32 {
    match node {
        ProcNode::PidDir
        | ProcNode::NsDir
        | ProcNode::SysDir
        | ProcNode::SysFsDir
        | ProcNode::SysKernelDir
        | ProcNode::SysFsInotifyDir => PID_DIR_MODE,
        ProcNode::Kernel(kernel, _) => kernel.mode(),
        ProcNode::SelfLink | ProcNode::ExeLink | ProcNode::NsLink(_) => SYMLINK_MODE,
        ProcNode::CpuinfoFile
        | ProcNode::MeminfoFile
        | ProcNode::FilesystemsFile
        | ProcNode::MountsFile
        | ProcNode::MountInfoFile
        | ProcNode::CgroupFile
        | ProcNode::SysKernelFile(_)
        | ProcNode::UptimeFile
        | ProcNode::InotifySysctl(_) => REG_READONLY_MODE,
    }
}

fn node_nlink(node: ProcNode) -> u32 {
    match node {
        // `/proc/<pid>` contains `.`, `..`, `fd`, `ns`, and `task`.
        ProcNode::PidDir => 5,
        ProcNode::NsDir
        | ProcNode::SysDir
        | ProcNode::SysFsDir
        | ProcNode::SysKernelDir
        | ProcNode::SysFsInotifyDir => 2,
        ProcNode::Kernel(ProcKernelNode::TaskDir, _) => 3,
        ProcNode::Kernel(kernel, _) if kernel.is_directory() => 2,
        _ => 1,
    }
}

/// Stat of a node without following it. `size` is the link-target length for
/// symlinks, zero for directories.
pub fn node_stat(node: ProcNode, caller_pid: u64, size: u64) -> [u8; LINUX_STAT_SIZE] {
    let stat = LinuxStat {
        st_ino: node_inode(node, caller_pid),
        st_nlink: node_nlink(node).into(),
        st_mode: node_mode(node),
        st_size: size.min(i64::MAX as u64) as i64,
        st_blksize: i64::from(BLOCK_SIZE),
        ..LinuxStat::default()
    };
    let mut bytes = [0_u8; LINUX_STAT_SIZE];
    bytes.copy_from_slice(struct_bytes(&stat));
    bytes
}

pub fn node_statx(node: ProcNode, caller_pid: u64, size: u64) -> [u8; LINUX_STATX_SIZE] {
    let statx = LinuxStatx {
        stx_mask: 0x7ff,
        stx_blksize: BLOCK_SIZE,
        stx_nlink: node_nlink(node),
        stx_mode: node_mode(node) as u16,
        stx_ino: node_inode(node, caller_pid),
        stx_size: size,
        ..LinuxStatx::default()
    };
    let mut bytes = [0_u8; LINUX_STATX_SIZE];
    bytes.copy_from_slice(struct_bytes(&statx));
    bytes
}

/// Stat of the namespace object a `ns/<kind>` link resolves to (an nsfs
/// regular file whose inode number is the namespace id).
pub fn ns_target_stat(index: usize) -> [u8; LINUX_STAT_SIZE] {
    let stat = LinuxStat {
        st_ino: NS_LINKS[index].1,
        st_nlink: 1,
        st_mode: REG_READONLY_MODE,
        st_blksize: i64::from(BLOCK_SIZE),
        ..LinuxStat::default()
    };
    let mut bytes = [0_u8; LINUX_STAT_SIZE];
    bytes.copy_from_slice(struct_bytes(&stat));
    bytes
}

pub fn ns_target_statx(index: usize) -> [u8; LINUX_STATX_SIZE] {
    let statx = LinuxStatx {
        stx_mask: 0x7ff,
        stx_blksize: BLOCK_SIZE,
        stx_nlink: 1,
        stx_mode: REG_READONLY_MODE as u16,
        stx_ino: NS_LINKS[index].1,
        ..LinuxStatx::default()
    };
    let mut bytes = [0_u8; LINUX_STATX_SIZE];
    bytes.copy_from_slice(struct_bytes(&statx));
    bytes
}

fn struct_bytes<T>(value: &T) -> &[u8] {
    // SAFETY: only `#[repr(C)]` plain-data wire structs are passed in.
    unsafe { core::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::normalize_absolute_path;

    #[test]
    fn proc_root_and_foreign_paths_are_not_handled_here() {
        assert_eq!(lookup("/proc", 7), None);
        assert_eq!(lookup("/procfs/x", 7), None);
        assert_eq!(lookup("/etc/passwd", 7), None);
    }

    #[test]
    fn self_and_own_pid_resolve() {
        assert_eq!(lookup("/proc/self", 7), Some(Ok(ProcNode::SelfLink)));
        assert_eq!(lookup("/proc/self/exe", 7), Some(Ok(ProcNode::ExeLink)));
        assert_eq!(lookup("/proc/7", 7), Some(Ok(ProcNode::PidDir)));
        assert_eq!(lookup("/proc/7/exe", 7), Some(Ok(ProcNode::ExeLink)));
    }

    #[test]
    fn other_or_malformed_pids_are_enoent() {
        assert_eq!(lookup("/proc/8", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/8/exe", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/07/exe", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/+7", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/1/exe", 0), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/meminfo", 7), Some(Ok(ProcNode::MeminfoFile)));
        assert_eq!(
            lookup("/proc/filesystems", 7),
            Some(Ok(ProcNode::FilesystemsFile))
        );
        assert_eq!(lookup("/proc/mounts", 7), Some(Ok(ProcNode::MountsFile)));
        assert_eq!(
            lookup("/proc/self/mounts", 7),
            Some(Ok(ProcNode::MountsFile))
        );
        assert_eq!(lookup("/proc/7/mounts", 7), Some(Ok(ProcNode::MountsFile)));
        assert_eq!(lookup("/proc/cpuinfo", 7), Some(Ok(ProcNode::CpuinfoFile)));
        assert_eq!(
            lookup("/proc/sys/fs/inotify/max_user_watches", 7),
            Some(Ok(ProcNode::InotifySysctl(InotifySysctlKind::MaxUserWatches)))
        );
        assert_eq!(
            lookup("/proc/8/oom_score_adj", 7),
            Some(Ok(ProcNode::Kernel(ProcKernelNode::OomScoreAdj, 8)))
        );
        assert_eq!(
            lookup("/proc/8/task", 7),
            Some(Ok(ProcNode::Kernel(ProcKernelNode::TaskDir, 8)))
        );
        assert_eq!(
            lookup("/proc/7/task", 7),
            Some(Ok(ProcNode::Kernel(ProcKernelNode::TaskDir, 0)))
        );
        assert_ne!(kernel_only_delegate(ProcNode::Kernel(ProcKernelNode::TaskDir, 8)), None);
        assert_ne!(open_delegate_for_flags(ProcNode::Kernel(ProcKernelNode::TaskDir, 8), 0), None);
        assert_ne!(kernel_only_delegate(ProcNode::Kernel(ProcKernelNode::OomScoreAdj, 8)), None);
        assert_ne!(open_delegate_for_flags(ProcNode::Kernel(ProcKernelNode::OomScoreAdj, 8), 0), None);
        assert_eq!(open_delegate_for_flags(ProcNode::Kernel(ProcKernelNode::OomScoreAdj, 0), 0), None);
        let cpuinfo = format_cpuinfo_from_spec(
            0b101,
            &CpuInfoSpec {
                vendor_id: String::from("GenuineIntel"),
                cpu_family: 6,
                model: 85,
                model_name: String::from("Test Xeon"),
                stepping: 4,
                flags: String::from("fpu sse sse2 lm"),
                clflush_size: 64,
                phys_bits: 40,
                virt_bits: 48,
            },
        );
        let text = core::str::from_utf8(&cpuinfo).unwrap();
        assert!(text.contains("processor\t: 0\n"));
        assert!(text.contains("processor\t: 2\n"));
        assert!(!text.contains("processor\t: 1\n"));
        assert!(text.contains("siblings\t: 2\n"));
        assert_eq!(
            format_inotify_sysctl(InotifySysctlKind::MaxUserWatches),
            format!("{}\n", crate::inotify::MAX_USER_WATCHES).into_bytes()
        );
        assert_eq!(lookup("/proc/self/exe/x", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/self/mem", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/self/fd/abc", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/self/fd/03", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/self/fd/3/x", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/self/task/9/maps", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/self/ns/bogus", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/8/maps", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/8/fd/1", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/8/task/8/maps", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/8/task/x/stat", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/8/task/08", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/8/ns/net", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/self/a/b/c/d/e", 7), Some(Err(ENOENT)));
    }

    #[test]
    fn other_pid_task_tid_nodes_resolve_with_the_pid_in_the_number() {
        let packed = |tid| abi_procfs::pack_task_number(8, tid).unwrap();
        let k = |node, n| Some(Ok(ProcNode::Kernel(node, n)));
        assert_eq!(lookup("/proc/8/task/9", 7), k(ProcKernelNode::TaskTidDir, packed(9)));
        assert_eq!(lookup("/proc/8/task/9/stat", 7), k(ProcKernelNode::TaskStat, packed(9)));
        assert_eq!(lookup("/proc/8/task/9/comm", 7), k(ProcKernelNode::TaskComm, packed(9)));
        assert_eq!(lookup("/proc/8/task/9/status", 7), k(ProcKernelNode::TaskStatus, packed(9)));
        // The caller's own pid spelled numerically keeps the unqualified tid.
        assert_eq!(lookup("/proc/7/task/9/stat", 7), k(ProcKernelNode::TaskStat, 9));
        // A pid or tid that cannot be packed cannot name a thread.
        assert_eq!(lookup("/proc/8/task/268435456/stat", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/0/task/9", 7), Some(Err(ENOENT)));
        // Directory/stat/access go to Ring0 (tid-in-pid check); read-only
        // opens of the files are formatted in vfsd from raw facts.
        let stat = ProcNode::Kernel(ProcKernelNode::TaskStat, packed(9));
        assert_ne!(kernel_only_delegate(stat), None);
        assert_eq!(open_delegate_for_flags(stat, 0), None);
        let dir = ProcNode::Kernel(ProcKernelNode::TaskTidDir, packed(9));
        assert_ne!(open_delegate_for_flags(dir, 0), None);
        // Writing another process's thread comm is refused by Ring0 (EACCES).
        let comm = ProcNode::Kernel(ProcKernelNode::TaskComm, packed(9));
        assert_eq!(abi_procfs::unpack_task_number(packed(9)), (8, 9));
        // Inodes match what Ring0 reports for `/proc/8/task/9/...`.
        assert_eq!(
            abi_procfs::node_inode(7, ProcKernelNode::TaskStat, packed(9)),
            abi_procfs::node_inode(8, ProcKernelNode::TaskStat, 9)
        );
        let mut path = String::new();
        abi_procfs::write_node_path(&mut path, 7, ProcKernelNode::TaskComm, packed(9)).unwrap();
        assert_eq!(path, "/proc/8/task/9/comm");
        let _ = comm;
    }

    #[test]
    fn kernel_fact_nodes_resolve_for_the_caller_only() {
        let k = |node, n| Some(Ok(ProcNode::Kernel(node, n)));
        for (name, node) in SELF_FILE_NODES {
            assert_eq!(lookup(&format!("/proc/self/{name}"), 7), k(node, 0));
            assert_eq!(lookup(&format!("/proc/7/{name}"), 7), k(node, 0));
        }
        assert_eq!(lookup("/proc/self/fd", 7), k(ProcKernelNode::FdDir, 0));
        assert_eq!(lookup("/proc/7/fd/12", 7), k(ProcKernelNode::FdLink, 12));
        assert_eq!(lookup("/proc/self/task", 7), k(ProcKernelNode::TaskDir, 0));
        assert_eq!(
            lookup("/proc/self/task/41", 7),
            k(ProcKernelNode::TaskTidDir, 41)
        );
        assert_eq!(
            lookup("/proc/self/task/41/stat", 7),
            k(ProcKernelNode::TaskStat, 41)
        );
        assert_eq!(
            lookup("/proc/self/task/41/comm", 7),
            k(ProcKernelNode::TaskComm, 41)
        );
        assert_eq!(
            lookup("/proc/self/task/41/status", 7),
            k(ProcKernelNode::TaskStatus, 41)
        );
        assert_eq!(lookup("/proc/self/ns", 7), Some(Ok(ProcNode::NsDir)));
        assert!(matches!(
            lookup("/proc/self/ns/net", 7),
            Some(Ok(ProcNode::NsLink(_)))
        ));
    }

    #[test]
    fn delegation_is_open_for_files_and_total_for_kernel_only_subtrees() {
        let maps = lookup("/proc/self/maps", 7).unwrap().unwrap();
        let fd = lookup("/proc/self/fd/4", 7).unwrap().unwrap();
        let pid_dir = lookup("/proc/self/fd", 7).unwrap().unwrap();
        assert_eq!(kernel_only_delegate(maps), None);
        assert_eq!(
            // A writable open of a Ring3-formatted node is completed by Ring0.
            abi_procfs::decode_delegate(open_delegate_for_flags(maps, 1).unwrap()),
            Some((ProcKernelNode::Maps, 0))
        );
        assert_eq!(
            abi_procfs::decode_delegate(kernel_only_delegate(fd).unwrap()),
            Some((ProcKernelNode::FdLink, 4))
        );
        assert!(kernel_only_delegate(pid_dir).is_some());
        assert_eq!(open_delegate_for_flags(ProcNode::PidDir, 1), None);
        assert_eq!(open_delegate_for_flags(ProcNode::MountsFile, 1), None);
    }

    #[test]
    fn delegated_open_flag_rules() {
        let maps = ProcNode::Kernel(ProcKernelNode::Maps, 0);
        let fd = ProcNode::Kernel(ProcKernelNode::FdLink, 3);
        let dir = ProcNode::Kernel(ProcKernelNode::FdDir, 0);
        assert_eq!(delegated_open_errno(maps, 0), None);
        assert_eq!(delegated_open_errno(maps, 0o2_000_000), None); // O_CLOEXEC
        assert_eq!(delegated_open_errno(maps, 1), Some(EACCES));
        assert_eq!(delegated_open_errno(maps, 2), Some(EACCES));
        assert_eq!(delegated_open_errno(maps, O_TRUNC), Some(EACCES));
        assert_eq!(delegated_open_errno(maps, O_DIRECTORY), Some(ENOTDIR));
        assert_eq!(delegated_open_errno(dir, O_DIRECTORY), None);
        assert_eq!(delegated_open_errno(fd, O_NOFOLLOW), Some(ELOOP));
        assert_eq!(delegated_open_errno(fd, 0), None);
        assert_eq!(delegated_open_errno(ProcNode::PidDir, 1), None);

        for writable in [
            ProcNode::Kernel(ProcKernelNode::Comm, 0),
            ProcNode::Kernel(ProcKernelNode::TaskComm, 7),
            ProcNode::Kernel(ProcKernelNode::OomScoreAdj, 0),
        ] {
            assert_eq!(delegated_open_errno(writable, 0), None);
            assert_eq!(delegated_open_errno(writable, 1), None);
            assert_eq!(delegated_open_errno(writable, 2), None);
            assert_eq!(delegated_open_errno(writable, 1 | O_TRUNC), None);
            assert_eq!(delegated_open_errno(writable, 1 | O_CREAT | O_TRUNC), None);
            assert_eq!(delegated_open_errno(writable, 1 | O_CREAT | O_EXCL), Some(EEXIST));
            assert_eq!(delegated_open_errno(writable, O_DIRECTORY), Some(ENOTDIR));
        }
    }

    #[test]
    fn pid_dir_and_ns_listings_are_sorted_and_typed() {
        let entries = pid_dir_entries();
        let names: Vec<&str> = entries.iter().map(|(name, _)| *name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        let kind = |wanted: &str| entries.iter().find(|(n, _)| *n == wanted).map(|(_, t)| *t);
        assert_eq!(kind("maps"), Some(DT_REG));
        assert_eq!(kind("fd"), Some(DT_DIR));
        assert_eq!(kind("task"), Some(DT_DIR));
        assert_eq!(kind("ns"), Some(DT_DIR));
        assert_eq!(kind("exe"), Some(DT_LNK));
        assert_eq!(kind("mounts"), Some(DT_REG));
        assert_eq!(kind("oom_score_adj"), Some(DT_REG));
        assert_eq!(kind("mountinfo"), Some(DT_REG));
        assert_eq!(kind("cgroup"), Some(DT_REG));
        assert_eq!(entries.len(), 7 + SELF_FILE_NODES.len());
        let ns = ns_dir_entries();
        assert_eq!(ns.len(), NS_LINKS.len());
        assert!(ns.iter().all(|(_, t)| *t == DT_LNK));
    }

    #[test]
    fn mountinfo_cgroup_and_sys_kernel_nodes() {
        assert_eq!(lookup("/proc/self/mountinfo", 7), Some(Ok(ProcNode::MountInfoFile)));
        assert_eq!(lookup("/proc/7/cgroup", 7), Some(Ok(ProcNode::CgroupFile)));
        assert_eq!(lookup("/proc/8/cgroup", 7), Some(Err(ENOENT)));
        assert_eq!(lookup("/proc/sys/kernel", 7), Some(Ok(ProcNode::SysKernelDir)));
        assert_eq!(
            lookup("/proc/sys/kernel/osrelease", 7),
            Some(Ok(ProcNode::SysKernelFile(SysKernelKind::OsRelease)))
        );
        assert_eq!(lookup("/proc/sys/kernel/pid_max", 7), Some(Err(ENOENT)));
        assert!(is_virtual_file(ProcNode::MountInfoFile));
        assert_eq!(format_cgroup(), b"0::/\n");
        assert_eq!(format_sys_kernel(SysKernelKind::OsType), b"RustOS\n");
        assert!(proc_sys_dir_children("/proc/sys/kernel").is_some());
        let mounts = [crate::mount_table::MountInfo { mount_point: "/", fs_type: "vfat", read_only: false }];
        let text = String::from_utf8(format_mountinfo(&mounts)).unwrap();
        let first = text.lines().next().unwrap();
        assert_eq!(first, "1 1 0:1 / / rw - vfat boot rw");
        assert!(text.contains("2 1 0:2 / /dev rw,nosuid - devtmpfs devtmpfs rw\n"));
        assert!(text.contains(" /proc ro,nosuid,nodev,noexec - proc proc ro\n"));
        for line in text.lines() {
            assert!(line.split(' ').count() >= 10, "{line}");
        }
    }

    #[test]
    fn ns_links_read_back_as_kind_and_constant_id() {
        let index = NS_LINKS.iter().position(|(n, _)| *n == "net").unwrap();
        let target = link_target(ProcNode::NsLink(index), 7, b"").unwrap();
        assert_eq!(target, format!("net:[{}]", NS_LINKS[index].1).into_bytes());
        // The nsfs target is a regular file whose inode is the namespace id.
        let stat = ns_target_stat(index);
        let ino = u64::from_le_bytes(stat[8..16].try_into().unwrap());
        assert_eq!(ino, NS_LINKS[index].1);
        let mode = u32::from_le_bytes(stat[24..28].try_into().unwrap());
        assert_eq!(mode & 0o170_000, S_IFREG);
        // Same id for every caller pid: there is one namespace per kind.
        assert_eq!(
            link_target(ProcNode::NsLink(index), 99, b"").unwrap(),
            target
        );
    }

    #[test]
    fn kernel_nodes_stat_as_readonly_size_zero_files() {
        let maps = ProcNode::Kernel(ProcKernelNode::Maps, 0);
        let stat = node_stat(maps, 7, 0);
        let mode = u32::from_le_bytes(stat[24..28].try_into().unwrap());
        assert_eq!(mode, S_IFREG | 0o444);
        let size = i64::from_le_bytes(stat[48..56].try_into().unwrap());
        assert_eq!(size, 0);
        let fd_dir = node_stat(ProcNode::Kernel(ProcKernelNode::FdDir, 0), 7, 0);
        assert_eq!(
            u32::from_le_bytes(fd_dir[24..28].try_into().unwrap()) & 0o170_000,
            S_IFDIR
        );
        // Distinct nodes and numbers get distinct inodes.
        let ino = |n: ProcNode| u64::from_le_bytes(node_stat(n, 7, 0)[8..16].try_into().unwrap());
        assert_ne!(ino(maps), ino(ProcNode::Kernel(ProcKernelNode::Smaps, 0)));
        assert_ne!(
            ino(ProcNode::Kernel(ProcKernelNode::TaskStat, 8)),
            ino(ProcNode::Kernel(ProcKernelNode::TaskStat, 9))
        );
    }

    #[test]
    fn meminfo_filesystems_mounts_and_sys_format() {
        let mem = String::from_utf8(format_meminfo(&MemInfoSnapshot {
            mem_total_bytes: 512 * 1024 * 1024,
            mem_free_bytes: 256 * 1024 * 1024,
            buffers_bytes: 0,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
        }))
        .unwrap();
        assert!(mem.contains("MemTotal:         524288 kB\n"));
        assert!(mem.contains("MemFree:          262144 kB\n"));
        assert!(mem.contains("MemAvailable:     262144 kB\n"));
        assert!(mem.contains("SwapTotal:             0 kB\n"));

        let fs = core::str::from_utf8(format_filesystems()).unwrap();
        assert!(fs.contains("nodev\tsysfs\n"));
        assert!(fs.contains("nodev\tproc\n"));
        assert!(fs.contains("\tvfat\n"));

        let mounts_no_boot = String::from_utf8(format_mounts(&[])).unwrap();
        assert!(!mounts_no_boot.contains("vfat"));
        assert!(mounts_no_boot.contains("proc /proc proc"));
        assert!(mounts_no_boot.contains("sysfs /sys sysfs"));
        use crate::mount_table::MountInfo;
        let info = |mount_point, fs_type, read_only| MountInfo {
            mount_point,
            fs_type,
            read_only,
        };
        let live = [
            info("/", "vfat", true),
            info("/partitions/C", "vfat", false),
            info("/dev/shm", "tmpfs", false),
            info("/run", "tmpfs", false),
            info("/tmp", "tmpfs", false),
        ];
        let mounts = String::from_utf8(format_mounts(&live)).unwrap();
        assert!(mounts.starts_with("boot / vfat ro 0 0\ndata /partitions/C vfat rw 0 0\n"));
        assert!(mounts.contains("tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"));
        assert!(mounts.contains("tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"));
        assert!(mounts.contains("tmpfs /run tmpfs rw,nosuid,nodev 0 0\n"));
        assert_eq!(mounts.matches("vfat").count(), 2);

        assert_eq!(
            sys_dir_children("/sys"),
            Some(&["bus", "class", "dev", "devices", "fs", "kernel"][..])
        );
        assert_eq!(sys_dir_children("/sys/devices"), Some(&["system"][..]));
        assert_eq!(
            sys_dir_children("/sys/devices/system/cpu"),
            Some(&["online", "possible", "present"][..])
        );
        assert_eq!(sys_dir_children("/sys/kernel"), Some(&[][..]));
        assert_eq!(sys_dir_children("/sys/nonexistent"), None);
        assert_eq!(
            sys_virtual_file("/sys/devices/system/cpu/online"),
            Some(SysFile::CpuOnline)
        );
        assert_eq!(sys_virtual_file("/sys/devices/system/cpu"), None);
        assert_eq!(format_cpulist(0b1), b"0\n");
        assert_eq!(format_cpulist(0b1111), b"0-3\n");
        assert_eq!(format_cpulist(0b1101), b"0,2-3\n");
        assert_eq!(lookup("/proc/uptime", 7), Some(Ok(ProcNode::UptimeFile)));
        assert_eq!(format_uptime(12_340_000_000), b"12.34 0.00\n");

        let stat = node_stat(ProcNode::MeminfoFile, 7, mem.len() as u64);
        let mode = u32::from_le_bytes(stat[24..28].try_into().unwrap());
        assert_eq!(mode & 0o170_000, S_IFREG);
    }

    #[test]
    fn canonicalization_removes_slash_and_dotdot_tricks() {
        let norm = |p: &str| normalize_absolute_path("/", p).unwrap();
        assert_eq!(
            lookup(&norm("/proc/self/exe/"), 7),
            Some(Ok(ProcNode::ExeLink))
        );
        assert_eq!(
            lookup(&norm("/proc//self//exe"), 7),
            Some(Ok(ProcNode::ExeLink))
        );
        assert_eq!(
            lookup(&norm("/proc/./7/../self/exe"), 7),
            Some(Ok(ProcNode::ExeLink))
        );
        // `..` out of the caller's directory lands on another pid or outside.
        assert_eq!(lookup(&norm("/proc/self/../8/exe"), 7), Some(Err(ENOENT)));
        assert_eq!(lookup(&norm("/proc/self/../../etc"), 7), None);
        assert_eq!(lookup(&norm("/proc/self/.."), 7), None);
    }

    #[test]
    fn link_targets() {
        assert_eq!(link_target(ProcNode::SelfLink, 4242, b"").unwrap(), b"4242");
        assert_eq!(link_target(ProcNode::SelfLink, 0, b"").unwrap(), b"0");
        assert_eq!(
            link_target(ProcNode::ExeLink, 7, b"/apps/chrome/chrome").unwrap(),
            b"/apps/chrome/chrome"
        );
        assert_eq!(link_target(ProcNode::ExeLink, 7, b"chrome"), Err(ENOENT));
        assert_eq!(link_target(ProcNode::ExeLink, 7, b""), Err(ENOENT));
        assert!(link_target(ProcNode::PidDir, 7, b"/x").is_err());
    }

    #[test]
    fn attached_path_is_bounded_and_nul_terminated() {
        let mut payload = [0_u8; 16];
        payload[..4].copy_from_slice(b"/a/b");
        assert_eq!(attached_exec_path(&payload, 16), b"/a/b");
        assert_eq!(attached_exec_path(&payload, 2), b"/a");
        assert_eq!(attached_exec_path(&payload, 0), b"");
        assert_eq!(attached_exec_path(&payload, 999), b"/a/b");
    }

    #[test]
    fn stat_reports_symlink_and_directory_modes() {
        let stat = node_stat(ProcNode::ExeLink, 7, 19);
        let mode = u32::from_le_bytes(stat[24..28].try_into().unwrap());
        assert_eq!(mode & 0o170_000, S_IFLNK);
        let size = i64::from_le_bytes(stat[48..56].try_into().unwrap());
        assert_eq!(size, 19);
        let dir = node_stat(ProcNode::PidDir, 7, 0);
        let mode = u32::from_le_bytes(dir[24..28].try_into().unwrap());
        assert_eq!(mode & 0o170_000, S_IFDIR);
        let sx = node_statx(ProcNode::SelfLink, 7, 1);
        assert_eq!(
            u32::from(u16::from_le_bytes(sx[28..30].try_into().unwrap())) & 0o170_000,
            S_IFLNK
        );
    }
}
