//! Virtual `/`, `/dev/{null,zero,urandom,random,full}`, `/proc`, and `/sys`
//! handling in Ring 0. Non-emulated `/dev/*` nodes (e.g. `/dev`, `/dev/dri*`,
//! `/dev/input*`) return `None` so callers forward them cleanly to `vfsd`/`devmgrd`.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustos_user_abi::procfs::{self as abi_procfs, ProcKernelNode};

use super::super::service_ops::process_time::monotonic_timespec;
use super::super::service_ops::proc_identity;
use super::super::{linux_abi, multitask, LINUX_ENOENT, LINUX_ENOTDIR};
use super::early_image;
use super::types::{
    makedev, path_inode, VfsDirEntry, VfsMeta, VfsNodeKind, VfsStatFs, VfsTimestamp,
    LINUX_ELOOP, LINUX_ENOSPC, MOUNT_DEV, MOUNT_PROC, MOUNT_ROOT, MOUNT_SYS, NAME_MAX_BYTES,
    PROC_SUPER_MAGIC, RAMFS_MAGIC, SYSFS_MAGIC,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VirtualDevKind {
    Null,
    Zero,
    Full,
    Random,
    Urandom,
}

impl VirtualDevKind {
    /// Nodes the kernel serves itself; every other device node is vfsd's.
    const NODES: [(&'static str, Self); 5] = [
        ("/dev/null", Self::Null),
        ("/dev/zero", Self::Zero),
        ("/dev/full", Self::Full),
        ("/dev/random", Self::Random),
        ("/dev/urandom", Self::Urandom),
    ];

    pub fn from_path(abs: &str) -> Option<Self> {
        Self::NODES.iter().find(|(path, _)| *path == abs).map(|(_, kind)| *kind)
    }

    pub const fn minor(self) -> u32 {
        match self {
            Self::Null => 3,
            Self::Zero => 5,
            Self::Full => 7,
            Self::Random => 8,
            Self::Urandom => 9,
        }
    }

    pub fn meta(self, abs: &str) -> VfsMeta {
        let now = VfsTimestamp::now();
        VfsMeta {
            ino: path_inode(MOUNT_DEV, abs),
            kind: VfsNodeKind::CharDevice,
            mode: 0o666,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: 0,
            blksize: 4096,
            blocks: 0,
            rdev: makedev(1, self.minor()),
            atime: now,
            mtime: now,
            ctime: now,
            dev_major: 0,
            dev_minor: MOUNT_DEV as u32,
        }
    }

    pub fn read(self, buf: &mut [u8]) -> Result<usize, i64> {
        match self {
            Self::Null => Ok(0),
            Self::Zero | Self::Full => {
                buf.fill(0);
                Ok(buf.len())
            }
            Self::Random | Self::Urandom => {
                nucleus_core::util::random::Random::new().fill_bytes(buf);
                Ok(buf.len())
            }
        }
    }

    pub fn write(self, buf: &[u8]) -> Result<usize, i64> {
        match self {
            Self::Full => Err(LINUX_ENOSPC),
            Self::Null | Self::Zero | Self::Random | Self::Urandom => Ok(buf.len()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VirtualSysNode {
    RootDir,
    ClassDir,
    DevicesDir,
    DevicesSystemDir,
    DevicesSystemCpuDir,
    FsDir,
    KernelDir,
    CpuOnline,
    CpuPossible,
    CpuPresent,
}

pub fn lookup_sys(abs: &str) -> Option<VirtualSysNode> {
    Some(match abs {
        "/sys" => VirtualSysNode::RootDir,
        "/sys/class" => VirtualSysNode::ClassDir,
        "/sys/devices" => VirtualSysNode::DevicesDir,
        "/sys/devices/system" => VirtualSysNode::DevicesSystemDir,
        "/sys/devices/system/cpu" => VirtualSysNode::DevicesSystemCpuDir,
        "/sys/fs" => VirtualSysNode::FsDir,
        "/sys/kernel" => VirtualSysNode::KernelDir,
        "/sys/devices/system/cpu/online" => VirtualSysNode::CpuOnline,
        "/sys/devices/system/cpu/possible" => VirtualSysNode::CpuPossible,
        "/sys/devices/system/cpu/present" => VirtualSysNode::CpuPresent,
        _ => return None,
    })
}

pub fn sys_meta(abs: &str, node: VirtualSysNode) -> VfsMeta {
    let now = VfsTimestamp::now();
    let is_dir = !matches!(
        node,
        VirtualSysNode::CpuOnline | VirtualSysNode::CpuPossible | VirtualSysNode::CpuPresent
    );
    let bytes_len = if is_dir {
        0
    } else {
        sys_file_bytes(node).len() as u64
    };
    VfsMeta {
        ino: path_inode(MOUNT_SYS, abs),
        kind: if is_dir {
            VfsNodeKind::Directory
        } else {
            VfsNodeKind::Regular
        },
        mode: if is_dir { 0o555 } else { 0o444 },
        nlink: if is_dir { 2 } else { 1 },
        uid: 0,
        gid: 0,
        size: bytes_len,
        blksize: 4096,
        blocks: 0,
        rdev: 0,
        atime: now,
        mtime: now,
        ctime: now,
        dev_major: 0,
        dev_minor: MOUNT_SYS as u32,
    }
}

pub fn sys_dir_entries(node: VirtualSysNode) -> Option<Vec<VfsDirEntry>> {
    let children: &[(&str, &str, bool)] = match node {
        VirtualSysNode::RootDir => &[
            ("bus", "/sys/bus", true),
            ("class", "/sys/class", true),
            ("dev", "/sys/dev", true),
            ("devices", "/sys/devices", true),
            ("fs", "/sys/fs", true),
            ("kernel", "/sys/kernel", true),
        ],
        VirtualSysNode::DevicesDir => &[("system", "/sys/devices/system", true)],
        VirtualSysNode::DevicesSystemDir => &[("cpu", "/sys/devices/system/cpu", true)],
        VirtualSysNode::DevicesSystemCpuDir => &[
            ("online", "/sys/devices/system/cpu/online", false),
            ("possible", "/sys/devices/system/cpu/possible", false),
            ("present", "/sys/devices/system/cpu/present", false),
        ],
        VirtualSysNode::ClassDir | VirtualSysNode::FsDir | VirtualSysNode::KernelDir => &[],
        VirtualSysNode::CpuOnline | VirtualSysNode::CpuPossible | VirtualSysNode::CpuPresent => {
            return None;
        }
    };
    Some(
        children
            .iter()
            .map(|&(name, path, is_dir)| VfsDirEntry {
                name: String::from(name),
                ino: path_inode(MOUNT_SYS, path),
                kind: if is_dir {
                    VfsNodeKind::Directory
                } else {
                    VfsNodeKind::Regular
                },
            })
            .collect(),
    )
}

pub fn sys_file_bytes(node: VirtualSysNode) -> Vec<u8> {
    let mask = kernel_hal::api::cpu::admitted_online_mask().max(1);
    match node {
        VirtualSysNode::CpuOnline
        | VirtualSysNode::CpuPossible
        | VirtualSysNode::CpuPresent => format_cpulist(mask),
        _ => Vec::new(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VirtualProcNode {
    ProcRoot,
    SelfLink,
    CpuinfoFile,
    MeminfoFile,
    FilesystemsFile,
    MountsFile,
    UptimeFile,
    SysDir,
    SysKernelDir,
    SysKernelOsType,
    SysKernelOsRelease,
    SysKernelHostname,
    SysFsDir,
    SysFsInotifyDir,
    InotifyMaxQueuedEvents,
    InotifyMaxUserInstances,
    InotifyMaxUserWatches,
    PidDir(u64),
    ExeLink(u64),
    MountInfoFile(u64),
    PidMountsFile(u64),
    CgroupFile(u64),
    NsDir(u64),
    NsLink(u64, usize),
    KernelDelegate { target_pid: u64, node: ProcKernelNode, number: u64 },
}

fn parse_decimal_id(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub fn lookup_proc(abs: &str, caller_pid: u64) -> Option<VirtualProcNode> {
    if abs == "/proc" {
        return Some(VirtualProcNode::ProcRoot);
    }
    let rest = abs.strip_prefix("/proc/")?;
    let segs: Vec<&str> = rest.split('/').collect();
    if segs.iter().any(|s| s.is_empty()) {
        return None;
    }
    match segs.as_slice() {
        ["self"] => return Some(VirtualProcNode::SelfLink),
        ["cpuinfo"] => return Some(VirtualProcNode::CpuinfoFile),
        ["meminfo"] => return Some(VirtualProcNode::MeminfoFile),
        ["filesystems"] => return Some(VirtualProcNode::FilesystemsFile),
        ["mounts"] => return Some(VirtualProcNode::MountsFile),
        ["uptime"] => return Some(VirtualProcNode::UptimeFile),
        ["sys"] => return Some(VirtualProcNode::SysDir),
        ["sys", "kernel"] => return Some(VirtualProcNode::SysKernelDir),
        ["sys", "kernel", "ostype"] => return Some(VirtualProcNode::SysKernelOsType),
        ["sys", "kernel", "osrelease"] => return Some(VirtualProcNode::SysKernelOsRelease),
        ["sys", "kernel", "hostname"] => return Some(VirtualProcNode::SysKernelHostname),
        ["sys", "fs"] => return Some(VirtualProcNode::SysFsDir),
        ["sys", "fs", "inotify"] => return Some(VirtualProcNode::SysFsInotifyDir),
        ["sys", "fs", "inotify", "max_queued_events"] => {
            return Some(VirtualProcNode::InotifyMaxQueuedEvents);
        }
        ["sys", "fs", "inotify", "max_user_instances"] => {
            return Some(VirtualProcNode::InotifyMaxUserInstances);
        }
        ["sys", "fs", "inotify", "max_user_watches"] => {
            return Some(VirtualProcNode::InotifyMaxUserWatches);
        }
        _ => {}
    }

    let target_pid = parse_decimal_id(segs[0])?;
    if target_pid == 0
        || (target_pid != caller_pid && !multitask::any_visible_process(|p, _, _| p == target_pid))
    {
        return None;
    }
    let encoded_pid_num = if target_pid == caller_pid { 0 } else { target_pid };
    match &segs[1..] {
        [] => Some(VirtualProcNode::PidDir(target_pid)),
        ["exe"] => Some(VirtualProcNode::ExeLink(target_pid)),
        ["mounts"] => Some(VirtualProcNode::PidMountsFile(target_pid)),
        ["mountinfo"] => Some(VirtualProcNode::MountInfoFile(target_pid)),
        ["cgroup"] => Some(VirtualProcNode::CgroupFile(target_pid)),
        ["ns"] => Some(VirtualProcNode::NsDir(target_pid)),
        ["ns", kind] => {
            let idx = abi_procfs::NS_LINKS.iter().position(|(name, _)| name == kind)?;
            Some(VirtualProcNode::NsLink(target_pid, idx))
        }
        ["fd"] => Some(VirtualProcNode::KernelDelegate {
            target_pid,
            node: ProcKernelNode::FdDir,
            number: encoded_pid_num,
        }),
        ["fd", num_str] => {
            let fd_num = parse_decimal_id(num_str)?;
            if target_pid != caller_pid {
                return None;
            }
            Some(VirtualProcNode::KernelDelegate {
                target_pid,
                node: ProcKernelNode::FdLink,
                number: fd_num,
            })
        }
        ["task"] => Some(VirtualProcNode::KernelDelegate {
            target_pid,
            node: ProcKernelNode::TaskDir,
            number: encoded_pid_num,
        }),
        ["task", tid_str] => {
            let tid = parse_decimal_id(tid_str)?;
            Some(VirtualProcNode::KernelDelegate {
                target_pid,
                node: ProcKernelNode::TaskTidDir,
                number: tid,
            })
        }
        ["task", tid_str, leaf] => {
            let tid = parse_decimal_id(tid_str)?;
            let node = abi_procfs::TASK_FILE_NODES
                .iter()
                .find(|(name, _)| name == leaf)
                .map(|(_, node)| *node)?;
            Some(VirtualProcNode::KernelDelegate {
                target_pid,
                node,
                number: tid,
            })
        }
        [leaf] => {
            let node = abi_procfs::SELF_FILE_NODES
                .iter()
                .find(|(name, _)| name == leaf)
                .map(|(_, node)| *node)?;
            Some(VirtualProcNode::KernelDelegate {
                target_pid,
                node,
                number: encoded_pid_num,
            })
        }
        _ => None,
    }
}

pub fn proc_readlink(node: VirtualProcNode, caller_pid: u64) -> Result<String, i64> {
    match node {
        VirtualProcNode::SelfLink => Ok(format!("{caller_pid}")),
        VirtualProcNode::ExeLink(pid) => {
            let exec = if pid == caller_pid {
                multitask::with_current_user_process_state(|_, _, s| String::from(s.exec_path()))
            } else {
                multitask::with_process_state_by_pid(pid, |s| String::from(s.exec_path()))
            }
            .unwrap_or_default();
            if exec.starts_with('/') {
                Ok(exec)
            } else {
                Err(LINUX_ENOENT)
            }
        }
        VirtualProcNode::NsLink(_, idx) => {
            let (kind, id) = abi_procfs::NS_LINKS[idx];
            Ok(format!("{kind}:[{id}]"))
        }
        VirtualProcNode::KernelDelegate {
            node: ProcKernelNode::FdLink,
            number,
            ..
        } => {
            let aux = abi_procfs::encode_delegate(ProcKernelNode::FdLink, number);
            proc_identity::complete_readlink(aux).unwrap_or(Err(super::super::LINUX_EINVAL))
        }
        _ => Err(super::super::LINUX_EINVAL),
    }
}

pub fn proc_meta(abs: &str, node: VirtualProcNode, caller_pid: u64) -> VfsMeta {
    let now = VfsTimestamp::now();
    let (kind, mode, nlink, size, ino) = match node {
        VirtualProcNode::ProcRoot
        | VirtualProcNode::SysDir
        | VirtualProcNode::SysKernelDir
        | VirtualProcNode::SysFsDir
        | VirtualProcNode::SysFsInotifyDir
        | VirtualProcNode::PidDir(_)
        | VirtualProcNode::NsDir(_) => (
            VfsNodeKind::Directory,
            0o555,
            2,
            0,
            path_inode(MOUNT_PROC, abs),
        ),
        VirtualProcNode::SelfLink => (
            VfsNodeKind::Symlink,
            0o777,
            1,
            format!("{caller_pid}").len() as u64,
            path_inode(MOUNT_PROC, abs),
        ),
        VirtualProcNode::ExeLink(pid) => {
            let len = proc_readlink(node, caller_pid)
                .map(|s| s.len() as u64)
                .unwrap_or(0);
            (
                VfsNodeKind::Symlink,
                0o777,
                1,
                len,
                path_inode(MOUNT_PROC, &format!("/proc/{pid}/exe")),
            )
        }
        VirtualProcNode::NsLink(pid, idx) => {
            let (kind, id) = abi_procfs::NS_LINKS[idx];
            let len = format!("{kind}:[{id}]").len() as u64;
            (
                VfsNodeKind::Symlink,
                0o777,
                1,
                len,
                path_inode(MOUNT_PROC, &format!("/proc/{pid}/ns/{kind}")),
            )
        }
        VirtualProcNode::CpuinfoFile
        | VirtualProcNode::MeminfoFile
        | VirtualProcNode::FilesystemsFile
        | VirtualProcNode::MountsFile
        | VirtualProcNode::UptimeFile
        | VirtualProcNode::SysKernelOsType
        | VirtualProcNode::SysKernelOsRelease
        | VirtualProcNode::SysKernelHostname
        | VirtualProcNode::InotifyMaxQueuedEvents
        | VirtualProcNode::InotifyMaxUserInstances
        | VirtualProcNode::InotifyMaxUserWatches
        | VirtualProcNode::MountInfoFile(_)
        | VirtualProcNode::PidMountsFile(_)
        | VirtualProcNode::CgroupFile(_) => (
            VfsNodeKind::Regular,
            0o444,
            1,
            proc_virtual_bytes(node).len() as u64,
            path_inode(MOUNT_PROC, abs),
        ),
        VirtualProcNode::KernelDelegate {
            target_pid,
            node: knode,
            number,
        } => {
            let k = if knode.is_directory() {
                VfsNodeKind::Directory
            } else if knode.is_link() {
                VfsNodeKind::Symlink
            } else {
                VfsNodeKind::Regular
            };
            let m = if knode.is_link() {
                0o777
            } else if knode.is_directory() {
                0o555
            } else if knode.is_writable() {
                0o644
            } else {
                0o444
            };
            let ino = abi_procfs::node_inode(target_pid, knode, number);
            (k, m, if knode.is_directory() { 2 } else { 1 }, 0, ino)
        }
    };
    VfsMeta {
        ino,
        kind,
        mode,
        nlink,
        uid: 0,
        gid: 0,
        size,
        blksize: 4096,
        blocks: 0,
        rdev: 0,
        atime: now,
        mtime: now,
        ctime: now,
        dev_major: 0,
        dev_minor: MOUNT_PROC as u32,
    }
}

pub fn proc_dir_entries(node: VirtualProcNode, caller_pid: u64) -> Option<Vec<VfsDirEntry>> {
    let list: Vec<(&str, VfsNodeKind)> = match node {
        VirtualProcNode::ProcRoot => {
            let pid_str = format!("{caller_pid}");
            let mut entries = Vec::new();
            entries.push((String::from("cpuinfo"), VfsNodeKind::Regular));
            entries.push((String::from("filesystems"), VfsNodeKind::Regular));
            entries.push((String::from("meminfo"), VfsNodeKind::Regular));
            entries.push((String::from("mounts"), VfsNodeKind::Regular));
            entries.push((String::from("self"), VfsNodeKind::Symlink));
            entries.push((String::from("sys"), VfsNodeKind::Directory));
            entries.push((String::from("uptime"), VfsNodeKind::Regular));
            entries.push((pid_str, VfsNodeKind::Directory));
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            return Some(
                entries
                    .into_iter()
                    .map(|(name, kind)| {
                        let p = format!("/proc/{name}");
                        VfsDirEntry {
                            name,
                            ino: path_inode(MOUNT_PROC, &p),
                            kind,
                        }
                    })
                    .collect(),
            );
        }
        VirtualProcNode::SysDir => alloc::vec![
            ("fs", VfsNodeKind::Directory),
            ("kernel", VfsNodeKind::Directory),
        ],
        VirtualProcNode::SysKernelDir => alloc::vec![
            ("hostname", VfsNodeKind::Regular),
            ("osrelease", VfsNodeKind::Regular),
            ("ostype", VfsNodeKind::Regular),
        ],
        VirtualProcNode::SysFsDir => alloc::vec![("inotify", VfsNodeKind::Directory)],
        VirtualProcNode::SysFsInotifyDir => alloc::vec![
            ("max_queued_events", VfsNodeKind::Regular),
            ("max_user_instances", VfsNodeKind::Regular),
            ("max_user_watches", VfsNodeKind::Regular),
        ],
        VirtualProcNode::NsDir(pid) => {
            return Some(
                abi_procfs::NS_LINKS
                    .iter()
                    .map(|&(name, _)| VfsDirEntry {
                        name: String::from(name),
                        ino: path_inode(MOUNT_PROC, &format!("/proc/{pid}/ns/{name}")),
                        kind: VfsNodeKind::Symlink,
                    })
                    .collect(),
            );
        }
        VirtualProcNode::PidDir(pid) => {
            let mut entries: Vec<(String, VfsNodeKind)> = alloc::vec![
                (String::from("cgroup"), VfsNodeKind::Regular),
                (String::from("exe"), VfsNodeKind::Symlink),
                (String::from("fd"), VfsNodeKind::Directory),
                (String::from("mountinfo"), VfsNodeKind::Regular),
                (String::from("mounts"), VfsNodeKind::Regular),
                (String::from("ns"), VfsNodeKind::Directory),
                (String::from("task"), VfsNodeKind::Directory),
            ];
            for &(name, _) in &abi_procfs::SELF_FILE_NODES {
                entries.push((String::from(name), VfsNodeKind::Regular));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            return Some(
                entries
                    .into_iter()
                    .map(|(name, kind)| VfsDirEntry {
                        ino: path_inode(MOUNT_PROC, &format!("/proc/{pid}/{name}")),
                        name,
                        kind,
                    })
                    .collect(),
            );
        }
        _ => return None,
    };
    Some(
        list.into_iter()
            .map(|(name, kind)| VfsDirEntry {
                ino: path_inode(MOUNT_PROC, name),
                name: String::from(name),
                kind,
            })
            .collect(),
    )
}

pub fn proc_virtual_bytes(node: VirtualProcNode) -> Vec<u8> {
    match node {
        VirtualProcNode::CpuinfoFile => format_cpuinfo(),
        VirtualProcNode::MeminfoFile => format_meminfo(),
        VirtualProcNode::FilesystemsFile => {
            b"nodev\ttmpfs\nnodev\tproc\nnodev\tsysfs\nnodev\tramfs\n\tvfat\n".to_vec()
        }
        VirtualProcNode::MountsFile | VirtualProcNode::PidMountsFile(_) => {
            b"rootfs / rootfs rw 0 0\n\
              tmpfs /tmp tmpfs rw 0 0\n\
              tmpfs /dev/shm tmpfs rw 0 0\n\
              tmpfs /run tmpfs rw 0 0\n\
              proc /proc proc rw 0 0\n\
              sysfs /sys sysfs rw 0 0\n\
              vfat /partitions/C vfat rw 0 0\n"
                .to_vec()
        }
        VirtualProcNode::MountInfoFile(_) => b"1 1 0:1 / / ro - rootfs rootfs ro\n\
              2 1 0:2 / /tmp rw - tmpfs tmpfs rw\n\
              3 1 0:3 / /dev/shm rw - tmpfs tmpfs rw\n\
              4 1 0:4 / /run rw - tmpfs tmpfs rw\n\
              5 1 0:5 / /proc rw - proc proc rw\n\
              6 1 0:6 / /sys rw - sysfs sysfs rw\n\
              7 1 0:7 / /partitions/C rw - vfat /dev/vda rw\n"
            .to_vec(),
        VirtualProcNode::CgroupFile(_) => b"0::/\n".to_vec(),
        VirtualProcNode::UptimeFile => {
            let ts = monotonic_timespec();
            let cs = ((ts.tv_sec.max(0) as u64) * 100) + ((ts.tv_nsec.max(0) as u64) / 10_000_000);
            format!("{}.{:02} 0.00\n", cs / 100, cs % 100).into_bytes()
        }
        VirtualProcNode::SysKernelOsType => b"Linux\n".to_vec(),
        VirtualProcNode::SysKernelOsRelease => b"6.6.0-rustos\n".to_vec(),
        VirtualProcNode::SysKernelHostname => b"rustos\n".to_vec(),
        VirtualProcNode::InotifyMaxQueuedEvents => b"16384\n".to_vec(),
        VirtualProcNode::InotifyMaxUserInstances => b"128\n".to_vec(),
        VirtualProcNode::InotifyMaxUserWatches => b"8192\n".to_vec(),
        _ => Vec::new(),
    }
}

pub fn root_meta() -> VfsMeta {
    let now = VfsTimestamp::now();
    VfsMeta {
        ino: path_inode(MOUNT_ROOT, "/"),
        kind: VfsNodeKind::Directory,
        mode: 0o755,
        nlink: 8,
        uid: 0,
        gid: 0,
        size: 0,
        blksize: 4096,
        blocks: 0,
        rdev: 0,
        atime: now,
        mtime: now,
        ctime: now,
        dev_major: 0,
        dev_minor: MOUNT_ROOT as u32,
    }
}

static ROOT_DIR_ENTRIES_CACHE: spin::Once<Vec<VfsDirEntry>> = spin::Once::new();

pub fn with_root_dir_entries<R>(f: impl FnOnce(&[VfsDirEntry]) -> R) -> R {
    let cached = ROOT_DIR_ENTRIES_CACHE.call_once(|| {
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        if let Ok(Some(img_entries)) = early_image::dir_entries("/") {
            for e in img_entries {
                if seen.insert(e.name.clone()) {
                    entries.push(e);
                }
            }
        }
        for name in ["dev", "partitions", "proc", "run", "sys", "tmp"] {
            if seen.insert(String::from(name)) {
                entries.push(VfsDirEntry {
                    name: String::from(name),
                    ino: path_inode(MOUNT_ROOT, &format!("/{name}")),
                    kind: VfsNodeKind::Directory,
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries
    });
    f(cached.as_slice())
}

pub fn statfs_for_mount(mount_id: u64) -> VfsStatFs {
    let f_type = match mount_id {
        MOUNT_PROC => PROC_SUPER_MAGIC,
        MOUNT_SYS => SYSFS_MAGIC,
        MOUNT_ROOT => RAMFS_MAGIC,
        _ => super::types::TMPFS_MAGIC,
    };
    VfsStatFs {
        f_type,
        f_bsize: 4096,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_namelen: NAME_MAX_BYTES as i64,
        f_frsize: 4096,
        f_flags: 0,
    }
}

fn format_cpulist(mask: u64) -> Vec<u8> {
    let mut out = String::new();
    let mut bit = 0_u32;
    while bit < 64 {
        if (mask >> bit) & 1 == 0 {
            bit += 1;
            continue;
        }
        let start = bit;
        while bit + 1 < 64 && (mask >> (bit + 1)) & 1 != 0 {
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

fn format_meminfo() -> Vec<u8> {
    let total_kb = kernel_mm::api::phys::usable_bytes() / 1024;
    let free_kb = kernel_mm::api::phys::free_bytes() / 1024;
    format!(
        "MemTotal:       {:8} kB\n\
         MemFree:        {:8} kB\n\
         MemAvailable:   {:8} kB\n\
         Buffers:               0 kB\n\
         Cached:                0 kB\n\
         SwapTotal:             0 kB\n\
         SwapFree:              0 kB\n",
        total_kb, free_kb, free_kb,
    )
    .into_bytes()
}

fn format_cpuinfo() -> Vec<u8> {
    let mask = kernel_hal::api::cpu::admitted_online_mask().max(1);
    let cpu_count = mask.count_ones().max(1);
    let mut vendor_id = String::from("GenuineIntel");
    let mut cpu_family = 6_u32;
    let mut model = 0_u32;
    let mut stepping = 0_u32;
    let mut model_name = String::from("x86_64 CPU");
    #[cfg(target_arch = "x86_64")]
    {
        let leaf0 = core::arch::x86_64::__cpuid(0);
        let mut vendor = [0_u8; 12];
        vendor[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
        vendor[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());
        if let Ok(s) = core::str::from_utf8(&vendor) {
            vendor_id = String::from(s);
        }
        if leaf0.eax >= 1 {
            let leaf1 = core::arch::x86_64::__cpuid(1);
            stepping = leaf1.eax & 0xf;
            let bm = (leaf1.eax >> 4) & 0xf;
            let bf = (leaf1.eax >> 8) & 0xf;
            let em = (leaf1.eax >> 16) & 0xf;
            let ef = (leaf1.eax >> 20) & 0xff;
            cpu_family = if bf == 0xf { bf + ef } else { bf };
            model = if bf == 6 || bf == 0xf { (em << 4) | bm } else { bm };
        }
        let max_ext = core::arch::x86_64::__cpuid(0x8000_0000).eax;
        if max_ext >= 0x8000_0004 {
            let mut brand = [0_u8; 48];
            for i in 0..3_u32 {
                let l = core::arch::x86_64::__cpuid(0x8000_0002 + i);
                let b = (i as usize) * 16;
                brand[b..b + 4].copy_from_slice(&l.eax.to_le_bytes());
                brand[b + 4..b + 8].copy_from_slice(&l.ebx.to_le_bytes());
                brand[b + 8..b + 12].copy_from_slice(&l.ecx.to_le_bytes());
                brand[b + 12..b + 16].copy_from_slice(&l.edx.to_le_bytes());
            }
            let end = brand.iter().position(|&c| c == 0).unwrap_or(brand.len());
            if let Ok(s) = core::str::from_utf8(&brand[..end]) {
                let t = s.trim();
                if !t.is_empty() {
                    model_name = String::from(t);
                }
            }
        }
    }
    let mut out = String::new();
    for cpu in 0..64_u32 {
        if (mask >> cpu) & 1 == 0 {
            continue;
        }
        out.push_str(&format!(
            "processor\t: {cpu}\n\
             vendor_id\t: {vendor_id}\n\
             cpu family\t: {cpu_family}\n\
             model\t\t: {model}\n\
             model name\t: {model_name}\n\
             stepping\t: {stepping}\n\
             cpu MHz\t\t: 2400.000\n\
             cache size\t: 4096 KB\n\
             physical id\t: 0\n\
             siblings\t: {cpu_count}\n\
             core id\t\t: {cpu}\n\
             cpu cores\t: {cpu_count}\n\
             flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 syscall nx lm\n\
             bogomips\t: 4800.00\n\
             clflush size\t: 64\n\
             cache_alignment\t: 64\n\
             address sizes\t: 40 bits physical, 48 bits virtual\n\n"
        ));
    }
    let _ = (LINUX_ENOTDIR, LINUX_ELOOP, linux_abi::O_ACCMODE);
    out.into_bytes()
}
