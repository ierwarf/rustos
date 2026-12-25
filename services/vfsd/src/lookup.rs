//! Read-only preparation for an already mounted, immutable FAT root.
//!
//! The worker gets neither a reply capability nor a description. Its answer
//! (including a negative lookup) is evidence about one exact mounted source.
//! Only the receive owner can consume it, after revalidation. A symlink can
//! lead to an entirely different permission domain: retry the original path
//! on the ordinary resolver rather than normalising it or following it here.

use alloc::sync::Arc;
use rustos_user_abi::linux;
use rustos_user_abi::syscall::{
    VfsIpcRequest, VFS_IPC_OP_ACCESS, VFS_IPC_OP_FCNTL, VFS_IPC_OP_INOTIFY_INIT,
    VFS_IPC_OP_NEWFSTATAT, VFS_IPC_OP_OPENAT, VFS_IPC_OP_STATX,
};
use storage_core::fs::{FsError, FsMetadata, FsNodeKind, FsOpenOptions};

use crate::mount_table::{MountTable, ReadMapSupport};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountStamp {
    pub generation: u64,
    pub epoch: u64,
    pub proof: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub enum Prepared {
    ResolveInline,
    Error(i32),
    BootFile(u64),
    Mounted { metadata: FsMetadata, parent: u64 },
}

pub struct Candidate<'a> {
    request: &'a VfsIpcRequest,
    path: &'a str,
}

/// Check the wire shape before taking the storage gate. Absolute canonical
/// paths have no mutable cwd or dirfd dependency. The caller separately checks
/// authenticated identity, request refusal, and fresh description ownership.
pub fn candidate(request: &VfsIpcRequest) -> Option<Candidate<'_>> {
    const O_LARGEFILE: u64 = 0o100000;
    const READ_FLAGS: u64 = linux::O_CLOEXEC
        | linux::O_NONBLOCK
        | linux::O_DIRECTORY
        | linux::O_NOFOLLOW
        | linux::O_PATH
        | O_LARGEFILE;
    match request.op {
        VFS_IPC_OP_OPENAT if request.arg3 != 0 && request.arg0 & !READ_FLAGS == 0 => {}
        VFS_IPC_OP_NEWFSTATAT | VFS_IPC_OP_STATX if request.arg2 <= 1 => {}
        VFS_IPC_OP_ACCESS
            if request.arg0 & !7 == 0 && request.flags & !(0x200 | 0x100 | 0x1000) == 0 => {}
        _ => return None,
    }
    if request.remote_id != 0
        || !crate::vfs_request_flags_admitted(request.flags)
        || crate::linux_types::validate_vfs_request(request).is_err()
    {
        return None;
    }
    let path = core::str::from_utf8(&request.path[..request.path_len as usize]).ok()?;
    let rel = path.strip_prefix('/')?;
    if crate::path::path_has_virtual_metadata(path)
        || crate::drive_letters::is_drive_path(path)
        || rel.bytes().any(|b| b == 0 || b == b'\\')
        || rel.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    Some(Candidate { request, path })
}

pub struct Lookup {
    request: VfsIpcRequest,
    mount_id: u64,
    stamp: MountStamp,
    source: Arc<dyn ReadMapSupport>,
    ready: rustos_svc_runtime::park_mutex::ParkMutex<Option<Prepared>>,
}

impl Candidate<'_> {
    pub fn admit(self, mounts: &MountTable, stamp: MountStamp) -> Option<Lookup> {
        let (mount, _) = mounts.resolve(self.path)?;
        let caps = mount.volume.capabilities();
        if mount.mount_point != "/"
            || stamp.epoch == 0
            || mount.storage_epoch != stamp.epoch
            || caps.posix_nodes()
            || !caps.read_only
            || !mount.volume.is_immutable()
        {
            return None;
        }
        Some(Lookup {
            request: *self.request,
            mount_id: mount.id,
            stamp,
            source: mount.read_map_source.clone()?,
            ready: rustos_svc_runtime::park_mutex::ParkMutex::new(None),
        })
    }
}

impl Lookup {
    pub fn request(&self) -> &VfsIpcRequest {
        &self.request
    }

    pub fn path(&self) -> &str {
        core::str::from_utf8(&self.request.path[..self.request.path_len as usize]).unwrap_or("")
    }

    pub fn current(&self, mounts: &MountTable, stamp: MountStamp) -> bool {
        self.stamp == stamp
            && mounts.resolve(self.path()).is_some_and(|(mount, _)| {
                mount.storage_epoch == stamp.epoch
                    && mount.has_detached_read_source(self.mount_id, &self.source)
            })
    }

    /// An OPEN retry, its timeout cleanup CLOSE, and any other user of this
    /// exact token must never pass its publication. Other tokens do not wait.
    pub fn conflicts(&self, next: &VfsIpcRequest) -> bool {
        let id = self.request.arg3;
        self.request.op == VFS_IPC_OP_OPENAT
            && (next.remote_id == id
                || next.dirfd == id
                || (matches!(next.op, VFS_IPC_OP_OPENAT | VFS_IPC_OP_INOTIFY_INIT)
                    && next.arg3 == id)
                || (next.op == VFS_IPC_OP_FCNTL && next.arg2 == id))
    }

    /// The mutex protects only the private result handoff, never
    /// filesystem work, a broker call or notification. A superseded job has
    /// no receiver left; dropping its last Arc discards only private data.
    pub fn run(&self, boot_len: impl FnOnce(&str) -> Result<Option<u64>, i32>) {
        let result = self.prepare(boot_len).unwrap_or(Prepared::ResolveInline);
        *self.ready.lock() = Some(result);
    }

    pub fn take_ready(&self) -> Option<Prepared> {
        self.ready.lock().take()
    }

    fn prepare(&self, boot_len: impl FnOnce(&str) -> Result<Option<u64>, i32>) -> Option<Prepared> {
        let path = self.path();
        let rel = path.strip_prefix('/')?;
        // Longest-prefix resolution selected `/`: no ancestor is a memory
        // mount. Still prove every component is a directory and not a link.
        for (slash, _) in rel.match_indices('/') {
            match self.source.metadata_and_parent(&rel[..slash])? {
                Ok((meta, _)) if meta.kind == FsNodeKind::Directory => {}
                Ok((meta, _)) if meta.kind == FsNodeKind::Symlink => return None,
                Ok(_) => return Some(Prepared::Error(crate::ENOTDIR)),
                Err(err) => return Some(Prepared::Error(crate::map_fs_error(err))),
            }
        }
        let entry = if self.request.op == VFS_IPC_OP_OPENAT
            && self.request.arg0 & linux::O_DIRECTORY == 0
        {
            self.source
                .open_prepare_detailed(rel, FsOpenOptions::default())?
                .map(|opened| (opened.metadata, opened.parent_node_id))
        } else {
            self.source.metadata_and_parent(rel)?
        };
        // Follow/no-follow and cross-mount traversal both remain the original
        // resolver's responsibility. Only the last name may be boot-only.
        match entry {
            Ok((meta, _)) if meta.kind == FsNodeKind::Symlink => return None,
            Err(FsError::NotFound) | Ok(_) => {}
            // A no-follow request can have a boot overlay even when the
            // underlying FAT name could not be probed. Preserve the normal
            // resolver's error precedence rather than guessing here.
            Err(_) => return None,
        }
        Some(match boot_len(path) {
            Err(errno) => Prepared::Error(errno),
            Ok(Some(len)) => Prepared::BootFile(len),
            Ok(None) => match entry {
                Ok((metadata, parent)) => Prepared::Mounted { metadata, parent },
                Err(err) => Prepared::Error(crate::map_fs_error(err)),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::reply_lane::ReplyLane;
    use rustos_user_abi::syscall::{VFS_IPC_OP_CLOSE, VFS_IPC_OP_READ};
    use std::sync::mpsc;
    use storage_core::{FsVolume, MemBlockDevice};
    use storage_fat::{FatDisk, FatVolume};

    const STAMP: MountStamp = MountStamp {
        generation: 4,
        epoch: 9,
        proof: Some(27),
    };

    fn mounts(read_only: bool) -> MountTable {
        let mut disk = FatDisk::new(MemBlockDevice::new_zeroed(512, 4096)).unwrap();
        fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).unwrap();
        let mut volume = FatVolume::new(disk.into_inner()).unwrap();
        volume.mkdir("lib").unwrap();
        volume
            .open_prepare(
                "lib/a.so",
                FsOpenOptions {
                    create: true,
                    write: true,
                    ..Default::default()
                },
            )
            .unwrap();
        volume.write_at("lib/a.so", 0, b"hello").unwrap();
        volume.symlink("/tmp", "escape").unwrap();
        volume.set_read_only(read_only);
        let volume = Arc::new(volume);
        let mut mounts = MountTable::new();
        mounts.mount("/", volume.clone(), Some(volume), STAMP.epoch);
        mounts
    }

    fn admit(request: &VfsIpcRequest, mounts: &MountTable, stamp: MountStamp) -> Option<Lookup> {
        candidate(request)?.admit(mounts, stamp)
    }

    fn request(op: u16, path: &str) -> VfsIpcRequest {
        let mut request = VfsIpcRequest {
            op,
            operation_lo: 1,
            arg3: 77,
            path_len: path.len() as u32,
            ..Default::default()
        };
        request.path[..path.len()].copy_from_slice(path.as_bytes());
        request
    }

    #[test]
    fn only_independent_read_only_lookups_are_admitted() {
        let read = request(VFS_IPC_OP_OPENAT, "/lib/a.so");
        for flags in [
            linux::O_WRONLY,
            linux::O_RDWR,
            linux::O_APPEND,
            linux::O_CREAT,
            linux::O_EXCL,
            linux::O_TRUNC,
            linux::O_TMPFILE,
            u64::MAX,
        ] {
            assert!(candidate(&VfsIpcRequest {
                arg0: flags,
                ..read
            })
            .is_none());
        }
        for path in [
            "/",
            "a.so",
            "/lib//x",
            "/./x",
            "/a/../x",
            "/lib/a.so/",
            "/a\\b",
            "/x\0y",
            "/dev/null",
            "/sys/class",
            "/proc/self",
            "/run/user",
            "/partitions/C/x",
        ] {
            assert!(
                candidate(&request(VFS_IPC_OP_NEWFSTATAT, path)).is_none(),
                "{path}"
            );
        }
        for bad in [
            VfsIpcRequest {
                remote_id: 88,
                ..read
            },
            VfsIpcRequest {
                operation_lo: 0,
                ..read
            },
            VfsIpcRequest { arg3: 0, ..read },
            VfsIpcRequest {
                op: VFS_IPC_OP_READ,
                ..read
            },
            VfsIpcRequest {
                op: VFS_IPC_OP_ACCESS,
                arg0: 8,
                ..read
            },
            VfsIpcRequest {
                op: VFS_IPC_OP_STATX,
                arg2: 2,
                ..read
            },
        ] {
            assert!(candidate(&bad).is_none());
        }
        assert!(admit(&read, &mounts(false), STAMP).is_none());
        let mut table = mounts(true);
        table
            .mount_tmpfs_defaults(|| storage_core::FsTimestamp::default(), None)
            .unwrap();
        assert!(admit(&request(VFS_IPC_OP_OPENAT, "/tmp/private"), &table, STAMP).is_none());
    }

    #[test]
    fn real_fat_open_and_stat_preserve_identity_and_defer_links_to_the_namespace() {
        let table = mounts(true);
        let expected = table
            .resolve("/")
            .unwrap()
            .0
            .volume
            .metadata("lib/a.so")
            .unwrap();
        for op in [
            VFS_IPC_OP_OPENAT,
            VFS_IPC_OP_STATX,
            VFS_IPC_OP_NEWFSTATAT,
            VFS_IPC_OP_ACCESS,
        ] {
            let lookup = admit(&request(op, "/lib/a.so"), &table, STAMP).unwrap();
            lookup.run(|_| Ok(None));
            let Some(Prepared::Mounted { metadata, parent }) = lookup.take_ready() else {
                panic!("mounted file expected");
            };
            assert_eq!(metadata.node_id, expected.node_id);
            assert_eq!(metadata.len, 5);
            assert_ne!(parent, 0);
            assert!(lookup.take_ready().is_none());
            for link in ["/escape", "/escape/child"] {
                let lookup = admit(&request(op, link), &table, STAMP).unwrap();
                lookup.run(|_| panic!("must not consult boot overlay through a link"));
                assert!(matches!(lookup.take_ready(), Some(Prepared::ResolveInline)));
            }
        }
    }

    #[test]
    fn remount_or_replaced_source_invalidates_positive_and_negative_results() {
        let table = mounts(true);
        for path in ["/lib/a.so", "/lib/missing"] {
            let lookup = admit(&request(VFS_IPC_OP_STATX, path), &table, STAMP).unwrap();
            lookup.run(|_| Ok(None));
            assert!(lookup.current(&table, STAMP));
            for stale in [
                MountStamp { epoch: 10, ..STAMP },
                MountStamp {
                    generation: 5,
                    ..STAMP
                },
                MountStamp {
                    proof: Some(28),
                    ..STAMP
                },
            ] {
                assert!(!lookup.current(&table, stale));
            }
            assert!(
                !lookup.current(&mounts(true), STAMP),
                "same ID and epoch, new FAT source"
            );
            if path.ends_with("missing") {
                assert!(matches!(
                    lookup.take_ready(),
                    Some(Prepared::Error(crate::ENOENT))
                ));
            }
        }
    }

    #[test]
    fn delayed_worker_does_not_own_reply_or_block_an_independent_stat() {
        let table = mounts(true);
        let open = request(VFS_IPC_OP_OPENAT, "/lib/a.so");
        let first = Arc::new(admit(&open, &table, STAMP).unwrap());
        let stat = request(VFS_IPC_OP_NEWFSTATAT, "/lib/boot");
        let second = Arc::new(admit(&stat, &table, STAMP).unwrap());
        let lane: Arc<ReplyLane<Arc<Lookup>, (), 2>> = Arc::new(ReplyLane::new());
        assert!(lane.submit(first.clone()).is_ok());
        let (entered, parked) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        let worker = {
            let lane = lane.clone();
            std::thread::spawn(move || {
                lane.claim().unwrap().job.run(|_| {
                    entered.send(()).unwrap();
                    wait.recv().unwrap();
                    Ok(None)
                })
            })
        };
        parked.recv().unwrap();
        assert!(first.take_ready().is_none());
        assert!(first.conflicts(&open));
        assert!(first.conflicts(&VfsIpcRequest {
            op: VFS_IPC_OP_CLOSE,
            remote_id: open.arg3,
            ..Default::default()
        }));
        assert!(!first.conflicts(&stat));
        assert!(lane.submit(second.clone()).is_ok());
        assert!(
            lane.submit(second.clone()).is_err(),
            "saturation returns work"
        );
        lane.claim().unwrap().job.run(|_| Ok(Some(42)));
        assert!(matches!(second.take_ready(), Some(Prepared::BootFile(42))));
        // Simulate the owner retiring the open inline on a conflicting CLOSE.
        // A late result must not pin or overwrite the next admission.
        let retired = Arc::downgrade(&first);
        drop(first);
        resume.send(()).unwrap();
        worker.join().unwrap();
        assert!(retired.upgrade().is_none());
        assert!(second.take_ready().is_none());
    }
}
