//! Linux `inotify` instance, watch, and event-queue engine for `vfsd`.
//!
//! - **Owner:** `vfsd` owns every inotify instance (`remote_id`), its
//!   `(mount_id, mount_generation, node/canonical_path)` watches, and its
//!   bounded `struct inotify_event` queue.
//! - **Boundary:** `read()` validates `buf.len() >= 16`, emits only whole
//!   records, and enforces `max_user_instances`, `max_user_watches`, and
//!   `max_queued_events` reported under `/proc/sys/fs/inotify/*`.
//! - **Lifecycle:** `IN_IGNORED` is emitted on `inotify_rm_watch`, target
//!   deletion, and `IN_ONESHOT` delivery. `vfsd` has no mount/umount operation
//!   (both answer `EOPNOTSUPP`), so no `IN_UNMOUNT` event is produced.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use rustos_user_abi::linux as linux_abi;

use crate::{EAGAIN, EINVAL};

const EBADF: i32 = 9;
const EEXIST: i32 = 17;
const EMFILE: i32 = 24;
const ENOSPC: i32 = 28;

pub const MAX_USER_INSTANCES: usize = 1024;
pub const MAX_USER_WATCHES: usize = 65_536;
pub const MAX_QUEUED_EVENTS: usize = 16_384;

const EVENT_HEADER_SIZE: usize = size_of::<linux_abi::LinuxInotifyEventHeader>();
const _: () = assert!(EVENT_HEADER_SIZE == 16);

const WATCH_STORED_EVENTS: u32 = linux_abi::IN_ALL_EVENTS
    | linux_abi::IN_ONLYDIR
    | linux_abi::IN_DONT_FOLLOW
    | linux_abi::IN_EXCL_UNLINK
    | linux_abi::IN_ONESHOT;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchTarget {
    pub mount_id: u64,
    pub mount_generation: u64,
    pub node: u64,
    pub canonical_path: String,
    pub is_dir: bool,
}

impl WatchTarget {
    fn same_object(&self, other: &Self) -> bool {
        if self.mount_id != other.mount_id || self.mount_generation != other.mount_generation {
            return false;
        }
        if self.node != 0 && other.node != 0 {
            self.node == other.node
        } else {
            self.canonical_path == other.canonical_path
        }
    }

    fn matches_target(&self, mount_id: u64, mount_generation: u64, node: u64, path: &str) -> bool {
        if self.mount_id != mount_id || self.mount_generation != mount_generation {
            return false;
        }
        if self.node != 0 && node != 0 {
            self.node == node
        } else {
            self.canonical_path == path
        }
    }
}

#[derive(Clone, Debug)]
struct InotifyWatch {
    mask: u32,
    target: WatchTarget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct QueuedEvent {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: Vec<u8>,
}

impl QueuedEvent {
    fn padded_name_len(name_len: usize) -> usize {
        if name_len == 0 {
            0
        } else {
            (name_len + 1).next_multiple_of(EVENT_HEADER_SIZE)
        }
    }

    fn encoded_len(&self) -> usize {
        EVENT_HEADER_SIZE + Self::padded_name_len(self.name.len())
    }

    fn encode_into(&self, out: &mut [u8]) -> Option<usize> {
        let total = self.encoded_len();
        if out.len() < total {
            return None;
        }
        let name_field_len = Self::padded_name_len(self.name.len());
        let header = linux_abi::LinuxInotifyEventHeader {
            wd: self.wd,
            mask: self.mask,
            cookie: self.cookie,
            len: name_field_len as u32,
        };
        out[0..4].copy_from_slice(&header.wd.to_le_bytes());
        out[4..8].copy_from_slice(&header.mask.to_le_bytes());
        out[8..12].copy_from_slice(&header.cookie.to_le_bytes());
        out[12..16].copy_from_slice(&header.len.to_le_bytes());
        if name_field_len > 0 {
            out[EVENT_HEADER_SIZE..EVENT_HEADER_SIZE + self.name.len()]
                .copy_from_slice(&self.name);
            out[EVENT_HEADER_SIZE + self.name.len()..total].fill(0);
        }
        Some(total)
    }
}

#[derive(Debug)]
struct InotifyInstance {
    next_wd: i32,
    watches: BTreeMap<i32, InotifyWatch>,
    queue: VecDeque<QueuedEvent>,
    queued_bytes: usize,
    overflow_emitted: bool,
}

impl InotifyInstance {
    fn new() -> Self {
        Self {
            next_wd: 1,
            watches: BTreeMap::new(),
            queue: VecDeque::new(),
            queued_bytes: 0,
            overflow_emitted: false,
        }
    }

    fn alloc_wd(&mut self) -> Option<i32> {
        for _ in 0..=i32::MAX {
            let candidate = self.next_wd;
            self.next_wd = if self.next_wd == i32::MAX {
                1
            } else {
                self.next_wd + 1
            };
            if candidate > 0 && !self.watches.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn push_event(&mut self, wd: i32, mask: u32, cookie: u32, name: &[u8]) -> bool {
        // Coalesce consecutive identical unread events (same wd/mask/cookie/name),
        // matching Linux inotify queue coalescing.
        if mask != linux_abi::IN_Q_OVERFLOW {
            if let Some(back) = self.queue.back() {
                if back.wd == wd
                    && back.mask == mask
                    && back.cookie == cookie
                    && back.name.as_slice() == name
                {
                    return false;
                }
            }
        }
        if self.queue.len() >= MAX_QUEUED_EVENTS {
            if !self.overflow_emitted {
                let overflow = QueuedEvent {
                    wd: -1,
                    mask: linux_abi::IN_Q_OVERFLOW,
                    cookie: 0,
                    name: Vec::new(),
                };
                self.queued_bytes += overflow.encoded_len();
                self.queue.push_back(overflow);
                self.overflow_emitted = true;
                return true;
            }
            return false;
        }
        let ev = QueuedEvent {
            wd,
            mask,
            cookie,
            name: name.to_vec(),
        };
        self.queued_bytes += ev.encoded_len();
        self.queue.push_back(ev);
        true
    }
}

#[derive(Debug, Default)]
pub struct InotifyRegistry {
    instances: BTreeMap<u64, InotifyInstance>,
    next_cookie: u32,
    // Every VFS read/write/open/close consults this before collecting event
    // metadata. Keep the no-watch fast path constant-time even with many
    // empty inotify instances.
    total_watches: usize,
}

impl InotifyRegistry {
    pub const fn new() -> Self {
        Self {
            instances: BTreeMap::new(),
            next_cookie: 1,
            total_watches: 0,
        }
    }

    pub fn instance_count(&self) -> usize {
        self.instances.len()
    }

    pub fn total_watch_count(&self) -> usize {
        self.total_watches
    }

    pub fn create_instance(&mut self, remote_id: u64) -> Result<(), i32> {
        if self.instances.contains_key(&remote_id) {
            return Ok(());
        }
        if self.instances.len() >= MAX_USER_INSTANCES {
            return Err(EMFILE);
        }
        self.instances.insert(remote_id, InotifyInstance::new());
        Ok(())
    }

    pub fn remove_instance(&mut self, remote_id: u64) {
        if let Some(instance) = self.instances.remove(&remote_id) {
            self.total_watches -= instance.watches.len();
        }
    }

    pub fn add_watch(
        &mut self,
        remote_id: u64,
        target: WatchTarget,
        mask: u32,
    ) -> Result<i32, i32> {
        if (mask & (linux_abi::IN_MASK_ADD | linux_abi::IN_MASK_CREATE))
            == (linux_abi::IN_MASK_ADD | linux_abi::IN_MASK_CREATE)
            || mask & linux_abi::IN_ALL_EVENTS == 0
        {
            return Err(EINVAL);
        }
        let stored_mask = mask & WATCH_STORED_EVENTS;
        let total_watches = self.total_watch_count();
        let instance = self.instances.get_mut(&remote_id).ok_or(EBADF)?;

        let existing_wd = instance
            .watches
            .iter()
            .find(|(_, watch)| watch.target.same_object(&target))
            .map(|(wd, _)| *wd);

        if let Some(wd) = existing_wd {
            if mask & linux_abi::IN_MASK_CREATE != 0 {
                return Err(EEXIST);
            }
            if let Some(watch) = instance.watches.get_mut(&wd) {
                if mask & linux_abi::IN_MASK_ADD != 0 {
                    watch.mask |= stored_mask;
                } else {
                    watch.mask = stored_mask;
                }
                watch.target.canonical_path = target.canonical_path;
            }
            return Ok(wd);
        }

        if total_watches >= MAX_USER_WATCHES {
            return Err(ENOSPC);
        }
        let wd = instance.alloc_wd().ok_or(ENOSPC)?;
        instance.watches.insert(
            wd,
            InotifyWatch {
                mask: stored_mask,
                target,
            },
        );
        self.total_watches += 1;
        Ok(wd)
    }

    pub fn rm_watch(&mut self, remote_id: u64, wd: i32) -> Result<bool, i32> {
        if wd <= 0 {
            return Err(EINVAL);
        }
        let instance = self.instances.get_mut(&remote_id).ok_or(EBADF)?;
        if instance.watches.remove(&wd).is_none() {
            return Err(EINVAL);
        }
        self.total_watches -= 1;
        Ok(instance.push_event(wd, linux_abi::IN_IGNORED, 0, &[]))
    }

    pub fn alloc_cookie(&mut self) -> u32 {
        let cookie = self.next_cookie.max(1);
        self.next_cookie = cookie.wrapping_add(1).max(1);
        cookie
    }

    pub fn is_readable(&self, remote_id: u64) -> Option<bool> {
        self.instances
            .get(&remote_id)
            .map(|inst| !inst.queue.is_empty())
    }

    pub fn pending_bytes(&self, remote_id: u64) -> Option<usize> {
        self.instances
            .get(&remote_id)
            .map(|inst| inst.queued_bytes)
    }

    pub fn read_events(&mut self, remote_id: u64, out: &mut [u8]) -> Result<usize, i32> {
        if out.len() < EVENT_HEADER_SIZE {
            return Err(EINVAL);
        }
        let instance = self.instances.get_mut(&remote_id).ok_or(EBADF)?;
        let Some(front) = instance.queue.front() else {
            return Err(EAGAIN);
        };
        if front.encoded_len() > out.len() {
            return Err(EINVAL);
        }
        let mut written = 0usize;
        while let Some(front) = instance.queue.front() {
            let need = front.encoded_len();
            if written + need > out.len() {
                break;
            }
            let Some(ev) = instance.queue.pop_front() else {
                break;
            };
            let encoded = ev.encode_into(&mut out[written..]).ok_or(EINVAL)?;
            instance.queued_bytes = instance.queued_bytes.saturating_sub(encoded);
            written += encoded;
            // Linux queues the overflow event only while it is not already
            // queued: the flag follows the event itself, not the queue depth.
            if ev.mask == linux_abi::IN_Q_OVERFLOW {
                instance.overflow_emitted = false;
            }
        }
        Ok(written)
    }

    /// Emits a filesystem event to matching watches on the target itself and/or
    /// its parent directory, returning `remote_id`s whose queue changed.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_path_event(
        &mut self,
        mount_id: u64,
        mount_generation: u64,
        node: u64,
        canonical_path: &str,
        parent_node: u64,
        parent_path: Option<&str>,
        child_name: Option<&[u8]>,
        event_mask: u32,
        is_dir: bool,
        cookie: u32,
        new_path_on_move_self: Option<&str>,
    ) -> Vec<u64> {
        let mut woken = Vec::new();
        let dir_flag = if is_dir { linux_abi::IN_ISDIR } else { 0 };
        let parent_watch_events = event_mask & linux_abi::IN_ALL_EVENTS;
        let self_event_bit = match event_mask & linux_abi::IN_ALL_EVENTS {
            e if e & linux_abi::IN_DELETE != 0 => linux_abi::IN_DELETE_SELF,
            // The object moved once: `IN_MOVE_SELF` comes from the source-side
            // `IN_MOVED_FROM` emission only, so the destination-side
            // `IN_MOVED_TO` pass does not repeat it for the same watch.
            e if e & linux_abi::IN_MOVED_FROM != 0 => linux_abi::IN_MOVE_SELF,
            e if e & linux_abi::IN_MOVED_TO != 0 => 0,
            e => e,
        };

        for (&remote_id, instance) in &mut self.instances {
            if instance.watches.is_empty() {
                continue;
            }
            // One pass over the watch table; allocates only when something matches.
            let hits: Vec<(i32, u32, bool, bool, bool)> = instance
                .watches
                .iter()
                .filter_map(|(&wd, watch)| {
                    let self_match = watch.target.matches_target(
                        mount_id,
                        mount_generation,
                        node,
                        canonical_path,
                    );
                    let parent_match = !self_match
                        && child_name.is_some()
                        && watch.target.is_dir
                        && parent_path.is_some_and(|parent| {
                            watch.target.matches_target(
                                mount_id,
                                mount_generation,
                                parent_node,
                                parent,
                            )
                        });
                    (self_match || parent_match).then_some((
                        wd,
                        watch.mask,
                        watch.target.is_dir,
                        self_match,
                        parent_match,
                    ))
                })
                .collect();
            let mut changed = false;
            let mut remove_wds = Vec::new();
            for (wd, watch_mask, watch_is_dir, is_self_match, is_parent_match) in hits {
                if is_self_match
                    && (self_event_bit
                        & (linux_abi::IN_ACCESS
                            | linux_abi::IN_MODIFY
                            | linux_abi::IN_ATTRIB
                            | linux_abi::IN_CLOSE_WRITE
                            | linux_abi::IN_CLOSE_NOWRITE
                            | linux_abi::IN_OPEN
                            | linux_abi::IN_DELETE_SELF
                            | linux_abi::IN_MOVE_SELF)
                        != 0)
                {
                    let matched = watch_mask & self_event_bit;
                    if matched != 0 {
                        let out_mask =
                            matched | if watch_is_dir { linux_abi::IN_ISDIR } else { 0 };
                        let out_cookie = if matched & linux_abi::IN_MOVE_SELF != 0 {
                            0
                        } else {
                            cookie
                        };
                        if instance.push_event(wd, out_mask, out_cookie, &[]) {
                            changed = true;
                        }
                        if watch_mask & linux_abi::IN_ONESHOT != 0 {
                            remove_wds.push(wd);
                        }
                    }
                    if self_event_bit & linux_abi::IN_DELETE_SELF != 0 {
                        remove_wds.push(wd);
                    } else if self_event_bit & linux_abi::IN_MOVE_SELF != 0 {
                        if let Some(new_path) = new_path_on_move_self {
                            if let Some(watch) = instance.watches.get_mut(&wd) {
                                watch.target.canonical_path = String::from(new_path);
                            }
                        }
                    }
                    continue;
                }

                // 2. Parent directory watch delivery for child entry events.
                if is_parent_match && (watch_mask & parent_watch_events != 0) {
                    if let Some(child_name) = child_name {
                        let matched = watch_mask & parent_watch_events;
                        let out_mask = matched | dir_flag;
                        if instance.push_event(wd, out_mask, cookie, child_name) {
                            changed = true;
                        }
                        if watch_mask & linux_abi::IN_ONESHOT != 0 {
                            remove_wds.push(wd);
                        }
                    }
                }
            }
            for wd in remove_wds {
                if instance.watches.remove(&wd).is_some() {
                    self.total_watches -= 1;
                    if instance.push_event(wd, linux_abi::IN_IGNORED, 0, &[]) {
                        changed = true;
                    }
                }
            }
            if changed {
                woken.push(remote_id);
            }
        }
        woken
    }
}

pub const FILE_ACTION_ADDED: u32 = 1;
pub const FILE_ACTION_REMOVED: u32 = 2;
pub const FILE_ACTION_MODIFIED: u32 = 3;
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 4;
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 5;

const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0001;
const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0002;
const FILE_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x0004;
const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0008;
const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0010;
const FILE_NOTIFY_CHANGE_LAST_ACCESS: u32 = 0x0020;
const FILE_NOTIFY_CHANGE_CREATION: u32 = 0x0040;
const FILE_NOTIFY_CHANGE_SECURITY: u32 = 0x0100;

const MAX_WIN32_DIR_WATCHES: usize = 512;
const MAX_WIN32_DIR_EVENTS: usize = 512;

#[derive(Clone, Debug)]
struct Win32DirWatch {
    dir_path: String,
    filter: u32,
    watch_tree: bool,
    events: VecDeque<(u32, String)>,
    overflowed: bool,
}

/// Per-directory Win32 `NtNotifyChangeDirectoryFile` watch and event queue table.
pub struct Win32DirWatchRegistry {
    watches: BTreeMap<u64, Win32DirWatch>,
}

impl Default for Win32DirWatchRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl Win32DirWatchRegistry {
    pub const fn new() -> Self {
        Self {
            watches: BTreeMap::new(),
        }
    }

    pub fn has_any(&self) -> bool {
        !self.watches.is_empty()
    }

    pub fn remove_handle(&mut self, remote_id: u64) {
        self.watches.remove(&remote_id);
    }

    pub fn arm_or_update(
        &mut self,
        remote_id: u64,
        dir_path: &str,
        filter: u32,
        watch_tree: bool,
    ) -> Result<(), i32> {
        if let Some(existing) = self.watches.get_mut(&remote_id) {
            existing.dir_path.clear();
            existing.dir_path.push_str(dir_path);
            existing.filter = filter;
            existing.watch_tree = watch_tree;
            return Ok(());
        }
        if self.watches.len() >= MAX_WIN32_DIR_WATCHES {
            return Err(ENOSPC);
        }
        self.watches.insert(
            remote_id,
            Win32DirWatch {
                dir_path: String::from(dir_path),
                filter,
                watch_tree,
                events: VecDeque::new(),
                overflowed: false,
            },
        );
        Ok(())
    }

    pub fn emit_path_event(&mut self, path: &str, linux_mask: u32, is_dir: bool) -> Vec<u64> {
        let name_filter = if is_dir { FILE_NOTIFY_CHANGE_DIR_NAME } else { FILE_NOTIFY_CHANGE_FILE_NAME };
        let action_and_filter = [
            (linux_abi::IN_CREATE, FILE_ACTION_ADDED, name_filter),
            (linux_abi::IN_DELETE, FILE_ACTION_REMOVED, name_filter),
            (linux_abi::IN_MOVED_FROM, FILE_ACTION_RENAMED_OLD_NAME, name_filter),
            (linux_abi::IN_MOVED_TO, FILE_ACTION_RENAMED_NEW_NAME, name_filter),
            (linux_abi::IN_MODIFY, FILE_ACTION_MODIFIED,
                FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE),
            (linux_abi::IN_ATTRIB, FILE_ACTION_MODIFIED,
                FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_CREATION
                    | FILE_NOTIFY_CHANGE_LAST_ACCESS | FILE_NOTIFY_CHANGE_SECURITY),
        ];
        if !action_and_filter.iter().any(|row| linux_mask & row.0 != 0) {
            return Vec::new();
        }

        let mut woken = Vec::new();
        for (&remote_id, watch) in self.watches.iter_mut() {
            let Some(rel) = relative_subpath(&watch.dir_path, path) else {
                continue;
            };
            if !watch.watch_tree && rel.contains('/') {
                continue;
            }
            let mut win_rel = None;
            let mut matched = false;
            for &(event, action, needed_filter) in &action_and_filter {
                if linux_mask & event == 0 || watch.filter & needed_filter == 0 {
                    continue;
                }
                if watch.events.len() >= MAX_WIN32_DIR_EVENTS {
                    watch.overflowed = true;
                } else {
                    let name = win_rel.get_or_insert_with(|| rel.replace('/', "\\"));
                    watch.events.push_back((action, name.clone()));
                }
                matched = true;
            }
            if matched {
                woken.push(remote_id);
            }
        }
        woken
    }

    pub fn drain_serialized(&mut self, remote_id: u64, max_bytes: usize) -> Option<(Vec<u8>, bool)> {
        let watch = self.watches.get_mut(&remote_id)?;
        if watch.events.is_empty() && !watch.overflowed {
            return None;
        }
        if max_bytes == 0 || watch.overflowed {
            watch.events.clear();
            watch.overflowed = false;
            return Some((Vec::new(), true));
        }
        let mut out = Vec::new();
        while let Some((_action, rel)) = watch.events.front() {
            let bytes = rel.as_bytes();
            let rec_len = 6 + bytes.len();
            if out.len() + rec_len > max_bytes {
                if out.is_empty() {
                    watch.events.pop_front();
                    watch.events.clear();
                    watch.overflowed = false;
                    return Some((Vec::new(), true));
                }
                break;
            }
            let Some((action, rel)) = watch.events.pop_front() else {
                break;
            };
            let name_bytes = rel.as_bytes();
            let Ok(name_len) = u16::try_from(name_bytes.len()) else {
                watch.events.clear();
                watch.overflowed = false;
                return Some((Vec::new(), true));
            };
            out.extend_from_slice(&action.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(name_bytes);
        }
        Some((out, false))
    }
}

fn relative_subpath<'a>(dir: &str, target: &'a str) -> Option<&'a str> {
    if dir == "/" {
        let trimmed = target.strip_prefix('/')?;
        (!trimmed.is_empty()).then_some(trimmed)
    } else {
        let rest = target.strip_prefix(dir)?;
        let rel = rest.strip_prefix('/')?;
        (!rel.is_empty()).then_some(rel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_target(path: &str) -> WatchTarget {
        WatchTarget {
            mount_id: 1,
            mount_generation: 1,
            node: 0,
            canonical_path: String::from(path),
            is_dir: true,
        }
    }

    fn file_target(path: &str, node: u64) -> WatchTarget {
        WatchTarget {
            mount_id: 2,
            mount_generation: 1,
            node,
            canonical_path: String::from(path),
            is_dir: false,
        }
    }

    fn decode_header(buf: &[u8]) -> (linux_abi::LinuxInotifyEventHeader, &[u8]) {
        let wd = i32::from_le_bytes(buf[0..4].try_into().unwrap());
        let mask = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let cookie = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let len = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let name_end = 16 + len as usize;
        let name = buf[16..name_end]
            .split(|&b| b == 0)
            .next()
            .unwrap_or(&[]);
        (
            linux_abi::LinuxInotifyEventHeader {
                wd,
                mask,
                cookie,
                len,
            },
            name,
        )
    }

    #[test]
    #[ignore = "manual emit-only host benchmark"]
    fn notification_owner_emit_benchmark() {
        extern crate std;
        use std::{hint::black_box,time::Instant};
        const N: usize=4096;
        fn record(tag: &str, rows: &mut [u128]) {
            rows.sort_unstable();
            let n=rows.len();
            std::println!("{tag} p50={} p99={} max={} ns",
                rows[(n*50).div_ceil(100)-1],rows[(n*99).div_ceil(100)-1],rows[n-1]);
        }
        for unrelated in [0,128,1024] {
            let mut reg=InotifyRegistry::new();
            reg.create_instance(1).unwrap();
            reg.add_watch(1, file_target("/root/hit",123),
                linux_abi::IN_MODIFY).unwrap();
            for i in 0..unrelated {
                reg.add_watch(1,file_target("/root/unrelated",1000+i),
                    linux_abi::IN_MODIFY).unwrap();
            }
            let mut times=alloc::vec![0;N];
            for i in 0..N+64 {
                let t=Instant::now();
                let woke=reg.emit_path_event(2,1,black_box(123),"/root/hit",0,None,None,
                    linux_abi::IN_MODIFY,false,0,None);
                let elapsed=t.elapsed().as_nanos();
                assert_eq!(woke.as_slice(), &[1]);
                let mut out=[0;32];
                let bytes=reg.read_events(1,&mut out).unwrap();
                assert_eq!(bytes,16);
                if i>=64 {times[i-64]=elapsed;}
            }
            record(&alloc::format!("linux-notify/{unrelated}"),&mut times);
        }
        for mode in [0,1] {
            let mut reg=Win32DirWatchRegistry::new();
            let filter=if mode==0 {FILE_NOTIFY_CHANGE_FILE_NAME} else {FILE_NOTIFY_CHANGE_LAST_WRITE};
            reg.arm_or_update(2,"/root",filter,true).unwrap();
            let mut times=alloc::vec![0;N];
            for i in 0..N+64 {
                let t=Instant::now();
                let woke=reg.emit_path_event(black_box("/root/sub/hit"),linux_abi::IN_CREATE,false);
                let elapsed=t.elapsed().as_nanos();
                if mode==0 {
                    assert_eq!(woke.as_slice(), &[2]);
                    assert!(reg.drain_serialized(2,128).is_some());
                } else {
                    assert!(woke.is_empty());
                    assert!(reg.drain_serialized(2,128).is_none());
                }
                if i>=64 {times[i-64]=elapsed;}
            }
            record(&alloc::format!("win32-notify/{mode}"),&mut times);
        }
    }


    #[test]
    fn win32_directory_notify_preserves_filter_order_and_path_translation() {
        let mut w = Win32DirWatchRegistry::new();
        let names = FILE_NOTIFY_CHANGE_FILE_NAME;
        let edits = FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_ATTRIBUTES;
        w.arm_or_update(1, "/root", names | edits, true).unwrap();
        w.arm_or_update(2, "/root", names | edits, false).unwrap();
        w.arm_or_update(3, "/root", FILE_NOTIFY_CHANGE_DIR_NAME, true).unwrap();
        w.arm_or_update(4, "/rootish", names | edits, true).unwrap();
        let all = linux_abi::IN_CREATE | linux_abi::IN_DELETE | linux_abi::IN_MOVED_FROM
            | linux_abi::IN_MOVED_TO | linux_abi::IN_MODIFY | linux_abi::IN_ATTRIB;
        assert_eq!(w.emit_path_event("/root/f/x", all, false), [1]);
        let actions: Vec<_> = w.watches[&1].events.iter().map(|(a, path)| {
            assert_eq!(path, "f\\x");
            *a
        }).collect();
        assert_eq!(actions, [
            FILE_ACTION_ADDED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_OLD_NAME,
            FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_MODIFIED, FILE_ACTION_MODIFIED,
        ]);
        assert_eq!(w.emit_path_event("/root/f/dir", linux_abi::IN_CREATE, true), [3]);
        assert_eq!(w.emit_path_event("/root/f/x", linux_abi::IN_ACCESS, false), []);
        assert!(w.drain_serialized(2, 4096).is_none());
        assert!(w.drain_serialized(4, 4096).is_none());
    }

    #[test]
    fn watch_accounting_tracks_updates_duplicate_retirement_and_instance_close() {
        let mut reg = InotifyRegistry::new();
        reg.create_instance(1).unwrap();
        reg.create_instance(2).unwrap();
        let one = reg.add_watch(1, file_target("/a", 7),
            linux_abi::IN_DELETE_SELF | linux_abi::IN_ONESHOT).unwrap();
        let two = reg.add_watch(2, file_target("/b", 8), linux_abi::IN_MODIFY).unwrap();
        assert_eq!(reg.total_watch_count(), 2);
        assert_eq!(reg.add_watch(2, file_target("/renamed-b", 8),
            linux_abi::IN_ATTRIB | linux_abi::IN_MASK_ADD), Ok(two));
        assert_eq!(reg.total_watch_count(), 2);
        // Both ONESHOT and DELETE_SELF request retirement of the same wd.
        reg.emit_path_event(2, 1, 7, "/a", 0, None, None,
            linux_abi::IN_DELETE, false, 0, None);
        assert_eq!(reg.total_watch_count(), 1);
        assert_eq!(reg.rm_watch(1, one), Err(EINVAL));
        assert_eq!(reg.total_watch_count(), 1);
        reg.remove_instance(1);
        assert_eq!(reg.total_watch_count(), 1);
        reg.remove_instance(2);
        reg.remove_instance(2);
        assert_eq!(reg.total_watch_count(), 0);
        reg.create_instance(3).unwrap();
        let wd = reg.add_watch(3, dir_target("/tmp"), linux_abi::IN_CREATE).unwrap();
        reg.rm_watch(3, wd).unwrap();
        assert_eq!(reg.total_watch_count(), 0);
    }

    #[test]
    fn encoded_name_padding_is_zero_without_overwriting_the_following_record() {
        let event = QueuedEvent { wd: 1, mask: linux_abi::IN_CREATE, cookie: 0, name: b"name".to_vec() };
        let mut output = [0xa5; 48];
        assert_eq!(event.encode_into(&mut output), Some(32));
        assert_eq!(&output[16..20], b"name");
        assert!(output[20..32].iter().all(|&byte| byte == 0));
        assert!(output[32..].iter().all(|&byte| byte == 0xa5));
    }

    #[test]
    fn watch_create_modify_delete_and_whole_record_read() {
        let mut reg = InotifyRegistry::new();
        reg.create_instance(10).unwrap();
        let dir_wd = reg
            .add_watch(
                10,
                dir_target("/tmp/dir"),
                linux_abi::IN_CREATE | linux_abi::IN_MODIFY | linux_abi::IN_DELETE,
            )
            .unwrap();
        assert_eq!(reg.is_readable(10), Some(false));

        let woken = reg.emit_path_event(
            1,
            1,
            0,
            "/tmp/dir/hello.txt",
            0,
            Some("/tmp/dir"),
            Some(b"hello.txt"),
            linux_abi::IN_CREATE,
            false,
            0,
            None,
        );
        assert_eq!(woken, alloc::vec![10]);
        assert_eq!(reg.is_readable(10), Some(true));

        // Buffer smaller than 16 bytes -> EINVAL.
        let mut tiny = [0_u8; 15];
        assert_eq!(reg.read_events(10, &mut tiny), Err(EINVAL));

        // Buffer >= 16 bytes but smaller than record (16 + 16 = 32) -> EINVAL.
        let mut small = [0_u8; 16];
        assert_eq!(reg.read_events(10, &mut small), Err(EINVAL));

        let mut buf = [0_u8; 64];
        let n = reg.read_events(10, &mut buf).unwrap();
        assert_eq!(n, 32);
        let (hdr, name) = decode_header(&buf[..n]);
        assert_eq!(hdr.wd, dir_wd);
        assert_eq!(hdr.mask, linux_abi::IN_CREATE);
        assert_eq!(hdr.cookie, 0);
        assert_eq!(hdr.len, 16);
        assert_eq!(name, b"hello.txt");
        assert_eq!(reg.is_readable(10), Some(false));
        assert_eq!(reg.read_events(10, &mut buf), Err(EAGAIN));
    }

    #[test]
    fn rename_emits_paired_moved_from_and_moved_to_with_cookie() {
        let mut reg = InotifyRegistry::new();
        reg.create_instance(11).unwrap();
        let wd = reg
            .add_watch(
                11,
                dir_target("/tmp/a"),
                linux_abi::IN_MOVED_FROM | linux_abi::IN_MOVED_TO,
            )
            .unwrap();
        let cookie = reg.alloc_cookie();
        assert_ne!(cookie, 0);
        reg.emit_path_event(
            1,
            1,
            0,
            "/tmp/a/old",
            0,
            Some("/tmp/a"),
            Some(b"old"),
            linux_abi::IN_MOVED_FROM,
            false,
            cookie,
            Some("/tmp/a/new"),
        );
        reg.emit_path_event(
            1,
            1,
            0,
            "/tmp/a/new",
            0,
            Some("/tmp/a"),
            Some(b"new"),
            linux_abi::IN_MOVED_TO,
            false,
            cookie,
            None,
        );
        let mut buf = [0_u8; 128];
        let n = reg.read_events(11, &mut buf).unwrap();
        assert_eq!(n, 64);
        let (h1, n1) = decode_header(&buf[0..32]);
        let (h2, n2) = decode_header(&buf[32..64]);
        assert_eq!(h1.wd, wd);
        assert_eq!(h1.mask, linux_abi::IN_MOVED_FROM);
        assert_eq!(h1.cookie, cookie);
        assert_eq!(n1, b"old");
        assert_eq!(h2.wd, wd);
        assert_eq!(h2.mask, linux_abi::IN_MOVED_TO);
        assert_eq!(h2.cookie, cookie);
        assert_eq!(n2, b"new");
    }

    #[test]
    fn rm_watch_and_oneshot_emit_in_ignored_and_overflow_bounds_queue() {
        let mut reg = InotifyRegistry::new();
        reg.create_instance(12).unwrap();
        let wd_oneshot = reg
            .add_watch(
                12,
                file_target("/mem/f", 77),
                linux_abi::IN_MODIFY | linux_abi::IN_ONESHOT,
            )
            .unwrap();
        let wd_rm = reg
            .add_watch(12, file_target("/mem/g", 88), linux_abi::IN_ATTRIB)
            .unwrap();
        // IN_MASK_CREATE rejects duplicate target.
        assert_eq!(
            reg.add_watch(
                12,
                file_target("/mem/g", 88),
                linux_abi::IN_ATTRIB | linux_abi::IN_MASK_CREATE,
            ),
            Err(EEXIST)
        );
        reg.emit_path_event(
            2,
            1,
            77,
            "/mem/f",
            0,
            Some("/mem"),
            Some(b"f"),
            linux_abi::IN_MODIFY,
            false,
            0,
            None,
        );
        assert!(reg.rm_watch(12, wd_rm).unwrap());

        let mut buf = [0_u8; 128];
        let n = reg.read_events(12, &mut buf).unwrap();
        assert_eq!(n, 48);
        let (e1, _) = decode_header(&buf[0..16]);
        let (e2, _) = decode_header(&buf[16..32]);
        let (e3, _) = decode_header(&buf[32..48]);
        assert_eq!((e1.wd, e1.mask), (wd_oneshot, linux_abi::IN_MODIFY));
        assert_eq!((e2.wd, e2.mask), (wd_oneshot, linux_abi::IN_IGNORED));
        assert_eq!((e3.wd, e3.mask), (wd_rm, linux_abi::IN_IGNORED));

        // Fill queue past MAX_QUEUED_EVENTS -> single trailing IN_Q_OVERFLOW.
        let wd_fill = reg
            .add_watch(12, dir_target("/tmp/fill"), linux_abi::IN_CREATE)
            .unwrap();
        for i in 0..(MAX_QUEUED_EVENTS + 10) {
            let name = alloc::format!("f{i}");
            reg.emit_path_event(
                1,
                1,
                0,
                &alloc::format!("/tmp/fill/{name}"),
                0,
                Some("/tmp/fill"),
                Some(name.as_bytes()),
                linux_abi::IN_CREATE,
                false,
                0,
                None,
            );
        }
        assert_eq!(
            reg.instances.get(&12).unwrap().queue.back().map(|e| (e.wd, e.mask)),
            Some((-1, linux_abi::IN_Q_OVERFLOW))
        );
        assert_eq!(
            reg.instances.get(&12).unwrap().queue.len(),
            MAX_QUEUED_EVENTS + 1
        );
        assert_eq!(wd_fill > 0, true);
    }

    #[test]
    fn overflow_event_is_queued_once_until_it_is_read() {
        let mut inst = InotifyInstance::new();
        for i in 0..MAX_QUEUED_EVENTS {
            assert!(inst.push_event(1, linux_abi::IN_CREATE, 0, alloc::format!("f{i}").as_bytes()));
        }
        assert!(inst.push_event(1, linux_abi::IN_CREATE, 0, b"over"));
        assert_eq!(inst.queue.len(), MAX_QUEUED_EVENTS + 1);
        let overflows = |inst: &InotifyInstance| {
            inst.queue.iter().filter(|e| e.mask == linux_abi::IN_Q_OVERFLOW).count()
        };
        assert_eq!(overflows(&inst), 1);
        // Drain a few events from the front (the overflow event stays queued),
        // let new events in below the cap, then hit the cap again.
        let mut reg = InotifyRegistry::new();
        reg.instances.insert(5, inst);
        let mut buf = [0_u8; 16 * 64];
        reg.read_events(5, &mut buf).unwrap();
        let inst = reg.instances.get_mut(&5).unwrap();
        while inst.queue.len() < MAX_QUEUED_EVENTS {
            inst.push_event(1, linux_abi::IN_DELETE, 0, b"x");
            inst.push_event(1, linux_abi::IN_MODIFY, 0, b"y");
        }
        for i in 0..8 {
            inst.push_event(1, linux_abi::IN_CREATE, 0, alloc::format!("g{i}").as_bytes());
        }
        assert_eq!(overflows(inst), 1, "a second overflow event while the first is unread");
    }

    #[test]
    fn rename_reports_move_self_once_and_updates_path_watch() {
        let mut reg = InotifyRegistry::new();
        reg.create_instance(13).unwrap();
        let self_wd = reg
            .add_watch(13, dir_target("/tmp/b/old"), linux_abi::IN_MOVE_SELF)
            .unwrap();
        let parent_wd = reg
            .add_watch(
                13,
                dir_target("/tmp/b"),
                linux_abi::IN_MOVED_FROM | linux_abi::IN_MOVED_TO,
            )
            .unwrap();
        let cookie = reg.alloc_cookie();
        for (path, mask, new_path) in [
            ("/tmp/b/old", linux_abi::IN_MOVED_FROM, Some("/tmp/b/new")),
            ("/tmp/b/new", linux_abi::IN_MOVED_TO, None),
        ] {
            let name: &[u8] = if mask == linux_abi::IN_MOVED_FROM { b"old" } else { b"new" };
            reg.emit_path_event(
                1, 1, 0, path, 0, Some("/tmp/b"), Some(name), mask, true, cookie, new_path,
            );
        }
        let mut buf = [0_u8; 256];
        let n = reg.read_events(13, &mut buf).unwrap();
        let mut masks = alloc::vec::Vec::new();
        let mut off = 0;
        while off < n {
            let (h, _) = decode_header(&buf[off..n]);
            masks.push((h.wd, h.mask & !linux_abi::IN_ISDIR));
            off += 16 + h.len as usize;
        }
        assert_eq!(
            masks,
            alloc::vec![
                (self_wd, linux_abi::IN_MOVE_SELF),
                (parent_wd, linux_abi::IN_MOVED_FROM),
                (parent_wd, linux_abi::IN_MOVED_TO),
            ]
        );
    }

    #[test]
    fn instance_is_independent_of_creating_process_and_removed_on_close() {
        let mut reg = InotifyRegistry::new();
        reg.create_instance(14).unwrap();
        reg.remove_instance(14);
        assert_eq!(reg.read_events(14, &mut [0_u8; 32]), Err(EBADF));
    }

    #[test]
    fn add_watch_validation_mask_add_pending_bytes_and_rm_errors() {
        let mut reg = InotifyRegistry::new();
        reg.create_instance(15).unwrap();
        assert_eq!(reg.add_watch(15, dir_target("/d"), linux_abi::IN_ONESHOT), Err(EINVAL));
        assert_eq!(
            reg.add_watch(
                15,
                dir_target("/d"),
                linux_abi::IN_CREATE | linux_abi::IN_MASK_ADD | linux_abi::IN_MASK_CREATE
            ),
            Err(EINVAL)
        );
        assert_eq!(reg.add_watch(99, dir_target("/d"), linux_abi::IN_CREATE), Err(EBADF));
        let wd = reg.add_watch(15, dir_target("/d"), linux_abi::IN_CREATE).unwrap();
        // Same object again: same wd, mask replaced, then merged with MASK_ADD.
        assert_eq!(
            reg.add_watch(15, dir_target("/d"), linux_abi::IN_DELETE).unwrap(),
            wd
        );
        assert_eq!(
            reg.add_watch(15, dir_target("/d"), linux_abi::IN_MODIFY | linux_abi::IN_MASK_ADD)
                .unwrap(),
            wd
        );
        assert_eq!(
            reg.instances[&15].watches[&wd].mask,
            linux_abi::IN_DELETE | linux_abi::IN_MODIFY
        );
        assert_eq!(reg.rm_watch(15, 0), Err(EINVAL));
        assert_eq!(reg.rm_watch(15, wd + 100), Err(EINVAL));
        // "ab" -> 16 header + 4 padded name bytes (name + NUL rounded to 16 = 16).
        reg.emit_path_event(
            1, 1, 0, "/d/ab", 0, Some("/d"), Some(b"ab"), linux_abi::IN_DELETE, false, 0, None,
        );
        assert_eq!(reg.pending_bytes(15), Some(32));
        // An identical unread event is coalesced.
        reg.emit_path_event(
            1, 1, 0, "/d/ab", 0, Some("/d"), Some(b"ab"), linux_abi::IN_DELETE, false, 0, None,
        );
        assert_eq!(reg.pending_bytes(15), Some(32));
        let mut buf = [0_u8; 64];
        assert_eq!(reg.read_events(15, &mut buf), Ok(32));
        assert_eq!(reg.pending_bytes(15), Some(0));
    }
}
