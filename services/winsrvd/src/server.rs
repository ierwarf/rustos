//! Window-system state shared by every request handler.
//!
//! - **Owner:** `winsrvd`. One `Ctx` holds the session memory, the window
//!   stations and desktops, the per-process and per-thread records, the class
//!   and window tables and the user-handle table. The event loop is single
//!   threaded, so none of it is locked.
//! - **Lifecycle:** a thread record exists from its hello to its connection
//!   close; a process record from its first thread to its last. Closing the
//!   last thread of a process destroys the process's windows and classes.
//! - **Failure:** every table is bounded; running out of user handles, shared
//!   memory or per-process handle numbers fails the request, never the server.
use std::collections::{BTreeMap, HashMap};

use crate::clipboard::Clipboard;
use crate::input::{DesktopState, ThreadInput};
use crate::region::Region;
use crate::session::{Entry, Session};
use crate::wire::generated::shm;

pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xC000_0024;

/// Wine's server reports Win32 errors as `0xC0010000 | error`.
pub const fn win32_error(code: u32) -> u32 {
    0xC001_0000 | code
}
pub const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
pub const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
pub const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;
pub const ERROR_INVALID_INDEX: u32 = 1413;
pub const ERROR_INVALID_THREAD_ID: u32 = 1444;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;

pub const DESKTOP_ATOM: u16 = 0x8001;
pub const NTUSER_OBJ_WINDOW: u16 = 1;
pub const FIRST_USER_HANDLE: u32 = 0x20;
const HANDLE_BASE: u32 = 0x1000_0000;
const MAX_PROCESS_HANDLES: usize = 4096;

pub type UserHandle = u32;

pub fn utf16_lower(units: &[u16]) -> Vec<u16> {
    units
        .iter()
        .map(|&unit| match char::from_u32(u32::from(unit)) {
            Some(ch) => ch.to_lowercase().next().map_or(unit, |lower| lower as u32 as u16),
            None => unit,
        })
        .collect()
}

pub struct Winstation {
    pub name: Vec<u16>,
    pub flags: u32,
    pub desktops: Vec<usize>,
    /// Raw `monitor_info` array last sent by a client, and its change counter
    /// (starts at 1: `win32u` treats 0 as "never published").
    pub monitors: Vec<u8>,
    pub monitor_serial: u64,
    /// The one clipboard of the station (see `clipboard.rs`).
    pub clipboard: Clipboard,
    /// The desktop that receives input; `None` means the first desktop.
    pub input_desktop: Option<usize>,
}

pub struct Desktop {
    pub name: Vec<u16>,
    pub winsta: usize,
    pub flags: u32,
    pub top_window: UserHandle,
    pub msg_window: UserHandle,
    pub shm: (u64, u64),
    /// Foreground input, cursor, async key state, shell windows, hotkeys, hooks.
    pub state: DesktopState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjRef {
    Winsta(usize),
    Desktop(usize),
}

#[derive(Default)]
pub struct Process {
    pub winsta: u32,
    pub handles: BTreeMap<u32, ObjRef>,
    next_handle: u32,
    pub threads: usize,
    /// `RegisterRawInputDevices` registrations: `(usage page << 16 | usage,
    /// flags, target window)`. No raw input is produced for them yet.
    pub rawinput_devices: Vec<(u32, u32, u32)>,
}

impl Process {
    pub fn alloc_handle(&mut self, object: ObjRef) -> Option<u32> {
        if self.handles.len() >= MAX_PROCESS_HANDLES {
            return None;
        }
        self.next_handle += 1;
        let handle = HANDLE_BASE + self.next_handle * 4;
        self.handles.insert(handle, object);
        Some(handle)
    }
}

#[derive(Default)]
pub struct Thread {
    pub desktop: u32,
    /// The thread's message queue (created by `get_msg_queue`).
    pub queue: Option<crate::queue::Queue>,
    /// The thread's input state in `Ctx::inputs`; shared with every thread it
    /// is attached to (`attach_thread_input`). Exists exactly when `queue` does.
    pub input: Option<usize>,
}

pub struct Class {
    pub process: u32,
    pub local: bool,
    pub atom: u16,
    pub instance: u64,
    pub style: u32,
    pub cls_extra: u32,
    pub win_extra: u32,
    pub fnid: u32,
    pub ansi: u32,
    pub client_ptr: u64,
    pub name: Vec<u16>,
    pub name_offset: u32,
    pub shm: (u64, u64),
    pub windows: usize,
    /// The `class_info` bytes as the client sent them.
    pub info: Vec<u8>,
}

impl Class {
    pub fn shm_payload(&self) -> usize {
        shm::class_shm::extra + self.cls_extra as usize
    }
}

pub type Rect = [i32; 4];

/// Update-region and surface bookkeeping of one window (see `req_paint.rs`).
#[derive(Default)]
pub struct Paint {
    /// Area waiting for `WM_PAINT`, in window coordinates (origin is the
    /// window rectangle's top-left corner).
    pub update: Region,
    /// `PAINT_*` bits of `req_paint.rs`.
    pub flags: u32,
    /// `SetWindowRgn` shape in window coordinates; `None` is unrestricted.
    pub shape: Option<Region>,
    /// Rectangle of the window surface in parent coordinates.
    pub surface_rect: Rect,
    /// `SET_WINPOS_*` bits of the last `set_window_pos`.
    pub winpos_flags: u32,
}

/// `SetLayeredWindowAttributes` parameters.
#[derive(Clone, Copy, Default)]
pub struct Layered {
    pub color_key: u32,
    pub alpha: u32,
    pub flags: u32,
}

pub struct Window {
    pub handle: UserHandle,
    pub parent: UserHandle,
    pub owner: UserHandle,
    pub class: usize,
    pub process: u32,
    pub thread: u32,
    pub style: u32,
    pub ex_style: u32,
    pub shm: (u64, u64),
    pub shm_payload: usize,
    /// Top of the z-order first.
    pub children: Vec<UserHandle>,
    pub is_message: bool,
    /// Relative to the parent's client area, as `win32u` stores them.
    pub window_rect: Rect,
    pub client_rect: Rect,
    pub visible_rect: Rect,
    pub text: Vec<u16>,
    pub props: Vec<(u16, u64)>,
    pub win_extra: usize,
    pub paint: Paint,
    pub layered: Layered,
    /// Last active popup of this window (`GetLastActivePopup`).
    pub last_active: UserHandle,
}

#[cfg(test)]
impl Window {
    /// A bare window for tests: visible, owned by thread 1 of process 1.
    pub fn for_test(handle: UserHandle, parent: UserHandle) -> Window {
        Window {
            handle,
            parent,
            owner: 0,
            class: 0,
            process: 1,
            thread: 1,
            style: 0x1000_0000,
            ex_style: 0,
            shm: (0, 0),
            shm_payload: 0,
            children: Vec::new(),
            is_message: false,
            window_rect: [0; 4],
            client_rect: [0; 4],
            visible_rect: [0; 4],
            text: Vec::new(),
            props: Vec::new(),
            win_extra: 0,
            paint: Paint::default(),
            layered: Layered::default(),
            last_active: handle,
        }
    }
}

// Wine treats both 0 and 0xffff as wildcard handles. Do not publish either
// as an incarnation, and never wrap back to a previously visible identity.
const LAST_USER_GENERATION: u16 = u16::MAX - 1;

struct UserSlot {
    generation: u16,
    used: bool,
    // Only the generic client allocation request creates this close right.
    // Windows, hooks and other service-managed entries are closed by their
    // owning subsystem, never through the raw handle request.
    client_owner: Option<(u32, u16)>,
}

pub struct Ctx {
    pub session: Session,
    seen: [u64; (crate::wire::REQUEST_COUNT + 63) / 64],
    /// How many times each `(request id, error)` failure has been logged.
    failures: HashMap<(usize, u32), u32>,
    pub log: Vec<String>,
    pub winstations: Vec<Winstation>,
    pub desktops: Vec<Desktop>,
    pub processes: HashMap<u32, Process>,
    pub threads: HashMap<(u32, u32), Thread>,
    pub classes: Vec<Option<Class>>,
    pub windows: HashMap<UserHandle, Window>,
    slots: Vec<UserSlot>,
    free_slots: Vec<usize>,
    /// Atoms handed to class names that are not integer atoms.
    atoms: HashMap<Vec<u16>, u16>,
    /// Name each atom was first registered with (original case).
    atom_names: HashMap<u16, Vec<u16>>,
    next_atom: u16,
    /// Wake events to deliver: `(process id, published token)`.
    pub wakes: Vec<(u32, u32)>,
    /// Sends awaiting a result, by send id.
    pub sends: HashMap<u64, crate::queue::SendState>,
    pub next_send_id: u64,
    /// Thread input states; an index is stable while any thread uses it.
    pub inputs: Vec<Option<ThreadInput>>,
    pub next_hw_id: u32,
}

impl Ctx {
    pub fn new(session: Session) -> Self {
        Self {
            session,
            seen: [0; (crate::wire::REQUEST_COUNT + 63) / 64],
            failures: HashMap::new(),
            log: Vec::new(),
            winstations: Vec::new(),
            desktops: Vec::new(),
            processes: HashMap::new(),
            threads: HashMap::new(),
            classes: Vec::new(),
            windows: HashMap::new(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            atoms: HashMap::new(),
            atom_names: HashMap::new(),
            next_atom: 0xC000,
            wakes: Vec::new(),
            sends: HashMap::new(),
            next_send_id: 1,
            inputs: Vec::new(),
            next_hw_id: 1,
        }
    }

    /// A context over a fresh private session, for tests.
    #[cfg(test)]
    pub fn for_test() -> Self {
        let (session, fd) = Session::create().expect("session memfd");
        // SAFETY: closing the test's own descriptor; the mapping stays valid.
        unsafe { libc::close(fd) };
        Self::new(session)
    }

    /// True the first time `id` is seen.
    pub fn first_use(&mut self, id: usize) -> bool {
        let (word, bit) = (id / 64, 1u64 << (id % 64));
        let fresh = self.seen[word] & bit == 0;
        self.seen[word] |= bit;
        fresh
    }

    /// True for the first few times `(id, error)` fails, bounding diagnostics
    /// and table cardinality against client-controlled keys.
    pub fn failure_loggable(&mut self, id: usize, error: u32) -> bool {
        const MAX_FAILURE_LOG_KEYS: usize = 256;
        if let Some(count) = self.failures.get_mut(&(id, error)) {
            *count = count.saturating_add(1);
            return *count <= 4;
        }
        if self.failures.len() >= MAX_FAILURE_LOG_KEYS {
            return false;
        }
        self.failures.insert((id, error), 1);
        true
    }

    pub fn thread_attached(&mut self, pid: u32, tid: u32) {
        self.log.push(format!("winsrvd: thread attached pid={pid} tid={tid}"));
        self.processes.entry(pid).or_default().threads += 1;
        let inherited_desktop = self
            .threads
            .iter()
            .find(|(&(p, t), th)| p == pid && t != tid && th.desktop != 0)
            .map(|(_, th)| th.desktop)
            .unwrap_or(0);
        let entry = self.threads.entry((pid, tid)).or_default();
        if entry.desktop == 0 && inherited_desktop != 0 {
            entry.desktop = inherited_desktop;
        }
    }

    pub fn thread_detached(&mut self, pid: u32, tid: u32) {
        self.log.push(format!("winsrvd: thread detached pid={pid} tid={tid}"));
        self.abandon_sends((pid, tid));
        crate::input::thread_gone(self, (pid, tid));
        self.threads.remove(&(pid, tid));
        let last = match self.processes.get_mut(&pid) {
            Some(process) => {
                process.threads = process.threads.saturating_sub(1);
                process.threads == 0
            }
            None => false,
        };
        if last {
            self.process_exited(pid);
        }
    }

    fn process_exited(&mut self, pid: u32) {
        let mut doomed: Vec<UserHandle> =
            self.windows.values().filter(|w| w.process == pid).map(|w| w.handle).collect();
        doomed.sort_unstable();
        for handle in doomed {
            self.destroy_window_tree(handle);
        }
        for index in 0..self.classes.len() {
            if self.classes[index].as_ref().is_some_and(|c| c.process == pid) {
                self.free_class(index);
            }
        }
        for index in 0..self.slots.len() {
            let slot = &self.slots[index];
            if slot.client_owner.is_some_and(|(owner, _)| owner == pid) {
                let handle = user_handle(index, slot.generation);
                assert!(self.free_user_handle_slot(handle));
            }
        }
        self.processes.remove(&pid);
    }

    // ----- atoms -----

    /// Maximum length in UTF-16 code units for a registered atom name.
    pub const MAX_ATOM_LEN: usize = 255;

    /// Read-only atom lookup: returns an integer atom or an already-registered
    /// atom without allocating a new slot.
    pub fn find_atom_for_name(&self, name: &[u16]) -> Option<u16> {
        if let Some(atom) = integer_atom(name) {
            return Some(atom);
        }
        if name.is_empty() || name.len() > Self::MAX_ATOM_LEN {
            return None;
        }
        let key = utf16_lower(name);
        self.atoms.get(&key).copied()
    }

    /// The atom of a class or property name: integer atoms pass through, any
    /// other valid name (`1..=MAX_ATOM_LEN` UTF-16 units) gets a stable atom
    /// in `0xC000..`.
    pub fn atom_for_name(&mut self, name: &[u16]) -> Option<u16> {
        if let Some(atom) = integer_atom(name) {
            return Some(atom);
        }
        if name.is_empty() || name.len() > Self::MAX_ATOM_LEN {
            return None;
        }
        let key = utf16_lower(name);
        if let Some(atom) = self.atoms.get(&key) {
            return Some(*atom);
        }
        if self.next_atom == 0xFFFF {
            return None;
        }
        let atom = self.next_atom;
        self.next_atom += 1;
        self.atoms.insert(key, atom);
        self.atom_names.insert(atom, name.to_vec());
        Some(atom)
    }

    /// The registered name of a non-integer atom.
    pub fn atom_name(&self, atom: u16) -> Option<&[u16]> {
        self.atom_names.get(&atom).map(Vec::as_slice)
    }

    // ----- user handles -----

    /// Allocates a user handle slot of `kind`; returns `(index, handle)`.
    pub fn alloc_user_handle(&mut self) -> Option<(usize, UserHandle)> {
        let index = match self.free_slots.pop() {
            Some(index) => index,
            None => {
                if self.slots.len() >= shm::MAX_USER_HANDLES {
                    return None;
                }
                self.slots.push(UserSlot { generation: 0, used: false, client_owner: None });
                self.slots.len() - 1
            }
        };
        let slot = &mut self.slots[index];
        assert!(!slot.used && slot.client_owner.is_none() && slot.generation < LAST_USER_GENERATION);
        slot.generation += 1;
        slot.used = true;
        Some((index, user_handle(index, slot.generation)))
    }

    pub fn alloc_client_user_handle(&mut self, pid: u32, kind: u16) -> Option<UserHandle> {
        let (index, handle) = self.alloc_user_handle()?;
        self.slots[index].client_owner = Some((pid, kind));
        Some(handle)
    }

    pub fn free_client_user_handle(&mut self, pid: u32, kind: u16, handle: UserHandle) -> bool {
        let Some(index) = handle_index(handle) else { return false };
        if self.slots.get(index).and_then(|slot| slot.client_owner) != Some((pid, kind)) {
            return false;
        }
        self.free_user_handle_slot(handle)
    }

    pub fn free_user_handle_slot(&mut self, handle: UserHandle) -> bool {
        let Some(index) = handle_index(handle) else { return false };
        let Some(slot) = self.slots.get_mut(index) else { return false };
        if !slot.used || user_handle(index, slot.generation) != handle {
            return false;
        }
        self.session.set_entry(index, None);
        slot.used = false;
        slot.client_owner = None;
        if slot.generation < LAST_USER_GENERATION {
            self.free_slots.push(index);
        }
        true
    }

    pub fn publish_entry(&mut self, handle: UserHandle, entry: Entry) {
        if let Some(index) = handle_index(handle) {
            self.session.set_entry(index, Some(entry));
        }
    }

    // ----- classes -----

    pub fn find_class(&self, pid: u32, atom: u16, instance: u64) -> Option<usize> {
        let matches = |class: &Class| {
            class.atom == atom && (instance == 0 || class.instance == instance || !class.local)
        };
        self.classes
            .iter()
            .position(|class| class.as_ref().is_some_and(|c| c.local && c.process == pid && matches(c)))
            .or_else(|| {
                self.classes.iter().position(|class| {
                    class
                        .as_ref()
                        .is_some_and(|c| !c.local && (c.process == pid || c.process == 0) && matches(c))
                })
            })
    }

    pub fn free_class(&mut self, index: usize) {
        if let Some(class) = self.classes[index].take() {
            self.session.destroy_object(class.shm.0, class.shm_payload());
        }
    }

    // ----- windows -----

    /// Destroys `handle` and its descendants, children first.
    pub fn destroy_window_tree(&mut self, handle: UserHandle) {
        let Some(children) = self.windows.get(&handle).map(|w| w.children.clone()) else { return };
        for child in children {
            self.destroy_window_tree(child);
        }
        // Paint accounting and input state refer to the window while it is
        // still in the table.
        crate::req_paint::window_removing(self, handle);
        let Some(window) = self.windows.remove(&handle) else { return };
        if let Some(parent) = self.windows.get_mut(&window.parent) {
            parent.children.retain(|&child| child != handle);
        }
        crate::input::window_gone(self, &window);
        self.session.destroy_object(window.shm.0, window.shm_payload);
        if let Some(Some(class)) = self.classes.get_mut(window.class) {
            class.windows = class.windows.saturating_sub(1);
        }
        self.free_user_handle_slot(handle);
    }
}

/// `"#32769"` names the integer atom 32769, as in Wine's atom tables.
pub fn integer_atom(name: &[u16]) -> Option<u16> {
    let (hash, digits) = name.split_first()?;
    if *hash != u16::from(b'#') || digits.is_empty() {
        return None;
    }
    let mut value: u32 = 0;
    for &unit in digits {
        let digit = u32::from(unit).checked_sub(u32::from(b'0')).filter(|d| *d < 10)?;
        value = value * 10 + digit;
        if value >= 0xC000 {
            return None;
        }
    }
    (value != 0).then_some(value as u16)
}

pub fn user_handle(index: usize, generation: u16) -> UserHandle {
    ((index as u32) << 1) + FIRST_USER_HANDLE + (u32::from(generation) << 16)
}

/// Slot index of a user handle, if its low word is a valid slot.
pub fn handle_index(handle: UserHandle) -> Option<usize> {
    let low = handle & 0xFFFF;
    if low < FIRST_USER_HANDLE || (low - FIRST_USER_HANDLE) & 1 != 0 {
        return None;
    }
    let index = ((low - FIRST_USER_HANDLE) >> 1) as usize;
    (index < shm::MAX_USER_HANDLES).then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_handles_round_trip_and_reject_bad_low_words() {
        let handle = user_handle(5, 3);
        assert_eq!(handle_index(handle), Some(5));
        assert_eq!(handle_index(0), None);
        assert_eq!(handle_index(FIRST_USER_HANDLE + 1), None);
        assert_eq!(handle_index(0xFFEF + 2), None);
    }

    #[test]
    fn freed_slot_gets_a_new_generation() {
        let mut ctx = Ctx::for_test();
        let (_, first) = ctx.alloc_user_handle().unwrap();
        assert!(ctx.free_user_handle_slot(first));
        let (_, second) = ctx.alloc_user_handle().unwrap();
        assert_eq!(handle_index(first), handle_index(second));
        assert_ne!(first, second);
        assert!(!ctx.free_user_handle_slot(first));
        assert!(ctx.free_user_handle_slot(second));
    }

    #[test]
    fn a_slot_retires_before_issuing_a_wildcard_generation() {
        let mut ctx = Ctx::for_test();
        let (index, first) = ctx.alloc_user_handle().unwrap();
        assert!(ctx.free_user_handle_slot(first));
        ctx.slots[index].generation = LAST_USER_GENERATION - 1;
        let (last_index, last) = ctx.alloc_user_handle().unwrap();
        assert_eq!(last_index, index);
        assert_eq!(last >> 16, u32::from(LAST_USER_GENERATION));
        assert!(!ctx.free_user_handle_slot(user_handle(index, 0)));
        assert!(!ctx.free_user_handle_slot(user_handle(index, u16::MAX)));
        assert!(ctx.free_user_handle_slot(last));
        let (next, next_handle) = ctx.alloc_user_handle().unwrap();
        assert_ne!(next, index);
        assert_eq!(next_handle >> 16, 1);
    }

    #[test]
    fn process_exit_reclaims_only_its_client_slots() {
        let mut ctx = Ctx::for_test();
        let old = ctx.alloc_client_user_handle(1, 3).unwrap();
        let other = ctx.alloc_client_user_handle(2, 3).unwrap();
        ctx.process_exited(1);
        let new = ctx.alloc_client_user_handle(1, 3).unwrap();
        assert_eq!(handle_index(new), handle_index(old));
        assert_ne!(new, old);
        assert!(!ctx.free_client_user_handle(1, 3, old));
        assert!(ctx.free_client_user_handle(2, 3, other));
    }

    #[test]
    fn raw_free_needs_the_original_client_and_kind_and_cannot_free_managed_handles() {
        let mut ctx = Ctx::for_test();
        let (_, managed) = ctx.alloc_user_handle().unwrap();
        let first = ctx.alloc_client_user_handle(3, 2).unwrap();
        assert!(!ctx.free_client_user_handle(3, 2, managed));
        assert!(!ctx.free_client_user_handle(4, 2, first));
        assert!(!ctx.free_client_user_handle(3, 1, first));
        assert!(ctx.free_client_user_handle(3, 2, first));
        let second = ctx.alloc_client_user_handle(3, 2).unwrap();
        assert_eq!(handle_index(first), handle_index(second));
        assert!(!ctx.free_client_user_handle(3, 2, first));
        assert!(ctx.free_client_user_handle(3, 2, second));
        assert!(ctx.free_user_handle_slot(managed));
    }

    #[test]
    fn hash_names_are_integer_atoms() {
        let name = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(integer_atom(&name("#32769")), Some(0x8001));
        assert_eq!(integer_atom(&name("#0")), None);
        assert_eq!(integer_atom(&name("#")), None);
        assert_eq!(integer_atom(&name("#12a")), None);
        assert_eq!(integer_atom(&name("#49152")), None);
        assert_eq!(integer_atom(&name("Edit")), None);
    }

    #[test]
    fn same_class_name_gets_one_atom_case_insensitively() {
        let mut ctx = Ctx::for_test();
        let a: Vec<u16> = "Edit".encode_utf16().collect();
        let b: Vec<u16> = "EDIT".encode_utf16().collect();
        assert_eq!(ctx.atom_for_name(&a), ctx.atom_for_name(&b));
    }
}
