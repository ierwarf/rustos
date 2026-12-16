//! Windows drive-letter namespace: which volume is `C:`, `D:`, ...
//!
//! - **Owner:** `vfsd`. The kernel only rewrites `X:\path` to `/partitions/X/path`
//!   (`translate_dos_path`); which volume answers there is decided here.
//! - **Boundary:** `C:` is the writable data volume of the OS disk when one is
//!   mounted at `/partitions/C`, otherwise a RAM drive with a fixed quota; it is
//!   the OS disk's second partition and is never looked up in the letter book.
//!   Every other partition (the OS disk's later partitions and all partitions of
//!   the disks behind it) names its letter through the [`LetterBook`], keyed by
//!   the partition's identity so the letter follows the partition across boots,
//!   disk order changes and removals (Windows' MountedDevices). `A:`, `B:` and
//!   `Z:` are never assigned: `Z:` is the whole POSIX namespace.
//! - **Lifecycle:** the book is read from `C:` (`/.rustos/drive-letters`) when
//!   the OS disk is admitted, extended as partitions are found, and written
//!   back once every disk is mounted; it is dropped with every other
//!   volume-backed mount when the storage provider is replaced.
//! - **Concurrency:** pure functions; the mount table that applies them is
//!   owned by the single vfsd request thread.
//! - **Failure:** a partition that does not mount keeps its reserved letter
//!   unassigned (the path is `ENOENT`) and is reported, never replaced by
//!   another volume and never shifting later letters. A missing, corrupt or
//!   unwritable book only costs persistence: letters are still assigned for
//!   this boot, and a book that exists but cannot be read is never
//!   overwritten.
//! - **Forbidden:** a letter chosen outside this module, and a RAM drive
//!   standing in for a data volume that exists but failed to mount.
//! - **Evidence:** the tests below and `mount_table` drive tests.

use alloc::string::String;
use alloc::vec::Vec;

/// Directory that carries the letters as mount points.
pub const DRIVES_ROOT: &str = rustos_user_abi::platform::layout::DRIVES_ROOT;

/// The system drive's mount point.
pub const DRIVE_C_MOUNT: &str = "/partitions/C";
const _: () = assert!(DRIVE_C_MOUNT.len() == DRIVES_ROOT.len() + 2);

/// Free space of the RAM drive that stands in for `C:` when the boot disk has
/// no writable data volume. A ceiling, not a reservation: pages are charged as
/// files grow. Windows applications refuse to start with little free space
/// (KakaoTalk wants 200 MB), so this must stay comfortably above that.
pub const DRIVE_C_RAM_QUOTA_BYTES: u64 = 512 * 1024 * 1024;
pub const DRIVE_C_RAM_MAX_INODES: u64 = 8192;

const _: () = assert!(DRIVE_C_RAM_QUOTA_BYTES > 200 * 1024 * 1024);

/// Directory on `C:` that holds vfsd's own persistent state.
pub const LETTER_BOOK_DIR: &str = ".rustos";
/// The letter book, relative to the root of `C:`.
pub const LETTER_BOOK_PATH: &str = ".rustos/drive-letters";
/// The letter book is rewritten through this name, then renamed over
/// [`LETTER_BOOK_PATH`], so a crash never leaves half a book.
pub const LETTER_BOOK_TEMP_PATH: &str = ".rustos/drive-letters.tmp";
/// A book larger than this is not one of ours: it is not read.
pub const LETTER_BOOK_MAX_BYTES: usize = 64 * 1024;

const BOOK_HEADER: &str = "# rustos drive letters v1";

const FIRST_LETTER: u8 = b'd';
const LAST_LETTER: u8 = b'y';

/// Whether `letter` may be assigned to a volume (`D:`..=`Y:`).
pub fn is_assignable_letter(letter: char) -> bool {
    letter.is_ascii_lowercase() && (FIRST_LETTER..=LAST_LETTER).contains(&(letter as u8))
}

/// What a partition is known by across boots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeKey {
    /// GPT unique partition GUID, in on-disk byte order.
    Gpt([u8; 16]),
    /// FAT volume serial of a partition that has no GPT identity (MBR entry or
    /// a bare volume). Weaker than a GUID: two volumes may share one.
    Serial(u32),
}

impl VolumeKey {
    fn render(&self, out: &mut String) {
        match self {
            VolumeKey::Gpt(guid) => {
                out.push_str("gpt:");
                for byte in guid {
                    push_hex(out, *byte);
                }
            }
            VolumeKey::Serial(serial) => {
                out.push_str("fat:");
                for byte in serial.to_be_bytes() {
                    push_hex(out, byte);
                }
            }
        }
    }

    fn parse(text: &str) -> Option<Self> {
        if let Some(hex) = text.strip_prefix("gpt:") {
            let mut guid = [0_u8; 16];
            parse_hex(hex, &mut guid)?;
            // The all-zero GUID means "no identity": never a key.
            return (guid != [0; 16]).then_some(VolumeKey::Gpt(guid));
        }
        if let Some(hex) = text.strip_prefix("fat:") {
            let mut serial = [0_u8; 4];
            parse_hex(hex, &mut serial)?;
            return Some(VolumeKey::Serial(u32::from_be_bytes(serial)));
        }
        None
    }
}

fn push_hex(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push(char::from(DIGITS[usize::from(byte >> 4)]));
    out.push(char::from(DIGITS[usize::from(byte & 15)]));
}

/// Decodes exactly `out.len() * 2` hex digits into `out`.
fn parse_hex(text: &str, out: &mut [u8]) -> Option<()> {
    let bytes = text.as_bytes();
    if bytes.len() != out.len() * 2 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        *slot = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(())
}

/// The persistent volume -> letter assignments.
///
/// A letter, once recorded, belongs to its volume for good: a volume that is
/// absent, or present but failing to mount, keeps its letter reserved, and a
/// new volume never takes it. Several volumes claiming one key in the same boot
/// (a cloned disk) all stay reachable: the first claimant owns the recorded
/// letter, the others get a letter for this boot only.
#[derive(Debug, Default)]
pub struct LetterBook {
    entries: Vec<(char, VolumeKey)>,
    /// Keys that already claimed their letter during this boot.
    claimed: Vec<VolumeKey>,
    /// Letters handed to unidentified or duplicate volumes during this boot.
    transient: Vec<char>,
    dirty: bool,
}

impl LetterBook {
    pub const fn new() -> Self {
        Self { entries: Vec::new(), claimed: Vec::new(), transient: Vec::new(), dirty: false }
    }

    /// Parses a stored book. Returns it with the number of lines that were not
    /// understood or conflicted with an earlier line; those are dropped.
    pub fn parse(text: &str) -> (Self, usize) {
        let mut book = Self::new();
        let mut rejected = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_ascii_whitespace();
            let parsed = match (fields.next(), fields.next(), fields.next()) {
                (Some(letter), Some(key), None) => {
                    let mut letter = letter.chars();
                    match (letter.next(), letter.next(), VolumeKey::parse(key)) {
                        (Some(letter), None, Some(key)) if is_assignable_letter(letter) => {
                            Some((letter, key))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            match parsed {
                Some((letter, key))
                    if !book.entries.iter().any(|(l, k)| *l == letter || *k == key) =>
                {
                    book.entries.push((letter, key));
                }
                _ => rejected += 1,
            }
        }
        (book, rejected)
    }

    /// The book as stored text, letters in order.
    pub fn render(&self) -> String {
        let mut entries = self.entries.clone();
        entries.sort_unstable_by_key(|(letter, _)| *letter);
        let mut out = String::from(BOOK_HEADER);
        out.push('\n');
        for (letter, key) in entries {
            out.push(letter);
            out.push(' ');
            key.render(&mut out);
            out.push('\n');
        }
        out
    }

    /// Whether the book gained entries that are not stored yet.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_stored(&mut self) {
        self.dirty = false;
    }

    /// Recorded entries, in letter order.
    pub fn entries(&self) -> Vec<(char, VolumeKey)> {
        let mut entries = self.entries.clone();
        entries.sort_unstable_by_key(|(letter, _)| *letter);
        entries
    }

    /// The letter of a volume found during this boot: its recorded letter, or
    /// the lowest unused one (recorded from now on). `None` key means the
    /// volume has no identity, so its letter is not recorded. `None` result:
    /// every letter is taken.
    pub fn letter_for(&mut self, key: Option<VolumeKey>) -> Option<char> {
        if let Some(key) = key.filter(|key| !self.claimed.contains(key)) {
            self.claimed.push(key);
            if let Some((letter, _)) = self.entries.iter().find(|(_, known)| *known == key) {
                return Some(*letter);
            }
            let letter = self.lowest_free()?;
            self.entries.push((letter, key));
            self.dirty = true;
            return Some(letter);
        }
        let letter = self.lowest_free()?;
        self.transient.push(letter);
        Some(letter)
    }

    fn lowest_free(&self) -> Option<char> {
        (FIRST_LETTER..=LAST_LETTER).map(char::from).find(|letter| {
            !self.transient.contains(letter) && !self.entries.iter().any(|(l, _)| l == letter)
        })
    }

    /// Forgets what this boot claimed; recorded entries stay.
    pub fn begin_boot(&mut self) {
        self.claimed.clear();
        self.transient.clear();
    }
}

/// Lettered FAT volumes (`D:` and later, bit `letter - 'A'`) currently
/// mounted. `C:` keeps its own flag in the request loop because its admission
/// also waits for dirty-page recovery. Read lock-free by path fast paths that
/// skip `/proc`/tmpfs/symlink handling for plain FAT volumes.
static LETTERED_DATA_DRIVES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub fn note_lettered_drive(letter: char, mounted: bool) {
    let Some(bit) = drive_bit(letter) else { return };
    if mounted {
        LETTERED_DATA_DRIVES.fetch_or(bit, core::sync::atomic::Ordering::Release);
    } else {
        LETTERED_DATA_DRIVES.fetch_and(!bit, core::sync::atomic::Ordering::Release);
    }
}

pub fn forget_lettered_drives() {
    LETTERED_DATA_DRIVES.store(0, core::sync::atomic::Ordering::Release);
}

fn drive_bit(letter: char) -> Option<u32> {
    let upper = letter.to_ascii_uppercase();
    upper.is_ascii_uppercase().then(|| 1u32 << (upper as u32 - 'A' as u32))
}

/// Whether `path` lies strictly inside a mounted lettered FAT volume
/// (`/partitions/<L>/...`, `L` other than `C`).
pub fn on_lettered_data_drive(path: &str) -> bool {
    let Some(rest) = path.strip_prefix(DRIVES_ROOT).and_then(|rest| rest.strip_prefix('/')) else {
        return false;
    };
    let mut chars = rest.chars();
    let (Some(letter), Some('/')) = (chars.next(), chars.next()) else {
        return false;
    };
    !letter.eq_ignore_ascii_case(&'C')
        && drive_bit(letter).is_some_and(|bit| {
            LETTERED_DATA_DRIVES.load(core::sync::atomic::Ordering::Acquire) & bit != 0
        })
}

/// Mount point of `letter`.
pub fn drive_mount_point(letter: char) -> String {
    let mut path = String::from(DRIVES_ROOT);
    path.push('/');
    path.push(letter.to_ascii_uppercase());
    path
}

/// Whether `path` is the drive namespace or inside it.
pub fn is_drive_path(path: &str) -> bool {
    path == DRIVES_ROOT || path.strip_prefix(DRIVES_ROOT).is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `path` is `C:` itself or inside it.
pub fn is_drive_c_path(path: &str) -> bool {
    path == DRIVE_C_MOUNT || path.strip_prefix(DRIVE_C_MOUNT).is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guid(n: u8) -> VolumeKey {
        VolumeKey::Gpt([n; 16])
    }

    #[test]
    fn new_volumes_take_d_through_y_in_discovery_order() {
        let mut book = LetterBook::new();
        assert_eq!(book.letter_for(Some(guid(1))), Some('d'));
        assert_eq!(book.letter_for(Some(guid(2))), Some('e'));
        assert!(book.is_dirty());
        for n in 3..=22 {
            assert!(book.letter_for(Some(guid(n))).is_some());
        }
        assert_eq!(book.letter_for(Some(guid(23))), None, "z is the POSIX root, not a volume");
    }

    #[test]
    fn a_letter_follows_its_volume_when_the_discovery_order_changes() {
        let mut book = LetterBook::new();
        assert_eq!(book.letter_for(Some(guid(1))), Some('d'));
        assert_eq!(book.letter_for(Some(guid(2))), Some('e'));
        let (mut reloaded, rejected) = LetterBook::parse(&book.render());
        assert_eq!(rejected, 0);
        assert!(!reloaded.is_dirty());
        // Reversed order, plus a newcomer in front.
        assert_eq!(reloaded.letter_for(Some(guid(9))), Some('f'));
        assert_eq!(reloaded.letter_for(Some(guid(2))), Some('e'));
        assert_eq!(reloaded.letter_for(Some(guid(1))), Some('d'));
        assert!(reloaded.is_dirty(), "the newcomer must be stored");
    }

    #[test]
    fn an_absent_volume_keeps_its_letter_reserved() {
        let mut book = LetterBook::new();
        book.letter_for(Some(guid(1)));
        book.letter_for(Some(guid(2)));
        let (mut reloaded, _) = LetterBook::parse(&book.render());
        // `D:`'s disk is gone this boot; a new volume must not take `D:`.
        assert_eq!(reloaded.letter_for(Some(guid(2))), Some('e'));
        assert_eq!(reloaded.letter_for(Some(guid(3))), Some('f'));
        // And it is back later: same letter.
        reloaded.begin_boot();
        assert_eq!(reloaded.letter_for(Some(guid(1))), Some('d'));
    }

    #[test]
    fn volumes_without_identity_and_duplicate_claims_stay_reachable_but_unrecorded() {
        let mut book = LetterBook::new();
        assert_eq!(book.letter_for(Some(VolumeKey::Serial(7))), Some('d'));
        // A cloned volume with the same serial, and a volume with no identity.
        assert_eq!(book.letter_for(Some(VolumeKey::Serial(7))), Some('e'));
        assert_eq!(book.letter_for(None), Some('f'));
        assert_eq!(book.entries().len(), 1, "only the first claimant is recorded");
        // Next boot: the transient letters are free again and `D:` is stable.
        let (mut reloaded, _) = LetterBook::parse(&book.render());
        assert_eq!(reloaded.letter_for(Some(VolumeKey::Serial(7))), Some('d'));
        assert_eq!(reloaded.letter_for(Some(guid(5))), Some('e'));
    }

    #[test]
    fn a_damaged_book_keeps_its_good_lines_and_counts_the_rest() {
        let text = "# rustos drive letters v1\n\
                    e gpt:0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a\n\
                    garbage\n\
                    c gpt:0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b\n\
                    z gpt:0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c\n\
                    f gpt:0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a\n\
                    e gpt:0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d\n\
                    g gpt:00000000000000000000000000000000\n\
                    h fat:0000002a\n\
                    i gpt:0e0e\n";
        let (book, rejected) = LetterBook::parse(text);
        assert_eq!(rejected, 7);
        assert_eq!(
            book.entries(),
            [('e', VolumeKey::Gpt([0x0a; 16])), ('h', VolumeKey::Serial(0x2a))]
        );
        let (empty, rejected) = LetterBook::parse("\u{0}\u{1}binary");
        assert_eq!((empty.entries().len(), rejected), (0, 1));
    }

    #[test]
    fn render_round_trips() {
        let mut book = LetterBook::new();
        book.letter_for(Some(VolumeKey::Gpt([0xab; 16])));
        book.letter_for(Some(VolumeKey::Serial(0xdead_beef)));
        let text = book.render();
        assert_eq!(
            text,
            "# rustos drive letters v1\nd gpt:abababababababababababababababab\ne fat:deadbeef\n"
        );
        let (again, rejected) = LetterBook::parse(&text);
        assert_eq!(rejected, 0);
        assert_eq!(again.entries(), book.entries());
    }

    #[test]
    fn letters_are_uppercase_mount_points() {
        assert_eq!(drive_mount_point('D'), "/partitions/D");
        note_lettered_drive('e', true);
        assert!(on_lettered_data_drive("/partitions/E/x") && on_lettered_data_drive("/partitions/e/x"));
        assert!(!on_lettered_data_drive("/partitions/E") && !on_lettered_data_drive("/partitions/Ex/y"));
        assert!(!on_lettered_data_drive("/partitions/C/x"), "C: has its own admission flag");
        note_lettered_drive('E', false);
        assert!(!on_lettered_data_drive("/partitions/E/x"));
        assert_eq!(drive_mount_point('c'), DRIVE_C_MOUNT);
    }

    #[test]
    fn path_predicates_match_whole_components() {
        assert!(is_drive_path("/partitions") && is_drive_path("/partitions/D/x"));
        assert!(!is_drive_path("/partitionsx") && !is_drive_path("/data"));
        assert!(is_drive_c_path("/partitions/C") && is_drive_c_path("/partitions/C/users"));
        assert!(!is_drive_c_path("/partitions/Cd") && !is_drive_c_path("/partitions/D"));
    }
}
