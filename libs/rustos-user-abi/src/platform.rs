//! Windows-visible platform facts, one wire form for Ring3 policy and Ring0 mechanism.
//!
//! - **Owner:** `libs/platform-profile` decides the values from the shared
//!   profile file; `loaderd` publishes them once, when it first starts a PE
//!   image, through `SYS_RUSTOS_WIN32_PLATFORM_PUBLISH`; kernel-compat renders
//!   them into the NT registry, the NLS initialisation, the TEB and the DOS to
//!   host path translation. This module owns the fixed encoding, its validity
//!   rules and the [`layout`] tables that name every Windows-visible path and
//!   environment variable derived from the identity.
//! - **Forbidden:** a kernel-side default. A Windows process that starts before
//!   the profile is published fails its NLS initialisation instead of seeing
//!   invented values. No second copy of a [`layout`] table in Ring0 or Ring3.

use core::fmt;

/// Wire revision of [`WindowsPlatform`].
pub const WINDOWS_PLATFORM_VERSION: u32 = 2;
/// Longest time-zone name (ASCII, as in the Windows `Time Zones` registry key).
pub const WINDOWS_PLATFORM_ZONE_BYTES: usize = 48;
/// Longest user name (the Windows `UNLEN`).
pub const WINDOWS_PLATFORM_USER_BYTES: usize = 20;
/// Longest NetBIOS computer name (`MAX_COMPUTERNAME_LENGTH` is 15, plus one).
pub const WINDOWS_PLATFORM_COMPUTER_BYTES: usize = 16;
/// Longest host path of drive `C:`.
pub const WINDOWS_PLATFORM_DRIVE_C_BYTES: usize = 64;
/// Encoded size of [`WindowsPlatform`].
pub const WINDOWS_PLATFORM_BYTES: usize = 176;

const OFFSET_ZONE: usize = 16;
const OFFSET_USER: usize = 68;
const OFFSET_COMPUTER: usize = OFFSET_USER + WINDOWS_PLATFORM_USER_BYTES;
const OFFSET_DRIVE_C: usize = OFFSET_COMPUTER + WINDOWS_PLATFORM_COMPUTER_BYTES;
const OFFSET_TAIL: usize = OFFSET_DRIVE_C + WINDOWS_PLATFORM_DRIVE_C_BYTES;

pub const WINDOWS_PLATFORM_MIN_DPI: u32 = 48;
pub const WINDOWS_PLATFORM_MAX_DPI: u32 = 384;
pub const WINDOWS_PLATFORM_MIN_UTC_OFFSET_MINUTES: i32 = -12 * 60;
pub const WINDOWS_PLATFORM_MAX_UTC_OFFSET_MINUTES: i32 = 14 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlatformError {
    /// Wrong length, version or reserved bytes.
    Malformed,
    /// A field is outside the range Windows can represent.
    OutOfRange,
}

/// The values a profile supplies; [`WindowsPlatform::new`] validates them.
#[derive(Clone, Copy, Debug)]
pub struct PlatformSpec<'a> {
    pub lcid: u16,
    pub ansi_codepage: u16,
    pub oem_codepage: u16,
    pub system_dpi: u32,
    pub utc_offset_minutes: i32,
    pub zone: &'a str,
    /// Account the Windows personality runs as; names `C:\users\<user>`.
    pub user: &'a str,
    pub computer: &'a str,
    /// Absolute host path that backs drive `C:` (a VFS directory).
    pub drive_c: &'a str,
}

/// Facts a Windows process can observe and that must agree everywhere.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowsPlatform {
    /// System default LCID, the one `NtInitializeNlsFiles` reports.
    pub lcid: u16,
    pub ansi_codepage: u16,
    pub oem_codepage: u16,
    /// System DPI (`LogPixels`); 96 is 100%.
    pub system_dpi: u16,
    /// Minutes east of UTC.
    pub utc_offset_minutes: i16,
    zone_len: u8,
    user_len: u8,
    computer_len: u8,
    drive_c_len: u8,
    zone: [u8; WINDOWS_PLATFORM_ZONE_BYTES],
    user: [u8; WINDOWS_PLATFORM_USER_BYTES],
    computer: [u8; WINDOWS_PLATFORM_COMPUTER_BYTES],
    drive_c: [u8; WINDOWS_PLATFORM_DRIVE_C_BYTES],
}

fn printable(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|byte| (0x20..0x7f).contains(&byte))
}

fn name_chars(text: &str, max: usize, extra: &[u8]) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

/// An absolute, normalised host path: no `.`/`..`/empty components, no
/// trailing slash, no blanks (it is spliced into DOS-to-host translations).
fn host_root(path: &str) -> bool {
    path.len() > 1
        && path.len() <= WINDOWS_PLATFORM_DRIVE_C_BYTES
        && path.starts_with('/')
        && path.bytes().all(|byte| (0x21..0x7f).contains(&byte))
        && path[1..].split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

fn copy_field<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0_u8; N];
    out[..text.len()].copy_from_slice(text.as_bytes());
    out
}

impl WindowsPlatform {
    pub fn new(spec: PlatformSpec<'_>) -> Result<Self, PlatformError> {
        if spec.lcid == 0
            || spec.ansi_codepage == 0
            || spec.oem_codepage == 0
            || !(WINDOWS_PLATFORM_MIN_DPI..=WINDOWS_PLATFORM_MAX_DPI).contains(&spec.system_dpi)
            || !(WINDOWS_PLATFORM_MIN_UTC_OFFSET_MINUTES..=WINDOWS_PLATFORM_MAX_UTC_OFFSET_MINUTES)
                .contains(&spec.utc_offset_minutes)
            || !printable(spec.zone, WINDOWS_PLATFORM_ZONE_BYTES)
            || !name_chars(spec.user, WINDOWS_PLATFORM_USER_BYTES, b"_-")
            || !name_chars(spec.computer, WINDOWS_PLATFORM_COMPUTER_BYTES - 1, b"-")
            || !host_root(spec.drive_c)
        {
            return Err(PlatformError::OutOfRange);
        }
        Ok(Self {
            lcid: spec.lcid,
            ansi_codepage: spec.ansi_codepage,
            oem_codepage: spec.oem_codepage,
            system_dpi: spec.system_dpi as u16,
            utc_offset_minutes: spec.utc_offset_minutes as i16,
            zone_len: spec.zone.len() as u8,
            user_len: spec.user.len() as u8,
            computer_len: spec.computer.len() as u8,
            drive_c_len: spec.drive_c.len() as u8,
            zone: copy_field(spec.zone),
            user: copy_field(spec.user),
            computer: copy_field(spec.computer),
            drive_c: copy_field(spec.drive_c),
        })
    }

    pub fn zone(&self) -> &str {
        // `new` and `decode` admit printable ASCII only.
        core::str::from_utf8(&self.zone[..usize::from(self.zone_len)]).unwrap_or("")
    }

    pub fn user(&self) -> &str {
        core::str::from_utf8(&self.user[..usize::from(self.user_len)]).unwrap_or("")
    }

    pub fn computer(&self) -> &str {
        core::str::from_utf8(&self.computer[..usize::from(self.computer_len)]).unwrap_or("")
    }

    /// Host directory that backs `C:\`.
    pub fn drive_c(&self) -> &str {
        core::str::from_utf8(&self.drive_c[..usize::from(self.drive_c_len)]).unwrap_or("")
    }

    pub fn encode(&self) -> [u8; WINDOWS_PLATFORM_BYTES] {
        let mut out = [0_u8; WINDOWS_PLATFORM_BYTES];
        out[0..4].copy_from_slice(&WINDOWS_PLATFORM_VERSION.to_le_bytes());
        out[4..6].copy_from_slice(&self.lcid.to_le_bytes());
        out[6..8].copy_from_slice(&self.ansi_codepage.to_le_bytes());
        out[8..10].copy_from_slice(&self.oem_codepage.to_le_bytes());
        out[10..12].copy_from_slice(&self.system_dpi.to_le_bytes());
        out[12..14].copy_from_slice(&self.utc_offset_minutes.to_le_bytes());
        out[14] = self.zone_len;
        out[OFFSET_ZONE..OFFSET_USER - 4].copy_from_slice(&self.zone);
        out[OFFSET_USER - 4] = self.user_len;
        out[OFFSET_USER - 3] = self.computer_len;
        out[OFFSET_USER - 2] = self.drive_c_len;
        out[OFFSET_USER..OFFSET_COMPUTER].copy_from_slice(&self.user);
        out[OFFSET_COMPUTER..OFFSET_DRIVE_C].copy_from_slice(&self.computer);
        out[OFFSET_DRIVE_C..OFFSET_TAIL].copy_from_slice(&self.drive_c);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PlatformError> {
        if bytes.len() != WINDOWS_PLATFORM_BYTES
            || u32::from_le_bytes(bytes[0..4].try_into().map_err(|_| PlatformError::Malformed)?)
                != WINDOWS_PLATFORM_VERSION
            || bytes[15] != 0
            || bytes[OFFSET_USER - 1] != 0
            || bytes[OFFSET_TAIL..].iter().any(|byte| *byte != 0)
        {
            return Err(PlatformError::Malformed);
        }
        let word = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        // A text field: its bytes past the length must be zero, so one
        // platform has exactly one encoding.
        let text = |len_at: usize, from: usize, cap: usize| -> Result<&str, PlatformError> {
            let len = usize::from(bytes[len_at]);
            if len > cap || bytes[from + len..from + cap].iter().any(|byte| *byte != 0) {
                return Err(PlatformError::Malformed);
            }
            core::str::from_utf8(&bytes[from..from + len]).map_err(|_| PlatformError::OutOfRange)
        };
        Self::new(PlatformSpec {
            lcid: word(4),
            ansi_codepage: word(6),
            oem_codepage: word(8),
            system_dpi: u32::from(word(10)),
            utc_offset_minutes: i32::from(word(12) as i16),
            zone: text(14, OFFSET_ZONE, WINDOWS_PLATFORM_ZONE_BYTES)?,
            user: text(OFFSET_USER - 4, OFFSET_USER, WINDOWS_PLATFORM_USER_BYTES)?,
            computer: text(OFFSET_USER - 3, OFFSET_COMPUTER, WINDOWS_PLATFORM_COMPUTER_BYTES)?,
            drive_c: text(OFFSET_USER - 2, OFFSET_DRIVE_C, WINDOWS_PLATFORM_DRIVE_C_BYTES)?,
        })
    }

    /// Writes `template` with its `{user}`, `{user_lower}`, `{computer}`,
    /// `{hostname}` (lower-case computer) and `{drive_c}` placeholders
    /// replaced. An unknown placeholder is a table bug and is written back
    /// verbatim so it shows in the result.
    pub fn expand(&self, template: &str, out: &mut impl fmt::Write) -> fmt::Result {
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            out.write_str(&rest[..open])?;
            let tail = &rest[open..];
            let Some(close) = tail.find('}') else {
                return out.write_str(tail);
            };
            match &tail[1..close] {
                "user" => out.write_str(self.user())?,
                "user_lower" => write_lower(out, self.user())?,
                "computer" => out.write_str(self.computer())?,
                "hostname" => write_lower(out, self.computer())?,
                "drive_c" => out.write_str(self.drive_c())?,
                _ => out.write_str(&tail[..=close])?,
            }
            rest = &tail[close + 1..];
        }
        out.write_str(rest)
    }
}

fn write_lower(out: &mut impl fmt::Write, text: &str) -> fmt::Result {
    text.bytes().try_for_each(|byte| out.write_char(char::from(byte.to_ascii_lowercase())))
}

/// What the Windows personality looks like from inside: one table per place a
/// process can read it. Registry rendering (Ring0), the process environment
/// (`loaderd`) and the host directory tree all iterate these, so a path is
/// written once. Templates use the placeholders of [`WindowsPlatform::expand`].
pub mod layout {
    /// `C:\windows`, the one system tree; its files are the staged
    /// `/compat/windows` image, overlaid by writable state under `C:`.
    pub const SYSTEM_ROOT: &str = "C:\\windows";
    /// Host side of the read-only system image.
    pub const SYSTEM_IMAGE_ROOT: &str = "/compat/windows";

    /// Session Manager\Environment (machine scope).
    pub const MACHINE_ENV: &[(&str, &str)] = &[
        ("ComSpec", "C:\\windows\\system32\\cmd.exe"),
        ("SystemRoot", "C:\\windows"),
        ("windir", "C:\\windows"),
        ("OS", "Windows_NT"),
        ("Path", "C:\\windows\\system32;C:\\windows"),
        ("NUMBER_OF_PROCESSORS", "4"),
        ("PROCESSOR_ARCHITECTURE", "AMD64"),
        ("ProgramData", "C:\\ProgramData"),
        ("ALLUSERSPROFILE", "C:\\ProgramData"),
        ("PUBLIC", "C:\\users\\Public"),
        ("ProgramFiles", "C:\\Program Files"),
        ("ProgramFiles(x86)", "C:\\Program Files (x86)"),
        ("CommonProgramFiles", "C:\\Program Files\\Common Files"),
        ("TEMP", "C:\\windows\\temp"),
        ("TMP", "C:\\windows\\temp"),
        ("USERPROFILE", "C:\\users\\{user}"),
        ("LOCALAPPDATA", "C:\\users\\{user}\\AppData\\Local"),
        ("APPDATA", "C:\\users\\{user}\\AppData\\Roaming"),
    ];

    /// HKCU\Volatile Environment (set at logon).
    pub const VOLATILE_ENV: &[(&str, &str)] = &[
        ("HOMEDRIVE", "C:"),
        ("HOMEPATH", "\\users\\{user}"),
        ("USERDOMAIN", "{computer}"),
        ("USERNAME", "{user}"),
        ("WINEUSERNAME", "{user}"),
        ("USERPROFILE", "C:\\users\\{user}"),
        ("LOCALAPPDATA", "C:\\users\\{user}\\AppData\\Local"),
        ("APPDATA", "C:\\users\\{user}\\AppData\\Roaming"),
    ];

    /// HKCU\Environment (user scope, expandable strings).
    pub const USER_ENV: &[(&str, &str)] = &[
        ("TEMP", "C:\\users\\{user}\\AppData\\Local\\Temp"),
        ("TMP", "C:\\users\\{user}\\AppData\\Local\\Temp"),
    ];

    /// `[Shell Folders]` and `[User Shell Folders]`, per user.
    pub const USER_SHELL_FOLDERS: &[(&str, &str)] = &[
        ("Local AppData", "C:\\users\\{user}\\AppData\\Local"),
        ("AppData", "C:\\users\\{user}\\AppData\\Roaming"),
        ("Personal", "C:\\users\\{user}\\Documents"),
        ("Desktop", "C:\\users\\{user}\\Desktop"),
        ("My Pictures", "C:\\users\\{user}\\Pictures"),
        ("My Music", "C:\\users\\{user}\\Music"),
        ("My Video", "C:\\users\\{user}\\Videos"),
        ("Cache", "C:\\users\\{user}\\AppData\\Local\\Temp"),
        ("Cookies", "C:\\users\\{user}\\AppData\\Roaming"),
        ("History", "C:\\users\\{user}\\AppData\\Local"),
        ("Templates", "C:\\users\\{user}\\Templates"),
        ("Start Menu", "C:\\users\\{user}\\AppData\\Roaming"),
        ("Programs", "C:\\users\\{user}\\AppData\\Roaming"),
        ("Startup", "C:\\users\\{user}\\AppData\\Roaming"),
        ("Favorites", "C:\\users\\{user}\\Favorites"),
        ("Recent", "C:\\users\\{user}\\Recent"),
        ("SendTo", "C:\\users\\{user}\\SendTo"),
        ("{374DE290-123F-4565-9164-39C4925E467B}", "C:\\users\\{user}\\Downloads"),
    ];

    /// `[Shell Folders]` and `[User Shell Folders]` under HKLM.
    pub const COMMON_SHELL_FOLDERS: &[(&str, &str)] = &[
        ("Common AppData", "C:\\ProgramData"),
        ("Common Desktop", "C:\\users\\Public\\Desktop"),
        ("Common Documents", "C:\\users\\Public\\Documents"),
        ("Common Programs", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs"),
        ("Common Start Menu", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu"),
    ];

    /// Variables a new process gets when its spawn request does not set them
    /// (the case-insensitive name decides). Same values the registry shows.
    pub const PROCESS_ENV: &[(&str, &str)] = &[
        ("SYSTEMDRIVE", "C:"),
        ("SystemRoot", "C:\\windows"),
        ("windir", "C:\\windows"),
        ("ComSpec", "C:\\windows\\system32\\cmd.exe"),
        ("OS", "Windows_NT"),
        ("USERNAME", "{user}"),
        ("WINEUSERNAME", "{user}"),
        ("USERDOMAIN", "{computer}"),
        ("COMPUTERNAME", "{computer}"),
        ("HOMEDRIVE", "C:"),
        ("HOMEPATH", "\\users\\{user}"),
        ("USERPROFILE", "C:\\users\\{user}"),
        ("LOCALAPPDATA", "C:\\users\\{user}\\AppData\\Local"),
        ("APPDATA", "C:\\users\\{user}\\AppData\\Roaming"),
        ("TEMP", "C:\\users\\{user}\\AppData\\Local\\Temp"),
        ("TMP", "C:\\users\\{user}\\AppData\\Local\\Temp"),
        ("PUBLIC", "C:\\users\\Public"),
        ("ProgramData", "C:\\ProgramData"),
        ("ALLUSERSPROFILE", "C:\\ProgramData"),
        ("ProgramFiles", "C:\\Program Files"),
        ("ProgramFiles(x86)", "C:\\Program Files (x86)"),
        ("Path", "C:\\windows\\system32;C:\\windows"),
    ];

    /// Host directory that carries the drive letters: `X:\\path` is
    /// `/partitions/X/path`. `vfsd` decides which volume each letter names; Ring0
    /// only rewrites the syntax.
    pub const DRIVES_ROOT: &str = "/partitions";

    /// Directories that exist under the host root of `C:` before the first
    /// process runs (lower-case: DOS paths are folded when mapped to the host).
    /// Parents come before children.
    pub const DRIVE_C_DIRS: &[&str] = &[
        "users",
        "users/{user_lower}",
        "users/{user_lower}/appdata",
        "users/{user_lower}/appdata/local",
        "users/{user_lower}/appdata/local/temp",
        "users/{user_lower}/appdata/roaming",
        "users/{user_lower}/desktop",
        "users/{user_lower}/documents",
        "users/{user_lower}/downloads",
        "users/{user_lower}/pictures",
        "users/{user_lower}/music",
        "users/{user_lower}/videos",
        "users/{user_lower}/temp",
        "users/public",
        "programdata",
        "windows",
        "windows/temp",
        "program files",
        "program files (x86)",
    ];
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::string::String;

    use super::*;

    fn spec() -> PlatformSpec<'static> {
        PlatformSpec {
            lcid: 0x0412,
            ansi_codepage: 949,
            oem_codepage: 949,
            system_dpi: 192,
            utc_offset_minutes: 540,
            zone: "Korea Standard Time",
            user: "rustos",
            computer: "RUSTOS",
            drive_c: "/partitions/C",
        }
    }

    fn korea() -> WindowsPlatform {
        WindowsPlatform::new(spec()).unwrap()
    }

    fn expanded(template: &str) -> String {
        let mut text = String::new();
        korea().expand(template, &mut text).unwrap();
        text
    }

    #[test]
    fn encoding_round_trips() {
        let platform = korea();
        assert_eq!(WindowsPlatform::decode(&platform.encode()), Ok(platform));
        assert_eq!(platform.zone(), "Korea Standard Time");
        assert_eq!((platform.user(), platform.computer(), platform.drive_c()), ("rustos", "RUSTOS", "/partitions/C"));
    }

    #[test]
    fn out_of_range_and_trailing_bytes_are_refused() {
        let bad = |edit: fn(&mut PlatformSpec<'static>)| {
            let mut spec = spec();
            edit(&mut spec);
            assert_eq!(WindowsPlatform::new(spec), Err(PlatformError::OutOfRange));
        };
        bad(|s| s.lcid = 0);
        bad(|s| s.system_dpi = 10);
        bad(|s| s.utc_offset_minutes = 24 * 60);
        bad(|s| s.zone = "");
        bad(|s| s.zone = "bad\u{e9}");
        bad(|s| s.user = "");
        bad(|s| s.user = "has space");
        bad(|s| s.user = "a-user-name-over-twenty");
        bad(|s| s.computer = "SIXTEEN-CHARS-XX");
        bad(|s| s.computer = "bad_name");
        bad(|s| s.drive_c = "partitions/C:");
        bad(|s| s.drive_c = "/");
        bad(|s| s.drive_c = "/tmp/../x");
        bad(|s| s.drive_c = "/tmp//x");
        bad(|s| s.drive_c = "/partitions/C/");
        bad(|s| s.drive_c = "/tmp/a b");
        let mut bytes = korea().encode();
        bytes[WINDOWS_PLATFORM_BYTES - 1] = 1;
        assert_eq!(WindowsPlatform::decode(&bytes), Err(PlatformError::Malformed));
        let mut bytes = korea().encode();
        bytes[0] = 1;
        assert_eq!(WindowsPlatform::decode(&bytes), Err(PlatformError::Malformed));
        assert_eq!(WindowsPlatform::decode(&bytes[..10]), Err(PlatformError::Malformed));
        // Garbage after a text field's length is a second encoding of the same platform.
        let mut bytes = korea().encode();
        bytes[OFFSET_USER + 6] = b'x';
        assert_eq!(WindowsPlatform::decode(&bytes), Err(PlatformError::Malformed));
    }

    #[test]
    fn placeholders_expand_and_unknown_ones_stay_visible() {
        assert_eq!(expanded("C:\\users\\{user}\\x"), "C:\\users\\rustos\\x");
        assert_eq!(expanded("{computer}/{hostname}/{user_lower}"), "RUSTOS/rustos/rustos");
        assert_eq!(expanded("{drive_c}/users"), "/partitions/C/users");
        assert_eq!(expanded("{nope} {user"), "{nope} {user");
    }

    #[test]
    fn every_layout_template_expands_without_leftovers() {
        let tables = [
            layout::MACHINE_ENV,
            layout::VOLATILE_ENV,
            layout::USER_ENV,
            layout::USER_SHELL_FOLDERS,
            layout::COMMON_SHELL_FOLDERS,
            layout::PROCESS_ENV,
        ];
        for table in tables {
            for (_, template) in table {
                assert!(!expanded(template).contains('{'), "{template}");
            }
        }
        for dir in layout::DRIVE_C_DIRS {
            let text = expanded(dir);
            assert!(!text.contains('{') && text == text.to_ascii_lowercase(), "{dir}");
        }
    }
}
