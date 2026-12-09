//! Declarative seed of the Windows NT registry and object namespace.
//!
//! - **Owner:** this table is the only place a seeded registry value, symbolic
//!   link or font substitution is written down. Kernel-compat renders it into
//!   its key tree (`registry::RegistryStore::ensure_seeded`); the values that
//!   depend on the published profile (locale, zone, DPI, account) are rendered
//!   from [`crate::platform`] into the key paths named by [`paths`].
//! - **Forbidden:** a registry literal in Ring0 code, and a second copy of the
//!   font alias list (the per-user `Wine\Fonts\Replacements` key and the
//!   machine `FontSubstitutes` key are both rendered from [`fonts::ALIASES`]).
//!
//! Paths are relative to the hive: `Machine` keys live under
//! `\Registry\Machine`, `User` keys under each user hive the personality
//! exposes (`.Default` and the active token SID).

/// Which hive(s) a [`Key`] is written to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Machine,
    /// Every user hive.
    User,
}

/// A value payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Data {
    Sz(&'static str),
    ExpandSz(&'static str),
    Dword(u32),
    Binary(&'static [u8]),
    MultiSz(&'static [&'static str]),
}

#[derive(Clone, Copy, Debug)]
pub struct Value {
    pub name: &'static str,
    pub data: Data,
}

/// One key with its seeded values. `strings` are further `REG_SZ` values
/// written as `(name, text)` pairs, so a table shared by several keys is not
/// restated.
#[derive(Clone, Copy, Debug)]
pub struct Key {
    pub scope: Scope,
    pub path: &'static str,
    pub values: &'static [Value],
    pub strings: &'static [(&'static str, &'static str)],
}

/// An NT object-namespace symbolic link: `(link, target)`.
pub type Symlink = (&'static str, &'static str);

const fn sz(name: &'static str, text: &'static str) -> Value {
    Value { name, data: Data::Sz(text) }
}

const fn dword(name: &'static str, value: u32) -> Value {
    Value { name, data: Data::Dword(value) }
}

/// A `SystemLink` value: `face` falls back to the Korean CJK face.
const fn link(face: &'static str) -> Value {
    Value { name: face, data: Data::MultiSz(&[fonts::CJK_SANS_LINK]) }
}

const fn key(scope: Scope, path: &'static str, values: &'static [Value]) -> Key {
    Key { scope, path, values, strings: &[] }
}

const fn strings(
    scope: Scope,
    path: &'static str,
    strings: &'static [(&'static str, &'static str)],
) -> Key {
    Key { scope, path, values: &[], strings }
}

/// Key paths the profile renderer writes (see `platform::layout` for values).
pub mod paths {
    pub const CODE_PAGE: &str = "System\\CurrentControlSet\\Control\\Nls\\CodePage";
    pub const NLS_LANGUAGE: &str = "System\\CurrentControlSet\\Control\\Nls\\Language";
    pub const TIME_ZONE_INFORMATION: &str =
        "System\\CurrentControlSet\\Control\\TimeZoneInformation";
    pub const TIME_ZONES: &str = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones";
    pub const MACHINE_ENVIRONMENT: &str =
        "System\\CurrentControlSet\\Control\\Session Manager\\Environment";
    pub const COMPUTER_NAME: &str = "System\\CurrentControlSet\\Control\\ComputerName";
    pub const TCPIP_PARAMETERS: &str = "System\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    /// `Shell Folders` is what Explorer publishes, `User Shell Folders` what
    /// applications may rewrite; both hold the same default paths.
    pub const SHELL_FOLDERS: [&str; 2] = [
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
    ];
    pub const USER_DESKTOP: &str = "Control Panel\\Desktop";
    pub const USER_VOLATILE_ENVIRONMENT: &str = "Volatile Environment";
    pub const USER_ENVIRONMENT: &str = "Environment";
}

/// Fonts the personality ships (`tools/xtask` stages them under
/// `/usr/share/fonts`) and how Windows font names resolve onto them.
pub mod fonts {
    pub const SANS: &str = "Noto Sans";
    pub const MONO: &str = "Noto Mono";
    /// Full names win32u keys FontLink entries by.
    pub const SANS_REGULAR: &str = "Noto Sans Regular";
    pub const SANS_BOLD: &str = "Noto Sans Bold";
    pub const SANS_ITALIC: &str = "Noto Sans Italic";
    pub const SANS_BOLD_ITALIC: &str = "Noto Sans Bold Italic";
    pub const MONO_REGULAR: &str = "Noto Mono Regular";
    pub const MONO_BOLD: &str = "Noto Mono Bold";
    pub const CJK_SANS_KR: &str = "Noto Sans CJK KR";
    pub const CJK_SERIF_KR: &str = "Noto Serif CJK KR";
    /// File of the CJK collection that carries [`CJK_SANS_KR`].
    pub const CJK_SANS_FILE: &str = "NotoSansCJK-Regular.ttc";

    /// Directories Wine scans for fonts (Wine `Z:` paths).
    pub const SEARCH_PATH: &str =
        "Z:\\usr\\share\\fonts\\truetype\\noto;Z:\\usr\\share\\fonts\\opentype\\noto";

    /// `(Windows font name, shipped family)`.
    pub const ALIASES: &[(&str, &str)] = &[
        ("Arial", SANS),
        ("Arial Black", SANS),
        ("Segoe UI", SANS),
        ("Tahoma", SANS),
        ("Verdana", SANS),
        ("Microsoft Sans Serif", SANS),
        ("MS Sans Serif", SANS),
        ("MS Shell Dlg", SANS),
        ("MS Shell Dlg 2", SANS),
        ("Malgun Gothic", CJK_SANS_KR),
        ("맑은 고딕", CJK_SANS_KR),
        ("Gulim", CJK_SANS_KR),
        ("GulimChe", CJK_SANS_KR),
        ("굴림", CJK_SANS_KR),
        ("굴림체", CJK_SANS_KR),
        ("Dotum", CJK_SANS_KR),
        ("DotumChe", CJK_SANS_KR),
        ("돋움", CJK_SANS_KR),
        ("돋움체", CJK_SANS_KR),
        ("Batang", CJK_SERIF_KR),
        ("바탕", CJK_SERIF_KR),
        ("Times New Roman", CJK_SERIF_KR),
        ("MS Serif", CJK_SERIF_KR),
        ("Courier New", MONO),
        ("Consolas", MONO),
        ("Lucida Console", MONO),
    ];

    /// `file,family` FontLink data: GDI has no per-glyph fallback beyond
    /// FontLink, and the Latin families above carry no Hangul, so each is
    /// linked to the Korean face of the CJK collection.
    pub const CJK_SANS_LINK: &str = "NotoSansCJK-Regular.ttc,Noto Sans CJK KR";
}

/// `\??\C:`, `\SystemRoot`: the DOS device and system-root links.
pub const SYMLINKS: &[Symlink] = &[
    ("\\??\\C:", "\\Device\\HarddiskVolume1"),
    ("\\DosDevices\\C:", "\\??\\C:"),
    ("\\SystemRoot", "\\??\\C:\\windows"),
];

/// Windows 10 22H2 identity (`CurrentVersion` reports 6.3 as Windows 10 does
/// to applications that were not manifested for it).
const CURRENT_VERSION: &[Value] = &[
    sz("ProductName", "Windows 10 Pro"),
    sz("CurrentVersion", "6.3"),
    sz("CurrentBuild", "19045"),
    sz("CurrentBuildNumber", "19045"),
    sz("SystemRoot", "C:\\windows"),
    sz("PathName", "C:\\windows"),
    dword("CurrentMajorVersionNumber", 10),
    dword("CurrentMinorVersionNumber", 0),
];

/// Signature blob Wine's CryptoAPI stubs return for every provider.
const PROVIDER_SIGNATURE: &[u8] = &[0xde, 0xad, 0xbe, 0xef];

const CRYPTO: &str = "Software\\Microsoft\\Cryptography";

macro_rules! crypto_provider {
    ($name:literal, $type:expr) => {
        key(
            Scope::Machine,
            concat!("Software\\Microsoft\\Cryptography\\Defaults\\Provider\\", $name),
            &[
                sz("Image Path", "C:\\windows\\system32\\rsaenh.dll"),
                Value { name: "Signature", data: Data::Binary(PROVIDER_SIGNATURE) },
                dword("Type", $type),
            ],
        )
    };
}

macro_rules! crypto_type {
    ($name:literal, $provider:literal, $label:literal) => {
        key(
            Scope::Machine,
            concat!("Software\\Microsoft\\Cryptography\\Defaults\\Provider Types\\", $name),
            &[sz("Name", $provider), sz("TypeName", $label)],
        )
    };
}

macro_rules! inproc_server {
    ($clsid:literal, $dll:literal) => {
        key(
            Scope::Machine,
            concat!("Software\\Classes\\CLSID\\", $clsid, "\\InprocServer32"),
            &[sz("", concat!("C:\\windows\\system32\\", $dll)), sz("ThreadingModel", "Both")],
        )
    };
}

/// Every seeded key whose values do not depend on the published profile.
pub const KEYS: &[Key] = &[
    key(Scope::Machine, "Software\\Microsoft\\Windows NT\\CurrentVersion", CURRENT_VERSION),
    // `ACP` and `OEMCP` come from the profile.
    key(Scope::Machine, paths::CODE_PAGE, &[sz("MACCP", "10000")]),
    key(Scope::Machine, paths::TCPIP_PARAMETERS, &[sz("Domain", "")]),
    // Existence is what Wine probes; `RtlFormatCurrentUserKeyPath` -> HKCU
    // must resolve cleanly in both hives.
    key(Scope::User, "Software\\Wine", &[]),
    key(Scope::Machine, "Software\\Wine", &[]),
    key(Scope::User, "Software\\Wine\\Fonts", &[sz("Path", fonts::SEARCH_PATH)]),
    strings(Scope::User, "Software\\Wine\\Fonts\\Replacements", fonts::ALIASES),
    strings(
        Scope::Machine,
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes",
        fonts::ALIASES,
    ),
    // GDI looks a link up by the face's full name (`Noto Sans Regular`), and
    // win32u ignores a value named after a font substitute.
    key(
        Scope::Machine,
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\FontLink\\SystemLink",
        &[
            link(fonts::SANS_REGULAR),
            link(fonts::SANS_BOLD),
            link(fonts::SANS_ITALIC),
            link(fonts::SANS_BOLD_ITALIC),
            link(fonts::MONO_REGULAR),
            link(fonts::MONO_BOLD),
        ],
    ),
    inproc_server!("{4590f811-1d3a-11d0-891f-00aa004b2e24}", "wbemprox.dll"),
    inproc_server!("{674b6698-ee92-11d0-ad71-00c04fd8fdff}", "wbemprox.dll"),
    inproc_server!("{cb8555cc-9128-11d1-ad9b-00c04fd8fdff}", "wbemprox.dll"),
    inproc_server!("{cacaf262-9370-4615-a13b-9f5539da4c0a}", "windowscodecs.dll"),
    inproc_server!("{317d06e8-5f24-433d-bdf7-79ce68d8abc2}", "windowscodecs.dll"),
    key(Scope::Machine, CRYPTO, &[sz("MachineGuid", "52555354-4f53-4000-8000-000000000001")]),
    crypto_provider!("Microsoft Base Cryptographic Provider v1.0", 1),
    crypto_provider!("Microsoft Enhanced Cryptographic Provider v1.0", 1),
    crypto_provider!("Microsoft Strong Cryptographic Provider", 1),
    crypto_provider!("Microsoft RSA SChannel Cryptographic Provider", 12),
    crypto_provider!("Microsoft Enhanced RSA and AES Cryptographic Provider", 24),
    crypto_provider!("Microsoft Enhanced RSA and AES Cryptographic Provider (Prototype)", 24),
    crypto_type!(
        "Type 001",
        "Microsoft Enhanced Cryptographic Provider v1.0",
        "RSA Full (Signature and Key Exchange)"
    ),
    crypto_type!("Type 012", "Microsoft RSA SChannel Cryptographic Provider", "RSA SChannel"),
    crypto_type!(
        "Type 024",
        "Microsoft Enhanced RSA and AES Cryptographic Provider",
        "RSA Full and AES"
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn font_aliases_have_one_entry_per_name_and_resolve_onto_shipped_families() {
        let shipped = [
            fonts::SANS,
            fonts::MONO,
            fonts::CJK_SANS_KR,
            fonts::CJK_SERIF_KR,
        ];
        for (i, (alias, family)) in fonts::ALIASES.iter().enumerate() {
            assert!(shipped.contains(family), "{alias} -> unknown family {family}");
            assert!(
                fonts::ALIASES[..i]
                    .iter()
                    .all(|(other, _)| !other.eq_ignore_ascii_case(alias)),
                "duplicate alias {alias}"
            );
        }
    }

    #[test]
    fn system_links_name_real_families_and_the_shipped_collection() {
        assert!(fonts::CJK_SANS_LINK.starts_with(fonts::CJK_SANS_FILE));
        assert!(fonts::CJK_SANS_LINK.ends_with(fonts::CJK_SANS_KR));
        for key in KEYS {
            if !key.path.ends_with("FontLink\\SystemLink") {
                continue;
            }
            assert!(!key.values.is_empty());
            for value in key.values {
                assert!(
                    fonts::ALIASES.iter().all(|(alias, _)| *alias != value.name),
                    "{} is a substitute, win32u would ignore its link",
                    value.name
                );
            }
        }
    }

    #[test]
    fn key_paths_are_relative_and_unique_per_scope() {
        for (i, key) in KEYS.iter().enumerate() {
            assert!(!key.path.starts_with('\\') && !key.path.contains("\\\\"), "{}", key.path);
            assert!(
                KEYS[..i].iter().all(|other| {
                    other.scope != key.scope || !other.path.eq_ignore_ascii_case(key.path)
                }),
                "duplicate key {}",
                key.path
            );
        }
    }
}
