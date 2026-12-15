//! Platform profile: the display, clock and locale facts every layer must agree on.
//!
//! - **Owner:** this crate owns the grammar, ranges and derived values of the
//!   `[display]`, `[clock]`, `[locale]`, `[identity]` and `[windows]` sections
//!   of `ui.conf`. `uiserver` delegates those sections here; `loaderd`'s build
//!   script parses them with this crate and embeds the Windows view
//!   (`rustos_user_abi::platform::WindowsPlatform`), which `loaderd` publishes
//!   to Ring0 when it first starts a PE image.
//! - **Why one crate:** the scale used to exist as a uiserver percentage, a
//!   Windows driver constant (96 DPI) and a missing `LogPixels` key; the
//!   clock offset as a uiserver minute count and a UTC registry bias; the
//!   locale as 0x0409 literals in five kernel places. Every one of those now
//!   derives from the same three sections.
//! - **Forbidden:** a language that is not in [`LANGUAGES`] (its code pages
//!   would be guesses), silently defaulting an unknown key, any parser of these
//!   sections outside this crate.

use rustos_user_abi::platform::{
    PlatformError, PlatformSpec, WindowsPlatform, WINDOWS_PLATFORM_COMPUTER_BYTES,
    WINDOWS_PLATFORM_MAX_UTC_OFFSET_MINUTES, WINDOWS_PLATFORM_MIN_UTC_OFFSET_MINUTES,
    WINDOWS_PLATFORM_USER_BYTES, WINDOWS_PLATFORM_ZONE_BYTES,
};

/// Repository path of the file the platform sections are edited in.
pub const SOURCE_PATH: &str = "assets/ui/bundle/ui.conf";

pub const MIN_DISPLAY_SCALE_PERCENT: u32 = 50;
pub const MAX_DISPLAY_SCALE_PERCENT: u32 = 400;
pub const DEFAULT_DISPLAY_SCALE_PERCENT: u32 = 200;
pub const MIN_UTC_OFFSET_MINUTES: i32 = WINDOWS_PLATFORM_MIN_UTC_OFFSET_MINUTES;
pub const MAX_UTC_OFFSET_MINUTES: i32 = WINDOWS_PLATFORM_MAX_UTC_OFFSET_MINUTES;
/// Integer output scale for a UI scale percentage: 100% -> 1, 150% and 200% -> 2.
pub const fn output_scale(scale_percent: u32) -> u32 {
    let rounded = (scale_percent + 50) / 100;
    if rounded < 1 {
        1
    } else if rounded > 4 {
        4
    } else {
        rounded
    }
}

pub const DEFAULT_ZONE_NAME: &str = "UTC";
pub const DEFAULT_USER_NAME: &str = "rustos";
pub const DEFAULT_COMPUTER_NAME: &str = "RUSTOS";
/// Host directory that backs `C:\` of the Windows personality.
pub const DEFAULT_DRIVE_C: &str = "/partitions/C";
/// Pixels per inch at 100%.
pub const BASE_DPI: u32 = 96;

/// A locale RustOS ships NLS tables for. The code pages are those of the
/// Windows locale (`locale.nls` `idefaultansicodepage`/`idefaultcodepage`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Language {
    pub tag: &'static str,
    pub lcid: u16,
    pub ansi_codepage: u16,
    pub oem_codepage: u16,
}

pub const LANGUAGES: &[Language] = &[
    Language { tag: "ko-KR", lcid: 0x0412, ansi_codepage: 949, oem_codepage: 949 },
    Language { tag: "en-US", lcid: 0x0409, ansi_codepage: 1252, oem_codepage: 437 },
];

pub const DEFAULT_LANGUAGE: &str = "en-US";

pub fn language(tag: &str) -> Option<Language> {
    LANGUAGES.iter().copied().find(|language| language.tag == tag)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlatformProfile {
    pub scale_percent: u32,
    pub utc_offset_minutes: i32,
    pub zone_name: String,
    pub language: Language,
    pub user_name: String,
    pub computer_name: String,
    pub drive_c: String,
}

impl Default for PlatformProfile {
    fn default() -> Self {
        Self {
            scale_percent: DEFAULT_DISPLAY_SCALE_PERCENT,
            utc_offset_minutes: 0,
            zone_name: DEFAULT_ZONE_NAME.to_owned(),
            language: language(DEFAULT_LANGUAGE).expect("default language is in the table"),
            user_name: DEFAULT_USER_NAME.to_owned(),
            computer_name: DEFAULT_COMPUTER_NAME.to_owned(),
            drive_c: DEFAULT_DRIVE_C.to_owned(),
        }
    }
}

impl PlatformProfile {
    /// Integer scale the compositor advertises (`wl_output.scale`).
    pub fn output_scale(&self) -> u32 {
        output_scale(self.scale_percent)
    }

    /// System DPI Windows reports: 96 times the integer output scale, because
    /// a Windows surface is a buffer of physical pixels shown at
    /// `set_buffer_scale(output_scale)`. A fractional percent therefore rounds
    /// for Windows applications exactly as it does for `wl_output`.
    pub fn system_dpi(&self) -> u32 {
        BASE_DPI * self.output_scale()
    }

    pub fn to_windows(&self) -> Result<WindowsPlatform, PlatformError> {
        WindowsPlatform::new(PlatformSpec {
            lcid: self.language.lcid,
            ansi_codepage: self.language.ansi_codepage,
            oem_codepage: self.language.oem_codepage,
            system_dpi: self.system_dpi(),
            utc_offset_minutes: self.utc_offset_minutes,
            zone: &self.zone_name,
            user: &self.user_name,
            computer: &self.computer_name,
            drive_c: &self.drive_c,
        })
    }
}

/// The sections this crate owns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Section {
    Display,
    Clock,
    Locale,
    Identity,
    Windows,
}

impl Section {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "display" => Some(Self::Display),
            "clock" => Some(Self::Clock),
            "locale" => Some(Self::Locale),
            "identity" => Some(Self::Identity),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }
}

/// Accepts the key/value lines of the platform sections, one at a time, so a
/// host parser with its own line numbering and other sections (`uiserver`)
/// shares the exact rules.
#[derive(Default)]
pub struct PlatformParser {
    scale_percent: Option<u32>,
    utc_offset_minutes: Option<i32>,
    zone_name: Option<String>,
    language: Option<Language>,
    user_name: Option<String>,
    computer_name: Option<String>,
    drive_c: Option<String>,
    seen: [bool; 5],
}

impl PlatformParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `section` header appeared; a repeated header is an error.
    pub fn open(&mut self, section: Section) -> Result<(), String> {
        let slot = &mut self.seen[section as usize];
        if *slot {
            return Err(format!("duplicate [{}] section", section_name(section)));
        }
        *slot = true;
        Ok(())
    }

    pub fn accept(&mut self, section: Section, key: &str, value: &str) -> Result<(), String> {
        match (section, key) {
            (Section::Display, "scale_percent") => {
                once(&self.scale_percent, key)?;
                let percent = value
                    .parse::<u32>()
                    .map_err(|_| "`scale_percent` must be a whole number".to_owned())?;
                if !(MIN_DISPLAY_SCALE_PERCENT..=MAX_DISPLAY_SCALE_PERCENT).contains(&percent) {
                    return Err(format!(
                        "`scale_percent` must be within \
                         {MIN_DISPLAY_SCALE_PERCENT}..={MAX_DISPLAY_SCALE_PERCENT}"
                    ));
                }
                self.scale_percent = Some(percent);
            }
            (Section::Display, _) => return Err(format!("unknown display key `{key}`")),
            (Section::Clock, "utc_offset_minutes") => {
                once(&self.utc_offset_minutes, key)?;
                let minutes = value
                    .parse::<i32>()
                    .map_err(|_| "`utc_offset_minutes` must be an integer".to_owned())?;
                if !(MIN_UTC_OFFSET_MINUTES..=MAX_UTC_OFFSET_MINUTES).contains(&minutes) {
                    return Err(format!(
                        "`utc_offset_minutes` must be within \
                         {MIN_UTC_OFFSET_MINUTES}..={MAX_UTC_OFFSET_MINUTES}"
                    ));
                }
                self.utc_offset_minutes = Some(minutes);
            }
            (Section::Clock, "zone_name") => {
                once(&self.zone_name, key)?;
                if value.len() > WINDOWS_PLATFORM_ZONE_BYTES
                    || !value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
                {
                    return Err(format!(
                        "`zone_name` must be printable ASCII of at most \
                         {WINDOWS_PLATFORM_ZONE_BYTES} bytes"
                    ));
                }
                self.zone_name = Some(value.to_owned());
            }
            (Section::Clock, _) => return Err(format!("unknown clock key `{key}`")),
            (Section::Locale, "language") => {
                once(&self.language, key)?;
                self.language = Some(language(value).ok_or_else(|| {
                    let known: Vec<&str> = LANGUAGES.iter().map(|language| language.tag).collect();
                    format!("unknown language `{value}`, expected one of {}", known.join(", "))
                })?);
            }
            (Section::Locale, _) => return Err(format!("unknown locale key `{key}`")),
            (Section::Identity, "user_name") => {
                once(&self.user_name, key)?;
                if !name_ok(value, WINDOWS_PLATFORM_USER_BYTES, b"_-") {
                    return Err(format!(
                        "`user_name` must be 1..={WINDOWS_PLATFORM_USER_BYTES} ASCII letters, \
                         digits, `_` or `-`, starting with a letter or digit"
                    ));
                }
                self.user_name = Some(value.to_owned());
            }
            (Section::Identity, "computer_name") => {
                once(&self.computer_name, key)?;
                if !name_ok(value, WINDOWS_PLATFORM_COMPUTER_BYTES - 1, b"-") {
                    return Err(format!(
                        "`computer_name` must be 1..={} ASCII letters, digits or `-`, \
                         starting with a letter or digit",
                        WINDOWS_PLATFORM_COMPUTER_BYTES - 1
                    ));
                }
                self.computer_name = Some(value.to_owned());
            }
            (Section::Identity, _) => return Err(format!("unknown identity key `{key}`")),
            (Section::Windows, "drive_c") => {
                once(&self.drive_c, key)?;
                // Full validation is the wire type's (`finish`); fail here for the line number.
                self.drive_c = Some(value.to_owned());
            }
            (Section::Windows, _) => return Err(format!("unknown windows key `{key}`")),
        }
        Ok(())
    }

    pub fn finish(self) -> Result<PlatformProfile, String> {
        let default = PlatformProfile::default();
        let utc_offset_minutes = self.utc_offset_minutes.unwrap_or(default.utc_offset_minutes);
        let profile = PlatformProfile {
            scale_percent: self.scale_percent.unwrap_or(default.scale_percent),
            utc_offset_minutes,
            zone_name: self.zone_name.unwrap_or_else(|| offset_zone_name(utc_offset_minutes)),
            language: self.language.unwrap_or(default.language),
            user_name: self.user_name.unwrap_or(default.user_name),
            computer_name: self.computer_name.unwrap_or(default.computer_name),
            drive_c: self.drive_c.unwrap_or(default.drive_c),
        };
        profile.to_windows().map_err(|error| format!("{error:?}"))?;
        Ok(profile)
    }
}

/// Name for an offset the profile did not name: `UTC`, or `UTC+09:00`.
pub fn offset_zone_name(utc_offset_minutes: i32) -> String {
    if utc_offset_minutes == 0 {
        return DEFAULT_ZONE_NAME.to_owned();
    }
    let sign = if utc_offset_minutes < 0 { '-' } else { '+' };
    let magnitude = utc_offset_minutes.abs();
    format!("UTC{sign}{:02}:{:02}", magnitude / 60, magnitude % 60)
}

fn section_name(section: Section) -> &'static str {
    match section {
        Section::Display => "display",
        Section::Clock => "clock",
        Section::Locale => "locale",
        Section::Identity => "identity",
        Section::Windows => "windows",
    }
}

fn name_ok(value: &str, max: usize, extra: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

fn once<T>(slot: &Option<T>, key: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate `{key}`"));
    }
    Ok(())
}

/// Parses the platform sections out of a whole `ui.conf` or a staged
/// `platform.conf`. Other sections (`[layout]`, `[font.*]`) are skipped
/// unread: `uiserver` validates them.
pub fn parse_text(text: &str) -> Result<PlatformProfile, String> {
    let mut parser = PlatformParser::new();
    let mut section: Option<Option<Section>> = None;
    for (index, raw) in text.lines().enumerate() {
        let at = |message: String| format!("line {}: {message}", index + 1);
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix('[') {
            let name = name
                .strip_suffix(']')
                .ok_or_else(|| at("section header is missing its closing ]".to_owned()))?
                .trim();
            let known = Section::from_name(name);
            if let Some(known) = known {
                parser.open(known).map_err(at)?;
            }
            section = Some(known);
            continue;
        }
        let (key, value) =
            line.split_once('=').ok_or_else(|| at("expected `key = value`".to_owned()))?;
        let (key, value) = (key.trim(), value.trim());
        if value.is_empty() {
            return Err(at(format!("`{key}` has no value")));
        }
        match section {
            None => return Err(at("key outside any section".to_owned())),
            Some(None) => {}
            Some(Some(known)) => parser.accept(known, key, value).map_err(at)?,
        }
    }
    parser.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KOREA: &str = "[display]\nscale_percent = 200\n[clock]\nutc_offset_minutes = 540\n\
                         zone_name = Korea Standard Time\n[locale]\nlanguage = ko-KR\n";

    #[test]
    fn korean_profile_maps_to_windows_facts() {
        let profile = parse_text(KOREA).unwrap();
        let windows = profile.to_windows().unwrap();
        assert_eq!(
            (windows.lcid, windows.ansi_codepage, windows.oem_codepage, windows.system_dpi),
            (0x0412, 949, 949, 192)
        );
        assert_eq!((windows.utc_offset_minutes, windows.zone()), (540, "Korea Standard Time"));
    }

    #[test]
    fn dpi_follows_the_integer_output_scale() {
        let mut profile = PlatformProfile::default();
        for (percent, dpi) in [(50, 96), (100, 96), (125, 96), (150, 192), (175, 192), (200, 192), (400, 384)] {
            profile.scale_percent = percent;
            assert_eq!(profile.system_dpi(), dpi, "{percent}%");
        }
    }

    #[test]
    fn identity_and_drive_c_default_and_override() {
        let default = parse_text(KOREA).unwrap().to_windows().unwrap();
        assert_eq!((default.user(), default.computer(), default.drive_c()), ("rustos", "RUSTOS", "/partitions/C"));
        let text = format!("{KOREA}[identity]\nuser_name = hana\ncomputer_name = DESK-1\n[windows]\ndrive_c = /partitions/C/drive_c\n");
        let custom = parse_text(&text).unwrap().to_windows().unwrap();
        assert_eq!((custom.user(), custom.computer(), custom.drive_c()), ("hana", "DESK-1", "/partitions/C/drive_c"));
        for (bad, expect) in [
            ("[identity]\nuser_name = a b\n", "`user_name` must be"),
            ("[identity]\ncomputer_name = SIXTEEN-CHARS-XX\n", "`computer_name` must be"),
            ("[identity]\nhome = x\n", "unknown identity key"),
            ("[windows]\ndrive_c = relative/path\n", "OutOfRange"),
            ("[windows]\ndrive_c = /a/../b\n", "OutOfRange"),
            ("[windows]\nroot = /x\n", "unknown windows key"),
        ] {
            let error = parse_text(bad).unwrap_err();
            assert!(error.contains(expect), "{bad:?} -> {error}");
        }
    }

    #[test]
    fn other_sections_are_skipped_but_platform_errors_are_reported() {
        let text = format!("{KOREA}[layout]\nanything = 1\n[font.body]\nfile = x\n");
        assert!(parse_text(&text).is_ok());
        for (bad, expect) in [
            ("[display]\nscale_percent = 10\n", "must be within"),
            ("[display]\nscale_percent = 100\nscale_percent = 100\n", "duplicate `scale_percent`"),
            ("[display]\nzoom = 1\n", "unknown display key"),
            ("[locale]\nlanguage = fr-FR\n", "unknown language"),
            ("[locale]\n[locale]\n", "duplicate [locale] section"),
            ("scale_percent = 1\n", "outside any section"),
        ] {
            let error = parse_text(bad).unwrap_err();
            assert!(error.contains(expect), "{bad:?} -> {error}");
        }
    }

    #[test]
    fn an_unnamed_offset_gets_a_derived_zone_name() {
        let profile = parse_text("[clock]\nutc_offset_minutes = -300\n").unwrap();
        assert_eq!(profile.zone_name, "UTC-05:00");
        assert_eq!(offset_zone_name(540), "UTC+09:00");
        assert_eq!(offset_zone_name(0), "UTC");
    }

    #[test]
    fn empty_input_is_the_documented_default() {
        let profile = parse_text("").unwrap();
        assert_eq!(profile, PlatformProfile::default());
        assert_eq!(profile.to_windows().unwrap().lcid, 0x0409);
    }
}
