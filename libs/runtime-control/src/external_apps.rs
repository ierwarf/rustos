//! Applications that live on `C:` instead of in the signed system partition.
//!
//! The build never sees these. A person copies a self-contained folder to
//! `C:\apps\<name>` (`/partitions/C/apps/<name>`): the program, every library it needs,
//! and one `app.tsv` that registers it with the same line format as the signed
//! `desktop-programs.tsv`. The runtime finds them by scanning that directory.
//!
//! `C:` is mutable and unsigned, so an entry read from it gets strictly less
//! authority than a signed one. The signed registry always wins a name clash,
//! and an external entry may only describe a manual, unprivileged launch of a
//! program inside its own folder.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path};

use super::{parse_desktop_registry_entry, read_bounded_config_snapshot, DesktopProgramEntry, StartupMode};

/// Directory of installed applications on the `C:` volume.
pub const EXTERNAL_APPS_DIR: &str = "/partitions/C/apps";
/// Registry file inside each application folder.
pub const EXTERNAL_APP_MANIFEST: &str = "app.tsv";

/// A directory with more entries than this is not scanned further.
const MAX_EXTERNAL_APP_DIRS: usize = 64;
const MAX_EXTERNAL_MANIFEST_BYTES: usize = 64 * 1024;

#[derive(Debug, Default)]
pub struct ExternalAppScan {
    pub entries: Vec<DesktopProgramEntry>,
    /// `(folder, reason)` for every manifest or line that was refused.
    pub rejected: Vec<(String, &'static str)>,
}

/// Scans `root` (normally [`EXTERNAL_APPS_DIR`]) for `<name>/app.tsv`.
///
/// A missing `root` is an empty scan: `C:` may be absent, a RAM drive, or not
/// mounted yet. Any other failure to list it is an error, so a caller never
/// mistakes a broken volume for "no applications".
pub fn load_external_app_entries(root: &str) -> Result<ExternalAppScan, std::io::Error> {
    let mut scan = ExternalAppScan::default();
    let read_dir = match fs::read_dir(root) {
        Ok(read_dir) => read_dir,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(scan),
        Err(error) => return Err(error),
    };
    let mut names = Vec::new();
    for entry in read_dir.take(MAX_EXTERNAL_APP_DIRS) {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            names.push(name);
        }
    }
    names.sort();

    for name in names {
        if !valid_folder_name(&name) {
            scan.rejected.push((name, "folder name"));
            continue;
        }
        let manifest = Path::new(root).join(&name).join(EXTERNAL_APP_MANIFEST);
        let contents = match read_bounded_config_snapshot(&manifest, MAX_EXTERNAL_MANIFEST_BYTES) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                scan.rejected.push((name, "unreadable manifest"));
                continue;
            }
        };
        for line in contents.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(entry) = parse_desktop_registry_entry(line) else {
                scan.rejected.push((name.clone(), "malformed entry"));
                continue;
            };
            match admit(root, &name, &entry) {
                Ok(()) => scan.entries.push(entry),
                Err(reason) => scan.rejected.push((name.clone(), reason)),
            }
        }
    }
    Ok(scan)
}

/// Drops external entries that would shadow a signed one, by launch id or by
/// package id (the broker keys running programs and dependencies on it).
pub fn merge_external_entries(
    signed: &[DesktopProgramEntry],
    external: Vec<DesktopProgramEntry>,
) -> Vec<DesktopProgramEntry> {
    external
        .into_iter()
        .filter(|entry| {
            !signed.iter().any(|known| {
                known.desktop_file_id == entry.desktop_file_id || known.package_id == entry.package_id
            })
        })
        .collect()
}

fn valid_folder_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.'))
}

/// The authority an unsigned entry may carry. Everything refused here is a
/// signed-registry privilege: boot-time start, a privileged launch, a console,
/// dependencies on other packages, or a resource request.
fn admit(root: &str, folder: &str, entry: &DesktopProgramEntry) -> Result<(), &'static str> {
    if entry.package_id != folder {
        return Err("package_id must equal the folder name");
    }
    if !entry.desktop_file_id.ends_with(".desktop") || entry.desktop_file_id.contains('/') {
        return Err("desktop_id");
    }
    if entry.startup != StartupMode::None || entry.autostart_enabled {
        return Err("startup/autostart is for signed entries");
    }
    if entry.logical_admin {
        return Err("logical_admin is for signed entries");
    }
    if entry.console_hosted || entry.terminal {
        return Err("console/terminal entries are for signed entries");
    }
    if !entry.runtime_deps.is_empty() {
        return Err("deps are for signed entries");
    }
    if entry.application_request != Default::default() {
        return Err("application_request is for signed entries");
    }
    let own = Path::new(root).join(folder);
    let exec = Path::new(&entry.exec);
    if !exec.starts_with(&own)
        || exec.components().any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err("exec must be inside the application folder");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "/partitions/C/apps";

    fn line(extra: &str) -> String {
        format!(
            "desktop_id=chrome.desktop\tpackage_id=chrome\tstartup=none\tdisplay_name=Google Chrome\t\
             exec=/partitions/C/apps/chrome/chrome\tweight=1000\tlogical_admin=0\tconsole_hosted=0\tterminal=0\t\
             args=\tenv=\tdeps=\tautostart_enabled=0\thidden=0\tno_display=0\trequest_processes=0\t\
             request_threads=0\trequest_memory_pages=0{extra}"
        )
    }

    fn parse(text: &str) -> DesktopProgramEntry {
        parse_desktop_registry_entry(text).expect("fixture parses")
    }

    #[test]
    fn plain_manual_entry_inside_its_folder_is_admitted() {
        assert_eq!(admit(ROOT, "chrome", &parse(&line(""))), Ok(()));
    }

    #[test]
    fn unsigned_entries_cannot_carry_signed_registry_authority() {
        let cases = [
            ("startup=desktop", "startup/autostart is for signed entries"),
            ("autostart_enabled=1", "startup/autostart is for signed entries"),
            ("logical_admin=1", "logical_admin is for signed entries"),
            ("console_hosted=1", "console/terminal entries are for signed entries"),
            ("terminal=1", "console/terminal entries are for signed entries"),
            ("deps=uiserver", "deps are for signed entries"),
            ("request_threads=9", "application_request is for signed entries"),
            ("exec=/partitions/C/apps/other/chrome", "exec must be inside the application folder"),
            ("exec=/partitions/C/apps/chrome/../other/x", "exec must be inside the application folder"),
            ("exec=/apps/chrome/chrome", "exec must be inside the application folder"),
            ("package_id=uiserver", "package_id must equal the folder name"),
            ("desktop_id=a/b.desktop", "desktop_id"),
        ];
        for (replacement, reason) in cases {
            let (key, _) = replacement.split_once('=').unwrap();
            // The parser keeps the first occurrence, so the override goes first.
            let text = format!("{replacement}\t{}", line(""));
            let entry = parse(&text);
            assert_eq!(admit(ROOT, "chrome", &entry), Err(reason), "{key}");
        }
    }

    #[test]
    fn signed_entries_shadow_external_ones_by_id_and_by_package() {
        let signed = [parse(&line("").replace("package_id=chrome", "package_id=browser"))];
        assert!(merge_external_entries(&signed, vec![parse(&line(""))]).is_empty());
        let by_package = parse(&line("").replace("desktop_id=chrome.desktop", "desktop_id=x.desktop"));
        let signed = [parse(&line("").replace("desktop_id=chrome.desktop", "desktop_id=y.desktop"))];
        assert!(merge_external_entries(&signed, vec![by_package]).is_empty());
        assert_eq!(merge_external_entries(&[], vec![parse(&line(""))]).len(), 1);
    }

    #[test]
    fn scan_reads_each_folder_and_reports_what_it_refused() {
        let root = std::env::temp_dir().join(format!("rustos-external-apps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let root_str = root.to_str().unwrap().to_owned();
        let good = format!("{root_str}/chrome");
        let entry = line("").replace("/partitions/C/apps", &root_str);
        fs::create_dir_all(&good).unwrap();
        fs::write(format!("{good}/app.tsv"), format!("# comment\n{entry}\n")).unwrap();
        fs::create_dir_all(root.join("Bad Name")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::create_dir_all(root.join("evil")).unwrap();
        fs::write(root.join("evil/app.tsv"), format!("{entry}\n")).unwrap();

        let scan = load_external_app_entries(&root_str).unwrap();
        assert_eq!(scan.entries.len(), 1);
        assert_eq!(scan.entries[0].package_id, "chrome");
        let reasons = scan.rejected.iter().map(|(_, reason)| *reason).collect::<Vec<_>>();
        assert!(reasons.contains(&"folder name"));
        assert!(reasons.contains(&"package_id must equal the folder name"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_apps_directory_is_an_empty_scan() {
        let scan = load_external_app_entries("/definitely/not/there").unwrap();
        assert!(scan.entries.is_empty() && scan.rejected.is_empty());
    }
}
