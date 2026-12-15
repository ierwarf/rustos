// Evidence and contract for `kvm-smoke --launch-desktop <desktop-id>`: the
// private, KVM-only request that runtimed launch one registered desktop entry
// once the UI is ready, through its ordinary launch path. Owner contract:
// `docs/ai/commands.md` (KVM smoke arguments) and `services/runtimed/src/
// kvm_launch_desktop.rs`.
//
// The request is a contract file on the per-run private boot disk. Without it
// runtimed changes no behavior, and the file is never part of a product image.

const PRIVATE_LAUNCH_DESKTOP_CONTRACT_PATH: &str =
    "system/registry/system/kvm-launch-desktop-v1.env";
/// Must equal `CONTRACT_HEADER` in `services/runtimed/src/kvm_launch_desktop.rs`.
const LAUNCH_DESKTOP_CONTRACT_HEADER: &str = "contract=rustos-kvm-launch-desktop-v1";
/// Must equal `MAX_DESKTOP_ID_BYTES` in the runtimed parser.
const LAUNCH_DESKTOP_ID_MAX_BYTES: usize = 64;
const LAUNCH_DESKTOP_SUFFIX: &str = ".desktop";
const LAUNCH_DESKTOP_FAIL_MARKER: &str = "runtimed: kvm launch-desktop FAIL";
const LAUNCH_DESKTOP_LAUNCHED_PREFIX: &str = "runtimed: kvm launch-desktop launched desktop_id=";

/// The registry file-name grammar `package_manifest` enforces for package ids
/// (`[A-Za-z0-9_-]+`) plus the `-N` entry index and the `.desktop` suffix.
fn validate_launch_desktop_id(id: &str) -> Result<()> {
    let Some(stem) = id.strip_suffix(LAUNCH_DESKTOP_SUFFIX) else {
        bail!("--launch-desktop must be a desktop id ending in `.desktop`, got {id:?}");
    };
    if stem.is_empty() {
        bail!("--launch-desktop id has an empty name before `.desktop`: {id:?}");
    }
    if id.len() > LAUNCH_DESKTOP_ID_MAX_BYTES {
        bail!(
            "--launch-desktop id is longer than {LAUNCH_DESKTOP_ID_MAX_BYTES} bytes: {} bytes",
            id.len()
        );
    }
    if let Some(bad) = stem
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
    {
        bail!(
            "--launch-desktop id {id:?} contains {bad:?}; only ASCII letters, digits, '-' and '_' before `.desktop` are allowed (no path separators)"
        );
    }
    Ok(())
}

/// The id must be a file of the staged registry (`usr/share/applications`), the
/// one runtimed's catalog is built from. An unknown id is refused before any
/// guest boots; runtimed re-checks against its own loaded catalog.
///
/// With `--os-disk` an id the staged registry does not know is let through: it
/// may be an application installed by hand on that disk's `C:`
/// (`/partitions/C/apps/<name>/app.tsv`), which xtask never reads. runtimed still
/// refuses it at boot if it is not there.
fn validate_launch_desktop_registered(
    applications_dir: &Path,
    id: &str,
    may_be_on_c: bool,
) -> Result<()> {
    validate_launch_desktop_id(id)?;
    let path = applications_dir.join(id);
    if path.is_file() {
        let entry = fs::read_to_string(&path)
            .with_context(|| format!("--launch-desktop {id}: cannot read {}", path.display()))?;
        return validate_launch_desktop_launchable(id, &entry);
    }
    if may_be_on_c {
        return Ok(());
    }
    let mut known = fs::read_dir(applications_dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .filter(|name| name.ends_with(LAUNCH_DESKTOP_SUFFIX))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    known.sort();
    bail!(
        "--launch-desktop {id}: no such desktop entry in the staged registry {} (known: {}); run `cargo xtask build` if the image is stale",
        applications_dir.display(),
        if known.is_empty() {
            String::from("none")
        } else {
            known.join(", ")
        }
    );
}

/// runtimed registers only `X-RustOS-Startup=none` entries that are neither
/// `Hidden` nor `NoDisplay` as launchable programs
/// (`services/runtimed/src/catalog.rs` `register_manual_programs`); any other
/// staged entry would boot only to end in `unknown-desktop-id`.
fn validate_launch_desktop_launchable(id: &str, entry: &str) -> Result<()> {
    let value = |key: &str| {
        entry
            .lines()
            .find_map(|line| line.trim().strip_prefix(key)?.strip_prefix('='))
            .map(str::trim)
    };
    for key in ["NoDisplay", "Hidden"] {
        if value(key) == Some("true") {
            bail!(
                "--launch-desktop {id}: the entry is {key}=true, which runtimed does not register as a launchable program"
            );
        }
    }
    if let Some(startup) = value("X-RustOS-Startup").filter(|startup| *startup != "none") {
        bail!(
            "--launch-desktop {id}: the entry has X-RustOS-Startup={startup}; runtimed launches only startup=none programs"
        );
    }
    Ok(())
}

fn render_launch_desktop_contract(id: &str) -> String {
    format!("{LAUNCH_DESKTOP_CONTRACT_HEADER}\ndesktop_id={id}\n")
}

fn launch_desktop_launched_marker(id: &str) -> String {
    format!("{LAUNCH_DESKTOP_LAUNCHED_PREFIX}{id}")
}

/// runtimed's own refusal record (unknown id, malformed contract), trimmed of
/// the debugcon framing. It never recovers, so it ends the boot at once.
fn launch_desktop_failure(log: &str) -> Option<String> {
    let line = log
        .lines()
        .find(|line| line.contains(LAUNCH_DESKTOP_FAIL_MARKER))?;
    let at = line.find(LAUNCH_DESKTOP_FAIL_MARKER)?;
    Some(line[at..].trim().trim_end_matches("\\n").to_owned())
}

#[cfg(test)]
mod launch_desktop_tests {
    use super::*;

    #[test]
    fn well_formed_ids_are_accepted() {
        for id in ["chrome.desktop", "my-app_2.desktop", "a-1.desktop"] {
            assert!(validate_launch_desktop_id(id).is_ok(), "{id}");
        }
    }

    #[test]
    fn malformed_ids_are_refused() {
        let long = format!("{}.desktop", "a".repeat(LAUNCH_DESKTOP_ID_MAX_BYTES));
        for id in [
            "",
            ".desktop",
            "chrome",
            "chrome.desktop ",
            "../chrome.desktop",
            "a/b.desktop",
            "a\\b.desktop",
            "a.b.desktop",
            "a b.desktop",
            "chrome.desktop\n",
            "chrome.desktop.desktop",
            "chröme.desktop",
            long.as_str(),
        ] {
            assert!(validate_launch_desktop_id(id).is_err(), "{id:?}");
        }
    }

    #[test]
    fn unknown_ids_are_a_hard_error_naming_the_registry() {
        let dir = std::env::temp_dir().join(format!("rustos-launch-desktop-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("shell.desktop"), b"[Desktop Entry]\n").unwrap();
        assert!(validate_launch_desktop_registered(&dir, "shell.desktop", false).is_ok());
        let err = validate_launch_desktop_registered(&dir, "chrome.desktop", false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("chrome.desktop") && err.contains("shell.desktop"), "{err}");
        assert!(validate_launch_desktop_registered(&dir, "../x.desktop", false).is_err());
        fs::write(
            dir.join("probe.desktop"),
            b"[Desktop Entry]\nNoDisplay=true\nX-RustOS-Startup=none\n",
        )
        .unwrap();
        let err = validate_launch_desktop_registered(&dir, "probe.desktop", false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("NoDisplay=true"), "{err}");
        fs::write(
            dir.join("session.desktop"),
            b"[Desktop Entry]\nX-RustOS-Startup=session\n",
        )
        .unwrap();
        assert!(validate_launch_desktop_registered(&dir, "session.desktop", false).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn contract_and_markers_are_exact() {
        assert_eq!(
            render_launch_desktop_contract("chrome.desktop"),
            "contract=rustos-kvm-launch-desktop-v1\ndesktop_id=chrome.desktop\n"
        );
        assert_eq!(
            launch_desktop_launched_marker("chrome.desktop"),
            "runtimed: kvm launch-desktop launched desktop_id=chrome.desktop"
        );
        let log = "noise\n[dbg] runtimed: kvm launch-desktop FAIL desktop_id=x.desktop errno=2\\n\n";
        let failure = launch_desktop_failure(log).unwrap();
        assert!(failure.ends_with("errno=2"), "{failure}");
        assert!(launch_desktop_failure("runtimed: kvm launch-desktop launched desktop_id=a").is_none());
    }
}
