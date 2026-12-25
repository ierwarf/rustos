#[test]
fn system_partition_slot_is_fixed_and_large_enough_for_the_system_tree() {
    const MIB: u64 = 1024 * 1024;
    let sizes = crate::disk_image::DiskSizes::PRODUCT;
    // A fixed slot lets a refresh leave `C:` where it is.
    assert_eq!(sizes.system_bytes, 4096 * MIB);
    assert!(sizes.c_bytes >= 4096 * MIB, "Windows installers check C: free space");
    assert!(sizes.esp_bytes >= 64 * MIB, "FAT32 needs a volume of this size");
}

use super::{
    EARLY_SYSTEM_BOOTSTRAP_PATHS, ImageFile, build_early_system_image, ensure_fat_parent_dirs,
    registry_deps, verify_boot_disk_image_contract, collect_image_files,
    materialize_image_file_aliases, write_system_disk_image, copy_tree_files, Config,
};
use boot_protocol::{
    EARLY_SYSTEM_ENTRY_BYTES, EARLY_SYSTEM_HEADER_BYTES, EarlySystemEntry, EarlySystemHeader,
};
use fatfs::{Seek as _, Write as _};
use std::fs::{self, OpenOptions};
use std::path::Path;

#[test]
fn staged_runtime_env_registry_holds_templates_only() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::Config::from_env().unwrap();
    config.image_dir = temp.path().join("image");
    super::write_runtime_env_registry(&config).unwrap();
    let text = fs::read_to_string(config.image_dir.join(super::RUNTIME_ENV_REGISTRY_PATH)).unwrap();
    let rows: Vec<(&str, &str, &str)> = text
        .lines()
        .map(|line| {
            let mut fields = line.split('\t').map(|field| field.split_once('=').unwrap().1);
            (fields.next().unwrap(), fields.next().unwrap(), fields.next().unwrap())
        })
        .collect();
    // No resolved uid, profile path or volume assumption reaches the image.
    for (scope, key, value) in &rows {
        assert!(!value.contains("/data"), "{scope}/{key}={value}");
        assert!(!value.contains("/partitions"), "{scope}/{key}={value}");
        assert!(!value.contains("/run/user"), "{scope}/{key}={value}");
        assert!(!value.contains("1000"), "{scope}/{key}={value}");
        assert!(!value.contains("/tmp"), "{scope}/{key}={value}");
        assert!(!value.contains("wayland-0"), "{scope}/{key}={value}");
    }
    let get = |scope: &str, key: &str| {
        rows.iter().find(|row| row.0 == scope && row.1 == key).map(|row| row.2)
    };
    assert_eq!(get("runtime", "HOME"), Some("{profile_root}/home"));
    assert_eq!(get("runtime", "XDG_CONFIG_HOME"), Some("{profile_root}/config"));
    assert_eq!(get("runtime", "XDG_CACHE_HOME"), Some("{profile_root}/cache"));
    assert_eq!(get("runtime", "XDG_RUNTIME_DIR"), Some("{runtime_dir}"));
    assert_eq!(get("runtime", "TMPDIR"), Some("{temp_dir}"));
    assert_eq!(get("runtime", "WAYLAND_DISPLAY"), Some("{wayland_display}"));
    assert_eq!(get("runtime", "DBUS_SESSION_BUS_ADDRESS"), Some("unix:path={runtime_dir}/bus"));
    assert!(rows.iter().filter(|row| row.0 == "init").all(|row| !row.2.contains('{')));
}

#[test]
fn default_env_tables_use_only_known_placeholders() {
    for (key, value) in super::DEFAULT_RUNTIME_ENV.iter().chain(super::DEFAULT_INIT_ENV) {
        session_profile::Template::parse(value)
            .unwrap_or_else(|error| panic!("{key}={value}: {error}"));
    }
    // The staging step refuses an unknown placeholder or an init-scope one.
    let mut lines = Vec::new();
    assert!(super::push_runtime_env_scope(&mut lines, "runtime", &[("K", "/run/user/{uid}")]).is_err());
    assert!(super::push_runtime_env_scope(&mut lines, "runtime", &[("K", "{runtime_dir")]).is_err());
    assert!(super::push_runtime_env_scope(&mut lines, "init", &[("K", "{runtime_dir}")]).is_err());
    assert!(lines.is_empty());
}

#[test]
fn every_package_manifest_env_value_is_a_valid_template() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for manifest in crate::package_manifest::load_manifests(&root).unwrap() {
        for entry in &manifest.desktop.entries {
            for item in &entry.env {
                let (key, value) = item.split_once('=').unwrap_or((item, ""));
                session_profile::Template::parse(value)
                    .unwrap_or_else(|error| panic!("{}: {key}: {error}", manifest.id));
            }
        }
    }
}

#[test]
fn a_manifest_job_request_round_trips_through_both_registries_to_the_runtime_readers() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::Config::from_env().unwrap();
    config.image_dir = temp.path().join("image");
    config.artifact_dir = temp.path().join("artifacts");
    let mut manifest: crate::package_manifest::PackageManifest = toml::from_str(
        include_str!("../../../../apps/chrome/RUSTOS.package.toml.example"),
    ).unwrap();
    // A session-startup entry is the one the runtime-launch registry keeps.
    manifest.startup = super::StartupMode::Session;
    // The example documents the request as optional; declare one explicitly.
    manifest.desktop.entries[0].request_processes = Some(24);
    manifest.desktop.entries[0].request_threads = Some(144);
    let artifact = manifest.artifact_path(&config);
    std::fs::create_dir_all(&artifact).unwrap();
    std::fs::write(artifact.join("chrome"), b"browser fixture").unwrap();
    let manifests = [manifest];
    super::write_application_desktop_files(&config, &manifests).unwrap();
    super::write_desktop_registry(&config, &manifests).unwrap();
    super::write_runtime_launch_registry(&config, &manifests).unwrap();
    let declared = runtime_control::ApplicationRequest {
        processes: 24,
        threads: 144,
        memory_pages_per_process: 0,
    };
    let applications = config.image_dir.join(super::APPLICATIONS_DIR);
    let from_desktop =
        runtime_control::load_desktop_program_entries(applications.to_str().unwrap()).unwrap();
    assert_eq!(from_desktop.len(), 1);
    assert_eq!(from_desktop[0].application_request, declared);
    let registry = config.image_dir.join(super::RUNTIME_LAUNCH_REGISTRY_PATH);
    let from_registry =
        runtime_control::load_runtime_launch_program_entries(registry.to_str().unwrap())
            .unwrap();
    assert_eq!(from_registry.len(), 1);
    assert_eq!(from_registry[0].application_request, declared);
    // A package that requests nothing is written as zeros / absent keys and
    // reads back as "derived defaults".
    let mut plain = manifests[0].clone();
    plain.desktop.entries[0].request_processes = None;
    plain.desktop.entries[0].request_threads = None;
    let plain = [plain];
    super::write_application_desktop_files(&config, &plain).unwrap();
    super::write_runtime_launch_registry(&config, &plain).unwrap();
    let text = std::fs::read_to_string(applications.join("chrome.desktop")).unwrap();
    assert!(!text.contains("X-RustOS-Request"), "{text}");
    let from_registry =
        runtime_control::load_runtime_launch_program_entries(registry.to_str().unwrap())
            .unwrap();
    assert!(!from_registry[0].application_request.is_declared());
    assert!(std::fs::read_to_string(&registry).unwrap()
        .contains("request_processes=0\trequest_threads=0\trequest_memory_pages=0"));
}

#[test]
fn signed_runtime_catalog_covers_retired_desktop_launch_projections() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::Config::from_env().unwrap();
    config.image_dir = temp.path().join("image");
    config.artifact_dir = temp.path().join("artifacts");
    let template: crate::package_manifest::PackageManifest = toml::from_str(
        include_str!("../../../../apps/chrome/RUSTOS.package.toml.example"),
    ).unwrap();
    let mut desktop = template.clone();
    desktop.id = "desktop-owned".into();
    desktop.startup = super::StartupMode::Desktop;
    let mut autostart = template.clone();
    autostart.id = "autostart-owned".into();
    let mut init = template.clone();
    init.id = "init-owned".into();
    init.startup = super::StartupMode::Init;
    let mut session = template.clone();
    session.id = "session-owned".into();
    session.startup = super::StartupMode::Session;
    let manifests = [desktop, autostart, init, session, template];
    for manifest in &manifests {
        let artifact = manifest.artifact_path(&config);
        std::fs::create_dir_all(&artifact).unwrap();
        std::fs::write(artifact.join("chrome"), b"browser fixture").unwrap();
    }
    let autostart_dir = config.image_dir.join("etc/xdg/autostart");
    std::fs::create_dir_all(&autostart_dir).unwrap();
    std::fs::write(
        autostart_dir.join("autostart-owned.desktop"),
        "[Desktop Entry]\nType=Application\n",
    ).unwrap();
    super::write_desktop_registry(&config, &manifests).unwrap();
    super::write_runtime_launch_registry(&config, &manifests).unwrap();
    super::write_startup_registry(&config, &manifests).unwrap();
    super::verify_automatic_launch_catalog_coverage(&config).unwrap();

    let runtime = config.image_dir.join(super::RUNTIME_LAUNCH_REGISTRY_PATH);
    let original = std::fs::read_to_string(&runtime).unwrap();
    assert!(!original.contains("desktop_id=chrome.desktop"));
    let admitted = runtime_control::load_runtime_launch_program_entries(runtime.to_str().unwrap()).unwrap()
        .into_iter()
        .filter(|entry| entry.runtime_owns_automatic_launch())
        .map(|entry| entry.desktop_file_id)
        .collect::<Vec<_>>();
    assert_eq!(admitted, ["autostart-owned.desktop", "desktop-owned.desktop", "session-owned.desktop"]);
    let startup = config.image_dir.join(super::STARTUP_REGISTRY_PATH);
    let startup = runtime_control::load_startup_entries(startup.to_str().unwrap()).unwrap();
    assert!(startup.iter().any(|entry| entry.mode == runtime_control::StartupMode::Init
        && entry.desktop_file_id == "init-owned.desktop"));
    for id in ["desktop-owned.desktop", "autostart-owned.desktop"] {
        assert!(original.contains(id));
        let missing = original.lines().filter(|line| !line.contains(id))
            .collect::<Vec<_>>().join("\n");
        std::fs::write(&runtime, missing).unwrap();
        let error = super::verify_automatic_launch_catalog_coverage(&config).unwrap_err();
        assert!(error.to_string().contains(id), "{error:#}");
    }
    let mismatched = original.replace("package_id=desktop-owned\t", "package_id=wrong\t");
    assert_ne!(mismatched, original);
    std::fs::write(&runtime, mismatched).unwrap();
    let error = super::verify_automatic_launch_catalog_coverage(&config).unwrap_err();
    assert!(error.to_string().contains("disagrees with its signed runtime policy"), "{error:#}");

    std::fs::write(&runtime, format!("{original}{original}")).unwrap();
    let error = super::verify_automatic_launch_catalog_coverage(&config).unwrap_err();
    assert!(error.to_string().contains("duplicate runtime launch identity"), "{error:#}");
}

#[test]
fn imported_chrome_is_visible_without_any_boot_launch_entry() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::Config::from_env().unwrap();
    config.image_dir = temp.path().join("image");
    config.artifact_dir = temp.path().join("artifacts");
    let manifest: crate::package_manifest::PackageManifest = toml::from_str(
        include_str!("../../../../apps/chrome/RUSTOS.package.toml.example"),
    ).unwrap();
    let artifact = manifest.artifact_path(&config);
    std::fs::create_dir_all(&artifact).unwrap();
    std::fs::write(artifact.join("chrome"), b"browser fixture").unwrap();
    super::stage_manifest(&config, &manifest).unwrap();
    let manifests = [manifest];
    super::write_application_desktop_files(&config, &manifests).unwrap();
    super::write_desktop_registry(&config, &manifests).unwrap();
    super::write_runtime_launch_registry(&config, &manifests).unwrap();
    super::write_startup_registry(&config, &manifests).unwrap();
    let desktop = std::fs::read_to_string(config.image_dir.join(super::DESKTOP_REGISTRY_PATH)).unwrap();
    for field in ["display_name=Google Chrome", "startup=none", "no_display=0", "autostart_enabled=0", "image=apps/chrome/chrome"] {
        assert!(desktop.contains(field), "{desktop}");
    }
    let entry = std::fs::read_to_string(config.image_dir.join(super::APPLICATIONS_DIR).join("chrome.desktop")).unwrap();
    assert!(entry.contains("X-RustOS-Startup=none"));
    assert!(entry.contains("NoDisplay=false"));
    for registry in [super::STARTUP_REGISTRY_PATH, super::RUNTIME_LAUNCH_REGISTRY_PATH] {
        assert!(std::fs::read_to_string(config.image_dir.join(registry)).unwrap().trim().is_empty());
    }
    assert!(!config.image_dir.join("etc/xdg/autostart/chrome.desktop").exists());
    let mut disabled_fuzzer = manifests[0].clone();
    disabled_fuzzer.id = super::ABI_FUZZ_PACKAGE_ID.into();
    config.project.fuzzing.enabled = false;
    super::write_application_desktop_files(&config, &[disabled_fuzzer]).unwrap();
    assert!(!config.image_dir.join(super::APPLICATIONS_DIR).join("abifuzz.desktop").exists());
    assert_eq!(std::fs::read(config.image_dir.join("apps/chrome/chrome")).unwrap(), b"browser fixture");
}

#[test]
fn non_system_apps_stage_onto_c_and_register_under_partitions_c() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifests = crate::package_manifest::load_manifests(&root).unwrap();
    let system_only: std::collections::BTreeSet<&str> = ["mesavirgl", "smpqual"].into_iter().collect();
    let app_manifests: Vec<_> = manifests
        .iter()
        .filter(|m| m.kind == crate::package_manifest::PackageKind::App)
        .collect();
    assert!(!app_manifests.is_empty());
    for manifest in &app_manifests {
        let expected = if system_only.contains(manifest.id.as_str()) {
            crate::package_manifest::InstallPartition::System
        } else {
            crate::package_manifest::InstallPartition::Data
        };
        assert_eq!(
            manifest.install.partition,
            expected,
            "package {} must use partition {:?} (system holds only mesavirgl + smpqual)",
            manifest.id,
            expected
        );
    }

    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::Config::from_env().unwrap();
    config.image_dir = temp.path().join("image");
    config.data_image_dir = temp.path().join("data-image");
    config.artifact_dir = temp.path().join("artifacts");
    let mut data_app: crate::package_manifest::PackageManifest = toml::from_str(
        include_str!("../../../../apps/execsmoke/RUSTOS.package.toml"),
    )
    .unwrap();
    let artifact = data_app.artifact_path(&config);
    std::fs::create_dir_all(artifact.parent().unwrap()).unwrap();
    std::fs::write(&artifact, b"execsmoke fixture").unwrap();
    data_app.startup = super::StartupMode::Session;
    let list = [data_app.clone()];
    super::stage_manifest(&config, &data_app).unwrap();
    assert!(!config.image_dir.join(&data_app.install.path).exists());
    assert_eq!(
        std::fs::read(config.data_image_dir.join(&data_app.install.path)).unwrap(),
        b"execsmoke fixture"
    );
    super::write_application_desktop_files(&config, &list).unwrap();
    super::write_desktop_registry(&config, &list).unwrap();
    super::write_runtime_launch_registry(&config, &list).unwrap();
    super::write_startup_registry(&config, &list).unwrap();
    let desktop = std::fs::read_to_string(config.image_dir.join(super::DESKTOP_REGISTRY_PATH)).unwrap();
    assert!(desktop.contains("exec=/partitions/C/apps/execsmoke/execsmoke.elf"), "{desktop}");
    assert!(desktop.contains("args=/partitions/C/apps/execsmoke/execsmoke.elf|execve"), "{desktop}");
    let launch = std::fs::read_to_string(config.image_dir.join(super::RUNTIME_LAUNCH_REGISTRY_PATH)).unwrap();
    assert!(launch.contains("exec=/partitions/C/apps/execsmoke/execsmoke.elf"), "{launch}");
    let startup = std::fs::read_to_string(config.image_dir.join(super::STARTUP_REGISTRY_PATH)).unwrap();
    assert!(startup.contains("exec=/partitions/C/apps/execsmoke/execsmoke.elf"), "{startup}");
    let desktop_file = std::fs::read_to_string(config.image_dir.join(super::APPLICATIONS_DIR).join("execsmoke-1.desktop")).unwrap();
    assert!(desktop_file.contains("Exec=/partitions/C/apps/execsmoke/execsmoke.elf execve"), "{desktop_file}");
}

#[test]
fn registry_deps_join_package_ids_with_commas() {
    let deps = vec!["runtimed".to_string(), "sessiond".to_string()];

    assert_eq!(registry_deps(&deps).unwrap(), "runtimed,sessiond");
}

#[test]
fn early_system_image_is_deterministic_sorted_and_bounded() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir_all(root.join("services/a")).unwrap();
    std::fs::create_dir_all(root.join("services/b")).unwrap();
    std::fs::write(root.join("services/a/a.elf"), b"alpha").unwrap();
    std::fs::write(root.join("services/b/b.elf"), b"beta").unwrap();

    let image =
        build_early_system_image(root, &["services/b/b.elf", "services/a/a.elf"], [0x5a; 32])
            .unwrap();
    let header = EarlySystemHeader::decode(&image).unwrap();
    assert_eq!(header.entry_count, 2);
    assert_eq!(header.total_bytes as usize, image.len());
    let first = EarlySystemEntry::decode(
        &image[EARLY_SYSTEM_HEADER_BYTES..EARLY_SYSTEM_HEADER_BYTES + EARLY_SYSTEM_ENTRY_BYTES],
        header,
    )
    .unwrap();
    assert_eq!(first.path_bytes(), Some(b"services/a/a.elf".as_slice()));
    let start = first.payload_offset as usize;
    let end = start + first.payload_len as usize;
    assert_eq!(&image[start..end], b"alpha");
}

#[test]
fn early_system_allowlist_contains_the_minimal_dynamic_runtime_closure() {
    for required in [
        "apps/smpqual/smpqual.elf",
        "etc/ld.so.cache",
        "lib64/ld-linux-x86-64.so.2",
        "lib/x86_64-linux-gnu/libc.so.6",
        "lib/x86_64-linux-gnu/libgcc_s.so.1",
        "services/uiserver/uiserver.elf",
    ] {
        assert!(
            EARLY_SYSTEM_BOOTSTRAP_PATHS.contains(&required),
            "missing early-system dynamic runtime dependency {required}"
        );
    }
}

#[test]
fn registry_list_items_reject_the_list_separator() {
    assert_eq!(
        super::join_registry_list(&["a".into(), "b=c".into()]).unwrap(),
        "a|b=c"
    );
    assert!(super::join_registry_list(&["a|b".into()]).is_err());
}

#[test]
fn registry_deps_allow_empty_dependency_list() {
    let deps = Vec::new();

    assert_eq!(registry_deps(&deps).unwrap(), "");
}

#[test]
fn registry_deps_reject_registry_whitespace() {
    let deps = vec!["bad\tdep".to_string()];

    assert!(registry_deps(&deps).is_err());
}

#[test]
fn registry_deps_rejects_embedded_commas() {
    let deps = vec!["runtimed,sessiond".to_string()];

    assert!(registry_deps(&deps).is_err());
}

#[test]
fn image_aliases_are_materialized_and_survive_fat_serialization() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let image = temp.path().join("image");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("libfoo.so.1.0"), b"library payload").unwrap();
    symlink("libfoo.so.1.0", source.join("libfoo.so.1")).unwrap();
    copy_tree_files(&source, &image).unwrap();
    assert!(fs::symlink_metadata(source.join("libfoo.so.1")).unwrap().is_symlink());
    assert!(!fs::symlink_metadata(image.join("libfoo.so.1")).unwrap().is_symlink());
    // Model the additional alias introduced after copying by ldconfig.
    symlink("libfoo.so.1.0", image.join("libfoo.so")).unwrap();
    assert!(collect_image_files(&image).is_err(), "never silently omit a verified alias");
    materialize_image_file_aliases(&image).unwrap();
    let files = collect_image_files(&image).unwrap();
    assert_eq!(files.iter().map(|file| file.relative.as_str()).collect::<Vec<_>>(),
        ["libfoo.so", "libfoo.so.1", "libfoo.so.1.0"]);
    let mut config = Config::from_env().unwrap();
    config.image_dir = image;
    config.system_disk_image = temp.path().join("alias-system.img");
    // This reopens the actual FAT volume and compares every alias payload.
    write_system_disk_image(&config).unwrap();
    assert!(!temp.path().join("alias-system.raw.tmp").exists(), "the raw volume is not left behind");
}

#[test]
fn source_and_final_image_reject_escaping_dangling_and_directory_aliases() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("directory")).unwrap();
    let outside = temp.path().join("outside");
    fs::write(&outside, b"not an image file").unwrap();
    let alias = source.join("alias");
    for target in [outside.as_path(), Path::new("missing"), Path::new("directory")] {
        symlink(target, &alias).unwrap();
        assert!(copy_tree_files(&source, &temp.path().join("dest")).is_err());
        assert!(materialize_image_file_aliases(&source).is_err());
        fs::remove_file(&alias).unwrap();
    }
}

#[test]
fn boot_disk_contract_reopens_every_staged_file() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("rootd.elf");
    let payload = b"rootd bootstrap payload";
    std::fs::write(&source, payload).unwrap();
    let boot_disk = temp.path().join("rustos-system.img");
    let image_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&boot_disk)
        .unwrap();
    image_file.set_len(2 * 1024 * 1024).unwrap();
    let mut image = fatfs::StdIoWrapper::new(image_file);
    fatfs::format_volume(&mut image, fatfs::FormatVolumeOptions::new()).unwrap();
    image.seek(fatfs::SeekFrom::Start(0)).unwrap();
    let fs = fatfs::FileSystem::new(image, fatfs::FsOptions::new()).unwrap();
    {
        let root = fs.root_dir();
        let relative = "services/rootd/rootd.elf";
        ensure_fat_parent_dirs(&root, relative).unwrap();
        let mut staged = root.create_file(relative).unwrap();
        staged.write_all(payload).unwrap();
        staged.flush().unwrap();
    }
    fs.unmount().unwrap();

    verify_boot_disk_image_contract(
        &boot_disk,
        &[ImageFile {
            source,
            relative: "services/rootd/rootd.elf".to_string(),
            len: payload.len() as u64,
        }],
    )
    .unwrap();
}
