use anyhow::{Context, bail};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::Result;

#[derive(Debug, Default, PartialEq, Eq)]
struct DevPlan {
    scopes: BTreeSet<&'static str>,
    now: Vec<String>,
    stable_batch: Vec<String>,
    notes: Vec<&'static str>,
}

impl DevPlan {
    fn push_now(&mut self, command: impl Into<String>) {
        push_unique(&mut self.now, command.into());
    }

    fn push_stable(&mut self, command: impl Into<String>) {
        push_unique(&mut self.stable_batch, command.into());
    }

    fn push_note(&mut self, note: &'static str) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }
}

pub(crate) fn print_plan(root: &Path) -> Result<()> {
    let paths = changed_paths(root)?;
    let formal_impact = crate::formal_contracts::load_impact(root, &paths)?;
    if !formal_impact.unmapped_high_risk.is_empty() {
        bail!(
            "high-risk changed paths lack a formal contract mapping: {}",
            formal_impact
                .unmapped_high_risk
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let mut plan = classify_changes(root, &paths);
    if !formal_impact.models.is_empty() {
        plan.scopes.insert("formal-impact");
        plan.push_now("cargo xtask formal-contracts check");
        for model in formal_impact.models {
            plan.push_now(focused_tlc_command(&model));
        }
        if !formal_impact.witnesses.is_empty() {
            // The executor preserves package/feature boundaries and verifies
            // every exact pass record plus the executed count. Do not re-enter
            // Cargo once per model-to-test association.
            plan.push_now("cargo xtask formal-contracts test");
        }
        plan.push_stable("bash formal/verify-all.sh --profile pr");
    }

    println!("changed={}", paths.len());
    if paths.is_empty() {
        println!("scope=clean");
        println!("note=no working-tree changes; no validation command was inferred");
        return Ok(());
    }

    println!(
        "scope={}",
        plan.scopes.iter().copied().collect::<Vec<_>>().join(",")
    );
    println!("now:");
    for command in &plan.now {
        println!("  {command}");
    }
    if !plan.stable_batch.is_empty() {
        println!("stable-batch:");
        for command in &plan.stable_batch {
            println!("  {command}");
        }
    }
    for note in &plan.notes {
        println!("note={note}");
    }
    Ok(())
}

fn changed_paths(root: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = BTreeSet::new();
    collect_git_paths(
        root,
        &[
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            "--diff-filter=ACDMRTUXB",
            "HEAD",
            "--",
        ],
        &mut paths,
    )?;
    collect_git_paths(
        root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
        &mut paths,
    )?;
    Ok(paths.into_iter().collect())
}

fn collect_git_paths(root: &Path, args: &[&str], paths: &mut BTreeSet<PathBuf>) -> Result<()> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .with_context(|| format!("failed to run git {}", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    for raw in output.stdout.split(|byte| *byte == 0) {
        if raw.is_empty() {
            continue;
        }
        let path = std::str::from_utf8(raw)
            .context("dev-plan does not accept non-UTF-8 repository paths")?;
        paths.insert(PathBuf::from(path));
    }
    Ok(())
}

fn classify_changes(root: &Path, paths: &[PathBuf]) -> DevPlan {
    let mut plan = DevPlan::default();
    if paths.is_empty() {
        return plan;
    }

    plan.push_now("git diff --check");
    if paths.iter().any(|path| {
        path.starts_with("kernel") || path.starts_with("services")
            || path.starts_with("libs") || path.starts_with("tools/xtask")
            || path.starts_with("docs/ai/performance/static-costs.toml")
            || path.starts_with("docs/ai/performance/static-cost-baseline.json")
    }) {
        plan.push_now("cargo xtask cost-check");
    }

    let mut formal_models = BTreeSet::new();
    let mut formal_infrastructure_changed = false;
    let mut formal_source_changed = false;
    let mut dvm_paths = Vec::new();
    let mut needs_rust_check = false;
    let mut service_manifests = BTreeSet::new();
    let mut needs_kvm_dry_run = false;
    let mut only_docs = true;

    for path in paths {
        let Some(path_text) = path.to_str() else {
            plan.scopes.insert("unknown");
            needs_rust_check = true;
            only_docs = false;
            continue;
        };

        if path.extension().is_some_and(|extension| extension == "sh") && root.join(path).is_file()
        {
            plan.push_now(format!("bash -n -- {}", shell_quote(path_text)));
        }

        if is_documentation(path) {
            plan.scopes.insert("docs");
            continue;
        }
        only_docs = false;

        if path.starts_with("formal") {
            plan.scopes.insert("formal");
            match formal_model_name(root, path) {
                Some(model) => {
                    formal_models.insert(model);
                }
                None => formal_infrastructure_changed = true,
            }
            continue;
        }

        if path.starts_with("driver-domains/linux") {
            plan.scopes.insert("dvm");
            dvm_paths.push(path.clone());
            needs_kvm_dry_run = true;
            continue;
        }

        plan.scopes.insert("rustos");
        needs_rust_check = true;
        if let Some(manifest) = service_manifest_for_source(path) {
            service_manifests.insert(manifest);
        }
        if path.starts_with("libs/runtime-control")
            || path.starts_with("libs/rustos-image-admission")
            || path.starts_with("libs/driver-domain-protocol")
        {
            formal_source_changed = true;
        }
        if path == Path::new("tools/xtask/src/kvm.rs")
            || path.starts_with("tools/xtask/src/kvm")
            || path_text.starts_with("libs/driver-domain-")
            || path.starts_with("services/uiserver")
        {
            needs_kvm_dry_run = true;
        }
    }

    if only_docs {
        plan.push_note("documentation-only changes do not require an OS or DVM rebuild");
        return plan;
    }

    if formal_infrastructure_changed {
        plan.push_now("bash formal/selftest.sh");
        plan.push_stable("bash formal/verify-all.sh --profile pr");
    } else {
        if !formal_models.is_empty() {
            plan.push_now("bash formal/selftest.sh");
        }
        for model in formal_models {
            plan.push_now(focused_tlc_command(&model));
        }
    }

    if formal_source_changed {
        plan.push_stable("bash formal/verify-all.sh --profile pr");
    }

    if needs_rust_check {
        plan.push_now("cargo xtask check");
    }

    for manifest in service_manifests {
        match service_test_command(&root.join(manifest)) {
            Some(command) => plan.push_now(command),
            None => plan.push_note("a changed service has no readable Cargo package; inspect its host-test target manually"),
        }
        plan.push_note("service host tests do not prove the signed binary or inter-service recovery; check mapped runtime/formal gates separately");
    }

    if !dvm_paths.is_empty() {
        add_dvm_plan(&mut plan, &dvm_paths);
    }

    if needs_kvm_dry_run {
        // Input/layout validation must not trigger the default signed-image rebuild.
        plan.push_stable("cargo xtask kvm-smoke --dry-run --no-build");
    }

    if !plan.stable_batch.is_empty() {
        plan.push_note("run stable-batch once after the related change set settles; it is not an every-edit loop");
    }
    plan.push_note("dev-plan selects commands but never counts as validation evidence by itself");
    plan
}

fn service_manifest_for_source(path: &Path) -> Option<PathBuf> {
    let mut parts = path.strip_prefix("services").ok()?.components();
    let Component::Normal(service) = parts.next()? else { return None };
    let relative = parts.as_path();
    if relative.starts_with("src") || relative.starts_with("tests")
        || relative == Path::new("Cargo.toml") || relative == Path::new("build.rs")
        || relative == Path::new("RUSTOS.package.toml")
    {
        Some(Path::new("services").join(service).join("Cargo.toml"))
    } else {
        None
    }
}

fn service_test_command(path: &Path) -> Option<String> {
    let source = std::fs::read_to_string(path).ok()?;
    let manifest: toml::Value = toml::from_str(&source).ok()?;
    let name = manifest.get("package")?.get("name")?.as_str()?;
    // Never interpolate arbitrary shell syntax from a manifest. Cargo names
    // here are normal identifiers with optional hyphens/underscores.
    if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || !name.as_bytes()[0].is_ascii_alphanumeric()
    {
        return None;
    }
    let mut command = format!("cargo test -p {name}");
    if manifest.get("features").and_then(|features| features.get("host-test")).is_some() {
        command.push_str(" --features host-test");
    }
    Some(command)
}

fn add_dvm_plan(plan: &mut DevPlan, paths: &[PathBuf]) {
    let mut local_package = None;
    let local_source_only = paths.iter().all(|path| {
        let package = dvm_local_source_package(path);
        match (local_package, package) {
            (None, Some(found)) => {
                local_package = Some(found);
                true
            }
            (Some(expected), Some(found)) => expected == found,
            _ => false,
        }
    });
    let verify_scripts_only = paths.iter().all(|path| {
        path.to_str()
            .is_some_and(|path| path.starts_with("driver-domains/linux/scripts/verify-"))
            && path.extension().is_some_and(|extension| extension == "sh")
    });

    if verify_scripts_only {
        plan.push_stable("make -C driver-domains/linux verify");
        return;
    }

    if local_source_only {
        let Some((target, release_target)) = local_package.and_then(|pkg| match pkg {
            "rustos-dvm-agent" => Some(("dev-agent", "agent")),
            "rustos-dvm-display" => Some(("dev-display", "display")),
            "rustos-dvm-net" => Some(("dev-net", "net")),
            _ => None,
        }) else {
            plan.push_stable("cargo xtask build-dvm");
            plan.push_stable("cargo xtask verify-dvm");
            return;
        };
        plan.push_now(format!("make -C driver-domains/linux {target}"));
        plan.push_note("dev-* compiles one cached DVM package only and deliberately blocks artifact verification until the final rebuild-*");
        plan.push_stable(format!(
            "make -C driver-domains/linux rebuild-{release_target}"
        ));
    } else {
        plan.push_stable("cargo xtask build-dvm");
    }
    plan.push_stable("cargo xtask verify-dvm");
}

fn dvm_local_source_package(path: &Path) -> Option<&'static str> {
    const PACKAGES: [&str; 3] = ["rustos-dvm-agent", "rustos-dvm-display", "rustos-dvm-net"];
    for package in PACKAGES {
        let prefix = Path::new("driver-domains/linux/package")
            .join(package)
            .join("src");
        if path.starts_with(prefix)
            && path
                .extension()
                .is_some_and(|extension| extension == "c" || extension == "h")
        {
            return Some(package);
        }
    }
    None
}

fn formal_model_name(root: &Path, path: &Path) -> Option<String> {
    let extension = path.extension()?.to_str()?;
    if extension != "tla" && extension != "cfg" {
        return None;
    }
    let relative = path.strip_prefix("formal").ok()?.with_extension("");
    let model = relative.to_str()?;
    if model.is_empty()
        || !model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_'))
    {
        return None;
    }
    let spec = root.join("formal").join(&relative).with_extension("tla");
    let config = root.join("formal").join(&relative).with_extension("cfg");
    (spec.is_file() && config.is_file()).then(|| model.to_owned())
}

fn is_documentation(path: &Path) -> bool {
    path.extension().is_some_and(|extension| extension == "md")
}

fn focused_tlc_command(model: &str) -> String {
    let model = shell_quote(model);
    format!(
        "python3 formal/tlc_cache.py --root . --profile pr --model {model} --individual || bash formal/run-tlc.sh {model}"
    )
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn push_unique(commands: &mut Vec<String>, command: String) {
    if !commands.contains(&command) {
        commands.push(command);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn changed_paths_keeps_both_sides_of_renames_and_untracked_paths() {
        // All Git writes stay inside this disposable repository.
        let root = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .args(args)
                .current_dir(root.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "--quiet"]);
        fs::write(root.path().join("old.sh"), "echo test\n").unwrap();
        git(&["add", "old.sh"]);
        let tree = git(&["write-tree"]);
        let commit = git(&[
            "-c",
            "user.name=xtask-test",
            "-c",
            "user.email=xtask@example.invalid",
            "commit-tree",
            &tree,
            "-m",
            "fixture",
        ]);
        git(&["update-ref", "HEAD", &commit]);
        git(&["mv", "old.sh", "new.sh"]);
        fs::write(root.path().join("untracked.md"), "notes").unwrap();
        assert_eq!(
            changed_paths(root.path()).unwrap(),
            vec![
                PathBuf::from("new.sh"),
                PathBuf::from("old.sh"),
                PathBuf::from("untracked.md"),
            ]
        );
    }

    #[test]
    fn docs_only_skips_builds() {
        let root = tempfile::tempdir().unwrap();
        let plan = classify_changes(root.path(), &[PathBuf::from("docs/ai/commands.md")]);
        assert_eq!(plan.now, vec!["git diff --check"]);
        assert!(plan.stable_batch.is_empty());
        assert!(plan.scopes.contains("docs"));
    }

    #[test]
    fn service_plan_uses_each_manifest_once_with_its_own_host_features() {
        let root = tempfile::tempdir().unwrap();
        for (service, manifest) in [
            ("rootd", "[package]\nname = 'rootd'\n[features]\nhost-test = []"),
            ("loaderd", "[package]\nname = 'loaderd'"),
        ] {
            let dir = root.path().join("services").join(service);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("Cargo.toml"), manifest).unwrap();
        }
        let plan = classify_changes(root.path(), &[
            PathBuf::from("services/rootd/src/main.rs"),
            PathBuf::from("services/rootd/Cargo.toml"),
            PathBuf::from("services/loaderd/src/main.rs"),
        ]);
        let tests: Vec<_> = plan.now.iter().filter(|cmd| cmd.starts_with("cargo test -p ")).map(String::as_str).collect();
        assert_eq!(tests, ["cargo test -p loaderd", "cargo test -p rootd --features host-test"]);
        assert!(plan.notes.iter().any(|note| note.contains("do not prove the signed binary")));
    }

    #[test]
    fn malformed_package_name_is_never_a_suggested_command() {
        let root = tempfile::tempdir().unwrap();
        let manifest = root.path().join("Cargo.toml");
        fs::write(&manifest, "[package]\nname = '; other-command'").unwrap();
        assert!(service_test_command(&manifest).is_none());
    }

    #[test]
    fn formal_model_change_is_focused() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("formal/example");
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("Example.tla"), "---- MODULE Example ----").unwrap();
        fs::write(directory.join("Example.cfg"), "SPECIFICATION Spec").unwrap();

        let plan = classify_changes(root.path(), &[PathBuf::from("formal/example/Example.tla")]);
        assert!(
            plan.now
                .contains(&focused_tlc_command("example/Example"))
        );
        assert!(!plan.now.contains(&"bash formal/run-all-tlc.sh".to_owned()));
    }

    #[test]
    fn focused_tlc_cache_miss_propagates_the_fresh_model_failure() {
        let root = tempfile::tempdir().unwrap();
        let formal = root.path().join("formal");
        fs::create_dir_all(&formal).unwrap();
        fs::write(formal.join("tlc_cache.py"), "raise SystemExit(1)\n").unwrap();
        fs::write(formal.join("run-tlc.sh"), "exit 7\n").unwrap();
        let run = || {
            Command::new("bash")
                .args(["-c", &focused_tlc_command("sample/Example")])
                .current_dir(root.path())
                .status()
                .unwrap()
        };
        assert_eq!(run().code(), Some(7));
        fs::write(formal.join("tlc_cache.py"), "raise SystemExit(0)\n").unwrap();
        assert!(run().success());
    }

    #[test]
    fn formal_runner_change_batches_full_proof_gate() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("formal")).unwrap();
        fs::write(root.path().join("formal/run-tlc.sh"), "exit 0\n").unwrap();
        let plan = classify_changes(root.path(), &[PathBuf::from("formal/run-tlc.sh")]);
        assert!(plan.now.contains(&"bash formal/selftest.sh".to_owned()));
        assert!(
            plan.stable_batch
                .contains(&"bash formal/verify-all.sh --profile pr".to_owned())
        );
        assert!(
            plan.now
                .contains(&"bash -n -- 'formal/run-tlc.sh'".to_owned())
        );
    }

    #[test]
    fn formal_source_change_batches_full_proof_gate() {
        let root = tempfile::tempdir().unwrap();
        let plan = classify_changes(
            root.path(),
            &[PathBuf::from("libs/runtime-control/src/lib.rs")],
        );
        assert!(
            plan.stable_batch
                .contains(&"bash formal/verify-all.sh --profile pr".to_owned())
        );
    }

    #[test]
    fn one_dvm_source_package_uses_fast_compile_then_targeted_rebuild() {
        let root = tempfile::tempdir().unwrap();
        let plan = classify_changes(
            root.path(),
            &[PathBuf::from(
                "driver-domains/linux/package/rustos-dvm-display/src/relay.c",
            )],
        );
        assert!(
            plan.now
                .contains(&"make -C driver-domains/linux dev-display".to_owned())
        );
        assert_eq!(
            plan.stable_batch,
            vec![
                "make -C driver-domains/linux rebuild-display",
                "cargo xtask verify-dvm",
                "cargo xtask kvm-smoke --dry-run --no-build",
            ]
        );
    }

    #[test]
    fn global_dvm_input_batches_one_full_build() {
        let root = tempfile::tempdir().unwrap();
        let plan = classify_changes(
            root.path(),
            &[
                PathBuf::from("driver-domains/linux/package/rustos-dvm-display/src/relay.c"),
                PathBuf::from("driver-domains/linux/configs/rustos_linux_dvm_x86_64_defconfig"),
            ],
        );
        assert_eq!(
            plan.stable_batch,
            vec![
                "cargo xtask build-dvm",
                "cargo xtask verify-dvm",
                "cargo xtask kvm-smoke --dry-run --no-build",
            ]
        );
    }

    #[test]
    fn deleted_scripts_do_not_get_syntax_checks() {
        let root = tempfile::tempdir().unwrap();
        let plan = classify_changes(root.path(), &[PathBuf::from("formal/retired.sh")]);
        assert!(
            !plan
                .now
                .iter()
                .any(|command| command.starts_with("bash -n"))
        );
        assert!(plan.now.contains(&"bash formal/selftest.sh".to_owned()));
    }

    #[test]
    fn nested_kvm_modules_get_the_same_dry_run_as_the_entry_module() {
        let root = tempfile::tempdir().unwrap();
        for path in ["tools/xtask/src/kvm.rs", "tools/xtask/src/kvm/smoke.rs"] {
            let plan = classify_changes(root.path(), &[PathBuf::from(path)]);
            assert!(
                plan.stable_batch
                    .contains(&"cargo xtask kvm-smoke --dry-run --no-build".to_owned())
            );
        }
    }

    #[test]
    fn rust_change_gets_fast_workspace_check() {
        let root = tempfile::tempdir().unwrap();
        let plan = classify_changes(root.path(), &[PathBuf::from("libs/example/src/lib.rs")]);
        assert!(plan.now.contains(&"cargo xtask check".to_owned()));
        assert!(plan.stable_batch.is_empty());
    }
}
