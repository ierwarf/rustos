//! Core-path suite acceptance: closed vocabulary, exact complete sample counts.
//! A skipped/short probe is missing evidence, never a fast operation.

use super::{HARDWARE_ANCHOR, ParsedRun};
use std::collections::BTreeMap;
pub(super) type Placements = BTreeMap<String, BTreeMap<u32, u64>>;

pub(super) fn record_placement(placements: &mut Placements, line: &str) -> Result<()> {
    let name = line
        .split_ascii_whitespace()
        .find_map(|part| part.strip_prefix("name="));
    ensure!(
        matches!(name, Some("wake_to_run_futex" | "smp_balance_futex"))
            && line.split_ascii_whitespace().count() == 3,
        "invalid placement identity"
    );
    let apic = super::field(line, "apic=").and_then(|value| u32::try_from(value).ok());
    let count = super::field(line, "samples=").filter(|count| *count > 0);
    let (Some(name), Some(apic), Some(count)) = (name, apic, count) else {
        anyhow::bail!("invalid placement observation");
    };
    let records = placements.entry(name.to_owned()).or_default();
    ensure!(
        records.insert(apic, count).is_none(),
        "duplicate placement APIC"
    );
    Ok(())
}

pub(super) fn validate_placements(
    placements: &Placements,
    results: &[super::BenchResult],
) -> Result<()> {
    for (name, records) in placements {
        let total: u128 = records.values().map(|count| u128::from(*count)).sum();
        ensure!(
            results
                .iter()
                .any(|row| row.name == *name && u128::from(row.iters) == total),
            "placement sample count differs from complete timed workload {name}"
        );
    }
    Ok(())
}
use anyhow::{Context, Result, ensure};

#[path = "../../../../apps/ipcbench/src/core_contract.rs"]
pub(super) mod contract;

pub(super) fn validate(run: &ParsedRun, suite: &str, linux: bool) -> Result<()> {
    ensure!(contract::is_suite(suite), "unknown core-path suite {suite}");
    if suite == contract::ABI {
        return validate_abi(run);
    }
    ensure!(
        run.skipped.is_empty(),
        "core-path suite has skipped operations: {:?}",
        run.skipped
    );
    let require = |name: &str, iters: u64| -> Result<()> {
        let rows: Vec<_> = run.results.iter().filter(|row| row.name == name).collect();
        ensure!(
            rows.len() == 1 && rows[0].iters == iters,
            "core-path suite requires {name} with exactly {iters} samples"
        );
        Ok(())
    };
    require(HARDWARE_ANCHOR, 50_000)?;
    if suite == contract::STATE {
        require("state_pristine_null", contract::ITERS as u64)?;
        for phase in std::iter::once("before").chain(contract::STATE_TRANSITIONS.iter().copied()) {
            require(&format!("state_{phase}_null"), contract::ITERS as u64)?;
            if !linux {
                require(&format!("state_{phase}_ipc"), 20_000)?;
                for leg in ["to_recv", "body", "to_return"] {
                    require(&format!("state_{phase}_ipc_{leg}"), 20_000)?;
                }
            }
        }
        for kind in if linux {
            &["null"][..]
        } else {
            &["null", "ipc"][..]
        } {
            let baseline_name = if *kind == "null" {
                "state_pristine_null"
            } else {
                "state_before_ipc"
            };
            let baseline = run
                .results
                .iter()
                .find(|row| row.name == baseline_name)
                .with_context(|| format!("missing state baseline {baseline_name}"))?;
            ensure!(baseline.p50 > 0, "zero state baseline");
            for phase in
                std::iter::once("before").chain(contract::STATE_TRANSITIONS.iter().copied())
            {
                let row_name = format!("state_{phase}_{kind}");
                let row = run
                    .results
                    .iter()
                    .find(|row| row.name == row_name)
                    .with_context(|| format!("missing state row {row_name}"))?;
                ensure!(
                    u128::from(row.p50) * 2 <= u128::from(baseline.p50) * 3,
                    "persistent state tax: {} p50={} before={} (>1.5x)",
                    row.name,
                    row.p50,
                    baseline.p50
                );
            }
        }
    } else {
        if suite == contract::SCHEDULER {
            ensure!(
                ["wake_to_run_futex", "smp_balance_futex"]
                    .iter()
                    .all(|name| run.placements.contains_key(*name)),
                "scheduler suite is missing observed APIC distributions"
            );
        }
        for &name in contract::probes(suite).with_context(|| format!("unknown core-path suite {suite}"))? {
            let iters = if name == "cow_first_write" {
                128
            } else if suite == contract::SCHEDULER {
                match name {
                    "sched_yield" => 50_000,
                    "smp_balance_futex" => 2048,
                    _ => contract::ITERS as u64,
                }
            } else if suite == contract::LIFECYCLE {
                match name {
                    "fork_exec_exit_wait" | "exec_replace_single_thread" => 32,
                    "thread_clone_exit_join" | "fork_cow_private_write" => 64,
                    _ => 128,
                }
            } else if matches!(suite, contract::READINESS | contract::READINESS_PLACEMENT) {
                contract::READINESS_ITERS as u64
            } else if suite == contract::SOCKET_BUFFERED {
                contract::DATA_ITERS as u64
            } else if suite == contract::DATA {
                if name.ends_with("_1b") {
                    contract::ITERS as u64
                } else {
                    contract::DATA_ITERS as u64
                }
            } else {
                contract::ITERS as u64
            };
            require(name, iters)?;
        }
    }
    Ok(())
}

/// The ABI census permits explicit non-timing outcomes, but every registered
/// scenario must appear exactly once and a failed sample is never a timing row.
fn validate_abi(run: &ParsedRun) -> Result<()> {
    use std::collections::BTreeSet;
    let mut seen = BTreeSet::new();
    let anchors: Vec<_> = run.results.iter().filter(|row| row.name == HARDWARE_ANCHOR).collect();
    ensure!(anchors.len() == 1 && anchors[0].iters == 50_000, "ABI census needs its complete hardware anchor");
    for row in run.results.iter().filter(|row| row.name.starts_with("abi_")) {
        ensure!(
            contract::ABI_PROBES.contains(&row.name.as_str())
                && seen.insert(row.name.as_str()) && row.iters == contract::ITERS as u64,
            "unknown, duplicated or short ABI timing row: {}", row.name
        );
    }
    for skip in &run.skipped {
        let (name, reason) = skip.strip_prefix("name=")
            .and_then(|entry| entry.split_once(" reason="))
            .ok_or_else(|| anyhow::anyhow!("malformed ABI outcome: {skip}"))?;
        let valid_reason = matches!(reason, "abi-fixture" | "abi-semantics")
            || reason.strip_prefix("abi-errno-").and_then(|n| n.parse::<u16>().ok())
                .is_some_and(|n| (1..=4095).contains(&n));
        ensure!(
            valid_reason && contract::ABI_PROBES.contains(&name) && seen.insert(name),
            "invalid or duplicated ABI outcome: {skip}"
        );
    }
    for name in contract::ABI_PROBES {
        ensure!(seen.contains(name), "missing ABI scenario {name}");
    }
    Ok(())
}

pub(super) fn render_quality(run: &ParsedRun) -> String {
    let mut table = String::from(
        "\ncore-path tail quality (raw; <=1.5 required, failures are not filtered):\n",
    );
    for row in &run.results {
        if row.name == HARDWARE_ANCHOR || row.name.starts_with("ipc_split_") {
            continue;
        }
        let pass = row.p50 > 0 && u128::from(row.p99) * 2 <= u128::from(row.p50) * 3;
        table.push_str(&format!(
            "  {} p99/p50={:.3} {}\n",
            row.name,
            row.p99 as f64 / row.p50.max(1) as f64,
            if pass { "PASS" } else { "FAIL" }
        ));
    }
    for (name, records) in &run.placements {
        table.push_str(&format!(
            "  {name} post-wake APIC observations (not an atomic stamp+CPU pair): {records:?}\n"
        ));
    }
    table
}

pub(super) struct Capture {
    directory: std::path::PathBuf,
    source: String,
    app: String,
    kernel: String,
    vmm: String,
    ui: String,
    seek_fixture: Option<String>,
    suite: String,
    vcpus: u8,
}

fn bytes_hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn file_hash(path: &std::path::Path) -> Result<String> {
    Ok(bytes_hash(&std::fs::read(path)?))
}

/// Bind the Linux initramfs fixture to the exact boot-image entry selected
/// by vfsd, not just to another file with the same pathname or length.
fn seek_fixture(config: &crate::config::Config) -> Result<(std::path::PathBuf, String)> {
    use anyhow::Context;
    use boot_protocol::{
        EARLY_SYSTEM_ENTRY_BYTES, EARLY_SYSTEM_HEADER_BYTES, EarlySystemEntry, EarlySystemHeader,
    };
    use sha2::{Digest, Sha256};
    let name = contract::SEEK_IMMUTABLE_PATH.to_str()?.trim_start_matches('/');
    let path = config.image_dir.join(name);
    let image = std::fs::read(config.image_dir.join("system/boot/early-system.img"))?;
    let header = EarlySystemHeader::decode(&image).context("seek fixture boot image header")?;
    ensure!(usize::try_from(header.total_bytes)? == image.len(), "seek fixture boot image length mismatch");
    let table_end = EARLY_SYSTEM_HEADER_BYTES.checked_add(
        usize::try_from(header.entry_count)?.checked_mul(EARLY_SYSTEM_ENTRY_BYTES).context("seek fixture table size")?,
    ).context("seek fixture table extent")?;
    let table = image.get(EARLY_SYSTEM_HEADER_BYTES..table_end).context("seek fixture entry table")?;
    for cell in table.chunks_exact(EARLY_SYSTEM_ENTRY_BYTES) {
        let entry = EarlySystemEntry::decode(cell, header).context("seek fixture boot image entry")?;
        if entry.path_bytes() != Some(name.as_bytes()) { continue; }
        let start = usize::try_from(entry.payload_offset)?;
        let end = start.checked_add(usize::try_from(entry.payload_len)?).context("seek fixture payload extent")?;
        let bytes = image.get(start..end).context("seek fixture payload")?;
        let digest = Sha256::digest(bytes);
        let actual: [u8; 32] = digest.into();
        ensure!(actual == entry.sha256, "seek fixture boot image digest mismatch");
        let sha = format!("{digest:x}");
        ensure!(sha == file_hash(&path)?, "seek fixture differs from its boot image entry");
        return Ok((path, sha));
    }
    Err(anyhow::anyhow!("seek fixture missing from the boot image"))
}

impl Capture {
    pub(super) fn begin(config: &crate::config::Config, suite: &str, vcpus: u8) -> Result<Self> {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            time::{SystemTime, UNIX_EPOCH},
        };
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let directory = config
            .build_dir
            .join("bench-core")
            .join(format!("{suite}-vcpu-{vcpus}-{nonce}"));
        fs::create_dir_all(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let source = crate::formal_contracts::source_tree_hash(&config.root_dir)?;
        let app = app_hash(config)?;
        let kernel = file_hash(&config.artifact_nucleus_elf_path())?;
        let ui_path = config
            .build_dir
            .join("artifacts/services/uiserver/uiserver.elf");
        let ui = file_hash(&ui_path)?;
        fs::copy(&ui_path, directory.join("uiserver.elf"))?;
        fs::copy(
            config
                .build_dir
                .join("artifacts/apps/ipcbench/ipcbench.elf"),
            directory.join("ipcbench.elf"),
        )?;
        fs::copy(
            config.artifact_nucleus_elf_path(),
            directory.join("nucleus.elf"),
        )?;
        let fixture = if suite == contract::SEEK {
            let (path, hash) = seek_fixture(config)?;
            fs::copy(path, directory.join("seek-fixture.elf"))?;
            ensure!(file_hash(&directory.join("seek-fixture.elf"))? == hash, "seek fixture archive mismatch");
            Some(hash)
        } else {
            None
        };
        Ok(Self {
            directory,
            source,
            app,
            kernel,
            vmm: file_hash(&config.cloud_hypervisor_bin)?,
            ui,
            seek_fixture: fixture,
            suite: suite.to_owned(),
            vcpus,
        })
    }

    pub(super) fn finish(
        &self,
        config: &crate::config::Config,
        log: &std::path::Path,
        launch_ok: bool,
    ) -> Result<()> {
        use std::fs;
        fs::copy(log, self.directory.join("guest.log"))?;
        let unchanged = self.source == crate::formal_contracts::source_tree_hash(&config.root_dir)?
            && self.app == app_hash(config)?
            && self.kernel == file_hash(&config.artifact_nucleus_elf_path())?
            && self.vmm == file_hash(&config.cloud_hypervisor_bin)?
            && self.ui
                == file_hash(
                    &config
                        .build_dir
                        .join("artifacts/services/uiserver/uiserver.elf"),
                )?;
        let staged = self.app == file_hash(&config.data_image_dir.join("apps/ipcbench/ipcbench.elf"))?
            && self.kernel == file_hash(&config.image_dir.join("nucleus.elf"))?
            && self.ui == file_hash(&config.image_dir.join("services/uiserver/uiserver.elf"))?;
        let staged = staged && match &self.seek_fixture {
            Some(expected) => seek_fixture(config)?.1 == *expected,
            None => true,
        };
        let dvm_log = config.build_dir.join("kvm/linux-dvm-serial.log");
        let dvm_log_hash = if dvm_log.exists() {
            fs::copy(&dvm_log, self.directory.join("linux-dvm-serial.log"))?;
            Some(file_hash(&dvm_log)?)
        } else {
            None
        };
        let project = &config.project;
        let revision = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"]).current_dir(&config.root_dir).output()?;
        ensure!(revision.status.success(), "read benchmark source revision");
        let revision = String::from_utf8(revision.stdout)?;
        let report = serde_json::json!({"v":1, "suite":self.suite, "vcpus":self.vcpus,
            "source_revision":revision.trim(),
            "vmm":"cloud-hypervisor", "vmm_sha256":self.vmm,
            "source_tree_hash":self.source, "ipcbench_sha256":self.app, "nucleus_sha256":self.kernel,
            "uiserver_sha256":self.ui, "dvm_serial_sha256":dvm_log_hash,
            "seek_fixture_sha256":self.seek_fixture,
            "launch_ok":launch_ok, "source_and_elf_unchanged":unchanged, "staged_elf_match":staged,
            "warmup_counts":{"primitive":contract::WARMUP,"bulk":contract::DATA_WARMUP},
            "host_boot_id":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),
            "profiles":{"ipc":project.ipc_telemetry.phase_profile, "scheduler":project.scheduler_telemetry.phase_profile,
                "lock":project.lock_telemetry.phase_profile, "syscall":project.syscall_telemetry.phase_profile,
                "usermem":project.usermem_telemetry.phase_profile, "lifecycle":project.lifecycle_telemetry.phase_profile,
                "vfs_control":std::env::var_os("RUSTOS_VFS_CONTROL_PROFILE").is_some(),
                "rootd_eager_checkpoint_watch":std::env::var_os("RUSTOS_ROOTD_EAGER_CHECKPOINT_WATCH").is_some(),
                "vfs_remote_seek_control":std::env::var_os("RUSTOS_VFS_REMOTE_SEEK").is_some(),
                "vfs_durable_seek_end_control":std::env::var_os("RUSTOS_VFS_DURABLE_SEEK_END").is_some(),
                "vfs_query_immutable_eof_control":std::env::var_os("RUSTOS_VFS_QUERY_IMMUTABLE_EOF").is_some(),
                "vfs_legacy_directory_and_tmpfs_cursor":std::env::var_os("RUSTOS_VFS_LEGACY_DIRECTORY_AND_TMPFS_CURSOR").is_some(),
                "vfs_legacy_deferred_ring_shift":std::env::var_os("RUSTOS_VFS_LEGACY_DEFERRED_RING_SHIFT").is_some(),
                "vfs_scalar_close_ack":std::env::var_os("RUSTOS_VFS_CLOSE_ACK_SCALAR").is_some(),
                "vfs_legacy_checkpoint":std::env::var_os("RUSTOS_VFS_LEGACY_CHECKPOINT").is_some(),
                "vfs_padded_open_close":std::env::var_os("RUSTOS_VFS_PADDED_OPEN_CLOSE").is_some(),
                "vfs_poll_lifecycle":std::env::var_os("RUSTOS_VFS_POLL_LIFECYCLE").is_some()}});
        fs::write(
            self.directory.join("metadata.json"),
            serde_json::to_vec_pretty(&report)?,
        )?;
        println!("core-path archive={}", self.directory.display());
        ensure!(
            unchanged && staged,
            "core-path source or linked/staged ELF changed during measurement"
        );
        Ok(())
    }
}

fn app_hash(config: &crate::config::Config) -> Result<String> {
    use sha2::{Digest, Sha256};
    Ok(format!(
        "{:x}",
        Sha256::digest(std::fs::read(
            config
                .build_dir
                .join("artifacts/apps/ipcbench/ipcbench.elf")
        )?)
    ))
}

pub(crate) fn linux_guest(config: &crate::config::Config, suite: &str, vcpus: u8) -> Result<()> {
    use anyhow::Context;
    use std::{fs, process::Command};
    ensure!(
        contract::is_suite(suite),
        "Linux baseline requires a core_* suite"
    );
    ensure!(
        [1, 8].contains(&vcpus),
        "Linux core baseline supports 1 or 8 vCPUs"
    );
    crate::build::build(config, false)?;
    let source = crate::formal_contracts::source_tree_hash(&config.root_dir)?;
    let hash = app_hash(config)?;
    let fixture = if suite == contract::SEEK { Some(seek_fixture(config)?) } else { None };
    let mut runner = Command::new("python3");
    runner.arg(config.root_dir.join("tools/bench/run-linux-guest.py"));
    let kernel = std::env::var_os("PERF_GAP_LINUX_KERNEL");
    // The stock DVM kernel lacks CH's SMP x2APIC support. Keep QEMU
    // diagnostic collection available, but never report a cross-VMM ratio.
    let matched = vcpus == 1 || kernel.is_some();
    if matched {
        runner.arg("--cloud-hypervisor").arg(&config.cloud_hypervisor_bin);
    } else {
        eprintln!("8-vCPU QEMU diagnostic only; set PERF_GAP_LINUX_KERNEL to an x2APIC Linux bzImage for Cloud Hypervisor comparisons");
    }
    if let Some(kernel) = kernel {
        runner.arg("--kernel").arg(kernel);
    }
    if let Some((path, hash)) = &fixture {
        runner.arg("--seek-fixture").arg(path).arg("--seek-fixture-sha256").arg(hash);
    }
    let output = runner
        .args(["--binary"])
        .arg(
            config
                .build_dir
                .join("artifacts/apps/ipcbench/ipcbench.elf"),
        )
        .args(["--output"])
        .arg(config.build_dir.join("bench-linux"))
        .args(["--vcpus", &vcpus.to_string(), "--suite", suite])
        .output()
        .context("run same-host Linux guest collector")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    print!("{stdout}");
    ensure!(
        output.status.success(),
        "Linux collector failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = stdout
        .lines()
        .find_map(|line| line.strip_prefix("linux-baseline log="))
        .context("Linux collector omitted its private log path")?;
    let path = std::path::Path::new(log);
    let raw = fs::read_to_string(path)?;
    let run = super::parse_log(&raw)?;
    let manifest = fs::read(path.with_file_name("metadata.json"))?;
    let metadata: serde_json::Value = serde_json::from_slice(&manifest)?;
    validate_linux_completion(&metadata, &raw)?;
    ensure!(metadata["vcpus"].as_u64() == Some(u64::from(vcpus))
        && metadata["suite"].as_str() == Some(suite)
        && metadata["ipcbench_sha256"].as_str() == Some(hash.as_str()),
        "Linux collector changed the requested fixture");
    if matched {
        validate_linux_vmm(&metadata, &file_hash(&config.cloud_hypervisor_bin)?)?;
    }
    if let Some((_, hash)) = &fixture {
        ensure!(metadata["seek_fixture_sha256"].as_str() == Some(hash.as_str())
            && seek_fixture(config)?.1 == *hash, "Linux seek fixture mismatch");
    }
    println!(
        "{}{}{}",
        super::render(run.tsc_khz, &run.results, &run.skipped),
        run.tails.render(),
        render_quality(&run)
    );
    ensure!(
        source == crate::formal_contracts::source_tree_hash(&config.root_dir)?
            && hash == app_hash(config)?,
        "source or ELF changed during Linux measurement"
    );
    validate(&run, suite, true)?;
    fs::write(
        path.parent()
            .context("Linux log parent")?
            .join("source.json"),
        serde_json::to_vec_pretty(
            &serde_json::json!({"source_tree_hash": source, "ipcbench_sha256": hash,
                "guest_sha256": bytes_hash(raw.as_bytes()),
                "metadata_sha256": bytes_hash(&manifest),
                "collection_complete":true}),
        )?,
    )?;
    println!("Linux core-path suite collection COMPLETE (no RustOS IPC emulation)");
    Ok(())
}

fn validate_linux_vmm(metadata: &serde_json::Value, digest: &str) -> Result<()> {
    ensure!(metadata["vmm"].as_str() == Some("cloud-hypervisor")
        && metadata["vmm_sha256"].as_str() == Some(digest),
        "Linux baseline did not use the same Cloud Hypervisor binary; no ratio claim");
    Ok(())
}

fn validate_linux_completion(metadata: &serde_json::Value, raw: &str) -> Result<()> {
    ensure!(
        metadata["exit_code"].as_i64() == Some(0)
            && metadata
                .get("timeout")
                .is_none_or(|value| value.as_bool() == Some(false)),
        "Linux baseline runner failed or timed out"
    );
    let lines: Vec<_> = raw.lines().map(str::trim).collect();
    let cpus = metadata["vcpus"].as_u64().unwrap_or(0);
    let affinity = format!("linux-baseline: affinity-cpus={cpus}");
    let mut receipts = lines.iter().enumerate().filter(|(_, line)| {
        line.starts_with("linux-baseline: affinity-cpus=")
    });
    let begin = lines.iter().position(|&s| s == super::BEGIN_MARKER);
    ensure!(
        matches!(cpus, 1 | 8)
            && receipts.next().zip(begin).is_some_and(|((index, &line), start)| {
                index < start && line == affinity
            })
            && receipts.next().is_none(),
        "Linux PID1 did not confirm the requested CPU affinity before the suite");
    let completions: Vec<_> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == "linux-baseline: child-complete v=1")
        .collect();
    ensure!(
        completions.len() == 1
            && !lines
                .iter()
                .any(|line| line.starts_with("linux-baseline: FAIL"))
            && lines
                .iter()
                .position(|line| *line == super::END_MARKER)
                .is_some_and(|end| end < completions[0].0),
        "Linux baseline lacks exact successful PID1 completion after the suite"
    );
    Ok(())
}

pub(super) fn compare_linux(
    config: &crate::config::Config,
    run: &ParsedRun,
    suite: &str,
    vcpus: u8,
    path: &std::path::Path,
) -> Result<String> {
    use anyhow::Context;
    use std::fs;
    ensure!(std::env::var_os("RUSTOS_VFS_CONTROL_PROFILE").is_none(),
        "VFS control profile is diagnostic; no Linux ratio claim");
    let raw = fs::read_to_string(path)?;
    let linux = super::parse_log(&raw)?;
    validate(&linux, suite, true)?;
    let manifest = fs::read(path.with_file_name("metadata.json"))?;
    let metadata: serde_json::Value = serde_json::from_slice(&manifest)?;
    validate_linux_completion(&metadata, &raw)?;
    validate_linux_vmm(&metadata, &file_hash(&config.cloud_hypervisor_bin)?)?;
    let seal: serde_json::Value = serde_json::from_slice(&fs::read(
        path.parent()
            .context("Linux baseline parent")?
            .join("source.json"),
    )?)?;
    ensure!(
        seal["collection_complete"].as_bool() == Some(true)
            && seal["ipcbench_sha256"] == metadata["ipcbench_sha256"]
            && seal["guest_sha256"].as_str() == Some(bytes_hash(raw.as_bytes()).as_str())
            && seal["metadata_sha256"].as_str() == Some(bytes_hash(&manifest).as_str()),
        "Linux archive did not complete source/ELF-bound collection"
    );
    ensure!(
        metadata["host_boot_id"].as_str()
            == Some(fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()),
        "Linux baseline is not from this host boot"
    );
    ensure!(
        metadata["vcpus"].as_u64() == Some(u64::from(vcpus))
            && metadata["suite"].as_str() == Some(suite),
        "Linux baseline topology or suite mismatch"
    );
    ensure!(
        metadata["ipcbench_sha256"].as_str() == Some(app_hash(config)?.as_str()),
        "Linux baseline used a different ipcbench ELF"
    );
    if suite == contract::SEEK {
        ensure!(metadata["seek_fixture_sha256"].as_str() == Some(seek_fixture(config)?.1.as_str()),
            "Linux baseline used a different immutable seek fixture");
    }
    let anchor = |data: &ParsedRun| -> Result<u64> {
        Ok(data
            .results
            .iter()
            .find(|row| row.name == HARDWARE_ANCHOR)
            .context("missing CPUID anchor result")?
            .p50)
    };
    let (a, b) = (anchor(run)?, anchor(&linux)?);
    ensure!(
        a > 0 && b > 0 && u128::from(a.abs_diff(b)) * 100 <= u128::from(b) * 3,
        "CPUID p50 anchor drift exceeds 3% (RustOS={a}, Linux={b}); no ratio claim"
    );
    let mut table = String::from(
        "\nRustOS / same-host Linux guest (raw ratios, no normalization):\n  probe                                   p50      p99     mean\n",
    );
    for row in &run.results {
        if row.name == HARDWARE_ANCHOR {
            continue;
        }
        if let Some(base) = linux.results.iter().find(|base| base.name == row.name) {
            ensure!(
                base.p50 > 0 && base.p99 > 0 && base.mean > 0,
                "zero Linux divisor"
            );
            table.push_str(&format!(
                "  {:<36} {:>7.2}x {:>7.2}x {:>7.2}x\n",
                row.name,
                row.p50 as f64 / base.p50 as f64,
                row.p99 as f64 / base.p99 as f64,
                row.mean as f64 / base.mean as f64
            ));
        }
    }
    table.push_str("A single ratio table is not same-session ABAB optimization evidence.\n");
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn log() -> String {
        let mut log = String::from("ipcbench: begin\nipcbench: tsc_khz=4000000\n");
        for (&name, iters) in std::iter::once((&HARDWARE_ANCHOR, 50_000)).chain(
            contract::SYSCALL_PROBES
                .iter()
                .map(|name| (name, contract::ITERS)),
        ) {
            log.push_str(&format!("ipcbench: result name={name} iters={iters} min=40 p50=100 p99=150 max=500 mean=110 min_ns=10 p50_ns=25\n"));
        }
        log.push_str("ipcbench: end\n");
        log
    }

    #[test]
    fn complete_suite_is_required_not_just_an_anchor_or_one_cheap_row() {
        let original = log();
        let run = super::super::parse_log(&original).unwrap();
        validate(&run, contract::SYSCALL, false).unwrap();
        for broken in [
            original.replace("name=syscall_getuid", "name=wrong_operation"),
            original.replace("iters=2000", "iters=1999"),
            original.replace(
                "ipcbench: end",
                "ipcbench: skip name=syscall_stat reason=ENOSYS\nipcbench: end",
            ),
            original.replace("name=vmexit_cpuid", "name=wrong_anchor"),
        ] {
            assert!(
                validate(
                    &super::super::parse_log(&broken).unwrap(),
                    contract::SYSCALL,
                    false
                )
                .is_err()
            );
        }
    }

    #[test]
    fn abi_census_requires_one_timing_or_explicit_outcome_per_probe() {
        let mut log = log().lines().take(3).collect::<Vec<_>>().join("\n") + "\n";
        for name in contract::ABI_PROBES {
            log.push_str(&format!("ipcbench: skip name={name} reason=abi-errno-38\n"));
        }
        log.push_str("ipcbench: end\n");
        let check = |log: &str| validate(&super::super::parse_log(log).unwrap(), contract::ABI, false);
        check(&log).unwrap();
        for broken in [
            log.replace("ipcbench: skip name=abi_openat2 reason=abi-errno-38\n", ""),
            log.replace("name=abi_openat2", "name=abi_access"),
            log.replace("reason=abi-errno-38", "reason=abi-errno-0"),
            log.replace("name=abi_openat2", "name=unknown"),
            log.replace("ipcbench: end", "ipcbench: result name=abi_access iters=2000 min=40 p50=100 p99=150 max=500 mean=110 min_ns=10 p50_ns=25\nipcbench: end"),
        ] {
            assert!(check(&broken).is_err());
        }
    }

    #[test]
    fn readiness_suite_requires_one_complete_sample_set() {
        let probe = contract::READINESS_PROBES[0];
        let begin = "ipcbench: begin\nipcbench: tsc_khz=4000000\nipcbench: result name=vmexit_cpuid iters=50000 min=40 p50=100 p99=150 max=500 mean=110 min_ns=10 p50_ns=25";
        let ready = format!(
            "ipcbench: result name={probe} iters={} min=40 p50=100 p99=150 max=500 mean=110 min_ns=10 p50_ns=25",
            contract::READINESS_ITERS
        );
        let check = |rows: &str| {
            super::super::parse_log(&format!("{begin}\n{rows}\nipcbench: end\n"))
                .and_then(|run| validate(&run, contract::READINESS, false))
        };
        check(&ready).unwrap();
        assert!(check("").is_err());
        assert!(check(&format!("{ready}\n{ready}")).is_err());
        assert!(check(&ready.replace("iters=1024", "iters=1023")).is_err());
        assert!(check(&ready.replace(probe, "wrong_probe")).is_err());
    }

    #[test]
    fn buffered_socket_suite_requires_both_complete_samples() {
        let mut log = String::from("ipcbench: begin\nipcbench: tsc_khz=4000000\nipcbench: result name=vmexit_cpuid iters=50000 min=40 p50=100 p99=150 max=500 mean=110 min_ns=10 p50_ns=25\n");
        for name in contract::SOCKET_BUFFERED_PROBES {
            log.push_str(&format!("ipcbench: result name={name} iters=128 min=40 p50=100 p99=150 max=500 mean=110 min_ns=10 p50_ns=25\n"));
        }
        log.push_str("ipcbench: end\n");
        validate(&super::super::parse_log(&log).unwrap(), contract::SOCKET_BUFFERED, false).unwrap();
        for broken in [
            log.replace("iters=128", "iters=127"),
            log.replace("socket_buffered_read_32k", "wrong_probe"),
        ] {
            assert!(validate(
                &super::super::parse_log(&broken).unwrap(),
                contract::SOCKET_BUFFERED,
                false,
            )
            .is_err());
        }
    }

    #[test]
    fn state_tax_gate_checks_every_transition_and_both_null_and_real_ipc() {
        let mut log = String::from(
            "ipcbench: begin\nipcbench: tsc_khz=4000000\nipcbench: result name=vmexit_cpuid iters=50000 min=40 p50=100 p99=200 max=1000 mean=110 min_ns=10 p50_ns=25\n",
        );
        log.push_str("ipcbench: result name=state_pristine_null iters=2000 min=40 p50=480 p99=960 max=100000 mean=480 min_ns=10 p50_ns=25\n");
        for phase in std::iter::once("before").chain(contract::STATE_TRANSITIONS.iter().copied()) {
            for (kind, iters, p50) in [("null", 2000, 480), ("ipc", 20000, 10000)] {
                log.push_str(&format!("ipcbench: result name=state_{phase}_{kind} iters={iters} min=40 p50={p50} p99={} max=100000 mean={p50} min_ns=10 p50_ns=25\n", p50 * 2));
                if kind == "ipc" {
                    for leg in ["to_recv", "body", "to_return"] {
                        log.push_str(&format!("ipcbench: result name=state_{phase}_ipc_{leg} iters=20000 min=40 p50=100 p99=200 max=100000 mean=100 min_ns=10 p50_ns=25\n"));
                    }
                }
            }
        }
        log.push_str("ipcbench: end\n");
        validate(
            &super::super::parse_log(&log).unwrap(),
            contract::STATE,
            false,
        )
        .unwrap();
        let inflated_baseline = log.replace(
            "name=state_before_null iters=2000 min=40 p50=480",
            "name=state_before_null iters=2000 min=40 p50=721",
        );
        assert!(
            validate(
                &super::super::parse_log(&inflated_baseline).unwrap(),
                contract::STATE,
                false
            )
            .is_err()
        );
        let partial = log.replace(
            "name=state_exec_ipc_body iters=20000",
            "name=state_exec_ipc_body iters=1",
        );
        assert!(
            validate(
                &super::super::parse_log(&partial).unwrap(),
                contract::STATE,
                false
            )
            .is_err()
        );
        for phase in contract::STATE_TRANSITIONS {
            for (kind, iters, before) in [("null", 2000, 480), ("ipc", 20000, 10000)] {
                let original =
                    format!("name=state_{phase}_{kind} iters={iters} min=40 p50={before}");
                let changed = |p50| {
                    log.replace(
                        &original,
                        &format!("name=state_{phase}_{kind} iters={iters} min=40 p50={p50}"),
                    )
                };
                validate(
                    &super::super::parse_log(&changed(before * 3 / 2)).unwrap(),
                    contract::STATE,
                    false,
                )
                .unwrap();
                assert!(
                    validate(
                        &super::super::parse_log(&changed(before * 3 / 2 + 1)).unwrap(),
                        contract::STATE,
                        false
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn linux_state_transcript_is_null_only_and_still_tax_gated() {
        let mut log = String::from(
            "ipcbench: begin\nipcbench: tsc_khz=4000000\nipcbench: result name=vmexit_cpuid iters=50000 min=40 p50=100 p99=200 max=1000 mean=110 min_ns=10 p50_ns=25\n",
        );
        log.push_str("ipcbench: result name=state_pristine_null iters=2000 min=40 p50=480 p99=960 max=100000 mean=480 min_ns=10 p50_ns=25\n");
        for phase in std::iter::once("before").chain(contract::STATE_TRANSITIONS.iter().copied()) {
            log.push_str(&format!("ipcbench: result name=state_{phase}_null iters=2000 min=40 p50=480 p99=960 max=100000 mean=480 min_ns=10 p50_ns=25\n"));
        }
        log.push_str("ipcbench: end\n");
        let run = super::super::parse_log(&log).unwrap();
        validate(&run, contract::STATE, true).unwrap();
        // Linux has no RustOS IPC rows; the RustOS gate must still demand them.
        assert!(validate(&run, contract::STATE, false).is_err());
        let taxed = log.replace(
            "name=state_exec_null iters=2000 min=40 p50=480",
            "name=state_exec_null iters=2000 min=40 p50=721",
        );
        assert!(validate(&super::super::parse_log(&taxed).unwrap(), contract::STATE, true).is_err());
    }

    #[test]
    fn complete_samples_do_not_rescue_a_failed_linux_guest() {
        let raw = format!("linux-baseline: affinity-cpus=8\n{}linux-baseline: child-complete v=1\n", log());
        let valid = serde_json::json!({"exit_code":0, "vcpus":8});
        validate_linux_completion(&valid, &raw).unwrap();
        for metadata in [
            serde_json::json!({}),
            serde_json::json!({"exit_code":1,"vcpus":8}),
            serde_json::json!({"exit_code":0,"vcpus":8,"timeout":true}),
            serde_json::json!({"exit_code":0,"vcpus":8,"timeout":0}),
            serde_json::json!({"exit_code":0,"vcpus":1}),
        ] {
            assert!(validate_linux_completion(&metadata, &raw).is_err());
        }
        for broken in [
            raw.replace("linux-baseline: child-complete v=1", ""),
            raw.replace("linux-baseline: affinity-cpus=8", ""),
            format!("{raw}linux-baseline: affinity-cpus=8\n"),
            format!("{}linux-baseline: affinity-cpus=8\nlinux-baseline: child-complete v=1\n", log()),
            format!("{raw}linux-baseline: child-complete v=1\n"),
            format!("{raw}linux-baseline: FAIL child-status=1\n"),
            format!("linux-baseline: affinity-cpus=8\nlinux-baseline: child-complete v=1\n{}", log()),
        ] {
            assert!(validate_linux_completion(&valid, &broken).is_err());
        }
    }

    #[test]
    fn matching_guest_cpu_count_is_not_a_vmm_identity() {
        let ch = serde_json::json!({"vmm":"cloud-hypervisor", "vmm_sha256":"same"});
        assert!(validate_linux_vmm(&ch, "same").is_ok());
        assert!(validate_linux_vmm(&ch, "changed").is_err());
        let qemu = serde_json::json!({"vmm":"qemu", "vmm_sha256":"same"});
        assert!(validate_linux_vmm(&qemu, "same").is_err());
    }

    #[test]
    fn placement_counts_are_unique_bounded_and_bound_to_the_timed_samples() {
        let mut placement = Placements::default();
        record_placement(&mut placement, "name=wake_to_run_futex apic=3 samples=2000").unwrap();
        assert!(
            record_placement(&mut placement, "name=wake_to_run_futex apic=3 samples=1").is_err()
        );
        for line in [
            "name=wrong apic=0 samples=1",
            "name=smp_balance_futex apic=4294967296 samples=1",
            "name=smp_balance_futex apic=0 samples=0",
            "name=smp_balance_futex apic=0 samples=1 samples=2",
        ] {
            assert!(record_placement(&mut Placements::default(), line).is_err());
        }
        // Failed duplicate insertion is not admitted as a valid transcript.
        let mut placement = Placements::default();
        record_placement(&mut placement, "name=syscall_getuid apic=0 samples=2000").unwrap_err();
        let run = super::super::parse_log(&log()).unwrap();
        record_placement(&mut placement, "name=wake_to_run_futex apic=0 samples=2000").unwrap();
        assert!(validate_placements(&placement, &run.results).is_err());
    }

    #[test]
    fn tail_boundary_is_inclusive_without_changing_any_raw_result() {
        let log = log();
        let run = super::super::parse_log(&log).unwrap();
        assert!(!render_quality(&run).contains("FAIL"));
        let run = super::super::parse_log(&log.replace("p99=150", "p99=151")).unwrap();
        assert!(render_quality(&run).contains("FAIL"));
        assert_eq!(run.results[1].p99, 151);
        assert_eq!(run.results[1].max, 500);
    }
}
