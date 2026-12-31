// SPDX-License-Identifier: MIT

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PhysicalGpuFirmwareKind {
    AmdVfct,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PhysicalGpuProfile {
    id: &'static str,
    vendor: &'static str,
    device: &'static str,
    drm_driver: &'static str,
    guest_address: &'static str,
    backend_class: &'static str,
    firmware_kind: PhysicalGpuFirmwareKind,
}

const PHYSICAL_GPU_PROFILES: &[PhysicalGpuProfile] = &[PhysicalGpuProfile {
    id: "amd-hawkpoint-1002-1900",
    vendor: "0x1002",
    device: "0x1900",
    drm_driver: "amdgpu",
    guest_address: "08.0",
    backend_class: "physical-direct",
    firmware_kind: PhysicalGpuFirmwareKind::AmdVfct,
}];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GpuEvidenceExpectation {
    drm_driver: &'static str,
    backend_class: &'static str,
}

const VIRTUAL_GPU_EVIDENCE: GpuEvidenceExpectation = GpuEvidenceExpectation {
    drm_driver: "virtio_gpu",
    backend_class: "virtual-direct",
};

#[derive(Debug)]
struct DvmArtifacts {
    kernel: PathBuf,
    rootfs: PathBuf,
    control: DvmControlContract,
    manifest: VerifiedDvmManifest,
}

/// Provenance of the exact manifest read and validated for this launch.
/// Do not rediscover the DVM output directory in runtime trace collection.
#[derive(Debug)]
pub(crate) struct VerifiedDvmManifest {
    path: PathBuf,
    sha256: String,
}

impl VerifiedDvmManifest {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    fn verify_unchanged(&self) -> Result<()> {
        verify_manifest_hash(&self.path, &self.sha256)
            .context("recheck verified Linux DVM manifest before boot")
    }
}

#[derive(Debug, Eq, PartialEq)]
struct DvmControlContract {
    protocol: String,
    state: String,
    transport: String,
    authentication: String,
    capabilities: Vec<String>,
}

impl DvmControlContract {
    fn control_plane(&self) -> String {
        format!("{}-{}", self.protocol, self.state)
    }
}

#[derive(Debug)]
struct KvmLayout {
    run_dir: PathBuf,
    guest_cid: u32,
    /// Normal RAM (node 0), resolved once and reused on DVM restart.
    dvm_ram_mib: u64,
    /// The disk the firmware boots: the ESP with only the UEFI loader.
    esp_disk: PathBuf,
    /// The system disk GRUB reads the kernel and early-system image from.
    /// Both are read-only for the RustOS VM; the storage DVM attaches the
    /// separate OS disk (`dvm_block_disk`).
    system_disk: PathBuf,
    debugcon_log: PathBuf,
    rustos_serial_log: PathBuf,
    dvm_serial_log: PathBuf,
    rustos_stderr_log: PathBuf,
    dvm_stderr_log: PathBuf,
    dvm_passt_log: PathBuf,
    dvm_display_log: PathBuf,
    rustos_fault_injection_file: PathBuf,
    dvm_input_ring: PathBuf,
    dvm_input_doorbell: PathBuf,
    dvm_net_passt_socket: PathBuf,
    dvm_gpu_scanout_socket: PathBuf,
    dvm_gpu_screendump_socket: PathBuf,
    dvm_kbd_socket: PathBuf,
    dvm_tablet_socket: PathBuf,
    dvm_vsock_generation: AtomicU32,
    dvm_control_secret: PathBuf,
    // Keep the private tmpfs directory alive until both VMM children have
    // exited. Dropping it then removes both DMA-pinnable display backings.
    _display_backing_dir: Option<TempDir>,
    _gui_dvm_pixels_memfd: Option<std::fs::File>,
    _gui_dvm_app_buffers_memfd: Option<std::fs::File>,
    gui_dvm_surfaces: Option<PathBuf>,
    gui_dvm_pixels: Option<PathBuf>,
    gui_dvm_app_buffers: Option<PathBuf>,
    /// A0v GPU pool backing, mapped by both guests (`--gpu-pool-probe`).
    gpu_pool: Option<GpuPoolLayout>,
    display_geometry: DisplayGeometry,
    dvm_display_doorbell: Option<PathBuf>,
    dvm_network_shmem: Option<PathBuf>,
    dvm_network_doorbell: Option<PathBuf>,
    dvm_gpu_rpc_shmem: Option<PathBuf>,
    dvm_gpu_rpc_doorbell: Option<PathBuf>,
    /// Owns the doorbell broker for the whole run; set once by
    /// `start_dvm_gpu_rpc_doorbell` so the fixed peer order needs no extra
    /// threading through every spawn/recovery signature.
    dvm_gpu_rpc_server: GpuRpcDoorbellSlot,
    dvm_block_aperture: Option<PathBuf>,
    dvm_block_doorbell: Option<PathBuf>,
    dvm_block_disk: Option<PathBuf>,
    /// Disks 1.. of the block transport, in attach order.
    dvm_block_extra_disks: Vec<PathBuf>,
    writable_storage: bool,
}

#[derive(Default)]
struct GpuRpcDoorbellSlot(std::sync::OnceLock<IvshmemDoorbellServer>);

impl std::fmt::Debug for GpuRpcDoorbellSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.get().is_some() { "GpuRpcDoorbell(running)" } else { "GpuRpcDoorbell(idle)" })
    }
}

#[derive(Clone, Default)]
struct SidecarGuard {
    children: Arc<Mutex<Vec<Child>>>,
}

impl SidecarGuard {
    fn new() -> Self {
        Self::default()
    }

    fn push(&self, child: Child) {
        self.children
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(child);
    }

    fn stop_all(&self) {
        let mut children = self
            .children
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for mut child in children.drain(..) {
            stop_guest(&mut child);
        }
    }

    /// Returns `Some(status)` if any sidecar exited on its own (for example
    /// the interactive viewer window being closed by the user).
    fn exited_sidecar_status(&self) -> Result<Option<std::process::ExitStatus>> {
        let mut children = self
            .children
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for child in children.iter_mut() {
            if let Some(status) = child.try_wait()? {
                return Ok(Some(status));
            }
        }
        Ok(None)
    }
}

impl Drop for SidecarGuard {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[derive(Debug)]
struct KvmLaunchLock {
    _file: std::fs::File,
}

fn acquire_kvm_launch_lock(run_dir: &Path) -> Result<KvmLaunchLock> {
    fs::create_dir_all(run_dir)?;
    fs::set_permissions(run_dir, std::fs::Permissions::from_mode(0o700))?;
    let path = run_dir.join("launch.lock");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("open KVM launch lock {}", path.display()))?;
    fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN
        ) {
            bail!(
                "another RustOS KVM launch owns {}; close it before starting F5 or kvm-smoke",
                path.display()
            );
        }
        return Err(error).with_context(|| format!("lock KVM launch {}", path.display()));
    }
    file.set_len(0)?;
    writeln!(file, "pid={}", std::process::id())?;
    file.sync_data()?;
    Ok(KvmLaunchLock { _file: file })
}

fn guest_cid_for_process(pid: u32) -> u32 {
    MIN_DVM_GUEST_CID + pid % (u32::MAX - MIN_DVM_GUEST_CID)
}

pub(crate) fn build_dvm_command(config: &Config) -> Result<()> {
    let dvm_dir = dvm_dir(config);
    let mut command = Command::new("make");
    command.arg("-C").arg(&dvm_dir).arg("build");
    run_command(&mut command)?;
    verify_dvm_artifacts(config)?;
    println!(
        "xtask: verified Linux DVM artifacts in {}",
        dvm_dir.display()
    );
    Ok(())
}

pub(crate) fn verify_dvm_command(config: &Config) -> Result<()> {
    let artifacts = verify_dvm_artifacts(config)?;
    println!(
        "xtask: Linux DVM verified kernel={} rootfs={} control-plane={} capabilities={}",
        artifacts.kernel.display(),
        artifacts.rootfs.display(),
        artifacts.control.control_plane(),
        artifacts.control.capabilities.join(","),
    );
    Ok(())
}

fn smp_formal_profile(options: &SmokeOptions) -> &'static str {
    options.smp_formal_profile_override.unwrap_or(if options.smp_iteration {
        "smp-iteration"
    } else {
        "pr"
    })
}

pub(crate) fn kvm_smoke_command<I>(config: &Config, args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    kvm_smoke_command_with_runtime_trace(config, args, Some(true), None)
}

/// Runs the normal KVM smoke topology without publishing product-acceptance
/// runtime-trace evidence.
///
/// This is private to `xtask bench`: benchmark probes need the complete guest
/// output while iterating on an intentionally unsealed source tree. Ordinary
/// `kvm-smoke` and every qualification lane still publish a strictly checked
/// trace through [`kvm_smoke_command`]; a benchmark result cannot substitute
/// for that gate.
pub(crate) fn kvm_benchmark_command<I>(config: &Config, args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    kvm_smoke_command_with_runtime_trace(config, args, None, Some("smp-iteration"))
}

/// The watchdog proof is only meaningful if `rootd` really cannot see memory
/// pressure; otherwise `rootd` kills the hog first and the proof would pass for
/// the wrong reason.
fn require_rootd_blinding_fault(config: &Config) -> Result<()> {
    let blind = config.project.fault_injection.enabled
        && config
            .project
            .fault_injection
            .rules
            .iter()
            .any(|rule| rule.as_str() == "rootd.memory.census=fail");
    if !blind {
        bail!(
            "--oom-hog-watchdog needs rootd blinded: run it as RUSTOS_FAULTS='rootd.memory.census=fail' cargo xtask kvm-smoke --oom-hog-watchdog"
        );
    }
    Ok(())
}

fn require_kernel_stack_guard_fault(config: &Config) -> Result<()> {
    let armed = config.project.fault_injection.enabled
        && config
            .project
            .fault_injection
            .rules
            .iter()
            .any(|rule| rule.as_str() == "kernel.stack.guard_fault=fail");
    if !armed {
        bail!(
            "--kernel-stack-guard-fault-probe needs the kernel fault point armed: run it as RUSTOS_FAULTS='kernel.stack.guard_fault=fail' cargo xtask kvm-smoke --kernel-stack-guard-fault-probe"
        );
    }
    Ok(())
}

fn kvm_smoke_command_with_runtime_trace<I>(
    config: &Config,
    args: I,
    runtime_trace_deadlines: Option<bool>,
    smp_formal_profile_override: Option<&'static str>,
) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let args = args.collect::<Vec<_>>();
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        print_kvm_smoke_help();
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--print-release-probe-key") {
        println!("{}", release_probe_public_key_hex());
        return Ok(());
    }
    let mut options = parse_smoke_options(args.into_iter())?;
    options.smp_formal_profile_override = smp_formal_profile_override;
    if options.oom_hog_watchdog {
        require_rootd_blinding_fault(config)?;
    }
    if options.kernel_stack_guard_fault_probe {
        require_kernel_stack_guard_fault(config)?;
    }
    let _launch_lock = acquire_kvm_launch_lock(&kvm_run_dir(config))?;
    // A stale boot image is the most expensive mistake available here: the run
    // boots the previous build, and every conclusion drawn from it describes
    // code that is no longer in the tree. Whole sessions have been spent
    // "rejecting" hypotheses that were never actually booted. A no-op build is
    // about two seconds next to a thirty-second boot, so pay it every time
    // unless the caller explicitly wants the artifact already on disk.
    if options.build_image {
        // A boot image built with probe-only variables (RUSTOS_*_PROBE,
        // RUSTOS_LOADERD_TEST_RELEASE_KEY, ...) is replaced by this rebuild,
        // which does not see them; say so instead of letting the probe silently
        // vanish from the booted image.
        if std::env::vars_os().all(|(name, _)| {
            let name = name.to_string_lossy();
            !(name.starts_with("RUSTOS_") && (name.contains("PROBE") || name.contains("TEST")))
        }) {
            println!(
                "xtask: rebuilding the image before boot; pass --no-build to boot an image you built with custom RUSTOS_* probe variables"
            );
        }
        crate::build::build(config, false)?;
    }
    // Check once before the repeat loop. Only iteration/qualification modes
    // auto-seal; ordinary developer launches warn without claiming a seal.
    if options.rustos_vcpus > 1 && options.auto_verify {
        if options.smp_iteration || options.smp_ring3_qualification {
            // These modes publish acceptance evidence, so they keep the strict
            // seal (and the auto-seal repair) before they claim host resources.
            crate::formal_contracts::ensure_smp_launch_evidence(
                &config.root_dir,
                smp_formal_profile(&options),
            )?;
        } else {
            crate::formal_contracts::warn_if_smp_launch_unsealed(
                &config.root_dir,
                smp_formal_profile(&options),
            );
        }
    }
    // Hold the loaded-host timing profile for every repeat, and only for a real
    // launch: it starts after the image build so the build itself is not slowed,
    // and ends when this function returns, whichever way it returns.
    let _host_pressure = match options.host_cpu_pressure {
        Some(percent) if !options.dry_run => {
            let pressure = host_pressure::HostCpuPressure::start(percent)?;
            println!("{}", pressure.describe());
            Some(pressure)
        }
        _ => None,
    };
    if options.repeat == 1 {
        return run_one_smoke(config, &options, runtime_trace_deadlines);
    }
    repeat_smoke(config, &options, runtime_trace_deadlines)
}

/// Boots the same topology `options.repeat` times and reports the pass rate.
///
/// Hand-rolling this loop in a shell loses the failing run's evidence to the
/// next run's truncation, and loses the panic site with it. Each run's archive
/// is named here, and a run that panicked is distinguished from a run that
/// never reached readiness.
fn repeat_smoke(
    config: &Config,
    options: &SmokeOptions,
    runtime_trace_deadlines: Option<bool>,
) -> Result<()> {
    let history = kvm_run_dir(config).join("debugcon-history");
    let runs = options.repeat;
    let mut failures: Vec<(usize, String)> = Vec::new();
    for index in 1..=runs {
        let before = crate::soak::newest_archive(&history);
        let outcome = run_one_smoke(config, options, runtime_trace_deadlines);
        match outcome {
            Ok(()) => println!("xtask: smoke run {index}/{runs} passed"),
            Err(error) => {
                let archived =
                    crate::soak::newest_archive(&history).filter(|path| Some(path) != before.as_ref());
                let reason = match archived.as_deref().and_then(crate::soak::guest_panic) {
                    Some(panic) => format!("guest panic: {panic}"),
                    None => format!("{error:#}"),
                };
                let archive = archived.map_or_else(
                    || "no archived log".to_owned(),
                    |path| path.display().to_string(),
                );
                eprintln!("xtask: smoke run {index}/{runs} failed: {reason} [{archive}]");
                failures.push((index, format!("{reason} [{archive}]")));
            }
        }
    }
    let passed = runs - failures.len();
    println!(
        "xtask: smoke repeat complete passed={passed}/{runs} vcpus={}",
        options.rustos_vcpus
    );
    for (index, reason) in &failures {
        println!("  run {index}: {reason}");
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!("{} of {runs} smoke runs failed", failures.len())
    }
}

/// One smoke boot, with its console log kept in the bounded per-run history.
///
/// The canonical `rustos-debugcon.log` is truncated by the next boot, and only
/// the bench paths used to copy it aside, so the log of a plain `kvm-smoke`
/// (passing or failing) was gone as soon as the next run started. The copy is
/// best effort: losing it must never change the verdict of the run itself.
fn run_one_smoke(
    config: &Config,
    options: &SmokeOptions,
    runtime_trace_deadlines: Option<bool>,
) -> Result<()> {
    let result = run_one_smoke_unarchived(config, options, runtime_trace_deadlines);
    let log = kvm_run_dir(config).join("rustos-debugcon.log");
    if let Err(error) = archive_run_log(&log) {
        eprintln!("xtask: could not archive {}: {error:#}", log.display());
    }
    result
}

fn run_one_smoke_unarchived(
    config: &Config,
    options: &SmokeOptions,
    runtime_trace_deadlines: Option<bool>,
) -> Result<()> {
    // Host preparation/evidence time is not guest boot latency. Keep this
    // opt-in attribution outside the readiness clock and acceptance policy.
    let host_started = Instant::now();
    let phase = |name| {
        if std::env::var_os("RUSTOS_KVM_TIMINGS").is_some() {
            log_kvm_start_phase(name, host_started);
        }
    };
    validate_storage_fault_expectation(
        config.project.fault_injection.enabled,
        &config.project.fault_injection.rules,
        &options,
    )?;
    let artifacts = verify_dvm_artifacts(config)?;
    phase("smoke-dvm-artifacts-verified");
    let guest_display = smoke_guest_display(&options)?;
    let need_passt = guest_display != GuestDisplay::Physical && !options.no_network;
    let bins = require_cloud_hypervisor(config, guest_display, need_passt)?;
    let dvm_tcp = if options.dvm_net_bench && !options.dry_run {
        Some(DvmTcpBench::start(options.timeout.saturating_add(Duration::from_secs(30)))?)
    } else {
        None
    };
    let layout = prepare_layout(config, &options, dvm_tcp.as_ref().map(|peer| peer.peer))?;
    phase("smoke-layout-prepared");

    if options.physical_gpu_bdf.is_some() {
        validate_physical_gpu_inputs(&options)?;
    }
    if options.physical_usb_bdf.is_some() {
        validate_physical_usb_inputs(&options)?;
    }
    validate_extra_vfio_devices(&options)?;
    if let Some(wifi_cfg) = options.wifi_config.as_deref() {
        validate_wifi_config(wifi_cfg)?;
    }

    if options.dry_run {
        println!(
            "xtask: KVM smoke inputs prepared in {} (Linux DVM RAM={} MiB, excluding any GPU pool)",
            layout.run_dir.display(), layout.dvm_ram_mib
        );
        return Ok(());
    }

    if options.physical_gpu_bdf.is_some() {
        claim_physical_gpu_launch(&layout, &options)?;
    }
    let input_doorbell = start_dvm_input_doorbell(&layout)?;
    let input_relay_gate = Arc::new(AtomicBool::new(false));
    let expected_dvm_pid = Arc::new(AtomicI32::new(0));
    let vsock_base = next_dvm_vsock_base(&layout);
    let dvm_sidecars = SidecarGuard::new();
    let display_doorbell = start_dvm_display_doorbell(&layout)?;
    let block_doorbell = start_dvm_block_doorbell(&layout)?;
    let network_doorbell = start_dvm_network_doorbell(&layout)?;
    start_dvm_gpu_rpc_doorbell(&layout)?;
    let host_render_node = if guest_display != GuestDisplay::Physical && !options.no_host_gpu {
        Some(require_host_render_node()?)
    } else {
        None
    };
    let launch_evidence =
        smp_qualification::capture_kvm_launch_evidence(config, &artifacts, &layout, &options)?;
    phase("smoke-launch-evidence-captured");
    // The bounded relay owns `options.timeout`; arm it only after potentially
    // expensive prelaunch evidence capture and immediately before guest spawn.
    let control_relay = start_dvm_input_relay(
        config,
        options.timeout,
        layout.guest_cid,
        vsock_base.clone(),
        Arc::clone(&expected_dvm_pid),
        layout.dvm_input_doorbell.clone(),
        layout.dvm_input_ring.clone(),
        layout.dvm_control_secret.clone(),
        Arc::clone(&input_relay_gate),
    )?;
    let (mut rustos, mut dvm) = spawn_guests(
        &bins,
        config,
        &artifacts,
        &layout,
        &options,
        guest_display,
        host_render_node.as_deref(),
        &vsock_base,
        &expected_dvm_pid,
        &dvm_sidecars,
        display_doorbell.as_ref(),
        block_doorbell.as_ref(),
        network_doorbell.as_ref(),
        &input_doorbell,
        Arc::clone(&input_relay_gate),
    )?;
    // `--timeout` is the readiness budget promised by the CLI, not a budget
    // for host-side doorbell setup, render-node admission, or process
    // creation. Start it only after both guest processes exist.
    let boot_started = Instant::now();
    phase("smoke-guests-spawned");
    let deadline = boot_started + options.timeout;
    // A panic in a log predicate must not unwind past the reaper below and
    // orphan both VMM processes (they hold the fixed ivshmem/vsock topology).
    let result: Result<ProbeResult> = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<ProbeResult> {
        let probe = wait_for_parallel_boot(
            &mut rustos,
            &mut dvm,
            &layout,
            &options,
            boot_started,
            deadline,
            &control_relay,
        )?;
        if options.dvm_block_shmem {
            verify_dvm_block_ready(&layout)?;
        }
        if let Some(seconds) = options.hold_seconds {
            hold_after_readiness(
                &mut rustos,
                &mut dvm,
                &layout,
                &options,
                Duration::from_secs(seconds),
                &probe,
                &control_relay,
            )?;
        }
        RecoveryHarness {
            bins: &bins,
            config,
            artifacts: &artifacts,
            layout: &layout,
            options: &options,
            guest_display,
            host_render_node: host_render_node.as_deref(),
            expected_dvm_pid: &expected_dvm_pid,
            dvm_sidecars: &dvm_sidecars,
            input_doorbell: &input_doorbell,
            display_doorbell: display_doorbell.as_ref(),
            block_doorbell: block_doorbell.as_ref(),
            network_doorbell: network_doorbell.as_ref(),
            input_relay_gate: Arc::clone(&input_relay_gate),
        }
        .run(&mut rustos, &mut dvm, probe)
    })) {
        Ok(result) => result,
        Err(panic) => {
            stop_guest(&mut rustos);
            stop_guest(&mut dvm);
            dvm_sidecars.stop_all();
            std::panic::resume_unwind(panic);
        }
    };
    // The SHM web probe uses uiserver pixel reports; PRIME never maps
    // the browser's pixels into uiserver, so verify the actual DVM scanout.
    let result = if result.is_ok() && options.chrome_gpu_launch_probe && options.chrome_4k_probe.is_none() {
        let ppm_path = options.screendump.clone().unwrap_or_else(|| {
            layout.dvm_gpu_screendump_socket.with_file_name("chrome-gpu-scanout.ppm")
        });
        capture_chrome_gpu_scanout(&layout.dvm_gpu_screendump_socket, &ppm_path).and(result)
    } else if result.is_ok() && let Some(ppm_path) = options.screendump.as_deref() {
        match capture_dvm_screendump(
            &layout.dvm_gpu_screendump_socket,
            ppm_path,
            Duration::from_secs(10),
        )
        .and_then(|()| parse_ppm_p6(&fs::read(ppm_path)?))
        .and_then(|img| verify_ppm_non_blank(&img))
        {
            Ok(stats) => {
                println!(
                    "xtask: screendump verified {}x{} non_black={} distinct_colors={} path={}",
                    stats.width,
                    stats.height,
                    stats.non_black_pixels,
                    stats.distinct_colors,
                    ppm_path.display()
                );
                result
            }
            Err(err) => Err(err),
        }
    } else {
        result
    };
    let result = result.and_then(|probe| {
        // Readback shares the virtio-GPU worker with live submits. A good
        // screenshot does not excuse a relay failure during capture. Check
        // while both guests are still alive, before teardown can emit faults.
        if options.screendump.is_some() || (options.chrome_gpu_launch_probe && options.chrome_4k_probe.is_none()) {
            check_guest_running(&mut rustos, "RustOS", &layout.rustos_stderr_log)?;
            check_guest_running(&mut dvm, "Linux DVM", &layout.dvm_stderr_log)?;
            let dvm_log = read_log_lossy(&layout.dvm_serial_log)?;
            if let Some(error) = dvm_display_failure(&dvm_log, false) {
                bail!("display relay failed during scanout capture: {error}");
            }
        }
        Ok(probe)
    });
    phase("smoke-probe-ended");
    stop_guest(&mut rustos);
    stop_guest(&mut dvm);
    dvm_sidecars.stop_all();
    phase("smoke-guests-stopped");
    let probe = result?;
    // A producer can overflow after the last live readiness read. Recheck
    // the closed transcript before accepting any success/evidence artifact.
    let log = read_log_lossy(&layout.debugcon_log)?;
    if let Some(line) = log.lines().find(|line| required_debugcon_milestone_lost(line)) {
        bail!("{line}");
    }
    if options.kernel_stack_guard_fault_probe {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        let line = validate_kernel_stack_guard_fault_log(&rustos_log)?
            .context("kernel stack guard-fault probe exited without diagnostic line")?;
        println!("xtask: kernel stack guard-fault proof: {line}");
        return Ok(());
    }
    if options.chrome_web_probe {
        let log = rejoin_user_debug_records(&read_runtime_log_if_present(&layout.debugcon_log)?);
        let browser_pid = chrome_browser_lifetime(&log)?
            .context("Chrome web probe did not identify its launched browser PID")?;
        let verdict = verify_chrome_pixels(&log)
            .with_context(|| format!("Chrome pixel evidence; inspect {}", layout.debugcon_log.display()))?;
        println!("xtask: no termination observed for Chrome browser pid={browser_pid}");
        println!(
            "xtask: chrome pixels verified surface={} title={:?} {}x{} non_black={} colors={} reports={} frames={}",
            verdict.surface,
            verdict.title,
            verdict.width,
            verdict.height,
            verdict.non_black,
            verdict.distinct,
            verdict.frames_seen,
            verdict.distinct_hashes,
        );
    }
    if options.dvm_gpu_rpc {
        let dvm = read_log_lossy(&layout.dvm_serial_log)?;
        if let Some(error) = dvm_gpu_submission_failure(&dvm) {
            bail!("{error}");
        }
        // Scanout capture runs after the live supervisor stops polling. A
        // draw marker and usable pixels cannot hide a terminal relay fault.
        if options.chrome_gpu_launch_probe && let Some(error) = dvm_display_failure(&dvm, false) {
            bail!("{error}");
        }
    }
    if options.chrome_gpu_launch_probe {
        let log = rejoin_user_debug_records(&read_log_lossy(&layout.debugcon_log)?);
        if options.chrome_4k_probe.is_some() {
            chrome_browser_lifetime(&log)?.context("offline video diagnostic missing its Chrome launch")?;
            println!("xtask: Chrome decoder threads={}", options.chrome_video_threads.map_or_else(|| "auto".to_owned(), |n| n.to_string()));
            for line in chrome_4k_results(&log)? {
                println!("xtask: {line}");
            }
        } else {
            verify_chrome_gpu_launch(&log)?;
            println!("xtask: Chrome offline WebGL2: 8 fenced virgl frames, exact readback and PRIME scanout pixels; no DRM submission errors");
        }
    }
    validate_ui_fps_proof(&layout, &options)?;
    if let (Some(shared_display), Some(shared_pixels)) = (
        layout.gui_dvm_surfaces.as_deref(),
        layout.gui_dvm_pixels.as_deref(),
    ) {
        verify_dvm_display_surface(shared_display, shared_pixels, layout.display_geometry)?;
    }
    if options.exercise_network {
        let shared_network = layout
            .dvm_network_shmem
            .as_deref()
            .context("network exercise lost its shared DVM network aperture")?;
        let counters = verify_dvm_network_round_trip(shared_network)?;
        if options.dvm_net_bench {
            println!("xtask: DVM network ring run totals tx={}/{} rx={}/{} (produced/consumed)",
                counters.tx_producer, counters.tx_consumer, counters.rx_producer, counters.rx_consumer);
        }
    }
    if options.net_bench {
        let rustos_log = rejoin_user_debug_records(
            &read_log_lossy(&layout.debugcon_log)
                .with_context(|| format!("read {}", layout.debugcon_log.display()))?,
        );
        let results = net_bench_lines(&rustos_log);
        for line in &results {
            println!("xtask: {line}");
        }
        verify_net_bench_result(&results)?;
        if let Some(peer) = dvm_tcp {
            let marker = format!("netprobe: bench dvm_tcp verified=1 bytes={DVM_TCP_BENCH_BYTES} ");
            if !results.iter().any(|line| line.starts_with(&marker)) {
                bail!("--dvm-net-bench: guest did not verify the offline TCP exchange");
            }
            peer.verify()?;
        }
    }
    if options.exercise_google_ping {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        if !google_ping_reply_observed(&rustos_log) {
            bail!("Google ping proof missing guest DNS resolution and matching ICMP Echo reply");
        }
        println!("xtask: Google ping proof: guest DNS resolution and verified ICMP Echo reply observed");
    }
    // A deliberately failed flush is a negative fault proof, not a successful
    // storage-ready scenario. Replaying it through the positive product trace
    // would either fabricate readiness or reject an otherwise valid fault run.
    if !options.expect_block_flush_fault
        && !options.no_host_gpu
        && let Some(enforce_deadlines) = runtime_trace_deadlines
    {
        crate::formal_contracts::record_kvm_runtime_trace(
            &config.root_dir,
            crate::formal_contracts::KvmRuntimeObservation {
                elapsed_ms: boot_started
                    .elapsed()
                    .as_millis()
                    .try_into()
                    .unwrap_or(u64::MAX),
                storage: options.dvm_block_shmem,
                input: true,
                display: options.gui_dvm_surfaces,
                network: options.exercise_network,
                ui_budget: options.min_ui_fps.is_some(),
                storage_only: options.storage_only,
                acceptance_artifact: enforce_deadlines,
            },
            &layout.debugcon_log,
            &layout.dvm_serial_log,
            &layout.system_disk,
            &artifacts.manifest,
        )?;
    }
    if options.job_policy_probe {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        let proof = validate_job_policy_log(&rustos_log)?;
        println!(
            "xtask: job policy proof: rootd pid {} observed {} denied and {} restored checksum-framed Current-cache checks; hierarchical ABI, attenuation and retirement controller completed",
            proof.rootd_pid, proof.denied, proof.allowed,
        );
    }
    if options.oom_hog {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        if options.oom_hog_job_limit {
            let evidence = validate_application_limit_log(&rustos_log)?;
            println!(
                "xtask: application quota proof: hog pid {} job {} charged {} pages with {} free pages; {} checksum-framed worker page faults (SIGSEGV class), exact quota and zero-charge job retirement observed",
                evidence.pid, evidence.job, evidence.pages, evidence.free_pages, evidence.faulted_workers,
            );
        } else if options.oom_hog_watchdog {
            let evidence = validate_oom_hog_watchdog_log(&rustos_log)?;
            println!(
                "xtask: OOM watchdog proof: with rootd blinded, the ring0 watchdog terminated the hog (pid {}) at {} free pages, free memory recovered to {} pages, and rootd killed nothing",
                evidence.pid, evidence.free_pages, evidence.recovered_free_pages
            );
        } else {
            let evidence = validate_oom_hog_log(&rustos_log)?;
            println!(
                "xtask: OOM proof: rootd terminated the hog (pid {}, job {:?}, {} resident pages) at {} free pages, free memory recovered to {} pages (settled at {} pages), and no panic, stall, or relay failure was observed",
                evidence.pid,
                evidence.job,
                evidence.resident_pages,
                evidence.free_pages,
                evidence.recovered_free_pages,
                evidence
                    .settled_free_pages
                    .map_or_else(|| String::from("not reported"), |pages| pages.to_string()),
            );
        }
    }
    if options.local_fd_probe {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        validate_local_fd_probe_log(&rustos_log)?;
        println!("xtask: local fd probe: every pipe/eventfd case passed in the guest");
    }
    if options.chrome_compat_probe {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        validate_chrome_probe_log(&rustos_log, options.chrome_probe_persist.as_deref())?;
        println!(
            "xtask: chrome compat probe: every case passed in the guest ({})",
            chrome_probe_persist_boot(&rustos_log).unwrap_or("no persist record")
        );
    }
    if options.fault_probe {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        validate_fault_probe_log(&rustos_log)?;
        println!("xtask: fault probe: every process-group fault case passed in the guest");
    }
    if options.app_dmabuf_probe {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        let evidence = validate_app_dmabuf_probe_log(&rustos_log)?;
        let dvm_log = read_log_lossy(&layout.dvm_serial_log)
            .with_context(|| format!("read {}", layout.dvm_serial_log.display()))?;
        let mode = AppBackingMode::from_options(&options);
        validate_app_backing_probe_log(&rustos_log, &dvm_log, mode)?;
        println!("xtask: app backing: exact 4 KiB cross-VM copy, both exports retired, mode={}",
            mode.description());
        println!(
            "xtask: app DMA-BUF probe: aperture range {:#x}+{:#x} was allocated through devmgrd, exported and acknowledged by the DVM, imported and presented by uiserver, a forged descriptor was refused, and the range was revoked, acknowledged and scrubbed",
            evidence.offset, evidence.length
        );
    }
    if options.gpu_render_selftest {
        let dvm_log = read_log_lossy(&layout.dvm_serial_log)
            .with_context(|| format!("read {}", layout.dvm_serial_log.display()))?;
        let pixels = validate_gpu_render_selftest_log(&dvm_log)?;
        println!(
            "xtask: gpu render self-test: virgl clear fenced and read back by the DVM render-node surface ({pixels} pixels verified)"
        );
    }
    if options.dvm_gpu_rpc {
        let dvm_log = read_log_lossy(&layout.dvm_serial_log)
            .with_context(|| format!("read {}", layout.dvm_serial_log.display()))?;
        if options.gpu_pool_probe {
            validate_gpu_pool_worker_log(&dvm_log)?;
            println!("xtask: gpu pool worker: RSDVMGR1 adapter bound and the pool-simulator render worker served the pool");
            let rustos_log = read_log_lossy(&layout.debugcon_log)
                .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
            let evidence = gpu_pool_probe_evidence(&options, &layout, &rustos_log)?;
            println!(
                "xtask: gpu pool probe: P1..P8 passed over a {} MiB window ({} pool pages, {} node fallbacks; close-while-mapped {}; forced revoke {}); the DVM attested the simulator image and the window",
                evidence.pool_bytes / GPU_POOL_MIB_BYTES,
                evidence.p2_pages,
                evidence.p2_fallbacks,
                evidence.p3_mapping,
                evidence.p6_revoke,
            );
        } else if std::env::var("RUSTOS_DVM_GPU_POOL_MODE").as_deref() == Ok("sim") {
            validate_gpu_pool_worker_log(&dvm_log)?;
            println!("xtask: gpu pool worker: RSDVMGR1 adapter bound and the pool-simulator render worker served the pool");
        } else {
            let capsets = validate_gpu_rpc_worker_log(&dvm_log)?;
            println!("xtask: gpu rpc worker: RSDVMGR1 adapter bound and the DVM render worker advertised virgl capsets {capsets:#x}");
        }
        if options.virtgpu_render_probe {
            let rustos_log = read_log_lossy(&layout.debugcon_log)
                .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
            validate_virtgpu_probe_log(&rustos_log, options.mesa_virgl_probe)?;
            println!("xtask: virtgpu render probe: a RustOS process rendered through /dev/dri/renderD128 and read the host pixels back");
        }
    }
    if options.mmap_cost_probe {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        let records = validate_mmap_cost_log(&rustos_log, &options.mmap_cost_sizes_mib)?;
        println!(
            "xtask: mmap cost probe ({} vCPU), per-size result of one boot (free pages are 4 KiB frames):\n{}",
            options.rustos_vcpus,
            render_mmap_cost_table(&records)
        );
        for line in rustos_log.lines().filter(|line| line.contains(MMAP_COST_SAMPLE_MARKER)) {
            println!("{}", &line[line.find(MMAP_COST_SAMPLE_MARKER).unwrap_or(0)..]);
        }
    }
    if options.library_map_probe {
        let rustos_log = read_log_lossy(&layout.debugcon_log)
            .with_context(|| format!("read {}", layout.debugcon_log.display()))?;
        let pages = validate_library_map_probe_log(&rustos_log, options.library_reclaim_probe)?;
        if options.library_reclaim_probe {
            println!(
                "xtask: library reclaim probe: pagerd retired library objects under pressure and a live {pages}-page alias mapping kept its bytes and frames"
            );
        } else {
            println!(
                "xtask: library map probe: two processes and a fork child shared {pages} warmed library frames, a private write stayed isolated, the EOF tail read zero, and unmap/exit released the leaves"
            );
        }
    }
    phase("smoke-runtime-validated");
    let success_evidence = write_kvm_success_summary(
        config,
        &layout,
        &options,
        launch_evidence.as_ref(),
        boot_started.elapsed(),
    )?;
    phase("smoke-success-evidence-published");
    println!(
        "xtask: parallel KVM boot passed (RustOS + Linux DVM); control={} established authenticated L0 input relay (DVM cid={}, inventory={}, virtio-net={}, virtio-gpu={}) without QMP",
        artifacts.control.control_plane(),
        probe.peer_cid,
        probe.inventory_count,
        if probe.driver_inventory.virtio_net_bound {
            "bound"
        } else {
            "missing"
        },
        if probe.driver_inventory.virtio_gpu_bound {
            "bound"
        } else {
            "missing"
        },
    );
    if let Some(path) = success_evidence {
        println!(
            "xtask: SMP correctness evidence published at {}",
            path.display()
        );
    }
    Ok(())
}

/// A profile rate is a visual-performance claim only when QEMU has a real
/// display consumer.  `-display none` deliberately suppresses output and its
/// virtio-GPU completion cadence is not the interactive GTK cadence observed
/// by F5 users, so accepting it would turn a headless timing artifact into a
/// false desktop-performance success.
fn smoke_guest_display(options: &SmokeOptions) -> Result<GuestDisplay> {
    select_smoke_guest_display(
        options,
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some(),
    )
}

fn select_smoke_guest_display(options: &SmokeOptions, host_has_gui: bool) -> Result<GuestDisplay> {
    if options.physical_gpu_bdf.is_some() {
        return Ok(GuestDisplay::Physical);
    }
    if options.min_ui_fps.is_none() {
        return Ok(GuestDisplay::Headless);
    }
    if !host_has_gui {
        bail!(
            "--min-ui-fps requires a host GUI session so the Linux DVM uses QEMU GTK rather than -display none"
        );
    }
    Ok(GuestDisplay::DvmGtk)
}

/// Start the normal KVM driver-domain topology as an interactive session.
/// Unlike `kvm-smoke`, this is an operator-owned interactive session. It
/// reports topology readiness when observed and remains alive until the user
/// closes the DVM QEMU window or interrupts it. Acceptance is still enforced
/// when the session closes; a slow but progressing debug boot is not killed by
/// an arbitrary startup deadline.
#[allow(clippy::too_many_arguments)]
pub(crate) fn kvm_run_command(
    config: &Config,
    build_image: bool,
    rustos_vcpus: u8,
    auto_verify: bool,
    physical_usb_bdf: Option<String>,
    physical_gpu_bdf: Option<String>,
    physical_gpu_firmware: Option<PathBuf>,
    vfio_devices: Vec<String>,
    wifi_config: Option<PathBuf>,
    headless: bool,
    no_network: bool,
    fit_host_window: bool,
    writable_storage: bool,
    os_disk: Option<PathBuf>,
    disks: Vec<PathBuf>,
    dvm_gpu_rpc: bool,
) -> Result<()> {
    validate_disks(&disks, os_disk.as_deref())?;
    if let Some(path) = os_disk.as_deref() {
        if !writable_storage {
            bail!("--os-disk requires --writable-storage");
        }
        if path.exists() && !path.is_file() {
            bail!("--os-disk {} exists but is not a regular file", path.display());
        }
    }
    let _launch_lock = acquire_kvm_launch_lock(&kvm_run_dir(config))?;
    if build_image {
        crate::build::build(config, false)?;
    }
    let started_at = Instant::now();
    let artifacts = verify_dvm_artifacts(config)?;
    log_kvm_start_phase("verified-dvm-artifacts", started_at);
    let guest_display = if physical_gpu_bdf.is_some() {
        GuestDisplay::Physical
    } else if headless {
        GuestDisplay::Headless
    } else {
        GuestDisplay::DvmGtk
    };
    let need_passt = guest_display != GuestDisplay::Physical && !no_network;
    let bins = require_cloud_hypervisor(config, guest_display, need_passt)?;
    log_kvm_start_phase("resolved-cloud-hypervisor", started_at);
    let options = SmokeOptions {
        dry_run: false,
        storage_only: false,
        expect_block_flush_fault: false,
        exercise_input: false,
        exercise_network: false,
        exercise_google_ping: false,
        net_bench: false,
        dvm_net_bench: false,
        gui_dvm_surfaces: true,
        dvm_network_shmem: true,
        dvm_gpu_rpc,
        allow_networked_gpu_rpc_lab: false,
        virtgpu_render_probe: false,
        mesa_virgl_probe: false,
        gpu_pool_probe: false,
        gpu_pool_mib: None,
        dvm_block_shmem: true,
        writable_storage,
        os_disk,
        disks,
        rustos_vcpus,
        desktop_memory_default: true,
        // Interactive SMP uses the same exact-tree bounded evidence profile as
        // the topology smoke run. It is observation, not a release/FPS claim.
        smp_iteration: rustos_vcpus > 1,
        hold_seconds: None,
        launch_desktop: None,
        screendump: None,
        chrome_web_probe: false,
        chrome_gpu_launch_probe: false,
        chrome_4k_probe: None,
        chrome_video_threads: None,
        host_cpu_pressure: None,
        smp_formal_profile_override: None,
        smp_ring3_qualification: false,
        smp_evidence_cohort: None,
        physical_gpu_bdf,
        physical_gpu_firmware,
        physical_usb_bdf,
        vfio_devices,
        wifi_config,
        no_network,
        no_host_gpu: false,
        fit_host_window,
        ipcbench_probe: None,
        oom_hog: false,
        oom_hog_watchdog: false,
        oom_hog_job_limit: false,
        job_policy_probe: false,
        proc_stress: false,
        local_fd_probe: false,
        chrome_compat_probe: false,
        chrome_probe_persist: None,
        fault_probe: false,
        kernel_stack_guard_fault_probe: false,
        library_map_probe: false,
        app_dmabuf_probe: false,
        app_dmabuf_virtio_gpu: false,
        gpu_render_selftest: false,
        mmap_cost_probe: false,
        mmap_cost_sizes_mib: MMAP_COST_DEFAULT_SIZES_MIB.to_vec(),
        library_reclaim_probe: false,
        release_stage_probe: false,
        min_ui_fps: None,
        ui_proof_windows: DEFAULT_UI_FPS_ACTIVE_WINDOWS,
        recovery_probe: RecoveryProbe::None,
        timeout: Duration::ZERO,
        repeat: 1,
        // The interactive path owns its own `--build-image` flag above.
        build_image: false,
        // The interactive path warns through its own `auto_verify` argument
        // below, so the shared smoke entry must not check a second time.
        auto_verify: false,
        expected_markers: vec![
            RUSTOS_GPU_ACTIVE_MARKER.to_owned(),
            RUSTOS_DVM_BLOCK_MARKER.to_owned(),
            WAYCLICK_FIRST_FRAME_MARKER.to_owned(),
        ],
        expected_dvm_markers: vec![
            DVM_GPU_COMPOSITOR_MARKER.to_owned(),
            DVM_GPU_LIVE_MARKER.to_owned(),
            DVM_BOOTSTRAP_FRAME_MARKER.to_owned(),
            DVM_BLOCK_READY_MARKER.to_owned(),
        ],
    };
    if options.physical_gpu_bdf.is_some() {
        validate_physical_gpu_inputs(&options)?;
    }
    if options.physical_usb_bdf.is_some() {
        validate_physical_usb_inputs(&options)?;
    }
    validate_extra_vfio_devices(&options)?;
    if let Some(wifi_cfg) = options.wifi_config.as_deref() {
        validate_wifi_config(wifi_cfg)?;
    }
    // This is the interactive path: an unsealed profile means someone edited
    // the tree and pressed run. Sealing takes minutes and the boot claims no
    // acceptance result, so only warn (F5 must not fail on a stale seal) and
    // say loudly that the boot is unverified.
    if options.smp_iteration || options.rustos_vcpus > 1 {
        let profile = if options.smp_iteration {
            "smp-iteration"
        } else {
            "pr"
        };
        if auto_verify {
            // Interactive runs claim nothing: warn about an unsealed profile
            // and boot, instead of re-running the formal gate first.
            crate::formal_contracts::warn_if_smp_launch_unsealed(&config.root_dir, profile);
            log_kvm_start_phase("checked-formal-evidence", started_at);
        }
    }
    let layout = prepare_layout(config, &options, None)?;
    log_kvm_start_phase("prepared-kvm-layout", started_at);
    if options.physical_gpu_bdf.is_some() {
        claim_physical_gpu_launch(&layout, &options)?;
    }
    let host_render_node = if guest_display != GuestDisplay::Physical {
        let node = require_host_render_node()?;
        log_kvm_start_phase("verified-render-node", started_at);
        Some(node)
    } else {
        None
    };
    let input_doorbell = start_dvm_input_doorbell(&layout)?;
    log_kvm_start_phase("started-input-doorbell", started_at);
    let input_relay_gate = Arc::new(AtomicBool::new(false));
    let expected_dvm_pid = Arc::new(AtomicI32::new(0));
    let vsock_base = next_dvm_vsock_base(&layout);
    let dvm_sidecars = SidecarGuard::new();
    start_dvm_input_relay_unbounded(
        config,
        layout.guest_cid,
        vsock_base.clone(),
        Arc::clone(&expected_dvm_pid),
        layout.dvm_input_doorbell.clone(),
        layout.dvm_input_ring.clone(),
        layout.dvm_control_secret.clone(),
        Arc::clone(&input_relay_gate),
    )?;
    log_kvm_start_phase("started-input-relay", started_at);
    let display_doorbell = start_dvm_display_doorbell(&layout)?;
    log_kvm_start_phase("started-display-doorbell", started_at);
    let block_doorbell = start_dvm_block_doorbell(&layout)?;
    let network_doorbell = start_dvm_network_doorbell(&layout)?;
    start_dvm_gpu_rpc_doorbell(&layout)?;
    log_kvm_start_phase("started-block-doorbell", started_at);
    let (mut rustos, mut dvm) = spawn_guests(
        &bins,
        config,
        &artifacts,
        &layout,
        &options,
        guest_display,
        host_render_node.as_deref(),
        &vsock_base,
        &expected_dvm_pid,
        &dvm_sidecars,
        display_doorbell.as_ref(),
        block_doorbell.as_ref(),
        network_doorbell.as_ref(),
        &input_doorbell,
        input_relay_gate,
    )?;
    log_kvm_start_phase("spawned-guests", started_at);
    let interactive_boot_started = Instant::now();

    println!(
        "xtask: interactive KVM DVM guests started in {} ms; close the window or press Ctrl-C to stop (xtask will not force-stop running guests on timeouts or log warnings)",
        started_at.elapsed().as_millis(),
    );
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_interactive_session(
            config,
            &options,
            &layout,
            &artifacts.manifest,
            &dvm_sidecars,
            started_at,
            interactive_boot_started,
            &mut rustos,
            &mut dvm,
        )
    }));
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(panic) => {
            stop_guest(&mut dvm);
            stop_guest(&mut rustos);
            dvm_sidecars.stop_all();
            std::panic::resume_unwind(panic);
        }
    };
    // Every exit path, including an `?` error inside the loop, must reap both
    // guests; a leaked VMM keeps the fixed ivshmem/vsock topology busy and
    // makes the next F5 launch fail.
    stop_guest(&mut dvm);
    stop_guest(&mut rustos);
    dvm_sidecars.stop_all();
    outcome
}

static INTERACTIVE_STOP_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn note_interactive_stop_signal(_signal: libc::c_int) {
    INTERACTIVE_STOP_SIGNAL.store(true, Ordering::SeqCst);
}

/// Turns SIGINT/SIGTERM into a flag the session loop polls, so stopping the
/// launcher (Ctrl-C, task kill) tears down both QEMU children instead of
/// orphaning them.
fn install_interactive_stop_handlers() {
    INTERACTIVE_STOP_SIGNAL.store(false, Ordering::SeqCst);
    for signal in [libc::SIGINT, libc::SIGTERM] {
        unsafe {
            libc::signal(signal, note_interactive_stop_signal as *const () as libc::sighandler_t);
        }
    }
}

fn interactive_logging_disabled(config: &Config) -> bool {
    config.profile.as_deref() == Some("release")
}

fn run_interactive_session(
    config: &Config,
    options: &SmokeOptions,
    layout: &KvmLayout,
    dvm_manifest: &VerifiedDvmManifest,
    dvm_sidecars: &SidecarGuard,
    started_at: Instant,
    interactive_boot_started: Instant,
    rustos: &mut Child,
    dvm: &mut Child,
) -> Result<()> {
    install_interactive_stop_handlers();
    let logging_disabled = interactive_logging_disabled(config);
    let mut pointer_observed = false;
    let mut readiness_verified = false;
    let mut stall_warned = false;
    let mut startup_failure_warned = false;
    if logging_disabled {
        println!(
            "xtask: interactive release session has compile-time logging disabled; skipping log-based readiness/acceptance checks"
        );
    }
    loop {
        if INTERACTIVE_STOP_SIGNAL.load(Ordering::SeqCst) {
            stop_guest(dvm);
            stop_guest(rustos);
            if logging_disabled {
                return Ok(());
            }
            return validate_interactive_session(layout, pointer_observed);
        }
        if let Some(_status) = dvm_sidecars
            .exited_sidecar_status()
            .context("poll interactive Linux DVM sidecar process")?
        {
            stop_guest(dvm);
            stop_guest(rustos);
            if logging_disabled {
                return Ok(());
            }
            return validate_interactive_session(layout, pointer_observed);
        }
        if let Some(status) = dvm
            .try_wait()
            .context("poll interactive Linux DVM session")?
        {
            stop_guest(rustos);
            if !status.success() {
                bail!("interactive Linux DVM session exited with {status}")
            }
            if logging_disabled {
                return Ok(());
            }
            validate_interactive_session(layout, pointer_observed)?;
            return Ok(());
        }
        if let Some(status) = rustos
            .try_wait()
            .context("poll interactive RustOS session")?
        {
            stop_guest(dvm);
            bail!("interactive RustOS session exited with {status}");
        }
        let rustos_log = read_runtime_log_if_present(&layout.debugcon_log)?;
        let dvm_log = read_runtime_log_if_present(&layout.dvm_serial_log)?;
        if !stall_warned
            && (runtime_stall_or_crash_observed(&rustos_log)
                || runtime_stall_or_crash_observed(&dvm_log))
        {
            stall_warned = true;
            let reason =
                "interactive KVM DVM session observed a watchdog, stall, crash, or relay stop";
            match write_kvm_failure_summary(
                layout,
                reason,
                interactive_boot_started.elapsed(),
                &rustos_log,
                &dvm_log,
                &[],
                &[],
            ) {
                Ok(evidence) => eprintln!(
                    "xtask: warning: {reason}; keeping guests running for inspection; evidence={}; inspect {} and {}",
                    evidence.display(),
                    layout.debugcon_log.display(),
                    layout.dvm_serial_log.display(),
                ),
                Err(error) => eprintln!(
                    "xtask: warning: {reason}; failed to write evidence ({error:#}); keeping guests running"
                ),
            }
        }
        if !startup_failure_warned
            && let Some(reason) = startup_failure_detail(&rustos_log)
                .or_else(|| dvm_display_failure(&dvm_log, options.physical_gpu_bdf.is_some()))
        {
            startup_failure_warned = true;
            eprintln!(
                "xtask: warning: interactive startup reported an issue: {reason}; keeping guests running"
            );
        }
        if !logging_disabled && !readiness_verified && interactive_display_ready(layout, &rustos_log, &dvm_log) {
            if let Err(error) = crate::formal_contracts::record_kvm_runtime_trace(
                &config.root_dir,
                crate::formal_contracts::KvmRuntimeObservation {
                    elapsed_ms: interactive_boot_started
                        .elapsed()
                        .as_millis()
                        .try_into()
                        .unwrap_or(u64::MAX),
                    storage: true,
                    input: true,
                    display: true,
                    network: false,
                    ui_budget: false,
                    storage_only: false,
                    acceptance_artifact: false,
                },
                &layout.debugcon_log,
                &layout.dvm_serial_log,
                &layout.system_disk,
                dvm_manifest,
            ) {
                eprintln!(
                    "xtask: warning: failed to record interactive product boot trace ({error:#}); keeping guests running"
                );
            }
            readiness_verified = true;
            let pointer_hint = if options.physical_usb_bdf.is_some() {
                "move the physical USB mouse"
            } else {
                "move the pointer into the Linux DVM window"
            };
            println!(
                "xtask: interactive KVM DVM display/storage verified in {} ms; {pointer_hint} to record real-input acceptance evidence, then close the window or press Ctrl-C to stop",
                started_at.elapsed().as_millis(),
            );
        }
        if !logging_disabled && !pointer_observed && rustos_log.contains(DVM_POINTER_INGRESS_MARKER) {
            pointer_observed = true;
            println!(
                "xtask: interactive KVM DVM observed real absolute-pointer ingress; acceptance evidence will be checked when the session closes"
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn log_kvm_start_phase(phase: &str, started_at: Instant) {
    println!(
        "xtask: KVM start phase={phase} elapsed_ms={}",
        started_at.elapsed().as_millis()
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GuestDisplay {
    Headless,
    DvmGtk,
    Physical,
}

fn dvm_display_backend_flags(
    display: GuestDisplay,
    fit_host_window: bool,
) -> Vec<&'static str> {
    match display {
        GuestDisplay::DvmGtk if fit_host_window => vec!["--maximize", "--exit-on-disconnect"],
        GuestDisplay::DvmGtk => vec!["--actual-size", "--exit-on-disconnect"],
        GuestDisplay::Headless | GuestDisplay::Physical => Vec::new(),
    }
}

fn dvm_gpu_device(
    display: GuestDisplay,
    geometry: DisplayGeometry,
    render_node: Option<&Path>,
    scanout_socket: Option<&Path>,
    screendump_socket: Option<&Path>,
) -> Option<String> {
    if display == GuestDisplay::Physical {
        return None;
    }
    let mut opt = format!("xres={},yres={}", geometry.width, geometry.height);
    if let Some(node) = render_node {
        opt.push_str(&format!(",rendernode={}", node.display()));
    }
    if display == GuestDisplay::DvmGtk
        && let Some(socket) = scanout_socket
    {
        opt.push_str(&format!(",socket={}", socket.display()));
    }
    if let Some(socket) = screendump_socket {
        opt.push_str(&format!(",screendump_socket={}", socket.display()));
    }
    Some(opt)
}

fn dvm_keyboard_device(socket: Option<&Path>) -> String {
    match socket {
        Some(path) => format!("kind=keyboard,socket={}", path.display()),
        None => "kind=keyboard".to_owned(),
    }
}

fn dvm_pointer_device(socket: Option<&Path>) -> String {
    match socket {
        Some(path) => format!("kind=tablet,socket={}", path.display()),
        None => "kind=tablet".to_owned(),
    }
}

fn append_dvm_virtual_gpu(
    command: &mut Command,
    display: GuestDisplay,
    geometry: DisplayGeometry,
    render_node: Option<&Path>,
    scanout_socket: Option<&Path>,
    screendump_socket: Option<&Path>,
) -> bool {
    let Some(gpu) = dvm_gpu_device(display, geometry, render_node, scanout_socket, screendump_socket)
    else {
        return false;
    };
    command.arg("--gpu").arg(gpu);
    true
}

fn append_dvm_input_devices(
    command: &mut Command,
    display: GuestDisplay,
    kbd_socket: Option<&Path>,
    tablet_socket: Option<&Path>,
) {
    let (kbd, tablet) = if display == GuestDisplay::DvmGtk {
        (kbd_socket, tablet_socket)
    } else {
        (None, None)
    };
    command
        .arg("--input")
        .arg(dvm_keyboard_device(kbd))
        .arg("--input")
        .arg(dvm_pointer_device(tablet));
}

fn append_dvm_network_device(
    command: &mut Command,
    display: GuestDisplay,
    passt_socket: Option<&Path>,
) {
    if display == GuestDisplay::Physical {
        // Physical-display laboratory topology has no virtual NIC.
        return;
    }
    if let Some(sock) = passt_socket {
        command.arg("--net").arg(format!(
            "vhost_user=on,socket={},mac=52:54:00:12:34:56",
            sock.display()
        ));
    }
}


fn dvm_dir(config: &Config) -> PathBuf {
    config.root_dir.join("driver-domains/linux")
}

/// Output tree of the DVM build. `RUSTOS_DVM_OUT` selects a separate tree (the
/// GPU pool simulator image must never share the release `out/`); relative
/// values resolve against `driver-domains/linux`, like `build.sh`'s `OUT`.
fn dvm_out_dir(config: &Config) -> PathBuf {
    resolve_dvm_out_dir(&dvm_dir(config), std::env::var_os("RUSTOS_DVM_OUT").as_deref())
}

fn resolve_dvm_out_dir(dvm: &Path, override_dir: Option<&OsStr>) -> PathBuf {
    dvm.join(override_dir.filter(|out| !out.is_empty()).unwrap_or(OsStr::new("out")))
}

fn verify_dvm_artifacts(config: &Config) -> Result<DvmArtifacts> {
    // Resolve the selected output once, even if it is a symlink or is
    // outside this worktree. All verification and launch paths use it.
    let selected = dvm_out_dir(config);
    let out = fs::canonicalize(&selected).with_context(|| {
        format!("resolve Linux DVM output {}; run `cargo xtask build-dvm` first", selected.display())
    })?;
    let dev_output_marker = out.join(DVM_DEV_OUTPUT_MARKER);
    if dev_output_marker.is_file() {
        bail!(
            "Linux DVM artifacts are stale after a development-only package build ({}); run the matching make rebuild-* target before verification or KVM",
            dev_output_marker.display()
        );
    }
    let artifact_dir = out.join("artifacts");
    let (values, manifest) = read_dvm_manifest(artifact_dir.join(DVM_MANIFEST))?;
    let control = validate_manifest_values(&values)?;

    let kernel = artifact_dir.join(DVM_KERNEL);
    let rootfs = artifact_dir.join(DVM_ROOTFS);
    let build_config = artifact_dir.join(DVM_CONFIG);
    let kernel_config = artifact_dir.join(DVM_KERNEL_CONFIG);
    let module_signing_cert = artifact_dir.join(DVM_MODULE_SIGNING_CERT);
    let packaged_sources_lock = artifact_dir.join(DVM_SOURCES_LOCK);
    let packaged_control_contract = artifact_dir.join(DVM_CONTROL_ARTIFACT);
    verify_manifest_hash(&kernel, manifest_value(&values, "kernel_sha256")?)?;
    verify_manifest_hash(&rootfs, manifest_value(&values, "rootfs_sha256")?)?;
    verify_manifest_hash(&build_config, manifest_value(&values, "config_sha256")?)?;
    verify_manifest_hash(
        &kernel_config,
        manifest_value(&values, "kernel-config-sha256")?,
    )?;
    validate_signed_module_kernel_config(&kernel_config)?;
    verify_manifest_hash(
        &module_signing_cert,
        manifest_value(&values, "module-signing-cert-sha256")?,
    )?;
    verify_manifest_hash(
        &packaged_sources_lock,
        manifest_value(&values, "sources_lock_sha256")?,
    )?;
    verify_manifest_hash(
        &dvm_dir(config).join("sources.lock"),
        manifest_value(&values, "sources_lock_sha256")?,
    )?;
    let control_contract_path = dvm_dir(config).join(DVM_CONTROL_CONTRACT);
    verify_manifest_hash(
        &packaged_control_contract,
        manifest_value(&values, "control-contract-sha256")?,
    )?;
    verify_manifest_hash(
        &control_contract_path,
        manifest_value(&values, "control-contract-sha256")?,
    )?;
    let source_contract = parse_dvm_control_contract(&control_contract_path)?;
    let packaged_contract = parse_dvm_control_contract(&packaged_control_contract)?;
    if control != packaged_contract {
        bail!(
            "Linux DVM control contract mismatch between manifest and {}",
            packaged_control_contract.display()
        );
    }
    if control != source_contract {
        bail!(
            "Linux DVM control contract mismatch between manifest and {}",
            control_contract_path.display()
        );
    }

    Ok(DvmArtifacts {
        kernel,
        rootfs,
        control,
        manifest,
    })
}

fn read_dvm_manifest(path: PathBuf) -> Result<(BTreeMap<String, String>, VerifiedDvmManifest)> {
    let text = fs::read_to_string(&path).with_context(|| {
        format!(
            "missing Linux DVM manifest {}; run `cargo xtask build-dvm` first",
            path.display()
        )
    })?;
    let values = parse_manifest_text(&text, &path.display().to_string())?;
    // Hash the exact bytes that supplied the verified keys, not a second
    // read which could bind a concurrent replacement instead.
    let sha256 = format!("{:x}", Sha256::digest(text.as_bytes()));
    Ok((values, VerifiedDvmManifest { path, sha256 }))
}

#[cfg(test)]
mod verified_dvm_manifest_tests {
    use super::*;

    #[test]
    fn selected_dvm_output_resolves_default_relative_and_absolute_without_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let dvm = tmp.path().join("driver-domains/linux");
        assert_eq!(resolve_dvm_out_dir(&dvm, None), dvm.join("out"));
        assert_eq!(resolve_dvm_out_dir(&dvm, Some(OsStr::new(""))), dvm.join("out"));
        assert_eq!(resolve_dvm_out_dir(&dvm, Some(OsStr::new("out-gpu-probe"))), dvm.join("out-gpu-probe"));
        let external = tmp.path().join("external");
        assert_eq!(resolve_dvm_out_dir(&dvm, Some(external.as_os_str())), external);
    }

    #[test]
    fn verified_override_manifest_rejects_replacement_or_loss_despite_valid_default() {
        let tmp = tempfile::tempdir().unwrap();
        let dvm = tmp.path();
        let locate = |override_dir| resolve_dvm_out_dir(dvm, override_dir).join("artifacts").join(DVM_MANIFEST);
        let default = locate(None);
        let actual = locate(Some(OsStr::new("out-override")));
        for (path, data) in [(&default, "schema=default\n"), (&actual, "schema=override\n")] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, data).unwrap();
        }
        let (_, default_witness) = read_dvm_manifest(default).unwrap();
        let (values, witness) = read_dvm_manifest(actual.clone()).unwrap();
        assert_eq!(values["schema"], "override");
        assert_eq!(witness.path(), actual.as_path());
        assert_ne!(witness.sha256(), default_witness.sha256());
        assert_eq!(witness.sha256(), sha256_file(&actual).unwrap());
        assert!(witness.verify_unchanged().is_ok());
        fs::write(&actual, "schema=default\n").unwrap();
        assert!(witness.verify_unchanged().is_err());
        fs::remove_file(actual).unwrap();
        assert!(witness.verify_unchanged().is_err());
        assert!(default_witness.verify_unchanged().is_ok());
    }
}

fn parse_manifest_text(text: &str, source: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for (line_number, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line != raw_line {
            bail!("invalid DVM manifest {source}:{}", line_number + 1);
        }
        let (key, value) = line
            .split_once('=')
            .with_context(|| format!("invalid DVM manifest {source}:{}", line_number + 1))?;
        if key.is_empty() || value.is_empty() || key.contains(char::is_whitespace) {
            bail!("invalid DVM manifest {source}:{}", line_number + 1);
        }
        if values.insert(key.to_owned(), value.to_owned()).is_some() {
            bail!("duplicate DVM manifest key {key:?} in {source}");
        }
    }
    Ok(values)
}

fn validate_manifest_values(values: &BTreeMap<String, String>) -> Result<DvmControlContract> {
    const REQUIRED_KEYS: [&str; 25] = [
        "schema",
        "id",
        "architecture",
        "boot",
        "data-plane",
        "control-plane",
        "control-protocol",
        "control-state",
        "control-transport",
        "control-authentication",
        "control-capabilities",
        "control-contract-sha256",
        "buildroot_version",
        "linux_version",
        "nvidia-open-version",
        "nvidia-open-sha256",
        "nvidia-open-redistribute",
        "display-kernel-modules",
        "module-signing-enforced",
        "module-signing-cert-sha256",
        "kernel_sha256",
        "rootfs_sha256",
        "config_sha256",
        "kernel-config-sha256",
        "sources_lock_sha256",
    ];
    if values.len() != REQUIRED_KEYS.len()
        || values
            .keys()
            .any(|key| !REQUIRED_KEYS.contains(&key.as_str()))
    {
        bail!("unsupported Linux DVM manifest key set");
    }
    require_manifest_value(values, "schema", DVM_MANIFEST_SCHEMA)?;
    require_manifest_value(values, "id", "rustos-linux-dvm-x86_64")?;
    require_manifest_value(values, "architecture", "x86_64")?;
    require_manifest_value(values, "boot", "linux-bzimage+cpio-zstd")?;
    require_manifest_value(values, "data-plane", "hostd-input-ring-msix")?;
    require_manifest_value(values, "buildroot_version", "2026.05")?;
    require_manifest_value(values, "linux_version", "6.12.94")?;
    require_manifest_value(values, "nvidia-open-version", "580.173.02")?;
    require_manifest_value(
        values,
        "nvidia-open-sha256",
        "8d8eb9001e05a9a8a663d3d5d304feb64ef2844ee185ccdfd952786820f46e1b",
    )?;
    require_manifest_value(values, "nvidia-open-redistribute", "no")?;
    require_manifest_value(
        values,
        "display-kernel-modules",
        "i915,xe,amdgpu,nvidia-drm",
    )?;
    require_manifest_value(values, "module-signing-enforced", "yes")?;
    for key in [
        "kernel_sha256",
        "rootfs_sha256",
        "config_sha256",
        "kernel-config-sha256",
        "sources_lock_sha256",
        "nvidia-open-sha256",
        "module-signing-cert-sha256",
    ] {
        if !is_sha256(manifest_value(values, key)?) {
            bail!("invalid SHA-256 value for Linux DVM manifest key {key}");
        }
    }
    let control = DvmControlContract {
        protocol: manifest_value(values, "control-protocol")?.to_owned(),
        state: manifest_value(values, "control-state")?.to_owned(),
        transport: manifest_value(values, "control-transport")?.to_owned(),
        authentication: manifest_value(values, "control-authentication")?.to_owned(),
        capabilities: parse_control_capabilities(manifest_value(values, "control-capabilities")?)?,
    };
    validate_control_contract(&control)?;
    require_manifest_value(values, "control-plane", &control.control_plane())?;
    if !is_sha256(manifest_value(values, "control-contract-sha256")?) {
        bail!("invalid SHA-256 value for Linux DVM control contract");
    }
    Ok(control)
}

fn validate_signed_module_kernel_config(path: &Path) -> Result<()> {
    let source = fs::read_to_string(path)
        .with_context(|| format!("read Linux DVM kernel configuration {}", path.display()))?;
    for required in [
        "CONFIG_MODULE_SIG=y",
        "CONFIG_MODULE_SIG_FORCE=y",
        "CONFIG_MODULE_SIG_ALL=y",
        "CONFIG_MODULE_SIG_SHA256=y",
        "CONFIG_MODULE_SIG_HASH=\"sha256\"",
        "CONFIG_MODULE_SIG_KEY=\"certs/signing_key.pem\"",
        "CONFIG_MODULE_SIG_KEY_TYPE_RSA=y",
    ] {
        if !source.lines().any(|line| line == required) {
            bail!(
                "Linux DVM kernel configuration {} lacks {required}",
                path.display()
            );
        }
    }
    Ok(())
}
