// SPDX-License-Identifier: MIT
//
// Smoke-lane argument admission.
//
// Owner: this file owns the shape of one KVM smoke topology request and the
// only parser that may produce it. Booting, evidence, and acceptance live in
// `kvm/options.rs`; nothing here launches anything.
//
// Boundary: the argument vector is untrusted operator input. Every value is
// range-checked or rejected before it becomes a `SmokeOptions` field, so no
// launch path has to re-validate a CLI string.
//
// Failure: an unknown flag, a missing value, or an out-of-range count fails
// the command; it never silently degrades to a weaker topology.

/// RustOS guest vCPU count when `--rustos-vcpus` is not given. Matches the
/// kernel's `MAX_SUPPORTED_CPUS`, so the default topology exercises every CPU
/// the kernel can admit.
pub(crate) const DEFAULT_RUSTOS_VCPUS: u8 = 16;

#[derive(Debug)]
struct SmokeOptions {
    dry_run: bool,
    storage_only: bool,
    expect_block_flush_fault: bool,
    exercise_input: bool,
    exercise_network: bool,
    exercise_google_ping: bool,
    net_bench: bool,
    dvm_net_bench: bool,
    gui_dvm_surfaces: bool,
    dvm_network_shmem: bool,
    dvm_block_shmem: bool,
    writable_storage: bool,
    /// Persistent OS disk (`--os-disk`): owns `C:`, kept across runs. Without
    /// it the OS disk is a private per-run image.
    os_disk: Option<PathBuf>,
    /// Further whole disks in attach order (`--disk`); each partition gets its
    /// own drive letter, kept by partition GUID.
    disks: Vec<PathBuf>,
    rustos_vcpus: u8,
    /// Interactive desktop runs need room for real applications, not just boot.
    desktop_memory_default: bool,
    smp_iteration: bool,
    /// Keep both guests up this many seconds after readiness was accepted
    /// (`--hold-seconds`, `guest.rs::hold_after_readiness`). The run passes only
    /// if acceptance held and nothing exited or failed during the window.
    hold_seconds: Option<u64>,
    /// Desktop id runtimed launches once the UI is ready (`--launch-desktop`,
    /// `launch_desktop.rs`), through a private KVM-only contract file.
    launch_desktop: Option<String>,
    /// Capture rendered DVM `virtio-gpu-gl-pci` PPM framebuffer before guest shutdown.
    screendump: Option<PathBuf>,
    /// Boot Chrome with DVM networking + capture & verify non-blank rendered PPM pixels.
    chrome_web_probe: bool,
    chrome_gpu_launch_probe: bool,
    chrome_4k_probe: Option<PathBuf>,
    chrome_video_threads: Option<u8>,
    /// Percent of the host cores the run may use that are kept busy for the
    /// whole run (`--host-cpu-pressure`, see `kvm/host_pressure.rs`). `None`
    /// is the idle-host profile; `Some` is a distinct timing profile.
    host_cpu_pressure: Option<u8>,
    /// Internal launch-policy override. This is deliberately not parsed from
    /// CLI input: benchmark may select the bounded formal model without also
    /// enabling the 30-second runtime `smp_iteration` evidence mode.
    smp_formal_profile_override: Option<&'static str>,
    smp_ring3_qualification: bool,
    smp_evidence_cohort: Option<String>,
    physical_gpu_bdf: Option<String>,
    physical_gpu_firmware: Option<PathBuf>,
    physical_usb_bdf: Option<String>,
    vfio_devices: Vec<String>,
    wifi_config: Option<PathBuf>,
    no_network: bool,
    no_host_gpu: bool,
    /// Scale the interactive GTK window to fit the host screen instead of
    /// showing the guest at 1:1. Only the operator-owned `kvm-run` session
    /// sets it; smoke and the FPS proof keep the exact 1:1 presentation.
    fit_host_window: bool,
    ipcbench_probe: Option<String>,
    /// Arm `apps/oomhog` and require the root supervisor to kill it under
    /// memory pressure while the rest of the system stays up.
    oom_hog: bool,
    /// With `oom_hog`: expect the ring0 watchdog, not `rootd`, to end the hog.
    /// Requires `RUSTOS_FAULTS=rootd.memory.census=fail`, which blinds `rootd`.
    oom_hog_watchdog: bool,
    /// Require the opt-in 128 MiB application job refusal and drained-job proof.
    oom_hog_job_limit: bool,
    /// Require the opt-in JobPolicy ABI and actual Current-cache boot proof.
    job_policy_probe: bool,
    /// Arm `apps/procstress` (fork, COW, mmap/mprotect/munmap churn) and wait
    /// for its completion marker; panics are caught by the ordinary checks.
    proc_stress: bool,
    /// Arm `apps/localfdprobe` (pipe/eventfd semantics; `local_fd_probe.rs`).
    local_fd_probe: bool,
    /// Arm `apps/chromeprobe` (Chromium-class Linux surface; `chrome_probe.rs`).
    chrome_compat_probe: bool,
    chrome_probe_persist: Option<String>,
    /// Arm `apps/faultprobe` (process-group fault semantics; `fault_probe.rs`).
    fault_probe: bool,
    /// Opt-in negative proof: arm `kernel.stack.guard_fault=fail` and require a
    /// hardware `#PF` guard-page diagnostic on IST2 without `#DF` escalation.
    kernel_stack_guard_fault_probe: bool,
    /// Arm `apps/libmapprobe` and require its runtime proof markers.
    library_map_probe: bool,
    /// Arm the `apps/wayclick` app DMA-BUF probe (`app_dmabuf_probe.rs`).
    app_dmabuf_probe: bool,
    /// Exercise GPU-owned textures and a fence on the DVM's virtio-gpu node.
    app_dmabuf_virtio_gpu: bool,
    /// Run the DVM's raw virtio-gpu 3D self-test (clear, fence, readback) over
    /// the render-node surface a Mesa virgl winsys uses. Virtual DVM only.
    gpu_render_selftest: bool,
    /// Fifth fixed ivshmem channel: RustOS app render RPC to the DVM virgl worker.
    dvm_gpu_rpc: bool,
    /// Explicit lab-only opt-in allowing `--dvm-gpu-rpc` with `--dvm-network-shmem`
    /// for fuzzing until GPU client isolation is qualified.
    allow_networked_gpu_rpc_lab: bool,
    /// Arm `apps/virtgpuprobe` on the boot OS disk and require its pass markers.
    virtgpu_render_probe: bool,
    mesa_virgl_probe: bool,
    /// A0v: run `apps/gpupoolprobe` against the pool-simulator DVM image with a
    /// shared host-file GPU pool window (`gpu_pool_probe.rs`).
    gpu_pool_probe: bool,
    /// Pool size in MiB (`--gpu-pool-mib`); resolved to the default with
    /// `--gpu-pool-probe`, refused without it.
    gpu_pool_mib: Option<u64>,
    /// Arm the `mode=mmapcost` branch of `apps/libmapprobe` (`mmap_cost_probe.rs`).
    mmap_cost_probe: bool,
    /// File sizes (MiB) the mmap-cost probe measures.
    mmap_cost_sizes_mib: Vec<u64>,
    /// With `oom_hog` and `library_map_probe`: hold a live alias mapping while
    /// pagerd reclaims library objects under pressure.
    library_reclaim_probe: bool,
    /// Drop a signed release bundle on the volume and require loaderd to
    /// verify it with the test key and rootd to stage it.
    release_stage_probe: bool,
    min_ui_fps: Option<u32>,
    ui_proof_windows: usize,
    recovery_probe: RecoveryProbe,
    timeout: Duration,
    /// How many times to boot this exact topology before reporting. A defect
    /// that shows up in one boot of six is a pass *rate*, and a rate cannot be
    /// read off a single run.
    repeat: usize,
    /// Whether the lane refreshes the boot image before it launches.
    build_image: bool,
    /// Check formal evidence before a multi-vCPU launch. Iteration/qualification
    /// modes repair a missing seal; ordinary launches only warn. Disabling this
    /// does not bypass the strict iteration/qualification admission checks.
    auto_verify: bool,
    expected_markers: Vec<String>,
    expected_dvm_markers: Vec<String>,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum RecoveryProbe {
    #[default]
    None,
    DvmRestart,
    RustosReboot,
    All,
}

impl RecoveryProbe {
    const fn includes_dvm_restart(self) -> bool {
        matches!(self, Self::DvmRestart | Self::All)
    }

    const fn includes_rustos_reboot(self) -> bool {
        matches!(self, Self::RustosReboot | Self::All)
    }
}

fn parse_smoke_options<I>(mut args: I) -> Result<SmokeOptions>
where
    I: Iterator<Item = String>,
{
    let mut options = SmokeOptions {
        dry_run: false,
        storage_only: false,
        expect_block_flush_fault: false,
        exercise_input: false,
        exercise_network: false,
        exercise_google_ping: false,
        net_bench: false,
        dvm_net_bench: false,
        gui_dvm_surfaces: false,
        dvm_network_shmem: false,
        dvm_block_shmem: false,
        writable_storage: false,
        os_disk: None,
        disks: Vec::new(),
        rustos_vcpus: DEFAULT_RUSTOS_VCPUS,
        desktop_memory_default: false,
        smp_iteration: false,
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
        physical_gpu_bdf: None,
        physical_gpu_firmware: None,
        physical_usb_bdf: None,
        vfio_devices: Vec::new(),
        wifi_config: None,
        no_network: false,
        no_host_gpu: false,
        fit_host_window: false,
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
        dvm_gpu_rpc: false,
        allow_networked_gpu_rpc_lab: false,
        virtgpu_render_probe: false,
        mesa_virgl_probe: false,
        gpu_pool_probe: false,
        gpu_pool_mib: None,
        mmap_cost_probe: false,
        mmap_cost_sizes_mib: MMAP_COST_DEFAULT_SIZES_MIB.to_vec(),
        library_reclaim_probe: false,
        release_stage_probe: false,
        min_ui_fps: None,
        ui_proof_windows: DEFAULT_UI_FPS_ACTIVE_WINDOWS,
        recovery_probe: RecoveryProbe::None,
        timeout: Duration::from_secs(DEFAULT_SMOKE_TIMEOUT),
        repeat: 1,
        build_image: true,
        auto_verify: true,
        expected_markers: vec![
            RUSTOS_BOOT_MARKER.to_owned(),
            RUSTOS_INIT_IDENTITY_MARKER.to_owned(),
            RUSTOS_POST_INIT_PROVENANCE_MARKER.to_owned(),
            RUSTOS_GPU_SCENE_COMPILER_MARKER.to_owned(),
        ],
        expected_dvm_markers: vec![DVM_GPU_COMPOSITOR_MARKER.to_owned()],
    };

    let mut explicit_writable_storage = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dry-run" => options.dry_run = true,
            "--no-build" => options.build_image = false,
            "--no-auto-verify" => options.auto_verify = false,
            "--repeat" => {
                let value = next_value(&mut args, "--repeat")?;
                let runs = value
                    .parse::<usize>()
                    .with_context(|| format!("invalid --repeat value: {value} (expected an integer in 1..=64)"))?;
                if !(1..=64).contains(&runs) {
                    bail!("--repeat must be in 1..=64, got {runs}");
                }
                options.repeat = runs;
            }
            "--storage-dvm-only" => options.storage_only = true,
            "--storage-dvm-expect-flush-fault" => options.expect_block_flush_fault = true,
            "--exercise-input" => options.exercise_input = true,
            "--exercise-network" => options.exercise_network = true,
            "--exercise-google-ping" => options.exercise_google_ping = true,
            "--net-bench" => options.net_bench = true,
            "--dvm-net-bench" => options.dvm_net_bench = true,
            "--gui-dvm-surfaces" => options.gui_dvm_surfaces = true,
            "--dvm-network-shmem" => options.dvm_network_shmem = true,
            "--dvm-block-shmem" => options.dvm_block_shmem = true,
            "--writable-storage" => {
                explicit_writable_storage = true;
                options.writable_storage = true;
            }
            "--os-disk" => {
                if options.os_disk.is_some() {
                    bail!("--os-disk may be given once");
                }
                options.os_disk = Some(PathBuf::from(next_value(&mut args, "--os-disk")?));
            }
            "--disk" => {
                options.disks.push(PathBuf::from(next_value(&mut args, "--disk")?));
            }
            "--rustos-vcpus" => {
                options.rustos_vcpus = parse_rustos_vcpus(next_value(&mut args, "--rustos-vcpus")?)?
            }
            "--smp-iteration" => options.smp_iteration = true,
            "--hold-seconds" => {
                if options.hold_seconds.is_some() {
                    bail!("--hold-seconds was supplied more than once");
                }
                let value = next_value(&mut args, "--hold-seconds")?;
                let seconds = value.parse::<u64>().with_context(|| {
                    format!("invalid --hold-seconds value: {value} (expected an integer in 1..={MAX_SMOKE_HOLD_SECONDS})")
                })?;
                if !(1..=MAX_SMOKE_HOLD_SECONDS).contains(&seconds) {
                    bail!("--hold-seconds must be in 1..={MAX_SMOKE_HOLD_SECONDS}, got {seconds}");
                }
                options.hold_seconds = Some(seconds);
            }
            "--launch-desktop" => {
                if options.launch_desktop.is_some() {
                    bail!("--launch-desktop was supplied more than once");
                }
                let id = next_value(&mut args, "--launch-desktop")?;
                validate_launch_desktop_id(&id)?;
                options.launch_desktop = Some(id);
            }
            "--screendump" => {
                if options.screendump.is_some() {
                    bail!("--screendump was supplied more than once");
                }
                options.screendump = Some(PathBuf::from(next_value(&mut args, "--screendump")?));
            }
            "--chrome-web-probe" => options.chrome_web_probe = true,
            "--chrome-gpu-launch-probe" => options.chrome_gpu_launch_probe = true,
            "--chrome-4k-probe" => {
                if options.chrome_4k_probe.is_some() {
                    bail!("--chrome-4k-probe was supplied more than once");
                }
                options.chrome_4k_probe = Some(PathBuf::from(next_value(&mut args, "--chrome-4k-probe")?));
                options.chrome_gpu_launch_probe = true;
            }
            "--chrome-video-threads" => {
                let count = next_value(&mut args, "--chrome-video-threads")?.parse::<u8>()?;
                if !(1..=16).contains(&count) || options.chrome_video_threads.replace(count).is_some() {
                    bail!("--chrome-video-threads accepts one count in 1..=16");
                }
            }
            "--host-cpu-pressure" => {
                if options.host_cpu_pressure.is_some() {
                    bail!("--host-cpu-pressure was supplied more than once");
                }
                let value = next_value(&mut args, "--host-cpu-pressure")?;
                options.host_cpu_pressure = Some(host_pressure::parse_host_cpu_pressure(&value)?);
            }
            "--smp-ring3-qualification" => options.smp_ring3_qualification = true,
            "--smp-evidence-cohort" => {
                if options.smp_evidence_cohort.is_some() {
                    bail!("--smp-evidence-cohort was supplied more than once");
                }
                let cohort = next_value(&mut args, "--smp-evidence-cohort")?;
                validate_smp_evidence_cohort(&cohort)?;
                options.smp_evidence_cohort = Some(cohort);
            }
            "--physical-gpu" => {
                if options.physical_gpu_bdf.is_some() {
                    bail!("physical GPU BDF was supplied more than once");
                }
                options.physical_gpu_bdf = Some(next_value(&mut args, &arg)?);
            }
            "--gpu-firmware" => {
                if options.physical_gpu_firmware.is_some() {
                    bail!("physical GPU firmware was supplied more than once");
                }
                options.physical_gpu_firmware = Some(PathBuf::from(next_value(&mut args, &arg)?));
            }
            "--physical-usb" => {
                if options.physical_usb_bdf.is_some() {
                    bail!("physical USB controller BDF was supplied more than once");
                }
                options.physical_usb_bdf = Some(next_value(&mut args, &arg)?);
            }
            "--vfio-device" => {
                options.vfio_devices.push(next_value(&mut args, &arg)?);
            }
            "--wifi-config" => {
                if options.wifi_config.is_some() {
                    bail!("--wifi-config was supplied more than once");
                }
                options.wifi_config = Some(PathBuf::from(next_value(&mut args, &arg)?));
            }
            "--no-network" => options.no_network = true,
            "--no-host-gpu" => options.no_host_gpu = true,
            "--job-policy-probe" => options.job_policy_probe = true,
            "--oom-hog" => options.oom_hog = true,
            "--oom-hog-job-limit" => {
                options.oom_hog = true;
                options.oom_hog_job_limit = true;
            }
            "--proc-stress" => options.proc_stress = true,
            "--local-fd-probe" => options.local_fd_probe = true,
            "--chrome-compat-probe" => options.chrome_compat_probe = true,
            "--chrome-probe-persist" => {
                let phase = next_value(&mut args, &arg)?;
                if phase != "first" && phase != "second" { bail!("--chrome-probe-persist requires first or second"); }
                if options.chrome_probe_persist.replace(phase).is_some() { bail!("--chrome-probe-persist supplied more than once"); }
            },
            "--fault-probe" => options.fault_probe = true,
            "--kernel-stack-guard-fault-probe" => options.kernel_stack_guard_fault_probe = true,
            "--library-map-probe" => options.library_map_probe = true,
            "--app-dmabuf-probe" => options.app_dmabuf_probe = true,
            "--app-dmabuf-virtio-gpu" => {
                options.app_dmabuf_probe = true;
                options.app_dmabuf_virtio_gpu = true;
            }
            "--gpu-render-selftest" => options.gpu_render_selftest = true,
            "--dvm-gpu-rpc" => options.dvm_gpu_rpc = true,
            "--allow-networked-gpu-rpc-lab" => options.allow_networked_gpu_rpc_lab = true,
            "--mesa-virgl-probe" => options.mesa_virgl_probe = true,
            "--gpu-pool-probe" => options.gpu_pool_probe = true,
            "--gpu-pool-mib" => {
                let value = next_value(&mut args, &arg)?;
                let mib = value
                    .parse::<u64>()
                    .with_context(|| format!("invalid --gpu-pool-mib value: {value}"))?;
                if options.gpu_pool_mib.replace(validate_gpu_pool_mib(mib)?).is_some() {
                    bail!("--gpu-pool-mib supplied more than once");
                }
            }
            "--mmap-cost-probe" => options.mmap_cost_probe = true,
            "--mmap-cost-sizes-mib" => {
                options.mmap_cost_sizes_mib = parse_mmap_cost_sizes(&next_value(&mut args, &arg)?)?;
            }
            "--library-reclaim-probe" => {
                options.library_map_probe = true;
                options.library_reclaim_probe = true;
            }
            "--release-stage-probe" => options.release_stage_probe = true,
            "--oom-hog-watchdog" => {
                options.oom_hog = true;
                options.oom_hog_watchdog = true;
            }
            "--ipcbench-probe" => {
                if options.ipcbench_probe.is_some() {
                    bail!("--ipcbench-probe was supplied more than once");
                }
                let probe = next_value(&mut args, "--ipcbench-probe")?;
                if probe.is_empty()
                    || !probe
                        .bytes()
                        .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
                {
                    bail!(
                        "--ipcbench-probe must be a non-empty name of letters, digits, and underscores, got {probe}"
                    );
                }
                options.ipcbench_probe = Some(probe);
            }
            "--min-ui-fps" => {
                let value = next_value(&mut args, "--min-ui-fps")?;
                let fps = value
                    .parse::<u32>()
                    .with_context(|| format!("invalid --min-ui-fps value: {value} (expected an integer in 1..=240)"))?;
                if !(1..=240).contains(&fps) {
                    bail!("--min-ui-fps must be in 1..=240, got {fps}");
                }
                options.min_ui_fps = Some(fps);
            }
            "--ui-proof-windows" => {
                let value = next_value(&mut args, "--ui-proof-windows")?;
                let windows = value
                    .parse::<usize>()
                    .with_context(|| format!("invalid --ui-proof-windows value: {value}"))?;
                if !(DEFAULT_UI_FPS_ACTIVE_WINDOWS..=MAX_UI_FPS_ACTIVE_WINDOWS).contains(&windows) {
                    bail!(
                        "--ui-proof-windows must be in {}..={}, got {windows}",
                        DEFAULT_UI_FPS_ACTIVE_WINDOWS,
                        MAX_UI_FPS_ACTIVE_WINDOWS
                    );
                }
                options.ui_proof_windows = windows;
            }
            "--recovery-probe" => {
                let value = next_value(&mut args, "--recovery-probe")?;
                options.recovery_probe = match value.as_str() {
                    "dvm-restart" => RecoveryProbe::DvmRestart,
                    "rustos-reboot" => RecoveryProbe::RustosReboot,
                    "all" => RecoveryProbe::All,
                    _ => bail!(
                        "--recovery-probe must be dvm-restart, rustos-reboot, or all, got {value}"
                    ),
                };
            }
            "--timeout" => {
                let value = next_value(&mut args, "--timeout")?;
                let seconds = value
                    .parse::<u64>()
                    .with_context(|| format!("invalid --timeout value: {value} (expected an integer in 1..={MAX_SMOKE_TIMEOUT})"))?;
                if !(1..=MAX_SMOKE_TIMEOUT).contains(&seconds) {
                    bail!("--timeout must be in 1..={MAX_SMOKE_TIMEOUT}, got {seconds}");
                }
                options.timeout = Duration::from_secs(seconds);
            }
            "--expect" => {
                let marker = next_value(&mut args, "--expect")?;
                if marker.is_empty() || marker.contains(['\n', '\r']) {
                    bail!("--expect must be a non-empty single-line marker");
                }
                options.expected_markers.push(marker);
            }
            "--expect-dvm" => {
                let marker = next_value(&mut args, "--expect-dvm")?;
                if marker.is_empty() || marker.contains(['\n', '\r']) {
                    bail!("--expect-dvm must be a non-empty single-line marker");
                }
                options.expected_dvm_markers.push(marker);
            }
            unknown => bail!("unknown KVM smoke option: {unknown}"),
        }
    }

    if options.hold_seconds.is_some() {
        // The hold is an observation window over the positive product topology.
        // Each of these either ends the run itself, restarts a guest, or is a
        // bounded acceptance run with its own evidence window.
        let contradiction = if options.storage_only || options.expect_block_flush_fault {
            Some("--storage-dvm-only")
        } else if options.recovery_probe != RecoveryProbe::None {
            Some("--recovery-probe")
        } else if options.min_ui_fps.is_some() {
            Some("--min-ui-fps")
        } else if options.smp_iteration {
            Some("--smp-iteration")
        } else {
            None
        };
        if let Some(other) = contradiction {
            bail!("--hold-seconds observes the positive product topology and cannot combine with {other}");
        }
        // uiserver's required display dependency expires 30 s after it starts;
        // a window longer than that can only be held with a display provider.
        options.gui_dvm_surfaces = true;
    }
    if options.chrome_web_probe {
        let contradiction = if options.storage_only || options.expect_block_flush_fault {
            Some("--storage-dvm-only")
        } else if options.smp_iteration {
            Some("--smp-iteration")
        } else if options.physical_gpu_bdf.is_some() {
            Some("--physical-gpu")
        } else {
            None
        };
        if let Some(other) = contradiction {
            bail!("--chrome-web-probe needs virtual GUI+network and cannot combine with {other}");
        }
        options.gui_dvm_surfaces = true;
        options.dvm_block_shmem = true;
        options.dvm_network_shmem = true;
        options.writable_storage = true;
        match options.launch_desktop.as_deref() {
            None => options.launch_desktop = Some(String::from("chrome.desktop")),
            Some("chrome.desktop") => {},
            Some(other) => bail!("--chrome-web-probe cannot launch {other} instead of chrome.desktop"),
        }
        if options.hold_seconds.is_none()
            && options.min_ui_fps.is_none()
            && matches!(options.recovery_probe, RecoveryProbe::None)
        {
            options.hold_seconds = Some(30);
        }
        // Chrome's first window arrives tens of seconds after the launch is
        // accepted; capturing at the `launched` marker photographs the desktop.
        const CHROME_WINDOW_MARKER: &str = "wayland_windows=2";
        if !options.expected_markers.iter().any(|m| m == CHROME_WINDOW_MARKER) {
            options.expected_markers.push(String::from(CHROME_WINDOW_MARKER));
        }
    }
    if options.chrome_video_threads.is_some() && options.chrome_4k_probe.is_none() {
        bail!("--chrome-video-threads requires --chrome-4k-probe");
    }
    if options.chrome_gpu_launch_probe {
        if options.chrome_web_probe || options.dvm_network_shmem || options.exercise_network
            || options.physical_gpu_bdf.is_some() || options.physical_usb_bdf.is_some()
            || !options.disks.is_empty() || explicit_writable_storage
            || options.chrome_compat_probe || options.app_dmabuf_probe
            || options.recovery_probe != RecoveryProbe::None
        {
            bail!("--chrome-gpu-launch-probe needs an offline virtual DVM and no extra volumes");
        }
        // Chrome lives on `C:` (`/partitions/C/apps/chrome`), and xtask never writes
        // `C:`: the probe boots an OS disk whose C: already holds it.
        if options.os_disk.is_none() {
            bail!("--chrome-gpu-launch-probe needs --os-disk PATH, an OS disk whose C: already holds /partitions/C/apps/chrome (installed by hand)");
        }
        if options.launch_desktop.as_deref().is_some_and(|id| id != "chrome.desktop") {
            bail!("--chrome-gpu-launch-probe only launches its private chrome.desktop entry");
        }
        options.launch_desktop = Some("chrome.desktop".to_owned());
        options.dvm_gpu_rpc = true;
        if options.chrome_4k_probe.is_some() {
            if options.screendump.is_some() || options.min_ui_fps.is_some() {
                bail!("--chrome-4k-probe cannot combine with live scanout capture or synthetic UI load");
            }
            options.expected_markers.push(CHROME_4K_PASS.to_owned());
        } else {
            options.hold_seconds.get_or_insert(15);
            options.expected_markers.push(CHROME_GPU_PASS.to_owned());
        }
        options.expected_dvm_markers.push(CHROME_GPU_EXTERNAL_DRAW.to_owned());
    }
    if options.screendump.is_some() {
        let contradiction = if options.storage_only || options.expect_block_flush_fault {
            Some("--storage-dvm-only")
        } else if options.physical_gpu_bdf.is_some() {
            Some("--physical-gpu")
        } else {
            None
        };
        if let Some(other) = contradiction {
            bail!("--screendump captures virtual virtio-gpu-gl-pci output and cannot combine with {other}");
        }
        options.gui_dvm_surfaces = true;
    }
    if options.launch_desktop.is_some() {
        let contradiction = if options.storage_only || options.expect_block_flush_fault {
            Some("--storage-dvm-only")
        } else if options.smp_iteration {
            Some("--smp-iteration")
        } else {
            None
        };
        if let Some(other) = contradiction {
            bail!("--launch-desktop needs the graphical session and cannot combine with {other}");
        }
        // runtimed launches it once the UI is ready, from the DVM-backed volume.
        options.gui_dvm_surfaces = true;
        if let Some(id) = options.launch_desktop.as_deref() {
            options
                .expected_markers
                .push(launch_desktop_launched_marker(id));
        }
    }
    if options.job_policy_probe {
        if options.oom_hog || options.proc_stress {
            bail!("--job-policy-probe cannot combine with memory or process stress proofs");
        }
        options.expected_markers.push(JOB_POLICY_OK.to_owned());
    }
    if options.oom_hog_watchdog && options.oom_hog_job_limit {
        bail!("--oom-hog-job-limit and --oom-hog-watchdog prove different refusal owners");
    }
    if options.oom_hog {
        // The proof is about the product topology staying up through pressure,
        // so it needs the graphical session whose launch starts the hog. The
        // storage provider that session requires is added just below.
        options.gui_dvm_surfaces = true;
        options
            .expected_markers
            .push(OOM_HOG_STARTED_MARKER.to_owned());
        let (killed, recovered) = if options.oom_hog_job_limit {
            (APP_LIMIT_OBSERVED, APP_LIMIT_DRAINED)
        } else if options.oom_hog_watchdog {
            (OOM_HOG_WATCHDOG_KILLED_MARKER, OOM_HOG_WATCHDOG_RECOVERED_MARKER)
        } else {
            ("rootd: oom killed ", OOM_HOG_RECOVERED_MARKER)
        };
        options.expected_markers.push(killed.to_owned());
        options.expected_markers.push(recovered.to_owned());
    }
    if options.release_stage_probe {
        // The bundle lives on the DVM-backed volume; without its storage
        // provider vfsd answers ENODEV forever.
        options.gui_dvm_surfaces = true;
        options
            .expected_markers
            .push(RELEASE_PROBE_STAGED_MARKER.to_owned());
    }
    if options.library_map_probe {
        // Session programs start only once the graphical session is up, and the
        // warmed libraries live on the DVM-backed volume.
        options.gui_dvm_surfaces = true;
        if options.library_reclaim_probe {
            if !options.oom_hog || options.oom_hog_watchdog || options.oom_hog_job_limit {
                bail!("--library-reclaim-probe needs plain --oom-hog (rootd-governed pressure)");
            }
            options
                .expected_markers
                .push(LIBRARY_RECLAIM_SURVIVED_MARKER.to_owned());
            options
                .expected_markers
                .push(PAGERD_LIBRARY_RECLAIMED_MARKER.to_owned());
        } else {
            options
                .expected_markers
                .push(LIBRARY_MAP_PROBE_DONE_MARKER.to_owned());
        }
    }
    if options.mmap_cost_probe {
        if options.library_map_probe {
            bail!("--mmap-cost-probe and --library-map-probe share one probe program; run them separately");
        }
        // Session programs start only once the graphical session is up, and the
        // measured files live on the DVM-backed volume.
        options.gui_dvm_surfaces = true;
        options
            .expected_markers
            .push(format!("{MMAP_COST_DONE_MARKER}{}", options.mmap_cost_sizes_mib.len()));
    }
    if options.app_dmabuf_virtio_gpu && options.physical_gpu_bdf.is_some() {
        bail!("--app-dmabuf-virtio-gpu never uses physical GPU passthrough");
    }
    if options.gpu_render_selftest {
        if options.physical_gpu_bdf.is_some() {
            bail!("--gpu-render-selftest exercises the virtual virtio-gpu render node, never a physical GPU");
        }
        // The virtio-gpu GL device exists only in the GUI-DVM topology.
        options.gui_dvm_surfaces = true;
    }
    if options.mesa_virgl_probe {
        // The Mesa cases ride on the render-node probe and its channel.
        options.dvm_gpu_rpc = true;
        if !Path::new("apps/mesavirgl/bundle/lib/libgallium-26.1.2.so").is_file() {
            bail!("--mesa-virgl-probe needs the private Mesa bundle; run `python3 tools/agent/build-mesa-virgl.py` first");
        }
    }
    if options.gpu_pool_mib.is_some() && !options.gpu_pool_probe && !options.dvm_gpu_rpc {
        bail!("--gpu-pool-mib needs --gpu-pool-probe or --dvm-gpu-rpc");
    }
    if options.gpu_pool_probe {
        // The pool lane replaces the virtio-gpu behind the render fd with the
        // pool simulator and gives the DVM a second NUMA node, so it shares no
        // boot with another GPU topology, a real desktop or a recovery run.
        let conflict = if options.mesa_virgl_probe {
            Some("--mesa-virgl-probe")
        } else if options.chrome_gpu_launch_probe {
            Some("--chrome-gpu-launch-probe")
        } else if options.gpu_render_selftest {
            Some("--gpu-render-selftest")
        } else if options.app_dmabuf_probe {
            Some("--app-dmabuf-probe")
        } else if options.chrome_web_probe {
            Some("--chrome-web-probe")
        } else if options.launch_desktop.is_some() {
            Some("--launch-desktop")
        } else if options.physical_gpu_bdf.is_some() || options.physical_usb_bdf.is_some() {
            Some("physical hardware")
        } else if options.recovery_probe != RecoveryProbe::None {
            Some("--recovery-probe")
        } else {
            None
        };
        if let Some(other) = conflict {
            bail!("--gpu-pool-probe boots the pool-simulator test image and cannot combine with {other}");
        }
        options.dvm_gpu_rpc = true;
    }
    if options.dvm_gpu_rpc {
        if options.physical_gpu_bdf.is_some() {
            bail!("--dvm-gpu-rpc forwards to the virtual virtio-gpu render node, never a physical GPU");
        }
        if options.recovery_probe != RecoveryProbe::None {
            bail!("--dvm-gpu-rpc has no restart-cohort recovery contract yet");
        }
        if options.gpu_render_selftest {
            bail!("--gpu-render-selftest deliberately rejects a fenced command; run it separately from --dvm-gpu-rpc");
        }
        if options.physical_usb_bdf.is_some()
            || (options.dvm_network_shmem && !options.allow_networked_gpu_rpc_lab)
        {
            bail!("--dvm-gpu-rpc is an offline lab topology until GPU client isolation is qualified");
        }
        if options.dvm_network_shmem && options.allow_networked_gpu_rpc_lab {
            eprintln!("xtask: WARNING: --allow-networked-gpu-rpc-lab enables unisolated networked GPU RPC for lab fuzzing only");
        }
        // The probe is a session program: it starts with the graphical session.
        options.gui_dvm_surfaces = true;
        if options.gpu_pool_probe {
            options.expected_markers.extend(gpu_pool_probe_markers());
        } else if std::env::var("RUSTOS_DVM_GPU_POOL_MODE").as_deref() != Ok("sim") {
            options.virtgpu_render_probe = true;
            options.expected_markers.extend(virtgpu_probe_markers(options.mesa_virgl_probe));
        }
    }
    if options.app_dmabuf_probe {
        // wayclick starts with the graphical session from the DVM-backed volume,
        // and the app aperture exists only in the GUI-DVM topology.
        options.gui_dvm_surfaces = true;
        options.expected_markers.extend(app_dmabuf_probe_markers().into_iter().map(str::to_owned));
    }
    if options.local_fd_probe {
        // Session programs start only once the graphical session is up.
        options.gui_dvm_surfaces = true;
        options.expected_markers.extend(local_fd_probe_markers());
    }
    if options.chrome_probe_persist.is_some() && (!options.chrome_compat_probe || options.os_disk.is_none()) {
        bail!("--chrome-probe-persist requires --chrome-compat-probe and --os-disk");
    }
    if options.chrome_compat_probe {
        // Session programs start only once the graphical session is up, and the
        // probe needs a writable /data partition (persistence, locks, fsync).
        options.gui_dvm_surfaces = true;
        options.dvm_block_shmem = true;
        options.writable_storage = true;
        options.expected_markers.extend(chrome_probe_markers());
    }
    if options.fault_probe {
        // Session programs start only once the graphical session is up.
        options.gui_dvm_surfaces = true;
        options.expected_markers.extend(fault_probe_markers());
    }
    if options.proc_stress {
        // Session programs start only once the graphical session is up.
        options.gui_dvm_surfaces = true;
        options
            .expected_markers
            .push(PROC_STRESS_DONE_MARKER.to_owned());
    }
    // The graphical product topology launches its shell and WayClick from the
    // production DVM volume. Attaching the display transport without its
    // storage provider produces a compositor-only boot that can never satisfy
    // the visible desktop contract. Keep the two providers atomic at the
    // runner boundary; storage-only remains independently selectable below.
    if options.gui_dvm_surfaces {
        options.dvm_block_shmem = true;
    }

    // A frame-rate proof is the complete graphical product topology: shared
    // display control/pixels, its production DVM-backed app volume, and real
    // input. Reuse those providers atomically; a GTK consumer without the
    // shared display aperture can render only QEMU's unrelated guest console.
    if options.min_ui_fps.is_some() {
        options.gui_dvm_surfaces = true;
        options.exercise_input = true;
        options.dvm_block_shmem = true;
    }
    if options.host_cpu_pressure.is_some() && options.smp_iteration {
        // Sealed SMP evidence does not record the timing profile; mixing an
        // idle-host and a loaded-host record under one seal would make the
        // seal ambiguous, so the two never combine.
        bail!(
            "--host-cpu-pressure cannot combine with --smp-iteration or --smp-ring3-qualification: sealed SMP evidence does not record the timing profile"
        );
    }
    if options.smp_iteration {
        if options.timeout > Duration::from_secs(30) {
            bail!("--smp-iteration is restricted to a bounded --timeout of at most 30 seconds");
        }
        if options.min_ui_fps.is_some()
            || options.recovery_probe != RecoveryProbe::None
            || options.physical_gpu_bdf.is_some()
            || options.physical_gpu_firmware.is_some()
        {
            bail!("--smp-iteration cannot be used for FPS, recovery, or physical-GPU acceptance");
        }
    }
    if options.smp_ring3_qualification {
        if !options.smp_iteration {
            bail!("--smp-ring3-qualification requires --smp-iteration");
        }
        if options.smp_evidence_cohort.is_none() {
            bail!("--smp-ring3-qualification requires --smp-evidence-cohort");
        }
        if !matches!(options.rustos_vcpus, 1 | 2 | 4 | 8) {
            bail!("--smp-ring3-qualification requires --rustos-vcpus to be one of 1, 2, 4, or 8");
        }
        // The per-run private qualification contract is outside the signed
        // early-system closure and is visible to runtimed only through the
        // production DVM-backed FAT volume. The evidence executable itself is
        // separately pinned inside early-system against DVM substitution.
        options.dvm_block_shmem = true; // qualification requires its private DVM contract
    } else if options.smp_evidence_cohort.is_some() {
        bail!("--smp-evidence-cohort requires --smp-ring3-qualification");
    }
    if options.storage_only {
        if options.exercise_input
            || options.exercise_network
            || options.gui_dvm_surfaces
            || options.dvm_network_shmem
            || options.min_ui_fps.is_some()
            || options.physical_gpu_bdf.is_some()
            || options.physical_gpu_firmware.is_some()
        {
            bail!(
                "--storage-dvm-only cannot be combined with UI, input, network, or physical-GPU proof options"
            );
        }
        options.dvm_block_shmem = true;
        options
            .expected_markers
            .retain(|marker| marker != RUSTOS_GPU_SCENE_COMPILER_MARKER);
        options
            .expected_dvm_markers
            .retain(|marker| marker != DVM_GPU_COMPOSITOR_MARKER);
    }
    if options.expect_block_flush_fault && !options.storage_only {
        bail!("--storage-dvm-expect-flush-fault requires --storage-dvm-only");
    }
    if options.kernel_stack_guard_fault_probe
        && (options.gui_dvm_surfaces
            || options.dvm_block_shmem
            || options.dvm_network_shmem
            || options.storage_only
            || options.expect_block_flush_fault
            || options.launch_desktop.is_some()
            || options.hold_seconds.is_some()
            || options.recovery_probe != RecoveryProbe::None)
    {
        bail!("--kernel-stack-guard-fault-probe is a dedicated negative fault proof and cannot combine with positive session/storage/UI modes");
    }
    if options.os_disk.is_some() {
        // A persistent OS disk carries a writable `C:`, which only exists in
        // the writable storage topology.
        options.writable_storage = true;
        options.dvm_block_shmem = true;
    }
    if !options.disks.is_empty() {
        // Further disks are disks of the one writable storage DVM.
        options.writable_storage = true;
        options.dvm_block_shmem = true;
        validate_disks(&options.disks, options.os_disk.as_deref())?;
    }
    if options.writable_storage {
        if !options.dvm_block_shmem {
            bail!("--writable-storage requires --dvm-block-shmem or --storage-dvm-only");
        }
        if options.smp_ring3_qualification || options.recovery_probe != RecoveryProbe::None || options.expect_block_flush_fault {
            bail!("--writable-storage cannot be combined with qualification, recovery, or flush-fault modes");
        }
    }
    if options.recovery_probe != RecoveryProbe::None
        && (options.storage_only || options.expect_block_flush_fault)
    {
        bail!("--recovery-probe requires the normal positive product topology");
    }
    if options.recovery_probe != RecoveryProbe::None && options.min_ui_fps.is_some() {
        bail!("--recovery-probe and --min-ui-fps are separate bounded acceptance runs");
    }
    if options.exercise_input {
        options
            .expected_markers
            .push(DVM_KEYBOARD_INGRESS_MARKER.to_owned());
        options
            .expected_markers
            .push(DVM_POINTER_INGRESS_MARKER.to_owned());
    }
    if options.gui_dvm_surfaces {
        options
            .expected_markers
            .push(RUSTOS_GPU_ACTIVE_MARKER.to_owned());
        options
            .expected_dvm_markers
            .push(DVM_GPU_LIVE_MARKER.to_owned());
        options
            .expected_dvm_markers
            .push(DVM_BOOTSTRAP_FRAME_MARKER.to_owned());
    }
    if !options.kernel_stack_guard_fault_probe {
        // Default `kvm-smoke` attaches the OS disk with a writable `C:` so all
        // Ring 3 apps and test probes run from disk rather than RAM tmpfs;
        // read-only qualification, recovery, and flush-fault modes keep read-only
        // DVM block transport.
        options.dvm_block_shmem = true;
        if !options.smp_ring3_qualification
            && options.recovery_probe == RecoveryProbe::None
            && !options.expect_block_flush_fault
        {
            options.writable_storage = true;
        }
    }
    if options.dvm_block_shmem {
        options
            .expected_markers
            .push(RUSTOS_DVM_BLOCK_MARKER.to_owned());
        options
            .expected_markers
            .push(RUSTOS_DVM_BLOCK_FIRST_COMPLETION_MARKER.to_owned());
        options.expected_markers.push(
            if options.expect_block_flush_fault {
                RUSTOS_DVM_BLOCK_FLUSH_FAULT_MARKER
            } else {
                RUSTOS_DVM_BLOCK_E2E_MARKER
            }
            .to_owned(),
        );
        options
            .expected_dvm_markers
            .push(DVM_BLOCK_READY_MARKER.to_owned());
        if options.gui_dvm_surfaces && !options.expect_block_flush_fault {
            options
                .expected_markers
                .push(WAYCLICK_FIRST_FRAME_MARKER.to_owned());
        }
    }
    if options.exercise_google_ping && !options.exercise_network {
        bail!("--exercise-google-ping requires --exercise-network");
    }
    if options.net_bench && !options.exercise_network {
        bail!("--net-bench requires --exercise-network");
    }
    if options.dvm_net_bench && !options.net_bench {
        bail!("--dvm-net-bench requires --net-bench");
    }
    if options.exercise_network && options.physical_gpu_bdf.is_some() {
        bail!("--exercise-network cannot use --physical-gpu: physical GPU topology has -net none");
    }
    if options.exercise_network && !options.dvm_network_shmem {
        bail!("--exercise-network requires --dvm-network-shmem");
    }
    if options.exercise_network && !options.gui_dvm_surfaces {
        bail!(
            "--exercise-network requires --gui-dvm-surfaces so runtimed can admit the app catalog"
        );
    }
    if options.ui_proof_windows != DEFAULT_UI_FPS_ACTIVE_WINDOWS && options.min_ui_fps.is_none() {
        bail!("--ui-proof-windows requires --min-ui-fps");
    }
    match (&options.physical_gpu_bdf, &options.physical_gpu_firmware) {
        (Some(_), Some(_)) if !options.gui_dvm_surfaces => {
            bail!("--physical-gpu requires --gui-dvm-surfaces")
        }
        (Some(_), Some(_)) => {}
        (None, None) => {}
        _ => bail!("--physical-gpu and --gpu-firmware must be supplied together"),
    }
    if options.physical_usb_bdf.is_some() && (options.exercise_input || options.storage_only) {
        bail!(
            "--physical-usb replaces the virtual DVM keyboard and pointer, so it cannot be combined with --exercise-input, --min-ui-fps, or --storage-dvm-only"
        );
    }
    Ok(options)
}

fn validate_storage_fault_expectation(
    enabled: bool,
    rules: &[String],
    options: &SmokeOptions,
) -> Result<()> {
    if !options.expect_block_flush_fault {
        return Ok(());
    }
    if !enabled {
        bail!(
            "--storage-dvm-expect-flush-fault requires enabled fault injection with exactly block.flush=fail"
        );
    }
    let flush_actions = rules
        .iter()
        .map(|rule| {
            rustos_fault_injection::parse_rule(rule)
                .map_err(|error| anyhow::anyhow!("invalid configured fault rule {rule:?}: {error}"))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter_map(|rule| (rule.location == "block.flush").then_some(rule.action))
        .collect::<Vec<_>>();
    if flush_actions.as_slice() != [rustos_fault_injection::FaultAction::Fail] {
        bail!(
            "--storage-dvm-expect-flush-fault requires exactly one block.flush=fail rule and no competing block.flush rule"
        );
    }
    Ok(())
}

fn next_value<I>(args: &mut I, option: &str) -> Result<String>
where
    I: Iterator<Item = String>,
{
    args.next()
        .filter(|value| !value.is_empty() && !value.starts_with("--"))
        .with_context(|| format!("missing value for {option}"))
}

fn validate_smp_evidence_cohort(value: &str) -> Result<()> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        bail!("--smp-evidence-cohort must be exactly 32 lowercase hexadecimal characters");
    }
    Ok(())
}

/// The disk table has room for the OS disk plus seven more, and each file is
/// attached once: two virtio-blk devices over one image would corrupt it.
pub(crate) fn validate_disks(disks: &[PathBuf], os_disk: Option<&Path>) -> Result<()> {
    if disks.len() > driver_domain_protocol::DVM_BLOCK_MAX_EXTRA_DISKS as usize {
        bail!(
            "--disk may be given at most {} times",
            driver_domain_protocol::DVM_BLOCK_MAX_EXTRA_DISKS
        );
    }
    let mut seen = std::collections::BTreeSet::new();
    for path in disks.iter().map(PathBuf::as_path).chain(os_disk) {
        if path.exists() && !path.is_file() {
            bail!("disk {} exists but is not a regular file", path.display());
        }
        if path.to_string_lossy().contains(',') {
            bail!("disk path contains an unsupported Cloud Hypervisor option separator: {}", path.display());
        }
        let identity = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !seen.insert(identity) {
            bail!("disk {} is attached more than once", path.display());
        }
    }
    Ok(())
}
