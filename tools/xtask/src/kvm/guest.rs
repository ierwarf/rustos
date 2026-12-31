// SPDX-License-Identifier: MIT

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RustosSmpReadiness {
    rustos_vcpus: u8,
}

const RUSTOS_SMP_READINESS: RustosSmpReadiness = RustosSmpReadiness { rustos_vcpus: 1 };

impl RustosSmpReadiness {
    fn validate(
        self,
        evidence: Option<&crate::formal_contracts::ValidatedSmpLaunchEvidence>,
    ) -> Result<()> {
        if self.rustos_vcpus == 0 {
            bail!("RustOS KVM vCPU count must be nonzero");
        }
        if self.rustos_vcpus > 1 && evidence.is_none() {
            bail!(
                "RustOS SMP topology requires a fresh versioned PR verification seal bound to the exact source tree"
            );
        }
        Ok(())
    }
}

fn parse_rustos_vcpus(value: String) -> Result<u8> {
    let count = value
        .parse::<u8>()
        .with_context(|| format!("invalid --rustos-vcpus value: {value}"))?;
    if !(1..=16).contains(&count) {
        bail!("--rustos-vcpus must be in 1..=16, got {count}");
    }
    Ok(count)
}

// The paired launch keeps both guest, transport, display, and relay-gate
// ownership arguments explicit at the orchestration boundary.
#[allow(clippy::too_many_arguments)]
fn spawn_guests(
    bins: &CloudHypervisorBins,
    config: &Config,
    artifacts: &DvmArtifacts,
    layout: &KvmLayout,
    options: &SmokeOptions,
    guest_display: GuestDisplay,
    host_render_node: Option<&Path>,
    vsock_base: &Path,
    expected_dvm_pid: &Arc<AtomicI32>,
    dvm_sidecars: &SidecarGuard,
    display_doorbell: Option<&IvshmemDoorbellServer>,
    block_doorbell: Option<&IvshmemDoorbellServer>,
    network_doorbell: Option<&IvshmemDoorbellServer>,
    input_doorbell: &IvshmemDoorbellServer,
    input_relay_gate: Arc<AtomicBool>,
) -> Result<(Child, Child)> {
    let rustos = spawn_rustos_guest(
        bins,
        config,
        layout,
        options,
        false,
    )?;

    if let Err(error) = input_doorbell.wait_for_peer_count(1, DVM_INPUT_FIRST_PEER_TIMEOUT) {
        let mut rustos = rustos;
        stop_guest(&mut rustos);
        return Err(error)
            .context("RustOS did not claim fixed input ivshmem peer ID 0 before DVM launch");
    }
    input_relay_gate.store(true, Ordering::Release);

    if let Some(display_doorbell) = display_doorbell
        && let Err(error) = display_doorbell.wait_for_peer_count(1, DVM_DISPLAY_FIRST_PEER_TIMEOUT)
    {
        let mut rustos = rustos;
        stop_guest(&mut rustos);
        return Err(error).context("RustOS did not claim ivshmem peer ID 0 before DVM launch");
    }
    if let Some(block_doorbell) = block_doorbell
        && let Err(error) = block_doorbell.wait_for_peer_count(1, DVM_BLOCK_FIRST_PEER_TIMEOUT)
    {
        let mut rustos = rustos;
        stop_guest(&mut rustos);
        return Err(error)
            .context("RustOS did not claim block ivshmem peer ID 0 before DVM launch");
    }

    if let Err(error) = wait_for_network_peers(network_doorbell, 1) {
        let mut rustos = rustos;
        stop_guest(&mut rustos);
        return Err(error);
    }
    if let Err(error) = wait_for_gpu_rpc_peers(layout, 1) {
        let mut rustos = rustos;
        stop_guest(&mut rustos);
        return Err(error.context("RustOS did not claim gpu-rpc ivshmem peer ID 0 before DVM launch"));
    }

    let dvm = match spawn_dvm_guest(
        bins,
        artifacts,
        layout,
        options,
        guest_display,
        host_render_node,
        vsock_base,
        expected_dvm_pid,
        dvm_sidecars,
        false,
    ) {
        Ok(dvm) => dvm,
        Err(error) => {
            let mut rustos = rustos;
            stop_guest(&mut rustos);
            return Err(error);
        }
    };
    Ok((rustos, dvm))
}

/// Keep existing smoke/benchmark memory fixed. Reserve a distinct default
/// for desktop sessions and real Chrome, which can exhaust the 2 GiB profile.
/// An explicit smaller profile remains available for pressure reproduction.
fn rustos_guest_memory_mib(options: &SmokeOptions) -> Result<u64> {
    let requested = match std::env::var("KVM_RUSTOS_MEMORY_MIB") {
        Ok(text) => Some(text),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error).context("read KVM_RUSTOS_MEMORY_MIB"),
    };
    select_rustos_guest_memory_mib(options, requested.as_deref())
}

fn select_rustos_guest_memory_mib(options: &SmokeOptions, requested: Option<&str>) -> Result<u64> {
    match requested {
        Some(text) => text.parse::<u64>().ok()
            .filter(|mib| (DEFAULT_GUEST_MIB..=32 * 1024).contains(mib))
            .with_context(|| format!("KVM_RUSTOS_MEMORY_MIB={text:?} must be an integer in 2048..=32768")),
        None if options.desktop_memory_default || options.chrome_web_probe
            || options.launch_desktop.as_deref() == Some("chrome.desktop") => Ok(DESKTOP_GUEST_MIB),
        None => Ok(DEFAULT_GUEST_MIB),
    }
}

const DEFAULT_GUEST_MIB: u64 = 2048;
const DESKTOP_GUEST_MIB: u64 = 4096;
const BASE_DVM_RAM_MIB: u64 = 1024;
// Topology default, not a resource grant. The extra memory covers normal
// virtio GEM/shmem and PRIME imports alongside Linux and the compositor.
const APP_RENDER_DVM_RAM_MIB: u64 = 2048;
// The signed DVM display module binds its pixel aperture at 4 GiB. CH
// places any RAM above the 3 GiB PCI gap there, so larger DVM display
// profiles require a relocatable aperture in that module first.
const DVM_DISPLAY_MAX_RAM_MIB: u64 = 3 * 1024;

fn select_dvm_ram_mib(app_render: bool, display: bool, pool_probe: bool, requested: Option<&str>) -> Result<u64> {
    let Some(text) = requested else {
        return Ok(if app_render && !pool_probe { APP_RENDER_DVM_RAM_MIB } else { BASE_DVM_RAM_MIB });
    };
    let mib = text.parse::<u64>().ok()
        .filter(|mib| (BASE_DVM_RAM_MIB..=32 * 1024).contains(mib))
        .with_context(|| format!("KVM_DVM_MEMORY_MIB={text:?} must be an integer in 1024..=32768"))?;
    // Keep the simulator's node-0 geometry independent of the KVM desktop
    // profile. Node 1 is separately sized via --gpu-pool-mib.
    if pool_probe && mib != BASE_DVM_RAM_MIB {
        bail!("--gpu-pool-probe requires KVM_DVM_MEMORY_MIB unset or {BASE_DVM_RAM_MIB}");
    }
    if display && mib > DVM_DISPLAY_MAX_RAM_MIB {
        bail!("KVM_DVM_MEMORY_MIB={mib} exceeds the display DVM limit of {DVM_DISPLAY_MAX_RAM_MIB} MiB (the signed display module uses a fixed 4 GiB pixel aperture)");
    }
    Ok(mib)
}

fn dvm_guest_memory_mib(options: &SmokeOptions) -> Result<u64> {
    let requested = match std::env::var("KVM_DVM_MEMORY_MIB") {
        Ok(text) => Some(text),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error).context("read KVM_DVM_MEMORY_MIB"),
    };
    select_dvm_ram_mib(options.dvm_gpu_rpc, options.gui_dvm_surfaces, options.gpu_pool_probe, requested.as_deref())
}

/// Guest-physical address where Cloud Hypervisor places the virtio-pmem windows
/// for a guest with `ram_mib` of RAM: Cloud Hypervisor reserves 3 GiB..4 GiB for
/// 32-bit PCI MMIO, so RAM above 3 GiB moves above 4 GiB and the device-memory
/// region follows the end of RAM (`driver_domain_protocol::dvm_pmem_base`, the
/// same rule the RustOS kernel applies to its own RAM top).
fn dvm_pmem_base_for(ram_mib: u64) -> Result<u64> {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    let ram = ram_mib
        .checked_mul(MIB)
        .context("RAM size overflow while computing virtio-pmem base")?;
    let ram_top = if ram > 3 * GIB { 4 * GIB + (ram - 3 * GIB) } else { ram };
    driver_domain_protocol::dvm_pmem_base(ram_top)
        .context("RAM size is outside the supported virtio-pmem base range")
}

fn spawn_rustos_guest(
    bins: &CloudHypervisorBins,
    config: &Config,
    layout: &KvmLayout,
    options: &SmokeOptions,
    append_logs: bool,
) -> Result<Child> {
    let rustos_vcpus = options.rustos_vcpus;
    let evidence_profile = smp_formal_profile(options);
    let readiness = RustosSmpReadiness {
        rustos_vcpus,
        ..RUSTOS_SMP_READINESS
    };
    // An unsealed profile is reported by the launch entry as a warning; it
    // does not stop the guest (see `warn_if_smp_launch_unsealed`).
    let smp_evidence = (rustos_vcpus > 1).then(|| {
        crate::formal_contracts::validate_smp_launch_evidence(&config.root_dir, evidence_profile)
            .unwrap_or_else(|_| {
                crate::formal_contracts::ValidatedSmpLaunchEvidence::unsealed_launch()
            })
    });
    readiness.validate(smp_evidence.as_ref())?;
    let rustos_ram_mib = rustos_guest_memory_mib(options)?;
    let dvm_cpus = dvm_vcpu_count();
    let rustos_cpus_arg = match auto_vcpu_affinity_args(rustos_vcpus, dvm_cpus) {
        Some((rustos_aff, _)) => {
            println!("xtask: RustOS vCPU affinity={rustos_aff}");
            format!("boot={rustos_vcpus},affinity={rustos_aff}")
        }
        None => format!("boot={rustos_vcpus}"),
    };
    println!("xtask: RustOS guest RAM={rustos_ram_mib} MiB");
    let mut rustos_command = Command::new(&bins.vmm);
    rustos_command
        .arg("--cpus")
        .arg(&rustos_cpus_arg)
        .arg("--memory")
        .arg(format!("size={rustos_ram_mib}M,thp=on"))
        .arg("--console")
        .arg("off")
        .arg("--firmware")
        .arg(&bins.firmware)
        // Disk order is boot order: the ESP carries the UEFI loader, GRUB then
        // finds the kernel on the system disk. Neither is ever written.
        .arg("--disk")
        .arg(format!(
            "path={},readonly=on,image_type=raw,sparse=off",
            ch_option_path(&layout.esp_disk)?
        ))
        .arg("--disk")
        .arg(format!(
            "path={},readonly=on,image_type=raw,sparse=off",
            ch_option_path(&layout.system_disk)?
        ))
        .arg("--serial")
        .arg(format!(
            "file={}",
            ch_option_path(&layout.rustos_serial_log)?
        ))
        .arg("--debug-console")
        .arg(format!(
            "file={},iobase=0xe9",
            ch_option_path(&layout.debugcon_log)?
        ));
    append_dvm_input_doorbell(&mut rustos_command, &layout.dvm_input_ring, &layout.dvm_input_doorbell, 0);
    if let Some(doorbell) = layout.dvm_display_doorbell.as_deref() {
        let ctrl_region = layout
            .gui_dvm_surfaces
            .as_deref()
            .context("GUI-DVM control region missing")?;
        append_dvm_display_doorbell(&mut rustos_command, ctrl_region, doorbell, 0);
        append_dvm_display_pixels(
            &mut rustos_command,
            layout
                .gui_dvm_pixels
                .as_deref()
                .context("GUI-DVM control exists without a pixel backend")?,
            false,
            rustos_ram_mib,
        )?;
        append_dvm_app_buffer_aperture(
            &mut rustos_command,
            layout.gui_dvm_app_buffers.as_deref().context("GUI-DVM app-buffer backend missing")?,
            true,
            rustos_ram_mib,
        )?;
    }
    if let Some(pool) = layout.gpu_pool.as_ref() {
        // The pool continues the virtio-pmem region behind the pixel and
        // app-buffer apertures; Ring0 verifies the exact range.
        rustos_command
            .arg("--pmem")
            .arg(gpu_pool_rustos_pmem_arg(pool, gpu_pool_gpa_for(rustos_ram_mib)?)?);
    }
    append_dvm_network_ivshmem(&mut rustos_command, layout, 0);
    append_dvm_gpu_rpc_ivshmem(&mut rustos_command, layout, 0);
    if let Some(doorbell) = layout.dvm_block_doorbell.as_deref() {
        let aperture = layout
            .dvm_block_aperture
            .as_deref()
            .context("DVM block doorbell exists without an aperture")?;
        append_dvm_block_doorbell(&mut rustos_command, aperture, doorbell, 0);
    }
    append_fault_injection(config, layout, &mut rustos_command)?;
    let stderr = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(append_logs)
        .truncate(!append_logs)
        .open(&layout.rustos_stderr_log)?;
    rustos_command
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr));
    rustos_command
        .spawn()
        .context("failed to start RustOS Cloud Hypervisor/KVM guest")
}

/// Picks a host-routable IPv4 DNS server for `passt --dns-host`.
///
/// Host `/etc/resolv.conf` often points at local stubs (`127.0.0.53`) or VPN
/// resolvers (`100.100.100.100`), which are unreachable from `passt`'s outbound
/// template interface. Fall back to `8.8.8.8` when no routable IPv4 exists.
fn select_passt_dns_host(resolv_conf: &str) -> String {
    for line in resolv_conf.lines() {
        let mut parts = line.split_whitespace();
        let Some("nameserver") = parts.next() else {
            continue;
        };
        let Some(ip_str) = parts.next() else {
            continue;
        };
        if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
            let [a, b, _, _] = ip.octets();
            let cgnat = a == 100 && (64..=127).contains(&b);
            if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() && !cgnat {
                return ip.to_string();
            }
        }
    }
    "8.8.8.8".to_owned()
}

fn spawn_passt_sidecar(passt_bin: &Path, socket_path: &Path, log_path: &Path) -> Result<Child> {
    if socket_path.exists() {
        fs::remove_file(socket_path).with_context(|| {
            format!("remove stale passt socket {}", socket_path.display())
        })?;
    }
    let upstream_dns = fs::read_to_string("/etc/resolv.conf")
        .map(|text| select_passt_dns_host(&text))
        .unwrap_or_else(|_| "8.8.8.8".to_owned());
    let log = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)?
        .into_parts()
        .0;
    let mut cmd = Command::new(passt_bin);
    cmd.args(["--vhost-user", "-f", "-s"])
        .arg(socket_path)
        .args([
            "-4",
            "-a",
            "10.0.2.15",
            "-n",
            "24",
            "-g",
            "10.0.2.2",
            "-D",
            "10.0.2.3",
            "--dns-forward",
            "10.0.2.3",
            "--dns-host",
            &upstream_dns,
            "--map-host-loopback",
            "10.0.2.2",
            "-t",
            "none",
            "-u",
            "none",
            "-M",
            "52:54:00:12:34:56",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log));
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn DVM passt backend {}", passt_bin.display()))?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !socket_path.exists() {
        if let Some(status) = child.try_wait()? {
            bail!(
                "passt vhost-user exited before listening ({status}); inspect {}",
                log_path.display()
            );
        }
        if Instant::now() >= deadline {
            stop_guest(&mut child);
            bail!(
                "timed out waiting for passt socket {}",
                socket_path.display()
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(child)
}

#[allow(clippy::too_many_arguments)]
fn spawn_dvm_guest(
    bins: &CloudHypervisorBins,
    artifacts: &DvmArtifacts,
    layout: &KvmLayout,
    options: &SmokeOptions,
    guest_display: GuestDisplay,
    host_render_node: Option<&Path>,
    vsock_base: &Path,
    expected_dvm_pid: &Arc<AtomicI32>,
    dvm_sidecars: &SidecarGuard,
    append_logs: bool,
) -> Result<Child> {
    dvm_sidecars.stop_all();
    for sock in [
        &layout.dvm_gpu_scanout_socket,
        &layout.dvm_gpu_screendump_socket,
        &layout.dvm_kbd_socket,
        &layout.dvm_tablet_socket,
    ] {
        if sock.exists() {
            fs::remove_file(sock).with_context(|| format!("remove stale {}", sock.display()))?;
        }
    }
    // Start the L0 user-mode network sidecar whenever DVM networking is active.
    let passt_socket = if let Some(passt_bin) = bins.passt.as_deref().filter(|_| options.dvm_network_shmem) {
        let child = spawn_passt_sidecar(
            passt_bin,
            &layout.dvm_net_passt_socket,
            &layout.dvm_passt_log,
        )?;
        dvm_sidecars.push(child);
        Some(layout.dvm_net_passt_socket.as_path())
    } else {
        None
    };

    let mut dvm_command = Command::new(&bins.vmm);
    let mut dvm_append = if options.exercise_input {
        format!(
            "console=ttyS0 preempt=full printk.devkmsg=on rustos.dvm.input-selftest=1 rustos.dvm.display-width={} rustos.dvm.display-height={}",
            layout.display_geometry.width, layout.display_geometry.height
        )
    } else {
        format!(
            "console=ttyS0 preempt=full printk.devkmsg=on rustos.dvm.display-width={} rustos.dvm.display-height={}",
            layout.display_geometry.width, layout.display_geometry.height
        )
    };
    if options.app_dmabuf_probe {
        dvm_append.push_str(AppBackingMode::from_options(options).boot_arg());
    }
    if options.gpu_render_selftest {
        dvm_append.push_str(GPU_RENDER_SELFTEST_BOOT_ARG);
    }
    let has_vfio = options.physical_gpu_bdf.is_some()
        || options.physical_usb_bdf.is_some()
        || !options.vfio_devices.is_empty();
    let pool_fixed_addr = (has_vfio && layout.gpu_pool.is_some())
        .then_some(GPU_POOL_DVM_VFIO_FIXED_ADDR);
    let dvm_pmem_base = match (pool_fixed_addr, layout.gpu_pool.as_ref()) {
        (Some(base), Some(pool)) => {
            let pool_end = base
                .checked_add(pool.bytes)
                .context("DVM fixed GPU pool GPA overflow")?;
            driver_domain_protocol::dvm_pmem_base(pool_end)
                .context("DVM fixed GPU pool exceeds supported virtio-pmem base range")?
        }
        _ => dvm_pmem_base_for(layout.dvm_ram_mib)?,
    };
    if let Some(pool) = layout.gpu_pool.as_ref() {
        dvm_append.push_str(&gpu_pool_dvm_cmdline(
            gpu_pool_gpa_for(rustos_guest_memory_mib(options)?)?,
            pool.bytes,
        ));
        if options.physical_gpu_bdf.is_none()
            && !options.gpu_pool_probe
            && std::env::var("RUSTOS_DVM_GPU_POOL_MODE").as_deref() != Ok("sim")
        {
            dvm_append.push_str(" rustos_gpu_pool_virtio=1");
        }
    }
    if dvm_pmem_base != GPU_POOL_DVM_VFIO_FIXED_ADDR {
        dvm_append.push_str(&format!(" rustos.dvm.pmem_base={dvm_pmem_base:#x}"));
    }
    if guest_display == GuestDisplay::DvmGtk {
        let render_node =
            host_render_node.context("GTK display lost its validated host render node")?;
        let dri_prime = mesa_dri_prime_for_render_node(render_node)?;
        eprintln!(
            "xtask: KVM GTK renderer pinned node={} DRI_PRIME={dri_prime}",
            render_node.display()
        );
        dvm_command.env("DRI_PRIME", dri_prime);
    }
    let dvm_cpus = dvm_vcpu_count();
    let dvm_cpus_arg = match auto_vcpu_affinity_args(options.rustos_vcpus, dvm_cpus) {
        Some((_, dvm_aff)) => {
            println!("xtask: Linux DVM vCPU affinity={dvm_aff}");
            format!("boot={dvm_cpus},affinity={dvm_aff}")
        }
        None => format!("boot={dvm_cpus}"),
    };
    println!(
        "xtask: Linux DVM RAM={} MiB vCPUs={dvm_cpus} display={}x{} (excluding any GPU pool)",
        layout.dvm_ram_mib, layout.display_geometry.width, layout.display_geometry.height
    );
    let mut fw_cfg_items = format!(
        "items=[name=opt/rustos/dvm-control-secret,file={}",
        ch_option_path(&layout.dvm_control_secret)?
    );
    if let Some(wifi_cfg) = options.wifi_config.as_deref() {
        let canonical = validate_wifi_config(wifi_cfg)?;
        fw_cfg_items.push_str(&format!(
            ":name=opt/rustos/wifi.conf,file={}",
            ch_option_path(&canonical)?
        ));
    }
    fw_cfg_items.push(']');
    let vfct_canonical = options
        .physical_gpu_firmware
        .as_deref()
        .map(std::fs::canonicalize)
        .transpose()?;
    if let Some(platform_arg) = dvm_platform_arg(has_vfio, vfct_canonical.as_deref())? {
        dvm_command.arg("--platform").arg(platform_arg);
    }
    dvm_command
        .arg("--cpus")
        .arg(&dvm_cpus_arg)
        .args(gpu_pool_dvm_memory_args(
            passt_socket.is_some(),
            layout.gpu_pool.as_ref(),
            layout.dvm_ram_mib,
            dvm_cpus,
            pool_fixed_addr,
        )?)
        .arg("--console")
        .arg("off")
        .arg("--kernel")
        .arg(&artifacts.kernel)
        .arg("--initramfs")
        .arg(&artifacts.rootfs)
        .arg("--cmdline")
        .arg(&dvm_append)
        .arg("--serial")
        .arg(format!(
            "file={}",
            ch_option_path(&layout.dvm_serial_log)?
        ))
        .arg("--vsock")
        .arg(format!(
            "cid={},socket={}",
            layout.guest_cid,
            ch_option_path(vsock_base)?
        ))
        .arg("--fw-cfg-config")
        .arg(&fw_cfg_items);
    append_dvm_network_device(&mut dvm_command, guest_display, passt_socket);
    if !options.no_host_gpu
        && !append_dvm_virtual_gpu(
            &mut dvm_command,
            guest_display,
            layout.display_geometry,
            host_render_node,
            (guest_display == GuestDisplay::DvmGtk)
                .then_some(layout.dvm_gpu_scanout_socket.as_path()),
            Some(layout.dvm_gpu_screendump_socket.as_path()),
        )
    {
        let bdf = options
            .physical_gpu_bdf
            .as_deref()
            .context("physical GPU display selected without a BDF")?;
        let profile = selected_physical_gpu_profile(options)?;
        let firmware = std::fs::canonicalize(
            options
                .physical_gpu_firmware
                .as_deref()
                .context("physical GPU display selected without profile firmware")?,
        )?;
        append_physical_gpu(&mut dvm_command, profile, bdf, &firmware);
    }
    let mut assigned_bdfs = std::collections::BTreeSet::new();
    if let Some(bdf) = options.physical_gpu_bdf.as_deref() {
        assigned_bdfs.insert(canonical_pci_bdf(bdf)?);
    }
    if let Some(bdf) = options.physical_usb_bdf.as_deref() {
        let canonical = canonical_pci_bdf(bdf)?;
        assigned_bdfs.insert(canonical.clone());
        append_physical_usb(&mut dvm_command, &canonical);
    } else {
        append_dvm_input_devices(
            &mut dvm_command,
            guest_display,
            Some(layout.dvm_kbd_socket.as_path()),
            Some(layout.dvm_tablet_socket.as_path()),
        );
    }
    for (idx, raw_bdf) in options.vfio_devices.iter().enumerate() {
        let canonical = canonical_pci_bdf(raw_bdf)?;
        if assigned_bdfs.insert(canonical.clone()) {
            append_vfio_device(&mut dvm_command, idx, &canonical);
        }
    }
    let stderr = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(append_logs)
        .truncate(!append_logs)
        .open(&layout.dvm_stderr_log)?;
    dvm_command
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr));
    if let Some(doorbell) = layout.dvm_display_doorbell.as_deref() {
        let ctrl_region = layout
            .gui_dvm_surfaces
            .as_deref()
            .context("GUI-DVM control region missing")?;
        append_dvm_display_doorbell(&mut dvm_command, ctrl_region, doorbell, 1);
        append_dvm_display_pixels_at(
            &mut dvm_command,
            layout
                .gui_dvm_pixels
                .as_deref()
                .context("GUI-DVM control exists without a pixel backend")?,
            true,
            dvm_pmem_base,
        );
        append_dvm_app_buffer_aperture_at(
            &mut dvm_command,
            layout.gui_dvm_app_buffers.as_deref().context("GUI-DVM app-buffer backend missing")?,
            dvm_pmem_base,
        )?;
    }
    append_dvm_network_ivshmem(&mut dvm_command, layout, 1);
    append_dvm_gpu_rpc_ivshmem(&mut dvm_command, layout, 1);
    if let Some(doorbell) = layout.dvm_block_doorbell.as_deref() {
        let aperture = layout
            .dvm_block_aperture
            .as_deref()
            .context("DVM block doorbell exists without an aperture")?;
        append_dvm_block_doorbell(&mut dvm_command, aperture, doorbell, 1);
        let disk = layout
            .dvm_block_disk
            .as_deref()
            .context("DVM block aperture exists without a private backing disk")?;
        if layout.writable_storage {
            append_dvm_writable_virtual_storage(&mut dvm_command, disk, &layout.dvm_block_extra_disks);
        } else {
            append_dvm_virtual_storage(&mut dvm_command, disk);
        }
    }
    artifacts.manifest.verify_unchanged()?;
    let child = dvm_command
        .spawn()
        .context("failed to start Linux DVM Cloud Hypervisor/KVM guest")?;
    let pid = i32::try_from(child.id()).context("DVM VMM PID overflows pid_t")?;
    expected_dvm_pid.store(pid, Ordering::Release);

    if let Some(viewer_bin) = bins.display_viewer.as_deref() {
        let viewer_log = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&layout.dvm_display_log)?
        .into_parts()
        .0;
        let mut viewer = Command::new(viewer_bin);
        viewer
            .arg("--scanout-socket")
            .arg(&layout.dvm_gpu_scanout_socket)
            .arg("--keyboard-socket")
            .arg(&layout.dvm_kbd_socket)
            .arg("--tablet-socket")
            .arg(&layout.dvm_tablet_socket)
            .arg("--width")
            .arg(layout.display_geometry.width.to_string())
            .arg("--height")
            .arg(layout.display_geometry.height.to_string())
            .args(dvm_display_backend_flags(guest_display, options.fit_host_window))
            .stdin(Stdio::null())
            .stdout(Stdio::from(viewer_log.try_clone()?))
            .stderr(Stdio::from(viewer_log));
        let viewer_child = viewer.spawn().with_context(|| {
            format!("failed to start Cloud Hypervisor display viewer {}", viewer_bin.display())
        })?;
        dvm_sidecars.push(viewer_child);
    }
    Ok(child)
}

fn append_dvm_input_doorbell(command: &mut Command, aperture_path: &Path, socket_path: &Path, peer: u8) {
    command.arg("--ivshmem").arg(format!(
        "path={},size={DVM_INPUT_RING_APERTURE_BYTES},socket={},peer={peer},vectors=1",
        aperture_path.display(),
        socket_path.display(),
    ));
}

fn append_dvm_display_doorbell(command: &mut Command, aperture_path: &Path, socket_path: &Path, peer: u8) {
    command.arg("--ivshmem").arg(format!(
        "path={},size={DVM_DISPLAY_REGION_BYTES},socket={},peer={peer},vectors=2",
        aperture_path.display(),
        socket_path.display(),
    ));
}

fn append_dvm_block_doorbell(command: &mut Command, aperture_path: &Path, socket_path: &Path, peer: u8) {
    command.arg("--ivshmem").arg(format!(
        "path={},size={DVM_BLOCK_APERTURE_BYTES},socket={},peer={peer},vectors=1",
        aperture_path.display(),
        socket_path.display(),
    ));
}

/// The storage DVM's virtual disk frontend: one paravirtual virtio-blk device,
/// which is the DVM's only admitted storage controller. The Linux relay reads
/// logical/physical geometry back from the kernel (`BLKSSZGET`/`BLKPBSZGET`).
fn dvm_storage_device_arg(disk: &Path, readonly: bool) -> String {
    format!(
        "path={},readonly={},image_type=raw,sparse=off,id=dvm-storage-disk",
        disk.display(),
        if readonly { "on" } else { "off" }
    )
}

fn dvm_extra_storage_device_arg(disk: &Path, index: usize) -> String {
    format!(
        "path={},readonly=off,image_type=raw,sparse=off,id=dvm-storage-disk-{index}",
        disk.display()
    )
}

fn append_dvm_virtual_storage(command: &mut Command, disk: &Path) {
    command
        .arg("--disk")
        // `readonly=on` is the L0 end of read-only enforcement: Cloud Hypervisor
        // opens the backing file read-only and advertises VIRTIO_BLK_F_RO, so
        // Linux marks the disk read-only (`BLKROGET`).
        .arg(dvm_storage_device_arg(disk, true));
}

fn append_dvm_display_pixels_at(
    command: &mut Command,
    path: &Path,
    read_only: bool,
    pmem_base: u64,
) {
    command.arg("--pmem").arg(format!(
        "file={},size={},readonly={},addr={pmem_base}",
        path.display(),
        DVM_DISPLAY_REGION_BYTES,
        if read_only { "on" } else { "off" },
    ));
}

fn append_dvm_display_pixels(
    command: &mut Command,
    path: &Path,
    read_only: bool,
    guest_mib: u64,
) -> Result<()> {
    append_dvm_display_pixels_at(command, path, read_only, dvm_pmem_base_for(guest_mib)?);
    Ok(())
}

/// Disk 0 first, then the extra disks in disk order. Cloud Hypervisor creates
/// the virtio-blk devices in argument order, so PCI order is disk order, which
/// is how the Linux relay maps controllers to the signed disk table.
fn append_dvm_writable_virtual_storage(command: &mut Command, disk: &Path, extra_disks: &[PathBuf]) {
    command.arg("--disk").arg(dvm_storage_device_arg(disk, false));
    for (slot, extra) in extra_disks.iter().enumerate() {
        command.arg(dvm_extra_storage_device_arg(extra, slot + 1));
    }
}

fn append_dvm_app_buffer_aperture_at(
    command: &mut Command,
    path: &Path,
    pmem_base: u64,
) -> Result<()> {
    let phys_addr = driver_domain_protocol::dvm_app_buffer_phys_addr(pmem_base)
        .context("RAM size is outside the supported app-buffer window range")?;
    command.arg("--pmem").arg(format!(
        "file={},size={},readonly=off,addr={phys_addr}",
        path.display(),
        DVM_APP_BUFFER_REGION_BYTES,
    ));
    Ok(())
}

fn append_dvm_app_buffer_aperture(
    command: &mut Command,
    path: &Path,
    _prealloc: bool,
    guest_mib: u64,
) -> Result<()> {
    append_dvm_app_buffer_aperture_at(command, path, dvm_pmem_base_for(guest_mib)?)
}

fn append_physical_usb(command: &mut Command, bdf: &str) {
    command
        .arg("--device")
        .arg(format!("path=/sys/bus/pci/devices/{bdf},iommu=off,id=vfio-usb"));
}

fn append_vfio_device(command: &mut Command, index: usize, bdf: &str) {
    command.arg("--device").arg(format!(
        "path=/sys/bus/pci/devices/{bdf},iommu=off,id=vfio-dev-{index}"
    ));
}

fn append_physical_gpu(
    command: &mut Command,
    profile: PhysicalGpuProfile,
    bdf: &str,
    _firmware: &Path,
) {
    let _ = profile;
    // Pin guest PCI slot 00:08.0 so the relocated ACPI VFCT image header
    // (bus=0, dev=8, fn=0) matches `amdgpu_acpi_vfct_bios()`.
    command.arg("--device").arg(format!(
        "path=/sys/bus/pci/devices/{bdf},iommu=off,id=vfio-gpu,pci_device_id=8"
    ));
}

/// Build Cloud Hypervisor's `--platform` option for the Linux DVM.
/// - Enables IOMMUFD (VFIO cdev) with `vfio_p2p_dma=off` when assigning real
///   PCI devices so Cloud Hypervisor does not attempt `IOMMU_IOAS_MAP` on
///   VFIO BAR MMIO pointers (`VM_PFNMAP` -> `EFAULT` on Linux 6.12).
/// - Appends `acpi_table=<vfct>` so Cloud Hypervisor installs the relocated
///   AMD `VFCT` table directly in the guest ACPI XSDT (Linux's initrd
///   `CONFIG_ACPI_TABLE_UPGRADE` allowlist does not include `VFCT`).
fn dvm_platform_arg(has_vfio: bool, vfct_path: Option<&Path>) -> Result<Option<String>> {
    let mut parts = Vec::new();
    if has_vfio {
        parts.push("iommufd=on".to_string());
        parts.push("vfio_p2p_dma=off".to_string());
    }
    if let Some(path) = vfct_path {
        parts.push(format!("acpi_table={}", ch_option_path(path)?));
    }
    if parts.is_empty() {
        Ok(None)
    } else {
        Ok(Some(parts.join(",")))
    }
}

fn append_dvm_network_ivshmem(command: &mut Command, layout: &KvmLayout, peer: u8) {
    if let Some(socket_path) = layout.dvm_network_doorbell.as_deref()
        && let Some(shm_path) = layout.dvm_network_shmem.as_deref()
    {
        command.arg("--ivshmem").arg(format!(
            "path={},size={DVM_NET_REGION_BYTES},socket={},peer={peer},vectors=1",
            shm_path.display(),
            socket_path.display()
        ));
    } else if let Some(path) = layout.dvm_network_shmem.as_deref() {
        command.arg("--ivshmem").arg(format!(
            "path={},size={DVM_NET_REGION_BYTES}",
            path.display()
        ));
    }
}

fn append_dvm_gpu_rpc_ivshmem(command: &mut Command, layout: &KvmLayout, peer: u8) {
    if let (Some(path), Some(socket)) = (
        layout.dvm_gpu_rpc_shmem.as_deref(),
        layout.dvm_gpu_rpc_doorbell.as_deref(),
    ) {
        command.arg("--ivshmem").arg(format!(
            "path={},size={DVM_GPU_RPC_REGION_BYTES},socket={},peer={peer},vectors=1",
            path.display(),
            socket.display()
        ));
    }
}

fn wait_for_network_peers(server: Option<&IvshmemDoorbellServer>, peers: usize) -> Result<()> {
    if let Some(server) = server {
        server.wait_for_exact_peer_count(peers, DVM_BLOCK_FIRST_PEER_TIMEOUT)
            .with_context(|| format!("network doorbell did not reach {peers} fixed peers"))?;
    }
    Ok(())
}

fn append_fault_injection(config: &Config, layout: &KvmLayout, command: &mut Command) -> Result<()> {
    if !config.project.fault_injection.enabled {
        return Ok(());
    }
    let payload = config.project.fault_injection.rules.join(";");
    if !payload.is_empty() {
        fs::write(&layout.rustos_fault_injection_file, payload.as_bytes())?;
        fs::set_permissions(
            &layout.rustos_fault_injection_file,
            std::fs::Permissions::from_mode(0o600),
        )?;
        command.arg("--fw-cfg-config").arg(format!(
            "e820=off,kernel=off,cmdline=off,initramfs=off,acpi_table=off,items=[name=opt/rustos/fault-injection,file={}]",
            ch_option_path(&layout.rustos_fault_injection_file)?
        ));
    }
    Ok(())
}

/// Drain readiness and any already-queued terminal error together. Reading only
/// one message can accept readiness while a failure is waiting in the same queue.
fn poll_input_relay(
    control_relay: &Receiver<Result<ProbeResult>>,
    control_ready: &mut Option<ProbeResult>,
) -> Result<()> {
    loop {
        match control_relay.try_recv() {
            Ok(Ok(probe)) => {
                if control_ready.replace(probe).is_some() {
                    bail!("Linux DVM input relay reported readiness more than once");
                }
            }
            Ok(Err(error)) => {
                let phase = if control_ready.is_some() {
                    "after readiness"
                } else {
                    "before readiness"
                };
                return Err(error).with_context(|| format!("Linux DVM input relay failed {phase}"));
            }
            Err(mpsc::TryRecvError::Disconnected) if control_ready.is_none() => {
                bail!("Linux DVM host input relay terminated without a readiness result");
            }
            Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => return Ok(()),
        }
    }
}

fn wait_for_parallel_boot(
    rustos: &mut Child,
    dvm: &mut Child,
    layout: &KvmLayout,
    options: &SmokeOptions,
    boot_started: Instant,
    deadline: Instant,
    control_relay: &Receiver<Result<ProbeResult>>,
) -> Result<ProbeResult> {
    let mut control_ready = None;
    let gpu_evidence = gpu_evidence_expectation(options)?;
    loop {
        check_guest_running(rustos, "RustOS", &layout.rustos_stderr_log)?;
        check_guest_running(dvm, "Linux DVM", &layout.dvm_stderr_log)?;
        // The debug syscall envelopes every 256-byte chunk separately, so a
        // long service line arrives as several records and must be put back
        // together before any predicate below reads a field off it.
        let rustos_log = rejoin_user_debug_records(
            &read_log_lossy(&layout.debugcon_log)
                .with_context(|| format!("read {}", layout.debugcon_log.display()))?,
        );
        let dvm_log = read_log_lossy(&layout.dvm_serial_log)
            .with_context(|| format!("read {}", layout.dvm_serial_log.display()))?;
        if options.kernel_stack_guard_fault_probe {
            if let Some(_line) = validate_kernel_stack_guard_fault_log(&rustos_log)? {
                return Ok(ProbeResult {
                    peer_cid: 0,
                    inventory_count: 0,
                    driver_inventory: rustos_driver_domain_host::DvmDriverInventory {
                        virtio_net_bound: false,
                        virtio_gpu_bound: false,
                        display_driver_bound: false,
                        display_relay_ready: false,
                    },
                    display_evidence: None,
                    block_evidence: None,
                });
            }
            if Instant::now() >= deadline {
                let reason = "kernel stack guard-fault probe did not emit diagnostic within timeout";
                let evidence = write_kvm_failure_summary(
                    layout,
                    reason,
                    boot_started.elapsed(),
                    &rustos_log,
                    &dvm_log,
                    &[],
                    &[],
                )
                .map_or_else(
                    |error| format!("unavailable ({error:#})"),
                    |path| path.display().to_string(),
                );
                bail!("{reason}; evidence={evidence}");
            }
            thread::sleep(Duration::from_millis(50));
            continue;
        }
        if let Some(failure) = startup_failure_detail(&rustos_log) {
            bail!(
                "RustOS startup failed before readiness: {}",
                with_display_topology_hint(failure, options.gui_dvm_surfaces)
            );
        }
        if options.chrome_web_probe {
            chrome_browser_lifetime(&rustos_log).context("Chrome web probe failed before readiness")?;
        }
        if options.expect_block_flush_fault && rustos_log.contains(RUSTOS_DVM_BLOCK_E2E_MARKER) {
            bail!(
                "storage-DVM flush fault proof observed an impossible media-barrier success marker"
            );
        }
        if options.gui_dvm_surfaces
            && let Some(failure) = dvm_display_failure(&dvm_log, options.physical_gpu_bdf.is_some())
        {
            bail!("Linux DVM display relay failed before readiness: {failure}");
        }
        let rustos_ready = options
            .expected_markers
            .iter()
            .all(|marker| rustos_marker_present(&rustos_log, marker));
        let smp_runtime_ready =
            smp_runtime_missing_markers(&rustos_log, options.rustos_vcpus).is_empty();
        let smp_ring3_qualification_ready = !options.smp_ring3_qualification
            || (smp_ring3_qualification_is_complete(&rustos_log, options.rustos_vcpus)
                && hecs::is_complete(&rustos_log, options.rustos_vcpus));
        let dvm_ready = options
            .expected_dvm_markers
            .iter()
            .all(|marker| dvm_log.contains(marker));
        let dvm_gpu_ready = required_dvm_gpu_ready(options, &dvm_log, gpu_evidence);
        if let Err(error) = poll_input_relay(control_relay, &mut control_ready) {
            // The relay only knows the ring was not armed; the log says which
            // earlier boot step never happened.
            let reason = format!("{error:#}; {}", boot_stage_summary(&rustos_log));
            let evidence = write_kvm_failure_summary(
                layout,
                &reason,
                boot_started.elapsed(),
                &rustos_log,
                &dvm_log,
                &[],
                &[],
            )
            .map_or_else(
                |error| format!("unavailable ({error:#})"),
                |path| path.display().to_string(),
            );
            bail!("{reason}; evidence={evidence}");
        }
        let ui_render_fps_ready = options.min_ui_fps.is_none_or(|minimum| {
            uiserver_profile_meets_fps(&rustos_log, minimum, options.ui_proof_windows)
        });
        let ui_input_ready = options.min_ui_fps.is_none_or(|minimum| {
            uiserver_profile_input_pipeline_healthy(
                &rustos_log,
                options.ui_proof_windows,
                Some(minimum),
            )
        });
        let wayclick_fps_ready = options.min_ui_fps.is_none_or(|minimum| {
            wayclick_profile_meets_fps(&rustos_log, minimum, options.ui_proof_windows)
        });
        // uiserver's own `readiness v1` record is the authority for UI startup;
        // an FPS proof additionally requires that record to have settled.
        let ui_runtime_ready = !runtime_stall_or_crash_observed(&rustos_log)
            && (options.min_ui_fps.is_none() || ui_readiness_settled(&rustos_log));
        let ui_startup_detail =
            with_display_topology_hint(runtime_failure_detail(&rustos_log), options.gui_dvm_surfaces);
        let dvm_relay_fps_ready = options.min_ui_fps.is_none_or(|minimum| {
            !options.gui_dvm_surfaces
                || dvm_display_relay_meets_fps(&dvm_log, minimum, options.ui_proof_windows)
        });
        let dvm_runtime_ready =
            !dvm_runtime_stall_or_crash_observed(&dvm_log, options.gpu_render_selftest);
        let ui_fps_ready = ui_render_fps_ready
            && ui_input_ready
            && wayclick_fps_ready
            && ui_runtime_ready
            && dvm_relay_fps_ready
            && dvm_runtime_ready;
        let dvm_display_ready = !options.gui_dvm_surfaces
            || (dvm_display_provider_ready(&rustos_log, layout.display_geometry)
                && dvm_display_relay_ready(
                    &dvm_log,
                    options.physical_gpu_bdf.is_some(),
                    layout.display_geometry,
                ));
        let physical_gpu_frames_ready = options
            .physical_gpu_bdf
            .as_ref()
            .is_none_or(|_| dvm_physical_frames_ready(&dvm_log));
        let dvm_network = if options.dvm_network_shmem {
            let shared_network = layout
                .dvm_network_shmem
                .as_deref()
                .context("network mode lost its shared DVM network aperture")?;
            Some(dvm_network_counters(shared_network)?)
        } else {
            None
        };
        let dvm_network_ready = dvm_network.is_none_or(|state| state.dvm_ready);
        let dvm_network_traffic_ready = network_exercise_ready(
            options.exercise_network, options.exercise_google_ping, dvm_network, &rustos_log,
        );
        // A startup scrub may contain the same range as a later successful
        // export. Do not stop the guests on marker membership alone: wait
        // for the exact post-use retirement chain to appear in the log.
        let app_dmabuf_evidence = (options.app_dmabuf_probe && rustos_ready).then(|| {
            validate_app_dmabuf_probe_log(&rustos_log)?;
            validate_app_backing_probe_log(&rustos_log, &dvm_log, AppBackingMode::from_options(options))
        });
        let app_dmabuf_ready = !options.app_dmabuf_probe || matches!(app_dmabuf_evidence, Some(Ok(_)));
        // Ready only when the probe's whole record is clean and the DVM's own
        // header attests the simulator image and the exact pool window.
        let gpu_pool_evidence = (options.gpu_pool_probe && rustos_ready)
            .then(|| gpu_pool_probe_evidence(options, layout, &rustos_log));
        let gpu_pool_ready = !options.gpu_pool_probe || matches!(gpu_pool_evidence, Some(Ok(_)));
        let gpu_rpc_failure = if options.dvm_gpu_rpc {
            dvm_gpu_submission_failure(&dvm_log).or_else(|| {
                options
                    .virtgpu_render_probe
                    .then(|| virtgpu_probe_failure(&rustos_log))
                    .flatten()
            })
        } else {
            None
        };
        let chrome_gpu_failure = options.chrome_gpu_launch_probe
            .then(|| chrome_gpu_probe_failure(&rustos_log)).flatten();
        if rustos_ready
            && gpu_rpc_failure.is_none()
            && chrome_gpu_failure.is_none()
            && app_dmabuf_ready
            && gpu_pool_ready
            && smp_runtime_ready
            && smp_ring3_qualification_ready
            && dvm_ready
            && dvm_gpu_ready
            && ui_fps_ready
            && dvm_display_ready
            && physical_gpu_frames_ready
            && dvm_network_ready
            && dvm_network_traffic_ready
            && let Some(control_ready) = control_ready
        {
            return Ok(control_ready);
        }
        // A probe that has already reported its own failure cannot recover;
        // end the wait now instead of spending the rest of the timeout.
        let probe_failure = (options.library_map_probe || options.mmap_cost_probe)
            .then(|| library_map_probe_failure(&rustos_log))
            .flatten()
            .or_else(|| {
                options
                    .local_fd_probe
                    .then(|| local_fd_probe_failure(&rustos_log))
                    .flatten()
            })
            .or(gpu_rpc_failure)
            .or_else(|| options.gpu_pool_probe.then(|| gpu_pool_probe_failure(&rustos_log)).flatten())
            .or(chrome_gpu_failure)
            .or_else(|| {
                options
                    .chrome_compat_probe
                    .then(|| chrome_probe_failure(&rustos_log))
                    .flatten()
            })
            .or_else(|| {
                options
                    .fault_probe
                    .then(|| fault_probe_failure(&rustos_log))
                    .flatten()
            })
            .or_else(|| {
                options
                    .app_dmabuf_probe
                    .then(|| {
                        app_dmabuf_probe_failure(&rustos_log).or_else(|| {
                            dvm_log.lines().find(|line| line.contains("rustos-dvm-app-backing: FAIL")).map(str::to_owned)
                        })
                    })
                    .flatten()
            })
            .or_else(|| {
                options
                    .launch_desktop
                    .is_some()
                    .then(|| launch_desktop_failure(&rustos_log))
                    .flatten()
            });
        if probe_failure.is_some() || Instant::now() >= deadline {
            let input = dvm_input_counters(&layout.dvm_input_ring)?;
            let wayclick_observed = wayclick_profile_observation(&rustos_log);
            let mut missing_rustos = options
                .expected_markers
                .iter()
                .filter(|marker| !rustos_marker_present(&rustos_log, marker))
                .cloned()
                .collect::<Vec<_>>();
            missing_rustos.extend(smp_runtime_missing_markers(
                &rustos_log,
                options.rustos_vcpus,
            ));
            if let Some(Err(error)) = app_dmabuf_evidence {
                missing_rustos.push(format!("app DMA-BUF lifecycle: {error:#}"));
            }
            if let Some(Err(error)) = gpu_pool_evidence {
                missing_rustos.push(format!("GPU pool probe: {error:#}"));
            }
            if options.smp_ring3_qualification && !smp_ring3_qualification_ready {
                missing_rustos.push("smp-ring3-qualification-v1".to_owned());
            }
            if options.exercise_google_ping && !google_ping_reply_observed(&rustos_log) {
                missing_rustos.push("google DNS resolution and matching ICMP Echo reply".to_owned());
            }
            let missing_dvm = options
                .expected_dvm_markers
                .iter()
                .filter(|marker| !dvm_log.contains(marker.as_str()))
                .cloned()
                .collect::<Vec<_>>();
            let reason = match probe_failure {
                Some(line) => format!("probe failed early: {line}"),
                None => format!(
                    "KVM parallel boot did not reach readiness within {:?}",
                    options.timeout
                ),
            };
            let evidence = write_kvm_failure_summary(
                layout,
                &reason,
                boot_started.elapsed(),
                &rustos_log,
                &dvm_log,
                &missing_rustos,
                &missing_dvm,
            )
            .map_or_else(
                |error| format!("unavailable ({error:#})"),
                |path| path.display().to_string(),
            );
            bail!(
                "{reason}; RustOS missing={:?}; Linux-DVM missing={:?}; dvm-gpu-ready={}; ui-fps-ready={} (render={} input={} wayclick={} rustos-runtime={} dvm-relay={} dvm-runtime={}); startup-detail={}; wayclick-observed={:?}; dvm-display-ready={}; physical-gpu-frames-ready={}; dvm-network-ready={}; dvm-network-traffic-ready={}; host-input-relay-pending={}; input-ring={}/{} flags={:#x}; network-ring={:?}; evidence={}; inspect {}, {}, {}, and {}",
                missing_rustos,
                missing_dvm,
                dvm_gpu_ready,
                ui_fps_ready,
                ui_render_fps_ready,
                ui_input_ready,
                wayclick_fps_ready,
                ui_runtime_ready,
                dvm_relay_fps_ready,
                dvm_runtime_ready,
                ui_startup_detail,
                wayclick_observed,
                dvm_display_ready,
                physical_gpu_frames_ready,
                dvm_network_ready,
                dvm_network_traffic_ready,
                control_ready.is_none(),
                input.producer,
                input.consumer,
                input.flags,
                dvm_network,
                evidence,
                layout.debugcon_log.display(),
                layout.dvm_serial_log.display(),
                layout.rustos_stderr_log.display(),
                layout.dvm_stderr_log.display(),
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Name the cause when uiserver's required display dependency failed in a
/// topology that never attached a display provider. Without this the record
/// reads `dependency=display errno=11` and says nothing about the run shape.
fn with_display_topology_hint(detail: String, gui_dvm_surfaces: bool) -> String {
    if gui_dvm_surfaces || !detail.contains("dependency=display") {
        return detail;
    }
    format!(
        "{detail}; this run has no display provider (no --gui-dvm-surfaces), and uiserver's required display dependency gives up 30 s after it starts: pass --gui-dvm-surfaces (implied by --hold-seconds, --launch-desktop and the session probes) for any run that must outlive that"
    )
}

/// `--hold-seconds`: after readiness was accepted, keep both guests up for the
/// whole window and fail on the first sign the accepted state did not hold - a
/// guest exit, a typed startup failure, a stall/crash marker, a display relay
/// failure, an input-relay error, a launch-desktop refusal, or an expected
/// marker that is no longer present. The window is on top of the `--timeout`
/// readiness budget; logs stay in `build/kvm`.
fn hold_after_readiness(
    rustos: &mut Child,
    dvm: &mut Child,
    layout: &KvmLayout,
    options: &SmokeOptions,
    hold: Duration,
    probe: &ProbeResult,
    control_relay: &Receiver<Result<ProbeResult>>,
) -> Result<()> {
    let mut control_ready = Some(probe.clone());
    let held_from = Instant::now();
    let until = held_from + hold;
    println!(
        "xtask: readiness accepted; holding both guests for {} s (--hold-seconds)",
        hold.as_secs()
    );
    while Instant::now() < until {
        let elapsed = held_from.elapsed().as_secs();
        check_guest_running(rustos, "RustOS", &layout.rustos_stderr_log)
            .with_context(|| format!("hold failed {elapsed} s into the window"))?;
        check_guest_running(dvm, "Linux DVM", &layout.dvm_stderr_log)
            .with_context(|| format!("hold failed {elapsed} s into the window"))?;
        poll_input_relay(control_relay, &mut control_ready)
            .with_context(|| format!("hold failed {elapsed} s into the window"))?;
        let rustos_log = rejoin_user_debug_records(
            &read_log_lossy(&layout.debugcon_log)
                .with_context(|| format!("read {}", layout.debugcon_log.display()))?,
        );
        let dvm_log = read_log_lossy(&layout.dvm_serial_log)
            .with_context(|| format!("read {}", layout.dvm_serial_log.display()))?;
        if let Some(reason) = held_state_failure(&rustos_log, &dvm_log, options) {
            bail!("hold failed {elapsed} s into the window: {reason}");
        }
        thread::sleep(Duration::from_millis(250));
    }
    println!(
        "xtask: held {} s with no guest exit or failure",
        hold.as_secs()
    );
    Ok(())
}

/// What the log says is wrong with an accepted state, if anything.
fn held_state_failure(rustos_log: &str, dvm_log: &str, options: &SmokeOptions) -> Option<String> {
    if let Some(failure) = startup_failure_detail(rustos_log) {
        return Some(failure);
    }
    if runtime_stall_or_crash_observed(rustos_log) {
        return Some(runtime_failure_detail(rustos_log));
    }
    if dvm_runtime_stall_or_crash_observed(dvm_log, options.gpu_render_selftest) {
        return Some(format!("Linux DVM: {}", runtime_failure_detail(dvm_log)));
    }
    if let Some(failure) = launch_desktop_failure(rustos_log) {
        return Some(failure);
    }
    if (options.chrome_web_probe || options.chrome_gpu_launch_probe)
        && let Err(failure) = chrome_browser_lifetime(rustos_log) {
        return Some(failure.to_string());
    }
    if options.dvm_gpu_rpc && let Some(failure) = dvm_gpu_submission_failure(dvm_log) {
        return Some(failure);
    }
    if options.chrome_gpu_launch_probe && let Some(failure) = chrome_gpu_probe_failure(rustos_log) {
        return Some(failure);
    }
    if options.gui_dvm_surfaces
        && let Some(failure) = dvm_display_failure(dvm_log, options.physical_gpu_bdf.is_some())
    {
        return Some(format!("Linux DVM display relay failed: {failure}"));
    }
    let lost = options
        .expected_markers
        .iter()
        .find(|marker| !rustos_marker_present(rustos_log, marker))
        .map(|marker| format!("accepted RustOS marker disappeared: {marker}"));
    lost.or_else(|| {
        options
            .expected_dvm_markers
            .iter()
            .find(|marker| !dvm_log.contains(marker.as_str()))
            .map(|marker| format!("accepted Linux-DVM marker disappeared: {marker}"))
    })
}

fn runtime_log_len(path: &Path) -> Result<usize> {
    fs::metadata(path)
        .with_context(|| format!("stat runtime log {}", path.display()))?
        .len()
        .try_into()
        .context("runtime log length exceeds host address space")
}

fn runtime_log_suffix(path: &Path, offset: usize) -> Result<String> {
    // The offset indexes raw file bytes: slice before decoding.
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("read runtime log {}", path.display()));
        }
    };
    let suffix = bytes
        .get(offset..)
        .context("runtime log was truncated during a recovery proof")?;
    // Rejoin the chunked ring 3 records after slicing.
    Ok(rejoin_user_debug_records(&String::from_utf8_lossy(suffix)))
}

fn archive_recovery_log(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let archive = path.with_extension("pre-recovery.log");
    if archive.exists() {
        fs::remove_file(&archive)
            .with_context(|| format!("remove stale recovery log {}", archive.display()))?;
    }
    fs::rename(path, &archive).with_context(|| {
        format!(
            "archive pre-recovery log {} as {}",
            path.display(),
            archive.display()
        )
    })
}

struct RecoveryHarness<'a> {
    bins: &'a CloudHypervisorBins,
    config: &'a Config,
    artifacts: &'a DvmArtifacts,
    layout: &'a KvmLayout,
    options: &'a SmokeOptions,
    guest_display: GuestDisplay,
    host_render_node: Option<&'a Path>,
    expected_dvm_pid: &'a Arc<AtomicI32>,
    dvm_sidecars: &'a SidecarGuard,
    input_doorbell: &'a IvshmemDoorbellServer,
    display_doorbell: Option<&'a IvshmemDoorbellServer>,
    block_doorbell: Option<&'a IvshmemDoorbellServer>,
    network_doorbell: Option<&'a IvshmemDoorbellServer>,
    input_relay_gate: Arc<AtomicBool>,
}

impl RecoveryHarness<'_> {
    fn run(
        &self,
        rustos: &mut Child,
        dvm: &mut Child,
        mut probe: ProbeResult,
    ) -> Result<ProbeResult> {
        if self.options.recovery_probe.includes_rustos_reboot() {
            stop_guest(rustos);
            // Display, block, and network transports form one restart cohort:
            // their shared epochs are owned jointly by RustOS and the Linux
            // DVM. Keeping the old DVM alive would leave active headers that a
            // fresh kernel must correctly reject, but could never reset.
            stop_guest(dvm);
            self.dvm_sidecars.stop_all();
            thread::sleep(Duration::from_millis(150));
            if let Some(server) = self.display_doorbell {
                server
                    .wait_for_exact_peer_count(0, DVM_DISPLAY_FIRST_PEER_TIMEOUT)
                    .context("display peers did not retire before RustOS reboot")?;
            }
            if let Some(server) = self.block_doorbell {
                server
                    .wait_for_exact_peer_count(0, DVM_BLOCK_FIRST_PEER_TIMEOUT)
                    .context("block peers did not retire before RustOS reboot")?;
            }
            wait_for_network_peers(self.network_doorbell, 0)?;
            // LIFECYCLE: only the L0 owner may reinitialize a cross-domain
            // region, and only after every mapped guest in the restart cohort
            // has exited. Recreate the signed/headered initial state instead
            // of teaching either guest to accept a predecessor's active epoch.
            if let Some(path) = self.layout.gui_dvm_surfaces.as_deref() {
                create_gui_dvm_surfaces(path, self.layout.display_geometry)
                    .context("reset GUI-DVM control region")?;
            }
            if let Some(path) = self.layout.gui_dvm_pixels.as_deref() {
                create_gui_dvm_surfaces(path, self.layout.display_geometry)
                    .context("reset GUI-DVM pixel region")?;
            }
            if let Some(path) = self.layout.gui_dvm_app_buffers.as_deref() {
                create_dvm_app_buffer_aperture(path).context("reset DVM app-buffer aperture")?;
            }
            if let Some(pool) = self.layout.gpu_pool.as_ref() {
                create_gpu_pool_backing(&pool.file, pool.bytes).context("reset GPU pool window")?;
            }
            if let Some(path) = self.layout.dvm_network_shmem.as_deref() {
                create_dvm_network_shmem(path).context("reset DVM network region")?;
            }
            if let (Some(aperture), Some(disk)) = (
                self.layout.dvm_block_aperture.as_deref(),
                self.layout.dvm_block_disk.as_deref(),
            ) {
                create_dvm_block_aperture(aperture, disk, &self.config.storage_epoch_signing_key)
                    .context("reset signed DVM block region")?;
            }
            archive_recovery_log(&self.layout.debugcon_log)?;
            archive_recovery_log(&self.layout.rustos_serial_log)?;
            archive_recovery_log(&self.layout.dvm_serial_log)?;
            *rustos = spawn_rustos_guest(
                self.bins,
                self.config,
                self.layout,
                self.options,
                false,
            )?;
            self.input_doorbell
                .wait_for_exact_peer_count(1, DVM_INPUT_FIRST_PEER_TIMEOUT)
                .context("fresh RustOS guest did not reclaim the input peer")?;
            if let Some(server) = self.display_doorbell {
                server
                    .wait_for_exact_peer_count(1, DVM_DISPLAY_FIRST_PEER_TIMEOUT)
                    .context("fresh RustOS guest did not reclaim the display peer")?;
            }
            if let Some(server) = self.block_doorbell {
                server
                    .wait_for_exact_peer_count(1, DVM_BLOCK_FIRST_PEER_TIMEOUT)
                    .context("fresh RustOS guest did not reclaim the block peer")?;
            }
            wait_for_network_peers(self.network_doorbell, 1)?;
            self.expected_dvm_pid.store(0, Ordering::Release);
            let vsock_base = next_dvm_vsock_base(self.layout);
            let recovery_relay = start_dvm_input_relay(
                self.config,
                self.options.timeout,
                self.layout.guest_cid,
                vsock_base.clone(),
                Arc::clone(self.expected_dvm_pid),
                self.layout.dvm_input_doorbell.clone(),
                self.layout.dvm_input_ring.clone(),
                self.layout.dvm_control_secret.clone(),
                Arc::clone(&self.input_relay_gate),
            )
            .context("start authenticated input relay for RustOS reboot cohort")?;
            self.input_doorbell
                .wait_for_exact_peer_count(2, DVM_INPUT_FIRST_PEER_TIMEOUT)
                .context("RustOS reboot input relay did not reclaim the producer peer")?;
            *dvm = spawn_dvm_guest(
                self.bins,
                self.artifacts,
                self.layout,
                self.options,
                self.guest_display,
                self.host_render_node,
                &vsock_base,
                self.expected_dvm_pid,
                self.dvm_sidecars,
                false,
            )?;
            if let Some(server) = self.display_doorbell {
                server
                    .wait_for_exact_peer_count(2, DVM_DISPLAY_FIRST_PEER_TIMEOUT)
                    .context("restarted DVM did not reclaim the display peer")?;
            }
            if let Some(server) = self.block_doorbell {
                server
                    .wait_for_exact_peer_count(2, DVM_BLOCK_FIRST_PEER_TIMEOUT)
                    .context("restarted DVM did not reclaim the block peer")?;
            }
            wait_for_network_peers(self.network_doorbell, 2)?;
            probe = wait_for_rustos_reboot_recovery(
                rustos,
                dvm,
                self.layout,
                self.options,
                0,
                0,
                &recovery_relay,
            )?;
        }
        if self.options.recovery_probe.includes_dvm_restart() {
            let rustos_offset = runtime_log_len(&self.layout.debugcon_log)?;
            stop_guest(dvm);
            self.dvm_sidecars.stop_all();
            thread::sleep(Duration::from_millis(100));
            if let Some(server) = self.display_doorbell {
                server
                    .wait_for_exact_peer_count(1, DVM_DISPLAY_FIRST_PEER_TIMEOUT)
                    .context("display DVM peer did not retire before restart")?;
            }
            if let Some(server) = self.block_doorbell {
                server
                    .wait_for_exact_peer_count(1, DVM_BLOCK_FIRST_PEER_TIMEOUT)
                    .context("block DVM peer did not retire before restart")?;
            }
            wait_for_network_peers(self.network_doorbell, 1)?;
            let successor_block_generation = if self.options.dvm_block_shmem {
                let aperture = self
                    .layout
                    .dvm_block_aperture
                    .as_deref()
                    .context("DVM restart lost its block aperture")?;
                let disk = self
                    .layout
                    .dvm_block_disk
                    .as_deref()
                    .context("DVM restart lost its block backing disk")?;
                Some(
                    rotate_dvm_block_epoch(aperture, disk, &self.config.storage_epoch_signing_key)
                        .context("publish signed successor DVM block epoch")?,
                )
            } else {
                None
            };
            archive_recovery_log(&self.layout.dvm_serial_log)?;
            self.expected_dvm_pid.store(0, Ordering::Release);
            let vsock_base = next_dvm_vsock_base(self.layout);
            let recovery_relay = start_dvm_input_relay(
                self.config,
                self.options.timeout,
                self.layout.guest_cid,
                vsock_base.clone(),
                Arc::clone(self.expected_dvm_pid),
                self.layout.dvm_input_doorbell.clone(),
                self.layout.dvm_input_ring.clone(),
                self.layout.dvm_control_secret.clone(),
                Arc::clone(&self.input_relay_gate),
            )
            .context("start authenticated input relay for DVM restart")?;
            *dvm = spawn_dvm_guest(
                self.bins,
                self.artifacts,
                self.layout,
                self.options,
                self.guest_display,
                self.host_render_node,
                &vsock_base,
                self.expected_dvm_pid,
                self.dvm_sidecars,
                false,
            )?;
            wait_for_network_peers(self.network_doorbell, 2)?;
            probe = wait_for_dvm_restart_recovery(
                rustos,
                dvm,
                self.layout,
                self.options,
                rustos_offset,
                0,
                successor_block_generation,
                &recovery_relay,
            )?;
        }
        Ok(probe)
    }
}

fn wait_for_rustos_reboot_recovery(
    rustos: &mut Child,
    dvm: &mut Child,
    layout: &KvmLayout,
    options: &SmokeOptions,
    rustos_offset: usize,
    dvm_offset: usize,
    control_relay: &Receiver<Result<ProbeResult>>,
) -> Result<ProbeResult> {
    let deadline = Instant::now() + options.timeout;
    let mut control_ready = None;
    loop {
        check_guest_running(rustos, "fresh RustOS reboot", &layout.rustos_stderr_log)?;
        check_guest_running(
            dvm,
            "Linux DVM during RustOS reboot",
            &layout.dvm_stderr_log,
        )?;
        let rustos_log = runtime_log_suffix(&layout.debugcon_log, rustos_offset)?;
        let dvm_log = runtime_log_suffix(&layout.dvm_serial_log, dvm_offset)?;
        if runtime_stall_or_crash_observed(&rustos_log) || runtime_stall_or_crash_observed(&dvm_log)
        {
            bail!("RustOS reboot recovery observed a watchdog, stall, crash, or relay stop");
        }
        poll_input_relay(control_relay, &mut control_ready)
            .context("RustOS reboot cohort input relay")?;
        let base_ready = [
            RUSTOS_REBOOT_ENTRY_MARKER,
            RUSTOS_BOOT_MARKER,
            RUSTOS_INIT_IDENTITY_MARKER,
            RUSTOS_POST_INIT_PROVENANCE_MARKER,
        ]
        .iter()
        .all(|marker| rustos_marker_present(&rustos_log, marker));
        let smp_runtime_ready =
            smp_runtime_missing_markers(&rustos_log, options.rustos_vcpus).is_empty();
        // A fresh RustOS process has no predecessor lease to revoke or
        // "rebind". The uiserver active marker is emitted only after the new
        // kernel admits the DVM prime completion and publishes GPU readiness;
        // require the explicit offline/rebound pair only for an in-place DVM
        // restart below.
        let display_ready =
            !options.gui_dvm_surfaces || rustos_marker_present(&rustos_log, RUSTOS_GPU_ACTIVE_MARKER);
        let storage_ready = !options.dvm_block_shmem
            || (rustos_marker_present(&rustos_log, RUSTOS_DVM_BLOCK_MARKER)
                && rustos_marker_present(&rustos_log, RUSTOS_DVM_BLOCK_FIRST_COMPLETION_MARKER)
                && rustos_marker_present(&rustos_log, RUSTOS_DVM_BLOCK_E2E_MARKER));
        let desktop_ready = !options.gui_dvm_surfaces
            || !options.dvm_block_shmem
            || rustos_marker_present(&rustos_log, WAYCLICK_FIRST_FRAME_MARKER);
        let dvm_ready = options
            .expected_dvm_markers
            .iter()
            .all(|marker| dvm_log.contains(marker));
        if base_ready
            && smp_runtime_ready
            && display_ready
            && storage_ready
            && desktop_ready
            && dvm_ready
            && let Some(probe) = control_ready.as_ref()
        {
            println!("xtask: RustOS fresh-process reboot reached a full readiness epoch");
            return Ok(probe.clone());
        }
        if Instant::now() >= deadline {
            bail!(
                "RustOS fresh-process reboot did not reach full readiness within {:?}: \
                 base_ready={} display_ready={} storage_ready={} desktop_ready={} \
                 dvm_ready={} control_ready={} suffix_bytes={} offset={}",
                options.timeout,
                base_ready,
                display_ready,
                storage_ready,
                desktop_ready,
                dvm_ready,
                control_ready.is_some(),
                rustos_log.len(),
                rustos_offset,
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_dvm_restart_recovery(
    rustos: &mut Child,
    dvm: &mut Child,
    layout: &KvmLayout,
    options: &SmokeOptions,
    rustos_offset: usize,
    dvm_offset: usize,
    expected_block_generation: Option<u64>,
    control_relay: &Receiver<Result<ProbeResult>>,
) -> Result<ProbeResult> {
    let deadline = Instant::now() + options.timeout;
    let mut control_ready = None;
    loop {
        check_guest_running(
            rustos,
            "RustOS during DVM restart",
            &layout.rustos_stderr_log,
        )?;
        check_guest_running(dvm, "restarted Linux DVM", &layout.dvm_stderr_log)?;
        let rustos_log = runtime_log_suffix(&layout.debugcon_log, rustos_offset)?;
        let dvm_log = runtime_log_suffix(&layout.dvm_serial_log, dvm_offset)?;
        if runtime_stall_or_crash_observed(&rustos_log) || runtime_stall_or_crash_observed(&dvm_log)
        {
            bail!("DVM restart recovery observed a watchdog, stall, crash, or relay stop");
        }
        poll_input_relay(control_relay, &mut control_ready)
            .context("restarted DVM input relay")?;
        let dvm_ready = options
            .expected_dvm_markers
            .iter()
            .all(|marker| dvm_log.contains(marker));
        let display_ready = !options.gui_dvm_surfaces
            || (rustos_log.contains(GUI_DVM_OFFLINE_MARKER)
                && rustos_log.contains(GUI_DVM_REBOUND_MARKER));
        let storage_ready = match expected_block_generation {
            Some(generation) => {
                rustos_log.contains("dvm-block: signed transport epoch rebound generation=")
                    && verify_dvm_block_ready_generation(layout, generation).is_ok()
            }
            None => !options.dvm_block_shmem,
        };
        if dvm_ready
            && display_ready
            && storage_ready
            && let Some(probe) = control_ready
        {
            println!("xtask: Linux DVM abrupt-exit recovery reached a new authenticated epoch");
            return Ok(probe);
        }
        if Instant::now() >= deadline {
            bail!(
                "Linux DVM restart recovery did not reach a new authenticated epoch within {:?}",
                options.timeout
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn validate_kernel_stack_guard_fault_log(log: &str) -> Result<Option<String>> {
    if log.contains("Double fault:") {
        bail!("kernel stack guard fault escalated to #DF instead of reporting IST2 #PF diagnostic");
    }
    if let Some(line) = log
        .lines()
        .find(|line| line.contains("name=kernel-stack-guard-fault "))
    {
        let arg0 = line
            .split_whitespace()
            .find_map(|field| parse_hex_field(field, "arg0="))
            .with_context(|| format!("missing arg0 in milestone: {line}"))?;
        let arg1 = line
            .split_whitespace()
            .find_map(|field| parse_hex_field(field, "arg1="))
            .with_context(|| format!("missing arg1 in milestone: {line}"))?;
        let task_id = arg0 >> 32;
        let task_slot = arg0 & 0xffff_ffff;
        let active = (arg1 & 1) != 0;
        let guard_page = (arg1 & 2) != 0;
        let committed_pages = (arg1 >> 2) & 0x3fff;
        let vslot = arg1 >> 16;
        if !active || !guard_page || task_id == 0 || task_slot == 0 {
            bail!(
                "kernel stack guard-fault milestone invalid: task_id={task_id} task_slot={task_slot} vslot={vslot} active={active} guard_page={guard_page} committed_pages={committed_pages}"
            );
        }
        return Ok(Some(format!(
            "task_id={task_id} task_slot={task_slot} vslot={vslot} active={active} guard_page={guard_page} committed_pages={committed_pages}"
        )));
    }
    let Some(line) = log
        .lines()
        .find(|line| line.contains("Kernel stack guard/page fault:"))
    else {
        return Ok(None);
    };
    for required in ["active=true", "guard_page=true", "task_id=", "task_slot=", "vslot="] {
        if !line.contains(required) {
            bail!("kernel stack guard-fault diagnostic missing {required}: {line}");
        }
    }
    if line.contains("task_id=0 ") || line.contains("task_slot=0 ") {
        bail!("kernel stack guard-fault diagnostic did not identify a dynamic task: {line}");
    }
    Ok(Some(line.trim().to_owned()))
}

fn dvm_vcpu_count() -> u32 {
    std::env::var("KVM_DVM_VCPUS")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|count| (2..=8).contains(count))
        .unwrap_or(4)
}

fn parse_cpu_list(spec: &str) -> Vec<u32> {
    let mut cpus = Vec::new();
    for part in spec.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            if let (Ok(s), Ok(e)) = (start.trim().parse::<u32>(), end.trim().parse::<u32>()) {
                if s <= e {
                    cpus.extend(s..=e);
                }
            }
        } else if let Ok(cpu) = part.parse::<u32>() {
            cpus.push(cpu);
        }
    }
    cpus.sort_unstable();
    cpus.dedup();
    cpus
}

fn host_cpu_cores_from_sysfs() -> Vec<Vec<u32>> {
    let online = fs::read_to_string("/sys/devices/system/cpu/online")
        .ok()
        .map(|s| parse_cpu_list(&s))
        .filter(|list| !list.is_empty())
        .unwrap_or_default();
    let mut seen = std::collections::BTreeSet::new();
    let mut cores = Vec::new();
    for cpu in &online {
        if !seen.insert(*cpu) {
            continue;
        }
        let sib_path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
        let mut group = fs::read_to_string(&sib_path)
            .ok()
            .map(|s| parse_cpu_list(&s))
            .unwrap_or_default();
        group.retain(|c| online.binary_search(c).is_ok());
        if group.is_empty() {
            group.push(*cpu);
        }
        for c in &group {
            seen.insert(*c);
        }
        cores.push(group);
    }
    cores.sort_by_key(|g| g[0]);
    cores
}

fn format_ch_affinity(host_cpus: &[u32]) -> String {
    let entries: Vec<String> = host_cpus
        .iter()
        .enumerate()
        .map(|(vcpu, host)| format!("{vcpu}@[{host}]"))
        .collect();
    format!("[{}]", entries.join(","))
}

/// Computes non-overlapping Cloud Hypervisor vCPU affinity maps for RustOS and
/// the Linux DVM so vCPUs stop migrating across L2 caches and SMT siblings
/// stop needlessly waking RustOS core 0 (BSP) out of CC6/C3.
fn compute_vcpu_affinity_plan(
    cores: &[Vec<u32>],
    rustos_vcpus: usize,
    dvm_vcpus: usize,
) -> Option<(String, String)> {
    if rustos_vcpus == 0 || dvm_vcpus == 0 {
        return None;
    }
    let total_logical: usize = cores.iter().map(Vec::len).sum();
    if total_logical < rustos_vcpus + dvm_vcpus {
        return None;
    }
    let mut rustos_hosts = Vec::with_capacity(rustos_vcpus);
    let mut used = std::collections::BTreeSet::new();
    for core in cores {
        if rustos_hosts.len() == rustos_vcpus {
            break;
        }
        rustos_hosts.push(core[0]);
        used.insert(core[0]);
    }
    if rustos_hosts.len() < rustos_vcpus {
        for core in cores {
            for &cpu in core.iter().skip(1) {
                if rustos_hosts.len() == rustos_vcpus {
                    break;
                }
                if used.insert(cpu) {
                    rustos_hosts.push(cpu);
                }
            }
        }
    }
    let mut dvm_hosts = Vec::with_capacity(dvm_vcpus);
    // Prefer completely idle physical cores first; otherwise place DVM on the
    // highest-numbered cores' SMT siblings so RustOS BSP/core 0 stays isolated.
    for core in cores {
        if dvm_hosts.len() == dvm_vcpus {
            break;
        }
        if used.insert(core[0]) {
            dvm_hosts.push(core[0]);
        }
    }
    if dvm_hosts.len() < dvm_vcpus {
        let mut high_siblings = Vec::new();
        for core in cores.iter().rev() {
            for &cpu in core.iter().skip(1) {
                if high_siblings.len() + dvm_hosts.len() == dvm_vcpus {
                    break;
                }
                if used.insert(cpu) {
                    high_siblings.push(cpu);
                }
            }
        }
        high_siblings.sort_unstable();
        dvm_hosts.extend(high_siblings);
    }
    if rustos_hosts.len() != rustos_vcpus || dvm_hosts.len() != dvm_vcpus {
        return None;
    }
    Some((format_ch_affinity(&rustos_hosts), format_ch_affinity(&dvm_hosts)))
}

fn auto_vcpu_affinity_args(rustos_vcpus: u8, dvm_vcpus: u32) -> Option<(String, String)> {
    if std::env::var("KVM_VCPU_AFFINITY").as_deref() != Ok("auto") {
        return None;
    }
    let cores = host_cpu_cores_from_sysfs();
    compute_vcpu_affinity_plan(&cores, usize::from(rustos_vcpus), dvm_vcpus as usize)
}

#[cfg(test)]
mod input_relay_tests {
    use super::*;

    fn probe() -> ProbeResult {
        ProbeResult {
            peer_cid: MIN_DVM_GUEST_CID,
            inventory_count: 1,
            driver_inventory: rustos_driver_domain_host::DvmDriverInventory {
                virtio_net_bound: false,
                virtio_gpu_bound: false,
                display_driver_bound: false,
                display_relay_ready: false,
            },
            display_evidence: None,
            block_evidence: None,
        }
    }

    #[test]
    fn queued_relay_failure_cannot_hide_behind_readiness() {
        let (sender, receiver) = mpsc::sync_channel(2);
        sender.send(Ok(probe())).unwrap();
        sender
            .send(Err(anyhow::anyhow!("stream disconnected")))
            .unwrap();
        let error = poll_input_relay(&receiver, &mut None).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "Linux DVM input relay failed after readiness: stream disconnected"
        );
    }

    #[test]
    fn relay_readiness_is_retained_while_waiting_for_guest_markers() {
        let (sender, receiver) = mpsc::sync_channel(2);
        let mut ready = None;
        poll_input_relay(&receiver, &mut ready).unwrap();
        assert!(ready.is_none());
        sender.send(Ok(probe())).unwrap();
        poll_input_relay(&receiver, &mut ready).unwrap();
        assert_eq!(ready, Some(probe()));
        poll_input_relay(&receiver, &mut ready).unwrap();
        assert_eq!(ready, Some(probe()));
        sender.send(Err(anyhow::anyhow!("later failure"))).unwrap();
        assert!(poll_input_relay(&receiver, &mut ready).is_err());
    }

    #[test]
    fn relay_rejects_duplicate_readiness_in_the_same_poll() {
        let (sender, receiver) = mpsc::sync_channel(2);
        sender.send(Ok(probe())).unwrap();
        sender.send(Ok(probe())).unwrap();
        let error = poll_input_relay(&receiver, &mut None).unwrap_err();
        assert!(error.to_string().contains("readiness more than once"));
    }

    #[test]
    fn relay_failure_or_disconnect_before_authentication_is_not_readiness() {
        let (sender, receiver) = mpsc::sync_channel(2);
        sender
            .send(Err(anyhow::anyhow!("authentication failed")))
            .unwrap();
        let error = poll_input_relay(&receiver, &mut None).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "Linux DVM input relay failed before readiness: authentication failed"
        );
        drop(sender);
        assert!(poll_input_relay(&receiver, &mut None).is_err());
    }

    #[test]
    fn vcpu_affinity_plan_isolates_rustos_primaries_and_keeps_dvm_off_bsp() {
        // 8-core / 16-thread Zen 4 topology (Zephyrus G14)
        let zen4_8c16t: Vec<Vec<u32>> = (0..8).map(|c| vec![c, c + 8]).collect();
        let (rustos, dvm) = compute_vcpu_affinity_plan(&zen4_8c16t, 8, 4).unwrap();
        assert_eq!(
            rustos,
            "[0@[0],1@[1],2@[2],3@[3],4@[4],5@[5],6@[6],7@[7]]"
        );
        assert_eq!(dvm, "[0@[12],1@[13],2@[14],3@[15]]");

        // 12-core / 24-thread machine gives RustOS and DVM disjoint physical cores
        let cores_12c: Vec<Vec<u32>> = (0..12).map(|c| vec![c, c + 12]).collect();
        let (rustos, dvm) = compute_vcpu_affinity_plan(&cores_12c, 8, 4).unwrap();
        assert_eq!(
            rustos,
            "[0@[0],1@[1],2@[2],3@[3],4@[4],5@[5],6@[6],7@[7]]"
        );
        assert_eq!(dvm, "[0@[8],1@[9],2@[10],3@[11]]");

        // Small nested VM skips pinning instead of oversubscribing
        let nested_4c: Vec<Vec<u32>> = (0..4).map(|c| vec![c]).collect();
        assert!(compute_vcpu_affinity_plan(&nested_4c, 2, 4).is_none());
        let nested_6c: Vec<Vec<u32>> = (0..6).map(|c| vec![c]).collect();
        let (rustos, dvm) = compute_vcpu_affinity_plan(&nested_6c, 2, 4).unwrap();
        assert_eq!(rustos, "[0@[0],1@[1]]");
        assert_eq!(dvm, "[0@[2],1@[3],2@[4],3@[5]]");
    }

    #[test]
    fn parse_cpu_list_handles_ranges_and_commas() {
        assert_eq!(parse_cpu_list("0,8\n"), vec![0, 8]);
        assert_eq!(parse_cpu_list("0-3,6-7"), vec![0, 1, 2, 3, 6, 7]);
    }
}
