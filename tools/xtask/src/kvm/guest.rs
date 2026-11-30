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
    qemu: &Path,
    config: &Config,
    artifacts: &DvmArtifacts,
    layout: &KvmLayout,
    options: &SmokeOptions,
    guest_display: GuestDisplay,
    host_render_node: Option<&Path>,
    display_doorbell: Option<&IvshmemDoorbellServer>,
    block_doorbell: Option<&IvshmemDoorbellServer>,
    network_doorbell: Option<&IvshmemDoorbellServer>,
    input_doorbell: &IvshmemDoorbellServer,
    input_relay_gate: Arc<AtomicBool>,
) -> Result<(Child, Child)> {
    let rustos = spawn_rustos_guest(
        qemu,
        config,
        layout,
        options.rustos_vcpus,
        smp_formal_profile(options),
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

    let dvm = match spawn_dvm_guest(
        qemu,
        artifacts,
        layout,
        options,
        guest_display,
        host_render_node,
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

/// RustOS guest RAM. The default is the documented 2 GiB profile; a larger
/// `KVM_RUSTOS_MEMORY_MIB` (>= 2048) is for measuring workloads, such as Chrome,
/// that exhaust it. `maxmem` stays 1 GiB above the initial size.
fn rustos_guest_memory_mib() -> Result<u64> {
    match std::env::var("KVM_RUSTOS_MEMORY_MIB") {
        Err(_) => Ok(DEFAULT_GUEST_MIB),
        Ok(text) => text
            .parse::<u64>()
            .ok()
            .filter(|mib| (DEFAULT_GUEST_MIB..=32 * 1024).contains(mib))
            .with_context(|| {
                format!("KVM_RUSTOS_MEMORY_MIB={text:?} must be an integer in 2048..=32768")
            }),
    }
}

const DEFAULT_GUEST_MIB: u64 = 2048;

/// Guest-physical address where QEMU's q35 machine places the virtio-pmem
/// windows for a guest with `ram_mib` of RAM: RAM above 2 GiB moves above 4 GiB
/// once the guest is 2816 MiB or larger, and the device-memory region follows
/// the end of RAM (`driver_domain_protocol::dvm_pmem_base`, the same rule the
/// RustOS kernel applies to its own RAM top).
fn dvm_pmem_base_for(ram_mib: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    let ram = ram_mib * MIB;
    let ram_top = if ram >= 0xb000_0000 { 4 * GIB + (ram - 2 * GIB) } else { ram };
    driver_domain_protocol::dvm_pmem_base(ram_top).expect("RAM size is range-checked")
}

fn spawn_rustos_guest(
    qemu: &Path,
    config: &Config,
    layout: &KvmLayout,
    rustos_vcpus: u8,
    evidence_profile: &'static str,
    append_logs: bool,
) -> Result<Child> {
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
    if layout.rustos_monitor.exists() {
        fs::remove_file(&layout.rustos_monitor).with_context(|| {
            format!(
                "remove stale RustOS monitor before reboot {}",
                layout.rustos_monitor.display()
            )
        })?;
    }
    let rustos_ram_mib = rustos_guest_memory_mib()?;
    let mut rustos_command = Command::new(qemu);
    rustos_command
        .arg("-name")
        .arg("rustos-kvm")
        .args([
            "-machine",
            "q35,accel=kvm,hpet=on",
            "-cpu",
            RUSTOS_DVM_KVM_CPU,
            "-m",
        ])
        .arg(format!("{rustos_ram_mib}M,maxmem={}M,slots=2", rustos_ram_mib + 1024))
        .arg("-smp")
        // The readiness contract above refuses a requested topology until all
        // AP scheduler, syscall, lifetime, IPI, TLB, futex, and timer
        // prerequisites are explicit. Runtime qualification remains separate.
        .arg(rustos_vcpus.to_string())
        .arg("-bios")
        .arg(&config.ovmf_path)
        .arg("-drive")
        .arg(format!(
            "file={},format=raw,if=ide",
            layout.runtime_disk.display()
        ))
        // Keep the smoke headless. The normal topology exposes a direct
        // virtio-gpu test device; the DVM-display topology gets a separately
        // initialized, fixed-layout ivshmem aperture below.
        .args([
            "-display",
            "none",
            "-vga",
            "none",
            "-nic",
            "none",
            "-no-reboot",
            "-no-shutdown",
            "-snapshot",
        ])
        .arg("-chardev")
        .arg(format!(
            "file,id=debugcon,path={},append={}",
            layout.debugcon_log.display(),
            if append_logs { "on" } else { "off" },
        ))
        .arg("-device")
        .arg("isa-debugcon,iobase=0xe9,chardev=debugcon")
        .arg("-chardev")
        .arg(format!(
            "file,id=serial,path={},append={}",
            layout.rustos_serial_log.display(),
            if append_logs { "on" } else { "off" },
        ))
        .args(["-serial", "chardev:serial"])
        .arg("-monitor")
        .arg(format!(
            "unix:{},server,nowait",
            layout.rustos_monitor.display()
        ));
    if std::env::var_os("RUSTOS_KVM_QEMU_INT_TRACE").as_deref() == Some(std::ffi::OsStr::new("1")) {
        rustos_command
            .args(["-d", "int,cpu_reset"])
            .arg("-D")
            .arg(
                layout
                    .rustos_serial_log
                    .with_file_name("rustos-qemu-int.log"),
            )
            .args([
                "-trace",
                "enable=kvm_run_exit",
                "-trace",
                "enable=kvm_run_exit_system_event",
            ]);
    }
    append_dvm_input_doorbell(&mut rustos_command, &layout.dvm_input_doorbell);
    if let Some(doorbell) = layout.dvm_display_doorbell.as_deref() {
        append_dvm_display_doorbell(&mut rustos_command, doorbell);
        append_dvm_display_pixels(
            &mut rustos_command,
            layout
                .gui_dvm_pixels
                .as_deref()
                .context("GUI-DVM control exists without a pixel backend")?,
            false,
            rustos_ram_mib,
        );
        append_dvm_app_buffer_aperture(
            &mut rustos_command,
            layout.gui_dvm_app_buffers.as_deref().context("GUI-DVM app-buffer backend missing")?,
            true,
            rustos_ram_mib,
        );
    } else {
        rustos_command.arg("-device").arg(format!(
            "virtio-gpu-pci,id=rustos-virtio-gpu,xres={},yres={}",
            layout.display_geometry.width, layout.display_geometry.height
        ));
    }
    append_dvm_network_ivshmem(&mut rustos_command, layout);
    if let Some(doorbell) = layout.dvm_block_doorbell.as_deref() {
        append_dvm_block_doorbell(&mut rustos_command, doorbell);
    }
    append_fault_injection(config, &mut rustos_command);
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
        .context("failed to start RustOS QEMU/KVM guest")
}

fn spawn_dvm_guest(
    qemu: &Path,
    artifacts: &DvmArtifacts,
    layout: &KvmLayout,
    options: &SmokeOptions,
    guest_display: GuestDisplay,
    host_render_node: Option<&Path>,
    append_logs: bool,
) -> Result<Child> {
    let mut dvm_command = Command::new(qemu);
    let dvm_append = if options.exercise_input {
        format!(
            "console=ttyS0 preempt=full rustos.dvm.input-selftest=1 rustos.dvm.display-width={} rustos.dvm.display-height={}",
            layout.display_geometry.width, layout.display_geometry.height
        )
    } else {
        format!(
            "console=ttyS0 preempt=full rustos.dvm.display-width={} rustos.dvm.display-height={}",
            layout.display_geometry.width, layout.display_geometry.height
        )
    };
    if layout.dvm_monitor.exists() {
        fs::remove_file(&layout.dvm_monitor).with_context(|| {
            format!(
                "remove stale DVM QEMU monitor socket {}",
                layout.dvm_monitor.display()
            )
        })?;
    }
    let dvm_display = qemu_display_backend(guest_display, host_render_node, options.fit_host_window)?;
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
    dvm_command
        .arg("-name")
        .arg("rustos-linux-dvm-kvm")
        .args([
            "-machine",
            dvm_machine(),
            "-cpu",
            "host",
            "-m",
            DVM_GUEST_MEMORY,
            "-smp",
            "2",
        ])
        .arg("-kernel")
        .arg(&artifacts.kernel)
        .arg("-initrd")
        .arg(&artifacts.rootfs)
        .args([
            "-append",
            &dvm_append,
            "-display",
            &dvm_display,
            "-vga",
            "none",
            "-no-reboot",
        ])
        .arg("-chardev")
        .arg(format!(
            "file,id=serial,path={},append={}",
            layout.dvm_serial_log.display(),
            if append_logs { "on" } else { "off" },
        ))
        .args(["-serial", "chardev:serial"])
        .arg("-monitor")
        .arg(format!("unix:{},server,nowait", layout.dvm_monitor.display()))
        .arg("-device")
        .arg(format!("vhost-vsock-pci,guest-cid={}", layout.guest_cid))
        .arg("-fw_cfg")
        .arg(format!(
            "name=opt/rustos/dvm-control-secret,file={}",
            layout.dvm_control_secret.display()
        ));
    append_dvm_network_device(&mut dvm_command, guest_display);
    if !append_dvm_virtual_gpu(&mut dvm_command, guest_display, layout.display_geometry) {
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
    if let Some(bdf) = options.physical_usb_bdf.as_deref() {
        // The DVM agent relays the first keyboard and pointer by evdev
        // capability. Omit the virtual pair so only the assigned physical USB
        // controller can supply them.
        append_physical_usb(&mut dvm_command, &canonical_pci_bdf(bdf)?);
    } else {
        append_dvm_input_devices(&mut dvm_command, guest_display);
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
        append_dvm_display_doorbell(&mut dvm_command, doorbell);
        append_dvm_display_pixels(
            &mut dvm_command,
            layout
                .gui_dvm_pixels
                .as_deref()
                .context("GUI-DVM control exists without a pixel backend")?,
            true,
            DEFAULT_GUEST_MIB,
        );
        append_dvm_app_buffer_aperture(
            &mut dvm_command,
            layout.gui_dvm_app_buffers.as_deref().context("GUI-DVM app-buffer backend missing")?,
            false,
            DEFAULT_GUEST_MIB,
        );
    }
    append_dvm_network_ivshmem(&mut dvm_command, layout);
    if let Some(doorbell) = layout.dvm_block_doorbell.as_deref() {
        append_dvm_block_doorbell(&mut dvm_command, doorbell);
        let disk = layout
            .dvm_block_disk
            .as_deref()
            .context("DVM block aperture exists without a private backing disk")?;
        if layout.writable_storage {
            append_dvm_writable_virtual_storage(&mut dvm_command, disk);
        } else {
            append_dvm_virtual_storage(&mut dvm_command, disk);
        }
    }
    dvm_command
        .spawn()
        .context("failed to start Linux DVM QEMU/KVM guest")
}

fn append_dvm_input_doorbell(command: &mut Command, socket_path: &Path) {
    command
        .arg("-chardev")
        .arg(format!(
            "socket,id=dvm-input-doorbell,path={}",
            socket_path.display(),
        ))
        .arg("-device")
        .arg("ivshmem-doorbell,vectors=1,chardev=dvm-input-doorbell");
}

fn append_dvm_display_doorbell(command: &mut Command, socket_path: &Path) {
    command
        .arg("-chardev")
        .arg(format!(
            "socket,id=dvm-display-doorbell,path={}",
            socket_path.display(),
        ))
        .arg("-device")
        .arg("ivshmem-doorbell,vectors=2,chardev=dvm-display-doorbell");
}

fn append_dvm_block_doorbell(command: &mut Command, socket_path: &Path) {
    command
        .arg("-chardev")
        .arg(format!(
            "socket,id=dvm-block-doorbell,path={}",
            socket_path.display(),
        ))
        .arg("-device")
        .arg("ivshmem-doorbell,vectors=1,chardev=dvm-block-doorbell");
}

/// The storage DVM's virtual disk frontend: one paravirtual `virtio-blk-pci`
/// function, which is the DVM's only admitted storage controller, presenting
/// exactly the declared storage geometry (`DVM_STORAGE_*_BLOCK_BYTES`) that the
/// signed transport header carries. virtio-blk keeps up to a queue's worth of
/// commands in flight, unlike the former emulated ATAPI frontend that executed
/// one command at a time. The Linux relay classifies the function from the
/// guest kernel's own PCI/virtio identity and reads the geometry back from the
/// kernel, so nothing in the relay or RustOS depends on this harness choice.
fn dvm_storage_device_arg() -> String {
    format!(
        "virtio-blk-pci,drive=dvm-storage-disk,id=dvm-storage-disk-device,logical_block_size={DVM_STORAGE_LOGICAL_BLOCK_BYTES},physical_block_size={DVM_STORAGE_PHYSICAL_BLOCK_BYTES}"
    )
}

fn append_dvm_virtual_storage(command: &mut Command, disk: &Path) {
    command
        .arg("-drive")
        // `readonly=on` is the L0 end of read-only enforcement: QEMU opens the
        // backing file read-only and virtio-blk advertises VIRTIO_BLK_F_RO, so
        // Linux marks the disk read-only (`BLKROGET`). The signed header's
        // READ_ONLY flag must agree, and the relay then never opens the device
        // writable and refuses every mutation request.
        .arg(format!(
            "file={},format=raw,if=none,id=dvm-storage-disk,cache=none,aio=threads,readonly=on",
            disk.display()
        ))
        .arg("-device")
        .arg(dvm_storage_device_arg());
}

fn append_dvm_display_pixels(command: &mut Command, path: &Path, read_only: bool, guest_mib: u64) {
    let mut backend = format!(
        "memory-backend-file,id=dvm-display-pixels,mem-path={},size={},share=on",
        path.display(),
        DVM_DISPLAY_REGION_BYTES
    );
    if read_only {
        backend.push_str(",readonly=on,rom=on");
    } else {
        // Fault every tmpfs page before the VFIO device is attached in the
        // second QEMU process. IOMMUFD must never discover an unpinnable or
        // unpopulated source aperture only after device activation.
        backend.push_str(",prealloc=on");
    }
    command
        .arg("-object")
        .arg(backend)
        .arg("-device")
        .arg(format!(
            "virtio-pmem-pci,id=dvm-display-pmem,memdev=dvm-display-pixels,memaddr={}",
            dvm_pmem_base_for(guest_mib)
        ));
}

fn append_dvm_writable_virtual_storage(command: &mut Command, disk: &Path) {
    command
        .arg("-drive")
        .arg(format!(
            "file={},format=raw,if=none,id=dvm-storage-disk,cache=none,aio=threads",
            disk.display()
        ))
        .arg("-device")
        .arg(dvm_storage_device_arg());
}

/// Both guests need write access; only the first QEMU preallocates the backing.
fn append_dvm_app_buffer_aperture(command: &mut Command, path: &Path, prealloc: bool, guest_mib: u64) {
    let mut backend = format!(
        "memory-backend-file,id=dvm-app-buffers,mem-path={},size={},share=on",
        path.display(), DVM_APP_BUFFER_REGION_BYTES
    );
    if prealloc { backend.push_str(",prealloc=on"); }
    command.arg("-object").arg(backend).arg("-device").arg(format!(
        "virtio-pmem-pci,id=dvm-app-buffer-pmem,memdev=dvm-app-buffers,memaddr={}",
        driver_domain_protocol::dvm_app_buffer_phys_addr(dvm_pmem_base_for(guest_mib))
            .expect("RAM size is range-checked")
    ));
}

/// Add an already-bound device from the sealed physical-GPU profile registry.
///
/// QEMU 11.0 exposes each mmap-able VFIO PCI BAR through the kernel's
/// VFIO_DEVICE_FEATURE_DMA_BUF API before IOMMUFD maps it. Keep BAR mmap enabled:
/// `x-no-mmap=on` bypasses that API, falls back to slow MMIO, and recreates the
/// unsupported PCI-BAR mapping that caused QEMU 10.2.1 to abort before DVM boot.
fn append_physical_usb(command: &mut Command, bdf: &str) {
    // A separate IOAS keeps this lab attachment independent of the GPU path.
    command
        .args(["-object", "iommufd,id=iommufd-usb"])
        .arg("-device")
        .arg(format!("vfio-pci,host={bdf},iommufd=iommufd-usb"));
}

fn append_physical_gpu(
    command: &mut Command,
    profile: PhysicalGpuProfile,
    bdf: &str,
    firmware: &Path,
) {
    command.args(["-object", "iommufd,id=iommufd0"]);
    match profile.firmware_kind {
        PhysicalGpuFirmwareKind::AmdVfct => {
            command
                .arg("-acpitable")
                .arg(format!("file={}", firmware.display()));
        }
    }
    command
        .args(["-trace", "enable=vfio_listener_region_add_ram"])
        .args(["-trace", "enable=iommufd_backend_map_dma"])
        .args(["-trace", "enable=iommufd_backend_map_file_dma"])
        .args(["-trace", "enable=vfio_region_dmabuf"])
        .arg("-device")
        .arg(format!(
            "vfio-pci,host={bdf},iommufd=iommufd0,addr={},rombar=0",
            profile.guest_address
        ));
}

fn append_dvm_network_ivshmem(command: &mut Command, layout: &KvmLayout) {
    if let Some(path) = layout.dvm_network_doorbell.as_deref() {
        command
            .arg("-chardev")
            .arg(format!("socket,id=dvm-network-doorbell,path={}", path.display()))
            .arg("-device")
            .arg("ivshmem-doorbell,vectors=1,chardev=dvm-network-doorbell");
    } else if let Some(path) = layout.dvm_network_shmem.as_deref() {
        command
            .arg("-object")
            .arg(format!(
                "memory-backend-file,id=dvm-network-shm,mem-path={},size={},share=on",
                path.display(), DVM_NET_REGION_BYTES
            ))
            .arg("-device")
            .arg("ivshmem-plain,memdev=dvm-network-shm");
    }
}

fn wait_for_network_peers(server: Option<&IvshmemDoorbellServer>, peers: usize) -> Result<()> {
    if let Some(server) = server {
        server.wait_for_exact_peer_count(peers, DVM_BLOCK_FIRST_PEER_TIMEOUT)
            .with_context(|| format!("network doorbell did not reach {peers} fixed peers"))?;
    }
    Ok(())
}

fn append_fault_injection(config: &Config, command: &mut Command) {
    if !config.project.fault_injection.enabled {
        return;
    }
    // QEMU option values separate on ',' and escape it by doubling.
    let payload = config.project.fault_injection.rules.join(";").replace(',', ",,");
    if !payload.is_empty() {
        command
            .arg("-fw_cfg")
            .arg(format!("name=opt/rustos/fault-injection,string={payload}"));
    }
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
        let dvm_runtime_ready = !runtime_stall_or_crash_observed(&dvm_log);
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
        if rustos_ready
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
                    .then(|| app_dmabuf_probe_failure(&rustos_log))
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
    if runtime_stall_or_crash_observed(dvm_log) {
        return Some(format!("Linux DVM: {}", runtime_failure_detail(dvm_log)));
    }
    if let Some(failure) = launch_desktop_failure(rustos_log) {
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
    qemu: &'a Path,
    config: &'a Config,
    artifacts: &'a DvmArtifacts,
    layout: &'a KvmLayout,
    options: &'a SmokeOptions,
    guest_display: GuestDisplay,
    host_render_node: Option<&'a Path>,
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
            // QEMU's file chardev does not preserve append semantics uniformly
            // across supported distro builds. Give a fresh guest a fresh
            // capture and archive the predecessor instead of using a byte
            // offset that may point into a rewritten file.
            archive_recovery_log(&self.layout.debugcon_log)?;
            archive_recovery_log(&self.layout.rustos_serial_log)?;
            archive_recovery_log(&self.layout.dvm_serial_log)?;
            *rustos = spawn_rustos_guest(
                self.qemu,
                self.config,
                self.layout,
                self.options.rustos_vcpus,
                smp_formal_profile(self.options),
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
            let recovery_relay = start_dvm_input_relay(
                self.config,
                self.options.timeout,
                self.layout.guest_cid,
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
                self.qemu,
                self.artifacts,
                self.layout,
                self.options,
                self.guest_display,
                self.host_render_node,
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
            let recovery_relay = start_dvm_input_relay(
                self.config,
                self.options.timeout,
                self.layout.guest_cid,
                self.layout.dvm_input_doorbell.clone(),
                self.layout.dvm_input_ring.clone(),
                self.layout.dvm_control_secret.clone(),
                Arc::clone(&self.input_relay_gate),
            )
            .context("start authenticated input relay for DVM restart")?;
            *dvm = spawn_dvm_guest(
                self.qemu,
                self.artifacts,
                self.layout,
                self.options,
                self.guest_display,
                self.host_render_node,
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
            !options.gui_dvm_surfaces || rustos_log.contains(RUSTOS_GPU_ACTIVE_MARKER);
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
}
