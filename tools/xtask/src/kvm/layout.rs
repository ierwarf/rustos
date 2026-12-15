// SPDX-License-Identifier: MIT

fn private_ui_profile_requested(options: &SmokeOptions) -> bool {
    options.min_ui_fps.is_some()
        || options.chrome_4k_probe.is_some()
        || options.ipcbench_probe.as_deref() == Some("core_gui")
}

#[cfg(test)]
mod input_completion_bench_tests {
    use super::*;

    #[test]
    fn only_ui_measurement_lanes_request_ui_profile() {
        for (probe, expected) in [("core_gui", true), ("core_state", false), ("core_gui_extra", false)] {
            let options = parse_smoke_options(["--ipcbench-probe", probe].map(str::to_owned).into_iter()).unwrap();
            assert_eq!(private_ui_profile_requested(&options), expected);
        }
        let options = parse_smoke_options(std::iter::empty()).unwrap();
        assert!(!private_ui_profile_requested(&options));
        let options = parse_smoke_options(["--chrome-4k-probe", "local.webm", "--os-disk", "os.img"].map(str::to_owned).into_iter()).unwrap();
        assert!(private_ui_profile_requested(&options));
    }
}

fn prepare_layout(config: &Config, options: &SmokeOptions, dvm_tcp_peer: Option<(u16, u64)>) -> Result<KvmLayout> {
    let dvm_ram_mib = dvm_guest_memory_mib(options)?;
    for (what, image) in [
        ("ESP disk", &config.esp_disk_image),
        ("system disk", &config.system_disk_image),
    ] {
        if !image.is_file() {
            bail!(
                "missing RustOS {what} {}; run `cargo xtask build` first",
                image.display()
            );
        }
    }
    if !config.cloud_hypervisor_firmware.is_file() {
        bail!(
            "missing Cloud Hypervisor firmware {}; run `tools/build-cloud-hypervisor.sh`",
            config.cloud_hypervisor_firmware.display()
        );
    }

    let run_dir = config.build_dir.join("kvm");
    // Every Cloud Hypervisor option below embeds paths under these roots;
    // option delimiters would split the option value and inject properties.
    for path in [
        &run_dir,
        &config.esp_disk_image,
        &config.system_disk_image,
        &config.cloud_hypervisor_firmware,
        &config.cloud_hypervisor_bin,
    ] {
        ch_option_path(path).with_context(|| {
            format!("KVM path contains an unsupported option delimiter: {}", path.display())
        })?;
    }
    fs::create_dir_all(&run_dir)?;
    fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).with_context(|| {
        format!(
            "restrict KVM runtime directory permissions {}",
            run_dir.display()
        )
    })?;
    // The RustOS VM boots the ESP disk and the system disk read-only and never
    // changes either. Everything a run may change lives on the OS disk, which
    // only the storage DVM attaches: a private per-run image, or the user's
    // `--os-disk`. Proof options that patch private contracts write them into
    // the OS disk's system partition, which the next run rewrites.
    let needs_private_contracts = options.min_ui_fps.is_some()
        || options.exercise_network
        || options.smp_ring3_qualification
        || options.ipcbench_probe.is_some()
        || options.oom_hog
        || options.proc_stress
        || options.local_fd_probe
        || options.virtgpu_render_probe
        || options.gpu_pool_probe
        || options.chrome_compat_probe
        || options.fault_probe
        || options.library_map_probe
        || options.app_dmabuf_probe
        || options.mmap_cost_probe
        || options.release_stage_probe
        || options.launch_desktop.is_some();
    if let Some(id) = options.launch_desktop.as_deref() {
        // Refuse an unknown id before spending a boot on it.
        validate_launch_desktop_registered(
            &config.image_dir.join("usr/share/applications"),
            id,
            options.os_disk.is_some(),
        )?;
    }
    if needs_private_contracts && !options.dvm_block_shmem {
        bail!("private KVM contracts live on the OS disk and need --dvm-block-shmem");
    }
    // Any physical VFIO device makes QEMU map every file-backed guest memory
    // region into its IOMMUFD IOAS, which write-pins it, so those backings must
    // be on tmpfs whether the device is a GPU surface or a USB controller.
    let display_backing_dir =
        if options.gui_dvm_surfaces || options.physical_usb_bdf.is_some() {
            Some(create_dma_pinnable_display_directory()?)
        } else {
            None
        };
    let display_geometry = DisplayGeometry::detect_host();
    let gui_dvm_surfaces = if let Some(directory) = display_backing_dir
        .as_ref()
        .filter(|_| options.gui_dvm_surfaces)
    {
        // A physical VFIO device causes QEMU to map every guest RAM section
        // into its IOMMUFD IOAS. Keep the writable ivshmem BAR on tmpfs: a
        // regular build-directory file cannot be write-pinned by MAP_FILE.
        let path = directory.path().join("dvm-display.ivshmem");
        create_gui_dvm_surfaces(&path, display_geometry)?;
        Some(path)
    } else {
        None
    };
    let gui_dvm_pixels = if let Some(directory) = display_backing_dir
        .as_ref()
        .filter(|_| options.gui_dvm_surfaces)
    {
        let path = directory.path().join("dvm-display.pmem");
        create_gui_dvm_surfaces(&path, display_geometry)?;
        Some(path)
    } else {
        None
    };
    let gui_dvm_app_buffers = if let Some(directory) = display_backing_dir
        .as_ref()
        .filter(|_| options.gui_dvm_surfaces)
    {
        let path = directory.path().join("dvm-app-buffers.pmem");
        create_dvm_app_buffer_aperture(&path)?;
        Some(path)
    } else {
        None
    };
    // The A0v GPU pool: one tmpfs file mapped by RustOS as a virtio-pmem window
    // and by the DVM as its NUMA node 1 memory zone (docs/ai/chrome-gpu-a0v-pool-window.md).
    let gpu_pool = if options.gpu_pool_probe {
        let directory = display_backing_dir
            .as_ref()
            .context("--gpu-pool-probe lost its tmpfs backing directory")?;
        let bytes = options.gpu_pool_mib.context("--gpu-pool-probe has no resolved pool size")? * GPU_POOL_MIB_BYTES;
        let file = directory.path().join("gpu-pool.pmem");
        create_gpu_pool_backing(&file, bytes)?;
        Some(GpuPoolLayout { file, bytes })
    } else {
        None
    };
    let dvm_display_doorbell = gui_dvm_surfaces
        .as_ref()
        .map(|_| run_dir.join("dvm-display-doorbell.sock"));
    // The network and block apertures stay beside the run unless a physical USB
    // controller is attached, which requires pinnable tmpfs backings.
    let shmem_dir = dvm_shmem_backing_dir(
        display_backing_dir.as_ref().map(TempDir::path),
        options.physical_usb_bdf.is_some(),
        &run_dir,
    );
    let (dvm_network_shmem, dvm_network_doorbell) = if options.dvm_network_shmem {
        let path = shmem_dir.join("dvm-network.ivshmem");
        create_dvm_network_shmem(&path)?;
        // Event-driven by default: a polling-only attachment bounds every
        // packet round trip by netd's 10 ms cadence. `0` keeps the polling
        // transport as the explicit control.
        let doorbell = match std::env::var("KVM_DVM_NETWORK_DOORBELL") {
            Ok(value) if value == "0" => None,
            Ok(value) if value == "1" => Some(run_dir.join("dvm-network-doorbell.sock")),
            Err(std::env::VarError::NotPresent) => Some(run_dir.join("dvm-network-doorbell.sock")),
            _ => bail!("KVM_DVM_NETWORK_DOORBELL must be 0 or 1"),
        };
        (Some(path), doorbell)
    } else {
        (None, None)
    };
    let (dvm_gpu_rpc_shmem, dvm_gpu_rpc_doorbell) = if options.dvm_gpu_rpc {
        let path = shmem_dir.join("dvm-gpu-rpc.ivshmem");
        create_dvm_gpu_rpc_shmem(&path)?;
        (Some(path), Some(run_dir.join("dvm-gpu-rpc-doorbell.sock")))
    } else {
        (None, None)
    };
    let (dvm_block_aperture, dvm_block_doorbell, dvm_block_disk) = if options.dvm_block_shmem {
        let disk = prepare_os_disk(config, options, &run_dir)?;
        if needs_private_contracts {
            write_private_kvm_contracts(
                &disk,
                // `--exercise-network` alone must still publish the contract:
                // runtimed arms netprobe's QEMU-gateway mode only from it, and
                // without the file netprobe silently probes a public address.
                (private_ui_profile_requested(options)
                    || options.exercise_network
                    || options.chrome_web_probe || options.chrome_gpu_launch_probe)
                    .then_some((
                        private_ui_profile_requested(options),
                        options.exercise_network,
                        options.exercise_google_ping,
                        options.net_bench,
                        // The SHM web probe reads client pixels; the PRIME
                        // diagnostic checks DVM scanout instead.
                        options.chrome_web_probe,
                    )),
                dvm_tcp_peer,
                options
                    .smp_ring3_qualification
                    .then_some(options.rustos_vcpus),
                options.ipcbench_probe.as_deref(),
                options.oom_hog,
                options.proc_stress,
                options.local_fd_probe,
                options.virtgpu_render_probe.then(|| virtgpu_probe_contract(options.mesa_virgl_probe)),
                gpu_pool.as_ref().map(|pool| gpu_pool_probe_contract(pool.bytes)),
                options.chrome_compat_probe.then_some(options.chrome_probe_persist.as_deref()),
                options.fault_probe,
                options.library_map_probe.then(|| library_probe_contract(options.library_reclaim_probe)),
                options.release_stage_probe,
                options.app_dmabuf_probe,
                options.mmap_cost_probe.then_some(options.mmap_cost_sizes_mib.as_slice()),
                options.launch_desktop.as_deref(),
                options.chrome_gpu_launch_probe,
                options.chrome_4k_probe.as_deref(),
                options.chrome_video_threads,
            )?;
        }
        fs::set_permissions(&disk, std::fs::Permissions::from_mode(0o600))?;
        sync_private_dvm_block_snapshot(&disk, &run_dir)?;
        let aperture = shmem_dir.join("dvm-block.ivshmem");
        if options.writable_storage {
            for extra in &options.disks {
                ensure_data_disk(extra)?;
            }
            create_writable_dvm_block_aperture(
                &aperture,
                &disk,
                &options.disks,
                &config.storage_epoch_signing_key,
            )?;
        } else {
            create_dvm_block_aperture(&aperture, &disk, &config.storage_epoch_signing_key)?;
        }
        (
            Some(aperture),
            Some(run_dir.join("dvm-block-doorbell.sock")),
            Some(disk),
        )
    } else {
        for stale in [run_dir.join("dvm-block-disk.img"), shmem_dir.join("dvm-block.ivshmem")] {
            if stale.exists() {
                let _ = fs::remove_file(&stale);
            }
        }
        (None, None, None)
    };

    let debugcon_log = run_dir.join("rustos-debugcon.log");
    let rustos_serial_log = run_dir.join("rustos-serial.log");
    let dvm_serial_log = run_dir.join("linux-dvm-serial.log");
    let rustos_stderr_log = run_dir.join("rustos-vmm.stderr.log");
    let dvm_stderr_log = run_dir.join("linux-dvm-vmm.stderr.log");
    let dvm_passt_log = run_dir.join("linux-dvm-passt.stderr.log");
    let dvm_display_log = run_dir.join("linux-dvm-display.stderr.log");
    let rustos_fault_injection_file = run_dir.join("rustos-fault-injection.spec");
    let dvm_input_ring = run_dir.join("dvm-input.ivshmem");
    let dvm_input_doorbell = run_dir.join("dvm-input-doorbell.sock");
    let rustos_monitor = run_dir.join("rustos-monitor.sock");
    if rustos_monitor.exists() {
        fs::remove_file(&rustos_monitor)?;
    }
    let dvm_net_passt_socket = run_dir.join("dvm-net-passt.sock");
    let dvm_gpu_scanout_socket = run_dir.join("dvm-gpu-scanout.sock");
    let dvm_gpu_screendump_socket = run_dir.join("dvm-gpu-screendump.sock");
    let dvm_kbd_socket = run_dir.join("dvm-kbd.sock");
    let dvm_tablet_socket = run_dir.join("dvm-tablet.sock");
    for sock in [
        &dvm_net_passt_socket,
        &dvm_gpu_scanout_socket,
        &dvm_gpu_screendump_socket,
        &dvm_kbd_socket,
        &dvm_tablet_socket,
        &rustos_fault_injection_file,
    ] {
        if sock.exists() {
            fs::remove_file(sock)?;
        }
    }
    if let Ok(entries) = fs::read_dir(&run_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with("dvm-vsock-")
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    let dvm_control_secret = run_dir.join("linux-dvm-control.secret");
    let control_secret = ControlSecret::random()?;
    fs::write(&dvm_control_secret, control_secret.as_hex())?;
    fs::set_permissions(&dvm_control_secret, std::fs::Permissions::from_mode(0o600))?;
    for log in [
        &debugcon_log,
        &rustos_serial_log,
        &dvm_serial_log,
        &rustos_stderr_log,
        &dvm_stderr_log,
        &dvm_passt_log,
        &dvm_display_log,
    ] {
        prepare_runtime_log(log, !options.dry_run)?;
    }
    create_dvm_input_ring(&dvm_input_ring)?;

    Ok(KvmLayout {
        run_dir,
        guest_cid: guest_cid_for_process(std::process::id()),
        dvm_ram_mib,
        esp_disk: config.esp_disk_image.clone(),
        system_disk: config.system_disk_image.clone(),
        debugcon_log,
        rustos_serial_log,
        dvm_serial_log,
        rustos_stderr_log,
        dvm_stderr_log,
        dvm_passt_log,
        dvm_display_log,
        rustos_fault_injection_file,
        dvm_input_ring,
        dvm_input_doorbell,
        rustos_monitor,
        dvm_net_passt_socket,
        dvm_gpu_scanout_socket,
        dvm_gpu_screendump_socket,
        dvm_kbd_socket,
        dvm_tablet_socket,
        dvm_vsock_generation: AtomicU32::new(0),
        dvm_control_secret,
        _display_backing_dir: display_backing_dir,
        gui_dvm_surfaces,
        gui_dvm_pixels,
        gui_dvm_app_buffers,
        gpu_pool,
        display_geometry,
        dvm_display_doorbell,
        dvm_network_shmem,
        dvm_network_doorbell,
        dvm_gpu_rpc_shmem,
        dvm_gpu_rpc_doorbell,
        dvm_gpu_rpc_server: GpuRpcDoorbellSlot::default(),
        dvm_block_aperture,
        dvm_block_doorbell,
        dvm_block_disk,
        dvm_block_extra_disks: if options.writable_storage {
            options.disks.clone()
        } else {
            Vec::new()
        },
        writable_storage: options.writable_storage,
    })
}

fn prepare_runtime_log(path: &Path, truncate_existing: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true);
    if truncate_existing {
        options.truncate(true);
    }
    options
        .open(path)
        .with_context(|| format!("prepare KVM runtime log {}", path.display()))?;
    Ok(())
}

/// File-backed network and block apertures are write-pinned by IOMMUFD once a
/// physical USB controller is attached, so they move to the tmpfs directory.
fn dvm_shmem_backing_dir(pinnable: Option<&Path>, physical_usb: bool, run_dir: &Path) -> PathBuf {
    match pinnable {
        Some(directory) if physical_usb => directory.to_path_buf(),
        _ => run_dir.to_path_buf(),
    }
}

fn create_dma_pinnable_display_directory() -> Result<TempDir> {
    let directory = tempfile::Builder::new()
        .prefix("rustos-kvm-display-")
        .tempdir_in("/dev/shm")
        .context("create private tmpfs DVM display-backing directory")?;
    fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
    let directory_fd = std::fs::File::open(directory.path())?;
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    if unsafe { libc::fstatfs(directory_fd.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("inspect KVM DVM display-backing filesystem");
    }
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    if unsafe { filesystem.assume_init() }.f_type as u64 != TMPFS_MAGIC {
        bail!("/dev/shm is not tmpfs; refusing unproven VFIO display backings");
    }
    Ok(directory)
}

fn create_dvm_input_ring(path: &Path) -> Result<()> {
    if path.to_string_lossy().contains(',') {
        bail!(
            "KVM input-ring path contains an unsupported QEMU option separator: {}",
            path.display()
        );
    }
    let header = DvmInputRingHeader::new(DVM_INPUT_RING_APERTURE_BYTES, 1);
    if !header.is_valid() {
        bail!("refusing to create invalid fixed DVM input-ring header");
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("create DVM input-ring backing {}", path.display()))?;
    file.set_len(DVM_INPUT_RING_APERTURE_BYTES)
        .with_context(|| format!("size DVM input-ring backing {}", path.display()))?;
    file.write_all(&header.encode())
        .with_context(|| format!("write DVM input-ring header {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync DVM input-ring backing {}", path.display()))?;
    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Initial `RSDVMGR1` aperture: generation 1, no flags, empty rings, zeroed
/// heap. Only the L0 owner may (re)create it, with every guest stopped.
fn create_dvm_gpu_rpc_shmem(path: &Path) -> Result<()> {
    if path.to_string_lossy().contains(',') {
        bail!("KVM gpu-rpc path contains an unsupported ivshmem option separator: {}", path.display());
    }
    let header = DvmGpuRpcTransportHeader::new(1)
        .encode()
        .context("refusing to create invalid DVM gpu-rpc header")?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)?;
    file.set_len(DVM_GPU_RPC_REGION_BYTES)?;
    file.write_all(&header)?;
    file.sync_all()?;
    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn create_dvm_network_shmem(path: &Path) -> Result<()> {
    if path.to_string_lossy().contains(',') {
        bail!(
            "KVM shared-network path contains an unsupported QEMU option separator: {}",
            path.display()
        );
    }
    let header = DvmNetHeader::new(DVM_NET_REGION_BYTES, 1);
    if !header.is_valid() {
        bail!("refusing to create invalid DVM shared-network header");
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)?;
    file.set_len(DVM_NET_REGION_BYTES)?;
    file.write_all(&header.encode())?;
    file.sync_all()?;
    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

include!("layout/block_transport.rs");

/// Reset only after both guests have exited; truncation clears predecessor bytes.
fn create_dvm_app_buffer_aperture(path: &Path) -> Result<()> {
    if path.to_string_lossy().contains(',') {
        bail!("KVM app-buffer path contains a QEMU option separator: {}", path.display());
    }
    let file = std::fs::OpenOptions::new()
        .create(true).truncate(true).read(true).write(true).open(path)
        .with_context(|| format!("create DVM app-buffer aperture {}", path.display()))?;
    file.set_len(DVM_APP_BUFFER_REGION_BYTES)?;
    file.sync_all()?;
    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Allocate the production GUI-DVM three-surface pool for the KVM topology.
/// The L0 runner creates every slot and control record before either guest
/// starts. Neither guest gets to select an address, slot count, or queue size.
fn create_gui_dvm_surfaces(path: &Path, geometry: DisplayGeometry) -> Result<()> {
    if path.to_string_lossy().contains(',') {
        bail!(
            "KVM shared-display path contains an unsupported QEMU option separator: {}",
            path.display()
        );
    }
    let header = DvmGuiSurfacePoolHeader::new(
        DVM_DISPLAY_REGION_BYTES,
        geometry.width,
        geometry.height,
    );
    if !header.is_valid() {
        bail!("refusing to create invalid GUI-DVM surface-pool header");
    }
    let atlas_header = DvmGpuAtlasPoolHeader::new(
        DVM_DISPLAY_REGION_BYTES,
        header,
        geometry.atlas_width,
        geometry.atlas_height,
    )
    .ok_or_else(|| anyhow::anyhow!("refusing to create invalid GPU atlas-pool header"))?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("create DVM shared display {}", path.display()))?;
    file.set_len(DVM_DISPLAY_REGION_BYTES)
        .with_context(|| format!("size DVM shared display {}", path.display()))?;
    file.write_all(&header.encode())
        .with_context(|| format!("initialize DVM shared display {}", path.display()))?;
    file.seek(SeekFrom::Start(DVM_GPU_ATLAS_POOL_HEADER_OFFSET as u64))
        .with_context(|| format!("seek DVM GPU atlas header {}", path.display()))?;
    file.write_all(&atlas_header.encode())
        .with_context(|| format!("initialize DVM GPU atlas header {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("flush DVM shared display {}", path.display()))?;
    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restrict DVM shared display permissions {}", path.display()))?;
    Ok(())
}

/// A successful GUI-DVM smoke must prove a valid host `PRESENT` record and
/// pixels in exactly the slot named by that record. This rejects a host-only
/// pool, a stale record, and pixels written outside the fixed slot capability.
fn verify_dvm_display_surface(
    control_path: &Path,
    pixel_path: &Path,
    geometry: DisplayGeometry,
) -> Result<()> {
    let mut file = std::fs::File::open(control_path)
        .with_context(|| format!("open DVM display control {}", control_path.display()))?;
    let mut encoded = [0_u8; DvmGuiSurfacePoolHeader::encoded_len()];
    file.read_exact(&mut encoded)
        .with_context(|| format!("read DVM display control header {}", control_path.display()))?;
    let header = DvmGuiSurfacePoolHeader::decode(&encoded)
        .context("GUI-DVM surface-pool header changed or became invalid during smoke")?;
    if header.region_bytes != DVM_DISPLAY_REGION_BYTES
        || header.width != geometry.width
        || header.height != geometry.height
    {
        bail!(
            "GUI-DVM surface-pool header differs from launch contract: region={} width={} height={}",
            header.region_bytes,
            header.width,
            header.height
        );
    }
    let mut newest = None;
    for slot in 0..DVM_GUI_SURFACE_SLOT_COUNT {
        let offset = u64::try_from(DVM_GUI_SURFACE_POOL_HOST_RECORD_OFFSET)?
            .checked_add(u64::from(slot) * DvmGuiSurfaceMessage::encoded_len() as u64)
            .context("GUI-DVM host record offset overflow")?;
        file.seek(SeekFrom::Start(offset))?;
        let mut record = [0_u8; DvmGuiSurfaceMessage::encoded_len()];
        file.read_exact(&mut record)?;
        let Some(message) = DvmGuiSurfaceMessage::decode(&record) else {
            continue;
        };
        if !message.is_valid_for_dimensions(header.width, header.height)
            || !matches!(
                message.kind,
                driver_domain_protocol::DvmGuiSurfaceMessageKind::Present
            )
            || message.slot != slot
        {
            bail!(
                "GUI-DVM host record {} is malformed or exceeds its capability",
                slot
            );
        }
        if newest
            .is_none_or(|existing: DvmGuiSurfaceMessage| existing.generation < message.generation)
        {
            newest = Some(message);
        }
    }
    let message = newest.context("GUI-DVM surface pool contains no host PRESENT record")?;
    let slot_offset = header
        .slot_offset(message.slot)
        .context("GUI-DVM PRESENT names an out-of-range slot")?;
    let mut pixel_file = std::fs::File::open(pixel_path)
        .with_context(|| format!("open DVM cacheable pixel pool {}", pixel_path.display()))?;
    pixel_file.seek(SeekFrom::Start(slot_offset))?;
    let mut remaining = header.slot_bytes;
    let mut block = [0_u8; 4096];
    let mut wrote_pixels = false;
    while remaining > 0 {
        let bytes = usize::try_from(remaining.min(block.len() as u64))?;
        pixel_file.read_exact(&mut block[..bytes])?;
        if block[..bytes].iter().any(|byte| *byte != 0) {
            wrote_pixels = true;
            break;
        }
        remaining -= bytes as u64;
    }
    if !wrote_pixels {
        bail!("GUI-DVM provider published a slot but RustOS wrote no pixels into it");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
struct DvmNetworkCounters {
    tx_producer: u32,
    tx_consumer: u32,
    rx_producer: u32,
    rx_consumer: u32,
    dvm_ready: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct DvmInputCounters {
    producer: u64,
    consumer: u64,
    flags: u32,
}

fn dvm_input_counters(path: &Path) -> Result<DvmInputCounters> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("open DVM shared input {}", path.display()))?;
    let mut bytes = [0_u8; DvmInputRingHeader::encoded_len()];
    file.read_exact(&mut bytes)
        .with_context(|| format!("read DVM shared input header {}", path.display()))?;
    let header = DvmInputRingHeader::decode(&bytes)
        .context("DVM shared input header changed or became invalid during smoke")?;
    Ok(DvmInputCounters {
        producer: header.producer,
        consumer: header.consumer,
        flags: header.flags,
    })
}

impl DvmNetworkCounters {
    fn is_valid(self, slots: u32) -> bool {
        self.tx_producer.wrapping_sub(self.tx_consumer) <= slots
            && self.rx_producer.wrapping_sub(self.rx_consumer) <= slots
    }

    fn round_trip_observed(self) -> bool {
        self.tx_producer != 0
            && self.tx_consumer != 0
            && self.rx_producer != 0
            && self.rx_consumer != 0
    }
}

fn dvm_network_counters(path: &Path) -> Result<DvmNetworkCounters> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("open DVM shared network {}", path.display()))?;
    let mut bytes = [0_u8; DvmNetHeader::encoded_len()];
    file.read_exact(&mut bytes)
        .with_context(|| format!("read DVM shared network header {}", path.display()))?;
    let header = DvmNetHeader::decode(&bytes)
        .context("DVM shared network header changed or became invalid during smoke")?;
    let counters = DvmNetworkCounters {
        tx_producer: u32::from_le_bytes(bytes[40..44].try_into().expect("fixed counter offset")),
        tx_consumer: u32::from_le_bytes(bytes[44..48].try_into().expect("fixed counter offset")),
        rx_producer: u32::from_le_bytes(bytes[48..52].try_into().expect("fixed counter offset")),
        rx_consumer: u32::from_le_bytes(bytes[52..56].try_into().expect("fixed counter offset")),
        dvm_ready: header.dvm_ready(),
    };
    if !counters.is_valid(header.slot_count) {
        bail!(
            "DVM shared network counters violate bounded-ring invariant: tx={}/{} rx={}/{} slots={}",
            counters.tx_producer,
            counters.tx_consumer,
            counters.rx_producer,
            counters.rx_consumer,
            header.slot_count,
        );
    }
    Ok(counters)
}

fn verify_dvm_network_round_trip(path: &Path) -> Result<DvmNetworkCounters> {
    let counters = dvm_network_counters(path)?;
    if !counters.round_trip_observed() {
        bail!(
            "DVM network exercise did not show bidirectional ring consumption: tx={}/{} rx={}/{}",
            counters.tx_producer,
            counters.tx_consumer,
            counters.rx_producer,
            counters.rx_consumer,
        );
    }
    Ok(counters)
}

fn dvm_block_header_matches_ready_generation(
    header: DvmBlockHeader,
    expected_generation: u64,
) -> bool {
    let ready = DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY | DVM_BLOCK_FLAG_READ_ONLY;
    header.flags & ready == ready && header.generation == expected_generation
}

fn verify_dvm_block_ready(layout: &KvmLayout) -> Result<()> {
    verify_dvm_block_ready_generation(layout, 1)
}

fn verify_dvm_block_ready_generation(layout: &KvmLayout, expected_generation: u64) -> Result<()> {
    let aperture = layout
        .dvm_block_aperture
        .as_deref()
        .context("storage-DVM proof lost its block aperture")?;
    let disk = layout
        .dvm_block_disk
        .as_deref()
        .context("storage-DVM proof lost its OS disk")?;
    let mut file = std::fs::File::open(aperture)
        .with_context(|| format!("open live DVM block aperture {}", aperture.display()))?;
    let mut bytes = [0_u8; DVM_BLOCK_HEADER_RECORD_BYTES];
    file.read_exact(&mut bytes)
        .with_context(|| format!("read live DVM block header {}", aperture.display()))?;
    let header = DvmBlockHeader::decode(&bytes)
        .context("live DVM block aperture contains an invalid header")?;
    if layout.writable_storage {
        let ready = DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY;
        if header.flags & ready != ready
            || header.flags & DVM_BLOCK_FLAG_READ_ONLY != 0
            || header.generation != expected_generation
        {
            bail!(
                "DVM writable block peers did not publish expected dual readiness generation={} actual_generation={} flags={:#x}",
                expected_generation,
                header.generation,
                header.flags,
            );
        }
        let disk_bytes = fs::metadata(disk)
            .with_context(|| format!("inspect live storage-DVM disk {}", disk.display()))?
            .len();
        if !dvm_storage_header_geometry_matches(&header, disk_bytes) {
            bail!("live writable DVM block geometry diverged from the private backing disk");
        }
        if header.extra_disks as usize != layout.dvm_block_extra_disks.len() {
            bail!(
                "live writable DVM block transport announces {} extra disks, the run attached {}",
                header.extra_disks,
                layout.dvm_block_extra_disks.len()
            );
        }
        return Ok(());
    }
    if !dvm_block_header_matches_ready_generation(header, expected_generation) {
        bail!(
            "DVM block peers did not publish expected read-only dual readiness generation={} actual_generation={} flags={:#x}",
            expected_generation,
            header.generation,
            header.flags,
        );
    }
    let disk_bytes = fs::metadata(disk)
        .with_context(|| format!("inspect live storage-DVM disk {}", disk.display()))?
        .len();
    if !dvm_storage_header_geometry_matches(&header, disk_bytes) {
        bail!("live DVM block geometry diverged from the private backing disk");
    }
    Ok(())
}

fn render_private_acceptance_contract(
    ui_profile: bool,
    network_exercise: bool,
    google_ping: bool,
    net_bench: bool,
    ui_pixel_probe: bool,
) -> String {
    // Optional keys are emitted only when set, so contracts written for every
    // other proof stay byte-identical.
    format!(
        "contract=rustos-kvm-acceptance-v1\nui_profile={}\nnetwork_exercise={}\ngoogle_ping={}\n{}{}",
        u8::from(ui_profile),
        u8::from(network_exercise),
        u8::from(google_ping),
        if net_bench { "net_bench=1\n" } else { "" },
        if ui_pixel_probe { "ui_pixel_probe=1\n" } else { "" },
    )
}

fn render_smp_ring3_qualification_contract(workers: u8) -> String {
    format!(
        "contract=rustos-kvm-smp-qualification-v1\nworkers={workers}\nwork_units={SMP_QUALIFICATION_WORK_UNITS}\ndeadline_ms={SMP_QUALIFICATION_DEADLINE_MS}\n"
    )
}

fn render_oom_hog_contract() -> String {
    String::from("contract=rustos-oomhog-v1\n")
}

fn render_ipcbench_probe_contract(probe: &str) -> String {
    format!("contract=rustos-ipcbench-probe-v1\nprobe={probe}\n")
}

/// Write every per-run KVM contract through the mounted system partition of the
/// OS disk. Ring3 qualification uses a disjoint path and proof mode.
fn write_private_kvm_contracts(
    os_disk: &Path,
    acceptance: Option<(bool, bool, bool, bool, bool)>,
    dvm_tcp_peer: Option<(u16, u64)>,
    smp_ring3_workers: Option<u8>,
    ipcbench_probe: Option<&str>,
    oom_hog: bool,
    proc_stress: bool,
    local_fd_probe: bool,
    virtgpu_render_probe: Option<Vec<u8>>,
    gpu_pool_probe: Option<Vec<u8>>,
    chrome_compat_probe: Option<Option<&str>>,
    fault_probe: bool,
    library_map_probe: Option<&[u8]>,
    release_stage_probe: bool,
    app_dmabuf_probe: bool,
    mmap_cost_sizes_mib: Option<&[u64]>,
    launch_desktop: Option<&str>,
    chrome_gpu_launch_probe: bool,
    chrome_4k_probe: Option<&Path>,
    chrome_video_threads: Option<u8>,
) -> Result<()> {
    let partition = crate::disk_image::open_system_partition(os_disk, true)
        .with_context(|| format!("open the system partition of {}", os_disk.display()))?;
    let mut image = fatfs::StdIoWrapper::new(partition);
    image.seek(fatfs::SeekFrom::Start(0))?;
    let fs = fatfs::FileSystem::new(image, fatfs::FsOptions::new())?;
    {
        let root = fs.root_dir();
        if let Some((ui_profile, network_exercise, google_ping, net_bench, ui_pixel_probe)) = acceptance {
            let mut contract = root
                .create_file(PRIVATE_ACCEPTANCE_CONTRACT_PATH)
                .context("create private KVM acceptance contract file")?;
            contract.truncate()?;
            let mut contents = render_private_acceptance_contract(ui_profile, network_exercise, google_ping, net_bench, ui_pixel_probe);
            if let Some((port, cookie)) = dvm_tcp_peer {
                contents.push_str(&format!("dvm_tcp_peer={port}:{cookie:016x}\n"));
            }
            FatWrite::write_all(&mut contract, contents.as_bytes())?;
            FatWrite::flush(&mut contract)?;
        }
        if let Some(workers) = smp_ring3_workers {
            let mut contract = root
                .create_file(PRIVATE_SMP_QUALIFICATION_CONTRACT_PATH)
                .with_context(|| {
                    format!(
                        "create private KVM SMP qualification contract {PRIVATE_SMP_QUALIFICATION_CONTRACT_PATH}"
                    )
                })?;
            contract.truncate()?;
            let contents = render_smp_ring3_qualification_contract(workers);
            FatWrite::write_all(&mut contract, contents.as_bytes())?;
            FatWrite::flush(&mut contract)?;
        }
        if let Some(probe) = ipcbench_probe {
            let mut contract = root
                .create_file(PRIVATE_IPCBENCH_PROBE_CONTRACT_PATH)
                .context("create private KVM ipcbench probe contract file")?;
            contract.truncate()?;
            let contents = render_ipcbench_probe_contract(probe);
            FatWrite::write_all(&mut contract, contents.as_bytes())?;
            FatWrite::flush(&mut contract)?;
        }
        if proc_stress {
            let mut contract = root
                .create_file(PRIVATE_PROC_STRESS_CONTRACT_PATH)
                .context("create private KVM process-stress contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, b"contract=rustos-procstress-v1\n")?;
            FatWrite::flush(&mut contract)?;
        }
        if local_fd_probe {
            let mut contract = root
                .create_file(PRIVATE_LOCAL_FD_PROBE_CONTRACT_PATH)
                .context("create private KVM local fd probe contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, LOCAL_FD_PROBE_CONTRACT_BODY)?;
            FatWrite::flush(&mut contract)?;
        }
        if let Some(body) = virtgpu_render_probe {
            let mut contract = root
                .create_file(PRIVATE_VIRTGPU_PROBE_CONTRACT_PATH)
                .context("create private KVM virtgpu render probe contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, &body)?;
            FatWrite::flush(&mut contract)?;
        }
        if let Some(body) = gpu_pool_probe {
            let mut contract = root
                .create_file(PRIVATE_GPU_POOL_PROBE_CONTRACT_PATH)
                .context("create private KVM GPU pool probe contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, &body)?;
            FatWrite::flush(&mut contract)?;
        }
        if let Some(phase) = chrome_compat_probe {
            let mut contract = root
                .create_file(PRIVATE_CHROME_PROBE_CONTRACT_PATH)
                .context("create private KVM chrome compat probe contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, &chrome_probe_contract(phase))?;
            FatWrite::flush(&mut contract)?;
        }
        if fault_probe {
            let mut contract = root
                .create_file(PRIVATE_FAULT_PROBE_CONTRACT_PATH)
                .context("create private KVM fault probe contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, FAULT_PROBE_CONTRACT_BODY)?;
            FatWrite::flush(&mut contract)?;
        }
        if let Some(body) = library_map_probe {
            let mut contract = root
                .create_file(PRIVATE_LIBRARY_MAP_PROBE_CONTRACT_PATH)
                .context("create private KVM library map probe contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, body)?;
            FatWrite::flush(&mut contract)?;
        }
        if let Some(sizes) = mmap_cost_sizes_mib {
            // Data first, so a full volume fails here and not in the guest.
            let body = write_mmap_cost_probe_files(&root, sizes)?;
            let mut contract = root
                .create_file(PRIVATE_LIBRARY_MAP_PROBE_CONTRACT_PATH)
                .context("create private KVM mmap-cost probe contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, body.as_bytes())?;
            FatWrite::flush(&mut contract)?;
        }
        if app_dmabuf_probe {
            let mut contract = root
                .create_file(PRIVATE_APP_DMABUF_PROBE_CONTRACT_PATH)
                .context("create private KVM app DMA-BUF probe contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, APP_DMABUF_PROBE_CONTRACT_BODY)?;
            FatWrite::flush(&mut contract)?;
        }
        if release_stage_probe {
            let mut bundle = root
                .create_file(PRIVATE_RELEASE_PROBE_BUNDLE_PATH)
                .context("create private KVM release probe bundle")?;
            bundle.truncate()?;
            FatWrite::write_all(&mut bundle, &render_release_probe_bundle())?;
            FatWrite::flush(&mut bundle)?;
        }
        if let Some(id) = launch_desktop {
            let mut contract = root
                .create_file(PRIVATE_LAUNCH_DESKTOP_CONTRACT_PATH)
                .context("create private KVM launch-desktop contract file")?;
            contract.truncate()?;
            let mut contents = render_launch_desktop_contract(id);
            if chrome_gpu_launch_probe {
                let mut page = root.create_file(CHROME_GPU_PROBE_PAGE)
                    .context("create the private offline Chrome WebGL workload")?;
                page.truncate()?;
                if let Some(path) = chrome_4k_probe {
                    let mut source = fs::File::open(path)
                        .with_context(|| format!("open Chrome video fixture {}", path.display()))?;
                    let meta = source.metadata()?;
                    const MAX_CLIP_BYTES: u64 = 128 * 1024 * 1024;
                    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CLIP_BYTES {
                        bail!("Chrome video fixture must be a regular WebM file no larger than 128 MiB");
                    }
                    let mut video = root.create_file(CHROME_4K_VIDEO)?;
                    video.truncate()?;
                    let mut buffer = [0; 64 * 1024];
                    let mut remaining = meta.len();
                    while remaining != 0 {
                        let n = remaining.min(buffer.len() as u64) as usize;
                        source.read_exact(&mut buffer[..n])?;
                        FatWrite::write_all(&mut video, &buffer[..n])?;
                        remaining -= n as u64;
                    }
                    FatWrite::flush(&mut video)?;
                    FatWrite::write_all(&mut page, include_bytes!("../../../../apps/chrome/video-probe.html"))?;
                } else {
                    FatWrite::write_all(&mut page, include_bytes!("../../../../apps/chrome/gpu-probe.html"))?;
                }
                FatWrite::flush(&mut page)?;
                contents.push_str(CHROME_GPU_LAUNCH_PROFILE);
                contents.push('\n');
                if let Some(count) = chrome_video_threads {
                    contents.push_str(&format!("video_threads={count}\n"));
                }
            }
            FatWrite::write_all(&mut contract, contents.as_bytes())?;
            FatWrite::flush(&mut contract)?;
        }
        if oom_hog {
            let mut contract = root
                .create_file(PRIVATE_OOM_HOG_CONTRACT_PATH)
                .context("create private KVM OOM hog contract file")?;
            contract.truncate()?;
            FatWrite::write_all(&mut contract, render_oom_hog_contract().as_bytes())?;
            FatWrite::flush(&mut contract)?;
        }
    }
    fs.unmount()?;
    Ok(())
}

/// Copies a raw disk image while preserving zero-filled regions as filesystem
/// sparse holes so repeated 1+ GiB boot copies do not bloat on-disk blocks.
fn copy_sparse_file(src_path: &Path, dst_path: &Path) -> Result<()> {
    use std::io::Write;

    let mut src = std::fs::File::open(src_path)?;
    let len = src.metadata()?.len();
    let mut dst = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dst_path)?;
    dst.set_len(len)?;
    #[cfg(target_os = "linux")]
    if try_copy_sparse_file_linux(&src, &dst, len)? {
        dst.flush()?;
        return Ok(());
    }
    copy_sparse_data(&mut src, &mut dst, len)?;
    dst.flush()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn try_copy_sparse_file_linux(src: &std::fs::File, dst: &std::fs::File, len: u64) -> Result<bool> {
    use std::os::fd::AsRawFd;

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut offset = 0_u64;
    let mut copied_any = false;
    while offset < len {
        // SAFETY: `src_fd` is a valid open descriptor owned by `src` for this call.
        let data_start = unsafe { libc::lseek64(src_fd, offset as libc::off64_t, libc::SEEK_DATA) };
        if data_start < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            if !copied_any
                && matches!(
                    err.raw_os_error(),
                    Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                )
            {
                return Ok(false);
            }
            return Err(err.into());
        }
        let data_start = (data_start as u64).min(len);
        if data_start >= len {
            break;
        }
        // SAFETY: `src_fd` is a valid open descriptor owned by `src` for this call.
        let hole_start =
            unsafe { libc::lseek64(src_fd, data_start as libc::off64_t, libc::SEEK_HOLE) };
        if hole_start < 0 {
            let err = std::io::Error::last_os_error();
            if !copied_any
                && matches!(
                    err.raw_os_error(),
                    Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                )
            {
                return Ok(false);
            }
            return Err(err.into());
        }
        let data_end = (hole_start as u64).min(len);
        let mut in_off = data_start as libc::off64_t;
        let mut out_off = data_start as libc::off64_t;
        while (in_off as u64) < data_end {
            let remaining = (data_end - in_off as u64) as usize;
            // SAFETY: `src_fd` and `dst_fd` are open regular-file descriptors, and `in_off`/`out_off` are valid aligned pointers.
            let written = unsafe {
                libc::copy_file_range(src_fd, &mut in_off, dst_fd, &mut out_off, remaining, 0)
            };
            if written < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if !copied_any
                    && matches!(
                        err.raw_os_error(),
                        Some(libc::ENOSYS | libc::EXDEV | libc::EOPNOTSUPP | libc::EINVAL)
                    )
                {
                    return Ok(false);
                }
                return Err(err.into());
            }
            if written == 0 {
                bail!("source shortened during sparse snapshot");
            }
            copied_any = true;
        }
        offset = data_end;
    }
    Ok(true)
}

fn chunk_has_nonzero_byte(chunk: &[u8]) -> bool {
    let mut chunks = chunk.chunks_exact(16);
    if chunks.any(|c| c != [0_u8; 16]) {
        return true;
    }
    chunks.remainder().iter().any(|&b| b != 0)
}

fn copy_sparse_data(src: &mut impl std::io::Read, dst: &mut (impl std::io::Write + std::io::Seek), len: u64) -> Result<()> {
    use std::io::SeekFrom;
    let mut buf = vec![0_u8; 1024 * 1024];
    let mut offset = 0_u64;
    while offset < len {
        // The original length is the snapshot geometry. A premature EOF must
        // not turn the missing suffix into sparse zeroes, and a concurrently
        // growing source must not extend this fixed-size destination.
        let n = usize::try_from((len - offset).min(buf.len() as u64))?;
        src.read_exact(&mut buf[..n]).context("source shortened during sparse snapshot")?;
        let chunk = &buf[..n];
        if chunk_has_nonzero_byte(chunk) {
            dst.seek(SeekFrom::Start(offset))?;
            dst.write_all(chunk)?;
        }
        offset += n as u64;
    }
    Ok(())
}

fn read_private_smp_ring3_qualification_contract(os_disk: &Path) -> Result<Vec<u8>> {
    read_private_kvm_file(os_disk, PRIVATE_SMP_QUALIFICATION_CONTRACT_PATH)
}

fn read_private_early_system_image(os_disk: &Path) -> Result<Vec<u8>> {
    read_private_kvm_file(os_disk, "system/boot/early-system.img")
}

fn read_private_kvm_file(os_disk: &Path, path: &str) -> Result<Vec<u8>> {
    let partition = crate::disk_image::open_system_partition(os_disk, false)
        .with_context(|| format!("open the system partition of {}", os_disk.display()))?;
    let mut image = fatfs::StdIoWrapper::new(partition);
    image.seek(fatfs::SeekFrom::Start(0))?;
    let fs = fatfs::FileSystem::new(image, fatfs::FsOptions::new())?;
    let mut contents = Vec::new();
    {
        let mut contract = fs
            .root_dir()
            .open_file(path)
            .with_context(|| format!("open private KVM file {path}"))?;
        contract.read_to_end(&mut contents)?;
    }
    fs.unmount()?;
    Ok(contents)
}

struct CloudHypervisorBins {
    vmm: PathBuf,
    firmware: PathBuf,
    display_viewer: Option<PathBuf>,
    passt: Option<PathBuf>,
}

fn require_cloud_hypervisor(config: &Config, display: GuestDisplay) -> Result<CloudHypervisorBins> {
    if !config.cloud_hypervisor_bin.is_file() {
        bail!(
            "missing Cloud Hypervisor binary {}; run `tools/build-cloud-hypervisor.sh`",
            config.cloud_hypervisor_bin.display()
        );
    }
    if !config.cloud_hypervisor_firmware.is_file() {
        bail!(
            "missing Cloud Hypervisor firmware {}; run `tools/build-cloud-hypervisor.sh`",
            config.cloud_hypervisor_firmware.display()
        );
    }
    let display_viewer = if display == GuestDisplay::DvmGtk {
        if !config.cloud_hypervisor_display_bin.is_file() {
            bail!(
                "missing Cloud Hypervisor display viewer {}; run `tools/build-cloud-hypervisor.sh`",
                config.cloud_hypervisor_display_bin.display()
            );
        }
        Some(config.cloud_hypervisor_display_bin.clone())
    } else {
        None
    };
    let passt = if display != GuestDisplay::Physical {
        if !config.kvm_passt_bin.is_file() {
            bail!(
                "missing DVM passt binary {}; run `tools/kvm-passt/build.sh`",
                config.kvm_passt_bin.display()
            );
        }
        Some(config.kvm_passt_bin.clone())
    } else {
        None
    };
    Ok(CloudHypervisorBins {
        vmm: config.cloud_hypervisor_bin.clone(),
        firmware: config.cloud_hypervisor_firmware.clone(),
        display_viewer,
        passt,
    })
}

/// Lab-only: one already vfio-bound xHCI controller is assigned to the DVM so a
/// physical USB keyboard or pointer reaches its evdev stream. It has no sealed
/// device profile and never binds, unbinds, or resets the controller.
fn validate_physical_usb_inputs(options: &SmokeOptions) -> Result<()> {
    let bdf = canonical_pci_bdf(
        options
            .physical_usb_bdf
            .as_deref()
            .context("physical USB controller BDF is missing")?,
    )?;
    let device = Path::new("/sys/bus/pci/devices").join(&bdf);
    let class = fs::read_to_string(device.join("class"))
        .with_context(|| format!("cannot read the PCI class of {bdf}"))?;
    if class.trim() != "0x0c0330" {
        bail!(
            "--physical-usb requires an xHCI controller (PCI class 0x0c0330): {bdf} is class {}",
            class.trim()
        );
    }
    let driver = std::fs::canonicalize(device.join("driver"))
        .with_context(|| format!("physical USB controller {bdf} must be pre-bound to vfio-pci"))?;
    if driver.file_name() != Some(OsStr::new("vfio-pci")) {
        bail!(
            "physical USB controller {bdf} must be pre-bound to vfio-pci: driver={}",
            driver.display()
        );
    }
    let group = std::fs::canonicalize(device.join("iommu_group"))?;
    let mut members = std::fs::read_dir(group.join("devices"))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<Vec<_>>();
    members.sort();
    if members != [bdf.clone()] {
        bail!(
            "physical USB lab target must be the sole IOMMU-group member: {}",
            members.join(",")
        );
    }
    Ok(())
}

fn canonical_pci_bdf(value: &str) -> Result<String> {
    let (domain, rest) = value
        .split_once(':')
        .with_context(|| format!("invalid PCI BDF {value:?}"))?;
    let (bus, device_function) = rest
        .split_once(':')
        .with_context(|| format!("invalid PCI BDF {value:?}"))?;
    let (device, function) = device_function
        .split_once('.')
        .with_context(|| format!("invalid PCI BDF {value:?}"))?;
    let domain = u16::from_str_radix(domain, 16)
        .with_context(|| format!("invalid PCI domain in {value:?}"))?;
    let bus =
        u8::from_str_radix(bus, 16).with_context(|| format!("invalid PCI bus in {value:?}"))?;
    let device = u8::from_str_radix(device, 16)
        .with_context(|| format!("invalid PCI device in {value:?}"))?;
    let function = u8::from_str_radix(function, 16)
        .with_context(|| format!("invalid PCI function in {value:?}"))?;
    if device > 0x1f || function > 7 {
        bail!("PCI BDF is outside device/function bounds: {value}");
    }
    let canonical = format!("{domain:04x}:{bus:02x}:{device:02x}.{function:x}");
    if canonical != value {
        bail!("PCI BDF must be canonical lowercase {canonical}, got {value:?}");
    }
    Ok(canonical)
}

fn require_direct_rw_character_device(path: &Path, label: &str) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect {label} {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_char_device() {
        bail!(
            "{label} must be a direct character device: {}",
            path.display()
        );
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open {label} {} read/write", path.display()))?;
    Ok(())
}

fn vfio_device_cdev_path(device: &Path) -> Result<PathBuf> {
    let mut names = std::fs::read_dir(device.join("vfio-dev"))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    if names.len() != 1 {
        bail!(
            "physical AMD VFIO device must expose exactly one vfio-dev cdev, found {}",
            names.len()
        );
    }
    let name = names
        .pop()
        .and_then(|name| name.into_string().ok())
        .context("physical AMD vfio-dev name is not UTF-8")?;
    let id = name
        .strip_prefix("vfio")
        .context("physical AMD vfio-dev name lacks vfio prefix")?
        .parse::<u32>()
        .context("physical AMD vfio-dev name has a non-numeric ID")?;
    if name != format!("vfio{id}") {
        bail!("physical AMD vfio-dev name is not canonical: {name}");
    }
    Ok(Path::new("/dev/vfio/devices").join(name))
}

fn physical_memlock_soft_limit() -> Result<Option<u64>> {
    let limits = fs::read_to_string("/proc/self/limits")?;
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max locked memory"))
        .context("/proc/self/limits has no Max locked memory row")?;
    let value = line
        .split_whitespace()
        .nth(3)
        .context("Max locked memory row has no soft limit")?;
    if value == "unlimited" {
        return Ok(None);
    }
    Ok(Some(
        value
            .parse()
            .context("parse Max locked memory soft limit")?,
    ))
}

fn validate_lab_amd_vfct(path: &Path, owner: u32) -> Result<PathBuf> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect lab AMD VFCT {}", path.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || metadata.uid() != owner
        || metadata.permissions().mode() & 0o077 != 0
    {
        bail!(
            "lab AMD VFCT must be an owner-private non-symlink file: {}",
            path.display()
        );
    }
    let canonical = std::fs::canonicalize(path)
        .with_context(|| format!("canonicalize lab AMD VFCT {}", path.display()))?;
    let label = canonical.to_string_lossy();
    if label.contains([',', '\n', '\r']) {
        bail!("lab AMD VFCT path is not representable as a QEMU property");
    }
    let table = fs::read(&canonical)?;
    if table.len() < ACPI_VFCT_HEADER_BYTES
        || table.len() > ACPI_VFCT_MAX_BYTES
        || table.get(0..4) != Some(b"VFCT")
    {
        bail!("lab AMD VFCT header or bounded size is invalid");
    }
    let table_length =
        u32::from_le_bytes(table[4..8].try_into().expect("validated VFCT length field")) as usize;
    if table_length != table.len()
        || table.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte)) != 0
    {
        bail!("lab AMD VFCT length or ACPI checksum is invalid");
    }
    let image_header = u32::from_le_bytes(
        table[ACPI_VFCT_VBIOS_OFFSET..ACPI_VFCT_VBIOS_OFFSET + 4]
            .try_into()
            .expect("validated VFCT image offset"),
    ) as usize;
    let image_start = image_header
        .checked_add(ACPI_VFCT_IMAGE_HEADER_BYTES)
        .context("lab AMD VFCT image offset overflow")?;
    if image_header < ACPI_VFCT_HEADER_BYTES || image_start > table.len() {
        bail!("lab AMD VFCT image header is out of bounds");
    }
    let field_u32 = |offset: usize| -> Result<u32> {
        let bytes = table
            .get(offset..offset + 4)
            .context("truncated lab AMD VFCT field")?;
        Ok(u32::from_le_bytes(
            bytes.try_into().expect("four-byte VFCT field"),
        ))
    };
    let field_u16 = |offset: usize| -> Result<u16> {
        let bytes = table
            .get(offset..offset + 2)
            .context("truncated lab AMD VFCT identity")?;
        Ok(u16::from_le_bytes(
            bytes.try_into().expect("two-byte VFCT field"),
        ))
    };
    let image_length = field_u32(image_header + ACPI_VFCT_IMAGE_LENGTH_OFFSET)? as usize;
    let image_end = image_start
        .checked_add(image_length)
        .context("lab AMD VFCT image length overflow")?;
    if field_u32(image_header)? != 0
        || field_u32(image_header + 4)? != 8
        || field_u32(image_header + 8)? != 0
        || field_u16(image_header + 12)? != 0x1002
        || field_u16(image_header + 14)? != 0x1900
        || image_length < 0x4a
        || image_end > table.len()
        || table.get(image_start..image_start + 2) != Some(&[0x55, 0xaa])
    {
        bail!("lab AMD VFCT is not the exact relocated 1002:1900 guest 00:08.0 image");
    }
    let atom_header = usize::from(field_u16(image_start + 0x48)?);
    let atom = image_start
        .checked_add(atom_header)
        .and_then(|offset| offset.checked_add(4))
        .context("lab AMD VBIOS ATOM pointer overflow")?;
    if table
        .get(atom..atom + 4)
        .is_none_or(|magic| magic != b"ATOM" && magic != b"MOTA")
    {
        bail!("lab AMD VFCT VBIOS lacks an ATOM header");
    }
    Ok(canonical)
}

fn physical_gpu_profile(vendor: &str, device: &str) -> Option<PhysicalGpuProfile> {
    PHYSICAL_GPU_PROFILES
        .iter()
        .copied()
        .find(|profile| profile.vendor == vendor && profile.device == device)
}

fn selected_physical_gpu_profile(options: &SmokeOptions) -> Result<PhysicalGpuProfile> {
    let bdf = canonical_pci_bdf(
        options
            .physical_gpu_bdf
            .as_deref()
            .context("physical GPU BDF is missing")?,
    )?;
    let device = Path::new("/sys/bus/pci/devices").join(&bdf);
    let vendor = fs::read_to_string(device.join("vendor"))?;
    let device_id = fs::read_to_string(device.join("device"))?;
    physical_gpu_profile(vendor.trim(), device_id.trim()).with_context(|| {
        format!(
            "physical GPU {:04x}:{:04x} has no certified profile",
            u16::from_str_radix(vendor.trim().trim_start_matches("0x"), 16).unwrap_or(0),
            u16::from_str_radix(device_id.trim().trim_start_matches("0x"), 16).unwrap_or(0)
        )
    })
}

fn gpu_evidence_expectation(options: &SmokeOptions) -> Result<GpuEvidenceExpectation> {
    if options.physical_gpu_bdf.is_none() {
        return Ok(VIRTUAL_GPU_EVIDENCE);
    }
    let profile = selected_physical_gpu_profile(options)?;
    Ok(GpuEvidenceExpectation {
        drm_driver: profile.drm_driver,
        backend_class: profile.backend_class,
    })
}

fn claim_physical_gpu_launch(layout: &KvmLayout, options: &SmokeOptions) -> Result<()> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot_id = boot_id.trim();
    if boot_id.len() != 36
        || !boot_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        bail!("host boot ID is malformed; refusing physical GPU launch");
    }
    let bdf = canonical_pci_bdf(
        options
            .physical_gpu_bdf
            .as_deref()
            .context("physical GPU BDF is missing")?,
    )?;
    let profile = selected_physical_gpu_profile(options)?;
    claim_physical_gpu_launch_in(&layout.run_dir, boot_id, profile, &bdf)
}

fn claim_physical_gpu_launch_in(
    run_dir: &Path,
    boot_id: &str,
    profile: PhysicalGpuProfile,
    bdf: &str,
) -> Result<()> {
    let claim = run_dir.join(format!("physical-gpu-launch-{boot_id}"));
    match fs::create_dir(&claim) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(
                "physical GPU launch already attempted during host boot {boot_id}; reset methods are disabled, so cold-boot the host before another assignment"
            )
        }
        Err(error) => return Err(error).context("create physical GPU single-launch claim"),
    }
    fs::set_permissions(&claim, std::fs::Permissions::from_mode(0o700))?;
    let evidence = format!(
        "PHYSICAL_GPU_LAUNCH_CLAIM_SCHEMA=1\nBOOT_ID={boot_id}\nPROFILE={}\nBDF={bdf}\nRESET_RECOVERY=cold-boot-required\n",
        profile.id
    );
    let evidence_path = claim.join("claim.env");
    fs::write(&evidence_path, evidence)?;
    fs::set_permissions(&evidence_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn validate_physical_gpu_inputs(options: &SmokeOptions) -> Result<()> {
    let bdf = canonical_pci_bdf(
        options
            .physical_gpu_bdf
            .as_deref()
            .context("physical GPU BDF is missing")?,
    )?;
    let profile = selected_physical_gpu_profile(options)?;
    let device = Path::new("/sys/bus/pci/devices").join(&bdf);
    let vendor = fs::read_to_string(device.join("vendor"))?;
    let device_id = fs::read_to_string(device.join("device"))?;
    let driver = std::fs::canonicalize(device.join("driver"))?;
    if driver.file_name() != Some(OsStr::new("vfio-pci")) {
        bail!(
            "physical GPU profile {} must be pre-bound to vfio-pci: vendor={} device={} driver={}",
            profile.id,
            vendor.trim(),
            device_id.trim(),
            driver.display()
        );
    }
    let group = std::fs::canonicalize(device.join("iommu_group"))?;
    let group_id = group
        .file_name()
        .and_then(OsStr::to_str)
        .context("physical GPU IOMMU group has no numeric name")?;
    group_id
        .parse::<u32>()
        .context("physical GPU IOMMU group name is not numeric")?;
    let mut members = std::fs::read_dir(group.join("devices"))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<Vec<_>>();
    members.sort();
    if members != [bdf.clone()] {
        bail!(
            "physical GPU lab target must be the sole IOMMU-group member: {}",
            members.join(",")
        );
    }
    let reset_methods = fs::read_to_string(device.join("reset_method"))?;
    if !reset_methods.trim().is_empty() {
        bail!(
            "physical GPU lab mode requires reset_method disabled so QEMU cannot bus-reset outside group: {}",
            reset_methods.trim()
        );
    }
    if fs::read_to_string("/sys/module/vfio_pci/parameters/disable_idle_d3")?.trim() != "Y" {
        bail!("physical GPU lab mode requires vfio-pci disable_idle_d3=Y");
    }
    let mut config = std::fs::OpenOptions::new()
        .read(true)
        .open(device.join("config"))?;
    config.seek(SeekFrom::Start(4))?;
    let mut command = [0_u8; 2];
    config.read_exact(&mut command)?;
    if u16::from_le_bytes(command) & 0x4 != 0 {
        bail!("physical GPU lab target still has PCI bus mastering enabled");
    }
    require_direct_rw_character_device(Path::new("/dev/iommu"), "IOMMUFD")?;
    let vfio_cdev = vfio_device_cdev_path(&device)?;
    require_direct_rw_character_device(&vfio_cdev, "VFIO device cdev")?;
    let soft_memlock = physical_memlock_soft_limit()?;
    if soft_memlock.is_some_and(|bytes| bytes < PHYSICAL_GPU_REQUIRED_MEMLOCK) {
        if options.dry_run {
            eprintln!(
                "xtask: physical GPU dry-run warning: inherited memlock is below 4 GiB; the real command will fail before QEMU"
            );
        } else {
            bail!(
                "physical GPU QEMU requires inherited memlock >= 4 GiB (observed {} bytes)",
                soft_memlock.unwrap_or(0)
            );
        }
    }
    let owner = std::fs::metadata("/proc/self")?.uid();
    match profile.firmware_kind {
        PhysicalGpuFirmwareKind::AmdVfct => {
            validate_lab_amd_vfct(
                options
                    .physical_gpu_firmware
                    .as_deref()
                    .context("AMD physical GPU profile requires a VFCT")?,
                owner,
            )?;
        }
    }
    let boot_vga = fs::read_to_string(device.join("boot_vga"))?;
    if !matches!(boot_vga.trim(), "0" | "1") {
        bail!("physical AMD boot_vga state is malformed");
    }
    eprintln!(
        "xtask: NON-COMMERCIAL physical GPU lab mode profile={} target={bdf} group={group_id} boot_vga={} binding/reset are operator-owned",
        profile.id,
        boot_vga.trim()
    );
    Ok(())
}

fn require_host_render_node() -> Result<PathBuf> {
    let mut amdgpu_nodes = Vec::new();
    for entry in std::fs::read_dir("/dev/dri").context("missing host DRM device directory")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("renderD") {
            continue;
        }
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_char_device() {
            bail!(
                "{} must be a direct character-device render node",
                path.display()
            );
        }
        let sysfs = Path::new("/sys/class/drm").join(name).join("device");
        let vendor = std::fs::read_to_string(sysfs.join("vendor"))
            .with_context(|| format!("missing vendor identity for {}", path.display()))?;
        let driver = std::fs::canonicalize(sysfs.join("driver"))
            .with_context(|| format!("missing driver identity for {}", path.display()))?;
        if vendor.trim() == "0x1002" && driver.file_name() == Some(OsStr::new("amdgpu")) {
            amdgpu_nodes.push(path);
        }
    }
    amdgpu_nodes.sort();
    let render_node = match amdgpu_nodes.as_slice() {
        [render_node] => render_node.clone(),
        [] => bail!("KVM virgl requires exactly one AMDGPU render node; found none"),
        nodes => bail!(
            "KVM virgl requires exactly one AMDGPU render node; found {}",
            nodes
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
    };
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&render_node)
        .with_context(|| {
            format!(
                "KVM virgl requires read/write access to {}",
                render_node.display()
            )
        })?;
    Ok(render_node)
}

fn mesa_dri_prime_for_render_node(render_node: &Path) -> Result<String> {
    let name = render_node
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|name| name.starts_with("renderD"))
        .with_context(|| {
            format!(
                "validated host render node has an invalid name: {}",
                render_node.display()
            )
        })?;
    let device = std::fs::canonicalize(Path::new("/sys/class/drm").join(name).join("device"))
        .with_context(|| format!("resolve PCI identity for {}", render_node.display()))?;
    let bdf = device
        .file_name()
        .and_then(OsStr::to_str)
        .context("host render node sysfs target has no PCI BDF")?;
    mesa_dri_prime_for_pci_bdf(bdf)
}

fn mesa_dri_prime_for_pci_bdf(bdf: &str) -> Result<String> {
    let bdf = canonical_pci_bdf(bdf)?;
    Ok(format!(
        "pci-{}",
        bdf.chars()
            .map(|character| match character {
                ':' | '.' => '_',
                other => other,
            })
            .collect::<String>()
    ))
}

fn wait_for_expected_dvm_pid(expected_pid: &AtomicI32, timeout: Duration) -> Result<libc::pid_t> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("DVM PID wait deadline overflow")?;
    loop {
        let pid = expected_pid.load(Ordering::Acquire);
        if pid > 0 {
            return Ok(pid);
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for Cloud Hypervisor DVM child PID");
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn next_dvm_vsock_base(layout: &KvmLayout) -> PathBuf {
    let seq = layout.dvm_vsock_generation.fetch_add(1, Ordering::AcqRel);
    layout.run_dir.join(format!("dvm-vsock-{seq}"))
}

#[expect(clippy::too_many_arguments)]
fn start_dvm_input_relay(
    config: &Config,
    timeout: Duration,
    guest_cid: u32,
    vsock_base: PathBuf,
    expected_dvm_pid: Arc<AtomicI32>,
    input_doorbell: PathBuf,
    input_ring: PathBuf,
    control_secret_path: PathBuf,
    gate: Arc<AtomicBool>,
) -> Result<Receiver<Result<ProbeResult>>> {
    let contract_path = dvm_dir(config).join(DVM_CONTROL_CONTRACT);
    let contract = HostControlContract::from_env_file(&contract_path)?;
    let control_secret = ControlSecret::from_hex_file(&control_secret_path)?;
    let listener =
        CloudHypervisorControlListener::bind(&vsock_base, guest_cid, contract, control_secret)?;
    // Preserve both the one-time readiness proof and a terminal relay error.
    // A one-slot channel can otherwise drop an error that races immediately
    // after readiness, turning a broken input stream into an unrelated timeout.
    let (sender, receiver) = mpsc::sync_channel(2);
    thread::spawn(move || {
        let sender_ready = sender.clone();
        let result = (|| {
            wait_for_input_relay_gate(&gate, timeout)?;
            let mut sink = InputRingSink::connect(&input_doorbell, &input_ring, timeout)?;
            let pid = wait_for_expected_dvm_pid(&expected_dvm_pid, timeout)?;
            listener.relay_input_once_with_ready(
                pid,
                timeout,
                DVM_INPUT_POLICY_READY_TIMEOUT,
                &mut sink,
                |probe| {
                    sender_ready
                        .send(Ok(probe.clone()))
                        .context("report Linux DVM input relay readiness")
                },
            )
        })();
        if let Err(error) = result {
            let _ = sender.try_send(Err(error));
        }
    });
    Ok(receiver)
}

fn start_dvm_input_relay_unbounded(
    config: &Config,
    guest_cid: u32,
    vsock_base: PathBuf,
    expected_dvm_pid: Arc<AtomicI32>,
    input_doorbell: PathBuf,
    input_ring: PathBuf,
    control_secret_path: PathBuf,
    gate: Arc<AtomicBool>,
) -> Result<()> {
    let contract_path = dvm_dir(config).join(DVM_CONTROL_CONTRACT);
    let contract = HostControlContract::from_env_file(&contract_path)?;
    let control_secret = ControlSecret::from_hex_file(&control_secret_path)?;
    let listener =
        CloudHypervisorControlListener::bind(&vsock_base, guest_cid, contract, control_secret)?;
    thread::spawn(move || {
        while !gate.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        let pid = loop {
            let pid = expected_dvm_pid.load(Ordering::Acquire);
            if pid > 0 {
                break pid;
            }
            thread::sleep(Duration::from_millis(2));
        };
        // The input ivshmem broker deliberately tears down the whole fixed
        // topology when either peer disconnects. Keep peer 1 alive across
        // bounded vsock setup failures; otherwise a DVM that becomes ready
        // just after the first accept deadline can never reconnect.
        let mut sink = loop {
            match InputRingSink::connect(&input_doorbell, &input_ring, Duration::from_secs(1)) {
                Ok(sink) => break sink,
                Err(error) => {
                    eprintln!(
                        "xtask: interactive DVM input transport not ready; retrying: {error:#}"
                    );
                    thread::sleep(Duration::from_millis(100));
                }
            }
        };
        loop {
            if let Err(error) = listener.relay_input_once_unbounded(pid, &mut sink) {
                eprintln!("xtask: interactive DVM input relay disconnected: {error:#}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    });
    Ok(())
}

fn wait_for_input_relay_gate(gate: &AtomicBool, timeout: Duration) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("input relay gate deadline overflow")?;
    while !gate.load(Ordering::Acquire) {
        if Instant::now() >= deadline {
            bail!("RustOS did not claim the fixed input ivshmem peer before deadline");
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

/// The doorbell server owns the backing FD for the entire paired launch. It is
/// started before either QEMU process; `spawn_guests` then observes the RustOS
/// connection as peer 0 before it starts the GUI DVM, which becomes peer 1.
/// The device contract never lets either guest select an ID.
fn start_dvm_display_doorbell(layout: &KvmLayout) -> Result<Option<IvshmemDoorbellServer>> {
    let (Some(shared_display), Some(doorbell)) = (
        layout.gui_dvm_surfaces.as_deref(),
        layout.dvm_display_doorbell.as_deref(),
    ) else {
        return Ok(None);
    };
    let backing = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(shared_display)
        .with_context(|| format!("open DVM display backing {}", shared_display.display()))?;
    Ok(Some(IvshmemDoorbellServer::start(doorbell, &backing)?))
}

fn start_dvm_network_doorbell(layout: &KvmLayout) -> Result<Option<IvshmemDoorbellServer>> {
    let (Some(aperture), Some(socket)) = (
        layout.dvm_network_shmem.as_deref(),
        layout.dvm_network_doorbell.as_deref(),
    ) else {
        return Ok(None);
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(aperture)
        .context("open network doorbell aperture")?;
    Ok(Some(IvshmemDoorbellServer::start_single_vector(socket, &file)?))
}

fn start_dvm_gpu_rpc_doorbell(layout: &KvmLayout) -> Result<()> {
    let (Some(aperture), Some(socket)) = (
        layout.dvm_gpu_rpc_shmem.as_deref(),
        layout.dvm_gpu_rpc_doorbell.as_deref(),
    ) else {
        return Ok(());
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(aperture)
        .with_context(|| format!("open DVM gpu-rpc aperture {}", aperture.display()))?;
    let server = IvshmemDoorbellServer::start_single_vector(socket, &file)?;
    if layout.dvm_gpu_rpc_server.0.set(server).is_err() {
        bail!("DVM gpu-rpc doorbell was started twice");
    }
    Ok(())
}

fn wait_for_gpu_rpc_peers(layout: &KvmLayout, peers: usize) -> Result<()> {
    if let Some(server) = layout.dvm_gpu_rpc_server.0.get() {
        server
            .wait_for_exact_peer_count(peers, DVM_BLOCK_FIRST_PEER_TIMEOUT)
            .with_context(|| format!("gpu-rpc doorbell did not reach {peers} fixed peers"))?;
    }
    Ok(())
}

fn start_dvm_block_doorbell(layout: &KvmLayout) -> Result<Option<IvshmemDoorbellServer>> {
    let (Some(aperture), Some(doorbell)) = (
        layout.dvm_block_aperture.as_deref(),
        layout.dvm_block_doorbell.as_deref(),
    ) else {
        return Ok(None);
    };
    let backing = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(aperture)
        .with_context(|| format!("open DVM block aperture {}", aperture.display()))?;
    Ok(Some(IvshmemDoorbellServer::start_single_vector(
        doorbell, &backing,
    )?))
}

/// The L0 input producer is the second fixed ivshmem peer. It is started
/// before RustOS, but not connected until `spawn_guests` proves that RustOS
/// claimed peer 0. The DVM itself never receives this aperture or a doorbell.
fn start_dvm_input_doorbell(layout: &KvmLayout) -> Result<IvshmemDoorbellServer> {
    let backing = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&layout.dvm_input_ring)
        .with_context(|| {
            format!(
                "open DVM input-ring backing {}",
                layout.dvm_input_ring.display()
            )
        })?;
    IvshmemDoorbellServer::start_input(&layout.dvm_input_doorbell, &backing)
}

/// How many past debugcon logs to keep beside the canonical one.
///
/// A repro loop is tens of runs, and a log is a few megabytes; keeping the
/// window a little larger than one loop is what makes "run 17 failed" still
/// answerable after the loop has moved on.
const DEBUGCON_HISTORY_LIMIT: usize = 48;

/// Copies one finished run's log into a bounded per-run history.
///
/// Best effort by design: losing an archive copy must never fail a run that
/// otherwise succeeded, and the canonical log is still written either way.
pub(crate) fn archive_run_log(log_path: &Path) -> Result<()> {
    if !log_path.exists() {
        return Ok(());
    }
    let history_dir = log_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("debugcon-history");
    fs::create_dir_all(&history_dir)
        .with_context(|| format!("create {}", history_dir.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_millis())
        .unwrap_or(0);
    let destination = history_dir.join(format!("{stamp}-{}.log", std::process::id()));
    fs::copy(log_path, &destination)
        .with_context(|| format!("archive debugcon log to {}", destination.display()))?;
    // Keep the guest kernel error and the host renderer's explanation
    // together; both canonical files are truncated by the next boot.
    let companions = [("linux-dvm-serial.log", "dvm.txt"), ("linux-dvm-vmm.stderr.log", "dvm-vmm.txt")];
    let run_dir = log_path.parent().unwrap_or(Path::new("."));
    for (source, extension) in companions {
        let source = run_dir.join(source);
        if source.exists() {
            fs::copy(&source, destination.with_extension(extension))
                .with_context(|| format!("archive {} for {}", source.display(), destination.display()))?;
        }
    }

    // Prune oldest-first by name, which sorts by the millisecond stamp it
    // starts with, so the window stays bounded without stat-ing every entry.
    let mut existing: Vec<_> = fs::read_dir(&history_dir)
        .with_context(|| format!("read {}", history_dir.display()))?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
        .collect();
    existing.sort();
    for stale in existing
        .iter()
        .take(existing.len().saturating_sub(DEBUGCON_HISTORY_LIMIT))
    {
        let _ = fs::remove_file(stale);
        for (_, extension) in companions {
            let _ = fs::remove_file(stale.with_extension(extension));
        }
    }
    Ok(())
}

/// Public seed of the release-probe signing key. It exists only so the KVM
/// harness and a test-key loaderd agree; it protects nothing.
const RELEASE_PROBE_SEED: [u8; 32] = [0x52; 32];
const RELEASE_PROBE_SIGNER_ID: [u8; 16] = [0x7e; 16];
const RELEASE_PROBE_SERVICE: u64 = 3;
const RELEASE_PROBE_GENERATION: u64 = 2;
const RELEASE_PROBE_CANDIDATE: &[u8] = b"rustos release stage probe: candidate image bytes";
const RELEASE_PROBE_PREVIOUS: &[u8] = b"rustos release stage probe: previous image bytes";

fn release_probe_public_key_hex() -> String {
    let signing = ed25519_dalek::SigningKey::from_bytes(&RELEASE_PROBE_SEED);
    signing
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The signed bundle loaderd's `bundle_length`/`admit_bundle` parse:
/// `RSRELv1\0 | candidate_len | previous_len | manifest | signature |
/// candidate | previous`, signed under the verifier's domain separator.
fn render_release_probe_bundle() -> Vec<u8> {
    use ed25519_dalek::Signer;
    use rustos_release_verifier::{encode, Manifest, DOMAIN};
    use sha2::{Digest, Sha256};
    let digest = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
    let manifest = encode(Manifest {
        service: RELEASE_PROBE_SERVICE,
        generation: RELEASE_PROBE_GENERATION,
        minimum_floor: RELEASE_PROBE_GENERATION - 1,
        image_len: RELEASE_PROBE_CANDIDATE.len() as u64,
        image_sha256: digest(RELEASE_PROBE_CANDIDATE),
        signer_id: RELEASE_PROBE_SIGNER_ID,
        previous_sha256: digest(RELEASE_PROBE_PREVIOUS),
    })
    .expect("the release probe manifest is canonical");
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&manifest);
    let signature = ed25519_dalek::SigningKey::from_bytes(&RELEASE_PROBE_SEED)
        .sign(&message)
        .to_bytes();
    let mut bundle = Vec::new();
    bundle.extend_from_slice(b"RSRELv1\0");
    bundle.extend_from_slice(&(RELEASE_PROBE_CANDIDATE.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&(RELEASE_PROBE_PREVIOUS.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&manifest);
    bundle.extend_from_slice(&signature);
    bundle.extend_from_slice(RELEASE_PROBE_CANDIDATE);
    bundle.extend_from_slice(RELEASE_PROBE_PREVIOUS);
    bundle
}

#[cfg(test)]
mod release_probe_tests {
    use super::*;

    #[test]
    fn the_probe_bundle_verifies_against_the_documented_test_key() {
        use rustos_release_verifier::{verify_release, KeyRing, TrustedKey};
        let bundle = render_release_probe_bundle();
        let verifying_key = ed25519_dalek::SigningKey::from_bytes(&RELEASE_PROBE_SEED)
            .verifying_key()
            .to_bytes();
        let keys = [TrustedKey {
            signer_id: RELEASE_PROBE_SIGNER_ID,
            service: RELEASE_PROBE_SERVICE,
            verifying_key,
            minimum_generation: 1,
            revoked: false,
        }];
        let ring = KeyRing::new(&keys).unwrap();
        let envelope_end = 16 + 192;
        let candidate_end = envelope_end + RELEASE_PROBE_CANDIDATE.len();
        let verified = verify_release(
            &ring,
            &bundle[16..envelope_end],
            &bundle[envelope_end..candidate_end],
            &bundle[candidate_end..],
            RELEASE_PROBE_SERVICE,
            1,
        )
        .expect("the harness bundle verifies under the test key");
        assert_eq!(verified.manifest().generation, RELEASE_PROBE_GENERATION);
        assert_eq!(release_probe_public_key_hex().len(), 64);
        assert_eq!(bundle.len(), candidate_end + RELEASE_PROBE_PREVIOUS.len());
        assert_eq!(RELEASE_PROBE_SIGNER_ID, [0x7e; 16], "loaderd's TEST_SIGNER_ID");
    }
}

#[cfg(test)]
mod run_archive_tests {
    use super::archive_run_log;
    use std::fs;

    #[test]
    fn a_run_archives_dvm_serial_and_vmm_stderr_beside_debugcon() {
        let root = tempfile::tempdir().unwrap();
        let log = root.path().join("rustos-debugcon.log");
        fs::write(&log, "rustos").unwrap();
        fs::write(root.path().join("linux-dvm-serial.log"), "dvm").unwrap();
        fs::write(root.path().join("linux-dvm-vmm.stderr.log"), "renderer").unwrap();
        archive_run_log(&log).unwrap();
        let history = root.path().join("debugcon-history");
        let mut names: Vec<_> = fs::read_dir(&history)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names.len(), 3, "{names:?}");
        let archived = history.join(names.iter().find(|name| name.ends_with(".log")).unwrap());
        assert_eq!(fs::read_to_string(archived.with_extension("dvm.txt")).unwrap(), "dvm");
        assert_eq!(fs::read_to_string(archived.with_extension("dvm-vmm.txt")).unwrap(), "renderer");
    }

    #[test]
    fn sparse_snapshot_rejects_short_source_and_does_not_copy_growth() {
        use std::io::Cursor;
        let mut dst = Cursor::new(vec![0; 4]);
        assert!(super::copy_sparse_data(&mut Cursor::new(vec![1, 2]), &mut dst, 4).is_err());
        let mut dst = Cursor::new(vec![0; 2]);
        super::copy_sparse_data(&mut Cursor::new(vec![1, 2, 3, 4]), &mut dst, 2).unwrap();
        assert_eq!(dst.into_inner(), vec![1, 2]);
    }

    #[test]
    fn copy_sparse_file_preserves_zero_holes() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::MetadataExt;

        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src.img");
        let dst = root.path().join("dst.img");

        {
            let mut file = fs::File::create(&src).unwrap();
            file.write_all(b"header-block").unwrap();
            file.seek(SeekFrom::Start(8 * 1024 * 1024)).unwrap();
            file.write_all(b"tail-block").unwrap();
            file.set_len(16 * 1024 * 1024).unwrap();
        }

        super::copy_sparse_file(&src, &dst).unwrap();

        let src_meta = fs::metadata(&src).unwrap();
        let dst_meta = fs::metadata(&dst).unwrap();
        assert_eq!(dst_meta.len(), src_meta.len());
        assert!(
            dst_meta.blocks() * 512 < 1024 * 1024,
            "expected sparse allocation under 1 MiB, got {} bytes",
            dst_meta.blocks() * 512
        );
        assert_eq!(fs::read(&dst).unwrap(), fs::read(&src).unwrap());
    }
}

/// Size of a data disk the harness creates on first use. The file is sparse,
/// so only the FAT metadata costs host space.
const DATA_DISK_BYTES: u64 = 1024 * 1024 * 1024;

/// A missing `--disk` is created as a blank FAT32 GPT disk with its own
/// partition GUID; an existing file is a user's disk and is never reformatted
/// or resized here.
fn ensure_data_disk(path: &Path) -> Result<()> {
    if !path.exists() {
        crate::disk_image::write_data_disk(path, DATA_DISK_BYTES, *b"DATADISK   ")
            .with_context(|| format!("create data disk {}", path.display()))?;
    }
    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// The OS disk the storage DVM attaches as disk 0, refreshed for this run.
///
/// With `--os-disk` it is that file: created when missing, otherwise its
/// system partition is rewritten in place and `C:` is left alone. Without it,
/// a private image in the run directory, so every boot has the same shape. A
/// read-only run has no `C:` partition (the guest then uses a RAM drive).
fn prepare_os_disk(config: &Config, options: &SmokeOptions, run_dir: &Path) -> Result<PathBuf> {
    use crate::disk_image::{
        CDrive, DiskSizes, create_os_disk, refresh_os_disk, sync_c_drive_dir,
    };
    let sizes = DiskSizes::PRODUCT;
    let (disk, has_c_drive) = match options.os_disk.as_deref() {
        Some(path) => {
            if path.exists() {
                refresh_os_disk(path, &config.system_disk_image, &sizes)?;
            } else {
                create_os_disk(path, &config.system_disk_image, CDrive::Writable, &sizes)?;
            }
            (path.to_path_buf(), true)
        }
        None => {
            let path = run_dir.join("rustos-os.img");
            let c_drive = if options.smp_ring3_qualification {
                CDrive::Absent
            } else {
                CDrive::Writable
            };
            create_os_disk(&path, &config.system_disk_image, c_drive, &sizes)?;
            (path, c_drive == CDrive::Writable)
        }
    };
    if has_c_drive {
        sync_c_drive_dir(&disk, &config.data_image_dir)?;
    }
    Ok(disk)
}
