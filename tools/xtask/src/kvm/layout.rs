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

fn kvm_run_dir(config: &Config) -> PathBuf {
    std::env::var_os("KVM_RUN_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| config.build_dir.join("kvm"))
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

    let run_dir = kvm_run_dir(config);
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
    let has_vfio = options.physical_usb_bdf.is_some()
        || options.physical_gpu_bdf.is_some()
        || !options.vfio_devices.is_empty();
    let display_backing_dir = if options.gui_dvm_surfaces || has_vfio {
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
    let (gui_dvm_pixels, gui_dvm_pixels_memfd) = if options.gui_dvm_surfaces {
        let (path, memfd) = create_gui_dvm_pixels_memfd(display_geometry)?;
        (Some(path), Some(memfd))
    } else {
        (None, None)
    };
    let (gui_dvm_app_buffers, gui_dvm_app_buffers_memfd) = if options.gui_dvm_surfaces {
        let (path, memfd) = create_dvm_app_buffer_aperture_memfd()?;
        (Some(path), Some(memfd))
    } else {
        (None, None)
    };
    // The GPU pool: one tmpfs file mapped by RustOS as a virtio-pmem window
    // and by the DVM as its NUMA node 1 memory zone (docs/ai/chrome-gpu-a0v-pool-window.md,
    // docs/ai/chrome-gpu-amdgpu-tunnel-design.md). Used by `--gpu-pool-probe`,
    // virtual virtio-gpu `--dvm-gpu-rpc`, and physical AMD GPU `--physical-gpu`.
    let gpu_pool = if options.gpu_pool_probe
        || (options.dvm_gpu_rpc && options.gui_dvm_surfaces)
    {
        let directory = display_backing_dir
            .as_ref()
            .context("GPU pool lost its tmpfs backing directory")?;
        let rustos_ram_mib = rustos_guest_memory_mib(options)?;
        let mib = resolve_gpu_pool_mib(
            options.gpu_pool_mib,
            rustos_ram_mib,
            dvm_ram_mib,
            options.gui_dvm_surfaces && !has_vfio,
            available_fs_mib(directory.path()),
        )?;
        println!(
            "xtask: GPU pool size={mib} MiB (source={})",
            if options.gpu_pool_mib.is_some() { "explicit" } else { "auto" }
        );
        let bytes = mib * GPU_POOL_MIB_BYTES;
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
        has_vfio,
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
                options
                    .gpu_pool_probe
                    .then(|| gpu_pool.as_ref().map(|pool| gpu_pool_probe_contract(pool.bytes)))
                    .flatten(),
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
        dvm_net_passt_socket,
        dvm_gpu_scanout_socket,
        dvm_gpu_screendump_socket,
        dvm_kbd_socket,
        dvm_tablet_socket,
        dvm_vsock_generation: AtomicU32::new(0),
        dvm_control_secret,
        _display_backing_dir: display_backing_dir,
        _gui_dvm_pixels_memfd: gui_dvm_pixels_memfd,
        _gui_dvm_app_buffers_memfd: gui_dvm_app_buffers_memfd,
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


include!("layout/block_transport.rs");
include!("layout/shmem.rs");
include!("layout/contracts.rs");
include!("layout/host_devices.rs");
include!("layout/doorbells.rs");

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
