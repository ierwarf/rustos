// SPDX-License-Identifier: MIT
// Private KVM acceptance-contract generation, sparse disk copy, and contract readback.
//
// - **Owner:** `xtask::kvm` owns generation and staging of private proof contracts on the per-run OS disk.
// - **Boundary:** Source disk images and copied contract files are validated against exact sizes and FAT paths before acceptance.
// - **Lifecycle:** Contracts are rewritten per run on the OS disk before launch and read back as immutable evidence afterward.
// - **Concurrency:** Single-threaded layout preparation operating on private run-dir paths.
// - **Failure:** Sparse-copy errors, missing files, or FAT errors propagate via `Result` without partial acceptance.
// - **Forbidden:** No silent truncation, no cross-run contract reuse, and no modification of read-only ESP/system disks.
// - **Evidence:** `tools/xtask/src/kvm/tests.rs` and `formal/run-source-conformance.sh`.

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
            FatWrite::write_all(&mut bundle, &render_release_probe_bundle()?)?;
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
                    FatWrite::write_all(&mut page, include_bytes!("../../../../../apps/chrome/video-probe.html"))?;
                } else {
                    FatWrite::write_all(&mut page, include_bytes!("../../../../../apps/chrome/gpu-probe.html"))?;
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

