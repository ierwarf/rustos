// SPDX-License-Identifier: MIT
// Shared-memory aperture creation and counter validation for DVM transports.
//
// - **Owner:** `xtask::kvm` owns host-side creation and readiness inspection of per-run DVM ivshmem backing files.
// - **Boundary:** Live aperture headers and ring counters written by guests are untrusted until decoded and range-checked.
// - **Lifecycle:** Created per run under a private runtime directory (or tmpfs when IOMMUFD write-pins memory) and verified during smoke checks.
// - **Concurrency:** Single-threaded harness setup; live reads decode fixed-width headers and reject inconsistent counters.
// - **Failure:** Truncated headers, invalid signatures, or out-of-range ring counters fail closed with `anyhow::Error`.
// - **Forbidden:** No implicit fallback to world-readable backing directories and no panicking header slicing.
// - **Evidence:** `tools/xtask/src/kvm/tests.rs` and `formal/run-source-conformance.sh`.

fn read_le_u32_field(bytes: &[u8], offset: usize, label: &str) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .with_context(|| format!("truncated {label} at offset {offset}"))?;
    let array: [u8; 4] = slice
        .try_into()
        .with_context(|| format!("invalid {label} width at offset {offset}"))?;
    Ok(u32::from_le_bytes(array))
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


/// Reset only after both guests have exited; truncation clears predecessor bytes.
/// Allocate the DVM app-buffer aperture as a sealed memfd (`F_SEAL_SHRINK`) so
/// Cloud Hypervisor's virtio-gpu can export exact source/destination subranges
/// through `/dev/udmabuf` for zero-copy app GPU copies.
fn create_dvm_app_buffer_aperture_memfd() -> Result<(PathBuf, std::fs::File)> {
    use std::os::fd::{AsRawFd, FromRawFd};

    let name = std::ffi::CString::new("rustos-gui-dvm-app-buffers").expect("static cstring");
    // SAFETY: valid NUL-terminated name and standard Linux memfd flags.
    let raw_fd = unsafe {
        libc::memfd_create(name.as_ptr(), libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC)
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("memfd_create rustos-gui-dvm-app-buffers");
    }
    // SAFETY: raw_fd is newly owned and checked non-negative.
    let file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
    file.set_len(DVM_APP_BUFFER_REGION_BYTES)
        .context("size DVM app-buffer aperture memfd")?;
    file.sync_all().context("flush DVM app-buffer aperture memfd")?;
    // SAFETY: file owns raw_fd; F_SEAL_SHRINK is required by /dev/udmabuf.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) } < 0 {
        return Err(std::io::Error::last_os_error())
            .context("seal rustos-gui-dvm-app-buffers memfd with F_SEAL_SHRINK");
    }
    let path = PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()));
    Ok((path, file))
}

fn create_dvm_app_buffer_aperture(path: &Path) -> Result<()> {
    if path.to_string_lossy().contains(',') {
        bail!("KVM app-buffer path contains a QEMU option separator: {}", path.display());
    }
    let is_proc_fd = path.starts_with("/proc/");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    if !is_proc_fd {
        options.create(true).truncate(true);
    }
    let file = options
        .open(path)
        .with_context(|| format!("create DVM app-buffer aperture {}", path.display()))?;
    if file.metadata()?.len() != DVM_APP_BUFFER_REGION_BYTES {
        file.set_len(DVM_APP_BUFFER_REGION_BYTES)?;
    }
    file.sync_all()?;
    if !is_proc_fd {
        fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Allocate the production GUI-DVM three-surface pool for the KVM topology.
/// The L0 runner creates every slot and control record before either guest
/// starts. Neither guest gets to select an address, slot count, or queue size.
fn init_gui_dvm_surface_file(file: &mut std::fs::File, geometry: DisplayGeometry) -> Result<()> {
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
    if file.metadata()?.len() != DVM_DISPLAY_REGION_BYTES {
        file.set_len(DVM_DISPLAY_REGION_BYTES)
            .context("size DVM shared display")?;
    }
    file.seek(SeekFrom::Start(0))
        .context("seek DVM shared display header")?;
    file.write_all(&header.encode())
        .context("initialize DVM shared display")?;
    file.seek(SeekFrom::Start(DVM_GPU_ATLAS_POOL_HEADER_OFFSET as u64))
        .context("seek DVM GPU atlas header")?;
    file.write_all(&atlas_header.encode())
        .context("initialize DVM GPU atlas header")?;
    file.sync_all().context("flush DVM shared display")?;
    Ok(())
}

/// Allocate the DVM read-only pixel pool as a sealed memfd (`F_SEAL_SHRINK`) so
/// Cloud Hypervisor's virtio-gpu can export exact atlas subranges through
/// `/dev/udmabuf` for true host+guest zero-copy virgl import.
fn create_gui_dvm_pixels_memfd(geometry: DisplayGeometry) -> Result<(PathBuf, std::fs::File)> {
    use std::os::fd::{AsRawFd, FromRawFd};

    let name = std::ffi::CString::new("rustos-gui-dvm-pixels").expect("static cstring");
    // SAFETY: valid NUL-terminated name and standard Linux memfd flags.
    let raw_fd = unsafe {
        libc::memfd_create(name.as_ptr(), libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC)
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("memfd_create rustos-gui-dvm-pixels");
    }
    // SAFETY: raw_fd is newly owned and checked non-negative.
    let mut file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
    init_gui_dvm_surface_file(&mut file, geometry)?;
    // SAFETY: file owns raw_fd; F_SEAL_SHRINK is required by /dev/udmabuf.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) } < 0 {
        return Err(std::io::Error::last_os_error())
            .context("seal rustos-gui-dvm-pixels memfd with F_SEAL_SHRINK");
    }
    let path = PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()));
    Ok((path, file))
}

fn create_gui_dvm_surfaces(path: &Path, geometry: DisplayGeometry) -> Result<()> {
    if path.to_string_lossy().contains(',') {
        bail!(
            "KVM shared-display path contains an unsupported QEMU option separator: {}",
            path.display()
        );
    }
    let is_proc_fd = path.starts_with("/proc/");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    if !is_proc_fd {
        options.create(true).truncate(true);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create DVM shared display {}", path.display()))?;
    init_gui_dvm_surface_file(&mut file, geometry)
        .with_context(|| format!("initialize DVM shared display {}", path.display()))?;
    if !is_proc_fd {
        fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restrict DVM shared display permissions {}", path.display()))?;
    }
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
        tx_producer: read_le_u32_field(&bytes, 40, "DVM network tx_producer")?,
        tx_consumer: read_le_u32_field(&bytes, 44, "DVM network tx_consumer")?,
        rx_producer: read_le_u32_field(&bytes, 48, "DVM network rx_producer")?,
        rx_consumer: read_le_u32_field(&bytes, 52, "DVM network rx_consumer")?,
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

