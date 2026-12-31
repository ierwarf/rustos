// Evidence for `kvm-smoke --gpu-pool-probe` (A0v, docs/ai/chrome-gpu-a0v-pool-window.md):
// DVM-owned pool pages travel DVM allocation (pool simulator behind the render
// fd) -> pin and extent report (`BO_SHARE`) -> RustOS window validation and
// lease -> application mapping, and the whole lifecycle is exercised from a
// RustOS process (`apps/gpupoolprobe`): bidirectional content and ping-pong
// (P1), allocation steering (P2), close-while-mapped (P3), exit with a live
// mapping (P4), fork non-inheritance (P5), forced revoke on a worker restart
// (P6) and forged extent reports (P7).
//
// The topology is test-only: the DVM runs the pool-simulator image, its pool is
// a NUMA node 1 memory zone backed by the same host tmpfs file RustOS maps as a
// virtio-pmem window. A virtual lane does NOT prove GPU coherence (snoop), IOMMU
// isolation or physical DMA; those belong to A0p.
//
// The probe is armed only by a private contract file on the per-run boot disk
// (it carries the pool size); without it the session program exits at once.

const PRIVATE_GPU_POOL_PROBE_CONTRACT_PATH: &str = "system/registry/system/gpupoolprobe-v1.env";
/// First line of the contract; must equal `CONTRACT_BODY` in
/// `apps/gpupoolprobe/gpupool_probe.c`. A second line carries `pool_bytes=<n>`.
const GPU_POOL_PROBE_CONTRACT_HEAD: &str = "contract=rustos-gpupool-probe-v1\n";
/// Every record of the probe carries this tag.
const GPU_POOL_PROBE_TAG: &str = "GPUPOOL_PROBE ";
const GPU_POOL_PROBE_PHASES: [&str; 8] = ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8"];

/// Pool sizing bounds. Default sizing follows a commercial iGPU heuristic
/// (50% of `min(RustOS RAM, DVM RAM)`, clamped to `512..=2048 MiB` and bounded
/// by the DVM 3 GiB low-RAM ceiling when the fixed 4 GiB display aperture is
/// active plus half of free host tmpfs space). Explicit `--gpu-pool-mib` accepts
/// 2 MiB multiples up to 4 GiB.
const GPU_POOL_MIN_MIB: u64 = 16;
const GPU_POOL_MAX_MIB: u64 = 4096;
const GPU_POOL_AUTO_MIN_MIB: u64 = 512;
const GPU_POOL_AUTO_MAX_MIB: u64 = 2048;
/// The DVM NUMA node the pool memory zone becomes. Node 0 is the DVM's RAM.
const GPU_POOL_DVM_NODE: u32 = 1;
/// The DVM's sole NUMA node 0 memory zone and the pool zone, as Cloud
/// Hypervisor names them.
const GPU_POOL_DVM_RAM_ZONE: &str = "ram0";
const GPU_POOL_DVM_POOL_ZONE: &str = "gpupool";
/// Fixed DVM guest-physical base for the GPU pool when physical VFIO devices
/// are attached: places NUMA node 1 at 4 GiB so `[2 GiB..4 GiB)` stays empty
/// and never collides with 32-bit firmware IOMMU direct regions (IVMD/RMRR).
const GPU_POOL_DVM_VFIO_FIXED_ADDR: u64 = 0x1_0000_0000;
/// How the lane tells the DVM kernel where the window sits in RustOS physical
/// address space (hex, `0x` prefixed) and how large it is. The DVM publishes
/// its own `DvmGpuPoolDescriptor`; the host checks it against these values.
const GPU_POOL_DVM_CMDLINE_WINDOW: &str = "rustos_gpu_pool_window";

/// Host-side description of the pool backing and where each guest sees it.
#[derive(Clone, Debug, Eq, PartialEq)]
struct GpuPoolLayout {
    file: PathBuf,
    bytes: u64,
}

/// RustOS guest-physical address of the pool window: the virtio-pmem region
/// that already holds the pixel aperture and the app-buffer aperture continues
/// with the pool, so it can never overlap either.
fn gpu_pool_gpa_for(rustos_ram_mib: u64) -> Result<u64> {
    let app_buffer_addr =
        driver_domain_protocol::dvm_app_buffer_phys_addr(dvm_pmem_base_for(rustos_ram_mib)?)
            .context("RAM size is outside the supported GPU pool window range")?;
    app_buffer_addr
        .checked_add(DVM_APP_BUFFER_REGION_BYTES)
        .context("GPU pool GPA overflow")
}

fn gpu_pool_probe_contract(pool_bytes: u64) -> Vec<u8> {
    format!("{GPU_POOL_PROBE_CONTRACT_HEAD}pool_bytes={pool_bytes}\n").into_bytes()
}

fn align_down_2mib(mib: u64) -> u64 {
    mib & !1
}

fn available_fs_mib(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let free_bytes = (stat.f_bavail as u64).checked_mul(stat.f_frsize as u64)?;
    Some(free_bytes / GPU_POOL_MIB_BYTES)
}

fn default_gpu_pool_mib(
    rustos_ram_mib: u64,
    dvm_ram_mib: u64,
    display_enabled: bool,
    host_tmpfs_free_mib: Option<u64>,
) -> Result<u64> {
    let mut target = (rustos_ram_mib.min(dvm_ram_mib) / 2)
        .clamp(GPU_POOL_AUTO_MIN_MIB, GPU_POOL_AUTO_MAX_MIB);
    if display_enabled {
        let ceiling = DVM_DISPLAY_MAX_RAM_MIB.saturating_sub(dvm_ram_mib);
        target = target.min(ceiling);
    }
    if let Some(free_mib) = host_tmpfs_free_mib {
        target = target.min(free_mib / 2);
    }
    target = align_down_2mib(target).min(GPU_POOL_MAX_MIB);
    if target < GPU_POOL_MIN_MIB {
        bail!(
            "insufficient headroom for a GPU pool (rustos={rustos_ram_mib} MiB dvm={dvm_ram_mib} MiB display={display_enabled} tmpfs_free={host_tmpfs_free_mib:?} MiB)"
        );
    }
    Ok(target)
}

fn resolve_gpu_pool_mib(
    explicit: Option<u64>,
    rustos_ram_mib: u64,
    dvm_ram_mib: u64,
    display_enabled: bool,
    host_tmpfs_free_mib: Option<u64>,
) -> Result<u64> {
    match explicit {
        Some(mib) => {
            let mib = validate_gpu_pool_mib(mib)?;
            if display_enabled {
                let ceiling = DVM_DISPLAY_MAX_RAM_MIB.saturating_sub(dvm_ram_mib);
                if mib > ceiling {
                    bail!(
                        "--gpu-pool-mib {mib} exceeds the DVM display low-RAM headroom of {ceiling} MiB (dvm_ram={dvm_ram_mib} MiB, limit={DVM_DISPLAY_MAX_RAM_MIB} MiB)"
                    );
                }
            }
            Ok(mib)
        }
        None => default_gpu_pool_mib(rustos_ram_mib, dvm_ram_mib, display_enabled, host_tmpfs_free_mib),
    }
}

fn validate_gpu_pool_mib(mib: u64) -> Result<u64> {
    if !(GPU_POOL_MIN_MIB..=GPU_POOL_MAX_MIB).contains(&mib) || mib % 2 != 0 {
        bail!(
            "--gpu-pool-mib must be an even integer in {GPU_POOL_MIN_MIB}..={GPU_POOL_MAX_MIB} (virtio-pmem and the DVM memory zone need 2 MiB multiples), got {mib}"
        );
    }
    Ok(mib)
}

/// The host tmpfs file both guests map. A tmpfs file is what lets IOMMUFD
/// write-pin file-backed memory on the physical lanes too, so the virtual lane
/// takes the same path.
fn create_gpu_pool_backing(path: &Path, bytes: u64) -> Result<()> {
    if path.to_string_lossy().contains(',') {
        bail!("KVM gpu-pool path contains an unsupported option separator: {}", path.display());
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("create GPU pool backing {}", path.display()))?;
    file.set_len(bytes)
        .with_context(|| format!("size GPU pool backing {}", path.display()))?;
    file.sync_all()?;
    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// RustOS side: the pool is a virtio-pmem window at a fixed address, which
/// Ring0 verifies exactly (`pmem_config::has_exact_range`).
fn gpu_pool_rustos_pmem_arg(pool: &GpuPoolLayout, gpa: u64) -> Result<String> {
    Ok(format!(
        "file={},size={},readonly=off,addr={gpa}",
        ch_option_path(&pool.file)?,
        pool.bytes
    ))
}

/// DVM side: node 0 is its ordinary RAM and node 1 a memory zone backed by the
/// same file with `shared=on`, so both VMMs map one set of host pages. With a
/// pool the plain `--memory` size becomes 0 and the zones carry all RAM.
/// When `pool_fixed_addr` is set (physical VFIO lanes), the pool zone is placed
/// at that explicit guest-physical address above 4 GiB so low RAM ends at
/// `ram_mib` and never collides with 32-bit firmware IOMMU direct regions.
fn gpu_pool_dvm_memory_args(
    ram_shared: bool,
    pool: Option<&GpuPoolLayout>,
    ram_mib: u64,
    dvm_cpus: u32,
    pool_fixed_addr: Option<u64>,
) -> Result<Vec<String>> {
    let ram_shared_option = if ram_shared { ",shared=on" } else { "" };
    let Some(pool) = pool else {
        return Ok(vec![
            "--memory".to_owned(),
            format!("size={ram_mib}M{ram_shared_option},thp=on"),
        ]);
    };
    let last_cpu = dvm_cpus.saturating_sub(1);
    let addr_option = match pool_fixed_addr {
        Some(addr) => format!(",addr={addr:#x}"),
        None => String::new(),
    };
    Ok(vec![
        "--memory".to_owned(),
        "size=0,thp=on".to_owned(),
        "--memory-zone".to_owned(),
        format!("id={GPU_POOL_DVM_RAM_ZONE},size={ram_mib}M{ram_shared_option}"),
        format!(
            "id={GPU_POOL_DVM_POOL_ZONE},size={}M,file={},shared=on{addr_option}",
            pool.bytes / (1024 * 1024),
            ch_option_path(&pool.file)?
        ),
        "--numa".to_owned(),
        format!("guest_numa_id=0,cpus=[0-{last_cpu}],distances=[{GPU_POOL_DVM_NODE}@20],memory_zones={GPU_POOL_DVM_RAM_ZONE}"),
        format!("guest_numa_id={GPU_POOL_DVM_NODE},distances=[0@20],memory_zones={GPU_POOL_DVM_POOL_ZONE}"),
    ])
}

fn gpu_pool_dvm_cmdline(gpa: u64, bytes: u64) -> String {
    format!(" {GPU_POOL_DVM_CMDLINE_WINDOW}={gpa:#x},{bytes:#x}")
}

fn gpu_pool_probe_markers() -> Vec<String> {
    let mut markers: Vec<String> = GPU_POOL_PROBE_PHASES
        .iter()
        .map(|phase| format!("{GPU_POOL_PROBE_TAG}phase={phase} result=ok"))
        .collect();
    markers.push(format!(
        "{GPU_POOL_PROBE_TAG}done phases={0} ok={0} failures=0",
        GPU_POOL_PROBE_PHASES.len()
    ));
    markers
}

/// The probe's own `fail` record (or a nonzero `done`), trimmed of the debugcon
/// framing, if present.
fn gpu_pool_probe_failure(log: &str) -> Option<String> {
    let joined = rejoin_user_debug_records(log);
    for line in joined.lines() {
        let Some(at) = line.find(GPU_POOL_PROBE_TAG) else { continue };
        let record = line[at..].trim().trim_end_matches("\\n").trim();
        let failed_phase = record.contains(" phase=") && record.contains(" result=fail");
        let failed_done = record
            .strip_prefix(GPU_POOL_PROBE_TAG)
            .is_some_and(|rest| rest.starts_with("done ") && !rest.contains(" failures=0"));
        if failed_phase || failed_done {
            return Some(record.to_owned());
        }
    }
    None
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum GpuPoolRecord {
    Start { pool_bytes: u64 },
    Phase { phase: String, ok: bool, fields: BTreeMap<String, String> },
    Done { phases: u64, ok: u64, failures: u64 },
}

fn gpu_pool_parse_fields(tokens: &[&str]) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for token in tokens {
        let (key, value) = token
            .split_once('=')
            .filter(|(key, value)| !key.is_empty() && !value.is_empty())
            .with_context(|| format!("GPU pool probe record field `{token}` is not key=value"))?;
        if fields.insert(key.to_owned(), value.to_owned()).is_some() {
            bail!("GPU pool probe record repeats field `{key}`");
        }
    }
    Ok(fields)
}

fn gpu_pool_number(fields: &BTreeMap<String, String>, key: &str) -> Result<u64> {
    fields
        .get(key)
        .with_context(|| format!("GPU pool probe record lacks `{key}`"))?
        .parse()
        .with_context(|| format!("GPU pool probe field `{key}` is not an integer"))
}

/// Every tagged line must be a known record; the grammar has no free text.
fn gpu_pool_records(log: &str) -> Result<Vec<GpuPoolRecord>> {
    let joined = rejoin_user_debug_records(log);
    let mut records = Vec::new();
    for line in joined.lines() {
        let Some(at) = line.find(GPU_POOL_PROBE_TAG) else { continue };
        let rest = line[at + GPU_POOL_PROBE_TAG.len()..].trim().trim_end_matches("\\n").trim();
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Some((head, tail)) = tokens.split_first() else {
            bail!("empty GPU pool probe record");
        };
        let record = if *head == "start" {
            let fields = gpu_pool_parse_fields(tail)?;
            if fields.len() != 1 {
                bail!("unrecognized GPU pool probe record: {rest}");
            }
            GpuPoolRecord::Start { pool_bytes: gpu_pool_number(&fields, "pool_bytes")? }
        } else if *head == "done" {
            let fields = gpu_pool_parse_fields(tail)?;
            if fields.len() != 3 {
                bail!("unrecognized GPU pool probe record: {rest}");
            }
            GpuPoolRecord::Done {
                phases: gpu_pool_number(&fields, "phases")?,
                ok: gpu_pool_number(&fields, "ok")?,
                failures: gpu_pool_number(&fields, "failures")?,
            }
        } else if let Some(phase) = head.strip_prefix("phase=") {
            let mut fields = gpu_pool_parse_fields(tail)?;
            let ok = match fields.remove("result").as_deref() {
                Some("ok") => true,
                Some("fail") => false,
                _ => bail!("GPU pool probe phase record has no ok/fail result: {rest}"),
            };
            GpuPoolRecord::Phase { phase: phase.to_owned(), ok, fields }
        } else {
            bail!("unrecognized GPU pool probe record: {rest}");
        };
        records.push(record);
    }
    Ok(records)
}

/// What the validated log proves, for the run summary.
#[derive(Debug, Eq, PartialEq)]
struct GpuPoolProbeEvidence {
    pool_bytes: u64,
    p2_pages: u64,
    p2_fallbacks: u64,
    p3_mapping: String,
    p6_revoke: String,
}

const GPU_POOL_PAGE_BYTES: u64 = 4096;
const GPU_POOL_MIB_BYTES: u64 = 1024 * 1024;

/// The probe's child size for P4, mirrored from `p4_child_bytes` in the app.
fn gpu_pool_p4_child_bytes(pool_bytes: u64) -> u64 {
    (pool_bytes / 2 & !(GPU_POOL_PAGE_BYTES - 1)).min(64 * GPU_POOL_MIB_BYTES)
}

/// P4's reallocation step, mirrored from `sweep_bo_bytes` in the app.
fn gpu_pool_sweep_bo_bytes(total: u64) -> u64 {
    let mut bytes = 4 * GPU_POOL_MIB_BYTES;
    while total / bytes > 1023 {
        bytes *= 2;
    }
    bytes
}

fn gpu_pool_field<'a>(fields: &'a BTreeMap<String, String>, phase: &str, key: &str) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .with_context(|| format!("GPU pool probe {phase} record lacks `{key}`"))
}

/// Phase-specific consistency of the numbers a phase reports. The probe
/// already refused to say `ok` otherwise; this keeps the host from trusting a
/// bare `ok`.
fn gpu_pool_check_phase(
    phase: &str,
    fields: &BTreeMap<String, String>,
    pool_bytes: u64,
    evidence: &mut GpuPoolProbeEvidence,
) -> Result<()> {
    let number = |key: &str| gpu_pool_number(fields, key);
    match phase {
        "P1" => {
            if number("sizes")? < 5 || number("bytes")? < GPU_POOL_PAGE_BYTES || number("rounds")? < 100 {
                bail!("P1 covered fewer sizes or ping-pong rounds than required: {fields:?}");
            }
        }
        "P2" => {
            let (pages, in_pool) = (number("pages")?, number("in_pool")?);
            if number("bos")? < 16 || pages == 0 || pages != in_pool {
                bail!("P2 reports pages outside the pool or too few buffers: {fields:?}");
            }
            evidence.p2_pages = pages;
            evidence.p2_fallbacks = number("fallbacks")?;
        }
        "P3" => {
            let mapping = gpu_pool_field(fields, phase, "mapping")?;
            if !matches!(mapping, "intact" | "faulted") {
                bail!("P3 mapping outcome `{mapping}` is neither intact nor faulted");
            }
            evidence.p3_mapping = mapping.to_owned();
        }
        "P4" => {
            let child = number("child_bytes")?;
            let reused = number("reused_bytes")?;
            let total = (pool_bytes / 8) * 5;
            if child != gpu_pool_p4_child_bytes(pool_bytes)
                || reused > total
                || reused + gpu_pool_sweep_bo_bytes(total) <= total
                || number("bos")? == 0
            {
                bail!("P4 did not reallocate the pool after the child exit (child {child}, reused {reused} of {total}): {fields:?}");
            }
        }
        "P5" => {
            let child = gpu_pool_field(fields, phase, "child")?;
            if !matches!(child, "SIGSEGV" | "SIGBUS") {
                bail!("P5 child outcome `{child}` is not a fault");
            }
        }
        "P6" => {
            let revoke = gpu_pool_field(fields, phase, "revoke")?;
            if !matches!(revoke, "SIGSEGV" | "SIGBUS" | "placeholder") {
                bail!("P6 revoke outcome `{revoke}` is neither a fault nor a placeholder read");
            }
            number("restart_errno")?;
            if number("fresh_bos")? == 0 {
                bail!("P6 allocated no buffer after the restart: {fields:?}");
            }
            evidence.p6_revoke = revoke.to_owned();
        }
        "P7" => {
            if number("modes")? != 4 {
                bail!("P7 did not cover all four forged-extent modes: {fields:?}");
            }
            let errnos = gpu_pool_field(fields, phase, "errnos")?;
            if errnos.split('/').count() != 4 || errnos.split('/').any(|errno| errno.parse::<i32>().is_err()) {
                bail!("P7 errno list `{errnos}` is not four integers");
            }
        }
        "P8" => {
            if gpu_pool_field(fields, phase, "cache")? != "wc" {
                bail!("P8 did not verify USWC write-combining cache: {fields:?}");
            }
            if number("cs_seq")? == 0 || number("working")? != 1 {
                bail!("P8 did not verify AMDGPU CS/INFO: {fields:?}");
            }
            if gpu_pool_field(fields, phase, "syncobj")? != "ok" {
                bail!("P8 did not verify SYNCOBJ lifecycle: {fields:?}");
            }
        }
        _ => bail!("unknown GPU pool probe phase `{phase}`"),
    }
    Ok(())
}

/// Requires exactly one `start`, one ok record per phase in order, and one
/// clean `done`; forbids any failure record, unknown record, duplicate,
/// reordering and kernel crash marker.
fn validate_gpu_pool_probe_log(log: &str, pool_bytes: u64) -> Result<GpuPoolProbeEvidence> {
    if let Some(failure) = gpu_pool_probe_failure(log) {
        bail!("GPU pool probe reported a failure: {failure}");
    }
    if let Some(line) = rejoin_user_debug_records(log)
        .lines()
        .find(|line| runtime_stall_or_crash_observed(line))
    {
        bail!("kernel crash or stall marker during the GPU pool probe: {line}");
    }
    let records = gpu_pool_records(log)?;
    let mut iter = records.iter();
    match iter.next() {
        Some(GpuPoolRecord::Start { pool_bytes: reported }) if *reported == pool_bytes => {}
        Some(GpuPoolRecord::Start { pool_bytes: reported }) => {
            bail!("GPU pool probe ran with pool_bytes={reported}, the lane built {pool_bytes}");
        }
        _ => bail!("GPU pool probe never logged `{GPU_POOL_PROBE_TAG}start` first"),
    }
    let mut evidence = GpuPoolProbeEvidence {
        pool_bytes,
        p2_pages: 0,
        p2_fallbacks: 0,
        p3_mapping: String::new(),
        p6_revoke: String::new(),
    };
    for expected in GPU_POOL_PROBE_PHASES {
        match iter.next() {
            Some(GpuPoolRecord::Phase { phase, ok: true, fields }) if phase == expected => {
                gpu_pool_check_phase(expected, fields, pool_bytes, &mut evidence)?;
            }
            Some(GpuPoolRecord::Phase { phase, ok: false, .. }) => {
                bail!("GPU pool probe phase {phase} failed");
            }
            Some(other) => bail!("GPU pool probe expected phase {expected} next, found {other:?}"),
            None => bail!("GPU pool probe never logged phase {expected} (truncated output)"),
        }
    }
    let phases = GPU_POOL_PROBE_PHASES.len() as u64;
    match iter.next() {
        Some(GpuPoolRecord::Done { phases: p, ok, failures: 0 }) if *p == phases && *ok == phases => {}
        Some(other) => bail!("GPU pool probe ended with {other:?}, not a clean `done`"),
        None => bail!("GPU pool probe never logged its final `done` record (truncated output)"),
    }
    if let Some(extra) = iter.next() {
        bail!("GPU pool probe logged a record after `done` (duplicate run?): {extra:?}");
    }
    Ok(evidence)
}

/// The DVM's own account, read from the RSDVMGR1 header both VMMs map: the
/// worker published a pool descriptor, serves the pool operations and is the
/// pool *simulator* build (a production image never sets that bit). The
/// descriptor must name the window the lane built, which proves the image took
/// `rustos_gpu_pool_window` and the NUMA memory zone, not just that the probe
/// printed its markers.
fn validate_gpu_pool_attestation(
    header: &[u8],
    expected_gpa: u64,
    expected_bytes: u64,
) -> Result<driver_domain_protocol::DvmGpuPoolDescriptor> {
    use driver_domain_protocol::{
        DVM_GPU_RPC_FLAG_DVM_READY, DVM_GPU_RPC_FLAG_POOL_READY, DVM_GPU_RPC_FLAG_POOL_SIM,
        DVM_GPU_RPC_FLAG_RUSTOS_READY, DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET,
        DVM_GPU_RPC_TRANSPORT_POOL_OFFSET, DvmGpuPoolDescriptor,
    };
    let descriptor_end = DVM_GPU_RPC_TRANSPORT_POOL_OFFSET + DvmGpuPoolDescriptor::ENCODED_BYTES;
    if header.len() < descriptor_end {
        bail!("RSDVMGR1 header is only {} bytes", header.len());
    }
    let flags = u32::from_le_bytes([
        header[DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET],
        header[DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET + 1],
        header[DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET + 2],
        header[DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET + 3],
    ]);
    for (bit, name) in [
        (DVM_GPU_RPC_FLAG_RUSTOS_READY, "RUSTOS_READY"),
        (DVM_GPU_RPC_FLAG_DVM_READY, "DVM_READY"),
        (DVM_GPU_RPC_FLAG_POOL_READY, "POOL_READY"),
        (DVM_GPU_RPC_FLAG_POOL_SIM, "POOL_SIM (the DVM is not the pool-simulator image)"),
    ] {
        if flags & bit == 0 {
            bail!("RSDVMGR1 flags {flags:#x} lack {name}");
        }
    }
    let descriptor = DvmGpuPoolDescriptor::decode(
        &header[DVM_GPU_RPC_TRANSPORT_POOL_OFFSET..descriptor_end],
    )
    .context("the DVM published no valid GPU pool descriptor")?;
    if descriptor.gpa != expected_gpa || descriptor.bytes != expected_bytes {
        bail!(
            "DVM pool descriptor {descriptor:?} does not name the lane's window {expected_gpa:#x}+{expected_bytes:#x}"
        );
    }
    if descriptor.node != GPU_POOL_DVM_NODE {
        bail!("DVM pool descriptor is on NUMA node {}, expected {GPU_POOL_DVM_NODE}", descriptor.node);
    }
    Ok(descriptor)
}

fn read_gpu_pool_attestation(layout: &KvmLayout, gpa: u64, bytes: u64) -> Result<()> {
    let path = layout
        .dvm_gpu_rpc_shmem
        .as_deref()
        .context("GPU pool probe lost its RSDVMGR1 aperture")?;
    let mut header = [0u8; 256];
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("open {}", path.display()))?;
    file.read_exact(&mut header)
        .with_context(|| format!("read the RSDVMGR1 header of {}", path.display()))?;
    validate_gpu_pool_attestation(&header, gpa, bytes).map(drop)
}

/// The full evidence of a `--gpu-pool-probe` run: the probe's markers and the
/// DVM's attestation of the window.
fn gpu_pool_probe_evidence(
    options: &SmokeOptions,
    layout: &KvmLayout,
    rustos_log: &str,
) -> Result<GpuPoolProbeEvidence> {
    let pool = layout.gpu_pool.as_ref().context("GPU pool probe has no pool backing")?;
    let evidence = validate_gpu_pool_probe_log(rustos_log, pool.bytes)?;
    read_gpu_pool_attestation(layout, gpu_pool_gpa_for(rustos_guest_memory_mib(options)?)?, pool.bytes)?;
    Ok(evidence)
}

/// The simulator-image DVM bound the pool adapter and the worker served the
/// pool. Unlike `validate_gpu_rpc_worker_log` it does not demand virgl capsets:
/// behind the render fd there is no virtio-gpu.
fn validate_gpu_pool_worker_log(dvm_log: &str) -> Result<()> {
    if !dvm_log.contains("RustOS gpu-rpc UIO bound") {
        bail!("DVM never bound the RSDVMGR1 gpu-rpc UIO adapter");
    }
    if !dvm_log.contains("rustos-dvm-gpu-rpc: ready ") {
        bail!("DVM gpu-rpc worker never reported ready");
    }
    if !dvm_log.contains("rustos-dvm-gpu-rpc: peer ready") {
        bail!("DVM gpu-rpc worker never observed RustOS publishing RUSTOS_READY");
    }
    if let Some(failure) = dvm_log
        .lines()
        .find(|line| line.contains("rustos-dvm-gpu-rpc: ") && line.contains("rejected malformed"))
    {
        bail!("DVM gpu-rpc worker rejected a request: {failure}");
    }
    Ok(())
}

#[cfg(test)]
mod gpu_pool_probe_tests {
    use super::*;
    use driver_domain_protocol::{
        DVM_GPU_POOL_SIM_FAULT_INFLATED_COUNT, DVM_GPU_POOL_SIM_FAULT_OUT_OF_WINDOW,
        DVM_GPU_POOL_SIM_IOCTL_FAULT_INJECT, DVM_GPU_POOL_SIM_IOCTL_FILL, DVM_GPU_POOL_SIM_IOCTL_INFO,
        DVM_GPU_POOL_SIM_IOCTL_POISON_FREED, DVM_GPU_POOL_SIM_IOCTL_RESTART_WORKER,
        DVM_GPU_POOL_SIM_IOCTL_VERIFY, DRM_IOCTL_AMDGPU_GEM_CREATE, DRM_IOCTL_AMDGPU_GEM_MMAP,
        DRM_IOCTL_GEM_CLOSE, DvmGpuPoolDescriptor,
    };

    const POOL: u64 = 256 * 1024 * 1024;

    fn debug(line: &str) -> String {
        format!("user-debug payload={line}\\n\n")
    }

    fn phase_line(phase: &str, detail: &str) -> String {
        debug(&format!("GPUPOOL_PROBE phase={phase} result=ok {detail}"))
    }

    fn details(phase: &str) -> &'static str {
        match phase {
            "P1" => "sizes=5 bytes=70000000 rounds=128",
            "P2" => "bos=18 pages=4300 in_pool=4300 fallbacks=0",
            "P3" => "mapping=intact",
            // child 64 MiB, total 224 MiB, 4 MiB step.
            "P4" => "child_bytes=67108864 reused_bytes=167772160 bos=40 fallbacks=0",
            "P5" => "child=SIGSEGV",
            "P6" => "revoke=SIGSEGV restart_errno=0 fresh_bos=48",
            "P7" => "modes=4 errnos=5/5/22/22",
            "P8" => "cache=wc cs_seq=1 working=1 syncobj=ok",
            _ => unreachable!(),
        }
    }

    fn passing_log() -> String {
        let mut log = String::from("boot noise\n");
        log.push_str(&debug(&format!("GPUPOOL_PROBE start pool_bytes={POOL}")));
        for phase in GPU_POOL_PROBE_PHASES {
            log.push_str(&phase_line(phase, details(phase)));
            log.push_str("interleaved kernel line\n");
        }
        log.push_str(&debug("GPUPOOL_PROBE done phases=8 ok=8 failures=0"));
        log
    }

    fn err(log: &str) -> String {
        format!("{:#}", validate_gpu_pool_probe_log(log, POOL).unwrap_err())
    }

    #[test]
    fn complete_log_validates() {
        let evidence = validate_gpu_pool_probe_log(&passing_log(), POOL).unwrap();
        assert_eq!(evidence.p2_pages, 4300);
        assert_eq!(evidence.p3_mapping, "intact");
        assert_eq!(evidence.p6_revoke, "SIGSEGV");
        // The same log passes the harness's expected-marker check.
        let log = passing_log();
        for marker in gpu_pool_probe_markers() {
            assert!(rustos_marker_present(&log, &marker), "{marker}");
        }
    }

    #[test]
    fn every_missing_phase_is_named() {
        for phase in GPU_POOL_PROBE_PHASES {
            let log = passing_log().replace(&phase_line(phase, details(phase)), "");
            let message = err(&log);
            assert!(message.contains(phase), "{phase}: {message}");
        }
    }

    #[test]
    fn a_failed_phase_wins_over_everything_else() {
        let failed = debug("GPUPOOL_PROBE phase=P6 result=fail reason=mapping-never-revoked a=5 b=0 errno=0");
        let log = passing_log().replace(&phase_line("P6", details("P6")), &failed);
        let message = err(&log);
        assert!(message.contains("mapping-never-revoked"), "{message}");
        assert!(gpu_pool_probe_failure(&log).unwrap().contains("phase=P6 result=fail"));
        assert!(gpu_pool_probe_failure(&passing_log()).is_none());
        let done = passing_log().replace("failures=0", "failures=1");
        assert!(gpu_pool_probe_failure(&done).unwrap().contains("done"));
        assert!(err(&done).contains("failure"));
    }

    #[test]
    fn duplicate_and_reordered_phases_are_refused() {
        let p3 = phase_line("P3", details("P3"));
        let duplicate = passing_log().replace(&p3, &format!("{p3}{p3}"));
        assert!(err(&duplicate).contains("expected phase P4"), "{}", err(&duplicate));
        let p2 = phase_line("P2", details("P2"));
        let swapped = passing_log().replace(&format!("{p2}interleaved kernel line\n{p3}"), &format!("{p3}{p2}"));
        assert!(err(&swapped).contains("expected phase P2"), "{}", err(&swapped));
        let twice = format!("{}{}", passing_log(), passing_log());
        assert!(err(&twice).contains("after `done`") || err(&twice).contains("expected"), "{}", err(&twice));
    }

    #[test]
    fn garbage_records_are_refused() {
        for junk in [
            "GPUPOOL_PROBE phase=P9 result=ok x=1",
            "GPUPOOL_PROBE phase=P3 result=maybe mapping=intact",
            "GPUPOOL_PROBE surprise",
            "GPUPOOL_PROBE phase=P3 result=ok mapping",
            "GPUPOOL_PROBE ",
            "GPUPOOL_PROBE phase=P3 result=ok mapping=intact mapping=intact",
        ] {
            let log = passing_log().replace("interleaved kernel line\n", &format!("{}", debug(junk)));
            assert!(validate_gpu_pool_probe_log(&log, POOL).is_err(), "accepted {junk}");
        }
    }

    #[test]
    fn truncated_output_is_refused() {
        let log = passing_log();
        let cut = log.find("GPUPOOL_PROBE phase=P5").unwrap();
        assert!(err(&log[..cut]).contains("P5"));
        let no_done = log.replace(&debug("GPUPOOL_PROBE done phases=8 ok=8 failures=0"), "");
        assert!(err(&no_done).contains("done"));
        let no_start = log.replace(&debug(&format!("GPUPOOL_PROBE start pool_bytes={POOL}")), "");
        assert!(err(&no_start).contains("start"));
        assert!(validate_gpu_pool_probe_log("nothing here", POOL).is_err());
        let wrong_pool = passing_log().replace(&POOL.to_string(), "134217728");
        assert!(err(&wrong_pool).contains("pool_bytes"));
    }

    #[test]
    fn crash_markers_are_refused() {
        let log = passing_log().replace("interleaved kernel line\n", "[PANIC] kernel panic\n");
        assert!(err(&log).contains("kernel crash"), "{}", err(&log));
        let bug = passing_log().replace("interleaved kernel line\n", "BUG: unable to handle page fault\n");
        assert!(err(&bug).contains("kernel crash"));
    }

    #[test]
    fn phase_numbers_must_prove_their_property() {
        let mutate = |phase: &str, from: &str, to: &str| {
            let mutated = details(phase).replace(from, to);
            assert_ne!(mutated, details(phase), "mutation {from} -> {to} did not apply");
            passing_log().replace(&phase_line(phase, details(phase)), &phase_line(phase, &mutated))
        };
        // P1: too little work.
        assert!(err(&mutate("P1", "rounds=128", "rounds=3")).contains("P1"));
        assert!(err(&mutate("P1", "sizes=5", "sizes=1")).contains("P1"));
        // P2: a page outside the pool, or a zero-page report.
        assert!(err(&mutate("P2", "in_pool=4300", "in_pool=4299")).contains("outside the pool"));
        assert!(err(&mutate("P2", "bos=18", "bos=3")).contains("P2"));
        assert!(err(&mutate("P2", "pages=4300 in_pool=4300", "pages=0 in_pool=0")).contains("P2"));
        // P3: an unknown outcome.
        assert!(err(&mutate("P3", "intact", "stale")).contains("P3"));
        assert!(validate_gpu_pool_probe_log(&mutate("P3", "intact", "faulted"), POOL).is_ok());
        // P4: the pool was not reallocated after the child's exit.
        assert!(err(&mutate("P4", "reused_bytes=167772160", "reused_bytes=134217728")).contains("P4"));
        assert!(err(&mutate("P4", "reused_bytes=167772160", "reused_bytes=402653184")).contains("P4"));
        assert!(err(&mutate("P4", "child_bytes=67108864", "child_bytes=4096")).contains("P4"));
        assert!(err(&mutate("P4", "bos=40", "bos=0")).contains("P4"));
        // P5: the child read inherited data instead of faulting.
        assert!(err(&mutate("P5", "SIGSEGV", "none")).contains("P5"));
        assert!(validate_gpu_pool_probe_log(&mutate("P5", "SIGSEGV", "SIGBUS"), POOL).is_ok());
        // P6: stale data stayed readable, or nothing worked afterwards.
        assert!(err(&mutate("P6", "revoke=SIGSEGV", "revoke=stale")).contains("P6"));
        assert!(err(&mutate("P6", "fresh_bos=48", "fresh_bos=0")).contains("P6"));
        assert!(validate_gpu_pool_probe_log(&mutate("P6", "revoke=SIGSEGV", "revoke=placeholder"), POOL).is_ok());
        // P7: not every forged-extent mode was refused.
        assert!(err(&mutate("P7", "modes=4", "modes=3")).contains("P7"));
        assert!(err(&mutate("P7", "5/5/22/22", "5/5/22")).contains("P7"));
    }

    #[test]
    fn the_contract_matches_the_probe_source() {
        let source = include_str!("../../../../apps/gpupoolprobe/gpupool_probe.c");
        let head = GPU_POOL_PROBE_CONTRACT_HEAD.trim_end_matches('\n');
        assert!(source.contains(&format!("#define CONTRACT_BODY \"{head}\\n\"")), "contract head drifted");
        assert!(source.contains(&format!("#define CONTRACT_PATH \"/{PRIVATE_GPU_POOL_PROBE_CONTRACT_PATH}\"")));
        assert!(source.contains("\"pool_bytes=\""));
        assert_eq!(
            gpu_pool_probe_contract(POOL),
            format!("contract=rustos-gpupool-probe-v1\npool_bytes={POOL}\n").into_bytes()
        );
        // Every marker the validator parses is printed by the probe.
        for needle in [
            "GPUPOOL_PROBE phase=%s result=ok",
            "GPUPOOL_PROBE phase=%s result=fail reason=",
            "GPUPOOL_PROBE start pool_bytes=%llu",
            "GPUPOOL_PROBE done phases=8 ok=%d failures=%d",
        ] {
            assert!(source.contains(needle), "probe no longer prints `{needle}`");
        }
        for phase in GPU_POOL_PROBE_PHASES {
            assert!(source.contains(&format!("RUN_PHASE(\"{phase}\"")), "probe lost phase {phase}");
        }
        for key in ["sizes=", "rounds=", "bos=%u pages=", "in_pool=", "fallbacks=", "mapping=%s", "child_bytes=",
            "reused_bytes=", "child=%s", "revoke=%s", "restart_errno=%d", "fresh_bos=%u", "modes=%d", "errnos=",
            "cache=wc", "cs_seq=", "working=", "syncobj=ok"]
        {
            assert!(source.contains(key), "probe no longer reports `{key}`");
        }
    }

    #[test]
    fn the_probe_pins_the_protocol_request_codes() {
        let source = include_str!("../../../../apps/gpupoolprobe/gpupool_probe.c");
        for (name, code) in [
            ("GEM_CREATE", DRM_IOCTL_AMDGPU_GEM_CREATE),
            ("GEM_MMAP", DRM_IOCTL_AMDGPU_GEM_MMAP),
            ("GEM_CLOSE", DRM_IOCTL_GEM_CLOSE),
            ("SIM_FILL", DVM_GPU_POOL_SIM_IOCTL_FILL),
            ("SIM_VERIFY", DVM_GPU_POOL_SIM_IOCTL_VERIFY),
            ("SIM_INFO", DVM_GPU_POOL_SIM_IOCTL_INFO),
            ("SIM_RESTART_WORKER", DVM_GPU_POOL_SIM_IOCTL_RESTART_WORKER),
            ("SIM_POISON_FREED", DVM_GPU_POOL_SIM_IOCTL_POISON_FREED),
            ("SIM_FAULT_INJECT", DVM_GPU_POOL_SIM_IOCTL_FAULT_INJECT),
        ] {
            let line = format!("IOCTL_{name} == {code:#010x}u");
            assert!(source.contains(&line), "{name} request code drifted from the protocol: {line}");
        }
        // The forged-extent modes the probe iterates are the protocol's range.
        assert_eq!(DVM_GPU_POOL_SIM_FAULT_OUT_OF_WINDOW, 1);
        assert_eq!(DVM_GPU_POOL_SIM_FAULT_INFLATED_COUNT, 4);
        assert!(source.contains("#define FAULT_MODE_COUNT 4"));
    }

    #[test]
    fn pool_geometry_and_vmm_arguments() {
        assert_eq!(validate_gpu_pool_mib(256).unwrap(), 256);
        assert_eq!(validate_gpu_pool_mib(4096).unwrap(), 4096);
        for bad in [0, 2, 14, 17, 255, 4098, 8192] {
            assert!(validate_gpu_pool_mib(bad).is_err(), "{bad}");
        }
        assert_eq!(default_gpu_pool_mib(2048, 2048, true, Some(15_000)).unwrap(), 1024);
        assert_eq!(default_gpu_pool_mib(4096, 2048, true, Some(15_000)).unwrap(), 1024);
        assert_eq!(default_gpu_pool_mib(2048, 1024, true, Some(15_000)).unwrap(), 512);
        assert_eq!(default_gpu_pool_mib(4096, 4096, false, Some(15_000)).unwrap(), 2048);
        assert_eq!(default_gpu_pool_mib(2048, 2048, true, Some(512)).unwrap(), 256);
        assert!(default_gpu_pool_mib(4096, 3072, true, Some(15_000)).is_err());
        assert!(resolve_gpu_pool_mib(Some(2048), 2048, 2048, true, None).is_err());
        assert_eq!(resolve_gpu_pool_mib(Some(512), 2048, 2048, true, None).unwrap(), 512);
        // The window continues the pmem region after both existing apertures.
        for ram in [2048, 4096] {
            let gpa = gpu_pool_gpa_for(ram).unwrap();
            let base = dvm_pmem_base_for(ram).unwrap();
            assert_eq!(gpa, base + DVM_DISPLAY_REGION_BYTES + DVM_APP_BUFFER_REGION_BYTES);
            assert_eq!(gpa % (1 << 30), 0);
            assert!(gpa >= 4 << 30);
        }
        let pool = GpuPoolLayout { file: PathBuf::from("/dev/shm/x/gpu-pool.pmem"), bytes: POOL };
        assert_eq!(
            gpu_pool_rustos_pmem_arg(&pool, 0x1_c000_0000).unwrap(),
            format!("file=/dev/shm/x/gpu-pool.pmem,size={POOL},readonly=off,addr={}", 0x1_c000_0000u64)
        );
        assert!(gpu_pool_rustos_pmem_arg(&GpuPoolLayout { file: PathBuf::from("/a,b"), bytes: POOL }, 1).is_err());
        // Without a pool the DVM keeps its single `--memory` argument.
        for mib in [1024, 2048, 4096] {
            for (shared, suffix) in [(false, ""), (true, ",shared=on")] {
                assert_eq!(gpu_pool_dvm_memory_args(shared, None, mib, 2, None).unwrap(),
                    ["--memory".to_owned(), format!("size={mib}M{suffix}")]);
            }
        }
        let args = gpu_pool_dvm_memory_args(true, Some(&pool), 1024, 2, None).unwrap();
        assert_eq!(
            args,
            [
                "--memory",
                "size=0",
                "--memory-zone",
                "id=ram0,size=1024M,shared=on",
                "id=gpupool,size=256M,file=/dev/shm/x/gpu-pool.pmem,shared=on",
                "--numa",
                "guest_numa_id=0,cpus=[0-1],distances=[1@20],memory_zones=ram0",
                "guest_numa_id=1,distances=[0@20],memory_zones=gpupool",
            ]
        );
        assert!(gpu_pool_dvm_memory_args(false, Some(&pool), 1024, 2, None).unwrap()[3] == "id=ram0,size=1024M");
        let fixed_args =
            gpu_pool_dvm_memory_args(false, Some(&pool), 2048, 4, Some(GPU_POOL_DVM_VFIO_FIXED_ADDR))
                .unwrap();
        assert_eq!(
            fixed_args[4],
            "id=gpupool,size=256M,file=/dev/shm/x/gpu-pool.pmem,shared=on,addr=0x100000000"
        );
        assert_eq!(
            gpu_pool_dvm_cmdline(0x1_c000_0000, POOL),
            " rustos_gpu_pool_window=0x1c0000000,0x10000000"
        );
    }

    #[test]
    fn the_pool_backing_is_a_sized_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gpu-pool.pmem");
        create_gpu_pool_backing(&path, 16 * 1024 * 1024).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), 16 * 1024 * 1024);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(create_gpu_pool_backing(&dir.path().join("a,b"), 4096).is_err());
    }

    fn header(flags: u32, descriptor: Option<DvmGpuPoolDescriptor>) -> Vec<u8> {
        let mut bytes = vec![0u8; 256];
        bytes[40..44].copy_from_slice(&flags.to_le_bytes());
        if let Some(descriptor) = descriptor {
            bytes[128..160].copy_from_slice(&descriptor.encode());
        }
        bytes
    }

    #[test]
    fn the_dvm_attestation_names_the_window_and_the_simulator() {
        use driver_domain_protocol::{
            DVM_GPU_RPC_FLAG_DVM_READY, DVM_GPU_RPC_FLAG_POOL_READY, DVM_GPU_RPC_FLAG_POOL_SIM,
            DVM_GPU_RPC_FLAG_RUSTOS_READY,
        };
        let gpa = gpu_pool_gpa_for(2048).unwrap();
        let descriptor = DvmGpuPoolDescriptor { gpa, bytes: POOL, dvm_gpa: 0x4000_0000, node: 1 };
        let all = DVM_GPU_RPC_FLAG_RUSTOS_READY
            | DVM_GPU_RPC_FLAG_DVM_READY
            | DVM_GPU_RPC_FLAG_POOL_READY
            | DVM_GPU_RPC_FLAG_POOL_SIM;
        assert_eq!(validate_gpu_pool_attestation(&header(all, Some(descriptor)), gpa, POOL).unwrap(), descriptor);
        // A production image (no POOL_SIM), a missing readiness bit, an absent
        // or mismatching descriptor, or the wrong node each refuse.
        for missing in [
            DVM_GPU_RPC_FLAG_POOL_SIM,
            DVM_GPU_RPC_FLAG_POOL_READY,
            DVM_GPU_RPC_FLAG_DVM_READY,
            DVM_GPU_RPC_FLAG_RUSTOS_READY,
        ] {
            assert!(validate_gpu_pool_attestation(&header(all & !missing, Some(descriptor)), gpa, POOL).is_err());
        }
        assert!(validate_gpu_pool_attestation(&header(all, None), gpa, POOL).is_err());
        assert!(validate_gpu_pool_attestation(&header(all, Some(descriptor)), gpa + 4096, POOL).is_err());
        assert!(validate_gpu_pool_attestation(&header(all, Some(descriptor)), gpa, POOL / 2).is_err());
        let node0 = DvmGpuPoolDescriptor { node: 0, ..descriptor };
        assert!(validate_gpu_pool_attestation(&header(all, Some(node0)), gpa, POOL).is_err());
        assert!(validate_gpu_pool_attestation(&[0u8; 64], gpa, POOL).is_err());
    }

    #[test]
    fn the_worker_log_needs_no_virgl_capsets() {
        let good = "RustOS gpu-rpc UIO bound: MSI-X vector=33\nrustos-dvm-gpu-rpc: ready render=/dev/dri/renderD128 pool=sim generation=1\nrustos-dvm-gpu-rpc: peer ready (RustOS published RUSTOS_READY)";
        assert!(validate_gpu_pool_worker_log(good).is_ok());
        assert!(validate_gpu_pool_worker_log(&good.replace("UIO bound", "UIO unbound")).is_err());
        assert!(validate_gpu_pool_worker_log(&good.replace("ready render", "x render")).is_err());
        assert!(validate_gpu_pool_worker_log(&good.replace("peer ready", "peer gone")).is_err());
        let rejected = format!("{good}\nrustos-dvm-gpu-rpc: rejected malformed request");
        assert!(validate_gpu_pool_worker_log(&rejected).is_err());
    }

    fn parse(args: &[&str]) -> Result<SmokeOptions> {
        parse_smoke_options(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn option_admission() {
        let options = parse(&["--gpu-pool-probe"]).unwrap();
        assert!(options.gpu_pool_probe);
        assert_eq!(options.gpu_pool_mib, None);
        // The pool lane rides the gpu-rpc channel and the GUI-DVM topology but
        // is not the virtio-gpu render probe.
        assert!(options.dvm_gpu_rpc && options.gui_dvm_surfaces && options.dvm_block_shmem);
        assert!(!options.virtgpu_render_probe);
        for marker in gpu_pool_probe_markers() {
            assert!(options.expected_markers.contains(&marker), "{marker}");
        }
        assert!(!options.expected_markers.iter().any(|marker| marker.starts_with("virtgpu: ")));
        let sized = parse(&["--gpu-pool-probe", "--gpu-pool-mib", "64"]).unwrap();
        assert_eq!(sized.gpu_pool_mib, Some(64));
        // The size flag is meaningless without the lane, and bounded with it.
        assert!(parse(&["--gpu-pool-mib", "64"]).is_err());
        for bad in ["8", "15", "8192", "x", ""] {
            assert!(parse(&["--gpu-pool-probe", "--gpu-pool-mib", bad]).is_err(), "{bad}");
        }
        assert!(parse(&["--gpu-pool-probe", "--gpu-pool-mib"]).is_err());
        // The pool lane never mixes with the other GPU topologies or physical hardware.
        for conflict in [
            &["--gpu-pool-probe", "--mesa-virgl-probe"][..],
            &["--gpu-pool-probe", "--chrome-gpu-launch-probe"][..],
            &["--gpu-pool-probe", "--gpu-render-selftest"][..],
            &["--gpu-pool-probe", "--app-dmabuf-probe"][..],
            &["--gpu-pool-probe", "--recovery-probe", "dvm-restart"][..],
            &["--gpu-pool-probe", "--storage-dvm-only"][..],
            &["--gpu-pool-probe", "--launch-desktop", "chrome.desktop"][..],
        ] {
            assert!(parse(conflict).is_err(), "{conflict:?}");
        }
        assert!(help_mentions_gpu_pool_probe());
    }

    fn help_mentions_gpu_pool_probe() -> bool {
        let help = include_str!("help.rs");
        help.contains("--gpu-pool-probe") && help.contains("--gpu-pool-mib")
    }

    #[test]
    fn the_lane_is_wired_into_every_boot_path() {
        let guest = include_str!("guest.rs");
        assert!(guest.contains("gpu_pool_rustos_pmem_arg"), "RustOS never gets the pool window");
        assert!(guest.contains("gpu_pool_dvm_memory_args"), "the DVM never gets the NUMA pool zone");
        assert!(guest.contains("gpu_pool_dvm_cmdline"), "the DVM kernel never learns the window");
        assert!(guest.contains("gpu_pool_probe_evidence"), "readiness never requires the pool evidence");
        let options = include_str!("options.rs");
        assert!(options.contains("validate_gpu_pool_probe_log") || options.contains("gpu_pool_probe_evidence"));
        let layout = include_str!("layout.rs");
        assert!(layout.contains("create_gpu_pool_backing"));
        assert!(layout.contains("gpu_pool_probe_contract"));
    }
}
