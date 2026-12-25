//! DVM probe/block/display evidence types, evdev input sanitization, and epoch allocation.
//!
//! - **Owner:** `rustos-driver-domain-host` owns parsing DVM health/block/display evidence and sanitizing Linux evdev input events.
//! - **Boundary:** All guest-supplied evidence fields and evdev events are untrusted until schema, bounds, and range checks succeed.
//! - **Lifecycle:** Parsed per authenticated probe or input stream event; input epochs advance monotonically and fail before wrap.
//! - **Concurrency:** `allocate_input_epoch` uses checked atomic advance to prevent epoch reuse.
//! - **Failure:** Missing fields, bad hex/booleans, invalid evdev codes, or epoch exhaustion fail closed.
//! - **Forbidden:** No reusing an authenticated input epoch and no forwarding unsanitized evdev records.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeResult {
    pub peer_cid: u32,
    pub inventory_count: u32,
    pub driver_inventory: DvmDriverInventory,
    pub display_evidence: Option<DvmDisplayEvidence>,
    pub block_evidence: Option<DvmBlockEvidence>,
}

/// DVM-local driver binding snapshot. These values prove only that the Linux
/// domain owns its virtual devices; they are deliberately not a claim that a
/// high-bandwidth RustOS data plane exists yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmDriverInventory {
    pub virtio_net_bound: bool,
    pub virtio_gpu_bound: bool,
    pub display_driver_bound: bool,
    pub display_relay_ready: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DvmBlockEvidence {
    pub generation: u64,
    pub driver: String,
    pub pci_vendor: u16,
    pub pci_device: u16,
    pub guest_pci_bdf: String,
    pub block_name: String,
    pub capacity_sectors: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub features: u64,
    pub read_only: bool,
}

/// One fresh, relay-produced physical page-flip sample returned through the
/// launch-authenticated DVM control channel.  Absence is valid for non-display
/// and virtual KVM probes, but a physical schema-3 policy never accepts it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DvmDisplayEvidence {
    pub sample_sequence: u64,
    pub sample_age_ms: u64,
    pub driver: String,
    pub pci_vendor: u16,
    pub pci_device: u16,
    pub guest_pci_bdf: String,
    pub connector_id: u32,
    pub mode_width: u32,
    pub mode_height: u32,
    pub source_path: String,
    pub zero_copy: bool,
    pub gpu_composition: bool,
    pub explicit_fence: bool,
    pub atomic_kms_scanout: bool,
    pub scanout_buffers: u32,
    pub staged_damage_copy: bool,
    pub window_ns: u64,
    pub frame_hz_milli: u64,
    pub pageflip_completions: u64,
    pub cpu_copy_us_avg: u64,
    pub pageflip_latency_us_avg: u64,
    pub pageflip_latency_us_max: u64,
    pub atomic_commit_us_avg: u64,
}


pub(super) fn parse_block_evidence(fields: &BTreeMap<String, String>) -> Result<Option<DvmBlockEvidence>> {
    const REQUIRED: [&str; 14] = [
        "id",
        "op",
        "status",
        "generation",
        "driver",
        "pci-vendor",
        "pci-device",
        "guest-pci-bdf",
        "block-name",
        "capacity-sectors",
        "logical-block-size",
        "physical-block-size",
        "features",
        "read-only",
    ];
    if !has_exact_fields(fields, &REQUIRED)
        || fields.get("op") != Some(&"block-evidence-v1".to_owned())
    {
        bail!("invalid Linux DVM block evidence response");
    }
    match fields.get("status").map(String::as_str) {
        Some("unavailable") => {
            for key in [
                "generation",
                "capacity-sectors",
                "logical-block-size",
                "physical-block-size",
            ] {
                if fields.get(key).map(String::as_str) != Some("0") {
                    bail!("nonzero field in unavailable Linux DVM block evidence");
                }
            }
            if fields.get("driver").map(String::as_str) != Some("missing")
                || fields.get("pci-vendor").map(String::as_str) != Some("0000")
                || fields.get("pci-device").map(String::as_str) != Some("0000")
                || fields.get("guest-pci-bdf").map(String::as_str) != Some("none")
                || fields.get("block-name").map(String::as_str) != Some("none")
                || fields.get("features").map(String::as_str) != Some("0000000000000000")
                || fields.get("read-only").map(String::as_str) != Some("no")
            {
                bail!("invalid unavailable Linux DVM block evidence sentinel");
            }
            Ok(None)
        }
        Some("ok") => {
            let driver = fields
                .get("driver")
                .ok_or_else(|| anyhow!("Linux DVM block evidence omitted driver"))?
                .to_owned();
            validate_driver_name(&driver, "Linux DVM block evidence")?;
            // Admitted storage controller classes of the DVM block relay. A
            // physical-assignment policy still names only `nvme` or `ahci`
            // (`PhysicalStoragePolicy`), so `virtio_blk` evidence from the
            // paravirtual KVM-harness disk parses but can never satisfy it.
            if !matches!(driver.as_str(), "nvme" | "ahci" | "virtio_blk") {
                bail!("Linux DVM block evidence names an unsupported driver");
            }
            let guest_pci_bdf = fields
                .get("guest-pci-bdf")
                .ok_or_else(|| anyhow!("Linux DVM block evidence omitted guest PCI BDF"))?
                .to_owned();
            validate_pci_bdf(&guest_pci_bdf, "Linux DVM block evidence")?;
            let block_name = fields
                .get("block-name")
                .ok_or_else(|| anyhow!("Linux DVM block evidence omitted block name"))?
                .to_owned();
            if block_name.is_empty()
                || block_name.len() > 64
                || !block_name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                bail!("invalid Linux DVM block evidence block name");
            }
            let features = parse_fixed_hex_u64(
                fields
                    .get("features")
                    .ok_or_else(|| anyhow!("Linux DVM block evidence omitted features"))?,
                "features",
            )?;
            let evidence = DvmBlockEvidence {
                generation: parse_display_u64(fields, "generation")?,
                driver,
                pci_vendor: parse_pci_id_field(fields, "pci-vendor")?,
                pci_device: parse_pci_id_field(fields, "pci-device")?,
                guest_pci_bdf,
                block_name,
                capacity_sectors: parse_display_u64(fields, "capacity-sectors")?,
                logical_block_size: parse_display_u64(fields, "logical-block-size")?
                    .try_into()
                    .context("Linux DVM logical block size exceeds u32")?,
                physical_block_size: parse_display_u64(fields, "physical-block-size")?
                    .try_into()
                    .context("Linux DVM physical block size exceeds u32")?,
                features,
                read_only: parse_display_bool(fields, "read-only")?,
            };
            if evidence.generation == 0 {
                bail!("Linux DVM block evidence has a zero generation");
            }
            Ok(Some(evidence))
        }
        _ => bail!("invalid Linux DVM block evidence status"),
    }
}

pub(super) fn parse_fixed_hex_u64(value: &str, key: &str) -> Result<u64> {
    if value.len() != 16 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid Linux DVM block evidence {key}");
    }
    u64::from_str_radix(value, 16)
        .with_context(|| format!("invalid Linux DVM block evidence {key}"))
}

pub(super) fn parse_display_evidence(fields: &BTreeMap<String, String>) -> Result<Option<DvmDisplayEvidence>> {
    const REQUIRED: [&str; 26] = [
        "id",
        "op",
        "status",
        "sample-sequence",
        "sample-age-ms",
        "driver",
        "pci-vendor",
        "pci-device",
        "guest-pci-bdf",
        "connector-id",
        "mode-width",
        "mode-height",
        "source-path",
        "zero-copy",
        "gpu-composition",
        "explicit-fence",
        "atomic-kms-scanout",
        "scanout-buffers",
        "staged-damage-copy",
        "window-ns",
        "frame-hz-milli",
        "pageflip-completions",
        "cpu-copy-us-avg",
        "pageflip-latency-us-avg",
        "pageflip-latency-us-max",
        "atomic-commit-us-avg",
    ];
    if !has_exact_fields(fields, &REQUIRED)
        || fields.get("op") != Some(&"display-evidence-v2".to_owned())
    {
        bail!("invalid Linux DVM display evidence response");
    }
    match fields.get("status").map(String::as_str) {
        Some("unavailable") => {
            for key in [
                "sample-sequence",
                "sample-age-ms",
                "connector-id",
                "mode-width",
                "mode-height",
                "scanout-buffers",
                "window-ns",
                "frame-hz-milli",
                "pageflip-completions",
                "cpu-copy-us-avg",
                "pageflip-latency-us-avg",
                "pageflip-latency-us-max",
                "atomic-commit-us-avg",
            ] {
                if fields.get(key).map(String::as_str) != Some("0") {
                    bail!("nonzero field in unavailable Linux DVM display evidence");
                }
            }
            if fields.get("driver").map(String::as_str) != Some("missing")
                || fields.get("pci-vendor").map(String::as_str) != Some("0000")
                || fields.get("pci-device").map(String::as_str) != Some("0000")
                || fields.get("guest-pci-bdf").map(String::as_str) != Some("none")
                || fields.get("source-path").map(String::as_str) != Some("none")
                || fields.get("zero-copy").map(String::as_str) != Some("no")
                || fields.get("gpu-composition").map(String::as_str) != Some("no")
                || fields.get("explicit-fence").map(String::as_str) != Some("no")
                || fields.get("atomic-kms-scanout").map(String::as_str) != Some("no")
                || fields.get("staged-damage-copy").map(String::as_str) != Some("no")
            {
                bail!("invalid unavailable Linux DVM display evidence sentinel");
            }
            Ok(None)
        }
        Some("ok") => {
            let driver = fields
                .get("driver")
                .ok_or_else(|| anyhow!("Linux DVM display evidence omitted driver"))?
                .to_owned();
            validate_driver_name(&driver, "Linux DVM display evidence")?;
            let pci_vendor = parse_pci_id_field(fields, "pci-vendor")?;
            let pci_device = parse_pci_id_field(fields, "pci-device")?;
            let guest_pci_bdf = fields
                .get("guest-pci-bdf")
                .ok_or_else(|| anyhow!("Linux DVM display evidence omitted guest PCI BDF"))?
                .to_owned();
            validate_pci_bdf(&guest_pci_bdf, "Linux DVM display evidence")?;
            let evidence = DvmDisplayEvidence {
                sample_sequence: parse_display_u64(fields, "sample-sequence")?,
                sample_age_ms: parse_display_u64(fields, "sample-age-ms")?,
                driver,
                pci_vendor,
                pci_device,
                guest_pci_bdf,
                connector_id: u32::try_from(parse_display_u64(fields, "connector-id")?)
                    .context("Linux DVM display connector ID overflow")?,
                mode_width: u32::try_from(parse_display_u64(fields, "mode-width")?)
                    .context("Linux DVM display width overflow")?,
                mode_height: u32::try_from(parse_display_u64(fields, "mode-height")?)
                    .context("Linux DVM display height overflow")?,
                source_path: fields
                    .get("source-path")
                    .filter(|value| value.as_str() == "dmabuf")
                    .ok_or_else(|| anyhow!("invalid Linux DVM display source path"))?
                    .to_owned(),
                zero_copy: parse_display_bool(fields, "zero-copy")?,
                gpu_composition: parse_display_bool(fields, "gpu-composition")?,
                explicit_fence: parse_display_bool(fields, "explicit-fence")?,
                atomic_kms_scanout: parse_display_bool(fields, "atomic-kms-scanout")?,
                scanout_buffers: u32::try_from(parse_display_u64(fields, "scanout-buffers")?)
                    .context("Linux DVM display scanout buffer count overflow")?,
                staged_damage_copy: parse_display_bool(fields, "staged-damage-copy")?,
                window_ns: parse_display_u64(fields, "window-ns")?,
                frame_hz_milli: parse_display_u64(fields, "frame-hz-milli")?,
                pageflip_completions: parse_display_u64(fields, "pageflip-completions")?,
                cpu_copy_us_avg: parse_display_u64(fields, "cpu-copy-us-avg")?,
                pageflip_latency_us_avg: parse_display_u64(fields, "pageflip-latency-us-avg")?,
                pageflip_latency_us_max: parse_display_u64(fields, "pageflip-latency-us-max")?,
                atomic_commit_us_avg: parse_display_u64(fields, "atomic-commit-us-avg")?,
            };
            if evidence.sample_sequence == 0 || evidence.pageflip_completions == 0 {
                bail!("Linux DVM display evidence lacks a completed physical page flip");
            }
            Ok(Some(evidence))
        }
        _ => bail!("invalid Linux DVM display evidence status"),
    }
}

pub(super) fn parse_pci_id_field(fields: &BTreeMap<String, String>, key: &str) -> Result<u16> {
    let value = fields
        .get(key)
        .ok_or_else(|| anyhow!("Linux DVM display evidence omitted {key}"))?;
    if value.len() != 4
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("invalid Linux DVM display evidence {key}");
    }
    u16::from_str_radix(value, 16).with_context(|| format!("invalid display evidence {key}"))
}

pub(super) fn parse_display_bool(fields: &BTreeMap<String, String>, key: &str) -> Result<bool> {
    match fields.get(key).map(String::as_str) {
        Some("yes") => Ok(true),
        Some("no") => Ok(false),
        _ => bail!("invalid Linux DVM display evidence {key}"),
    }
}

pub(super) fn parse_display_u64(fields: &BTreeMap<String, String>, key: &str) -> Result<u64> {
    fields
        .get(key)
        .ok_or_else(|| anyhow!("Linux DVM display evidence omitted {key}"))?
        .parse::<u64>()
        .with_context(|| format!("invalid Linux DVM display evidence {key}"))
}

pub(super) fn parse_driver_inventory_state(fields: &BTreeMap<String, String>, key: &str) -> Result<bool> {
    match fields.get(key).map(String::as_str) {
        Some("bound") => Ok(true),
        Some("missing") => Ok(false),
        Some(value) => bail!("invalid Linux DVM driver inventory state {key}={value:?}"),
        None => bail!("Linux DVM driver inventory omitted {key}"),
    }
}

pub(super) fn parse_ready_inventory_state(fields: &BTreeMap<String, String>, key: &str) -> Result<bool> {
    match fields.get(key).map(String::as_str) {
        Some("ready") => Ok(true),
        Some("missing") => Ok(false),
        Some(value) => bail!("invalid Linux DVM readiness inventory state {key}={value:?}"),
        None => bail!("Linux DVM readiness inventory omitted {key}"),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LinuxEvdevKeyEvent {
    pub(super) code: u16,
    pub(super) value: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LinuxEvdevPointerEvent {
    pub(super) dx: i16,
    pub(super) dy: i16,
    pub(super) wheel_vertical: i16,
    pub(super) wheel_horizontal: i16,
    pub(super) buttons: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LinuxEvdevPointerPositionEvent {
    pub(super) x: u16,
    pub(super) y: u16,
    pub(super) wheel_vertical: i16,
    pub(super) wheel_horizontal: i16,
    pub(super) buttons: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LinuxEvdevInputEvent {
    Key(LinuxEvdevKeyEvent),
    Pointer(LinuxEvdevPointerEvent),
    PointerPosition(LinuxEvdevPointerPositionEvent),
}

pub(super) fn parse_linux_evdev_input_event(
    message: &Message,
    id: u32,
    operation: &str,
) -> Result<LinuxEvdevInputEvent> {
    if message.kind != "EVENT"
        || message.fields.get("id") != Some(&id.to_string())
        || message.fields.get("op") != Some(&operation.to_owned())
    {
        bail!("invalid Linux DVM input stream event");
    }
    match message.fields.get("type").map(String::as_str) {
        Some("key") => parse_linux_evdev_key_event(message),
        Some("pointer") => parse_linux_evdev_pointer_event(message),
        Some("pointer-position") => parse_linux_evdev_pointer_position_event(message),
        _ => bail!("rejected unknown Linux DVM input event type"),
    }
}

pub(super) fn parse_linux_evdev_key_event(message: &Message) -> Result<LinuxEvdevInputEvent> {
    if message.kind != "EVENT"
        || !has_exact_fields(&message.fields, &["id", "op", "type", "code", "value"])
        || message.fields.get("type") != Some(&"key".to_owned())
    {
        bail!("invalid Linux DVM input stream event");
    }
    let code = message
        .fields
        .get("code")
        .ok_or_else(|| anyhow!("Linux DVM input event omitted key code"))?
        .parse::<u16>()
        .context("invalid Linux DVM input key code")?;
    let value = message
        .fields
        .get("value")
        .ok_or_else(|| anyhow!("Linux DVM input event omitted key value"))?
        .parse::<u8>()
        .context("invalid Linux DVM input key value")?;
    if code == 0 || code > LINUX_EVDEV_KEY_MAX || value > 2 {
        bail!("rejected out-of-range Linux DVM key event code={code} value={value}");
    }
    Ok(LinuxEvdevInputEvent::Key(LinuxEvdevKeyEvent {
        code,
        value,
    }))
}

pub(super) fn parse_linux_evdev_pointer_event(message: &Message) -> Result<LinuxEvdevInputEvent> {
    if !has_exact_fields(
        &message.fields,
        &[
            "id", "op", "type", "dx", "dy", "wheel-v", "wheel-h", "buttons",
        ],
    ) {
        bail!("invalid Linux DVM pointer event fields");
    }
    let parse_axis = |field: &str| -> Result<i16> {
        message
            .fields
            .get(field)
            .ok_or_else(|| anyhow!("Linux DVM pointer event omitted {field}"))?
            .parse::<i16>()
            .with_context(|| format!("invalid Linux DVM pointer {field}"))
    };
    let buttons = message
        .fields
        .get("buttons")
        .ok_or_else(|| anyhow!("Linux DVM pointer event omitted buttons"))?
        .parse::<u8>()
        .context("invalid Linux DVM pointer buttons")?;
    if buttons & !RUSTOS_POINTER_BUTTON_MASK != 0 {
        bail!("rejected Linux DVM pointer buttons {buttons:#x}");
    }
    Ok(LinuxEvdevInputEvent::Pointer(LinuxEvdevPointerEvent {
        dx: parse_axis("dx")?,
        dy: parse_axis("dy")?,
        wheel_vertical: parse_axis("wheel-v")?,
        wheel_horizontal: parse_axis("wheel-h")?,
        buttons,
    }))
}

pub(super) fn parse_linux_evdev_pointer_position_event(message: &Message) -> Result<LinuxEvdevInputEvent> {
    if !has_exact_fields(
        &message.fields,
        &[
            "id", "op", "type", "x", "y", "wheel-v", "wheel-h", "buttons",
        ],
    ) {
        bail!("invalid Linux DVM absolute pointer event fields");
    }
    let parse_axis = |field: &str| -> Result<i16> {
        message
            .fields
            .get(field)
            .ok_or_else(|| anyhow!("Linux DVM absolute pointer event omitted {field}"))?
            .parse::<i16>()
            .with_context(|| format!("invalid Linux DVM absolute pointer {field}"))
    };
    let x = message
        .fields
        .get("x")
        .ok_or_else(|| anyhow!("Linux DVM absolute pointer event omitted x"))?
        .parse::<u16>()
        .context("invalid Linux DVM absolute pointer x")?;
    let y = message
        .fields
        .get("y")
        .ok_or_else(|| anyhow!("Linux DVM absolute pointer event omitted y"))?
        .parse::<u16>()
        .context("invalid Linux DVM absolute pointer y")?;
    let buttons = message
        .fields
        .get("buttons")
        .ok_or_else(|| anyhow!("Linux DVM absolute pointer event omitted buttons"))?
        .parse::<u8>()
        .context("invalid Linux DVM absolute pointer buttons")?;
    if x > RUSTOS_POINTER_POSITION_MAX_X
        || y > RUSTOS_POINTER_POSITION_MAX_Y
        || buttons & !RUSTOS_POINTER_BUTTON_MASK != 0
    {
        bail!("rejected out-of-range Linux DVM absolute pointer event");
    }
    Ok(LinuxEvdevInputEvent::PointerPosition(
        LinuxEvdevPointerPositionEvent {
            x,
            y,
            wheel_vertical: parse_axis("wheel-v")?,
            wheel_horizontal: parse_axis("wheel-h")?,
            buttons,
        },
    ))
}

pub(super) fn valid_evdev_endpoint(value: Option<&String>) -> bool {
    value.is_some_and(|value| {
        value.strip_prefix("event").is_some_and(|index| {
            !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
        })
    })
}

pub(super) fn send_input_cleanup(
    sink: &mut impl RustosInputSink,
    epoch: u32,
    next_sequence: &mut u32,
    pressed_keys: &BTreeSet<u16>,
    pointer_buttons: u8,
) -> Result<()> {
    for &code in pressed_keys {
        send_input_cleanup_frame_with_sequence(sink, next_sequence, |sequence| {
            RustosInputFrame::linux_evdev_key(epoch, sequence, code, 0)
        })?;
    }
    if pointer_buttons != 0 {
        send_input_cleanup_frame_with_sequence(sink, next_sequence, |sequence| {
            RustosInputFrame::linux_evdev_pointer(epoch, sequence, 0, 0, 0, 0, 0)
        })?;
    }
    send_input_cleanup_frame_with_sequence(sink, next_sequence, |sequence| {
        RustosInputFrame::session_end(epoch, sequence)
    })
}

pub(super) fn send_input_cleanup_frame_with_sequence(
    sink: &mut impl RustosInputSink,
    next_sequence: &mut u32,
    make_frame: impl FnOnce(u32) -> core::result::Result<RustosInputFrame, DvmInputFrameError>,
) -> Result<()> {
    if *next_sequence == 0 || *next_sequence > u32::MAX - 1 {
        bail!("RustOS input relay has no sequence reserved for cleanup");
    }
    let frame = make_frame(*next_sequence)?;
    sink.send_input_cleanup_frame(&frame)?;
    *next_sequence += 1;
    Ok(())
}

pub(super) fn new_input_epoch() -> Result<u32> {
    allocate_input_epoch(&NEXT_INPUT_EPOCH)
}

pub(super) fn allocate_input_epoch(next: &AtomicU32) -> Result<u32> {
    loop {
        let epoch = next.load(Ordering::Relaxed);
        if epoch == 0 || epoch == u32::MAX {
            bail!("RustOS input relay epoch space exhausted; restart hostd before reconnecting");
        }
        if next
            .compare_exchange_weak(epoch, epoch + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(epoch);
        }
    }
}

