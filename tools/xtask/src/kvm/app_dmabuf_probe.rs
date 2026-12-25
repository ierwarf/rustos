// Evidence for `kvm-smoke --app-dmabuf-probe`: one real application DMA-BUF
// travels allocation (client -> devmgrd -> kernel broker -> Linux DVM export),
// mmap/fill, Wayland import by uiserver, snapshot, release, and finally
// revoke + DVM acknowledgement + scrub, while a forged descriptor is refused by
// the real compositor. Owner contract: `docs/ai/abi/app-dmabuf.md`.
//
// The probe is armed only by a private contract file on the per-run boot disk;
// the production image has no such file and `apps/wayclick` stays on `wl_shm`.

const PRIVATE_APP_DMABUF_PROBE_CONTRACT_PATH: &str = "system/registry/system/appdmabuf-probe-v1.env";
/// Must equal `APP_DMABUF_PROBE_CONTRACT_BODY` in `apps/wayclick`.
const APP_DMABUF_PROBE_CONTRACT_BODY: &[u8] = b"contract=rustos-appdmabuf-probe-v1\n";
/// Any line containing this ends the boot at once (guest and services).
const APP_DMABUF_PROBE_FAIL_MARKER: &str = "app-dmabuf-probe: FAIL";

// The kernel half of the chain is reported as debug milestones (the only kernel
// channel that reaches debugcon in the product build), `name=... arg0= arg1=`:
//   export/revoke-published  arg0=seq   arg1=(offset pages << 32) | length pages
//   export/revoke-ack        arg0=seq   arg1=provider status (0 = success)
//   allocation-granted       arg0=fd    arg1=length bytes
//   range-reclaimed          arg0=0     arg1=(offset pages << 32) | length pages
//                            (emitted only after the scrub succeeded)

/// Splits the packed range of a published/reclaimed milestone into bytes.
fn app_dmabuf_packed_range(line: &str) -> Option<(u64, u64)> {
    let packed = app_dmabuf_field(line, "arg1=")?;
    Some(((packed >> 32) * 4096, (packed & 0xffff_ffff) * 4096))
}

/// The allocation chain in the order the system must perform it. Each entry is
/// a substring of exactly one log line; `validate_app_dmabuf_probe_log` checks
/// that the first occurrence of each follows the previous one.
const APP_DMABUF_PROBE_ALLOCATION_CHAIN: [&str; 5] = [
    "name=app-dmabuf-export-published ",
    "name=app-dmabuf-export-ack ",
    "name=app-dmabuf-allocation-granted ",
    // The kernel grant and client's final Wayland verdict are required.
    // The redundant per-allocation client diagnostic can be dropped.
    "uiserver: app-dmabuf snapshot ok bytes=",
    "uiserver: app-dmabuf buffer released",
];
/// After the client is gone: revoke, DVM acknowledgement, scrubbed reuse.
const APP_DMABUF_PROBE_RETIREMENT_CHAIN: [&str; 3] = [
    "name=app-dmabuf-revoke-published ",
    "name=app-dmabuf-revoke-ack ",
    "name=app-dmabuf-range-reclaimed ",
];
/// The actual rejection reason comes from the compositor; WayClick's final
/// marker requires it to have received `failed` on the forged descriptor's
/// params, as well as the presentation and release events for real buffers.
const APP_DMABUF_PROBE_NEGATIVE: &str = "uiserver: app-dmabuf import refused reason=NotAppBuffer";
const APP_DMABUF_PROBE_PASSED_MARKER: &str =
    "wayclick: app-dmabuf probe passed proof=forged-refused,frame-presented,buffer-released";

fn app_dmabuf_probe_markers() -> Vec<&'static str> {
    let mut markers = Vec::new();
    markers.extend(APP_DMABUF_PROBE_ALLOCATION_CHAIN);
    markers.push(APP_DMABUF_PROBE_NEGATIVE);
    markers.push(APP_DMABUF_PROBE_PASSED_MARKER);
    markers.extend(APP_DMABUF_PROBE_RETIREMENT_CHAIN);
    markers
}

/// The probe's own `FAIL` record, trimmed of the debugcon framing, if present.
fn app_dmabuf_probe_failure(log: &str) -> Option<String> {
    let line = log.lines().find(|line| line.contains(APP_DMABUF_PROBE_FAIL_MARKER))?;
    let at = line.find(APP_DMABUF_PROBE_FAIL_MARKER)?;
    Some(line[at..].trim().trim_end_matches("\\n").to_owned())
}

fn app_dmabuf_field(line: &str, key: &str) -> Option<u64> {
    let rest = line.split(key).nth(1)?;
    let token = rest.split(|c: char| c.is_whitespace() || c == ',').next()?;
    match token.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => token.parse().ok(),
    }
}

/// Byte range the kernel exported to the DVM, from the validated log.
#[derive(Debug, PartialEq, Eq)]
struct AppDmabufProbeEvidence {
    offset: u64,
    length: u64,
}

fn validate_app_dmabuf_probe_log(log: &str) -> Result<AppDmabufProbeEvidence> {
    if let Some(failure) = app_dmabuf_probe_failure(log) {
        bail!("app DMA-BUF probe reported a failure: {failure}");
    }
    let lines: Vec<&str> = log.lines().collect();
    let first = |marker: &str, after: usize| {
        lines
            .iter()
            .enumerate()
            .skip(after)
            .find(|(_, line)| line.contains(marker))
            .map(|(index, _)| index)
    };
    let mut cursor = 0;
    let mut allocation = Vec::with_capacity(APP_DMABUF_PROBE_ALLOCATION_CHAIN.len());
    for marker in APP_DMABUF_PROBE_ALLOCATION_CHAIN {
        let Some(index) = first(marker, cursor) else {
            bail!("app DMA-BUF probe never logged `{marker}` in order");
        };
        allocation.push(lines[index]);
        cursor = index + 1;
    }
    let published = allocation[0];
    let ack = allocation[1];
    if app_dmabuf_field(ack, "arg1=") != Some(0) {
        bail!("DVM export acknowledgement was not a success: {ack}");
    }
    let Some(export_sequence) = app_dmabuf_field(published, "arg0=").filter(|&seq| seq != 0) else {
        bail!("DVM export has no valid sequence: {published}");
    };
    if app_dmabuf_field(ack, "arg0=") != Some(export_sequence) {
        bail!("DVM export acknowledged a different sequence than was published: {published} / {ack}");
    }
    let Some((offset, length)) = app_dmabuf_packed_range(published) else {
        bail!("export record has no range: {published}");
    };
    let aperture_end = offset.checked_add(length);
    if length == 0 || length % 4096 != 0 || offset % 4096 != 0 || aperture_end.is_none_or(|end| end > DVM_APP_BUFFER_REGION_BYTES) {
        bail!("export range is not a page-aligned range inside the aperture: {published}");
    }
    if app_dmabuf_field(allocation[2], "arg1=") != Some(length) {
        bail!("the allocation granted a different length than the export: {}", allocation[2]);
    }
    let Some(passed) = first(APP_DMABUF_PROBE_PASSED_MARKER, cursor) else {
        bail!("wayclick never logged `{APP_DMABUF_PROBE_PASSED_MARKER}` after release");
    };
    if first(APP_DMABUF_PROBE_NEGATIVE, 0).is_none_or(|index| index >= passed) {
        bail!("compositor never refused the forged descriptor before probe success");
    }
    // Startup refusals can locally reclaim the same range before it is ever
    // exported. Another buffer's revoke/ACK also does not retire this one.
    let range = Some((offset, length));
    let [revoke_marker, ack_marker, reclaim_marker] = APP_DMABUF_PROBE_RETIREMENT_CHAIN;
    let Some((revoked, revoke)) = lines.iter().enumerate().skip(passed + 1)
        .find(|(_, line)| line.contains(revoke_marker) && app_dmabuf_packed_range(line) == range) else {
        bail!("the exported range {offset:#x}+{length:#x} was never revoked after use");
    };
    let Some(revoke_sequence) = app_dmabuf_field(revoke, "arg0=").filter(|&seq| seq > export_sequence) else {
        bail!("DVM revoke did not name a new sequence: {revoke}");
    };
    let Some((acknowledged, revoke_ack)) = lines.iter().enumerate().skip(revoked + 1)
        .find(|(_, line)| line.contains(ack_marker) && app_dmabuf_field(line, "arg0=") == Some(revoke_sequence)) else {
        bail!("DVM did not acknowledge revoke sequence {revoke_sequence}");
    };
    if app_dmabuf_field(revoke_ack, "arg1=") != Some(0) {
        bail!("DVM revoke acknowledgement was not a success: {revoke_ack}");
    }
    if !lines.iter().skip(acknowledged + 1)
        .any(|line| line.contains(reclaim_marker) && app_dmabuf_packed_range(line) == range) {
        bail!("the exported range {offset:#x}+{length:#x} was never scrubbed after its revoke ACK");
    }
    Ok(AppDmabufProbeEvidence { offset, length })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppBackingMode {
    CpuControl,
    VirtioGpuStaged,
    PhysicalGpu,
}

impl AppBackingMode {
    fn from_options(options: &SmokeOptions) -> Self {
        if options.app_dmabuf_virtio_gpu {
            Self::VirtioGpuStaged
        } else if options.physical_gpu_bdf.is_some() {
            Self::PhysicalGpu
        } else {
            Self::CpuControl
        }
    }

    fn boot_arg(self) -> &'static str {
        match self {
            Self::CpuControl => " rustos.dvm.app-backing=cpu",
            Self::VirtioGpuStaged => " rustos.dvm.app-backing=virtio-staged",
            Self::PhysicalGpu => " rustos.dvm.app-backing=gpu",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::CpuControl => "CPU control, not GPU evidence",
            Self::VirtioGpuStaged => "virtio-gpu/virgl + GPU fence (CPU upload/readback, no direct PRIME)",
            Self::PhysicalGpu => "hardware EGL + GPU fence",
        }
    }
}

const PHYSICAL_NATIVE_FENCE_MARKER: &str =
    "rustos-dvm-app-backing: physical-native-fence driver=amdgpu device=1002:1900 sync_file=completed";

/// Require native sync_file evidence before the physical copy marker, cross-VM
/// byte comparison, and both range retirements. A generic GL fence is not enough.
fn validate_app_backing_probe_log(rustos: &str, dvm: &str, mode: AppBackingMode) -> Result<()> {
    let copy = match mode {
        AppBackingMode::CpuControl => "rustos-dvm-app-backing: copied mode=cpu bytes=4096 fence=none",
        AppBackingMode::VirtioGpuStaged => "rustos-dvm-app-backing: copied mode=virtio-staged bytes=4096 fence=signaled",
        AppBackingMode::PhysicalGpu => "rustos-dvm-app-backing: copied mode=gpu bytes=4096 fence=signaled",
    };
    if mode == AppBackingMode::VirtioGpuStaged && !dvm.lines().any(|line| {
        line.contains("rustos-dvm-app-backing: virtio-gpu renderer=virgl")
            && line.contains(" prime-source=ENODEV prime-destination=ENODEV")
    }) {
        bail!("DVM did not report virgl and the external PRIME restriction for both fds");
    }
    if dvm.contains("rustos-dvm-app-backing: FAIL") {
        bail!("DVM backing worker failed");
    }
    let matching = |marker: &str| {
        let mut lines = dvm.lines().enumerate().filter(|(_, line)| line.trim_end().ends_with(marker));
        let (index, _) = lines.next()?;
        lines.next().is_none().then_some(index)
    };
    let copy_index = matching(copy).with_context(|| format!("DVM did not record exactly one `{copy}`"))?;
    if mode == AppBackingMode::PhysicalGpu && !matching(PHYSICAL_NATIVE_FENCE_MARKER)
        .is_some_and(|index| index < copy_index)
    {
        bail!("DVM did not complete exactly one physical AMD sync_file before reporting the copy");
    }
    for role in ["source", "destination"] {
        let stale = format!("rustos-dvm-app-backing: stale mmap refused role={role}");
        if !matching(&stale).is_some_and(|index| index > copy_index) {
            bail!("DVM did not reject a stale {role} mmap after the copy and revoke");
        }
    }
    let (_, run) = rustos.split_once("wayclick: app-backing begin")
        .context("RustOS backing probe never started")?;
    let (exports, retirements) = run.split_once("wayclick: app-backing verified bytes=4096")
        .context("RustOS did not verify the copied bytes")?;
    let [exported, export_ack, ..] = APP_DMABUF_PROBE_ALLOCATION_CHAIN;
    let mut ranges = Vec::new();
    let mut last_ack = 0;
    let mut lines = exports.lines();
    while let Some((line, (offset, len))) = lines.find_map(|line| {
        if !line.contains(exported) {
            return None;
        }
        app_dmabuf_packed_range(line)
            .filter(|&(_, len)| len == 8192)
            .map(|range| (line, range))
    }) {
        let seq = app_dmabuf_field(line, "arg0=").filter(|&seq| seq > last_ack)
            .context("backing export publication missing a new sequence")?;
        if offset.checked_add(len).is_none_or(|end| end > DVM_APP_BUFFER_REGION_BYTES) {
            bail!("backing export outside app aperture: {line}");
        }
        if !lines.find(|line| line.contains(export_ack) || line.contains(exported))
            .is_some_and(|ack| ack.contains(export_ack) && app_dmabuf_field(ack, "arg0=") == Some(seq) &&
                app_dmabuf_field(ack, "arg1=") == Some(0)) {
            bail!("backing export {seq} was not acknowledged");
        }
        ranges.push((offset, len));
        last_ack = seq;
    }
    let [(a, alen), (b, blen)] = ranges.as_slice() else {
        bail!("expected exactly two backing exports, got {ranges:?}");
    };
    if a < &(b + blen) && b < &(a + alen) {
        bail!("backing exports overlap: {ranges:?}");
    }
    let [revoke, revoke_ack, reclaim] = APP_DMABUF_PROBE_RETIREMENT_CHAIN;
    for range in ranges {
        let mut lines = retirements.lines();
        let line = lines.find(|line| line.contains(revoke) && app_dmabuf_packed_range(line) == Some(range))
            .with_context(|| format!("backing range {range:?} was never revoked"))?;
        let seq = app_dmabuf_field(line, "arg0=").filter(|&seq| seq > last_ack)
            .context("backing revoke missing a new sequence")?;
        let ack = lines.find(|line| line.contains(revoke_ack) && app_dmabuf_field(line, "arg0=") == Some(seq))
            .with_context(|| format!("no acknowledgement for backing revoke {seq}"))?;
        if app_dmabuf_field(ack, "arg1=") != Some(0) ||
            !lines.any(|line| line.contains(reclaim) && app_dmabuf_packed_range(line) == Some(range)) {
            bail!("backing range {range:?} lost its successful revoke/scrub chain");
        }
    }
    Ok(())
}

#[cfg(test)]
mod app_dmabuf_probe_tests {
    use super::*;

    fn ms(name: &str, arg0: u64, arg1: u64) -> String {
        format!("seq=9 lvl=info cat=compat msg=\"milestone-begin v=1 cat=compat name={name} arg0={arg0:#x} arg1={arg1:#x} pid=5 milestone-end\"")
    }
    fn range(offset: u64, length: u64) -> u64 {
        ((offset / 4096) << 32) | (length / 4096)
    }

    fn good() -> Vec<String> {
        vec![
            "wayclick: app-dmabuf probe forged fd sent".into(),
            "uiserver: app-dmabuf import refused reason=NotAppBuffer".into(),
            ms("app-dmabuf-export-published", 1, range(0, 0x271000)),
            ms("app-dmabuf-export-ack", 1, 0),
            ms("app-dmabuf-allocation-granted", 5, 0x271000),
            "uiserver: app-dmabuf snapshot ok bytes=1664000".into(),
            "uiserver: app-dmabuf buffer released".into(),
            APP_DMABUF_PROBE_PASSED_MARKER.into(),
            ms("app-dmabuf-revoke-published", 3, range(0, 0x271000)),
            ms("app-dmabuf-revoke-ack", 3, 0),
            ms("app-dmabuf-range-reclaimed", 0, range(0, 0x271000)),
        ]
    }
    fn join(lines: &[String]) -> String {
        lines.join("\n")
    }

    #[test]
    fn backing_requires_exact_mode_distinct_ranges_and_both_revoke_chains() {
        let mut lines = vec![
            "wayclick: app-backing begin".to_owned(),
            ms("app-dmabuf-export-published", 4, range(0, 8192)),
            ms("app-dmabuf-export-ack", 4, 0),
            ms("app-dmabuf-export-published", 5, range(8192, 8192)),
            ms("app-dmabuf-export-ack", 5, 0),
            "wayclick: app-backing verified bytes=4096".to_owned(),
            ms("app-dmabuf-revoke-published", 6, range(8192, 8192)),
            ms("app-dmabuf-revoke-ack", 6, 0),
            ms("app-dmabuf-range-reclaimed", 0, range(8192, 8192)),
            ms("app-dmabuf-revoke-published", 7, range(0, 8192)),
            ms("app-dmabuf-revoke-ack", 7, 0),
            ms("app-dmabuf-range-reclaimed", 0, range(0, 8192)),
        ];
        let stale = "rustos-dvm-app-backing: stale mmap refused role=source\nrustos-dvm-app-backing: stale mmap refused role=destination";
        let cpu = format!("rustos-dvm-app-backing: copied mode=cpu bytes=4096 fence=none\n{stale}");
        let gpu_old = format!("rustos-dvm-app-backing: copied mode=gpu bytes=4096 fence=signaled\n{stale}");
        let gpu = format!("{PHYSICAL_NATIVE_FENCE_MARKER}\n{gpu_old}");
        use AppBackingMode::{CpuControl, PhysicalGpu, VirtioGpuStaged};
        let staged = format!("rustos-dvm-app-backing: copied mode=virtio-staged bytes=4096 fence=signaled\n{stale}");
        let prime = "rustos-dvm-app-backing: virtio-gpu renderer=virgl (AMD) prime-source=ENODEV prime-destination=ENODEV";
        let virtio = format!("{prime}\n{staged}");
        assert!(validate_app_backing_probe_log(&join(&lines), &cpu, CpuControl).is_ok());
        assert!(validate_app_backing_probe_log(&join(&lines), &gpu, PhysicalGpu).is_ok());
        for incorrect in [
            gpu_old.clone(),
            format!("{gpu_old}\n{PHYSICAL_NATIVE_FENCE_MARKER}"),
            format!("{PHYSICAL_NATIVE_FENCE_MARKER}\n{gpu}"),
            gpu.replace("sync_file=completed", "sync_file=pending"),
            gpu.replace("device=1002:1900", "device=8086:1234"),
            format!("{stale}\n{PHYSICAL_NATIVE_FENCE_MARKER}\nrustos-dvm-app-backing: copied mode=gpu bytes=4096 fence=signaled"),
        ] {
            assert!(validate_app_backing_probe_log(&join(&lines), &incorrect, PhysicalGpu).is_err(), "{incorrect}");
        }
        assert!(validate_app_backing_probe_log(&join(&lines), &virtio, VirtioGpuStaged).is_ok());
        assert!(validate_app_backing_probe_log(&join(&lines), &cpu, PhysicalGpu).is_err());
        assert!(validate_app_backing_probe_log(&join(&lines), &gpu, VirtioGpuStaged).is_err());
        assert!(validate_app_backing_probe_log(&join(&lines), &staged, VirtioGpuStaged).is_err());
        assert!(validate_app_backing_probe_log(&join(&lines), "", CpuControl).is_err());
        let last = lines.pop().unwrap();
        assert!(validate_app_backing_probe_log(&join(&lines), &cpu, CpuControl).is_err());
        lines.push(last);
        lines[3] = ms("app-dmabuf-export-published", 5, range(4096, 8192));
        assert!(validate_app_backing_probe_log(&join(&lines), &cpu, CpuControl).is_err());
    }

    #[test]
    fn complete_ordered_log_is_accepted_with_its_range() {
        let evidence = validate_app_dmabuf_probe_log(&join(&good())).unwrap();
        assert_eq!(evidence, AppDmabufProbeEvidence { offset: 0, length: 0x271000 });
    }

    #[test]
    fn every_required_marker_is_individually_required() {
        for marker in app_dmabuf_probe_markers() {
            let lines: Vec<String> = good().into_iter().filter(|l| !l.contains(marker)).collect();
            assert!(validate_app_dmabuf_probe_log(&join(&lines)).is_err(), "{marker}");
        }
    }

    #[test]
    fn reordered_allocation_chain_is_refused() {
        let mut lines = good();
        lines.swap(2, 3);
        assert!(validate_app_dmabuf_probe_log(&join(&lines)).is_err());
    }

    fn replace_milestone(lines: &mut [String], name: &str, arg0: u64, arg1: u64) {
        let marker = format!("name={name} ");
        *lines.iter_mut().find(|line| line.contains(&marker)).unwrap() = ms(name, arg0, arg1);
    }

    #[test]
    fn provider_failure_wrong_sequence_and_wrong_range_are_refused() {
        for (name, arg0, arg1) in [
            ("app-dmabuf-export-ack", 1, 22),
            ("app-dmabuf-export-ack", 2, 0),
            ("app-dmabuf-range-reclaimed", 0, range(0x1000, 0x271000)),
            ("app-dmabuf-revoke-ack", 3, 5),
            ("app-dmabuf-export-published", 1, range(0x1ffff000, 0x2000)),
        ] {
            let mut lines = good();
            replace_milestone(&mut lines, name, arg0, arg1);
            assert!(validate_app_dmabuf_probe_log(&join(&lines)).is_err(), "{name}");
        }
    }

    #[test]
    fn startup_scrub_and_other_buffers_ack_cannot_stand_in_for_exact_retirement() {
        let mut lines = good();
        let old_reclaim = lines.pop().unwrap();
        lines.insert(0, old_reclaim);
        lines.push(ms("app-dmabuf-range-reclaimed", 0, range(0x300000, 0x271000)));
        assert!(validate_app_dmabuf_probe_log(&join(&lines)).is_err());

        let mut lines = good();
        replace_milestone(&mut lines, "app-dmabuf-revoke-ack", 2, 0);
        assert!(validate_app_dmabuf_probe_log(&join(&lines)).is_err());

        let mut lines = good();
        replace_milestone(&mut lines, "app-dmabuf-revoke-published", 3, range(0x300000, 0x271000));
        assert!(validate_app_dmabuf_probe_log(&join(&lines)).is_err());
    }

    #[test]
    fn fail_marker_is_extracted_for_fail_fast_and_refused_by_validation() {
        assert_eq!(app_dmabuf_probe_failure(&join(&good())), None);
        let mut lines = good();
        lines.insert(2, "app-dmabuf-probe: FAIL forged fd was imported by the compositor\\n".into());
        assert_eq!(
            app_dmabuf_probe_failure(&join(&lines)).as_deref(),
            Some("app-dmabuf-probe: FAIL forged fd was imported by the compositor")
        );
        assert!(validate_app_dmabuf_probe_log(&join(&lines)).is_err());
    }

    #[test]
    fn flag_arms_graphical_session_and_requires_every_marker() {
        let parsed = parse_smoke_options(["--app-dmabuf-probe".to_string()].into_iter()).unwrap();
        assert!(parsed.app_dmabuf_probe);
        assert!(parsed.gui_dvm_surfaces);
        for marker in app_dmabuf_probe_markers() {
            assert!(parsed.expected_markers.iter().any(|m| m == marker), "{marker}");
        }
        let plain = parse_smoke_options(std::iter::empty::<String>()).unwrap();
        assert!(!plain.app_dmabuf_probe);
        assert!(!plain.expected_markers.iter().any(|m| m.contains("app-dmabuf")));
    }

    #[test]
    fn virtio_backing_flag_requires_a_virtual_dvm() {
        let parse = |args: &[&str]| parse_smoke_options(args.iter().map(|s| (*s).to_owned()));
        let parsed = parse(&["--app-dmabuf-virtio-gpu"]).unwrap();
        assert!(parsed.app_dmabuf_probe && parsed.gui_dvm_surfaces);
        assert_eq!(AppBackingMode::from_options(&parsed), AppBackingMode::VirtioGpuStaged);
        let err = parse(&["--app-dmabuf-virtio-gpu", "--physical-gpu", "0000:65:00.0", "--gpu-firmware", "unused"])
            .err().expect("virtio probe must reject physical passthrough");
        assert!(err.to_string().contains("never uses physical GPU passthrough"));
    }

    #[test]
    fn contract_body_matches_the_client_that_reads_it() {
        let wayclick = include_str!("../../../../apps/wayclick/src/main.rs");
        assert!(wayclick.contains(&format!(
            "const APP_DMABUF_PROBE_CONTRACT_PATH: &str = \"/{PRIVATE_APP_DMABUF_PROBE_CONTRACT_PATH}\";"
        )));
        assert!(wayclick.contains("const APP_DMABUF_PROBE_CONTRACT_BODY: &str = \"contract=rustos-appdmabuf-probe-v1\\n\";"));
        assert_eq!(APP_DMABUF_PROBE_CONTRACT_BODY, b"contract=rustos-appdmabuf-probe-v1\n");
        assert!(wayclick.contains(APP_DMABUF_PROBE_FAIL_MARKER));
        assert!(wayclick.contains(APP_DMABUF_PROBE_PASSED_MARKER));
    }
}
