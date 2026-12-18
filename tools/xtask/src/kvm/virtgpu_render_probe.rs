// Evidence for the compat virtio-gpu render node under `kvm-smoke --dvm-gpu-rpc`:
// the `apps/virtgpuprobe` session program replays Mesa's virgl winsys ioctl
// sequence against `/dev/dri/renderD128`; RustOS forwards each ioctl over the
// RSDVMGR1 channel to a real virtio-gpu render fd in the DVM, and the probe
// verifies pixels that only the host renderer can have produced. Owner
// contract: `docs/ai/abi/gpu-rpc.md`.
//
// The probe is armed only by a private contract file on the per-run boot disk;
// without it the session program exits at once, silently.

const PRIVATE_VIRTGPU_PROBE_CONTRACT_PATH: &str = "system/registry/system/virtgpuprobe-v1.env";
/// Must equal `CONTRACT_BODY` in `apps/virtgpuprobe/virtgpu_probe.c`.
const VIRTGPU_PROBE_CONTRACT_BODY: &[u8] = b"contract=rustos-virtgpu-probe-v1\n";
/// Any line containing this ends the boot at once.
const VIRTGPU_PROBE_FAIL_MARKER: &str = "virtgpu: FAIL";
const VIRTGPU_PROBE_PASSED_MARKER: &str = "virtgpu: PASS";
/// One `virtgpu: <case> ok` record per case, all required.
const VIRTGPU_PROBE_CASES: [&str; 13] = [
    "version",
    "params",
    "caps",
    "context-init",
    "resource-create",
    "map",
    "execbuffer-fence",
    "sync-file",
    "transfer-readback",
    "multi-chunk-transfer",
    "wait-keeps-cpu-writes",
    "gem-close",
    "many-shadow-maps",
];

/// The Mesa cases (`apps/mesavirgl` through EGL surfaceless) are armed by an
/// extra contract line the probe checks for.
const VIRTGPU_PROBE_MESA_CASES: [&str; 4] = ["mesa-load", "mesa-egl", "mesa-draw", "mesa-transport"];

fn virtgpu_probe_contract(mesa: bool) -> Vec<u8> {
    let mut body = VIRTGPU_PROBE_CONTRACT_BODY.to_vec();
    if mesa {
        body.extend_from_slice(b"mesa=1\n");
    }
    body
}

fn virtgpu_probe_markers(mesa: bool) -> Vec<String> {
    let mut markers: Vec<String> = VIRTGPU_PROBE_CASES
        .iter()
        .map(|case| format!("virtgpu: {case} ok"))
        .collect();
    if mesa {
        markers.extend(VIRTGPU_PROBE_MESA_CASES.iter().map(|case| format!("virtgpu: {case} ok")));
    }
    markers.push(VIRTGPU_PROBE_PASSED_MARKER.to_owned());
    markers
}

/// The probe's own `FAIL` record, trimmed of the debugcon framing, if present.
fn virtgpu_probe_failure(log: &str) -> Option<String> {
    let line = log.lines().find(|line| line.contains(VIRTGPU_PROBE_FAIL_MARKER))?;
    let at = line.find(VIRTGPU_PROBE_FAIL_MARKER)?;
    Some(line[at..].trim().trim_end_matches("\\n").to_owned())
}

fn validate_virtgpu_probe_log(log: &str, mesa: bool) -> Result<()> {
    if let Some(failure) = virtgpu_probe_failure(log) {
        bail!("virtgpu render probe reported a failure: {failure}");
    }
    for marker in virtgpu_probe_markers(mesa) {
        if !log.lines().any(|line| line.contains(&marker)) {
            bail!("virtgpu render probe never logged `{marker}`");
        }
    }
    Ok(())
}

#[cfg(test)]
mod virtgpu_render_probe_tests {
    use super::*;

    fn passing_log() -> String {
        let mut log = String::from("boot noise\nvirtgpu: start\n");
        for case in VIRTGPU_PROBE_CASES {
            log.push_str(&format!("[dbg] virtgpu: {case} ok\n"));
        }
        log.push_str("virtgpu: PASS (13 checks, 0 failures)\n");
        log
    }

    #[test]
    fn complete_log_validates() {
        assert!(validate_virtgpu_probe_log(&passing_log(), false).is_ok());
    }

    #[test]
    fn a_failure_record_wins_over_the_pass_marker() {
        let log = format!("{}virtgpu: FAIL resource-create: x (errno=22)\n", passing_log());
        let err = validate_virtgpu_probe_log(&log, false).unwrap_err().to_string();
        assert!(err.contains("resource-create"), "{err}");
        assert!(virtgpu_probe_failure("noise").is_none());
    }

    #[test]
    fn a_missing_case_is_reported_by_name() {
        for case in ["multi-chunk-transfer", "wait-keeps-cpu-writes", "many-shadow-maps"] {
            let marker = format!("virtgpu: {case} ok");
            let log = passing_log().replace(&marker, "");
            let err = validate_virtgpu_probe_log(&log, false).unwrap_err().to_string();
            assert!(err.contains(&marker), "{err}");
        }
    }

    #[test]
    fn mesa_cases_are_required_only_when_armed() {
        let log = passing_log();
        assert!(validate_virtgpu_probe_log(&log, false).is_ok());
        let err = validate_virtgpu_probe_log(&log, true).unwrap_err().to_string();
        assert!(err.contains("virtgpu: mesa-load ok"), "{err}");
        let armed = format!("{log}virtgpu: mesa-load ok\nvirtgpu: mesa-egl ok\nvirtgpu: mesa-draw ok\nvirtgpu: mesa-transport ok\n");
        assert!(validate_virtgpu_probe_log(&armed, true).is_ok());
        assert_eq!(virtgpu_probe_contract(true), b"contract=rustos-virtgpu-probe-v1\nmesa=1\n");
        assert_eq!(virtgpu_probe_contract(false), VIRTGPU_PROBE_CONTRACT_BODY);
    }

    #[test]
    fn silence_fails() {
        assert!(validate_virtgpu_probe_log("nothing here", false).is_err());
    }
}
