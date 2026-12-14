// Evidence for `kvm-smoke --gpu-render-selftest`: the Linux DVM's raw
// virtio-gpu 3D self-test (`rustos-dvm-virtgpu-selftest`) creates a virgl
// render target through the same render-node ioctls an unmodified Mesa winsys
// uses, clears it on the host renderer, waits for the exact sync_file fence,
// transfers the pixels back into guest memory and compares every byte.
//
// This is backend evidence for the future RustOS<->DVM render worker. It is not
// an application GPU path: no RustOS process takes part.

/// Appended to the DVM kernel command line. Only the private paired boot config
/// carries it; the relay ignores applications and ordinary boots.
const GPU_RENDER_SELFTEST_BOOT_ARG: &str = " rustos.dvm.gpu-render=selftest";
const GPU_RENDER_SELFTEST_TAG: &str = "rustos-dvm-virtgpu-selftest: ";
const GPU_RENDER_SELFTEST_EXPECTED_ERROR: &str =
    "[drm:virtio_gpu_dequeue_ctrl_func] *ERROR* response 0x1205 (command 0x207)";

/// `--gpu-render-selftest` intentionally submits one invalid `SUBMIT_3D` command
/// (`0x207`) after `clear fenced` to verify control-fence `-EIO` propagation.
/// Strip at most that single expected kernel `*ERROR*` line when checking DVM
/// runtime health so other submission errors and non-selftest runs still fail.
fn dvm_runtime_stall_or_crash_observed(dvm_log: &str, gpu_render_selftest: bool) -> bool {
    if !gpu_render_selftest {
        return runtime_stall_or_crash_observed(dvm_log);
    }
    let mut saw_clear_fenced = false;
    let mut skipped_expected_error = false;
    let filtered: Vec<&str> = dvm_log
        .lines()
        .filter(|line| {
            if line.contains("rustos-dvm-virtgpu-selftest: clear fenced") {
                saw_clear_fenced = true;
            }
            if saw_clear_fenced
                && !skipped_expected_error
                && line.contains(GPU_RENDER_SELFTEST_EXPECTED_ERROR)
            {
                skipped_expected_error = true;
                return false;
            }
            true
        })
        .collect();
    runtime_stall_or_crash_observed(&filtered.join("\n"))
}

/// Requires the worker's ordered, exact milestones and no failure line, and
/// returns the number of pixels the worker verified.
fn validate_gpu_render_selftest_log(dvm_log: &str) -> Result<u64> {
    let lines: Vec<&str> = dvm_log
        .lines()
        .filter_map(|line| line.split_once(GPU_RENDER_SELFTEST_TAG).map(|(_, rest)| rest))
        .collect();
    if let Some(failure) = lines.iter().find(|line| line.starts_with("FAIL")) {
        bail!("DVM virtio-gpu self-test failed: {failure}");
    }
    let find = |from: usize, prefix: &str| -> Result<usize> {
        lines
            .iter()
            .enumerate()
            .skip(from)
            .find(|(_, line)| line.starts_with(prefix))
            .map(|(index, _)| index)
            .with_context(|| format!("DVM virtio-gpu self-test never reported `{prefix}` in order"))
    };
    let driver = find(0, "driver=virtio_gpu ")?;
    let params = find(driver + 1, "params 3d=1 ")?;
    let capset = find(params + 1, "capset=")?;
    let resource = find(capset + 1, "resource bo=")?;
    let fenced = find(resource + 1, "clear fenced")?;
    let rejected = find(fenced + 1, "rejected-submit sync_file=-5")?;
    if lines[rejected].trim_end() != "rejected-submit sync_file=-5" {
        bail!("invalid terminal error record: {}", lines[rejected]);
    }
    let pass = find(rejected + 1, "PASS ")?;
    let line = lines[pass];
    // The worker must have read the pixels back from the renderer, with the
    // fence signaled, not merely finished its own writes.
    if !line.contains(" fence=signaled") || !line.contains(" readback=host") {
        bail!("DVM virtio-gpu self-test pass lacks fence/readback proof: {line}");
    }
    let pixels = line
        .split_whitespace()
        .find_map(|word| word.strip_prefix("pixels="))
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|pixels| *pixels != 0)
        .with_context(|| format!("DVM virtio-gpu self-test pass has no pixel count: {line}"))?;
    Ok(pixels)
}

/// `--dvm-gpu-rpc`: the DVM bound the fixed-header RSDVMGR1 UIO adapter and the
/// render worker published readiness with a non-empty virgl capset mask.
/// Returns the advertised mask. A failed or absent worker is an error, never a
/// silently skipped optional channel.
fn validate_gpu_rpc_worker_log(dvm_log: &str) -> Result<u64> {
    if !dvm_log.contains("RustOS gpu-rpc UIO bound") {
        bail!("DVM never bound the RSDVMGR1 gpu-rpc UIO adapter");
    }
    let ready = dvm_log
        .lines()
        .find_map(|line| line.split_once("rustos-dvm-gpu-rpc: ready ").map(|(_, rest)| rest))
        .context("DVM gpu-rpc worker never reported ready")?;
    let mask = ready
        .split_whitespace()
        .find_map(|word| word.strip_prefix("capsets=0x"))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .filter(|mask| mask & !driver_domain_protocol::DVM_GPU_RPC_ADMITTED_CAPSET_MASK == 0 && *mask != 0)
        .with_context(|| format!("DVM gpu-rpc worker readiness lacks an admitted capset mask: {ready}"))?;
    // RUSTOS_READY is written only by RustOS after it mapped and validated the
    // aperture, so the worker observing it is the proof that Ring0 installed.
    if !dvm_log.contains("rustos-dvm-gpu-rpc: peer ready") {
        bail!("DVM gpu-rpc worker never observed RustOS publishing RUSTOS_READY");
    }
    if let Some(failure) = dvm_log.lines().find(|line| line.contains("rustos-dvm-gpu-rpc: ") && line.contains("rejected malformed")) {
        bail!("DVM gpu-rpc worker rejected a request: {failure}");
    }
    Ok(mask)
}

#[cfg(test)]
mod gpu_rpc_worker_tests {
    use super::*;

    #[test]
    fn requires_binding_ready_line_and_admitted_mask() {
        let good = "RustOS gpu-rpc UIO bound: MSI-X vector=33\nrustos-dvm-gpu-rpc: ready render=/dev/dri/renderD128 capsets=0x6 workers=8 generation=1\nrustos-dvm-gpu-rpc: peer ready (RustOS published RUSTOS_READY)";
        assert_eq!(validate_gpu_rpc_worker_log(good).unwrap(), 6);
        assert!(validate_gpu_rpc_worker_log("rustos-dvm-gpu-rpc: ready render=x capsets=0x6").is_err());
        assert!(validate_gpu_rpc_worker_log(&good.replace("peer ready", "peer gone")).is_err());
        assert!(validate_gpu_rpc_worker_log("RustOS gpu-rpc UIO bound\n").is_err());
        let wild = good.replace("capsets=0x6", "capsets=0x8");
        assert!(validate_gpu_rpc_worker_log(&wild).is_err());
        let empty = good.replace("capsets=0x6", "capsets=0x0");
        assert!(validate_gpu_rpc_worker_log(&empty).is_err());
    }
}

#[cfg(test)]
mod gpu_render_selftest_tests {
    use super::*;

    fn good() -> String {
        [
            "[ 3.1] rustos-dvm-virtgpu-selftest: driver=virtio_gpu version=0.1.0",
            "rustos-dvm-virtgpu-selftest: params 3d=1 capset_fix=1 blob=0 host_visible=0 context_init=1 capsets=0x6",
            "rustos-dvm-virtgpu-selftest: capset=2 caps.max_version=2",
            "rustos-dvm-virtgpu-selftest: resource bo=1 res=2",
            "rustos-dvm-virtgpu-selftest: clear fenced",
            "rustos-dvm-virtgpu-selftest: rejected-submit sync_file=-5",
            "rustos-dvm-virtgpu-selftest: PASS pixels=4096 capset=2 fence=signaled readback=host",
        ]
        .join("\n")
    }

    #[test]
    fn accepts_the_complete_ordered_run() {
        assert_eq!(validate_gpu_render_selftest_log(&good()).unwrap(), 4096);
    }

    #[test]
    fn rejects_failure_missing_and_misordered_milestones() {
        let with_failure = format!("{}\nrustos-dvm-virtgpu-selftest: FAIL stage=pixel-mismatch code=5", good());
        assert!(validate_gpu_render_selftest_log(&with_failure).is_err());
        for needle in ["clear fenced", "resource bo=", "params 3d=1 ", "driver=virtio_gpu "] {
            let missing: Vec<&str> = good().leak().lines().filter(|line| !line.contains(needle)).collect();
            assert!(validate_gpu_render_selftest_log(&missing.join("\n")).is_err(), "{needle}");
        }
        let mut reversed: Vec<&str> = good().leak().lines().collect();
        reversed.reverse();
        assert!(validate_gpu_render_selftest_log(&reversed.join("\n")).is_err());
        let no_proof = good().replace(" fence=signaled", "");
        assert!(validate_gpu_render_selftest_log(&no_proof).is_err());
        let no_readback = good().replace(" readback=host", "");
        assert!(validate_gpu_render_selftest_log(&no_readback).is_err());
        assert!(validate_gpu_render_selftest_log(&good().replace("pixels=4096", "pixels=0")).is_err());
        assert!(validate_gpu_render_selftest_log("").is_err());
    }

    #[test]
    fn a_params_line_without_3d_is_not_evidence() {
        let no_3d = good().replace("params 3d=1 ", "params 3d=0 ");
        assert!(validate_gpu_render_selftest_log(&no_3d).is_err());
    }

    #[test]
    fn selftest_tolerates_only_its_single_expected_control_error() {
        let with_expected = [
            "[ 3.1] rustos-dvm-virtgpu-selftest: driver=virtio_gpu version=0.1.0",
            "rustos-dvm-virtgpu-selftest: clear fenced",
            "[ 3.2] [drm:virtio_gpu_dequeue_ctrl_func] *ERROR* response 0x1205 (command 0x207)",
            "rustos-dvm-virtgpu-selftest: rejected-submit sync_file=-5",
            "rustos-dvm-virtgpu-selftest: PASS pixels=4096 capset=2 fence=signaled readback=host",
        ]
        .join("\n");
        assert!(!dvm_runtime_stall_or_crash_observed(&with_expected, true));
        assert!(dvm_runtime_stall_or_crash_observed(&with_expected, false));

        let with_two = format!(
            "{with_expected}\n[ 3.3] [drm:virtio_gpu_dequeue_ctrl_func] *ERROR* response 0x1205 (command 0x207)"
        );
        assert!(dvm_runtime_stall_or_crash_observed(&with_two, true));

        let with_other = with_expected.replace("response 0x1205", "response 0x1204");
        assert!(dvm_runtime_stall_or_crash_observed(&with_other, true));
    }
}
