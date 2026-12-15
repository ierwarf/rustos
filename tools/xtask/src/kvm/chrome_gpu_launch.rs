// SPDX-License-Identifier: MIT

// Offline proof of Chrome's fenced WebGL2 draw and PRIME presentation,
// not of video decode, general raster performance or a sandboxed profile.
const CHROME_GPU_PROBE_PAGE: &str = "system/registry/system/chrome-gpu-probe-v1.html";
const CHROME_GPU_PASS: &str =
    "rustos-chrome-webgl: pass 8 fenced virgl frames, exact center and corner pixels, 8 exact occlusion queries";
const CHROME_GPU_EXTERNAL_DRAW: &str = "rustos-dvm-display: virgl-dmabuf draw submitted";
const CHROME_GPU_LAUNCH_PROFILE: &str = "profile=chrome-gpu-diagnostic-v1";
const CHROME_4K_VIDEO: &str = "system/registry/system/chrome-4k-probe.webm";
const CHROME_4K_PASS: &str = "rustos-chrome-4k: pass ";

fn chrome_4k_results(log: &str) -> Result<Vec<&str>> {
    if let Some(reason) = chrome_gpu_probe_failure(log) {
        bail!("{reason}");
    }
    let mut results = log.lines().filter_map(|line| {
        let offset = line.find("rustos-chrome-4k: ")?;
        let result = &line[offset..];
        let end = result.find('"').unwrap_or(result.len());
        Some(result[..end].trim_end_matches('\\'))
    }).collect::<Vec<_>>();
    results.dedup();
    let mut summaries = results.iter().filter_map(|line| line.strip_prefix(CHROME_4K_PASS));
    let fields = summaries.next().context("Chrome did not report a complete 4K playback window")?;
    let metric = |name: &str| -> Option<u64> {
        fields.split_ascii_whitespace().find_map(|field| {
            let (key, value) = field.split_once('=')?;
            (key == name).then(|| value.parse().ok()).flatten()
        })
    };
    if summaries.next().is_some()
        || !metric("media_ms").is_some_and(|n| (8000..=10_000).contains(&n))
        || !metric("wall_ms").is_some_and(|n| (1..=30_000).contains(&n))
        || !metric("presented").is_some_and(|n| n > 0)
        || !matches!((metric("total"), metric("dropped")), (Some(total), Some(dropped)) if total > dropped)
    {
        bail!("Chrome reported inconsistent 4K playback counters: {fields}");
    }
    Ok(results)
}

fn chrome_gpu_probe_failure(log: &str) -> Option<String> {
    log.lines().find(|line| {
        line.contains("rustos-chrome-webgl: fail ")
            || line.contains("rustos-chrome-4k: fail ")
            || line.contains("Exiting GPU process due to errors during initialization")
            || line.contains("GPU process exited unexpectedly")
    }).map(str::to_owned)
}

fn dvm_gpu_submission_failure(log: &str) -> Option<String> {
    log.lines().find(|line| {
        (line.contains("virtio_gpu_dequeue_ctrl_func") && line.contains("*ERROR*") && line.contains("response 0x"))
            || line.contains("rustos-dvm-gpu-rpc: fence failed ")
    }).map(str::to_owned)
}

fn verify_chrome_gpu_launch(log: &str) -> Result<()> {
    chrome_browser_lifetime(log)?.context("offline diagnostic missing its Chrome launch")?;
    if let Some(reason) = chrome_gpu_probe_failure(log) {
        bail!("{reason}");
    }
    if !log.contains(CHROME_GPU_PASS) {
        bail!("Chrome offline diagnostic never passed its fenced WebGL2 pixels and occlusion queries");
    }
    Ok(())
}

/// The final probe frame is a saturated yellow triangle on a saturated blue
/// canvas. Require a contiguous band of scanlines showing the blue/yellow/blue
/// structure (not merely a nonblank desktop or the page's self-reported title).
fn chrome_gpu_scanout_has_probe_canvas(image: &PpmImage) -> bool {
    const BLUE: [u8; 3] = [0, 0, 255];
    const YELLOW: [u8; 3] = [255, 255, 0];
    const RUN_WIDTH: usize = 32;
    const BAND_HEIGHT: usize = 16;
    let mut band = 0;
    for row in image.pixels.chunks_exact(image.width as usize * 3) {
        let mut runs: [(Option<[u8; 3]>, usize); 3] = [(None, 0); 3];
        let mut matched = false;
        for pixel in row.chunks_exact(3) {
            let color = if pixel == BLUE {
                Some(BLUE)
            } else if pixel == YELLOW {
                Some(YELLOW)
            } else {
                None
            };
            if runs[2].0 != color {
                runs.rotate_left(1);
                runs[2] = (color, 0);
            }
            runs[2].1 += 1;
            if runs[0].0 == Some(BLUE) && runs[1].0 == Some(YELLOW) && runs[2].0 == Some(BLUE)
                && runs.iter().all(|&(_, count)| count >= RUN_WIDTH)
            {
                matched = true;
                break;
            }
        }
        band = if matched { band + 1 } else { 0 };
        if band >= BAND_HEIGHT {
            return true;
        }
    }
    false
}

fn capture_chrome_gpu_scanout(socket: &Path, output: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    // Drop stale output, create its parent and wait for the first scanout.
    capture_dvm_screendump(socket, output, Duration::from_secs(10))?;
    let mut ppm = fs::read(output)?;
    loop {
        if chrome_gpu_scanout_has_probe_canvas(&parse_ppm_p6(&ppm)?) {
            fs::write(output, ppm)
                .with_context(|| format!("write Chrome GPU scanout {}", output.display()))?;
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("DVM GPU scanout never contained the Chrome WebGL2 canvas; inspect {}", output.display());
        }
        thread::sleep(Duration::from_millis(50));
        ppm = capture_dvm_screendump_once(socket, deadline)?;
    }
}

#[cfg(test)]
mod chrome_gpu_launch_tests {
    use super::*;

    #[test]
    fn startup_has_to_paint_its_own_local_page() {
        let launch = "user-debug payload=runtimed: launched desktop_id=chrome.desktop exec=/partitions/C/apps/chrome/chrome pid=Some(7) rpc=false";
        let local = format!("{launch}\n{CHROME_GPU_PASS}");
        assert!(verify_chrome_gpu_launch(&local).is_ok());
        assert!(verify_chrome_gpu_launch(&local.replace(CHROME_GPU_PASS, "Chrome GPU probe pass")).is_err());
        assert!(verify_chrome_gpu_launch(&format!("{local}\nrustos-chrome-webgl: fail context-lost")).is_err());
        assert!(verify_chrome_gpu_launch(&local.replace(launch, "no launch")).is_err());
    }

    #[test]
    fn video_probe_requires_a_complete_measured_interval() {
        let report = r#"user-debug payload=[INFO:CONSOLE] \"rustos-chrome-4k: pass media_ms=8000 wall_ms=8017 total=480 dropped=212 presented=469\""#;
        assert_eq!(chrome_4k_results(&format!("{report}\n{report}")).unwrap(), [
            "rustos-chrome-4k: pass media_ms=8000 wall_ms=8017 total=480 dropped=212 presented=469",
        ]);
        assert!(chrome_4k_results(&report.replace("media_ms=8000", "media_ms=10")).is_err());
        assert!(chrome_4k_results(&report.replace("dropped=212", "dropped=481")).is_err());
        assert!(chrome_4k_results(&format!("{report}\nrustos-chrome-4k: fail timeout")).is_err());
        let parse = |args: &[&str]| parse_smoke_options(args.iter().copied().map(str::to_owned));
        assert!(parse(&["--chrome-video-threads", "8"]).is_err());
        assert!(parse(&["--chrome-4k-probe", "clip.webm", "--screendump", "pic.ppm"]).is_err());
        assert_eq!(parse(&["--chrome-4k-probe", "clip.webm", "--chrome-video-threads", "8", "--os-disk", "os.img"]).unwrap().chrome_video_threads, Some(8));
    }

    #[test]
    fn screenshot_requires_one_contiguous_band_of_actual_canvas_pixels() {
        let row = [[0, 0, 255]; 32].into_iter()
            .chain([[255, 255, 0]; 32]).chain([[0, 0, 255]; 32])
            .flatten().collect::<Vec<_>>();
        let mut image = PpmImage { width: 96, height: 16, pixels: row.repeat(16) };
        assert!(chrome_gpu_scanout_has_probe_canvas(&image));
        image.pixels[96 * 3 * 8..96 * 3 * 9].fill(0);
        assert!(!chrome_gpu_scanout_has_probe_canvas(&image));
        image.pixels = [255, 255, 0].repeat(96 * 16);
        assert!(!chrome_gpu_scanout_has_probe_canvas(&image));
    }

    #[test]
    fn startup_diagnostic_disallows_a_network_or_persistent_volume() {
        for flag in [
            "--dvm-network-shmem",
            "--chrome-web-probe",
            "--writable-storage",
        ] {
            let args = [
                "--chrome-gpu-launch-probe".to_owned(),
                "--os-disk".to_owned(),
                "os.img".to_owned(),
                flag.to_owned(),
            ];
            assert!(
                parse_smoke_options(args.into_iter()).is_err(),
                "accepted {flag}"
            );
        }
        // Chrome lives on C:, which xtask never writes: the probe has to be
        // pointed at an OS disk that already carries it.
        assert!(parse_smoke_options(["--chrome-gpu-launch-probe".to_owned()].into_iter()).is_err());
        let good = parse_smoke_options(
            ["--chrome-gpu-launch-probe", "--os-disk", "os.img"].map(str::to_owned).into_iter(),
        )
        .unwrap();
        assert!(good.gui_dvm_surfaces && good.dvm_block_shmem);
        assert!(!good.dvm_network_shmem);
        let runtimed = include_str!("../../../../services/runtimed/src/kvm_launch_desktop.rs");
        assert!(runtimed.contains(CHROME_GPU_LAUNCH_PROFILE));
        assert!(good.dvm_gpu_rpc);
        let profile = include_str!("../../../../services/runtimed/src/kvm_chrome_gpu_profile.rs");
        assert!(profile.contains(CHROME_GPU_PROBE_PAGE));
        assert!(dvm_gpu_submission_failure("[4.2] virtio_gpu virtio5: [drm] *ERROR* response 0x1205 (command 0x207)").is_none());
        assert!(dvm_gpu_submission_failure("[4.2] virtio_gpu_dequeue_ctrl_func: *ERROR* response 0x1205 (command 0x207)").is_some());
    }
}
