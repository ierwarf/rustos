//! Fixed argv for the offline KVM-only Chrome startup diagnostic. The private
//! request selects this profile, not arbitrary arguments or an executable.

pub(super) fn args(video_threads: Option<u8>) -> Vec<String> {
    let mut argv: Vec<String> = [
        "/partitions/C/apps/chrome/chrome",
        "--ozone-platform=wayland",
        "--no-sandbox", // existing compatibility limit; xtask removes all network devices
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--disable-default-apps",
        "--no-first-run",
        "--no-default-browser-check",
        "--password-store=basic",
        "--user-data-dir=/tmp/chrome-gpu-launch-diagnostic",
        "--enable-logging=stderr",
        "--log-level=0",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if let Some(count) = video_threads {
        argv.push(format!("--video-threads={count}"));

    }
    argv.push("file:///system/registry/system/chrome-gpu-probe-v1.html".to_owned());
    argv
}

pub(super) fn env() -> Vec<String> {
    [
        "GSETTINGS_BACKEND=memory",
        "GIO_USE_VFS=local",
        // The private virgl-only Mesa (apps/mesavirgl) and Chrome's C: library
        // closure (`/partitions/C/apps/chrome/lib`): EGL/GBM sit beside the
        // glvnd vendor file and GBM backend directory.
        "LD_LIBRARY_PATH=/partitions/C/apps/chrome/lib:/apps/mesavirgl/lib",
        "QT_PLUGIN_PATH=/partitions/C/apps/chrome/lib/qt5/plugins",
        "__EGL_VENDOR_LIBRARY_DIRS=/apps/mesavirgl/share/glvnd/egl_vendor.d",
        "GBM_BACKENDS_PATH=/apps/mesavirgl/lib/gbm",
    ]
    .into_iter()
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_uses_local_content_and_does_not_force_software_gpu() {
        let args = args(Some(16));
        assert!(args.iter().any(|arg| arg == "--video-threads=16"));
        assert_eq!(args[0], "/partitions/C/apps/chrome/chrome");
        assert_eq!(args.last().unwrap(), "file:///system/registry/system/chrome-gpu-probe-v1.html");
        assert!(
            args.iter().map(|arg| arg.len() + 1).sum::<usize>()
                <= rustos_user_abi::syscall::LOADER_SPAWN_ARG_BYTES
        );
        assert!(args.iter().all(|arg| arg.len() <= crate::MAX_EXEC_TEXT_BYTES));
        let argv = args.join("|");
        for unwanted in [
            "http:",
            "https:",
            "--disable-gpu",
            "--use-angle",
            "--ignore-gpu-blocklist",
        ] {
            assert!(!argv.contains(unwanted), "unexpected {unwanted}");
        }
    }
}
