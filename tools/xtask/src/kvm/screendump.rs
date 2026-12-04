// SPDX-License-Identifier: MIT
//
// Bounded Cloud Hypervisor virtio-gpu screendump capture and PPM pixel
// verification for Linux-DVM KVM smoke tests.

#[derive(Debug, Clone, Eq, PartialEq)]
struct PpmImage {
    width: u32,
    height: u32,
    /// Tightly packed RGB24 pixels (`width * height * 3` bytes).
    pixels: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct ScreendumpStats {
    width: u32,
    height: u32,
    non_black_pixels: usize,
    distinct_colors: usize,
}

fn capture_dvm_screendump_once(
    screendump_socket: &Path,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut stream = loop {
        match std::os::unix::net::UnixStream::connect(screendump_socket) {
            Ok(s) => break s,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "connect Cloud Hypervisor GPU screendump socket {}",
                        screendump_socket.display()
                    )
                });
            }
        }
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        bail!("Cloud Hypervisor screendump deadline expired before request");
    }
    stream.set_write_timeout(Some(remaining))?;
    stream.set_read_timeout(Some(remaining))?;
    stream.write_all(b"screendump\n")?;
    stream.flush()?;

    let mut reply = Vec::with_capacity(128 * 1024);
    let mut buf = [0_u8; 64 * 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if reply.len() + n > 64 * 1024 * 1024 {
                    bail!("Cloud Hypervisor screendump exceeded 64 MiB");
                }
                reply.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).context("read Cloud Hypervisor GPU screendump response"),
        }
    }
    if reply.is_empty() {
        bail!("Cloud Hypervisor screendump {} returned empty response", screendump_socket.display());
    }
    if reply.starts_with(b"ERROR:") {
        let msg = String::from_utf8_lossy(&reply);
        bail!("Cloud Hypervisor screendump failed: {}", msg.trim());
    }
    Ok(reply)
}

fn capture_dvm_screendump(
    screendump_socket: &Path,
    output_ppm: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    if let Some(parent) = output_ppm.parent() {
        fs::create_dir_all(parent)?;
    }
    let abs_output = if output_ppm.is_absolute() {
        output_ppm.to_path_buf()
    } else {
        std::env::current_dir()?.join(output_ppm)
    };
    let output_str = abs_output
        .to_str()
        .context("screendump path must be valid UTF-8")?;
    if output_str.contains(['\n', '\r']) {
        bail!("screendump path contains newline characters");
    }
    match fs::remove_file(&abs_output) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("remove stale {}", abs_output.display()));
        }
    }
    let ppm = loop {
        match capture_dvm_screendump_once(screendump_socket, deadline) {
            Ok(bytes) => break bytes,
            Err(err) if Instant::now() < deadline && err.to_string().contains("no active scanout") => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(err),
        }
    };
    fs::write(&abs_output, &ppm)
        .with_context(|| format!("write screendump output {}", abs_output.display()))?;
    let meta = fs::metadata(&abs_output)
        .with_context(|| format!("missing screendump output {}", abs_output.display()))?;
    if meta.len() == 0 {
        bail!("Cloud Hypervisor screendump {} is empty", abs_output.display());
    }
    Ok(())
}

fn next_ppm_token<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b.is_ascii_whitespace() {
            *pos += 1;
        } else if b == b'#' {
            while *pos < bytes.len() && bytes[*pos] != b'\n' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
    let start = *pos;
    while *pos < bytes.len() && !bytes[*pos].is_ascii_whitespace() && bytes[*pos] != b'#' {
        *pos += 1;
    }
    if *pos == start {
        return None;
    }
    std::str::from_utf8(&bytes[start..*pos]).ok()
}

fn parse_ppm_p6(bytes: &[u8]) -> Result<PpmImage> {
    const MAX_DIM: u32 = 16_384;
    let mut pos = 0;
    let magic = next_ppm_token(bytes, &mut pos).context("missing PPM magic header")?;
    if magic != "P6" {
        bail!("unsupported PPM magic `{magic}` (expected P6)");
    }
    let width: u32 = next_ppm_token(bytes, &mut pos)
        .context("missing PPM width")?
        .parse()
        .context("invalid PPM width")?;
    let height: u32 = next_ppm_token(bytes, &mut pos)
        .context("missing PPM height")?
        .parse()
        .context("invalid PPM height")?;
    let maxval: u32 = next_ppm_token(bytes, &mut pos)
        .context("missing PPM maxval")?
        .parse()
        .context("invalid PPM maxval")?;
    if width == 0 || height == 0 || width > MAX_DIM || height > MAX_DIM {
        bail!("out-of-range PPM geometry {width}x{height}");
    }
    if maxval != 255 {
        bail!("unsupported PPM maxval {maxval} (expected 255)");
    }
    if pos >= bytes.len() || !bytes[pos].is_ascii_whitespace() {
        bail!("missing single whitespace delimiter before PPM raster");
    }
    pos += 1;
    let expected = usize::try_from(width)?
        .checked_mul(usize::try_from(height)?)
        .and_then(|px| px.checked_mul(3))
        .context("PPM raster byte count overflow")?;
    let raster = bytes
        .get(pos..)
        .context("PPM ended before pixel raster")?;
    if raster.len() != expected {
        bail!(
            "PPM raster length {} does not match {}x{} RGB24 ({expected} bytes)",
            raster.len(),
            width,
            height
        );
    }
    Ok(PpmImage {
        width,
        height,
        pixels: raster.to_vec(),
    })
}

fn inspect_ppm_image(image: &PpmImage) -> ScreendumpStats {
    let mut non_black_pixels = 0_usize;
    let mut colors = BTreeSet::new();
    // Every pixel is inspected: a mostly uniform desktop with a small window
    // would otherwise be misread as a solid frame by sparse sampling.
    let mut previous = [0_u8; 3];
    let mut have_previous = false;
    for rgb in image.pixels.chunks_exact(3) {
        let rgb = [rgb[0], rgb[1], rgb[2]];
        if rgb != [0, 0, 0] {
            non_black_pixels += 1;
        }
        if (!have_previous || rgb != previous) && colors.len() < 256 {
            colors.insert(rgb);
        }
        previous = rgb;
        have_previous = true;
    }
    ScreendumpStats {
        width: image.width,
        height: image.height,
        non_black_pixels,
        distinct_colors: colors.len(),
    }
}

fn verify_ppm_non_blank(image: &PpmImage) -> Result<ScreendumpStats> {
    let stats = inspect_ppm_image(image);
    if stats.non_black_pixels == 0 {
        bail!(
            "screendump {}x{} is completely black",
            stats.width,
            stats.height
        );
    }
    if stats.distinct_colors < 2 {
        bail!(
            "screendump {}x{} rendered only {} distinct color(s)",
            stats.width,
            stats.height,
            stats.distinct_colors
        );
    }
    Ok(stats)
}

#[cfg(test)]
mod screendump_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn parses_p6_ppm_with_comments_and_verifies_pixels() {
        let mut ppm = b"P6\n# captured by QEMU\n4 2\n255\n".to_vec();
        ppm.extend_from_slice(&[
            10, 20, 30, 40, 50, 60, 0, 0, 0, 255, 255, 255, // row 0
            10, 20, 30, 70, 80, 90, 0, 0, 0, 250, 240, 230, // row 1
        ]);
        let img = parse_ppm_p6(&ppm).expect("valid P6 PPM");
        assert_eq!((img.width, img.height), (4, 2));
        let stats = verify_ppm_non_blank(&img).expect("non-blank multi-color frame");
        assert_eq!(stats.non_black_pixels, 6);
        assert!(stats.distinct_colors >= 2);
    }

    #[test]
    fn rejects_all_black_and_solid_frames() {
        let black = PpmImage {
            width: 4,
            height: 2,
            pixels: vec![0; 4 * 2 * 3],
        };
        assert!(verify_ppm_non_blank(&black).is_err());

        let solid = PpmImage {
            width: 4,
            height: 2,
            pixels: [12_u8, 34, 56].repeat(8),
        };
        assert!(verify_ppm_non_blank(&solid).is_err());
    }

    #[test]
    fn captures_screendump_from_ch_gpu_socket() {
        let temp = tempfile::tempdir().unwrap();
        let sock = temp.path().join("dvm-gpu-screendump.sock");
        let out = temp.path().join("shot.ppm");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut cmd = [0_u8; 64];
            let n = conn.read(&mut cmd).unwrap();
            assert_eq!(&cmd[..n], b"screendump\n");
            let mut ppm = b"P6\n2 1\n255\n".to_vec();
            ppm.extend_from_slice(&[200, 10, 10, 10, 200, 10]);
            conn.write_all(&ppm).unwrap();
        });

        capture_dvm_screendump(&sock, &out, Duration::from_secs(2)).unwrap();
        server.join().unwrap();
        let parsed = parse_ppm_p6(&fs::read(&out).unwrap()).unwrap();
        verify_ppm_non_blank(&parsed).unwrap();
    }

    #[test]
    fn small_window_on_uniform_desktop_is_not_a_solid_frame() {
        let mut pixels = [20_u8, 30, 40].repeat(256 * 256);
        pixels[3 * 30_000..3 * 30_000 + 3].copy_from_slice(&[250, 250, 250]);
        let image = PpmImage { width: 256, height: 256, pixels };
        assert_eq!(verify_ppm_non_blank(&image).unwrap().distinct_colors, 2);
    }

    #[test]
    fn screendump_error_is_reported_and_stale_output_removed() {
        let temp = tempfile::tempdir().unwrap();
        let sock = temp.path().join("dvm-gpu-screendump.sock");
        let out = temp.path().join("error-shots").join("shot.ppm");
        fs::create_dir_all(out.parent().unwrap()).unwrap();
        fs::write(&out, b"stale").unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut cmd = [0_u8; 64];
            let _ = conn.read(&mut cmd).unwrap();
            conn.write_all(b"ERROR: failed reading scanout\n").unwrap();
        });
        let err = capture_dvm_screendump(&sock, &out, Duration::from_secs(2)).unwrap_err();
        server.join().unwrap();
        assert!(err.to_string().contains("failed reading scanout"), "{err:#}");
        assert!(!out.exists());
    }
}
