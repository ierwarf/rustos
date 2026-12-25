// SPDX-License-Identifier: MIT
// DVM input relay, ivshmem doorbell setup, run-log archiving, and release-probe bundle helpers.
//
// - **Owner:** `xtask::kvm` owns host doorbell servers, bounded input-relay startup, run-log archiving, and synthetic release-probe signing.
// - **Boundary:** Doorbell sockets and archived log paths live under the private run directory; DVM PID readiness is bounded by timeout.
// - **Lifecycle:** Started after apertures are created and torn down with their returned guard handles or run completion.
// - **Concurrency:** Cross-thread PID and gate coordination uses `AtomicI32`/`AtomicBool` with Acquire ordering.
// - **Failure:** Timeouts, missing peer handshakes, or manifest encoding errors propagate via `Result`.
// - **Forbidden:** No unbounded wait loops and no silent drop of manifest encoding failures.
// - **Evidence:** `release_probe_tests`, `run_archive_tests`, and `tools/xtask/src/kvm/tests.rs`.

fn wait_for_expected_dvm_pid(expected_pid: &AtomicI32, timeout: Duration) -> Result<libc::pid_t> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("DVM PID wait deadline overflow")?;
    loop {
        // ORDERING: Acquire pairs with the spawner's Release store publishing the DVM PID.
        let pid = expected_pid.load(Ordering::Acquire);
        if pid > 0 {
            return Ok(pid);
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for Cloud Hypervisor DVM child PID");
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn next_dvm_vsock_base(layout: &KvmLayout) -> PathBuf {
    // ORDERING: AcqRel allocates one unique monotonic vsock generation across callers.
    let seq = layout.dvm_vsock_generation.fetch_add(1, Ordering::AcqRel);
    layout.run_dir.join(format!("dvm-vsock-{seq}"))
}

#[expect(clippy::too_many_arguments)]
fn start_dvm_input_relay(
    config: &Config,
    timeout: Duration,
    guest_cid: u32,
    vsock_base: PathBuf,
    expected_dvm_pid: Arc<AtomicI32>,
    input_doorbell: PathBuf,
    input_ring: PathBuf,
    control_secret_path: PathBuf,
    gate: Arc<AtomicBool>,
) -> Result<Receiver<Result<ProbeResult>>> {
    let contract_path = dvm_dir(config).join(DVM_CONTROL_CONTRACT);
    let contract = HostControlContract::from_env_file(&contract_path)?;
    let control_secret = ControlSecret::from_hex_file(&control_secret_path)?;
    let listener =
        CloudHypervisorControlListener::bind(&vsock_base, guest_cid, contract, control_secret)?;
    // Preserve both the one-time readiness proof and a terminal relay error.
    // A one-slot channel can otherwise drop an error that races immediately
    // after readiness, turning a broken input stream into an unrelated timeout.
    let (sender, receiver) = mpsc::sync_channel(2);
    thread::spawn(move || {
        let sender_ready = sender.clone();
        let result = (|| {
            wait_for_input_relay_gate(&gate, timeout)?;
            let mut sink = InputRingSink::connect(&input_doorbell, &input_ring, timeout)?;
            let pid = wait_for_expected_dvm_pid(&expected_dvm_pid, timeout)?;
            listener.relay_input_once_with_ready(
                pid,
                timeout,
                DVM_INPUT_POLICY_READY_TIMEOUT,
                &mut sink,
                |probe| {
                    sender_ready
                        .send(Ok(probe.clone()))
                        .context("report Linux DVM input relay readiness")
                },
            )
        })();
        if let Err(error) = result {
            let _ = sender.try_send(Err(error));
        }
    });
    Ok(receiver)
}

fn start_dvm_input_relay_unbounded(
    config: &Config,
    guest_cid: u32,
    vsock_base: PathBuf,
    expected_dvm_pid: Arc<AtomicI32>,
    input_doorbell: PathBuf,
    input_ring: PathBuf,
    control_secret_path: PathBuf,
    gate: Arc<AtomicBool>,
) -> Result<()> {
    let contract_path = dvm_dir(config).join(DVM_CONTROL_CONTRACT);
    let contract = HostControlContract::from_env_file(&contract_path)?;
    let control_secret = ControlSecret::from_hex_file(&control_secret_path)?;
    let listener =
        CloudHypervisorControlListener::bind(&vsock_base, guest_cid, contract, control_secret)?;
    thread::spawn(move || {
        while !gate.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        let pid = loop {
            let pid = expected_dvm_pid.load(Ordering::Acquire);
            if pid > 0 {
                break pid;
            }
            thread::sleep(Duration::from_millis(2));
        };
        // The input ivshmem broker deliberately tears down the whole fixed
        // topology when either peer disconnects. Keep peer 1 alive across
        // bounded vsock setup failures; otherwise a DVM that becomes ready
        // just after the first accept deadline can never reconnect.
        let mut sink = loop {
            match InputRingSink::connect(&input_doorbell, &input_ring, Duration::from_secs(1)) {
                Ok(sink) => break sink,
                Err(error) => {
                    eprintln!(
                        "xtask: interactive DVM input transport not ready; retrying: {error:#}"
                    );
                    thread::sleep(Duration::from_millis(100));
                }
            }
        };
        loop {
            if let Err(error) = listener.relay_input_once_unbounded(pid, &mut sink) {
                eprintln!("xtask: interactive DVM input relay disconnected: {error:#}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    });
    Ok(())
}

fn wait_for_input_relay_gate(gate: &AtomicBool, timeout: Duration) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("input relay gate deadline overflow")?;
    while !gate.load(Ordering::Acquire) {
        if Instant::now() >= deadline {
            bail!("RustOS did not claim the fixed input ivshmem peer before deadline");
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

/// The doorbell server owns the backing FD for the entire paired launch. It is
/// started before either QEMU process; `spawn_guests` then observes the RustOS
/// connection as peer 0 before it starts the GUI DVM, which becomes peer 1.
/// The device contract never lets either guest select an ID.
fn start_dvm_display_doorbell(layout: &KvmLayout) -> Result<Option<IvshmemDoorbellServer>> {
    let (Some(shared_display), Some(doorbell)) = (
        layout.gui_dvm_surfaces.as_deref(),
        layout.dvm_display_doorbell.as_deref(),
    ) else {
        return Ok(None);
    };
    let backing = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(shared_display)
        .with_context(|| format!("open DVM display backing {}", shared_display.display()))?;
    Ok(Some(IvshmemDoorbellServer::start(doorbell, &backing)?))
}

fn start_dvm_network_doorbell(layout: &KvmLayout) -> Result<Option<IvshmemDoorbellServer>> {
    let (Some(aperture), Some(socket)) = (
        layout.dvm_network_shmem.as_deref(),
        layout.dvm_network_doorbell.as_deref(),
    ) else {
        return Ok(None);
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(aperture)
        .context("open network doorbell aperture")?;
    Ok(Some(IvshmemDoorbellServer::start_single_vector(socket, &file)?))
}

fn start_dvm_gpu_rpc_doorbell(layout: &KvmLayout) -> Result<()> {
    let (Some(aperture), Some(socket)) = (
        layout.dvm_gpu_rpc_shmem.as_deref(),
        layout.dvm_gpu_rpc_doorbell.as_deref(),
    ) else {
        return Ok(());
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(aperture)
        .with_context(|| format!("open DVM gpu-rpc aperture {}", aperture.display()))?;
    let server = IvshmemDoorbellServer::start_single_vector(socket, &file)?;
    if layout.dvm_gpu_rpc_server.0.set(server).is_err() {
        bail!("DVM gpu-rpc doorbell was started twice");
    }
    Ok(())
}

fn wait_for_gpu_rpc_peers(layout: &KvmLayout, peers: usize) -> Result<()> {
    if let Some(server) = layout.dvm_gpu_rpc_server.0.get() {
        server
            .wait_for_exact_peer_count(peers, DVM_BLOCK_FIRST_PEER_TIMEOUT)
            .with_context(|| format!("gpu-rpc doorbell did not reach {peers} fixed peers"))?;
    }
    Ok(())
}

fn start_dvm_block_doorbell(layout: &KvmLayout) -> Result<Option<IvshmemDoorbellServer>> {
    let (Some(aperture), Some(doorbell)) = (
        layout.dvm_block_aperture.as_deref(),
        layout.dvm_block_doorbell.as_deref(),
    ) else {
        return Ok(None);
    };
    let backing = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(aperture)
        .with_context(|| format!("open DVM block aperture {}", aperture.display()))?;
    Ok(Some(IvshmemDoorbellServer::start_single_vector(
        doorbell, &backing,
    )?))
}

/// The L0 input producer is the second fixed ivshmem peer. It is started
/// before RustOS, but not connected until `spawn_guests` proves that RustOS
/// claimed peer 0. The DVM itself never receives this aperture or a doorbell.
fn start_dvm_input_doorbell(layout: &KvmLayout) -> Result<IvshmemDoorbellServer> {
    let backing = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&layout.dvm_input_ring)
        .with_context(|| {
            format!(
                "open DVM input-ring backing {}",
                layout.dvm_input_ring.display()
            )
        })?;
    IvshmemDoorbellServer::start_input(&layout.dvm_input_doorbell, &backing)
}

/// How many past debugcon logs to keep beside the canonical one.
///
/// A repro loop is tens of runs, and a log is a few megabytes; keeping the
/// window a little larger than one loop is what makes "run 17 failed" still
/// answerable after the loop has moved on.
const DEBUGCON_HISTORY_LIMIT: usize = 48;

/// Copies one finished run's log into a bounded per-run history.
///
/// Best effort by design: losing an archive copy must never fail a run that
/// otherwise succeeded, and the canonical log is still written either way.
pub(crate) fn archive_run_log(log_path: &Path) -> Result<()> {
    if !log_path.exists() {
        return Ok(());
    }
    let history_dir = log_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("debugcon-history");
    fs::create_dir_all(&history_dir)
        .with_context(|| format!("create {}", history_dir.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_millis())
        .unwrap_or(0);
    let destination = history_dir.join(format!("{stamp}-{}.log", std::process::id()));
    fs::copy(log_path, &destination)
        .with_context(|| format!("archive debugcon log to {}", destination.display()))?;
    // Keep the guest kernel error and the host renderer's explanation
    // together; both canonical files are truncated by the next boot.
    let companions = [("linux-dvm-serial.log", "dvm.txt"), ("linux-dvm-vmm.stderr.log", "dvm-vmm.txt")];
    let run_dir = log_path.parent().unwrap_or(Path::new("."));
    for (source, extension) in companions {
        let source = run_dir.join(source);
        if source.exists() {
            fs::copy(&source, destination.with_extension(extension))
                .with_context(|| format!("archive {} for {}", source.display(), destination.display()))?;
        }
    }

    // Prune oldest-first by name, which sorts by the millisecond stamp it
    // starts with, so the window stays bounded without stat-ing every entry.
    let mut existing: Vec<_> = fs::read_dir(&history_dir)
        .with_context(|| format!("read {}", history_dir.display()))?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
        .collect();
    existing.sort();
    for stale in existing
        .iter()
        .take(existing.len().saturating_sub(DEBUGCON_HISTORY_LIMIT))
    {
        let _ = fs::remove_file(stale);
        for (_, extension) in companions {
            let _ = fs::remove_file(stale.with_extension(extension));
        }
    }
    Ok(())
}

/// Public seed of the release-probe signing key. It exists only so the KVM
/// harness and a test-key loaderd agree; it protects nothing.
const RELEASE_PROBE_SEED: [u8; 32] = [0x52; 32];
const RELEASE_PROBE_SIGNER_ID: [u8; 16] = [0x7e; 16];
const RELEASE_PROBE_SERVICE: u64 = 3;
const RELEASE_PROBE_GENERATION: u64 = 2;
const RELEASE_PROBE_CANDIDATE: &[u8] = b"rustos release stage probe: candidate image bytes";
const RELEASE_PROBE_PREVIOUS: &[u8] = b"rustos release stage probe: previous image bytes";

fn release_probe_public_key_hex() -> String {
    let signing = ed25519_dalek::SigningKey::from_bytes(&RELEASE_PROBE_SEED);
    signing
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The signed bundle loaderd's `bundle_length`/`admit_bundle` parse:
/// `RSRELv1\0 | candidate_len | previous_len | manifest | signature |
/// candidate | previous`, signed under the verifier's domain separator.
fn render_release_probe_bundle() -> Result<Vec<u8>> {
    use ed25519_dalek::Signer;
    use rustos_release_verifier::{encode, Manifest, DOMAIN};
    use sha2::{Digest, Sha256};
    let digest = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
    let manifest = encode(Manifest {
        service: RELEASE_PROBE_SERVICE,
        generation: RELEASE_PROBE_GENERATION,
        minimum_floor: RELEASE_PROBE_GENERATION - 1,
        image_len: RELEASE_PROBE_CANDIDATE.len() as u64,
        image_sha256: digest(RELEASE_PROBE_CANDIDATE),
        signer_id: RELEASE_PROBE_SIGNER_ID,
        previous_sha256: digest(RELEASE_PROBE_PREVIOUS),
    })
    .map_err(|error| anyhow::anyhow!("encode release probe manifest: {error:?}"))?;
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&manifest);
    let signature = ed25519_dalek::SigningKey::from_bytes(&RELEASE_PROBE_SEED)
        .sign(&message)
        .to_bytes();
    let mut bundle = Vec::new();
    bundle.extend_from_slice(b"RSRELv1\0");
    bundle.extend_from_slice(&(RELEASE_PROBE_CANDIDATE.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&(RELEASE_PROBE_PREVIOUS.len() as u32).to_le_bytes());
    bundle.extend_from_slice(&manifest);
    bundle.extend_from_slice(&signature);
    bundle.extend_from_slice(RELEASE_PROBE_CANDIDATE);
    bundle.extend_from_slice(RELEASE_PROBE_PREVIOUS);
    Ok(bundle)
}

#[cfg(test)]
mod release_probe_tests {
    use super::*;

    #[test]
    fn the_probe_bundle_verifies_against_the_documented_test_key() {
        use rustos_release_verifier::{verify_release, KeyRing, TrustedKey};
        let bundle = render_release_probe_bundle().unwrap();
        let verifying_key = ed25519_dalek::SigningKey::from_bytes(&RELEASE_PROBE_SEED)
            .verifying_key()
            .to_bytes();
        let keys = [TrustedKey {
            signer_id: RELEASE_PROBE_SIGNER_ID,
            service: RELEASE_PROBE_SERVICE,
            verifying_key,
            minimum_generation: 1,
            revoked: false,
        }];
        let ring = KeyRing::new(&keys).unwrap();
        let envelope_end = 16 + 192;
        let candidate_end = envelope_end + RELEASE_PROBE_CANDIDATE.len();
        let verified = verify_release(
            &ring,
            &bundle[16..envelope_end],
            &bundle[envelope_end..candidate_end],
            &bundle[candidate_end..],
            RELEASE_PROBE_SERVICE,
            1,
        )
        .expect("the harness bundle verifies under the test key");
        assert_eq!(verified.manifest().generation, RELEASE_PROBE_GENERATION);
        assert_eq!(release_probe_public_key_hex().len(), 64);
        assert_eq!(bundle.len(), candidate_end + RELEASE_PROBE_PREVIOUS.len());
        assert_eq!(RELEASE_PROBE_SIGNER_ID, [0x7e; 16], "loaderd's TEST_SIGNER_ID");
    }
}

#[cfg(test)]
mod run_archive_tests {
    use super::archive_run_log;
    use std::fs;

    #[test]
    fn a_run_archives_dvm_serial_and_vmm_stderr_beside_debugcon() {
        let root = tempfile::tempdir().unwrap();
        let log = root.path().join("rustos-debugcon.log");
        fs::write(&log, "rustos").unwrap();
        fs::write(root.path().join("linux-dvm-serial.log"), "dvm").unwrap();
        fs::write(root.path().join("linux-dvm-vmm.stderr.log"), "renderer").unwrap();
        archive_run_log(&log).unwrap();
        let history = root.path().join("debugcon-history");
        let mut names: Vec<_> = fs::read_dir(&history)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names.len(), 3, "{names:?}");
        let archived = history.join(names.iter().find(|name| name.ends_with(".log")).unwrap());
        assert_eq!(fs::read_to_string(archived.with_extension("dvm.txt")).unwrap(), "dvm");
        assert_eq!(fs::read_to_string(archived.with_extension("dvm-vmm.txt")).unwrap(), "renderer");
    }

    #[test]
    fn sparse_snapshot_rejects_short_source_and_does_not_copy_growth() {
        use std::io::Cursor;
        let mut dst = Cursor::new(vec![0; 4]);
        assert!(super::copy_sparse_data(&mut Cursor::new(vec![1, 2]), &mut dst, 4).is_err());
        let mut dst = Cursor::new(vec![0; 2]);
        super::copy_sparse_data(&mut Cursor::new(vec![1, 2, 3, 4]), &mut dst, 2).unwrap();
        assert_eq!(dst.into_inner(), vec![1, 2]);
    }

    #[test]
    fn copy_sparse_file_preserves_zero_holes() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::MetadataExt;

        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src.img");
        let dst = root.path().join("dst.img");

        {
            let mut file = fs::File::create(&src).unwrap();
            file.write_all(b"header-block").unwrap();
            file.seek(SeekFrom::Start(8 * 1024 * 1024)).unwrap();
            file.write_all(b"tail-block").unwrap();
            file.set_len(16 * 1024 * 1024).unwrap();
        }

        super::copy_sparse_file(&src, &dst).unwrap();

        let src_meta = fs::metadata(&src).unwrap();
        let dst_meta = fs::metadata(&dst).unwrap();
        assert_eq!(dst_meta.len(), src_meta.len());
        assert!(
            dst_meta.blocks() * 512 < 1024 * 1024,
            "expected sparse allocation under 1 MiB, got {} bytes",
            dst_meta.blocks() * 512
        );
        assert_eq!(fs::read(&dst).unwrap(), fs::read(&src).unwrap());
    }
}

