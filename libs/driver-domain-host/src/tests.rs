use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{
    CONTROL_PORT_FLOOR, CONTROL_SECRET_BYTES, ControlContract, ControlSecret,
    DVM_INPUT_RING_APERTURE_BYTES, DVM_INPUT_RING_CONSUMER_OFFSET,
    DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET, DVM_INPUT_RING_PRODUCER_OFFSET,
    DeviceClass, DeviceTransport, DriverDomainFleetPolicy, DriverDomainPolicy,
    DvmInputRingHeader, FileLeaseStore, INPUT_STREAM_REQUEST_ID, InputRelayRate, IommuTopology,
    LaunchPlan, LinuxEvdevInputEvent, LinuxEvdevKeyEvent, ReleaseAuthorization,
    RustosInputFrame, SysfsVfioOps, ValidatedLease, VfioLeaseRecord, VfioLeaseState, VfioOps,
    VfioReleaseBinding, acquire_vfio_lease, allocate_input_epoch, control_proof,
    input_ring_atomic_control_layout_is_valid, inspect_vfio_lease,
    inspect_vfio_lease_preflight, load_shared_flags, load_shared_u64, parse_block_evidence,
    parse_display_evidence, parse_linux_evdev_input_event, parse_message,
    read_input_ring_header, reset_vfio_group, restore_vfio_lease, shared_control_load_order,
    shared_control_publish_order, shared_control_words_are_aligned, store_shared_u64,
    validate_hello, validate_host_display_assignment, validate_physical_display_assignment,
    validate_physical_storage_assignment, validate_physical_storage_identity,
    validate_reset_scope_assignment, validate_vfio_bind_dma_quiescence,
};
use anyhow::Result;

const VALID: &str = "CONTROL_SCHEMA=1\nCONTROL_PROTOCOL=agent-v1\nCONTROL_STATE=control\nCONTROL_TRANSPORT=kvm-vsock\nCONTROL_AUTHENTICATION=dvm-agent-hmac-sha256-v1\nCONTROL_CAPABILITIES=health,device-inventory,driver-inventory,display-evidence-v2,block-evidence-v1,input-stream\n";

#[test]
fn hmac_sha256_matches_the_reference_digest() {
    let mut key = [0_u8; crate::CONTROL_SECRET_BYTES];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let mut message = b"rustos-dvm-control-hmac-v1\0".to_vec();
    message.extend(0..100_u8);
    // Cross-checked against Python `hmac.new(key, message, sha256)`.
    assert_eq!(
        crate::encode_hex(&crate::hmac_sha256(&key, &message).unwrap()),
        "c7211223ff1c90ce2506651075280c3ad4f6a67f0b0973d4b618a9f225c1e668"
    );
}

#[test]
fn fragmented_setup_frame_cannot_refresh_absolute_deadline() {
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};
    let (reader, mut writer) = UnixStream::pair().unwrap();
    let reader = std::fs::File::from(OwnedFd::from(reader));
    let worker = std::thread::spawn(move || {
        for byte in [0_u8, 0, 0, 2, b'o', b'k'] {
            if writer.write_all(&[byte]).is_err() { break; }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let start = Instant::now();
    assert!(super::read_setup_message(&reader, Some(start + Duration::from_millis(45))).is_err());
    assert!(start.elapsed() < Duration::from_millis(500));
    drop(reader);
    worker.join().unwrap();
}

#[test]
fn setup_phases_share_the_original_deadline() {
    use std::io::Write;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};
    let (reader, mut writer) = UnixStream::pair().unwrap();
    let reader = std::fs::File::from(OwnedFd::from(reader));
    writer.write_all(&[0, 0, 0, 1, b'a']).unwrap();
    let deadline = Some(Instant::now() + Duration::from_millis(30));
    assert_eq!(super::read_setup_message(&reader, deadline).unwrap(), "a");
    assert!(super::read_setup_message(&reader, deadline).is_err());
}

#[test]
fn input_ring_control_words_are_atomic_and_ordered() {
    assert!(input_ring_atomic_control_layout_is_valid());
    // ORDERING: test pins the named load order to Acquire so a weakening of the
    // shared-control protocol fails here.
    assert_eq!(shared_control_load_order(), Ordering::Acquire);
    // ORDERING: test pins the named publish order to Release (see above).
    assert_eq!(shared_control_publish_order(), Ordering::Release);

    let mut backing = [0_u64; 32];
    let base = backing.as_mut_ptr().cast::<u8>();
    assert!(shared_control_words_are_aligned(base));

    let header = DvmInputRingHeader::new(DVM_INPUT_RING_APERTURE_BYTES, 9).encode();
    for (index, byte) in header.iter().enumerate() {
        // SAFETY: this test initializes private backing before any atomic
        // view exists, so there is no concurrent shared-memory access.
        unsafe { base.add(index).write_volatile(*byte) };
    }
    assert_eq!(
        load_shared_flags(base),
        driver_domain_protocol::DVM_INPUT_RING_FLAG_READY
    );

    store_shared_u64(base, DVM_INPUT_RING_PRODUCER_OFFSET, 7);
    store_shared_u64(base, DVM_INPUT_RING_CONSUMER_OFFSET, 3);
    store_shared_u64(base, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET, 11);
    assert_eq!(load_shared_u64(base, DVM_INPUT_RING_PRODUCER_OFFSET), 7);
    assert_eq!(load_shared_u64(base, DVM_INPUT_RING_CONSUMER_OFFSET), 3);
    assert_eq!(
        load_shared_u64(base, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET),
        11
    );
    let snapshot = read_input_ring_header(base).unwrap();
    assert_eq!(
        (
            snapshot.producer,
            snapshot.consumer,
            snapshot.consumer_wake_generation
        ),
        (7, 3, 11)
    );

    let production = include_str!("lib.rs")
        .split_once("\n#[cfg(test)]\nmod tests;")
        .expect("host tests remain below production")
        .0;
    assert!(production.contains("AtomicU32::from_ptr"));
    assert!(production.contains("AtomicU64::from_ptr"));
    assert!(production.contains("fn write_control_words_to_input_header_bytes"));
    assert!(!production.contains(".write_volatile(next.to_le())"));
    assert!(!production.contains(
        "DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET)\n                    .cast::<u64>()"
    ));
}

#[test]
fn relay_epochs_are_monotonic_and_fail_closed_before_reuse() {
    let next = AtomicU32::new(41);
    assert_eq!(allocate_input_epoch(&next).unwrap(), 41);
    assert_eq!(allocate_input_epoch(&next).unwrap(), 42);

    let exhausted = AtomicU32::new(u32::MAX);
    assert!(allocate_input_epoch(&exhausted).is_err());
}

#[test]
fn control_contract_is_strict() {
    let contract = ControlContract::parse(VALID, "test").unwrap();
    assert_eq!(
        contract.capabilities,
        [
            "health",
            "device-inventory",
            "driver-inventory",
            "display-evidence-v2",
            "block-evidence-v1",
            "input-stream"
        ]
    );
    assert!(ControlContract::parse(&VALID.replace("control", "pretransport"), "test").is_err());
    assert!(
        ControlContract::parse(&VALID.replace("device-inventory", "network-rx"), "test")
            .is_err()
    );
    assert!(ControlContract::parse(&format!("{VALID}CONTROL_DEBUG=yes\n"), "test").is_err());
    assert!(
        ControlContract::parse(&VALID.replace("CONTROL_STATE", " CONTROL_STATE"), "test")
            .is_err()
    );
}

#[test]
fn hello_is_bound_to_the_exact_control_contract() {
    let contract = ControlContract::parse(VALID, "test").unwrap();
    let hello = "HELLO\nrole=linux-driver-domain\nprotocol=agent-v1\nstate=control\ntransport=kvm-vsock\nauthentication=dvm-agent-hmac-sha256-v1\ncapabilities=health,device-inventory,driver-inventory,display-evidence-v2,block-evidence-v1,input-stream";
    assert!(validate_hello(hello, &contract).is_ok());
    assert!(
        validate_hello(
            &hello.replace(
                "health,device-inventory,driver-inventory,display-evidence-v2,block-evidence-v1,input-stream",
                "health"
            ),
            &contract
        )
        .is_err()
    );
    assert!(validate_hello(&format!("{hello}\nextra=unexpected"), &contract).is_err());
}

#[test]
fn control_secret_and_proof_bind_each_session() {
    assert!(ControlSecret::from_bytes([0; CONTROL_SECRET_BYTES]).is_err());
    let secret = ControlSecret::from_bytes([0x5a; CONTROL_SECRET_BYTES]).unwrap();
    let hello = "HELLO\nrole=linux-driver-domain\nprotocol=agent-v1\nstate=control\ntransport=kvm-vsock\nauthentication=dvm-agent-hmac-sha256-v1\ncapabilities=health,device-inventory,driver-inventory,display-evidence-v2,block-evidence-v1,input-stream";
    let first = control_proof(&secret, &[1; CONTROL_SECRET_BYTES], hello).unwrap();
    assert_eq!(
        first,
        control_proof(&secret, &[1; CONTROL_SECRET_BYTES], hello).unwrap()
    );
    assert_ne!(
        first,
        control_proof(&secret, &[2; CONTROL_SECRET_BYTES], hello).unwrap()
    );
    assert_ne!(
        first,
        control_proof(
            &secret,
            &[1; CONTROL_SECRET_BYTES],
            &format!("{hello}\nextra=x")
        )
        .unwrap()
    );
}

#[test]
fn control_endpoint_is_a_secret_derived_private_port() {
    let mut low_entropy = [0_u8; CONTROL_SECRET_BYTES];
    low_entropy[CONTROL_SECRET_BYTES - 1] = 1;
    let low = ControlSecret::from_bytes(low_entropy).unwrap();
    assert_eq!(low.control_port(), CONTROL_PORT_FLOOR);

    let high = ControlSecret::from_bytes([0xff; CONTROL_SECRET_BYTES]).unwrap();
    assert!(high.control_port() >= CONTROL_PORT_FLOOR);
    assert_ne!(low.control_port(), high.control_port());
    assert_eq!(high.control_port(), high.control_port());
}

#[test]
fn control_secret_file_is_owner_private_and_not_a_symlink() {
    let sysfs = TestSysfs::new(&[]);
    fs::create_dir_all(sysfs.path()).unwrap();
    let secret_path = sysfs.path().join("dvm-control-secret");
    let secret = ControlSecret::from_bytes([0x5a; CONTROL_SECRET_BYTES]).unwrap();
    fs::write(&secret_path, format!("{}\n", secret.as_hex())).unwrap();
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        ControlSecret::from_hex_file(&secret_path).unwrap().as_hex(),
        secret.as_hex()
    );

    let symlink_path = sysfs.path().join("dvm-control-secret-link");
    symlink(&secret_path, &symlink_path).unwrap();
    assert!(ControlSecret::from_hex_file(&symlink_path).is_err());

    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(ControlSecret::from_hex_file(&secret_path).is_err());
}

#[test]
fn control_messages_reject_duplicate_fields() {
    assert!(
        parse_message("HELLO\nrole=linux-driver-domain\nrole=linux-driver-domain").is_err()
    );
}

#[test]
fn display_evidence_is_exact_fresh_and_zero_copy() {
    let policy = DriverDomainPolicy::parse(
        &format!("DRIVER_DOMAIN_POLICY_SCHEMA=3\nDOMAIN_ID=linux-dvm-gpu0\nQEMU_SHA256={}\nINPUT_TRANSPORT=input-ring-msix\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=disabled\nDISPLAY_TRANSPORT=display-dmabuf-kms\nDISPLAY_DRIVER=amdgpu\nDISPLAY_PCI_VENDOR=1002\nDISPLAY_PCI_DEVICE=1900\nDISPLAY_MIN_FRAME_HZ_MILLI=59000\nDISPLAY_MAX_PAGEFLIP_LATENCY_US=25000\nDISPLAY_MAX_ATOMIC_COMMIT_US=2000\nDISPLAY_MAX_SAMPLE_AGE_MS=2000\nDISPLAY_REQUIRED_CONSECUTIVE_SAMPLES=5\n", "a".repeat(64)),
        "evidence-policy",
    )
    .unwrap();
    let message = parse_message(
        "RESPONSE\nid=4\nop=display-evidence-v2\nstatus=ok\nsample-sequence=7\nsample-age-ms=20\ndriver=amdgpu\npci-vendor=1002\npci-device=1900\nguest-pci-bdf=0000:00:08.0\nconnector-id=78\nmode-width=1920\nmode-height=1080\nsource-path=dmabuf\nzero-copy=yes\ngpu-composition=yes\nexplicit-fence=yes\natomic-kms-scanout=yes\nscanout-buffers=3\nstaged-damage-copy=no\nwindow-ns=1000000000\nframe-hz-milli=60000\npageflip-completions=60\ncpu-copy-us-avg=0\npageflip-latency-us-avg=16500\npageflip-latency-us-max=17100\natomic-commit-us-avg=40",
    )
    .unwrap();
    let evidence = parse_display_evidence(&message.fields).unwrap().unwrap();
    assert_eq!(evidence.driver, "amdgpu");
    assert_eq!(evidence.pci_vendor, 0x1002);
    assert_eq!(evidence.source_path, "dmabuf");
    assert!(evidence.zero_copy);
    assert!(evidence.gpu_composition);
    policy
        .physical_display()
        .unwrap()
        .validate_evidence(&evidence)
        .unwrap();

    let copied = parse_message(
        "RESPONSE\nid=4\nop=display-evidence-v2\nstatus=ok\nsample-sequence=7\nsample-age-ms=20\ndriver=amdgpu\npci-vendor=1002\npci-device=1900\nguest-pci-bdf=0000:00:08.0\nconnector-id=78\nmode-width=1920\nmode-height=1080\nsource-path=dmabuf\nzero-copy=yes\ngpu-composition=yes\nexplicit-fence=yes\natomic-kms-scanout=yes\nscanout-buffers=3\nstaged-damage-copy=no\nwindow-ns=1000000000\nframe-hz-milli=60000\npageflip-completions=60\ncpu-copy-us-avg=1\npageflip-latency-us-avg=16500\npageflip-latency-us-max=17100\natomic-commit-us-avg=40",
    )
    .unwrap();
    let evidence = parse_display_evidence(&copied.fields).unwrap().unwrap();
    assert!(
        policy
            .physical_display()
            .unwrap()
            .validate_evidence(&evidence)
            .is_err()
    );

    let inconsistent = parse_message(
        "RESPONSE\nid=4\nop=display-evidence-v2\nstatus=ok\nsample-sequence=8\nsample-age-ms=20\ndriver=amdgpu\npci-vendor=1002\npci-device=1900\nguest-pci-bdf=0000:00:08.0\nconnector-id=78\nmode-width=1920\nmode-height=1080\nsource-path=dmabuf\nzero-copy=yes\ngpu-composition=yes\nexplicit-fence=yes\natomic-kms-scanout=yes\nscanout-buffers=3\nstaged-damage-copy=no\nwindow-ns=1000000000\nframe-hz-milli=60000\npageflip-completions=59\ncpu-copy-us-avg=0\npageflip-latency-us-avg=16500\npageflip-latency-us-max=17100\natomic-commit-us-avg=40",
    )
    .unwrap();
    let evidence = parse_display_evidence(&inconsistent.fields)
        .unwrap()
        .unwrap();
    assert!(
        policy
            .physical_display()
            .unwrap()
            .validate_evidence(&evidence)
            .is_err()
    );

    let unavailable = parse_message(
        "RESPONSE\nid=4\nop=display-evidence-v2\nstatus=unavailable\nsample-sequence=0\nsample-age-ms=0\ndriver=missing\npci-vendor=0000\npci-device=0000\nguest-pci-bdf=none\nconnector-id=0\nmode-width=0\nmode-height=0\nsource-path=none\nzero-copy=no\ngpu-composition=no\nexplicit-fence=no\natomic-kms-scanout=no\nscanout-buffers=0\nstaged-damage-copy=no\nwindow-ns=0\nframe-hz-milli=0\npageflip-completions=0\ncpu-copy-us-avg=0\npageflip-latency-us-avg=0\npageflip-latency-us-max=0\natomic-commit-us-avg=0",
    )
    .unwrap();
    assert!(
        parse_display_evidence(&unavailable.fields)
            .unwrap()
            .is_none()
    );
}

#[test]
fn block_evidence_is_exact_epoch_bound_and_structurally_valid() {
    let policy = DriverDomainPolicy::parse(
        &format!(
            "DRIVER_DOMAIN_POLICY_SCHEMA=4\nDOMAIN_ID=linux-dvm-storage0\nQEMU_SHA256={}\nINPUT_TRANSPORT=disabled\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=block-ring-msix\nDISPLAY_TRANSPORT=disabled\nSTORAGE_DRIVER=nvme\nSTORAGE_PCI_VENDOR=144d\nSTORAGE_PCI_DEVICE=a80b\nSTORAGE_EPOCH_VERIFYING_KEY_SHA256=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\nSTORAGE_REQUIRED_FEATURES=flush\nSTORAGE_QUEUE_DEPTH=64\nSTORAGE_DATA_SLOT_BYTES=65536\nSTORAGE_HANDOFF_TIMEOUT_MS=5000\nSTORAGE_RESET_TIMEOUT_MS=5000\n",
            "a".repeat(64)
        ),
        "block-evidence-policy",
    )
    .unwrap();
    assert_eq!(
        policy
            .physical_storage()
            .unwrap()
            .epoch_verifying_key_sha256(),
        "5a".repeat(32)
    );
    let message = parse_message(
        "RESPONSE\nid=5\nop=block-evidence-v1\nstatus=ok\ngeneration=9\ndriver=nvme\npci-vendor=144d\npci-device=a80b\nguest-pci-bdf=0000:00:04.0\nblock-name=nvme0n1\ncapacity-sectors=1048576\nlogical-block-size=512\nphysical-block-size=4096\nfeatures=0000000000000019\nread-only=no",
    )
    .unwrap();
    let evidence = parse_block_evidence(&message.fields).unwrap().unwrap();
    policy
        .physical_storage()
        .unwrap()
        .validate_evidence(&evidence, 9, "nvme0n1")
        .unwrap();
    // The paravirtual harness disk reports the admitted `virtio_blk`
    // controller class with its own device-reported geometry. It parses,
    // but a physical NVMe/AHCI assignment policy never admits it.
    let virtio = parse_message(
        "RESPONSE\nid=5\nop=block-evidence-v1\nstatus=ok\ngeneration=9\ndriver=virtio_blk\npci-vendor=1af4\npci-device=1042\nguest-pci-bdf=0000:00:04.0\nblock-name=vda\ncapacity-sectors=2760704\nlogical-block-size=512\nphysical-block-size=512\nfeatures=0000000000000001\nread-only=yes",
    )
    .unwrap();
    let virtio_evidence = parse_block_evidence(&virtio.fields).unwrap().unwrap();
    assert_eq!(virtio_evidence.driver, "virtio_blk");
    assert_eq!(virtio_evidence.logical_block_size, 512);
    assert!(virtio_evidence.read_only);
    assert!(
        policy
            .physical_storage()
            .unwrap()
            .validate_evidence(&virtio_evidence, 9, "vda")
            .is_err()
    );
    let mut read_only = evidence.clone();
    read_only.read_only = true;
    policy
        .physical_storage()
        .unwrap()
        .validate_evidence(&read_only, 9, "nvme0n1")
        .unwrap();
    assert!(
        policy
            .physical_storage()
            .unwrap()
            .validate_evidence(&evidence, 10, "nvme0n1")
            .is_err()
    );
    let mut overflowing = evidence.clone();
    overflowing.capacity_sectors = u64::MAX / 256;
    assert!(
        policy
            .physical_storage()
            .unwrap()
            .validate_evidence(&overflowing, 9, "nvme0n1")
            .is_err()
    );

    let unavailable = parse_message(
        "RESPONSE\nid=5\nop=block-evidence-v1\nstatus=unavailable\ngeneration=0\ndriver=missing\npci-vendor=0000\npci-device=0000\nguest-pci-bdf=none\nblock-name=none\ncapacity-sectors=0\nlogical-block-size=0\nphysical-block-size=0\nfeatures=0000000000000000\nread-only=no",
    )
    .unwrap();
    assert!(parse_block_evidence(&unavailable.fields).unwrap().is_none());
}

#[test]
fn bounded_socket_timeout_is_never_the_unbounded_zero_timeval() {
    let unbounded = super::socket_timeval(None);
    assert_eq!((unbounded.tv_sec, unbounded.tv_usec), (0, 0));
    for bounded in [
        std::time::Duration::ZERO,
        std::time::Duration::from_nanos(999),
    ] {
        let value = super::socket_timeval(Some(bounded));
        assert_eq!((value.tv_sec, value.tv_usec), (0, 1));
    }
    let value = super::socket_timeval(Some(std::time::Duration::from_millis(1500)));
    assert_eq!((value.tv_sec, value.tv_usec), (1, 500_000));
}

#[test]
fn input_stream_requires_bounded_exact_key_and_pointer_events() {
    let event =
        parse_message("EVENT\nid=6\nop=input-stream\ntype=key\ncode=30\nvalue=1").unwrap();
    assert_eq!(
        parse_linux_evdev_input_event(&event, INPUT_STREAM_REQUEST_ID, "input-stream").unwrap(),
        super::LinuxEvdevInputEvent::Key(super::LinuxEvdevKeyEvent { code: 30, value: 1 })
    );
    let malformed =
        parse_message("EVENT\nid=6\nop=input-stream\ntype=key\ncode=768\nvalue=1").unwrap();
    assert!(
        parse_linux_evdev_input_event(&malformed, INPUT_STREAM_REQUEST_ID, "input-stream")
            .is_err()
    );
    let pointer = parse_message(
        "EVENT\nid=6\nop=input-stream\ntype=pointer\ndx=-4\ndy=2\nwheel-v=1\nwheel-h=0\nbuttons=3",
    )
    .unwrap();
    assert!(
        parse_linux_evdev_input_event(&pointer, INPUT_STREAM_REQUEST_ID, "input-stream")
            .is_ok()
    );
    let invalid_buttons = parse_message(
        "EVENT\nid=6\nop=input-stream\ntype=pointer\ndx=0\ndy=0\nwheel-v=0\nwheel-h=0\nbuttons=32",
    )
    .unwrap();
    assert!(
        parse_linux_evdev_input_event(
            &invalid_buttons,
            INPUT_STREAM_REQUEST_ID,
            "input-stream"
        )
        .is_err()
    );
    let position = parse_message(
        "EVENT\nid=6\nop=input-stream\ntype=pointer-position\nx=800\ny=450\nwheel-v=0\nwheel-h=0\nbuttons=0",
    )
    .unwrap();
    assert!(
        parse_linux_evdev_input_event(&position, INPUT_STREAM_REQUEST_ID, "input-stream")
            .is_ok()
    );
    let invalid_position = parse_message(
        "EVENT\nid=6\nop=input-stream\ntype=pointer-position\nx=7680\ny=450\nwheel-v=0\nwheel-h=0\nbuttons=0",
    )
    .unwrap();
    assert!(
        parse_linux_evdev_input_event(
            &invalid_position,
            INPUT_STREAM_REQUEST_ID,
            "input-stream"
        )
        .is_err()
    );
}

#[test]
fn input_relay_frames_are_bounded_and_distinct_by_sequence() {
    let session = RustosInputFrame::session_start(7).unwrap();
    let first = RustosInputFrame::linux_evdev_key(7, 1, 30, 1).unwrap();
    let second = RustosInputFrame::linux_evdev_key(7, 2, 30, 0).unwrap();
    let pointer = RustosInputFrame::linux_evdev_pointer(7, 3, -4, 2, 1, 0, 3).unwrap();
    let position =
        RustosInputFrame::linux_evdev_pointer_position(7, 4, 800, 450, 0, 0, 0).unwrap();
    let end = RustosInputFrame::session_end(7, 5).unwrap();
    assert_ne!(session.as_bytes(), first.as_bytes());
    assert_ne!(first.as_bytes(), second.as_bytes());
    assert_ne!(second.as_bytes(), pointer.as_bytes());
    assert_ne!(pointer.as_bytes(), position.as_bytes());
    assert_ne!(position.as_bytes(), end.as_bytes());
    assert!(RustosInputFrame::linux_evdev_key(7, 1, 0, 1).is_err());
    assert!(RustosInputFrame::linux_evdev_key(7, 1, 30, 3).is_err());
    assert!(RustosInputFrame::linux_evdev_pointer(7, 3, 0, 0, 0, 0, 0x20).is_err());
    assert!(RustosInputFrame::linux_evdev_pointer_position(7, 4, 7680, 450, 0, 0, 0).is_err());
}

#[test]
fn input_relay_rate_guard_rejects_keyboard_floods() {
    let mut rate = InputRelayRate::new();
    let key = LinuxEvdevInputEvent::Key(LinuxEvdevKeyEvent { code: 30, value: 1 });
    for _ in 0..super::INPUT_RELAY_MAX_KEYS_PER_SECOND {
        assert!(rate.admit(key).is_ok());
    }
    assert!(rate.admit(key).is_err());
}

#[test]
fn driver_domain_policy_names_one_explicit_transport_per_class() {
    let policy = DriverDomainPolicy::parse(
        &format!("DRIVER_DOMAIN_POLICY_SCHEMA=2\nDOMAIN_ID=linux-dvm-net0\nQEMU_SHA256={}\nINPUT_TRANSPORT=input-ring-msix\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=disabled\nDISPLAY_TRANSPORT=disabled\n", "a".repeat(64)),
        "test",
    )
    .unwrap();
    assert_eq!(
        policy.transport_for(DeviceClass::Input),
        DeviceTransport::InputRingMsix
    );
    assert_eq!(
        policy.transport_for(DeviceClass::Network),
        DeviceTransport::Disabled
    );
    assert!(DriverDomainPolicy::parse(
        &format!("DRIVER_DOMAIN_POLICY_SCHEMA=2\nDOMAIN_ID=linux-dvm-net0\nQEMU_SHA256={}\nINPUT_TRANSPORT=input-ring-msix\nNETWORK_TRANSPORT=input-ring-msix\nBLOCK_TRANSPORT=disabled\nDISPLAY_TRANSPORT=disabled\n", "a".repeat(64)),
        "test",
    )
    .is_err());
    let display = DriverDomainPolicy::parse(
        &format!("DRIVER_DOMAIN_POLICY_SCHEMA=3\nDOMAIN_ID=linux-dvm-gpu0\nQEMU_SHA256={}\nINPUT_TRANSPORT=input-ring-msix\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=disabled\nDISPLAY_TRANSPORT=display-dmabuf-kms\nDISPLAY_DRIVER=amdgpu\nDISPLAY_PCI_VENDOR=1002\nDISPLAY_PCI_DEVICE=1900\nDISPLAY_MIN_FRAME_HZ_MILLI=59000\nDISPLAY_MAX_PAGEFLIP_LATENCY_US=25000\nDISPLAY_MAX_ATOMIC_COMMIT_US=2000\nDISPLAY_MAX_SAMPLE_AGE_MS=2000\nDISPLAY_REQUIRED_CONSECUTIVE_SAMPLES=5\n", "a".repeat(64)),
        "display-test",
    )
    .unwrap();
    assert_eq!(
        display.transport_for(DeviceClass::Display),
        DeviceTransport::DisplayDmaBufKms
    );
    assert_eq!(display.physical_display().unwrap().driver(), "amdgpu");
    assert!(DriverDomainPolicy::parse(
        &format!("DRIVER_DOMAIN_POLICY_SCHEMA=3\nDOMAIN_ID=linux-dvm-gpu0\nQEMU_SHA256={}\nINPUT_TRANSPORT=input-ring-msix\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=disabled\nDISPLAY_TRANSPORT=display-dmabuf-kms\nDISPLAY_DRIVER=amdgpu\nDISPLAY_PCI_VENDOR=10de\nDISPLAY_PCI_DEVICE=1900\nDISPLAY_MIN_FRAME_HZ_MILLI=59000\nDISPLAY_MAX_PAGEFLIP_LATENCY_US=25000\nDISPLAY_MAX_ATOMIC_COMMIT_US=2000\nDISPLAY_MAX_SAMPLE_AGE_MS=2000\nDISPLAY_REQUIRED_CONSECUTIVE_SAMPLES=5\n", "a".repeat(64)),
        "wrong-vendor",
    )
    .is_err());
}

#[test]
fn storage_policy_binds_exact_block_abi_and_driver() {
    let policy = DriverDomainPolicy::parse(
        &format!(
            "DRIVER_DOMAIN_POLICY_SCHEMA=4\nDOMAIN_ID=linux-dvm-storage0\nQEMU_SHA256={}\nINPUT_TRANSPORT=disabled\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=block-ring-msix\nDISPLAY_TRANSPORT=disabled\nSTORAGE_DRIVER=nvme\nSTORAGE_PCI_VENDOR=144d\nSTORAGE_PCI_DEVICE=a80b\nSTORAGE_EPOCH_VERIFYING_KEY_SHA256=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\nSTORAGE_REQUIRED_FEATURES=flush\nSTORAGE_QUEUE_DEPTH=64\nSTORAGE_DATA_SLOT_BYTES=65536\nSTORAGE_HANDOFF_TIMEOUT_MS=5000\nSTORAGE_RESET_TIMEOUT_MS=5000\n",
            "a".repeat(64)
        ),
        "storage-policy",
    )
    .unwrap();
    assert_eq!(
        policy.transport_for(DeviceClass::Block),
        DeviceTransport::BlockRingMsix
    );
    let storage = policy.physical_storage().unwrap();
    assert_eq!(storage.driver(), "nvme");
    assert_eq!(storage.pci_vendor(), 0x144d);
    assert_eq!(storage.pci_device(), 0xa80b);
    assert_eq!(storage.handoff_timeout_ms(), 5000);
    assert_eq!(storage.reset_timeout_ms(), 5000);

    let wrong_geometry = format!(
        "DRIVER_DOMAIN_POLICY_SCHEMA=4\nDOMAIN_ID=linux-dvm-storage0\nQEMU_SHA256={}\nINPUT_TRANSPORT=disabled\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=block-ring-msix\nDISPLAY_TRANSPORT=disabled\nSTORAGE_DRIVER=nvme\nSTORAGE_PCI_VENDOR=144d\nSTORAGE_PCI_DEVICE=a80b\nSTORAGE_EPOCH_VERIFYING_KEY_SHA256=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\nSTORAGE_REQUIRED_FEATURES=flush\nSTORAGE_QUEUE_DEPTH=63\nSTORAGE_DATA_SLOT_BYTES=65536\nSTORAGE_HANDOFF_TIMEOUT_MS=5000\nSTORAGE_RESET_TIMEOUT_MS=5000\n",
        "a".repeat(64)
    );
    assert!(DriverDomainPolicy::parse(&wrong_geometry, "storage-policy").is_err());
}

#[test]
fn fleet_policy_requires_disjoint_domain_cid_group_and_pci_authority() {
    let policy = DriverDomainFleetPolicy::parse(
        "DRIVER_DOMAIN_FLEET_POLICY_SCHEMA=1\nFLEET_MEMBERS=linux-dvm-net0@4@17@0000:04:00.0+0000:04:00.1;linux-dvm-net1@5@18@0000:05:00.0\n",
        "test",
    )
    .unwrap();
    let first = ValidatedLease {
        domain_id: "linux-dvm-net0".to_owned(),
        dvm_guest_cid: 4,
        iommu_group: 17,
        pci_bdfs: vec!["0000:04:00.0".to_owned(), "0000:04:00.1".to_owned()],
    };
    policy.validate_for_lease(&first).unwrap();

    let wrong_cid = ValidatedLease {
        dvm_guest_cid: 5,
        ..first.clone()
    };
    assert!(policy.validate_for_lease(&wrong_cid).is_err());
    assert!(DriverDomainFleetPolicy::parse(
        "DRIVER_DOMAIN_FLEET_POLICY_SCHEMA=1\nFLEET_MEMBERS=linux-dvm-net0@4@17@0000:04:00.0;linux-dvm-net1@4@18@0000:05:00.0\n",
        "test",
    )
    .is_err());
    assert!(DriverDomainFleetPolicy::parse(
        "DRIVER_DOMAIN_FLEET_POLICY_SCHEMA=1\nFLEET_MEMBERS=linux-dvm-net0@4@17@0000:04:00.0;linux-dvm-net1@5@17@0000:05:00.0\n",
        "test",
    )
    .is_err());
    assert!(DriverDomainFleetPolicy::parse(
        "DRIVER_DOMAIN_FLEET_POLICY_SCHEMA=1\nFLEET_MEMBERS=linux-dvm-net0@4@17@0000:04:00.0;linux-dvm-net1@5@18@0000:04:00.0\n",
        "test",
    )
    .is_err());
}

#[test]
fn release_authorization_binds_artifacts_policy_and_complete_iommu_group() {
    let lease = ValidatedLease {
        domain_id: "linux-dvm-net0".to_owned(),
        dvm_guest_cid: 4,
        iommu_group: 17,
        pci_bdfs: vec!["0000:04:00.0".to_owned(), "0000:04:00.1".to_owned()],
    };
    let digest = "a".repeat(64);
    let authorization = ReleaseAuthorization::parse(
        &format!(
            "RELEASE_AUTHORIZATION_SCHEMA=1\nDOMAIN_ID=linux-dvm-net0\nDVM_GUEST_CID=4\nIOMMU_GROUP=17\nASSIGNED_PCI_BDFS=0000:04:00.0,0000:04:00.1\nDVM_ARTIFACT_MANIFEST_SHA256={digest}\nDEVICE_POLICY_SHA256={digest}\nFLEET_POLICY_SHA256={digest}\nNOT_BEFORE_UNIX=100\nNOT_AFTER_UNIX=200\n"
        ),
        "test",
    )
    .unwrap();
    authorization.validate_for_lease(&lease, 150).unwrap();
    assert_eq!(authorization.dvm_artifact_manifest_sha256(), digest);
    assert!(authorization.validate_for_lease(&lease, 99).is_err());
    assert!(authorization.validate_for_lease(&lease, 201).is_err());

    let wrong_group = ReleaseAuthorization::parse(
        &format!(
            "RELEASE_AUTHORIZATION_SCHEMA=1\nDOMAIN_ID=linux-dvm-net0\nDVM_GUEST_CID=4\nIOMMU_GROUP=18\nASSIGNED_PCI_BDFS=0000:04:00.0,0000:04:00.1\nDVM_ARTIFACT_MANIFEST_SHA256={digest}\nDEVICE_POLICY_SHA256={digest}\nFLEET_POLICY_SHA256={digest}\nNOT_BEFORE_UNIX=100\nNOT_AFTER_UNIX=200\n"
        ),
        "test",
    )
    .unwrap();
    assert!(wrong_group.validate_for_lease(&lease, 150).is_err());
}

#[test]
fn launch_plan_requires_the_complete_iommu_group() {
    let sysfs = TestSysfs::new(&[(17, &["0000:04:00.0", "0000:04:00.1"])]);
    let plan = LaunchPlan::parse(
        "LAUNCH_PLAN_SCHEMA=1\nDOMAIN_ID=linux-dvm-net0\nDVM_GUEST_CID=4\nIOMMU_GROUP=17\nASSIGNED_PCI_BDFS=0000:04:00.0,0000:04:00.1\nHOST_PROTECTED_PCI_BDFS=none\n",
        "test",
    )
    .unwrap();
    let topology = IommuTopology::discover(sysfs.path()).unwrap();
    let lease = plan.validate_topology(&topology).unwrap();
    assert_eq!(lease.iommu_group, 17);
    assert_eq!(lease.pci_bdfs, ["0000:04:00.0", "0000:04:00.1"]);

    let incomplete = LaunchPlan::parse(
        "LAUNCH_PLAN_SCHEMA=1\nDOMAIN_ID=linux-dvm-net0\nDVM_GUEST_CID=4\nIOMMU_GROUP=17\nASSIGNED_PCI_BDFS=0000:04:00.0\nHOST_PROTECTED_PCI_BDFS=none\n",
        "test",
    )
    .unwrap();
    assert!(incomplete.validate_topology(&topology).is_err());
}

#[test]
fn launch_plan_rejects_host_protected_device() {
    let sysfs = TestSysfs::new(&[(4, &["0000:08:00.0"])]);
    let plan = LaunchPlan::parse(
        "LAUNCH_PLAN_SCHEMA=1\nDOMAIN_ID=linux-dvm-net0\nDVM_GUEST_CID=4\nIOMMU_GROUP=4\nASSIGNED_PCI_BDFS=0000:08:00.0\nHOST_PROTECTED_PCI_BDFS=0000:08:00.0\n",
        "test",
    )
    .unwrap();
    let topology = IommuTopology::discover(sysfs.path()).unwrap();
    assert!(plan.validate_topology(&topology).is_err());
}

#[test]
fn vfio_assignment_rejects_live_host_displays() {
    let sysfs = TestSysfs::new(&[(18, &["0000:65:00.0"])]);
    let lease = ValidatedLease {
        domain_id: "linux-dvm-gpu0".to_owned(),
        dvm_guest_cid: 4,
        iommu_group: 18,
        pci_bdfs: vec!["0000:65:00.0".to_owned()],
    };

    sysfs.write_pci_attr("0000:65:00.0", "boot_vga", "1\n");
    assert!(validate_host_display_assignment(&lease, sysfs.path()).is_err());

    sysfs.write_pci_attr("0000:65:00.0", "boot_vga", "0\n");
    sysfs.write_connector_status("0000:65:00.0", "card0-eDP-1", "connected\n");
    assert!(validate_host_display_assignment(&lease, sysfs.path()).is_err());

    sysfs.write_connector_status("0000:65:00.0", "card0-eDP-1", "disconnected\n");
    validate_host_display_assignment(&lease, sysfs.path()).unwrap();
}

#[test]
fn vfio_assignment_rejects_reset_scope_outside_the_lease() {
    let sysfs = TestSysfs::new(&[(18, &["0000:65:00.0"]), (19, &["0000:65:00.1"])]);
    let lease = ValidatedLease {
        domain_id: "linux-dvm-gpu0".to_owned(),
        dvm_guest_cid: 4,
        iommu_group: 18,
        pci_bdfs: vec!["0000:65:00.0".to_owned()],
    };

    sysfs.write_pci_attr("0000:65:00.0", "reset_method", "flr pm\n");
    validate_reset_scope_assignment(&lease, sysfs.path()).unwrap();

    sysfs.write_pci_attr("0000:65:00.0", "reset_method", "flr bus\n");
    assert!(validate_reset_scope_assignment(&lease, sysfs.path()).is_err());

    let complete_bus_lease = ValidatedLease {
        pci_bdfs: vec!["0000:65:00.0".to_owned(), "0000:65:00.1".to_owned()],
        ..lease.clone()
    };
    sysfs.write_pci_attr("0000:65:00.1", "reset_method", "pm\n");
    validate_reset_scope_assignment(&complete_bus_lease, sysfs.path()).unwrap();

    sysfs.write_pci_attr("0000:65:00.0", "reset_method", "\n");
    assert!(validate_reset_scope_assignment(&lease, sysfs.path()).is_err());
}

#[test]
fn vfio_binding_requires_idle_d3_disabled_before_probe() {
    let sysfs = TestSysfs::new(&[]);
    let parameter = sysfs
        .path()
        .join("module/vfio_pci/parameters/disable_idle_d3");
    fs::create_dir_all(parameter.parent().unwrap()).unwrap();
    fs::write(&parameter, "N\n").unwrap();
    assert!(validate_vfio_bind_dma_quiescence(sysfs.path()).is_err());
    fs::write(&parameter, "Y\n").unwrap();
    validate_vfio_bind_dma_quiescence(sysfs.path()).unwrap();
}

#[test]
fn sysfs_vfio_bus_master_clear_preserves_other_command_bits() {
    let sysfs = TestSysfs::new(&[(18, &["0000:65:00.0"])]);
    let config = sysfs.path().join("bus/pci/devices/0000:65:00.0/config");
    let mut bytes = vec![0_u8; 256];
    bytes[4..6].copy_from_slice(&0x0407_u16.to_le_bytes());
    bytes[32] = 0xa5;
    fs::write(&config, &bytes).unwrap();

    let mut ops = SysfsVfioOps::new(sysfs.path());
    assert!(ops.bus_master_enabled("0000:65:00.0").unwrap());
    ops.disable_bus_master("0000:65:00.0").unwrap();
    assert!(!ops.bus_master_enabled("0000:65:00.0").unwrap());

    let updated = fs::read(&config).unwrap();
    assert_eq!(u16::from_le_bytes([updated[4], updated[5]]), 0x0403);
    assert_eq!(updated[32], 0xa5);
}

#[test]
fn physical_display_assignment_is_bound_to_exact_amdgpu_identity() {
    let sysfs = TestSysfs::new(&[(18, &["0000:65:00.0", "0000:65:00.1"])]);
    let lease = ValidatedLease {
        domain_id: "linux-dvm-gpu0".to_owned(),
        dvm_guest_cid: 4,
        iommu_group: 18,
        pci_bdfs: vec!["0000:65:00.0".to_owned(), "0000:65:00.1".to_owned()],
    };
    let policy = DriverDomainPolicy::parse(
        &format!("DRIVER_DOMAIN_POLICY_SCHEMA=3\nDOMAIN_ID=linux-dvm-gpu0\nQEMU_SHA256={}\nINPUT_TRANSPORT=input-ring-msix\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=disabled\nDISPLAY_TRANSPORT=display-dmabuf-kms\nDISPLAY_DRIVER=amdgpu\nDISPLAY_PCI_VENDOR=1002\nDISPLAY_PCI_DEVICE=1900\nDISPLAY_MIN_FRAME_HZ_MILLI=59000\nDISPLAY_MAX_PAGEFLIP_LATENCY_US=25000\nDISPLAY_MAX_ATOMIC_COMMIT_US=2000\nDISPLAY_MAX_SAMPLE_AGE_MS=2000\nDISPLAY_REQUIRED_CONSECUTIVE_SAMPLES=5\n", "a".repeat(64)),
        "physical-test",
    )
    .unwrap();
    let display = policy.physical_display().unwrap();
    sysfs.write_pci_attr("0000:65:00.0", "vendor", "0x1002\n");
    sysfs.write_pci_attr("0000:65:00.0", "device", "0x1900\n");
    sysfs.write_pci_attr("0000:65:00.0", "class", "0x030000\n");
    sysfs.bind_driver("0000:65:00.0", "amdgpu");
    sysfs.write_pci_attr("0000:65:00.1", "vendor", "0x1002\n");
    sysfs.write_pci_attr("0000:65:00.1", "device", "0x1640\n");
    sysfs.write_pci_attr("0000:65:00.1", "class", "0x040300\n");
    validate_physical_display_assignment(&lease, sysfs.path(), display).unwrap();

    sysfs.write_pci_attr("0000:65:00.1", "class", "0x0c0330\n");
    assert!(validate_physical_display_assignment(&lease, sysfs.path(), display).is_err());
    sysfs.write_pci_attr("0000:65:00.1", "class", "0x040300\n");
    sysfs.write_pci_attr("0000:65:00.0", "device", "0xffff\n");
    assert!(validate_physical_display_assignment(&lease, sysfs.path(), display).is_err());
    sysfs.write_pci_attr("0000:65:00.0", "device", "0x1900\n");
    sysfs.bind_driver("0000:65:00.0", "vfio-pci");
    assert!(validate_physical_display_assignment(&lease, sysfs.path(), display).is_err());
}

#[test]
fn physical_storage_assignment_is_one_exact_signed_controller() {
    let sysfs = TestSysfs::new(&[(21, &["0000:04:00.0"])]);
    let lease = ValidatedLease {
        domain_id: "linux-dvm-storage0".to_owned(),
        dvm_guest_cid: 6,
        iommu_group: 21,
        pci_bdfs: vec!["0000:04:00.0".to_owned()],
    };
    let policy = DriverDomainPolicy::parse(
        &format!(
            "DRIVER_DOMAIN_POLICY_SCHEMA=4\nDOMAIN_ID=linux-dvm-storage0\nQEMU_SHA256={}\nINPUT_TRANSPORT=disabled\nNETWORK_TRANSPORT=disabled\nBLOCK_TRANSPORT=block-ring-msix\nDISPLAY_TRANSPORT=disabled\nSTORAGE_DRIVER=nvme\nSTORAGE_PCI_VENDOR=144d\nSTORAGE_PCI_DEVICE=a80b\nSTORAGE_EPOCH_VERIFYING_KEY_SHA256=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\nSTORAGE_REQUIRED_FEATURES=flush\nSTORAGE_QUEUE_DEPTH=64\nSTORAGE_DATA_SLOT_BYTES=65536\nSTORAGE_HANDOFF_TIMEOUT_MS=5000\nSTORAGE_RESET_TIMEOUT_MS=5000\n",
            "a".repeat(64)
        ),
        "physical-storage-test",
    )
    .unwrap();
    let storage = policy.physical_storage().unwrap();
    sysfs.write_pci_attr("0000:04:00.0", "vendor", "0x144d\n");
    sysfs.write_pci_attr("0000:04:00.0", "device", "0xa80b\n");
    sysfs.write_pci_attr("0000:04:00.0", "class", "0x010802\n");
    sysfs.bind_driver("0000:04:00.0", "nvme");
    assert_eq!(
        validate_physical_storage_assignment(&lease, sysfs.path(), storage).unwrap(),
        "0000:04:00.0"
    );

    sysfs.bind_driver("0000:04:00.0", "vfio-pci");
    assert_eq!(
        validate_physical_storage_identity(&lease, sysfs.path(), storage).unwrap(),
        "0000:04:00.0"
    );
    assert!(validate_physical_storage_assignment(&lease, sysfs.path(), storage).is_err());

    sysfs.write_pci_attr("0000:04:00.0", "class", "0x010601\n");
    assert!(validate_physical_storage_identity(&lease, sysfs.path(), storage).is_err());
    let with_companion = ValidatedLease {
        pci_bdfs: vec!["0000:04:00.0".to_owned(), "0000:04:00.1".to_owned()],
        ..lease
    };
    assert!(
        validate_physical_storage_identity(&with_companion, sysfs.path(), storage).is_err()
    );
}

#[test]
fn vfio_acquire_and_restore_are_transactional() {
    let lease = validated_lease(&["0000:02:00.0", "0000:02:00.1"]);
    let mut ops = FakeVfioOps::with_drivers(&[
        ("0000:02:00.0", Some("first-driver")),
        ("0000:02:00.1", Some("second-driver")),
    ]);
    ops.overrides
        .insert("0000:02:00.0".to_owned(), "other-driver".to_owned());
    let mut record = inspect_vfio_lease(&lease, &ops, release_binding()).unwrap();
    acquire_vfio_lease(&record, &mut ops, 150).unwrap();
    assert!(!ops.bus_master_enabled("0000:02:00.0").unwrap());
    assert!(!ops.bus_master_enabled("0000:02:00.1").unwrap());
    reset_vfio_group(&record, &mut ops).unwrap_err();
    record.state = VfioLeaseState::Active;
    reset_vfio_group(&record, &mut ops).unwrap();
    assert!(!ops.bus_master_enabled("0000:02:00.0").unwrap());
    assert!(!ops.bus_master_enabled("0000:02:00.1").unwrap());
    assert_eq!(ops.reset_bdfs, ["0000:02:00.0", "0000:02:00.1"]);
    assert_eq!(
        ops.current_driver("0000:02:00.0").unwrap().as_deref(),
        Some("vfio-pci")
    );
    assert_eq!(
        ops.current_driver("0000:02:00.1").unwrap().as_deref(),
        Some("vfio-pci")
    );
    restore_vfio_lease(&record, &mut ops).unwrap();
    assert_eq!(
        ops.current_driver("0000:02:00.0").unwrap().as_deref(),
        Some("first-driver")
    );
    assert_eq!(
        ops.current_driver("0000:02:00.1").unwrap().as_deref(),
        Some("second-driver")
    );
    assert_eq!(
        ops.current_driver_override("0000:02:00.0").unwrap(),
        "other-driver"
    );
    assert_eq!(ops.current_driver_override("0000:02:00.1").unwrap(), "");
}

#[test]
fn vfio_reset_method_changes_fail_closed_before_bind_and_reset() {
    let lease = validated_lease(&["0000:02:00.0"]);
    let mut unsafe_before_bind =
        FakeVfioOps::with_drivers(&[("0000:02:00.0", Some("first-driver"))]);
    let record = inspect_vfio_lease(&lease, &unsafe_before_bind, release_binding()).unwrap();
    unsafe_before_bind
        .reset_methods
        .insert("0000:02:00.0".to_owned(), "bus\n".to_owned());
    unsafe_before_bind.reset_scopes.insert(
        "0000:02:00.0".to_owned(),
        BTreeSet::from(["0000:02:00.0".to_owned(), "0000:02:00.1".to_owned()]),
    );
    assert!(acquire_vfio_lease(&record, &mut unsafe_before_bind, 150).is_err());
    assert_eq!(
        unsafe_before_bind
            .current_driver("0000:02:00.0")
            .unwrap()
            .as_deref(),
        Some("first-driver")
    );

    let mut unsafe_before_reset =
        FakeVfioOps::with_drivers(&[("0000:02:00.0", Some("first-driver"))]);
    let mut record =
        inspect_vfio_lease(&lease, &unsafe_before_reset, release_binding()).unwrap();
    acquire_vfio_lease(&record, &mut unsafe_before_reset, 150).unwrap();
    record.state = VfioLeaseState::Active;
    unsafe_before_reset
        .reset_methods
        .insert("0000:02:00.0".to_owned(), "bus\n".to_owned());
    unsafe_before_reset.reset_scopes.insert(
        "0000:02:00.0".to_owned(),
        BTreeSet::from(["0000:02:00.0".to_owned(), "0000:02:00.1".to_owned()]),
    );
    assert!(reset_vfio_group(&record, &mut unsafe_before_reset).is_err());
    assert!(unsafe_before_reset.reset_bdfs.is_empty());
}

#[test]
fn vfio_idle_d3_change_fails_closed_before_bind() {
    let lease = validated_lease(&["0000:02:00.0"]);
    let mut ops = FakeVfioOps::with_drivers(&[("0000:02:00.0", Some("first-driver"))]);
    let record = inspect_vfio_lease(&lease, &ops, release_binding()).unwrap();
    ops.idle_d3_disabled = false;
    assert!(acquire_vfio_lease(&record, &mut ops, 150).is_err());
    assert_eq!(
        ops.current_driver("0000:02:00.0").unwrap().as_deref(),
        Some("first-driver")
    );
    assert!(ops.bus_master_enabled("0000:02:00.0").unwrap());
}

#[test]
fn vfio_acquire_failure_restores_every_touched_device() {
    let lease = validated_lease(&["0000:02:00.0", "0000:02:00.1"]);
    let mut ops = FakeVfioOps::with_drivers(&[
        ("0000:02:00.0", Some("first-driver")),
        ("0000:02:00.1", Some("second-driver")),
    ]);
    ops.fail_bind = Some(("0000:02:00.1".to_owned(), "vfio-pci".to_owned()));
    let record = inspect_vfio_lease(&lease, &ops, release_binding()).unwrap();
    assert!(acquire_vfio_lease(&record, &mut ops, 150).is_err());
    assert_eq!(
        ops.current_driver("0000:02:00.0").unwrap().as_deref(),
        Some("first-driver")
    );
    assert_eq!(
        ops.current_driver("0000:02:00.1").unwrap().as_deref(),
        Some("second-driver")
    );
    assert!(ops.overrides.is_empty());
}

#[test]
fn unsigned_vfio_preflight_cannot_persist_or_bind() {
    let root = TestSysfs::new(&[]);
    let lease = validated_lease(&["0000:02:00.0"]);
    let mut ops = FakeVfioOps::with_drivers(&[("0000:02:00.0", Some("first-driver"))]);
    let record = inspect_vfio_lease_preflight(&lease, &ops).unwrap();
    let store = FileLeaseStore::new(root.path().join("leases"));
    assert!(store.create_prepared(&record, 150).is_err());
    assert!(acquire_vfio_lease(&record, &mut ops, 150).is_err());
    assert_eq!(
        ops.current_driver("0000:02:00.0").unwrap().as_deref(),
        Some("first-driver")
    );
}

#[test]
fn expired_release_binding_cannot_prepare_or_bind() {
    let root = TestSysfs::new(&[]);
    let lease = validated_lease(&["0000:02:00.0"]);
    let mut ops = FakeVfioOps::with_drivers(&[("0000:02:00.0", Some("first-driver"))]);
    let record = inspect_vfio_lease(&lease, &ops, release_binding()).unwrap();
    let store = FileLeaseStore::new(root.path().join("leases"));
    assert!(store.create_prepared(&record, 201).is_err());
    assert!(acquire_vfio_lease(&record, &mut ops, 201).is_err());
    assert_eq!(
        ops.current_driver("0000:02:00.0").unwrap().as_deref(),
        Some("first-driver")
    );
}

#[test]
fn prepared_lease_is_durable_before_activation() {
    let root = TestSysfs::new(&[]);
    let store = FileLeaseStore::new(root.path().join("leases"));
    let mut record = VfioLeaseRecord {
        state: VfioLeaseState::Prepared,
        domain_id: "linux-dvm-net0".to_owned(),
        dvm_guest_cid: 4,
        iommu_group: 15,
        original_drivers: BTreeMap::from([(
            "0000:02:00.0".to_owned(),
            Some("rtsx-pci".to_owned()),
        )]),
        original_driver_overrides: BTreeMap::from([("0000:02:00.0".to_owned(), String::new())]),
        release_binding: Some(release_binding()),
        storage_binding: None,
    };
    store.create_prepared(&record, 150).unwrap();
    assert_eq!(
        store.load("linux-dvm-net0").unwrap().state,
        VfioLeaseState::Prepared
    );
    store.mark_active(&mut record, 150).unwrap();
    assert_eq!(
        store.load("linux-dvm-net0").unwrap().state,
        VfioLeaseState::Active
    );
    store.remove("linux-dvm-net0").unwrap();
}

#[test]
fn prepared_storage_update_preserves_identity_and_is_one_shot() {
    let root = TestSysfs::new(&[]);
    let store = FileLeaseStore::new(root.path().join("leases"));
    let lease = validated_lease(&["0000:02:00.0"]);
    let ops = FakeVfioOps::with_drivers(&[("0000:02:00.0", Some("nvme"))]);
    let mut record = inspect_vfio_lease(&lease, &ops, release_binding()).unwrap();
    store.create_prepared(&record, 150).unwrap();
    record.bind_storage_handoff("0000:02:00.0", "nvme0n1", &root.path().join("aperture"), 7, &"ab".repeat(32)).unwrap();
    let mut altered = record.clone();
    altered.iommu_group += 1;
    assert!(store.update_prepared(&altered, 150).is_err());
    assert!(store.load(&lease.domain_id).unwrap().storage_handoff().is_none());
    store.update_prepared(&record, 150).unwrap();
    assert_eq!(store.load(&lease.domain_id).unwrap(), record);
    assert!(store.update_prepared(&record, 150).is_err());
}

#[test]
fn durable_storage_lease_binds_exact_aperture_epoch() {
    let root = TestSysfs::new(&[]);
    let store = FileLeaseStore::new(root.path().join("leases"));
    let lease = validated_lease(&["0000:02:00.0"]);
    let ops = FakeVfioOps::with_drivers(&[("0000:02:00.0", Some("nvme"))]);
    let mut record = inspect_vfio_lease(&lease, &ops, release_binding()).unwrap();
    let aperture = root.path().join("block.ivshmem");
    record
        .bind_storage_handoff("0000:02:00.0", "nvme0n1", &aperture, 7, &"ab".repeat(32))
        .unwrap();
    store.create_prepared(&record, 150).unwrap();
    let loaded = store.load("linux-dvm-net0").unwrap();
    let storage = loaded.storage_handoff().unwrap();
    assert_eq!(storage.controller_bdf(), "0000:02:00.0");
    assert_eq!(storage.block_name(), "nvme0n1");
    assert_eq!(storage.aperture_path(), aperture);
    assert_eq!(storage.generation(), 7);
    assert_eq!(storage.epoch_identity_sha256(), "ab".repeat(32));
    store.remove("linux-dvm-net0").unwrap();
}

#[test]
fn durable_vfio_leases_reject_retired_schemas() {
    let v1 = "VFIO_LEASE_SCHEMA=1\nLEASE_STATE=prepared\nDOMAIN_ID=linux-dvm-net0\nDVM_GUEST_CID=4\nIOMMU_GROUP=15\nORIGINAL_DRIVERS=0000:02:00.0@rtsx-pci\nORIGINAL_DRIVER_OVERRIDES=0000:02:00.0@none\n";
    let digest = "a".repeat(64);
    let v2 = format!(
        "VFIO_LEASE_SCHEMA=2\nLEASE_STATE=prepared\nDOMAIN_ID=linux-dvm-net0\nDVM_GUEST_CID=4\nIOMMU_GROUP=15\nORIGINAL_DRIVERS=0000:02:00.0@rtsx-pci\nORIGINAL_DRIVER_OVERRIDES=0000:02:00.0@none\nRELEASE_MANIFEST_SHA256={digest}\nDVM_ARTIFACT_MANIFEST_SHA256={digest}\nDEVICE_POLICY_SHA256={digest}\nAUTHORIZED_AT_UNIX=100\nAUTHORIZATION_NOT_AFTER_UNIX=200\n"
    );
    let v4 = format!(
        "VFIO_LEASE_SCHEMA=4\nLEASE_STATE=prepared\nDOMAIN_ID=linux-dvm-net0\nDVM_GUEST_CID=4\nIOMMU_GROUP=15\nORIGINAL_DRIVERS=0000:02:00.0@rtsx-pci\nORIGINAL_DRIVER_OVERRIDES=0000:02:00.0@none\nRELEASE_MANIFEST_SHA256={digest}\nDVM_ARTIFACT_MANIFEST_SHA256={digest}\nDEVICE_POLICY_SHA256={digest}\nFLEET_POLICY_SHA256={digest}\nAUTHORIZED_AT_UNIX=100\nAUTHORIZATION_NOT_AFTER_UNIX=200\nSTORAGE_CONTROLLER_BDF=none\nSTORAGE_BLOCK_NAME=none\nSTORAGE_APERTURE=none\nSTORAGE_GENERATION=0\n"
    );
    assert!(VfioLeaseRecord::parse(v1, "retired-v1").is_err());
    assert!(VfioLeaseRecord::parse(&v2, "retired-v2").is_err());
    assert!(VfioLeaseRecord::parse(&v4, "retired-v4").is_err());
}

#[test]
fn preflight_snapshot_cannot_be_serialized_as_a_durable_lease() {
    let lease = validated_lease(&["0000:02:00.0"]);
    let ops = FakeVfioOps::with_drivers(&[("0000:02:00.0", Some("first-driver"))]);
    let record = inspect_vfio_lease_preflight(&lease, &ops).unwrap();
    assert!(record.to_env().is_err());
}

fn validated_lease(bdfs: &[&str]) -> ValidatedLease {
    ValidatedLease {
        domain_id: "linux-dvm-net0".to_owned(),
        dvm_guest_cid: 4,
        iommu_group: 15,
        pci_bdfs: bdfs.iter().map(|bdf| (*bdf).to_owned()).collect(),
    }
}

fn release_binding() -> VfioReleaseBinding {
    let digest = "a".repeat(64);
    VfioReleaseBinding::new(&digest, &digest, &digest, &digest, 100, 200).unwrap()
}

struct FakeVfioOps {
    vfio_present: bool,
    idle_d3_disabled: bool,
    drivers: BTreeMap<String, Option<String>>,
    overrides: BTreeMap<String, String>,
    fail_bind: Option<(String, String)>,
    fail_reset: Option<String>,
    reset_bdfs: Vec<String>,
    reset_methods: BTreeMap<String, String>,
    reset_scopes: BTreeMap<String, BTreeSet<String>>,
    bus_master: BTreeMap<String, bool>,
}

impl FakeVfioOps {
    fn with_drivers(drivers: &[(&str, Option<&str>)]) -> Self {
        Self {
            vfio_present: true,
            idle_d3_disabled: true,
            drivers: drivers
                .iter()
                .map(|(bdf, driver)| ((*bdf).to_owned(), driver.map(str::to_owned)))
                .collect(),
            overrides: BTreeMap::new(),
            fail_bind: None,
            fail_reset: None,
            reset_bdfs: Vec::new(),
            reset_methods: drivers
                .iter()
                .map(|(bdf, _)| ((*bdf).to_owned(), "flr\n".to_owned()))
                .collect(),
            reset_scopes: drivers
                .iter()
                .map(|(bdf, _)| ((*bdf).to_owned(), BTreeSet::from([(*bdf).to_owned()])))
                .collect(),
            bus_master: drivers
                .iter()
                .map(|(bdf, _)| ((*bdf).to_owned(), true))
                .collect(),
        }
    }
}

impl VfioOps for FakeVfioOps {
    fn vfio_driver_present(&self) -> Result<bool, anyhow::Error> {
        Ok(self.vfio_present)
    }

    fn vfio_idle_d3_disabled(&self) -> Result<bool, anyhow::Error> {
        Ok(self.idle_d3_disabled)
    }

    fn current_driver(&self, bdf: &str) -> Result<Option<String>, anyhow::Error> {
        self.drivers
            .get(bdf)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown fake PCI device {bdf}"))
    }

    fn current_driver_override(&self, bdf: &str) -> Result<String, anyhow::Error> {
        if !self.drivers.contains_key(bdf) {
            anyhow::bail!("unknown fake PCI device {bdf}");
        }
        Ok(self.overrides.get(bdf).cloned().unwrap_or_default())
    }

    fn set_driver_override(&mut self, bdf: &str, driver: &str) -> Result<(), anyhow::Error> {
        self.overrides.insert(bdf.to_owned(), driver.to_owned());
        Ok(())
    }

    fn clear_driver_override(&mut self, bdf: &str) -> Result<(), anyhow::Error> {
        self.overrides.remove(bdf);
        Ok(())
    }

    fn unbind_driver(&mut self, bdf: &str, driver: &str) -> Result<(), anyhow::Error> {
        if self.current_driver(bdf)?.as_deref() != Some(driver) {
            anyhow::bail!("fake driver mismatch while unbinding {bdf}");
        }
        self.drivers.insert(bdf.to_owned(), None);
        Ok(())
    }

    fn bind_driver(&mut self, bdf: &str, driver: &str) -> Result<(), anyhow::Error> {
        if self
            .fail_bind
            .as_ref()
            .is_some_and(|(fail_bdf, fail_driver)| fail_bdf == bdf && fail_driver == driver)
        {
            anyhow::bail!("injected fake bind failure for {bdf}");
        }
        if self.current_driver(bdf)?.is_some() {
            anyhow::bail!("fake PCI device {bdf} is already bound");
        }
        self.drivers.insert(bdf.to_owned(), Some(driver.to_owned()));
        Ok(())
    }

    fn reset_methods(&self, bdf: &str) -> Result<String, anyhow::Error> {
        self.reset_methods
            .get(bdf)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown fake PCI device {bdf}"))
    }

    fn reset_scope_bdfs(&self, bdf: &str) -> Result<BTreeSet<String>, anyhow::Error> {
        self.reset_scopes
            .get(bdf)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown fake PCI device {bdf}"))
    }

    fn bus_master_enabled(&self, bdf: &str) -> Result<bool, anyhow::Error> {
        self.bus_master
            .get(bdf)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("unknown fake PCI device {bdf}"))
    }

    fn disable_bus_master(&mut self, bdf: &str) -> Result<(), anyhow::Error> {
        let enabled = self
            .bus_master
            .get_mut(bdf)
            .ok_or_else(|| anyhow::anyhow!("unknown fake PCI device {bdf}"))?;
        *enabled = false;
        Ok(())
    }

    fn reset_device(&mut self, bdf: &str) -> Result<(), anyhow::Error> {
        if self.fail_reset.as_deref() == Some(bdf) {
            anyhow::bail!("injected fake reset failure for {bdf}");
        }
        if self.current_driver(bdf)?.as_deref() != Some("vfio-pci") {
            anyhow::bail!("fake reset requires vfio-pci for {bdf}");
        }
        self.reset_bdfs.push(bdf.to_owned());
        Ok(())
    }
}

struct TestSysfs {
    root: PathBuf,
}

impl TestSysfs {
    fn new(groups: &[(u32, &[&str])]) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rustos-driver-domain-host-{}-{nonce}",
            std::process::id()
        ));
        for (group, bdfs) in groups {
            let devices = root.join(format!("kernel/iommu_groups/{group}/devices"));
            fs::create_dir_all(&devices).unwrap();
            for bdf in *bdfs {
                fs::create_dir(devices.join(bdf)).unwrap();
                fs::create_dir_all(root.join("bus/pci/devices").join(bdf)).unwrap();
            }
        }
        Self { root }
    }

    fn write_pci_attr(&self, bdf: &str, name: &str, value: &str) {
        fs::write(
            self.root.join("bus/pci/devices").join(bdf).join(name),
            value,
        )
        .unwrap();
    }

    fn write_connector_status(&self, bdf: &str, connector: &str, value: &str) {
        let connector = self
            .root
            .join("bus/pci/devices")
            .join(bdf)
            .join("drm/card0")
            .join(connector);
        fs::create_dir_all(&connector).unwrap();
        fs::write(connector.join("status"), value).unwrap();
    }

    fn bind_driver(&self, bdf: &str, driver: &str) {
        let driver_root = self.root.join("bus/pci/drivers").join(driver);
        fs::create_dir_all(&driver_root).unwrap();
        let link = self.root.join("bus/pci/devices").join(bdf).join("driver");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(driver_root, link).unwrap();
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TestSysfs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
