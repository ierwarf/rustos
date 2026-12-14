//! DVM block transport test implementations.
//!
//! The parent retains the stable libtest witness names consumed by formal
//! implementation-mutation evidence. These helpers hold only the associated
//! QEMU read-only and successor-generation assertions.

use super::*;

pub(super) fn dvm_attached_block_disk_requires_qemu_read_only_backing() {
    let mut command = Command::new("cloud-hypervisor");
    append_dvm_virtual_storage(&mut command, Path::new("/tmp/rustos-dvm-block.img"));
    let args = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(args.iter().filter(|arg| arg.as_str() == "--disk").count(), 1);
    let disk = args
        .windows(2)
        .find_map(|args| (args[0] == "--disk").then_some(args[1].as_str()))
        .expect("DVM virtual-storage disk argument");
    assert!(disk.contains("id=dvm-storage-disk"));
    assert!(disk.contains("readonly=on"));
    assert!(disk.contains("image_type=raw"));
    // Never the emulated ATAPI/IDE/AHCI controllers.
    assert!(!disk.contains("ide-"));
    assert!(!disk.contains("bus=ide"));
}

/// The writable (`--writable-storage`) frontend is the same virtio-blk device
/// over a writable backing; only `readonly=on` vs `readonly=off` differs.
pub(super) fn dvm_writable_storage_uses_the_same_virtio_frontend() {
    let mut read_only = Command::new("cloud-hypervisor");
    append_dvm_virtual_storage(&mut read_only, Path::new("/tmp/rustos-dvm-block.img"));
    let mut writable = Command::new("cloud-hypervisor");
    append_dvm_writable_virtual_storage(&mut writable, Path::new("/tmp/rustos-dvm-block.img"), &[]);
    let collect = |command: &Command| {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };
    let (read_only, writable) = (collect(&read_only), collect(&writable));
    assert_eq!(read_only, ["--disk", "path=/tmp/rustos-dvm-block.img,readonly=on,image_type=raw,sparse=off,id=dvm-storage-disk"]);
    assert_eq!(writable, ["--disk", "path=/tmp/rustos-dvm-block.img,readonly=off,image_type=raw,sparse=off,id=dvm-storage-disk"]);
}

pub(super) fn dvm_block_transport_header_matches_read_only_qemu_backing() {
    let features = DVM_BLOCK_FEATURE_FLUSH;
    let header = dvm_read_only_block_header(7, 8192, 512, 4096, features);
    assert_eq!(header.generation, 7);
    assert_eq!(header.capacity_sectors, 8192);
    assert_eq!(header.logical_block_size, 512);
    assert_eq!(header.physical_block_size, 4096);
    assert_eq!(header.features, features);
    assert_eq!(header.flags, DVM_BLOCK_FLAG_READ_ONLY);
    assert_eq!(
        header.flags & (DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY),
        0
    );
}

pub(super) fn dvm_block_read_only_media_geometry_is_the_declared_storage_geometry() {
    // The declared harness contract: 512-byte logical and physical blocks,
    // matching every staged volume image, with capacity in 512-byte protocol
    // sectors and a FLUSH-only feature word (never FUA on read-only media).
    assert_eq!(DVM_STORAGE_LOGICAL_BLOCK_BYTES, 512);
    assert_eq!(DVM_STORAGE_PHYSICAL_BLOCK_BYTES, 512);
    assert_eq!(DVM_BLOCK_MEDIA_FEATURES, DVM_BLOCK_FEATURE_FLUSH);
    let header = dvm_read_only_block_header(
        1,
        8192,
        DVM_STORAGE_LOGICAL_BLOCK_BYTES,
        DVM_STORAGE_PHYSICAL_BLOCK_BYTES,
        DVM_BLOCK_MEDIA_FEATURES,
    );
    assert_eq!(header.logical_block_size, 512);
    assert_eq!(header.physical_block_size, 512);
    assert_eq!(header.capacity_sectors, 8192);
    assert_eq!(header.features, DVM_BLOCK_FEATURE_FLUSH);
    assert_eq!(header.flags, DVM_BLOCK_FLAG_READ_ONLY);

    // Capacity is derived from the backing size in 512-byte protocol sectors
    // and must be a whole number of logical blocks; there is no CD-media
    // (2048-byte) alignment requirement any more.
    assert_eq!(dvm_storage_capacity_sectors(512).unwrap(), 1);
    assert_eq!(dvm_storage_capacity_sectors(4096).unwrap(), 8);
    assert_eq!(dvm_storage_capacity_sectors(512 * 5).unwrap(), 5);
    assert!(dvm_storage_capacity_sectors(0).is_err());
    assert!(dvm_storage_capacity_sectors(513).is_err());

    // A live header is accepted only for exactly the declared geometry over
    // exactly the backing disk's capacity.
    assert!(dvm_storage_header_geometry_matches(&header, 8192 * 512));
    assert!(!dvm_storage_header_geometry_matches(&header, 8191 * 512));
    let mut wrong = header;
    wrong.logical_block_size = 2048;
    wrong.physical_block_size = 2048;
    assert!(!dvm_storage_header_geometry_matches(&wrong, 8192 * 512));
    let mut wrong = header;
    wrong.physical_block_size = 4096;
    assert!(!dvm_storage_header_geometry_matches(&wrong, 8192 * 512));
}

/// The signed header geometry of a created read-only aperture comes from the
/// declared geometry, and a non-512-multiple private disk is refused.
pub(super) fn create_read_only_dvm_block_aperture_signs_declared_geometry() {
    use driver_domain_protocol::{DVM_BLOCK_HEADER_RECORD_BYTES, DvmBlockHeader};

    let temp = tempfile::tempdir().unwrap();
    let key_path = temp.path().join("epoch.key");
    crate::storage_epoch::load_or_create_signing_key(&key_path).unwrap();
    let aperture = temp.path().join("aperture.bin");

    let unaligned = temp.path().join("unaligned.img");
    fs::write(&unaligned, [0_u8; 513]).unwrap();
    assert!(super::super::create_dvm_block_aperture(&aperture, &unaligned, &key_path).is_err());

    // Not a multiple of the former 2048-byte ATAPI block, but a valid 512-byte
    // block image: the harness no longer imposes media-specific alignment.
    let disk = temp.path().join("ro-disk.img");
    fs::write(&disk, vec![0_u8; 512 * 13]).unwrap();
    super::super::create_dvm_block_aperture(&aperture, &disk, &key_path).unwrap();
    let bytes = fs::read(&aperture).unwrap();
    let header_bytes: &[u8; DVM_BLOCK_HEADER_RECORD_BYTES] =
        bytes[..DVM_BLOCK_HEADER_RECORD_BYTES].try_into().unwrap();
    let header = DvmBlockHeader::decode(header_bytes).unwrap();
    assert!(header.is_valid());
    assert_eq!(header.generation, 1);
    assert_eq!(header.capacity_sectors, 13);
    assert_eq!(header.logical_block_size, DVM_STORAGE_LOGICAL_BLOCK_BYTES);
    assert_eq!(header.physical_block_size, DVM_STORAGE_PHYSICAL_BLOCK_BYTES);
    assert_eq!(header.flags, DVM_BLOCK_FLAG_READ_ONLY);
    assert_eq!(header.features, DVM_BLOCK_MEDIA_FEATURES);

    // Epoch rotation keeps the declared geometry and refuses a header whose
    // geometry diverged from the backing disk.
    let successor = super::super::rotate_dvm_block_epoch(&aperture, &disk, &key_path).unwrap();
    assert_eq!(successor, 2);
    fs::write(&disk, vec![0_u8; 512 * 14]).unwrap();
    assert!(super::super::rotate_dvm_block_epoch(&aperture, &disk, &key_path).is_err());
}

#[test]
fn dvm_block_startup_admits_only_exact_virtio_storage_identities() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let startup = fs::read_to_string(root.join("driver-domains/linux/board/overlay/etc/init.d/S12rustos-dvm-block")).unwrap();
    let start = startup.find("storage_controller_class() {").unwrap();
    let end = start + startup[start..].find("\n}\n").unwrap() + 2;
    let script = format!("{}\nstorage_controller_class \"$1\"", &startup[start..end]);
    let dir = tempfile::tempdir().unwrap();
    let device = dir.path();
    for (class, vendor, id, expected) in [
        ("0x010000", "0x1af4", "0x1001", true),
        ("0x010000", "0x1af4", "0x1042", true),
        ("0x018000", "0x1af4", "0x1042", true),
        ("0x018000", "0x1af4", "0x1001", true),
        ("0x018000", "0x1234", "0x1042", false),
        ("0x018000", "0x1af4", "0x1041", false),
        ("0x020000", "0x1af4", "0x1042", false),
    ] {
        fs::write(device.join("class"), class).unwrap();
        fs::write(device.join("vendor"), vendor).unwrap();
        fs::write(device.join("device"), id).unwrap();
        let output = std::process::Command::new("sh").args(["-c", &script, "classify"])
            .arg(device).output().unwrap();
        assert_eq!(output.status.success(), expected, "class={class} vendor={vendor} id={id}");
        if expected { assert_eq!(output.stdout, b"virtio-blk\n"); }
    }
}

pub(super) fn dvm_block_read_only_media_driver_closure_is_explicit() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fragment = fs::read_to_string(root.join("driver-domains/linux/board/linux.fragment"))
        .expect("read Linux DVM kernel fragment");
    let verifier =
        fs::read_to_string(root.join("driver-domains/linux/scripts/verify-kernel-config.sh"))
            .expect("read Linux DVM kernel-config verifier");
    let startup = fs::read_to_string(
        root.join("driver-domains/linux/board/overlay/etc/init.d/S12rustos-dvm-block"),
    )
    .expect("read Linux DVM storage startup closure");
    let relay = fs::read_to_string(
        root.join("driver-domains/linux/package/rustos-dvm-block/src/rustos-dvm-block.c"),
    )
    .expect("read Linux DVM block relay");
    let uio = fs::read_to_string(
        root.join("driver-domains/linux/package/rustos-dvm-block/src/rustos_dvm_block_uio.c"),
    )
    .expect("read Linux DVM block UIO cache contract");

    // virtio-pci and virtio_blk are built in, so S12 loads no module for the
    // harness disk; the verifier pins that and forbids optical/ATAPI media.
    assert!(fragment.lines().any(|line| line == "CONFIG_VIRTIO_PCI=y"));
    assert!(fragment.lines().any(|line| line == "CONFIG_VIRTIO_BLK=y"));
    assert!(fragment.lines().any(|line| line == "# CONFIG_BLK_DEV_SR is not set"));
    assert!(!fragment.lines().any(|line| line == "CONFIG_BLK_DEV_SR=y"));
    assert!(
        verifier
            .lines()
            .any(|line| line == "    grep -qx \"${1}=y\" \"$config\" || {")
    );
    assert!(
        verifier
            .lines()
            .any(|line| line == "require_builtin CONFIG_VIRTIO_BLK")
    );
    assert!(
        verifier
            .lines()
            .any(|line| line == "require_builtin CONFIG_VIRTIO_PCI")
    );
    assert!(
        verifier
            .lines()
            .any(|line| line == "require_disabled CONFIG_BLK_DEV_SR")
    );
    // S12 counts and admits the same closed controller class set as the relay.
    assert!(startup.contains("0x0106*) echo ahci ;;"));
    assert!(startup.contains("0x0108*) echo nvme ;;"));
    assert!(startup.contains("0x0100*|0x0180*)"));
    assert!(startup.contains("0x1001|0x1042) echo virtio-blk ;;"));
    assert!(startup.contains("virtio-blk:virtio-pci)"));
    assert!(startup.contains("modprobe sd_mod"));
    assert!(!startup.contains("modprobe sr_mod"));
    for class in ["PCI_CLASS_STORAGE_SATA", "PCI_CLASS_STORAGE_NVM", "PCI_CLASS_STORAGE_SCSI", "PCI_CLASS_STORAGE_OTHER"] {
        assert!(relay.contains(class), "relay must classify {class}");
    }
    assert!(relay.contains("\"virtio_blk\""));
    assert!(relay.contains("VIRTIO_ID_BLOCK"));
    // The relay reads the geometry from the kernel and never hardcodes media.
    assert!(relay.contains("ioctl(device->fd, BLKSSZGET, &logical)"));
    assert!(relay.contains("ioctl(device->fd, BLKPBSZGET, &physical)"));
    assert!(relay.contains("ioctl(device->fd, BLKROGET, &read_only)"));
    assert!(relay.contains("(header_read_only ? O_RDONLY : O_RDWR)"));
    assert!(uio.contains("!(shared->flags & IORESOURCE_PREFETCH)"));
    assert!(uio.contains("mapped = ioremap_wc(shared->start, sizeof(bytes));"));
    assert!(uio.contains("pgprot_writecombine(vma->vm_page_prot)"));
    assert!(relay.contains("wc_store_fence();"));
}

pub(super) fn dvm_block_recovery_readiness_tracks_the_exact_successor_generation() {
    let mut header = dvm_read_only_block_header(2, 8192, 512, 4096, DVM_BLOCK_FEATURE_FLUSH);
    header.flags |= DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY;
    assert!(dvm_block_header_matches_ready_generation(header, 2));
    assert!(!dvm_block_header_matches_ready_generation(header, 1));

    header.flags &= !DVM_BLOCK_FLAG_READ_ONLY;
    assert!(!dvm_block_header_matches_ready_generation(header, 2));
}

#[test]
pub(super) fn dvm_writable_block_header_omits_read_only_and_sets_flush_fua() {
    use driver_domain_protocol::{DVM_BLOCK_FEATURE_FUA, DVM_BLOCK_FEATURE_WRITEBACK};

    let header = super::super::dvm_writable_block_header(1, 8192, 512, 4096, 0);
    assert_eq!(header.generation, 1);
    assert_eq!(header.capacity_sectors, 8192);
    assert_eq!(header.logical_block_size, 512);
    assert_eq!(header.physical_block_size, 4096);
    assert_eq!(header.flags & DVM_BLOCK_FLAG_READ_ONLY, 0);
    assert_eq!(
        header.flags & (DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY),
        0
    );
    assert_eq!(
        header.features & (DVM_BLOCK_FEATURE_FLUSH | DVM_BLOCK_FEATURE_FUA | DVM_BLOCK_FEATURE_WRITEBACK),
        DVM_BLOCK_FEATURE_FLUSH | DVM_BLOCK_FEATURE_FUA | DVM_BLOCK_FEATURE_WRITEBACK
    );
    assert!(header.with_epoch_signature([1; 64]).is_valid());
}

#[test]
pub(super) fn create_writable_dvm_block_aperture_signs_512_writable_header() {
    use driver_domain_protocol::{
        DVM_BLOCK_FEATURE_FUA, DVM_BLOCK_FEATURE_WRITEBACK, DVM_BLOCK_HEADER_RECORD_BYTES,
        DvmBlockHeader,
    };

    let temp = tempfile::tempdir().unwrap();
    let key_path = temp.path().join("epoch.key");
    crate::storage_epoch::load_or_create_signing_key(&key_path).unwrap();

    let unaligned = temp.path().join("unaligned.img");
    fs::write(&unaligned, [0_u8; 513]).unwrap();
    let aperture = temp.path().join("aperture.bin");
    assert!(super::super::create_writable_dvm_block_aperture(
        &aperture,
        &unaligned,
        &[],
        &key_path
    )
    .is_err());

    let disk = temp.path().join("rw-disk.img");
    fs::write(&disk, vec![0_u8; 4096]).unwrap();
    super::super::create_writable_dvm_block_aperture(&aperture, &disk, &[], &key_path).unwrap();

    let bytes = fs::read(&aperture).unwrap();
    let header_bytes: &[u8; DVM_BLOCK_HEADER_RECORD_BYTES] =
        bytes[..DVM_BLOCK_HEADER_RECORD_BYTES].try_into().unwrap();
    let header = DvmBlockHeader::decode(header_bytes).unwrap();
    assert!(header.is_valid());
    assert_eq!(header.generation, 1);
    assert_eq!(header.capacity_sectors, 8);
    assert_eq!(header.logical_block_size, 512);
    assert_eq!(header.physical_block_size, 512);
    assert_eq!(header.flags & DVM_BLOCK_FLAG_READ_ONLY, 0);
    assert_eq!(
        header.features & (DVM_BLOCK_FEATURE_FLUSH | DVM_BLOCK_FEATURE_FUA | DVM_BLOCK_FEATURE_WRITEBACK),
        DVM_BLOCK_FEATURE_FLUSH | DVM_BLOCK_FEATURE_FUA | DVM_BLOCK_FEATURE_WRITEBACK
    );
}

/// The extra disks are attached after disk 0, in one `--disk` list and in
/// disk order, each under its own id: PCI order is the Linux relay's only
/// mapping from controller to signed disk record.
pub(super) fn dvm_extra_disks_follow_the_boot_disk_in_disk_order() {
    let mut command = Command::new("cloud-hypervisor");
    append_dvm_writable_virtual_storage(
        &mut command,
        Path::new("/tmp/boot.img"),
        &[std::path::PathBuf::from("/tmp/d.img"), std::path::PathBuf::from("/tmp/e.img")],
    );
    let args = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        args,
        [
            "--disk",
            "path=/tmp/boot.img,readonly=off,image_type=raw,sparse=off,id=dvm-storage-disk",
            "path=/tmp/d.img,readonly=off,image_type=raw,sparse=off,id=dvm-storage-disk-1",
            "path=/tmp/e.img,readonly=off,image_type=raw,sparse=off,id=dvm-storage-disk-2",
        ]
    );
}

#[test]
pub(super) fn create_writable_dvm_block_aperture_signs_the_extra_disk_table() {
    use driver_domain_protocol::{
        DVM_BLOCK_DISK_RECORD_BYTES, DVM_BLOCK_DISK_TABLE_OFFSET, DVM_BLOCK_HEADER_RECORD_BYTES,
        DvmBlockDisk, DvmBlockHeader,
    };
    use ed25519_dalek::Verifier;

    let temp = tempfile::tempdir().unwrap();
    let key_path = temp.path().join("epoch.key");
    let key = crate::storage_epoch::load_or_create_signing_key(&key_path).unwrap();
    let boot = temp.path().join("boot.img");
    fs::write(&boot, vec![0_u8; 4096]).unwrap();
    let second = temp.path().join("second.img");
    fs::write(&second, vec![0_u8; 8192]).unwrap();
    let third = temp.path().join("third.img");
    fs::write(&third, vec![0_u8; 16384]).unwrap();
    let aperture = temp.path().join("aperture.bin");
    super::super::create_writable_dvm_block_aperture(
        &aperture,
        &boot,
        &[second.clone(), third.clone()],
        &key_path,
    )
    .unwrap();

    let bytes = fs::read(&aperture).unwrap();
    let header = DvmBlockHeader::decode(bytes[..DVM_BLOCK_HEADER_RECORD_BYTES].try_into().unwrap()).unwrap();
    assert_eq!(header.extra_disks, 2);
    assert_eq!(header.disk_count(), 3);
    // The count is part of the signed epoch: dropping or adding a record
    // invalidates the header signature.
    let verifying = key.verifying_key();
    let signature = ed25519_dalek::Signature::from_bytes(&header.epoch_signature);
    assert!(verifying.verify(&header.epoch_signing_bytes(), &signature).is_ok());
    let mut forged = header;
    forged.extra_disks = 1;
    assert!(verifying.verify(&forged.epoch_signing_bytes(), &signature).is_err());

    for (slot, sectors) in [(0_usize, 16_u64), (1, 32)] {
        let at = DVM_BLOCK_DISK_TABLE_OFFSET + slot * DVM_BLOCK_DISK_RECORD_BYTES;
        let record =
            DvmBlockDisk::decode(bytes[at..at + DVM_BLOCK_DISK_RECORD_BYTES].try_into().unwrap()).unwrap();
        assert!(record.is_valid());
        assert_eq!(record.capacity_sectors, sectors);
        assert_eq!(record.flags & DVM_BLOCK_FLAG_READ_ONLY, 0);
        let index = u32::try_from(slot + 1).unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&record.signature);
        assert!(verifying.verify(&record.signing_bytes(1, index), &signature).is_ok());
        // A record is bound to its slot and to its epoch.
        assert!(verifying.verify(&record.signing_bytes(1, index + 1), &signature).is_err());
        assert!(verifying.verify(&record.signing_bytes(2, index), &signature).is_err());
    }
    // Slots past the count stay zero.
    let tail = DVM_BLOCK_DISK_TABLE_OFFSET + 2 * DVM_BLOCK_DISK_RECORD_BYTES;
    assert!(bytes[tail..tail + 5 * DVM_BLOCK_DISK_RECORD_BYTES].iter().all(|byte| *byte == 0));

    // An extra disk is held to the same whole-block geometry as disk 0, and
    // the table has seven slots.
    let ragged = temp.path().join("ragged.img");
    fs::write(&ragged, [0_u8; 513]).unwrap();
    assert!(super::super::create_writable_dvm_block_aperture(&aperture, &boot, &[ragged], &key_path).is_err());
    let eight = vec![second; 8];
    assert!(super::super::create_writable_dvm_block_aperture(&aperture, &boot, &eight, &key_path).is_err());
}
