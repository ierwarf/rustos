use super::*;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;

struct RecoveryOps {
    driver: Option<String>,
    override_name: String,
    reset_fails: bool,
    resets: usize,
    claimed: Option<std::rc::Rc<std::cell::Cell<bool>>>,
    partial_bdf: Option<String>,
}
impl VfioOps for RecoveryOps {
    fn vfio_driver_present(&self) -> Result<bool> {
        Ok(true)
    }
    fn vfio_idle_d3_disabled(&self) -> Result<bool> {
        Ok(true)
    }
    fn current_driver(&self, bdf: &str) -> Result<Option<String>> {
        if self.partial_bdf.as_deref() == Some(bdf) {
            return Ok(Some("amdgpu".into()));
        }
        Ok(self.driver.clone())
    }
    fn current_driver_override(&self, _: &str) -> Result<String> {
        Ok(self.override_name.clone())
    }
    fn set_driver_override(&mut self, _: &str, driver: &str) -> Result<()> {
        if driver == "none" && self.claimed.as_ref().is_some_and(|v| !v.get()) {
            bail!("override without claim");
        }
        self.override_name = driver.into();
        Ok(())
    }
    fn clear_driver_override(&mut self, _: &str) -> Result<()> {
        self.override_name.clear();
        Ok(())
    }
    fn unbind_driver(&mut self, _: &str, _: &str) -> Result<()> {
        if self.claimed.as_ref().is_some_and(|v| !v.get()) {
            bail!("unbind without claim");
        }
        self.driver = None;
        Ok(())
    }
    fn bind_driver(&mut self, _: &str, driver: &str) -> Result<()> {
        if self.claimed.as_ref().is_some_and(|v| v.get()) {
            bail!("host bind while claim held");
        }
        self.driver = Some(driver.into());
        Ok(())
    }
    fn reset_methods(&self, _: &str) -> Result<String> {
        Ok("flr".into())
    }
    fn reset_scope_bdfs(&self, bdf: &str) -> Result<std::collections::BTreeSet<String>> {
        Ok([bdf.to_owned()].into())
    }
    fn bus_master_enabled(&self, _: &str) -> Result<bool> {
        Ok(false)
    }
    fn disable_bus_master(&mut self, _: &str) -> Result<()> {
        Ok(())
    }
    fn reset_device(&mut self, _: &str) -> Result<()> {
        if self.claimed.as_ref().is_some_and(|v| !v.get()) {
            bail!("reset without claim");
        }
        self.resets += 1;
        if self.reset_fails {
            bail!("reset failed");
        }
        Ok(())
    }
}
fn recovery_fixture() -> (VfioLeaseRecord, RecoveryOps) {
    let lease = ValidatedLease {
        domain_id: "gpu".into(),
        dvm_guest_cid: 4,
        iommu_group: 7,
        pci_bdfs: vec!["0000:01:00.0".into()],
    };
    let ops = RecoveryOps {
        driver: Some("amdgpu".into()),
        override_name: String::new(),
        reset_fails: false,
        resets: 0,
        claimed: None,
        partial_bdf: None,
    };
    let record = rustos_driver_domain_host::inspect_vfio_lease_preflight(&lease, &ops).unwrap();
    (record, ops)
}
#[test]
fn prelaunch_intent_is_durable_and_cannot_replace_existing_process() {
    let path = std::env::current_dir().unwrap().join(format!(
        ".hostd-prelaunch-{}-{}",
        std::process::id(),
        PRIVATE_REPLACE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let store = RuntimeStore::new(&path);
    let lease = ValidatedLease {
        domain_id: "gpu".into(),
        dvm_guest_cid: 4,
        iommu_group: 7,
        pci_bdfs: vec!["0000:01:00.0".into()],
    };
    let (_, ops) = recovery_fixture();
    let digest = "ab".repeat(32);
    let binding = rustos_driver_domain_host::VfioReleaseBinding::new(
        &digest,
        &digest,
        &digest,
        &digest,
        1,
        u64::MAX,
    )
    .unwrap();
    let record = rustos_driver_domain_host::inspect_vfio_lease(&lease, &ops, binding).unwrap();
    store.create_prelaunch(&record, &digest).unwrap();
    let intent = RuntimeStore::new(&path).load("gpu").unwrap();
    assert!(intent.matches(&record));
    assert_eq!(intent.state, RuntimeState::Prelaunch);
    assert_eq!((intent.pid, intent.process_start_ticks), (0, 0));
    assert!(store.create_prelaunch(&record, &digest).is_err());
    assert_eq!(store.load("gpu").unwrap(), intent);
    store.remove("gpu").unwrap();
    fs::remove_dir_all(path).unwrap();
}
#[test]
fn pristine_prepared_requires_exact_original_ownership() {
    let (record, mut ops) = recovery_fixture();
    pristine_prepared(&record, &ops).unwrap();
    ops.driver = Some("vfio-pci".into());
    assert!(pristine_prepared(&record, &ops).is_err());
    ops.driver = Some("amdgpu".into());
    ops.override_name = "vfio-pci".into();
    assert!(pristine_prepared(&record, &ops).is_err());
}
#[test]
fn recovery_requires_exclusive_claim_reset_and_revocation_before_restore() {
    let (record, mut ops) = recovery_fixture();
    ops.driver = Some("vfio-pci".into());
    ops.override_name = "vfio-pci".into();
    assert!(
        recover_reset_and_restore(
            &record,
            &mut ops,
            || -> Result<()> { bail!("busy") },
            || Ok(()),
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(ops.resets, 0);
    ops.reset_fails = true;
    assert!(
        recover_reset_and_restore(&record, &mut ops, || Ok(()), || Ok(()), || Ok(())).is_err()
    );
    assert_eq!(ops.driver.as_deref(), Some("vfio-pci"));
    ops.reset_fails = false;
    assert!(
        recover_reset_and_restore(
            &record,
            &mut ops,
            || Ok(()),
            || -> Result<()> { bail!("revoke failed") },
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(ops.driver.as_deref(), Some("vfio-pci"));
    assert!(
        recover_reset_and_restore(
            &record,
            &mut ops,
            || Ok(()),
            || Ok(()),
            || -> Result<()> { bail!("reset journal fsync failed") }
        )
        .is_err()
    );
    assert_eq!(ops.driver.as_deref(), Some("vfio-pci"));
    recover_reset_and_restore(&record, &mut ops, || Ok(()), || Ok(()), || Ok(())).unwrap();
    assert_eq!(ops.driver.as_deref(), Some("amdgpu"));
    assert_eq!(ops.override_name, "");
}

struct TestRecoveryClaim(std::rc::Rc<std::cell::Cell<bool>>);
impl Drop for TestRecoveryClaim {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

#[test]
fn reset_phase_replay_requires_fresh_claim_and_reset() {
    let (record, mut ops) = recovery_fixture();
    let claimed = std::rc::Rc::new(std::cell::Cell::new(false));
    ops.claimed = Some(claimed.clone());
    ops.driver = Some("vfio-pci".into());
    ops.override_name = "vfio-pci".into();
    // Simulate the reset phase being made durable, then the process dying
    // before VFIO withdrawal. A new owner acquired the group meanwhile.
    let persisted = std::cell::Cell::new(false);
    assert!(
        recover_reset_and_restore(
            &record,
            &mut ops,
            || {
                claimed.set(true);
                Ok(TestRecoveryClaim(claimed.clone()))
            },
            || Ok(()),
            || {
                persisted.set(true);
                bail!("crash after journal")
            }
        )
        .is_err()
    );
    assert!(persisted.get());
    assert_eq!(ops.resets, 1);
    assert!(!claimed.get());
    assert!(
        recover_reset_and_restore(
            &record,
            &mut ops,
            || -> Result<TestRecoveryClaim> { bail!("intervening VFIO owner") },
            || Ok(()),
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(ops.resets, 1);
    assert_eq!(ops.driver.as_deref(), Some("vfio-pci"));
    assert_eq!(ops.override_name, "vfio-pci");
    recover_reset_and_restore(
        &record,
        &mut ops,
        || {
            claimed.set(true);
            Ok(TestRecoveryClaim(claimed.clone()))
        },
        || Ok(()),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(ops.resets, 2);
    assert_eq!(ops.driver.as_deref(), Some("amdgpu"));
    assert!(!claimed.get());
}

#[test]
fn recovery_rejects_partially_restored_group_before_any_reset_or_unbind() {
    let (mut record, mut ops) = recovery_fixture();
    let second = "0000:01:00.1".to_owned();
    record
        .original_drivers
        .insert(second.clone(), Some("amdgpu".into()));
    record
        .original_driver_overrides
        .insert(second.clone(), String::new());
    ops.partial_bdf = Some(second);
    ops.driver = Some("vfio-pci".into());
    ops.override_name = "vfio-pci".into();
    let claimed = std::rc::Rc::new(std::cell::Cell::new(false));
    ops.claimed = Some(claimed.clone());
    assert!(
        recover_reset_and_restore(
            &record,
            &mut ops,
            || {
                claimed.set(true);
                Ok(TestRecoveryClaim(claimed.clone()))
            },
            || Ok(()),
            || Ok(())
        )
        .is_err()
    );
    assert_eq!(ops.resets, 0);
    assert_eq!(ops.driver.as_deref(), Some("vfio-pci"));
    assert_eq!(ops.override_name, "vfio-pci");
    assert!(!claimed.get());
}

#[test]
fn failed_activation_persists_vfio_ownership_for_admitted_recovery() {
    for durable_active in [false, true] {
        let (mut record, mut ops) = recovery_fixture();
        ops.driver = Some("vfio-pci".into());
        ops.override_name = "vfio-pci".into();
        let error = persist_activation(&mut record, |record| {
            if durable_active {
                record.state = VfioLeaseState::Active;
            }
            bail!("injected mark_active failure")
        })
        .unwrap_err();
        assert!(format!("{error:#}").contains("VFIO binding and quarantine retained"));
        assert_eq!(ops.driver.as_deref(), Some("vfio-pci"));
        assert_eq!(ops.override_name, "vfio-pci");
        let claimed = std::rc::Rc::new(std::cell::Cell::new(false));
        ops.claimed = Some(claimed.clone());
        recover_reset_and_restore(
            &record,
            &mut ops,
            || {
                claimed.set(true);
                Ok(TestRecoveryClaim(claimed.clone()))
            },
            || Ok(()),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(ops.resets, 1);
        assert_eq!(ops.driver.as_deref(), Some("amdgpu"));
    }
}

fn vfct_fixture(target: AmdPciIdentity) -> Vec<u8> {
    let image_len = 0x80_usize;
    let image_offset = ACPI_VFCT_HEADER_BYTES;
    let image_start = image_offset + ACPI_VFCT_IMAGE_HEADER_BYTES;
    let mut table = vec![0_u8; image_start + image_len];
    let table_len = table.len() as u32;
    table[0..4].copy_from_slice(b"VFCT");
    table[4..8].copy_from_slice(&table_len.to_le_bytes());
    table[ACPI_VFCT_VBIOS_OFFSET..ACPI_VFCT_VBIOS_OFFSET + 4]
        .copy_from_slice(&(image_offset as u32).to_le_bytes());
    table[image_offset..image_offset + 4].copy_from_slice(&target.bus.to_le_bytes());
    table[image_offset + 4..image_offset + 8].copy_from_slice(&target.device.to_le_bytes());
    table[image_offset + 8..image_offset + 12].copy_from_slice(&target.function.to_le_bytes());
    table[image_offset + 12..image_offset + 14].copy_from_slice(&target.vendor.to_le_bytes());
    table[image_offset + 14..image_offset + 16]
        .copy_from_slice(&target.device_id.to_le_bytes());
    table[image_offset + 16..image_offset + 18]
        .copy_from_slice(&target.subsystem_vendor.to_le_bytes());
    table[image_offset + 18..image_offset + 20]
        .copy_from_slice(&target.subsystem_device.to_le_bytes());
    table[image_offset + ACPI_VFCT_IMAGE_REVISION_OFFSET
        ..image_offset + ACPI_VFCT_IMAGE_REVISION_OFFSET + 4]
        .copy_from_slice(&1_u32.to_le_bytes());
    table[image_offset + ACPI_VFCT_IMAGE_LENGTH_OFFSET
        ..image_offset + ACPI_VFCT_IMAGE_LENGTH_OFFSET + 4]
        .copy_from_slice(&(image_len as u32).to_le_bytes());
    table[image_start] = 0x55;
    table[image_start + 1] = 0xaa;
    table[image_start + 0x48..image_start + 0x4a].copy_from_slice(&0x60_u16.to_le_bytes());
    table[image_start + 0x64..image_start + 0x68].copy_from_slice(b"ATOM");
    let checksum = table.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    table[9] = table[9].wrapping_sub(checksum);
    table
}

fn amd_target() -> AmdPciIdentity {
    AmdPciIdentity {
        bus: 0x65,
        device: 0,
        function: 0,
        vendor: 0x1002,
        device_id: 0x1900,
        subsystem_vendor: 0x1043,
        subsystem_device: 0x3a48,
    }
}

#[test]
fn iommufd_probe_matches_linux_uapi_layout() {
    assert_eq!(DVM_GUEST_MEMORY, "2048M");
    assert_eq!(DVM_REQUIRED_MEMLOCK_BYTES, 4_294_967_296);
    assert!(!memlock_budget_is_adequate(8 * 1024 * 1024));
    assert!(memlock_budget_is_adequate(DVM_REQUIRED_MEMLOCK_BYTES));
    assert!(memlock_budget_is_adequate(libc::RLIM_INFINITY));
    assert_eq!(std::mem::size_of::<IommuIoasAlloc>(), 12);
    assert_eq!(std::mem::size_of::<IommuDestroy>(), 8);
    assert_eq!(IOMMU_IOAS_ALLOC, 0x3b81);
    assert_eq!(IOMMU_DESTROY, 0x3b80);
}

#[test]
fn storage_evidence_read_only_mode_must_match_the_signed_aperture() {
    let mut header = DvmBlockHeader::new(
        7,
        4096,
        512,
        4096,
        driver_domain_protocol::DVM_BLOCK_FEATURE_FLUSH,
    );
    header.flags =
        DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY | DVM_BLOCK_FLAG_READ_ONLY;
    let evidence = DvmBlockEvidence {
        generation: 7,
        driver: "nvme".to_owned(),
        pci_vendor: 0x144d,
        pci_device: 0xa80b,
        guest_pci_bdf: "0000:00:04.0".to_owned(),
        block_name: "nvme0n1".to_owned(),
        capacity_sectors: header.capacity_sectors,
        logical_block_size: header.logical_block_size,
        physical_block_size: header.physical_block_size,
        features: header.features,
        read_only: true,
    };
    assert!(block_evidence_matches_aperture(header, &evidence));

    let mut forged_writable = evidence.clone();
    forged_writable.read_only = false;
    assert!(!block_evidence_matches_aperture(header, &forged_writable));
    header.flags &= !DVM_BLOCK_FLAG_READ_ONLY;
    assert!(block_evidence_matches_aperture(header, &forged_writable));
}

#[test]
fn storage_supervision_binds_the_exact_signed_epoch_identity() {
    let mut header = DvmBlockHeader::new(
        7,
        4096,
        512,
        4096,
        driver_domain_protocol::DVM_BLOCK_FEATURE_FLUSH,
    );
    header.epoch_signature = [0x5a; 64];
    let identity = crate::storage::storage_epoch_identity_sha256(&header);
    assert!(storage_epoch_identity_matches(&header, &identity));

    header.capacity_sectors += 1;
    assert!(!storage_epoch_identity_matches(&header, &identity));
}

#[test]
fn vfct_extraction_binds_exact_amd_identity_and_atom_image() {
    let target = amd_target();
    let table = vfct_fixture(target);
    let image = extract_amdgpu_vfct_image(&table, target).unwrap();
    assert_eq!(image.len(), 0x80);
    assert_eq!(&image[0..2], &[0x55, 0xaa]);
    assert_eq!(&image[0x64..0x68], b"ATOM");

    let located = locate_amdgpu_vfct_image(&table, target).unwrap();
    let mut relocated = table.clone();
    let header = located.header_offset;
    relocated[header..header + 4].copy_from_slice(&AMDGPU_GUEST_PCI_BUS.to_le_bytes());
    relocated[header + 4..header + 8].copy_from_slice(&AMDGPU_GUEST_PCI_DEVICE.to_le_bytes());
    relocated[header + 8..header + 12]
        .copy_from_slice(&AMDGPU_GUEST_PCI_FUNCTION.to_le_bytes());
    relocated[9] = 0;
    let checksum = relocated
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    relocated[9] = 0_u8.wrapping_sub(checksum);
    let guest = AmdPciIdentity {
        bus: AMDGPU_GUEST_PCI_BUS,
        device: AMDGPU_GUEST_PCI_DEVICE,
        function: AMDGPU_GUEST_PCI_FUNCTION,
        ..target
    };
    assert_eq!(
        locate_amdgpu_vfct_image(&relocated, guest).unwrap().image,
        located.image
    );
    assert!(locate_amdgpu_vfct_image(&relocated, target).is_err());

    let mut wrong = target;
    wrong.subsystem_device ^= 1;
    assert!(extract_amdgpu_vfct_image(&table, wrong).is_err());

    let mut subsystem_unspecified = vfct_fixture(target);
    subsystem_unspecified[ACPI_VFCT_HEADER_BYTES + 16..ACPI_VFCT_HEADER_BYTES + 20].fill(0);
    let checksum = subsystem_unspecified
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    subsystem_unspecified[9] = subsystem_unspecified[9].wrapping_sub(checksum);
    assert_eq!(
        extract_amdgpu_vfct_image(&subsystem_unspecified, wrong)
            .unwrap()
            .len(),
        0x80
    );

    let mut partial_subsystem = vfct_fixture(target);
    partial_subsystem[ACPI_VFCT_HEADER_BYTES + 18..ACPI_VFCT_HEADER_BYTES + 20].fill(0);
    let checksum = partial_subsystem
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    partial_subsystem[9] = partial_subsystem[9].wrapping_sub(checksum);
    assert!(extract_amdgpu_vfct_image(&partial_subsystem, target).is_err());
}

#[test]
fn vfct_extraction_rejects_checksum_bounds_and_invalid_atom() {
    let target = amd_target();
    let mut bad_checksum = vfct_fixture(target);
    bad_checksum[20] ^= 1;
    assert!(extract_amdgpu_vfct_image(&bad_checksum, target).is_err());

    let mut bad_length = vfct_fixture(target);
    let image_header = ACPI_VFCT_HEADER_BYTES;
    bad_length[image_header + ACPI_VFCT_IMAGE_LENGTH_OFFSET
        ..image_header + ACPI_VFCT_IMAGE_LENGTH_OFFSET + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    let checksum = bad_length
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    bad_length[9] = bad_length[9].wrapping_sub(checksum);
    assert!(extract_amdgpu_vfct_image(&bad_length, target).is_err());

    let mut bad_atom = vfct_fixture(target);
    let image_start = ACPI_VFCT_HEADER_BYTES + ACPI_VFCT_IMAGE_HEADER_BYTES;
    bad_atom[image_start] = 0;
    let checksum = bad_atom
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    bad_atom[9] = bad_atom[9].wrapping_sub(checksum);
    assert!(extract_amdgpu_vfct_image(&bad_atom, target).is_err());

    let mut padded = vfct_fixture(target);
    padded.extend_from_slice(&[0_u8; ACPI_VFCT_IMAGE_HEADER_BYTES]);
    let padded_len = padded.len() as u32;
    padded[4..8].copy_from_slice(&padded_len.to_le_bytes());
    let checksum = padded
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    padded[9] = padded[9].wrapping_sub(checksum);
    assert!(extract_amdgpu_vfct_image(&padded, target).is_ok());

    let tail = padded.len() - 1;
    padded[tail] = 1;
    let checksum = padded
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    padded[9] = padded[9].wrapping_sub(checksum);
    assert!(extract_amdgpu_vfct_image(&padded, target).is_err());
}

#[test]
fn runtime_record_rejects_pid_reuse_inputs_and_unknown_keys() {
    let digest = "a".repeat(64);
    let valid = format!(
        "DVM_RUNTIME_SCHEMA=3\nRUNTIME_STATE=ready\nDOMAIN_ID=linux-dvm-gpu0\nDVM_GUEST_CID=4\nIOMMU_GROUP=17\nIOMMU_MODE={IOMMU_MODE}\nPID=42\nPROCESS_START_TICKS=99\nBOOT_ID=12345678-1234-1234-1234-123456789abc\nLAUNCHED_AT_UNIX=100\nQEMU_SHA256={digest}\nDVM_ARTIFACT_MANIFEST_SHA256={digest}\nDEVICE_POLICY_SHA256={digest}\nRELEASE_MANIFEST_SHA256={digest}\n"
    );
    assert!(RuntimeRecord::parse(&valid, "test").is_ok());
    let prelaunch = valid
        .replace("RUNTIME_STATE=ready", "RUNTIME_STATE=prelaunch")
        .replace("PID=42", "PID=0")
        .replace("PROCESS_START_TICKS=99", "PROCESS_START_TICKS=0");
    assert_eq!(
        RuntimeRecord::parse(&prelaunch, "test").unwrap().state,
        RuntimeState::Prelaunch
    );
    assert!(RuntimeRecord::parse(&prelaunch.replace("PID=0", "PID=42"), "test").is_err());
    assert!(
        RuntimeRecord::parse(
            &prelaunch.replace("RUNTIME_STATE=prelaunch", "RUNTIME_STATE=starting"),
            "test"
        )
        .is_err()
    );
    assert!(RuntimeRecord::parse(&valid.replace("PID=42", "PID=0"), "test").is_err());
    assert!(
        RuntimeRecord::parse(
            &valid.replace(
                "BOOT_ID=12345678-1234-1234-1234-123456789abc",
                "BOOT_ID=corrupt"
            ),
            "test"
        )
        .is_err()
    );
    assert!(RuntimeRecord::parse(&(valid + "EXTRA=1\n"), "test").is_err());
}

#[test]
fn trusted_file_rejects_mutable_file_and_ancestor() {
    let owner = unsafe { libc::geteuid() };
    let current = std::env::current_dir().unwrap();
    let trusted_test_parent = current
        .ancestors()
        .find(|candidate| {
            ensure_trusted_directory(candidate, owner, false).is_ok()
                && fs::metadata(candidate).is_ok_and(|metadata| metadata.mode() & 0o200 != 0)
        })
        .unwrap();
    let root = trusted_test_parent.join(format!(
        ".hostd-path-test-{}-{}",
        std::process::id(),
        PRIVATE_REPLACE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let file = root.join("artifact");
    fs::write(&file, b"bound artifact").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        trusted_canonical_regular_file(&file, owner).unwrap(),
        file.canonicalize().unwrap()
    );

    fs::set_permissions(&file, fs::Permissions::from_mode(0o620)).unwrap();
    assert!(trusted_canonical_regular_file(&file, owner).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o720)).unwrap();
    assert!(trusted_canonical_regular_file(&file, owner).is_err());

    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pidfd_binds_the_current_process_without_reporting_exit() {
    let pidfd = PidFd::open(std::process::id()).unwrap().unwrap();
    assert!(!pidfd.wait_exited(Duration::ZERO).unwrap());
}

#[test]
fn failed_stop_prevents_ownership_recovery() {
    let failed = Err(anyhow!("readiness failed"));
    let error =
        ensure_stopped_before_recovery(&failed, || Err(anyhow!("stop failed"))).unwrap_err();
    assert!(format!("{error:#}").contains("ownership and runtime records retained"));
    assert!(format!("{error:#}").contains("stop failed"));

    let stopped = StopResult {
        status: ExitStatus::from_raw(0),
        kind: StopKind::Forced,
        qmp_failure: None,
    };
    ensure_stopped_before_recovery(&failed, || Ok(stopped)).unwrap();
    let success = Ok(ExitStatus::from_raw(0));
    ensure_stopped_before_recovery(&success, || panic!("already exited")).unwrap();
}

#[test]
fn supervised_child_exit_must_be_successful() {
    assert!(require_successful_child_exit(ExitStatus::from_raw(0)).is_ok());
    assert!(require_successful_child_exit(ExitStatus::from_raw(7 << 8)).is_err());
    assert!(require_successful_child_exit(ExitStatus::from_raw(libc::SIGKILL)).is_err());
}

#[test]
fn physical_pixel_backing_contract_is_exact_and_dma_pinnable() {
    assert_eq!(DVM_PIXEL_BYTES, 512 * 1024 * 1024);
    assert!(dma_pinnable_filesystem_type(0x0102_1994));
    assert!(dma_pinnable_filesystem_type(0x9584_58f6));
    assert!(!dma_pinnable_filesystem_type(0xef53));
}

#[test]
fn qmp_powerdown_negotiates_capabilities_before_shutdown() {
    let responses = format!(
        "{{\"capabilities\":[],\"QMP\":{{\"version\":{{}}}}}}\r\n\
         {{\"return\":{{}},\"id\":\"{QMP_CAPABILITIES_ID}\"}}\r\n\
         {{\"return\":{{}},\"id\":\"{QMP_POWERDOWN_ID}\"}}\r\n"
    );
    let mut reader = BufReader::new(responses.as_bytes());
    let mut commands = Vec::new();
    request_guest_powerdown_protocol(&mut commands, &mut reader).unwrap();
    let commands = String::from_utf8(commands).unwrap();
    let commands = commands
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(commands.len(), 2);
    assert_eq!(
        commands[0]
            .get("execute")
            .and_then(serde_json::Value::as_str),
        Some("qmp_capabilities")
    );
    assert_eq!(
        commands[0].get("id").and_then(serde_json::Value::as_str),
        Some(QMP_CAPABILITIES_ID)
    );
    assert_eq!(
        commands[1]
            .get("execute")
            .and_then(serde_json::Value::as_str),
        Some("system_powerdown")
    );
    assert_eq!(
        commands[1].get("id").and_then(serde_json::Value::as_str),
        Some(QMP_POWERDOWN_ID)
    );
}

#[test]
fn qemu_option_paths_reject_property_injection_and_bad_bdf() {
    assert!(qemu_option_path(Path::new("/run/a,b")).is_err());
    assert!(qemu_option_path(Path::new("/run/a\nb")).is_err());
    assert_eq!(qemu_option_path(Path::new("/run/a")).unwrap(), "/run/a");
    // Multi-byte text at a slice boundary must be an error, not a panic.
    assert!(amd_pci_identity(Path::new("/nonexistent"), "0000:\u{e9}0:08.0").is_err());
    assert!(amd_pci_identity(Path::new("/nonexistent"), "0000:0\u{e9}:08.0").is_err());
}

#[test]
fn qmp_path_rejects_property_injection_and_oversize() {
    assert!(qmp_server_argument(Path::new("/tmp/qmp,bad.sock")).is_err());
    let oversized = format!("/{}", "q".repeat(108));
    assert!(qmp_server_argument(Path::new(&oversized)).is_err());
    assert_eq!(
        qmp_server_argument(Path::new("/run/rustos/qmp.sock")).unwrap(),
        "unix:/run/rustos/qmp.sock,server=on,wait=off"
    );
}
