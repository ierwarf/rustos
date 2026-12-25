//! AMDGPU VFCT/VBIOS table parsing, identity verification, and guest export.
//!
//! - **Owner:** `hostd::runtime` owns validation and private export of host AMDGPU firmware images for guest presentation.
//! - **Boundary:** Sysfs PCI identity files and ACPI VFCT firmware bytes are untrusted until length, checksum, PCI ID, and ATOM ROM checks succeed.
//! - **Lifecycle:** Exported before launching QEMU and referenced as an immutable private artifact.
//! - **Concurrency:** Stateless parsing and private atomic artifact replacement.
//! - **Failure:** Truncated tables, wrong PCI identity, or invalid checksums fail closed before guest launch.
//! - **Forbidden:** No panicking slice indexing and no unvalidated firmware table passthrough.
//! - **Evidence:** `tools/hostd/src/runtime/tests.rs`.

use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AmdVbiosArtifact {
    pub path: PathBuf,
    pub sha256: String,
    pub size: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AmdVfctArtifact {
    pub path: PathBuf,
    pub sha256: String,
    pub size: usize,
}

pub(super) struct ValidatedAmdVfct {
    table: Vec<u8>,
    image: Vec<u8>,
    image_header_offset: usize,
}

pub(super) struct LocatedAmdVbios {
    pub(super) image: Vec<u8>,
    pub(super) header_offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AmdPciIdentity {
    pub(super) bus: u32,
    pub(super) device: u32,
    pub(super) function: u32,
    pub(super) vendor: u16,
    pub(super) device_id: u16,
    pub(super) subsystem_vendor: u16,
    pub(super) subsystem_device: u16,
}


pub(super) fn read_le_u16(bytes: &[u8], offset: usize, label: &str) -> Result<u16> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| anyhow!("truncated {label}"))?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

pub(super) fn read_le_u32(bytes: &[u8], offset: usize, label: &str) -> Result<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| anyhow!("truncated {label}"))?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

pub(super) fn read_pci_hex_u16(path: &Path, field: &str, bdf: &str) -> Result<u16> {
    let source = fs::read_to_string(path)
        .with_context(|| format!("read PCI {field} for AMD VBIOS target {bdf}"))?;
    let value = source
        .trim()
        .strip_prefix("0x")
        .ok_or_else(|| anyhow!("PCI {field} for {bdf} lacks 0x prefix"))?;
    u16::from_str_radix(value, 16).with_context(|| format!("parse PCI {field} for {bdf}"))
}

pub(super) fn amd_pci_identity(sysfs_root: &Path, bdf: &str) -> Result<AmdPciIdentity> {
    let bytes = bdf.as_bytes();
    if !bdf.is_ascii()
        || bytes.len() != 12
        || bytes[4] != b':'
        || bytes[7] != b':'
        || bytes[10] != b'.'
    {
        bail!("invalid AMD display PCI BDF {bdf:?}");
    }
    let bus = u32::from_str_radix(&bdf[5..7], 16)
        .with_context(|| format!("parse AMD display PCI bus in {bdf}"))?;
    let device = u32::from_str_radix(&bdf[8..10], 16)
        .with_context(|| format!("parse AMD display PCI device in {bdf}"))?;
    let function = u32::from_str_radix(&bdf[11..12], 16)
        .with_context(|| format!("parse AMD display PCI function in {bdf}"))?;
    let device_path = sysfs_root.join("bus/pci/devices").join(bdf);
    Ok(AmdPciIdentity {
        bus,
        device,
        function,
        vendor: read_pci_hex_u16(&device_path.join("vendor"), "vendor", bdf)?,
        device_id: read_pci_hex_u16(&device_path.join("device"), "device", bdf)?,
        subsystem_vendor: read_pci_hex_u16(
            &device_path.join("subsystem_vendor"),
            "subsystem vendor",
            bdf,
        )?,
        subsystem_device: read_pci_hex_u16(
            &device_path.join("subsystem_device"),
            "subsystem device",
            bdf,
        )?,
    })
}

pub(super) fn validate_atom_vbios(image: &[u8]) -> Result<()> {
    if image.len() < 0x4a || image[0..2] != [0x55, 0xaa] {
        bail!("VFCT AMD VBIOS lacks the 0x55aa signature");
    }
    let header = usize::from(read_le_u16(image, 0x48, "AMD VBIOS header pointer")?);
    let signature_offset = header
        .checked_add(4)
        .ok_or_else(|| anyhow!("AMD VBIOS header pointer overflow"))?;
    let signature = image
        .get(signature_offset..signature_offset + 4)
        .ok_or_else(|| anyhow!("AMD VBIOS ATOM header is truncated"))?;
    if signature != b"ATOM" && signature != b"MOTA" {
        bail!("VFCT AMD VBIOS lacks an ATOM firmware header");
    }
    Ok(())
}

pub(super) fn locate_amdgpu_vfct_image(table: &[u8], target: AmdPciIdentity) -> Result<LocatedAmdVbios> {
    if table.len() < ACPI_VFCT_HEADER_BYTES || table.get(0..4) != Some(b"VFCT") {
        bail!("ACPI VFCT table header is missing or truncated");
    }
    let table_length = usize::try_from(read_le_u32(table, 4, "ACPI VFCT length")?)
        .context("ACPI VFCT length does not fit usize")?;
    if table_length != table.len() {
        bail!(
            "ACPI VFCT length mismatch: header={table_length} actual={}",
            table.len()
        );
    }
    if table.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
        bail!("ACPI VFCT checksum is invalid");
    }
    let mut offset = usize::try_from(read_le_u32(
        table,
        ACPI_VFCT_VBIOS_OFFSET,
        "ACPI VFCT VBIOS offset",
    )?)
    .context("ACPI VFCT VBIOS offset does not fit usize")?;
    let lib1_offset = usize::try_from(read_le_u32(
        table,
        ACPI_VFCT_LIB1_OFFSET,
        "ACPI VFCT library offset",
    )?)
    .context("ACPI VFCT library offset does not fit usize")?;
    let image_end = if lib1_offset == 0 {
        table.len()
    } else {
        lib1_offset
    };
    if offset < ACPI_VFCT_HEADER_BYTES || offset >= image_end || image_end > table.len() {
        bail!("ACPI VFCT VBIOS image range is invalid");
    }

    let mut matched = None;
    while offset < image_end {
        // Firmware may pad the final image to the ACPI table length.  Admit
        // only an entirely zero tail; nonzero trailing bytes must still parse
        // as a complete VFCT_IMAGE_HEADER plus image or fail closed.
        if table[offset..image_end].iter().all(|byte| *byte == 0) {
            offset = image_end;
            break;
        }
        let header_end = offset
            .checked_add(ACPI_VFCT_IMAGE_HEADER_BYTES)
            .ok_or_else(|| anyhow!("ACPI VFCT image header overflow"))?;
        if header_end > image_end {
            bail!("ACPI VFCT image header is truncated");
        }
        let bus = read_le_u32(table, offset, "VFCT image PCI bus")?;
        let device = read_le_u32(table, offset + 4, "VFCT image PCI device")?;
        let function = read_le_u32(table, offset + 8, "VFCT image PCI function")?;
        let vendor = read_le_u16(table, offset + 12, "VFCT image PCI vendor")?;
        let device_id = read_le_u16(table, offset + 14, "VFCT image PCI device ID")?;
        let subsystem_vendor = read_le_u16(table, offset + 16, "VFCT image subsystem vendor")?;
        let subsystem_device = read_le_u16(table, offset + 18, "VFCT image subsystem device")?;
        let _revision = read_le_u32(
            table,
            offset + ACPI_VFCT_IMAGE_REVISION_OFFSET,
            "VFCT image revision",
        )?;
        let image_length = usize::try_from(read_le_u32(
            table,
            offset + ACPI_VFCT_IMAGE_LENGTH_OFFSET,
            "VFCT image length",
        )?)
        .context("VFCT image length does not fit usize")?;
        let next = header_end
            .checked_add(image_length)
            .ok_or_else(|| anyhow!("ACPI VFCT image length overflow"))?;
        if image_length == 0 || next > image_end {
            bail!("ACPI VFCT image is empty or truncated");
        }
        // Some firmware, including the GA403UM VFCT, leaves both subsystem
        // fields zero.  That is an absent identity, not a wildcard per field:
        // accept only the all-zero pair, retain exact BDF/vendor/device
        // matching, and still reject more than one matching image.  A partial
        // zero or a populated mismatch remains fail-closed.
        let subsystem_matches = (subsystem_vendor == 0 && subsystem_device == 0)
            || (subsystem_vendor == target.subsystem_vendor
                && subsystem_device == target.subsystem_device);
        if bus == target.bus
            && device == target.device
            && function == target.function
            && vendor == target.vendor
            && device_id == target.device_id
            && subsystem_matches
        {
            if matched.is_some() {
                bail!("ACPI VFCT contains duplicate images for the AMD display target");
            }
            let image = table[header_end..next].to_vec();
            validate_atom_vbios(&image)?;
            matched = Some(LocatedAmdVbios {
                image,
                header_offset: offset,
            });
        }
        offset = next;
    }
    if offset != image_end {
        bail!("ACPI VFCT VBIOS image range has trailing partial data");
    }
    matched.ok_or_else(|| anyhow!("ACPI VFCT contains no exact image for the AMD display target"))
}

#[cfg(test)]
pub(super) fn extract_amdgpu_vfct_image(table: &[u8], target: AmdPciIdentity) -> Result<Vec<u8>> {
    Ok(locate_amdgpu_vfct_image(table, target)?.image)
}

pub(super) fn read_validated_amdgpu_vfct(
    vfct_path: &Path,
    sysfs_root: &Path,
    display_bdf: &str,
) -> Result<ValidatedAmdVfct> {
    let metadata = fs::symlink_metadata(vfct_path)
        .with_context(|| format!("inspect ACPI VFCT source {}", vfct_path.display()))?;
    if !metadata.file_type().is_file() || metadata.mode() & 0o022 != 0 {
        bail!("ACPI VFCT source must be a non-symlink file that is not group/world writable");
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(vfct_path)
        .with_context(|| format!("open ACPI VFCT source {}", vfct_path.display()))?;
    let mut table = Vec::new();
    Read::by_ref(&mut file)
        .take(ACPI_VFCT_MAX_BYTES + 1)
        .read_to_end(&mut table)
        .with_context(|| format!("read ACPI VFCT source {}", vfct_path.display()))?;
    if u64::try_from(table.len()).unwrap_or(u64::MAX) > ACPI_VFCT_MAX_BYTES {
        bail!("ACPI VFCT source exceeds the bounded 4 MiB limit");
    }
    let located = locate_amdgpu_vfct_image(&table, amd_pci_identity(sysfs_root, display_bdf)?)?;
    Ok(ValidatedAmdVfct {
        table,
        image: located.image,
        image_header_offset: located.header_offset,
    })
}

pub fn export_amdgpu_vbios(
    vfct_path: &Path,
    sysfs_root: &Path,
    display_bdf: &str,
    output: &Path,
) -> Result<AmdVbiosArtifact> {
    let image = read_validated_amdgpu_vfct(vfct_path, sysfs_root, display_bdf)?.image;
    let sha256 = format!("{:x}", Sha256::digest(&image));
    let parent = output
        .parent()
        .ok_or_else(|| anyhow!("AMD VBIOS output {} has no parent", output.display()))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(output)
        .with_context(|| format!("create private AMD VBIOS output {}", output.display()))?;
    if let Err(error) = (|| -> Result<()> {
        file.write_all(&image)?;
        file.sync_all()?;
        sync_directory(parent)?;
        Ok(())
    })() {
        drop(file);
        let _ = fs::remove_file(output);
        return Err(error).context("persist private AMD VBIOS snapshot");
    }
    let path = fs::canonicalize(output)
        .with_context(|| format!("canonicalize AMD VBIOS output {}", output.display()))?;
    Ok(AmdVbiosArtifact {
        path,
        sha256,
        size: image.len(),
    })
}

pub(super) fn validate_amdgpu_vfct_source(sysfs_root: &Path, display_bdf: &str) -> Result<()> {
    read_validated_amdgpu_vfct(
        &sysfs_root.join("firmware/acpi/tables/VFCT"),
        sysfs_root,
        display_bdf,
    )?;
    Ok(())
}

pub fn export_amdgpu_guest_vfct(
    vfct_path: &Path,
    sysfs_root: &Path,
    display_bdf: &str,
    output: &Path,
) -> Result<AmdVfctArtifact> {
    let mut validated = read_validated_amdgpu_vfct(vfct_path, sysfs_root, display_bdf)?;
    let header = validated.image_header_offset;
    validated.table[header..header + 4].copy_from_slice(&AMDGPU_GUEST_PCI_BUS.to_le_bytes());
    validated.table[header + 4..header + 8].copy_from_slice(&AMDGPU_GUEST_PCI_DEVICE.to_le_bytes());
    validated.table[header + 8..header + 12]
        .copy_from_slice(&AMDGPU_GUEST_PCI_FUNCTION.to_le_bytes());
    // The host identity is validated before relocation.  QEMU then pins the
    // device at this one guest BDF, so only those three routing fields may
    // change; the VBIOS payload and PCI identity must remain byte-for-byte.
    validated.table[9] = 0;
    let checksum = validated
        .table
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    validated.table[9] = 0_u8.wrapping_sub(checksum);
    let guest_target = AmdPciIdentity {
        bus: AMDGPU_GUEST_PCI_BUS,
        device: AMDGPU_GUEST_PCI_DEVICE,
        function: AMDGPU_GUEST_PCI_FUNCTION,
        ..amd_pci_identity(sysfs_root, display_bdf)?
    };
    let relocated = locate_amdgpu_vfct_image(&validated.table, guest_target)?;
    if relocated.header_offset != header || relocated.image != validated.image {
        bail!("relocated AMD VFCT changed the validated VBIOS payload");
    }
    let parent = output
        .parent()
        .ok_or_else(|| anyhow!("AMD VFCT output {} has no parent", output.display()))?;
    let sha256 = format!("{:x}", Sha256::digest(&validated.table));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(output)
        .with_context(|| format!("create private AMD VFCT snapshot {}", output.display()))?;
    if let Err(error) = (|| -> Result<()> {
        file.write_all(&validated.table)?;
        file.sync_all()?;
        sync_directory(parent)?;
        Ok(())
    })() {
        drop(file);
        let _ = fs::remove_file(output);
        return Err(error).context("persist private AMD VFCT snapshot");
    }
    Ok(AmdVfctArtifact {
        path: fs::canonicalize(output)
            .with_context(|| format!("canonicalize AMD VFCT snapshot {}", output.display()))?,
        sha256,
        size: validated.table.len(),
    })
}

pub(super) fn prepare_amdgpu_vfct(
    sysfs_root: &Path,
    display_bdf: &str,
    runtime_dir: &Path,
) -> Result<AmdVfctArtifact> {
    export_amdgpu_guest_vfct(
        &sysfs_root.join("firmware/acpi/tables/VFCT"),
        sysfs_root,
        display_bdf,
        &runtime_dir.join("amdgpu-vfct.bin"),
    )
}
