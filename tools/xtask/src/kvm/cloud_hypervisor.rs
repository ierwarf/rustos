//! The headless Cloud Hypervisor smoke is deliberately separate from product
//! KVM acceptance. It proves signed RustOS bootstrap and DVM HMAC control, not
//! a connected driver domain. It never opens VFIO or the QEMU run directory.

use super::{
    DVM_BLOCK_HEADER_RECORD_BYTES, DVM_BLOCK_READY_MARKER, DvmBlockHeader, RUSTOS_BOOT_MILESTONE,
    RUSTOS_DVM_BLOCK_MARKER, RUSTOS_INIT_IDENTITY_MILESTONE, acquire_kvm_launch_lock,
    copy_sparse_file, create_dvm_block_aperture, dvm_block_header_matches_ready_generation,
    dvm_storage_header_geometry_matches, guest_cid_for_process, kvm_run_dir,
    read_runtime_log_if_present,
    stop_guest, sync_private_dvm_block_snapshot, verify_dvm_artifacts,
};
use crate::{Result, config::Config, formal_contracts::verified_milestones_in_order};
use anyhow::{Context, bail};
use rustos_driver_domain_host::{
    CloudHypervisorControlListener, ControlContract, ControlSecret, IvshmemDoorbellServer,
};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) fn cloud_hypervisor_smoke(
    config: &Config,
    vmm: &Path,
    firmware: &Path,
    block: bool,
) -> Result<()> {
    // Serialize with F5 and existing KVM launches for the entire snapshot
    // and guest lifetime. Standalone build commands are not covered by this
    // lock; the operator must not replace the signed image during a launch.
    let _launch_lock = acquire_kvm_launch_lock(&kvm_run_dir(config))?;
    let vmm = canonical_file(vmm)?;
    let firmware = canonical_file(firmware)?;
    let image = canonical_file(&config.system_disk_image)?;
    let esp = canonical_file(&config.esp_disk_image)?;
    let dvm = verify_dvm_artifacts(config)?;
    let evidence_root = config.build_dir.join("verify");
    fs::create_dir_all(&evidence_root)?;
    let evidence = tempfile::Builder::new()
        .prefix("cloud-hypervisor-smoke-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(evidence_root)?
        .keep();
    eprintln!("xtask: Cloud Hypervisor evidence={}", evidence.display());
    // Keep secrets and Unix paths (including the decimal port suffix) in a
    // short, separate owner-private directory that is not retained as evidence.
    let runtime = tempfile::Builder::new()
        .prefix("ros-ch-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let secret_path = runtime.path().join("secret");
    let secret = ControlSecret::random()?;
    let mut encoded = secret.as_hex().into_bytes();
    let written = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&secret_path)
        .and_then(|mut f| f.write_all(&encoded));
    encoded.fill(0);
    written.context("provision DVM control secret")?;

    let base = runtime.path().join("vsock");
    let cid = guest_cid_for_process(std::process::id());
    let contract = ControlContract {
        protocol: dvm.control.protocol,
        state: dvm.control.state,
        transport: dvm.control.transport,
        authentication: dvm.control.authentication,
        capabilities: dvm.control.capabilities,
    };
    let listener = CloudHypervisorControlListener::bind(&base, cid, contract, secret)?;

    let storage = if block {
        Some(BlockTransport::create(
            runtime.path(),
            &image,
            &config.storage_epoch_signing_key,
        )?)
    } else {
        None
    };
    // In block mode both read-only frontends see the same private snapshot.
    // Never bootstrap one image and hand vfsd a later copy of it.
    let bootstrap_image = storage
        .as_ref()
        .map_or(image.as_path(), |block| block.disk.as_path());
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut driver_command = Command::new(&vmm);
    driver_command
        .args([
            "--cpus",
            "boot=2",
            "--memory",
            "size=1024M",
            "--console",
            "off",
            "--cmdline",
            "console=ttyS0 preempt=full printk.devkmsg=on",
        ])
        .arg("--kernel")
        .arg(dvm.kernel)
        .arg("--initramfs")
        .arg(dvm.rootfs)
        .arg("--vsock")
        .arg(format!("cid={cid},socket={}", option_path(&base)?))
        .arg("--fw-cfg-config")
        .arg(format!(
            "items=[name=opt/rustos/dvm-control-secret,file={}]",
            option_path(&secret_path)?
        ))
        .arg("--serial")
        .arg(format!(
            "file={}",
            option_path(&evidence.join("dvm-serial.log"))?
        ));
    let rustos_log = evidence.join("rustos-debugcon.log");
    let mut rustos_command = Command::new(&vmm);
    rustos_command
        .args([
            "--cpus",
            "boot=1",
            "--memory",
            "size=3072M",
            "--console",
            "off",
        ])
        .arg("--firmware")
        .arg(firmware)
        // The firmware boots the ESP disk; GRUB then finds the kernel on the
        // system disk. Both are read-only, so the DVM may share the snapshot.
        .arg("--disk")
        .arg(format!(
            "path={},readonly=on,image_type=raw,sparse=off",
            option_path(&esp)?
        ))
        .arg("--disk")
        .arg(format!(
            "path={},readonly=on,image_type=raw,sparse=off",
            option_path(bootstrap_image)?
        ))
        .arg("--serial")
        .arg(format!(
            "file={}",
            option_path(&evidence.join("rustos-serial.log"))?
        ))
        .arg("--debug-console")
        .arg(format!("file={},iobase=0xe9", option_path(&rustos_log)?));
    if let Some(storage) = &storage {
        rustos_command
            .arg("--ivshmem")
            .arg(storage.device_option(0)?);
        driver_command
            .arg("--ivshmem")
            .arg(storage.device_option(1)?)
            .arg("--disk")
            .arg(format!(
                "path={},readonly=on,image_type=raw,sparse=off",
                option_path(&storage.disk)?
            ));
    }
    // RustOS must connect first so that the broker assigns peer 0; this is
    // an observed handshake, never an inference about guest startup order.
    let mut rustos = VmmChild::start(&mut rustos_command, &evidence.join("rustos-vmm.log"))?;
    if let Some(storage) = &storage {
        storage
            .broker
            .wait_for_peer_count(1, Duration::from_secs(5))
            .with_context(|| {
                format!(
                    "Cloud Hypervisor RustOS block peer did not attach; inspect {}",
                    evidence.join("rustos-vmm.log").display()
                )
            })?;
        rustos.require_running("RustOS")?;
    }
    let mut driver = VmmChild::start(&mut driver_command, &evidence.join("dvm-vmm.log"))?;
    let probe = listener.probe_once(
        &driver.0,
        deadline.saturating_duration_since(Instant::now()),
    )?;
    loop {
        driver.require_running("Linux DVM")?;
        rustos.require_running("RustOS")?;
        let log = read_runtime_log_if_present(&rustos_log)?;
        if log.contains("!PANIC-SITE:") || log.contains("[PANIC]") {
            bail!("RustOS panicked before Cloud Hypervisor bootstrap acceptance");
        }
        if verified_milestones_in_order(
            &log,
            &[
                "name=clocksource-ready",
                RUSTOS_BOOT_MILESTONE,
                RUSTOS_INIT_IDENTITY_MILESTONE,
            ],
        ) {
            if let Some(storage) = &storage {
                let dvm_log = read_runtime_log_if_present(&evidence.join("dvm-serial.log"))?;
                let completed = verified_milestones_in_order(
                    &log,
                    &[
                        "name=dvm-block-first-completion",
                        "name=product-storage-ready",
                    ],
                );
                if log.contains(RUSTOS_DVM_BLOCK_MARKER)
                    && dvm_log.contains(DVM_BLOCK_READY_MARKER)
                    && completed
                    && storage.ready()?
                {
                    // The observations above can race guest exit; do not
                    // convert a dead peer's last buffered log into success.
                    driver.require_running("Linux DVM")?;
                    rustos.require_running("RustOS")?;
                    println!(
                        "xtask: Cloud Hypervisor read-only block passed (signed dual readiness, first completion and storage barrier; cid={}); UI not connected",
                        probe.peer_cid
                    );
                    return Ok(());
                }
            } else {
                driver.require_running("Linux DVM")?;
                rustos.require_running("RustOS")?;
                println!(
                    "xtask: Cloud Hypervisor bootstrap passed (RustOS rootd/initd, authenticated DVM control; cid={} inventory={}); inter-VM storage and UI not connected",
                    probe.peer_cid, probe.inventory_count
                );
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            bail!("Cloud Hypervisor RustOS bootstrap deadline expired");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct BlockTransport {
    disk: PathBuf,
    aperture: PathBuf,
    socket: PathBuf,
    expected_epoch: [u8; DVM_BLOCK_HEADER_RECORD_BYTES],
    broker: IvshmemDoorbellServer,
}

impl BlockTransport {
    fn create(runtime: &Path, boot_image: &Path, key: &Path) -> Result<Self> {
        let disk = runtime.join("block-disk.img");
        copy_sparse_file(boot_image, &disk).context("snapshot read-only boot image for DVM")?;
        fs::set_permissions(&disk, fs::Permissions::from_mode(0o600))?;
        sync_private_dvm_block_snapshot(&disk, runtime)?;
        let aperture = runtime.join("block.ivshmem");
        create_dvm_block_aperture(&aperture, &disk, key)?;
        let socket = runtime.join("block.sock");
        let mut shared = OpenOptions::new().read(true).write(true).open(&aperture)?;
        let mut expected_epoch = [0; DVM_BLOCK_HEADER_RECORD_BYTES];
        shared.read_exact(&mut expected_epoch)?;
        let broker = IvshmemDoorbellServer::start_single_vector(&socket, &shared)?;
        Ok(Self {
            disk,
            aperture,
            socket,
            expected_epoch,
            broker,
        })
    }

    fn device_option(&self, peer: u8) -> Result<String> {
        if peer > 1 {
            bail!("invalid fixed block peer");
        }
        Ok(format!(
            "path={},size=8M,socket={},peer={peer}",
            option_path(&self.aperture)?,
            option_path(&self.socket)?
        ))
    }

    fn ready(&self) -> Result<bool> {
        let mut bytes = [0; DVM_BLOCK_HEADER_RECORD_BYTES];
        File::open(&self.aperture)?.read_exact(&mut bytes)?;
        // Ring cursors can advance while this ordinary file read copies the
        // record. A transiently inconsistent sample is not readiness; retry
        // under the outer deadline rather than accepting it or treating it as
        // durable corruption. A persistently invalid record still times out.
        let Some(header) = DvmBlockHeader::decode(&bytes) else {
            return Ok(false);
        };
        let expected = DvmBlockHeader::decode(&self.expected_epoch)
            .context("initial signed Cloud Hypervisor block epoch corrupted")?;
        if header.epoch_signing_bytes() != expected.epoch_signing_bytes()
            || header.epoch_signature != expected.epoch_signature
        {
            bail!("Cloud Hypervisor block epoch changed without authorization");
        }
        if !dvm_storage_header_geometry_matches(&header, fs::metadata(&self.disk)?.len()) {
            bail!("Cloud Hypervisor block aperture geometry changed");
        }
        Ok(dvm_block_header_matches_ready_generation(header, 1))
    }
}

fn canonical_file(path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(path).with_context(|| format!("resolve {}", path.display()))?;
    if !resolved.is_file() {
        bail!("expected regular file: {}", resolved.display());
    }
    Ok(resolved)
}

pub(super) fn option_path(path: &Path) -> Result<&str> {
    let text = path
        .to_str()
        .context("Cloud Hypervisor option path is not UTF-8")?;
    if text.contains([',', '[', ']', ':', '\n', '\r']) {
        bail!("unsafe delimiter in Cloud Hypervisor option path");
    }
    Ok(text)
}

struct VmmChild(Child);

impl VmmChild {
    fn start(command: &mut Command, log: &Path) -> Result<Self> {
        let output = File::create(log)?;
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::from(output.try_clone()?))
            .stderr(Stdio::from(output))
            .spawn()
            .with_context(|| format!("spawn Cloud Hypervisor, log={}", log.display()))?;
        Ok(Self(child))
    }

    fn require_running(&mut self, name: &str) -> Result<()> {
        if let Some(exit) = self.0.try_wait()? {
            bail!("Cloud Hypervisor {name} exited before acceptance: {exit}");
        }
        Ok(())
    }
}

impl Drop for VmmChild {
    fn drop(&mut self) {
        stop_guest(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use driver_domain_protocol::{
        DVM_BLOCK_APERTURE_BYTES, DVM_BLOCK_FLAG_DVM_READY, DVM_BLOCK_FLAG_READ_ONLY,
        DVM_BLOCK_FLAG_RUSTOS_READY,
    };
    use ed25519_dalek::{Signature, Verifier};

    #[test]
    fn cloud_hypervisor_block_creates_signed_private_unready_snapshot() -> Result<()> {
        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        let image = directory.path().join("image");
        let original = vec![0x5a; 4096];
        fs::write(&image, &original)?;
        let key_path = directory.path().join("key");
        let key = crate::storage_epoch::load_or_create_signing_key(&key_path)?;
        let block = BlockTransport::create(directory.path(), &image, &key_path)?;
        assert_eq!(fs::read(&block.disk)?, original);
        assert_eq!(
            fs::metadata(&block.aperture)?.len(),
            DVM_BLOCK_APERTURE_BYTES
        );
        assert_eq!(
            fs::metadata(&block.disk)?.permissions().mode() & 0o777,
            0o600
        );
        assert!(!block.ready()?);
        let mut bytes = [0; DVM_BLOCK_HEADER_RECORD_BYTES];
        File::open(&block.aperture)?.read_exact(&mut bytes)?;
        let header = DvmBlockHeader::decode(&bytes).context("decode test header")?;
        assert_eq!(
            header.flags & DVM_BLOCK_FLAG_READ_ONLY,
            DVM_BLOCK_FLAG_READ_ONLY
        );
        key.verifying_key().verify(
            &header.epoch_signing_bytes(),
            &Signature::from_bytes(&header.epoch_signature),
        )?;
        assert!(block.device_option(0)?.ends_with(",peer=0"));
        assert!(block.device_option(1)?.ends_with(",peer=1"));
        assert!(block.device_option(2).is_err());
        let mut published = header;
        published.flags |= DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY;
        OpenOptions::new()
            .write(true)
            .open(&block.aperture)?
            .write_all(&published.encode())?;
        assert!(block.ready()?);
        published.epoch_signature[0] ^= 1;
        OpenOptions::new()
            .write(true)
            .open(&block.aperture)?
            .write_all(&published.encode())?;
        assert!(
            block.ready().is_err(),
            "a changed signed epoch must not pass readiness"
        );
        let mut invalid = header.encode();
        invalid[0] ^= 1;
        OpenOptions::new()
            .write(true)
            .open(&block.aperture)?
            .write_all(&invalid)?;
        assert!(!block.ready()?, "an invalid header cannot be accepted");
        Ok(())
    }

    #[test]
    fn cloud_hypervisor_option_paths_refuse_delimiter_injection() {
        assert!(option_path(Path::new("/tmp/valid-path")).is_ok());
        for path in ["/tmp/a,b", "/tmp/a:b", "/tmp/a]b", "/tmp/a\nb"] {
            assert!(option_path(Path::new(path)).is_err());
        }
    }
}
