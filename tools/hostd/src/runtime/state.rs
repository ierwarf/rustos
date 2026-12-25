//! Durable DVM runtime state persistence, boot-id verification, and atomic private writes.
//!
//! - **Owner:** `hostd::runtime` owns durable lifecycle records under the private runtime store.
//! - **Boundary:** Persisted runtime record files and `/proc/sys/kernel/random/boot_id` are validated strictly against schema and format.
//! - **Lifecycle:** Created at prelaunch, advanced through starting/ready/stopping, and removed only after teardown completes.
//! - **Concurrency:** Atomic temp-file write + fsync + rename + directory fsync serializes record updates.
//! - **Failure:** Invalid states, malformed boot IDs, or I/O errors fail closed with `anyhow::Error`.
//! - **Forbidden:** No partial in-place overwrites and no world-readable runtime records.
//! - **Evidence:** `tools/hostd/src/runtime/tests.rs`.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeState {
    Prelaunch,
    Starting,
    Ready,
    Stopping,
}

impl RuntimeState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prelaunch => "prelaunch",
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Stopping => "stopping",
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self> {
        match value {
            "prelaunch" => Ok(Self::Prelaunch),
            "starting" => Ok(Self::Starting),
            "ready" => Ok(Self::Ready),
            "stopping" => Ok(Self::Stopping),
            _ => bail!("invalid DVM runtime state {value:?}"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeRecord {
    pub state: RuntimeState,
    pub domain_id: String,
    pub dvm_guest_cid: u32,
    pub iommu_group: u32,
    pub pid: u32,
    pub process_start_ticks: u64,
    pub boot_id: String,
    pub launched_at_unix: u64,
    pub qemu_sha256: String,
    pub artifact_manifest_sha256: String,
    pub device_policy_sha256: String,
    pub release_manifest_sha256: String,
}

impl RuntimeRecord {
    fn encode(&self) -> String {
        format!(
            "DVM_RUNTIME_SCHEMA=3\nRUNTIME_STATE={}\nDOMAIN_ID={}\nDVM_GUEST_CID={}\nIOMMU_GROUP={}\nIOMMU_MODE={IOMMU_MODE}\nPID={}\nPROCESS_START_TICKS={}\nBOOT_ID={}\nLAUNCHED_AT_UNIX={}\nQEMU_SHA256={}\nDVM_ARTIFACT_MANIFEST_SHA256={}\nDEVICE_POLICY_SHA256={}\nRELEASE_MANIFEST_SHA256={}\n",
            self.state.as_str(),
            self.domain_id,
            self.dvm_guest_cid,
            self.iommu_group,
            self.pid,
            self.process_start_ticks,
            self.boot_id,
            self.launched_at_unix,
            self.qemu_sha256,
            self.artifact_manifest_sha256,
            self.device_policy_sha256,
            self.release_manifest_sha256,
        )
    }

    pub(super) fn parse(source: &str, label: &str) -> Result<Self> {
        let values = parse_env(source, label)?;
        const REQUIRED: [&str; 14] = [
            "DVM_RUNTIME_SCHEMA",
            "RUNTIME_STATE",
            "DOMAIN_ID",
            "DVM_GUEST_CID",
            "IOMMU_GROUP",
            "IOMMU_MODE",
            "PID",
            "PROCESS_START_TICKS",
            "BOOT_ID",
            "LAUNCHED_AT_UNIX",
            "QEMU_SHA256",
            "DVM_ARTIFACT_MANIFEST_SHA256",
            "DEVICE_POLICY_SHA256",
            "RELEASE_MANIFEST_SHA256",
        ];
        if values.len() != REQUIRED.len()
            || values.keys().any(|key| !REQUIRED.contains(&key.as_str()))
            || value(&values, "DVM_RUNTIME_SCHEMA", label)? != "3"
            || value(&values, "IOMMU_MODE", label)? != IOMMU_MODE
        {
            bail!("unsupported DVM runtime record {label}");
        }
        let domain_id = value(&values, "DOMAIN_ID", label)?.to_owned();
        validate_domain_id(&domain_id)?;
        let dvm_guest_cid = value(&values, "DVM_GUEST_CID", label)?.parse()?;
        if dvm_guest_cid <= 2 {
            bail!("invalid DVM runtime CID");
        }
        let pid = value(&values, "PID", label)?.parse()?;
        let process_start_ticks = value(&values, "PROCESS_START_TICKS", label)?.parse()?;
        let state = RuntimeState::parse(value(&values, "RUNTIME_STATE", label)?)?;
        if (state == RuntimeState::Prelaunch && (pid != 0 || process_start_ticks != 0))
            || (state != RuntimeState::Prelaunch && (pid == 0 || process_start_ticks == 0))
        {
            bail!("invalid DVM runtime process identity");
        }
        let boot_id = value(&values, "BOOT_ID", label)?;
        if !valid_boot_id(boot_id) {
            bail!("invalid DVM runtime boot identity");
        }
        Ok(Self {
            state,
            domain_id,
            dvm_guest_cid,
            iommu_group: value(&values, "IOMMU_GROUP", label)?.parse()?,
            pid,
            process_start_ticks,
            boot_id: boot_id.to_owned(),
            launched_at_unix: value(&values, "LAUNCHED_AT_UNIX", label)?.parse()?,
            qemu_sha256: parse_sha256(value(&values, "QEMU_SHA256", label)?)?,
            artifact_manifest_sha256: parse_sha256(value(
                &values,
                "DVM_ARTIFACT_MANIFEST_SHA256",
                label,
            )?)?,
            device_policy_sha256: parse_sha256(value(&values, "DEVICE_POLICY_SHA256", label)?)?,
            release_manifest_sha256: parse_sha256(value(
                &values,
                "RELEASE_MANIFEST_SHA256",
                label,
            )?)?,
        })
    }

    pub fn matches(&self, lease: &VfioLeaseRecord) -> bool {
        self.domain_id == lease.domain_id
            && self.dvm_guest_cid == lease.dvm_guest_cid
            && self.iommu_group == lease.iommu_group
            && lease
                .dvm_artifact_manifest_sha256()
                .is_ok_and(|digest| digest == self.artifact_manifest_sha256)
            && lease
                .device_policy_sha256()
                .is_ok_and(|digest| digest == self.device_policy_sha256)
            && lease
                .release_manifest_sha256()
                .is_ok_and(|digest| digest == self.release_manifest_sha256)
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeStore {
    root: PathBuf,
}

impl RuntimeStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn domain_dir(&self, domain_id: &str) -> Result<PathBuf> {
        validate_domain_id(domain_id)?;
        Ok(self.root.join(domain_id))
    }

    pub fn prepare_domain_dir(&self, domain_id: &str) -> Result<PathBuf> {
        fs::create_dir_all(&self.root)
            .with_context(|| format!("create DVM runtime root {}", self.root.display()))?;
        let root_metadata = fs::symlink_metadata(&self.root)?;
        if !root_metadata.file_type().is_dir() || root_metadata.uid() != unsafe { libc::geteuid() }
        {
            bail!("unsafe DVM runtime root {}", self.root.display());
        }
        fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))?;
        ensure_trusted_directory(&self.root, unsafe { libc::geteuid() }, true)?;
        let directory = self.domain_dir(domain_id)?;
        fs::create_dir_all(&directory)
            .with_context(|| format!("create DVM runtime directory {}", directory.display()))?;
        let metadata = fs::symlink_metadata(&directory)?;
        if !metadata.file_type().is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
            bail!("unsafe DVM runtime directory {}", directory.display());
        }
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        ensure_trusted_directory(&directory, unsafe { libc::geteuid() }, true)?;
        sync_directory(&directory)?;
        Ok(directory)
    }

    pub fn create_prelaunch(&self, lease: &VfioLeaseRecord, qemu_sha256: &str) -> Result<()> {
        let record = RuntimeRecord {
            state: RuntimeState::Prelaunch,
            domain_id: lease.domain_id.clone(),
            dvm_guest_cid: lease.dvm_guest_cid,
            iommu_group: lease.iommu_group,
            pid: 0,
            process_start_ticks: 0,
            boot_id: current_boot_id()?,
            launched_at_unix: current_unix_time()?,
            qemu_sha256: parse_sha256(qemu_sha256)?,
            artifact_manifest_sha256: lease.dvm_artifact_manifest_sha256()?.to_owned(),
            device_policy_sha256: lease.device_policy_sha256()?.to_owned(),
            release_manifest_sha256: lease.release_manifest_sha256()?.to_owned(),
        };
        let directory = self.prepare_domain_dir(&lease.domain_id)?;
        let path = directory.join("runtime.env");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        file.write_all(record.encode().as_bytes())?;
        file.sync_all()?;
        sync_directory(&directory)?;
        sync_directory(&self.root)
    }

    pub fn write_secret(&self, domain_id: &str, secret: &ControlSecret) -> Result<PathBuf> {
        let directory = self.prepare_domain_dir(domain_id)?;
        let path = directory.join("control-secret.hex");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("create DVM control secret {}", path.display()))?;
        file.write_all(secret.as_hex().as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        sync_directory(&directory)?;
        Ok(path)
    }

    pub fn write_record(&self, record: &RuntimeRecord) -> Result<()> {
        let directory = self.prepare_domain_dir(&record.domain_id)?;
        replace_private(&directory.join("runtime.env"), &record.encode())?;
        sync_directory(&directory)
    }

    pub fn load(&self, domain_id: &str) -> Result<RuntimeRecord> {
        let directory = self.domain_dir(domain_id)?;
        ensure_trusted_directory(&self.root, unsafe { libc::geteuid() }, true)?;
        ensure_trusted_directory(&directory, unsafe { libc::geteuid() }, true)?;
        let path = directory.join("runtime.env");
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect DVM runtime record {}", path.display()))?;
        if !metadata.file_type().is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            bail!("unsafe DVM runtime record {}", path.display());
        }
        let source = fs::read_to_string(&path)?;
        RuntimeRecord::parse(&source, &path.display().to_string())
    }

    pub fn remove(&self, domain_id: &str) -> Result<()> {
        let directory = self.domain_dir(domain_id)?;
        match fs::symlink_metadata(&self.root) {
            Ok(_) => ensure_trusted_directory(&self.root, unsafe { libc::geteuid() }, true)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error).context("inspect DVM runtime root"),
        }
        match fs::symlink_metadata(&directory) {
            Ok(_) => ensure_trusted_directory(&directory, unsafe { libc::geteuid() }, true)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error).context("inspect DVM runtime directory"),
        }
        match fs::remove_dir_all(&directory) {
            Ok(()) => sync_directory(&self.root),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error)
                .with_context(|| format!("remove DVM runtime directory {}", directory.display())),
        }
    }
}

pub fn persist_activation(
    record: &mut VfioLeaseRecord,
    mark_active: impl FnOnce(&mut VfioLeaseRecord) -> Result<()>,
) -> Result<()> {
    mark_active(record)
        .context("VFIO activation record failed; VFIO binding and quarantine retained for recovery")
}


pub(super) fn replace_private(path: &Path, contents: &str) -> Result<()> {
    ensure_trusted_parent(path, unsafe { libc::geteuid() })?;
    for _ in 0..16 {
        let sequence = PRIVATE_REPLACE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = path.with_extension(format!("tmp-{}-{sequence}", std::process::id()));
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create private replacement file"),
        };
        let result = (|| {
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return result;
    }
    bail!("could not allocate a private replacement file")
}

pub(super) fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}


pub(super) fn current_unix_time() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub(super) fn is_missing_runtime(error: &anyhow::Error) -> bool {
    is_not_found(error)
}

pub(super) fn is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}


pub(super) fn current_boot_id() -> Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = id.trim();
    if !valid_boot_id(id) {
        bail!("invalid host boot identity");
    }
    Ok(id.to_owned())
}

pub(super) fn valid_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

