//! Per-DVM control secret, control contract, and launch-plan validation.
//!
//! - **Owner:** `rustos-driver-domain-host` owns parsing and redaction of per-launch DVM control secrets, contracts, and IOMMU launch plans.
//! - **Boundary:** Secret files, contract env files, and launch-plan text are untrusted until mode, schema, key-set, and identity checks succeed.
//! - **Lifecycle:** Loaded once per DVM launch; `ControlSecret` zeroes its key bytes on drop.
//! - **Concurrency:** Immutable value types after construction.
//! - **Failure:** Wrong permissions, non-hex secrets, unsupported capabilities, or mismatched schemas fail closed with `anyhow::Error`.
//! - **Forbidden:** No logging secret bytes, no panicking slice conversions, and no accepting extra contract keys.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct SockaddrVm {
    pub(super) family: libc::sa_family_t,
    reserved: u16,
    port: u32,
    pub(super) cid: u32,
    zero: [u8; 4],
}

impl SockaddrVm {
    pub(super) const fn new(cid: u32, port: u32) -> Self {
        Self {
            family: AF_VSOCK as libc::sa_family_t,
            reserved: 0,
            port,
            cid,
            zero: [0; 4],
        }
    }
}

/// Per-DVM secret used only to derive the private control endpoint and prove a
/// fresh challenge on that narrow channel. It is intentionally not a release
/// authorization or a RustOS transport credential.
pub struct ControlSecret {
    pub(super) bytes: [u8; CONTROL_SECRET_BYTES],
}

impl std::fmt::Debug for ControlSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ControlSecret(<redacted>)")
    }
}

impl ControlSecret {
    pub fn from_hex_file(path: &Path) -> Result<Self> {
        let mut source = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| {
                format!(
                    "open DVM control secret {} without following symlinks",
                    path.display()
                )
            })?;
        let metadata = source
            .metadata()
            .with_context(|| format!("read DVM control secret metadata {}", path.display()))?;
        if !metadata.is_file()
            // SAFETY: `geteuid` is an argument-free POSIX query with no memory hazards.
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            bail!(
                "DVM control secret {} must be a regular file owned by the current user with mode 0600 or stricter",
                path.display()
            );
        }
        // The file holds the secret in the clear: read it as bytes so the buffer can be
        // wiped on every path instead of lingering in a freed `String` allocation.
        let mut encoded = Vec::new();
        let read = (&mut source).take(4096).read_to_end(&mut encoded);
        let parsed = read
            .with_context(|| format!("read DVM control secret {}", path.display()))
            .and_then(|_| {
                let text = std::str::from_utf8(&encoded)
                    .context("DVM control secret is not valid UTF-8 hexadecimal")?;
                Self::from_hex(text.trim_end_matches(['\n', '\r']))
            });
        encoded.fill(0);
        parsed
    }

    pub fn from_bytes(bytes: [u8; CONTROL_SECRET_BYTES]) -> Result<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            bail!("DVM control secret must not be all zero");
        }
        Ok(Self { bytes })
    }

    pub fn random() -> Result<Self> {
        let mut bytes = [0_u8; CONTROL_SECRET_BYTES];
        fs::File::open("/dev/urandom")
            .context("open /dev/urandom for DVM control secret")?
            .read_exact(&mut bytes)
            .context("read DVM control secret from /dev/urandom")?;
        Self::from_bytes(bytes)
    }

    pub fn as_hex(&self) -> String {
        encode_hex(&self.bytes)
    }

    /// Return the per-launch host-vsock endpoint capability.
    ///
    /// The mapping deliberately uses only a nonzero private-port range, and
    /// must remain byte-for-byte aligned with `rustos-dvm-agent.c`.  It is not
    /// an authorization credential: the HMAC challenge still authenticates a
    /// peer that reaches this endpoint.
    pub fn control_port(&self) -> u32 {
        let entropy = u32::from_be_bytes([self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]]);
        let span = u32::MAX - CONTROL_PORT_FLOOR + 1;
        CONTROL_PORT_FLOOR + entropy % span
    }

    fn from_hex(source: &str) -> Result<Self> {
        if source.len() != CONTROL_SECRET_BYTES * 2
            || !source.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("DVM control secret must be exactly 64 hexadecimal characters");
        }
        let mut bytes = [0_u8; CONTROL_SECRET_BYTES];
        for (index, chunk) in source.as_bytes().chunks_exact(2).enumerate() {
            bytes[index] = (hex_value(chunk[0])? << 4) | hex_value(chunk[1])?;
        }
        Self::from_bytes(bytes)
    }
}

impl Drop for ControlSecret {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlContract {
    pub protocol: String,
    pub state: String,
    pub transport: String,
    pub authentication: String,
    pub capabilities: Vec<String>,
}

impl ControlContract {
    pub fn from_env_file(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("read DVM control contract {}", path.display()))?;
        Self::parse(&source, &path.display().to_string())
    }

    pub fn parse(source: &str, label: &str) -> Result<Self> {
        let mut values = BTreeMap::new();
        for raw_line in source.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line != raw_line {
                bail!("invalid {label} line {raw_line:?}");
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| anyhow!("invalid {label} line {line:?}"))?;
            if key.is_empty()
                || value.is_empty()
                || key.contains(char::is_whitespace)
                || value.contains(char::is_whitespace)
                || values.insert(key, value).is_some()
            {
                bail!("invalid or duplicate {label} key {key:?}");
            }
        }

        const KEYS: [&str; 6] = [
            "CONTROL_SCHEMA",
            "CONTROL_PROTOCOL",
            "CONTROL_STATE",
            "CONTROL_TRANSPORT",
            "CONTROL_AUTHENTICATION",
            "CONTROL_CAPABILITIES",
        ];
        if values.len() != KEYS.len() || values.keys().any(|key| !KEYS.contains(key)) {
            bail!("unsupported {label} key set");
        }

        required(&values, "CONTROL_SCHEMA", "1", label)?;
        let protocol = required_value(&values, "CONTROL_PROTOCOL", label)?.to_owned();
        let state = required_value(&values, "CONTROL_STATE", label)?.to_owned();
        let transport = required_value(&values, "CONTROL_TRANSPORT", label)?.to_owned();
        let authentication = required_value(&values, "CONTROL_AUTHENTICATION", label)?.to_owned();
        let capabilities = required_value(&values, "CONTROL_CAPABILITIES", label)?
            .split(',')
            .map(str::trim)
            .map(str::to_owned)
            .collect::<Vec<_>>();

        let contract = Self {
            protocol,
            state,
            transport,
            authentication,
            capabilities,
        };
        contract.validate(label)?;
        Ok(contract)
    }

    fn validate(&self, label: &str) -> Result<()> {
        if self.protocol != "agent-v1"
            || self.state != "control"
            || self.transport != "kvm-vsock"
            || self.authentication != CONTROL_AUTHENTICATION
        {
            bail!("unsupported DVM control contract {label}");
        }
        if self.capabilities
            != [
                "health",
                "device-inventory",
                "driver-inventory",
                "display-evidence-v2",
                "block-evidence-v1",
                "input-stream",
            ]
        {
            bail!("unsupported DVM capabilities in {label}");
        }
        Ok(())
    }
}

/// Immutable L0 input that names exactly one DVM and one complete IOMMU group.
///
/// This is a preflight contract, not an authorization to bind VFIO or reset a
/// device. A future signed release manifest must bind this plan to a DVM image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchPlan {
    pub domain_id: String,
    pub dvm_guest_cid: u32,
    pub iommu_group: u32,
    pub assigned_pci_bdfs: BTreeSet<String>,
    pub host_protected_pci_bdfs: BTreeSet<String>,
}

impl LaunchPlan {
    pub fn from_env_file(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("read hostd launch plan {}", path.display()))?;
        Self::parse(&source, &path.display().to_string())
    }

    pub fn parse(source: &str, label: &str) -> Result<Self> {
        let values = parse_launch_plan_values(source, label)?;
        const REQUIRED: [&str; 6] = [
            "LAUNCH_PLAN_SCHEMA",
            "DOMAIN_ID",
            "DVM_GUEST_CID",
            "IOMMU_GROUP",
            "ASSIGNED_PCI_BDFS",
            "HOST_PROTECTED_PCI_BDFS",
        ];
        if values.len() != REQUIRED.len()
            || values.keys().any(|key| !REQUIRED.contains(&key.as_str()))
        {
            bail!("unsupported key in {label}");
        }
        if launch_plan_value(&values, "LAUNCH_PLAN_SCHEMA", label)? != "1" {
            bail!("unsupported {label} schema");
        }
        let domain_id = launch_plan_value(&values, "DOMAIN_ID", label)?.to_owned();
        validate_domain_id(&domain_id, label)?;
        let dvm_guest_cid = launch_plan_value(&values, "DVM_GUEST_CID", label)?
            .parse::<u32>()
            .context("invalid DVM_GUEST_CID")?;
        if dvm_guest_cid <= 2 {
            bail!("invalid {label} DVM_GUEST_CID");
        }
        let iommu_group = launch_plan_value(&values, "IOMMU_GROUP", label)?
            .parse::<u32>()
            .context("invalid IOMMU_GROUP")?;
        let assigned_pci_bdfs = parse_pci_bdf_list(
            launch_plan_value(&values, "ASSIGNED_PCI_BDFS", label)?,
            false,
            label,
        )?;
        let host_protected_pci_bdfs = parse_pci_bdf_list(
            launch_plan_value(&values, "HOST_PROTECTED_PCI_BDFS", label)?,
            true,
            label,
        )?;
        Ok(Self {
            domain_id,
            dvm_guest_cid,
            iommu_group,
            assigned_pci_bdfs,
            host_protected_pci_bdfs,
        })
    }

    pub fn validate_topology(&self, topology: &IommuTopology) -> Result<ValidatedLease> {
        let actual = topology
            .groups_map()
            .get(&self.iommu_group)
            .ok_or_else(|| anyhow!("IOMMU group {} is absent", self.iommu_group))?;
        if actual != &self.assigned_pci_bdfs {
            bail!(
                "IOMMU group {} does not exactly match ASSIGNED_PCI_BDFS; plan={:?} host={:?}",
                self.iommu_group,
                self.assigned_pci_bdfs,
                actual
            );
        }
        let protected = actual
            .intersection(&self.host_protected_pci_bdfs)
            .next()
            .cloned();
        if let Some(bdf) = protected {
            bail!(
                "IOMMU group {} contains host-protected PCI function {bdf}",
                self.iommu_group
            );
        }
        Ok(ValidatedLease {
            domain_id: self.domain_id.clone(),
            dvm_guest_cid: self.dvm_guest_cid,
            iommu_group: self.iommu_group,
            pci_bdfs: actual.iter().cloned().collect(),
        })
    }
}

