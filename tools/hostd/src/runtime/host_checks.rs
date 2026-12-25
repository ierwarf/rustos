//! Host IOMMUFD probe, DMA-pinnable backing checks, trusted path checks, and manifest/env parsing.
//!
//! - **Owner:** `hostd::runtime` owns preflight host-OS security checks and strict manifest/env/digest parsing.
//! - **Boundary:** Host files, directories, symlinks, `/dev/iommu`, and config key/value text are validated for ownership, permissions, and exact schema.
//! - **Lifecycle:** Invoked during preflight and artifact verification before device binding or VM spawn.
//! - **Concurrency:** Stateless file-descriptor checks using `O_CLOEXEC | O_NOFOLLOW`.
//! - **Failure:** Symlinks, non-owner/group-writable paths, unsupported filesystems, or malformed manifests fail closed.
//! - **Forbidden:** No following untrusted symlinks and no panicking integer conversions on ABI sizes.
//! - **Evidence:** `tools/hostd/src/runtime/tests.rs`.

use super::*;

pub(super) fn validate_signed_module_kernel_config(path: &Path) -> Result<()> {
    let source = fs::read_to_string(path)
        .with_context(|| format!("read Linux DVM kernel configuration {}", path.display()))?;
    for required in [
        "CONFIG_MODULE_SIG=y",
        "CONFIG_MODULE_SIG_FORCE=y",
        "CONFIG_MODULE_SIG_ALL=y",
        "CONFIG_MODULE_SIG_SHA256=y",
        "CONFIG_MODULE_SIG_HASH=\"sha256\"",
        "CONFIG_MODULE_SIG_KEY=\"certs/signing_key.pem\"",
        "CONFIG_MODULE_SIG_KEY_TYPE_RSA=y",
    ] {
        if !source.lines().any(|line| line == required) {
            bail!(
                "Linux DVM kernel configuration {} lacks {required}",
                path.display()
            );
        }
    }
    Ok(())
}


pub fn probe_iommufd() -> Result<()> {
    let path = Path::new("/dev/iommu");
    let metadata = fs::symlink_metadata(path).context("inspect /dev/iommu")?;
    if !metadata.file_type().is_char_device() {
        bail!("/dev/iommu is not a character device");
    }
    let device = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .context("open /dev/iommu for non-identity DVM mapping")?;
    let mut allocation = IommuIoasAlloc {
        size: u32::try_from(std::mem::size_of::<IommuIoasAlloc>())
            .context("IOMMUFD allocation ABI size fits u32")?,
        flags: 0,
        out_ioas_id: 0,
    };
    if unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            IOMMU_IOAS_ALLOC,
            &mut allocation as *mut IommuIoasAlloc,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error())
            .context("allocate empty IOMMUFD IO address space");
    }
    if allocation.out_ioas_id == 0 {
        bail!("IOMMUFD returned invalid zero IOAS object ID");
    }
    let mut destroy = IommuDestroy {
        size: u32::try_from(std::mem::size_of::<IommuDestroy>())
            .context("IOMMUFD destroy ABI size fits u32")?,
        id: allocation.out_ioas_id,
    };
    if unsafe {
        libc::ioctl(
            device.as_raw_fd(),
            IOMMU_DESTROY,
            &mut destroy as *mut IommuDestroy,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error()).context("destroy IOMMUFD IO address space");
    }
    Ok(())
}

pub(super) fn prepare_dma_pinnable_pixel_file(path: &Path) -> Result<()> {
    ensure_trusted_parent(path, unsafe { libc::geteuid() })?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open private DVM pixel file {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() != DVM_PIXEL_BYTES
    {
        bail!(
            "DVM pixel file {} must be owner-private, non-symlink, and exactly {} bytes",
            path.display(),
            DVM_PIXEL_BYTES,
        );
    }
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    if unsafe { libc::fstatfs(file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("inspect DVM pixel filesystem {}", path.display()));
    }
    let filesystem = unsafe { filesystem.assume_init() };
    let filesystem_type = filesystem.f_type as u64;
    if !dma_pinnable_filesystem_type(filesystem_type) {
        bail!(
            "DVM pixel file {} must use DMA-pinnable tmpfs or hugetlbfs, got filesystem type {filesystem_type:#x}",
            path.display()
        );
    }
    let length =
        libc::off_t::try_from(DVM_PIXEL_BYTES).context("bounded DVM pixel aperture fits off_t")?;
    if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, length) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("preallocate DVM pixel backing {}", path.display()));
    }
    file.sync_data()
        .with_context(|| format!("sync DVM pixel backing {}", path.display()))?;
    Ok(())
}

pub(super) fn dma_pinnable_filesystem_type(filesystem_type: u64) -> bool {
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    const HUGETLBFS_MAGIC: u64 = 0x9584_58f6;
    matches!(filesystem_type, TMPFS_MAGIC | HUGETLBFS_MAGIC)
}

pub(super) fn ensure_private_socket(path: &Path) -> Result<()> {
    ensure_trusted_parent(path, unsafe { libc::geteuid() })?;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect private DVM socket {}", path.display()))?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        bail!(
            "DVM socket {} must be owner-private and non-symlink",
            path.display()
        );
    }
    Ok(())
}

pub(crate) fn trusted_canonical_regular_file(path: &Path, owner: u32) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("canonicalize trusted file {}", path.display()))?;
    let metadata = fs::symlink_metadata(&canonical)?;
    if !metadata.file_type().is_file() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        bail!(
            "trusted file {} must be owned by uid {owner} and not group/world writable",
            canonical.display()
        );
    }
    ensure_trusted_parent(&canonical, owner)?;
    Ok(canonical)
}

pub(super) fn ensure_trusted_parent(path: &Path, owner: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("trusted path {} has no parent", path.display()))?;
    ensure_trusted_directory(parent, owner, false)
}

pub(super) fn ensure_trusted_directory(path: &Path, owner: u32, private: bool) -> Result<()> {
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("canonicalize trusted directory {}", path.display()))?;
    for directory in canonical.ancestors() {
        let metadata = fs::symlink_metadata(directory)?;
        let allowed_owner = metadata.uid() == 0 || metadata.uid() == owner;
        let unsafe_mode = if directory == canonical && private {
            metadata.mode() & 0o077 != 0
        } else {
            metadata.mode() & 0o022 != 0
        };
        if !metadata.file_type().is_dir() || !allowed_owner || unsafe_mode {
            bail!(
                "untrusted directory {} in path {}",
                directory.display(),
                canonical.display()
            );
        }
    }
    Ok(())
}

pub(super) fn parse_manifest(source: &str, label: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for (index, raw) in source.lines().enumerate() {
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let (key, value) = raw
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid manifest {label}:{}", index + 1))?;
        if key.is_empty()
            || value.is_empty()
            || key.contains(char::is_whitespace)
            || values.insert(key.to_owned(), value.to_owned()).is_some()
        {
            bail!("invalid manifest {label}:{}", index + 1);
        }
    }
    Ok(values)
}

pub(super) fn manifest_value<'a>(values: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    values
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| anyhow!("missing DVM manifest key {key}"))
}

pub(super) fn parse_env(source: &str, label: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for raw in source.lines() {
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let (key, value) = raw
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid {label} line"))?;
        if key.is_empty()
            || value.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || values.insert(key.to_owned(), value.to_owned()).is_some()
        {
            bail!("invalid {label} key {key:?}");
        }
    }
    Ok(values)
}

pub(super) fn value<'a>(values: &'a BTreeMap<String, String>, key: &str, label: &str) -> Result<&'a str> {
    values
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| anyhow!("missing {label} key {key}"))
}

pub(super) fn parse_sha256(value: &str) -> Result<String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid SHA-256 digest");
    }
    Ok(value.to_ascii_lowercase())
}

pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(super) fn verify_sha256_file(path: &Path, expected: &str) -> Result<()> {
    let actual = sha256_file(path)?;
    if actual != expected.to_ascii_lowercase() {
        bail!("SHA-256 mismatch for {}", path.display());
    }
    Ok(())
}


pub(super) fn validate_domain_id(domain_id: &str) -> Result<()> {
    if domain_id.is_empty()
        || domain_id.len() > 64
        || !domain_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("invalid DVM runtime domain id");
    }
    Ok(())
}

