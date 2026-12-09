//! Windows platform facts published by `loaderd` (`rustos_user_abi::platform`).
//!
//! Ring0 keeps the mechanism: a write-once slot and the rendering of its values
//! into the NT registry, NLS initialisation and TEB. The values themselves are
//! Ring3 policy; there is no default here. A Windows process that reaches NLS
//! initialisation before publication fails with `STATUS_NOT_FOUND`.

use alloc::string::String;

use rustos_user_abi::platform::WindowsPlatform;
use rustos_user_abi::windows::STATUS_NOT_FOUND;

static PLATFORM: spin::Once<WindowsPlatform> = spin::Once::new();

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum PublishError {
    /// A different profile was already published.
    Conflict,
}

/// Stores `platform` once and renders it into the registry. Republishing the
/// same bytes is a no-op; different bytes are refused.
pub(crate) fn publish(platform: WindowsPlatform) -> Result<(), PublishError> {
    let stored = PLATFORM.call_once(|| {
        super::registry::apply_platform(&platform);
        platform
    });
    if *stored == platform { Ok(()) } else { Err(PublishError::Conflict) }
}

pub(crate) fn get() -> Option<WindowsPlatform> {
    PLATFORM.get().copied()
}

/// System LCID for NLS, `NtQueryDefaultLocale` and the TEB.
pub(crate) fn lcid() -> Result<u16, u64> {
    get().map(|platform| platform.lcid).ok_or(STATUS_NOT_FOUND)
}

/// Host path that stands in for `C:` until the platform is published. It is
/// not a directory, so every `C:` path resolves to "not found" instead of
/// landing somewhere invented.
const UNPUBLISHED_DRIVE_C: &str = "/.rustos-drive-c-unpublished";

/// Host directory that backs `C:\`.
pub(crate) fn drive_c() -> String {
    String::from(get().as_ref().map_or(UNPUBLISHED_DRIVE_C, |platform| platform.drive_c()))
}

/// Whether the host path `path` is `C:` itself or below it.
pub(crate) fn is_drive_c_path(path: &str) -> bool {
    let root = drive_c();
    path.strip_prefix(root.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
