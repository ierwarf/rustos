//! The Windows personality's platform: publication to Ring0 and the process
//! environment derived from it.
//!
//! - **Owner:** `loaderd` decides that an image is a PE (`personality_gate`),
//!   so it also owns what a PE process sees of the machine. The values come
//!   from `ui.conf` through `libs/platform-profile` at build time
//!   (`build.rs`), the same sections uiserver reads, and are published as
//!   `rustos_user_abi::platform::WindowsPlatform`.
//! - **Lifecycle:** published before the first PE image is mapped; the kernel
//!   accepts identical republication, so concurrent or repeated callers are
//!   safe and only success is remembered.
//! - **Failure:** a refused publication fails the launch with the kernel's
//!   errno; there is no unpublished-but-running Windows process.
//! - **Forbidden:** a literal user, computer, drive or path here or in a PE
//!   spawn path; they come from `platform::layout` and the published record.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use rustos_user_abi::platform::{layout, WindowsPlatform, WINDOWS_PLATFORM_BYTES};
use rustos_user_abi::syscall::SYS_RUSTOS_WIN32_PLATFORM_PUBLISH;

static PLATFORM_BYTES: [u8; WINDOWS_PLATFORM_BYTES] = *include_bytes!(concat!(env!("OUT_DIR"), "/windows_platform.bin"));

static PUBLISHED: AtomicBool = AtomicBool::new(false);

/// The embedded record. The build script wrote it from a validated profile.
pub fn platform() -> Result<WindowsPlatform, i32> {
    WindowsPlatform::decode(&PLATFORM_BYTES).map_err(|_| EINVAL)
}

const EINVAL: i32 = 22;

/// Publishes the platform to Ring0 once; later calls return immediately.
///
/// # Safety
/// Issues a raw syscall; the kernel validates the buffer it is given.
pub unsafe fn ensure_published() -> Result<(), i32> {
    if PUBLISHED.load(Ordering::Acquire) {
        return Ok(());
    }
    let result = unsafe {
        rustos_svc_runtime::syscall::syscall2(
            SYS_RUSTOS_WIN32_PLATFORM_PUBLISH,
            PLATFORM_BYTES.as_ptr() as u64,
            PLATFORM_BYTES.len() as u64,
        )
    };
    if result < 0 {
        return Err((-result) as i32);
    }
    PUBLISHED.store(true, Ordering::Release);
    Ok(())
}

/// `NAME=value` entries a new PE process gets unless its spawn request
/// already sets that name (compared case-insensitively, as Windows does).
pub fn default_environment(platform: &WindowsPlatform) -> Vec<String> {
    layout::PROCESS_ENV
        .iter()
        .map(|(name, template)| {
            let mut entry = String::from(*name);
            entry.push('=');
            // Writing into a `String` cannot fail.
            let _ = platform.expand(template, &mut entry);
            entry
        })
        .collect()
}

/// Appends the defaults the request left out to `env`.
pub fn merge_defaults<'a>(env: &mut Vec<&'a str>, defaults: &'a [String]) {
    for entry in defaults {
        let key = entry.split_once('=').map_or(entry.as_str(), |(key, _)| key);
        let present = env.iter().any(|existing| {
            existing.split_once('=').is_some_and(|(name, _)| name.eq_ignore_ascii_case(key))
        });
        if !present {
            env.push(entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_record_is_the_shipped_profile() {
        let platform = platform().expect("embedded platform decodes");
        let shipped = platform_profile::parse_text(include_str!("../../../assets/ui/bundle/ui.conf"))
            .unwrap()
            .to_windows()
            .unwrap();
        assert_eq!(platform, shipped);
    }

    #[test]
    fn defaults_follow_the_identity_and_yield_to_the_request() {
        let platform = platform().unwrap();
        let defaults = default_environment(&platform);
        assert!(defaults.iter().any(|e| e == &alloc::format!("USERNAME={}", platform.user())));
        assert!(defaults.iter().any(|e| e == &alloc::format!("COMPUTERNAME={}", platform.computer())));
        let mut env = alloc::vec!["username=other", "KEEP=1"];
        merge_defaults(&mut env, &defaults);
        assert_eq!(env.iter().filter(|e| e.to_ascii_lowercase().starts_with("username=")).count(), 1);
        assert!(env.contains(&"username=other") && env.contains(&"KEEP=1"));
        assert!(env.len() > 2);
    }
}
