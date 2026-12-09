//! Publication of the Windows platform profile to Ring0.
//!
//! - **Owner:** `rustos-user-abi` owns the number and the authorised caller;
//!   `loaderd` is the only publisher (it decides the personality of an image,
//!   so it publishes the personality's platform); kernel-compat consumes the
//!   value (`windows/platform.rs`).
//! - **Lifecycle:** published once before the first Windows process starts. A
//!   second publish with identical bytes is accepted, with different bytes it is
//!   refused, so the facts a running Windows process saw cannot change under it.
//! - **Failure:** until it is published, NLS initialisation of a Windows process
//!   fails; there is no default.

/// Publish a `WindowsPlatform` (`WINDOWS_PLATFORM_BYTES` at RDI, length RSI).
/// Only the process whose sealed executable is `PLATFORM_PUBLISHER_EXEC_PATH`
/// may call it. Returns 0 or a negative errno (`EPERM` wrong caller, `EINVAL`
/// malformed or out of range, `EBUSY` already published with other bytes,
/// `EFAULT` bad pointer).
pub const SYS_RUSTOS_WIN32_PLATFORM_PUBLISH: u64 = 0x5255_0078;

/// Executable path that owns platform publication; compared byte for byte.
pub const PLATFORM_PUBLISHER_EXEC_PATH: &str = "/services/loaderd/loaderd.elf";
