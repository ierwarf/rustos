//! Queue wake-up bridge between the Ring3 window server and a Windows thread.
//!
//! - **Owner:** `rustos-user-abi` owns the fixed vocabulary; kernel-compat owns
//!   the token table (`windows/sync/winsrv_wake.rs`) and the NT event it wakes.
//! - **Boundary:** a Windows thread publishes its own unnamed queue event with
//!   `WIN32_UI_PUBLISH_EVENT` (through `SYS_RUSTOS_WIN32_UI_TRANSPORT`) and
//!   receives a non-reusable token. `winsrvd` later presents that token to
//!   `SYS_RUSTOS_WINSRV_SIGNAL` together with its accepted socket for that
//!   client. The kernel signals the event only when the socket's peer process
//!   is the token's publisher, so the service cannot signal an object of a
//!   process it holds no connection to, and a process cannot signal anything.
//! - **Lifecycle:** publish -> signal* -> (event or process death) -> token
//!   dead. A token holds a weak reference: it never keeps an event alive, and a
//!   signal on a dead token is a no-op that reports `ESRCH`.
//! - **Failure:** the table is bounded per process and in total; a full table
//!   refuses with `ENOSPC`. A malformed fd, token or a peer mismatch is refused
//!   before any state changes.
//! - **Session section:** `winsrvd` creates a memfd, fills the session layout
//!   and publishes it once with `SYS_RUSTOS_WINSRV_SESSION_PUBLISH`; the kernel
//!   registers it under `WINSRV_SESSION_SECTION` with `PAGE_READONLY`, so a
//!   client's `NtOpenSection` + `NtMapViewOfSection` yields a live, read-only
//!   view of the frames the server writes.
//! - **Forbidden:** signalling by pid or handle value, reserved-field reuse,
//!   any operation other than "set the published event".

/// Signal the NT event published as token RSI by the process connected to the
/// stream socket RDI. Returns 0 or a negative errno
/// (`EBADF` not a socket, `EINVAL` bad token, `EPERM` peer is not the
/// publisher, `ESRCH` the event or its process is gone).
pub const SYS_RUSTOS_WINSRV_SIGNAL: u64 = 0x5255_0076;

/// Publish the memfd descriptor RDI as the read-only session section
/// `WINSRV_SESSION_SECTION` that every Windows process maps. Only the process
/// whose sealed executable is `WINSRV_EXEC_PATH` may call it. Returns 0 or a
/// negative errno (`EPERM` wrong caller, `EBADF`/`EINVAL` not a memfd, `ENOMEM`).
pub const SYS_RUSTOS_WINSRV_SESSION_PUBLISH: u64 = 0x5255_0077;

/// Executable path (committed by loaderd from the immutable VFS snapshot) that
/// owns the window-server authority; compared byte for byte, never normalised.
pub const WINSRV_EXEC_PATH: &str = "/services/winsrvd/winsrvd.elf";

/// NT object name of the session section. The `\KernelObjects\` namespace is
/// reserved: a Windows process cannot create a section there, only open it.
pub const WINSRV_SESSION_SECTION: &str = "\\KernelObjects\\__wine_session";

/// `SYS_RUSTOS_WIN32_UI_TRANSPORT` operation: publish the caller's NT event
/// handle (RSI); returns a token in `1..=u32::MAX` or a negative errno.
pub const WIN32_UI_PUBLISH_EVENT: u64 = 8;

/// Tokens one process may hold live at the same time. Wine creates one queue
/// event per thread that touches user32.
pub const WINSRV_WAKE_PER_PROCESS_MAX: usize = 256;
/// Tokens the whole system may hold live at the same time.
pub const WINSRV_WAKE_TOTAL_MAX: usize = 2048;
