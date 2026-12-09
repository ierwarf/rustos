//! Windows access tokens: `NtOpen*Token`, `NtQueryInformationToken`,
//! `NtAdjustPrivilegesToken` and `NtDuplicateToken`.
//!
//! - **Owner:** this module owns the token model; the per-process state
//!   (`primary_token`, `tokens`) lives in `Win32ProcessObjects`.
//! - **Identity:** every process runs as one fixed, non-elevated interactive
//!   user (`S-1-5-21-0-0-0-1000`, medium integrity). There is no logon, no
//!   impersonation of other principals and no access check, so tokens describe
//!   that user and only the privilege state is mutable.
//! - **Handles:** a handle of the process token shares `primary_token`, so a
//!   privilege adjusted through one handle shows through every other. A duplicate
//!   owns a copy. Thread tokens do not exist: `NtOpenThreadToken` reports
//!   `STATUS_NO_TOKEN`, the answer for a thread that does not impersonate.
//! - **Limit:** `NtSetInformationToken`, group adjustment, filtered and
//!   restricted tokens are not provided.
use alloc::vec::Vec;
use rustos_user_abi::windows::{
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NOT_ALL_ASSIGNED, STATUS_NO_MEMORY, STATUS_NO_SUCH_LOGON_SESSION,
    STATUS_NO_TOKEN, STATUS_SUCCESS, WIN32_EVENT_HANDLE_BASE, WIN32_TOKEN_HANDLE_BASE,
};

use super::super::SyscallFrame;
use super::api::WineNtApi;
use super::nt_dispatch::{read_stack_arg, write_user_u32_checked, write_user_u64};
use crate::multitask;
use crate::user::process_state::{
    Win32ProcessObjects, Win32TokenHandleObject, Win32TokenKind, Win32TokenPrivileges,
};
use crate::user::sysops::usermem;

const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = 1;
const SE_PRIVILEGE_ENABLED: u32 = 2;
const SE_PRIVILEGE_REMOVED: u32 = 4;

/// `TokenImpersonation`; `TokenPrimary` is 1.
const TOKEN_IMPERSONATION: u32 = 2;
/// `SecurityImpersonation`, the level a duplicate gets without a QoS.
const SECURITY_IMPERSONATION: u32 = 2;

/// The privileges a standard user token holds, as the low part of their LUID.
/// Bit `n` of `Win32TokenPrivileges` is `PRIVILEGE_LUIDS[n]`.
const PRIVILEGE_LUIDS: [u32; 5] = [
    19, // SeShutdownPrivilege
    23, // SeChangeNotifyPrivilege
    25, // SeUndockPrivilege
    33, // SeIncreaseWorkingSetPrivilege
    34, // SeTimeZonePrivilege
];

const LUID_TOKEN_ID: u64 = 0x1000;
const LUID_AUTHENTICATION: u64 = 0x3e7;
const LUID_MODIFIED: u64 = 0x1001;
/// `TOKEN_MANDATORY_POLICY_NO_WRITE_UP | TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN`.
const MANDATORY_POLICY: u32 = 3;

/// The privilege state and type a token query describes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TokenView {
    impersonation_level: Option<u32>,
    privileges: Win32TokenPrivileges,
}

fn sid(authority: u8, subs: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + subs.len() * 4);
    out.extend_from_slice(&[1, subs.len() as u8, 0, 0, 0, 0, 0, authority]);
    subs.iter().for_each(|sub| out.extend_from_slice(&sub.to_le_bytes()));
    out
}

fn user_sid() -> Vec<u8> {
    sid(5, &[21, 0, 0, 0, 1000])
}

fn primary_group_sid() -> Vec<u8> {
    sid(5, &[21, 0, 0, 0, 513])
}

/// `SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED`.
const GROUP_ENABLED: u32 = 7;
/// `SE_GROUP_LOGON_ID`.
const GROUP_LOGON_ID: u32 = 0xc000_0000;

fn group_entries() -> [(Vec<u8>, u32); 6] {
    [
        (sid(1, &[0]), GROUP_ENABLED),          // Everyone
        (sid(5, &[32, 545]), GROUP_ENABLED),    // BUILTIN\Users
        (sid(5, &[4]), GROUP_ENABLED),          // NT AUTHORITY\INTERACTIVE
        (sid(5, &[11]), GROUP_ENABLED),         // NT AUTHORITY\Authenticated Users
        (sid(2, &[0]), GROUP_ENABLED),          // LOCAL
        (logon_sid(), GROUP_ENABLED | GROUP_LOGON_ID),
    ]
}

fn logon_sid() -> Vec<u8> {
    sid(5, &[5, 0, 0x3e7])
}

/// A `SID_AND_ATTRIBUTES` array followed by the SIDs it points to, laid out as
/// if it will be copied to `base`. `header` bytes precede the array.
fn sid_array(base: u64, header: &[u8], entries: &[(Vec<u8>, u32)]) -> Vec<u8> {
    let array_at = header.len();
    let mut sids_at = array_at + entries.len() * 16;
    let mut out = header.to_vec();
    out.resize(sids_at, 0);
    let mut body = Vec::new();
    for (index, (sid, attributes)) in entries.iter().enumerate() {
        let slot = array_at + index * 16;
        out[slot..slot + 8].copy_from_slice(&(base + sids_at as u64).to_le_bytes());
        out[slot + 8..slot + 12].copy_from_slice(&attributes.to_le_bytes());
        body.extend_from_slice(sid);
        sids_at += sid.len();
    }
    out.extend_from_slice(&body);
    out
}

fn token_groups(base: u64, entries: &[(Vec<u8>, u32)]) -> Vec<u8> {
    let mut header = [0_u8; 8];
    header[..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    sid_array(base, &header, entries)
}

fn privilege_attributes(privileges: Win32TokenPrivileges, index: usize) -> u32 {
    let bit = 1_u32 << index;
    let mut attributes = 0;
    if Win32TokenPrivileges::DEFAULT_ENABLED & bit != 0 {
        attributes |= SE_PRIVILEGE_ENABLED_BY_DEFAULT;
    }
    if privileges.enabled & bit != 0 {
        attributes |= SE_PRIVILEGE_ENABLED;
    }
    attributes
}

/// Indices of the privileges the token still holds.
fn held(privileges: Win32TokenPrivileges) -> impl Iterator<Item = usize> {
    (0..PRIVILEGE_LUIDS.len()).filter(move |index| privileges.removed & (1 << index) == 0)
}

fn token_privileges(privileges: Win32TokenPrivileges) -> Vec<u8> {
    let held: Vec<usize> = held(privileges).collect();
    let mut out = Vec::with_capacity(4 + held.len() * 12);
    out.extend_from_slice(&(held.len() as u32).to_le_bytes());
    for index in held {
        out.extend_from_slice(&u64::from(PRIVILEGE_LUIDS[index]).to_le_bytes());
        out.extend_from_slice(&privilege_attributes(privileges, index).to_le_bytes());
    }
    out
}

/// A DACL granting the token user and `SYSTEM` full control.
fn default_dacl() -> Vec<u8> {
    let aces = [user_sid(), sid(5, &[18])];
    let size: usize = 8 + aces.iter().map(|sid| 8 + sid.len()).sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&[2, 0]);
    out.extend_from_slice(&(size as u16).to_le_bytes());
    out.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    for sid in aces {
        out.extend_from_slice(&[0, 0]); // ACCESS_ALLOWED_ACE_TYPE, no flags
        out.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
        out.extend_from_slice(&0x1000_0000_u32.to_le_bytes()); // GENERIC_ALL
        out.extend_from_slice(&sid);
    }
    out
}

fn u32_bytes(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

/// Builds the answer to `NtQueryInformationToken(class)` as it will sit at
/// `base` in the caller's buffer, or the status the query fails with.
fn token_information(class: u32, base: u64, token: TokenView) -> Result<Vec<u8>, u64> {
    let primary = token.impersonation_level.is_none();
    Ok(match class {
        1 /* TokenUser */ => sid_array(base, &[], &[(user_sid(), 0)]),
        2 /* TokenGroups */ => token_groups(base, &group_entries()),
        3 /* TokenPrivileges */ => token_privileges(token.privileges),
        4 /* TokenOwner */ => pointer_then(base, &user_sid()),
        5 /* TokenPrimaryGroup */ => pointer_then(base, &primary_group_sid()),
        6 /* TokenDefaultDacl */ => pointer_then(base, &default_dacl()),
        7 /* TokenSource: SourceName[8] + SourceIdentifier LUID */ => {
            let mut out = b"User32  ".to_vec();
            out.extend_from_slice(&LUID_TOKEN_ID.to_le_bytes());
            out
        }
        8 /* TokenType */ => u32_bytes(if primary { 1 } else { TOKEN_IMPERSONATION }),
        9 /* TokenImpersonationLevel */ => match token.impersonation_level {
            Some(level) => u32_bytes(level),
            None => return Err(STATUS_INVALID_PARAMETER),
        },
        10 /* TokenStatistics */ => {
            let mut out = Vec::with_capacity(56);
            out.extend_from_slice(&LUID_TOKEN_ID.to_le_bytes());
            out.extend_from_slice(&LUID_AUTHENTICATION.to_le_bytes());
            out.extend_from_slice(&i64::MAX.to_le_bytes()); // never expires
            out.extend_from_slice(&(if primary { 1_u32 } else { TOKEN_IMPERSONATION }).to_le_bytes());
            out.extend_from_slice(&token.impersonation_level.unwrap_or(0).to_le_bytes());
            out.extend_from_slice(&0x1f4_u32.to_le_bytes()); // DynamicCharged
            out.extend_from_slice(&0_u32.to_le_bytes()); // DynamicAvailable
            out.extend_from_slice(&(group_entries().len() as u32).to_le_bytes());
            out.extend_from_slice(&(held(token.privileges).count() as u32).to_le_bytes());
            out.extend_from_slice(&LUID_MODIFIED.to_le_bytes());
            out
        }
        11 /* TokenRestrictedSids */ | 30 /* TokenCapabilities */ => token_groups(base, &[]),
        12 /* TokenSessionId */ => u32_bytes(1),
        15 /* TokenSandBoxInert */ | 21 /* TokenHasRestrictions */
        | 23 /* TokenVirtualizationAllowed */ | 24 /* TokenVirtualizationEnabled */
        | 26 /* TokenUIAccess */ | 29 /* TokenIsAppContainer */ => u32_bytes(0),
        17 /* TokenOrigin */ => LUID_AUTHENTICATION.to_le_bytes().to_vec(),
        18 /* TokenElevationType: TokenElevationTypeDefault */ => u32_bytes(1),
        19 /* TokenLinkedToken */ => return Err(STATUS_NO_SUCH_LOGON_SESSION),
        20 /* TokenElevation: TOKEN_ELEVATION.TokenIsElevated */ => u32_bytes(0),
        25 /* TokenIntegrityLevel: medium */ => {
            let mut out = sid_array(base, &[], &[(sid(16, &[0x2000]), 0x60)]);
            // SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED
            out[8..12].copy_from_slice(&0x60_u32.to_le_bytes());
            out
        }
        27 /* TokenMandatoryPolicy */ => u32_bytes(MANDATORY_POLICY),
        28 /* TokenLogonSid */ => token_groups(base, &[(logon_sid(), GROUP_ENABLED | GROUP_LOGON_ID)]),
        31 /* TokenAppContainerSid: TOKEN_APPCONTAINER_INFORMATION { PSID = NULL } */ => {
            0_u64.to_le_bytes().to_vec()
        }
        _ => return Err(STATUS_INVALID_INFO_CLASS),
    })
}

/// `{ PVOID }` followed by the object it points to, for `TOKEN_OWNER`,
/// `TOKEN_PRIMARY_GROUP` and `TOKEN_DEFAULT_DACL`.
fn pointer_then(base: u64, data: &[u8]) -> Vec<u8> {
    let mut out = (base + 8).to_le_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

/// `NtCurrentProcessToken()`, `NtCurrentThreadToken()` and `NtCurrentEffectiveToken()`.
const PSEUDO_PROCESS_TOKEN: u64 = -4_i64 as u64;
const PSEUDO_THREAD_TOKEN: u64 = -5_i64 as u64;
const PSEUDO_EFFECTIVE_TOKEN: u64 = -6_i64 as u64;

/// What a token handle names: the shared process token or a duplicate's own state.
/// The thread pseudo handle names a token only while the thread impersonates,
/// which it never does here.
fn token_kind(objs: &Win32ProcessObjects, handle: u64) -> Result<Win32TokenKind, u64> {
    match handle {
        PSEUDO_PROCESS_TOKEN | PSEUDO_EFFECTIVE_TOKEN => Ok(Win32TokenKind::Process),
        PSEUDO_THREAD_TOKEN => Err(STATUS_NO_TOKEN),
        _ => objs
            .tokens
            .iter()
            .find(|token| token.handle == handle)
            .map(|token| token.kind)
            .ok_or(STATUS_INVALID_HANDLE),
    }
}

/// The token the handle names, as the caller currently sees it.
fn view_of(objs: &Win32ProcessObjects, handle: u64) -> Result<TokenView, u64> {
    Ok(match token_kind(objs, handle)? {
        Win32TokenKind::Process => TokenView { impersonation_level: None, privileges: objs.primary_token },
        Win32TokenKind::Copy { impersonation_level, privileges } => {
            TokenView { impersonation_level, privileges }
        }
    })
}

fn privileges_mut(
    objs: &mut Win32ProcessObjects,
    handle: u64,
) -> Result<&mut Win32TokenPrivileges, u64> {
    match token_kind(objs, handle)? {
        Win32TokenKind::Process => Ok(&mut objs.primary_token),
        Win32TokenKind::Copy { .. } => {
            let token = objs.tokens.iter_mut().find(|token| token.handle == handle);
            match token.map(|token| &mut token.kind) {
                Some(Win32TokenKind::Copy { privileges, .. }) => Ok(privileges),
                _ => Err(STATUS_INVALID_HANDLE),
            }
        }
    }
}

fn install_token(objs: &mut Win32ProcessObjects, kind: Win32TokenKind) -> u64 {
    objs.next_token_seq += 1;
    let handle = WIN32_TOKEN_HANDLE_BASE + objs.next_token_seq * 4;
    objs.tokens.push(Win32TokenHandleObject { handle, kind });
    handle
}

/// Whether `handle` falls in the token handle range.
pub(super) fn is_token_handle(handle: u64) -> bool {
    (WIN32_TOKEN_HANDLE_BASE..WIN32_EVENT_HANDLE_BASE).contains(&handle)
}

/// `NtClose` of a token handle.
pub(super) fn close_token(handle: u64) -> u64 {
    multitask::with_current_user_process_state_mut(|_, _, st| {
        let tokens = &mut st.win32_objects_mut().tokens;
        let index = tokens.iter().position(|token| token.handle == handle)?;
        tokens.remove(index);
        Some(STATUS_SUCCESS)
    })
    .flatten()
    .unwrap_or(STATUS_INVALID_HANDLE)
}

/// `NtOpenProcessToken[Ex]` and `NtOpenThreadToken[Ex]`.
pub(super) fn nt_open_token(frame: &SyscallFrame, api: WineNtApi) -> u64 {
    let (handle_ptr, thread) = match api {
        WineNtApi::NtOpenProcessToken => (frame.r8, false),
        WineNtApi::NtOpenProcessTokenEx => (frame.r9, false),
        WineNtApi::NtOpenThreadToken => (frame.r9, true),
        WineNtApi::NtOpenThreadTokenEx => (read_stack_arg(frame, 4).unwrap_or(0), true),
        _ => (frame.r8, false),
    };
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if thread {
        return match super::process_thread::resolve_thread_id(frame.r10) {
            Some(_) => STATUS_NO_TOKEN,
            None => STATUS_INVALID_HANDLE,
        };
    }
    if super::process_thread::resolve_process_id(frame.r10).is_none() {
        return STATUS_INVALID_HANDLE;
    }
    let Some(handle) = multitask::with_current_user_process_state_mut(|_, _, st| {
        install_token(st.win32_objects_mut(), Win32TokenKind::Process)
    }) else {
        return STATUS_NO_MEMORY;
    };
    let status = write_user_u64(handle_ptr, handle);
    if status != STATUS_SUCCESS {
        let _ = close_token(handle);
    }
    status
}

/// `NtQueryInformationToken(Token, Class, Info, Length, ReturnLength)`.
pub(super) fn nt_query_information_token(frame: &SyscallFrame) -> u64 {
    let (handle, class, info_ptr, length) =
        (frame.r10, frame.rdx as u32, frame.r8, frame.r9 as u32 as usize);
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let view = match multitask::with_current_user_process_state_mut(|_, _, st| {
        view_of(st.win32_objects(), handle)
    }) {
        Some(Ok(view)) => view,
        Some(Err(status)) => return status,
        None => return STATUS_INVALID_HANDLE,
    };
    let bytes = match token_information(class, info_ptr, view) {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    if ret_len_ptr != 0 && write_user_u32_checked(ret_len_ptr, bytes.len() as u32) != STATUS_SUCCESS {
        return STATUS_INVALID_PARAMETER;
    }
    if length < bytes.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if usermem::write_current_user_bytes(info_ptr, &bytes).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// What `adjust` did to the privileges it was asked to change.
#[derive(Debug, Eq, PartialEq)]
struct Adjustment {
    /// Privileges whose state changed, with their attributes before the change.
    previous: Vec<(usize, u32)>,
    /// Every requested privilege was held by the token.
    all_assigned: bool,
}

fn index_of_luid(luid: u64) -> Option<usize> {
    PRIVILEGE_LUIDS.iter().position(|&known| u64::from(known) == luid)
}

/// Applies `requested` (LUID, attributes) to `privileges`. With `disable_all`
/// every enabled privilege is disabled and `requested` is ignored.
fn adjust(
    privileges: &mut Win32TokenPrivileges,
    disable_all: bool,
    requested: &[(u64, u32)],
) -> Adjustment {
    let mut previous = Vec::new();
    let mut all_assigned = true;
    let mut apply = |privileges: &mut Win32TokenPrivileges, index: usize, attributes: u32| {
        let bit = 1_u32 << index;
        let before = privilege_attributes(*privileges, index);
        if attributes & SE_PRIVILEGE_REMOVED != 0 {
            privileges.enabled &= !bit;
            privileges.removed |= bit;
        } else if attributes & SE_PRIVILEGE_ENABLED != 0 {
            privileges.enabled |= bit;
        } else {
            privileges.enabled &= !bit;
        }
        if privilege_attributes(*privileges, index) != before || attributes & SE_PRIVILEGE_REMOVED != 0 {
            previous.push((index, before));
        }
    };
    if disable_all {
        for index in held(*privileges).collect::<Vec<_>>() {
            apply(privileges, index, 0);
        }
    } else {
        for &(luid, attributes) in requested {
            match index_of_luid(luid) {
                Some(index) if privileges.removed & (1 << index) == 0 => {
                    apply(privileges, index, attributes);
                }
                _ => all_assigned = false,
            }
        }
    }
    Adjustment { previous, all_assigned }
}

/// `NtAdjustPrivilegesToken(Token, DisableAll, NewState, BufferLength,
/// PreviousState, ReturnLength)`.
pub(super) fn nt_adjust_privileges_token(frame: &SyscallFrame) -> u64 {
    const MAX_REQUESTED: usize = 64;
    let (handle, disable_all, new_state_ptr, buffer_len) =
        (frame.r10, (frame.rdx as u8) != 0, frame.r8, frame.r9 as u32 as usize);
    let previous_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let ret_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);

    let mut requested = Vec::new();
    if !disable_all {
        if new_state_ptr == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let Ok(count) = usermem::read_current_user_struct::<u32>(new_state_ptr) else {
            return STATUS_INVALID_PARAMETER;
        };
        if count as usize > MAX_REQUESTED {
            return STATUS_INVALID_PARAMETER;
        }
        let mut raw = alloc::vec![0_u8; count as usize * 12];
        if usermem::copy_from_current_user_exact(new_state_ptr + 4, &mut raw).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        for entry in raw.chunks_exact(12) {
            let luid = u64::from_le_bytes(entry[..8].try_into().unwrap_or([0; 8]));
            let attributes = u32::from_le_bytes(entry[8..].try_into().unwrap_or([0; 4]));
            requested.push((luid, attributes));
        }
    }

    // Decide on a copy so that a previous-state buffer that is too small leaves
    // the token untouched.
    let outcome = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let privileges = privileges_mut(objs, handle)?;
        let mut candidate = *privileges;
        let adjustment = adjust(&mut candidate, disable_all, &requested);
        let needed = 4 + adjustment.previous.len() * 12;
        if previous_ptr != 0 && buffer_len < needed {
            return Ok(Err(needed));
        }
        *privileges = candidate;
        Ok(Ok((adjustment, needed)))
    });
    let outcome = match outcome {
        Some(Ok(outcome)) => outcome,
        Some(Err(status)) => return status,
        None => return STATUS_INVALID_HANDLE,
    };
    let (adjustment, needed) = match outcome {
        Ok(applied) => applied,
        Err(needed) => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, needed as u32);
            }
            return STATUS_BUFFER_TOO_SMALL;
        }
    };
    if previous_ptr != 0 {
        let mut out = Vec::with_capacity(needed);
        out.extend_from_slice(&(adjustment.previous.len() as u32).to_le_bytes());
        for (index, attributes) in &adjustment.previous {
            out.extend_from_slice(&u64::from(PRIVILEGE_LUIDS[*index]).to_le_bytes());
            out.extend_from_slice(&attributes.to_le_bytes());
        }
        if usermem::write_current_user_bytes(previous_ptr, &out).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        if ret_len_ptr != 0 {
            let _ = write_user_u32_checked(ret_len_ptr, needed as u32);
        }
    }
    if adjustment.all_assigned { STATUS_SUCCESS } else { STATUS_NOT_ALL_ASSIGNED }
}

/// `NtDuplicateToken(Token, Access, ObjectAttributes, EffectiveOnly, Type, NewToken)`.
pub(super) fn nt_duplicate_token(frame: &SyscallFrame) -> u64 {
    const OBJECT_ATTRIBUTES_QOS: u64 = 0x28;
    let (handle, attributes_ptr) = (frame.r10, frame.r8);
    let token_type = read_stack_arg(frame, 4).unwrap_or(0) as u32;
    let new_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    if new_ptr == 0 || !matches!(token_type, 1 | TOKEN_IMPERSONATION) {
        return STATUS_INVALID_PARAMETER;
    }
    let level = if token_type == TOKEN_IMPERSONATION {
        let qos_ptr = if attributes_ptr == 0 {
            0
        } else {
            usermem::read_current_user_struct::<u64>(attributes_ptr + OBJECT_ATTRIBUTES_QOS)
                .unwrap_or(0)
        };
        let level = if qos_ptr == 0 {
            SECURITY_IMPERSONATION
        } else {
            // SECURITY_QUALITY_OF_SERVICE { Length, ImpersonationLevel, .. }
            usermem::read_current_user_struct::<u32>(qos_ptr + 4).unwrap_or(SECURITY_IMPERSONATION)
        };
        if level > 3 {
            return STATUS_INVALID_PARAMETER;
        }
        Some(level)
    } else {
        None
    };
    let new_handle = match multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let source = view_of(objs, handle)?;
        Ok(install_token(
            objs,
            Win32TokenKind::Copy { impersonation_level: level, privileges: source.privileges },
        ))
    }) {
        Some(Ok(handle)) => handle,
        Some(Err(status)) => return status,
        None => return STATUS_INVALID_HANDLE,
    };
    let status = write_user_u64(new_ptr, new_handle);
    if status != STATUS_SUCCESS {
        let _ = close_token(new_handle);
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY: TokenView = TokenView {
        impersonation_level: None,
        privileges: Win32TokenPrivileges { enabled: Win32TokenPrivileges::DEFAULT_ENABLED, removed: 0 },
    };
    const LUID_SHUTDOWN: u64 = 19;
    const LUID_CHANGE_NOTIFY: u64 = 23;

    fn le_u64(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn user_and_owner_point_at_the_sid_that_follows_their_header() {
        let base = 0x1000;
        let user = token_information(1, base, PRIMARY).unwrap();
        assert_eq!(le_u64(&user, 0), base + 16, "TOKEN_USER holds one 16-byte SID_AND_ATTRIBUTES");
        assert_eq!(&user[16..], user_sid().as_slice());
        for class in [4, 5, 6] {
            let info = token_information(class, base, PRIMARY).unwrap();
            assert_eq!(le_u64(&info, 0), base + 8, "class {class} is a single pointer then its data");
        }
        let owner = token_information(4, base, PRIMARY).unwrap();
        assert_eq!(&owner[8..], user_sid().as_slice());
    }

    #[test]
    fn groups_carry_a_count_and_pointers_into_the_same_buffer() {
        let base = 0x2000;
        let groups = token_information(2, base, PRIMARY).unwrap();
        let count = u32::from_le_bytes(groups[..4].try_into().unwrap()) as usize;
        assert_eq!(count, group_entries().len());
        for index in 0..count {
            let pointer = le_u64(&groups, 8 + index * 16);
            assert!(pointer >= base + 8 + count as u64 * 16);
            assert!(pointer - base < groups.len() as u64, "SID {index} lies inside the buffer");
            let revision = groups[(pointer - base) as usize];
            assert_eq!(revision, 1);
        }
    }

    #[test]
    fn a_primary_token_has_no_impersonation_level() {
        assert_eq!(token_information(9, 0, PRIMARY), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(token_information(8, 0, PRIMARY).unwrap(), 1_u32.to_le_bytes());
        let copy = TokenView { impersonation_level: Some(2), ..PRIMARY };
        assert_eq!(token_information(8, 0, copy).unwrap(), TOKEN_IMPERSONATION.to_le_bytes());
        assert_eq!(token_information(9, 0, copy).unwrap(), 2_u32.to_le_bytes());
        assert_eq!(token_information(19, 0, PRIMARY), Err(STATUS_NO_SUCH_LOGON_SESSION));
        assert_eq!(token_information(0x7f, 0, PRIMARY), Err(STATUS_INVALID_INFO_CLASS));
    }

    #[test]
    fn statistics_and_privileges_agree_on_the_privilege_count() {
        let privileges = token_information(3, 0, PRIMARY).unwrap();
        let stats = token_information(10, 0, PRIMARY).unwrap();
        assert_eq!(stats.len(), 56);
        let listed = u32::from_le_bytes(privileges[..4].try_into().unwrap());
        assert_eq!(listed as usize, PRIVILEGE_LUIDS.len());
        assert_eq!(u32::from_le_bytes(stats[44..48].try_into().unwrap()), listed);
        // SeChangeNotifyPrivilege is the one that starts enabled.
        let entry = |luid: u64| {
            (0..listed as usize)
                .map(|i| 4 + i * 12)
                .find(|&at| le_u64(&privileges, at) == luid)
                .map(|at| u32::from_le_bytes(privileges[at + 8..at + 12].try_into().unwrap()))
        };
        assert_eq!(entry(LUID_CHANGE_NOTIFY), Some(SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED));
        assert_eq!(entry(LUID_SHUTDOWN), Some(0));
    }

    #[test]
    fn adjusting_reports_previous_state_and_unassigned_privileges() {
        let mut privileges = PRIMARY.privileges;
        let outcome = adjust(
            &mut privileges,
            false,
            &[(LUID_SHUTDOWN, SE_PRIVILEGE_ENABLED), (0x1234, SE_PRIVILEGE_ENABLED)],
        );
        assert!(!outcome.all_assigned, "a privilege the token never held is not assigned");
        assert_eq!(outcome.previous, [(0, 0)]);
        assert_ne!(privileges.enabled & 1, 0);
        // Enabling what is already enabled changes nothing.
        let again = adjust(&mut privileges, false, &[(LUID_SHUTDOWN, SE_PRIVILEGE_ENABLED)]);
        assert!(again.all_assigned && again.previous.is_empty());
        // Disable-all turns off both the new and the default-enabled privilege.
        let all = adjust(&mut privileges, true, &[]);
        assert_eq!(privileges.enabled, 0);
        assert_eq!(all.previous.len(), 2);
    }

    #[test]
    fn a_removed_privilege_is_gone_for_good() {
        let mut privileges = PRIMARY.privileges;
        adjust(&mut privileges, false, &[(LUID_SHUTDOWN, SE_PRIVILEGE_REMOVED)]);
        assert_eq!(held(privileges).count(), PRIVILEGE_LUIDS.len() - 1);
        let again = adjust(&mut privileges, false, &[(LUID_SHUTDOWN, SE_PRIVILEGE_ENABLED)]);
        assert!(!again.all_assigned);
        assert_eq!(privileges.enabled & 1, 0);
        let listed = token_privileges(privileges);
        assert_eq!(u32::from_le_bytes(listed[..4].try_into().unwrap()) as usize, PRIVILEGE_LUIDS.len() - 1);
    }

    #[test]
    fn handles_share_the_process_token_but_not_a_duplicate() {
        let mut objs = Win32ProcessObjects::default();
        let first = install_token(&mut objs, Win32TokenKind::Process);
        let second = install_token(&mut objs, Win32TokenKind::Process);
        let primary = objs.primary_token;
        let copy = install_token(
            &mut objs,
            Win32TokenKind::Copy { impersonation_level: Some(2), privileges: primary },
        );
        assert!(is_token_handle(first) && is_token_handle(copy));
        adjust(privileges_mut(&mut objs, first).unwrap(), false, &[(LUID_SHUTDOWN, SE_PRIVILEGE_ENABLED)]);
        assert_eq!(view_of(&objs, second).unwrap().privileges.enabled & 1, 1);
        assert_eq!(view_of(&objs, copy).unwrap().privileges.enabled & 1, 0, "a duplicate keeps its own copy");
        assert_eq!(view_of(&objs, 0xdead), Err(STATUS_INVALID_HANDLE));
        assert_eq!(view_of(&objs, PSEUDO_EFFECTIVE_TOKEN).unwrap().privileges, objs.primary_token);
        assert_eq!(view_of(&objs, PSEUDO_PROCESS_TOKEN).unwrap().impersonation_level, None);
        assert_eq!(view_of(&objs, PSEUDO_THREAD_TOKEN), Err(STATUS_NO_TOKEN));
    }
}
