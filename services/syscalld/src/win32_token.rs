//! Windows access token serialization and privilege-adjustment policy hosted
//! in Ring 3 (`syscalld`).
//!
//! Moved out of Ring 0 (`kernel/compat/src/user/syscall/windows/token.rs`) so
//! SID/DACL/group formatting and privilege state transitions live outside the
//! kernel TCB.

use alloc::vec::Vec;
use rustos_user_abi::windows::{
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NO_SUCH_LOGON_SESSION,
    STATUS_SUCCESS,
};

const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = 1;
const SE_PRIVILEGE_ENABLED: u32 = 2;
const SE_PRIVILEGE_REMOVED: u32 = 4;

const TOKEN_IMPERSONATION: u32 = 2;

const PRIVILEGE_LUIDS: [u32; 5] = [
    19, // SeShutdownPrivilege
    23, // SeChangeNotifyPrivilege
    25, // SeUndockPrivilege
    33, // SeIncreaseWorkingSetPrivilege
    34, // SeTimeZonePrivilege
];

/// Default enabled privilege bitmask matching `Win32TokenPrivileges::DEFAULT_ENABLED`.
const DEFAULT_ENABLED_MASK: u32 = 0b0_0010; // SeChangeNotifyPrivilege

const LUID_TOKEN_ID: u64 = 0x1000;
const LUID_AUTHENTICATION: u64 = 0x3e7;
const LUID_MODIFIED: u64 = 0x1001;
const MANDATORY_POLICY: u32 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenPrivileges {
    pub enabled: u32,
    pub removed: u32,
}

impl TokenPrivileges {
    pub fn from_packed(packed: u64) -> Self {
        Self {
            enabled: packed as u32,
            removed: (packed >> 32) as u32,
        }
    }

    pub fn to_packed(self) -> u64 {
        u64::from(self.enabled) | (u64::from(self.removed) << 32)
    }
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

const GROUP_ENABLED: u32 = 7;
const GROUP_LOGON_ID: u32 = 0xc000_0000;

fn group_entries() -> [(Vec<u8>, u32); 6] {
    [
        (sid(1, &[0]), GROUP_ENABLED),
        (sid(5, &[32, 545]), GROUP_ENABLED),
        (sid(5, &[4]), GROUP_ENABLED),
        (sid(5, &[11]), GROUP_ENABLED),
        (sid(2, &[0]), GROUP_ENABLED),
        (logon_sid(), GROUP_ENABLED | GROUP_LOGON_ID),
    ]
}

fn logon_sid() -> Vec<u8> {
    sid(5, &[5, 0, 0x3e7])
}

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

fn privilege_attributes(privileges: TokenPrivileges, index: usize) -> u32 {
    let bit = 1_u32 << index;
    let mut attributes = 0;
    if DEFAULT_ENABLED_MASK & bit != 0 {
        attributes |= SE_PRIVILEGE_ENABLED_BY_DEFAULT;
    }
    if privileges.enabled & bit != 0 {
        attributes |= SE_PRIVILEGE_ENABLED;
    }
    attributes
}

fn held(privileges: TokenPrivileges) -> impl Iterator<Item = usize> {
    (0..PRIVILEGE_LUIDS.len()).filter(move |index| privileges.removed & (1 << index) == 0)
}

fn token_privileges(privileges: TokenPrivileges) -> Vec<u8> {
    let held: Vec<usize> = held(privileges).collect();
    let mut out = Vec::with_capacity(4 + held.len() * 12);
    out.extend_from_slice(&(held.len() as u32).to_le_bytes());
    for index in held {
        out.extend_from_slice(&u64::from(PRIVILEGE_LUIDS[index]).to_le_bytes());
        out.extend_from_slice(&privilege_attributes(privileges, index).to_le_bytes());
    }
    out
}

fn default_dacl() -> Vec<u8> {
    let aces = [user_sid(), sid(5, &[18])];
    let size: usize = 8 + aces.iter().map(|sid| 8 + sid.len()).sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&[2, 0]);
    out.extend_from_slice(&(size as u16).to_le_bytes());
    out.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    for sid in aces {
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
        out.extend_from_slice(&0x1000_0000_u32.to_le_bytes());
        out.extend_from_slice(&sid);
    }
    out
}

fn u32_bytes(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn pointer_then(base: u64, data: &[u8]) -> Vec<u8> {
    let mut out = (base + 8).to_le_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

/// `arg0`: packed `TokenPrivileges`.
/// `arg1`: low 32 bits = `class`, high 32 bits = `0` for primary or `level + 1` for impersonation.
/// `arg2`: target user buffer address for embedded pointers.
pub fn query_information(arg0: u64, arg1: u64, base: u64) -> (u64, Vec<u8>) {
    let privileges = TokenPrivileges::from_packed(arg0);
    let class = arg1 as u32;
    let imp_encoded = (arg1 >> 32) as u32;
    let impersonation_level = if imp_encoded == 0 {
        None
    } else {
        Some(imp_encoded - 1)
    };
    let primary = impersonation_level.is_none();
    let bytes = match class {
        1 /* TokenUser */ => sid_array(base, &[], &[(user_sid(), 0)]),
        2 /* TokenGroups */ => token_groups(base, &group_entries()),
        3 /* TokenPrivileges */ => token_privileges(privileges),
        4 /* TokenOwner */ => pointer_then(base, &user_sid()),
        5 /* TokenPrimaryGroup */ => pointer_then(base, &primary_group_sid()),
        6 /* TokenDefaultDacl */ => pointer_then(base, &default_dacl()),
        7 /* TokenSource */ => {
            let mut out = b"User32  ".to_vec();
            out.extend_from_slice(&LUID_TOKEN_ID.to_le_bytes());
            out
        }
        8 /* TokenType */ => u32_bytes(if primary { 1 } else { TOKEN_IMPERSONATION }),
        9 /* TokenImpersonationLevel */ => match impersonation_level {
            Some(level) => u32_bytes(level),
            None => return (STATUS_INVALID_PARAMETER, Vec::new()),
        },
        10 /* TokenStatistics */ => {
            let mut out = Vec::with_capacity(56);
            out.extend_from_slice(&LUID_TOKEN_ID.to_le_bytes());
            out.extend_from_slice(&LUID_AUTHENTICATION.to_le_bytes());
            out.extend_from_slice(&i64::MAX.to_le_bytes());
            out.extend_from_slice(&(if primary { 1_u32 } else { TOKEN_IMPERSONATION }).to_le_bytes());
            out.extend_from_slice(&impersonation_level.unwrap_or(0).to_le_bytes());
            out.extend_from_slice(&0x1f4_u32.to_le_bytes());
            out.extend_from_slice(&0_u32.to_le_bytes());
            out.extend_from_slice(&(group_entries().len() as u32).to_le_bytes());
            out.extend_from_slice(&(held(privileges).count() as u32).to_le_bytes());
            out.extend_from_slice(&LUID_MODIFIED.to_le_bytes());
            out
        }
        11 /* TokenRestrictedSids */ | 30 /* TokenCapabilities */ => token_groups(base, &[]),
        12 /* TokenSessionId */ => u32_bytes(1),
        15 | 21 | 23 | 24 | 26 | 29 => u32_bytes(0),
        17 /* TokenOrigin */ => LUID_AUTHENTICATION.to_le_bytes().to_vec(),
        18 /* TokenElevationType */ => u32_bytes(1),
        19 /* TokenLinkedToken */ => return (STATUS_NO_SUCH_LOGON_SESSION, Vec::new()),
        20 /* TokenElevation */ => u32_bytes(0),
        25 /* TokenIntegrityLevel */ => {
            let mut out = sid_array(base, &[], &[(sid(16, &[0x2000]), 0x60)]);
            out[8..12].copy_from_slice(&0x60_u32.to_le_bytes());
            out
        }
        27 /* TokenMandatoryPolicy */ => u32_bytes(MANDATORY_POLICY),
        28 /* TokenLogonSid */ => token_groups(base, &[(logon_sid(), GROUP_ENABLED | GROUP_LOGON_ID)]),
        31 /* TokenAppContainerSid */ => 0_u64.to_le_bytes().to_vec(),
        _ => return (STATUS_INVALID_INFO_CLASS, Vec::new()),
    };
    (STATUS_SUCCESS, bytes)
}

/// Applies privilege adjustments.
/// Payload: sequence of 12-byte `(luid: u64, attrs: u32)` entries.
/// Returns `(ntstatus, new_packed_privileges, all_assigned, previous_bytes)`.
pub fn adjust_privileges(arg0: u64, disable_all: bool, payload: &[u8]) -> (u64, u64, u64, Vec<u8>) {
    if !disable_all && payload.len() % 12 != 0 {
        return (STATUS_INVALID_PARAMETER, arg0, 0, Vec::new());
    }
    let mut privileges = TokenPrivileges::from_packed(arg0);
    let mut previous: Vec<(usize, u32)> = Vec::new();
    let mut all_assigned = true;
    let mut apply = |privs: &mut TokenPrivileges, index: usize, attributes: u32| {
        let bit = 1_u32 << index;
        let before = privilege_attributes(*privs, index);
        if attributes & SE_PRIVILEGE_REMOVED != 0 {
            privs.enabled &= !bit;
            privs.removed |= bit;
        } else if attributes & SE_PRIVILEGE_ENABLED != 0 {
            privs.enabled |= bit;
        } else {
            privs.enabled &= !bit;
        }
        if privilege_attributes(*privs, index) != before || attributes & SE_PRIVILEGE_REMOVED != 0 {
            previous.push((index, before));
        }
    };
    if disable_all {
        for index in held(privileges).collect::<Vec<_>>() {
            apply(&mut privileges, index, 0);
        }
    } else {
        for chunk in payload.chunks_exact(12) {
            let luid = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3],
                chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            let attrs = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            match PRIVILEGE_LUIDS.iter().position(|&known| u64::from(known) == luid) {
                Some(index) if privileges.removed & (1 << index) == 0 => {
                    apply(&mut privileges, index, attrs);
                }
                _ => all_assigned = false,
            }
        }
    }
    let mut prev_bytes = Vec::with_capacity(4 + previous.len() * 12);
    prev_bytes.extend_from_slice(&(previous.len() as u32).to_le_bytes());
    for (index, attrs) in previous {
        prev_bytes.extend_from_slice(&u64::from(PRIVILEGE_LUIDS[index]).to_le_bytes());
        prev_bytes.extend_from_slice(&attrs.to_le_bytes());
    }
    (STATUS_SUCCESS, privileges.to_packed(), u64::from(all_assigned), prev_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_user_and_privilege_adjustment_match_nt_layout() {
        let base = 0x1000_0000_u64;
        let (st, user) = query_information(u64::from(DEFAULT_ENABLED_MASK), 1, base);
        assert_eq!(st, STATUS_SUCCESS);
        let sid_ptr = u64::from_le_bytes(user[0..8].try_into().unwrap());
        assert_eq!(sid_ptr, base + 16);
        assert_eq!(user[16], 1); // revision 1
        assert_eq!(user[17], 5); // 5 sub-authorities

        let mut req = Vec::new();
        req.extend_from_slice(&19_u64.to_le_bytes()); // SeShutdownPrivilege
        req.extend_from_slice(&SE_PRIVILEGE_ENABLED.to_le_bytes());
        let (st, updated, all, prev) = adjust_privileges(u64::from(DEFAULT_ENABLED_MASK), false, &req);
        assert_eq!((st, all), (STATUS_SUCCESS, 1));
        assert_ne!(TokenPrivileges::from_packed(updated).enabled & 1, 0);
        assert_eq!(u32::from_le_bytes(prev[0..4].try_into().unwrap()), 1);
    }
}
