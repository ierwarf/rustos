//! Shared VFS library-read wire shape. Transport classification must leave
//! request validity and sender/operation policy to the VFS receive owner.

use core::mem::{offset_of, size_of};
use core::num::NonZeroU64;

use super::{VFS_IPC_OP_LIBRARY_READ, VfsFileIdentityWire, VfsIpcRequest};

/// Explicit immutable warm discovery, valid only with an absolute deadline
/// and no identity payload. Other codes remain invalid at the VFS owner.
pub const VFS_LIBRARY_READ_DETACHED_WARM: u64 = 1;

/// Transport classification only. A bounded request needs queued reply
/// authority even when VFS will reject the operation at admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsLibraryReadRoute {
    /// No immutable deadline; reply remains with the receive thread.
    Warm,
    /// Nonzero immutable CLOCK_MONOTONIC request deadline.
    Cold(NonZeroU64),
    /// Optional boot-time immutable discovery with the same queued authority.
    DetachedWarm(NonZeroU64),
}

impl VfsLibraryReadRoute {
    const fn from_fields(op: u16, end_ns: u64, mode: u64) -> Option<Self> {
        if op != VFS_IPC_OP_LIBRARY_READ {
            return None;
        }
        Some(match NonZeroU64::new(end_ns) {
            Some(end) if mode == VFS_LIBRARY_READ_DETACHED_WARM => Self::DetachedWarm(end),
            Some(end) => Self::Cold(end),
            None => Self::Warm,
        })
    }

    /// Classify a complete transport frame without dereferencing unaligned
    /// input, copying the 1 KiB request, or allocating. Do not use an
    /// expanded short frame here: full original length is part of the route.
    pub fn from_wire(frame: &[u8]) -> Option<Self> {
        let frame: &[u8; size_of::<VfsIpcRequest>()] = frame.try_into().ok()?;
        const OP: usize = offset_of!(VfsIpcRequest, op);
        const END: usize = offset_of!(VfsIpcRequest, arg2);
        const MODE: usize = offset_of!(VfsIpcRequest, arg3);
        let op = u16::from_ne_bytes(frame[OP..OP + size_of::<u16>()].try_into().ok()?);
        let end = u64::from_ne_bytes(frame[END..END + size_of::<u64>()].try_into().ok()?);
        let mode = u64::from_ne_bytes(frame[MODE..MODE + size_of::<u64>()].try_into().ok()?);
        Self::from_fields(op, end, mode)
    }

    /// Classify an already typed header. The caller must independently
    /// require the original full-size frame for transport decisions.
    pub const fn from_request(request: &VfsIpcRequest) -> Option<Self> {
        Self::from_fields(request.op, request.arg2, request.arg3)
    }

    pub const fn detached_deadline_ns(self) -> Option<u64> {
        match self {
            Self::Warm => None,
            Self::Cold(end) | Self::DetachedWarm(end) => Some(end.get()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsColdLibraryReadError {
    Invalid,
    Expired,
}

/// Decode the exact cold payload for vfsd. Generic VFS and sender validation,
/// path/offset/size policy, and verification against live storage are separate.
/// Structural errors precede expiry; expiry precedes identity validation.
pub fn decode_vfs_cold_library_identity(
    request: &VfsIpcRequest,
    now_ns: u64,
) -> Result<VfsFileIdentityWire, VfsColdLibraryReadError> {
    use VfsColdLibraryReadError::{Expired, Invalid};
    let Some(VfsLibraryReadRoute::Cold(end)) = VfsLibraryReadRoute::from_request(request) else {
        return Err(Invalid);
    };
    if request.arg3 != 0 || request.payload_len as usize != VfsFileIdentityWire::WIRE_BYTES {
        return Err(Invalid);
    }
    if now_ns >= end.get() {
        return Err(Expired);
    }
    VfsFileIdentityWire::from_bytes(&request.payload[..VfsFileIdentityWire::WIRE_BYTES])
        .filter(|identity| identity.is_canonical() && identity.allows_demand_map())
        .ok_or(Invalid)
}

/// Authorize only the explicit detached warm shape; the receiver still
/// validates the caller, canonical request and live immutable backing.
pub fn decode_vfs_detached_warm_deadline(
    request: &VfsIpcRequest,
    now_ns: u64,
) -> Result<u64, VfsColdLibraryReadError> {
    use VfsColdLibraryReadError::{Expired, Invalid};
    let Some(VfsLibraryReadRoute::DetachedWarm(end)) = VfsLibraryReadRoute::from_request(request) else {
        return Err(Invalid);
    };
    if request.payload_len != 0 {
        return Err(Invalid);
    }
    if now_ns >= end.get() {
        return Err(Expired);
    }
    Ok(end.get())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{
        VFS_FILE_IDENTITY_FLAG_DEMAND_MAP, VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
        VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME, VFS_IPC_OP_OPENAT,
    };

    #[test]
    fn legacy_and_cold_transport_vectors_require_exact_full_wire() {
        // Golden ABI-v5 offsets, intentionally independent of the decoder's
        // offset_of! constants. Start at byte 1 to exercise unaligned input.
        const BYTES: usize = 1152;
        const END_NS: u64 = 0xfedc_ba98_7654_3210;
        let mut backing = [0xa5; BYTES + 2];
        let frame = &mut backing[1..];
        frame[2..4].copy_from_slice(&27_u16.to_ne_bytes());
        frame[88..96].copy_from_slice(&0_u64.to_ne_bytes());
        assert_eq!(
            VfsLibraryReadRoute::from_wire(&frame[..BYTES]),
            Some(VfsLibraryReadRoute::Warm)
        );
        frame[88..96].copy_from_slice(&END_NS.to_ne_bytes());
        assert_eq!(
            VfsLibraryReadRoute::from_wire(&frame[..BYTES]),
            VfsLibraryReadRoute::from_request(&VfsIpcRequest {
                op: VFS_IPC_OP_LIBRARY_READ,
                arg2: END_NS,
                ..Default::default()
            })
        );
        // A wrong version, reserved flags, bogus attestation and missing
        // operation token do not change the selected transport. They aren't
        // a grant to perform the read; vfsd rejects those claims there.
        frame[..2].fill(0);
        frame[104..120].fill(0);
        assert_eq!(
            VfsLibraryReadRoute::from_wire(&frame[..BYTES])
                .and_then(VfsLibraryReadRoute::detached_deadline_ns),
            Some(END_NS)
        );
        for len in [0, 2, 95, 96, 128, 256, 640, BYTES - 1, BYTES + 1] {
            assert_eq!(
                VfsLibraryReadRoute::from_wire(&frame[..len]),
                None,
                "length={len}"
            );
        }
        frame[2..4].copy_from_slice(&VFS_IPC_OP_OPENAT.to_ne_bytes());
        assert_eq!(VfsLibraryReadRoute::from_wire(&frame[..BYTES]), None);
    }

    #[test]
    fn detached_warm_cannot_be_confused_with_cold_or_legacy() {
        use VfsColdLibraryReadError::{Expired, Invalid};
        let mut request = VfsIpcRequest {
            op: VFS_IPC_OP_LIBRARY_READ,
            arg2: 13,
            arg3: VFS_LIBRARY_READ_DETACHED_WARM,
            ..Default::default()
        };
        assert_eq!(decode_vfs_detached_warm_deadline(&request, 12), Ok(13));
        assert_eq!(decode_vfs_detached_warm_deadline(&request, 13), Err(Expired));
        assert_eq!(decode_vfs_cold_library_identity(&request, 12), Err(Invalid));
        request.payload_len = 1;
        assert_eq!(decode_vfs_detached_warm_deadline(&request, 13), Err(Invalid));
        request.payload_len = 0;
        request.arg3 = 0;
        assert_eq!(decode_vfs_detached_warm_deadline(&request, 12), Err(Invalid));
        request.arg3 = VFS_LIBRARY_READ_DETACHED_WARM;
        request.arg2 = 0;
        assert_eq!(decode_vfs_detached_warm_deadline(&request, 0), Err(Invalid));
    }

    #[test]
    fn cold_identity_is_exact_little_endian_and_keeps_error_order() {
        use VfsColdLibraryReadError::{Expired, Invalid};
        let identity = VfsFileIdentityWire {
            volume: 1,
            object: 0x1122_3344_5566_7788,
            generation: 3,
            storage_epoch: 4,
            mount_generation: 5,
            len: 4096,
            flags: VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME | VFS_FILE_IDENTITY_FLAG_DEMAND_MAP,
        };
        let mut request = VfsIpcRequest {
            op: VFS_IPC_OP_LIBRARY_READ,
            arg2: 7,
            payload_len: 56,
            ..Default::default()
        };
        let mut payload = [0_u8; 56];
        payload[0] = 1;
        payload[8..16].copy_from_slice(&[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        payload[16] = 3;
        payload[24] = 4;
        payload[32] = 5;
        payload[41] = 16;
        payload[48..56].copy_from_slice(&identity.flags.to_le_bytes());
        request.payload[..56].copy_from_slice(&payload);
        request.payload[56] = 0xff; // unused storage, not part of the payload
        assert_eq!(decode_vfs_cold_library_identity(&request, 6), Ok(identity));
        assert_eq!(decode_vfs_cold_library_identity(&request, 7), Err(Expired));
        for invalid_len in [0, 55, 57, u32::MAX] {
            request.payload_len = invalid_len;
            assert_eq!(decode_vfs_cold_library_identity(&request, 7), Err(Invalid));
        }
        request.payload_len = 56;
        request.arg3 = 1;
        assert_eq!(decode_vfs_cold_library_identity(&request, 7), Err(Invalid));
        request.arg3 = 0;
        request.arg2 = 0;
        assert_eq!(decode_vfs_cold_library_identity(&request, 7), Err(Invalid));
        request.arg2 = 7;
        for flags in [
            VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
            VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME | VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
            VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME | (1 << 63),
        ] {
            request.payload[48..56].copy_from_slice(&flags.to_le_bytes());
            assert_eq!(decode_vfs_cold_library_identity(&request, 6), Err(Invalid));
            assert_eq!(decode_vfs_cold_library_identity(&request, 7), Err(Expired));
        }
        request.payload[48..56]
            .copy_from_slice(&VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME.to_le_bytes());
        assert_eq!(
            decode_vfs_cold_library_identity(&request, 6),
            Ok(VfsFileIdentityWire {
                flags: VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
                ..identity
            })
        );
    }
}
