// SPDX-License-Identifier: MIT
//! Application GPU render transport records (`gpud` <-> DVM render worker).
//!
//! This is the control plane of the `shared` GPU tier. Each record is one fixed
//! 128-byte, little-endian, canonical message. Submit payload bytes travel in a
//! separate bounded data slot and are never interpreted here; this module checks
//! only the envelope. A record is not authority: it must be bound to an
//! authenticated provider generation and a context that `gpud` admitted.
//!
//! The vocabulary follows virtio-gpu (capset ids, blob resources, fences with a
//! ring index) so an unmodified Mesa guest driver sees the semantics it expects.
//! The compositor class is deliberately unrepresentable: an application context
//! can only be `Background` or `Interactive`, so no application record can claim
//! the display relay's priority.

use crate::app_buffer::{
    DVM_APP_BUFFER_APERTURE_BYTES, DVM_APP_BUFFER_FORMAT_ARGB8888,
    DVM_APP_BUFFER_FORMAT_XRGB8888, DVM_APP_BUFFER_MAX_DIMENSION, DVM_APP_BUFFER_PAGE_BYTES,
};

pub const DVM_GPU_CTX_RECORD_BYTES: usize = 128;
pub const DVM_GPU_CTX_MAGIC: [u8; 8] = *b"RSGPUR01";
pub const DVM_GPU_CTX_VERSION: u32 = 1;

/// virtio-gpu capset ids (`include/uapi/linux/virtio_gpu.h`). Only capsets this
/// platform deliberately enables are admitted; virgl and gfxstream are not.
pub const DVM_GPU_CTX_CAPSET_VENUS: u32 = 4;
pub const DVM_GPU_CTX_CAPSET_DRM: u32 = 6;
pub const DVM_GPU_CTX_ADMITTED_CAPSET_MASK: u64 =
    (1 << DVM_GPU_CTX_CAPSET_VENUS) | (1 << DVM_GPU_CTX_CAPSET_DRM);

/// Mesa's amdgpu native-context winsys requests 64 rings (ring 0 is CPU jobs, then
/// one per hardware queue) and asserts it never needs more.
pub const DVM_GPU_CTX_MAX_RINGS: u32 = 64;
pub const DVM_GPU_CTX_MAX_SUBMIT_PAYLOAD_BYTES: u32 = 4 * 1024 * 1024;
pub const DVM_GPU_CTX_MAX_SUBMIT_RESOURCES: u32 = 256;
pub const DVM_GPU_CTX_DATA_SLOTS: u32 = 64;
/// Largest GPU-private resource. It lives only in the DVM, so it is bounded by
/// policy rather than by the aperture.
pub const DVM_GPU_CTX_MAX_PRIVATE_BYTES: u64 = 1024 * 1024 * 1024;
/// Same ceiling devmgrd applies to one app buffer.
pub const DVM_GPU_CTX_MAX_SURFACE_BYTES: u64 = 64 * 1024 * 1024;

pub const DVM_GPU_CTX_OP_PROVIDER_INFO: u16 = 1;
pub const DVM_GPU_CTX_OP_CTX_CREATE: u16 = 2;
pub const DVM_GPU_CTX_OP_CTX_DESTROY: u16 = 3;
pub const DVM_GPU_CTX_OP_RESOURCE_CREATE: u16 = 4;
pub const DVM_GPU_CTX_OP_RESOURCE_DESTROY: u16 = 5;
pub const DVM_GPU_CTX_OP_SUBMIT: u16 = 6;
pub const DVM_GPU_CTX_OP_FENCE_COMPLETE: u16 = 7;
pub const DVM_GPU_CTX_OP_CTX_LOST: u16 = 8;

/// `ProviderInfo.flags`: the provider renders on the CPU. `gpud` must refuse it
/// outside a test profile and must never report its output as GPU evidence.
pub const DVM_GPU_CTX_PROVIDER_SOFTWARE_TEST: u32 = 1;

pub const DVM_GPU_CTX_STATUS_OK: u32 = 0;
pub const DVM_GPU_CTX_STATUS_DEVICE_LOST: u32 = 1;
pub const DVM_GPU_CTX_STATUS_TIMEOUT: u32 = 2;
pub const DVM_GPU_CTX_STATUS_FAULT: u32 = 3;
pub const DVM_GPU_CTX_STATUS_INVALID: u32 = 4;

pub const DVM_GPU_CTX_LOSS_WORKER_EXIT: u32 = 1;
pub const DVM_GPU_CTX_LOSS_HANG: u32 = 2;
pub const DVM_GPU_CTX_LOSS_FAULT: u32 = 3;
pub const DVM_GPU_CTX_LOSS_PROVIDER_RESET: u32 = 4;
pub const DVM_GPU_CTX_LOSS_POLICY: u32 = 5;

/// Scheduling class of an application context. There is intentionally no
/// compositor variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum GpuCtxPriority {
    Background = 1,
    Interactive = 2,
}

impl GpuCtxPriority {
    fn from_wire(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Background),
            2 => Some(Self::Interactive),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum GpuCtxResourceKind {
    /// Lives only in the DVM; RustOS holds the id. Does not touch the aperture.
    GpuPrivate = 1,
    /// CPU-visible blob backed by an aperture range.
    CpuVisible = 2,
    /// Exportable window buffer backed by an aperture range, linear ARGB/XRGB.
    Surface = 3,
}

impl GpuCtxResourceKind {
    fn from_wire(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::GpuPrivate),
            2 => Some(Self::CpuVisible),
            3 => Some(Self::Surface),
            _ => None,
        }
    }
}

/// Identity every context-scoped record carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GpuCtxContext {
    pub provider_generation: u64,
    pub context_id: u64,
    pub context_epoch: u32,
}

impl GpuCtxContext {
    fn is_valid(self) -> bool {
        self.provider_generation != 0 && self.context_id != 0 && self.context_epoch != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GpuCtxSurface {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GpuCtxResource {
    pub resource_id: u64,
    pub kind: GpuCtxResourceKind,
    pub size_bytes: u64,
    /// Offset in the app-buffer aperture; zero for `GpuPrivate`.
    pub aperture_offset: u64,
    /// Present exactly when `kind == Surface`.
    pub surface: Option<GpuCtxSurface>,
}

impl GpuCtxResource {
    fn is_valid(self) -> bool {
        if self.resource_id == 0 || self.size_bytes == 0 {
            return false;
        }
        match self.kind {
            GpuCtxResourceKind::GpuPrivate => {
                self.aperture_offset == 0
                    && self.surface.is_none()
                    && self.size_bytes <= DVM_GPU_CTX_MAX_PRIVATE_BYTES
            }
            GpuCtxResourceKind::CpuVisible => {
                self.surface.is_none() && self.aperture_range_ok(DVM_APP_BUFFER_APERTURE_BYTES)
            }
            GpuCtxResourceKind::Surface => {
                let Some(surface) = self.surface else {
                    return false;
                };
                let Some(row) = surface.width.checked_mul(4) else {
                    return false;
                };
                let Some(image) = u64::from(surface.stride).checked_mul(u64::from(surface.height))
                else {
                    return false;
                };
                self.aperture_range_ok(DVM_GPU_CTX_MAX_SURFACE_BYTES)
                    && surface.width != 0
                    && surface.width <= DVM_APP_BUFFER_MAX_DIMENSION
                    && surface.height != 0
                    && surface.height <= DVM_APP_BUFFER_MAX_DIMENSION
                    && surface.stride >= row
                    && surface.stride.is_multiple_of(4)
                    && image <= self.size_bytes
                    && matches!(
                        surface.format,
                        DVM_APP_BUFFER_FORMAT_XRGB8888 | DVM_APP_BUFFER_FORMAT_ARGB8888
                    )
            }
        }
    }

    fn aperture_range_ok(self, max_bytes: u64) -> bool {
        let Some(end) = self.aperture_offset.checked_add(self.size_bytes) else {
            return false;
        };
        self.aperture_offset.is_multiple_of(DVM_APP_BUFFER_PAGE_BYTES)
            && self.size_bytes.is_multiple_of(DVM_APP_BUFFER_PAGE_BYTES)
            && self.size_bytes <= max_bytes
            && end <= DVM_APP_BUFFER_APERTURE_BYTES
    }
}

/// One submission envelope. `payload_bytes` of command stream and
/// `resource_count` resource ids sit in data slot `slot`; neither is read here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GpuCtxSubmit {
    /// Admission ticket minted by `gpud`; the DVM echoes it on completion.
    pub ticket: u64,
    pub fence_id: u64,
    /// Ticket of an earlier submission of the same context that must complete
    /// first (an in-fence), or 0.
    pub wait_ticket: u64,
    pub payload_bytes: u32,
    pub resource_count: u32,
    pub ring_idx: u32,
    pub slot: u32,
}

impl GpuCtxSubmit {
    fn is_valid(self) -> bool {
        self.ticket != 0
            && self.fence_id != 0
            && self.wait_ticket != self.ticket
            && self.payload_bytes != 0
            && self.payload_bytes <= DVM_GPU_CTX_MAX_SUBMIT_PAYLOAD_BYTES
            && self.resource_count <= DVM_GPU_CTX_MAX_SUBMIT_RESOURCES
            && self.ring_idx < DVM_GPU_CTX_MAX_RINGS
            && self.slot < DVM_GPU_CTX_DATA_SLOTS
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpuCtxMessage {
    /// DVM -> host, once per provider generation.
    ProviderInfo {
        provider_generation: u64,
        capset_mask: u64,
        max_contexts: u32,
        max_rings: u32,
        flags: u32,
    },
    CtxCreate {
        ctx: GpuCtxContext,
        capset: u32,
        priority: GpuCtxPriority,
        rings: u32,
        /// Defense in depth only; the authoritative budget is `gpud`'s.
        memory_budget_bytes: u64,
    },
    CtxDestroy {
        ctx: GpuCtxContext,
    },
    ResourceCreate {
        ctx: GpuCtxContext,
        resource: GpuCtxResource,
    },
    ResourceDestroy {
        ctx: GpuCtxContext,
        resource_id: u64,
    },
    Submit {
        ctx: GpuCtxContext,
        submit: GpuCtxSubmit,
    },
    /// DVM -> host. Completion is only ever reported by the provider.
    FenceComplete {
        ctx: GpuCtxContext,
        ring_idx: u32,
        status: u32,
        fence_id: u64,
        ticket: u64,
        /// Provider-measured GPU time for accounting; a hint, never authority.
        gpu_time_ns: u64,
    },
    /// DVM -> host. Every unfinished submission of the context is lost.
    CtxLost {
        ctx: GpuCtxContext,
        reason: u32,
    },
}

struct Writer {
    bytes: [u8; DVM_GPU_CTX_RECORD_BYTES],
}

impl Writer {
    fn new(op: u16, generation: u64, context_id: u64, epoch: u32) -> Self {
        let mut bytes = [0; DVM_GPU_CTX_RECORD_BYTES];
        bytes[0..8].copy_from_slice(&DVM_GPU_CTX_MAGIC);
        bytes[8..12].copy_from_slice(&DVM_GPU_CTX_VERSION.to_le_bytes());
        bytes[12..14].copy_from_slice(&op.to_le_bytes());
        bytes[16..24].copy_from_slice(&generation.to_le_bytes());
        bytes[24..32].copy_from_slice(&context_id.to_le_bytes());
        bytes[32..36].copy_from_slice(&epoch.to_le_bytes());
        Self { bytes }
    }
    fn for_ctx(op: u16, ctx: GpuCtxContext) -> Self {
        Self::new(op, ctx.provider_generation, ctx.context_id, ctx.context_epoch)
    }
    fn u32(&mut self, at: usize, value: u32) {
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn u64(&mut self, at: usize, value: u64) {
        self.bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?))
}

fn known_loss(reason: u32) -> bool {
    matches!(
        reason,
        DVM_GPU_CTX_LOSS_WORKER_EXIT
            | DVM_GPU_CTX_LOSS_HANG
            | DVM_GPU_CTX_LOSS_FAULT
            | DVM_GPU_CTX_LOSS_PROVIDER_RESET
            | DVM_GPU_CTX_LOSS_POLICY
    )
}

fn known_status(status: u32) -> bool {
    status <= DVM_GPU_CTX_STATUS_INVALID
}

impl GpuCtxMessage {
    pub fn is_valid(self) -> bool {
        match self {
            Self::ProviderInfo {
                provider_generation,
                capset_mask,
                max_contexts,
                max_rings,
                flags,
            } => {
                provider_generation != 0
                    && capset_mask != 0
                    && capset_mask & !DVM_GPU_CTX_ADMITTED_CAPSET_MASK == 0
                    && max_contexts != 0
                    && max_rings != 0
                    && max_rings <= DVM_GPU_CTX_MAX_RINGS
                    && flags & !DVM_GPU_CTX_PROVIDER_SOFTWARE_TEST == 0
            }
            Self::CtxCreate { ctx, capset, rings, .. } => {
                ctx.is_valid()
                    && capset < 64
                    && (1u64 << capset) & DVM_GPU_CTX_ADMITTED_CAPSET_MASK != 0
                    && rings != 0
                    && rings <= DVM_GPU_CTX_MAX_RINGS
            }
            Self::CtxDestroy { ctx } => ctx.is_valid(),
            Self::ResourceCreate { ctx, resource } => ctx.is_valid() && resource.is_valid(),
            Self::ResourceDestroy { ctx, resource_id } => ctx.is_valid() && resource_id != 0,
            Self::Submit { ctx, submit } => ctx.is_valid() && submit.is_valid(),
            Self::FenceComplete {
                ctx,
                ring_idx,
                status,
                fence_id,
                ticket,
                ..
            } => {
                ctx.is_valid()
                    && ring_idx < DVM_GPU_CTX_MAX_RINGS
                    && known_status(status)
                    && fence_id != 0
                    && ticket != 0
            }
            Self::CtxLost { ctx, reason } => ctx.is_valid() && known_loss(reason),
        }
    }

    /// Canonical encoding; `None` for any message that is not valid.
    pub fn encode(self) -> Option<[u8; DVM_GPU_CTX_RECORD_BYTES]> {
        if !self.is_valid() {
            return None;
        }
        let w = match self {
            Self::ProviderInfo {
                provider_generation,
                capset_mask,
                max_contexts,
                max_rings,
                flags,
            } => {
                let mut w = Writer::new(DVM_GPU_CTX_OP_PROVIDER_INFO, provider_generation, 0, 0);
                w.u64(40, capset_mask);
                w.u32(48, max_contexts);
                w.u32(52, max_rings);
                w.u32(56, flags);
                w
            }
            Self::CtxCreate {
                ctx,
                capset,
                priority,
                rings,
                memory_budget_bytes,
            } => {
                let mut w = Writer::for_ctx(DVM_GPU_CTX_OP_CTX_CREATE, ctx);
                w.u32(40, capset);
                w.u32(44, priority as u32);
                w.u32(48, rings);
                w.u64(56, memory_budget_bytes);
                w
            }
            Self::CtxDestroy { ctx } => Writer::for_ctx(DVM_GPU_CTX_OP_CTX_DESTROY, ctx),
            Self::ResourceCreate { ctx, resource } => {
                let mut w = Writer::for_ctx(DVM_GPU_CTX_OP_RESOURCE_CREATE, ctx);
                w.u64(40, resource.resource_id);
                w.u32(48, resource.kind as u32);
                w.u64(56, resource.size_bytes);
                w.u64(64, resource.aperture_offset);
                if let Some(surface) = resource.surface {
                    w.u32(72, surface.width);
                    w.u32(76, surface.height);
                    w.u32(80, surface.stride);
                    w.u32(84, surface.format);
                }
                w
            }
            Self::ResourceDestroy { ctx, resource_id } => {
                let mut w = Writer::for_ctx(DVM_GPU_CTX_OP_RESOURCE_DESTROY, ctx);
                w.u64(40, resource_id);
                w
            }
            Self::Submit { ctx, submit } => {
                let mut w = Writer::for_ctx(DVM_GPU_CTX_OP_SUBMIT, ctx);
                w.u64(40, submit.ticket);
                w.u64(48, submit.fence_id);
                w.u64(56, submit.wait_ticket);
                w.u32(64, submit.payload_bytes);
                w.u32(68, submit.resource_count);
                w.u32(72, submit.ring_idx);
                w.u32(76, submit.slot);
                w
            }
            Self::FenceComplete {
                ctx,
                ring_idx,
                status,
                fence_id,
                ticket,
                gpu_time_ns,
            } => {
                let mut w = Writer::for_ctx(DVM_GPU_CTX_OP_FENCE_COMPLETE, ctx);
                w.u32(40, ring_idx);
                w.u32(44, status);
                w.u64(48, fence_id);
                w.u64(56, ticket);
                w.u64(64, gpu_time_ns);
                w
            }
            Self::CtxLost { ctx, reason } => {
                let mut w = Writer::for_ctx(DVM_GPU_CTX_OP_CTX_LOST, ctx);
                w.u32(40, reason);
                w
            }
        };
        Some(w.bytes)
    }

    /// Decode and require the record to be exactly the canonical encoding of the
    /// message it describes, so unused bytes cannot carry a covert channel or a
    /// field a later version might interpret.
    pub fn decode(bytes: &[u8; DVM_GPU_CTX_RECORD_BYTES]) -> Option<Self> {
        if bytes[0..8] != DVM_GPU_CTX_MAGIC || u32_at(bytes, 8)? != DVM_GPU_CTX_VERSION {
            return None;
        }
        let generation = u64_at(bytes, 16)?;
        let ctx = GpuCtxContext {
            provider_generation: generation,
            context_id: u64_at(bytes, 24)?,
            context_epoch: u32_at(bytes, 32)?,
        };
        let message = match u16_at(bytes, 12)? {
            DVM_GPU_CTX_OP_PROVIDER_INFO => Self::ProviderInfo {
                provider_generation: generation,
                capset_mask: u64_at(bytes, 40)?,
                max_contexts: u32_at(bytes, 48)?,
                max_rings: u32_at(bytes, 52)?,
                flags: u32_at(bytes, 56)?,
            },
            DVM_GPU_CTX_OP_CTX_CREATE => Self::CtxCreate {
                ctx,
                capset: u32_at(bytes, 40)?,
                priority: GpuCtxPriority::from_wire(u32_at(bytes, 44)?)?,
                rings: u32_at(bytes, 48)?,
                memory_budget_bytes: u64_at(bytes, 56)?,
            },
            DVM_GPU_CTX_OP_CTX_DESTROY => Self::CtxDestroy { ctx },
            DVM_GPU_CTX_OP_RESOURCE_CREATE => {
                let kind = GpuCtxResourceKind::from_wire(u32_at(bytes, 48)?)?;
                let surface = (kind == GpuCtxResourceKind::Surface).then(|| GpuCtxSurface {
                    width: u32_at(bytes, 72).unwrap_or(0),
                    height: u32_at(bytes, 76).unwrap_or(0),
                    stride: u32_at(bytes, 80).unwrap_or(0),
                    format: u32_at(bytes, 84).unwrap_or(0),
                });
                Self::ResourceCreate {
                    ctx,
                    resource: GpuCtxResource {
                        resource_id: u64_at(bytes, 40)?,
                        kind,
                        size_bytes: u64_at(bytes, 56)?,
                        aperture_offset: u64_at(bytes, 64)?,
                        surface,
                    },
                }
            }
            DVM_GPU_CTX_OP_RESOURCE_DESTROY => Self::ResourceDestroy {
                ctx,
                resource_id: u64_at(bytes, 40)?,
            },
            DVM_GPU_CTX_OP_SUBMIT => Self::Submit {
                ctx,
                submit: GpuCtxSubmit {
                    ticket: u64_at(bytes, 40)?,
                    fence_id: u64_at(bytes, 48)?,
                    wait_ticket: u64_at(bytes, 56)?,
                    payload_bytes: u32_at(bytes, 64)?,
                    resource_count: u32_at(bytes, 68)?,
                    ring_idx: u32_at(bytes, 72)?,
                    slot: u32_at(bytes, 76)?,
                },
            },
            DVM_GPU_CTX_OP_FENCE_COMPLETE => Self::FenceComplete {
                ctx,
                ring_idx: u32_at(bytes, 40)?,
                status: u32_at(bytes, 44)?,
                fence_id: u64_at(bytes, 48)?,
                ticket: u64_at(bytes, 56)?,
                gpu_time_ns: u64_at(bytes, 64)?,
            },
            DVM_GPU_CTX_OP_CTX_LOST => Self::CtxLost {
                ctx,
                reason: u32_at(bytes, 40)?,
            },
            _ => return None,
        };
        (message.encode()? == *bytes).then_some(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: GpuCtxContext = GpuCtxContext {
        provider_generation: 3,
        context_id: 9,
        context_epoch: 1,
    };

    fn surface_resource() -> GpuCtxResource {
        GpuCtxResource {
            resource_id: 5,
            kind: GpuCtxResourceKind::Surface,
            size_bytes: 8192,
            aperture_offset: 4096,
            surface: Some(GpuCtxSurface {
                width: 32,
                height: 32,
                stride: 128,
                format: DVM_APP_BUFFER_FORMAT_ARGB8888,
            }),
        }
    }

    fn submit() -> GpuCtxSubmit {
        GpuCtxSubmit {
            ticket: 11,
            fence_id: 12,
            wait_ticket: 0,
            payload_bytes: 4096,
            resource_count: 2,
            ring_idx: 1,
            slot: 3,
        }
    }

    fn every_message() -> [GpuCtxMessage; 9] {
        [
            GpuCtxMessage::ProviderInfo {
                provider_generation: 3,
                capset_mask: DVM_GPU_CTX_ADMITTED_CAPSET_MASK,
                max_contexts: 16,
                max_rings: 4,
                flags: DVM_GPU_CTX_PROVIDER_SOFTWARE_TEST,
            },
            GpuCtxMessage::CtxCreate {
                ctx: CTX,
                capset: DVM_GPU_CTX_CAPSET_DRM,
                priority: GpuCtxPriority::Interactive,
                rings: 2,
                memory_budget_bytes: 1 << 30,
            },
            GpuCtxMessage::CtxDestroy { ctx: CTX },
            GpuCtxMessage::ResourceCreate {
                ctx: CTX,
                resource: surface_resource(),
            },
            GpuCtxMessage::ResourceCreate {
                ctx: CTX,
                resource: GpuCtxResource {
                    resource_id: 6,
                    kind: GpuCtxResourceKind::GpuPrivate,
                    size_bytes: 1 << 20,
                    aperture_offset: 0,
                    surface: None,
                },
            },
            GpuCtxMessage::ResourceDestroy { ctx: CTX, resource_id: 5 },
            GpuCtxMessage::Submit { ctx: CTX, submit: submit() },
            GpuCtxMessage::FenceComplete {
                ctx: CTX,
                ring_idx: 1,
                status: DVM_GPU_CTX_STATUS_OK,
                fence_id: 12,
                ticket: 11,
                gpu_time_ns: 1_000,
            },
            GpuCtxMessage::CtxLost {
                ctx: CTX,
                reason: DVM_GPU_CTX_LOSS_HANG,
            },
        ]
    }

    #[test]
    fn every_message_round_trips_canonically() {
        for message in every_message() {
            let bytes = message.encode().expect("valid message encodes");
            assert_eq!(GpuCtxMessage::decode(&bytes), Some(message));
        }
    }

    #[test]
    fn nonzero_unused_bytes_are_rejected() {
        for message in every_message() {
            let bytes = message.encode().unwrap();
            // Reserved header bytes and the tail of the body are never used.
            for at in [14usize, 15, 36, 37, 39, 120, 127] {
                let mut dirty = bytes;
                dirty[at] = 1;
                assert_eq!(GpuCtxMessage::decode(&dirty), None, "{message:?} at {at}");
            }
        }
    }

    #[test]
    fn wrong_magic_version_or_op_is_rejected() {
        let good = every_message()[1].encode().unwrap();
        let mut bad = good;
        bad[0] ^= 1;
        assert_eq!(GpuCtxMessage::decode(&bad), None);
        let mut bad = good;
        bad[8] = 2;
        assert_eq!(GpuCtxMessage::decode(&bad), None);
        let mut bad = good;
        bad[12] = 0xff;
        assert_eq!(GpuCtxMessage::decode(&bad), None);
    }

    #[test]
    fn only_admitted_capsets_and_application_priorities_exist() {
        let create = |capset| GpuCtxMessage::CtxCreate {
            ctx: CTX,
            capset,
            priority: GpuCtxPriority::Background,
            rings: 1,
            memory_budget_bytes: 0,
        };
        assert!(create(DVM_GPU_CTX_CAPSET_VENUS).is_valid());
        assert!(create(DVM_GPU_CTX_CAPSET_DRM).is_valid());
        for capset in [0, 1, 2, 3, 5, 7, 63, 64, 200] {
            assert!(!create(capset).is_valid(), "capset {capset}");
        }
        let mut bytes = create(DVM_GPU_CTX_CAPSET_DRM).encode().unwrap();
        for priority in [0u32, 3, 4, u32::MAX] {
            bytes[44..48].copy_from_slice(&priority.to_le_bytes());
            assert_eq!(GpuCtxMessage::decode(&bytes), None, "priority {priority}");
        }
    }

    #[test]
    fn context_scoped_records_need_a_full_identity() {
        for field in 0..3 {
            let mut ctx = CTX;
            match field {
                0 => ctx.provider_generation = 0,
                1 => ctx.context_id = 0,
                _ => ctx.context_epoch = 0,
            }
            assert!(!GpuCtxMessage::CtxDestroy { ctx }.is_valid(), "field {field}");
        }
    }

    #[test]
    fn provider_info_is_limited_to_admitted_capsets_and_known_flags() {
        let info = |mask, flags| GpuCtxMessage::ProviderInfo {
            provider_generation: 1,
            capset_mask: mask,
            max_contexts: 4,
            max_rings: 2,
            flags,
        };
        assert!(info(1 << DVM_GPU_CTX_CAPSET_DRM, 0).is_valid());
        assert!(!info(0, 0).is_valid());
        assert!(!info(1 << 1, 0).is_valid(), "virgl is not admitted");
        assert!(!info(DVM_GPU_CTX_ADMITTED_CAPSET_MASK | (1 << 5), 0).is_valid());
        assert!(!info(DVM_GPU_CTX_ADMITTED_CAPSET_MASK, 2).is_valid());
        // ProviderInfo is not context scoped.
        let mut bytes = info(DVM_GPU_CTX_ADMITTED_CAPSET_MASK, 0).encode().unwrap();
        bytes[24] = 1;
        assert_eq!(GpuCtxMessage::decode(&bytes), None);
    }

    #[test]
    fn resource_kinds_enforce_their_own_geometry() {
        let create = |resource| GpuCtxMessage::ResourceCreate { ctx: CTX, resource };
        let private = |offset, size| GpuCtxResource {
            resource_id: 1,
            kind: GpuCtxResourceKind::GpuPrivate,
            size_bytes: size,
            aperture_offset: offset,
            surface: None,
        };
        assert!(create(private(0, 4096)).is_valid());
        assert!(!create(private(4096, 4096)).is_valid(), "private never uses the aperture");
        assert!(!create(private(0, DVM_GPU_CTX_MAX_PRIVATE_BYTES + 1)).is_valid());

        let visible = |offset, size| GpuCtxResource {
            resource_id: 1,
            kind: GpuCtxResourceKind::CpuVisible,
            size_bytes: size,
            aperture_offset: offset,
            surface: None,
        };
        assert!(create(visible(4096, 8192)).is_valid());
        assert!(!create(visible(1, 4096)).is_valid(), "unaligned offset");
        assert!(!create(visible(0, 100)).is_valid(), "unaligned length");
        assert!(!create(visible(DVM_APP_BUFFER_APERTURE_BYTES, 4096)).is_valid(), "past end");
        assert!(!create(visible(u64::MAX - 4095, 4096)).is_valid(), "overflow");

        let mut surface = surface_resource();
        assert!(create(surface).is_valid());
        surface.surface.as_mut().unwrap().stride = 64;
        assert!(!create(surface).is_valid(), "stride below one row");
        surface = surface_resource();
        surface.surface.as_mut().unwrap().format = 0;
        assert!(!create(surface).is_valid(), "unsupported format");
        surface = surface_resource();
        surface.surface = None;
        assert!(!create(surface).is_valid(), "surface needs geometry");
        surface = surface_resource();
        surface.size_bytes = 4096;
        surface.surface.as_mut().unwrap().height = 64;
        assert!(!create(surface).is_valid(), "image larger than the range");
        let mut with_geometry = visible(4096, 4096);
        with_geometry.surface = Some(surface_resource().surface.unwrap());
        assert!(!create(with_geometry).is_valid(), "only surfaces carry geometry");
    }

    #[test]
    fn submit_envelope_is_bounded() {
        let ok = |s: GpuCtxSubmit| GpuCtxMessage::Submit { ctx: CTX, submit: s }.is_valid();
        assert!(ok(submit()));
        let mut s = submit();
        s.payload_bytes = 0;
        assert!(!ok(s));
        s = submit();
        s.payload_bytes = DVM_GPU_CTX_MAX_SUBMIT_PAYLOAD_BYTES + 1;
        assert!(!ok(s));
        s = submit();
        s.resource_count = DVM_GPU_CTX_MAX_SUBMIT_RESOURCES + 1;
        assert!(!ok(s));
        s = submit();
        s.ring_idx = DVM_GPU_CTX_MAX_RINGS;
        assert!(!ok(s));
        s = submit();
        s.slot = DVM_GPU_CTX_DATA_SLOTS;
        assert!(!ok(s));
        s = submit();
        s.ticket = 0;
        assert!(!ok(s));
        s = submit();
        s.fence_id = 0;
        assert!(!ok(s), "every submission has a fence the provider must signal");
        s = submit();
        s.wait_ticket = s.ticket;
        assert!(!ok(s), "a submission cannot wait on itself");
    }

    #[test]
    fn completion_and_loss_use_known_codes_only() {
        let complete = |status| GpuCtxMessage::FenceComplete {
            ctx: CTX,
            ring_idx: 0,
            status,
            fence_id: 1,
            ticket: 1,
            gpu_time_ns: 0,
        };
        for status in 0..=DVM_GPU_CTX_STATUS_INVALID {
            assert!(complete(status).is_valid());
        }
        assert!(!complete(DVM_GPU_CTX_STATUS_INVALID + 1).is_valid());
        let lost = |reason| GpuCtxMessage::CtxLost { ctx: CTX, reason }.is_valid();
        assert!(!lost(0));
        assert!(lost(DVM_GPU_CTX_LOSS_POLICY));
        assert!(!lost(DVM_GPU_CTX_LOSS_POLICY + 1));
    }
}
