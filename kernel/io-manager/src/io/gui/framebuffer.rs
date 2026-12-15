// RING3-MIGRATION-REFERENCE START: display-present-substrate exception:
// uiserver owns framebuffer damage policy and presentation scheduling. Ring0
// keeps only the validated scanout geometry of the installed DVM framebuffer;
// pixels reach the scanout through the DVM display publish path, never through
// a ring0 drawing surface.
use boot_protocol::FramebufferInfo;

pub(crate) const MAX_FRAMEBUFFER_WIDTH: usize = 7680;
pub(crate) const MAX_FRAMEBUFFER_HEIGHT: usize = 4320;

/// Validated geometry of the installed scanout framebuffer.
#[derive(Clone, Copy)]
pub(crate) struct Framebuffer {
    width: usize,
    height: usize,
    stride_bytes: usize,
    bpp: usize,
}

impl Framebuffer {
    pub(crate) fn width(&self) -> usize {
        self.width
    }

    pub(crate) fn height(&self) -> usize {
        self.height
    }

    pub(crate) fn stride_bytes(&self) -> usize {
        self.stride_bytes
    }

    pub(crate) fn bytes_per_pixel(&self) -> usize {
        self.bpp
    }
}

/// Derives the scanout geometry from an already validated registration.
///
/// `None` means the row pitch overflows; the caller rejects the registration
/// instead of installing a provider with unusable geometry.
pub(crate) fn build_framebuffer(src: FramebufferInfo) -> Option<Framebuffer> {
    let bpp = src.bytes_per_pixel as usize;
    let stride_bytes = (src.stride as usize).checked_mul(bpp)?;
    Some(Framebuffer {
        width: src.width as usize,
        height: src.height as usize,
        stride_bytes,
        bpp,
    })
}
// RING3-MIGRATION-REFERENCE END: uiserver-owned framebuffer substrate exception.
