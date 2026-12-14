use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use alloc::sync::Arc;

static NEXT_PRIME_TOKEN_ID: AtomicU64 = AtomicU64::new(1);

struct VirtgpuPrimeInner {
    token_id: u64,
    provider_generation: u64,
    export_id: u64,
    size_bytes: u64,
    width: u32,
    height: u32,
    stride: u32,
    virgl_format: u32,
    on_release: fn(u64, u64),
}

impl Drop for VirtgpuPrimeInner {
    fn drop(&mut self) {
        (self.on_release)(self.provider_generation, self.export_id);
    }
}

/// Unforgeable kernel capability for an exported DVM `virtio_gpu` DMA-BUF.
///
/// Cloning shares custody of the underlying DVM export slot; dropping the last
/// reference asynchronously retires `(provider_generation, export_id)` on the
/// `RSDVMGR1` channel without sleeping.
#[derive(Clone)]
pub struct VirtgpuPrimeCapability {
    inner: Arc<VirtgpuPrimeInner>,
}

impl fmt::Debug for VirtgpuPrimeCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtgpuPrimeCapability")
            .field("token_id", &self.inner.token_id)
            .field("provider_generation", &self.inner.provider_generation)
            .field("export_id", &self.inner.export_id)
            .field("size_bytes", &self.inner.size_bytes)
            .field("width", &self.inner.width)
            .field("height", &self.inner.height)
            .field("stride", &self.inner.stride)
            .field("virgl_format", &self.inner.virgl_format)
            .finish()
    }
}

impl VirtgpuPrimeCapability {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provider_generation: u64,
        export_id: u64,
        size_bytes: u64,
        width: u32,
        height: u32,
        stride: u32,
        virgl_format: u32,
        on_release: fn(u64, u64),
    ) -> Option<Self> {
        if provider_generation == 0 || export_id == 0 || size_bytes == 0 {
            return None;
        }
        let token_id = NEXT_PRIME_TOKEN_ID.fetch_add(1, Ordering::Relaxed);
        Some(Self {
            inner: Arc::new(VirtgpuPrimeInner {
                token_id: token_id.max(1),
                provider_generation,
                export_id,
                size_bytes,
                width,
                height,
                stride,
                virgl_format,
                on_release,
            }),
        })
    }

    pub fn token_id(&self) -> u64 {
        self.inner.token_id
    }

    pub fn provider_generation(&self) -> u64 {
        self.inner.provider_generation
    }

    pub fn export_id(&self) -> u64 {
        self.inner.export_id
    }

    pub fn size_bytes(&self) -> u64 {
        self.inner.size_bytes
    }

    pub fn width(&self) -> u32 {
        self.inner.width
    }

    pub fn height(&self) -> u32 {
        self.inner.height
    }

    pub fn stride(&self) -> u32 {
        self.inner.stride
    }

    pub fn virgl_format(&self) -> u32 {
        self.inner.virgl_format
    }
}
