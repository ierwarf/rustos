/* SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note */
/*
 * RustOS GPU pool: ABI shared by the share module (rustos_dvm_gpu_share), the
 * test-only pool simulator (rustos_gpu_pool_sim) and the render worker
 * (rustos-dvm-gpu-rpc). The RSDVMGR1 wire contract these constants mirror is
 * libs/driver-domain-protocol/src/gpu_pool.rs; the numbers below are pinned
 * to it by the _Static_asserts in the worker.
 *
 * This header is included by kernel modules and by userspace, so it uses only
 * <linux/types.h> and <linux/ioctl.h>.
 */
#ifndef RUSTOS_DVM_GPU_POOL_ABI_H
#define RUSTOS_DVM_GPU_POOL_ABI_H

#include <linux/ioctl.h>
#include <linux/types.h>

/* ---- pool geometry (gpu_pool.rs) --------------------------------------- */

#define RUSTOS_GPU_POOL_PAGE_BYTES 4096ULL
#define RUSTOS_GPU_POOL_EXTENT_BYTES 16U
/* One extent list lives in one 1 MiB heap slot. */
#define RUSTOS_GPU_POOL_MAX_EXTENTS (1048576U / RUSTOS_GPU_POOL_EXTENT_BYTES)
#define RUSTOS_GPU_POOL_MAX_BO_BYTES (256ULL * 1024ULL * 1024ULL)
#define RUSTOS_GPU_POOL_MIN_BYTES (4ULL * 1024ULL * 1024ULL)
#define RUSTOS_GPU_POOL_MAX_BYTES (64ULL * 1024ULL * 1024ULL * 1024ULL)
#define RUSTOS_GPU_POOL_CACHE_WB 0U
#define RUSTOS_GPU_POOL_CACHE_WC 1U

/* ---- /dev/rustos_gpu_share --------------------------------------------- */

#define RUSTOS_GPU_SHARE_NAME "rustos_gpu_share"
#define RUSTOS_GPU_SHARE_PATH "/dev/rustos_gpu_share"

/* One extent as written to the reply list: `pfn` is the page frame number in
 * the RustOS window's address space (RustOS physical address >> 12), `pages`
 * the run length. 16 bytes, no pointers. */
struct rustos_gpu_share_extent {
	__u64 pfn;
	__u64 pages;
};

/* The pool as the DVM kernel sees it. `rustos_gpa` is where RustOS maps the
 * same bytes (extent pfns are expressed there); `dvm_gpa` is the DVM
 * physical address of the first pool byte. */
struct rustos_gpu_share_window {
	__u64 rustos_gpa;
	__u64 dvm_gpa;
	__u64 bytes;
	__u32 node;
	__u32 reserved; /* must be zero */
};

/*
 * ATTACH: pin the buffer behind `dmabuf_fd` and report its pages.
 *
 * `generation` is the provider generation the share is created under
 * (1..U32_MAX); the share id is generation-tagged: id >> 32 == generation.
 * `expected_bytes` must equal the dma-buf size. The extent list (pairs in
 * buffer order, adjacent pages coalesced) is written to `extents_ptr`, which
 * holds `extents_cap` records. Any page outside the window refuses the whole
 * attach with -EXDEV and nothing stays pinned.
 */
struct rustos_gpu_share_attach {
	__s32 dmabuf_fd;
	__u32 flags; /* must be zero */
	__u64 generation;
	__u64 expected_bytes;
	__u64 extents_ptr;
	__u32 extents_cap;
	__u32 reserved; /* must be zero */
	/* out */
	__u64 share_id;
	__u64 bytes;
	__u32 extent_count;
	__u32 cache; /* RUSTOS_GPU_POOL_CACHE_* */
};

struct rustos_gpu_share_release {
	__u64 share_id;
	__u64 generation; /* must equal share_id >> 32 */
};

struct rustos_gpu_share_release_generation {
	__u64 generation;
	/* out */
	__u64 released;
};

struct rustos_gpu_share_epoch {
	__u64 epoch; /* RUSTOS_EPOCH header word, non-zero */
	/* out */
	__u64 released; /* shares dropped because the epoch changed */
};

struct rustos_gpu_share_stats {
	__u64 live_shares;
	__u64 live_pages;
	__u64 attaches;
	__u64 releases;
	__u64 refused_attaches;
	__u64 pages_outside_window;
	__u64 node_fallback_pages; /* outside pages that sit on another NUMA node */
	__u64 epoch;
};

#define RUSTOS_GPU_SHARE_IOC_MAGIC 'R'
#define RUSTOS_GPU_SHARE_IOC_SET_WINDOW \
	_IOW(RUSTOS_GPU_SHARE_IOC_MAGIC, 0x80, struct rustos_gpu_share_window)
#define RUSTOS_GPU_SHARE_IOC_ATTACH \
	_IOWR(RUSTOS_GPU_SHARE_IOC_MAGIC, 0x81, struct rustos_gpu_share_attach)
#define RUSTOS_GPU_SHARE_IOC_RELEASE \
	_IOW(RUSTOS_GPU_SHARE_IOC_MAGIC, 0x82, struct rustos_gpu_share_release)
#define RUSTOS_GPU_SHARE_IOC_RELEASE_GENERATION \
	_IOWR(RUSTOS_GPU_SHARE_IOC_MAGIC, 0x83, \
	      struct rustos_gpu_share_release_generation)
#define RUSTOS_GPU_SHARE_IOC_EPOCH \
	_IOWR(RUSTOS_GPU_SHARE_IOC_MAGIC, 0x84, struct rustos_gpu_share_epoch)
#define RUSTOS_GPU_SHARE_IOC_STATS \
	_IOR(RUSTOS_GPU_SHARE_IOC_MAGIC, 0x85, struct rustos_gpu_share_stats)

/* ---- amdgpu UAPI subset (include/uapi/drm/amdgpu_drm.h) ----------------- */

#define RUSTOS_DRM_COMMAND_BASE 0x40U
#define RUSTOS_DRM_AMDGPU_GEM_CREATE 0x00U
#define RUSTOS_DRM_AMDGPU_GEM_MMAP 0x01U

#define RUSTOS_AMDGPU_GEM_DOMAIN_CPU 0x1ULL
#define RUSTOS_AMDGPU_GEM_DOMAIN_GTT 0x2ULL
#define RUSTOS_AMDGPU_GEM_DOMAIN_VRAM 0x4ULL

#define RUSTOS_AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED (1ULL << 0)
#define RUSTOS_AMDGPU_GEM_CREATE_NO_CPU_ACCESS (1ULL << 1)
#define RUSTOS_AMDGPU_GEM_CREATE_CPU_GTT_USWC (1ULL << 2)
#define RUSTOS_AMDGPU_GEM_CREATE_VRAM_CLEARED (1ULL << 3)
#define RUSTOS_AMDGPU_GEM_CREATE_VRAM_CONTIGUOUS (1ULL << 5)
#define RUSTOS_AMDGPU_GEM_CREATE_VM_ALWAYS_VALID (1ULL << 6)
#define RUSTOS_AMDGPU_GEM_CREATE_EXPLICIT_SYNC (1ULL << 7)
#define RUSTOS_AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE (1ULL << 9)
#define RUSTOS_AMDGPU_GEM_CREATE_DISCARDABLE (1ULL << 12)
#define RUSTOS_AMDGPU_GEM_CREATE_GFX12_DCC (1ULL << 16)

/* Flags the worker and the simulator admit. Everything else (SHADOW, KFD
 * MQD, ENCRYPTED, PREEMPTIBLE, COHERENT/UNCACHED/EXT_COHERENT) is refused. */
#define RUSTOS_AMDGPU_GEM_CREATE_ADMITTED_FLAGS \
	(RUSTOS_AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED | \
	 RUSTOS_AMDGPU_GEM_CREATE_NO_CPU_ACCESS | \
	 RUSTOS_AMDGPU_GEM_CREATE_CPU_GTT_USWC | \
	 RUSTOS_AMDGPU_GEM_CREATE_VRAM_CLEARED | \
	 RUSTOS_AMDGPU_GEM_CREATE_VRAM_CONTIGUOUS | \
	 RUSTOS_AMDGPU_GEM_CREATE_VM_ALWAYS_VALID | \
	 RUSTOS_AMDGPU_GEM_CREATE_EXPLICIT_SYNC | \
	 RUSTOS_AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE | \
	 RUSTOS_AMDGPU_GEM_CREATE_DISCARDABLE | \
	 RUSTOS_AMDGPU_GEM_CREATE_GFX12_DCC)

/* union drm_amdgpu_gem_create: in{bo_size, alignment, domains, domain_flags},
 * out{handle, pad}; 32 bytes. */
struct rustos_amdgpu_gem_create {
	__u64 bo_size;
	__u64 alignment;
	__u64 domains;
	__u64 domain_flags;
};

/* union drm_amdgpu_gem_mmap: in{handle, pad}, out{addr_ptr}; 8 bytes. */
struct rustos_amdgpu_gem_mmap {
	__u32 handle;
	__u32 pad;
};

/* ---- pool simulator ioctls (gpu_pool.rs, test images only) -------------- */

#define RUSTOS_SIM_NR_FILL 0x30U
#define RUSTOS_SIM_NR_VERIFY 0x31U
#define RUSTOS_SIM_NR_INFO 0x32U
#define RUSTOS_SIM_NR_RESTART_WORKER 0x33U
#define RUSTOS_SIM_NR_POISON_FREED 0x34U
#define RUSTOS_SIM_NR_FAULT_INJECT 0x35U

struct rustos_sim_fill {
	__u32 handle;
	__u32 pattern;
	__u64 offset;
	__u64 bytes;
};

struct rustos_sim_verify {
	__u32 handle;
	__u32 pattern;
	__u64 offset;
	__u64 bytes;
	__u64 mismatches; /* out */
};

struct rustos_sim_info {
	__u32 handle;
	__u32 pad;
	__u64 pages;           /* out */
	__u64 pages_in_pool;   /* out */
	__u64 node_fallbacks;  /* out, simulator-wide running count */
};

struct rustos_sim_u64 {
	__u64 value; /* RESTART_WORKER reason, POISON_FREED pattern, FAULT_INJECT mode */
};

#ifdef __KERNEL__
/* Exported by rustos_dvm_gpu_share for the simulator: the installed window. */
bool rustos_gpu_share_window(u64 *dvm_gpa, u64 *bytes, int *node);
#endif

#define RUSTOS_SIM_DRIVER_NAME "rustos_gpu_pool_sim"
#define RUSTOS_SIM_DEFAULT_POISON 0xdeadbeefU

#endif /* RUSTOS_DVM_GPU_POOL_ABI_H */
