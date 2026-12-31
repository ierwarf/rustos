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

/* rustos_gpu_share_attach.flags */
#define RUSTOS_GPU_SHARE_FLAG_WC (1U << 0)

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

/* ---- per-context SPSC rings (gpu_rpc.rs) ------------------------------- */

#define RUSTOS_GPU_RPC_FLAG_CTX_RINGS (1U << 4)
#define RUSTOS_GPU_RPC_OP_CTX_RING_ATTACH 19U
#define RUSTOS_GPU_RPC_OP_CTX_RING_DETACH 20U
#define RUSTOS_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE 21U

#define RUSTOS_GPU_RPC_CTX_RINGS_OFFSET 0x03100000ULL
#define RUSTOS_GPU_RPC_CTX_RING_COUNT 64U
#define RUSTOS_GPU_RPC_CTX_RING_DEPTH 256U
#define RUSTOS_GPU_RPC_CTX_RING_HEADER_BYTES 4096U
#define RUSTOS_GPU_RPC_CTX_RING_STRIDE (128ULL * 1024ULL)
#define RUSTOS_GPU_RPC_CTX_RING_REQ_OFFSET 4096ULL
#define RUSTOS_GPU_RPC_CTX_RING_CMP_OFFSET \
	(RUSTOS_GPU_RPC_CTX_RING_REQ_OFFSET + \
	 (unsigned long long)RUSTOS_GPU_RPC_CTX_RING_DEPTH * 128ULL)

#define RUSTOS_GPU_RPC_CTX_HDR_GENERATION 0x00U
#define RUSTOS_GPU_RPC_CTX_HDR_CONTEXT_ID 0x08U
#define RUSTOS_GPU_RPC_CTX_HDR_STATE 0x0cU
#define RUSTOS_GPU_RPC_CTX_HDR_REQ_PRODUCER 0x40U
#define RUSTOS_GPU_RPC_CTX_HDR_REQ_CONSUMER 0x80U
#define RUSTOS_GPU_RPC_CTX_HDR_CMP_PRODUCER 0xc0U
#define RUSTOS_GPU_RPC_CTX_HDR_CMP_CONSUMER 0x100U
#define RUSTOS_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED 0x140U

#define RUSTOS_GPU_RPC_CTX_RING_STATE_FREE 0U
#define RUSTOS_GPU_RPC_CTX_RING_STATE_ACTIVE 1U
#define RUSTOS_GPU_RPC_CTX_RING_STATE_REVOKED 2U

#define RUSTOS_GPU_RPC_REC_FLAG_INLINE (1U << 0)
#define RUSTOS_GPU_RPC_INLINE_REQ_MAX_BYTES 88U
#define RUSTOS_GPU_RPC_INLINE_CMP_MAX_BYTES 96U

/* ---- amdgpu & syncobj UAPI subset (include/uapi/drm/{amdgpu_,}drm.h) --- */

#define RUSTOS_DRM_COMMAND_BASE 0x40U
#define RUSTOS_DRM_AMDGPU_GEM_CREATE 0x00U
#define RUSTOS_DRM_AMDGPU_GEM_MMAP 0x01U
#define RUSTOS_DRM_AMDGPU_CTX 0x02U
#define RUSTOS_DRM_AMDGPU_BO_LIST 0x03U
#define RUSTOS_DRM_AMDGPU_CS 0x04U
#define RUSTOS_DRM_AMDGPU_INFO 0x05U
#define RUSTOS_DRM_AMDGPU_GEM_METADATA 0x06U
#define RUSTOS_DRM_AMDGPU_GEM_WAIT_IDLE 0x07U
#define RUSTOS_DRM_AMDGPU_GEM_VA 0x08U
#define RUSTOS_DRM_AMDGPU_WAIT_CS 0x09U
#define RUSTOS_DRM_AMDGPU_GEM_OP 0x10U
#define RUSTOS_DRM_AMDGPU_WAIT_FENCES 0x12U
#define RUSTOS_DRM_AMDGPU_VM 0x13U
#define RUSTOS_DRM_AMDGPU_FENCE_TO_HANDLE 0x14U

#define RUSTOS_DRM_SYNCOBJ_CREATE 0xbfU
#define RUSTOS_DRM_SYNCOBJ_DESTROY 0xc0U
#define RUSTOS_DRM_SYNCOBJ_HANDLE_TO_FD 0xc1U
#define RUSTOS_DRM_SYNCOBJ_FD_TO_HANDLE 0xc2U
#define RUSTOS_DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE (1U << 0)
#define RUSTOS_DRM_SYNCOBJ_WAIT 0xc3U
#define RUSTOS_DRM_SYNCOBJ_RESET 0xc4U
#define RUSTOS_DRM_SYNCOBJ_SIGNAL 0xc5U
#define RUSTOS_DRM_SYNCOBJ_TRANSFER 0xccU

#define RUSTOS_AMDGPU_INFO_ACCEL_WORKING 0x00U
#define RUSTOS_AMDGPU_INFO_HW_IP_INFO 0x02U
#define RUSTOS_AMDGPU_INFO_HW_IP_COUNT 0x03U
#define RUSTOS_AMDGPU_INFO_TIMESTAMP 0x05U
#define RUSTOS_AMDGPU_INFO_FW_VERSION 0x0eU
#define RUSTOS_AMDGPU_INFO_NUM_BYTES_MOVED 0x0fU
#define RUSTOS_AMDGPU_INFO_VRAM_USAGE 0x10U
#define RUSTOS_AMDGPU_INFO_GTT_USAGE 0x11U
#define RUSTOS_AMDGPU_INFO_GDS_CONFIG 0x13U
#define RUSTOS_AMDGPU_INFO_VRAM_GTT 0x14U
#define RUSTOS_AMDGPU_INFO_READ_MMR_REG 0x15U
#define RUSTOS_AMDGPU_INFO_DEV_INFO 0x16U
#define RUSTOS_AMDGPU_INFO_VIS_VRAM_USAGE 0x17U
#define RUSTOS_AMDGPU_INFO_NUM_EVICTIONS 0x18U
#define RUSTOS_AMDGPU_INFO_MEMORY 0x19U
#define RUSTOS_AMDGPU_INFO_SENSOR 0x1dU
#define RUSTOS_AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS 0x1eU
#define RUSTOS_AMDGPU_INFO_VRAM_LOST_COUNTER 0x1fU
#define RUSTOS_AMDGPU_INFO_VIDEO_CAPS 0x21U
#define RUSTOS_AMDGPU_INFO_MAX_IBS 0x22U
#define RUSTOS_AMDGPU_INFO_GPUVM_FAULT 0x23U
#define RUSTOS_AMDGPU_INFO_UQ_FW_AREAS 0x24U

#define RUSTOS_AMDGPU_CHUNK_ID_IB 0x01U
#define RUSTOS_AMDGPU_CHUNK_ID_FENCE 0x02U
#define RUSTOS_AMDGPU_CHUNK_ID_DEPENDENCIES 0x03U
#define RUSTOS_AMDGPU_CHUNK_ID_SYNCOBJ_IN 0x04U
#define RUSTOS_AMDGPU_CHUNK_ID_SYNCOBJ_OUT 0x05U
#define RUSTOS_AMDGPU_CHUNK_ID_BO_HANDLES 0x06U
#define RUSTOS_AMDGPU_CHUNK_ID_SCHEDULED_DEPENDENCIES 0x07U
#define RUSTOS_AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT 0x08U
#define RUSTOS_AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL 0x09U
#define RUSTOS_AMDGPU_CHUNK_ID_CP_GFX_SHADOW 0x0aU

#define RUSTOS_AMDGPU_BO_LIST_OP_CREATE 0U
#define RUSTOS_AMDGPU_BO_LIST_OP_DESTROY 1U
#define RUSTOS_AMDGPU_BO_LIST_OP_UPDATE 2U
#define RUSTOS_AMDGPU_GEM_OP_GET_GEM_CREATE_INFO 0U
#define RUSTOS_AMDGPU_GEM_OP_SET_PLACEMENT 1U
#define RUSTOS_AMDGPU_VA_OP_CLEAR 3U
#define RUSTOS_AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ 0U

#define RUSTOS_GPU_POOL_MAX_SYNCOBJ_WAIT_HANDLES 12U
#define RUSTOS_GPU_POOL_MAX_SYNCOBJ_ARRAY_HANDLES 16U
#define RUSTOS_GPU_POOL_MAX_INLINE_INFO_BYTES 96U
#define RUSTOS_GPU_POOL_MAX_INFO_BYTES 4096U
#define RUSTOS_GPU_POOL_MAX_MMR_COUNT 32U
#define RUSTOS_GPU_POOL_MAX_CS_CHUNKS 32U
#define RUSTOS_GPU_POOL_MAX_CS_BYTES (256U * 1024U)
#define RUSTOS_GPU_POOL_MAX_BO_LIST_ENTRIES 4096U
#define RUSTOS_GPU_POOL_MAX_WAIT_FENCES 64U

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

/* union drm_amdgpu_ctx: 16 bytes. */
struct rustos_amdgpu_ctx {
	__u32 op;
	__u32 flags;
	__u32 ctx_id;
	__s32 priority;
};

/* struct drm_amdgpu_gem_va: 64 bytes (Linux uapi). */
struct rustos_amdgpu_gem_va {
	__u32 handle;
	__u32 pad;
	__u32 operation;
	__u32 flags;
	__u64 va_address;
	__u64 offset_in_bo;
	__u64 map_size;
	__u64 vm_timeline_point;
	__u32 vm_timeline_syncobj_out;
	__u32 num_syncobj_handles;
	__u64 input_fence_syncobj_handles;
};

/* union drm_amdgpu_cs: 24 bytes. */
struct rustos_amdgpu_cs {
	__u32 ctx_id;
	__u32 bo_list_handle;
	__u32 num_chunks;
	__u32 flags;
	__u64 chunks; /* out.handle sits at offset 0 */
};

/* union drm_amdgpu_wait_cs: 32 bytes. */
struct rustos_amdgpu_wait_cs {
	__u64 handle;
	__u64 timeout;
	__u32 ip_type;
	__u32 ip_instance;
	__u32 ring;
	__u32 ctx_id;
};

/* struct drm_amdgpu_info: 32 bytes. */
struct rustos_amdgpu_info {
	__u64 return_pointer;
	__u32 return_size;
	__u32 query;
	__u64 param0;
	__u64 param1;
};

/* struct drm_syncobj_create / destroy: 8 bytes. */
struct rustos_syncobj_create {
	__u32 handle;
	__u32 flags;
};

struct rustos_syncobj_destroy {
	__u32 handle;
	__u32 pad;
};

/* struct drm_syncobj_handle (Linux 6.12 uapi): 16 bytes. */
struct rustos_syncobj_handle {
	__u32 handle;
	__u32 flags;
	__s32 fd;
	__u32 pad;
};

/* struct drm_syncobj_wait: 40 bytes. */
struct rustos_syncobj_wait {
	__u64 handles;
	__s64 timeout_nsec;
	__u32 count_handles;
	__u32 flags;
	__u32 first_signaled;
	__u32 pad;
	__u64 deadline_nsec;
};

/* struct drm_syncobj_array: 16 bytes. */
struct rustos_syncobj_array {
	__u64 handles;
	__u32 count_handles;
	__u32 pad;
};

/* struct drm_syncobj_transfer: 32 bytes. */
struct rustos_syncobj_transfer {
	__u32 src_handle;
	__u32 dst_handle;
	__u64 src_point;
	__u64 dst_point;
	__u32 flags;
	__u32 pad;
};

/* struct drm_amdgpu_bo_list_in / union drm_amdgpu_bo_list: 24 bytes. */
struct rustos_amdgpu_bo_list_in {
	__u32 operation;
	__u32 list_handle;
	__u32 bo_number;
	__u32 bo_info_size;
	__u64 bo_info_ptr;
};

/* struct drm_amdgpu_bo_list_entry: 8 bytes. */
struct rustos_amdgpu_bo_list_entry {
	__u32 bo_handle;
	__u32 bo_priority;
};

/* struct drm_amdgpu_cs_chunk (Linux uapi): 16 bytes. */
struct rustos_amdgpu_cs_chunk {
	__u32 chunk_id;
	__u32 length_dw;
	__u64 chunk_data;
};

/* Wire header preceding each flattened chunk inside an AMDGPU_CS payload. */
struct rustos_amdgpu_wire_chunk_hdr {
	__u32 chunk_id;
	__u32 payload_bytes;
};

/* struct drm_amdgpu_gem_metadata: 288 bytes (value struct, no pointers). */
struct rustos_amdgpu_gem_metadata {
	__u32 handle;
	__u32 op;
	__u64 flags;
	__u64 tiling_info;
	__u32 data_size_bytes;
	__u32 data[64];
};

/* union drm_amdgpu_gem_wait_idle: 16 bytes. */
struct rustos_amdgpu_gem_wait_idle {
	__u32 handle;
	__u32 flags;
	__u64 timeout;
};

/* struct drm_amdgpu_gem_op: 16 bytes. */
struct rustos_amdgpu_gem_op {
	__u32 handle;
	__u32 op;
	__u64 value;
};

/* struct drm_amdgpu_fence: 24 bytes. */
struct rustos_amdgpu_fence {
	__u32 ctx_id;
	__u32 ip_type;
	__u32 ip_instance;
	__u32 ring;
	__u64 seq_no;
};

/* union drm_amdgpu_wait_fences: 24 bytes. */
struct rustos_amdgpu_wait_fences {
	__u64 fences;
	__u32 fence_count;
	__u32 wait_all;
	__u64 timeout_ns;
};

/* union drm_amdgpu_vm: 8 bytes. */
struct rustos_amdgpu_vm {
	__u32 op;
	__u32 flags;
};

/* union drm_amdgpu_fence_to_handle: 32 bytes. */
struct rustos_amdgpu_fence_to_handle {
	struct rustos_amdgpu_fence fence;
	__u32 what;
	__u32 pad;
};

/* ---- pool simulator ioctls (gpu_pool.rs, test images only) -------------- */

#define RUSTOS_SIM_NR_FILL 0x30U
#define RUSTOS_SIM_NR_VERIFY 0x31U
#define RUSTOS_SIM_NR_INFO 0x32U
#define RUSTOS_SIM_NR_RESTART_WORKER 0x33U
#define RUSTOS_SIM_NR_POISON_FREED 0x34U
#define RUSTOS_SIM_NR_FAULT_INJECT 0x35U
#define RUSTOS_SIM_NR_CACHE_INFO 0x36U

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

struct rustos_sim_cache_info {
	__u32 handle;
	__u32 cache; /* out: RUSTOS_GPU_POOL_CACHE_WB / WC */
	__u64 domain_flags; /* out: original GEM_CREATE flags */
};

#ifdef __KERNEL__
/* Exported by rustos_dvm_gpu_share for the simulator: the installed window. */
bool rustos_gpu_share_window(u64 *dvm_gpa, u64 *bytes, int *node);
#endif

#define RUSTOS_SIM_DRIVER_NAME "rustos_gpu_pool_sim"
#define RUSTOS_SIM_DEFAULT_POISON 0xdeadbeefU

#endif /* RUSTOS_DVM_GPU_POOL_ABI_H */
