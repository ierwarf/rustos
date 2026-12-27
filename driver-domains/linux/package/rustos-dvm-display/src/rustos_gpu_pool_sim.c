// SPDX-License-Identifier: GPL-2.0-only
/*
 * RustOS GPU pool simulator (TEST IMAGES ONLY).
 *
 * A minimal DRM render-node driver standing in for amdgpu while the A0v
 * pool-window lifecycle is qualified without a GPU. Everything above this
 * driver (RustOS ioctl descriptor tables, accounting, BO_SHARE, the window
 * validator, mappings, leases, forced revocation, rustos_dvm_gpu_share and the
 * render worker) is the production path; swapping this module for amdgpu
 * changes nothing there. A production image must never contain this file:
 * it is built only with RUSTOS_GPU_POOL_SIM=1 (Buildroot option
 * BR2_PACKAGE_RUSTOS_DVM_DISPLAY_GPU_POOL_SIM) and verify-config.sh rejects the
 * option in a release configuration.
 *
 * Implemented, with the amdgpu ioctl numbers and struct layouts
 * (libs/driver-domain-protocol/src/gpu_pool.rs pins the request codes):
 *   DRM_AMDGPU_GEM_CREATE  0xc0206440  (union drm_amdgpu_gem_create, 32 bytes)
 *   DRM_AMDGPU_GEM_MMAP    0xc0086441  (union drm_amdgpu_gem_mmap, 8 bytes)
 *   DRM_AMDGPU_CTX         0xc0106442  (union drm_amdgpu_ctx, 16 bytes)
 *   DRM_AMDGPU_CS          0xc0186444  (union drm_amdgpu_cs, 24 bytes)
 *   DRM_AMDGPU_INFO        0x40206445  (struct drm_amdgpu_info, 32 bytes)
 *   DRM_AMDGPU_GEM_VA      0x40406448  (struct drm_amdgpu_gem_va, 64 bytes)
 *   DRM_AMDGPU_WAIT_CS     0xc0206449  (union drm_amdgpu_wait_cs, 32 bytes)
 *   DRM_IOCTL_SYNCOBJ_*    0xbf..0xc5  (in-sim signaled state table)
 *   DRM_IOCTL_GEM_CLOSE / PRIME_*      (DRM core)
 * and the simulator ioctls FILL, VERIFY, INFO, POISON_FREED and CACHE_INFO.
 * RESTART_WORKER and FAULT_INJECT concern the render worker process, not the
 * DRM device: the worker answers them itself and they never reach this driver.
 *
 * Pages come from alloc_pages_node(dev_to_node(dev)) exactly like TTM's pool.
 * Like TTM's order-0 path there is no __GFP_THISNODE: when the pool node is
 * exhausted the allocator falls back to another node. The fallback is allowed
 * on purpose so the RustOS extent validator and the share module's -EXDEV are
 * exercised; fallbacks are counted. Pages are non-movable (GFP_HIGHUSER, not
 * _MOVABLE), so compaction cannot relocate a pinned/shared page.
 *
 * Freed pages are poisoned (default 0xdeadbeef, POISON_FREED changes it)
 * before they return to the allocator, so a stale RustOS mapping of a freed
 * buffer reads a recognisable pattern. The poison runs from the GEM free
 * callback, i.e. only after the last reference is gone: a buffer shared with
 * RustOS stays alive through the dma-buf reference rustos_dvm_gpu_share holds.
 *
 * AMDGPU_GEM_CREATE_CPU_GTT_USWC is accepted: the simulator records WC on the
 * BO and applies pgprot_writecombine() in sim_bo_fault(), while CACHE_INFO
 * reports the attribute back for end-to-end verification.
 */

#include <linux/atomic.h>
#include <linux/dma-mapping.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/nodemask.h>
#include <linux/overflow.h>
#include <linux/platform_device.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include <drm/drm_drv.h>
#include <drm/drm_file.h>
#include <drm/drm_gem.h>
#include <drm/drm_ioctl.h>
#include <drm/drm_prime.h>

#include "rustos-dvm-gpu-pool-abi.h"

static int node = NUMA_NO_NODE;
module_param(node, int, 0444);
MODULE_PARM_DESC(node,
		 "NUMA node the pool lives on (default: highest node with memory)");

static unsigned long max_mib = 768;
module_param(max_mib, ulong, 0444);
MODULE_PARM_DESC(max_mib, "Upper bound on live buffer bytes in MiB");

#define SIM_MAX_BO_BYTES RUSTOS_GPU_POOL_MAX_BO_BYTES
#define SIM_MAX_CTXS 64U

struct sim_file_state {
	struct mutex lock;
	bool ctx_used[SIM_MAX_CTXS];
	u64 next_cs_seq;
};

struct sim_device {
	struct drm_device drm;
	int nid;
};

struct sim_bo {
	struct drm_gem_object base;
	struct page **pages;
	unsigned long npages;
	u64 domain_flags;
	u32 cache;
};

static struct platform_device *sim_pdev;
static struct sim_device *sim_dev;
static atomic64_t sim_live_bytes = ATOMIC64_INIT(0);
static atomic64_t sim_node_fallbacks = ATOMIC64_INIT(0);
static atomic_t sim_poison = ATOMIC_INIT(RUSTOS_SIM_DEFAULT_POISON);

#define to_sim_bo(obj) container_of(obj, struct sim_bo, base)

/* ---- buffer objects ------------------------------------------------------ */

static void sim_bo_free(struct drm_gem_object *obj)
{
	struct sim_bo *bo = to_sim_bo(obj);
	u32 poison = (u32)atomic_read(&sim_poison);
	unsigned long i;

	for (i = 0; i < bo->npages; i++) {
		void *addr = kmap_local_page(bo->pages[i]);

		memset32(addr, poison, PAGE_SIZE / sizeof(u32));
		kunmap_local(addr);
		__free_page(bo->pages[i]);
	}
	atomic64_sub((s64)bo->npages << PAGE_SHIFT, &sim_live_bytes);
	kvfree(bo->pages);
	drm_gem_object_release(obj);
	kfree(bo);
}

static struct sg_table *sim_bo_get_sg_table(struct drm_gem_object *obj)
{
	struct sim_bo *bo = to_sim_bo(obj);

	return drm_prime_pages_to_sg(obj->dev, bo->pages, bo->npages);
}

static vm_fault_t sim_bo_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct sim_bo *bo = to_sim_bo(vma->vm_private_data);
	pgoff_t pgoff = vmf->pgoff;

	if (pgoff >= bo->npages)
		return VM_FAULT_SIGBUS;
	if (bo->cache == RUSTOS_GPU_POOL_CACHE_WC)
		vma->vm_page_prot = pgprot_writecombine(vma->vm_page_prot);
	return vmf_insert_pfn(vma, vmf->address, page_to_pfn(bo->pages[pgoff]));
}

static const struct vm_operations_struct sim_bo_vm_ops = {
	.fault = sim_bo_fault,
	.open = drm_gem_vm_open,
	.close = drm_gem_vm_close,
};

static const struct drm_gem_object_funcs sim_bo_funcs = {
	.free = sim_bo_free,
	.get_sg_table = sim_bo_get_sg_table,
	.vm_ops = &sim_bo_vm_ops,
};

static int sim_bo_alloc_pages(struct sim_device *sim, struct sim_bo *bo)
{
	unsigned long i;

	bo->pages = kvcalloc(bo->npages, sizeof(*bo->pages), GFP_KERNEL);
	if (!bo->pages)
		return -ENOMEM;
	for (i = 0; i < bo->npages; i++) {
		/* Same call shape as ttm_pool_alloc_page() for order 0. */
		struct page *page = alloc_pages_node(
			dev_to_node(sim->drm.dev),
			GFP_HIGHUSER | __GFP_ZERO | __GFP_RETRY_MAYFAIL |
				__GFP_NOWARN,
			0);

		if (!page)
			goto fail;
		if (page_to_nid(page) != sim->nid)
			atomic64_inc(&sim_node_fallbacks);
		bo->pages[i] = page;
	}
	return 0;
fail:
	while (i--)
		__free_page(bo->pages[i]);
	kvfree(bo->pages);
	bo->pages = NULL;
	return -ENOMEM;
}

/* ---- amdgpu ioctls ------------------------------------------------------- */

/* union drm_amdgpu_gem_create / drm_amdgpu_gem_mmap share one in/out buffer. */
static int sim_gem_create(struct drm_device *dev, void *data,
			  struct drm_file *file)
{
	struct sim_device *sim = container_of(dev, struct sim_device, drm);
	struct rustos_amdgpu_gem_create in;
	struct sim_bo *bo;
	u64 size, live;
	u32 handle;
	int ret;

	memcpy(&in, data, sizeof(in));
	if (!in.bo_size || in.bo_size > SIM_MAX_BO_BYTES * 16 ||
	    (in.alignment && !is_power_of_2(in.alignment)) ||
	    in.alignment > SZ_1G)
		return -EINVAL;
	if (!in.domains ||
	    (in.domains & ~(RUSTOS_AMDGPU_GEM_DOMAIN_GTT |
			    RUSTOS_AMDGPU_GEM_DOMAIN_VRAM)))
		return -EINVAL;
	if ((in.domain_flags & ~RUSTOS_AMDGPU_GEM_CREATE_ADMITTED_FLAGS) ||
	    ((in.domain_flags & RUSTOS_AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED) &&
	     (in.domain_flags & RUSTOS_AMDGPU_GEM_CREATE_NO_CPU_ACCESS)))
		return -EINVAL;
	size = ALIGN(in.bo_size, PAGE_SIZE);
	if (size > SIM_MAX_BO_BYTES)
		return -E2BIG;
	live = (u64)atomic64_add_return((s64)size, &sim_live_bytes);
	if (live > (u64)max_mib << 20) {
		atomic64_sub((s64)size, &sim_live_bytes);
		return -ENOMEM;
	}

	bo = kzalloc(sizeof(*bo), GFP_KERNEL);
	if (!bo) {
		atomic64_sub((s64)size, &sim_live_bytes);
		return -ENOMEM;
	}
	bo->npages = size >> PAGE_SHIFT;
	bo->domain_flags = in.domain_flags;
	bo->cache = (in.domain_flags & RUSTOS_AMDGPU_GEM_CREATE_CPU_GTT_USWC) ?
		RUSTOS_GPU_POOL_CACHE_WC : RUSTOS_GPU_POOL_CACHE_WB;
	bo->base.funcs = &sim_bo_funcs;
	drm_gem_private_object_init(dev, &bo->base, size);
	ret = sim_bo_alloc_pages(sim, bo);
	if (ret) {
		/* free callback would poison nothing: unwind by hand */
		atomic64_sub((s64)size, &sim_live_bytes);
		drm_gem_object_release(&bo->base);
		kfree(bo);
		return ret;
	}
	ret = drm_gem_create_mmap_offset(&bo->base);
	if (ret)
		goto put;
	ret = drm_gem_handle_create(file, &bo->base, &handle);
put:
	drm_gem_object_put(&bo->base); /* the handle (if any) keeps it alive */
	if (ret)
		return ret;
	memset(data, 0, sizeof(struct rustos_amdgpu_gem_create));
	memcpy(data, &handle, sizeof(handle)); /* out.handle, out._pad = 0 */
	return 0;
}

static int sim_gem_mmap(struct drm_device *dev, void *data,
			struct drm_file *file)
{
	struct rustos_amdgpu_gem_mmap in;
	struct drm_gem_object *obj;
	u64 offset;

	memcpy(&in, data, sizeof(in));
	if (in.pad)
		return -EINVAL;
	obj = drm_gem_object_lookup(file, in.handle);
	if (!obj)
		return -ENOENT;
	offset = drm_vma_node_offset_addr(&obj->vma_node);
	drm_gem_object_put(obj);
	memcpy(data, &offset, sizeof(offset)); /* out.addr_ptr */
	return 0;
}

/* ---- simulator ioctls ----------------------------------------------------- */

static struct sim_bo *sim_lookup(struct drm_file *file, u32 handle,
				 struct drm_gem_object **obj)
{
	*obj = drm_gem_object_lookup(file, handle);
	return *obj ? to_sim_bo(*obj) : NULL;
}

static int sim_range_ok(struct sim_bo *bo, u64 offset, u64 bytes)
{
	u64 end;

	if (!bytes || (offset | bytes) & 3)
		return -EINVAL;
	if (check_add_overflow(offset, bytes, &end) ||
	    end > ((u64)bo->npages << PAGE_SHIFT))
		return -EINVAL;
	return 0;
}

static int sim_ioctl_fill(struct drm_device *dev, void *data,
			  struct drm_file *file)
{
	struct rustos_sim_fill *args = data;
	struct drm_gem_object *obj;
	struct sim_bo *bo = sim_lookup(file, args->handle, &obj);
	u64 pos, end;
	int ret;

	if (!bo)
		return -ENOENT;
	ret = sim_range_ok(bo, args->offset, args->bytes);
	if (ret)
		goto out;
	end = args->offset + args->bytes;
	for (pos = args->offset; pos < end;) {
		unsigned long page = pos >> PAGE_SHIFT;
		unsigned long in_page = pos & (PAGE_SIZE - 1);
		u64 chunk = min_t(u64, end - pos, PAGE_SIZE - in_page);
		void *addr = kmap_local_page(bo->pages[page]);

		memset32(addr + in_page, args->pattern, chunk / sizeof(u32));
		kunmap_local(addr);
		pos += chunk;
	}
out:
	drm_gem_object_put(obj);
	return ret;
}

static int sim_ioctl_verify(struct drm_device *dev, void *data,
			    struct drm_file *file)
{
	struct rustos_sim_verify *args = data;
	struct drm_gem_object *obj;
	struct sim_bo *bo = sim_lookup(file, args->handle, &obj);
	u64 pos, end, bad = 0;
	int ret;

	if (!bo)
		return -ENOENT;
	ret = sim_range_ok(bo, args->offset, args->bytes);
	if (ret)
		goto out;
	end = args->offset + args->bytes;
	for (pos = args->offset; pos < end;) {
		unsigned long page = pos >> PAGE_SHIFT;
		unsigned long in_page = pos & (PAGE_SIZE - 1);
		u64 chunk = min_t(u64, end - pos, PAGE_SIZE - in_page);
		const u32 *word = kmap_local_page(bo->pages[page]) + in_page;
		u64 i;

		for (i = 0; i < chunk / sizeof(u32); i++)
			if (READ_ONCE(word[i]) != args->pattern)
				bad++;
		kunmap_local((void *)word - in_page);
		pos += chunk;
	}
	args->mismatches = bad;
out:
	drm_gem_object_put(obj);
	return ret;
}

static int sim_ioctl_info(struct drm_device *dev, void *data,
			  struct drm_file *file)
{
	struct rustos_sim_info *args = data;
	struct drm_gem_object *obj;
	struct sim_bo *bo;
	u64 pool_base = 0, pool_bytes = 0, in_pool = 0;
	int pool_node;
	bool pool;
	unsigned long i;

	if (args->pad)
		return -EINVAL;
	bo = sim_lookup(file, args->handle, &obj);
	if (!bo)
		return -ENOENT;
	pool = rustos_gpu_share_window(&pool_base, &pool_bytes, &pool_node);
	for (i = 0; pool && i < bo->npages; i++) {
		u64 phys = page_to_phys(bo->pages[i]);

		if (phys >= pool_base && phys - pool_base < pool_bytes)
			in_pool++;
	}
	args->pages = bo->npages;
	args->pages_in_pool = in_pool;
	args->node_fallbacks = (u64)atomic64_read(&sim_node_fallbacks);
	drm_gem_object_put(obj);
	return 0;
}

static int sim_open(struct drm_device *dev, struct drm_file *file)
{
	struct sim_file_state *st;

	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st)
		return -ENOMEM;
	mutex_init(&st->lock);
	st->next_cs_seq = 1;
	file->driver_priv = st;
	return 0;
}

static void sim_postclose(struct drm_device *dev, struct drm_file *file)
{
	struct sim_file_state *st = file->driver_priv;

	if (st) {
		mutex_destroy(&st->lock);
		kfree(st);
		file->driver_priv = NULL;
	}
}

static int sim_amdgpu_ctx(struct drm_device *dev, void *data,
			  struct drm_file *file)
{
	struct sim_file_state *st = file->driver_priv;
	struct rustos_amdgpu_ctx args;
	u32 i;
	int ret = 0;

	if (!st)
		return -ENODEV;
	memcpy(&args, data, sizeof(args));
	mutex_lock(&st->lock);
	switch (args.op) {
	case 1: /* AMDGPU_CTX_OP_ALLOC_CTX */
		ret = -ENOSPC;
		for (i = 0; i < SIM_MAX_CTXS; i++) {
			if (!st->ctx_used[i]) {
				st->ctx_used[i] = true;
				memset(data, 0, sizeof(args));
				args.op = i + 1U; /* out.state.ctx_id at offset 0 */
				memcpy(data, &args.op, sizeof(args.op));
				ret = 0;
				break;
			}
		}
		break;
	case 2: /* AMDGPU_CTX_OP_FREE_CTX */
		if (args.ctx_id == 0 || args.ctx_id > SIM_MAX_CTXS ||
		    !st->ctx_used[args.ctx_id - 1U]) {
			ret = -ENOENT;
			break;
		}
		st->ctx_used[args.ctx_id - 1U] = false;
		memset(data, 0, sizeof(args));
		break;
	case 3: /* AMDGPU_CTX_OP_QUERY_STATE */
		if (args.ctx_id == 0 || args.ctx_id > SIM_MAX_CTXS ||
		    !st->ctx_used[args.ctx_id - 1U]) {
			ret = -ENOENT;
			break;
		}
		memset(data, 0, sizeof(args));
		break;
	default:
		ret = -EINVAL;
		break;
	}
	mutex_unlock(&st->lock);
	return ret;
}

static int sim_amdgpu_gem_va(struct drm_device *dev, void *data,
			     struct drm_file *file)
{
	struct rustos_amdgpu_gem_va args;
	struct drm_gem_object *obj;
	struct sim_bo *bo;
	u64 end;

	memcpy(&args, data, sizeof(args));
	if (args.pad || args.operation < 1U || args.operation > 4U)
		return -EINVAL;
	if (args.num_syncobj_handles != 0U || args.input_fence_syncobj_handles != 0U)
		return -EINVAL;
	if ((args.va_address | args.offset_in_bo | args.map_size) & (PAGE_SIZE - 1))
		return -EINVAL;
	obj = drm_gem_object_lookup(file, args.handle);
	if (!obj)
		return -ENOENT;
	bo = to_sim_bo(obj);
	if (check_add_overflow(args.offset_in_bo, args.map_size, &end) ||
	    end > ((u64)bo->npages << PAGE_SHIFT)) {
		drm_gem_object_put(obj);
		return -EINVAL;
	}
	drm_gem_object_put(obj);
	return 0;
}

static int sim_amdgpu_cs(struct drm_device *dev, void *data,
			 struct drm_file *file)
{
	struct sim_file_state *st = file->driver_priv;
	struct rustos_amdgpu_cs args;
	u64 seq;

	if (!st)
		return -ENODEV;
	memcpy(&args, data, sizeof(args));
	if (args.num_chunks != 0 || args.chunks != 0)
		return -EINVAL;
	mutex_lock(&st->lock);
	if (args.ctx_id == 0 || args.ctx_id > SIM_MAX_CTXS ||
	    !st->ctx_used[args.ctx_id - 1U]) {
		mutex_unlock(&st->lock);
		return -ENOENT;
	}
	seq = st->next_cs_seq++;
	mutex_unlock(&st->lock);
	memset(data, 0, sizeof(args));
	memcpy(data, &seq, sizeof(seq)); /* out.handle = seq */
	return 0;
}

static int sim_amdgpu_wait_cs(struct drm_device *dev, void *data,
			      struct drm_file *file)
{
	struct sim_file_state *st = file->driver_priv;
	struct rustos_amdgpu_wait_cs args;

	if (!st)
		return -ENODEV;
	memcpy(&args, data, sizeof(args));
	mutex_lock(&st->lock);
	if (args.ctx_id == 0 || args.ctx_id > SIM_MAX_CTXS ||
	    !st->ctx_used[args.ctx_id - 1U] || args.handle == 0 ||
	    args.handle >= st->next_cs_seq) {
		mutex_unlock(&st->lock);
		return -ENOENT;
	}
	mutex_unlock(&st->lock);
	memset(data, 0, sizeof(args)); /* out.status = 0 (already complete) */
	return 0;
}

static int sim_amdgpu_info(struct drm_device *dev, void *data,
			   struct drm_file *file)
{
	struct rustos_amdgpu_info args;
	u8 buf[RUSTOS_GPU_POOL_MAX_INLINE_INFO_BYTES] = { };
	u32 copy_len;

	memcpy(&args, data, sizeof(args));
	if (!args.return_pointer || !args.return_size)
		return -EINVAL;
	copy_len = min_t(u32, args.return_size, sizeof(buf));
	switch (args.query) {
	case RUSTOS_AMDGPU_INFO_ACCEL_WORKING: {
		u32 working = 1U;

		memcpy(buf, &working, min_t(u32, copy_len, sizeof(working)));
		break;
	}
	case RUSTOS_AMDGPU_INFO_MEMORY: {
		u64 gtt_total = (u64)max_mib << 20;
		u64 gtt_used = (u64)atomic64_read(&sim_live_bytes);

		if (copy_len >= 16U) {
			memcpy(buf + 0, &gtt_total, sizeof(gtt_total));
			memcpy(buf + 8, &gtt_used, sizeof(gtt_used));
		}
		break;
	}
	case RUSTOS_AMDGPU_INFO_DEV_INFO:
	case RUSTOS_AMDGPU_INFO_HW_IP_INFO:
	case RUSTOS_AMDGPU_INFO_FW_VERSION:
		break;
	default:
		return -EOPNOTSUPP;
	}
	if (copy_to_user(u64_to_user_ptr(args.return_pointer), buf, copy_len))
		return -EFAULT;
	return 0;
}

static int sim_ioctl_cache_info(struct drm_device *dev, void *data,
				struct drm_file *file)
{
	struct rustos_sim_cache_info *args = data;
	struct drm_gem_object *obj;
	struct sim_bo *bo;

	bo = sim_lookup(file, args->handle, &obj);
	if (!bo)
		return -ENOENT;
	args->cache = bo->cache;
	args->domain_flags = bo->domain_flags;
	drm_gem_object_put(obj);
	return 0;
}

static int sim_ioctl_poison(struct drm_device *dev, void *data,
			    struct drm_file *file)
{
	struct rustos_sim_u64 *args = data;

	atomic_set(&sim_poison, (u32)args->value);
	return 0;
}

/* DRM_IOCTL_DEF_DRV() derives the table slot from DRM_IOCTL_<name>. */
#define DRM_IOCTL_SIM_GEM_CREATE \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_CREATE, \
		 struct rustos_amdgpu_gem_create)
#define DRM_IOCTL_SIM_GEM_MMAP \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_MMAP, \
		 struct rustos_amdgpu_gem_mmap)
#define DRM_IOCTL_SIM_CTX \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_CTX, \
		 struct rustos_amdgpu_ctx)
#define DRM_IOCTL_SIM_CS \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_CS, \
		 struct rustos_amdgpu_cs)
#define DRM_IOCTL_SIM_AMDGPU_INFO \
	DRM_IOW(RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_INFO, \
		struct rustos_amdgpu_info)
#define DRM_IOCTL_SIM_GEM_VA \
	DRM_IOW(RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_VA, \
		struct rustos_amdgpu_gem_va)
#define DRM_IOCTL_SIM_WAIT_CS \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_WAIT_CS, \
		 struct rustos_amdgpu_wait_cs)
#define DRM_IOCTL_SIM_FILL \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_FILL, \
		 struct rustos_sim_fill)
#define DRM_IOCTL_SIM_VERIFY \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_VERIFY, \
		 struct rustos_sim_verify)
#define DRM_IOCTL_SIM_INFO \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_INFO, \
		 struct rustos_sim_info)
#define DRM_IOCTL_SIM_POISON_FREED \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_POISON_FREED, \
		 struct rustos_sim_u64)
#define DRM_IOCTL_SIM_CACHE_INFO \
	DRM_IOWR(RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_CACHE_INFO, \
		 struct rustos_sim_cache_info)

/* The request codes are pinned by gpu_pool.rs. */
static_assert(DRM_IOCTL_SIM_GEM_CREATE == 0xc0206440);
static_assert(DRM_IOCTL_SIM_GEM_MMAP == 0xc0086441);
static_assert(DRM_IOCTL_SIM_CTX == 0xc0106442);
static_assert(DRM_IOCTL_SIM_CS == 0xc0186444);
static_assert(DRM_IOCTL_SIM_AMDGPU_INFO == 0x40206445);
static_assert(DRM_IOCTL_SIM_GEM_VA == 0x40406448);
static_assert(DRM_IOCTL_SIM_WAIT_CS == 0xc0206449);
static_assert(DRM_IOCTL_SIM_FILL == 0xc0186470);
static_assert(DRM_IOCTL_SIM_VERIFY == 0xc0206471);
static_assert(DRM_IOCTL_SIM_INFO == 0xc0206472);
static_assert(DRM_IOCTL_SIM_POISON_FREED == 0xc0086474);
static_assert(DRM_IOCTL_SIM_CACHE_INFO == 0xc0106476);

static const struct drm_ioctl_desc sim_ioctls[] = {
	DRM_IOCTL_DEF_DRV(SIM_GEM_CREATE, sim_gem_create, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_GEM_MMAP, sim_gem_mmap, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_CTX, sim_amdgpu_ctx, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_CS, sim_amdgpu_cs, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_AMDGPU_INFO, sim_amdgpu_info, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_GEM_VA, sim_amdgpu_gem_va, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_WAIT_CS, sim_amdgpu_wait_cs, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_FILL, sim_ioctl_fill, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_VERIFY, sim_ioctl_verify, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_INFO, sim_ioctl_info, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_POISON_FREED, sim_ioctl_poison, DRM_RENDER_ALLOW),
	DRM_IOCTL_DEF_DRV(SIM_CACHE_INFO, sim_ioctl_cache_info, DRM_RENDER_ALLOW),
};

DEFINE_DRM_GEM_FOPS(sim_fops);

static const struct drm_driver sim_driver = {
	.driver_features = DRIVER_GEM | DRIVER_RENDER | DRIVER_SYNCOBJ,
	.open = sim_open,
	.postclose = sim_postclose,
	.ioctls = sim_ioctls,
	.num_ioctls = ARRAY_SIZE(sim_ioctls),
	.fops = &sim_fops,
	.name = RUSTOS_SIM_DRIVER_NAME,
	.desc = "RustOS GPU pool simulator (test image only)",
	.date = "20261213",
	.major = 1,
	.minor = 0,
};

static int __init sim_init(void)
{
	int nid = node;
	int n, ret;

	if (nid == NUMA_NO_NODE) {
		int nodes = 0;

		for_each_node_state(n, N_MEMORY) {
			nid = n;
			nodes++;
		}
		if (nodes < 2) {
			pr_err("rustos_gpu_pool_sim: only one NUMA node with memory; pass node= explicitly\n");
			return -ENODEV;
		}
	} else if (nid < 0 || nid >= MAX_NUMNODES || !node_state(nid, N_MEMORY)) {
		return -EINVAL;
	}

	sim_pdev = platform_device_register_simple(RUSTOS_SIM_DRIVER_NAME, -1,
						   NULL, 0);
	if (IS_ERR(sim_pdev))
		return PTR_ERR(sim_pdev);
	set_dev_node(&sim_pdev->dev, nid);

	sim_dev = devm_drm_dev_alloc(&sim_pdev->dev, &sim_driver,
				     struct sim_device, drm);
	if (IS_ERR(sim_dev)) {
		ret = PTR_ERR(sim_dev);
		goto unregister;
	}
	sim_dev->nid = nid;
	ret = drm_dev_register(&sim_dev->drm, 0);
	if (ret)
		goto unregister;
	pr_info("rustos_gpu_pool_sim: render node ready, pool node %d (TEST IMAGE ONLY)\n",
		nid);
	return 0;

unregister:
	platform_device_unregister(sim_pdev);
	return ret;
}

static void __exit sim_exit(void)
{
	drm_dev_unplug(&sim_dev->drm);
	platform_device_unregister(sim_pdev);
}

module_init(sim_init);
module_exit(sim_exit);

MODULE_AUTHOR("RustOS");
MODULE_DESCRIPTION("RustOS GPU pool simulator DRM driver (test images only)");
MODULE_LICENSE("GPL");
MODULE_VERSION("1");
MODULE_SOFTDEP("pre: rustos_dvm_gpu_share");
