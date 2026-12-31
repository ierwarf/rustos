// SPDX-License-Identifier: GPL-2.0-only
/*
 * RustOS GPU pool share module (production).
 *
 * The DVM's GPU driver (amdgpu, or the test-only pool simulator) owns every
 * buffer object. When RustOS maps a buffer into an application, the render
 * worker exports the BO as a dma-buf and calls ATTACH here. This module
 *
 *   - pins the pages with a *static* dma-buf importer: dma_buf_attach() with no
 *     importer_ops followed by dma_buf_map_attachment(). A static importer
 *     needs neither CONFIG_DMABUF_MOVE_NOTIFY nor udmabuf nor userptr (all
 *     disabled in the DVM kernel); the exporter pins the BO for as long as the
 *     mapping exists (amdgpu pins it to GTT, drm_gem_prime exporters hold the
 *     GEM object). dma_buf_vmap() is deliberately not used: no kernel mapping
 *     of the pages is ever created here;
 *   - walks the sg_table page by page (for_each_sgtable_page, never the
 *     DMA-mapped entries), coalesces physically adjacent pages into extents
 *     and translates each DVM physical address into the RustOS window address
 *     space using the window {rustos_gpa, dvm_gpa, bytes} the worker installed
 *     with SET_WINDOW;
 *   - refuses (-EXDEV) a buffer with any page outside [dvm_gpa, dvm_gpa+bytes)
 *     and counts such pages and the ones that sit on another NUMA node, so the
 *     RustOS-side validator is a second line of defence and not the only one;
 *   - owns the lease. A share lives until RELEASE, RELEASE_GENERATION, an
 *     EPOCH change or module unload. It is NOT tied to the file descriptor the
 *     worker used, so a worker crash never unpins: RustOS may still map the
 *     pages and only its own TLB-synchronous unmap makes releasing safe.
 *
 * Share ids are generation-tagged: id = (provider generation << 32) | sequence.
 * The generation is supplied by the worker (the RSDVMGR1 header generation it
 * published), which lets RELEASE_GENERATION drop every share of one old
 * provider generation after RustOS finished unmapping them.
 *
 * The module supports both write-back (RUSTOS_GPU_POOL_CACHE_WB) and
 * write-combining (RUSTOS_GPU_POOL_CACHE_WC, requested via
 * RUSTOS_GPU_SHARE_FLAG_WC). It tracks live shared extent ranges and refuses
 * (-EBUSY) any attach that would share a physical page already pinned with a
 * conflicting cache attribute, guaranteeing one memory type per physical page.
 */

#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/dma-buf.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/vmstat.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/nodemask.h>
#include <linux/overflow.h>
#include <linux/pci.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "rustos-dvm-gpu-pool-abi.h"

MODULE_IMPORT_NS(DMA_BUF);

static_assert(PAGE_SIZE == RUSTOS_GPU_POOL_PAGE_BYTES);
static_assert(sizeof(struct rustos_gpu_share_extent) ==
	      RUSTOS_GPU_POOL_EXTENT_BYTES);

/* Bound the number of simultaneously pinned buffers. */
#define RUSTOS_GPU_SHARE_MAX_LIVE 8192U

struct rustos_share {
	struct list_head link;
	u64 id;
	u64 generation;
	u64 bytes;
	u32 cache;
	u32 extent_count;
	struct rustos_gpu_share_extent *extents;
	struct dma_buf *buf;
	struct dma_buf_attachment *att;
	struct sg_table *sgt;
};

static DEFINE_MUTEX(rustos_share_lock);
static LIST_HEAD(rustos_shares);
static unsigned int rustos_live_shares;
static u64 rustos_live_pages;
static u32 rustos_next_seq;
static bool rustos_window_set;
static struct rustos_gpu_share_window rustos_window;
static bool rustos_dma_ready;
static u64 rustos_epoch;
static u64 rustos_attaches;
static u64 rustos_releases;
static u64 rustos_refused;
static u64 rustos_pages_outside;
static u64 rustos_node_fallbacks;

/*
 * Optional NUMA node steering for assigned physical AMD display GPUs (A0p).
 * When set before `modprobe amdgpu`, `set_dev_node()` steers `amdgpu` TTM GTT
 * allocations (`alloc_pages_node(dev_to_node(adev->dev), ...)`) straight into
 * the shared NUMA node 1 pool window while keeping PCI segment 0 and ACPI VFCT
 * intact.
 */
static int gpu_pool_node = -1;
module_param(gpu_pool_node, int, 0444);
MODULE_PARM_DESC(gpu_pool_node, "NUMA node to steer physical AMD display PCI devices to (-1 disables)");

static struct miscdevice rustos_share_misc;

/* ---- window ------------------------------------------------------------- */

/* Mirrors DvmGpuPoolDescriptor::is_valid (libs/driver-domain-protocol). */
static bool rustos_window_valid(const struct rustos_gpu_share_window *w)
{
	u64 end;

	if (w->reserved || !w->rustos_gpa || !w->dvm_gpa)
		return false;
	if (!IS_ALIGNED(w->rustos_gpa, PAGE_SIZE) ||
	    !IS_ALIGNED(w->dvm_gpa, PAGE_SIZE) ||
	    !IS_ALIGNED(w->bytes, PAGE_SIZE))
		return false;
	if (w->bytes < RUSTOS_GPU_POOL_MIN_BYTES ||
	    w->bytes > RUSTOS_GPU_POOL_MAX_BYTES)
		return false;
	if (check_add_overflow(w->rustos_gpa, w->bytes, &end) ||
	    check_add_overflow(w->dvm_gpa, w->bytes, &end))
		return false;
	/* extent pfn = (rustos_gpa + offset) >> 12 must not overflow. */
	return end <= (U64_MAX >> 1);
}

/**
 * rustos_gpu_share_window - the installed pool window, for the simulator.
 * Returns false while the worker has not installed one.
 */
bool rustos_gpu_share_window(u64 *dvm_gpa, u64 *bytes, int *node)
{
	bool set;

	mutex_lock(&rustos_share_lock);
	set = rustos_window_set;
	if (set) {
		*dvm_gpa = rustos_window.dvm_gpa;
		*bytes = rustos_window.bytes;
		*node = (int)rustos_window.node;
	}
	mutex_unlock(&rustos_share_lock);
	return set;
}
EXPORT_SYMBOL_GPL(rustos_gpu_share_window);

static int rustos_ioctl_set_window(void __user *argp)
{
	struct rustos_gpu_share_window w;
	unsigned long first_pfn;
	int result = 0;

	if (copy_from_user(&w, argp, sizeof(w)))
		return -EFAULT;
	if (!rustos_window_valid(&w) || w.node >= MAX_NUMNODES ||
	    !node_online((int)w.node))
		return -EINVAL;
	first_pfn = (unsigned long)(w.dvm_gpa >> PAGE_SHIFT);
	/* The window must really be this node's RAM. */
	if (!pfn_valid(first_pfn) ||
	    page_to_nid(pfn_to_page(first_pfn)) != (int)w.node)
		return -EINVAL;

	mutex_lock(&rustos_share_lock);
	if (rustos_window_set &&
	    memcmp(&rustos_window, &w, sizeof(w)) != 0 && rustos_live_shares)
		result = -EBUSY; /* live pins were translated with the old one */
	if (!result) {
		rustos_window = w;
		rustos_window_set = true;
	}
	mutex_unlock(&rustos_share_lock);
	return result;
}

/* ---- share teardown ------------------------------------------------------ */

/* The share is already unlinked; this may sleep (the exporter may free). */
static void rustos_share_free(struct rustos_share *share)
{
	kvfree(share->extents);
	dma_buf_unmap_attachment_unlocked(share->att, share->sgt,
					  DMA_BIDIRECTIONAL);
	dma_buf_detach(share->buf, share->att);
	dma_buf_put(share->buf);
	kfree(share);
}

/* rustos_share_lock held: refuse if any extent overlaps a live share with a
 * different cache attribute (WB vs WC). */
static bool rustos_share_cache_conflict(const struct rustos_gpu_share_extent *extents,
					u32 count, u32 cache)
{
	struct rustos_share *live;
	u32 i, j;

	list_for_each_entry(live, &rustos_shares, link) {
		if (live->cache == cache)
			continue;
		for (i = 0; i < count; i++) {
			u64 a0 = extents[i].pfn;
			u64 a1 = a0 + extents[i].pages;

			for (j = 0; j < live->extent_count; j++) {
				u64 b0 = live->extents[j].pfn;
				u64 b1 = b0 + live->extents[j].pages;

				if (a0 < b1 && b0 < a1)
					return true;
			}
		}
	}
	return false;
}

static void rustos_share_free_list(struct list_head *dead)
{
	struct rustos_share *share, *next;

	list_for_each_entry_safe(share, next, dead, link) {
		list_del(&share->link);
		rustos_share_free(share);
	}
}

/* rustos_share_lock held; moves matching shares to @dead. */
static u64 rustos_share_unlink_matching(struct list_head *dead, bool all,
					u64 generation)
{
	struct rustos_share *share, *next;
	u64 count = 0;

	list_for_each_entry_safe(share, next, &rustos_shares, link) {
		if (!all && share->generation != generation)
			continue;
		list_move_tail(&share->link, dead);
		rustos_live_shares--;
		rustos_live_pages -= share->bytes >> PAGE_SHIFT;
		rustos_releases++;
		count++;
	}
	return count;
}

/* ---- ATTACH ------------------------------------------------------------- */

struct rustos_extent_builder {
	struct rustos_gpu_share_extent *list;
	u32 cap;
	u32 count;
	u64 total_pages;
	u64 pages_outside;
	u64 node_fallbacks;
	u64 next_phys; /* DVM physical address that would extend the last run */
	bool open;
	bool overflow;
	bool no_page;
};

static void rustos_extent_add(struct rustos_extent_builder *b,
			      const struct rustos_gpu_share_window *w,
			      struct page *page)
{
	phys_addr_t phys = page_to_phys(page);
	u64 offset;

	b->total_pages++;
	if (phys < w->dvm_gpa || phys - w->dvm_gpa >= w->bytes) {
		b->pages_outside++;
		if (page_to_nid(page) != (int)w->node)
			b->node_fallbacks++;
		return;
	}
	if (b->pages_outside || b->overflow)
		return;
	offset = phys - w->dvm_gpa;
	if (b->open && phys == b->next_phys) {
		b->list[b->count - 1].pages++;
	} else if (b->count < b->cap) {
		b->list[b->count].pfn = (w->rustos_gpa + offset) >> PAGE_SHIFT;
		b->list[b->count].pages = 1;
		b->count++;
		b->open = true;
	} else {
		b->overflow = true;
		return;
	}
	b->next_phys = phys + PAGE_SIZE;
}

static int rustos_share_attach_one(const struct rustos_gpu_share_window *w,
				   struct rustos_share *share, u64 expected,
				   struct rustos_extent_builder *b)
{
	struct sg_page_iter piter;
	struct sg_table *sgt = share->sgt;

	for_each_sgtable_page(sgt, &piter, 0) {
		struct page *page = sg_page_iter_page(&piter);

		/* An exporter handing out device memory (VRAM) has no page. */
		if (!page || !pfn_valid(page_to_pfn(page)))
			return -EINVAL;
		/* The share must not be larger than the dma-buf it came from. */
		if (b->total_pages >= expected >> PAGE_SHIFT)
			return -EIO;
		rustos_extent_add(b, w, page);
	}
	if (b->total_pages != expected >> PAGE_SHIFT)
		return -EIO;
	return 0;
}

static int rustos_ioctl_attach(void __user *argp)
{
	struct rustos_gpu_share_attach req;
	struct rustos_gpu_share_window w;
	struct rustos_extent_builder b = { };
	struct rustos_share *share;
	struct dma_buf *buf;
	size_t list_bytes;
	u32 cache;
	int result;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if ((req.flags & ~RUSTOS_GPU_SHARE_FLAG_WC) || req.reserved ||
	    req.dmabuf_fd < 0 ||
	    req.generation == 0 || req.generation > U32_MAX ||
	    !req.expected_bytes ||
	    !IS_ALIGNED(req.expected_bytes, PAGE_SIZE) ||
	    req.expected_bytes > RUSTOS_GPU_POOL_MAX_BO_BYTES ||
	    !req.extents_ptr || !req.extents_cap ||
	    req.extents_cap > RUSTOS_GPU_POOL_MAX_EXTENTS)
		return -EINVAL;
	cache = (req.flags & RUSTOS_GPU_SHARE_FLAG_WC) ?
		RUSTOS_GPU_POOL_CACHE_WC : RUSTOS_GPU_POOL_CACHE_WB;

	mutex_lock(&rustos_share_lock);
	if (!rustos_window_set || !rustos_dma_ready) {
		mutex_unlock(&rustos_share_lock);
		return -ENODEV;
	}
	w = rustos_window;
	if (rustos_live_shares >= RUSTOS_GPU_SHARE_MAX_LIVE) {
		mutex_unlock(&rustos_share_lock);
		return -ENOSPC;
	}
	mutex_unlock(&rustos_share_lock);

	buf = dma_buf_get(req.dmabuf_fd);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	if (buf->size != req.expected_bytes) {
		result = -EINVAL;
		goto put_buf;
	}
	share = kzalloc(sizeof(*share), GFP_KERNEL);
	if (!share) {
		result = -ENOMEM;
		goto put_buf;
	}
	share->buf = buf;
	share->bytes = buf->size;
	share->generation = req.generation;
	INIT_LIST_HEAD(&share->link);

	/* Static importer: no importer_ops, so the exporter pins on map. */
	share->att = dma_buf_attach(buf, rustos_share_misc.this_device);
	if (IS_ERR(share->att)) {
		result = PTR_ERR(share->att);
		kfree(share);
		goto put_buf;
	}
	share->sgt = dma_buf_map_attachment_unlocked(share->att,
						     DMA_BIDIRECTIONAL);
	if (IS_ERR(share->sgt)) {
		result = PTR_ERR(share->sgt);
		dma_buf_detach(buf, share->att);
		kfree(share);
		goto put_buf;
	}

	b.cap = req.extents_cap;
	b.list = kvmalloc_array(b.cap, sizeof(*b.list), GFP_KERNEL);
	if (!b.list) {
		result = -ENOMEM;
		goto unpin;
	}
	result = rustos_share_attach_one(&w, share, req.expected_bytes, &b);
	if (result)
		goto unpin;
	if (b.pages_outside) {
		u64 live_shares, live_pages;
		pg_data_t *pgdat = NODE_DATA(w.node);
		unsigned long nfree = 0;
		unsigned long nmanaged = 0;
		unsigned long nlow = 0;
		unsigned long nhigh = 0;
		unsigned long nfile = atomic_long_read(&pgdat->vm_stat[NR_FILE_PAGES]);
		int zid;

		for (zid = 0; zid < MAX_NR_ZONES; zid++) {
			struct zone *z = &pgdat->node_zones[zid];

			if (!populated_zone(z))
				continue;
			nmanaged += zone_managed_pages(z);
			nfree += zone_page_state(z, NR_FREE_PAGES);
			nlow += low_wmark_pages(z);
			nhigh += high_wmark_pages(z);
		}

		mutex_lock(&rustos_share_lock);
		rustos_pages_outside += b.pages_outside;
		rustos_node_fallbacks += b.node_fallbacks;
		live_shares = rustos_live_shares;
		live_pages = rustos_live_pages;
		mutex_unlock(&rustos_share_lock);
		pr_warn_ratelimited("rustos_gpu_share: refusing buffer: %llu of %llu pages outside the pool window (%llu on another NUMA node, live_shares=%llu live_pages=%llu n%u_managed=%lu free=%lu low=%lu high=%lu file=%lu)\n",
				    b.pages_outside, b.total_pages,
				    b.node_fallbacks, live_shares, live_pages,
				    w.node, nmanaged, nfree, nlow, nhigh, nfile);
		result = -EXDEV;
		goto unpin;
	}
	if (b.overflow) {
		result = -E2BIG;
		goto unpin;
	}

	list_bytes = (size_t)b.count * sizeof(*b.list);
	if (copy_to_user(u64_to_user_ptr(req.extents_ptr), b.list,
			 list_bytes)) {
		result = -EFAULT;
		goto unpin;
	}

	/*
	 * Publish: from here the lease is owned by the module. The reply is
	 * copied while the id is still private so a failed copy leaves nothing
	 * behind that the caller cannot name.
	 */
	mutex_lock(&rustos_share_lock);
	if (!rustos_window_set ||
	    memcmp(&rustos_window, &w, sizeof(w)) != 0) {
		mutex_unlock(&rustos_share_lock);
		result = -EAGAIN; /* the window moved while we translated */
		goto unpin;
	}
	if (rustos_share_cache_conflict(b.list, b.count, cache)) {
		mutex_unlock(&rustos_share_lock);
		result = -EBUSY; /* conflicting WB/WC alias on the same PFN */
		goto unpin;
	}
	do {
		rustos_next_seq++;
	} while (!rustos_next_seq);
	req.share_id = (req.generation << 32) | rustos_next_seq;
	req.bytes = share->bytes;
	req.extent_count = b.count;
	req.cache = cache;
	if (copy_to_user(argp, &req, sizeof(req))) {
		mutex_unlock(&rustos_share_lock);
		result = -EFAULT;
		goto unpin;
	}
	share->id = req.share_id;
	share->cache = cache;
	share->extent_count = b.count;
	share->extents = b.list;
	b.list = NULL;
	list_add_tail(&share->link, &rustos_shares);
	rustos_live_shares++;
	rustos_live_pages += b.total_pages;
	rustos_attaches++;
	mutex_unlock(&rustos_share_lock);
	return 0; /* the share keeps the dma_buf_get() reference and extents */

unpin:
	kvfree(b.list);
	dma_buf_unmap_attachment_unlocked(share->att, share->sgt,
					  DMA_BIDIRECTIONAL);
	dma_buf_detach(buf, share->att);
	kfree(share);
put_buf:
	if (result) {
		mutex_lock(&rustos_share_lock);
		rustos_refused++;
		mutex_unlock(&rustos_share_lock);
	}
	dma_buf_put(buf);
	return result;
}

/* ---- RELEASE / RELEASE_GENERATION / EPOCH / STATS -------------------------- */

static int rustos_ioctl_release(void __user *argp)
{
	struct rustos_gpu_share_release req;
	struct rustos_share *share, *found = NULL;
	int result = 0;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (!req.share_id || req.generation != (req.share_id >> 32))
		return -EINVAL;

	mutex_lock(&rustos_share_lock);
	list_for_each_entry(share, &rustos_shares, link) {
		if (share->id == req.share_id) {
			found = share;
			break;
		}
	}
	if (found) {
		list_del_init(&found->link);
		rustos_live_shares--;
		rustos_live_pages -= found->bytes >> PAGE_SHIFT;
		rustos_releases++;
	} else {
		result = -ENOENT;
	}
	mutex_unlock(&rustos_share_lock);
	if (found)
		rustos_share_free(found);
	return result;
}

static int rustos_ioctl_release_generation(void __user *argp)
{
	struct rustos_gpu_share_release_generation req;
	LIST_HEAD(dead);

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (!req.generation || req.generation > U32_MAX || req.released)
		return -EINVAL;
	mutex_lock(&rustos_share_lock);
	req.released = rustos_share_unlink_matching(&dead, false,
						    req.generation);
	mutex_unlock(&rustos_share_lock);
	rustos_share_free_list(&dead);
	return copy_to_user(argp, &req, sizeof(req)) ? -EFAULT : 0;
}

/*
 * A new RustOS boot has no mappings of the previous one, and the previous
 * RustOS can no longer send BO_UNSHARE. The worker reports the header's
 * RUSTOS_EPOCH here; a change releases every share. The first report after
 * module load only records the epoch (nothing can be pinned yet).
 */
static int rustos_ioctl_epoch(void __user *argp)
{
	struct rustos_gpu_share_epoch req;
	LIST_HEAD(dead);

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (!req.epoch || req.released)
		return -EINVAL;
	mutex_lock(&rustos_share_lock);
	if (rustos_epoch && rustos_epoch != req.epoch)
		req.released = rustos_share_unlink_matching(&dead, true, 0);
	rustos_epoch = req.epoch;
	mutex_unlock(&rustos_share_lock);
	rustos_share_free_list(&dead);
	return copy_to_user(argp, &req, sizeof(req)) ? -EFAULT : 0;
}

static int rustos_ioctl_stats(void __user *argp)
{
	struct rustos_gpu_share_stats stats = { };

	mutex_lock(&rustos_share_lock);
	stats.live_shares = rustos_live_shares;
	stats.live_pages = rustos_live_pages;
	stats.attaches = rustos_attaches;
	stats.releases = rustos_releases;
	stats.refused_attaches = rustos_refused;
	stats.pages_outside_window = rustos_pages_outside;
	stats.node_fallback_pages = rustos_node_fallbacks;
	stats.epoch = rustos_epoch;
	mutex_unlock(&rustos_share_lock);
	return copy_to_user(argp, &stats, sizeof(stats)) ? -EFAULT : 0;
}

static long rustos_share_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case RUSTOS_GPU_SHARE_IOC_SET_WINDOW:
		return rustos_ioctl_set_window(argp);
	case RUSTOS_GPU_SHARE_IOC_ATTACH:
		return rustos_ioctl_attach(argp);
	case RUSTOS_GPU_SHARE_IOC_RELEASE:
		return rustos_ioctl_release(argp);
	case RUSTOS_GPU_SHARE_IOC_RELEASE_GENERATION:
		return rustos_ioctl_release_generation(argp);
	case RUSTOS_GPU_SHARE_IOC_EPOCH:
		return rustos_ioctl_epoch(argp);
	case RUSTOS_GPU_SHARE_IOC_STATS:
		return rustos_ioctl_stats(argp);
	default:
		return -ENOTTY;
	}
}

/*
 * Deliberately no .release: the lease belongs to the module, not to the file
 * descriptor, so a worker that dies or re-executes leaves every pin in place.
 */
static const struct file_operations rustos_share_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = rustos_share_ioctl,
	.compat_ioctl = rustos_share_ioctl,
	.llseek = noop_llseek,
};

static struct miscdevice rustos_share_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = RUSTOS_GPU_SHARE_NAME,
	.fops = &rustos_share_fops,
	.mode = 0600,
};

static int __init rustos_share_init(void)
{
	struct device *dev;
	int result;

	result = misc_register(&rustos_share_misc);
	if (result)
		return result;
	dev = rustos_share_misc.this_device;
	/*
	 * Exporters map the sg_table for this device (dma_map_sgtable). A misc
	 * device has no DMA mask by default and the mapping would be refused.
	 * No IOMMU group is involved and the dma addresses are never used: the
	 * module only reads the pages.
	 */
	mutex_lock(&rustos_share_lock);
	dev->coherent_dma_mask = DMA_BIT_MASK(64);
	dev->dma_mask = &dev->coherent_dma_mask;
	rustos_dma_ready = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(64)) == 0;
	mutex_unlock(&rustos_share_lock);
	if (!rustos_dma_ready) {
		misc_deregister(&rustos_share_misc);
		return -EIO;
	}
	if (gpu_pool_node >= 0 && gpu_pool_node < MAX_NUMNODES &&
	    node_online(gpu_pool_node)) {
		struct pci_dev *pdev = NULL;

		for_each_pci_dev(pdev) {
			if (pdev->vendor == PCI_VENDOR_ID_ATI &&
			    (pdev->class >> 16) == PCI_BASE_CLASS_DISPLAY) {
				set_dev_node(&pdev->dev, gpu_pool_node);
				dev_info(&pdev->dev,
					 "rustos_gpu_share: steered PCI display device to NUMA node %d\n",
					 gpu_pool_node);
			}
		}
	}
	return 0;
}

static void __exit rustos_share_exit(void)
{
	LIST_HEAD(dead);

	misc_deregister(&rustos_share_misc);
	mutex_lock(&rustos_share_lock);
	rustos_share_unlink_matching(&dead, true, 0);
	mutex_unlock(&rustos_share_lock);
	rustos_share_free_list(&dead);
}

module_init(rustos_share_init);
module_exit(rustos_share_exit);

MODULE_AUTHOR("RustOS");
MODULE_DESCRIPTION("RustOS GPU pool share: static dma-buf importer with module-owned leases");
MODULE_LICENSE("GPL");
MODULE_VERSION("1");
