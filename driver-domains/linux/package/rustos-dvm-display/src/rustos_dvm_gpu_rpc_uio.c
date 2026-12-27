// SPDX-License-Identifier: GPL-2.0-only
/*
 * Minimal RustOS GPU-render RPC ivshmem adapter.
 *
 * It binds only an exact RSDVMGR1 aperture, allocates one MSI-X vector, maps
 * only that fixed aperture into the render worker, and converts a UIO
 * irqcontrol write into the fixed peer-0/vector-0 doorbell. Userspace never
 * receives raw BAR0 MMIO authority. The worker re-validates every header and
 * ring word it reads; this probe only refuses an aperture that cannot be one.
 */

#include <linux/build_bug.h>
#include <linux/io.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uio_driver.h>
#include <linux/unaligned.h>

#define RUSTOS_IVSHMEM_VENDOR_ID 0x1af4
#define RUSTOS_IVSHMEM_DEVICE_ID 0x1110
#define RUSTOS_IVSHMEM_REGISTERS_BAR 0
#define RUSTOS_IVSHMEM_SHARED_BAR 2
#define RUSTOS_IVSHMEM_DOORBELL_OFFSET 12U
#define RUSTOS_DVM_GPU_RPC_MSIX_VECTORS 1
#define RUSTOS_DVM_GPU_RPC_UIO_NAME "rustos-dvm-gpu-rpc"

#define RUSTOS_DVM_GPU_RPC_VERSION 1U
#define RUSTOS_DVM_GPU_RPC_HEADER_BYTES 4096U
#define RUSTOS_DVM_GPU_RPC_RECORD_BYTES 128U
#define RUSTOS_DVM_GPU_RPC_RING_DEPTH 64U
#define RUSTOS_DVM_GPU_RPC_SLOT_BYTES (1024U * 1024U)
#define RUSTOS_DVM_GPU_RPC_SLOT_COUNT 48U
#define RUSTOS_DVM_GPU_RPC_DATA_OFFSET (64ULL * 1024ULL)
#define RUSTOS_DVM_GPU_RPC_APERTURE_BYTES (64ULL * 1024ULL * 1024ULL)
#define RUSTOS_DVM_GPU_RPC_USED_BYTES \
	(RUSTOS_DVM_GPU_RPC_DATA_OFFSET + \
	 (u64)RUSTOS_DVM_GPU_RPC_SLOT_COUNT * RUSTOS_DVM_GPU_RPC_SLOT_BYTES)

static_assert(RUSTOS_DVM_GPU_RPC_USED_BYTES <=
	      RUSTOS_DVM_GPU_RPC_APERTURE_BYTES);
static_assert((RUSTOS_DVM_GPU_RPC_APERTURE_BYTES &
	      (RUSTOS_DVM_GPU_RPC_APERTURE_BYTES - 1ULL)) == 0ULL);

#define RUSTOS_DVM_GPU_RPC_FLAGS_OFFSET 40U
#define RUSTOS_DVM_GPU_RPC_GENERATION_OFFSET 48U
#define RUSTOS_DVM_GPU_RPC_REQ_PRODUCER_OFFSET 0x100U
#define RUSTOS_DVM_GPU_RPC_REQ_CONSUMER_OFFSET 0x140U
#define RUSTOS_DVM_GPU_RPC_CMP_PRODUCER_OFFSET 0x180U
#define RUSTOS_DVM_GPU_RPC_CMP_CONSUMER_OFFSET 0x1c0U
/* RUSTOS_READY, DVM_READY, POOL_READY, POOL_SIM, CTX_RINGS (gpu_rpc.rs). */
#define RUSTOS_DVM_GPU_RPC_KNOWN_FLAGS (BIT(0) | BIT(1) | BIT(2) | BIT(3) | BIT(4))

static const u8 rustos_dvm_gpu_rpc_magic[8] = {
	'R', 'S', 'D', 'V', 'M', 'G', 'R', '1'
};

struct rustos_dvm_gpu_rpc_uio {
	struct uio_info uio;
	void __iomem *doorbell;
	resource_size_t shared_start;
	resource_size_t shared_bytes;
};

static bool rustos_dvm_gpu_rpc_cursor_pair_valid(u64 producer, u64 consumer)
{
	return producer >= consumer &&
	       producer - consumer <= RUSTOS_DVM_GPU_RPC_RING_DEPTH;
}

static int rustos_dvm_gpu_rpc_validate_aperture(struct pci_dev *pdev)
{
	struct resource *shared =
		&pdev->resource[RUSTOS_IVSHMEM_SHARED_BAR];
	void __iomem *mapped;
	/* Geometry, flags and all four cursors end below 0x200. */
	u8 bytes[0x200];
	int result = -ENODEV;

	if (!(shared->flags & IORESOURCE_MEM) ||
	    !(shared->flags & IORESOURCE_PREFETCH) ||
	    resource_size(shared) != RUSTOS_DVM_GPU_RPC_APERTURE_BYTES)
		return -ENODEV;
	/* Every retained alias is WB; probe with the same memory type. */
	mapped = ioremap_cache(shared->start, sizeof(bytes));
	if (!mapped)
		return -ENOMEM;
	memcpy_fromio(bytes, mapped, sizeof(bytes));

	if (!memcmp(bytes, rustos_dvm_gpu_rpc_magic,
		    sizeof(rustos_dvm_gpu_rpc_magic)) &&
	    get_unaligned_le32(bytes + 8U) == RUSTOS_DVM_GPU_RPC_VERSION &&
	    get_unaligned_le32(bytes + 12U) == RUSTOS_DVM_GPU_RPC_HEADER_BYTES &&
	    get_unaligned_le64(bytes + 16U) ==
		    RUSTOS_DVM_GPU_RPC_APERTURE_BYTES &&
	    get_unaligned_le32(bytes + 24U) == RUSTOS_DVM_GPU_RPC_RING_DEPTH &&
	    get_unaligned_le32(bytes + 28U) == RUSTOS_DVM_GPU_RPC_RECORD_BYTES &&
	    get_unaligned_le32(bytes + 32U) == RUSTOS_DVM_GPU_RPC_SLOT_BYTES &&
	    get_unaligned_le32(bytes + 36U) == RUSTOS_DVM_GPU_RPC_SLOT_COUNT &&
	    !(get_unaligned_le32(bytes + RUSTOS_DVM_GPU_RPC_FLAGS_OFFSET) &
	      ~RUSTOS_DVM_GPU_RPC_KNOWN_FLAGS) &&
	    get_unaligned_le64(bytes + RUSTOS_DVM_GPU_RPC_GENERATION_OFFSET) &&
	    rustos_dvm_gpu_rpc_cursor_pair_valid(
		    get_unaligned_le64(bytes + RUSTOS_DVM_GPU_RPC_REQ_PRODUCER_OFFSET),
		    get_unaligned_le64(bytes + RUSTOS_DVM_GPU_RPC_REQ_CONSUMER_OFFSET)) &&
	    rustos_dvm_gpu_rpc_cursor_pair_valid(
		    get_unaligned_le64(bytes + RUSTOS_DVM_GPU_RPC_CMP_PRODUCER_OFFSET),
		    get_unaligned_le64(bytes + RUSTOS_DVM_GPU_RPC_CMP_CONSUMER_OFFSET)))
		result = 0;

	iounmap(mapped);
	return result;
}

static irqreturn_t rustos_dvm_gpu_rpc_irq(int irq, struct uio_info *info)
{
	return IRQ_HANDLED;
}

static int rustos_dvm_gpu_rpc_irq_control(struct uio_info *info, s32 irq_on)
{
	struct rustos_dvm_gpu_rpc_uio *state = info->priv;

	if (!state || irq_on != 1)
		return -EINVAL;
	/* Ring records, heap bytes and the Release cursor precede the doorbell. */
	wmb();
	writel(0, state->doorbell + RUSTOS_IVSHMEM_DOORBELL_OFFSET);
	return 0;
}

static int rustos_dvm_gpu_rpc_mmap(struct uio_info *info,
				   struct vm_area_struct *vma)
{
	struct rustos_dvm_gpu_rpc_uio *state = info->priv;
	unsigned long mapped_bytes = vma->vm_end - vma->vm_start;

	if (!state || vma->vm_pgoff != 0 || !mapped_bytes ||
	    mapped_bytes > state->shared_bytes)
		return -EINVAL;
	vm_flags_set(vma, VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
	/*
	 * BAR2 is coherent shared RAM above 4 GiB. RustOS maps it write-back, so
	 * clear the PAT cache bits here: header flags and cursors are cross-domain
	 * atomics and must not live behind a WC alias.
	 */
	vma->vm_page_prot = __pgprot(pgprot_val(vma->vm_page_prot) &
				     ~_PAGE_CACHE_MASK);
	return remap_pfn_range(vma, vma->vm_start,
			       state->shared_start >> PAGE_SHIFT, mapped_bytes,
			       vma->vm_page_prot);
}

static void rustos_dvm_gpu_rpc_free_vectors(void *data)
{
	pci_free_irq_vectors(data);
}

static int rustos_dvm_gpu_rpc_probe(struct pci_dev *pdev,
				    const struct pci_device_id *id)
{
	struct rustos_dvm_gpu_rpc_uio *state;
	struct resource *registers;
	struct resource *shared;
	int result;

	result = pcim_enable_device(pdev);
	if (result)
		return result;
	result = rustos_dvm_gpu_rpc_validate_aperture(pdev);
	if (result)
		return result;
	if (pci_msix_vec_count(pdev) != RUSTOS_DVM_GPU_RPC_MSIX_VECTORS)
		return -ENODEV;
	result = pci_alloc_irq_vectors(pdev, 1, 1, PCI_IRQ_MSIX);
	if (result < 0)
		return result;
	result = devm_add_action_or_reset(&pdev->dev,
					 rustos_dvm_gpu_rpc_free_vectors, pdev);
	if (result)
		return result;

	registers = &pdev->resource[RUSTOS_IVSHMEM_REGISTERS_BAR];
	shared = &pdev->resource[RUSTOS_IVSHMEM_SHARED_BAR];
	if (!(registers->flags & IORESOURCE_MEM) ||
	    resource_size(registers) <
		    RUSTOS_IVSHMEM_DOORBELL_OFFSET + sizeof(u32) ||
	    !(shared->flags & IORESOURCE_MEM) ||
	    !(shared->flags & IORESOURCE_PREFETCH) ||
	    resource_size(shared) != RUSTOS_DVM_GPU_RPC_APERTURE_BYTES)
		return -ENODEV;

	state = devm_kzalloc(&pdev->dev, sizeof(*state), GFP_KERNEL);
	if (!state)
		return -ENOMEM;
	state->doorbell = pcim_iomap(
		pdev, RUSTOS_IVSHMEM_REGISTERS_BAR,
		RUSTOS_IVSHMEM_DOORBELL_OFFSET + sizeof(u32));
	if (!state->doorbell)
		return -ENOMEM;
	state->shared_start = shared->start;
	state->shared_bytes = resource_size(shared);

	state->uio.name = RUSTOS_DVM_GPU_RPC_UIO_NAME;
	state->uio.version = "1";
	state->uio.irq = pci_irq_vector(pdev, 0);
	state->uio.handler = rustos_dvm_gpu_rpc_irq;
	state->uio.irqcontrol = rustos_dvm_gpu_rpc_irq_control;
	state->uio.mmap = rustos_dvm_gpu_rpc_mmap;
	state->uio.mem[0].name = "rustos-dvm-gpu-rpc-aperture";
	state->uio.mem[0].memtype = UIO_MEM_PHYS;
	state->uio.mem[0].addr = shared->start;
	state->uio.mem[0].size = resource_size(shared);
	state->uio.priv = state;
	pci_set_drvdata(pdev, state);

	result = devm_uio_register_device(&pdev->dev, &state->uio);
	if (!result)
		dev_info(&pdev->dev,
			 "RustOS gpu-rpc UIO bound: MSI-X vector=%ld BAR2=%pa+%pa\n",
			 (long)state->uio.irq, &shared->start,
			 &state->shared_bytes);
	return result;
}

static const struct pci_device_id rustos_dvm_gpu_rpc_ids[] = {
	{ PCI_DEVICE(RUSTOS_IVSHMEM_VENDOR_ID, RUSTOS_IVSHMEM_DEVICE_ID) },
	{ }
};
MODULE_DEVICE_TABLE(pci, rustos_dvm_gpu_rpc_ids);

static struct pci_driver rustos_dvm_gpu_rpc_driver = {
	.name = "rustos-dvm-gpu-rpc-uio",
	.id_table = rustos_dvm_gpu_rpc_ids,
	.probe = rustos_dvm_gpu_rpc_probe,
};
module_pci_driver(rustos_dvm_gpu_rpc_driver);

MODULE_AUTHOR("RustOS");
MODULE_DESCRIPTION("RustOS fixed GPU-render RPC ivshmem MSI-X adapter");
MODULE_LICENSE("GPL");
MODULE_VERSION("1");
