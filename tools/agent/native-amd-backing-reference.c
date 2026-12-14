/* Same-kernel AMD GTT control for the DVM worker's physical backing path.
 * No PCI binding, KMS, RustOS aperture or VFIO/IOMMU test is performed here. */
#define main rustos_app_backing_entry
#include "../../driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-app-backing.c"
#undef main
#include <amdgpu.h>
#include <amdgpu_drm.h>

static int shared_buffer(amdgpu_device_handle device)
{
    struct amdgpu_bo_alloc_request request = {
        .alloc_size = APP_BACKING_BYTES,
        .phys_alignment = APP_BACKING_PAGE,
        .preferred_heap = AMDGPU_GEM_DOMAIN_GTT,
    };
    amdgpu_bo_handle handle;
    int error = amdgpu_bo_alloc(device, &request, &handle);
    if (error)
        fail("host-gtt-create", (unsigned)-error);
    uint32_t fd;
    if ((error = amdgpu_bo_export(handle, amdgpu_bo_handle_type_dma_buf_fd, &fd)) != 0)
        fail("host-gtt-export", (unsigned)-error);
    /* Keep the owners out of FD 3 and 4, which the worker reserves. */
    const int retained = fcntl((int)fd, F_DUPFD_CLOEXEC, 16);
    if (retained < 0)
        fail("host-gtt-retain", (unsigned)errno);
    close((int)fd);
    if ((error = amdgpu_bo_free(handle)) != 0)
        fail("host-gtt-drop-handle", (unsigned)-error);
    return retained;
}

static uint8_t test_byte(size_t index, unsigned round)
{
    return (uint8_t)(index * 43 + index / 256 + round * 113);
}

int main(void)
{
    int render = open_registered_gpu(0);
    amdgpu_device_handle device;
    uint32_t major, minor;
    int error = amdgpu_device_initialize(render, &major, &minor, &device);
    if (error)
        fail("host-amdgpu-initialize", (unsigned)-error);
    int fds[2] = { shared_buffer(device), shared_buffer(device) };
    if ((error = amdgpu_device_deinitialize(device)) != 0)
        fail("host-amdgpu-deinitialize", (unsigned)-error);
    close(render);
    struct stat a, b;
    if (fstat(fds[0], &a) != 0 || fstat(fds[1], &b) != 0 ||
        (a.st_dev == b.st_dev && a.st_ino == b.st_ino))
        fail("host-distinct-gtt-buffers", EINVAL);

    for (unsigned round = 0; round < 2; ++round) {
        const int src = fds[round], dest = fds[1 - round];
        if (dup2(src, APP_BACKING_SOURCE_FD) < 0 || dup2(dest, APP_BACKING_DEST_FD) < 0)
            fail("host-pass-gtt-buffers", (unsigned)errno);
        uint8_t *source = map_page(src, 0, PROT_READ | PROT_WRITE);
        uint8_t *destination = map_page(dest, 0, PROT_READ | PROT_WRITE);
        cpu_sync(src, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
        cpu_sync(dest, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
        for (size_t i = 0; i < APP_BACKING_PAGE; ++i) {
            source[i] = test_byte(i, round);
            destination[i] = (uint8_t)~source[i];
        }
        cpu_sync(dest, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
        cpu_sync(src, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
        gpu_copy(0);
        cpu_sync(dest, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        for (size_t i = 0; i < APP_BACKING_PAGE; ++i) {
            if (destination[i] != test_byte(i, round))
                fail("host-gtt-content", (unsigned)i);
        }
        cpu_sync(dest, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        unmap_page(destination);
        unmap_page(source);
    }
    close(APP_BACKING_SOURCE_FD);
    close(APP_BACKING_DEST_FD);
    close(fds[0]);
    close(fds[1]);
    fprintf(stderr, "native AMD GTT same-kernel reference PASS rounds=2 verified_bytes=%u\n",
            2U * APP_BACKING_PAGE);
    return 0;
}
