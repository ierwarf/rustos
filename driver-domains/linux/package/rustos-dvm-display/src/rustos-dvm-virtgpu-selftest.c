/* Private virtio-gpu 3D self-test for the RustOS Linux driver domain.
 *
 * Exercises exactly the render-node surface that an unmodified Mesa virgl
 * winsys uses for explicit-transfer rendering (GETPARAM, GET_CAPS, CONTEXT_INIT,
 * RESOURCE_CREATE, EXECBUFFER with a fence fd, WAIT, TRANSFER_FROM_HOST, MAP)
 * and nothing else: no KMS, no master, no libEGL/GBM. A guest-visible pixel
 * read back after a host-side clear proves the DVM can execute the virgl
 * command stream and fence the work. It is the backend reference for the
 * RustOS<->DVM render worker; it is not an application interface.
 *
 * Only the relay's private paired boot config starts it; ordinary boots never
 * launch it and applications cannot request it.
 */
#define _GNU_SOURCE
#include <drm/virtgpu_drm.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sync_file.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <xf86drm.h>

#define TAG "rustos-dvm-virtgpu-selftest"
#define RENDER_WAIT_MS 30000
#define FENCE_WAIT_MS 5000

/* virglrenderer wire values (src/virtio/virtio-gpu/virgl_hw.h, virgl_protocol.h
 * in the pinned Mesa 26.1.2). */
#define VIRGL_CCMD_CREATE_OBJECT 1U
#define VIRGL_CCMD_SET_FRAMEBUFFER_STATE 5U
#define VIRGL_CCMD_CLEAR 7U
#define VIRGL_OBJECT_SURFACE 8U
#define VIRGL_FORMAT_B8G8R8A8_UNORM 1U
#define VIRGL_BIND_RENDER_TARGET (1U << 1)
#define VIRGL_BIND_SAMPLER_VIEW (1U << 3)
#define PIPE_TEXTURE_2D 2U
#define PIPE_CLEAR_COLOR0 (1U << 2)
#define VIRGL_CMD0(cmd, obj, len) ((cmd) | ((obj) << 8) | ((len) << 16))

#define CAPSET_VIRGL 1U
#define CAPSET_VIRGL2 2U
#define SURFACE_WIDTH 64U
#define SURFACE_HEIGHT 64U
#define SURFACE_STRIDE (SURFACE_WIDTH * 4U)
#define SURFACE_BYTES (SURFACE_STRIDE * SURFACE_HEIGHT)

static _Noreturn void fail(const char *stage, int code)
{
    fprintf(stderr, TAG ": FAIL stage=%s code=%d\n", stage, code);
    exit(EXIT_FAILURE);
}

static int checked_ioctl(int fd, unsigned long request, void *argument, const char *stage)
{
    int result;
    do {
        result = ioctl(fd, request, argument);
    } while (result < 0 && (errno == EINTR || errno == EAGAIN));
    if (result < 0)
        fail(stage, errno);
    return result;
}

static uint64_t now_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

/* The one registered virtio-gpu render node. Retries until the driver has
 * probed: the relay launches this at boot, possibly ahead of virtio_gpu. */
static int open_virtio_render_node(void)
{
    const uint64_t deadline = now_ms() + RENDER_WAIT_MS;
    for (;;) {
        drmDevicePtr devices[16] = {0};
        int count = drmGetDevices2(0, devices, 16);
        int render = -1;
        for (int i = 0; i < count && render < 0; ++i) {
            const drmDevicePtr device = devices[i];
            if (device->bustype != DRM_BUS_PCI || !(device->available_nodes & (1 << DRM_NODE_RENDER)) ||
                device->deviceinfo.pci->vendor_id != 0x1af4 || device->deviceinfo.pci->device_id != 0x1050)
                continue;
            render = open(device->nodes[DRM_NODE_RENDER], O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        }
        if (count > 0)
            drmFreeDevices(devices, count);
        if (render >= 0)
            return render;
        if (now_ms() >= deadline)
            fail("virtio-render-node-absent", ENODEV);
        usleep(100 * 1000);
    }
}

static uint64_t getparam(int fd, uint64_t param, const char *stage)
{
    struct drm_virtgpu_getparam request = { .param = param };
    uint64_t value = 0;
    request.value = (uintptr_t)&value;
    checked_ioctl(fd, DRM_IOCTL_VIRTGPU_GETPARAM, &request, stage);
    return value;
}

static int wait_fence(int fence_fd)
{
    struct pollfd poll_fd = { .fd = fence_fd, .events = POLLIN };
    int ready;
    do {
        ready = poll(&poll_fd, 1, FENCE_WAIT_MS);
    } while (ready < 0 && errno == EINTR);
    if (ready < 0)
        fail("fence-poll", errno);
    if (ready == 0)
        fail("fence-timeout", ETIMEDOUT);
    if (poll_fd.revents & (POLLHUP | POLLNVAL))
        fail("fence-poll-event", EIO);
    struct sync_file_info info = { 0 };
    checked_ioctl(fence_fd, SYNC_IOC_FILE_INFO, &info, "fence-status");
    return info.status;
}

int main(void)
{
    int fd = open_virtio_render_node();
    drmVersionPtr version = drmGetVersion(fd);
    if (!version || strcmp(version->name, "virtio_gpu") != 0)
        fail("wrong-drm-driver", ENODEV);
    printf(TAG ": driver=%s version=%d.%d.%d\n", version->name, version->version_major, version->version_minor,
           version->version_patchlevel);
    drmFreeVersion(version);

    const uint64_t has_3d = getparam(fd, VIRTGPU_PARAM_3D_FEATURES, "param-3d");
    const uint64_t capset_fix = getparam(fd, VIRTGPU_PARAM_CAPSET_QUERY_FIX, "param-capset-fix");
    const uint64_t blob = getparam(fd, VIRTGPU_PARAM_RESOURCE_BLOB, "param-blob");
    const uint64_t host_visible = getparam(fd, VIRTGPU_PARAM_HOST_VISIBLE, "param-host-visible");
    const uint64_t context_init = getparam(fd, VIRTGPU_PARAM_CONTEXT_INIT, "param-context-init");
    const uint64_t capsets = getparam(fd, VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs, "param-capsets");
    printf(TAG ": params 3d=%llu capset_fix=%llu blob=%llu host_visible=%llu context_init=%llu capsets=%#llx\n",
           (unsigned long long)has_3d, (unsigned long long)capset_fix, (unsigned long long)blob,
           (unsigned long long)host_visible, (unsigned long long)context_init, (unsigned long long)capsets);
    if (has_3d != 1U)
        fail("virgl-3d-absent", ENODEV);
    if (!(capsets & (1ULL << CAPSET_VIRGL)) && !(capsets & (1ULL << CAPSET_VIRGL2)))
        fail("virgl-capset-absent", ENODEV);

    uint32_t capset = (capsets & (1ULL << CAPSET_VIRGL2)) ? CAPSET_VIRGL2 : CAPSET_VIRGL;
    static uint8_t caps[4096];
    struct drm_virtgpu_get_caps get_caps = {
        .cap_set_id = capset,
        .cap_set_ver = 0,
        .addr = (uintptr_t)caps,
        .size = sizeof(caps),
    };
    checked_ioctl(fd, DRM_IOCTL_VIRTGPU_GET_CAPS, &get_caps, "get-caps");
    uint32_t max_version;
    memcpy(&max_version, caps, sizeof(max_version));
    printf(TAG ": capset=%u caps.max_version=%u\n", capset, max_version);

    struct drm_virtgpu_context_set_param context_params[1] = {
        { .param = VIRTGPU_CONTEXT_PARAM_CAPSET_ID, .value = capset },
    };
    struct drm_virtgpu_context_init init = {
        .num_params = 1,
        .ctx_set_params = (uintptr_t)context_params,
    };
    if (context_init)
        checked_ioctl(fd, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &init, "context-init");

    struct drm_virtgpu_resource_create create = {
        .target = PIPE_TEXTURE_2D,
        .format = VIRGL_FORMAT_B8G8R8A8_UNORM,
        .bind = VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW,
        .width = SURFACE_WIDTH,
        .height = SURFACE_HEIGHT,
        .depth = 1,
        .array_size = 1,
        .last_level = 0,
        .nr_samples = 0,
        .flags = 0,
        .size = SURFACE_BYTES,
        .stride = SURFACE_STRIDE,
    };
    checked_ioctl(fd, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &create, "resource-create");
    printf(TAG ": resource bo=%u res=%u\n", create.bo_handle, create.res_handle);

    struct drm_virtgpu_map map = { .handle = create.bo_handle };
    checked_ioctl(fd, DRM_IOCTL_VIRTGPU_MAP, &map, "map");
    volatile uint8_t *pixels = mmap(NULL, SURFACE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)map.offset);
    if (pixels == MAP_FAILED)
        fail("mmap", errno);
    /* A sentinel the host clear can never produce, so a pass proves the bytes
     * came back from the renderer and were not left by this process. */
    for (uint32_t i = 0; i < SURFACE_BYTES; ++i)
        pixels[i] = 0xa5;

    const uint32_t surface_handle = 1;
    /* Green with full alpha: B8G8R8A8 memory order is B,G,R,A = 00 ff 00 ff. */
    const float color[4] = { 0.0f, 1.0f, 0.0f, 1.0f };
    uint32_t color_bits[4];
    memcpy(color_bits, color, sizeof(color));
    const double depth = 0.0;
    uint32_t depth_bits[2];
    memcpy(depth_bits, &depth, sizeof(depth));
    const uint32_t commands[] = {
        VIRGL_CMD0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SURFACE, 5),
        surface_handle, create.res_handle, VIRGL_FORMAT_B8G8R8A8_UNORM, 0, 0,
        VIRGL_CMD0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, 3),
        1, 0, surface_handle,
        VIRGL_CMD0(VIRGL_CCMD_CLEAR, 0, 8),
        PIPE_CLEAR_COLOR0, color_bits[0], color_bits[1], color_bits[2], color_bits[3],
        depth_bits[0], depth_bits[1], 0,
    };
    uint32_t bo_handles[1] = { create.bo_handle };
    struct drm_virtgpu_execbuffer exec = {
        .flags = VIRTGPU_EXECBUF_FENCE_FD_OUT,
        .size = sizeof(commands),
        .command = (uintptr_t)commands,
        .bo_handles = (uintptr_t)bo_handles,
        .num_bo_handles = 1,
        .fence_fd = -1,
    };
    checked_ioctl(fd, DRM_IOCTL_VIRTGPU_EXECBUFFER, &exec, "execbuffer");
    if (exec.fence_fd < 0)
        fail("no-out-fence", EPROTO);
    if (wait_fence(exec.fence_fd) != 1)
        fail("clear-fence-status", EIO);
    close(exec.fence_fd);
    printf(TAG ": clear fenced\n");

    struct drm_virtgpu_3d_transfer_from_host transfer = {
        .bo_handle = create.bo_handle,
        .box = { .x = 0, .y = 0, .z = 0, .w = SURFACE_WIDTH, .h = SURFACE_HEIGHT, .d = 1 },
        .level = 0,
        .offset = 0,
        /* The kernel refuses a stride on a non-blob resource: the host derives
         * the layout from the resource, so the shadow is tightly packed. */
        .stride = 0,
        .layer_stride = 0,
    };
    checked_ioctl(fd, DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, &transfer, "transfer-from-host");
    struct drm_virtgpu_3d_wait wait = { .handle = create.bo_handle, .flags = 0 };
    checked_ioctl(fd, DRM_IOCTL_VIRTGPU_WAIT, &wait, "wait");

    uint32_t mismatches = 0;
    for (uint32_t i = 0; i < SURFACE_BYTES; i += 4) {
        if (pixels[i] != 0x00 || pixels[i + 1] != 0xff || pixels[i + 2] != 0x00 || pixels[i + 3] != 0xff)
            mismatches++;
    }
    if (mismatches != 0) {
        fprintf(stderr, TAG ": first pixel %02x %02x %02x %02x mismatches=%u\n", pixels[0], pixels[1], pixels[2],
                pixels[3], mismatches);
        fail("pixel-mismatch", EIO);
    }
    munmap((void *)pixels, SURFACE_BYTES);
    struct drm_gem_close close_request = { .handle = create.bo_handle };
    checked_ioctl(fd, DRM_IOCTL_GEM_CLOSE, &close_request, "gem-close");

    /* Unknown opcode, zero payload: the VMM/renderer must reject this
     * submission. A returned sync_file must carry EIO, not success. Keep
     * this last because virgl may mark the test-only context unusable. */
    const uint32_t rejected_command = VIRGL_CMD0(0xffU, 0U, 0U);
    struct drm_virtgpu_execbuffer rejected = {
        .flags = VIRTGPU_EXECBUF_FENCE_FD_OUT,
        .size = sizeof(rejected_command),
        .command = (uintptr_t)&rejected_command,
        .fence_fd = -1,
    };
    checked_ioctl(fd, DRM_IOCTL_VIRTGPU_EXECBUFFER, &rejected, "negative-execbuffer");
    if (rejected.fence_fd < 0 || wait_fence(rejected.fence_fd) != -EIO)
        fail("rejected-submit-fence-status", EPROTO);
    close(rejected.fence_fd);
    printf(TAG ": rejected-submit sync_file=-5\n");
    close(fd);
    printf(TAG ": PASS pixels=%u capset=%u fence=signaled readback=host\n", SURFACE_WIDTH * SURFACE_HEIGHT,
           capset);
    return EXIT_SUCCESS;
}
