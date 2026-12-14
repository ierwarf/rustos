/* Private G0 worker. FD 3 and 4 are the actual DMA-BUFs from the app exporter.
 * Neither ordinary boots nor application-selected data can launch this tool.
 */
#define _GNU_SOURCE
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl3.h>
#include <drm_fourcc.h>
#include <errno.h>
#include <fcntl.h>
#include <gbm.h>
#include <linux/dma-buf.h>
#include <linux/sync_file.h>
#include <poll.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <xf86drm.h>
#include "rustos-dvm-app-backing.h"

static _Noreturn void fail(const char *stage, unsigned code)
{
    fprintf(stderr, "rustos-dvm-app-backing: FAIL stage=%s code=%#x\n", stage, code);
    exit(EXIT_FAILURE);
}

/* Failure after possible GPU submission is NOT retirement. Keep this
 * process and its imports alive until the test VM is torn down. The physical
 * lab must not reuse a dirty GPU in the same host boot. */
static _Noreturn void quarantine(unsigned code)
{
    fprintf(stderr, "rustos-dvm-app-backing: FAIL stage=gpu-quarantine code=%#x quiescence=unproven\n", code);
    for (;;)
        pause();
}

static void cpu_sync(int fd, uint64_t flags)
{
    struct dma_buf_sync sync = { .flags = flags };
    for (unsigned i = 0; i < 8; ++i) {
        if (ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync) == 0)
            return;
        if (errno != EINTR && errno != EAGAIN)
            break;
    }
    fail("dma-buf-cpu-sync", (unsigned)errno);
}

static void *map_page(int fd, off_t offset, int protection);
static void unmap_page(void *page);

static int open_registered_gpu(int virtio)
{
    const uint16_t vendor = virtio ? 0x1af4 : 0x1002;
    const uint16_t product = virtio ? 0x1050 : 0x1900;
    drmDevicePtr devices[32] = {0};
    int count = drmGetDevices2(0, devices, 32);
    if (count < 0)
        fail("enumerate-render-node", (unsigned)-count);
    int render = -1;
    for (int i = 0; i < count; ++i) {
        drmDevicePtr device = devices[i];
        if (device->bustype != DRM_BUS_PCI || !(device->available_nodes & (1 << DRM_NODE_RENDER)) ||
            device->deviceinfo.pci->vendor_id != vendor || device->deviceinfo.pci->device_id != product)
            continue;
        if (render >= 0)
            fail("ambiguous-render-node", EEXIST);
        render = open(device->nodes[DRM_NODE_RENDER], O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (render < 0)
            fail("open-render-node", (unsigned)errno);
    }
    drmFreeDevices(devices, count);
    if (render < 0)
        fail(virtio ? "virtio-render-node-absent" : "registered-amdgpu-absent", ENODEV);
    drmVersionPtr version = drmGetVersion(render);
    if (!version || strcmp(version->name, virtio ? "virtio_gpu" : "amdgpu") != 0)
        fail("wrong-drm-driver", ENODEV);
    drmFreeVersion(version);
    return render;
}

/* The DVM's pinned virtgpu driver does not import a foreign DMA-BUF as a
 * virgl resource. Use the actual source and destination fds here, not a
 * synthetic fd or import from a second file of the same DRM device. */
static void require_virtio_prime_rejection(int render, int fd)
{
    uint32_t gem = 0;
    if (drmPrimeFDToHandle(render, fd, &gem) == 0) {
        if (drmCloseBufferHandle(render, gem) != 0)
            fail("close-unexpected-prime-import", (unsigned)errno);
        fail("virtio-prime-now-supported-requalify-direct-path", EPROTO);
    }
    if (errno != ENODEV)
        fail("virtio-prime-unexpected-error", (unsigned)errno);
}

/* Resolve before touching the render targets: a missing native-fence API
 * must refuse the physical probe before any draw can be submitted. */
struct native_fence_api {
    PFNEGLCREATESYNCKHRPROC create;
    PFNEGLDUPNATIVEFENCEFDANDROIDPROC dup;
    PFNEGLDESTROYSYNCKHRPROC destroy;
};

static struct native_fence_api physical_native_fence_api(EGLDisplay display)
{
    const char *extensions = eglQueryString(display, EGL_EXTENSIONS);
    struct native_fence_api api = {
        .create = (PFNEGLCREATESYNCKHRPROC)eglGetProcAddress("eglCreateSyncKHR"),
        .dup = (PFNEGLDUPNATIVEFENCEFDANDROIDPROC)eglGetProcAddress("eglDupNativeFenceFDANDROID"),
        .destroy = (PFNEGLDESTROYSYNCKHRPROC)eglGetProcAddress("eglDestroySyncKHR"),
    };
    if (!extensions || !strstr(extensions, "EGL_ANDROID_native_fence_sync") ||
        !api.create || !api.dup || !api.destroy)
        fail("physical-native-fence-extensions", ENOTSUP);
    return api;
}

static uint64_t fence_clock_ns(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        quarantine((unsigned)errno);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static void wait_physical_native_fence(EGLDisplay display, struct native_fence_api api)
{
    const uint64_t deadline = fence_clock_ns() + 750000000ULL;
    const EGLint attrs[] = {
        EGL_SYNC_NATIVE_FENCE_FD_ANDROID, EGL_NO_NATIVE_FENCE_FD_ANDROID, EGL_NONE,
    };
    EGLSyncKHR sync = api.create(display, EGL_SYNC_NATIVE_FENCE_ANDROID, attrs);
    if (sync == EGL_NO_SYNC_KHR)
        quarantine((unsigned)eglGetError());
    glFlush();
    GLenum error = glGetError();
    if (error != GL_NO_ERROR)
        quarantine(error);
    int fd = api.dup(display, sync);
    if (fd < 0 || !api.destroy(display, sync))
        quarantine((unsigned)eglGetError());

    struct pollfd poll_fd = { .fd = fd, .events = POLLIN };
    for (;;) {
        uint64_t now = fence_clock_ns();
        if (now >= deadline)
            quarantine(ETIMEDOUT);
        const int timeout = (int)((deadline - now + 999999ULL) / 1000000ULL);
        int ready = poll(&poll_fd, 1, timeout);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready <= 0 || !(poll_fd.revents & POLLIN) ||
            (poll_fd.revents & (POLLERR | POLLHUP | POLLNVAL)))
            quarantine(ready == 0 ? ETIMEDOUT : (ready < 0 ? (unsigned)errno : EIO));
        break;
    }
    /* Readability is not success: require a real sync_file with one or more
     * fences and a positive aggregate status, not eventfd or POLLIN alone. */
    struct sync_file_info info = {0};
    if (ioctl(fd, SYNC_IOC_FILE_INFO, &info) != 0 || info.status != 1 || info.num_fences == 0)
        quarantine(EIO);
    close(fd);
}

static void gpu_copy(int virtio)
{
    int fd = open_registered_gpu(virtio);
    struct gbm_device *gbm = gbm_create_device(fd);
    if (!gbm)
        fail("create-gbm", (unsigned)errno);
    EGLDisplay display = eglGetPlatformDisplay(EGL_PLATFORM_GBM_KHR, gbm, NULL);
    if (display == EGL_NO_DISPLAY || !eglInitialize(display, NULL, NULL) || !eglBindAPI(EGL_OPENGL_ES_API))
        fail("initialize-egl", (unsigned)eglGetError());
    const char *extensions = eglQueryString(display, EGL_EXTENSIONS);
    if (!extensions || !strstr(extensions, "EGL_KHR_no_config_context") ||
        (!virtio && !strstr(extensions, "EGL_EXT_image_dma_buf_import_modifiers")))
        fail("egl-context-extensions", ENOTSUP);
    const EGLint version[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
    EGLContext context = eglCreateContext(display, EGL_NO_CONFIG_KHR, EGL_NO_CONTEXT, version);
    if (context == EGL_NO_CONTEXT || !eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, context))
        fail("es3-context", (unsigned)eglGetError());
    const char *renderer = (const char *)glGetString(GL_RENDERER);
    if (!renderer || strcasestr(renderer, "llvmpipe") || strcasestr(renderer, "softpipe") ||
        (virtio ? strncmp(renderer, "virgl", 5) != 0 :
            (!strstr(renderer, "radeonsi") && !strstr(renderer, "Radeon"))))
        fail("wrong-gl-renderer", ENODEV);
    struct native_fence_api native_fence = {0};
    PFNEGLCREATEIMAGEKHRPROC create_image = NULL;
    PFNEGLDESTROYIMAGEKHRPROC destroy_image = NULL;
    typedef void (*target_texture_fn)(GLenum, void *);
    target_texture_fn image_texture = NULL;
    if (virtio) {
        require_virtio_prime_rejection(fd, APP_BACKING_SOURCE_FD);
        require_virtio_prime_rejection(fd, APP_BACKING_DEST_FD);
        fprintf(stderr, "rustos-dvm-app-backing: virtio-gpu renderer=%s prime-source=ENODEV prime-destination=ENODEV\n", renderer);
    } else {
        native_fence = physical_native_fence_api(display);
        create_image = (PFNEGLCREATEIMAGEKHRPROC)eglGetProcAddress("eglCreateImageKHR");
        destroy_image = (PFNEGLDESTROYIMAGEKHRPROC)eglGetProcAddress("eglDestroyImageKHR");
        image_texture = (target_texture_fn)eglGetProcAddress("glEGLImageTargetTexture2DOES");
        if (!create_image || !destroy_image || !image_texture)
            fail("dmabuf-image-entrypoints", ENOSYS);
    }
    EGLImageKHR images[2];
    GLuint textures[2], framebuffers[2];
    glGenTextures(2, textures);
    glGenFramebuffers(2, framebuffers);
    for (unsigned i = 0; i < 2; ++i) {
        const int backing_fd = i == 0 ? APP_BACKING_SOURCE_FD : APP_BACKING_DEST_FD;
        glBindTexture(GL_TEXTURE_2D, textures[i]);
        if (virtio) {
            // Upload the original source and the destination's poison to
            // two distinct GPU-owned textures. RGBA is a byte-wise staging
            // format here; there is no color or sRGB conversion.
            void *pixels = map_page(backing_fd, 0, PROT_READ);
            cpu_sync(backing_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
            glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, APP_BACKING_WIDTH,
                         APP_BACKING_HEIGHT, 0, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
            cpu_sync(backing_fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
            unmap_page(pixels);
        } else {
            const EGLint import[] = {
                EGL_WIDTH, APP_BACKING_WIDTH, EGL_HEIGHT, APP_BACKING_HEIGHT,
                EGL_LINUX_DRM_FOURCC_EXT, DRM_FORMAT_ARGB8888,
                EGL_DMA_BUF_PLANE0_FD_EXT, backing_fd,
                EGL_DMA_BUF_PLANE0_OFFSET_EXT, 0, EGL_DMA_BUF_PLANE0_PITCH_EXT, APP_BACKING_STRIDE,
                EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT, 0, EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT, 0,
                EGL_NONE,
            };
            images[i] = create_image(display, EGL_NO_CONTEXT, EGL_LINUX_DMA_BUF_EXT, NULL, import);
            if (images[i] == EGL_NO_IMAGE_KHR)
                fail(i == 0 ? "gpu-source-import" : "gpu-destination-import", (unsigned)eglGetError());
            image_texture(GL_TEXTURE_2D, images[i]);
        }
        glBindFramebuffer(GL_FRAMEBUFFER, framebuffers[i]);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, textures[i], 0);
        GLenum status = glCheckFramebufferStatus(GL_FRAMEBUFFER);
        if (status != GL_FRAMEBUFFER_COMPLETE || glGetError() != GL_NO_ERROR)
            fail(i == 0 ? "gpu-source-fbo" : "gpu-destination-fbo", status);
    }
    glDisable(GL_DITHER);
    glBindFramebuffer(GL_READ_FRAMEBUFFER, framebuffers[0]);
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER, framebuffers[1]);
    glBlitFramebuffer(0, 0, APP_BACKING_WIDTH, APP_BACKING_HEIGHT,
                      0, 0, APP_BACKING_WIDTH, APP_BACKING_HEIGHT, GL_COLOR_BUFFER_BIT, GL_NEAREST);
    if (virtio) {
        GLsync fence = glFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE, 0);
        GLenum error = glGetError();
        if (!fence || error != GL_NO_ERROR)
            quarantine(error);
        GLenum wait = glClientWaitSync(fence, GL_SYNC_FLUSH_COMMANDS_BIT, 750000000ULL);
        if (wait != GL_ALREADY_SIGNALED && wait != GL_CONDITION_SATISFIED)
            quarantine(wait);
        glDeleteSync(fence);
        void *pixels = map_page(APP_BACKING_DEST_FD, 0, PROT_READ | PROT_WRITE);
        cpu_sync(APP_BACKING_DEST_FD, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
        glBindFramebuffer(GL_READ_FRAMEBUFFER, framebuffers[1]);
        glReadPixels(0, 0, APP_BACKING_WIDTH, APP_BACKING_HEIGHT, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        error = glGetError();
        cpu_sync(APP_BACKING_DEST_FD, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
        unmap_page(pixels);
        if (error != GL_NO_ERROR)
            fail("virtio-readback", error);
    } else {
        wait_physical_native_fence(display, native_fence);
        fprintf(stderr, "rustos-dvm-app-backing: physical-native-fence driver=amdgpu device=1002:1900 sync_file=completed\n");
    }
    glDeleteFramebuffers(2, framebuffers);
    glDeleteTextures(2, textures);
    if (!virtio) {
        for (unsigned i = 0; i < 2; ++i)
            if (!destroy_image(display, images[i]))
                fail("destroy-imported-image", (unsigned)eglGetError());
    }
    if (!eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT) ||
        !eglDestroyContext(display, context) || !eglTerminate(display))
        fail("release-egl-imports", (unsigned)eglGetError());
    gbm_device_destroy(gbm);
    close(fd);
}

static void *map_page(int fd, off_t offset, int protection)
{
    void *page = mmap(NULL, APP_BACKING_PAGE, protection, MAP_SHARED, fd, offset);
    if (page == MAP_FAILED)
        fail("map-exporter-dmabuf-page", (unsigned)errno);
    return page;
}

static void unmap_page(void *page)
{
    if (munmap(page, APP_BACKING_PAGE) != 0)
        fail("unmap-exporter-dmabuf-page", (unsigned)errno);
}

static void cpu_copy(void)
{
    void *src = map_page(APP_BACKING_SOURCE_FD, 0, PROT_READ);
    void *dest = map_page(APP_BACKING_DEST_FD, 0, PROT_READ | PROT_WRITE);
    cpu_sync(APP_BACKING_SOURCE_FD, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
    cpu_sync(APP_BACKING_DEST_FD, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
    memcpy(dest, src, APP_BACKING_PAGE);
    cpu_sync(APP_BACKING_DEST_FD, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
    cpu_sync(APP_BACKING_SOURCE_FD, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
    unmap_page(src);
    unmap_page(dest);
}

/* Receiving two DMA-BUF fds does not guarantee that the RustOS app has
 * published its pixels. The destination role is the final publication; its
 * acquire must precede checking the source role or reading either buffer. */
static void wait_for_backing_ready(const _Atomic uint32_t *src_control,
                                   const _Atomic uint32_t *dest_control)
{
    const struct timespec pause = { .tv_nsec = 10000000L };

    for (unsigned attempts = 0; ; ++attempts) {
        uint32_t state = atomic_load_explicit(dest_control, memory_order_acquire);
        if (state == APP_BACKING_DEST_READY)
            break;
        if (state != 0)
            fail("backing-dest-publication", EPROTO);
        if (attempts == 400)
            fail("backing-publication-timeout", ETIMEDOUT);
        if (nanosleep(&pause, NULL) != 0 && errno != EINTR)
            fail("wait-backing-publication", (unsigned)errno);
    }
    if (atomic_load_explicit(src_control, memory_order_acquire) != APP_BACKING_SOURCE_READY)
        fail("backing-source-publication", EPROTO);
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "cpu") != 0 && strcmp(argv[1], "gpu") != 0 &&
                      strcmp(argv[1], "virtio-staged") != 0))
        fail("worker-mode", EINVAL);
    const int gpu = strcmp(argv[1], "gpu") == 0;
    const int virtio = strcmp(argv[1], "virtio-staged") == 0;
    struct sched_param normal = {0};
    if (sched_setscheduler(0, SCHED_OTHER, &normal) != 0)
        fail("worker-scheduling", (unsigned)errno);
    struct stat s, d;
    if (fstat(APP_BACKING_SOURCE_FD, &s) != 0 || fstat(APP_BACKING_DEST_FD, &d) != 0 ||
        s.st_size != APP_BACKING_BYTES || d.st_size != APP_BACKING_BYTES ||
        (s.st_dev == d.st_dev && s.st_ino == d.st_ino))
        fail("exact-two-distinct-dmabufs", EINVAL);
    _Atomic uint32_t *src_control = map_page(APP_BACKING_SOURCE_FD, APP_BACKING_PAGE, PROT_READ);
    _Atomic uint32_t *dest_control = map_page(APP_BACKING_DEST_FD, APP_BACKING_PAGE, PROT_READ | PROT_WRITE);
    wait_for_backing_ready(src_control, dest_control);
    if (virtio) {
        gpu_copy(1);
    } else if (gpu) {
        gpu_copy(0);
        // Drain synchronization before the non-GPU control word is committed.
        cpu_sync(APP_BACKING_DEST_FD, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        cpu_sync(APP_BACKING_DEST_FD, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
    } else {
        cpu_copy();
    }
    unmap_page(src_control);
    if (close(APP_BACKING_SOURCE_FD) != 0 || close(APP_BACKING_DEST_FD) != 0)
        fail("release-worker-holds", (unsigned)errno);
    /* The remaining control mapping owns the destination until munmap.
     * Record content completion before RustOS sees COMPLETE and revokes. */
    if (fprintf(stderr, "rustos-dvm-app-backing: copied mode=%s bytes=4096 fence=%s\n",
                argv[1], (gpu || virtio) ? "signaled" : "none") < 0)
        fail("report-backing-copy", (unsigned)errno);
    atomic_store_explicit(dest_control, APP_BACKING_COMPLETE, memory_order_release);
    unmap_page(dest_control);
    return EXIT_SUCCESS;
}
