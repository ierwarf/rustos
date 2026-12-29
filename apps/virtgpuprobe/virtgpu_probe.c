/* Exercises the compat virtio-gpu render node end to end: Mesa's virgl winsys
 * ioctl sequence (version, params, capset, context init, resource create,
 * map, fenced execbuffer, transfer readback, wait, close) against
 * /dev/dri/renderD128, which RustOS forwards over the RSDVMGR1 channel to a
 * real virtio-gpu render fd in the Linux driver domain.
 *
 * The host clear can only produce the pixel value checked here, so a pass
 * proves bytes crossed the channel from the renderer into this process.
 * Owner contract: docs/ai/abi/gpu-rpc.md. */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <dirent.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>

#include "../common/rustos_debug.h"

#define CONTRACT_PATH "/system/registry/system/virtgpuprobe-v1.env"
#define CONTRACT_BODY "contract=rustos-virtgpu-probe-v1\n"
#define RENDER_NODE "/dev/dri/renderD128"

/* The kernel uapi (include/uapi/drm/virtgpu_drm.h), copied so the probe needs
 * no libdrm headers. Layouts and numbers are the Linux ABI. */
#define DRM_IOCTL_BASE 'd'
#define DRM_COMMAND_BASE 0x40
#define DRM_IOWR(nr, type) _IOWR(DRM_IOCTL_BASE, nr, type)
#define DRM_IOW(nr, type) _IOW(DRM_IOCTL_BASE, nr, type)

struct drm_version_req {
    int version_major, version_minor, version_patchlevel;
    size_t name_len;
    char *name;
    size_t date_len;
    char *date;
    size_t desc_len;
    char *desc;
};
struct drm_gem_close_req { uint32_t handle, pad; };
struct virtgpu_map { uint64_t offset; uint32_t handle, pad; };
struct virtgpu_execbuffer {
    uint32_t flags, size;
    uint64_t command, bo_handles;
    uint32_t num_bo_handles;
    int32_t fence_fd;
    uint32_t ring_idx, syncobj_stride, num_in_syncobjs, num_out_syncobjs;
    uint64_t in_syncobjs, out_syncobjs;
};
struct virtgpu_getparam { uint64_t param, value; };
struct virtgpu_resource_create {
    uint32_t target, format, bind, width, height, depth, array_size, last_level, nr_samples, flags;
    uint32_t bo_handle, res_handle, size, stride;
};
struct virtgpu_box { uint32_t x, y, z, w, h, d; };
struct virtgpu_transfer {
    uint32_t bo_handle;
    struct virtgpu_box box;
    uint32_t level, offset, stride, layer_stride;
};
struct virtgpu_wait { uint32_t handle, flags; };
struct virtgpu_get_caps { uint32_t cap_set_id, cap_set_ver; uint64_t addr; uint32_t size, pad; };
struct virtgpu_context_set_param { uint64_t param, value; };
struct virtgpu_context_init { uint32_t num_params, pad; uint64_t ctx_set_params; };

#define IOCTL_VERSION DRM_IOWR(0x00, struct drm_version_req)
#define IOCTL_GEM_CLOSE DRM_IOW(0x09, struct drm_gem_close_req)
#define IOCTL_MAP DRM_IOWR(DRM_COMMAND_BASE + 0x01, struct virtgpu_map)
#define IOCTL_EXECBUFFER DRM_IOWR(DRM_COMMAND_BASE + 0x02, struct virtgpu_execbuffer)
#define IOCTL_GETPARAM DRM_IOWR(DRM_COMMAND_BASE + 0x03, struct virtgpu_getparam)
#define IOCTL_RESOURCE_CREATE DRM_IOWR(DRM_COMMAND_BASE + 0x04, struct virtgpu_resource_create)
#define IOCTL_TRANSFER_FROM_HOST DRM_IOWR(DRM_COMMAND_BASE + 0x06, struct virtgpu_transfer)
#define IOCTL_TRANSFER_TO_HOST DRM_IOWR(DRM_COMMAND_BASE + 0x07, struct virtgpu_transfer)
#define IOCTL_WAIT DRM_IOWR(DRM_COMMAND_BASE + 0x08, struct virtgpu_wait)
#define IOCTL_GET_CAPS DRM_IOWR(DRM_COMMAND_BASE + 0x09, struct virtgpu_get_caps)
#define IOCTL_CONTEXT_INIT DRM_IOWR(DRM_COMMAND_BASE + 0x0b, struct virtgpu_context_init)

#define PARAM_3D_FEATURES 1
#define PARAM_CONTEXT_INIT 6
#define PARAM_SUPPORTED_CAPSET_IDS 7
#define CONTEXT_PARAM_CAPSET_ID 1
#define EXECBUF_FENCE_FD_IN 1
#define EXECBUF_FENCE_FD_OUT 2

/* Linux sync_file UAPI: this verifies more than an eventfd-like poll bit. */
struct sync_fence_info {
    char obj_name[32], driver_name[32];
    int32_t status;
    uint32_t flags;
    uint64_t timestamp_ns;
};
struct sync_file_info {
    char name[32];
    int32_t status;
    uint32_t flags, num_fences, pad;
    uint64_t sync_fence_info;
};
struct sync_merge_data {
    char name[32];
    int32_t fd2, fence;
    uint32_t flags, pad;
};
#define IOCTL_SYNC_MERGE _IOWR('>', 3, struct sync_merge_data)
#define IOCTL_SYNC_FILE_INFO _IOWR('>', 4, struct sync_file_info)
#define CAPSET_VIRGL 1
#define CAPSET_VIRGL2 2

#define VIRGL_CMD0(cmd, obj, len) ((cmd) | ((obj) << 8) | ((len) << 16))
#define VIRGL_CCMD_CREATE_OBJECT 1U
#define VIRGL_CCMD_SET_FRAMEBUFFER_STATE 5U
#define VIRGL_CCMD_CLEAR 7U
#define VIRGL_OBJECT_SURFACE 8U
#define VIRGL_FORMAT_B8G8R8A8_UNORM 1U
#define VIRGL_BIND_RENDER_TARGET (1U << 1)
#define VIRGL_BIND_SAMPLER_VIEW (1U << 3)
#define PIPE_TEXTURE_2D 2U
#define PIPE_CLEAR_COLOR0 (1U << 2)

#define WIDTH 64U
#define HEIGHT 64U
/* The raw ioctl lane crosses a 1 MiB RPC slot with a short final chunk.
 * Keep the EGL smoke's dimensions independent. */
#define RAW_WIDTH 512U
#define RAW_HEIGHT 520U
#define RAW_STRIDE (RAW_WIDTH * 4U)
#define RAW_BYTES (RAW_STRIDE * RAW_HEIGHT)
#define RPC_SLOT_BYTES (1024U * 1024U)
_Static_assert(RAW_BYTES > RPC_SLOT_BYTES && RAW_BYTES % RPC_SLOT_BYTES != 0,
               "raw render probe must exercise a short second chunk");
#define FENCE_WAIT_MS 5000

static int checks;
static int failures;
static const char *linux_render_node;

/* Lines go to the kernel debug channel: a session program has no console, and
 * `kvm-smoke --dvm-gpu-rpc` matches these lines in the debugcon log. */
static void say(const char *fmt, ...) {
    char line[256];
    va_list args;
    va_start(args, fmt);
    int len = vsnprintf(line, sizeof(line) - 1, fmt, args);
    va_end(args);
    if (len <= 0) {
        return;
    }
    if ((size_t)len > sizeof(line) - 2) {
        len = (int)sizeof(line) - 2;
    }
    line[len++] = '\n';
    line[len] = '\0';
    if (linux_render_node) fputs(line, stdout);
    else (void)rustos_debug_write(line, (unsigned long)len);
}

/* 0: no contract; 1: raw render-node ioctls only; 2: also the Mesa EGL cases. */
static int contract_mode(void) {
    char body[128];
    int fd = open(CONTRACT_PATH, O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t got = read(fd, body, sizeof(body) - 1);
    close(fd);
    if (got < (ssize_t)(sizeof(CONTRACT_BODY) - 1) ||
        memcmp(body, CONTRACT_BODY, sizeof(CONTRACT_BODY) - 1) != 0) {
        return 0;
    }
    body[got] = '\0';
    return strstr(body + sizeof(CONTRACT_BODY) - 1, "mesa=1\n") != NULL ? 2 : 1;
}

static int fail(const char *name, const char *what) {
    say("virtgpu: FAIL %s: %s (errno=%d)", name, what, errno);
    failures++;
    return 1;
}

static void pass(const char *name) {
    checks++;
    say("virtgpu: %s ok", name);
}

/* The socket must own a ref after the producer closes its original fd. */
static int pass_fence_fd(int fd) {
    int sv[2], received = -1;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        close(fd);
        return -1;
    }
    union {
        struct cmsghdr align;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } control = {0};
    char byte = 'f';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
    };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
    ssize_t sent = sendmsg(sv[0], &msg, 0);
    close(fd);
    if (sent == 1 && recvmsg(sv[1], &msg, MSG_CMSG_CLOEXEC) == 1 &&
        !(msg.msg_flags & MSG_CTRUNC)) {
        cmsg = CMSG_FIRSTHDR(&msg);
        if (cmsg && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
            cmsg->cmsg_len == CMSG_LEN(sizeof(int))) {
            memcpy(&received, CMSG_DATA(cmsg), sizeof(received));
        }
    }
    close(sv[0]);
    close(sv[1]);
    return received;
}

static int wait_fence(int fence_fd) {
    struct pollfd poll_fd = { .fd = fence_fd, .events = POLLIN };
    int ready;
    do {
        ready = poll(&poll_fd, 1, FENCE_WAIT_MS);
    } while (ready < 0 && errno == EINTR);
    return ready == 1 && (poll_fd.revents & POLLIN) ? 0 : -1;
}


/* ---- Mesa EGL/GLES2 through the private LLVM-free virgl Mesa bundle ---------
 * Loads /apps/mesavirgl by absolute path (the probe has no LD_LIBRARY_PATH),
 * opens an EGL display on a GBM device wrapping the render node, renders a shader-drawn
 * triangle into a texture-backed framebuffer and reads it back. The renderer
 * string must name virgl, which only the RustOS -> DVM channel provides. */
#define MESA_LIB "/apps/mesavirgl/lib/"
#define EGL_PLATFORM_GBM_MESA 0x31D7
#define EGL_NONE 0x3038
#define EGL_RENDERABLE_TYPE 0x3040
#define EGL_OPENGL_ES2_BIT 0x0004
#define EGL_OPENGL_ES_API 0x30A0
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_VENDOR 0x3053
#define EGL_EXTENSIONS 0x3055
#define GL_RENDERER 0x1F01
#define GL_EXTENSIONS 0x1F03
#define GL_TEXTURE_2D 0x0DE1
#define GL_RGBA 0x1908
#define GL_UNSIGNED_BYTE 0x1401
#define GL_FRAMEBUFFER 0x8D40
#define GL_COLOR_ATTACHMENT0 0x8CE0
#define GL_FRAMEBUFFER_COMPLETE 0x8CD5
#define GL_COLOR_BUFFER_BIT 0x4000
#define GL_TRIANGLES 4
#define GL_ARRAY_BUFFER 0x8892
#define GL_STATIC_DRAW 0x88E4
#define GL_FLOAT 0x1406
#define GL_VERTEX_SHADER 0x8B31
#define GL_FRAGMENT_SHADER 0x8B30
#define GL_COMPILE_STATUS 0x8B81
#define GL_LINK_STATUS 0x8B82
#define GL_TEXTURE_MIN_FILTER 0x2801
#define GL_TEXTURE_MAG_FILTER 0x2800
#define GL_TEXTURE_WRAP_S 0x2802
#define GL_TEXTURE_WRAP_T 0x2803
#define GL_NEAREST 0x2600
#define GL_LINEAR 0x2601
#define GL_CLAMP_TO_EDGE 0x812F
#define GL_BLEND 0x0BE2
#define GL_SRC_ALPHA 0x0302
#define GL_ONE_MINUS_SRC_ALPHA 0x0303
#define GL_TIME_ELAPSED_EXT 0x88BF
#define GL_QUERY_RESULT_EXT 0x8866
#define GL_QUERY_RESULT_AVAILABLE_EXT 0x8867
#define EGL_SYNC_FENCE_KHR 0x30F9
#define EGL_SYNC_FLUSH_COMMANDS_BIT_KHR 0x0001
#define EGL_FOREVER_KHR 0xFFFFFFFFFFFFFFFFULL
#define EGL_CONDITION_SATISFIED_KHR 0x30F6
#define EGL_ALREADY_SIGNALED_KHR 0x30F7

typedef void *(*proc_t)(const char *);
#define GLFN(ret, name, args) static ret(*name) args
GLFN(const unsigned char *, glGetString, (unsigned));
GLFN(void, glGenTextures, (int, unsigned *));
GLFN(void, glBindTexture, (unsigned, unsigned));
GLFN(void, glTexParameteri, (unsigned, unsigned, int));
GLFN(void, glTexImage2D, (unsigned, int, int, int, int, int, unsigned, unsigned, const void *));
GLFN(void, glTexSubImage2D, (unsigned, int, int, int, int, int, unsigned, unsigned, const void *));
GLFN(void, glCopyTexSubImage2D, (unsigned, int, int, int, int, int, int, int));
GLFN(void, glDeleteTextures, (int, const unsigned *));
GLFN(void, glGenFramebuffers, (int, unsigned *));
GLFN(void, glBindFramebuffer, (unsigned, unsigned));
GLFN(void, glFramebufferTexture2D, (unsigned, unsigned, unsigned, unsigned, int));
GLFN(unsigned, glCheckFramebufferStatus, (unsigned));
GLFN(void, glViewport, (int, int, int, int));
GLFN(void, glClearColor, (float, float, float, float));
GLFN(void, glClear, (unsigned));
GLFN(unsigned, glCreateShader, (unsigned));
GLFN(void, glShaderSource, (unsigned, int, const char *const *, const int *));
GLFN(void, glCompileShader, (unsigned));
GLFN(void, glGetShaderiv, (unsigned, unsigned, int *));
GLFN(unsigned, glCreateProgram, (void));
GLFN(void, glAttachShader, (unsigned, unsigned));
GLFN(void, glLinkProgram, (unsigned));
GLFN(void, glGetProgramiv, (unsigned, unsigned, int *));
GLFN(void, glUseProgram, (unsigned));
GLFN(int, glGetAttribLocation, (unsigned, const char *));
GLFN(void, glEnableVertexAttribArray, (unsigned));
GLFN(void, glVertexAttribPointer, (unsigned, int, unsigned, unsigned char, int, const void *));
GLFN(void, glDrawArrays, (unsigned, int, int));
GLFN(void, glReadPixels, (int, int, int, int, unsigned, unsigned, void *));
GLFN(void, glFinish, (void));
GLFN(void, glFlush, (void));
GLFN(void, glEnable, (unsigned));
GLFN(void, glDisable, (unsigned));
GLFN(void, glBlendFunc, (unsigned, unsigned));
GLFN(void, glActiveTexture, (unsigned));
GLFN(void, glDeleteBuffers, (int, const unsigned *));
GLFN(void, glDeleteFramebuffers, (int, const unsigned *));
GLFN(void, glDeleteProgram, (unsigned));
GLFN(void, glDeleteShader, (unsigned));
GLFN(int, glGetUniformLocation, (unsigned, const char *));
GLFN(void, glUniform1f, (int, float));
GLFN(void, glUniform1i, (int, int));
GLFN(void, glUniform2f, (int, float, float));
GLFN(void, glUniform4f, (int, float, float, float, float));
GLFN(void, glGenBuffers, (int, unsigned *));
GLFN(void, glBindBuffer, (unsigned, unsigned));
GLFN(void, glBufferData, (unsigned, long, const void *, unsigned));
GLFN(unsigned, glGetError, (void));
/* Optional extensions for true GPU timing and async fence pacing. */
GLFN(void, glGenQueriesEXT, (int, unsigned *));
GLFN(void, glDeleteQueriesEXT, (int, const unsigned *));
GLFN(void, glBeginQueryEXT, (unsigned, unsigned));
GLFN(void, glEndQueryEXT, (unsigned));
GLFN(void, glGetQueryObjectuivEXT, (unsigned, unsigned, unsigned *));
GLFN(void, glGetQueryObjectui64vEXT, (unsigned, unsigned, uint64_t *));
static void *(*eglCreateSyncKHR_fn)(void *, unsigned, const int *);
static int (*eglDestroySyncKHR_fn)(void *, void *);
static int (*eglClientWaitSyncKHR_fn)(void *, void *, int, uint64_t);

static int load_gl(proc_t get) {
#define LOAD(name) do { name = (void *)get(#name); if (!name) { return -1; } } while (0)
    LOAD(glGetString); LOAD(glGenTextures); LOAD(glBindTexture); LOAD(glTexParameteri); LOAD(glTexImage2D);
    LOAD(glTexSubImage2D); LOAD(glCopyTexSubImage2D); LOAD(glDeleteTextures);
    LOAD(glGenFramebuffers); LOAD(glBindFramebuffer); LOAD(glFramebufferTexture2D);
    LOAD(glCheckFramebufferStatus); LOAD(glViewport); LOAD(glClearColor); LOAD(glClear);
    LOAD(glCreateShader); LOAD(glShaderSource); LOAD(glCompileShader); LOAD(glGetShaderiv);
    LOAD(glCreateProgram); LOAD(glAttachShader); LOAD(glLinkProgram); LOAD(glGetProgramiv);
    LOAD(glUseProgram); LOAD(glGetAttribLocation); LOAD(glEnableVertexAttribArray);
    LOAD(glVertexAttribPointer); LOAD(glDrawArrays); LOAD(glReadPixels); LOAD(glFinish);
    LOAD(glFlush); LOAD(glEnable); LOAD(glDisable); LOAD(glBlendFunc); LOAD(glActiveTexture);
    LOAD(glDeleteBuffers); LOAD(glDeleteFramebuffers); LOAD(glDeleteProgram); LOAD(glDeleteShader);
    LOAD(glGenBuffers); LOAD(glBindBuffer); LOAD(glBufferData); LOAD(glGetError);
    LOAD(glGetUniformLocation); LOAD(glUniform1f); LOAD(glUniform1i);
    LOAD(glUniform2f); LOAD(glUniform4f);
#undef LOAD
    glGenQueriesEXT = (void *)get("glGenQueriesEXT");
    glDeleteQueriesEXT = (void *)get("glDeleteQueriesEXT");
    glBeginQueryEXT = (void *)get("glBeginQueryEXT");
    glEndQueryEXT = (void *)get("glEndQueryEXT");
    glGetQueryObjectuivEXT = (void *)get("glGetQueryObjectuivEXT");
    glGetQueryObjectui64vEXT = (void *)get("glGetQueryObjectui64vEXT");
    eglCreateSyncKHR_fn = (void *)get("eglCreateSyncKHR");
    eglDestroySyncKHR_fn = (void *)get("eglDestroySyncKHR");
    eglClientWaitSyncKHR_fn = (void *)get("eglClientWaitSyncKHR");
    return 0;
}

static unsigned compile(unsigned type, const char *source) {
    unsigned shader = glCreateShader(type);
    int ok = 0;
    glShaderSource(shader, 1, &source, NULL);
    glCompileShader(shader);
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    return ok ? shader : 0;
}

#define MESA_LOG "/tmp/virtgpu-mesa.log"

/* Mesa reports through stderr, which a session program has no reader for:
 * capture it in a file and replay it on the debug channel after a failure. */
static void replay_mesa_log(void) {
    char text[2048];
    int log = open(MESA_LOG, O_RDONLY);
    if (log < 0) {
        return;
    }
    ssize_t got = read(log, text, sizeof(text) - 1);
    close(log);
    if (got <= 0) {
        return;
    }
    text[got] = '\0';
    for (char *line = strtok(text, "\n"); line != NULL; line = strtok(NULL, "\n")) {
        say("virtgpu: mesa log: %.200s", line);
    }
}

/* What libdrm's drmGetDevice2 reads for the render node (xf86drm.c): the
 * result of each step is logged so a loader failure names the missing piece. */
static void sysfs_diag(void) {
    static const char *const files[] = { "uevent", "device/uevent", "device/vendor", "device/device",
                                         "device/subsystem_vendor", "device/subsystem_device",
                                         "device/revision" };
    char path[PATH_MAX], text[96], real[PATH_MAX];
    struct stat st;
    for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        snprintf(path, sizeof(path), "/sys/dev/char/226:128/%s", files[i]);
        int fd = open(path, O_RDONLY);
        ssize_t got = fd >= 0 ? read(fd, text, sizeof(text) - 1) : -1;
        int err = errno;
        if (got > 0) {
            text[got] = '\0';
            for (ssize_t k = 0; k < got; ++k) if (text[k] == '\n') text[k] = ' ';
            say("virtgpu: sysfs %s = %.80s", files[i], text);
        } else {
            say("virtgpu: sysfs %s open/read failed fd=%d got=%d errno=%d", files[i], fd, (int)got, err);
        }
        if (fd >= 0) close(fd);
    }
    ssize_t n = readlink("/sys/dev/char/226:128/device/subsystem", real, sizeof(real) - 1);
    say("virtgpu: sysfs readlink subsystem = %d errno=%d", (int)n, n < 0 ? errno : 0);
    char *rp = realpath("/sys/dev/char/226:128/device", real);
    say("virtgpu: sysfs realpath device = %s errno=%d", rp ? real : "(null)", rp ? 0 : errno);
    say("virtgpu: sysfs stat device/drm = %d errno=%d", stat("/sys/dev/char/226:128/device/drm", &st), errno);
    int dfd = open("/dev/dri/renderD128", O_RDWR);
    int sres = dfd >= 0 ? fstat(dfd, &st) : -1;
    say("virtgpu: sysfs node fd=%d fstat=%d rdev=%u:%u mode=%o", dfd, sres, (unsigned)((st.st_rdev >> 8) & 0xfff),
        (unsigned)((st.st_rdev & 0xff) | ((st.st_rdev >> 12) & 0xfff00)), (unsigned)st.st_mode);
    if (dfd >= 0) close(dfd);
    DIR *dir = opendir("/dev/dri");
    int entries = 0;
    for (struct dirent *e; dir && (e = readdir(dir));) {
        say("virtgpu: sysfs /dev/dri entry %s", e->d_name);
        entries++;
    }
    say("virtgpu: sysfs /dev/dri opendir=%d entries=%d", dir != NULL, entries);
    if (dir) closedir(dir);
}

static int mesa_cases_inner(void);

static int mesa_cases(void) {
    int log = open(MESA_LOG, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (log >= 0) {
        dup2(log, 2);
        close(log);
    }
    setenv("EGL_LOG_LEVEL", "debug", 1);
    setenv("MESA_DEBUG", "1", 1);
    int result = mesa_cases_inner();
    if (result != 0) {
        replay_mesa_log();
    }
    return result;
}

/* Match the Chrome workload's byte count without depending on Chrome startup.
 * Alternate colors to expose a stale read and check both ends and the middle
 * on every iteration, then validate both complete images outside timing. */
static int mesa_readback_bench(unsigned texture, unsigned framebuffer) {
    enum { SIDE = 1024, BYTE_COUNT = SIDE * SIDE * 4, WARMUP = 12, SAMPLES = 64 };
    static unsigned char pixels[BYTE_COUNT];
    uint64_t times[SAMPLES];
    glBindTexture(GL_TEXTURE_2D, texture);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, SIDE, SIDE, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);
    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        return fail("mesa-readback", "framebuffer is incomplete");
    for (unsigned i = 0; i < WARMUP + SAMPLES; ++i) {
        const unsigned char red = (i & 1) ? 255 : 0;
        struct timespec before, after;
        glClearColor(red ? 1.0f : 0.0f, 1.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        if (clock_gettime(CLOCK_MONOTONIC, &before) != 0)
            return fail("mesa-readback", "clock before read failed");
        glReadPixels(0, 0, SIDE, SIDE, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        if (clock_gettime(CLOCK_MONOTONIC, &after) != 0)
            return fail("mesa-readback", "clock after read failed");
        const int64_t elapsed = (int64_t)(after.tv_sec - before.tv_sec) * 1000000000
                              + after.tv_nsec - before.tv_nsec;
        if (elapsed < 0 || glGetError() != 0)
            return fail("mesa-readback", "invalid timing or GL error");
        const size_t probes[] = { 0, BYTE_COUNT / 2, BYTE_COUNT - 4 };
        for (unsigned j = 0; j < sizeof(probes) / sizeof(probes[0]); ++j) {
            const unsigned char *p = &pixels[probes[j]];
            if (p[0] != red || p[1] != 255 || p[2] != 0 || p[3] != 255)
                return fail("mesa-readback", "stale or incorrect pixel");
        }
        if (i == WARMUP || i == WARMUP + SAMPLES - 1) {
            for (size_t j = 0; j < BYTE_COUNT; j += 4) {
                if (pixels[j] != red || pixels[j + 1] != 255 ||
                    pixels[j + 2] != 0 || pixels[j + 3] != 255)
                    return fail("mesa-readback", "full image mismatch");
            }
        }
        if (i >= WARMUP)
            times[i - WARMUP] = (uint64_t)elapsed;
    }
    for (unsigned i = 1; i < SAMPLES; ++i) {
        const uint64_t at = times[i];
        unsigned j = i;
        while (j && times[j - 1] > at) {
            times[j] = times[j - 1];
            --j;
        }
        times[j] = at;
    }
    say("virtgpu: mesa-readback ok size=%dx%d samples=%d p50_us=%llu p95_us=%llu p99_us=%llu",
        SIDE, SIDE, SAMPLES, (unsigned long long)(times[31] / 1000),
        (unsigned long long)(times[60] / 1000), (unsigned long long)(times[63] / 1000));
    return 0;
}

static int compare_ns(const void *a, const void *b) {
    const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int mesa_shader_bench(int location) {
    enum { SIDE = 1024, EDGE = SIDE * SIDE * 4, WARMUP = 12, SAMPLES = 48 };
    static unsigned char reference[EDGE], actual[EDGE];
    static const char *const fragments[] = {
        "precision highp float; uniform float t;\n"
        "void main(){ vec2 u=gl_FragCoord.xy/1024.0; float a=0.0;"
        "for(int i=0;i<48;i++){ a+=sin(u.x*float(i)+t)*cos(u.y*float(i)-t); }"
        "gl_FragColor=vec4(fract(a),u,1.0); }",
        "precision highp float; uniform float t;\n"
        "float sumSin(float step, float phase){ float h=0.5*step;"
        "float ratio=abs(h)<0.0001 ? 48.0 : sin(48.0*h)/sin(h);"
        "return ratio*sin(phase+47.0*h); }"
        "void main(){ vec2 u=gl_FragCoord.xy/1024.0;"
        "float a=0.5*(sumSin(u.x+u.y,0.0)+sumSin(u.x-u.y,2.0*t));"
        "float f=fract(a);"
        // The modulo discontinuity can turn a small float error into a very
        // different red channel. Re-evaluate this narrow interval exactly.
        "if(f<0.002 || f>0.998){ a=0.0; for(int i=0;i<48;i++){"
        "a+=sin(u.x*float(i)+t)*cos(u.y*float(i)-t); } f=fract(a); }"
        "gl_FragColor=vec4(f,u,1.0); }",
    };
    uint64_t submit[2][SAMPLES], done[2][SAMPLES];
    unsigned programs[2];
    unsigned vs = compile(GL_VERTEX_SHADER, "attribute vec2 p; void main(){gl_Position=vec4(p,0.0,1.0);}");
    if (!vs)
        return fail("mesa-shader", "vertex shader compile");
    for (unsigned mode = 0; mode < 2; ++mode) {
        const unsigned fs = compile(GL_FRAGMENT_SHADER, fragments[mode]);
        programs[mode] = glCreateProgram();
        if (!fs)
            return fail("mesa-shader", "fragment shader compile");
        glAttachShader(programs[mode], vs);
        glAttachShader(programs[mode], fs);
        glLinkProgram(programs[mode]);
        int ok = 0;
        glGetProgramiv(programs[mode], GL_LINK_STATUS, &ok);
        if (!ok || glGetAttribLocation(programs[mode], "p") != location)
            return fail("mesa-shader", "shader link or attribute mismatch");
    }
    glViewport(0, 0, SIDE, SIDE);
    for (unsigned mode = 0; mode < 2; ++mode) {
        glUseProgram(programs[mode]);
        const int t = glGetUniformLocation(programs[mode], "t");
        if (t < 0)
            return fail("mesa-shader", "missing uniform");
        for (unsigned i = 0; i < WARMUP + SAMPLES; ++i) {
            struct timespec a,b,c;
            if (clock_gettime(CLOCK_MONOTONIC, &a) != 0)
                return fail("mesa-shader", "before draw clock");
            glUniform1f(t, i * 0.03125f);
            glDrawArrays(GL_TRIANGLES, 0, 3);
            if (clock_gettime(CLOCK_MONOTONIC, &b) != 0)
                return fail("mesa-shader", "after draw clock");
            glFinish();
            if (clock_gettime(CLOCK_MONOTONIC, &c) != 0 || glGetError() != 0)
                return fail("mesa-shader", "finish error");
            if (i >= WARMUP) {
                submit[mode][i-WARMUP] = (uint64_t)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec);
                done[mode][i-WARMUP] = (uint64_t)((c.tv_sec-a.tv_sec)*1000000000LL+c.tv_nsec-a.tv_nsec);
            }
        }
    }
    unsigned max_delta = 0;
    const float phases[] = { -8.0f, 0.0f, 0.625f, 1.25f, 1.875f, 4.0f, 8.0f };
    for (unsigned phase = 0; phase < sizeof(phases) / sizeof(phases[0]); ++phase) {
        for (unsigned mode = 0; mode < 2; ++mode) {
            glUseProgram(programs[mode]);
            glUniform1f(glGetUniformLocation(programs[mode], "t"), phases[phase]);
            glDrawArrays(GL_TRIANGLES, 0, 3);
            glReadPixels(0, 0, SIDE, SIDE, GL_RGBA, GL_UNSIGNED_BYTE, mode ? actual : reference);
            if (glGetError() != 0)
                return fail("mesa-shader", "pixel capture error");
        }
        for (size_t i = 0; i < EDGE; ++i) {
            unsigned d = (unsigned)abs((int)reference[i] - (int)actual[i]);
            if (d > max_delta)
                max_delta = d;
            if (d > (i % 4 == 0 ? 1U : 0U))
                return fail("mesa-shader", "variant pixel mismatch");
        }
    }
    for (unsigned mode = 0; mode < 2; ++mode) {
        qsort(submit[mode], SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(done[mode], SAMPLES, sizeof(uint64_t), compare_ns);
        say("virtgpu: mesa-shader ok variant=%s size=1024x1024 samples=%d draw_p50_us=%llu wall_p50_us=%llu wall_p95_us=%llu max_delta=%u",
            mode ? "closed-form" : "reference", SAMPLES,
            (unsigned long long)(submit[mode][23]/1000),
            (unsigned long long)(done[mode][23]/1000),
            (unsigned long long)(done[mode][45]/1000), max_delta);
    }
    return 0;
}

static uint64_t gpu_elapsed_ns(struct timespec a, struct timespec b) {
    return (uint64_t)((int64_t)(b.tv_sec - a.tv_sec) * 1000000000 +
                      (int64_t)b.tv_nsec - a.tv_nsec);
}

static int gpu_pixel_matches(const unsigned char *pixel, unsigned red) {
    return pixel[0] == red && pixel[1] == 255 && pixel[2] == 0 && pixel[3] == 255;
}

static void paint_gpu_bench_frame(unsigned red) {
    glClearColor(red ? 1.0f : 0.0f, 1.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
}

/* Same EGL / GLES2 stream on native Linux and through the RustOS virgl
 * channel. Await completion for uploads and copies; distinguish API return
 * from completion. Color preparation and result verification are not timed. */
static int mesa_transport_matrix(unsigned source, unsigned framebuffer) {
    enum { MAX_SIDE = 1024, MAX_BYTES = MAX_SIDE * MAX_SIDE * 4, WARM = 12, N = 100 };
    static unsigned char images[2][MAX_BYTES], observed[MAX_BYTES];
    static const unsigned sizes[] = {64, 512, 1024};
    static const char *const operations[] = {"clear", "upload", "copy", "read"};
    unsigned target = 0;
    glGenTextures(1, &target);
    for (unsigned variant = 0; variant < 2; ++variant) {
        for (size_t b = 0; b < MAX_BYTES; b += 4) {
            images[variant][b] = variant ? 255 : 0;
            images[variant][b + 1] = 255;
            images[variant][b + 2] = 0;
            images[variant][b + 3] = 255;
        }
    }
    for (unsigned k = 0; k < sizeof(sizes) / sizeof(sizes[0]); ++k) {
        unsigned n = sizes[k];
        size_t bytes = (size_t)n * n * 4;
        glBindTexture(GL_TEXTURE_2D, source);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, n, n, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        glBindTexture(GL_TEXTURE_2D, target);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, n, n, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);
        glViewport(0, 0, n, n);
        for (unsigned op = 0; op < sizeof(operations) / sizeof(operations[0]); ++op) {
            uint64_t call_times[N], done_times[N];
            for (unsigned i = 0; i < WARM + N; ++i) {
                struct timespec a, b, c;
                unsigned variant = i & 1, red = variant ? 255 : 0;
                glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D,
                                       op == 1 ? target : source, 0);
                if (op >= 2) paint_gpu_bench_frame(red);
                if (op == 1 || op == 2) glBindTexture(GL_TEXTURE_2D, target);
                glFinish(); /* start with an idle GPU; a GPU result cannot leak across samples */
                if (clock_gettime(CLOCK_MONOTONIC, &a) != 0)
                    return fail("mesa-transport", "start clock");
                switch (op) {
                case 0: paint_gpu_bench_frame(red); break;
                case 1: glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, n, n, GL_RGBA,
                                        GL_UNSIGNED_BYTE, images[variant]); break;
                case 2: glCopyTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 0, 0, n, n); break;
                case 3: glReadPixels(0, 0, n, n, GL_RGBA, GL_UNSIGNED_BYTE, observed); break;
                }
                if (clock_gettime(CLOCK_MONOTONIC, &b) != 0)
                    return fail("mesa-transport", "API clock");
                if (op != 3) {
                    glFinish();
                    if (clock_gettime(CLOCK_MONOTONIC, &c) != 0)
                        return fail("mesa-transport", "completion clock");
                } else c = b;
                if (op != 3) {
                    if (op == 2) glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
                                                          GL_TEXTURE_2D, target, 0);
                    if (i == WARM || i == WARM + N - 1)
                        glReadPixels(0, 0, n, n, GL_RGBA, GL_UNSIGNED_BYTE, observed);
                    else
                        glReadPixels(n / 2, n / 2, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, observed);
                }
                if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE ||
                    glGetError() || !gpu_pixel_matches(observed, red))
                    return fail("mesa-transport", operations[op]);
                if (i == WARM || i == WARM + N - 1) {
                    if (memcmp(images[variant], observed, bytes) != 0)
                        return fail("mesa-transport", "full pixel check");
                } else if (op == 3 &&
                           (!gpu_pixel_matches(observed + bytes / 2, red) ||
                            !gpu_pixel_matches(observed + bytes - 4, red))) {
                    return fail("mesa-transport", "stale readback");
                }
                if (i >= WARM) {
                    call_times[i - WARM] = gpu_elapsed_ns(a, b);
                    done_times[i - WARM] = gpu_elapsed_ns(a, c);
                }
            }
            qsort(call_times, N, sizeof(uint64_t), compare_ns);
            qsort(done_times, N, sizeof(uint64_t), compare_ns);
            say("virtgpu: matrix op=%s side=%u bytes=%zu n=%d call_p50_ns=%llu done_p50_ns=%llu done_p95_ns=%llu done_p99_ns=%llu done_max_ns=%llu",
                operations[op], n, bytes, N, (unsigned long long)call_times[49],
                (unsigned long long)done_times[49], (unsigned long long)done_times[94],
                (unsigned long long)done_times[98], (unsigned long long)done_times[N - 1]);
        }
    }
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, source, 0);
    glDeleteTextures(1, &target);
    pass("mesa-transport");
    return 0;
}

static int ext_supported(const char *exts, const char *name) {
    if (!exts || !name) return 0;
    size_t n = strlen(name);
    const char *p = exts;
    while ((p = strstr(p, name)) != NULL) {
        int left_ok = (p == exts || p[-1] == ' ');
        int right_ok = (p[n] == '\0' || p[n] == ' ');
        if (left_ok && right_ok) return 1;
        p += n;
    }
    return 0;
}

static unsigned link_program_checked(unsigned vs, const char *fs_src) {
    unsigned fs = compile(GL_FRAGMENT_SHADER, fs_src);
    if (!fs) return 0;
    unsigned prog = glCreateProgram();
    glAttachShader(prog, vs);
    glAttachShader(prog, fs);
    glLinkProgram(prog);
    glDeleteShader(fs);
    int ok = 0;
    glGetProgramiv(prog, GL_LINK_STATUS, &ok);
    if (!ok) { glDeleteProgram(prog); return 0; }
    return prog;
}

/* Real GPU workload suite (runs identically on host native radeonsi and RustOS virgl):
 * - async-pipeline: 3-buffered fenced frames (no per-frame glFinish) -> FPS, pacing p50/p95/p99/max, >16.6ms drops
 * - drawcalls: 64 and 512 overlapping alpha-blended sprite draws -> submit vs GPU timer vs wall completion
 * - fillrate: 16 full-screen 1024x1024 alpha-blended layers (16.7M blended px/frame) -> MPix/s
 * - alu: 64-iter sin/cos/fmad fragment ALU on 1024x1024 -> GPU time vs wall time
 * - texbw: 8 bilinear texture2D taps/pixel on 1024x1024 -> effective GB/s sampled */
static int mesa_real_gpu_bench(void *display, const char *egl_exts) {
    enum { SIDE = 1024, WARM = 8, SAMPLES = 48, ASYNC_WARM = 24, ASYNC_N = 120, RING = 3 };
    const char *gl_exts = (const char *)glGetString(GL_EXTENSIONS);
    int has_timer = ext_supported(gl_exts, "GL_EXT_disjoint_timer_query") &&
                    glGenQueriesEXT && glDeleteQueriesEXT && glBeginQueryEXT &&
                    glEndQueryEXT && glGetQueryObjectuivEXT && glGetQueryObjectui64vEXT;
    int has_fence = ext_supported(egl_exts, "EGL_KHR_fence_sync") &&
                    eglCreateSyncKHR_fn && eglDestroySyncKHR_fn && eglClientWaitSyncKHR_fn;
    say("virtgpu: realbench-caps timer_query=%d fence_sync=%d side=%d", has_timer, has_fence, SIDE);

    unsigned qid = 0;
    if (has_timer) glGenQueriesEXT(1, &qid);

    static const float quad_verts[] = {
        -1.0f, -1.0f,  1.0f, -1.0f, -1.0f,  1.0f,
         1.0f, -1.0f,  1.0f,  1.0f, -1.0f,  1.0f,
    };
    unsigned vbo = 0;
    glGenBuffers(1, &vbo);
    glBindBuffer(GL_ARRAY_BUFFER, vbo);
    glBufferData(GL_ARRAY_BUFFER, sizeof(quad_verts), quad_verts, GL_STATIC_DRAW);

    unsigned vs = compile(GL_VERTEX_SHADER,
        "attribute vec2 p; uniform vec2 off; uniform float sc; varying vec2 v_uv;\n"
        "void main(){ v_uv = p * 0.5 + 0.5; gl_Position = vec4(p * sc + off, 0.0, 1.0); }");
    if (!vs) return fail("mesa-realbench", "vertex shader compile");

    unsigned prog_blend = link_program_checked(vs,
        "precision mediump float; varying vec2 v_uv; uniform sampler2D tex; uniform vec4 tint;\n"
        "void main(){ vec4 c = texture2D(tex, v_uv); gl_FragColor = vec4(c.rgb * tint.rgb, tint.a); }");
    unsigned prog_alu = link_program_checked(vs,
        "precision highp float; uniform float t;\n"
        "void main(){ vec2 u = gl_FragCoord.xy / 1024.0; float a = 0.0, b = 0.5;\n"
        "for (int i = 0; i < 64; i++) { float fi = float(i) * 0.0625;\n"
        "a = a * 0.99 + sin(u.x * 12.0 + fi + b + t) * cos(u.y * 12.0 - fi + a); b = b * 0.98 + a * 0.1; }\n"
        "gl_FragColor = vec4(fract(abs(a)), fract(abs(b)), 0.5, 1.0); }");
    unsigned prog_texbw = link_program_checked(vs,
        "precision highp float; varying vec2 v_uv; uniform sampler2D tex; uniform float t;\n"
        "void main(){ vec4 s = vec4(0.0); float e = 1.0 / 1024.0;\n"
        "s += texture2D(tex, v_uv + vec2( t*e,  0.0));\n"
        "s += texture2D(tex, v_uv + vec2(-t*e,  e));\n"
        "s += texture2D(tex, v_uv + vec2( 0.0,  t*e));\n"
        "s += texture2D(tex, v_uv + vec2( e,   -t*e));\n"
        "s += texture2D(tex, v_uv + vec2( 2.0*e, 3.0*e));\n"
        "s += texture2D(tex, v_uv + vec2(-2.0*e, 5.0*e));\n"
        "s += texture2D(tex, v_uv + vec2( 7.0*e,-3.0*e));\n"
        "s += texture2D(tex, v_uv + vec2(-5.0*e,-7.0*e));\n"
        "gl_FragColor = s * 0.125; }");
    glDeleteShader(vs);
    if (!prog_blend || !prog_alu || !prog_texbw)
        return fail("mesa-realbench", "program link failed");

    /* Checker/gradient source texture (4 MiB RGBA8) for bilinear sampling & blending. */
    static unsigned char texdata[SIDE * SIDE * 4];
    for (unsigned y = 0; y < SIDE; ++y) {
        for (unsigned x = 0; x < SIDE; ++x) {
            size_t o = ((size_t)y * SIDE + x) * 4;
            texdata[o + 0] = (unsigned char)((x ^ y) & 0xff);
            texdata[o + 1] = (unsigned char)((x * 3 + y) & 0xff);
            texdata[o + 2] = (unsigned char)((y * 5 + 32) & 0xff);
            texdata[o + 3] = 255;
        }
    }
    unsigned src_tex = 0;
    glGenTextures(1, &src_tex);
    glBindTexture(GL_TEXTURE_2D, src_tex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, SIDE, SIDE, 0, GL_RGBA, GL_UNSIGNED_BYTE, texdata);

    unsigned rt_tex[RING] = {0}, rt_fbo[RING] = {0};
    for (unsigned i = 0; i < RING; ++i) {
        glGenTextures(1, &rt_tex[i]);
        glBindTexture(GL_TEXTURE_2D, rt_tex[i]);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, SIDE, SIDE, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        glGenFramebuffers(1, &rt_fbo[i]);
        glBindFramebuffer(GL_FRAMEBUFFER, rt_fbo[i]);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, rt_tex[i], 0);
        if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
            return fail("mesa-realbench", "ring framebuffer incomplete");
    }
    glViewport(0, 0, SIDE, SIDE);
    glActiveTexture(0x84C0); /* GL_TEXTURE0 */
    glBindTexture(GL_TEXTURE_2D, src_tex);
    glBindBuffer(GL_ARRAY_BUFFER, vbo);
    glFinish();

    /* Helper: run one synchronous workload with CPU submit, wall done, and optional GPU timer query. */
    uint64_t sub_ns[SAMPLES], wall_ns[SAMPLES], gpu_ns[SAMPLES];
    unsigned char check_px[4];

    /* 1. Draw-call batch scaling: 64 and 512 overlapping blended quads. */
    static const unsigned draw_counts[2] = { 64, 512 };
    int loc_b_p = glGetAttribLocation(prog_blend, "p");
    int loc_b_off = glGetUniformLocation(prog_blend, "off");
    int loc_b_sc = glGetUniformLocation(prog_blend, "sc");
    int loc_b_tex = glGetUniformLocation(prog_blend, "tex");
    int loc_b_tint = glGetUniformLocation(prog_blend, "tint");
    glBindFramebuffer(GL_FRAMEBUFFER, rt_fbo[0]);
    for (unsigned dc = 0; dc < 2; ++dc) {
        unsigned count = draw_counts[dc];
        glUseProgram(prog_blend);
        glUniform1i(loc_b_tex, 0);
        glEnableVertexAttribArray((unsigned)loc_b_p);
        glVertexAttribPointer((unsigned)loc_b_p, 2, GL_FLOAT, 0, 0, NULL);
        glEnable(GL_BLEND);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
        glUniform1f(loc_b_sc, 0.25f);
        for (unsigned i = 0; i < WARM + SAMPLES; ++i) {
            struct timespec a, b, c;
            glFinish();
            clock_gettime(CLOCK_MONOTONIC, &a);
            if (has_timer && i >= WARM) glBeginQueryEXT(GL_TIME_ELAPSED_EXT, qid);
            glClearColor(0.05f, 0.05f, 0.08f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            for (unsigned d = 0; d < count; ++d) {
                float ox = ((float)((d + i) & 15) / 15.0f) * 1.4f - 0.7f;
                float oy = ((float)(((d * 3 + i) >> 4) & 15) / 15.0f) * 1.4f - 0.7f;
                glUniform2f(loc_b_off, ox, oy);
                glUniform4f(loc_b_tint, 0.5f + 0.5f * ((d & 1) ? 1.0f : 0.3f), 0.7f, 0.9f, 0.25f);
                glDrawArrays(GL_TRIANGLES, 0, 6);
            }
            if (has_timer && i >= WARM) glEndQueryEXT(GL_TIME_ELAPSED_EXT);
            glFlush();
            clock_gettime(CLOCK_MONOTONIC, &b);
            glFinish();
            clock_gettime(CLOCK_MONOTONIC, &c);
            if (i >= WARM) {
                sub_ns[i - WARM] = gpu_elapsed_ns(a, b);
                wall_ns[i - WARM] = gpu_elapsed_ns(a, c);
                if (has_timer) {
                    uint64_t g = 0;
                    glGetQueryObjectui64vEXT(qid, GL_QUERY_RESULT_EXT, &g);
                    gpu_ns[i - WARM] = g;
                } else {
                    gpu_ns[i - WARM] = 0;
                }
            }
        }
        glReadPixels(SIDE / 2, SIDE / 2, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, check_px);
        if (glGetError() || check_px[3] == 0) return fail("mesa-realbench", "drawcalls verify");
        qsort(sub_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(wall_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(gpu_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        say("virtgpu: realbench op=drawcalls draws=%u submit_p50_us=%llu wall_p50_us=%llu wall_p95_us=%llu wall_max_us=%llu gpu_p50_us=%llu",
            count, (unsigned long long)(sub_ns[SAMPLES / 2 - 1] / 1000),
            (unsigned long long)(wall_ns[SAMPLES / 2 - 1] / 1000),
            (unsigned long long)(wall_ns[(SAMPLES * 95) / 100 - 1] / 1000),
            (unsigned long long)(wall_ns[SAMPLES - 1] / 1000),
            (unsigned long long)(gpu_ns[SAMPLES / 2 - 1] / 1000));
    }

    /* 2. Fillrate / alpha-blend overdraw: 16 full-screen 1024x1024 layers. */
    {
        enum { LAYERS = 16 };
        glUniform1f(loc_b_sc, 1.0f);
        glUniform2f(loc_b_off, 0.0f, 0.0f);
        for (unsigned i = 0; i < WARM + SAMPLES; ++i) {
            struct timespec a, b, c;
            glFinish();
            clock_gettime(CLOCK_MONOTONIC, &a);
            if (has_timer && i >= WARM) glBeginQueryEXT(GL_TIME_ELAPSED_EXT, qid);
            glClearColor(0.02f, 0.02f, 0.04f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            for (unsigned l = 0; l < LAYERS; ++l) {
                glUniform4f(loc_b_tint, 0.8f, 0.6f + 0.02f * (float)l, 0.9f, 0.25f);
                glDrawArrays(GL_TRIANGLES, 0, 6);
            }
            if (has_timer && i >= WARM) glEndQueryEXT(GL_TIME_ELAPSED_EXT);
            glFlush();
            clock_gettime(CLOCK_MONOTONIC, &b);
            glFinish();
            clock_gettime(CLOCK_MONOTONIC, &c);
            if (i >= WARM) {
                sub_ns[i - WARM] = gpu_elapsed_ns(a, b);
                wall_ns[i - WARM] = gpu_elapsed_ns(a, c);
                if (has_timer) {
                    uint64_t g = 0;
                    glGetQueryObjectui64vEXT(qid, GL_QUERY_RESULT_EXT, &g);
                    gpu_ns[i - WARM] = g;
                } else gpu_ns[i - WARM] = 0;
            }
        }
        glReadPixels(SIDE / 2, SIDE / 2, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, check_px);
        if (glGetError() || check_px[3] == 0) return fail("mesa-realbench", "fillrate verify");
        qsort(sub_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(wall_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(gpu_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        uint64_t p50 = wall_ns[SAMPLES / 2 - 1];
        uint64_t mpix_s = p50 ? ((uint64_t)SIDE * SIDE * LAYERS * 1000ULL) / p50 : 0;
        say("virtgpu: realbench op=fillrate layers=%u submit_p50_us=%llu wall_p50_us=%llu wall_p95_us=%llu wall_max_us=%llu gpu_p50_us=%llu mpix_s=%llu",
            LAYERS, (unsigned long long)(sub_ns[SAMPLES / 2 - 1] / 1000),
            (unsigned long long)(p50 / 1000),
            (unsigned long long)(wall_ns[(SAMPLES * 95) / 100 - 1] / 1000),
            (unsigned long long)(wall_ns[SAMPLES - 1] / 1000),
            (unsigned long long)(gpu_ns[SAMPLES / 2 - 1] / 1000),
            (unsigned long long)mpix_s);
    }

    glDisable(GL_BLEND);

    /* 3. Shader ALU (64-iter sin/cos/fmad per pixel on 1024x1024). */
    {
        int lp = glGetAttribLocation(prog_alu, "p");
        int loff = glGetUniformLocation(prog_alu, "off");
        int lsc = glGetUniformLocation(prog_alu, "sc");
        int lt = glGetUniformLocation(prog_alu, "t");
        glUseProgram(prog_alu);
        glEnableVertexAttribArray((unsigned)lp);
        glVertexAttribPointer((unsigned)lp, 2, GL_FLOAT, 0, 0, NULL);
        glUniform2f(loff, 0.0f, 0.0f);
        glUniform1f(lsc, 1.0f);
        for (unsigned i = 0; i < WARM + SAMPLES; ++i) {
            struct timespec a, b, c;
            glFinish();
            clock_gettime(CLOCK_MONOTONIC, &a);
            if (has_timer && i >= WARM) glBeginQueryEXT(GL_TIME_ELAPSED_EXT, qid);
            glUniform1f(lt, (float)i * 0.05f);
            glDrawArrays(GL_TRIANGLES, 0, 6);
            if (has_timer && i >= WARM) glEndQueryEXT(GL_TIME_ELAPSED_EXT);
            glFlush();
            clock_gettime(CLOCK_MONOTONIC, &b);
            glFinish();
            clock_gettime(CLOCK_MONOTONIC, &c);
            if (i >= WARM) {
                sub_ns[i - WARM] = gpu_elapsed_ns(a, b);
                wall_ns[i - WARM] = gpu_elapsed_ns(a, c);
                if (has_timer) {
                    uint64_t g = 0;
                    glGetQueryObjectui64vEXT(qid, GL_QUERY_RESULT_EXT, &g);
                    gpu_ns[i - WARM] = g;
                } else gpu_ns[i - WARM] = 0;
            }
        }
        glReadPixels(SIDE / 2, SIDE / 2, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, check_px);
        if (glGetError() || check_px[3] != 255) return fail("mesa-realbench", "alu verify");
        qsort(sub_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(wall_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(gpu_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        say("virtgpu: realbench op=alu iters=64 submit_p50_us=%llu wall_p50_us=%llu wall_p95_us=%llu wall_max_us=%llu gpu_p50_us=%llu",
            (unsigned long long)(sub_ns[SAMPLES / 2 - 1] / 1000),
            (unsigned long long)(wall_ns[SAMPLES / 2 - 1] / 1000),
            (unsigned long long)(wall_ns[(SAMPLES * 95) / 100 - 1] / 1000),
            (unsigned long long)(wall_ns[SAMPLES - 1] / 1000),
            (unsigned long long)(gpu_ns[SAMPLES / 2 - 1] / 1000));
    }

    /* 4. Texture sampling bandwidth (8 bilinear taps/pixel on 1024x1024). */
    {
        int lp = glGetAttribLocation(prog_texbw, "p");
        int loff = glGetUniformLocation(prog_texbw, "off");
        int lsc = glGetUniformLocation(prog_texbw, "sc");
        int lt = glGetUniformLocation(prog_texbw, "t");
        int ltex = glGetUniformLocation(prog_texbw, "tex");
        glUseProgram(prog_texbw);
        glUniform1i(ltex, 0);
        glEnableVertexAttribArray((unsigned)lp);
        glVertexAttribPointer((unsigned)lp, 2, GL_FLOAT, 0, 0, NULL);
        glUniform2f(loff, 0.0f, 0.0f);
        glUniform1f(lsc, 1.0f);
        for (unsigned i = 0; i < WARM + SAMPLES; ++i) {
            struct timespec a, b, c;
            glFinish();
            clock_gettime(CLOCK_MONOTONIC, &a);
            if (has_timer && i >= WARM) glBeginQueryEXT(GL_TIME_ELAPSED_EXT, qid);
            glUniform1f(lt, (float)(i & 7) + 1.0f);
            glDrawArrays(GL_TRIANGLES, 0, 6);
            if (has_timer && i >= WARM) glEndQueryEXT(GL_TIME_ELAPSED_EXT);
            glFlush();
            clock_gettime(CLOCK_MONOTONIC, &b);
            glFinish();
            clock_gettime(CLOCK_MONOTONIC, &c);
            if (i >= WARM) {
                sub_ns[i - WARM] = gpu_elapsed_ns(a, b);
                wall_ns[i - WARM] = gpu_elapsed_ns(a, c);
                if (has_timer) {
                    uint64_t g = 0;
                    glGetQueryObjectui64vEXT(qid, GL_QUERY_RESULT_EXT, &g);
                    gpu_ns[i - WARM] = g;
                } else gpu_ns[i - WARM] = 0;
            }
        }
        glReadPixels(SIDE / 2, SIDE / 2, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, check_px);
        if (glGetError() || check_px[3] == 0) return fail("mesa-realbench", "texbw verify");
        qsort(sub_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(wall_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        qsort(gpu_ns, SAMPLES, sizeof(uint64_t), compare_ns);
        uint64_t p50 = wall_ns[SAMPLES / 2 - 1];
        /* 8 RGBA8 reads + 1 RGBA8 write = 36 bytes/pixel. */
        uint64_t gb_s_x10 = p50 ? ((uint64_t)SIDE * SIDE * 36ULL * 10ULL) / p50 : 0;
        say("virtgpu: realbench op=texbw taps=8 submit_p50_us=%llu wall_p50_us=%llu wall_p95_us=%llu wall_max_us=%llu gpu_p50_us=%llu gb_s=%llu.%llu",
            (unsigned long long)(sub_ns[SAMPLES / 2 - 1] / 1000),
            (unsigned long long)(p50 / 1000),
            (unsigned long long)(wall_ns[(SAMPLES * 95) / 100 - 1] / 1000),
            (unsigned long long)(wall_ns[SAMPLES - 1] / 1000),
            (unsigned long long)(gpu_ns[SAMPLES / 2 - 1] / 1000),
            (unsigned long long)(gb_s_x10 / 10), (unsigned long long)(gb_s_x10 % 10));
    }

    /* 5. Async triple-buffered fenced pipeline (no per-frame glFinish). */
    {
        void *fences[RING] = {NULL, NULL, NULL};
        uint64_t frame_ns[ASYNC_N], async_sub_ns[ASYNC_N];
        glUseProgram(prog_blend);
        glUniform1i(loc_b_tex, 0);
        glEnableVertexAttribArray((unsigned)loc_b_p);
        glVertexAttribPointer((unsigned)loc_b_p, 2, GL_FLOAT, 0, 0, NULL);
        glEnable(GL_BLEND);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
        glUniform1f(loc_b_sc, 0.5f);
        struct timespec batch_start = {0}, batch_end = {0}, prev_done = {0};
        for (unsigned i = 0; i < ASYNC_WARM + ASYNC_N; ++i) {
            unsigned slot = i % RING;
            struct timespec t0, t1;
            if (fences[slot]) {
                int wr = eglClientWaitSyncKHR_fn(display, fences[slot], EGL_SYNC_FLUSH_COMMANDS_BIT_KHR, EGL_FOREVER_KHR);
                eglDestroySyncKHR_fn(display, fences[slot]);
                fences[slot] = NULL;
                if (wr != EGL_CONDITION_SATISFIED_KHR && wr != EGL_ALREADY_SIGNALED_KHR)
                    return fail("mesa-realbench", "async fence wait");
            }
            if (i == ASYNC_WARM) {
                clock_gettime(CLOCK_MONOTONIC, &batch_start);
                prev_done = batch_start;
            }
            clock_gettime(CLOCK_MONOTONIC, &t0);
            glBindFramebuffer(GL_FRAMEBUFFER, rt_fbo[slot]);
            glClearColor(0.05f, 0.08f, 0.12f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            for (unsigned d = 0; d < 16; ++d) {
                float ox = ((float)((d + i) & 3) / 3.0f) * 1.0f - 0.5f;
                float oy = ((float)(((d + i) >> 2) & 3) / 3.0f) * 1.0f - 0.5f;
                glUniform2f(loc_b_off, ox, oy);
                glUniform4f(loc_b_tint, 0.8f, 0.8f, 0.9f, 0.35f);
                glDrawArrays(GL_TRIANGLES, 0, 6);
            }
            if (has_fence) {
                fences[slot] = eglCreateSyncKHR_fn(display, EGL_SYNC_FENCE_KHR, NULL);
                glFlush();
            } else {
                glFinish();
            }
            clock_gettime(CLOCK_MONOTONIC, &t1);
            if (i >= ASYNC_WARM) {
                async_sub_ns[i - ASYNC_WARM] = gpu_elapsed_ns(t0, t1);
                frame_ns[i - ASYNC_WARM] = gpu_elapsed_ns(prev_done, t1);
                prev_done = t1;
            }
        }
        for (unsigned s = 0; s < RING; ++s) {
            if (fences[s]) {
                eglClientWaitSyncKHR_fn(display, fences[s], EGL_SYNC_FLUSH_COMMANDS_BIT_KHR, EGL_FOREVER_KHR);
                eglDestroySyncKHR_fn(display, fences[s]);
            }
        }
        glFinish();
        clock_gettime(CLOCK_MONOTONIC, &batch_end);
        glReadPixels(SIDE / 2, SIDE / 2, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, check_px);
        if (glGetError() || check_px[3] == 0) return fail("mesa-realbench", "async verify");
        unsigned over_16ms = 0;
        for (unsigned i = 0; i < ASYNC_N; ++i) {
            if (frame_ns[i] > 16666667ULL) over_16ms++;
        }
        qsort(async_sub_ns, ASYNC_N, sizeof(uint64_t), compare_ns);
        qsort(frame_ns, ASYNC_N, sizeof(uint64_t), compare_ns);
        uint64_t total_ns = gpu_elapsed_ns(batch_start, batch_end);
        uint64_t fps_x10 = total_ns ? ((uint64_t)ASYNC_N * 10000000000ULL) / total_ns : 0;
        say("virtgpu: realbench op=async_pipeline frames=%u fps=%llu.%llu submit_p50_us=%llu frame_p50_us=%llu frame_p95_us=%llu frame_p99_us=%llu frame_max_us=%llu over_16ms=%u",
            ASYNC_N, (unsigned long long)(fps_x10 / 10), (unsigned long long)(fps_x10 % 10),
            (unsigned long long)(async_sub_ns[ASYNC_N / 2 - 1] / 1000),
            (unsigned long long)(frame_ns[ASYNC_N / 2 - 1] / 1000),
            (unsigned long long)(frame_ns[(ASYNC_N * 95) / 100 - 1] / 1000),
            (unsigned long long)(frame_ns[(ASYNC_N * 99) / 100 - 1] / 1000),
            (unsigned long long)(frame_ns[ASYNC_N - 1] / 1000),
            over_16ms);
    }

    glDisable(GL_BLEND);
    glDeleteTextures(1, &src_tex);
    glDeleteTextures(RING, rt_tex);
    glDeleteFramebuffers(RING, rt_fbo);
    glDeleteBuffers(1, &vbo);
    glDeleteProgram(prog_blend);
    glDeleteProgram(prog_alu);
    glDeleteProgram(prog_texbw);
    if (has_timer) glDeleteQueriesEXT(1, &qid);
    pass("mesa-realbench");
    return 0;
}

static int mesa_cases_inner(void) {
    if (!linux_render_node) {
    setenv("GBM_BACKENDS_PATH", MESA_LIB "gbm", 1);
    const char *const preload[] = { MESA_LIB "libgallium-26.1.2.so", MESA_LIB "libgbm.so.1",
                                    MESA_LIB "libEGL_mesa.so.0" };
    for (unsigned i = 0; i < sizeof(preload) / sizeof(preload[0]); ++i) {
        if (!dlopen(preload[i], RTLD_NOW | RTLD_GLOBAL)) {
            say("virtgpu: mesa dlopen %s: %s", preload[i], dlerror());
            return fail("mesa-load", "the Mesa bundle did not load");
        }
    }
    /* glvnd resolves its vendor library by soname, which is now already loaded. */
    setenv("__EGL_VENDOR_LIBRARY_DIRS", "/apps/mesavirgl/share/glvnd/egl_vendor.d", 1);
    }
    void *egl = dlopen("libEGL.so.1", RTLD_NOW | RTLD_GLOBAL);
    if (!egl) {
        say("virtgpu: mesa dlopen libEGL.so.1: %s", dlerror());
        return fail("mesa-load", "glvnd libEGL.so.1 did not load");
    }
    pass("mesa-load");
    if (!linux_render_node) sysfs_diag();

    proc_t get = (proc_t)dlsym(egl, "eglGetProcAddress");
    void *(*get_platform_display)(unsigned, void *, const int *) =
        (void *(*)(unsigned, void *, const int *))get("eglGetPlatformDisplayEXT");
    int (*initialize)(void *, int *, int *) = (int (*)(void *, int *, int *))dlsym(egl, "eglInitialize");
    int (*bind_api)(unsigned) = (int (*)(unsigned))dlsym(egl, "eglBindAPI");
    int (*choose_config)(void *, const int *, void **, int, int *) =
        (int (*)(void *, const int *, void **, int, int *))dlsym(egl, "eglChooseConfig");
    void *(*create_context)(void *, void *, void *, const int *) =
        (void *(*)(void *, void *, void *, const int *))dlsym(egl, "eglCreateContext");
    int (*make_current)(void *, void *, void *, void *) =
        (int (*)(void *, void *, void *, void *))dlsym(egl, "eglMakeCurrent");
    const char *(*query_string)(void *, int) = (const char *(*)(void *, int))dlsym(egl, "eglQueryString");
    if (!get_platform_display || !initialize || !bind_api || !choose_config || !create_context ||
        !make_current || !query_string) {
        return fail("mesa-egl", "libEGL is missing entry points");
    }
    /* Device enumeration (libdrm's drmGetDevices2) reads sysfs, which RustOS does
     * not model, so hand Mesa the render node explicitly through GBM, as Chrome's
     * Ozone GBM path does. */
    void *gbm_lib = dlopen(linux_render_node ? "libgbm.so.1" : MESA_LIB "libgbm.so.1", RTLD_NOW | RTLD_GLOBAL);
    void *(*gbm_create_device)(int) = gbm_lib ? (void *(*)(int))dlsym(gbm_lib, "gbm_create_device") : NULL;
    int render_fd = open(linux_render_node ? linux_render_node : RENDER_NODE, O_RDWR | O_CLOEXEC);
    void *gbm = (gbm_create_device && render_fd >= 0) ? gbm_create_device(render_fd) : NULL;
    if (!gbm) {
        return fail("mesa-egl", "gbm_create_device failed on the render node");
    }
    void *display = get_platform_display(EGL_PLATFORM_GBM_MESA, gbm, NULL);
    int major = 0, minor = 0;
    if (!display || !initialize(display, &major, &minor)) {
        return fail("mesa-egl", "eglInitialize failed on the GBM platform");
    }
    const int config_attribs[] = { EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE };
    const int context_attribs[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
    void *config = NULL;
    int configs = 0;
    if (!bind_api(EGL_OPENGL_ES_API) || !choose_config(display, config_attribs, &config, 1, &configs) ||
        configs < 1) {
        return fail("mesa-egl", "no OpenGL ES 2 config");
    }
    void *context = create_context(display, config, NULL, context_attribs);
    if (!context || !make_current(display, NULL, NULL, context)) {
        return fail("mesa-egl", "cannot make an ES2 context current without a surface");
    }
    if (load_gl(get) != 0) {
        return fail("mesa-egl", "a GLES2 entry point is missing");
    }
    const char *renderer = (const char *)glGetString(GL_RENDERER);
    say("virtgpu: mesa EGL %d.%d vendor=%s renderer=%s", major, minor, query_string(display, EGL_VENDOR),
        renderer ? renderer : "(null)");
    if (!renderer || (!linux_render_node && !strstr(renderer, "virgl")) ||
        (linux_render_node && (strstr(renderer, "llvmpipe") || strstr(renderer, "softpipe") ||
                               strstr(renderer, "virgl") || strstr(renderer, "swrast")))) {
        return fail("mesa-egl", "GL_RENDERER does not match the native/virgl lane");
    }
    pass("mesa-egl");

    unsigned texture = 0, framebuffer = 0;
    glGenTextures(1, &texture);
    glBindTexture(GL_TEXTURE_2D, texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, WIDTH, HEIGHT, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    glGenFramebuffers(1, &framebuffer);
    glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, texture, 0);
    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
        return fail("mesa-draw", "framebuffer is incomplete");
    }
    unsigned vs = compile(GL_VERTEX_SHADER, "attribute vec2 p; void main(){ gl_Position = vec4(p, 0.0, 1.0); }");
    unsigned fs = compile(GL_FRAGMENT_SHADER,
                          "precision mediump float; void main(){ gl_FragColor = vec4(1.0, 0.0, 0.0, 1.0); }");
    unsigned program = glCreateProgram();
    int linked = 0;
    if (!vs || !fs) {
        return fail("mesa-draw", "shader compilation failed");
    }
    glAttachShader(program, vs);
    glAttachShader(program, fs);
    glLinkProgram(program);
    glGetProgramiv(program, GL_LINK_STATUS, &linked);
    if (!linked) {
        return fail("mesa-draw", "program link failed");
    }
    glUseProgram(program);
    /* One oversized triangle covers every pixel of the viewport. */
    static const float triangle[] = { -1.0f, -1.0f, 3.0f, -1.0f, -1.0f, 3.0f };
    int location = glGetAttribLocation(program, "p");
    glViewport(0, 0, WIDTH, HEIGHT);
    glEnableVertexAttribArray((unsigned)location);
    static unsigned char readback[WIDTH * HEIGHT * 4];
    /* Two ways to feed the same triangle: a client array (Mesa uploads it) and a
     * buffer object (what ANGLE/Chrome uses). Each is cleared blue first, so a
     * red pixel can only come from that variant's draw. */
    unsigned vbo = 0;
    glGenBuffers(1, &vbo);
    uint32_t wrong_by_variant[2] = { 0, 0 };
    for (int use_vbo = 0; use_vbo < 2; ++use_vbo) {
        glClearColor(0.0f, 0.0f, 1.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        if (use_vbo) {
            glBindBuffer(GL_ARRAY_BUFFER, vbo);
            glBufferData(GL_ARRAY_BUFFER, sizeof(triangle), triangle, GL_STATIC_DRAW);
            glVertexAttribPointer((unsigned)location, 2, GL_FLOAT, 0, 0, NULL);
        } else {
            glBindBuffer(GL_ARRAY_BUFFER, 0);
            glVertexAttribPointer((unsigned)location, 2, GL_FLOAT, 0, 0, triangle);
        }
        glDrawArrays(GL_TRIANGLES, 0, 3);
        unsigned error = glGetError();
        glFinish();
        memset(readback, 0xa5, sizeof(readback));
        glReadPixels(0, 0, WIDTH, HEIGHT, GL_RGBA, GL_UNSIGNED_BYTE, readback);
        for (uint32_t i = 0; i < sizeof(readback); i += 4) {
            /* The clear is blue; the triangle must have overwritten every pixel with red. */
            if (readback[i] != 0xff || readback[i + 1] != 0x00 || readback[i + 2] != 0x00 || readback[i + 3] != 0xff) {
                wrong_by_variant[use_vbo]++;
            }
        }
        say("virtgpu: mesa draw variant=%s glerror=%#x first pixel %02x %02x %02x %02x, %u of %u wrong",
            use_vbo ? "vbo" : "client-array", error, readback[0], readback[1], readback[2], readback[3],
            wrong_by_variant[use_vbo], WIDTH * HEIGHT);
    }
    if (wrong_by_variant[1] != 0) {
        return fail("mesa-draw", "readback differs from the shader-drawn triangle");
    }
    pass("mesa-draw");
    if (mesa_readback_bench(texture, framebuffer) != 0) return 1;
    if (mesa_shader_bench(location) != 0) return 1;
    if (mesa_transport_matrix(texture, framebuffer) != 0) return 1;
    return mesa_real_gpu_bench(display, query_string(display, EGL_EXTENSIONS));
}

static int many_shadow_maps(int fd) {
    /* Real clients can have more than 64 live small BOs while staying far
     * below the render grant. Render maps must not spend IPC region slots. */
    enum { COUNT = 72, BYTES = 4096 };
    uint32_t handles[COUNT];
    volatile uint8_t *maps[COUNT];
    for (unsigned i = 0; i < COUNT; ++i) {
        struct virtgpu_resource_create create = {
            .target = PIPE_TEXTURE_2D, .format = VIRGL_FORMAT_B8G8R8A8_UNORM,
            .bind = VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW,
            .width = 32, .height = 32, .depth = 1, .array_size = 1,
            .size = BYTES, .stride = 128,
        };
        if (ioctl(fd, IOCTL_RESOURCE_CREATE, &create) != 0)
            return fail("many-shadow-maps", "small RESOURCE_CREATE failed");
        handles[i] = create.bo_handle;
        struct virtgpu_map map = { .handle = handles[i] };
        if (ioctl(fd, IOCTL_MAP, &map) != 0) {
            say("virtgpu: many-shadow-maps index=%u", i);
            return fail("many-shadow-maps", "small MAP ioctl failed");
        }
        maps[i] = mmap(NULL, BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)map.offset);
        if (maps[i] == MAP_FAILED)
            return fail("many-shadow-maps", "small mapping failed");
        maps[i][i] = (uint8_t)(i + 1);
    }
    for (unsigned i = 0; i < COUNT; ++i) {
        struct drm_gem_close_req req = { .handle = handles[i] };
        if (ioctl(fd, IOCTL_GEM_CLOSE, &req) != 0)
            return fail("many-shadow-maps", "small GEM_CLOSE failed");
    }
    for (unsigned i = 0; i < COUNT; ++i) {
        if (maps[i][i] != (uint8_t)(i + 1) || maps[i][(i + 1) % COUNT] != 0)
            return fail("many-shadow-maps", "closed BO mapping lost its private bytes");
        if (munmap((void *)maps[i], BYTES) != 0)
            return fail("many-shadow-maps", "small unmap failed");
    }
    pass("many-shadow-maps");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--linux-baseline") == 0) {
        linux_render_node = argv[2];
        return mesa_cases_inner();
    }
    if (argc != 1) return 2;
    int mode = contract_mode();
    if (mode == 0) {
        return 0;
    }
    say("virtgpu: start");

    int fd = open(RENDER_NODE, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return fail("open", "cannot open " RENDER_NODE) ? 1 : 0;
    }

    char name[32] = {0};
    struct drm_version_req version = { .name_len = sizeof(name) - 1, .name = name };
    if (ioctl(fd, IOCTL_VERSION, &version) != 0 || strcmp(name, "virtio_gpu") != 0) {
        return fail("version", "DRM driver is not virtio_gpu");
    }
    pass("version");

    uint64_t has_3d = 0;
    uint64_t context_init = 0;
    uint64_t capsets = 0;
    struct virtgpu_getparam param = { .param = PARAM_3D_FEATURES, .value = (uintptr_t)&has_3d };
    int rc;
    /* The signed boot test can start ahead of the DVM worker's ready
     * publication. ENODEV only is transient during this bounded admission. */
    for (unsigned attempt = 0;; ++attempt) {
        rc = ioctl(fd, IOCTL_GETPARAM, &param);
        if (rc == 0 || errno != ENODEV || attempt == 100U)
            break;
        usleep(50000U);
    }
    if (rc != 0)
        return fail("params", "virtio GPU provider did not become ready");
    param = (struct virtgpu_getparam){ .param = PARAM_CONTEXT_INIT, .value = (uintptr_t)&context_init };
    rc |= ioctl(fd, IOCTL_GETPARAM, &param);
    param = (struct virtgpu_getparam){ .param = PARAM_SUPPORTED_CAPSET_IDS, .value = (uintptr_t)&capsets };
    rc |= ioctl(fd, IOCTL_GETPARAM, &param);
    if (rc != 0 || (has_3d & 0xffffffffu) != 1 || (capsets & ((1u << CAPSET_VIRGL) | (1u << CAPSET_VIRGL2))) == 0) {
        return fail("params", "virgl 3D is not advertised");
    }
    pass("params");

    uint32_t capset = (capsets & (1u << CAPSET_VIRGL2)) ? CAPSET_VIRGL2 : CAPSET_VIRGL;
    static uint8_t caps[4096];
    struct virtgpu_get_caps get_caps = { .cap_set_id = capset, .addr = (uintptr_t)caps, .size = sizeof(caps) };
    uint32_t max_version = 0;
    if (ioctl(fd, IOCTL_GET_CAPS, &get_caps) != 0) {
        return fail("caps", "GET_CAPS failed");
    }
    memcpy(&max_version, caps, sizeof(max_version));
    if (max_version == 0) {
        return fail("caps", "capset reports version 0");
    }
    pass("caps");

    struct virtgpu_context_set_param ctx_param = { .param = CONTEXT_PARAM_CAPSET_ID, .value = capset };
    struct virtgpu_context_init init = { .num_params = 1, .ctx_set_params = (uintptr_t)&ctx_param };
    if (context_init && ioctl(fd, IOCTL_CONTEXT_INIT, &init) != 0) {
        return fail("context-init", "CONTEXT_INIT failed");
    }
    pass("context-init");

    struct virtgpu_resource_create create = {
        .target = PIPE_TEXTURE_2D, .format = VIRGL_FORMAT_B8G8R8A8_UNORM,
        .bind = VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW,
        .width = RAW_WIDTH, .height = RAW_HEIGHT, .depth = 1, .array_size = 1,
        .size = RAW_BYTES, .stride = RAW_STRIDE,
    };
    if (ioctl(fd, IOCTL_RESOURCE_CREATE, &create) != 0 || create.bo_handle == 0 || create.res_handle == 0) {
        return fail("resource-create", "RESOURCE_CREATE failed");
    }
    pass("resource-create");

    struct virtgpu_map map = { .handle = create.bo_handle };
    if (ioctl(fd, IOCTL_MAP, &map) != 0) {
        return fail("map", "MAP failed");
    }
    volatile uint8_t *pixels = mmap(NULL, RAW_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)map.offset);
    if (pixels == MAP_FAILED) {
        return fail("map", "mmap of the buffer object failed");
    }
    /* A sentinel the host clear cannot produce: a pass proves the bytes came
     * back from the renderer rather than being left by this process. */
    for (uint32_t i = 0; i < RAW_BYTES; ++i) {
        pixels[i] = 0xa5;
    }
    pass("map");

    const float color[4] = { 0.0f, 1.0f, 0.0f, 1.0f };
    uint32_t color_bits[4];
    memcpy(color_bits, color, sizeof(color));
    const double depth = 0.0;
    uint32_t depth_bits[2];
    memcpy(depth_bits, &depth, sizeof(depth));
    const uint32_t commands[] = {
        VIRGL_CMD0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SURFACE, 5),
        1, create.res_handle, VIRGL_FORMAT_B8G8R8A8_UNORM, 0, 0,
        VIRGL_CMD0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, 3),
        1, 0, 1,
        VIRGL_CMD0(VIRGL_CCMD_CLEAR, 0, 8),
        PIPE_CLEAR_COLOR0, color_bits[0], color_bits[1], color_bits[2], color_bits[3],
        depth_bits[0], depth_bits[1], 0,
    };
    uint32_t bo_handles[1] = { create.bo_handle };
    struct virtgpu_execbuffer exec = {
        .flags = EXECBUF_FENCE_FD_OUT, .size = sizeof(commands), .command = (uintptr_t)commands,
        .bo_handles = (uintptr_t)bo_handles, .num_bo_handles = 1, .fence_fd = -1,
    };
    if (ioctl(fd, IOCTL_EXECBUFFER, &exec) != 0 || exec.fence_fd < 0) {
        return fail("execbuffer-fence", "EXECBUFFER with an out-fence failed");
    }
    if (wait_fence(exec.fence_fd) != 0) {
        return fail("execbuffer-fence", "the fence fd never became readable");
    }
    pass("execbuffer-fence");

    int fence_fd = pass_fence_fd(exec.fence_fd);
    if (fence_fd < 0 || fcntl(fence_fd, F_GETFD) != FD_CLOEXEC) {
        return fail("sync-file", "SCM_RIGHTS did not preserve the sync_file");
    }
    struct sync_file_info info = {0};
    if (ioctl(fence_fd, IOCTL_SYNC_FILE_INFO, &info) != 0 || info.status != 1 || info.num_fences != 1) {
        return fail("sync-file", "SYNC_IOC_FILE_INFO did not report one completed fence");
    }
    struct sync_fence_info detail = {0};
    info.sync_fence_info = (uintptr_t)&detail;
    if (ioctl(fence_fd, IOCTL_SYNC_FILE_INFO, &info) != 0 || detail.status != 1 || !detail.timestamp_ns) {
        return fail("sync-file", "completed fence details missing");
    }
    struct sync_merge_data merge = { .name = "virtgpu-probe", .fd2 = fence_fd, .fence = -1 };
    if (ioctl(fence_fd, IOCTL_SYNC_MERGE, &merge) != 0 || merge.fence < 0) {
        return fail("sync-file", "SYNC_IOC_MERGE failed");
    }
    close(fence_fd);
    /* Reuse the existing framebuffer; submit only the last clear command. */
    const size_t clear_index = 6 + 4;
    exec.flags = EXECBUF_FENCE_FD_IN | EXECBUF_FENCE_FD_OUT;
    exec.command = (uintptr_t)&commands[clear_index];
    exec.size = sizeof(commands) - clear_index * sizeof(commands[0]);
    exec.fence_fd = merge.fence;
    if (ioctl(fd, IOCTL_EXECBUFFER, &exec) != 0 || exec.fence_fd < 0 ||
        exec.fence_fd == merge.fence || wait_fence(exec.fence_fd) != 0) {
        return fail("sync-file", "EXECBUFFER could not reuse the completed fence");
    }
    close(merge.fence);
    close(exec.fence_fd);
    pass("sync-file");

    struct virtgpu_transfer transfer = {
        .bo_handle = create.bo_handle, .box = { .w = RAW_WIDTH, .h = RAW_HEIGHT, .d = 1 },
    };
    if (ioctl(fd, IOCTL_TRANSFER_FROM_HOST, &transfer) != 0) {
        return fail("transfer-readback", "TRANSFER_FROM_HOST failed");
    }
    struct virtgpu_wait wait = { .handle = create.bo_handle };
    if (ioctl(fd, IOCTL_WAIT, &wait) != 0) {
        return fail("transfer-readback", "WAIT failed");
    }
    uint32_t mismatches = 0;
    for (uint32_t i = 0; i < RAW_BYTES; i += 4) {
        /* B8G8R8A8 memory order for opaque green is 00 ff 00 ff. */
        if (pixels[i] != 0x00 || pixels[i + 1] != 0xff || pixels[i + 2] != 0x00 || pixels[i + 3] != 0xff) {
            mismatches++;
        }
    }
    if (mismatches != 0) {
        say("virtgpu: first pixel %02x %02x %02x %02x, %u mismatches", pixels[0], pixels[1], pixels[2],
            pixels[3], mismatches);
        return fail("transfer-readback", "pixels differ from the host clear");
    }
    pass("transfer-readback");

    /* Different data on either side of the slot boundary detects an ioctl
     * issued before the short upload chunk was staged. Poison the shadow
     * again before reading so untouched guest memory cannot satisfy the test. */
    for (uint32_t i = 0; i < RAW_BYTES; ++i) {
        pixels[i] = i < RPC_SLOT_BYTES ? 0x31 : 0x74;
    }
    if (ioctl(fd, IOCTL_TRANSFER_TO_HOST, &transfer) != 0 || ioctl(fd, IOCTL_WAIT, &wait) != 0) {
        return fail("multi-chunk-transfer", "upload or wait failed");
    }
    for (uint32_t i = 0; i < RAW_BYTES; ++i) {
        pixels[i] = 0xa5;
    }
    if (ioctl(fd, IOCTL_TRANSFER_FROM_HOST, &transfer) != 0 || ioctl(fd, IOCTL_WAIT, &wait) != 0) {
        return fail("multi-chunk-transfer", "download or wait failed");
    }
    for (uint32_t i = 0; i < RAW_BYTES; ++i) {
        uint8_t expected = i < RPC_SLOT_BYTES ? 0x31 : 0x74;
        if (pixels[i] != expected) {
            say("virtgpu: multi-chunk-transfer mismatch offset=%u actual=%02x expected=%02x", i, pixels[i], expected);
            return fail("multi-chunk-transfer", "cross-slot upload/download did not preserve data");
        }
    }
    pass("multi-chunk-transfer");

    /* WAIT is an object fence, not a transfer. The app may already have
     * staged bytes for a future upload anywhere in this mapping. */
    pixels[0] = 0x82;
    pixels[RPC_SLOT_BYTES] = 0x19;
    if (ioctl(fd, IOCTL_WAIT, &wait) != 0 ||
        pixels[0] != 0x82 || pixels[RPC_SLOT_BYTES] != 0x19) {
        return fail("wait-keeps-cpu-writes", "WAIT changed unsubmitted mapped bytes");
    }
    pass("wait-keeps-cpu-writes");

    munmap((void *)pixels, RAW_BYTES);
    struct drm_gem_close_req close_request = { .handle = create.bo_handle };
    if (ioctl(fd, IOCTL_GEM_CLOSE, &close_request) != 0) {
        return fail("gem-close", "GEM_CLOSE failed");
    }
    /* A closed handle must be gone from the table. */
    if (ioctl(fd, IOCTL_GEM_CLOSE, &close_request) == 0 || errno != EINVAL) {
        return fail("gem-close", "a second GEM_CLOSE did not fail with EINVAL");
    }
    pass("gem-close");
    if (many_shadow_maps(fd) != 0)
        return 1;
    {
        /* Focused RustOS<->DVM control-ring RPC latency microbenchmark. */
        enum { N_BURST = 2000, N_WARM = 200, N_GAP = 100, N_WAIT = 500, N_RES = 200 };
        static uint64_t samples[N_BURST];
        uint64_t val = 0;
        struct virtgpu_getparam p = { .param = PARAM_3D_FEATURES, .value = (uintptr_t)&val };
        struct timespec t0, t1;
        uint64_t sum = 0;

        for (unsigned i = 0; i < N_WARM; ++i)
            if (ioctl(fd, IOCTL_GETPARAM, &p) != 0) return fail("rpcbench", "getparam warmup failed");
        for (unsigned i = 0; i < N_BURST; ++i) {
            clock_gettime(CLOCK_MONOTONIC, &t0);
            if (ioctl(fd, IOCTL_GETPARAM, &p) != 0) return fail("rpcbench", "getparam burst failed");
            clock_gettime(CLOCK_MONOTONIC, &t1);
            samples[i] = gpu_elapsed_ns(t0, t1);
            sum += samples[i];
        }
        qsort(samples, N_BURST, sizeof(uint64_t), compare_ns);
        say("virtgpu: rpcbench op=getparam_burst n=%u min_ns=%llu p50_ns=%llu p95_ns=%llu p99_ns=%llu max_ns=%llu avg_ns=%llu",
            N_BURST, (unsigned long long)samples[0], (unsigned long long)samples[N_BURST / 2],
            (unsigned long long)samples[(N_BURST * 95) / 100], (unsigned long long)samples[(N_BURST * 99) / 100],
            (unsigned long long)samples[N_BURST - 1], (unsigned long long)(sum / N_BURST));

        sum = 0;
        for (unsigned i = 0; i < 10; ++i) { usleep(1000U); (void)ioctl(fd, IOCTL_GETPARAM, &p); }
        for (unsigned i = 0; i < N_GAP; ++i) {
            usleep(1000U);
            clock_gettime(CLOCK_MONOTONIC, &t0);
            if (ioctl(fd, IOCTL_GETPARAM, &p) != 0) return fail("rpcbench", "getparam gap failed");
            clock_gettime(CLOCK_MONOTONIC, &t1);
            samples[i] = gpu_elapsed_ns(t0, t1);
            sum += samples[i];
        }
        qsort(samples, N_GAP, sizeof(uint64_t), compare_ns);
        say("virtgpu: rpcbench op=getparam_gap1ms n=%u min_ns=%llu p50_ns=%llu p95_ns=%llu p99_ns=%llu max_ns=%llu avg_ns=%llu",
            N_GAP, (unsigned long long)samples[0], (unsigned long long)samples[N_GAP / 2],
            (unsigned long long)samples[(N_GAP * 95) / 100], (unsigned long long)samples[(N_GAP * 99) / 100],
            (unsigned long long)samples[N_GAP - 1], (unsigned long long)(sum / N_GAP));

        struct virtgpu_resource_create rc_bo = {
            .target = PIPE_TEXTURE_2D, .format = VIRGL_FORMAT_B8G8R8A8_UNORM,
            .bind = VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW,
            .width = 32, .height = 32, .depth = 1, .array_size = 1,
            .size = 4096, .stride = 128,
        };
        if (ioctl(fd, IOCTL_RESOURCE_CREATE, &rc_bo) == 0) {
            struct virtgpu_wait wb = { .handle = rc_bo.bo_handle };
            sum = 0;
            for (unsigned i = 0; i < 50; ++i) (void)ioctl(fd, IOCTL_WAIT, &wb);
            for (unsigned i = 0; i < N_WAIT; ++i) {
                clock_gettime(CLOCK_MONOTONIC, &t0);
                if (ioctl(fd, IOCTL_WAIT, &wb) != 0) return fail("rpcbench", "wait burst failed");
                clock_gettime(CLOCK_MONOTONIC, &t1);
                samples[i] = gpu_elapsed_ns(t0, t1);
                sum += samples[i];
            }
            qsort(samples, N_WAIT, sizeof(uint64_t), compare_ns);
            say("virtgpu: rpcbench op=wait_burst n=%u min_ns=%llu p50_ns=%llu p95_ns=%llu p99_ns=%llu max_ns=%llu avg_ns=%llu",
                N_WAIT, (unsigned long long)samples[0], (unsigned long long)samples[N_WAIT / 2],
                (unsigned long long)samples[(N_WAIT * 95) / 100], (unsigned long long)samples[(N_WAIT * 99) / 100],
                (unsigned long long)samples[N_WAIT - 1], (unsigned long long)(sum / N_WAIT));
            struct drm_gem_close_req cl = { .handle = rc_bo.bo_handle };
            (void)ioctl(fd, IOCTL_GEM_CLOSE, &cl);
        }

        sum = 0;
        for (unsigned i = 0; i < 20; ++i) {
            struct virtgpu_resource_create tmp = {
                .target = PIPE_TEXTURE_2D, .format = VIRGL_FORMAT_B8G8R8A8_UNORM,
                .bind = VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW,
                .width = 32, .height = 32, .depth = 1, .array_size = 1,
                .size = 4096, .stride = 128,
            };
            if (ioctl(fd, IOCTL_RESOURCE_CREATE, &tmp) == 0) {
                struct drm_gem_close_req cl = { .handle = tmp.bo_handle };
                (void)ioctl(fd, IOCTL_GEM_CLOSE, &cl);
            }
        }
        for (unsigned i = 0; i < N_RES; ++i) {
            struct virtgpu_resource_create tmp = {
                .target = PIPE_TEXTURE_2D, .format = VIRGL_FORMAT_B8G8R8A8_UNORM,
                .bind = VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW,
                .width = 32, .height = 32, .depth = 1, .array_size = 1,
                .size = 4096, .stride = 128,
            };
            clock_gettime(CLOCK_MONOTONIC, &t0);
            if (ioctl(fd, IOCTL_RESOURCE_CREATE, &tmp) != 0) return fail("rpcbench", "resource create failed");
            struct drm_gem_close_req cl = { .handle = tmp.bo_handle };
            if (ioctl(fd, IOCTL_GEM_CLOSE, &cl) != 0) return fail("rpcbench", "resource close failed");
            clock_gettime(CLOCK_MONOTONIC, &t1);
            samples[i] = gpu_elapsed_ns(t0, t1);
            sum += samples[i];
        }
        qsort(samples, N_RES, sizeof(uint64_t), compare_ns);
        say("virtgpu: rpcbench op=resource_cycle n=%u min_ns=%llu p50_ns=%llu p95_ns=%llu p99_ns=%llu max_ns=%llu avg_ns=%llu",
            N_RES, (unsigned long long)samples[0], (unsigned long long)samples[N_RES / 2],
            (unsigned long long)samples[(N_RES * 95) / 100], (unsigned long long)samples[(N_RES * 99) / 100],
            (unsigned long long)samples[N_RES - 1], (unsigned long long)(sum / N_RES));
    }
    close(fd);

    if (mode == 2 && mesa_cases() != 0) {
        return 1;
    }
    say("virtgpu: PASS (%d checks, %d failures)", checks, failures);
    return failures == 0 ? 0 : 1;
}
