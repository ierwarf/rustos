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
#define GL_RENDERER 0x1F01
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
#define GL_NEAREST 0x2600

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
GLFN(int, glGetUniformLocation, (unsigned, const char *));
GLFN(void, glUniform1f, (int, float));
GLFN(void, glGenBuffers, (int, unsigned *));
GLFN(void, glBindBuffer, (unsigned, unsigned));
GLFN(void, glBufferData, (unsigned, long, const void *, unsigned));
GLFN(unsigned, glGetError, (void));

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
    LOAD(glGenBuffers); LOAD(glBindBuffer); LOAD(glBufferData); LOAD(glGetError);
    LOAD(glGetUniformLocation); LOAD(glUniform1f);
#undef LOAD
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
    return mesa_transport_matrix(texture, framebuffer);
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
    close(fd);

    if (mode == 2 && mesa_cases() != 0) {
        return 1;
    }
    say("virtgpu: PASS (%d checks, %d failures)", checks, failures);
    return failures == 0 ? 0 : 1;
}
