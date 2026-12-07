#define _GNU_SOURCE
#include <epoxy/gl.h>
#include <epoxy/egl.h>
#include <errno.h>
#include <fcntl.h>
#include <gtk/gtk.h>
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include "rustos-ch-keymap.h"

#define DISPLAY_MSG_MAGIC 0x52534450u /* "RSDP" */
#define DISPLAY_MSG_NEW_BUFFER 1u
#define DISPLAY_MSG_PRESENT 2u
#define DISPLAY_MSG_FREE_BUFFER 3u

#define DRM_FORMAT_MOD_INVALID 0x00ffffffffffffffULL

#define VIRTIO_INPUT_EV_SYN 0x00u
#define VIRTIO_INPUT_EV_KEY 0x01u
#define VIRTIO_INPUT_EV_REL 0x02u
#define VIRTIO_INPUT_EV_ABS 0x03u

#define VIRTIO_INPUT_ABS_X 0x00u
#define VIRTIO_INPUT_ABS_Y 0x01u
#define VIRTIO_INPUT_REL_WHEEL 0x08u
#define VIRTIO_INPUT_BTN_LEFT 0x110u
#define VIRTIO_INPUT_BTN_RIGHT 0x111u
#define VIRTIO_INPUT_BTN_MIDDLE 0x112u

struct DisplayWireMessage {
    uint32_t magic;
    uint32_t kind;
    uint32_t resource_id;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t fourcc;
    uint32_t x;
    uint32_t y;
    uint32_t w;
    uint32_t h;
    uint32_t pad;
    uint64_t modifier;
};

struct VirtioInputEventWire {
    uint16_t type;
    uint16_t code;
    int32_t value;
};

struct ScanoutResource {
    uint32_t resource_id;
    int fd;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t fourcc;
    uint64_t modifier;
    EGLImageKHR egl_image;
    GLuint gl_tex;
    GLenum tex_target;
    bool needs_import;
    bool retire;
    bool active;
};

struct AppState {
    const char *scanout_socket;
    const char *kbd_socket;
    const char *tablet_socket;
    const char *title;
    int init_width;
    int init_height;
    bool actual_size;
    bool maximize;
    bool exit_on_disconnect;

    GtkWidget *window;
    GtkWidget *gl_area;

    int scanout_fd;
    GIOChannel *scanout_chan;
    guint scanout_watch_id;
    guint reconnect_timer_id;
    bool ever_connected_scanout;

    uint8_t rx_buf[sizeof(struct DisplayWireMessage)];
    size_t rx_filled;
    int pending_fd;

    int kbd_fd;
    struct ChKeyboard keyboard;
    int tablet_fd;
    guint input_timer_id;

    GPtrArray *resources;
    uint32_t active_resource_id;
    uint32_t guest_w;
    uint32_t guest_h;
    bool resized_once;

    double view_x;
    double view_y;
    double view_w;
    double view_h;

    GLuint prog_2d;
    GLuint prog_ext;
    GLuint vbo;
    GLuint vao;
    bool use_vao;
    bool has_ext_image;
    bool has_dmabuf;
    bool has_dmabuf_mod;
    bool logged_first_frame;
    PFNEGLCREATEIMAGEKHRPROC egl_create_image;
    PFNEGLDESTROYIMAGEKHRPROC egl_destroy_image;
    PFNGLEGLIMAGETARGETTEXTURE2DOESPROC gl_egl_image_target_tex2d;
};

static volatile sig_atomic_t g_quit_requested = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_quit_requested = 1;
}

static int connect_unix_nonblock(const char *path) {
    if (!path || !*path) {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

static bool write_all_nonblock(int *fd_ptr, const void *buf, size_t len) {
    if (*fd_ptr < 0) {
        return false;
    }
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(*fd_ptr, p + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        }
        close(*fd_ptr);
        *fd_ptr = -1;
        return false;
    }
    return sent == len;
}

static void send_input_events(int *fd_ptr, const struct VirtioInputEventWire *events, size_t count) {
    if (*fd_ptr < 0) {
        return;
    }
    write_all_nonblock(fd_ptr, events, count * sizeof(*events));
}

static void free_scanout_gl(struct AppState *app, struct ScanoutResource *res) {
    if (res->gl_tex != 0) {
        glDeleteTextures(1, &res->gl_tex);
        res->gl_tex = 0;
    }
    if (res->egl_image != EGL_NO_IMAGE_KHR && app->egl_destroy_image) {
        EGLDisplay dpy = eglGetCurrentDisplay();
        if (dpy != EGL_NO_DISPLAY) {
            app->egl_destroy_image(dpy, res->egl_image);
        }
        res->egl_image = EGL_NO_IMAGE_KHR;
    }
    if (res->fd >= 0) {
        close(res->fd);
        res->fd = -1;
    }
}

static void destroy_resource_struct(struct ScanoutResource *res) {
    if (res->fd >= 0) {
        close(res->fd);
        res->fd = -1;
    }
    free(res);
}

static struct ScanoutResource *find_resource(struct AppState *app, uint32_t resource_id, bool include_retired) {
    for (guint i = 0; i < app->resources->len; i++) {
        struct ScanoutResource *res = g_ptr_array_index(app->resources, i);
        if (res->resource_id == resource_id && (include_retired || !res->retire)) {
            return res;
        }
    }
    return NULL;
}

static void retire_resource(struct AppState *app, uint32_t resource_id) {
    for (guint i = 0; i < app->resources->len; i++) {
        struct ScanoutResource *res = g_ptr_array_index(app->resources, i);
        if (res->resource_id == resource_id && !res->retire) {
            res->retire = true;
            res->active = false;
        }
    }
}

static GLuint compile_shader(GLenum type, const char *src) {
    GLuint shader = glCreateShader(type);
    glShaderSource(shader, 1, &src, NULL);
    glCompileShader(shader);
    GLint ok = 0;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[512];
        glGetShaderInfoLog(shader, sizeof(log), NULL, log);
        fprintf(stderr, "rustos-ch-display: shader compile failed: %s\n", log);
        glDeleteShader(shader);
        return 0;
    }
    return shader;
}

static GLuint build_program(const char *vert_src, const char *frag_src) {
    GLuint vs = compile_shader(GL_VERTEX_SHADER, vert_src);
    GLuint fs = compile_shader(GL_FRAGMENT_SHADER, frag_src);
    if (!vs || !fs) {
        if (vs) glDeleteShader(vs);
        if (fs) glDeleteShader(fs);
        return 0;
    }
    GLuint prog = glCreateProgram();
    glAttachShader(prog, vs);
    glAttachShader(prog, fs);
    glBindAttribLocation(prog, 0, "a_pos");
    glBindAttribLocation(prog, 1, "a_uv");
    glLinkProgram(prog);
    glDeleteShader(vs);
    glDeleteShader(fs);
    GLint ok = 0;
    glGetProgramiv(prog, GL_LINK_STATUS, &ok);
    if (!ok) {
        char log[512];
        glGetProgramInfoLog(prog, sizeof(log), NULL, log);
        fprintf(stderr, "rustos-ch-display: program link failed: %s\n", log);
        glDeleteProgram(prog);
        return 0;
    }
    return prog;
}

static void on_gl_realize(GtkGLArea *area, gpointer user_data) {
    struct AppState *app = (struct AppState *)user_data;
    gtk_gl_area_make_current(area);
    if (gtk_gl_area_get_error(area) != NULL) {
        const GError *err = gtk_gl_area_get_error(area);
        fprintf(stderr, "rustos-ch-display: gl_area error: %s\n", err ? err->message : "unknown");
        return;
    }

    EGLDisplay dpy = eglGetCurrentDisplay();
    app->has_dmabuf = (dpy != EGL_NO_DISPLAY) &&
        epoxy_has_egl_extension(dpy, "EGL_EXT_image_dma_buf_import");
    app->has_dmabuf_mod = (dpy != EGL_NO_DISPLAY) &&
        epoxy_has_egl_extension(dpy, "EGL_EXT_image_dma_buf_import_modifiers");
    bool desktop_gl = epoxy_is_desktop_gl();
    int gl_ver = epoxy_gl_version();
    app->use_vao = desktop_gl || gl_ver >= 30;
    app->has_ext_image = !desktop_gl && epoxy_has_gl_extension("GL_OES_EGL_image_external");
    app->egl_create_image = (PFNEGLCREATEIMAGEKHRPROC)eglGetProcAddress("eglCreateImageKHR");
    app->egl_destroy_image = (PFNEGLDESTROYIMAGEKHRPROC)eglGetProcAddress("eglDestroyImageKHR");
    app->gl_egl_image_target_tex2d =
        (PFNGLEGLIMAGETARGETTEXTURE2DOESPROC)eglGetProcAddress("glEGLImageTargetTexture2DOES");

    const char *vert_src = desktop_gl
        ? "#version 150 core\n"
          "in vec2 a_pos;\n"
          "in vec2 a_uv;\n"
          "out vec2 v_uv;\n"
          "void main() {\n"
          "    gl_Position = vec4(a_pos, 0.0, 1.0);\n"
          "    v_uv = a_uv;\n"
          "}\n"
        : "#version 100\n"
          "attribute vec2 a_pos;\n"
          "attribute vec2 a_uv;\n"
          "varying vec2 v_uv;\n"
          "void main() {\n"
          "    gl_Position = vec4(a_pos, 0.0, 1.0);\n"
          "    v_uv = a_uv;\n"
          "}\n";

    const char *frag_2d_src = desktop_gl
        ? "#version 150 core\n"
          "uniform sampler2D u_tex;\n"
          "in vec2 v_uv;\n"
          "out vec4 o_color;\n"
          "void main() {\n"
          "    vec4 c = texture(u_tex, v_uv);\n"
          "    o_color = vec4(c.rgb, 1.0);\n"
          "}\n"
        : "#version 100\n"
          "precision mediump float;\n"
          "uniform sampler2D u_tex;\n"
          "varying vec2 v_uv;\n"
          "void main() {\n"
          "    vec4 c = texture2D(u_tex, v_uv);\n"
          "    gl_FragColor = vec4(c.rgb, 1.0);\n"
          "}\n";

    const char *frag_ext_src =
        "#version 100\n"
        "#extension GL_OES_EGL_image_external : require\n"
        "precision mediump float;\n"
        "uniform samplerExternalOES u_tex;\n"
        "varying vec2 v_uv;\n"
        "void main() {\n"
        "    vec4 c = texture2D(u_tex, v_uv);\n"
        "    gl_FragColor = vec4(c.rgb, 1.0);\n"
        "}\n";

    app->prog_2d = build_program(vert_src, frag_2d_src);
    if (app->has_ext_image) {
        app->prog_ext = build_program(vert_src, frag_ext_src);
    }

    static const GLfloat verts[] = {
        /* x,     y,    u,    v */
        -1.0f,  1.0f, 0.0f, 0.0f,
        -1.0f, -1.0f, 0.0f, 1.0f,
         1.0f,  1.0f, 1.0f, 0.0f,
         1.0f, -1.0f, 1.0f, 1.0f,
    };
    if (app->use_vao) {
        glGenVertexArrays(1, &app->vao);
        glBindVertexArray(app->vao);
    }
    glGenBuffers(1, &app->vbo);
    glBindBuffer(GL_ARRAY_BUFFER, app->vbo);
    glBufferData(GL_ARRAY_BUFFER, sizeof(verts), verts, GL_STATIC_DRAW);
    glBindBuffer(GL_ARRAY_BUFFER, 0);
    if (app->use_vao) {
        glBindVertexArray(0);
    }

    GdkWindow *gdk_win = gtk_widget_get_window(GTK_WIDGET(area));
    if (gdk_win) {
        GdkDisplay *gdk_dpy = gtk_widget_get_display(GTK_WIDGET(area));
        GdkCursor *blank = gdk_cursor_new_from_name(gdk_dpy, "none");
        if (blank) {
            gdk_window_set_cursor(gdk_win, blank);
            g_object_unref(blank);
        }
    }
}

static void on_gl_unrealize(GtkGLArea *area, gpointer user_data) {
    struct AppState *app = (struct AppState *)user_data;
    gtk_gl_area_make_current(area);
    if (gtk_gl_area_get_error(area) != NULL) {
        return;
    }
    for (guint i = 0; i < app->resources->len; i++) {
        struct ScanoutResource *res = g_ptr_array_index(app->resources, i);
        free_scanout_gl(app, res);
    }
    if (app->vao) {
        glDeleteVertexArrays(1, &app->vao);
        app->vao = 0;
    }
    if (app->vbo) {
        glDeleteBuffers(1, &app->vbo);
        app->vbo = 0;
    }
    if (app->prog_2d) {
        glDeleteProgram(app->prog_2d);
        app->prog_2d = 0;
    }
    if (app->prog_ext) {
        glDeleteProgram(app->prog_ext);
        app->prog_ext = 0;
    }
}

static bool import_resource_dmabuf(struct AppState *app, struct ScanoutResource *res) {
    res->needs_import = false;
    if (!app->has_dmabuf || !app->egl_create_image || !app->gl_egl_image_target_tex2d || res->fd < 0) {
        fprintf(
            stderr,
            "rustos-ch-display: cannot import dmabuf has_dmabuf=%d create_img=%d target_tex=%d fd=%d\n",
            app->has_dmabuf,
            app->egl_create_image != NULL,
            app->gl_egl_image_target_tex2d != NULL,
            res->fd
        );
        return false;
    }
    EGLDisplay dpy = eglGetCurrentDisplay();
    if (dpy == EGL_NO_DISPLAY) {
        fprintf(stderr, "rustos-ch-display: eglGetCurrentDisplay() returned EGL_NO_DISPLAY\n");
        return false;
    }

    EGLint attrs[20];
    int idx = 0;
    attrs[idx++] = EGL_WIDTH;
    attrs[idx++] = (EGLint)res->width;
    attrs[idx++] = EGL_HEIGHT;
    attrs[idx++] = (EGLint)res->height;
    attrs[idx++] = EGL_LINUX_DRM_FOURCC_EXT;
    attrs[idx++] = (EGLint)res->fourcc;
    attrs[idx++] = EGL_DMA_BUF_PLANE0_FD_EXT;
    attrs[idx++] = res->fd;
    attrs[idx++] = EGL_DMA_BUF_PLANE0_OFFSET_EXT;
    attrs[idx++] = 0;
    attrs[idx++] = EGL_DMA_BUF_PLANE0_PITCH_EXT;
    attrs[idx++] = (EGLint)res->stride;
    if (app->has_dmabuf_mod && res->modifier != DRM_FORMAT_MOD_INVALID) {
        attrs[idx++] = EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT;
        attrs[idx++] = (EGLint)(res->modifier & 0xffffffffULL);
        attrs[idx++] = EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT;
        attrs[idx++] = (EGLint)(res->modifier >> 32);
    }
    attrs[idx++] = EGL_NONE;

    EGLImageKHR img = app->egl_create_image(
        dpy,
        EGL_NO_CONTEXT,
        EGL_LINUX_DMA_BUF_EXT,
        (EGLClientBuffer)NULL,
        attrs
    );
    if (img == EGL_NO_IMAGE_KHR) {
        fprintf(
            stderr,
            "rustos-ch-display: eglCreateImageKHR failed err=0x%x (res=%u %ux%u fourcc=0x%x stride=%u mod=0x%llx)\n",
            eglGetError(),
            res->resource_id,
            res->width,
            res->height,
            res->fourcc,
            res->stride,
            (unsigned long long)res->modifier
        );
        return false;
    }

    GLuint tex = 0;
    glGenTextures(1, &tex);
    GLenum target = GL_TEXTURE_2D;
    glBindTexture(target, tex);
    while (glGetError() != GL_NO_ERROR) {}
    app->gl_egl_image_target_tex2d(target, img);
    GLenum gl_err = glGetError();
    if (gl_err != GL_NO_ERROR && app->prog_ext) {
        glBindTexture(target, 0);
        target = GL_TEXTURE_EXTERNAL_OES;
        glBindTexture(target, tex);
        app->gl_egl_image_target_tex2d(target, img);
        gl_err = glGetError();
    }
    if (gl_err != GL_NO_ERROR) {
        fprintf(
            stderr,
            "rustos-ch-display: glEGLImageTargetTexture2DOES failed target=0x%x err=0x%x\n",
            target,
            gl_err
        );
    }
    glTexParameteri(target, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(target, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(target, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(target, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glBindTexture(target, 0);

    res->egl_image = img;
    res->gl_tex = tex;
    res->tex_target = target;
    return true;
}

static gboolean on_gl_render(GtkGLArea *area, GdkGLContext *context, gpointer user_data) {
    (void)context;
    struct AppState *app = (struct AppState *)user_data;

    for (gint i = (gint)app->resources->len - 1; i >= 0; i--) {
        struct ScanoutResource *res = g_ptr_array_index(app->resources, (guint)i);
        if (res->retire) {
            free_scanout_gl(app, res);
            g_ptr_array_remove_index(app->resources, (guint)i);
        }
    }

    GtkAllocation alloc;
    gtk_widget_get_allocation(GTK_WIDGET(area), &alloc);
    int scale = gtk_widget_get_scale_factor(GTK_WIDGET(area));
    int fb_w = alloc.width * scale;
    int fb_h = alloc.height * scale;

    glViewport(0, 0, fb_w, fb_h);
    glClearColor(0.03f, 0.03f, 0.04f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    struct ScanoutResource *active = find_resource(app, app->active_resource_id, false);
    if (!active) {
        return TRUE;
    }
    if (active->needs_import) {
        import_resource_dmabuf(app, active);
    }
    if (active->gl_tex == 0 || active->width == 0 || active->height == 0) {
        return TRUE;
    }

    double guest_w = (double)active->width;
    double guest_h = (double)active->height;
    double draw_w = (double)alloc.width;
    double draw_h = (double)alloc.height;
    double off_x = 0.0;
    double off_y = 0.0;

    if (app->actual_size) {
        draw_w = guest_w;
        draw_h = guest_h;
        if (draw_w > alloc.width) draw_w = alloc.width;
        if (draw_h > alloc.height) draw_h = alloc.height;
        off_x = floor(((double)alloc.width - draw_w) * 0.5);
        off_y = floor(((double)alloc.height - draw_h) * 0.5);
    } else {
        double src_aspect = guest_w / guest_h;
        double dst_aspect = (double)alloc.width / (double)(alloc.height > 0 ? alloc.height : 1);
        if (dst_aspect > src_aspect) {
            draw_h = (double)alloc.height;
            draw_w = draw_h * src_aspect;
        } else {
            draw_w = (double)alloc.width;
            draw_h = draw_w / src_aspect;
        }
        off_x = ((double)alloc.width - draw_w) * 0.5;
        off_y = ((double)alloc.height - draw_h) * 0.5;
    }
    app->view_x = off_x;
    app->view_y = off_y;
    app->view_w = draw_w;
    app->view_h = draw_h;

    int gl_x = (int)llround(off_x * scale);
    int gl_w = (int)llround(draw_w * scale);
    int gl_h = (int)llround(draw_h * scale);
    int gl_y = fb_h - (int)llround((off_y + draw_h) * scale);
    glViewport(gl_x, gl_y, gl_w, gl_h);

    GLuint prog = (active->tex_target == GL_TEXTURE_EXTERNAL_OES && app->prog_ext)
        ? app->prog_ext
        : app->prog_2d;
    if (!prog) {
        return TRUE;
    }

    glUseProgram(prog);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(active->tex_target, active->gl_tex);
    GLint tex_loc = glGetUniformLocation(prog, "u_tex");
    glUniform1i(tex_loc, 0);

    if (app->use_vao && app->vao) {
        glBindVertexArray(app->vao);
    }
    glBindBuffer(GL_ARRAY_BUFFER, app->vbo);
    glEnableVertexAttribArray(0);
    glEnableVertexAttribArray(1);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(GLfloat), (const void *)0);
    glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(GLfloat), (const void *)(2 * sizeof(GLfloat)));
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    glDisableVertexAttribArray(0);
    glDisableVertexAttribArray(1);
    glBindBuffer(GL_ARRAY_BUFFER, 0);
    if (app->use_vao && app->vao) {
        glBindVertexArray(0);
    }
    glBindTexture(active->tex_target, 0);
    glUseProgram(0);
    app->logged_first_frame = true;
    return TRUE;
}

static void handle_display_message(struct AppState *app, const struct DisplayWireMessage *msg, int fd) {
    if (msg->magic != DISPLAY_MSG_MAGIC) {
        fprintf(stderr, "rustos-ch-display: bad msg magic=0x%x\n", msg->magic);
        if (fd >= 0) close(fd);
        return;
    }
    if (msg->kind == DISPLAY_MSG_NEW_BUFFER) {
        retire_resource(app, msg->resource_id);
        struct ScanoutResource *res = calloc(1, sizeof(*res));
        if (!res) {
            if (fd >= 0) close(fd);
            return;
        }
        res->resource_id = msg->resource_id;
        res->fd = fd;
        res->width = msg->width;
        res->height = msg->height;
        res->stride = msg->stride;
        res->fourcc = msg->fourcc;
        res->modifier = msg->modifier;
        res->egl_image = EGL_NO_IMAGE_KHR;
        res->gl_tex = 0;
        res->tex_target = GL_TEXTURE_2D;
        res->needs_import = true;
        res->active = true;
        g_ptr_array_add(app->resources, res);
        app->active_resource_id = msg->resource_id;
        if (msg->width > 0 && msg->height > 0 &&
            (msg->width != app->guest_w || msg->height != app->guest_h)) {
            app->guest_w = msg->width;
            app->guest_h = msg->height;
            if (!app->maximize && !app->resized_once && app->window) {
                app->resized_once = true;
                gtk_window_resize(GTK_WINDOW(app->window), (gint)msg->width, (gint)msg->height);
            }
        }
        gtk_gl_area_queue_render(GTK_GL_AREA(app->gl_area));
    } else if (msg->kind == DISPLAY_MSG_PRESENT) {
        if (fd >= 0) close(fd);
        app->active_resource_id = msg->resource_id;
        gtk_gl_area_queue_render(GTK_GL_AREA(app->gl_area));
    } else if (msg->kind == DISPLAY_MSG_FREE_BUFFER) {
        if (fd >= 0) close(fd);
        retire_resource(app, msg->resource_id);
        if (app->active_resource_id == msg->resource_id) {
            app->active_resource_id = 0;
        }
        gtk_gl_area_queue_render(GTK_GL_AREA(app->gl_area));
    } else {
        if (fd >= 0) close(fd);
    }
}

static void close_scanout_channel(struct AppState *app) {
    if (app->scanout_watch_id) {
        g_source_remove(app->scanout_watch_id);
        app->scanout_watch_id = 0;
    }
    if (app->scanout_chan) {
        g_io_channel_unref(app->scanout_chan);
        app->scanout_chan = NULL;
    }
    if (app->scanout_fd >= 0) {
        close(app->scanout_fd);
        app->scanout_fd = -1;
    }
    if (app->pending_fd >= 0) {
        close(app->pending_fd);
        app->pending_fd = -1;
    }
    app->rx_filled = 0;
}

static gboolean on_scanout_io(GIOChannel *source, GIOCondition cond, gpointer user_data) {
    (void)source;
    struct AppState *app = (struct AppState *)user_data;
    if (cond & (G_IO_HUP | G_IO_ERR)) {
        close_scanout_channel(app);
        if (app->exit_on_disconnect && app->ever_connected_scanout) {
            gtk_main_quit();
        }
        return G_SOURCE_REMOVE;
    }
    for (;;) {
        uint8_t cbuf[CMSG_SPACE(sizeof(int) * 4)];
        struct iovec iov = {
            .iov_base = app->rx_buf + app->rx_filled,
            .iov_len = sizeof(app->rx_buf) - app->rx_filled,
        };
        struct msghdr msgh = {0};
        msgh.msg_iov = &iov;
        msgh.msg_iovlen = 1;
        msgh.msg_control = cbuf;
        msgh.msg_controllen = sizeof(cbuf);

        ssize_t n = recvmsg(app->scanout_fd, &msgh, MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_scanout_channel(app);
            if (app->exit_on_disconnect && app->ever_connected_scanout) {
                gtk_main_quit();
            }
            return G_SOURCE_REMOVE;
        }
        if (n == 0) {
            close_scanout_channel(app);
            if (app->exit_on_disconnect && app->ever_connected_scanout) {
                gtk_main_quit();
            }
            return G_SOURCE_REMOVE;
        }

        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msgh); cm != NULL; cm = CMSG_NXTHDR(&msgh, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
                size_t data_len = cm->cmsg_len - CMSG_LEN(0);
                size_t fd_count = data_len / sizeof(int);
                const int *fds = (const int *)CMSG_DATA(cm);
                for (size_t i = 0; i < fd_count; i++) {
                    if (i == 0 && app->pending_fd < 0) {
                        app->pending_fd = fds[i];
                    } else {
                        close(fds[i]);
                    }
                }
            }
        }

        app->rx_filled += (size_t)n;
        if (app->rx_filled == sizeof(struct DisplayWireMessage)) {
            struct DisplayWireMessage msg;
            memcpy(&msg, app->rx_buf, sizeof(msg));
            int fd = app->pending_fd;
            app->pending_fd = -1;
            app->rx_filled = 0;
            handle_display_message(app, &msg, fd);
        }
    }
    return G_SOURCE_CONTINUE;
}

static gboolean on_reconnect_tick(gpointer user_data) {
    struct AppState *app = (struct AppState *)user_data;
    if (g_quit_requested) {
        app->reconnect_timer_id = 0;
        gtk_main_quit();
        return G_SOURCE_REMOVE;
    }
    if (app->scanout_fd < 0 && app->scanout_socket) {
        int fd = connect_unix_nonblock(app->scanout_socket);
        if (fd >= 0) {
            app->scanout_fd = fd;
            app->ever_connected_scanout = true;
            app->scanout_chan = g_io_channel_unix_new(fd);
            app->scanout_watch_id = g_io_add_watch(
                app->scanout_chan,
                G_IO_IN | G_IO_HUP | G_IO_ERR,
                on_scanout_io,
                app
            );
        }
    }
    if (app->kbd_fd < 0 && app->kbd_socket) {
        app->kbd_fd = connect_unix_nonblock(app->kbd_socket);
    }
    if (app->tablet_fd < 0 && app->tablet_socket) {
        app->tablet_fd = connect_unix_nonblock(app->tablet_socket);
    }
    return G_SOURCE_CONTINUE;
}

static void emit_tablet_abs(struct AppState *app, double wx, double wy) {
    if (app->tablet_fd < 0 || app->view_w <= 0.0 || app->view_h <= 0.0) {
        return;
    }
    double u = (wx - app->view_x) / app->view_w;
    double v = (wy - app->view_y) / app->view_h;
    if (u < 0.0) u = 0.0;
    if (u > 1.0) u = 1.0;
    if (v < 0.0) v = 0.0;
    if (v > 1.0) v = 1.0;

    int32_t abs_x = (int32_t)llround(u * 32767.0);
    int32_t abs_y = (int32_t)llround(v * 32767.0);
    struct VirtioInputEventWire pkts[3] = {
        {VIRTIO_INPUT_EV_ABS, VIRTIO_INPUT_ABS_X, abs_x},
        {VIRTIO_INPUT_EV_ABS, VIRTIO_INPUT_ABS_Y, abs_y},
        {VIRTIO_INPUT_EV_SYN, 0, 0},
    };
    send_input_events(&app->tablet_fd, pkts, 3);
}

static gboolean on_motion_notify(GtkWidget *widget, GdkEventMotion *ev, gpointer user_data) {
    (void)widget;
    struct AppState *app = (struct AppState *)user_data;
    emit_tablet_abs(app, ev->x, ev->y);
    return TRUE;
}

static gboolean on_button_event(GtkWidget *widget, GdkEventButton *ev, gpointer user_data) {
    struct AppState *app = (struct AppState *)user_data;
    gtk_widget_grab_focus(widget);
    emit_tablet_abs(app, ev->x, ev->y);

    uint16_t code = 0;
    if (ev->button == GDK_BUTTON_PRIMARY) code = VIRTIO_INPUT_BTN_LEFT;
    else if (ev->button == GDK_BUTTON_SECONDARY) code = VIRTIO_INPUT_BTN_RIGHT;
    else if (ev->button == GDK_BUTTON_MIDDLE) code = VIRTIO_INPUT_BTN_MIDDLE;
    else return FALSE;

    int32_t value = (ev->type == GDK_BUTTON_PRESS) ? 1 : 0;
    struct VirtioInputEventWire pkts[2] = {
        {VIRTIO_INPUT_EV_KEY, code, value},
        {VIRTIO_INPUT_EV_SYN, 0, 0},
    };
    send_input_events(&app->tablet_fd, pkts, 2);
    return TRUE;
}

static gboolean on_scroll_event(GtkWidget *widget, GdkEventScroll *ev, gpointer user_data) {
    (void)widget;
    struct AppState *app = (struct AppState *)user_data;
    int32_t delta = 0;
    if (ev->direction == GDK_SCROLL_UP) delta = 1;
    else if (ev->direction == GDK_SCROLL_DOWN) delta = -1;
    else if (ev->direction == GDK_SCROLL_SMOOTH && ev->delta_y != 0.0) {
        delta = (ev->delta_y < 0.0) ? 1 : -1;
    }
    if (delta == 0) {
        return TRUE;
    }
    struct VirtioInputEventWire pkts[2] = {
        {VIRTIO_INPUT_EV_REL, VIRTIO_INPUT_REL_WHEEL, delta},
        {VIRTIO_INPUT_EV_SYN, 0, 0},
    };
    send_input_events(&app->tablet_fd, pkts, 2);
    return TRUE;
}

static void send_keyboard_events(struct AppState *app, const struct VirtioInputEventWire *events, size_t count) {
    if (write_all_nonblock(&app->kbd_fd, events, count * sizeof(*events))) {
        return;
    }
    /* A partial packet cannot share the stream with the next key event. */
    if (app->kbd_fd >= 0) close(app->kbd_fd);
    app->kbd_fd = -1;
    app->keyboard = (struct ChKeyboard){0};
}

static void release_keyboard(struct AppState *app) {
    struct VirtioInputEventWire pkts[CH_KEY_MAX + 1];
    size_t count = 0;
    for (uint16_t code = 1; code <= CH_KEY_MAX; ++code) {
        if (app->keyboard.guest_owners[code])
            pkts[count++] = (struct VirtioInputEventWire){VIRTIO_INPUT_EV_KEY, code, 0};
    }
    app->keyboard = (struct ChKeyboard){0};
    if (count && app->kbd_fd >= 0) {
        pkts[count++] = (struct VirtioInputEventWire){VIRTIO_INPUT_EV_SYN, 0, 0};
        send_keyboard_events(app, pkts, count);
    }
}

static gboolean on_keyboard_focus_out(GtkWidget *widget, GdkEventFocus *ev, gpointer user_data) {
    (void)widget;
    (void)ev;
    release_keyboard((struct AppState *)user_data);
    return FALSE;
}

static gboolean on_key_event(GtkWidget *widget, GdkEventKey *ev, gpointer user_data) {
    (void)widget;
    struct AppState *app = (struct AppState *)user_data;
    if (app->kbd_fd < 0) return FALSE;
    bool pressed = ev->type == GDK_KEY_PRESS;
    uint16_t evdev_code = ch_keyboard_event(&app->keyboard, ev->hardware_keycode, ev->keyval, pressed);
    if (evdev_code) {
        struct VirtioInputEventWire pkts[2] = {
            {VIRTIO_INPUT_EV_KEY, evdev_code, pressed ? 1 : 0},
            {VIRTIO_INPUT_EV_SYN, 0, 0},
        };
        send_keyboard_events(app, pkts, 2);
    }
    return TRUE;
}

int main(int argc, char **argv) {
    struct AppState app;
    memset(&app, 0, sizeof(app));
    app.scanout_fd = -1;
    app.pending_fd = -1;
    app.kbd_fd = -1;
    app.tablet_fd = -1;
    app.init_width = 1280;
    app.init_height = 800;
    app.title = "RustOS Desktop";
    app.resources = g_ptr_array_new_with_free_func((GDestroyNotify)destroy_resource_struct);

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scanout-socket") == 0 && i + 1 < argc) {
            app.scanout_socket = argv[++i];
        } else if (strcmp(argv[i], "--keyboard-socket") == 0 && i + 1 < argc) {
            app.kbd_socket = argv[++i];
        } else if (strcmp(argv[i], "--tablet-socket") == 0 && i + 1 < argc) {
            app.tablet_socket = argv[++i];
        } else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) {
            app.title = argv[++i];
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            app.init_width = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) {
            app.init_height = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--actual-size") == 0) {
            app.actual_size = true;
        } else if (strcmp(argv[i], "--maximize") == 0) {
            app.maximize = true;
        } else if (strcmp(argv[i], "--exit-on-disconnect") == 0) {
            app.exit_on_disconnect = true;
        } else {
            fprintf(stderr, "Usage: %s --scanout-socket <path> [--keyboard-socket <path>] [--tablet-socket <path>] [--title <str>] [--width <w>] [--height <h>] [--actual-size] [--maximize] [--exit-on-disconnect]\n", argv[0]);
            return 2;
        }
    }

    if (!app.scanout_socket) {
        fprintf(stderr, "rustos-ch-display: --scanout-socket is required\n");
        return 2;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    gtk_init(&argc, &argv);

    app.window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(app.window), app.title);
    int default_w = (app.maximize && app.init_width > 1280) ? 1280 : app.init_width;
    int default_h = (app.maximize && app.init_height > 800) ? 800 : app.init_height;
    gtk_window_set_default_size(GTK_WINDOW(app.window), default_w, default_h);
    g_signal_connect(app.window, "destroy", G_CALLBACK(gtk_main_quit), NULL);

    app.gl_area = gtk_gl_area_new();
    gtk_gl_area_set_use_es(GTK_GL_AREA(app.gl_area), TRUE);
    gtk_gl_area_set_auto_render(GTK_GL_AREA(app.gl_area), FALSE);
    gtk_widget_set_can_focus(app.gl_area, TRUE);
    gtk_widget_add_events(
        app.gl_area,
        GDK_POINTER_MOTION_MASK |
        GDK_BUTTON_PRESS_MASK |
        GDK_BUTTON_RELEASE_MASK |
        GDK_SCROLL_MASK |
        GDK_SMOOTH_SCROLL_MASK |
        GDK_KEY_PRESS_MASK |
        GDK_KEY_RELEASE_MASK |
        GDK_FOCUS_CHANGE_MASK
    );

    g_signal_connect(app.gl_area, "realize", G_CALLBACK(on_gl_realize), &app);
    g_signal_connect(app.gl_area, "unrealize", G_CALLBACK(on_gl_unrealize), &app);
    g_signal_connect(app.gl_area, "render", G_CALLBACK(on_gl_render), &app);
    g_signal_connect(app.gl_area, "motion-notify-event", G_CALLBACK(on_motion_notify), &app);
    g_signal_connect(app.gl_area, "button-press-event", G_CALLBACK(on_button_event), &app);
    g_signal_connect(app.gl_area, "button-release-event", G_CALLBACK(on_button_event), &app);
    g_signal_connect(app.gl_area, "scroll-event", G_CALLBACK(on_scroll_event), &app);
    g_signal_connect(app.gl_area, "key-press-event", G_CALLBACK(on_key_event), &app);
    g_signal_connect(app.gl_area, "key-release-event", G_CALLBACK(on_key_event), &app);
    g_signal_connect(app.gl_area, "focus-out-event", G_CALLBACK(on_keyboard_focus_out), &app);

    gtk_container_add(GTK_CONTAINER(app.window), app.gl_area);
    if (app.maximize) {
        gtk_window_maximize(GTK_WINDOW(app.window));
    }
    gtk_widget_show_all(app.window);
    gtk_widget_grab_focus(app.gl_area);

    app.reconnect_timer_id = g_timeout_add(30, on_reconnect_tick, &app);
    on_reconnect_tick(&app);

    gtk_main();

    if (app.reconnect_timer_id) g_source_remove(app.reconnect_timer_id);
    close_scanout_channel(&app);
    release_keyboard(&app);
    if (app.kbd_fd >= 0) close(app.kbd_fd);
    if (app.tablet_fd >= 0) close(app.tablet_fd);
    g_ptr_array_free(app.resources, TRUE);
    return 0;
}
