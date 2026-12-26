// SPDX-License-Identifier: MIT
#ifndef RUSTOS_DVM_OUTPUT_DAMAGE_H
#define RUSTOS_DVM_OUTPUT_DAMAGE_H

#include <stdbool.h>
#include <string.h>
#include "rustos-dvm-atlas-upload.h"
#include "rustos-dvm-gpu-runtime.h"

#define GPU_MAX_COMMANDS 512U
#define GPU_COMMAND_CLEAR 1U
#define GPU_COMMAND_SOLID_QUAD 2U
#define GPU_COMMAND_TEXTURED_QUAD 3U

struct gpu_command {
    uint32_t kind, flags, source_index, blend_mode;
    int32_t destination_x, destination_y;
    uint32_t destination_width, destination_height;
    uint16_t source_u, source_v, source_width, source_height;
    uint32_t rgba;
    int32_t depth, rotation, tilt_x, tilt_y, perspective;
};

/* Top-left, exclusive end. All operands are parser-validated, <=8192. */
struct output_box { uint32_t x1, y1, x2, y2; };
struct output_region {
    uint32_t count;
    struct output_box boxes[RUSTOS_GPU_REPAIR_MAX];
};

static inline struct output_box output_union(struct output_box a, struct output_box b)
{
    return (struct output_box){a.x1 < b.x1 ? a.x1 : b.x1, a.y1 < b.y1 ? a.y1 : b.y1,
                               a.x2 > b.x2 ? a.x2 : b.x2, a.y2 > b.y2 ? a.y2 : b.y2};
}

static inline struct output_region single_region(struct output_box box)
{
    return (struct output_region){.count = 1, .boxes = {box}};
}

/* Replay disjoint scissors. Merge touching boxes to a fixed point (motion
 * trails); on overflow collapse conservatively, never drop damage. */
static inline void output_add(struct output_region *region, struct output_box box)
{
    for (uint32_t i = 0; i < region->count;) {
        struct output_box b = region->boxes[i];
        if (b.x2 < box.x1 || box.x2 < b.x1 || b.y2 < box.y1 || box.y2 < b.y1) {
            ++i;
            continue;
        }
        box = output_union(box, b);
        region->boxes[i] = region->boxes[--region->count];
        i = 0;
    }
    if (region->count == RUSTOS_GPU_REPAIR_MAX) {
        while (region->count) box = output_union(box, region->boxes[--region->count]);
    }
    region->boxes[region->count++] = box;
}

static inline bool flat_command(const struct gpu_command *c)
{
    return c->kind != GPU_COMMAND_CLEAR && !c->rotation && !c->perspective && !c->tilt_x && !c->tilt_y;
}

static inline struct output_box command_bounds(const struct gpu_command *c, struct output_box full)
{
    if (!flat_command(c)) return full;
    uint32_t x = (uint32_t)c->destination_x, y = (uint32_t)c->destination_y;
    return (struct output_box){x, y, x + c->destination_width, y + c->destination_height};
}

/* Invert one affine, nearest-filtered UV interval using the actual wire
 * endpoints. Widen by two texels for highp rounding and interpolation,
 * round outwards and clip to the quad. Products fit i64 at 8192 pixels. */
static inline bool project_axis(uint32_t pos, uint32_t size, uint32_t extent,
        uint32_t uv, uint32_t span, uint32_t start, uint32_t length, uint32_t *lo, uint32_t *hi)
{
    int64_t origin = (int64_t)uv * extent, scale = (int64_t)span * extent;
    int64_t a = ((int64_t)pos - 2) * UINT16_MAX - origin;
    int64_t b = ((int64_t)pos + size + 2) * UINT16_MAX - origin;
    if (b <= 0 || a >= scale) return false;
    *lo = start + (a <= 0 ? 0 : (uint32_t)(a * length / scale));
    *hi = start + (b >= scale ? length : (uint32_t)((b * length + scale - 1) / scale));
    return true;
}

/* The previous complete output, not the previous use of this BO. Only a
 * single staged atlas has a complete write set. Compare by draw order: a
 * move, reorder or opacity change invalidates both footprints. */
static inline struct output_region scene_delta(struct output_box full,
        const struct gpu_command *prev, uint32_t prev_count,
        const struct gpu_command *next, uint32_t count,
        uint32_t atlas_width, uint32_t atlas_height,
        const struct rustos_gpu_damage *damage, uint32_t damage_count)
{
    struct output_region region = {0};
    if (!count || count != prev_count) return single_region(full);
    for (uint32_t i = 0; i < count; ++i) {
        const struct gpu_command *c = next + i;
        if (memcmp(prev + i, c, sizeof(*c)) != 0) {
            output_add(&region, command_bounds(prev + i, full));
            output_add(&region, command_bounds(c, full));
        } else if (c->kind == GPU_COMMAND_TEXTURED_QUAD) {
            if (c->source_index != 0U) {
                /* External DMA-BUF sources (e.g. Chrome WebGL/video) can
                 * mutate independently of atlas slot 0's `damage[]`. */
                output_add(&region, command_bounds(c, full));
                continue;
            }
            for (uint32_t j = 0; j < damage_count; ++j) {
                struct output_box box;
                if (!project_axis(damage[j].x, damage[j].width, atlas_width,
                        c->source_u, c->source_width, (uint32_t)c->destination_x,
                        c->destination_width, &box.x1, &box.x2) ||
                    !project_axis(damage[j].y, damage[j].height, atlas_height,
                        c->source_v, c->source_height, (uint32_t)c->destination_y,
                        c->destination_height, &box.y1, &box.y2)) continue;
                if (!flat_command(c)) return single_region(full);
                output_add(&region, box);
            }
        }
    }
    return region;
}

/* EGL_EXT_buffer_age: frame n-age needs the current delta and age-1
 * previous deltas, NOT the previous repairs. Bootstrap entries are full. */
static inline struct output_region output_repair(struct output_box full, struct output_region delta,
                                                 const struct output_region previous[2], int age)
{
    if (age < 1 || age > 3) return single_region(full);
    for (int i = 1; i < age; ++i)
        for (uint32_t j = 0; j < previous[i - 1].count; ++j)
            output_add(&delta, previous[i - 1].boxes[j]);
    return delta;
}
#endif
