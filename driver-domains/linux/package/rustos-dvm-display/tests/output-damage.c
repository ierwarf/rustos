// SPDX-License-Identifier: MIT
#include <assert.h>
#include "../src/rustos-dvm-output-damage.h"

static bool covers(struct output_region r, uint32_t x, uint32_t y)
{
    unsigned hits = 0;
    for (uint32_t i = 0; i < r.count; ++i) {
        struct output_box b = r.boxes[i];
        hits += b.x1 <= x && x < b.x2 && b.y1 <= y && y < b.y2;
    }
    assert(hits <= 1); /* source-over must never blend twice */
    return hits != 0;
}

static void expect_full(struct output_region r)
{
    assert(r.count == 1 && covers(r, 0, 0) && covers(r, 99, 79));
}

static void projection_covers_nearest_samples(void)
{
    /* Reference: forward sample the centre of each destination pixel. */
    for (uint32_t extent = 1; extent <= 8192; extent *= 2) {
        for (uint32_t span = 1; span <= UINT16_MAX; span = span * 2 + 1) {
            uint32_t uv = (UINT16_MAX - span) / 3;
            for (uint32_t width = 1; width <= 8192; width *= 2) {
                for (uint32_t x = 0; x < width; ++x) {
                    uint64_t u = (uint64_t)uv * 2 * width + (uint64_t)(2*x + 1) * span;
                    uint32_t texel = (uint32_t)(u * extent / (2 * width * UINT16_MAX));
                    uint32_t lo, hi;
                    assert(project_axis(texel, 1, extent, uv, span, 0, width, &lo, &hi));
                    assert(lo <= x && x < hi && hi <= width);
                }
            }
        }
    }
}

int main(void)
{
    projection_covers_nearest_samples();
    const struct output_box full = {0, 0, 100, 80};
    struct gpu_command scene[] = {
        {.kind = GPU_COMMAND_CLEAR},
        {.kind = GPU_COMMAND_TEXTURED_QUAD, .source_width = 32768, .source_height = 32768,
         .destination_width = 100, .destination_height = 80},
        {.kind = GPU_COMMAND_TEXTURED_QUAD, .source_u = 49152, .source_v = 49152,
         .source_width = 16383, .source_height = 16383, .destination_x = 20, .destination_y = 15,
         .destination_width = 10, .destination_height = 10},
    };
    struct gpu_command next[3];
    memcpy(next, scene, sizeof(scene));
    struct rustos_gpu_damage damage[] = {{99, 99, 1, 1}, {0, 0, 1, 1}};
    expect_full(scene_delta(full, scene, 0, next, 3, 100, 100, NULL, 0));
    assert(!scene_delta(full, scene, 3, next, 3, 100, 100, NULL, 0).count);
    struct output_region r = scene_delta(full, scene, 3, next, 3, 100, 100, damage, 2);
    assert(r.count == 2 && covers(r, 29, 24) && covers(r, 0, 0) && !covers(r, 15, 12));
    next[2].destination_x = 40;
    next[2].destination_y = 8;
    struct output_region move = scene_delta(full, scene, 3, next, 3, 100, 100, NULL, 0);
    assert(move.count == 2 && covers(move, 20, 15) && covers(move, 49, 17) && !covers(move, 35, 16));
    next[2].rotation = 1;
    expect_full(scene_delta(full, scene, 3, next, 3, 100, 100, NULL, 0));
    expect_full(scene_delta(full, next, 3, scene, 3, 100, 100, NULL, 0));
    expect_full(scene_delta(full, next, 3, next, 3, 100, 100, damage, 1));
    next[2].rotation = 0;
    next[0].rgba++;
    expect_full(scene_delta(full, scene, 3, next, 3, 100, 100, NULL, 0));
    /* External DMA-BUF sources (source_index != 0) must always be marked
     * damaged even when their command entry and atlas damage are unchanged. */
    struct gpu_command ext_scene[2] = {
        {.kind = GPU_COMMAND_CLEAR},
        {.kind = GPU_COMMAND_TEXTURED_QUAD, .source_index = 1U,
         .source_width = UINT16_MAX, .source_height = UINT16_MAX,
         .destination_x = 10, .destination_y = 20,
         .destination_width = 30, .destination_height = 25},
    };
    struct output_region ext_delta = scene_delta(full, ext_scene, 2, ext_scene, 2, 100, 100, NULL, 0);
    assert(ext_delta.count == 1 && covers(ext_delta, 10, 20) && covers(ext_delta, 39, 44) &&
           !covers(ext_delta, 5, 5));
    const struct output_region history[] = {single_region((struct output_box){12, 2, 30, 25}),
                                             single_region((struct output_box){5, 1, 22, 48})};
    expect_full(output_repair(full, move, history, 0));
    assert(!covers(output_repair(full, move, history, 1), 12, 2));
    assert(covers(output_repair(full, move, history, 2), 12, 2));
    assert(!covers(output_repair(full, move, history, 2), 5, 1));
    assert(covers(output_repair(full, move, history, 3), 5, 1));
    expect_full(output_repair(full, move, history, 4));
    r = (struct output_region){0};
    for (uint32_t i = 0; i < 30; ++i) output_add(&r, (struct output_box){3*i, 0, 3*i+1, 1});
    for (uint32_t i = 0; i < 30; ++i) assert(covers(r, 3*i, 0));
    return 0;
}
