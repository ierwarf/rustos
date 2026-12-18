// SPDX-License-Identifier: MIT
#ifndef RUSTOS_DVM_ATLAS_UPLOAD_H
#define RUSTOS_DVM_ATLAS_UPLOAD_H
#include <stdint.h>

/* The batch parser validates the unsigned normalized endpoint. Include one
 * extra texel for rounding/interpolation at the high edge; clamp to texture
 * storage. No mipmaps or anisotropic filtering are active on the atlas. */
static inline uint32_t rustos_atlas_sample_rows(uint32_t endpoint, uint32_t height)
{
    uint32_t rows = (uint32_t)(((uint64_t)endpoint * height) / UINT16_MAX) + 2U;
    return rows < height ? rows : height;
}

static inline uint32_t rustos_atlas_dirty_rows(uint32_t y, uint32_t height,
                                               uint32_t resident)
{
    uint32_t limit;
    if (y >= resident)
        return 0U;
    limit = resident - y;
    return height < limit ? height : limit;
}
#endif
