// SPDX-License-Identifier: MIT
#include "../driver-domains/linux/package/rustos-dvm-display/src/rustos-dvm-atlas-upload.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>

int main(void)
{
    uint8_t snapshot[64], texture[64];
    uint32_t resident = 0;
    uint32_t rng = 7;
    assert(rustos_atlas_sample_rows(32767, 64) == 33);
    assert(rustos_atlas_sample_rows(UINT16_MAX, 64) == 64);
    assert(rustos_atlas_dirty_rows(31, 32, 33) == 2);
    assert(rustos_atlas_dirty_rows(33, 32, 33) == 0);
    memset(snapshot, 1, sizeof(snapshot));
    memset(texture, 255, sizeof(texture));
    /* Exhaust the height/index arithmetic and exercise dirty updates above,
     * across, and below the resident prefix before a later metadata-only grow. */
    for (uint32_t top = 0; top <= 64; ++top) {
        for (uint32_t y = 0; y < 64; ++y) {
            for (uint32_t h = 1; h <= 64 - y; ++h) {
                uint32_t actual = rustos_atlas_dirty_rows(y, h, top);
                uint32_t expected = 0;
                for (uint32_t row = y; row < y + h; ++row)
                    expected += row < top;
                assert(actual == expected);
            }
        }
    }
    for (uint32_t i = 0; i < 4096; ++i) {
        uint32_t y, h, uploaded, wanted;
        rng = 1664525U * rng + 1013904223U;
        y = (rng >> 20) % 64;
        h = 1 + ((rng >> 10) % (64 - y));
        memset(snapshot + y, (uint8_t)i, h);
        uploaded = rustos_atlas_dirty_rows(y, h, resident);
        memcpy(texture + y, snapshot + y, uploaded);
        wanted = i % 61 == 0 ? i / 61 % 65 : resident;
        if (wanted > resident) {
            memcpy(texture + resident, snapshot + resident, wanted - resident);
            resident = wanted;
        }
        assert(memcmp(texture, snapshot, resident) == 0);
        if (i % 197 == 0) {
            memset(texture, 255, sizeof(texture));
            resident = 0;
        }
    }
}
