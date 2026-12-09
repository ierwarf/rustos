/*
 * RustOS: key repeat policy for the built-in win32u user driver (now unreferenced; Wine's wayland driver has its own).
 *
 * The compositor announces `wl_keyboard.repeat_info` and leaves repeating to the
 * client. One key repeats at a time (the newest press owns it, as on a hardware
 * keyboard). Release, focus loss, unmap and keyboard removal cancel it. The
 * policy is pure so it can be tested on the host: key_repeat_test.c.
 */
#ifndef RUSTOS_WIN32U_KEY_REPEAT_H
#define RUSTOS_WIN32U_KEY_REPEAT_H
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint64_t delay_ns, interval_ns, due_ns, pressed_ns;
    unsigned key; /* evdev key, zero while disarmed */
} KeyRepeat;

static inline void key_repeat_cancel(KeyRepeat *r) { r->key = 0; }

static inline void key_repeat_configure(KeyRepeat *r, int32_t rate, int32_t delay_ms)
{
    key_repeat_cancel(r);
    r->interval_ns = 0;
    if (rate <= 0 || delay_ms < 0) return;
    if (rate > 1000) rate = 1000; /* do not accept sub-ms repeat storms */
    r->interval_ns = UINT64_C(1000000000) / (uint32_t)rate;
    r->delay_ns = (uint64_t)delay_ms * 1000000u;
}

static inline void key_repeat_press(KeyRepeat *r, unsigned key, uint64_t now)
{
    if (!r->interval_ns) return;
    r->key = key;
    r->pressed_ns = now;
    r->due_ns = now + r->delay_ns;
}

static inline void key_repeat_release(KeyRepeat *r, unsigned key)
{
    if (r->key == key) key_repeat_cancel(r);
}

static inline bool key_repeat_fire(KeyRepeat *r, uint64_t now)
{
    uint64_t extra;
    if (!r->key || now < r->due_ns) return false;
    /* Preserve the cadence during ordinary wake latency. If the app was
     * blocked for multiple intervals, emit just one repeat rather than a burst. */
    extra = (now - r->due_ns) % r->interval_ns;
    r->due_ns = now + r->interval_ns - extra;
    return true;
}
#endif
