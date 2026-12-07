#ifndef RUSTOS_CH_KEYMAP_H
#define RUSTOS_CH_KEYMAP_H
#include <gdk/gdkkeysyms.h>
#include <stdbool.h>
#include <stdint.h>

/* Matches the patched virtio keyboard's evdev capability range. */
enum { CH_KEY_MAX = 248, CH_KEY_HANGEUL = 122, CH_KEY_HANJA = 123 };

struct ChKeyboard {
    uint16_t by_physical[CH_KEY_MAX + 1];
    uint16_t guest_owners[CH_KEY_MAX + 1];
};

/* GDK supplies the physical XKB keycode and the symbol from the current host
 * keymap. Preserve physical keys except explicit Korean input-method keys;
 * e.g. kr104 uses Right Alt for Hangul, but US Right Alt must remain Alt.
 * Latch the mapping until key-up even if the host switches layout mid-press. */
static inline uint16_t ch_keyboard_event(struct ChKeyboard *kbd, uint16_t keycode,
                                          unsigned keyval, bool pressed)
{
    if (keycode <= 8 || keycode > CH_KEY_MAX + 8) return 0;
    uint16_t physical = keycode - 8;
    uint16_t guest = kbd->by_physical[physical];
    if (!pressed) {
        if (!guest) return 0;
        kbd->by_physical[physical] = 0;
        return --kbd->guest_owners[guest] == 0 ? guest : 0;
    }
    if (guest) return guest; /* forward ordinary host repeats as before */
    if (keyval == GDK_KEY_Hangul) guest = CH_KEY_HANGEUL;
    else if (keyval == GDK_KEY_Hangul_Hanja) guest = CH_KEY_HANJA;
    else guest = physical;
    kbd->by_physical[physical] = guest;
    /* Two physical keys can map to the same guest key. Only the first down
     * and last up are transitions in the guest keyboard's single key state. */
    return ++kbd->guest_owners[guest] == 1 ? guest : 0;
}
#endif
