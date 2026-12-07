/* cc rustos-ch-keymap-test.c $(pkg-config --cflags --libs gtk+-3.0 xkbcommon) */
#include "rustos-ch-keymap.h"
#include <assert.h>
#include <xkbcommon/xkbcommon.h>

static void check_layout(const char *layout, const char *variant,
                         uint16_t right_alt, uint16_t right_ctrl)
{
    struct xkb_rule_names rules = {.layout = layout, .variant = variant};
    struct xkb_context *ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    assert(ctx);
    struct xkb_keymap *map = xkb_keymap_new_from_names(ctx, &rules, XKB_KEYMAP_COMPILE_NO_FLAGS);
    assert(map);
    struct xkb_state *state = xkb_state_new(map);
    assert(state);
    struct ChKeyboard kbd = {0};
    assert(ch_keyboard_event(&kbd, 108, xkb_state_key_get_one_sym(state, 108), true) == right_alt);
    assert(ch_keyboard_event(&kbd, 105, xkb_state_key_get_one_sym(state, 105), true) == right_ctrl);
    /* Release with different symbols: only the down edge may pick a mapping. */
    assert(ch_keyboard_event(&kbd, 108, GDK_KEY_Alt_R, false) == right_alt);
    assert(ch_keyboard_event(&kbd, 105, GDK_KEY_Control_R, false) == right_ctrl);
    xkb_state_unref(state);
    xkb_keymap_unref(map);
    xkb_context_unref(ctx);
}

int main(void)
{
    check_layout("us", NULL, 100, 97);
    check_layout("kr", "kr104", CH_KEY_HANGEUL, CH_KEY_HANJA);
    struct ChKeyboard kbd = {0};
    assert(ch_keyboard_event(&kbd, 130, GDK_KEY_VoidSymbol, true) == CH_KEY_HANGEUL);
    assert(ch_keyboard_event(&kbd, 108, GDK_KEY_Hangul, true) == 0);
    assert(ch_keyboard_event(&kbd, 130, GDK_KEY_VoidSymbol, false) == 0);
    assert(ch_keyboard_event(&kbd, 108, GDK_KEY_Alt_R, false) == CH_KEY_HANGEUL);
    assert(ch_keyboard_event(&kbd, 108, GDK_KEY_Alt_R, false) == 0);
    assert(ch_keyboard_event(&kbd, 131, GDK_KEY_VoidSymbol, true) == CH_KEY_HANJA);
    assert(ch_keyboard_event(&kbd, 131, GDK_KEY_VoidSymbol, false) == CH_KEY_HANJA);
    return 0;
}
