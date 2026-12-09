/*
 * Keyboard related functions
 *
 * Copyright 2020 Alexandros Frantzis for Collabora Ltd.
 * Copyright 2023 Rémi Bernon for CodeWeavers
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include "rustos_config.h"
#include <stdlib.h>
#include <string.h>

#include "linux/input.h"
#undef SW_MAX /* Also defined in winuser.rh */

#include "waylanddrv.h"
#include "wine/debug.h"
#include "wine/server.h"
#include "../rustos/key_repeat.h"

WINE_DEFAULT_DEBUG_CHANNEL(keyboard);
WINE_DECLARE_DEBUG_CHANNEL(key);

static KeyRepeat key_repeat;
static HKL keyboard_hkl;

static BOOL is_ime_hkl(HKL hkl)
{
    /* See https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-language-pack-default-values#input-method-editors */
    switch (HIWORD(hkl))
    {
    case MAKELANGID(LANG_AMHARIC, SUBLANG_AMHARIC_ETHIOPIA): return TRUE;
    case MAKELANGID(LANG_BENGALI, SUBLANG_BENGALI_INDIA): return TRUE;
    case MAKELANGID(LANG_CHINESE, SUBLANG_CHINESE_SIMPLIFIED): return TRUE;
    case MAKELANGID(LANG_CHINESE, SUBLANG_CHINESE_TRADITIONAL): return TRUE;
    case MAKELANGID(LANG_GUJARATI, SUBLANG_GUJARATI_INDIA): return TRUE;
    case MAKELANGID(LANG_HINDI, SUBLANG_HINDI_INDIA): return TRUE;
    case MAKELANGID(LANG_JAPANESE, SUBLANG_JAPANESE_JAPAN): return TRUE;
    case MAKELANGID(LANG_KANNADA, SUBLANG_KANNADA_INDIA): return TRUE;
    case MAKELANGID(LANG_KOREAN, SUBLANG_KOREAN): return TRUE;
    case MAKELANGID(LANG_MALAYALAM, SUBLANG_MALAYALAM_INDIA): return TRUE;
    case MAKELANGID(LANG_MARATHI, SUBLANG_MARATHI_INDIA): return TRUE;
    case MAKELANGID(LANG_NEPALI, SUBLANG_NEPALI_NEPAL): return TRUE;
    case MAKELANGID(LANG_ODIA, SUBLANG_ODIA_INDIA): return TRUE;
    case MAKELANGID(LANG_PUNJABI, SUBLANG_PUNJABI_INDIA): return TRUE;
    case MAKELANGID(LANG_TAMIL, SUBLANG_TAMIL_INDIA): return TRUE;
    case MAKELANGID(LANG_TAMIL, SUBLANG_TAMIL_SRI_LANKA): return TRUE;
    case MAKELANGID(LANG_TELUGU, SUBLANG_TELUGU_INDIA): return TRUE;
    case MAKELANGID(LANG_TIGRINYA, SUBLANG_TIGRINYA_ETHIOPIA): return TRUE;
    case MAKELANGID(LANG_VIETNAMESE, SUBLANG_VIETNAMESE_VIETNAM): return TRUE;
    case MAKELANGID(LANG_YI, SUBLANG_YI_PRC): return TRUE;
    default: return (HIWORD(hkl) & 0xf000) == 0xe000;
    }
}

static HKL get_ime_hkl(LCID locale)
{
    return ULongToHandle(MAKELONG(locale, 0xe001));
}

static HKL get_current_keyboard_hkl(void)
{
    if (!keyboard_hkl)
    {
        LCID locale = LOWORD(NtUserGetKeyboardLayout(0));
        keyboard_hkl = ULongToHandle(MAKELONG(locale ? locale : 0x0409, 0x0409));
    }
    return keyboard_hkl;
}

void activate_keyboard_hkl(HWND hwnd, BOOL ime)
{
    HKL base = get_current_keyboard_hkl();
    HKL hkl = ime && !is_ime_hkl(base) ? get_ime_hkl(LOWORD(base)) : base;
    TRACE("Changing keyboard layout to %p\n", hkl);
    NtUserPostMessage(hwnd, WM_INPUTLANGCHANGEREQUEST, 0 /*FIXME*/, (LPARAM)hkl);
}

static ULONGLONG wayland_now_ns(void)
{
    LARGE_INTEGER counter, freq;
    ULONGLONG c, f;

    NtQueryPerformanceCounter(&counter, &freq);
    c = counter.QuadPart;
    f = freq.QuadPart;
    if (!f) return 0;
    return (c / f) * 1000000000ULL + (c % f) * 1000000000ULL / f;
}

static WORD key2scan(UINT key)
{
    /* base keys can be mapped directly */
    if (key <= KEY_KPDOT) return key;

    /* map keys found in KBDTABLES definitions (Txx Xxx Yxx macros) */
    switch (key)
    {
    case 84 /* ISO_Level3_Shift */: return 0x005a; /* T5A / VK_OEM_WSCTRL */
    case KEY_SYSRQ: return 0x0054; /* T54 / VK_SNAPSHOT */
    case KEY_102ND: return 0x0056; /* T56 / VK_OEM_102 */
    case KEY_F11: return 0x0057; /* T57 / VK_F11 */
    case KEY_F12: return 0x0058; /* T58 / VK_F12 */
    case KEY_LINEFEED: return 0x0059; /* T59 / VK_CLEAR */
    case KEY_EXIT: return 0x005b; /* T5B / VK_OEM_FINISH */
    case KEY_OPEN: return 0x005c; /* T5C / VK_OEM_JUMP */
    /* FIXME: map a KEY to T5D / VK_EREOF */
    /* FIXME: map a KEY to T5E / VK_OEM_BACKTAB */
    case KEY_COMPOSE: return 0x005f; /* T5F / VK_OEM_AUTO */
    case KEY_SCALE: return 0x0062; /* T62 / VK_ZOOM */
    case KEY_HELP: return 0x0063; /* T63 / VK_HELP */
    case KEY_F13: return 0x0064; /* T64 / VK_F13 */
    case KEY_F14: return 0x0065; /* T65 / VK_F14 */
    case KEY_F15: return 0x0066; /* T66 / VK_F15 */
    case KEY_F16: return 0x0067; /* T67 / VK_F16 */
    case KEY_F17: return 0x0068; /* T68 / VK_F17 */
    case KEY_F18: return 0x0069; /* T69 / VK_F18 */
    case KEY_F19: return 0x006a; /* T6A / VK_F19 */
    case KEY_F20: return 0x006b; /* T6B / VK_F20 */
    case KEY_F21: return 0x006c; /* T6C / VK_F21 */
    case KEY_F22: return 0x006d; /* T6D / VK_F22 */
    case KEY_F23: return 0x006e; /* T6E / VK_F23 */
    /* FIXME: map a KEY to T6F / VK_OEM_PA3 */
    case KEY_COMPUTER: return 0x0071; /* T71 / VK_OEM_RESET */
    /* FIXME: map a KEY to T73 / VK_ABNT_C1 */
    case KEY_F24: return 0x0076; /* T76 / VK_F24 */
    case KEY_KPPLUSMINUS: return 0x007b; /* T7B / VK_OEM_PA1 */
    /* FIXME: map a KEY to T7C / VK_TAB */
    /* FIXME: map a KEY to T7E / VK_ABNT_C2 */
    /* FIXME: map a KEY to T7F / VK_OEM_PA2 */
    case KEY_HANGEUL: return 0x00f2; /* VK_HANGUL */
    case KEY_HANJA: return 0x00f1; /* VK_HANJA */
    case KEY_PREVIOUSSONG: return 0x0110; /* X10 / VK_MEDIA_PREV_TRACK */
    case KEY_NEXTSONG: return 0x0119; /* X19 / VK_MEDIA_NEXT_TRACK */
    case KEY_KPENTER: return 0x011c; /* X1C / VK_RETURN */
    case KEY_RIGHTCTRL: return 0x011d; /* X1D / VK_RCONTROL */
    case KEY_MUTE: return 0x0120; /* X20 / VK_VOLUME_MUTE */
    case KEY_PROG2: return 0x0121; /* X21 / VK_LAUNCH_APP2 */
    case KEY_PLAYPAUSE: return 0x0122; /* X22 / VK_MEDIA_PLAY_PAUSE */
    case KEY_STOPCD: return 0x0124; /* X24 / VK_MEDIA_STOP */
    case KEY_VOLUMEDOWN: return 0x012e; /* X2E / VK_VOLUME_DOWN */
    case KEY_VOLUMEUP: return 0x0130; /* X30 / VK_VOLUME_UP */
    case KEY_HOMEPAGE: return 0x0132; /* X32 / VK_BROWSER_HOME */
    case KEY_KPSLASH: return 0x0135; /* X35 / VK_DIVIDE */
    case KEY_PRINT: return 0x0137; /* X37 / VK_SNAPSHOT */
    case KEY_RIGHTALT: return 0x0138; /* X38 / VK_RMENU */
    case KEY_CANCEL: return 0x0146; /* X46 / VK_CANCEL */
    case KEY_HOME: return 0x0147; /* X47 / VK_HOME */
    case KEY_UP: return 0x0148; /* X48 / VK_UP */
    case KEY_PAGEUP: return 0x0149; /* X49 / VK_PRIOR */
    case KEY_LEFT: return 0x014b; /* X4B / VK_LEFT */
    case KEY_RIGHT: return 0x014d; /* X4D / VK_RIGHT */
    case KEY_END: return 0x014f; /* X4F / VK_END */
    case KEY_DOWN: return 0x0150; /* X50 / VK_DOWN */
    case KEY_PAGEDOWN: return 0x0151; /* X51 / VK_NEXT */
    case KEY_INSERT: return 0x0152; /* X52 / VK_INSERT */
    case KEY_DELETE: return 0x0153; /* X53 / VK_DELETE */
    case KEY_LEFTMETA: return 0x015b; /* X5B / VK_LWIN */
    case KEY_RIGHTMETA: return 0x015c; /* X5C / VK_RWIN */
    case KEY_MENU: return 0x015d; /* X5D / VK_APPS */
    case KEY_POWER: return 0x015e; /* X5E / VK_POWER */
    case KEY_SLEEP: return 0x015f; /* X5F / VK_SLEEP */
    case KEY_FIND: return 0x0165; /* X65 / VK_BROWSER_SEARCH */
    case KEY_BOOKMARKS: return 0x0166; /* X66 / VK_BROWSER_FAVORITES */
    case KEY_REFRESH: return 0x0167; /* X67 / VK_BROWSER_REFRESH */
    case KEY_STOP: return 0x0168; /* X68 / VK_BROWSER_STOP */
    case KEY_FORWARD: return 0x0169; /* X69 / VK_BROWSER_FORWARD */
    case KEY_BACK: return 0x016a; /* X6A / VK_BROWSER_BACK */
    case KEY_PROG1: return 0x016b; /* X6B / VK_LAUNCH_APP1 */
    case KEY_MAIL: return 0x016c; /* X6C / VK_LAUNCH_MAIL */
    case KEY_MEDIA: return 0x016d; /* X6D / VK_LAUNCH_MEDIA_SELECT */
    case KEY_PAUSE: return 0x021d; /* Y1D / VK_PAUSE */
    }

    /* otherwise just make up some extended scancode */
    return 0x200 | (key & 0x7f);
}

static void release_all_keys(HWND hwnd)
{
    BYTE state[256];
    int vkey;
    INPUT input = {.type = INPUT_KEYBOARD};
    HKL hkl = get_current_keyboard_hkl();

    NtUserGetAsyncKeyboardState(state);

    for (vkey = 1; vkey < 256; vkey++)
    {
        /* Skip mouse buttons. */
        if (vkey < 7 && vkey != VK_CANCEL) continue;
        /* Skip left/right-agnostic modifier vkeys. */
        if (vkey == VK_SHIFT || vkey == VK_CONTROL || vkey == VK_MENU) continue;

        if (state[vkey] & 0x80)
        {
            UINT scan = NtUserMapVirtualKeyEx(vkey, MAPVK_VK_TO_VSC_EX, hkl);
            input.ki.wVk = vkey;
            input.ki.wScan = scan & 0xff;
            input.ki.dwFlags = KEYEVENTF_KEYUP;
            if (scan & ~0xff) input.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
            NtUserSendHardwareInput(hwnd, 0, &input, 0);
        }
    }
}

static void keyboard_send_key(HWND hwnd, uint32_t key, BOOL down)
{
    UINT scan = key2scan(key);
    INPUT input = {0};

    input.type = INPUT_KEYBOARD;
    input.ki.wScan = (scan & 0x300) ? scan + 0xdf00 : scan;
    input.ki.dwFlags = KEYEVENTF_SCANCODE;
    if (scan & ~0xff) input.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
    if (!down) input.ki.dwFlags |= KEYEVENTF_KEYUP;
    NtUserSendHardwareInput(hwnd, 0, &input, 0);
}

/**********************************************************************
 *          Keyboard handling
 */

static HWND wayland_keyboard_get_focused_hwnd(void)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;
    HWND hwnd;

    pthread_mutex_lock(&keyboard->mutex);
    hwnd = keyboard->focused_hwnd;
    pthread_mutex_unlock(&keyboard->mutex);

    return hwnd;
}

static void keyboard_handle_keymap(void *data, struct wl_keyboard *wl_keyboard,
                                   uint32_t format, int fd, uint32_t size)
{
    TRACE("format=%d fd=%d size=%d\n", format, fd, size);

    /* RustOS uses win32u's built-in US layout + Hangul/Hanja mappings without
     * host xkbcommon; close the incoming keymap fd cleanly. */
    if (fd >= 0) rustos_win32_ui_close(fd);
}

static void keyboard_handle_enter(void *private, struct wl_keyboard *wl_keyboard,
                                  uint32_t serial, struct wl_surface *wl_surface,
                                  struct wl_array *keys)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;
    struct wayland_surface *surface;
    struct wayland_win_data *data;
    HWND hwnd;

    InterlockedExchange(&process_wayland.input_serial, serial);

    if (!wl_surface) return;

    /* The wl_surface user data remains valid and immutable for the whole
     * lifetime of the object, so it's safe to access without locking. */
    hwnd = wl_surface_get_user_data(wl_surface);
    TRACE("serial=%u hwnd=%p\n", serial, hwnd);

    pthread_mutex_lock(&keyboard->mutex);
    keyboard->focused_hwnd = hwnd;
    key_repeat_cancel(&key_repeat);
    pthread_mutex_unlock(&keyboard->mutex);

    NtUserPostMessage(hwnd, WM_INPUTLANGCHANGEREQUEST, 0 /*FIXME*/,
                      (LPARAM)get_current_keyboard_hkl());

    if (!(data = wayland_win_data_get(hwnd))) return;

    if ((surface = data->wayland_surface))
    {
        /* TODO: Drop the internal message and call NtUserSetForegroundWindow
         * directly once it's updated to not explicitly deactivate the old
         * foreground window when both the old and new foreground windows
         * are in the same non-current thread. */
        if (surface->window.managed)
            NtUserPostMessage(hwnd, WM_WAYLAND_SET_FOREGROUND, 0, 0);
    }

    wayland_win_data_release(data);
}

static void keyboard_handle_leave(void *data, struct wl_keyboard *wl_keyboard,
                                  uint32_t serial, struct wl_surface *wl_surface)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;
    HWND hwnd;

    InterlockedExchange(&process_wayland.input_serial, serial);

    if (!wl_surface) return;

    /* The wl_surface user data remains valid and immutable for the whole
     * lifetime of the object, so it's safe to access without locking. */
    hwnd = wl_surface_get_user_data(wl_surface);
    TRACE("serial=%u hwnd=%p\n", serial, hwnd);

    pthread_mutex_lock(&keyboard->mutex);
    if (keyboard->focused_hwnd == hwnd)
    {
        keyboard->focused_hwnd = NULL;
        key_repeat_cancel(&key_repeat);
    }
    pthread_mutex_unlock(&keyboard->mutex);

    /* The spec for the leave event tells us to treat all keys as released,
     * and for any key repetition to stop. */
    release_all_keys(hwnd);

    /* FIXME: update foreground window as well */
}

static void keyboard_handle_key(void *data, struct wl_keyboard *wl_keyboard,
                                uint32_t serial, uint32_t time, uint32_t key,
                                uint32_t state)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;
    UINT scan = key2scan(key);
    HWND hwnd;

    InterlockedExchange(&process_wayland.input_serial, serial);

    pthread_mutex_lock(&keyboard->mutex);
    hwnd = keyboard->focused_hwnd;
    if (hwnd)
    {
        if (state == WL_KEYBOARD_KEY_STATE_PRESSED)
            key_repeat_press(&key_repeat, key, wayland_now_ns());
        else if (state == WL_KEYBOARD_KEY_STATE_RELEASED)
            key_repeat_release(&key_repeat, key);
    }
    pthread_mutex_unlock(&keyboard->mutex);

    if (!hwnd) return;

    TRACE_(key)("serial=%u hwnd=%p key=%d scan=%#x state=%#x\n", serial, hwnd, key, scan, state);

    if (state == WL_KEYBOARD_KEY_STATE_PRESSED || state == WL_KEYBOARD_KEY_STATE_RELEASED)
        keyboard_send_key(hwnd, key, state == WL_KEYBOARD_KEY_STATE_PRESSED);
}

static void keyboard_handle_modifiers(void *data, struct wl_keyboard *wl_keyboard,
                                      uint32_t serial, uint32_t mods_depressed,
                                      uint32_t mods_latched, uint32_t mods_locked,
                                      uint32_t xkb_group)
{
    InterlockedExchange(&process_wayland.input_serial, serial);

    if (!wayland_keyboard_get_focused_hwnd()) return;

    TRACE("serial=%u mods_depressed=%#x mods_latched=%#x mods_locked=%#x group=%u\n",
          serial, mods_depressed, mods_latched, mods_locked, xkb_group);
}

static void keyboard_handle_repeat_info(void *data, struct wl_keyboard *wl_keyboard,
                                        int32_t rate, int32_t delay)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;
    UINT speed;
    int spi_delay;

    TRACE("rate=%d delay=%d\n", rate, delay);

    pthread_mutex_lock(&keyboard->mutex);
    key_repeat_configure(&key_repeat, rate, delay);
    pthread_mutex_unlock(&keyboard->mutex);

    /* Handle non-negative rate values, ignore invalid (negative) values. A
     * rate of 0 disables repeat. */
    if (rate >= 80) speed = 31;
    else if (rate >= 5) speed = rate * 400 / 1000 - 1;
    else speed = 0;

    spi_delay = delay > 0 ? max(0, min(3, (delay + 125) / 250 - 1)) : 0;
    NtUserSystemParametersInfo(SPI_SETKEYBOARDSPEED, speed, NULL, 0);
    NtUserSystemParametersInfo(SPI_SETKEYBOARDDELAY, spi_delay, NULL, 0);
    NtUserCallOneParam(rate > 0, NtUserCallOneParam_SetKeyboardAutoRepeat);
}

static const struct wl_keyboard_listener keyboard_listener = {
    keyboard_handle_keymap,
    keyboard_handle_enter,
    keyboard_handle_leave,
    keyboard_handle_key,
    keyboard_handle_modifiers,
    keyboard_handle_repeat_info,
};

/***********************************************************************
 *           wayland_keyboard_next_repeat_deadline
 */
BOOL wayland_keyboard_next_repeat_deadline(ULONGLONG *deadline_ns)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;
    BOOL armed = FALSE;

    pthread_mutex_lock(&keyboard->mutex);
    if (keyboard->wl_keyboard && keyboard->focused_hwnd && key_repeat.key)
    {
        if (deadline_ns) *deadline_ns = key_repeat.due_ns;
        armed = TRUE;
    }
    pthread_mutex_unlock(&keyboard->mutex);

    return armed;
}

/***********************************************************************
 *           wayland_keyboard_process_repeat
 */
void wayland_keyboard_process_repeat(void)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;
    HWND hwnd = NULL;
    uint32_t key = 0;

    pthread_mutex_lock(&keyboard->mutex);
    if (keyboard->wl_keyboard && keyboard->focused_hwnd &&
        key_repeat_fire(&key_repeat, wayland_now_ns()))
    {
        hwnd = keyboard->focused_hwnd;
        key = key_repeat.key;
    }
    pthread_mutex_unlock(&keyboard->mutex);

    if (hwnd && key) keyboard_send_key(hwnd, key, TRUE);
}

/***********************************************************************
 *           wayland_keyboard_init
 */
void wayland_keyboard_init(struct wl_keyboard *wl_keyboard)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;

    NtUserCallOneParam(TRUE, NtUserCallOneParam_SetKeyboardAutoRepeat);
    pthread_mutex_lock(&keyboard->mutex);
    key_repeat_configure(&key_repeat, 0, 0);
    keyboard->wl_keyboard = wl_keyboard;
    pthread_mutex_unlock(&keyboard->mutex);
    wl_keyboard_add_listener(keyboard->wl_keyboard, &keyboard_listener, NULL);
}

/***********************************************************************
 *           wayland_keyboard_deinit
 */
void wayland_keyboard_deinit(void)
{
    struct wayland_keyboard *keyboard = &process_wayland.keyboard;

    pthread_mutex_lock(&keyboard->mutex);
    key_repeat_configure(&key_repeat, 0, 0);
    if (keyboard->wl_keyboard)
    {
        wl_keyboard_destroy(keyboard->wl_keyboard);
        keyboard->wl_keyboard = NULL;
    }
    keyboard->focused_hwnd = NULL;
    pthread_mutex_unlock(&keyboard->mutex);
}

/***********************************************************************
 *    GetKeyboardLayoutList (WAYLANDDRV.@)
 */
UINT WAYLAND_GetKeyboardLayoutList(INT size, HKL *layouts)
{
    static const HKL list[] =
    {
        (HKL)(UINT_PTR)0x04090409,  /* US English */
        (HKL)(UINT_PTR)0x04120409,  /* Korean IME on US locale */
        (HKL)(UINT_PTR)0x04120412,  /* Korean */
    };
    UINT count = ARRAY_SIZE(list), i;

    if (size <= 0 || !layouts) return count;
    if ((UINT)size < count) count = (UINT)size;
    for (i = 0; i < count; i++) layouts[i] = list[i];
    return count;
}

/***********************************************************************
 *    MapVirtualKeyEx (WAYLANDDRV.@)
 */
UINT WAYLAND_MapVirtualKeyEx(UINT code, UINT type, HKL layout)
{
    switch (type)
    {
    case MAPVK_VK_TO_VSC:
    case MAPVK_VK_TO_VSC_EX:
        if (code == VK_HANGUL) return 0xf2;
        if (code == VK_HANJA) return 0xf1;
        break;
    case MAPVK_VSC_TO_VK:
    case MAPVK_VSC_TO_VK_EX:
        if (code == 0xf2) return VK_HANGUL;
        if (code == 0xf1) return VK_HANJA;
        break;
    case MAPVK_VK_TO_CHAR:
        if (code == VK_HANGUL || code == VK_HANJA) return 0;
        break;
    }
    return -1;
}

/***********************************************************************
 *    GetKeyNameText (WAYLANDDRV.@)
 */
INT WAYLAND_GetKeyNameText(LONG lparam, LPWSTR buffer, INT size)
{
    static const WCHAR hangulW[] = L"Hangul";
    static const WCHAR hanjaW[] = L"Hanja";
    UINT scan = (lparam >> 16) & 0x1ff;
    const WCHAR *name;
    INT len;

    if (scan == 0xf2) name = hangulW;
    else if (scan == 0xf1) name = hanjaW;
    else return -1;

    if (size <= 0) return 0;
    len = min(size - 1, (INT)wcslen(name));
    memcpy(buffer, name, len * sizeof(WCHAR));
    buffer[len] = 0;
    return len;
}

/***********************************************************************
 *    ToUnicodeEx (WAYLANDDRV.@)
 */
INT WAYLAND_ToUnicodeEx(UINT virt, UINT scan, const BYTE *state, LPWSTR str,
                        int size, UINT flags, HKL layout)
{
    if (virt == VK_HANGUL || virt == VK_HANJA) return 0;
    return -2;
}

/***********************************************************************
 *    KbdLayerDescriptor (WAYLANDDRV.@)
 */
const KBDTABLES *WAYLAND_KbdLayerDescriptor(HKL hkl)
{
    return NULL;
}

/***********************************************************************
 *    ReleaseKbdTables (WAYLANDDRV.@)
 */
void WAYLAND_ReleaseKbdTables(const KBDTABLES *tables)
{
}
