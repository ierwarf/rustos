#ifndef RUSTOS_WINUI_WL_H
#define RUSTOS_WINUI_WL_H
#include <stdbool.h>
#include <stdint.h>

#define UI_MAX_WINDOWS 8
#define UI_MAX_SIDE 2048
#define UI_TITLE_BYTES 512

typedef struct {
    uint32_t surface, xdg, toplevel, decoration, buffer;
    int memfd;
    bool server_decoration_received, configured, busy;
    int width, height;
} WlWindow;

/* Only the owner GUI thread touches the connection and its window array. */
bool wl_open(void);
void wl_disconnect(void);
typedef enum { WL_PUMP_FAILED = -1, WL_PUMP_TIMEOUT, WL_PUMP_EVENT } WlPumpResult;
/* One event, a monotonic deadline, or failure. UINT64_MAX means no deadline. */
WlPumpResult wl_pump(uint64_t deadline_ns);
bool wl_window_open(WlWindow *, const char *title);
void wl_window_close(WlWindow *);
bool wl_title(WlWindow *, const char *title);
bool wl_present(WlWindow *, const uint32_t *pixels);

/* Backend events are reflected into the owner's Win32 message loop. */
void ui_close_requested(WlWindow *);
void ui_keyboard_focus(WlWindow *);
void ui_repeat_info(int32_t rate, int32_t delay_ms);
void ui_key(WlWindow *, unsigned evdev, bool down, uint32_t time);
/* One compositor `text_input.done`: finalized UTF-16, then the replacement
 * preedit (empty when no composition remains). */
void ui_text(WlWindow *, const uint16_t *commit, unsigned commit_len,
             const uint16_t *preedit, unsigned preedit_len);
void ui_pointer(WlWindow *, unsigned kind, int x, int y, uint32_t time);
#endif
