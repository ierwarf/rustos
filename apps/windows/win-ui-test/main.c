#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <imm.h>
#include <stdint.h>

/* Print a bounded guest evidence line; all window operations below are
 * ordinary Win32 calls and the same executable runs on Windows. */
static void trace(const char *text, size_t size)
{
#ifdef RUSTOS_UI_TEST
    uint64_t nr = 0x52550001;
    __asm__ volatile("syscall" : "+a"(nr) : "D"(text), "S"(size) : "rcx", "r11", "memory");
#else
    (void)size;
    OutputDebugStringA(text);
#endif
}
#define TRACE(s) trace(s, sizeof(s) - 1)

static WCHAR typed[48];
static unsigned count, clicks;

/* The compositor caption font currently covers printable ASCII only. Show
 * the exact UTF-16 units there rather than disguising two valid Korean
 * characters as two identical replacement glyphs. */
static unsigned display_char(WCHAR *out, WCHAR ch)
{
    static const WCHAR hex[] = L"0123456789ABCDEF";
    if (ch >= 32 && ch <= 126) { out[0] = ch; return 1; }
    out[0] = 'U'; out[1] = '+';
    for (unsigned i = 0; i < 4; ++i) out[i + 2] = hex[(ch >> (12 - 4 * i)) & 15];
    out[6] = ' ';
    return 7;
}

static void title(HWND hwnd)
{
    WCHAR out[128];
    const WCHAR *base = L"win ui test | Hangul key | Esc: Close";
    WCHAR preview = 0;
    HIMC ctx = ImmGetContext(hwnd);
    if (ctx) {
        if (ImmGetOpenStatus(ctx)) base = L"win ui test | KO";
        ImmGetCompositionStringW(ctx, GCS_COMPSTR, &preview, sizeof(preview));
        ImmReleaseContext(hwnd, ctx);
    }
    unsigned n = 0;
    while (*base) out[n++] = *base++;
    if (count || preview) {
        out[n++] = ' ';
        out[n++] = ':';
        out[n++] = ' ';
        for (unsigned i = count > 10 ? count - 10 : 0; i < count; ++i)
            n += display_char(out + n, typed[i]);
        if (preview) { out[n++] = '['; n += display_char(out + n, preview); out[n++] = ']'; }
    }
    out[n] = 0;
    SetWindowTextW(hwnd, out);
}

static void fill(HDC dc, RECT rect, COLORREF color)
{
    HBRUSH brush = CreateSolidBrush(color);
    if (!brush) return;
    FillRect(dc, &rect, brush);
    DeleteObject(brush);
}

static LRESULT CALLBACK window_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT paint;
        HDC dc = BeginPaint(hwnd, &paint);
        if (!dc) return 0;
        RECT client;
        if (GetClientRect(hwnd, &client)) {
            fill(dc, client, RGB(22, 31, 48));
            fill(dc, (RECT){24, 24, client.right - 24, 148},
                 clicks % 2 ? RGB(32, 153, 119) : RGB(61, 96, 192));
            fill(dc, (RECT){24, 172, client.right - 24, 228}, RGB(48, 60, 80));
            for (unsigned i = 0; i < count && i < 36; ++i)
                fill(dc, (RECT){32 + i * 12, 185, 40 + i * 12, 215},
                     typed[i] >= 0x3130 ? RGB(239, 189, 91) : RGB(181, 205, 240));
            SetPixel(dc, 24, 24, RGB(255, 255, 255));
        }
        if (!EndPaint(hwnd, &paint)) TRACE("win ui test: paint failed\n");
        return 0;
    }
    case WM_LBUTTONUP:
        if (++clicks == 1) TRACE("win ui test: click\n");
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    case WM_IME_COMPOSITION:
    case WM_IME_ENDCOMPOSITION:
    case WM_IME_NOTIFY:
        title(hwnd);
        return 0;
    case WM_CHAR:
        if (wp == 'a') {
            if (lp & ((LPARAM)1 << 30)) TRACE("win ui test: repeat char\n");
            else TRACE("win ui test: initial char\n");
        }
        if (wp == '\b') { if (count) --count; }
        else if (wp >= 32 && count < sizeof(typed) / sizeof(*typed)) {
            typed[count++] = (WCHAR)wp;
            if (wp >= 0xac00 && wp <= 0xd7a3) TRACE("win ui test: Hangul commit\n");
            if (count >= 2 && typed[count - 2] == 0xd55c && typed[count - 1] == 0xae00)
                TRACE("win ui test: Hangul sequence passed\n");
        }
        title(hwnd);
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) DestroyWindow(hwnd);
        return 0;
    case WM_KEYUP:
        if (wp == 'A') TRACE("win ui test: repeat key released\n");
        return 0;
    case WM_DESTROY:
        TRACE("win ui test: closed\n");
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE prev, PWSTR cmdline, int show)
{
    (void)prev; (void)cmdline; (void)show;
    const WCHAR *name = L"RustOS.WinUiTest";
    WNDCLASSW cls = {.lpfnWndProc = window_proc, .hInstance = instance, .lpszClassName = name};
    if (!RegisterClassW(&cls)) { TRACE("win ui test: register failed\n"); return 1; }
    HWND hwnd = CreateWindowExW(0, name, L"win ui test | Hangul key | Esc: Close",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT, 520, 260,
        NULL, NULL, instance, NULL);
    if (!hwnd) { TRACE("win ui test: create failed\n"); return 1; }
    UpdateWindow(hwnd);
    MSG event;
    int status;
    while ((status = GetMessageW(&event, NULL, 0, 0)) > 0) {
        TranslateMessage(&event);
        DispatchMessageW(&event);
    }
    if (status < 0) { TRACE("win ui test: message loop failed\n"); DestroyWindow(hwnd); return 1; }
    UnregisterClassW(name, instance);
    return (int)event.wParam;
}
