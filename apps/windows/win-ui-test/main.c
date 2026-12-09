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
            out[n++] = typed[i];
        if (preview) { out[n++] = '['; out[n++] = preview; out[n++] = ']'; }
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
            /* Hangul through GDI: the default GUI font has no Hangul glyphs,
             * so this only renders when the font link to the CJK face works. */
            static const WCHAR sample[] =
                L"\xd55c\xae00" L" " L"\xd45c\xc2dc" L" " L"\xc2dc\xd5d8" L" | Hangul";
            HGDIOBJ old = SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, RGB(255, 255, 255));
            TextOutW(dc, 40, 60, sample, (int)(sizeof(sample) / sizeof(*sample)) - 1);
            SelectObject(dc, old);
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

/* An owned, borderless popup like an application's own message box: the
 * application centers it on its owner in screen coordinates, as Windows
 * documents for dialogs, and expects the desktop to keep it there. */
static LRESULT CALLBACK popup_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT paint;
        HDC dc = BeginPaint(hwnd, &paint);
        RECT client;
        if (dc && GetClientRect(hwnd, &client)) {
            fill(dc, client, RGB(250, 250, 250));
            fill(dc, (RECT){0, client.bottom - 40, client.right, client.bottom}, RGB(32, 153, 119));
            SetBkMode(dc, TRANSPARENT);
            SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
            static const WCHAR text[] = L"owned popup";
            TextOutW(dc, 16, 16, text, (int)(sizeof(text) / sizeof(*text)) - 1);
        }
        if (dc) EndPaint(hwnd, &paint);
        return 0;
    }
    if (msg == WM_KEYDOWN && wp == VK_ESCAPE) { DestroyWindow(hwnd); return 0; }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void open_owned_popup(HINSTANCE instance, HWND owner)
{
    static const WCHAR name[] = L"RustOS.WinUiTest.Popup";
    WNDCLASSW cls = {.lpfnWndProc = popup_proc, .hInstance = instance, .lpszClassName = name};
    const int width = 300, height = 140;
    if (!RegisterClassW(&cls)) return;
    /* A MessageBox-style dialog: managed (captioned) toplevel owned by the
     * main window. Its screen position is deliberately arbitrary: the
     * compositor, not the coordinates, decides where an owned dialog goes. */
    if (!CreateWindowExW(WS_EX_DLGMODALFRAME, name, L"owned dialog",
                         WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE, 16, 16, width, height,
                         owner, NULL, instance, NULL))
        TRACE("win ui test: popup create failed\n");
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
    open_owned_popup(instance, hwnd);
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
