/* Guest check of the Win32 pointer path below the compositor: a system-DPI-aware
 * window (as KakaoTalk's manifest makes it) receives a synthesized click through
 * SendInput -> winsrvd -> the thread queue, at the client coordinates the click
 * was aimed at. It does not exercise Wayland or uiserver. Prints one "inputprobe:"
 * line per failed check and a final PASS/FAILED line. Runs unchanged on Windows. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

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

static void put_num(char *out, unsigned *at, long long value)
{
    char tmp[24];
    unsigned n = 0;
    if (value < 0) { out[(*at)++] = '-'; value = -value; }
    do { tmp[n++] = (char)('0' + value % 10); value /= 10; } while (value);
    while (n) out[(*at)++] = tmp[--n];
}

static void put_str(char *out, unsigned *at, const char *text)
{
    while (*text) out[(*at)++] = *text++;
}

static unsigned failures;

static void report(const char *name, long long a, long long b)
{
    char line[160];
    unsigned at = 0;
    put_str(line, &at, "inputprobe: ");
    put_str(line, &at, name);
    put_str(line, &at, " ");
    put_num(line, &at, a);
    put_str(line, &at, " ");
    put_num(line, &at, b);
    line[at++] = '\n';
    line[at] = 0;
    trace(line, at);
}

static void expect(int ok, const char *name, long long a, long long b)
{
    if (ok) return;
    failures++;
    report(name, a, b);
}

static volatile LONG downs, ups;
static volatile LONG down_x = -1, down_y = -1;
static volatile LONG moves;

static LRESULT CALLBACK window_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_MOUSEMOVE:
        InterlockedIncrement(&moves);
        return 0;
    case WM_LBUTTONDOWN:
        down_x = (short)LOWORD(lp);
        down_y = (short)HIWORD(lp);
        InterlockedIncrement(&downs);
        return 0;
    case WM_LBUTTONUP:
        InterlockedIncrement(&ups);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

static void pump(DWORD ms, volatile LONG *until)
{
    DWORD start = GetTickCount();
    MSG msg;
    while (GetTickCount() - start < ms && !(until && *until)) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(5);
    }
}

static void send_mouse(int abs_x, int abs_y, DWORD flags)
{
    INPUT in = {0};
    int w = GetSystemMetrics(SM_CXVIRTUALSCREEN), h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    in.type = INPUT_MOUSE;
    in.mi.dx = w > 1 ? (LONG)(((long long)abs_x * 65535 + w / 2) / (w - 1)) : 0;
    in.mi.dy = h > 1 ? (LONG)(((long long)abs_y * 65535 + h / 2) / (h - 1)) : 0;
    in.mi.dwFlags = flags | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    SendInput(1, &in, sizeof in);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE prev, PWSTR cmdline, int show)
{
    (void)prev; (void)cmdline; (void)show;
    SetProcessDPIAware();
    const WCHAR *name = L"RustOS.WinInputProbe";
    WNDCLASSW cls = {.lpfnWndProc = window_proc, .hInstance = instance, .lpszClassName = name,
                     .hbrBackground = (HBRUSH)(COLOR_WINDOW + 1)};
    if (!RegisterClassW(&cls)) { trace("inputprobe: FAILED register\n", 28); return 1; }
    HWND hwnd = CreateWindowExW(0, name, L"win input probe", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                120, 90, 480, 320, NULL, NULL, instance, NULL);
    if (!hwnd) { trace("inputprobe: FAILED create\n", 27); return 1; }
    UpdateWindow(hwnd);
    pump(500, NULL);

    RECT client;
    GetClientRect(hwnd, &client);
    POINT want = { client.right / 3, client.bottom / 2 };
    POINT screen = want;
    ClientToScreen(hwnd, &screen);

    send_mouse(screen.x, screen.y, MOUSEEVENTF_MOVE);
    pump(300, &moves);
    POINT cursor;
    GetCursorPos(&cursor);
    expect(cursor.x == screen.x && cursor.y == screen.y, "cursor-pos", cursor.x - screen.x, cursor.y - screen.y);

    send_mouse(screen.x, screen.y, MOUSEEVENTF_LEFTDOWN);
    pump(2000, &downs);
    send_mouse(screen.x, screen.y, MOUSEEVENTF_LEFTUP);
    pump(2000, &ups);
    expect(downs == 1, "button-down-count", downs, 1);
    expect(ups == 1, "button-up-count", ups, 1);
    expect(down_x >= want.x - 2 && down_x <= want.x + 2 && down_y >= want.y - 2 && down_y <= want.y + 2,
           "client-position", down_x - want.x, down_y - want.y);

    if (failures) {
        report("FAILED screen", screen.x, screen.y);
        report("FAILED client-want", want.x, want.y);
        report("FAILED client-rect-right-bottom", client.right, client.bottom);
        report("FAILED moves-seen", moves, 0);
        report("FAILED virtual-screen", GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN));
    } else {
        report("PASS", want.x, want.y);
    }
    DestroyWindow(hwnd);
    return failures ? 1 : 0;
}
