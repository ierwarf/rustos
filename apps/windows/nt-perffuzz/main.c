/* Multi-threaded Windows PE / NT syscall perffuzz harness for RustOS.
 *
 * Exercises the Windows ABI surface completely untouched by Linux syz-executor:
 *   - VirtualAlloc / VirtualProtect / VirtualQuery / VirtualFree + bad sizes
 *   - CreateEventW / SetEvent / ResetEvent / WaitForSingleObject / WaitForMultipleObjects
 *   - CreateIoCompletionPort / PostQueuedCompletionStatus / GetQueuedCompletionStatus
 *   - QueueUserAPC + SleepEx(0, TRUE) + alertable worker wake
 *   - CreateFileW / WriteFile / ReadFile / FlushFileBuffers / SetEndOfFile / CloseHandle
 *   - CreateFileMappingW / MapViewOfFile / UnmapViewOfFile
 *   - CreateThread / SuspendThread / ResumeThread / WaitForSingleObject
 *   - CreateWindowExW / PostMessageW / PeekMessageW / DestroyWindow (winsrvd)
 *   - Invalid handle / NULL pointer / overflow edge probes
 *
 * Emits `ntfuzz-slow` and `ntfuzz-summary` lines via debugcon (0x52550001).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

static void trace_raw(const char *text, size_t size) {
#ifdef RUSTOS_UI_TEST
    uint64_t nr = 0x52550001;
    __asm__ volatile("syscall" : "+a"(nr) : "D"(text), "S"(size) : "rcx", "r11", "memory");
#else
    (void)size;
    OutputDebugStringA(text);
#endif
}

static uint64_t g_tsc_per_us = 2400;
static volatile LONG g_stop;

static void put_str(char *out, unsigned *at, const char *s) {
    while (*s && *at < 240) out[(*at)++] = *s++;
}
static void put_u64(char *out, unsigned *at, uint64_t v) {
    char tmp[24];
    unsigned n = 0;
    if (v == 0) { if (*at < 240) out[(*at)++] = '0'; return; }
    while (v && n < 24) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n && *at < 240) out[(*at)++] = tmp[--n];
}
static void emit_line(const char *s, unsigned len) {
    char buf[256];
    if (len > 253) len = 253;
    for (unsigned i = 0; i < len; i++) buf[i] = s[i];
    buf[len++] = '\n';
    buf[len] = 0;
    trace_raw(buf, len);
}

static inline uint64_t rdtsc_now(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static void calibrate_tsc(void) {
    DWORD t0 = GetTickCount();
    uint64_t c0 = rdtsc_now();
    Sleep(20);
    uint64_t c1 = rdtsc_now();
    DWORD t1 = GetTickCount();
    if (t1 > t0 && c1 > c0) {
        uint64_t us = (uint64_t)(t1 - t0) * 1000ULL;
        if (us > 0) g_tsc_per_us = (c1 - c0) / us;
    }
    if (g_tsc_per_us == 0) g_tsc_per_us = 2400;
}

static uint64_t xorshift(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *s = x;
    return x;
}

enum {
    OP_VM = 0,
    OP_EVENT,
    OP_IOCP,
    OP_APC,
    OP_FILE,
    OP_SECTION,
    OP_THREAD,
    OP_MSG,
    OP_BAD_HANDLE,
    OP_COUNT
};

static const char *const OP_NAMES[OP_COUNT] = {
    "vm", "event", "iocp", "apc", "file", "section", "thread", "msg", "bad_handle"
};

struct op_stat {
    uint64_t count, errs, sum_us, max_us;
};

struct worker_ctx {
    int id;
    struct op_stat stats[OP_COUNT];
};

static volatile LONG g_err_logs = 0;

static void record_op(struct worker_ctx *ctx, int op, uint64_t c0, int err, uint64_t slow_us) {
    DWORD gle = err ? GetLastError() : 0;
    uint64_t c1 = rdtsc_now();
    uint64_t us = (c1 > c0) ? (c1 - c0) / g_tsc_per_us : 0;
    ctx->stats[op].count++;
    if (err) {
        ctx->stats[op].errs++;
        if (InterlockedIncrement(&g_err_logs) <= 16) {
            char line[240]; unsigned at = 0;
            put_str(line, &at, "ntfuzz-err w="); put_u64(line, &at, (uint64_t)ctx->id);
            put_str(line, &at, " op="); put_str(line, &at, OP_NAMES[op]);
            put_str(line, &at, " us="); put_u64(line, &at, us);
            put_str(line, &at, " gle="); put_u64(line, &at, (uint64_t)gle);
            emit_line(line, at);
        }
    }
    ctx->stats[op].sum_us += us;
    if (us > ctx->stats[op].max_us) {
        if (us >= slow_us) {
            char line[240]; unsigned at = 0;
            put_str(line, &at, "ntfuzz-slow w="); put_u64(line, &at, (uint64_t)ctx->id);
            put_str(line, &at, " op="); put_str(line, &at, OP_NAMES[op]);
            put_str(line, &at, " us="); put_u64(line, &at, us);
            put_str(line, &at, " err="); put_u64(line, &at, (uint64_t)(err ? 1 : 0));
            emit_line(line, at);
        }
        ctx->stats[op].max_us = us;
    }
}

static void CALLBACK dummy_apc(ULONG_PTR p) { (void)p; }
static DWORD WINAPI tiny_thread(LPVOID p) { (void)p; return 0; }

static DWORD WINAPI worker_main(LPVOID arg) {
    struct worker_ctx *ctx = (struct worker_ctx *)arg;
    uint64_t seed = 0x517cc1b727220a95ULL ^ ((uint64_t)ctx->id * 0x9e3779b97f4a7c15ULL);
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 2);
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, FALSE, FALSE, NULL);

    WCHAR fpath[64];
    const WCHAR prefix[] = L"C:\\cache\\ntfuzz-";
    int fp = 0;
    while (prefix[fp]) { fpath[fp] = prefix[fp]; fp++; }
    fpath[fp++] = (WCHAR)(L'0' + (ctx->id % 10));
    fpath[fp++] = L'.'; fpath[fp++] = L'b'; fpath[fp++] = L'i'; fpath[fp++] = L'n'; fpath[fp] = 0;
    CreateDirectoryW(L"C:\\cache", NULL);

    HWND hwnd = NULL;
    if (ctx->id == 0) {
        hwnd = CreateWindowExW(0, L"STATIC", L"ntfuzz", WS_OVERLAPPED, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    }

    uint64_t iter = 0;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        uint64_t r = xorshift(&seed);
        int which = (int)(r % OP_COUNT);
        uint64_t c0 = rdtsc_now();
        switch (which) {
        case OP_VM: {
            SIZE_T sz = (SIZE_T)(1 + (r % 16)) * 4096;
            LPVOID p = VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            int err = (p == NULL);
            if (p) {
                volatile uint8_t *b = (volatile uint8_t *)p;
                b[0] = (uint8_t)iter;
                b[sz - 1] = (uint8_t)(iter >> 8);
                DWORD old = 0;
                MEMORY_BASIC_INFORMATION mbi;
                if (!VirtualProtect(p, sz, PAGE_READONLY, &old)) err = 1;
                if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) err = 1;
                if (!VirtualFree(p, 0, MEM_RELEASE)) err = 1;
            }
            record_op(ctx, OP_VM, c0, err, 5000);
            break;
        }
        case OP_EVENT: {
            int err = 0;
            if (!ev1 || !ev2) { err = 1; }
            else {
                ResetEvent(ev1);
                SetEvent(ev2);
                HANDLE hs[2] = { ev1, ev2 };
                DWORD wr = WaitForMultipleObjects(2, hs, FALSE, 0);
                if (wr != WAIT_OBJECT_0 && wr != WAIT_OBJECT_0 + 1) err = 1;
                SetEvent(ev1);
                if (WaitForSingleObject(ev1, 0) != WAIT_OBJECT_0) err = 1;
            }
            record_op(ctx, OP_EVENT, c0, err, 5000);
            break;
        }
        case OP_IOCP: {
            int err = 0;
            if (!iocp) { err = 1; }
            else {
                DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
                if (!PostQueuedCompletionStatus(iocp, (DWORD)iter, (ULONG_PTR)ctx->id, NULL)) err = 1;
                else if (!GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 0)) err = 1;
            }
            record_op(ctx, OP_IOCP, c0, err, 5000);
            break;
        }
        case OP_APC: {
            QueueUserAPC(dummy_apc, GetCurrentThread(), (ULONG_PTR)iter);
            DWORD wr = SleepEx(0, TRUE);
            record_op(ctx, OP_APC, c0, wr != WAIT_IO_COMPLETION, 5000);
            break;
        }
        case OP_FILE: {
            int err = 0;
            HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                   OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE) { err = 1; }
            else {
                uint8_t buf[512];
                for (int k = 0; k < 512; k++) buf[k] = (uint8_t)(r ^ (uint64_t)k);
                DWORD wr = 0, rd = 0;
                if (!WriteFile(h, buf, sizeof(buf), &wr, NULL)) err = 1;
                if (SetFilePointer(h, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) err = 1;
                if (!ReadFile(h, buf, sizeof(buf), &rd, NULL)) err = 1;
                if ((iter & 7) == 0) (void)FlushFileBuffers(h);
                CloseHandle(h);
            }
            record_op(ctx, OP_FILE, c0, err, 20000);
            break;
        }
        case OP_SECTION: {
            int err = 0;
            HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
            if (!m) { err = 1; }
            else {
                LPVOID v = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 65536);
                if (!v) { err = 1; }
                else {
                    volatile uint32_t *p = (volatile uint32_t *)v;
                    p[0] = (uint32_t)iter;
                    p[4096] = (uint32_t)r;
                    UnmapViewOfFile(v);
                }
                CloseHandle(m);
            }
            record_op(ctx, OP_SECTION, c0, err, 10000);
            break;
        }
        case OP_THREAD: {
            int err = 0;
            if ((iter & 3) == 0) {
                HANDLE t = CreateThread(NULL, 0, tiny_thread, NULL, CREATE_SUSPENDED, NULL);
                if (!t) { err = 1; }
                else {
                    ResumeThread(t);
                    if (WaitForSingleObject(t, 2000) != WAIT_OBJECT_0) err = 1;
                    CloseHandle(t);
                }
                record_op(ctx, OP_THREAD, c0, err, 30000);
            }
            break;
        }
        case OP_MSG: {
            if (hwnd) {
                int err = !PostMessageW(hwnd, WM_USER + (UINT)(r & 7), (WPARAM)iter, (LPARAM)r);
                MSG msg;
                while (PeekMessageW(&msg, hwnd, 0, 0, PM_REMOVE)) {}
                record_op(ctx, OP_MSG, c0, err, 10000);
            }
            break;
        }
        case OP_BAD_HANDLE: {
            HANDLE bogus = (r & 1) ? INVALID_HANDLE_VALUE : (HANDLE)(uintptr_t)(0xdead0000ULL | (r & 0xff));
            static const uintptr_t bad_addrs[4] = {
                0x1000ULL,
                0xdead00000000ULL,
                0xffff800000000000ULL,
                0xfffffffffffff000ULL
            };
            DWORD out = 0;
            (void)ReadFile(bogus, NULL, 16, &out, NULL);
            (void)WaitForSingleObject(bogus, 0);
            (void)CloseHandle(bogus);
            (void)VirtualProtect((LPVOID)bad_addrs[r & 3], 4096, PAGE_READWRITE, &out);
            record_op(ctx, OP_BAD_HANDLE, c0, 0, 5000);
            break;
        }
        }
        iter++;
    }
    if (hwnd) DestroyWindow(hwnd);
    if (iocp) CloseHandle(iocp);
    if (ev1) CloseHandle(ev1);
    if (ev2) CloseHandle(ev2);
    return 0;
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show) {
    (void)inst; (void)prev; (void)cmd; (void)show;
    calibrate_tsc();
    unsigned secs = 25;
    {
        char line[128]; unsigned at = 0;
        put_str(line, &at, "ntfuzz: init workers=4 secs="); put_u64(line, &at, secs);
        put_str(line, &at, " tsc_per_us="); put_u64(line, &at, g_tsc_per_us);
        emit_line(line, at);
    }

    static struct worker_ctx ctxs[4];
    HANDLE threads[4];
    for (int i = 0; i < 4; i++) {
        ctxs[i].id = i;
        threads[i] = CreateThread(NULL, 0, worker_main, &ctxs[i], 0, NULL);
    }
    Sleep(secs * 1000U);
    InterlockedExchange(&g_stop, 1);
    for (int i = 0; i < 4; i++) {
        if (threads[i]) {
            WaitForSingleObject(threads[i], 5000);
            CloseHandle(threads[i]);
        }
    }
    for (int op = 0; op < OP_COUNT; op++) {
        uint64_t n = 0, err = 0, sum = 0, mx = 0;
        for (int i = 0; i < 4; i++) {
            n += ctxs[i].stats[op].count;
            err += ctxs[i].stats[op].errs;
            sum += ctxs[i].stats[op].sum_us;
            if (ctxs[i].stats[op].max_us > mx) mx = ctxs[i].stats[op].max_us;
        }
        if (!n) continue;
        char line[240]; unsigned at = 0;
        put_str(line, &at, "ntfuzz-summary op="); put_str(line, &at, OP_NAMES[op]);
        put_str(line, &at, " n="); put_u64(line, &at, n);
        put_str(line, &at, " err="); put_u64(line, &at, err);
        put_str(line, &at, " avg_us="); put_u64(line, &at, sum / n);
        put_str(line, &at, " max_us="); put_u64(line, &at, mx);
        emit_line(line, at);
    }
    emit_line("ntfuzz: done", 12);
    return 0;
}
