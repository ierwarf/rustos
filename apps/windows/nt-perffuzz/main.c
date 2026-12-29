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
#include <winsock2.h>
#include <ws2tcpip.h>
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
    OP_MUTANT_SEM,
    OP_TIMER,
    OP_REG,
    OP_ATOM,
    OP_FILE_LOCK,
    OP_SUSPEND,
    OP_WIN_STATE,
    OP_CLIPBOARD,
    OP_DUP_HANDLE,
    OP_WAIT_MULTI,
    OP_TLS_VMQUERY,
    OP_APC_BURST,
    OP_SECTION_MULTI,
    OP_PIPE,
    OP_DIR_NOTIFY,
    OP_WINSOCK,
    OP_BAD_HANDLE,
    OP_COUNT
};

static const char *const OP_NAMES[OP_COUNT] = {
    "vm", "event", "iocp", "apc", "file", "section", "thread", "msg",
    "mutant_sem", "timer", "reg", "atom", "file_lock", "suspend",
    "win_state", "clipboard", "dup_handle", "wait_multi", "tls_vmquery",
    "apc_burst", "section_multi", "pipe", "dir_notify", "winsock", "bad_handle"
};

struct op_stat {
    uint64_t count, errs, sum_us, max_us;
};

struct worker_ctx {
    int id;
    struct op_stat stats[OP_COUNT];
};

static volatile LONG g_err_logs[OP_COUNT];

static void record_op_code(struct worker_ctx *ctx, int op, uint64_t c0, int err, DWORD code, uint64_t slow_us) {
    uint64_t c1 = rdtsc_now();
    uint64_t us = (c1 > c0) ? (c1 - c0) / g_tsc_per_us : 0;
    ctx->stats[op].count++;
    if (err) {
        ctx->stats[op].errs++;
        if (InterlockedIncrement(&g_err_logs[op]) <= 4) {
            char line[240]; unsigned at = 0;
            put_str(line, &at, "ntfuzz-err w="); put_u64(line, &at, (uint64_t)ctx->id);
            put_str(line, &at, " op="); put_str(line, &at, OP_NAMES[op]);
            put_str(line, &at, " us="); put_u64(line, &at, us);
            put_str(line, &at, " code="); put_u64(line, &at, (uint64_t)code);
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

static void record_op(struct worker_ctx *ctx, int op, uint64_t c0, int err, uint64_t slow_us) {
    record_op_code(ctx, op, c0, err, err ? GetLastError() : 0, slow_us);
}

static void CALLBACK dummy_apc(ULONG_PTR p) { (void)p; }
static void CALLBACK count_apc(ULONG_PTR p) {
    LONG *cnt = (LONG *)p;
    if (cnt) InterlockedIncrement(cnt);
}
static DWORD WINAPI tiny_thread(LPVOID p) { (void)p; return 0; }
static volatile LONG g_wsa_ready;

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
        case OP_MUTANT_SEM: {
            int err = 0;
            HANDLE mx = CreateMutexW(NULL, FALSE, NULL);
            HANDLE sm = CreateSemaphoreW(NULL, 1, 4, NULL);
            if (!mx || !sm) { err = 1; }
            else {
                if (WaitForSingleObject(mx, 0) != WAIT_OBJECT_0) err = 1;
                if (!ReleaseMutex(mx)) err = 1;
                if (WaitForSingleObject(sm, 0) != WAIT_OBJECT_0) err = 1;
                if (!ReleaseSemaphore(sm, 1, NULL)) err = 1;
            }
            if (mx) CloseHandle(mx);
            if (sm) CloseHandle(sm);
            record_op(ctx, OP_MUTANT_SEM, c0, err, 5000);
            break;
        }
        case OP_TIMER: {
            int err = 0;
            HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
            if (!tm) { err = 1; }
            else {
                LARGE_INTEGER due;
                due.QuadPart = -100000LL;
                if (!SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE)) err = 1;
                if (!CancelWaitableTimer(tm)) err = 1;
                CloseHandle(tm);
            }
            record_op(ctx, OP_TIMER, c0, err, 5000);
            break;
        }
        case OP_REG: {
            HKEY key = NULL;
            WCHAR vname[4] = { L'v', (WCHAR)(L'0' + (ctx->id % 10)), 0, 0 };
            LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\ntfuzz", 0, NULL, 0,
                                      KEY_READ | KEY_WRITE, NULL, &key, NULL);
            int err = (rc != ERROR_SUCCESS || !key);
            DWORD err_code = (DWORD)rc;
            if (!err) {
                DWORD val = (DWORD)iter, got = 0, sz = sizeof(got), type = 0;
                LONG s = RegSetValueExW(key, vname, 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
                if (s != ERROR_SUCCESS) { err = 1; err_code = (DWORD)s; }
                LONG q = RegQueryValueExW(key, vname, NULL, &type, (BYTE *)&got, &sz);
                if (q != ERROR_SUCCESS && !err) { err = 1; err_code = (DWORD)q; }
                (void)RegDeleteValueW(key, vname);
                RegCloseKey(key);
            }
            record_op_code(ctx, OP_REG, c0, err, err_code, 15000);
            break;
        }
        case OP_ATOM: {
            WCHAR name[32] = L"ntfuzz_atom_0";
            name[12] = (WCHAR)(L'0' + (ctx->id % 10));
            ATOM a = GlobalAddAtomW(name);
            int err = (a == 0);
            if (a) {
                if (GlobalFindAtomW(name) == 0) err = 1;
                (void)GlobalDeleteAtom(a);
            }
            record_op(ctx, OP_ATOM, c0, err, 5000);
            break;
        }
        case OP_FILE_LOCK: {
            int err = 0;
            HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                   OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE) { err = 1; }
            else {
                if (LockFile(h, 0, 0, 64, 0)) {
                    (void)UnlockFile(h, 0, 0, 64, 0);
                }
                CloseHandle(h);
            }
            WIN32_FIND_DATAW fd;
            HANDLE fh = FindFirstFileW(L"C:\\cache\\ntfuzz-*.bin", &fd);
            if (fh != INVALID_HANDLE_VALUE) {
                (void)FindNextFileW(fh, &fd);
                FindClose(fh);
            }
            record_op(ctx, OP_FILE_LOCK, c0, err, 20000);
            break;
        }
        case OP_SUSPEND: {
            int err = 0;
            DWORD err_code = 0;
            if ((iter & 7) == 0) {
                HANDLE t = CreateThread(NULL, 0, tiny_thread, NULL, CREATE_SUSPENDED, NULL);
                if (!t) { err = 1; err_code = GetLastError(); }
                else {
                    CONTEXT ctx_reg;
                    memset(&ctx_reg, 0, sizeof(ctx_reg));
                    ctx_reg.ContextFlags = CONTEXT_CONTROL;
                    (void)SuspendThread(t);
                    (void)GetThreadContext(t, &ctx_reg);
                    (void)ResumeThread(t);
                    (void)ResumeThread(t);
                    DWORD wr = WaitForSingleObject(t, 2000);
                    if (wr != WAIT_OBJECT_0) { err = 1; err_code = (wr == WAIT_FAILED) ? GetLastError() : wr; }
                    CloseHandle(t);
                }
                record_op_code(ctx, OP_SUSPEND, c0, err, err_code, 30000);
            }
            break;
        }
        case OP_WIN_STATE: {
            if (hwnd) {
                WCHAR buf[32];
                (void)SetWindowTextW(hwnd, (r & 1) ? L"ntfuzz-a" : L"ntfuzz-b");
                (void)GetWindowTextW(hwnd, buf, 32);
                (void)SetWindowPos(hwnd, NULL, (int)(r & 31), (int)((r >> 8) & 31),
                                   64 + (int)(r & 63), 64 + (int)((r >> 8) & 63),
                                   SWP_NOZORDER | SWP_NOACTIVATE);
                (void)SetPropW(hwnd, L"ntf", (HANDLE)(uintptr_t)(iter | 1));
                (void)GetPropW(hwnd, L"ntf");
                (void)RemovePropW(hwnd, L"ntf");
                (void)SendMessageW(hwnd, WM_NULL, 0, 0);
                (void)RedrawWindow(hwnd, NULL, NULL, RDW_INVALIDATE);
                record_op(ctx, OP_WIN_STATE, c0, 0, 15000);
            }
            break;
        }
        case OP_CLIPBOARD: {
            if (hwnd && OpenClipboard(hwnd)) {
                (void)EmptyClipboard();
                (void)CloseClipboard();
                record_op(ctx, OP_CLIPBOARD, c0, 0, 10000);
            }
            break;
        }
        case OP_DUP_HANDLE: {
            int err = 0;
            DWORD err_code = 0;
            HANDLE src = CreateEventW(NULL, TRUE, FALSE, NULL);
            if (!src) { err = 1; err_code = GetLastError(); }
            else {
                HANDLE dup_same = NULL, dup_mod = NULL, dup_moved = NULL;
                if (!DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &dup_same, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                    err = 1; err_code = GetLastError();
                }
                if (!DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &dup_mod, EVENT_MODIFY_STATE, FALSE, 0)) {
                    err = 1; err_code = GetLastError();
                }
                if (dup_mod) {
                    (void)SetEvent(dup_mod);
                    CloseHandle(dup_mod);
                }
                if (dup_same) {
                    if (WaitForSingleObject(dup_same, 0) != WAIT_OBJECT_0) { err = 1; err_code = GetLastError(); }
                    CloseHandle(dup_same);
                }
                if (!DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &dup_moved, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE)) {
                    err = 1; err_code = GetLastError();
                    CloseHandle(src);
                } else if (dup_moved) {
                    CloseHandle(dup_moved);
                }
            }
            record_op_code(ctx, OP_DUP_HANDLE, c0, err, err_code, 10000);
            break;
        }
        case OP_WAIT_MULTI: {
            int err = 0;
            DWORD err_code = 0;
            HANDLE hs[4];
            int ok = 1;
            for (int i = 0; i < 4; i++) {
                hs[i] = CreateEventW(NULL, TRUE, (i == 3) || ((r & 1) != 0), NULL);
                if (!hs[i]) { ok = 0; err = 1; err_code = GetLastError(); }
            }
            if (ok) {
                DWORD wr = WaitForMultipleObjects(4, hs, (r & 1) != 0, 0);
                if (wr == WAIT_FAILED || wr == WAIT_TIMEOUT) { err = 1; err_code = (wr == WAIT_FAILED) ? GetLastError() : wr; }
                HANDLE dup_hs[2] = { hs[0], hs[0] };
                (void)WaitForMultipleObjects(2, dup_hs, TRUE, 0); /* duplicate handle validation path */
            }
            for (int i = 0; i < 4; i++) {
                if (hs[i]) CloseHandle(hs[i]);
            }
            record_op_code(ctx, OP_WAIT_MULTI, c0, err, err_code, 10000);
            break;
        }
        case OP_TLS_VMQUERY: {
            int err = 0;
            DWORD err_code = 0;
            DWORD tls = TlsAlloc();
            if (tls == TLS_OUT_OF_INDEXES) { err = 1; err_code = GetLastError(); }
            else {
                LPVOID marker = (LPVOID)(uintptr_t)(0x10000ULL | (iter & 0xfffULL));
                if (!TlsSetValue(tls, marker) || TlsGetValue(tls) != marker) { err = 1; err_code = GetLastError(); }
                if (!TlsFree(tls)) { err = 1; err_code = GetLastError(); }
            }
            LPVOID region = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
            if (!region) { err = 1; err_code = GetLastError(); }
            else {
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQuery(region, &mbi, sizeof(mbi)) == 0) { err = 1; err_code = GetLastError(); }
                LPVOID committed = VirtualAlloc(region, 8192, MEM_COMMIT, PAGE_READWRITE);
                if (!committed) { err = 1; err_code = GetLastError(); }
                else {
                    ((volatile uint8_t *)committed)[0] = (uint8_t)iter;
                    if (VirtualQuery(committed, &mbi, sizeof(mbi)) == 0) { err = 1; err_code = GetLastError(); }
                    (void)VirtualFree(committed, 4096, MEM_DECOMMIT);
                }
                if (!VirtualFree(region, 0, MEM_RELEASE)) { err = 1; err_code = GetLastError(); }
            }
            record_op_code(ctx, OP_TLS_VMQUERY, c0, err, err_code, 10000);
            break;
        }
        case OP_APC_BURST: {
            LONG fired = 0;
            int queued = 0;
            for (int k = 0; k < 8; k++) {
                if (QueueUserAPC(count_apc, GetCurrentThread(), (ULONG_PTR)&fired)) queued++;
            }
            for (int round = 0; round < 8 && fired < queued; round++) {
                if (SleepEx(0, TRUE) != WAIT_IO_COMPLETION) break;
            }
            record_op_code(ctx, OP_APC_BURST, c0, queued != 8 || fired != 8, (DWORD)fired, 10000);
            break;
        }
        case OP_SECTION_MULTI: {
            int err = 0;
            DWORD err_code = 0;
            HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 131072, NULL);
            if (!m) { err = 1; err_code = GetLastError(); }
            else {
                LPVOID v1 = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 65536);
                LPVOID v2 = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 65536, 65536);
                LPVOID v3 = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 65536);
                if (!v1 || !v2 || !v3) {
                    err = 1; err_code = GetLastError();
                } else {
                    uint32_t tag = (uint32_t)(iter ^ r ^ 0xa5a55a5aU);
                    ((volatile uint32_t *)v1)[0] = tag;
                    ((volatile uint32_t *)v2)[0] = ~tag;
                    if (((volatile uint32_t *)v3)[0] != tag) { err = 1; err_code = ERROR_INVALID_DATA; }
                }
                if (v3) UnmapViewOfFile(v3);
                if (v2) UnmapViewOfFile(v2);
                if (v1) UnmapViewOfFile(v1);
                CloseHandle(m);
            }
            record_op_code(ctx, OP_SECTION_MULTI, c0, err, err_code, 10000);
            break;
        }
        case OP_PIPE: {
            int err = 0;
            DWORD err_code = 0;
            HANDLE rh = NULL, wh = NULL;
            if (!CreatePipe(&rh, &wh, NULL, 4096)) {
                err = 1; err_code = GetLastError();
            } else {
                uint32_t msg = (uint32_t)(iter ^ r ^ 0x13572468U), got = 0;
                DWORD wr = 0, rd = 0, avail = 0;
                if (!WriteFile(wh, &msg, sizeof(msg), &wr, NULL) || wr != sizeof(msg)) {
                    err = 1; err_code = GetLastError();
                } else if (!PeekNamedPipe(rh, NULL, 0, NULL, &avail, NULL)) {
                    err = 1; err_code = GetLastError();
                } else if (!ReadFile(rh, &got, sizeof(got), &rd, NULL) || rd != sizeof(got) || got != msg) {
                    err = 1; err_code = (got != msg) ? ERROR_INVALID_DATA : GetLastError();
                }
                CloseHandle(rh);
                CloseHandle(wh);
            }
            record_op_code(ctx, OP_PIPE, c0, err, err_code, 10000);
            break;
        }
        case OP_DIR_NOTIFY: {
            int err = 0;
            DWORD err_code = 0;
            if ((iter & 7) == 0) {
                HANDLE nh = FindFirstChangeNotificationW(
                    L"C:\\cache", FALSE,
                    FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE);
                if (nh == INVALID_HANDLE_VALUE) {
                    err = 1; err_code = GetLastError();
                } else {
                    WCHAR tpath[64] = L"C:\\cache\\dn-0.tmp";
                    tpath[12] = (WCHAR)(L'0' + (ctx->id % 10));
                    HANDLE tf = CreateFileW(tpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (tf != INVALID_HANDLE_VALUE) {
                        DWORD wr = 0;
                        uint32_t v = (uint32_t)iter;
                        (void)WriteFile(tf, &v, sizeof(v), &wr, NULL);
                        CloseHandle(tf);
                    }
                    (void)WaitForSingleObject(nh, 10);
                    (void)FindNextChangeNotification(nh);
                    (void)DeleteFileW(tpath);
                    if (!FindCloseChangeNotification(nh)) {
                        err = 1; err_code = GetLastError();
                    }
                }
                record_op_code(ctx, OP_DIR_NOTIFY, c0, err, err_code, 30000);
            }
            break;
        }
        case OP_WINSOCK: {
            if (!g_wsa_ready) break;
            int err = 0;
            DWORD err_code = 0;
            if ((iter & 1) == 0) {
                SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                if (s1 == INVALID_SOCKET || s2 == INVALID_SOCKET) {
                    err = 1; err_code = (DWORD)WSAGetLastError();
                } else {
                    struct sockaddr_in addr;
                    memset(&addr, 0, sizeof(addr));
                    addr.sin_family = AF_INET;
                    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    addr.sin_port = 0;
                    int alen = (int)sizeof(addr);
                    if (bind(s1, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
                        getsockname(s1, (struct sockaddr *)&addr, &alen) != 0) {
                        err = 1; err_code = (DWORD)WSAGetLastError();
                    } else {
                        u_long nb = 1;
                        (void)ioctlsocket(s1, FIONBIO, &nb);
                        uint32_t payload = (uint32_t)(iter ^ r ^ 0x5aa5f00dU), got = 0;
                        if (sendto(s2, (const char *)&payload, (int)sizeof(payload), 0,
                                   (struct sockaddr *)&addr, sizeof(addr)) != (int)sizeof(payload)) {
                            err = 1; err_code = (DWORD)WSAGetLastError();
                        } else {
                            fd_set rfds;
                            struct timeval tv = { 0, 50000 };
                            FD_ZERO(&rfds);
                            FD_SET(s1, &rfds);
                            if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
                                err = 1; err_code = (DWORD)WSAGetLastError();
                            } else {
                                int n = recvfrom(s1, (char *)&got, (int)sizeof(got), 0, NULL, NULL);
                                if (n != (int)sizeof(got) || got != payload) {
                                    err = 1; err_code = (got != payload) ? ERROR_INVALID_DATA : (DWORD)WSAGetLastError();
                                }
                            }
                        }
                    }
                }
                if (s1 != INVALID_SOCKET) closesocket(s1);
                if (s2 != INVALID_SOCKET) closesocket(s2);
            } else {
                SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                SOCKET as = INVALID_SOCKET;
                if (ls == INVALID_SOCKET || cs == INVALID_SOCKET) {
                    err = 1; err_code = (DWORD)WSAGetLastError();
                } else {
                    struct sockaddr_in addr;
                    memset(&addr, 0, sizeof(addr));
                    addr.sin_family = AF_INET;
                    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    addr.sin_port = 0;
                    int alen = (int)sizeof(addr);
                    u_long nb = 1;
                    if (bind(ls, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
                        listen(ls, 2) != 0 ||
                        getsockname(ls, (struct sockaddr *)&addr, &alen) != 0) {
                        err = 1; err_code = (DWORD)WSAGetLastError();
                    } else {
                        (void)ioctlsocket(ls, FIONBIO, &nb);
                        (void)ioctlsocket(cs, FIONBIO, &nb);
                        (void)connect(cs, (struct sockaddr *)&addr, sizeof(addr));
                        fd_set rfds;
                        struct timeval tv = { 0, 50000 };
                        FD_ZERO(&rfds);
                        FD_SET(ls, &rfds);
                        if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
                            err = 1; err_code = (DWORD)WSAGetLastError();
                        } else {
                            as = accept(ls, NULL, NULL);
                            if (as == INVALID_SOCKET) {
                                err = 1; err_code = (DWORD)WSAGetLastError();
                            } else {
                                uint32_t payload = (uint32_t)(iter ^ r ^ 0xdeadbeefU), got = 0;
                                (void)send(cs, (const char *)&payload, (int)sizeof(payload), 0);
                                FD_ZERO(&rfds);
                                FD_SET(as, &rfds);
                                struct timeval tv2 = { 0, 50000 };
                                if (select(0, &rfds, NULL, NULL, &tv2) <= 0 ||
                                    recv(as, (char *)&got, (int)sizeof(got), 0) != (int)sizeof(got) ||
                                    got != payload) {
                                    err = 1; err_code = (got != payload) ? ERROR_INVALID_DATA : (DWORD)WSAGetLastError();
                                }
                            }
                        }
                    }
                }
                if (as != INVALID_SOCKET) closesocket(as);
                if (cs != INVALID_SOCKET) closesocket(cs);
                if (ls != INVALID_SOCKET) closesocket(ls);
            }
            record_op_code(ctx, OP_WINSOCK, c0, err, err_code, 20000);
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
            HANDLE dup = NULL;
            (void)ReadFile(bogus, NULL, 16, &out, NULL);
            (void)WaitForSingleObject(bogus, 0);
            (void)DuplicateHandle(GetCurrentProcess(), bogus, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
            (void)DeviceIoControl(bogus, 0x00012000, NULL, 0, NULL, 0, &out, NULL);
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
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        InterlockedExchange(&g_wsa_ready, 1);
    } else {
        emit_line("ntfuzz: WSAStartup failed", 25);
    }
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
    if (g_wsa_ready) WSACleanup();
    emit_line("ntfuzz: done", 12);
    return 0;
}
