/* Win32 wait/wake and creation latency probe: timer precision (Sleep, timed
 * waits, waitable timers), event and condition-variable round trips between
 * threads, event round trips between processes, thread and process creation,
 * and small file I/O. None of these Win32 paths is timed by any other RustOS
 * bench. The same executable runs under Wine on a Linux host (built without
 * RUSTOS_UI_TEST it writes to stdout) for comparison.
 *
 * One line per case:
 *   winlat: case=<name> n=<samples> p50_ns= p90_ns= p99_ns= max_ns= mean_ns= [extra]
 * a failed case prints `winlat: case=<name> FAIL stage=<stage> err=<GetLastError>`
 * and the run continues; the run ends with `winlat: done cases=N failed=M`.
 * Timer cases report the overshoot past the requested instant. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

#define MAX_SAMPLES 20000
#define WARMUP 300
#define PINGPONG 3000

static unsigned cases_run, cases_failed;
static uint64_t samples[MAX_SAMPLES];
static uint64_t qpc_freq;

static void emit(const char *text, unsigned size)
{
#ifdef RUSTOS_UI_TEST
    uint64_t nr = 0x52550001;
    __asm__ volatile("syscall" : "+a"(nr) : "D"(text), "S"((uint64_t)size) : "rcx", "r11", "memory");
#else
    DWORD written;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, size, &written, NULL);
#endif
}

struct line {
    char text[320];
    unsigned at;
};

static void put_str(struct line *l, const char *s)
{
    while (*s && l->at < sizeof(l->text) - 2) l->text[l->at++] = *s++;
}

static void put_u64(struct line *l, uint64_t value)
{
    char digits[24];
    int n = 0;
    do { digits[n++] = (char)('0' + value % 10); value /= 10; } while (value);
    while (n && l->at < sizeof(l->text) - 2) l->text[l->at++] = digits[--n];
}

static void put_kv(struct line *l, const char *key, uint64_t value)
{
    put_str(l, " ");
    put_str(l, key);
    put_str(l, "=");
    put_u64(l, value);
}

static void finish(struct line *l)
{
    l->text[l->at++] = '\n';
    emit(l->text, l->at);
}

static uint64_t now_ns(void)
{
    LARGE_INTEGER count;
    QueryPerformanceCounter(&count);
    return (uint64_t)((unsigned __int128)count.QuadPart * 1000000000u / qpc_freq);
}

static void fail(const char *name, const char *stage)
{
    struct line l = { .at = 0 };
    DWORD err = GetLastError();
    cases_failed++;
    put_str(&l, "winlat: case=");
    put_str(&l, name);
    put_str(&l, " FAIL stage=");
    put_str(&l, stage);
    put_kv(&l, "err", err);
    finish(&l);
}

/* A case that hangs is ended by a watchdog thread, as in waitprobe:
 * `winlat: case=<name> FAIL stage=watchdog` and exit code 3. */
#define WATCHDOG_NS (30ull * 1000000000ull)
static const char *volatile current_case;
static volatile uint64_t case_started_ns;

static void begin(const char *name)
{
    cases_run++;
    current_case = name;
    case_started_ns = now_ns();
}

static DWORD WINAPI watchdog(LPVOID arg)
{
    (void)arg;
    for (;;) {
        Sleep(1000);
        const char *name = current_case;
        if (name && now_ns() - case_started_ns > WATCHDOG_NS) {
            struct line l = { .at = 0 };
            put_str(&l, "winlat: case=");
            put_str(&l, name);
            put_str(&l, " FAIL stage=watchdog after_s=30");
            finish(&l);
            ExitProcess(3);
        }
    }
}

/* One line per iteration slower than 50 ms, so a stall shows which call. */
static void note_slow(const char *name, int i, const char *stage, uint64_t ns)
{
    if (ns < 50000000u) return;
    struct line l = { .at = 0 };
    put_str(&l, "winlat: slow case=");
    put_str(&l, name);
    put_kv(&l, "i", (uint64_t)i);
    put_str(&l, " stage=");
    put_str(&l, stage);
    put_kv(&l, "ms", ns / 1000000u);
    finish(&l);
}

static void sort(uint64_t *v, int n)
{
    /* Shell sort: no CRT qsort dependency. */
    for (int gap = n / 2; gap > 0; gap /= 2)
        for (int i = gap; i < n; i++) {
            uint64_t x = v[i];
            int j = i;
            for (; j >= gap && v[j - gap] > x; j -= gap) v[j] = v[j - gap];
            v[j] = x;
        }
}

static void report(const char *name, int n, const char *extra_key, uint64_t extra)
{
    uint64_t sum = 0;
    for (int i = 0; i < n; i++) sum += samples[i];
    sort(samples, n);
    struct line l = { .at = 0 };
    put_str(&l, "winlat: case=");
    put_str(&l, name);
    put_kv(&l, "n", (uint64_t)n);
    put_kv(&l, "p50_ns", samples[n / 2]);
    put_kv(&l, "p90_ns", samples[(n * 90) / 100]);
    put_kv(&l, "p99_ns", samples[(n * 99) / 100]);
    put_kv(&l, "max_ns", samples[n - 1]);
    put_kv(&l, "mean_ns", sum / (uint64_t)n);
    if (extra_key) put_kv(&l, extra_key, extra);
    finish(&l);
}

/* ---- timers ------------------------------------------------------------- */

static void case_qpc(void)
{
    begin("qpc");
    const int n = 20000;
    uint64_t prev = now_ns();
    for (int i = 0; i < n; i++) {
        uint64_t t = now_ns();
        samples[i] = t - prev;
        prev = t;
    }
    report("qpc", n, NULL, 0);
}

static void case_sleep(const char *name, DWORD ms, int n)
{
    begin(name);
    uint64_t req = (uint64_t)ms * 1000000u, early = 0;
    for (int i = 0; i < n; i++) {
        uint64_t t0 = now_ns();
        Sleep(ms);
        uint64_t took = now_ns() - t0;
        if (took < req) { early++; samples[i] = 0; } else samples[i] = took - req;
    }
    report(name, n, "early", early);
}

static void case_wait_timeout(void)
{
    const char *name = "wait_event_timeout_1ms";
    begin(name);
    HANDLE event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!event) { fail(name, "CreateEvent"); return; }
    const int n = 300;
    uint64_t early = 0;
    for (int i = 0; i < n; i++) {
        uint64_t t0 = now_ns();
        if (WaitForSingleObject(event, 1) != WAIT_TIMEOUT) { fail(name, "wait"); CloseHandle(event); return; }
        uint64_t took = now_ns() - t0;
        if (took < 1000000u) { early++; samples[i] = 0; } else samples[i] = took - 1000000u;
    }
    CloseHandle(event);
    report(name, n, "early", early);
}

/* Periodic 1 ms waitable timer: lateness past each period boundary. */
static void case_waitable_timer(void)
{
    const char *name = "waitable_timer_periodic_1ms";
    begin(name);
    HANDLE timer = CreateWaitableTimerW(NULL, FALSE, NULL);
    if (!timer) { fail(name, "CreateWaitableTimer"); return; }
    LARGE_INTEGER due;
    due.QuadPart = -10000; /* 1 ms, relative, in 100 ns units */
    uint64_t start = now_ns();
    if (!SetWaitableTimer(timer, &due, 1, NULL, NULL, FALSE)) { fail(name, "SetWaitableTimer"); CloseHandle(timer); return; }
    const int n = 500;
    uint64_t missed = 0, expected = start;
    for (int i = 0; i < n; i++) {
        if (WaitForSingleObject(timer, 5000) != WAIT_OBJECT_0) { fail(name, "wait"); CloseHandle(timer); return; }
        uint64_t t = now_ns();
        expected += 1000000u;
        if (t >= expected + 1000000u) {
            /* Whole periods elapsed without a wake: a coalesced expiry. */
            uint64_t skipped = (t - expected) / 1000000u;
            missed += skipped;
            expected += skipped * 1000000u;
        }
        samples[i] = t >= expected ? t - expected : 0;
    }
    CancelWaitableTimer(timer);
    CloseHandle(timer);
    report(name, n, "missed", missed);
}

/* ---- thread wakeups ----------------------------------------------------- */

static HANDLE ping, pong;
static volatile LONG quit;

static DWORD WINAPI event_worker(LPVOID arg)
{
    (void)arg;
    for (;;) {
        if (WaitForSingleObject(ping, INFINITE) != WAIT_OBJECT_0) return 1;
        if (quit) return 0;
        SetEvent(pong);
    }
}

static void case_event_pingpong(void)
{
    const char *name = "event_pingpong_threads";
    begin(name);
    quit = 0;
    ping = CreateEventW(NULL, FALSE, FALSE, NULL);
    pong = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE thread = ping && pong ? CreateThread(NULL, 0, event_worker, NULL, 0, NULL) : NULL;
    if (!thread) { fail(name, "setup"); return; }
    for (int i = 0; i < WARMUP + PINGPONG; i++) {
        uint64_t t0 = now_ns();
        SetEvent(ping);
        if (WaitForSingleObject(pong, 10000) != WAIT_OBJECT_0) { fail(name, "wait"); return; }
        if (i >= WARMUP) samples[i - WARMUP] = now_ns() - t0;
    }
    quit = 1;
    SetEvent(ping);
    WaitForSingleObject(thread, 10000);
    CloseHandle(thread);
    CloseHandle(ping);
    CloseHandle(pong);
    report(name, PINGPONG, NULL, 0);
}

static SRWLOCK cv_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
static int cv_turn;

static DWORD WINAPI condvar_worker(LPVOID arg)
{
    (void)arg;
    AcquireSRWLockExclusive(&cv_lock);
    for (;;) {
        while (cv_turn == 0) SleepConditionVariableSRW(&cv, &cv_lock, INFINITE, 0);
        if (cv_turn == 2) break;
        cv_turn = 0;
        WakeAllConditionVariable(&cv);
    }
    ReleaseSRWLockExclusive(&cv_lock);
    return 0;
}

static void case_condvar_pingpong(void)
{
    const char *name = "srw_condvar_pingpong_threads";
    begin(name);
    cv_turn = 0;
    HANDLE thread = CreateThread(NULL, 0, condvar_worker, NULL, 0, NULL);
    if (!thread) { fail(name, "CreateThread"); return; }
    for (int i = 0; i < WARMUP + PINGPONG; i++) {
        uint64_t t0 = now_ns();
        AcquireSRWLockExclusive(&cv_lock);
        cv_turn = 1;
        WakeAllConditionVariable(&cv);
        while (cv_turn != 0) {
            if (!SleepConditionVariableSRW(&cv, &cv_lock, 10000, 0)) {
                ReleaseSRWLockExclusive(&cv_lock);
                fail(name, "wait");
                return;
            }
        }
        ReleaseSRWLockExclusive(&cv_lock);
        if (i >= WARMUP) samples[i - WARMUP] = now_ns() - t0;
    }
    AcquireSRWLockExclusive(&cv_lock);
    cv_turn = 2;
    WakeAllConditionVariable(&cv);
    ReleaseSRWLockExclusive(&cv_lock);
    WaitForSingleObject(thread, 10000);
    CloseHandle(thread);
    report(name, PINGPONG, NULL, 0);
}

static DWORD WINAPI empty_thread(LPVOID arg)
{
    (void)arg;
    return 7;
}

static void case_thread_create(void)
{
    const char *name = "thread_create_join";
    begin(name);
    const int n = 300;
    for (int i = 0; i < 20 + n; i++) {
        uint64_t t0 = now_ns();
        HANDLE thread = CreateThread(NULL, 0, empty_thread, NULL, 0, NULL);
        if (!thread) { fail(name, "CreateThread"); return; }
        uint64_t t1 = now_ns();
        note_slow(name, i, "CreateThread", t1 - t0);
        DWORD code = 0;
        if (WaitForSingleObject(thread, 10000) != WAIT_OBJECT_0 || !GetExitCodeThread(thread, &code) || code != 7) {
            fail(name, "join");
            CloseHandle(thread);
            return;
        }
        uint64_t t2 = now_ns();
        note_slow(name, i, "join", t2 - t1);
        CloseHandle(thread);
        note_slow(name, i, "CloseHandle", now_ns() - t2);
        if (i >= 20) samples[i - 20] = now_ns() - t0;
    }
    report(name, n, NULL, 0);
}

/* ---- processes ---------------------------------------------------------- */

static int spawn_self(const wchar_t *args, HANDLE inherit, PROCESS_INFORMATION *pi)
{
    wchar_t path[MAX_PATH];
    wchar_t cmd[MAX_PATH + 64];
    DWORD len = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (!len || len >= MAX_PATH) return 0;
    unsigned at = 0;
    cmd[at++] = L'"';
    for (DWORD i = 0; i < len; i++) cmd[at++] = path[i];
    cmd[at++] = L'"';
    cmd[at++] = L' ';
    for (const wchar_t *a = args; *a; a++) cmd[at++] = *a;
    cmd[at] = 0;
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    (void)inherit;
    return CreateProcessW(path, cmd, NULL, NULL, inherit != NULL, 0, NULL, NULL, &si, pi);
}

static void case_process_create(void)
{
    const char *name = "process_create_wait";
    begin(name);
    const int warm = 3, n = 30;
    for (int i = 0; i < warm + n; i++) {
        PROCESS_INFORMATION pi;
        uint64_t t0 = now_ns();
        if (!spawn_self(L"child-exit", NULL, &pi)) { fail(name, "CreateProcess"); return; }
        DWORD code = 0;
        if (WaitForSingleObject(pi.hProcess, 30000) != WAIT_OBJECT_0 || !GetExitCodeProcess(pi.hProcess, &code) || code != 9) {
            fail(name, "wait");
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return;
        }
        uint64_t took = now_ns() - t0;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (i >= warm) samples[i - warm] = took;
    }
    report(name, n, NULL, 0);
}

/* Named auto-reset events shared with a child process: the cross-process
 * counterpart of event_pingpong_threads. */
static const wchar_t *const ping_name = L"Local\\winlat-ping";
static const wchar_t *const pong_name = L"Local\\winlat-pong";

static int child_pingpong(void)
{
    HANDLE in = OpenEventW(EVENT_ALL_ACCESS, FALSE, ping_name);
    HANDLE out = OpenEventW(EVENT_ALL_ACCESS, FALSE, pong_name);
    if (!in || !out) return 2;
    SetEvent(out); /* ready */
    for (int i = 0; i < WARMUP + PINGPONG; i++) {
        if (WaitForSingleObject(in, 30000) != WAIT_OBJECT_0) return 3;
        SetEvent(out);
    }
    return 9;
}

static void case_process_event_pingpong(void)
{
    const char *name = "event_pingpong_processes";
    begin(name);
    HANDLE in = CreateEventW(NULL, FALSE, FALSE, pong_name);
    HANDLE out = CreateEventW(NULL, FALSE, FALSE, ping_name);
    if (!in || !out) { fail(name, "CreateEvent"); return; }
    PROCESS_INFORMATION pi;
    if (!spawn_self(L"child-pingpong", NULL, &pi)) { fail(name, "CreateProcess"); return; }
    if (WaitForSingleObject(in, 30000) != WAIT_OBJECT_0) { fail(name, "ready"); return; }
    for (int i = 0; i < WARMUP + PINGPONG; i++) {
        uint64_t t0 = now_ns();
        SetEvent(out);
        if (WaitForSingleObject(in, 10000) != WAIT_OBJECT_0) { fail(name, "wait"); return; }
        if (i >= WARMUP) samples[i - WARMUP] = now_ns() - t0;
    }
    DWORD code = 0;
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(in);
    CloseHandle(out);
    if (code != 9) { SetLastError(code); fail(name, "child-exit"); return; }
    report(name, PINGPONG, NULL, 0);
}

/* ---- files -------------------------------------------------------------- */

static unsigned char file_buf[65536];

static void case_files(void)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, dir) || !GetTempFileNameW(dir, L"wlt", 0, path)) {
        begin("file_setup");
        fail("file_setup", "GetTempFileName");
        return;
    }
    const int n = 300;
    const char *name = "file_write_64k";
    begin(name);
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) { fail(name, "CreateFile"); return; }
    for (int i = 0; i < 20 + n; i++) {
        for (unsigned j = 0; j < sizeof(file_buf); j += 4096) file_buf[j] = (unsigned char)(i + j);
        DWORD done = 0;
        uint64_t t0 = now_ns();
        SetFilePointer(file, 0, NULL, FILE_BEGIN);
        if (!WriteFile(file, file_buf, sizeof(file_buf), &done, NULL) || done != sizeof(file_buf)) {
            fail(name, "WriteFile");
            CloseHandle(file);
            return;
        }
        if (i >= 20) samples[i - 20] = now_ns() - t0;
    }
    report(name, n, NULL, 0);

    name = "file_read_64k";
    begin(name);
    unsigned char expect = file_buf[4096];
    for (int i = 0; i < 20 + n; i++) {
        DWORD done = 0;
        file_buf[4096] = 0;
        uint64_t t0 = now_ns();
        SetFilePointer(file, 0, NULL, FILE_BEGIN);
        if (!ReadFile(file, file_buf, sizeof(file_buf), &done, NULL) || done != sizeof(file_buf) || file_buf[4096] != expect) {
            fail(name, "ReadFile");
            CloseHandle(file);
            return;
        }
        if (i >= 20) samples[i - 20] = now_ns() - t0;
    }
    CloseHandle(file);
    report(name, n, NULL, 0);

    name = "file_open_close";
    begin(name);
    for (int i = 0; i < 20 + n; i++) {
        uint64_t t0 = now_ns();
        HANDLE again = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (again == INVALID_HANDLE_VALUE) { fail(name, "CreateFile"); return; }
        CloseHandle(again);
        if (i >= 20) samples[i - 20] = now_ns() - t0;
    }
    report(name, n, NULL, 0);
    DeleteFileW(path);
}

static int has_arg(const wchar_t *cmd, const wchar_t *word)
{
    for (const wchar_t *p = cmd; *p; p++) {
        const wchar_t *a = p, *b = word;
        while (*b && *a == *b) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}

static int run(void)
{
    const wchar_t *cmd = GetCommandLineW();
    if (has_arg(cmd, L"child-exit")) return 9;
    if (has_arg(cmd, L"child-pingpong")) return child_pingpong();
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    qpc_freq = (uint64_t)freq.QuadPart;
#ifdef RUSTOS_UI_TEST
    Sleep(4000); /* launched once the UI is ready: let boot settle */
#endif
    struct line l = { .at = 0 };
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    put_str(&l, "winlat: start");
    put_kv(&l, "cpus", info.dwNumberOfProcessors);
    put_kv(&l, "qpc_hz", qpc_freq);
    finish(&l);

    HANDLE dog = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (dog) CloseHandle(dog);
    case_qpc();
    case_sleep("sleep_0", 0, 2000);
    case_sleep("sleep_1ms", 1, 300);
    case_sleep("sleep_10ms", 10, 50);
    case_wait_timeout();
    case_waitable_timer();
    case_event_pingpong();
    case_condvar_pingpong();
    case_thread_create();
    case_process_event_pingpong();
    case_process_create();
    case_files();

    current_case = NULL;
    l.at = 0;
    put_str(&l, "winlat: done");
    put_kv(&l, "cases", cases_run);
    put_kv(&l, "failed", cases_failed);
    finish(&l);
    return cases_failed ? 1 : 0;
}

#ifdef RUSTOS_UI_TEST
int WINAPI wWinMain(HINSTANCE instance, HINSTANCE prev, PWSTR cmd, int show)
{
    (void)instance; (void)prev; (void)cmd; (void)show;
    return run();
}
#else
int wmain(void)
{
    return run();
}
#endif
