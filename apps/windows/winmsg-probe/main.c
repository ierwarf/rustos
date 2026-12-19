/* Same AMD64 PE on RustOS and Wine. Timing excludes all trace output. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <wchar.h>

#define WARMUP 256u
#define SAMPLES 4096u
#define TOTAL (WARMUP + SAMPLES)
#define MSG_ID (WM_APP + 1u)
#define STEP_TIMEOUT_MS 5000u
#define WATCHDOG_MS 45000u

struct sample {
    uint64_t seq, post_start, post_return, get_return, wparam, lparam;
};
struct header {
    uint8_t magic[8];
    uint64_t version, warmup, count, qpc_hz, message;
};
struct footer {
    uint8_t magic[8];
    uint64_t count, fnv64;
};
_Static_assert(sizeof(struct header) == 48, "unexpected header layout");
_Static_assert(sizeof(struct sample) == 48, "unexpected sample layout");
_Static_assert(sizeof(struct footer) == 24, "unexpected footer layout");
_Static_assert(sizeof(WPARAM) == 8 && sizeof(LPARAM) == 8, "AMD64 Windows ABI required");

static struct sample rows[TOTAL];
static HANDLE receiver_ready, receiver_ack, completed;
static volatile LONG worker_error;
static BOOL host_output;

static void emit(const char *s, unsigned len)
{
    if (host_output) {
        DWORD written;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, len, &written, NULL);
    } else {
        /* Same kernel debug print bridge as the existing PE latency probe. */
        uint64_t nr = 0x52550001;
        __asm__ volatile("syscall" : "+a"(nr) : "D"(s), "S"((uint64_t)len)
                         : "rcx", "r11", "memory");
    }
}
#define EMIT(text) emit(text, sizeof(text) - 1)

static int fail(const char *stage, DWORD err)
{
    char line[128];
    char digits[10];
    unsigned at = 0, n = 0;
    const char *prefix = "winmsg: FAIL stage=";
    const char *error = " err=";
    while (*prefix) line[at++] = *prefix++;
    while (*stage && at < sizeof(line) - 24) line[at++] = *stage++;
    while (*error) line[at++] = *error++;
    do { digits[n++] = '0' + err % 10; err /= 10; } while (err);
    while (n) line[at++] = digits[--n];
    line[at++] = '\n';
    emit(line, at);
    return 3;
}

static BOOL qpc(uint64_t *out)
{
    LARGE_INTEGER value;
    if (!QueryPerformanceCounter(&value) || value.QuadPart <= 0) return FALSE;
    *out = (uint64_t)value.QuadPart;
    return TRUE;
}

static LPARAM payload_lparam(uint64_t index)
{
    return -(LPARAM)(17 * index + 9);
}

enum { WORK_GET = 1, WORK_CLOCK, WORK_PAYLOAD, WORK_SIGNAL };
static DWORD receive_failure(LONG error)
{
    InterlockedExchange(&worker_error, error);
    SetEvent(receiver_ready);
    SetEvent(receiver_ack);
    return (DWORD)error;
}

static DWORD WINAPI receiver(void *unused)
{
    MSG msg;
    (void)unused;
    /* The queue must exist before the first cross-thread post. False here
       just means there is not yet a matching message. */
    PeekMessageW(&msg, NULL, MSG_ID, MSG_ID, PM_NOREMOVE);
    if (!SetEvent(receiver_ready)) return receive_failure(WORK_SIGNAL);
    for (unsigned i = 0; i < TOTAL; ++i) {
        if (GetMessageW(&msg, NULL, MSG_ID, MSG_ID) <= 0) return receive_failure(WORK_GET);
        if (!qpc(&rows[i].get_return)) return receive_failure(WORK_CLOCK);
        if (msg.hwnd || msg.message != MSG_ID || msg.wParam != i + 1u ||
            msg.lParam != payload_lparam(i)) return receive_failure(WORK_PAYLOAD);
        rows[i].seq = i;
        rows[i].wparam = (uint64_t)msg.wParam;
        rows[i].lparam = (uint64_t)msg.lParam;
        if (!SetEvent(receiver_ack)) return receive_failure(WORK_SIGNAL);
    }
    return 0;
}

static DWORD WINAPI watchdog(void *unused)
{
    (void)unused;
    DWORD result = WaitForSingleObject(completed, WATCHDOG_MS);
    if (result != WAIT_OBJECT_0)
        ExitProcess((UINT)fail("watchdog", result == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError()));
    return 0;
}

static DWORD wait_for(HANDLE handle)
{
    DWORD result = WaitForSingleObject(handle, STEP_TIMEOUT_MS);
    return result == WAIT_OBJECT_0 ? ERROR_SUCCESS
         : result == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
}

static BOOL write_exact(HANDLE file, const void *bytes, DWORD count)
{
    const uint8_t *cursor = bytes;
    while (count) {
        DWORD part = count < 65536u ? count : 65536u;
        DWORD written = 0;
        if (!WriteFile(file, cursor, part, &written, NULL)) return FALSE;
        if (!written || written > part) {
            SetLastError(ERROR_WRITE_FAULT);
            return FALSE;
        }
        cursor += written;
        count -= written;
    }
    return TRUE;
}

static const char *write_trace(const wchar_t *path, uint64_t hz)
{
    const struct header header = {{'R','W','S','M','S','G','1',0}, 1, WARMUP, SAMPLES, hz, MSG_ID};
    struct footer footer = {{'R','W','S','D','O','N','E',0}, SAMPLES, UINT64_C(14695981039346656037)};
    const uint8_t *samples = (const uint8_t *)&rows[WARMUP];
    const DWORD bytes = SAMPLES * sizeof(struct sample);
    for (DWORD i = 0; i < bytes; ++i)
        footer.fnv64 = (footer.fnv64 ^ samples[i]) * UINT64_C(1099511628211);

    /* A pre-existing trace must not validate a failed run. A runner that
       reuses a scratch disk has to delete its previous file explicitly. */
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return "create-trace";
    const char *stage = NULL;
    if (!write_exact(file, &header, sizeof(header))
        || !write_exact(file, samples, bytes)
        || !write_exact(file, &footer, sizeof(footer))) {
        stage = "write-trace";
    } else if (!FlushFileBuffers(file)) {
        // Entirely after timing. KVM owner teardown is not a media barrier.
        stage = "flush-trace";
    }
    DWORD err = stage ? GetLastError() : ERROR_SUCCESS;
    BOOL closed = CloseHandle(file);
    if (stage) {
        SetLastError(err);
        return stage;
    }
    return closed ? NULL : "close-trace";
}

int wmain(int argc, wchar_t **argv)
{
    const wchar_t *path = L"C:/apps/winmsg-probe/winmsg.trace";
    if (argc == 3 && !wcscmp(argv[1], L"--host")) {
        host_output = TRUE;
        path = argv[2];
    } else if (argc != 1) {
        return 2;
    }
    LARGE_INTEGER hz;
    DWORD tid, code, err;
    HANDLE worker, timer;
    EMIT("winmsg: begin v=1 warmup=256 n=4096 workload=post-thread-message\n");
    if (!QueryPerformanceFrequency(&hz) || hz.QuadPart <= 0)
        return fail("qpc-frequency", GetLastError());
    receiver_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    receiver_ack = CreateEventW(NULL, FALSE, FALSE, NULL);
    completed = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!receiver_ready || !receiver_ack || !completed) return fail("create-event", GetLastError());
    timer = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (!timer) return fail("create-watchdog", GetLastError());
    worker = CreateThread(NULL, 0, receiver, NULL, 0, &tid);
    if (!worker) return fail("create-receiver", GetLastError());
    if ((err = wait_for(receiver_ready)) != ERROR_SUCCESS) return fail("ready", err);
    for (unsigned i = 0; i < TOTAL; ++i) {
        if (!qpc(&rows[i].post_start)) return fail("qpc-post-start", GetLastError());
        if (!PostThreadMessageW(tid, MSG_ID, i + 1u, payload_lparam(i)))
            return fail("post-thread-message", GetLastError());
        if (!qpc(&rows[i].post_return)) return fail("qpc-post-return", GetLastError());
        if ((err = wait_for(receiver_ack)) != ERROR_SUCCESS) return fail("ack", err);
        if ((err = (DWORD)InterlockedCompareExchange(&worker_error, 0, 0)) != 0)
            return fail("receiver", err);
    }
    if ((err = wait_for(worker)) != ERROR_SUCCESS) return fail("join", err);
    if (!GetExitCodeThread(worker, &code)) return fail("receiver-exit-status", GetLastError());
    if (code) return fail("receiver-exit", code);
    const char *trace_error = write_trace(path, (uint64_t)hz.QuadPart);
    if (trace_error) return fail(trace_error, GetLastError());
    CloseHandle(worker);
    CloseHandle(receiver_ready);
    CloseHandle(receiver_ack);
    if (!SetEvent(completed)) return fail("stop-watchdog", GetLastError());
    if ((err = wait_for(timer)) != ERROR_SUCCESS) return fail("join-watchdog", err);
    CloseHandle(timer);
    CloseHandle(completed);
    EMIT("winmsg: done v=1 n=4096\n");
    return 0;
}
