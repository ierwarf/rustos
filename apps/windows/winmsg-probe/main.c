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
#define PHASES 2u /* 0 = cold (immediately), 1 = warm (after the system quiesced) */
#define QUIET_SLEEP_MS 2u
#define QUIET_RUN 250u /* consecutive quiet sleeps (~0.5 s) */
#define QUIET_LIMIT_MS 25000u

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

static struct sample rows_all[PHASES][TOTAL];
#define rows rows_all[PHASES - 1] /* the traced (warm) phase */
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
        /* The sink answers -EAGAIN while saturated; bounded retry keeps the
           result and summary lines from vanishing. */
        for (unsigned attempt = 0; attempt < 2000; ++attempt) {
            int64_t nr = 0x52550001;
            __asm__ volatile("syscall" : "+a"(nr) : "D"(s), "S"((uint64_t)len)
                             : "rcx", "r11", "memory");
            if (nr != -11) break;
            Sleep(1);
        }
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
    for (unsigned n = 0; n < PHASES * TOTAL; ++n) {
        const unsigned i = n % TOTAL;
        struct sample *row = &rows_all[n / TOTAL][i];
        if (GetMessageW(&msg, NULL, MSG_ID, MSG_ID) <= 0) return receive_failure(WORK_GET);
        if (!qpc(&row->get_return)) return receive_failure(WORK_CLOCK);
        if (msg.hwnd || msg.message != MSG_ID || msg.wParam != i + 1u ||
            msg.lParam != payload_lparam(i)) return receive_failure(WORK_PAYLOAD);
        row->seq = i;
        row->wparam = (uint64_t)msg.wParam;
        row->lparam = (uint64_t)msg.lParam;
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


static unsigned put_u64(char *out, uint64_t v)
{
    char digits[20];
    unsigned n = 0, at = 0;
    do { digits[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n) out[at++] = digits[--n];
    return at;
}

static unsigned put_str(char *out, const char *s)
{
    unsigned at = 0;
    while (*s) out[at++] = *s++;
    return at;
}

static void sort_u64(uint64_t *a, unsigned n)
{
    for (unsigned gap = n / 2; gap; gap /= 2)
        for (unsigned i = gap; i < n; ++i) {
            uint64_t v = a[i];
            unsigned j = i;
            for (; j >= gap && a[j - gap] > v; j -= gap) a[j] = a[j - gap];
            a[j] = v;
        }
}

/* Console summary computed after the measured loop, so it adds no timing
   cost: nearest-rank p50/p99/max in microseconds, plus the raw QPC ticks of
   deliveries at or above the tail threshold so a service-side trace can be
   joined to them. The authoritative analysis still reads the full trace. */
#define TAIL_TICKS 3000u /* 300 us at 10 MHz */
#define TAIL_ROWS 96u
static uint64_t scratch_sort[SAMPLES];

static void emit_stat(const char *phase, const char *name, const uint64_t *values, uint64_t hz)
{
    char line[160];
    unsigned at = 0;
    for (unsigned i = 0; i < SAMPLES; ++i) scratch_sort[i] = values[i];
    sort_u64(scratch_sort, SAMPLES);
    at += put_str(line + at, "winmsg: stat ");
    at += put_str(line + at, phase);
    line[at++] = ' ';
    at += put_str(line + at, name);
    const uint64_t rank[3] = { (SAMPLES * 50 + 99) / 100, (SAMPLES * 99 + 99) / 100, SAMPLES };
    const char *label[3] = { " p50_ns=", " p99_ns=", " max_ns=" };
    for (unsigned k = 0; k < 3; ++k) {
        at += put_str(line + at, label[k]);
        at += put_u64(line + at, scratch_sort[rank[k] - 1] * 1000000000ull / hz);
    }
    line[at++] = '\n';
    emit(line, at);
}

static void emit_summary(const char *phase, const struct sample *phase_rows, uint64_t hz)
{
    static uint64_t deliver[SAMPLES], api[SAMPLES];
    char line[200];
    unsigned tails = 0;
    for (unsigned i = 0; i < SAMPLES; ++i) {
        const struct sample *r = &phase_rows[WARMUP + i];
        deliver[i] = r->get_return - r->post_start;
        api[i] = r->post_return - r->post_start;
    }
    emit_stat(phase, "post_to_get", deliver, hz);
    emit_stat(phase, "post_api", api, hz);
    for (unsigned i = 0; i < SAMPLES; ++i) {
        const struct sample *r = &phase_rows[WARMUP + i];
        if (deliver[i] < TAIL_TICKS) continue;
        tails++;
        if (tails > TAIL_ROWS) continue;
        unsigned at = put_str(line, "winmsg: tail ");
        at += put_str(line + at, phase);
        at += put_str(line + at, " seq=");
        at += put_u64(line + at, r->seq);
        at += put_str(line + at, " post_start=");
        at += put_u64(line + at, r->post_start);
        at += put_str(line + at, " post_return=");
        at += put_u64(line + at, r->post_return);
        at += put_str(line + at, " get_return=");
        at += put_u64(line + at, r->get_return);
        line[at++] = '\n';
        emit(line, at);
    }
    unsigned at = put_str(line, "winmsg: tails ");
    at += put_str(line + at, phase);
    at += put_str(line + at, " total=");
    at += put_u64(line + at, tails);
    at += put_str(line + at, " threshold_ticks=3000\n");
    emit(line, at);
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


/* Wait until the guest is quiet: QUIET_RUN consecutive short sleeps that
   overshoot by less than 1 ms. Boot-time work (readahead, service start,
   other probes) runs on the same CPUs for seconds after a launch; a request
   path measured in that window mostly measures the other work. The cold
   phase is kept so both are reported. Returns the elapsed ms, or
   UINT64_MAX with *timed_out set when the limit expired. */
static uint64_t quiesce(uint64_t hz, unsigned *noisy, BOOL *timed_out)
{
    uint64_t start, now, before, after;
    unsigned quiet = 0;
    *noisy = 0;
    *timed_out = FALSE;
    if (!qpc(&start)) return 0;
    for (;;) {
        if (!qpc(&before)) return 0;
        Sleep(QUIET_SLEEP_MS);
        if (!qpc(&after)) return 0;
        if (after - before < hz / 1000 * (QUIET_SLEEP_MS + 1)) {
            if (++quiet >= QUIET_RUN) break;
        } else {
            quiet = 0;
            ++*noisy;
        }
        now = after;
        if ((now - start) / (hz / 1000) >= QUIET_LIMIT_MS) {
            *timed_out = TRUE;
            break;
        }
    }
    return (after - start) / (hz / 1000);
}

static void emit_quiesce(uint64_t waited_ms, unsigned noisy, BOOL timed_out)
{
    char line[96];
    unsigned at = put_str(line, timed_out ? "winmsg: quiesce TIMEOUT waited_ms=" : "winmsg: quiesce ok waited_ms=");
    at += put_u64(line + at, waited_ms);
    at += put_str(line + at, " noisy_sleeps=");
    at += put_u64(line + at, noisy);
    line[at++] = '\n';
    emit(line, at);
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
    for (unsigned phase = 0; phase < PHASES; ++phase) {
        if (phase) {
            unsigned noisy;
            BOOL timed_out;
            const uint64_t waited = quiesce((uint64_t)hz.QuadPart, &noisy, &timed_out);
            emit_quiesce(waited, noisy, timed_out);
        }
        struct sample *phase_rows = rows_all[phase];
        for (unsigned i = 0; i < TOTAL; ++i) {
            if (!qpc(&phase_rows[i].post_start)) return fail("qpc-post-start", GetLastError());
            if (!PostThreadMessageW(tid, MSG_ID, i + 1u, payload_lparam(i)))
                return fail("post-thread-message", GetLastError());
            if (!qpc(&phase_rows[i].post_return)) return fail("qpc-post-return", GetLastError());
            if ((err = wait_for(receiver_ack)) != ERROR_SUCCESS) return fail("ack", err);
            if ((err = (DWORD)InterlockedCompareExchange(&worker_error, 0, 0)) != 0)
                return fail("receiver", err);
        }
    }
    if ((err = wait_for(worker)) != ERROR_SUCCESS) return fail("join", err);
    if (!GetExitCodeThread(worker, &code)) return fail("receiver-exit-status", GetLastError());
    if (code) return fail("receiver-exit", code);
    emit_summary("cold", rows_all[0], (uint64_t)hz.QuadPart);
    emit_summary("warm", rows_all[1], (uint64_t)hz.QuadPart);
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
