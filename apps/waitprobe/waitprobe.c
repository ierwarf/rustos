/* Wait/wake latency probe: timer and timeout precision, blocking wakeups
 * between threads and processes, and signal delivery. These are the paths an
 * event loop (Chrome's message pump, a game loop, a JVM safepoint) lives on and
 * that the core_* bench suites do not time: they measure only a zero-length
 * nanosleep, an empty epoll_wait(0) and kill(pid, 0).
 *
 * Every case prints one line
 *   waitprobe: case=<name> n=<samples> p50_ns= p90_ns= p99_ns= max_ns= mean_ns= [extra]
 * on the kernel debug channel (RustOS, `kvm-smoke --launch-desktop
 * waitprobe.desktop`), or on stdout when started as `waitprobe stdout` (the
 * same source built natively on a Linux host, for comparison; `slack1` also
 * sets a 1 ns timer slack there). Timer cases
 * report the overshoot past the requested instant; an early return is counted
 * as `early=` and fails the case. Round-trip cases report the whole round trip.
 * A failed case prints `case=<name> FAIL ...` and the run continues; a case
 * that hangs is ended by a per-case watchdog (`FAIL stage=watchdog`). The run
 * ends with `waitprobe: done cases=N failed=M`. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../common/rustos_debug.h"

#define MAX_SAMPLES 20000
#define WATCHDOG_S 30
#define START_DELAY_S 4

static int to_stdout;
static int cases_run;
static int cases_failed;
static uint64_t samples[MAX_SAMPLES];
static char watchdog_line[160];
static size_t watchdog_len;

static void emit(const char *line, size_t len) {
    if (to_stdout) {
        (void)!write(STDOUT_FILENO, line, len);
    } else {
        (void)rustos_debug_write(line, len);
    }
}

static void say(const char *fmt, ...) {
    char line[320];
    va_list args;
    va_start(args, fmt);
    int len = vsnprintf(line, sizeof(line) - 1, fmt, args);
    va_end(args);
    if (len <= 0) {
        return;
    }
    if ((size_t)len > sizeof(line) - 2) {
        len = (int)sizeof(line) - 2;
    }
    line[len++] = '\n';
    emit(line, (size_t)len);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static struct timespec ts_from_ns(uint64_t ns) {
    struct timespec ts = { (time_t)(ns / 1000000000ull), (long)(ns % 1000000000ull) };
    return ts;
}

static void on_watchdog(int sig) {
    (void)sig;
    emit(watchdog_line, watchdog_len);
    _exit(3);
}

static void case_begin(const char *name) {
    int len = snprintf(watchdog_line, sizeof(watchdog_line),
                       "waitprobe: case=%s FAIL stage=watchdog after=%ds\n", name, WATCHDOG_S);
    watchdog_len = len > 0 ? (size_t)len : 0;
    cases_run++;
    alarm(WATCHDOG_S);
}

static void case_fail(const char *name, const char *stage, int err) {
    alarm(0);
    cases_failed++;
    say("waitprobe: case=%s FAIL stage=%s errno=%d", name, stage, err);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* Prints the distribution of samples[0..n). `extra` is appended verbatim. */
static void report(const char *name, int n, const char *extra) {
    alarm(0);
    uint64_t sum = 0;
    for (int i = 0; i < n; i++) {
        sum += samples[i];
    }
    qsort(samples, (size_t)n, sizeof(samples[0]), cmp_u64);
    say("waitprobe: case=%s n=%d p50_ns=%" PRIu64 " p90_ns=%" PRIu64 " p99_ns=%" PRIu64
        " max_ns=%" PRIu64 " mean_ns=%" PRIu64 "%s%s",
        name, n, samples[n / 2], samples[(n * 90) / 100], samples[(n * 99) / 100],
        samples[n - 1], sum / (uint64_t)n, extra[0] ? " " : "", extra);
}

static long futex(atomic_int *addr, int op, int val, const struct timespec *timeout) {
    return syscall(SYS_futex, addr, op, val, timeout, NULL, 0);
}

/* ---- timers and timeouts ------------------------------------------------ */

static void case_clock_gettime(void) {
    const char *name = "clock_gettime";
    case_begin(name);
    const int n = 20000;
    uint64_t prev = now_ns();
    for (int i = 0; i < n; i++) {
        uint64_t t = now_ns();
        samples[i] = t - prev;
        prev = t;
    }
    report(name, n, "");
}

/* Overshoot of a relative nanosleep of `req_ns`. */
static void case_nanosleep(const char *name, uint64_t req_ns, int n) {
    case_begin(name);
    struct timespec req = ts_from_ns(req_ns);
    int early = 0;
    for (int i = 0; i < n; i++) {
        uint64_t t0 = now_ns();
        if (nanosleep(&req, NULL) != 0) {
            case_fail(name, "nanosleep", errno);
            return;
        }
        uint64_t took = now_ns() - t0;
        if (took < req_ns) {
            early++;
            samples[i] = 0;
        } else {
            samples[i] = took - req_ns;
        }
    }
    char extra[32];
    snprintf(extra, sizeof(extra), "early=%d", early);
    report(name, n, extra);
    if (early) {
        cases_failed++;
        say("waitprobe: case=%s FAIL stage=early-wake count=%d", name, early);
    }
}

/* A 1 ms absolute-deadline loop (the shape of a frame/audio clock): lateness
 * past each deadline. A deadline already passed is not slept again. */
static void case_clock_nanosleep_abs(void) {
    const char *name = "clock_nanosleep_abs_1ms";
    case_begin(name);
    const int n = 500;
    const uint64_t period = 1000000;
    uint64_t next = now_ns() + period;
    int early = 0;
    for (int i = 0; i < n; i++, next += period) {
        struct timespec deadline = ts_from_ns(next);
        int rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
        uint64_t t = now_ns();
        if (rc != 0) {
            case_fail(name, "clock_nanosleep", rc);
            return;
        }
        if (t < next) {
            early++;
            samples[i] = 0;
        } else {
            samples[i] = t - next;
        }
        if (t > next + period) {
            next = t - (t - next) % period; /* resynchronize after a miss */
        }
    }
    char extra[32];
    snprintf(extra, sizeof(extra), "early=%d", early);
    report(name, n, extra);
    if (early) {
        cases_failed++;
        say("waitprobe: case=%s FAIL stage=early-wake count=%d", name, early);
    }
}

/* Overshoot of a 1 ms timeout that no event ends: poll, epoll_wait, futex. */
enum timeout_kind { TIMEOUT_POLL, TIMEOUT_EPOLL, TIMEOUT_FUTEX };

static void case_timeout(const char *name, enum timeout_kind kind) {
    case_begin(name);
    const int n = 300;
    const uint64_t req_ns = 1000000;
    int epfd = -1;
    static atomic_int never;
    if (kind == TIMEOUT_EPOLL && (epfd = epoll_create1(EPOLL_CLOEXEC)) < 0) {
        case_fail(name, "epoll_create1", errno);
        return;
    }
    int early = 0;
    for (int i = 0; i < n; i++) {
        uint64_t t0 = now_ns();
        long rc;
        if (kind == TIMEOUT_POLL) {
            rc = poll(NULL, 0, 1);
        } else if (kind == TIMEOUT_EPOLL) {
            struct epoll_event ev;
            rc = epoll_wait(epfd, &ev, 1, 1);
        } else {
            struct timespec rel = ts_from_ns(req_ns);
            rc = futex(&never, FUTEX_WAIT_PRIVATE, 0, &rel);
            if (rc == -1 && errno == ETIMEDOUT) {
                rc = 0;
            }
        }
        uint64_t took = now_ns() - t0;
        if (rc != 0) {
            case_fail(name, "wait", rc < 0 ? errno : (int)rc);
            if (epfd >= 0) {
                close(epfd);
            }
            return;
        }
        if (took < req_ns) {
            early++;
            samples[i] = 0;
        } else {
            samples[i] = took - req_ns;
        }
    }
    if (epfd >= 0) {
        close(epfd);
    }
    char extra[32];
    snprintf(extra, sizeof(extra), "early=%d", early);
    report(name, n, extra);
    if (early) {
        cases_failed++;
        say("waitprobe: case=%s FAIL stage=early-wake count=%d", name, early);
    }
}

/* A periodic 1 ms timerfd read in a loop: lateness past the expiry the read
 * reports, plus the expirations that were coalesced (missed ticks). */
static void case_timerfd_periodic(void) {
    const char *name = "timerfd_periodic_1ms";
    case_begin(name);
    const int n = 500;
    const uint64_t period = 1000000;
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    if (fd < 0) {
        case_fail(name, "timerfd_create", errno);
        return;
    }
    uint64_t start = now_ns();
    struct itimerspec spec = { ts_from_ns(period), ts_from_ns(start + period) };
    if (timerfd_settime(fd, TFD_TIMER_ABSTIME, &spec, NULL) != 0) {
        case_fail(name, "timerfd_settime", errno);
        close(fd);
        return;
    }
    uint64_t expirations = 0, missed = 0;
    int early = 0;
    for (int i = 0; i < n; i++) {
        uint64_t got = 0;
        if (read(fd, &got, sizeof(got)) != (ssize_t)sizeof(got) || got == 0) {
            case_fail(name, "read", errno);
            close(fd);
            return;
        }
        uint64_t t = now_ns();
        expirations += got;
        missed += got - 1;
        uint64_t due = start + expirations * period;
        if (t < due) {
            early++;
            samples[i] = 0;
        } else {
            samples[i] = t - due;
        }
    }
    close(fd);
    char extra[64];
    snprintf(extra, sizeof(extra), "missed=%" PRIu64 " early=%d", missed, early);
    report(name, n, extra);
    if (early) {
        cases_failed++;
        say("waitprobe: case=%s FAIL stage=early-wake count=%d", name, early);
    }
}

/* ---- thread wakeups ----------------------------------------------------- */

#define PINGPONG_WARMUP 500
#define PINGPONG_SAMPLES 5000

static atomic_int turn; /* 0: main's turn, 1: worker's turn, 2: quit */

static void *futex_worker(void *arg) {
    (void)arg;
    for (;;) {
        int v = atomic_load(&turn);
        if (v == 2) {
            return NULL;
        }
        if (v != 1) {
            futex(&turn, FUTEX_WAIT_PRIVATE, v, NULL);
            continue;
        }
        atomic_store(&turn, 0);
        futex(&turn, FUTEX_WAKE_PRIVATE, 1, NULL);
    }
}

static void case_futex_pingpong(void) {
    const char *name = "futex_pingpong_threads";
    case_begin(name);
    atomic_store(&turn, 0);
    pthread_t thread;
    if (pthread_create(&thread, NULL, futex_worker, NULL) != 0) {
        case_fail(name, "pthread_create", errno);
        return;
    }
    for (int i = 0; i < PINGPONG_WARMUP + PINGPONG_SAMPLES; i++) {
        uint64_t t0 = now_ns();
        atomic_store(&turn, 1);
        futex(&turn, FUTEX_WAKE_PRIVATE, 1, NULL);
        int v;
        while ((v = atomic_load(&turn)) != 0) {
            futex(&turn, FUTEX_WAIT_PRIVATE, v, NULL);
        }
        if (i >= PINGPONG_WARMUP) {
            samples[i - PINGPONG_WARMUP] = now_ns() - t0;
        }
    }
    atomic_store(&turn, 2);
    futex(&turn, FUTEX_WAKE_PRIVATE, 1, NULL);
    pthread_join(thread, NULL);
    report(name, PINGPONG_SAMPLES, "");
}

static pthread_mutex_t cv_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int cv_turn;

static void *condvar_worker(void *arg) {
    (void)arg;
    pthread_mutex_lock(&cv_lock);
    for (;;) {
        while (cv_turn == 0) {
            pthread_cond_wait(&cv, &cv_lock);
        }
        if (cv_turn == 2) {
            break;
        }
        cv_turn = 0;
        pthread_cond_broadcast(&cv);
    }
    pthread_mutex_unlock(&cv_lock);
    return NULL;
}

static void case_condvar_pingpong(void) {
    const char *name = "condvar_pingpong_threads";
    case_begin(name);
    cv_turn = 0;
    pthread_t thread;
    if (pthread_create(&thread, NULL, condvar_worker, NULL) != 0) {
        case_fail(name, "pthread_create", errno);
        return;
    }
    for (int i = 0; i < PINGPONG_WARMUP + PINGPONG_SAMPLES; i++) {
        uint64_t t0 = now_ns();
        pthread_mutex_lock(&cv_lock);
        cv_turn = 1;
        pthread_cond_broadcast(&cv);
        while (cv_turn != 0) {
            pthread_cond_wait(&cv, &cv_lock);
        }
        pthread_mutex_unlock(&cv_lock);
        if (i >= PINGPONG_WARMUP) {
            samples[i - PINGPONG_WARMUP] = now_ns() - t0;
        }
    }
    pthread_mutex_lock(&cv_lock);
    cv_turn = 2;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&cv_lock);
    pthread_join(thread, NULL);
    report(name, PINGPONG_SAMPLES, "");
}

/* Chrome's MessagePumpEpoll shape: each side blocks in epoll_wait on its own
 * eventfd, drains it and signals the other side's eventfd. */
struct efd_pair {
    int to_worker, to_main, worker_epfd;
};

static int wait_eventfd(int epfd, int fd) {
    struct epoll_event ev;
    int rc;
    do {
        rc = epoll_wait(epfd, &ev, 1, -1);
    } while (rc < 0 && errno == EINTR);
    if (rc != 1) {
        return -1;
    }
    uint64_t value;
    return read(fd, &value, sizeof(value)) == (ssize_t)sizeof(value) ? (int)value : -1;
}

static int poke_eventfd(int fd, uint64_t value) {
    return write(fd, &value, sizeof(value)) == (ssize_t)sizeof(value) ? 0 : -1;
}

static void *eventfd_worker(void *arg) {
    struct efd_pair *pair = arg;
    for (;;) {
        int value = wait_eventfd(pair->worker_epfd, pair->to_worker);
        if (value != 1 || poke_eventfd(pair->to_main, 1) != 0) {
            return NULL; /* 2 (quit) or an error: main sees the missing reply */
        }
    }
}

static int epoll_with(int fd) {
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
    if (epfd >= 0 && epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
        close(epfd);
        return -1;
    }
    return epfd;
}

static void case_eventfd_epoll_pingpong(void) {
    const char *name = "eventfd_epoll_pingpong_threads";
    case_begin(name);
    struct efd_pair pair = { eventfd(0, EFD_CLOEXEC), eventfd(0, EFD_CLOEXEC), -1 };
    int main_epfd = epoll_with(pair.to_main);
    pair.worker_epfd = epoll_with(pair.to_worker);
    if (pair.to_worker < 0 || pair.to_main < 0 || main_epfd < 0 || pair.worker_epfd < 0) {
        case_fail(name, "setup", errno);
        return;
    }
    pthread_t thread;
    if (pthread_create(&thread, NULL, eventfd_worker, &pair) != 0) {
        case_fail(name, "pthread_create", errno);
        return;
    }
    for (int i = 0; i < PINGPONG_WARMUP + PINGPONG_SAMPLES; i++) {
        uint64_t t0 = now_ns();
        if (poke_eventfd(pair.to_worker, 1) != 0 || wait_eventfd(main_epfd, pair.to_main) != 1) {
            case_fail(name, "roundtrip", errno);
            return; /* the watchdog-free exit leaves the worker blocked; the process ends soon */
        }
        if (i >= PINGPONG_WARMUP) {
            samples[i - PINGPONG_WARMUP] = now_ns() - t0;
        }
    }
    poke_eventfd(pair.to_worker, 2);
    pthread_join(thread, NULL);
    close(pair.to_worker);
    close(pair.to_main);
    close(main_epfd);
    close(pair.worker_epfd);
    report(name, PINGPONG_SAMPLES, "");
}

/* ---- process wakeups ---------------------------------------------------- */

static int reap(pid_t child) {
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

/* One byte each way between two processes. `use_poll` waits in poll() before
 * each read (Chrome's IPC channel shape) over a socketpair; otherwise a plain
 * blocking read over two pipes. */
static void case_process_pingpong(const char *name, int use_poll) {
    case_begin(name);
    int down[2], up[2];
    if (use_poll) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            case_fail(name, "socketpair", errno);
            return;
        }
        down[0] = sv[1]; /* child reads and writes sv[1] */
        up[1] = sv[1];
        down[1] = sv[0]; /* parent reads and writes sv[0] */
        up[0] = sv[0];
    } else if (pipe2(down, O_CLOEXEC) != 0 || pipe2(up, O_CLOEXEC) != 0) {
        case_fail(name, "pipe2", errno);
        return;
    }
    const int total = PINGPONG_WARMUP + PINGPONG_SAMPLES;
    pid_t child = fork();
    if (child < 0) {
        case_fail(name, "fork", errno);
        return;
    }
    if (child == 0) {
        alarm(WATCHDOG_S);
        for (int i = 0; i < total; i++) {
            char byte;
            if (use_poll) {
                struct pollfd pfd = { down[0], POLLIN, 0 };
                if (poll(&pfd, 1, -1) != 1) {
                    _exit(10);
                }
            }
            if (read(down[0], &byte, 1) != 1 || write(up[1], &byte, 1) != 1) {
                _exit(11);
            }
        }
        _exit(0);
    }
    for (int i = 0; i < total; i++) {
        char byte = (char)i, back = 0;
        uint64_t t0 = now_ns();
        if (write(down[1], &byte, 1) != 1) {
            case_fail(name, "write", errno);
            return;
        }
        if (use_poll) {
            struct pollfd pfd = { up[0], POLLIN, 0 };
            if (poll(&pfd, 1, -1) != 1) {
                case_fail(name, "poll", errno);
                return;
            }
        }
        if (read(up[0], &back, 1) != 1 || back != byte) {
            case_fail(name, "read", errno);
            return;
        }
        if (i >= PINGPONG_WARMUP) {
            samples[i - PINGPONG_WARMUP] = now_ns() - t0;
        }
    }
    int status = reap(child);
    if (use_poll) {
        close(down[0]);
        close(down[1]);
    } else {
        close(down[0]);
        close(down[1]);
        close(up[0]);
        close(up[1]);
    }
    if (status != 0) {
        case_fail(name, "child-exit", status);
        return;
    }
    report(name, PINGPONG_SAMPLES, "");
}

/* ---- signals ------------------------------------------------------------ */

static volatile uint64_t handler_stamp;
static volatile sig_atomic_t handler_runs;

static void on_usr1(int sig) {
    (void)sig;
    handler_stamp = now_ns();
    handler_runs++;
}

static int install(int sig, void (*handler)(int), int flags) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    action.sa_flags = flags;
    sigemptyset(&action.sa_mask);
    return sigaction(sig, &action, NULL);
}

/* kill(self) with a handler: start -> handler entry, and start -> kill()
 * returning after the handler and rt_sigreturn. */
static void case_signal_self(void) {
    const char *to_handler = "signal_self_to_handler";
    const char *round = "signal_self_roundtrip";
    case_begin(to_handler);
    if (install(SIGUSR1, on_usr1, 0) != 0) {
        case_fail(to_handler, "sigaction", errno);
        return;
    }
    const int n = 5000;
    static uint64_t roundtrip[5000];
    pid_t self = getpid();
    for (int i = 0; i < PINGPONG_WARMUP + n; i++) {
        sig_atomic_t before = handler_runs;
        uint64_t t0 = now_ns();
        if (kill(self, SIGUSR1) != 0) {
            case_fail(to_handler, "kill", errno);
            return;
        }
        uint64_t t1 = now_ns();
        if (handler_runs != before + 1) {
            case_fail(to_handler, "handler-not-run-before-return", 0);
            return;
        }
        if (i >= PINGPONG_WARMUP) {
            samples[i - PINGPONG_WARMUP] = handler_stamp - t0;
            roundtrip[i - PINGPONG_WARMUP] = t1 - t0;
        }
    }
    report(to_handler, n, "");
    cases_run++;
    memcpy(samples, roundtrip, sizeof(roundtrip));
    report(round, n, "");
    install(SIGUSR1, SIG_DFL, 0);
}

/* Thread-directed signal ping-pong through sigwaitinfo: both threads keep the
 * signals blocked and wait for them synchronously. */
static pid_t main_tid, worker_tid;
static atomic_int worker_ready;

static void *sigwait_worker(void *arg) {
    int total = *(int *)arg;
    sigset_t want;
    sigemptyset(&want);
    sigaddset(&want, SIGUSR1);
    worker_tid = (pid_t)syscall(SYS_gettid);
    atomic_store(&worker_ready, 1);
    for (int i = 0; i < total; i++) {
        if (sigwaitinfo(&want, NULL) != SIGUSR1) {
            return NULL;
        }
        if (syscall(SYS_tgkill, getpid(), main_tid, SIGUSR2) != 0) {
            return NULL;
        }
    }
    return NULL;
}

static void case_signal_thread_pingpong(void) {
    const char *name = "signal_sigwait_pingpong_threads";
    case_begin(name);
    sigset_t both, old, want;
    sigemptyset(&both);
    sigaddset(&both, SIGUSR1);
    sigaddset(&both, SIGUSR2);
    sigemptyset(&want);
    sigaddset(&want, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &both, &old);
    main_tid = (pid_t)syscall(SYS_gettid);
    atomic_store(&worker_ready, 0);
    int total = PINGPONG_WARMUP + PINGPONG_SAMPLES;
    pthread_t thread;
    if (pthread_create(&thread, NULL, sigwait_worker, &total) != 0) {
        case_fail(name, "pthread_create", errno);
        pthread_sigmask(SIG_SETMASK, &old, NULL);
        return;
    }
    while (!atomic_load(&worker_ready)) {
        sched_yield();
    }
    for (int i = 0; i < total; i++) {
        uint64_t t0 = now_ns();
        if (syscall(SYS_tgkill, getpid(), worker_tid, SIGUSR1) != 0) {
            case_fail(name, "tgkill", errno);
            return;
        }
        int got = sigwaitinfo(&want, NULL);
        if (got != SIGUSR2) {
            case_fail(name, "sigwaitinfo", errno);
            return;
        }
        if (i >= PINGPONG_WARMUP) {
            samples[i - PINGPONG_WARMUP] = now_ns() - t0;
        }
    }
    pthread_join(thread, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    report(name, PINGPONG_SAMPLES, "");
}

/* Process-directed kill() ping-pong between parent and child, each waiting
 * in sigwaitinfo with the signal blocked. */
static void case_signal_process_pingpong(void) {
    const char *name = "signal_kill_pingpong_processes";
    case_begin(name);
    sigset_t both, old, usr1, usr2;
    sigemptyset(&both);
    sigaddset(&both, SIGUSR1);
    sigaddset(&both, SIGUSR2);
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    sigprocmask(SIG_BLOCK, &both, &old);
    const int total = PINGPONG_WARMUP + PINGPONG_SAMPLES;
    pid_t parent = getpid();
    pid_t child = fork();
    if (child < 0) {
        case_fail(name, "fork", errno);
        sigprocmask(SIG_SETMASK, &old, NULL);
        return;
    }
    if (child == 0) {
        alarm(WATCHDOG_S);
        /* Ready signal: the parent must not signal before the child waits. */
        if (kill(parent, SIGUSR2) != 0) {
            _exit(10);
        }
        for (int i = 0; i < total; i++) {
            if (sigwaitinfo(&usr1, NULL) != SIGUSR1) {
                say("waitprobe: child sigwaitinfo iteration=%d errno=%d", i, errno);
                _exit(11);
            }
            if (kill(parent, SIGUSR2) != 0) {
                say("waitprobe: child kill iteration=%d errno=%d", i, errno);
                _exit(12);
            }
        }
        _exit(0);
    }
    if (sigwaitinfo(&usr2, NULL) != SIGUSR2) {
        case_fail(name, "ready", errno);
        sigprocmask(SIG_SETMASK, &old, NULL);
        return;
    }
    for (int i = 0; i < total; i++) {
        uint64_t t0 = now_ns();
        if (kill(child, SIGUSR1) != 0) {
            case_fail(name, "kill", errno);
            sigprocmask(SIG_SETMASK, &old, NULL);
            return;
        }
        if (sigwaitinfo(&usr2, NULL) != SIGUSR2) {
            case_fail(name, "sigwaitinfo", errno);
            sigprocmask(SIG_SETMASK, &old, NULL);
            return;
        }
        if (i >= PINGPONG_WARMUP) {
            samples[i - PINGPONG_WARMUP] = now_ns() - t0;
        }
    }
    int status = reap(child);
    sigprocmask(SIG_SETMASK, &old, NULL);
    if (status != 0) {
        case_fail(name, "child-exit", status);
        return;
    }
    report(name, PINGPONG_SAMPLES, "");
}

/* Process-group kill(0) inside an isolated child group and kill(-pgid) from
 * the parent must deliver signals to group members without reaching outside. */
static void case_signal_process_group(void) {
    const char *name = "signal_kill_process_group";
    case_begin(name);
    sigset_t both, old, usr1, usr2;
    sigemptyset(&both);
    sigaddset(&both, SIGUSR1);
    sigaddset(&both, SIGUSR2);
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    sigprocmask(SIG_BLOCK, &both, &old);
    pid_t parent = getpid();
    pid_t child = fork();
    if (child < 0) {
        case_fail(name, "fork", errno);
        sigprocmask(SIG_SETMASK, &old, NULL);
        return;
    }
    if (child == 0) {
        alarm(WATCHDOG_S);
        if (setpgid(0, 0) != 0) {
            say("waitprobe: child setpgid errno=%d", errno);
            _exit(20);
        }
        /* First prove kill(0) hits our own newly isolated process group. */
        if (kill(0, SIGUSR1) != 0) {
            say("waitprobe: child kill(0) errno=%d", errno);
            _exit(21);
        }
        if (sigwaitinfo(&usr1, NULL) != SIGUSR1) {
            say("waitprobe: child sigwaitinfo self-group errno=%d", errno);
            _exit(22);
        }
        /* Handshake parent, then wait for parent kill(-child, SIGUSR1). */
        if (kill(parent, SIGUSR2) != 0) {
            _exit(23);
        }
        if (sigwaitinfo(&usr1, NULL) != SIGUSR1) {
            say("waitprobe: child sigwaitinfo pgid errno=%d", errno);
            _exit(24);
        }
        _exit(0);
    }
    if (sigwaitinfo(&usr2, NULL) != SIGUSR2) {
        case_fail(name, "ready", errno);
        sigprocmask(SIG_SETMASK, &old, NULL);
        return;
    }
    uint64_t t0 = now_ns();
    if (kill(-child, SIGUSR1) != 0) {
        case_fail(name, "kill-pgid", errno);
        (void)reap(child);
        sigprocmask(SIG_SETMASK, &old, NULL);
        return;
    }
    int status = reap(child);
    uint64_t dt = now_ns() - t0;
    sigprocmask(SIG_SETMASK, &old, NULL);
    if (status != 0) {
        case_fail(name, "child-exit", status);
        return;
    }
    samples[0] = dt;
    report(name, 1, "");
}

/* A handler signal interrupting a thread blocked in read(): tgkill -> the
 * reader's read() returning EINTR. The reader stamps the return and hands the
 * turn back through a futex. */
static int eintr_pipe[2];
static atomic_int eintr_turn; /* 0: done, 1: request, 2: quit, 3: error, 4: reading */
static volatile uint64_t eintr_stamp;

static void *eintr_reader(void *arg) {
    (void)arg;
    worker_tid = (pid_t)syscall(SYS_gettid);
    for (;;) {
        int v;
        while ((v = atomic_load(&eintr_turn)) == 0) {
            futex(&eintr_turn, FUTEX_WAIT_PRIVATE, 0, NULL);
        }
        if (v == 2) {
            return NULL;
        }
        char byte;
        /* No intervening syscall: once the sender sees 4, the only place
         * this thread can voluntarily sleep is the pipe read. */
        int request = 1;
        if (!atomic_compare_exchange_strong(&eintr_turn, &request, 4))
            return NULL;
        ssize_t got = read(eintr_pipe[0], &byte, 1);
        int err = errno;
        eintr_stamp = now_ns();
        int reading = 4;
        if (!atomic_compare_exchange_strong(&eintr_turn, &reading, got < 0 && err == EINTR ? 0 : 3))
            return NULL; /* main stopped the case */
        futex(&eintr_turn, FUTEX_WAKE_PRIVATE, 1, NULL);
        if (got >= 0 || err != EINTR) {
            return NULL;
        }
    }
}

/* A relative delay cannot prove entry into read(): the host can preempt
 * the reader immediately after publication. Observe the blocked state before
 * starting the sample. Reopen for each observation (RustOS snapshots stat at
 * open). Never retry or discard a measured signal. */
static int await_pipe_reader(void) {
    const uint64_t end = now_ns() + 1000000000ull;
    const struct timespec settle = { 0, 200000 };
    do {
        nanosleep(&settle, NULL);
        int turn = atomic_load(&eintr_turn);
        if (turn == 1) continue;
        if (turn != 4) return EIO;
        char path[80], stat[512];
        snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)worker_tid);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return errno;
        ssize_t n = read(fd, stat, sizeof(stat) - 1);
        int err = errno;
        close(fd);
        if (n < 0) return err;
        stat[n] = 0;
        char *comm_end = strrchr(stat, ')');
        if (!comm_end || comm_end[1] != ' ' || !comm_end[2]) return EIO;
        if (comm_end[2] == 'S') return 0;
    } while (now_ns() < end);
    return ETIMEDOUT;
}

static void case_signal_eintr(void) {
    const char *name = "signal_interrupts_blocking_read";
    case_begin(name);
    if (pipe2(eintr_pipe, O_CLOEXEC) != 0) {
        case_fail(name, "pipe2", errno);
        return;
    }
    if (install(SIGUSR1, on_usr1, 0) != 0) {
        case_fail(name, "sigaction", errno);
        close(eintr_pipe[0]);
        close(eintr_pipe[1]);
        return;
    }
    atomic_store(&eintr_turn, 0);
    worker_tid = 0;
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, eintr_reader, NULL);
    if (rc != 0) {
        case_fail(name, "pthread_create", rc);
        close(eintr_pipe[0]);
        close(eintr_pipe[1]);
        install(SIGUSR1, SIG_DFL, 0);
        return;
    }
    int total = PINGPONG_WARMUP + 2000, i;
    for (i = 0; i < total; i++) {
        atomic_store(&eintr_turn, 1);
        futex(&eintr_turn, FUTEX_WAKE_PRIVATE, 1, NULL);
        rc = await_pipe_reader();
        if (rc != 0) {
            case_fail(name, "reader-not-blocked", rc);
            break;
        }
        uint64_t t0 = now_ns();
        if (syscall(SYS_tgkill, getpid(), worker_tid, SIGUSR1) != 0) {
            case_fail(name, "tgkill", errno);
            break;
        }
        int v;
        const struct timespec timeout = { 1, 0 };
        while ((v = atomic_load(&eintr_turn)) == 4) {
            if (futex(&eintr_turn, FUTEX_WAIT_PRIVATE, 4, &timeout) < 0 && errno == ETIMEDOUT)
                break;
        }
        if (v != 0) {
            case_fail(name, v == 4 ? "reader-timeout" : "read-not-eintr", v == 4 ? ETIMEDOUT : 0);
            break;
        }
        if (i >= PINGPONG_WARMUP) {
            samples[i - PINGPONG_WARMUP] = eintr_stamp - t0;
        }
    }
    atomic_store(&eintr_turn, 2);
    futex(&eintr_turn, FUTEX_WAKE_PRIVATE, 1, NULL);
    close(eintr_pipe[1]); /* EOF also releases a reader after a failed signal. */
    pthread_join(thread, NULL);
    close(eintr_pipe[0]);
    install(SIGUSR1, SIG_DFL, 0);
    if (i == total) report(name, total - PINGPONG_WARMUP, "");
}

/* ---- driver ------------------------------------------------------------- */

static int wants(int argc, char **argv, const char *group) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], group) == 0) {
            return 1;
        }
    }
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "timer") == 0 || strcmp(argv[i], "wake") == 0 ||
            strcmp(argv[i], "signal") == 0) {
            return 0; /* an explicit group list was given without this one */
        }
    }
    return 1;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "stdout") == 0) {
            to_stdout = 1;
        }
        /* Host comparison only: Linux pads every timed sleep of a normal task
         * by its 50 us default timer slack; `slack1` removes that padding so
         * the timer cases compare clock-event precision, not slack policy. */
        if (strcmp(argv[i], "slack1") == 0 && prctl(PR_SET_TIMERSLACK, 1UL, 0, 0, 0) != 0) {
            say("waitprobe: slack1 refused errno=%d", errno);
            return 2;
        }
    }
    install(SIGALRM, on_watchdog, 0);
    if (!to_stdout) {
        /* Launched by runtimed once the UI is ready: let boot settle first. */
        sleep(START_DELAY_S);
    }
    say("waitprobe: start pid=%d cpus=%ld", (int)getpid(), sysconf(_SC_NPROCESSORS_ONLN));
    if (wants(argc, argv, "timer")) {
        case_clock_gettime();
        case_nanosleep("nanosleep_1us", 1000, 1000);
        case_nanosleep("nanosleep_50us", 50000, 1000);
        case_nanosleep("nanosleep_1ms", 1000000, 300);
        case_nanosleep("nanosleep_10ms", 10000000, 50);
        case_clock_nanosleep_abs();
        case_timeout("poll_timeout_1ms", TIMEOUT_POLL);
        case_timeout("epoll_wait_timeout_1ms", TIMEOUT_EPOLL);
        case_timeout("futex_wait_timeout_1ms", TIMEOUT_FUTEX);
        case_timerfd_periodic();
    }
    if (wants(argc, argv, "wake")) {
        case_futex_pingpong();
        case_condvar_pingpong();
        case_eventfd_epoll_pingpong();
        case_process_pingpong("pipe_pingpong_processes", 0);
        case_process_pingpong("unix_poll_pingpong_processes", 1);
    }
    if (wants(argc, argv, "signal")) {
        case_signal_self();
        case_signal_thread_pingpong();
        case_signal_process_pingpong();
        case_signal_process_group();
        case_signal_eintr();
    }
    say("waitprobe: done cases=%d failed=%d", cases_run, cases_failed);
    return cases_failed == 0 ? 0 : 1;
}
