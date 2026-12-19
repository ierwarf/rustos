#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define OUT "/partitions/C/apps/perfmore/result.txt"
enum { NSOCK = 16, SHARDS = 4, MAX_ENTRIES = 512, SAMPLES = 1024, WARMUP = 32, WAIT_MS = 8 };
static FILE *out;
static uint64_t deadline;
static int rx[NSOCK];
static uint16_t ports[NSOCK];
static uint64_t durations[SAMPLES];
static const size_t sizes[] = {2, 16, 64, MAX_ENTRIES};

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        abort();
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}

static int raw_poll(struct pollfd *fds, nfds_t count, int timeout_ms) {
    return (int)syscall(SYS_poll, fds, count, timeout_ms);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static unsigned port_shard(uint16_t port) {
    /* RustOS services/netd/src/sharding.rs: udp_shard_for_port; use the
       4-vCPU guest's 3 data shards. Linux just binds the same ports. */
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    h = (h ^ (port >> 8)) * UINT64_C(0x100000001b3);
    h = (h ^ (port & 255u)) * UINT64_C(0x100000001b3);
    return 1u + (unsigned)(h % (SHARDS - 1));
}

static struct sockaddr_in addr(uint16_t port) {
    return (struct sockaddr_in){.sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port)};
}

static int init_rx(void) {
    uint16_t next = 23000;
    for (size_t i = 0; i < NSOCK; ++i) {
        unsigned shard = 1 + (unsigned)(i % (SHARDS - 1));
        while (next < 24000 && port_shard(next) != shard)
            ++next;
        if (next == 24000) {
            errno = EINVAL;
            return -1;
        }
        rx[i] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (rx[i] < 0)
            return -1;
        ports[i] = next++;
        struct sockaddr_in local = addr(ports[i]);
        if (bind(rx[i], (struct sockaddr *)&local, sizeof(local)) != 0)
            return -1;  /* Fixed addresses; do not silently alter the fixture. */
    }
    return 0;
}

static int planted(size_t i) { return i % 4 == 1; }

static uint64_t payload(size_t i) { return UINT64_C(0x504f4c4c42000000) | i; }

static int plant(void) {
    int tx = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (tx < 0)
        return -1;
    int ok = 1;
    for (size_t i = 0; i < NSOCK; ++i) {
        if (!planted(i))
            continue;
        struct sockaddr_in dst = addr(ports[i]);
        uint64_t word = payload(i);
        if (sendto(tx, &word, sizeof(word), MSG_DONTWAIT, (struct sockaddr *)&dst, sizeof(dst)) != (ssize_t)sizeof(word)) {
            ok = 0;
            break;
        }
        struct pollfd fd = {.fd = rx[i], .events = POLLIN | POLLPRI};
        if (raw_poll(&fd, 1, 250) != 1 || fd.revents != POLLIN) {
            errno = errno ? errno : EIO;
            ok = 0;
            break;
        }
    }
    int error = errno;
    close(tx);
    errno = error;
    return ok ? 0 : -1;
}

static int check_empty(void) {
    for (size_t i = 0; i < NSOCK; ++i) {
        uint64_t word = 0;
        if (planted(i) &&
            (recv(rx[i], &word, sizeof(word), MSG_DONTWAIT) != (ssize_t)sizeof(word) ||
             word != payload(i))) {
            errno = EIO;
            return -1;
        }
        if (recv(rx[i], &word, sizeof(word), MSG_DONTWAIT) != -1 ||
            (errno != EAGAIN && errno != EWOULDBLOCK)) {
            errno = EIO;
            return -1;
        }
    }
    return 0;
}

static size_t percentile_index(size_t count, size_t pct) {
    return (count * pct + 99) / 100 - 1;
}

static int bench_case(const char *kind, size_t count, int mixed) {
    struct pollfd pf[MAX_ENTRIES];
    short expected[MAX_ENTRIES];
    unsigned ready = 0;
    for (size_t i = 0; i < count; ++i) {
        size_t fd = i % NSOCK;
        int writes = mixed && i % 2 == 0;
        pf[i] = (struct pollfd){.fd = rx[fd], .events = (writes ? POLLOUT : POLLIN) | POLLPRI};
        expected[i] = (short)(writes ? POLLOUT : mixed && planted(fd) ? POLLIN : 0);
        ready += expected[i] != 0;
    }
    unsigned n = 0, syscall_errors = 0, timeouts = 0, wrong = 0, warm_fail = 0, ge_1ms = 0;
    for (int i = -WARMUP; i < SAMPLES; ++i) {
        if (now_ns() >= deadline)
            break;
        errno = 0;
        uint64_t before = now_ns();
        int rc = raw_poll(pf, count, 0);
        uint64_t took = now_ns() - before;
        int error = errno;
        int mismatch = rc >= 0 && rc != (int)ready;
        if (rc >= 0) {
            for (size_t j = 0; j < count && !mismatch; ++j)
                mismatch = pf[j].revents != expected[j];
        }
        if (i < 0) {
            warm_fail += rc < 0 || mismatch;
            continue;
        }
        durations[n++] = took;  /* Timing is retained even for a failed iteration. */
        ge_1ms += took >= 1000000;
        syscall_errors += rc < 0;
        timeouts += rc < 0 && error == ETIMEDOUT;
        wrong += mismatch;
    }
    qsort(durations, n, sizeof(durations[0]), cmp_u64);
    fprintf(out, "pollbatch: case=%s entries=%zu n=%u expect_ready=%u warm_fail=%u errors=%u timeouts=%u wrong=%u ge_1ms=%u p50_ns=%" PRIu64 " p95_ns=%" PRIu64 " p99_ns=%" PRIu64 " max_ns=%" PRIu64 "\n",
            kind, count, n, ready, warm_fail, syscall_errors, timeouts, wrong, ge_1ms,
            n ? durations[percentile_index(n, 50)] : 0, n ? durations[percentile_index(n, 95)] : 0,
            n ? durations[percentile_index(n, 99)] : 0, n ? durations[n - 1] : 0);
    return n != SAMPLES || warm_fail || syscall_errors || wrong;
}

static int check_timeout(void) {
    struct pollfd pf[NSOCK];
    for (size_t i = 0; i < NSOCK; ++i)
        pf[i] = (struct pollfd){.fd = rx[i], .events = POLLIN | POLLPRI};
    errno = 0;
    uint64_t start = now_ns();
    int rc = raw_poll(pf, NSOCK, WAIT_MS);
    uint64_t took = now_ns() - start;
    int error = rc < 0 ? errno : 0, revents = 0;
    for (size_t i = 0; i < NSOCK; ++i)
        revents |= pf[i].revents;
    /* A 0.5 ms tolerance is explicit for the measured guest clocks. */
    int ok = rc == 0 && revents == 0 && took >= WAIT_MS * 1000000 - 500000;
    fprintf(out, "pollbatch: timeout-check entries=%d timeout_ms=%d rc=%d errno=%d revents=%d elapsed_ns=%" PRIu64 " ok=%d\n",
            NSOCK, WAIT_MS, rc, error, revents, took, ok);
    return !ok;
}

int main(int argc, char **argv) {
    int stdout_mode = argc == 2 && (!strcmp(argv[1], "linux") || !strcmp(argv[1], "--stdout"));
    if (argc != 1 && !stdout_mode)
        return 2;
    out = stdout_mode ? stdout : fopen(OUT, "w");
    if (!out) {
        perror(OUT);
        return 2;
    }
    for (size_t i = 0; i < NSOCK; ++i)
        rx[i] = -1;
    fprintf(out, "pollbatch: begin v=1 pid=%ld online=%ld planned_shards=%d sockets=%d samples=%d warmup=%d\n",
            (long)getpid(), sysconf(_SC_NPROCESSORS_ONLN), SHARDS, NSOCK, SAMPLES, WARMUP);
    deadline = now_ns() + UINT64_C(30000000000);
    int status = 0;
    if (init_rx() != 0 || plant() != 0) {
        fprintf(out, "pollbatch: setup-failed errno=%d\n", errno);
        status = 1;
        goto done;
    }
    fprintf(out, "pollbatch: ports");
    for (size_t i = 0; i < NSOCK; ++i)
        fprintf(out, " %u:%u", ports[i], port_shard(ports[i]));
    fputc('\n', out);
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
        status |= bench_case("latched", sizes[i], 1);
    if (check_empty() != 0) {
        fprintf(out, "pollbatch: drain-failed errno=%d\n", errno);
        status = 1;
        goto done;
    }
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
        status |= bench_case("empty", sizes[i], 0);
    status |= check_timeout();
done:
    for (size_t i = 0; i < NSOCK; ++i)
        if (rx[i] >= 0)
            close(rx[i]);
    /* Keep the timed samples durable before writing a successful footer. */
    if (!stdout_mode && (fflush(out) != 0 || fsync(fileno(out)) != 0))
        status = 1;
    fprintf(out, "pollbatch: end v=1 ok=%d\n", !status);
    if (fflush(out) != 0)
        status = 1;
    if (!stdout_mode) {
        if (fsync(fileno(out)) != 0)
            status = 1;
        if (fclose(out) != 0)
            status = 1;
    }
    return status;
}
