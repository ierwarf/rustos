/* Download-path probe: network receive alone, file write alone, and the two
 * together (what a browser download does). Host side: tools/bench/dl-server.py. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "../common/rustos_debug.h"

#define SERVER_ADDR "10.0.2.2"
#define SERVER_PORT 18767
#define MIB (1024 * 1024)
#define BUF_BYTES (1024 * 1024)

static unsigned char buf[BUF_BYTES];

static void report(const char *line) {
    (void)rustos_debug_write(line, strlen(line));
}

static int fail(const char *stage) {
    char line[128];
    snprintf(line, sizeof(line), "dlbench: FAIL stage=%s errno=%d\n", stage, errno);
    report(line);
    return 1;
}

static uint64_t now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void result(const char *label, const char *where, size_t bytes, size_t chunk,
                   uint64_t io_ns, uint64_t sync_ns) {
    char line[224];
    double secs = (double)io_ns / 1e9;
    snprintf(line, sizeof(line),
             "dlbench: %s where=%s bytes=%zu chunk=%zu io_ms=%" PRIu64 " sync_ms=%" PRIu64
             " MiBps=%.2f\n",
             label, where, bytes, chunk, io_ns / 1000000, sync_ns / 1000000,
             secs > 0 ? (double)bytes / MIB / secs : 0.0);
    report(line);
}

static int write_loop(int fd, const void *data, size_t len) {
    const unsigned char *p = data;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int disk_write(const char *dir, size_t bytes, size_t chunk) {
    char path[160];
    snprintf(path, sizeof(path), "%s/dlbench.disk", dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return fail("disk-open");
    uint64_t start = now();
    for (size_t done = 0; done < bytes; done += chunk)
        if (write_loop(fd, buf, chunk) != 0) return fail("disk-write");
    uint64_t end = now();
    if (fsync(fd) != 0) return fail("disk-fsync");
    uint64_t synced = now();
    if (close(fd) != 0 || unlink(path) != 0) return fail("disk-cleanup");
    result("disk-write", dir, bytes, chunk, end - start, synced - end);
    return 0;
}

static int connect_server(size_t bytes) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(SERVER_PORT)};
    inet_pton(AF_INET, SERVER_ADDR, &addr.sin_addr);
    int fd = -1;
    /* The interface and the host route appear a little after boot. */
    for (int attempt = 0; attempt < 120 && fd < 0; ++attempt) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(fd);
            fd = -1;
            usleep(500000);
        }
    }
    if (fd < 0) return -1;
    char request[32];
    int len = snprintf(request, sizeof(request), "%zu\n", bytes);
    if (write_loop(fd, request, (size_t)len) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* dir == NULL: discard (network alone). Otherwise write every received chunk. */
static int download(const char *dir, size_t bytes, size_t chunk) {
    int out = -1;
    char path[160];
    if (dir != NULL) {
        snprintf(path, sizeof(path), "%s/dlbench.dl", dir);
        out = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (out < 0) return fail("dl-open");
    }
    int fd = connect_server(bytes);
    if (fd < 0) return fail("dl-connect");
    uint64_t start = now();
    size_t total = 0;
    while (total < bytes) {
        size_t want = chunk < bytes - total ? chunk : bytes - total;
        ssize_t n = read(fd, buf, want);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return fail("dl-read");
        if (out >= 0 && write_loop(out, buf, (size_t)n) != 0) return fail("dl-write");
        total += (size_t)n;
    }
    uint64_t end = now();
    uint64_t synced = end;
    if (out >= 0) {
        if (fsync(out) != 0) return fail("dl-fsync");
        synced = now();
        if (close(out) != 0 || unlink(path) != 0) return fail("dl-cleanup");
    }
    close(fd);
    result(dir ? "net+write" : "net-only", dir ? dir : "-", bytes, chunk, end - start,
           synced - end);
    return 0;
}

/* Plain HTTP GET of a public file, to compare with the same fetch on the host. */
static int internet(const char *dir) {
    const char *host = "ipv4.download.thinkbroadband.com";
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *res = NULL;
    uint64_t t0 = now();
    if (getaddrinfo(host, "80", &hints, &res) != 0 || res == NULL) return fail("inet-dns");
    uint64_t t1 = now();
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) return fail("inet-connect");
    uint64_t t2 = now();
    freeaddrinfo(res);
    char req[160];
    int len = snprintf(req, sizeof(req), "GET /100MB.zip HTTP/1.0\r\nHost: %s\r\nUser-Agent: dlbench/1\r\nAccept: */*\r\nConnection: close\r\n\r\n", host);
    if (write_loop(fd, req, (size_t)len) != 0) return fail("inet-send");
    int out = -1;
    char path[160];
    if (dir != NULL) {
        snprintf(path, sizeof(path), "%s/dlbench.inet", dir);
        out = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (out < 0) return fail("inet-open");
    }
    size_t total = 0;
    size_t pending = 0;
    uint64_t body_start = 0;
    for (;;) {
        ssize_t n = read(fd, buf + pending, sizeof(buf) - pending);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return fail("inet-read");
        if (n == 0) break;
        size_t bytes = pending + (size_t)n, off = 0;
        if (!body_start) {
            unsigned char *sep = memmem(buf, bytes, "\r\n\r\n", 4);
            if (!sep && bytes < sizeof(buf)) {
                pending = bytes;
                continue;
            }
            if (!sep || sep - buf < 13 || (memcmp(buf, "HTTP/1.0 200 ", 13) &&
                                           memcmp(buf, "HTTP/1.1 200 ", 13))) {
                errno = EPROTO;
                return fail("inet-header");
            }
            off = (size_t)(sep - buf) + 4;
            pending = 0;
            body_start = now();
        }
        if (bytes - off > 100 * MIB - total) {
            errno = EFBIG;
            return fail("inet-size");
        }
        if (out >= 0 && write_loop(out, buf + off, bytes - off) != 0) return fail("inet-write");
        total += bytes - off;
    }
    uint64_t end = now();
    if (out >= 0) {
        if (fsync(out) != 0 || close(out) != 0 || unlink(path) != 0) return fail("inet-sync");
    }
    close(fd);
    if ((total != 100 * MIB && total != 100000000) || !body_start || end <= body_start) {
        errno = EPROTO;
        return fail("inet-incomplete");
    }
    char line[224];
    snprintf(line, sizeof(line),
             "dlbench: internet where=%s bytes=%zu dns_ms=%" PRIu64 " connect_ms=%" PRIu64
             " first_byte_ms=%" PRIu64 " body_ms=%" PRIu64 " MiBps=%.2f\n",
             dir ? dir : "-", total, (t1 - t0) / 1000000, (t2 - t1) / 1000000,
             (body_start - t2) / 1000000, (end - body_start) / 1000000,
             (double)total / MIB / ((double)(end - body_start) / 1e9));
    report(line);
    return 0;
}

/* Small-request latency: what a page load made of many short fetches pays. */
static int latency(void) {
    const char *host = "tetr.io";
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *res = NULL;
    uint64_t t0 = now();
    if (getaddrinfo(host, "80", &hints, &res) != 0 || res == NULL) return fail("lat-dns");
    uint64_t dns_ns = now() - t0;
    char req[128];
    int len = snprintf(req, sizeof(req), "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: dlbench/1\r\n\r\n", host);
    uint64_t conn_sum = 0, ttfb_sum = 0, conn_max = 0, ttfb_max = 0;
    const int rounds = 20;
    for (int i = 0; i < rounds; ++i) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        uint64_t a = now();
        if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) return fail("lat-connect");
        uint64_t b = now();
        if (write_loop(fd, req, (size_t)len) != 0) return fail("lat-send");
        char head[512];
        if (read(fd, head, sizeof(head)) <= 0) return fail("lat-read");
        uint64_t c = now();
        close(fd);
        conn_sum += b - a;
        ttfb_sum += c - b;
        if (b - a > conn_max) conn_max = b - a;
        if (c - b > ttfb_max) ttfb_max = c - b;
    }
    freeaddrinfo(res);
    char line[224];
    snprintf(line, sizeof(line),
             "dlbench: latency host=%s dns_ms=%" PRIu64 " connect_avg_us=%" PRIu64 " connect_max_us=%"
             PRIu64 " req_avg_us=%" PRIu64 " req_max_us=%" PRIu64 " rounds=%d\n",
             host, dns_ns / 1000000, conn_sum / rounds / 1000, conn_max / 1000,
             ttfb_sum / rounds / 1000, ttfb_max / 1000, rounds);
    report(line);
    return 0;
}

/* Same shape against the host-local server: the stack's own round trip, no internet. */
static int latency_local(void) {
    uint64_t conn_sum = 0, req_sum = 0, req_max = 0, req_min = UINT64_MAX;
    const int rounds = 50;
    for (int i = 0; i < rounds; ++i) {
        uint64_t a = now();
        int fd = connect_server(1);
        if (fd < 0) return fail("loc-connect");
        uint64_t b = now();
        char byte;
        if (read(fd, &byte, 1) != 1) return fail("loc-read");
        uint64_t c = now();
        close(fd);
        conn_sum += b - a;
        req_sum += c - b;
        if (c - b > req_max) req_max = c - b;
        if (c - b < req_min) req_min = c - b;
    }
    char line[200];
    snprintf(line, sizeof(line),
             "dlbench: latency-local connect_avg_us=%" PRIu64 " req_avg_us=%" PRIu64 " req_min_us=%"
             PRIu64 " req_max_us=%" PRIu64 " rounds=%d\n",
             conn_sum / rounds / 1000, req_sum / rounds / 1000, req_min / 1000, req_max / 1000, rounds);
    report(line);
    return 0;
}

/* QUIC-shaped download: datagrams from tools/bench/udp-server.py through the
 * stack's UDP path, counting loss by sequence number. */
static int udp_probe(unsigned pps, unsigned count) {
    static unsigned char seen[24000];
    if (!count || count > sizeof(seen)) {
        errno = EINVAL;
        return fail("udp-count");
    }
    memset(seen, 0, count);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return fail("udp-socket");
    struct timeval tv = {.tv_sec = 2};
    int rcvbuf = 4 * MIB;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) != 0)
        return fail("udp-options");
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(SERVER_PORT + 1)};
    inet_pton(AF_INET, SERVER_ADDR, &addr.sin_addr);
    char req[48];
    int len = snprintf(req, sizeof(req), "UDP %u %u", pps, count);
    unsigned got = 0, max_seq = 0;
    uint64_t first = 0, last = 0;
    for (int attempt = 0; attempt < 5 && got == 0; ++attempt) {
        if (sendto(fd, req, (size_t)len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0)
            return fail("udp-send");
        for (;;) {
            unsigned char pkt[2048];
            ssize_t n = recv(fd, pkt, sizeof(pkt), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0) return fail("udp-recv");
            if (n != 1252) {
                errno = EPROTO;
                return fail("udp-size");
            }
            unsigned seq = ((unsigned)pkt[0] << 24) | ((unsigned)pkt[1] << 16) | ((unsigned)pkt[2] << 8) | pkt[3];
            if (seq >= count || seen[seq]) {
                errno = EPROTO;
                return fail("udp-sequence");
            }
            seen[seq] = 1;
            if (got == 0) first = now();
            last = now();
            ++got;
            if (seq > max_seq) max_seq = seq;
            if (got >= count) break;
        }
    }
    close(fd);
    if (!got) {
        errno = ETIMEDOUT;
        return fail("udp-no-data");
    }
    double secs = (double)(last - first) / 1e9;
    char line[200];
    snprintf(line, sizeof(line),
             "dlbench: udp pps=%u count=%u got=%u max_seq=%u lost=%u ms=%" PRIu64 " MiBps=%.2f\n",
             pps, count, got, max_seq, count - got, (last - first) / 1000000,
             secs > 0 ? (double)got * 1252 / MIB / secs : 0.0);
    report(line);
    return 0;
}

/* Wake-up latency probes: what an event-driven browser pays per dependent step. */
struct pingpong { int a, b, rounds; };

static void *echo_thread(void *arg) {
    struct pingpong *pp = arg;
    char c;
    for (int i = 0; i < pp->rounds; ++i) {
        if (read(pp->b, &c, 1) != 1 || write(pp->b, &c, 1) != 1) break;
    }
    return NULL;
}

static void report_avg(const char *label, uint64_t total_ns, int rounds, uint64_t max_ns) {
    char line[160];
    snprintf(line, sizeof(line), "dlbench: wake %s avg_us=%" PRIu64 " max_us=%" PRIu64 " rounds=%d\n",
             label, total_ns / (uint64_t)rounds / 1000, max_ns / 1000, rounds);
    report(line);
}

static int wake_probes(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return fail("wake-socketpair");
    struct pingpong pp = {sv[0], sv[1], 300};
    pthread_t th;
    if (pthread_create(&th, NULL, echo_thread, &pp) != 0) return fail("wake-thread");
    uint64_t sum = 0, max = 0;
    char c = 'x';
    for (int i = 0; i < pp.rounds; ++i) {
        uint64_t a = now();
        if (write(sv[0], &c, 1) != 1 || read(sv[0], &c, 1) != 1) return fail("wake-unix");
        uint64_t d = now() - a;
        sum += d;
        if (d > max) max = d;
    }
    pthread_join(th, NULL);
    report_avg("unix-thread-pingpong", sum, pp.rounds, max);
    close(sv[0]);
    close(sv[1]);

    /* epoll on a non-blocking connect + read, like Chrome's socket layer. */
    uint64_t csum = 0, rsum = 0, cmax = 0, rmax = 0;
    const int rounds = 30;
    for (int i = 0; i < rounds; ++i) {
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(SERVER_PORT)};
        inet_pton(AF_INET, SERVER_ADDR, &addr.sin_addr);
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        int ep = epoll_create1(0);
        struct epoll_event ev = {.events = EPOLLOUT | EPOLLIN, .data.fd = fd}, out;
        epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
        uint64_t a = now();
        int r = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        if (r != 0 && errno != EINPROGRESS) return fail("wake-connect");
        if (epoll_wait(ep, &out, 1, 5000) != 1) return fail("wake-connect-wait");
        uint64_t b = now();
        const char req[] = "1\n";
        if (write(fd, req, 2) != 2) return fail("wake-send");
        ev.events = EPOLLIN;
        epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev);
        if (epoll_wait(ep, &out, 1, 5000) != 1) return fail("wake-read-wait");
        char byte;
        if (read(fd, &byte, 1) != 1) return fail("wake-read");
        uint64_t d = now();
        csum += b - a;
        rsum += d - b;
        if (b - a > cmax) cmax = b - a;
        if (d - b > rmax) rmax = d - b;
        close(ep);
        close(fd);
    }
    report_avg("epoll-connect", csum, rounds, cmax);
    report_avg("epoll-request", rsum, rounds, rmax);

    /* eventfd signalled from another thread while we sit in epoll_wait. */
    sum = 0;
    max = 0;
    for (int i = 0; i < 100; ++i) {
        int efd = eventfd(0, 0);
        int ep = epoll_create1(0);
        struct epoll_event ev = {.events = EPOLLIN, .data.fd = efd}, out;
        epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev);
        struct pingpong sig = {efd, 0, 0};
        uint64_t t_signal = 0;
        (void)sig;
        /* signal ourselves from a helper thread after ~2 ms */
        struct { int fd; uint64_t *t; } arg = {efd, &t_signal};
        pthread_t h;
        void *sig_thread(void *p) {
            struct { int fd; uint64_t *t; } *x = p;
            usleep(2000);
            *x->t = now();
            uint64_t one = 1;
            (void)write(x->fd, &one, sizeof(one));
            return NULL;
        }
        pthread_create(&h, NULL, sig_thread, &arg);
        if (epoll_wait(ep, &out, 1, 5000) != 1) return fail("wake-eventfd");
        uint64_t d = now() - t_signal;
        pthread_join(h, NULL);
        sum += d;
        if (d > max) max = d;
        close(ep);
        close(efd);
    }
    report_avg("eventfd-epoll", sum, 100, max);
    return 0;
}

int main(void) {
    static const char expected[] = "contract=rustos-kvm-launch-desktop-v1\n"
                                   "desktop_id=dlbench.desktop\n";
    char contract[sizeof(expected)];
    FILE *file = fopen("/system/registry/system/kvm-launch-desktop-v1.env", "rb");
    if (file == NULL) return fail("not-armed");
    size_t len = fread(contract, 1, sizeof(contract), file);
    int valid = !ferror(file) && len == sizeof(expected) - 1 &&
                memcmp(contract, expected, len) == 0;
    fclose(file);
    if (!valid) return fail("not-armed");

    for (size_t i = 0; i < sizeof(buf); ++i) buf[i] = (unsigned char)(i * 131 + 7);
    const char *dirs[] = {"/tmp", "/partitions/C"};
    size_t disk_bytes = 64 * (size_t)MIB;
    size_t net_bytes = 256 * (size_t)MIB;
    size_t chunks[] = {64 * 1024, 1024 * 1024};

    if (udp_probe(1000, 3000) != 0 || udp_probe(8000, 24000) != 0 || udp_probe(0, 20000) != 0) return 1;
    const char *opt = getenv("RUSTOS_DLBENCH_INTERNET");
    int external = opt != NULL && strcmp(opt, "1") == 0;
    if (wake_probes() != 0 || latency_local() != 0) return 1;
    if (external && latency() != 0) return 1;
    for (int d = 0; d < 2; ++d) {
        if (access(dirs[d], W_OK) != 0) {
            char line[96];
            snprintf(line, sizeof(line), "dlbench: skip where=%s errno=%d\n", dirs[d], errno);
            report(line);
            continue;
        }
        for (int c = 0; c < 2; ++c)
            if (disk_write(dirs[d], disk_bytes, chunks[c]) != 0) return 1;
    }
    for (int c = 0; c < 2; ++c)
        if (download(NULL, net_bytes, chunks[c]) != 0) return 1;
    for (int d = 0; d < 2; ++d) {
        if (access(dirs[d], W_OK) != 0) continue;
        for (int c = 0; c < 2; ++c)
            if (download(dirs[d], disk_bytes, chunks[c]) != 0) return 1;
    }
    if (external) {
        if (internet(NULL) != 0 || internet("/partitions/C") != 0) return 1;
        report("dlbench: done\n");
    } else {
        report("dlbench: local done internet=disabled\n");
    }
    return 0;
}
