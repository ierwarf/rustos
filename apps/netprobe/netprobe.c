#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netdb.h>
#include <pthread.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "../common/rustos_debug.h"


static void debug_line(const char *message) {
    char record[256];
    size_t len = strlen(message);
    if (len >= sizeof(record)) {
        static const char overflow[] = "netprobe: diagnostic record too long\n";
        (void)rustos_debug_write(overflow, sizeof(overflow) - 1);
        return;
    }
    memcpy(record, message, len);
    record[len] = '\n';
    // One bounded syscall record prevents another service's line from being
    // interleaved between a proof message and its separate terminator.
    (void)rustos_debug_write(record, len + 1);
}

static void log_line(const char *message) {
    // netprobe is deliberately no-display and may have no console consumer.
    // The KVM acceptance gate reads debugcon, so publish lifecycle/proof
    // markers to the same bounded diagnostic ABI used by shell and abifuzz.
    // stdout remains useful when the probe is launched manually.
    debug_line(message);
    printf("%s\r\n", message);
    fflush(stdout);
}

static void log_errno_line(const char *operation, int error) {
    char message[128];
    int written = snprintf(message, sizeof(message), "netprobe: %s failed errno=%d", operation,
                           error);
    if (written > 0 && (size_t)written < sizeof(message)) {
        log_line(message);
    } else {
        log_line("netprobe: failure diagnostic truncated");
    }
}

// One datagram Echo exchange, not a raw socket or a TCP reachability proxy.
#define ECHO_PAYLOAD_BYTES 32
#define ECHO_PACKET_BYTES (8 + ECHO_PAYLOAD_BYTES)
#define GOOGLE_DEADLINE_US 15000000LL

static int64_t monotonic_us(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

static uint16_t icmp_checksum(const unsigned char *packet, size_t length) {
    uint32_t sum = 0;
    for (size_t i = 0; i < length; i += 2) {
        sum += (uint16_t)packet[i] << 8;
        if (i + 1 < length) sum += packet[i + 1];
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static int wait_socket(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t now = monotonic_us();
        if (now < 0) return -1;
        if (now >= deadline) { errno = ETIMEDOUT; return -1; }
        struct pollfd pfd = {.fd = fd, .events = events};
        int result = poll(&pfd, 1, (int)((deadline - now + 999) / 1000));
        if (result < 0 && errno == EINTR) continue;
        if (result == 0) { errno = ETIMEDOUT; return -1; }
        if (result < 0) return -1;
        if (pfd.revents & events) return 0;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) { errno = EIO; return -1; }
    }
}

static int google_ping(void) {
    int64_t start = monotonic_us();
    if (start < 0) { log_errno_line("clock_gettime", errno); return 1; }
    int64_t deadline = start + GOOGLE_DEADLINE_US;
    struct addrinfo hints = {0};
    struct addrinfo *resolved = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    // Use the guest libc resolver, not a baked-in Google address.
    int error = getaddrinfo("google.com", NULL, &hints, &resolved);
    if (error != 0) {
        char message[128];
        snprintf(message, sizeof(message), "netprobe: google DNS failed gai=%d errno=%d", error, errno);
        log_line(message);
        return 1;
    }
    struct sockaddr_in peer = {0};
    for (struct addrinfo *it = resolved; it != NULL; it = it->ai_next) {
        if (it->ai_family == AF_INET && it->ai_addrlen >= sizeof(peer)) {
            memcpy(&peer, it->ai_addr, sizeof(peer));
            break;
        }
    }
    freeaddrinfo(resolved);
    char ip[INET_ADDRSTRLEN];
    if (peer.sin_family != AF_INET || inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip)) == NULL) {
        log_line("netprobe: google DNS returned no IPv4 address");
        return 1;
    }
    peer.sin_port = 0;
    char message[256];
    snprintf(message, sizeof(message), "netprobe: google DNS resolved host=google.com ip=%s", ip);
    log_line(message);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_ICMP);
    if (fd < 0) { log_errno_line("ICMP socket", errno); return 1; }
    const char *operation = "ICMP connect";
    if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) != 0) goto fail;
    struct sockaddr_in local = {0};
    socklen_t local_len = sizeof(local);
    operation = "ICMP getsockname";
    if (getsockname(fd, (struct sockaddr *)&local, &local_len) != 0) goto fail;
    if (local_len < sizeof(local) || local.sin_family != AF_INET || local.sin_port == 0) {
        errno = EPROTO;
        goto fail;
    }
    unsigned char request[ECHO_PACKET_BYTES] = {8, 0, 0, 0, 0, 0, 0, 1};
    memcpy(request + 4, &local.sin_port, sizeof(local.sin_port));
    operation = "getrandom";
    size_t random_bytes = 0;
    while (random_bytes < ECHO_PAYLOAD_BYTES) {
        int64_t now = monotonic_us();
        if (now < 0 || now >= deadline) {
            if (now >= deadline) errno = ETIMEDOUT;
            goto fail;
        }
        ssize_t count = getrandom(request + 8 + random_bytes, ECHO_PAYLOAD_BYTES - random_bytes, GRND_NONBLOCK);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { if (count == 0) errno = EIO; goto fail; }
        random_bytes += (size_t)count;
    }
    uint16_t checksum = htons(icmp_checksum(request, sizeof(request)));
    memcpy(request + 2, &checksum, sizeof(checksum));
    operation = "ICMP send";
    int64_t sent_at = monotonic_us();
    if (sent_at < 0) goto fail;
    for (;;) {
        if (wait_socket(fd, POLLOUT, deadline) != 0) goto fail;
        ssize_t sent = send(fd, request, sizeof(request), 0);
        if (sent < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (sent != (ssize_t)sizeof(request)) { if (sent >= 0) errno = EIO; goto fail; }
        break;
    }
    operation = "ICMP reply";
    for (;;) {
        if (wait_socket(fd, POLLIN, deadline) != 0) goto fail;
        unsigned char reply[256];
        struct sockaddr_in source = {0};
        socklen_t source_len = sizeof(source);
        ssize_t received = recvfrom(fd, reply, sizeof(reply), 0, (struct sockaddr *)&source, &source_len);
        if (received < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (received < 0) goto fail;
        if (received != ECHO_PACKET_BYTES || source_len < sizeof(source) ||
            source.sin_family != AF_INET || source.sin_addr.s_addr != peer.sin_addr.s_addr ||
            reply[0] != 0 || reply[1] != 0 || icmp_checksum(reply, (size_t)received) != 0 ||
            memcmp(reply + 4, request + 4, ECHO_PACKET_BYTES - 4) != 0) continue;
        int64_t finished = monotonic_us();
        if (finished < 0) goto fail;
        if (finished >= deadline) { errno = ETIMEDOUT; goto fail; }
        snprintf(message, sizeof(message),
                 "netprobe: google echo reply host=google.com ip=%s id=%u seq=1 bytes=%d rtt_us=%lld verified=1",
                 ip, (unsigned)ntohs(local.sin_port), ECHO_PAYLOAD_BYTES, (long long)(finished - sent_at));
        log_line(message);
        close(fd);
        return 0;
    }
fail:
    log_errno_line(operation, errno);
    close(fd);
    return 1;
}

// Loopback benchmark: exercises the whole local INET path (compat syscall,
// netd IPC/stream ring, smoltcp, loopback reflection) without depending on
// the external network. Results are measurements, not acceptance markers.
#define BENCH_DEADLINE_US 20000000LL
#define BENCH_TCP_STREAM_BYTES (16u << 20)
#define BENCH_TCP_CHUNK (64u << 10)
#define BENCH_RR_ROUNDS 400
#define BENCH_RR_BYTES 64
#define BENCH_UDP_BURST 2000
#define BENCH_UDP_DATAGRAM 1200

struct bench_peer {
    int fd;
    int ok;
    int error;
    int64_t deadline;
    int64_t wrote_us;
    int64_t shutdown_us;
};

static int bench_write_all(int fd, const unsigned char *data, size_t len, int64_t deadline) {
    while (len != 0) {
        ssize_t sent = send(fd, data, len, MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && errno == EAGAIN) {
            if (wait_socket(fd, POLLOUT, deadline) != 0) return -1;
            continue;
        }
        if (sent <= 0) { if (sent == 0) errno = EIO; return -1; }
        data += sent;
        len -= (size_t)sent;
    }
    return 0;
}

static int bench_read_exact(int fd, unsigned char *data, size_t len, int64_t deadline) {
    while (len != 0) {
        if (wait_socket(fd, POLLIN, deadline) != 0) return -1;
        ssize_t got = recv(fd, data, len, 0);
        if (got < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (got <= 0) { if (got == 0) errno = ECONNRESET; return -1; }
        data += got;
        len -= (size_t)got;
    }
    return 0;
}

static int bench_listener(struct sockaddr_in *bound) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0 ||
        getsockname(fd, (struct sockaddr *)bound, &len) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int bench_connect(const struct sockaddr_in *peer) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (const struct sockaddr *)peer, sizeof(*peer)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

/* Position-dependent stream content: a lost, duplicated or reordered byte
 * shows up as the first mismatching offset. */
static unsigned char bench_pattern(size_t offset) {
    return (unsigned char)(offset ^ (offset >> 8) ^ (offset >> 16) ^ (offset >> 24));
}

static void *bench_tcp_stream_sender(void *opaque) {
    struct bench_peer *peer = opaque;
    static unsigned char chunk[BENCH_TCP_CHUNK];
    for (size_t sent = 0; sent < BENCH_TCP_STREAM_BYTES; sent += sizeof(chunk)) {
        for (size_t i = 0; i < sizeof(chunk); i++) chunk[i] = bench_pattern(sent + i);
        if (bench_write_all(peer->fd, chunk, sizeof(chunk), peer->deadline) != 0) {
            peer->error = errno;
            return NULL;
        }
    }
    peer->wrote_us = monotonic_us();
    if (shutdown(peer->fd, SHUT_WR) != 0) {
        peer->error = errno;
        return NULL;
    }
    peer->shutdown_us = monotonic_us();
    peer->ok = 1;
    return NULL;
}

static void *bench_rr_echo(void *opaque) {
    struct bench_peer *peer = opaque;
    unsigned char message[BENCH_RR_BYTES];
    for (int round = 0; round < BENCH_RR_ROUNDS; round++) {
        if (bench_read_exact(peer->fd, message, sizeof(message), peer->deadline) != 0 ||
            bench_write_all(peer->fd, message, sizeof(message), peer->deadline) != 0) {
            peer->error = errno;
            return NULL;
        }
    }
    peer->ok = 1;
    return NULL;
}

static int compare_i64(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static void bench_report_rr(const char *name, int64_t *samples, int count) {
    qsort(samples, (size_t)count, sizeof(samples[0]), compare_i64);
    int64_t total = 0;
    for (int i = 0; i < count; i++) total += samples[i];
    char message[200];
    snprintf(message, sizeof(message),
             "netprobe: bench %s rounds=%d bytes=%d mean_us=%lld p50_us=%lld p99_us=%lld max_us=%lld",
             name, count, BENCH_RR_BYTES, (long long)(total / count),
             (long long)samples[count / 2], (long long)samples[(count * 99) / 100],
             (long long)samples[count - 1]);
    log_line(message);
}

struct waitall_sender_args {
    int fd;
    const unsigned char *data;
    size_t len;
    int64_t deadline;
    int error;
    int ok;
};

static void *bench_waitall_delayed_sender(void *opaque) {
    struct waitall_sender_args *args = opaque;
    struct timespec pause = {0, 25000000L};
    nanosleep(&pause, NULL);
    if (bench_write_all(args->fd, args->data, args->len, args->deadline) != 0) {
        args->error = errno;
        return NULL;
    }
    args->ok = 1;
    return NULL;
}

static int bench_tcp_edges(int listener, const struct sockaddr_in *addr, int64_t deadline) {
    // (a) EPOLLET on an unfused TCP socket after draining to EAGAIN.
    {
        int cli = bench_connect(addr);
        if (cli < 0) return 1;
        int srv = accept(listener, NULL, NULL);
        if (srv < 0) { close(cli); return 2; }
        // Non-zero timeout on cli keeps cli unattached so srv stays attached & unfused.
        struct timeval tv = {.tv_sec = 0, .tv_usec = 500000};
        if (setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
            bench_write_all(cli, (const unsigned char *)"warm", 4, deadline) != 0) {
            close(srv); close(cli); return 3;
        }
        unsigned char buf[16];
        if (bench_read_exact(srv, buf, 4, deadline) != 0 || memcmp(buf, "warm", 4) != 0) {
            close(srv); close(cli); return 4;
        }
        int fl = fcntl(srv, F_GETFL, 0);
        if (fl < 0 || fcntl(srv, F_SETFL, fl | O_NONBLOCK) != 0) {
            close(srv); close(cli); return 5;
        }
        int epfd = epoll_create1(0);
        if (epfd < 0) { close(srv); close(cli); return 6; }
        struct epoll_event ev = {.events = EPOLLIN | EPOLLET, .data.fd = srv};
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, srv, &ev) != 0) {
            close(epfd); close(srv); close(cli); return 7;
        }
        for (int round = 0; round < 3; round++) {
            char msg[5] = {'e', 'd', 'g', 'e', (char)('0' + round)};
            if (bench_write_all(cli, (const unsigned char *)msg, 5, deadline) != 0) {
                close(epfd); close(srv); close(cli); return 8;
            }
            struct epoll_event out_ev = {0};
            int n = epoll_wait(epfd, &out_ev, 1, 2000);
            if (n != 1 || !(out_ev.events & EPOLLIN)) {
                close(epfd); close(srv); close(cli); return 9;
            }
            size_t got_total = 0;
            unsigned char got_buf[16];
            for (;;) {
                ssize_t r = recv(srv, got_buf + got_total, sizeof(got_buf) - got_total, 0);
                if (r < 0 && errno == EINTR) continue;
                if (r < 0 && errno == EAGAIN) break;
                if (r <= 0) { close(epfd); close(srv); close(cli); return 10; }
                got_total += (size_t)r;
            }
            if (got_total != 5 || memcmp(got_buf, msg, 5) != 0) {
                close(epfd); close(srv); close(cli); return 11;
            }
            if (epoll_wait(epfd, &out_ev, 1, 0) != 0) {
                close(epfd); close(srv); close(cli); return 12;
            }
        }
        close(epfd);
        close(srv);
        close(cli);
    }

    // (b) Post-attach SO_RCVTIMEO retires ring and triggers timely EAGAIN on idle read.
    {
        int cli = bench_connect(addr);
        if (cli < 0) return 20;
        int srv = accept(listener, NULL, NULL);
        if (srv < 0) { close(cli); return 21; }
        unsigned char buf[16];
        if (bench_write_all(cli, (const unsigned char *)"ping", 4, deadline) != 0 ||
            bench_read_exact(srv, buf, 4, deadline) != 0 ||
            bench_write_all(srv, (const unsigned char *)"pong", 4, deadline) != 0 ||
            bench_read_exact(cli, buf, 4, deadline) != 0) {
            close(srv); close(cli); return 22;
        }
        struct timeval tv = {.tv_sec = 0, .tv_usec = 80000};
        if (setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
            close(srv); close(cli); return 23;
        }
        int64_t t0 = monotonic_us();
        ssize_t r = recv(srv, buf, sizeof(buf), 0);
        int saved = errno;
        int64_t dt = monotonic_us() - t0;
        if (r != -1 || (saved != EAGAIN && saved != EWOULDBLOCK) || dt < 40000 || dt >= 2000000) {
            close(srv); close(cli); return 24;
        }
        struct timeval zero_tv = {0, 0};
        if (setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv)) != 0 ||
            bench_write_all(cli, (const unsigned char *)"ok", 2, deadline) != 0 ||
            bench_read_exact(srv, buf, 2, deadline) != 0 || memcmp(buf, "ok", 2) != 0) {
            close(srv); close(cli); return 25;
        }
        close(srv);
        close(cli);
    }

    // (c) Post-attach MSG_WAITALL assembles prefix in ring + tail in socket in FIFO order.
    for (int unfused = 0; unfused < 2; unfused++) {
        int cli = bench_connect(addr);
        if (cli < 0) return 30;
        int srv = accept(listener, NULL, NULL);
        if (srv < 0) { close(cli); return 31; }
        if (unfused) {
            struct timeval tv = {.tv_sec = 0, .tv_usec = 500000};
            if (setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
                close(srv); close(cli); return 32;
            }
        }
        unsigned char warm[4];
        if (bench_write_all(cli, (const unsigned char *)"warm", 4, deadline) != 0 ||
            bench_read_exact(srv, warm, 4, deadline) != 0 ||
            bench_write_all(srv, (const unsigned char *)"ack", 3, deadline) != 0 ||
            bench_read_exact(cli, warm, 3, deadline) != 0) {
            close(srv); close(cli); return 33;
        }
        unsigned char expected[128];
        for (size_t i = 0; i < sizeof(expected); i++) expected[i] = bench_pattern(i + 17 + (size_t)unfused);
        if (bench_write_all(cli, expected, 48, deadline) != 0 ||
            wait_socket(srv, POLLIN, deadline) != 0) {
            close(srv); close(cli); return 34;
        }
        struct waitall_sender_args args = {
            .fd = cli, .data = expected + 48, .len = sizeof(expected) - 48, .deadline = deadline
        };
        pthread_t th;
        if (pthread_create(&th, NULL, bench_waitall_delayed_sender, &args) != 0) {
            close(srv); close(cli); return 35;
        }
        unsigned char assembled[128] = {0};
        ssize_t got = -1;
        do {
            got = recv(srv, assembled, sizeof(assembled), MSG_WAITALL);
        } while (got < 0 && errno == EINTR);
        int recv_err = errno;
        pthread_join(th, NULL);
        close(srv);
        close(cli);
        if (!args.ok || got != (ssize_t)sizeof(assembled) || memcmp(assembled, expected, sizeof(expected)) != 0) {
            errno = recv_err;
            return 36;
        }
    }

    // (d) >16 concurrent TCP sockets attaching/transferring cleanly (20 pairs = 40 sockets).
    {
        enum { CONNS = 20, XFER = 512 };
        int multi_listener = socket(AF_INET, SOCK_STREAM, 0);
        if (multi_listener < 0) return 40;
        struct sockaddr_in maddr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t mlen = sizeof(maddr);
        if (bind(multi_listener, (struct sockaddr *)&maddr, sizeof(maddr)) != 0 ||
            listen(multi_listener, 16) != 0 ||
            getsockname(multi_listener, (struct sockaddr *)&maddr, &mlen) != 0) {
            close(multi_listener); return 41;
        }
        int clis[CONNS], srvs[CONNS];
        for (int i = 0; i < CONNS; i++) { clis[i] = -1; srvs[i] = -1; }
        int fail_code = 0;
        for (int i = 0; i < CONNS; i++) {
            clis[i] = bench_connect(&maddr);
            if (clis[i] < 0) { fail_code = 42; goto cleanup_multi; }
            srvs[i] = accept(multi_listener, NULL, NULL);
            if (srvs[i] < 0) { fail_code = 43; goto cleanup_multi; }
        }
        unsigned char tx[XFER], rx[XFER];
        for (int i = 0; i < CONNS; i++) {
            for (size_t j = 0; j < XFER; j++) tx[j] = bench_pattern((size_t)i * 97 + j);
            if (bench_write_all(clis[i], tx, XFER, deadline) != 0 ||
                bench_read_exact(srvs[i], rx, XFER, deadline) != 0 ||
                memcmp(tx, rx, XFER) != 0) {
                fail_code = 44;
                goto cleanup_multi;
            }
            if (bench_write_all(srvs[i], tx, 64, deadline) != 0 ||
                bench_read_exact(clis[i], rx, 64, deadline) != 0 ||
                memcmp(tx, rx, 64) != 0) {
                fail_code = 45;
                goto cleanup_multi;
            }
        }
cleanup_multi:
        for (int i = 0; i < CONNS; i++) {
            if (srvs[i] >= 0) close(srvs[i]);
            if (clis[i] >= 0) close(clis[i]);
        }
        close(multi_listener);
        if (fail_code != 0) return fail_code;
    }

    log_line("netprobe: bench tcp_edges ok");
    return 0;
}

static int bench_tcp(int64_t deadline) {
    struct sockaddr_in addr = {0};
    int listener = bench_listener(&addr);
    if (listener < 0) { log_errno_line("bench tcp listen", errno); return 1; }
    int status = 1;
    pthread_t thread;
    struct bench_peer peer = {.fd = -1, .deadline = deadline};
    int server;

    // Stream throughput, read through poll()+recv() and then through
    // blocking recv() alone; receive gaps of 0.9 ms or more are counted so a
    // timer-paced stall shows up as such instead of as low bandwidth.
    for (int variant = 0; variant < 2; variant++) {
        peer = (struct bench_peer){.fd = bench_connect(&addr), .deadline = deadline};
        if (peer.fd < 0) { log_errno_line("bench tcp connect", errno); goto out; }
        int server = accept(listener, NULL, NULL);
        if (server < 0) { log_errno_line("bench tcp accept", errno); close(peer.fd); goto out; }
        int64_t start = monotonic_us();
        if (pthread_create(&thread, NULL, bench_tcp_stream_sender, &peer) != 0) {
            log_line("netprobe: bench tcp thread failed");
            close(server);
            close(peer.fd);
            goto out;
        }
        static unsigned char sink[BENCH_TCP_CHUNK];
        size_t received = 0;
        int read_error = 0, calls = 0, slow_gaps = 0;
        long long first_bad = -1;
        int64_t last = start, max_gap = 0;
        int max_gap_call = 0;
        for (;;) {
            if (variant == 0 && wait_socket(server, POLLIN, deadline) != 0) { read_error = errno; break; }
            ssize_t got = recv(server, sink, sizeof(sink), 0);
            if (got < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (got < 0) { read_error = errno; break; }
            int64_t now = monotonic_us();
            int64_t gap = now - last;
            last = now;
            if (gap > max_gap) { max_gap = gap; max_gap_call = calls; }
            if (gap >= 900) slow_gaps++;
            calls++;
            if (got == 0) break;
            for (ssize_t i = 0; first_bad < 0 && i < got; i++)
                if (sink[i] != bench_pattern(received + (size_t)i)) first_bad = (long long)(received + (size_t)i);
            received += (size_t)got;
        }
        int64_t elapsed = monotonic_us() - start;
        pthread_join(thread, NULL);
        close(server);
        close(peer.fd);
        const char *name = variant == 0 ? "tcp_stream" : "tcp_stream_blocking";
        char message[244];
        if (!peer.ok || read_error != 0 || received != BENCH_TCP_STREAM_BYTES || first_bad >= 0) {
            snprintf(message, sizeof(message),
                     "netprobe: bench %s failed received=%zu sender_errno=%d reader_errno=%d first_bad=%lld",
                     name, received, peer.error, read_error, first_bad);
            log_line(message);
            goto out;
        }
        snprintf(message, sizeof(message),
                 "netprobe: bench %s bytes=%zu us=%lld mib_per_s=%lld recv_calls=%d gaps_ge_900us=%d max_gap_us=%lld max_gap_call=%d wrote_at_us=%lld shutdown_us=%lld",
                 name, received, (long long)elapsed,
                 (long long)(elapsed > 0 ? ((int64_t)received * 1000000 / elapsed) >> 20 : 0),
                 calls, slow_gaps, (long long)max_gap, max_gap_call,
                 (long long)(peer.wrote_us - start), (long long)(peer.shutdown_us - peer.wrote_us));
        log_line(message);
    }

    // Request/response latency.
    peer = (struct bench_peer){.fd = bench_connect(&addr), .deadline = deadline};
    if (peer.fd < 0) { log_errno_line("bench tcp rr connect", errno); goto out; }
    server = accept(listener, NULL, NULL);
    if (server < 0) { log_errno_line("bench tcp rr accept", errno); close(peer.fd); goto out; }
    int one = 1;
    (void)setsockopt(server, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    (void)setsockopt(peer.fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (pthread_create(&thread, NULL, bench_rr_echo, &peer) != 0) {
        close(server);
        close(peer.fd);
        goto out;
    }
    static int64_t samples[BENCH_RR_ROUNDS];
    unsigned char ping[BENCH_RR_BYTES];
    memset(ping, 0xa5, sizeof(ping));
    int rounds = 0;
    for (; rounds < BENCH_RR_ROUNDS; rounds++) {
        int64_t sent_at = monotonic_us();
        if (bench_write_all(server, ping, sizeof(ping), deadline) != 0 ||
            bench_read_exact(server, ping, sizeof(ping), deadline) != 0) break;
        samples[rounds] = monotonic_us() - sent_at;
    }
    int rr_error = errno;
    if (rounds < BENCH_RR_ROUNDS) shutdown(server, SHUT_RDWR);
    pthread_join(thread, NULL);
    close(server);
    close(peer.fd);
    if (rounds < BENCH_RR_ROUNDS) { log_errno_line("bench tcp_rr", rr_error); goto out; }
    bench_report_rr("tcp_rr", samples, rounds);
    int edge_case = bench_tcp_edges(listener, &addr, deadline);
    if (edge_case != 0) {
        char message[128];
        snprintf(message, sizeof(message), "netprobe: bench tcp_edges failed case=%d errno=%d", edge_case, errno);
        log_line(message);
        goto out;
    }
    status = 0;
out:
    close(listener);
    return status;
}

static int bench_udp_socket(struct sockaddr_in *bound) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        getsockname(fd, (struct sockaddr *)bound, &len) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

/* Exercise the record queue before timing. This also runs natively, using
 * the exact same Linux syscall shapes as the guest. */
static int bench_udp_records(int a, int b, const struct sockaddr_in *a_addr,
                             const struct sockaddr_in *b_addr, int64_t deadline) {
    struct sockaddr_in from = {0};
    char bytes[3] = {0};
    struct iovec iov[] = {{.iov_base = bytes, .iov_len = 2}, {.iov_base = bytes + 2, .iov_len = 1}};
    struct msghdr msg = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = iov, .msg_iovlen = 2};
    int available = -1;
    if (sendto(a, "abcdef", 6, 0, (const struct sockaddr *)b_addr, sizeof(*b_addr)) != 6 ||
        wait_socket(b, POLLIN, deadline) != 0 || ioctl(b, FIONREAD, &available) != 0 || available != 6) return 1;
    if (recvmsg(b, &msg, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT) != 6 ||
        !(msg.msg_flags & MSG_TRUNC) || msg.msg_namelen != sizeof(from) ||
        from.sin_port != a_addr->sin_port || from.sin_addr.s_addr != a_addr->sin_addr.s_addr ||
        memcmp(bytes, "abc", sizeof(bytes)) != 0) return 2;
    memset(bytes, 0, sizeof(bytes));
    if (recv(b, bytes, sizeof(bytes), MSG_DONTWAIT) != 3 || memcmp(bytes, "abc", 3) != 0) return 3;
    if (sendto(a, "", 0, 0, (const struct sockaddr *)b_addr, sizeof(*b_addr)) != 0 ||
        wait_socket(b, POLLIN, deadline) != 0 || ioctl(b, FIONREAD, &available) != 0 ||
        available != 0 || recv(b, bytes, 0, MSG_DONTWAIT) != 0 ||
        recv(b, bytes, sizeof(bytes), MSG_DONTWAIT) != -1 || errno != EAGAIN) return 4;
    // Enabling ICMP reporting forces IPC for normal data as well. The oldest
    // record must survive that cutover and be read exactly once.
    if (sendto(a, "ipc", 3, 0, (const struct sockaddr *)b_addr, sizeof(*b_addr)) != 3 ||
        wait_socket(b, POLLIN, deadline) != 0) return 5;
    int on = 1, off = 0;
    if (setsockopt(b, IPPROTO_IP, IP_RECVERR, &on, sizeof(on)) != 0 ||
        recv(b, bytes, sizeof(bytes), MSG_DONTWAIT) != 3 || memcmp(bytes, "ipc", 3) != 0 ||
        setsockopt(b, IPPROTO_IP, IP_RECVERR, &off, sizeof(off)) != 0 ||
        recv(b, bytes, sizeof(bytes), MSG_DONTWAIT) != -1 || errno != EAGAIN) return 6;

    // More records than the shared ring can hold: consuming one batch must
    // give netd credit to pull the remaining FIFO suffix out of smoltcp.
    enum { BURST = 40, BATCH = 8 };
    for (uint32_t seq = 0; seq < BURST; seq++) {
        if (sendto(a, &seq, sizeof(seq), 0, (const struct sockaddr *)b_addr, sizeof(*b_addr)) != sizeof(seq)) return 7;
    }
    for (uint32_t next = 0; next < BURST;) {
        struct mmsghdr messages[BATCH] = {0};
        struct iovec vectors[BATCH];
        uint32_t received[BATCH];
        for (int i = 0; i < BATCH; i++) {
            vectors[i] = (struct iovec){.iov_base = &received[i], .iov_len = sizeof(received[i])};
            messages[i].msg_hdr.msg_iov = &vectors[i];
            messages[i].msg_hdr.msg_iovlen = 1;
        }
        if (wait_socket(b, POLLIN, deadline) != 0) return 8;
        int count = recvmmsg(b, messages, BATCH, MSG_DONTWAIT, NULL);
        if (count == -1 && errno == EAGAIN) continue;
        if (count <= 0) return 8;
        for (int i = 0; i < count; i++, next++) {
            if (messages[i].msg_len != sizeof(received[i]) || received[i] != next || next >= BURST) return 9;
        }
    }
    return 0;
}

struct bench_udp_echo {
    int fd;
    int rounds;
    int64_t deadline;
};

static void *bench_udp_echo(void *opaque) {
    struct bench_udp_echo *echo = opaque;
    unsigned char message[BENCH_RR_BYTES];
    for (int round = 0; round < BENCH_RR_ROUNDS; round++) {
        struct sockaddr_in from = {0};
        socklen_t from_len = sizeof(from);
        if (wait_socket(echo->fd, POLLIN, echo->deadline) != 0) return NULL;
        ssize_t got = recvfrom(echo->fd, message, sizeof(message), 0, (struct sockaddr *)&from, &from_len);
        if (got < 0 && (errno == EINTR || errno == EAGAIN)) { round--; continue; }
        if (got <= 0) return NULL;
        if (sendto(echo->fd, message, (size_t)got, 0, (struct sockaddr *)&from, from_len) != got) return NULL;
        echo->rounds = round + 1;
    }
    return NULL;
}

struct bench_udp_sink {
    int fd;
    int received;
    int64_t last_us;
    int64_t deadline;
};

static void *bench_udp_drain(void *opaque) {
    struct bench_udp_sink *sink = opaque;
    unsigned char datagram[BENCH_UDP_DATAGRAM];
    while (sink->received < BENCH_UDP_BURST) {
        // The drain ends 200 ms after the last datagram it saw.
        int64_t wait_until = monotonic_us() + 200000;
        if (wait_until > sink->deadline) wait_until = sink->deadline;
        if (wait_socket(sink->fd, POLLIN, wait_until) != 0) break;
        ssize_t n = recv(sink->fd, datagram, sizeof(datagram), MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n != (ssize_t)sizeof(datagram)) break;
        sink->received++;
        sink->last_us = monotonic_us();
    }
    return NULL;
}

static int bench_udp(int64_t deadline) {
    struct sockaddr_in a_addr = {0}, b_addr = {0};
    int a = bench_udp_socket(&a_addr);
    if (a < 0) { log_errno_line("bench udp socket", errno); return 1; }
    int b = bench_udp_socket(&b_addr);
    if (b < 0) { log_errno_line("bench udp socket", errno); close(a); return 1; }
    int status = 1;

    int records = bench_udp_records(a, b, &a_addr, &b_addr, deadline);
    if (records != 0) {
        char message[128];
        snprintf(message, sizeof(message), "netprobe: bench udp_records failed case=%d errno=%d", records, errno);
        log_line(message);
        goto out;
    }
    log_line("netprobe: bench udp_records ok");

    // Per-call costs on an idle socket: no data moves and the attached
    // ring can answer empty reads and polls without a netd round trip.
    {
        unsigned char scratch[16];
        int64_t t0 = monotonic_us();
        for (int i = 0; i < BENCH_RR_ROUNDS; i++)
            (void)recv(b, scratch, sizeof(scratch), MSG_DONTWAIT);
        int64_t t1 = monotonic_us();
        for (int i = 0; i < BENCH_RR_ROUNDS; i++) {
            struct pollfd pfd = {.fd = b, .events = POLLIN};
            (void)poll(&pfd, 1, 0);
        }
        int64_t t2 = monotonic_us();
        char message[160];
        snprintf(message, sizeof(message),
                 "netprobe: bench udp_call calls=%d recv_eagain_ns=%lld poll0_ns=%lld",
                 BENCH_RR_ROUNDS, (long long)((t1 - t0) * 1000 / BENCH_RR_ROUNDS),
                 (long long)((t2 - t1) * 1000 / BENCH_RR_ROUNDS));
        log_line(message);
    }

    // Request/response latency.
    struct bench_udp_echo echo = {.fd = b, .deadline = deadline};
    pthread_t thread;
    if (pthread_create(&thread, NULL, bench_udp_echo, &echo) != 0) goto out;
    static int64_t samples[BENCH_RR_ROUNDS];
    unsigned char ping[BENCH_RR_BYTES];
    memset(ping, 0x3c, sizeof(ping));
    int rounds = 0;
    for (; rounds < BENCH_RR_ROUNDS; rounds++) {
        int64_t sent_at = monotonic_us();
        if (sendto(a, ping, sizeof(ping), 0, (struct sockaddr *)&b_addr, sizeof(b_addr)) !=
            (ssize_t)sizeof(ping)) break;
        // A 1 s per-round bound turns a lost loopback datagram into a
        // reported failure instead of a stall of the whole benchmark.
        int64_t round_deadline = sent_at + 1000000;
        if (round_deadline > deadline) round_deadline = deadline;
        if (wait_socket(a, POLLIN, round_deadline) != 0) break;
        if (recv(a, ping, sizeof(ping), 0) != (ssize_t)sizeof(ping)) break;
        samples[rounds] = monotonic_us() - sent_at;
    }
    int rr_error = errno;
    if (rounds < BENCH_RR_ROUNDS) {
        // Unblock the echo thread: one datagram per missing round.
        for (int i = echo.rounds; i < BENCH_RR_ROUNDS; i++)
            (void)sendto(a, ping, 1, MSG_DONTWAIT, (struct sockaddr *)&b_addr, sizeof(b_addr));
    }
    pthread_join(thread, NULL);
    if (rounds < BENCH_RR_ROUNDS) {
        char message[128];
        snprintf(message, sizeof(message), "netprobe: bench udp_rr failed rounds=%d errno=%d", rounds, rr_error);
        log_line(message);
        goto out;
    }
    bench_report_rr("udp_rr", samples, rounds);

    // Burst throughput: a receiver thread drains while blocking sends run;
    // loss is reported, not hidden.
    struct bench_udp_sink sink = {.fd = b, .deadline = deadline};
    if (pthread_create(&thread, NULL, bench_udp_drain, &sink) != 0) goto out;
    static unsigned char datagram[BENCH_UDP_DATAGRAM];
    memset(datagram, 0x77, sizeof(datagram));
    int64_t start = monotonic_us();
    int sent = 0;
    for (; sent < BENCH_UDP_BURST; sent++) {
        if (sendto(a, datagram, sizeof(datagram), 0, (struct sockaddr *)&b_addr, sizeof(b_addr)) !=
            (ssize_t)sizeof(datagram)) break;
    }
    int64_t send_done = monotonic_us();
    pthread_join(thread, NULL);
    int64_t elapsed = sink.last_us > start ? sink.last_us - start : 0;
    char message[220];
    snprintf(message, sizeof(message),
             "netprobe: bench udp_burst sent=%d received=%d bytes=%d send_us=%lld drain_us=%lld",
             sent, sink.received, BENCH_UDP_DATAGRAM, (long long)(send_done - start), (long long)elapsed);
    log_line(message);
    status = sent == BENCH_UDP_BURST ? 0 : 1;
out:
    close(a);
    close(b);
    return status;
}

static int bench_loopback(void) {
    int64_t start = monotonic_us();
    if (start < 0) return 1;
    log_line("netprobe: bench begin");
    int tcp = bench_tcp(start + BENCH_DEADLINE_US);
    int udp = bench_udp(monotonic_us() + BENCH_DEADLINE_US);
    char message[96];
    snprintf(message, sizeof(message), "netprobe: bench end tcp=%s udp=%s",
             tcp == 0 ? "ok" : "failed", udp == 0 ? "ok" : "failed");
    log_line(message);
    return tcp != 0 || udp != 0;
}

/* A separate offline control: passt maps the DVM gateway to a listener bound
 * by xtask on the host's loopback. This crosses the actual Ethernet aperture. */
static int bench_dvm_tcp(const char *peer) {
    enum { BYTES = 8 << 20 };
    char *end = NULL;
    unsigned long port = strtoul(peer, &end, 10);
    if (end == peer || *end != ':' || port == 0 || port > 65535 || strlen(end + 1) != 16) {
        log_errno_line("bench dvm_tcp contract", EINVAL);
        return 1;
    }
    const char *hex = end + 1;
    uint64_t cookie = strtoull(hex, &end, 16);
    if (*end || end != hex + 16 || cookie == 0) {
        log_errno_line("bench dvm_tcp contract", EINVAL);
        return 1;
    }
    int64_t started = monotonic_us();
    if (started < 0) { log_errno_line("bench dvm_tcp clock", errno); return 1; }
    int64_t deadline = started + BENCH_DEADLINE_US;
    const char *step = "bench dvm_tcp connect";
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) goto fail;
    struct sockaddr_in remote = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    if (inet_pton(AF_INET, "10.0.2.2", &remote.sin_addr) != 1) { errno = EINVAL; goto fail; }
    if (connect(fd, (struct sockaddr *)&remote, sizeof(remote)) != 0) {
        if (errno != EINPROGRESS || wait_socket(fd, POLLOUT, deadline) != 0) goto fail;
        int error = 0;
        socklen_t len = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0) goto fail;
        if (error != 0) { errno = error; goto fail; }
    }
    unsigned char nonce[8];
    for (unsigned i = 0; i < sizeof(nonce); i++) nonce[i] = (unsigned char)(cookie >> (i * 8));
    if (bench_write_all(fd, nonce, sizeof(nonce), deadline) != 0) goto fail;
    static unsigned char chunk[BENCH_TCP_CHUNK];
    step = "bench dvm_tcp upload";
    int64_t start = monotonic_us();
    if (start < 0) goto fail;
    for (size_t sent = 0; sent < BYTES; sent += sizeof(chunk)) {
        for (size_t i = 0; i < sizeof(chunk); i++) chunk[i] = bench_pattern(sent + i);
        if (bench_write_all(fd, chunk, sizeof(chunk), deadline) != 0) goto fail;
    }
    unsigned char ack = 0;
    if (shutdown(fd, SHUT_WR) != 0 || bench_read_exact(fd, &ack, 1, deadline) != 0) goto fail;
    if (ack != 'K') { errno = EPROTO; goto fail; }
    int64_t received_ack = monotonic_us();
    if (received_ack < 0) goto fail;
    step = "bench dvm_tcp download";
    for (size_t received = 0; received < BYTES; received += sizeof(chunk)) {
        if (bench_read_exact(fd, chunk, sizeof(chunk), deadline) != 0) goto fail;
        for (size_t i = 0; i < sizeof(chunk); i++) {
            if (chunk[i] != bench_pattern(received + i)) { errno = EPROTO; goto fail; }
        }
    }
    // A hangup can be the readable EOF after the verified byte count.
    if (wait_socket(fd, POLLIN, deadline) != 0 && errno != EIO) goto fail;
    if (recv(fd, &ack, 1, MSG_DONTWAIT) != 0) { errno = EPROTO; goto fail; }
    int64_t finish = monotonic_us();
    if (finish < 0) goto fail;
    char message[180];
    snprintf(message, sizeof(message), "netprobe: bench dvm_tcp verified=1 bytes=%d upload_us=%lld download_us=%lld",
             BYTES, (long long)(received_ack - start), (long long)(finish - received_ack));
    log_line(message);
    close(fd);
    return 0;
fail:
    log_errno_line(step, errno);
    if (fd >= 0) close(fd);
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--bench-only") == 0) return bench_loopback();
    int bench_status = 0;
    const char *bench_mode = getenv("RUSTOS_NETPROBE_BENCH");
    if (bench_mode != NULL && strcmp(bench_mode, "1") == 0) bench_status = bench_loopback();
    const char *qemu_mode = getenv("RUSTOS_NETPROBE_QEMU");
    int qemu_gateway = qemu_mode != NULL && strcmp(qemu_mode, "1") == 0;
    const char *dvm_tcp_peer = getenv("RUSTOS_NETPROBE_DVM_PEER");
    if (qemu_gateway && dvm_tcp_peer != NULL) bench_status |= bench_dvm_tcp(dvm_tcp_peer);
    const char *google_mode = getenv("RUSTOS_NETPROBE_GOOGLE");
    int exercise_google = google_mode != NULL && strcmp(google_mode, "1") == 0;
    if (exercise_google && !qemu_gateway) return google_ping();
    const char *target = qemu_gateway ? "10.0.2.2" : "142.250.72.14";
    unsigned short port = qemu_gateway ? 9 : 80;
    log_line(qemu_gateway ? "netprobe: start target=qemu-gateway" : "netprobe: start");

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        log_errno_line("socket", errno);
        return 1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, target, &addr.sin_addr) != 1) {
        log_line("netprobe: inet_pton failed");
        close(fd);
        return 1;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        if (qemu_gateway && errno == ECONNREFUSED) {
            log_line("netprobe: qemu gateway reachable");
            close(fd);
            return (exercise_google && google_ping() != 0) || bench_status;
        }
        log_errno_line("connect", errno);
        close(fd);
        return 1;
    }
    if (qemu_gateway) {
        log_line("netprobe: qemu gateway reachable");
        close(fd);
        return (exercise_google && google_ping() != 0) || bench_status;
    }
    log_line("netprobe: connect ok");

    const char request[] =
        "GET / HTTP/1.0\r\n"
        "Host: google.com\r\n"
        "Connection: close\r\n"
        "\r\n";
    ssize_t sent = send(fd, request, sizeof(request) - 1, 0);
    if (sent < 0) {
        log_errno_line("send", errno);
        close(fd);
        return 1;
    }
    printf("netprobe: sent %ld bytes\r\n", (long)sent);
    fflush(stdout);

    char buffer[512];
    ssize_t received = recv(fd, buffer, sizeof(buffer) - 1, 0);
    if (received < 0) {
        log_errno_line("recv", errno);
        close(fd);
        return 1;
    }
    buffer[received] = '\0';
    printf("netprobe: received %ld bytes\r\n", (long)received);
    printf("netprobe: response begin\r\n%.*s\r\nnetprobe: response end\r\n", (int)received, buffer);
    fflush(stdout);

    close(fd);
    return bench_status;
}
