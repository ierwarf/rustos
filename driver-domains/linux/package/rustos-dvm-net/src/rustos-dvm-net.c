// SPDX-License-Identifier: MIT
// Linux DVM raw Ethernet relay for the fixed RustOS two-ring ivshmem contract.

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/ethtool.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#include <linux/virtio_net.h>
#include <limits.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAGIC "RSDVMNT2"
#define VERSION 2U
#define HEADER_BYTES 4096U
#define SLOT_COUNT 256U
#define SLOT_BYTES 2048U
#define MTU 1514U
#define FLAG_READY 1U
#define FLAG_DVM_READY 2U
#define KNOWN_FLAGS (FLAG_READY | FLAG_DVM_READY)
#define USED_BYTES (HEADER_BYTES + 2U * SLOT_COUNT * SLOT_BYTES)
#define APERTURE_BYTES (2U * 1024U * 1024U)
#define UIO_NAME "rustos-dvm-net"
#define FLAGS 36U
#define TX_HEAD 40U
#define TX_TAIL 44U
#define RX_HEAD 48U
#define RX_TAIL 52U
#define TX_WAIT_ARMED 64U
#define RX_WAIT_ARMED 68U
#define TX_SPACE_ARMED 72U
#define TX_CAPS_OFFSET 76U
#define TX_CAP_GSO_TCPV4 1U
#define TX_GSO_POOL_OFFSET USED_BYTES
#define TX_GSO_POOL_SLOTS 15U
#define TX_GSO_SLOT_BYTES 65536U
#define TX_GSO_SLOT_DESC_BYTES 20U
#define TX_SLOT_GSO_BIT (1U << 31)
#define TX_GSO_FLAG_TCPV4 1U
#define TX_GSO_VALIDATE_PREFIX_BYTES 134U
#define TX_RING HEADER_BYTES
#define RX_RING (HEADER_BYTES + SLOT_COUNT * SLOT_BYTES)
/* Timeout recovers a lost notification and retries transient TX backpressure. */
#define RELAY_WATCHDOG_MS 20
#define TX_RETRY_MS 1
#define ACTIVE_POLL_TURNS 16U
/* A TCP flow through the user-mode network backend is paced by this relay's
 * round trip: the peer window is fixed (no scaling), so each window waits for
 * the ACK to cross guest wake, raw send, backend, raw receive and guest wake
 * again. After any frame moves, keep servicing both directions for this long
 * instead of sleeping, so a reply that is already on its way is not delayed by
 * a wake-up. The doorbell stays disarmed meanwhile, which also spares RustOS an
 * exit per transmit. Idle links never spin. */
#define ACTIVE_SPIN_NS 500000LL
#define ACTIVE_SPIN_CLOCK_STRIDE 16U
#define RAW_SOCKET_BUSY_POLL_US 50

_Static_assert(USED_BYTES <= APERTURE_BYTES, "network rings exceed BAR2");
_Static_assert((FLAGS % _Alignof(uint32_t)) == 0U, "flags must be atomic aligned");
_Static_assert((TX_HEAD % _Alignof(uint32_t)) == 0U, "tx head must be atomic aligned");
_Static_assert((TX_TAIL % _Alignof(uint32_t)) == 0U, "tx tail must be atomic aligned");
_Static_assert((RX_HEAD % _Alignof(uint32_t)) == 0U, "rx head must be atomic aligned");
_Static_assert((RX_TAIL % _Alignof(uint32_t)) == 0U, "rx tail must be atomic aligned");
_Static_assert((TX_WAIT_ARMED % _Alignof(uint32_t)) == 0U, "tx wait must be atomic aligned");
_Static_assert((RX_WAIT_ARMED % _Alignof(uint32_t)) == 0U, "rx wait must be atomic aligned");
_Static_assert((TX_SPACE_ARMED % _Alignof(uint32_t)) == 0U, "tx space wait must be atomic aligned");
_Static_assert((TX_CAPS_OFFSET % _Alignof(uint32_t)) == 0U, "tx caps must be atomic aligned");
_Static_assert(TX_GSO_POOL_OFFSET + TX_GSO_POOL_SLOTS * TX_GSO_SLOT_BYTES <= APERTURE_BYTES, "tx gso pool exceeds BAR2");

struct shared_net { int fd; volatile uint8_t *base; size_t bytes; uint32_t tx_tail; uint32_t rx_head; int last_tx_errno; int last_tx_is_gso; int doorbell; };
struct raw_endpoint { int fd; struct sockaddr_ll address; int tx_gso_fd; struct sockaddr_ll tx_gso_address; uint32_t tx_caps; };

static void relay_log(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void close_shared(struct shared_net *net);

static void relay_log(const char *format, ...) {
    char line[512];
    va_list arguments;
    int length;
    va_start(arguments, format);
    length = vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    if (length <= 0) return;
    if ((size_t)length >= sizeof(line)) length = (int)sizeof(line) - 1;
    (void)write(STDERR_FILENO, line, (size_t)length);
}

static uint32_t le32(const volatile uint8_t *p) { return __atomic_load_n((const volatile uint32_t *)p, __ATOMIC_ACQUIRE); }
static uint64_t le64(const volatile uint8_t *p) { uint64_t v = 0; unsigned int i; for (i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8U * i); return v; }
static void put32(volatile uint8_t *p, uint32_t v) { __atomic_store_n((volatile uint32_t *)p, v, __ATOMIC_RELEASE); }

static int take_rustos_arm(volatile uint8_t *base, unsigned int offset) {
    volatile uint32_t *arm = (volatile uint32_t *)(base + offset);
    return __atomic_load_n(arm, __ATOMIC_ACQUIRE) == 1U &&
           __atomic_exchange_n(arm, 0U, __ATOMIC_ACQ_REL) == 1U;
}

/* Publish RX head / TX tail first, then fence before looking at the arms.
 * Pair with the RustOS endpoint's arm/recheck. The same vector carries both
 * kinds of progress, and two publications need at most one kick. */
static int notify_rustos_progress(const struct shared_net *net, int rx, int tx_space) {
    if (!net->doorbell || (!rx && !tx_space)) return 0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    int wake = rx && take_rustos_arm(net->base, RX_WAIT_ARMED);
    if (tx_space) wake |= take_rustos_arm(net->base, TX_SPACE_ARMED);
    if (!wake) return 0;
    int32_t kick = 1;
    return write(net->fd, &kick, sizeof(kick)) == sizeof(kick) ? 0 : -1;
}

static unsigned int arm_tx_wait(const struct shared_net *net) {
    put32(net->base + TX_WAIT_ARMED, 1U);
    /* Pair with the RustOS producer's fence after publishing its cursor. */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    uint32_t pending = le32(net->base + TX_HEAD) - net->tx_tail;
    return pending <= SLOT_COUNT ? pending : 0;
}

static int read_text_file(const char *path, char *buffer, size_t capacity) {
    ssize_t count; int fd;
    if (capacity < 2U) { errno = EINVAL; return -1; }
    fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) return -1;
    count = read(fd, buffer, capacity - 1U); close(fd);
    if (count <= 0 || (size_t)count >= capacity) { errno = EPROTO; return -1; }
    while (count > 0 && (buffer[count - 1] == '\n' || buffer[count - 1] == '\r' || buffer[count - 1] == ' ' || buffer[count - 1] == '\t')) count--;
    buffer[count] = '\0';
    if (count == 0) { errno = EPROTO; return -1; }
    return 0;
}

static int read_u64_file(const char *path, uint64_t *value) {
    char text[64], *end = NULL; unsigned long long parsed;
    if (read_text_file(path, text, sizeof(text))) return -1;
    errno = 0; parsed = strtoull(text, &end, 0);
    if (errno || end == text || *end != '\0') { errno = EPROTO; return -1; }
    *value = (uint64_t)parsed; return 0;
}

static int find_uio(char *name, size_t name_capacity) {
    DIR *dir = opendir("/sys/class/uio"); struct dirent *entry; char selected[32] = "";
    if (!dir) return -1;
    while ((entry = readdir(dir))) {
        char path[PATH_MAX], value[64];
        if (strncmp(entry->d_name, "uio", 3U) != 0 || entry->d_name[3] == '\0') continue;
        if (snprintf(path, sizeof(path), "/sys/class/uio/%s/name", entry->d_name) >= (int)sizeof(path) || read_text_file(path, value, sizeof(value)) || strcmp(value, UIO_NAME)) continue;
        if (selected[0] != '\0') { closedir(dir); errno = EEXIST; return -1; }
        if (snprintf(selected, sizeof(selected), "%s", entry->d_name) >= (int)sizeof(selected)) { closedir(dir); errno = ENAMETOOLONG; return -1; }
    }
    closedir(dir);
    if (selected[0] == '\0') { errno = ENODEV; return -1; }
    {
        char path[PATH_MAX]; uint64_t bytes;
        if (snprintf(path, sizeof(path), "/sys/class/uio/%s/maps/map0/size", selected) >= (int)sizeof(path) || read_u64_file(path, &bytes) || bytes != APERTURE_BYTES) { errno = EPROTO; return -1; }
    }
    if (snprintf(name, name_capacity, "%s", selected) >= (int)name_capacity) { errno = ENAMETOOLONG; return -1; }
    return 0;
}

static int header_is_valid(const volatile uint8_t *base) {
    uint32_t flags = le32(base + FLAGS), tx_head = le32(base + TX_HEAD), tx_tail = le32(base + TX_TAIL), rx_head = le32(base + RX_HEAD), rx_tail = le32(base + RX_TAIL);
    return memcmp((const void *)base, MAGIC, 8) == 0 && le32(base + 8) == VERSION && le32(base + 12) == HEADER_BYTES && le64(base + 16) == APERTURE_BYTES && le32(base + 24) == SLOT_COUNT && le32(base + 28) == SLOT_BYTES && le32(base + 32) == MTU && (flags & FLAG_READY) != 0 && (flags & ~KNOWN_FLAGS) == 0 && le64(base + 56) != 0 && tx_head - tx_tail <= SLOT_COUNT && rx_head - rx_tail <= SLOT_COUNT;
}

static int open_shared(struct shared_net *net) {
    char name[32], path[PATH_MAX], version[16];
    memset(net, 0, sizeof(*net)); net->fd = -1;
    if (find_uio(name, sizeof(name))) return -1;
    if (snprintf(path, sizeof(path), "/sys/class/uio/%s/version", name) >= (int)sizeof(path) ||
        read_text_file(path, version, sizeof(version))) return -1;
    if (strcmp(version, "1") && strcmp(version, "2")) { errno = EPROTO; return -1; }
    net->doorbell = !strcmp(version, "2");
    if (snprintf(path, sizeof(path), "/dev/%s", name) >= (int)sizeof(path)) return -1;
    net->fd = open(path, O_RDWR | O_CLOEXEC); if (net->fd < 0) return -1;
    net->base = mmap(NULL, APERTURE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, net->fd, 0);
    if (net->base == MAP_FAILED) { net->base = NULL; close(net->fd); net->fd = -1; return -1; }
    net->bytes = APERTURE_BYTES;
    if (!header_is_valid(net->base)) { errno = EPROTO; close_shared(net); return -1; }
    net->tx_tail = le32(net->base + TX_TAIL); net->rx_head = le32(net->base + RX_HEAD); return 0;
}

static void close_shared(struct shared_net *net) {
    if (net->base && net->base != MAP_FAILED) munmap((void *)net->base, net->bytes);
    if (net->fd >= 0) close(net->fd);
    memset(net, 0, sizeof(*net)); net->fd = -1;
}

static volatile uint8_t *slot(volatile uint8_t *base, uint32_t ring, uint32_t seq) { return base + ring + (seq % SLOT_COUNT) * SLOT_BYTES; }

/* Slot payloads start at offset 4 and are 4-byte aligned. Keep every shared
 * access volatile; the local buffer needs no alignment and can use memcpy.
 * Do not round up: the caller may read or publish only the validated length. */
static __attribute__((unused)) void frame_from_shared(uint8_t *dst, const volatile uint8_t *src, size_t len) {
    size_t i = 0;
    if (len >= sizeof(uint32_t) && (((uintptr_t)src & 7U) != 0U)) {
        uint32_t word = *(const volatile uint32_t *)src;
        memcpy(dst, &word, sizeof(word));
        i += sizeof(uint32_t);
    }
    for (; len - i >= sizeof(uint64_t); i += sizeof(uint64_t)) {
        uint64_t word = *(const volatile uint64_t *)(src + i);
        memcpy(dst + i, &word, sizeof(word));
    }
    if (len - i >= sizeof(uint32_t)) {
        uint32_t word = *(const volatile uint32_t *)(src + i);
        memcpy(dst + i, &word, sizeof(word));
        i += sizeof(uint32_t);
    }
    for (; i < len; ++i) dst[i] = src[i];
}

static __attribute__((unused)) void frame_to_shared(volatile uint8_t *dst, const uint8_t *src, size_t len) {
    size_t i = 0;
    if (len >= sizeof(uint32_t) && (((uintptr_t)dst & 7U) != 0U)) {
        uint32_t word;
        memcpy(&word, src, sizeof(word));
        *(volatile uint32_t *)dst = word;
        i += sizeof(uint32_t);
    }
    for (; len - i >= sizeof(uint64_t); i += sizeof(uint64_t)) {
        uint64_t word;
        memcpy(&word, src + i, sizeof(word));
        *(volatile uint64_t *)(dst + i) = word;
    }
    if (len - i >= sizeof(uint32_t)) {
        uint32_t word;
        memcpy(&word, src + i, sizeof(word));
        *(volatile uint32_t *)(dst + i) = word;
        i += sizeof(uint32_t);
    }
    for (; i < len; ++i) dst[i] = src[i];
}

static int interface_flags(const char *name, struct ifreq *request) {
    int fd;
    if (strnlen(name, IFNAMSIZ) >= IFNAMSIZ) { errno = ENAMETOOLONG; return -1; }
    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    memset(request, 0, sizeof(*request));
    memcpy(request->ifr_name, name, strlen(name) + 1U);
    if (ioctl(fd, SIOCGIFFLAGS, request)) { close(fd); return -1; }
    close(fd); return 0;
}

static int activate_interface(const char *name) {
    int fd; struct ifreq request;
    if (interface_flags(name, &request)) return -1;
    if (request.ifr_flags & IFF_UP) return 0;
    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    request.ifr_flags |= IFF_UP;
    if (ioctl(fd, SIOCSIFFLAGS, &request)) { close(fd); return -1; }
    close(fd); return 0;
}

/* AF_PACKET observes ingress after GRO. The shared ABI carries one wire
 * frame per slot and deliberately rejects oversized records. */
static int disable_gro(const char *name) {
    struct ifreq request = {0};
    struct ethtool_value gro = { .cmd = ETHTOOL_SGRO, .data = 0 };
    if (strnlen(name, IFNAMSIZ) >= IFNAMSIZ) { errno = ENAMETOOLONG; return -1; }
    memcpy(request.ifr_name, name, strlen(name) + 1U);
    request.ifr_data = (void *)&gro;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int result = ioctl(fd, SIOCETHTOOL, &request);
    if (result == 0) {
        gro.cmd = ETHTOOL_GGRO;
        result = ioctl(fd, SIOCETHTOOL, &request);
        if (result == 0 && gro.data != 0) { errno = EPROTO; result = -1; }
    }
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return result;
}

static int query_ethtool_value(const char *name, uint32_t cmd) {
    struct ifreq request = {0};
    struct ethtool_value val = { .cmd = cmd, .data = 0 };
    if (strnlen(name, IFNAMSIZ) >= IFNAMSIZ) { errno = ENAMETOOLONG; return -1; }
    memcpy(request.ifr_name, name, strlen(name) + 1U);
    request.ifr_data = (void *)&val;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int result = ioctl(fd, SIOCETHTOOL, &request);
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    if (result != 0) return -1;
    return val.data != 0 ? 1 : 0;
}

static void open_tx_gso_socket(struct raw_endpoint *endpoint) {
    int sndbuf = 2 * 1024 * 1024;
    int vnet_hdr = 1;
    endpoint->tx_gso_fd = -1;
    endpoint->tx_caps = 0;
    int ggso = query_ethtool_value("eth0", ETHTOOL_GGSO);
    int gtso = query_ethtool_value("eth0", ETHTOOL_GTSO);
    int gsg = query_ethtool_value("eth0", ETHTOOL_GSG);
    /* A vnet-header GSO frame is segmented by the Linux stack when the NIC has
     * no TSO (validate_xmit_skb), so a user-mode backend without offloads
     * still receives 64 KiB hand-offs from RustOS instead of per-MTU slots. */
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        relay_log("rustos-dvm-net: tx_gso socket failed errno=%d\n", errno);
        return;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &sndbuf, sizeof(sndbuf)) != 0)
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    if (setsockopt(fd, SOL_PACKET, PACKET_VNET_HDR, &vnet_hdr, sizeof(vnet_hdr)) != 0) {
        relay_log("rustos-dvm-net: PACKET_VNET_HDR failed errno=%d\n", errno);
        close(fd);
        return;
    }
    struct sockaddr_ll addr = {0};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = 0;
    addr.sll_ifindex = endpoint->address.sll_ifindex;
    if (!addr.sll_ifindex || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        relay_log("rustos-dvm-net: tx_gso bind failed errno=%d\n", errno);
        close(fd);
        return;
    }
    /* packet_snd reads skb->protocol from msg_name->sll_protocol; keep bind
     * protocol at 0 so no RX packets queue on tx_gso_fd, while TX stamps IPv4.
     * Only bypass qdisc when the NIC provides hardware TSO: dev_direct_xmit()
     * skips validate_xmit_skb() software segmentation. */
    int qdisc_bypass = 0;
#ifdef PACKET_QDISC_BYPASS
    if (gtso > 0) {
        int one = 1;
        if (setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one)) == 0)
            qdisc_bypass = 1;
    }
#endif
    addr.sll_protocol = htons(ETH_P_IP);
    endpoint->tx_gso_fd = fd;
    endpoint->tx_gso_address = addr;
    endpoint->tx_caps = TX_CAP_GSO_TCPV4;
    relay_log("rustos-dvm-net: tx_gso enabled ggso=%d gtso=%d gsg=%d qdisc_bypass=%d%s\n",
              ggso, gtso, gsg, qdisc_bypass,
              gtso > 0 ? "" : " segmentation=software");
}

static int raw_socket(struct raw_endpoint *endpoint) {
    int ignore = 1;
    int rcvbuf = 4 * 1024 * 1024;
    int sndbuf = 2 * 1024 * 1024;
    memset(endpoint, 0, sizeof(*endpoint));
    endpoint->tx_gso_fd = -1;
    endpoint->fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (endpoint->fd < 0) return -1;
    if (setsockopt(endpoint->fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) != 0)
        (void)setsockopt(endpoint->fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    if (setsockopt(endpoint->fd, SOL_SOCKET, SO_SNDBUFFORCE, &sndbuf, sizeof(sndbuf)) != 0)
        (void)setsockopt(endpoint->fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    endpoint->address.sll_family = AF_PACKET;
    endpoint->address.sll_protocol = htons(ETH_P_ALL);
    endpoint->address.sll_ifindex = if_nametoindex("eth0");
    if (!endpoint->address.sll_ifindex || bind(endpoint->fd, (struct sockaddr *)&endpoint->address, sizeof(endpoint->address))) { close(endpoint->fd); return -1; }
    if (setsockopt(endpoint->fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &ignore, sizeof(ignore))) {
        int saved_errno = errno;
        close(endpoint->fd);
        errno = saved_errno;
        return -1;
    }
#ifdef PACKET_QDISC_BYPASS
    {
        int one = 1;
        (void)setsockopt(endpoint->fd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one));
    }
#endif
#ifdef SO_BUSY_POLL
    {
        int busy_poll_us = RAW_SOCKET_BUSY_POLL_US;
        (void)setsockopt(endpoint->fd, SOL_SOCKET, SO_BUSY_POLL, &busy_poll_us, sizeof(busy_poll_us));
    }
#endif
    open_tx_gso_socket(endpoint);
    return 0;
}

static void mark_dvm_ready(struct shared_net *net) {
    (void)__atomic_fetch_or((volatile uint32_t *)(net->base + FLAGS), FLAG_DVM_READY, __ATOMIC_ACQ_REL);
}

struct tx_gso_slot_desc {
    uint32_t pool_slot;
    uint32_t frame_len;
    uint16_t gso_size;
    uint16_t hdr_len;
    uint16_t csum_start;
    uint16_t csum_offset;
    uint16_t flags;
    uint16_t reserved;
};

static uint16_t decode_u16_le(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t decode_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void decode_tx_gso_desc(const uint8_t *raw, struct tx_gso_slot_desc *out) {
    out->pool_slot = decode_u32_le(raw);
    out->frame_len = decode_u32_le(raw + 4U);
    out->gso_size = decode_u16_le(raw + 8U);
    out->hdr_len = decode_u16_le(raw + 10U);
    out->csum_start = decode_u16_le(raw + 12U);
    out->csum_offset = decode_u16_le(raw + 14U);
    out->flags = decode_u16_le(raw + 16U);
    out->reserved = decode_u16_le(raw + 18U);
}

static int validate_tx_gso_slot(
    const struct shared_net *net,
    const struct tx_gso_slot_desc *desc,
    const volatile uint8_t **out_pool_ptr
) {
    if (desc->pool_slot >= TX_GSO_POOL_SLOTS ||
        desc->flags != TX_GSO_FLAG_TCPV4 ||
        desc->reserved != 0U ||
        desc->gso_size == 0U ||
        desc->hdr_len < 54U ||
        (uint32_t)desc->hdr_len + (uint32_t)desc->gso_size > MTU ||
        desc->csum_start < 34U ||
        desc->csum_offset != 16U ||
        (uint32_t)desc->csum_start + (uint32_t)desc->csum_offset + 2U > (uint32_t)desc->hdr_len ||
        desc->frame_len > TX_GSO_SLOT_BYTES ||
        desc->frame_len <= (uint32_t)desc->hdr_len + (uint32_t)desc->gso_size) {
        return -1;
    }
    const volatile uint8_t *pool_ptr =
        net->base + TX_GSO_POOL_OFFSET + (size_t)desc->pool_slot * (size_t)TX_GSO_SLOT_BYTES;
    size_t prefix_len = desc->frame_len < TX_GSO_VALIDATE_PREFIX_BYTES
        ? (size_t)desc->frame_len
        : (size_t)TX_GSO_VALIDATE_PREFIX_BYTES;
    uint8_t prefix[TX_GSO_VALIDATE_PREFIX_BYTES];
    frame_from_shared(prefix, pool_ptr, prefix_len);
    if (prefix[12] != 0x08U || prefix[13] != 0x00U) return -1;
    const uint8_t *ip = prefix + 14U;
    if ((ip[0] >> 4) != 4U) return -1;
    unsigned int ihl = (unsigned int)(ip[0] & 0x0fU) * 4U;
    if (ihl < 20U || 14U + ihl + 20U > desc->frame_len || 14U + ihl + 20U > prefix_len) return -1;
    unsigned int total_len = ((unsigned int)ip[2] << 8) | (unsigned int)ip[3];
    if (total_len != desc->frame_len - 14U) return -1;
    unsigned int frag = ((unsigned int)ip[6] << 8) | (unsigned int)ip[7];
    if ((frag & 0x3fffU) != 0U || ip[9] != 6U) return -1;
    uint32_t sum = 0;
    for (unsigned int i = 0; i < ihl; i += 2U) {
        sum += ((uint32_t)ip[i] << 8) | (uint32_t)ip[i + 1U];
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    if (sum != 0xffffU) return -1;
    const uint8_t *tcp = prefix + 14U + ihl;
    unsigned int tcp_doff = (unsigned int)(tcp[12] >> 4) * 4U;
    if (tcp_doff < 20U || 14U + ihl + tcp_doff > desc->frame_len || 14U + ihl + tcp_doff > prefix_len) return -1;
    if ((uint32_t)desc->csum_start != 14U + ihl || (uint32_t)desc->hdr_len != 14U + ihl + tcp_doff) return -1;
    if ((tcp[13] & (0x02U | 0x04U | 0x20U)) != 0U) return -1;
    *out_pool_ptr = pool_ptr;
    return 0;
}

static void drain_tx(const struct raw_endpoint *raw, struct shared_net *net) {
    static struct iovec tx_iov[SLOT_COUNT][2];
    static struct mmsghdr tx_msgs[SLOT_COUNT];
    static struct virtio_net_hdr tx_vnet_hdr[SLOT_COUNT];
    uint32_t head = le32(net->base + TX_HEAD);
    while (head - net->tx_tail <= SLOT_COUNT && head != net->tx_tail) {
        uint32_t pending = head - net->tx_tail;
        unsigned int batch = 0;
        int batch_is_gso = -1;
        uint32_t cur_tail = net->tx_tail;
        while (batch < pending) {
            volatile uint8_t *s = slot(net->base, TX_RING, cur_tail);
            uint32_t len_word = le32(s);
            if (len_word & TX_SLOT_GSO_BIT) {
                if (batch > 0 && batch_is_gso == 0) break;
                int gso_ok = (raw->tx_caps & TX_CAP_GSO_TCPV4) != 0 &&
                             raw->tx_gso_fd >= 0 &&
                             (len_word & ~TX_SLOT_GSO_BIT) == TX_GSO_SLOT_DESC_BYTES;
                struct tx_gso_slot_desc desc;
                const volatile uint8_t *pool_ptr = NULL;
                if (gso_ok) {
                    uint8_t raw_desc[TX_GSO_SLOT_DESC_BYTES];
                    frame_from_shared(raw_desc, s + 4U, sizeof(raw_desc));
                    decode_tx_gso_desc(raw_desc, &desc);
                    gso_ok = validate_tx_gso_slot(net, &desc, &pool_ptr) == 0;
                }
                if (!gso_ok) {
                    if (batch > 0) break;
                    cur_tail++;
                    net->tx_tail = cur_tail;
                    put32(net->base + TX_TAIL, cur_tail);
                    pending--;
                    continue;
                }
                memset(&tx_vnet_hdr[batch], 0, sizeof(tx_vnet_hdr[batch]));
                tx_vnet_hdr[batch].flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
                tx_vnet_hdr[batch].gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
                tx_vnet_hdr[batch].hdr_len = desc.hdr_len;
                tx_vnet_hdr[batch].gso_size = desc.gso_size;
                tx_vnet_hdr[batch].csum_start = desc.csum_start;
                tx_vnet_hdr[batch].csum_offset = desc.csum_offset;
                tx_iov[batch][0].iov_base = &tx_vnet_hdr[batch];
                tx_iov[batch][0].iov_len = sizeof(tx_vnet_hdr[batch]);
                tx_iov[batch][1].iov_base = (void *)(uintptr_t)pool_ptr;
                tx_iov[batch][1].iov_len = desc.frame_len;
                tx_msgs[batch].msg_hdr.msg_name = raw->tx_gso_address.sll_family ? (void *)&raw->tx_gso_address : NULL;
                tx_msgs[batch].msg_hdr.msg_namelen = raw->tx_gso_address.sll_family ? sizeof(raw->tx_gso_address) : 0;
                tx_msgs[batch].msg_hdr.msg_iov = &tx_iov[batch][0];
                tx_msgs[batch].msg_hdr.msg_iovlen = 2;
                tx_msgs[batch].msg_len = 0;
                batch_is_gso = 1;
                batch++;
                cur_tail++;
                continue;
            }
            if (batch > 0 && batch_is_gso == 1) break;
            uint32_t len = len_word;
            if (len == 0 || len > MTU) {
                if (batch > 0) break;
                /* A malformed length must not wedge the whole TX ring: the slot is
                 * already published, so drop it and advance past it. */
                cur_tail++;
                net->tx_tail = cur_tail;
                put32(net->base + TX_TAIL, cur_tail);
                pending--;
                continue;
            }
            tx_iov[batch][0].iov_base = (void *)(uintptr_t)(s + 4U);
            tx_iov[batch][0].iov_len = len;
            tx_msgs[batch].msg_hdr.msg_name = raw->address.sll_family ? (void *)&raw->address : NULL;
            tx_msgs[batch].msg_hdr.msg_namelen = raw->address.sll_family ? sizeof(raw->address) : 0;
            tx_msgs[batch].msg_hdr.msg_iov = &tx_iov[batch][0];
            tx_msgs[batch].msg_hdr.msg_iovlen = 1;
            tx_msgs[batch].msg_len = 0;
            batch_is_gso = 0;
            batch++;
            cur_tail++;
        }
        if (batch == 0) break;
        int tx_fd = batch_is_gso ? raw->tx_gso_fd : raw->fd;
        int sent = sendmmsg(tx_fd, tx_msgs, batch, MSG_DONTWAIT);
        if (sent > 0) {
            if (batch_is_gso) {
                static uint64_t gso_sent;
                uint64_t before = gso_sent;
                gso_sent += (uint64_t)sent;
                /* Evidence that RustOS hand-offs reach the vnet-header socket:
                 * log the first one, then each time the count doubles. */
                if (before == 0 || __builtin_clzll(before) != __builtin_clzll(gso_sent))
                    relay_log("rustos-dvm-net: tx_gso frames=%llu\n", (unsigned long long)gso_sent);
            }
            net->last_tx_errno = 0;
            net->last_tx_is_gso = 0;
            net->tx_tail += (uint32_t)sent;
            put32(net->base + TX_TAIL, net->tx_tail);
        }
        if (sent < (int)batch) {
            int tx_errno = sent < 0 ? errno : EAGAIN;
            if (tx_errno != EAGAIN && tx_errno != EWOULDBLOCK && tx_errno != net->last_tx_errno) {
                struct ifreq state;
                unsigned int flags = interface_flags("eth0", &state) ? 0U : (unsigned int)state.ifr_flags;
                relay_log("rustos-dvm-net: transmit paused errno=%d flags=0x%x\n", tx_errno, flags);
            }
            net->last_tx_errno = tx_errno;
            net->last_tx_is_gso = batch_is_gso;
            return;
        }
        head = le32(net->base + TX_HEAD);
    }
}

static void drain_rx(const struct raw_endpoint *raw, struct shared_net *net) {
    static struct iovec rx_iov[SLOT_COUNT];
    static struct mmsghdr rx_msgs[SLOT_COUNT];
    static int rx_inited = 0;
    if (!rx_inited) {
        for (unsigned int i = 0; i < SLOT_COUNT; ++i) {
            rx_msgs[i].msg_hdr.msg_iov = &rx_iov[i];
            rx_msgs[i].msg_hdr.msg_iovlen = 1;
        }
        rx_inited = 1;
    }
    uint32_t tail = le32(net->base + RX_TAIL);
    uint32_t used = net->rx_head - tail;
    if (used >= SLOT_COUNT) return;
    unsigned int free_slots = SLOT_COUNT - used;
    for (unsigned int i = 0; i < free_slots; ++i) {
        volatile uint8_t *s = slot(net->base, RX_RING, net->rx_head + i);
        rx_iov[i].iov_base = (void *)(uintptr_t)(s + 4U);
        rx_iov[i].iov_len = MTU;
    }
    int count = recvmmsg(raw->fd, rx_msgs, free_slots, MSG_DONTWAIT | MSG_TRUNC, NULL);
    if (count <= 0) return;
    uint32_t produced = 0;
    for (int i = 0; i < count; ++i) {
        unsigned int len = rx_msgs[i].msg_len;
        rx_msgs[i].msg_len = 0;
        rx_msgs[i].msg_hdr.msg_flags = 0;
        if (len == 0 || len > MTU) continue;
        volatile uint8_t *dst = slot(net->base, RX_RING, net->rx_head + produced);
        if (produced != (uint32_t)i) {
            volatile uint8_t *src = slot(net->base, RX_RING, net->rx_head + (uint32_t)i);
            uint8_t tmp[MTU];
            frame_from_shared(tmp, src + 4U, (size_t)len);
            frame_to_shared(dst + 4U, tmp, (size_t)len);
        }
        put32(dst, (uint32_t)len);
        produced++;
    }
    if (produced > 0) {
        net->rx_head += produced;
        put32(net->base + RX_HEAD, net->rx_head);
    }
}

static int64_t monotonic_ns(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec;
}

/* Services TX and RX without sleeping until ACTIVE_SPIN_NS passes with no
 * frame moving in either direction. Returns -1 on a kick failure. */
static int spin_while_active(struct shared_net *net, const struct raw_endpoint *raw) {
    int64_t deadline = monotonic_ns() + ACTIVE_SPIN_NS;
    unsigned int idle_spins = 0U;
    for (;;) {
        uint32_t tx_before = net->tx_tail, rx_before = net->rx_head;
        drain_tx(raw, net);
        drain_rx(raw, net);
        if (notify_rustos_progress(net, net->rx_head != rx_before, net->tx_tail != tx_before) < 0)
            return -1;
        if (net->tx_tail != tx_before || net->rx_head != rx_before) {
            deadline = monotonic_ns() + ACTIVE_SPIN_NS;
            idle_spins = 0U;
        } else {
            __builtin_ia32_pause();
            if (++idle_spins >= ACTIVE_SPIN_CLOCK_STRIDE) {
                idle_spins = 0U;
                if (monotonic_ns() >= deadline)
                    break;
            }
        }
    }
    return 0;
}

static int relay_loop(struct shared_net *net, const struct raw_endpoint *raw) {
    int logged_irq = 0;
    unsigned int warm_turns = 0;
    uint32_t last_rx = net->rx_head;
    for (;;) {
        uint32_t previous_tx = net->tx_tail;
        drain_tx(raw, net);
        if (notify_rustos_progress(net, 0, net->tx_tail != previous_tx) < 0)
            return -1;
        /* With a doorbell both directions are event driven: a timed warm window
         * only delays a TX publication by up to TX_RETRY_MS. Polling-only
         * attachments have no other signal and keep it. */
        if (!net->doorbell && (net->tx_tail != previous_tx || net->rx_head != last_rx))
            warm_turns = ACTIVE_POLL_TURNS;
        if (net->doorbell && (net->tx_tail != previous_tx || net->rx_head != last_rx)
            && spin_while_active(net, raw) < 0)
            return -1;
        last_rx = net->rx_head;
        int timeout = TX_RETRY_MS;
        if (warm_turns != 0) {
            /* Batch a live burst without an interrupt for each little refill. */
            --warm_turns;
        } else if (net->doorbell) {
            unsigned int pending = arm_tx_wait(net);
            timeout = pending ? (net->last_tx_errno ? TX_RETRY_MS : 0) : RELAY_WATCHDOG_MS;
            if (pending) put32(net->base + TX_WAIT_ARMED, 0);
        } else {
            timeout = RELAY_WATCHDOG_MS;
        }
        /* If the RX ring is full, do not consume a frame or busy-loop on
         * the readable raw socket. Recheck credits at the bounded timeout. */
        int can_rx = net->rx_head - le32(net->base + RX_TAIL) < SLOT_COUNT;
        uint32_t tx_pending = le32(net->base + TX_HEAD) - net->tx_tail;
        int want_tx_wake = net->last_tx_errno && tx_pending > 0U && tx_pending <= SLOT_COUNT;
        int want_normal_tx = want_tx_wake && !net->last_tx_is_gso;
        int want_gso_tx = want_tx_wake && net->last_tx_is_gso && raw->tx_gso_fd >= 0;
        int raw_fd = (can_rx || want_normal_tx) ? raw->fd : -1;
        short raw_events = (short)((can_rx ? POLLIN : 0) | (want_normal_tx ? POLLOUT : 0));
        if (!can_rx && timeout > TX_RETRY_MS) timeout = TX_RETRY_MS;
        struct pollfd p[3] = {{.fd = raw_fd, .events = raw_events},
                              {.fd = net->doorbell ? net->fd : -1, .events = POLLIN},
                              {.fd = want_gso_tx ? raw->tx_gso_fd : -1, .events = POLLOUT}};
        int result = poll(p, 3, timeout);
        if (net->doorbell) put32(net->base + TX_WAIT_ARMED, 0);
        if (result < 0 && errno == EINTR) continue;
        if (result < 0 || ((p[0].revents | p[1].revents | p[2].revents) & (POLLERR | POLLHUP | POLLNVAL))) return -1;
        if ((p[0].revents & POLLOUT) || (p[2].revents & POLLOUT)) {
            net->last_tx_errno = 0;
            net->last_tx_is_gso = 0;
        }
        if (p[1].revents & POLLIN) {
            uint32_t events;
            if (read(net->fd, &events, sizeof(events)) != sizeof(events)) return -1;
            if (!logged_irq) {
                relay_log("rustos-dvm-net: TX doorbell interrupt observed\n");
                logged_irq = 1;
            }
        }
        if ((p[0].revents & POLLIN) && can_rx) {
            uint32_t before = net->rx_head;
            drain_rx(raw, net);
            if (notify_rustos_progress(net, before != net->rx_head, 0) < 0)
                return -1;
        }
    }
}

static void pin_to_cpu(int cpu) {
    long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    if (nproc < 4 || cpu < 0 || cpu >= nproc) return;
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu, &cpuset);
    (void)sched_setaffinity(0, sizeof(cpuset), &cpuset);
}

int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "serve")) { fprintf(stderr, "usage: %s serve\n", argv[0]); return EXIT_FAILURE; }
    pin_to_cpu(1);
    for (;;) {
        struct shared_net net; struct raw_endpoint raw;
        if (open_shared(&net) || activate_interface("eth0")) { close_shared(&net); sleep(1); continue; }
        if (disable_gro("eth0")) {
            relay_log("rustos-dvm-net: cannot disable ingress GRO errno=%d\n", errno);
            close_shared(&net);
            sleep(1);
            continue;
        }
        if (raw_socket(&raw)) { close_shared(&net); sleep(1); continue; }
        struct ifreq state;
        put32(net.base + TX_CAPS_OFFSET, raw.tx_caps);
        mark_dvm_ready(&net);
        relay_log("rustos-dvm-net: active interface=eth0 mtu=%u slots=%u flags=0x%x gro=off tx_gso=%u notification=%s\n",
                  MTU, SLOT_COUNT, interface_flags("eth0", &state) ? 0U : (unsigned int)state.ifr_flags,
                  (unsigned int)(raw.tx_caps & TX_CAP_GSO_TCPV4),
                  net.doorbell ? "msix" : "poll");
        (void)relay_loop(&net, &raw);
        relay_log("rustos-dvm-net: relay wait failed errno=%d\n", errno);
        if (net.doorbell) put32(net.base + TX_WAIT_ARMED, 0);
        put32(net.base + TX_CAPS_OFFSET, 0U);
        (void)__atomic_fetch_and((volatile uint32_t *)(net.base + FLAGS), ~FLAG_DVM_READY, __ATOMIC_ACQ_REL);
        if (raw.tx_gso_fd >= 0) close(raw.tx_gso_fd);
        close(raw.fd);
        close_shared(&net);
        sleep(1);
    }
}
