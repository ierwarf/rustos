// SPDX-License-Identifier: MIT
// Linux DVM raw Ethernet relay for the fixed RustOS two-ring ivshmem contract.

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <linux/ethtool.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/sockios.h>
#include <linux/virtio_net.h>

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
struct raw_endpoint {
    int fd;
    struct sockaddr_ll address;
    int tx_gso_fd;
    struct sockaddr_ll tx_gso_address;
    uint32_t tx_caps;
    char ifname[IFNAMSIZ];
    uint8_t real_mac[6];
    int mac_translate;
    int is_tap;
};

static const uint8_t RUSTOS_GUEST_MAC[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
static pid_t dns_proxy_pid = -1;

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

static int interface_hwaddr(const char *name, uint8_t mac[6]) {
    int fd;
    struct ifreq request;
    if (strnlen(name, IFNAMSIZ) >= IFNAMSIZ) { errno = ENAMETOOLONG; return -1; }
    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, name, strlen(name) + 1U);
    if (ioctl(fd, SIOCGIFHWADDR, &request) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    close(fd);
    memcpy(mac, request.ifr_hwaddr.sa_data, 6U);
    return 0;
}

static int interface_is_virtio(const char *name) {
    char path[PATH_MAX], link_target[PATH_MAX];
    ssize_t len;
    if (snprintf(path, sizeof(path), "/sys/class/net/%s/device/driver", name) >= (int)sizeof(path))
        return 0;
    len = readlink(path, link_target, sizeof(link_target) - 1U);
    if (len <= 0 || (size_t)len >= sizeof(link_target)) return 0;
    link_target[len] = '\0';
    const char *base = strrchr(link_target, '/');
    return strcmp(base ? base + 1 : link_target, "virtio_net") == 0;
}

static int has_physical_pci_net(void) {
    DIR *dir = opendir("/sys/bus/pci/devices");
    if (!dir) return 0;
    struct dirent *entry;
    int found = 0;
    while ((entry = readdir(dir))) {
        char path[PATH_MAX], cls[32];
        if (entry->d_name[0] == '.') continue;
        if (snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/class", entry->d_name) >= (int)sizeof(path))
            continue;
        if (read_text_file(path, cls, sizeof(cls)) == 0 && strncmp(cls, "0x02", 4U) == 0) {
            found = 1;
            break;
        }
    }
    closedir(dir);
    return found;
}

static int select_network_interface(char out[IFNAMSIZ], int *use_tap) {
    *use_tap = 0;
    const char *override = getenv("RUSTOS_DVM_NET_IFACE");
    if (override && override[0] != '\0' && strnlen(override, IFNAMSIZ) < IFNAMSIZ &&
        if_nametoindex(override) != 0) {
        memcpy(out, override, strlen(override) + 1U);
        return 0;
    }
    DIR *dir = opendir("/sys/class/net");
    if (!dir) {
        if (if_nametoindex("eth0") != 0) {
            memcpy(out, "eth0", 5U);
            return 0;
        }
        errno = ENODEV;
        return -1;
    }
    char virtio_best[IFNAMSIZ] = "";
    int has_physical_netdev = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        const char *name = entry->d_name;
        if (name[0] == '.' || strcmp(name, "lo") == 0 || strcmp(name, "rustos0") == 0) continue;
        if (strncmp(name, "sit", 3U) == 0 || strncmp(name, "tun", 3U) == 0 ||
            strncmp(name, "tap", 3U) == 0) continue;
        if (strnlen(name, IFNAMSIZ) >= IFNAMSIZ || if_nametoindex(name) == 0) continue;
        if (interface_is_virtio(name)) {
            if (virtio_best[0] == '\0' || strcmp(name, "eth0") == 0)
                memcpy(virtio_best, name, strlen(name) + 1U);
        } else {
            has_physical_netdev = 1;
        }
    }
    closedir(dir);
    if (virtio_best[0] != '\0') {
        /* Virtual KVM boot: bind directly to virtio-net (passt/slirp already
         * provides the 10.0.2.15/24 + 10.0.2.2 gw + 10.0.2.3 DNS contract). */
        memcpy(out, virtio_best, strlen(virtio_best) + 1U);
        return 0;
    }
    if (has_physical_netdev || has_physical_pci_net()) {
        /* Bare-metal physical NIC (Wi-Fi / Ethernet): expose a local TAP
         * gateway (10.0.2.2/24 + 10.0.2.3 DNS) backed by kernel MASQUERADE
         * NAT over the physical uplink so RustOS's fixed 10.0.2.15 stack works
         * unchanged across Wi-Fi roaming, DHCP renewals, and any router LAN. */
        *use_tap = 1;
        memcpy(out, "rustos0", 8U);
        return 0;
    }
    errno = ENODEV;
    return -1;
}

static int write_sysctl_text(const char *path, const char *value) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(value);
    ssize_t wrote = write(fd, value, len);
    int saved = errno;
    close(fd);
    errno = saved;
    return wrote == (ssize_t)len ? 0 : -1;
}

static int set_ipv4_addr(const char *ifname, const char *ip_str, const char *mask_str) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct ifreq req;
    memset(&req, 0, sizeof(req));
    if (strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ) { close(fd); errno = ENAMETOOLONG; return -1; }
    memcpy(req.ifr_name, ifname, strlen(ifname) + 1U);
    struct sockaddr_in *sin = (struct sockaddr_in *)&req.ifr_addr;
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, ip_str, &sin->sin_addr) != 1 || ioctl(fd, SIOCSIFADDR, &req) != 0) {
        int saved = errno; close(fd); errno = saved; return -1;
    }
    memset(&req, 0, sizeof(req));
    memcpy(req.ifr_name, ifname, strlen(ifname) + 1U);
    sin = (struct sockaddr_in *)&req.ifr_netmask;
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, mask_str, &sin->sin_addr) != 1 || ioctl(fd, SIOCSIFNETMASK, &req) != 0) {
        int saved = errno; close(fd); errno = saved; return -1;
    }
    close(fd);
    return 0;
}

/* Builds a complete IPv4 `nat` table replacement payload for IPT_SO_SET_REPLACE
 * with default ACCEPT policies and one POSTROUTING rule:
 *   -s 10.0.2.0/24 ! -o <tap_ifname> -j MASQUERADE
 * Returns the total payload byte length, or 0 on error. */
static size_t build_nat_masquerade_table(
    uint8_t *buf,
    size_t cap,
    const char *tap_ifname,
    unsigned int valid_hooks,
    unsigned int old_num_entries,
    struct xt_counters *old_counters
) {
    const unsigned int expected_hooks =
        (1U << NF_INET_PRE_ROUTING) | (1U << NF_INET_LOCAL_IN) |
        (1U << NF_INET_LOCAL_OUT) | (1U << NF_INET_POST_ROUTING);
    size_t tap_len = strnlen(tap_ifname, IFNAMSIZ);
    if (valid_hooks != expected_hooks || tap_len == 0U || tap_len >= IFNAMSIZ)
        return 0;

    const size_t entry_sz = XT_ALIGN(sizeof(struct ipt_entry));
    const size_t std_tgt_sz = XT_ALIGN(sizeof(struct xt_standard_target));
    const size_t masq_tgt_sz =
        XT_ALIGN(sizeof(struct xt_entry_target)) +
        XT_ALIGN(sizeof(struct nf_nat_ipv4_multi_range_compat));
    const size_t err_tgt_sz = XT_ALIGN(sizeof(struct xt_error_target));

    const size_t std_entry_sz = entry_sz + std_tgt_sz;
    const size_t masq_entry_sz = entry_sz + masq_tgt_sz;
    const size_t err_entry_sz = entry_sz + err_tgt_sz;
    const size_t entries_sz = 4U * std_entry_sz + masq_entry_sz + err_entry_sz;
    const size_t total_sz = sizeof(struct ipt_replace) + entries_sz;
    if (total_sz > cap) return 0;

    memset(buf, 0, total_sz);
    struct ipt_replace *repl = (struct ipt_replace *)buf;
    memcpy(repl->name, "nat", 4U);
    repl->valid_hooks = valid_hooks;
    repl->num_entries = 6U;
    repl->size = (unsigned int)entries_sz;
    repl->num_counters = old_num_entries;
    repl->counters = old_counters;

    uint8_t *entries = (uint8_t *)repl->entries;
    size_t off = 0;

    /* 0: PREROUTING ACCEPT */
    repl->hook_entry[NF_INET_PRE_ROUTING] = (unsigned int)off;
    repl->underflow[NF_INET_PRE_ROUTING] = (unsigned int)off;
    {
        struct ipt_entry *e = (struct ipt_entry *)(entries + off);
        e->target_offset = (uint16_t)entry_sz;
        e->next_offset = (uint16_t)std_entry_sz;
        struct xt_standard_target *t = (struct xt_standard_target *)(entries + off + entry_sz);
        t->target.u.user.target_size = (uint16_t)std_tgt_sz;
        t->verdict = -NF_ACCEPT - 1;
        off += std_entry_sz;
    }

    /* 1: LOCAL_IN ACCEPT */
    repl->hook_entry[NF_INET_LOCAL_IN] = (unsigned int)off;
    repl->underflow[NF_INET_LOCAL_IN] = (unsigned int)off;
    {
        struct ipt_entry *e = (struct ipt_entry *)(entries + off);
        e->target_offset = (uint16_t)entry_sz;
        e->next_offset = (uint16_t)std_entry_sz;
        struct xt_standard_target *t = (struct xt_standard_target *)(entries + off + entry_sz);
        t->target.u.user.target_size = (uint16_t)std_tgt_sz;
        t->verdict = -NF_ACCEPT - 1;
        off += std_entry_sz;
    }

    /* 2: LOCAL_OUT ACCEPT */
    repl->hook_entry[NF_INET_LOCAL_OUT] = (unsigned int)off;
    repl->underflow[NF_INET_LOCAL_OUT] = (unsigned int)off;
    {
        struct ipt_entry *e = (struct ipt_entry *)(entries + off);
        e->target_offset = (uint16_t)entry_sz;
        e->next_offset = (uint16_t)std_entry_sz;
        struct xt_standard_target *t = (struct xt_standard_target *)(entries + off + entry_sz);
        t->target.u.user.target_size = (uint16_t)std_tgt_sz;
        t->verdict = -NF_ACCEPT - 1;
        off += std_entry_sz;
    }

    /* 3: POSTROUTING rule: -s 10.0.2.0/24 ! -o rustos0 -j MASQUERADE */
    repl->hook_entry[NF_INET_POST_ROUTING] = (unsigned int)off;
    {
        struct ipt_entry *e = (struct ipt_entry *)(entries + off);
        e->ip.src.s_addr = htonl(0x0a000200U);
        e->ip.smsk.s_addr = htonl(0xffffff00U);
        memcpy(e->ip.outiface, tap_ifname, tap_len + 1U);
        memset(e->ip.outiface_mask, 0xff, tap_len + 1U);
        e->ip.invflags = IPT_INV_VIA_OUT;
        e->target_offset = (uint16_t)entry_sz;
        e->next_offset = (uint16_t)masq_entry_sz;
        struct xt_entry_target *t = (struct xt_entry_target *)(entries + off + entry_sz);
        t->u.user.target_size = (uint16_t)masq_tgt_sz;
        memcpy(t->u.user.name, "MASQUERADE", 11U);
        t->u.user.revision = 0;
        struct nf_nat_ipv4_multi_range_compat *mr =
            (struct nf_nat_ipv4_multi_range_compat *)(entries + off + entry_sz + XT_ALIGN(sizeof(struct xt_entry_target)));
        mr->rangesize = 1U;
        mr->range[0].flags = 0U;
        off += masq_entry_sz;
    }

    /* 4: POSTROUTING ACCEPT */
    repl->underflow[NF_INET_POST_ROUTING] = (unsigned int)off;
    {
        struct ipt_entry *e = (struct ipt_entry *)(entries + off);
        e->target_offset = (uint16_t)entry_sz;
        e->next_offset = (uint16_t)std_entry_sz;
        struct xt_standard_target *t = (struct xt_standard_target *)(entries + off + entry_sz);
        t->target.u.user.target_size = (uint16_t)std_tgt_sz;
        t->verdict = -NF_ACCEPT - 1;
        off += std_entry_sz;
    }

    /* 5: terminal ERROR entry */
    {
        struct ipt_entry *e = (struct ipt_entry *)(entries + off);
        e->target_offset = (uint16_t)entry_sz;
        e->next_offset = (uint16_t)err_entry_sz;
        struct xt_error_target *t = (struct xt_error_target *)(entries + off + entry_sz);
        t->target.u.user.target_size = (uint16_t)err_tgt_sz;
        memcpy(t->target.u.user.name, XT_ERROR_TARGET, sizeof(XT_ERROR_TARGET));
        memcpy(t->errorname, "ERROR", 6U);
        off += err_entry_sz;
    }

    if (off != entries_sz) return 0;
    return total_sz;
}

static int install_nat_masquerade(const char *tap_ifname) {
    int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (fd < 0) return -1;
    struct ipt_getinfo info;
    memset(&info, 0, sizeof(info));
    memcpy(info.name, "nat", 4U);
    socklen_t info_len = sizeof(info);
    if (getsockopt(fd, IPPROTO_IP, IPT_SO_GET_INFO, &info, &info_len) != 0) {
        int saved = errno; close(fd); errno = saved; return -1;
    }
    struct xt_counters *old_counters = calloc(info.num_entries ? info.num_entries : 1U, sizeof(*old_counters));
    if (!old_counters) { close(fd); errno = ENOMEM; return -1; }
    uint8_t payload[2048];
    size_t payload_sz = build_nat_masquerade_table(
        payload, sizeof(payload), tap_ifname, info.valid_hooks, info.num_entries, old_counters);
    int rc = -1;
    if (payload_sz > 0) {
        rc = setsockopt(fd, IPPROTO_IP, IPT_SO_SET_REPLACE, payload, (socklen_t)payload_sz);
    } else {
        errno = EINVAL;
    }
    int saved = errno;
    free(old_counters);
    close(fd);
    errno = saved;
    return rc;
}

static int resolve_upstream_dns_from_text(const char *text, struct in_addr *out) {
    const char *p = text;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (strncmp(p, "nameserver", 10U) == 0 && (p[10] == ' ' || p[10] == '\t')) {
            p += 10;
            while (*p == ' ' || *p == '\t') p++;
            char ip[64];
            size_t i = 0;
            while (p[i] != '\0' && p[i] != ' ' && p[i] != '\t' && p[i] != '\r' && p[i] != '\n' && i + 1U < sizeof(ip)) {
                ip[i] = p[i];
                i++;
            }
            ip[i] = '\0';
            struct in_addr candidate;
            if (inet_pton(AF_INET, ip, &candidate) == 1) {
                uint32_t host_ip = ntohl(candidate.s_addr);
                uint32_t top = host_ip >> 24;
                if (top != 0U && top != 127U && (host_ip & 0xffffff00U) != 0x0a000200U) {
                    *out = candidate;
                    return 0;
                }
            }
        }
        while (*p != '\0' && *p != '\n') p++;
    }
    return -1;
}

static struct in_addr current_upstream_dns(void) {
    static const char *const paths[] = { "/run/rustos-dvm/resolv.conf", "/etc/resolv.conf" };
    struct in_addr out;
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        int fd = open(paths[i], O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char buf[1024];
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (resolve_upstream_dns_from_text(buf, &out) == 0)
                return out;
        }
    }
    (void)inet_pton(AF_INET, "1.1.1.1", &out);
    return out;
}

#define DNS_MAX_UDP_PENDING 64U
#define DNS_MAX_TCP_SESSIONS 8U
#define DNS_TIMEOUT_NS (5000000000LL)

struct dns_udp_slot {
    int fd;
    struct sockaddr_in client;
    int64_t deadline_ns;
};

struct dns_tcp_slot {
    int client_fd;
    int up_fd;
    int64_t deadline_ns;
};

static int64_t monotonic_ns(void);

static void dns_proxy_loop(void) {
    int udp_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int tcp_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int one = 1;
    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(53);
    (void)inet_pton(AF_INET, "10.0.2.3", &bind_addr.sin_addr);

    if (udp_fd >= 0) {
        (void)setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(udp_fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
            relay_log("rustos-dvm-net: dns proxy UDP bind 10.0.2.3:53 failed errno=%d\n", errno);
            close(udp_fd);
            udp_fd = -1;
        }
    }
    if (tcp_fd >= 0) {
        (void)setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(tcp_fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0 || listen(tcp_fd, 8) != 0) {
            close(tcp_fd);
            tcp_fd = -1;
        }
    }
    if (udp_fd < 0 && tcp_fd < 0) _exit(1);
    relay_log("rustos-dvm-net: dns proxy active on 10.0.2.3:53 (udp=%d tcp=%d)\n", udp_fd >= 0, tcp_fd >= 0);

    struct dns_udp_slot udp_slots[DNS_MAX_UDP_PENDING];
    struct dns_tcp_slot tcp_slots[DNS_MAX_TCP_SESSIONS];
    for (size_t i = 0; i < DNS_MAX_UDP_PENDING; ++i) udp_slots[i].fd = -1;
    for (size_t i = 0; i < DNS_MAX_TCP_SESSIONS; ++i) { tcp_slots[i].client_fd = -1; tcp_slots[i].up_fd = -1; }

    struct pollfd pfds[2U + DNS_MAX_UDP_PENDING + 2U * DNS_MAX_TCP_SESSIONS];
    for (;;) {
        int64_t now = monotonic_ns();
        for (size_t i = 0; i < DNS_MAX_UDP_PENDING; ++i) {
            if (udp_slots[i].fd >= 0 && now >= udp_slots[i].deadline_ns) {
                close(udp_slots[i].fd);
                udp_slots[i].fd = -1;
            }
        }
        for (size_t i = 0; i < DNS_MAX_TCP_SESSIONS; ++i) {
            if (tcp_slots[i].client_fd >= 0 && now >= tcp_slots[i].deadline_ns) {
                close(tcp_slots[i].client_fd);
                if (tcp_slots[i].up_fd >= 0) close(tcp_slots[i].up_fd);
                tcp_slots[i].client_fd = -1;
                tcp_slots[i].up_fd = -1;
            }
        }

        nfds_t nfds = 0;
        pfds[nfds++] = (struct pollfd){ .fd = udp_fd, .events = POLLIN };
        pfds[nfds++] = (struct pollfd){ .fd = tcp_fd, .events = POLLIN };
        size_t udp_base = nfds;
        for (size_t i = 0; i < DNS_MAX_UDP_PENDING; ++i)
            pfds[nfds++] = (struct pollfd){ .fd = udp_slots[i].fd, .events = POLLIN };
        size_t tcp_base = nfds;
        for (size_t i = 0; i < DNS_MAX_TCP_SESSIONS; ++i) {
            pfds[nfds++] = (struct pollfd){ .fd = tcp_slots[i].client_fd, .events = POLLIN };
            pfds[nfds++] = (struct pollfd){ .fd = tcp_slots[i].up_fd, .events = POLLIN };
        }

        int rc = poll(pfds, nfds, 1000);
        if (rc <= 0) continue;
        now = monotonic_ns();

        if (udp_fd >= 0 && (pfds[0].revents & POLLIN)) {
            uint8_t pkt[4096];
            struct sockaddr_in client;
            socklen_t clen = sizeof(client);
            ssize_t n = recvfrom(udp_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&client, &clen);
            if (n > 0) {
                size_t slot_idx = DNS_MAX_UDP_PENDING;
                for (size_t i = 0; i < DNS_MAX_UDP_PENDING; ++i) {
                    if (udp_slots[i].fd < 0) { slot_idx = i; break; }
                }
                if (slot_idx == DNS_MAX_UDP_PENDING) {
                    /* Evict oldest slot when saturated. */
                    slot_idx = 0;
                    for (size_t i = 1; i < DNS_MAX_UDP_PENDING; ++i) {
                        if (udp_slots[i].deadline_ns < udp_slots[slot_idx].deadline_ns) slot_idx = i;
                    }
                    close(udp_slots[slot_idx].fd);
                    udp_slots[slot_idx].fd = -1;
                }
                int up = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                if (up >= 0) {
                    struct sockaddr_in dst;
                    memset(&dst, 0, sizeof(dst));
                    dst.sin_family = AF_INET;
                    dst.sin_port = htons(53);
                    dst.sin_addr = current_upstream_dns();
                    if (sendto(up, pkt, (size_t)n, 0, (struct sockaddr *)&dst, sizeof(dst)) == n) {
                        udp_slots[slot_idx].fd = up;
                        udp_slots[slot_idx].client = client;
                        udp_slots[slot_idx].deadline_ns = now + DNS_TIMEOUT_NS;
                    } else {
                        close(up);
                    }
                }
            }
        }

        for (size_t i = 0; i < DNS_MAX_UDP_PENDING; ++i) {
            if (udp_slots[i].fd >= 0 && (pfds[udp_base + i].revents & (POLLIN | POLLERR | POLLHUP))) {
                uint8_t pkt[4096];
                ssize_t n = recv(udp_slots[i].fd, pkt, sizeof(pkt), 0);
                if (n > 0 && udp_fd >= 0) {
                    (void)sendto(udp_fd, pkt, (size_t)n, 0,
                                 (struct sockaddr *)&udp_slots[i].client, sizeof(udp_slots[i].client));
                }
                close(udp_slots[i].fd);
                udp_slots[i].fd = -1;
            }
        }

        if (tcp_fd >= 0 && (pfds[1].revents & POLLIN)) {
            int cfd = accept4(tcp_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd >= 0) {
                size_t idx = DNS_MAX_TCP_SESSIONS;
                for (size_t i = 0; i < DNS_MAX_TCP_SESSIONS; ++i) {
                    if (tcp_slots[i].client_fd < 0) { idx = i; break; }
                }
                if (idx == DNS_MAX_TCP_SESSIONS) {
                    close(cfd);
                } else {
                    int ufd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                    struct sockaddr_in dst;
                    memset(&dst, 0, sizeof(dst));
                    dst.sin_family = AF_INET;
                    dst.sin_port = htons(53);
                    dst.sin_addr = current_upstream_dns();
                    if (ufd >= 0 && (connect(ufd, (struct sockaddr *)&dst, sizeof(dst)) == 0 || errno == EINPROGRESS)) {
                        tcp_slots[idx].client_fd = cfd;
                        tcp_slots[idx].up_fd = ufd;
                        tcp_slots[idx].deadline_ns = now + DNS_TIMEOUT_NS;
                    } else {
                        if (ufd >= 0) close(ufd);
                        close(cfd);
                    }
                }
            }
        }

        for (size_t i = 0; i < DNS_MAX_TCP_SESSIONS; ++i) {
            if (tcp_slots[i].client_fd < 0) continue;
            uint8_t buf[4096];
            int drop = 0;
            if (pfds[tcp_base + 2U * i].revents & (POLLIN | POLLERR | POLLHUP)) {
                ssize_t n = recv(tcp_slots[i].client_fd, buf, sizeof(buf), 0);
                if (n <= 0 || send(tcp_slots[i].up_fd, buf, (size_t)n, MSG_NOSIGNAL) != n) drop = 1;
                else tcp_slots[i].deadline_ns = now + DNS_TIMEOUT_NS;
            }
            if (!drop && (pfds[tcp_base + 2U * i + 1U].revents & (POLLIN | POLLERR | POLLHUP))) {
                ssize_t n = recv(tcp_slots[i].up_fd, buf, sizeof(buf), 0);
                if (n <= 0 || send(tcp_slots[i].client_fd, buf, (size_t)n, MSG_NOSIGNAL) != n) drop = 1;
                else tcp_slots[i].deadline_ns = now + DNS_TIMEOUT_NS;
            }
            if (drop) {
                close(tcp_slots[i].client_fd);
                close(tcp_slots[i].up_fd);
                tcp_slots[i].client_fd = -1;
                tcp_slots[i].up_fd = -1;
            }
        }
    }
}

static void ensure_dns_proxy(void) {
    if (dns_proxy_pid > 0 && kill(dns_proxy_pid, 0) == 0) return;
    pid_t pid = fork();
    if (pid == 0) {
        (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
        dns_proxy_loop();
        _exit(0);
    } else if (pid > 0) {
        dns_proxy_pid = pid;
    }
}

static int open_tap_gateway(struct raw_endpoint *endpoint, const char *ifname) {
    memset(endpoint, 0, sizeof(*endpoint));
    endpoint->fd = -1;
    endpoint->tx_gso_fd = -1;
    endpoint->is_tap = 1;
    if (strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ) { errno = ENAMETOOLONG; return -1; }
    memcpy(endpoint->ifname, ifname, strlen(ifname) + 1U);

    int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    memcpy(ifr.ifr_name, ifname, strlen(ifname) + 1U);
    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        int saved = errno; close(fd); errno = saved; return -1;
    }

    int ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ctl < 0) { int saved = errno; close(fd); errno = saved; return -1; }
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, strlen(ifname) + 1U);
    ifr.ifr_mtu = 1500;
    (void)ioctl(ctl, SIOCSIFMTU, &ifr);
    memset(&ifr, 0, sizeof(ifr));
    memcpy(ifr.ifr_name, ifname, strlen(ifname) + 1U);
    if (ioctl(ctl, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        (void)ioctl(ctl, SIOCSIFFLAGS, &ifr);
    }
    close(ctl);

    if (set_ipv4_addr(ifname, "10.0.2.2", "255.255.255.0") != 0) {
        relay_log("rustos-dvm-net: failed to set 10.0.2.2/24 on %s errno=%d\n", ifname, errno);
        close(fd);
        return -1;
    }
    char alias[IFNAMSIZ];
    if (snprintf(alias, sizeof(alias), "%s:1", ifname) < (int)sizeof(alias)) {
        if (set_ipv4_addr(alias, "10.0.2.3", "255.255.255.255") != 0)
            relay_log("rustos-dvm-net: warning: failed to set 10.0.2.3/32 on %s errno=%d\n", alias, errno);
    }
    if (write_sysctl_text("/proc/sys/net/ipv4/ip_forward", "1\n") != 0)
        relay_log("rustos-dvm-net: warning: failed to enable ip_forward errno=%d\n", errno);
    (void)write_sysctl_text("/proc/sys/net/ipv4/conf/all/rp_filter", "0\n");
    (void)write_sysctl_text("/proc/sys/net/ipv4/conf/rustos0/rp_filter", "0\n");

    if (install_nat_masquerade(ifname) == 0) {
        relay_log("rustos-dvm-net: kernel NAT MASQUERADE installed (10.0.2.0/24 ! -o %s)\n", ifname);
    } else {
        relay_log("rustos-dvm-net: warning: kernel NAT MASQUERADE install failed errno=%d\n", errno);
    }
    ensure_dns_proxy();
    endpoint->fd = fd;
    return 0;
}

static void translate_tx_frame(uint8_t *buf, size_t len, const uint8_t real_mac[6]) {
    if (len < 14U) return;
    if (memcmp(buf + 6U, RUSTOS_GUEST_MAC, 6U) == 0) {
        memcpy(buf + 6U, real_mac, 6U);
    }
    uint16_t ethertype = ((uint16_t)buf[12] << 8) | buf[13];
    if (ethertype == 0x0806U && len >= 42U) {
        if (memcmp(buf + 22U, RUSTOS_GUEST_MAC, 6U) == 0) {
            memcpy(buf + 22U, real_mac, 6U);
        }
    } else if (ethertype == 0x0800U && len >= 34U && (buf[14] >> 4) == 4U && buf[23] == 17U) {
        size_t ihl = (size_t)(buf[14] & 0x0fU) * 4U;
        if (ihl >= 20U && len >= 14U + ihl + 8U + 34U) {
            uint8_t *udp = buf + 14U + ihl;
            uint16_t sport = ((uint16_t)udp[0] << 8) | udp[1];
            uint16_t dport = ((uint16_t)udp[2] << 8) | udp[3];
            uint8_t *chaddr = udp + 8U + 28U;
            if (sport == 68U && dport == 67U && memcmp(chaddr, RUSTOS_GUEST_MAC, 6U) == 0) {
                memcpy(chaddr, real_mac, 6U);
                udp[6] = 0;
                udp[7] = 0;
            }
        }
    }
}

static void translate_rx_frame(uint8_t *buf, size_t len, const uint8_t real_mac[6]) {
    if (len < 14U) return;
    if (memcmp(buf, real_mac, 6U) == 0) {
        memcpy(buf, RUSTOS_GUEST_MAC, 6U);
    }
    uint16_t ethertype = ((uint16_t)buf[12] << 8) | buf[13];
    if (ethertype == 0x0806U && len >= 42U) {
        if (memcmp(buf + 32U, real_mac, 6U) == 0) {
            memcpy(buf + 32U, RUSTOS_GUEST_MAC, 6U);
        }
    } else if (ethertype == 0x0800U && len >= 34U && (buf[14] >> 4) == 4U && buf[23] == 17U) {
        size_t ihl = (size_t)(buf[14] & 0x0fU) * 4U;
        if (ihl >= 20U && len >= 14U + ihl + 8U + 34U) {
            uint8_t *udp = buf + 14U + ihl;
            uint16_t sport = ((uint16_t)udp[0] << 8) | udp[1];
            uint16_t dport = ((uint16_t)udp[2] << 8) | udp[3];
            uint8_t *chaddr = udp + 8U + 28U;
            if (sport == 67U && dport == 68U && memcmp(chaddr, real_mac, 6U) == 0) {
                memcpy(chaddr, RUSTOS_GUEST_MAC, 6U);
                udp[6] = 0;
                udp[7] = 0;
            }
        }
    }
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
    if (endpoint->mac_translate) {
        /* Physical NICs with MAC translation rewrite per-frame Ethernet headers
         * cleanly at MTU granularity without mutating the shared GSO pool. */
        return;
    }
    int ggso = query_ethtool_value(endpoint->ifname, ETHTOOL_GGSO);
    int gtso = query_ethtool_value(endpoint->ifname, ETHTOOL_GTSO);
    int gsg = query_ethtool_value(endpoint->ifname, ETHTOOL_GSG);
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

static int raw_socket(struct raw_endpoint *endpoint, const char *ifname) {
    int ignore = 1;
    int rcvbuf = 4 * 1024 * 1024;
    int sndbuf = 2 * 1024 * 1024;
    memset(endpoint, 0, sizeof(*endpoint));
    endpoint->tx_gso_fd = -1;
    if (strnlen(ifname, IFNAMSIZ) >= IFNAMSIZ) { errno = ENAMETOOLONG; return -1; }
    memcpy(endpoint->ifname, ifname, strlen(ifname) + 1U);
    if (!interface_is_virtio(ifname) && interface_hwaddr(ifname, endpoint->real_mac) == 0 &&
        memcmp(endpoint->real_mac, RUSTOS_GUEST_MAC, 6U) != 0) {
        endpoint->mac_translate = 1;
    }
    endpoint->fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (endpoint->fd < 0) return -1;
    if (setsockopt(endpoint->fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) != 0)
        (void)setsockopt(endpoint->fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    if (setsockopt(endpoint->fd, SOL_SOCKET, SO_SNDBUFFORCE, &sndbuf, sizeof(sndbuf)) != 0)
        (void)setsockopt(endpoint->fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    endpoint->address.sll_family = AF_PACKET;
    endpoint->address.sll_protocol = htons(ETH_P_ALL);
    endpoint->address.sll_ifindex = if_nametoindex(ifname);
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
    if (raw->is_tap) {
        uint8_t tx_buf[MTU];
        uint32_t head = le32(net->base + TX_HEAD);
        while (head - net->tx_tail <= SLOT_COUNT && head != net->tx_tail) {
            volatile uint8_t *s = slot(net->base, TX_RING, net->tx_tail);
            uint32_t len_word = le32(s);
            if ((len_word & TX_SLOT_GSO_BIT) != 0U || len_word == 0U || len_word > MTU) {
                net->tx_tail++;
                put32(net->base + TX_TAIL, net->tx_tail);
                continue;
            }
            frame_from_shared(tx_buf, s + 4U, len_word);
            ssize_t wrote = write(raw->fd, tx_buf, len_word);
            if (wrote < 0) {
                int tx_errno = errno;
                if (tx_errno == EINTR) continue;
                if (tx_errno != EAGAIN && tx_errno != EWOULDBLOCK && tx_errno != net->last_tx_errno)
                    relay_log("rustos-dvm-net: tap transmit paused errno=%d\n", tx_errno);
                net->last_tx_errno = tx_errno;
                net->last_tx_is_gso = 0;
                return;
            }
            net->last_tx_errno = 0;
            net->last_tx_is_gso = 0;
            net->tx_tail++;
            put32(net->base + TX_TAIL, net->tx_tail);
            head = le32(net->base + TX_HEAD);
        }
        return;
    }
    static struct iovec tx_iov[SLOT_COUNT][2];
    static struct mmsghdr tx_msgs[SLOT_COUNT];
    static struct virtio_net_hdr tx_vnet_hdr[SLOT_COUNT];
    static uint8_t tx_nat_buf[SLOT_COUNT][MTU];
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
            if (raw->mac_translate) {
                frame_from_shared(tx_nat_buf[batch], s + 4U, len);
                translate_tx_frame(tx_nat_buf[batch], len, raw->real_mac);
                tx_iov[batch][0].iov_base = tx_nat_buf[batch];
            } else {
                tx_iov[batch][0].iov_base = (void *)(uintptr_t)(s + 4U);
            }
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
                unsigned int flags = (raw->ifname[0] && interface_flags(raw->ifname, &state) == 0)
                    ? (unsigned int)state.ifr_flags : 0U;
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
    if (raw->is_tap) {
        uint8_t rx_buf[MTU + 1U];
        uint32_t tail = le32(net->base + RX_TAIL);
        uint32_t used = net->rx_head - tail;
        if (used >= SLOT_COUNT) return;
        unsigned int free_slots = SLOT_COUNT - used;
        uint32_t produced = 0;
        for (unsigned int i = 0; i < free_slots; ++i) {
            ssize_t n = read(raw->fd, rx_buf, sizeof(rx_buf));
            if (n <= 0) break;
            if ((size_t)n > MTU) continue;
            volatile uint8_t *dst = slot(net->base, RX_RING, net->rx_head + produced);
            frame_to_shared(dst + 4U, rx_buf, (size_t)n);
            put32(dst, (uint32_t)n);
            produced++;
        }
        if (produced > 0) {
            net->rx_head += produced;
            put32(net->base + RX_HEAD, net->rx_head);
        }
        return;
    }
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
        if (raw->mac_translate) {
            volatile uint8_t *src = slot(net->base, RX_RING, net->rx_head + (uint32_t)i);
            uint8_t tmp[MTU];
            frame_from_shared(tmp, src + 4U, (size_t)len);
            translate_rx_frame(tmp, (size_t)len, raw->real_mac);
            frame_to_shared(dst + 4U, tmp, (size_t)len);
        } else if (produced != (uint32_t)i) {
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
        char ifname[IFNAMSIZ];
        int use_tap = 0;
        if (open_shared(&net) || select_network_interface(ifname, &use_tap)) {
            close_shared(&net);
            sleep(1);
            continue;
        }
        const char *gro_state = "off";
        if (use_tap) {
            gro_state = "tap-nat";
            if (open_tap_gateway(&raw, ifname)) {
                relay_log("rustos-dvm-net: open_tap_gateway(%s) failed errno=%d\n", ifname, errno);
                close_shared(&net);
                sleep(1);
                continue;
            }
        } else {
            if (activate_interface(ifname)) {
                close_shared(&net);
                sleep(1);
                continue;
            }
            if (disable_gro(ifname)) {
                if (errno == EOPNOTSUPP || errno == EINVAL) {
                    gro_state = "unsupported";
                } else {
                    relay_log("rustos-dvm-net: cannot disable ingress GRO iface=%s errno=%d\n", ifname, errno);
                    close_shared(&net);
                    sleep(1);
                    continue;
                }
            }
            if (raw_socket(&raw, ifname)) { close_shared(&net); sleep(1); continue; }
        }
        struct ifreq state;
        put32(net.base + TX_CAPS_OFFSET, raw.tx_caps);
        mark_dvm_ready(&net);
        relay_log("rustos-dvm-net: active interface=%s mtu=%u slots=%u flags=0x%x gro=%s mac_nat=%d tx_gso=%u notification=%s\n",
                  ifname, MTU, SLOT_COUNT, interface_flags(ifname, &state) ? 0U : (unsigned int)state.ifr_flags,
                  gro_state, raw.mac_translate,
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
