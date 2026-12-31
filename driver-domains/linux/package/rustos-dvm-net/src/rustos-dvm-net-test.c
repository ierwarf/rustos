// SPDX-License-Identifier: MIT
// Build separately on Linux; exercise the receive path without a DVM.
#define main rustos_dvm_net_main
#include "rustos-dvm-net.c"
#undef main
#include <assert.h>

int main(void) {
    int sockets[2];
    uint8_t *memory = calloc(1, APERTURE_BYTES);
    uint8_t oversized[MTU + 1U] = {0};
    const uint8_t valid[] = {1, 2, 3};
    struct shared_net net = {.fd = -1, .base = memory, .bytes = APERTURE_BYTES};
    struct raw_endpoint raw = {.fd = -1, .tx_gso_fd = -1, .tx_caps = 0};

    assert(memory);
    const uint8_t sample[] = {1, 3, 5, 7, 9, 11, 13, 15};
    uint8_t copy[sizeof(sample) + 2];
    for (size_t len = 0; len <= sizeof(sample); ++len) {
        memset(memory + TX_RING, 0xa5, 16);
        memset(copy, 0xa5, sizeof(copy));
        frame_to_shared(memory + TX_RING + 4, sample, len);
        frame_from_shared(copy + 1, memory + TX_RING + 4, len);
        assert(memcmp(copy + 1, sample, len) == 0);
        assert(copy[0] == 0xa5 && copy[len + 1] == 0xa5);
        assert(memory[TX_RING + 3] == 0xa5 && memory[TX_RING + 4 + len] == 0xa5);
    }
    assert(arm_tx_wait(&net) == 0);
    assert(le32(memory + TX_WAIT_ARMED) == 1);
    put32(memory + TX_HEAD, 1);
    assert(arm_tx_wait(&net) == 1);
    put32(memory + TX_HEAD, SLOT_COUNT + 1);
    assert(arm_tx_wait(&net) == 0);
    put32(memory + TX_HEAD, 0);
    int doorbell[2];
    int32_t kicks = 0;
    assert(pipe2(doorbell, O_NONBLOCK) == 0);
    net.fd = doorbell[1];
    net.doorbell = 1;
    put32(memory + RX_WAIT_ARMED, 1);
    put32(memory + TX_SPACE_ARMED, 1);
    assert(notify_rustos_progress(&net, 0, 0) == 0);
    assert(le32(memory + TX_SPACE_ARMED) == 1);
    assert(notify_rustos_progress(&net, 1, 1) == 0);
    assert(le32(memory + RX_WAIT_ARMED) == 0 && le32(memory + TX_SPACE_ARMED) == 0);
    assert(read(doorbell[0], &kicks, sizeof(kicks)) == sizeof(kicks) && kicks == 1);
    assert(notify_rustos_progress(&net, 1, 1) == 0);
    assert(read(doorbell[0], &kicks, sizeof(kicks)) == -1 && errno == EAGAIN);
    close(doorbell[0]);
    close(doorbell[1]);
    net.doorbell = 0;
    net.fd = -1;
    memcpy(memory, MAGIC, 8);
    put32(memory + 8, VERSION);
    put32(memory + 12, HEADER_BYTES);
    put32(memory + 16, APERTURE_BYTES);
    put32(memory + 24, SLOT_COUNT);
    put32(memory + 28, SLOT_BYTES);
    put32(memory + 32, MTU);
    put32(memory + FLAGS, FLAG_READY);
    memory[56] = 1;
    put32(memory + TX_HEAD, 1);
    put32(memory + TX_TAIL, UINT32_MAX);
    assert(header_is_valid(memory));
    put32(memory + TX_HEAD, SLOT_COUNT);
    assert(!header_is_valid(memory));
    put32(memory + TX_HEAD, 0);
    put32(memory + TX_TAIL, 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0);
    raw.fd = sockets[1];
    assert(send(sockets[0], oversized, sizeof(oversized), 0) == (ssize_t)sizeof(oversized));
    assert(send(sockets[0], valid, sizeof(valid), 0) == (ssize_t)sizeof(valid));
    drain_rx(&raw, &net);
    assert(net.rx_head == 1);
    assert(le32(memory + RX_HEAD) == 1);
    assert(le32(memory + RX_RING) == sizeof(valid));
    assert(memcmp(memory + RX_RING + 4, valid, sizeof(valid)) == 0);
    close(sockets[0]);
    close(sockets[1]);

    /* Test GSO TX descriptor validation, virtio_net_hdr framing, and strict ordering. */
    int tx_normal[2], tx_gso[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, tx_normal) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, tx_gso) == 0);
    raw.fd = tx_normal[1];
    raw.tx_gso_fd = tx_gso[1];
    raw.tx_caps = TX_CAP_GSO_TCPV4;
    net.tx_tail = 0;
    put32(memory + TX_TAIL, 0);

    const uint32_t gso_frame_len = 54U + 2U * 1460U;
    volatile uint8_t *pool0 = memory + TX_GSO_POOL_OFFSET;
    memset((void *)(uintptr_t)pool0, 0x33, gso_frame_len);
    uint8_t hdr[54] = {0};
    hdr[12] = 0x08;
    hdr[13] = 0x00;
    uint8_t *ip = hdr + 14U;
    ip[0] = 0x45;
    uint16_t ip_tot = (uint16_t)(gso_frame_len - 14U);
    ip[2] = (uint8_t)(ip_tot >> 8);
    ip[3] = (uint8_t)(ip_tot & 0xffU);
    ip[8] = 64;
    ip[9] = 6;
    ip[12] = 10; ip[13] = 0; ip[14] = 2; ip[15] = 15;
    ip[16] = 10; ip[17] = 0; ip[18] = 2; ip[19] = 2;
    uint32_t sum = 0;
    for (unsigned int i = 0; i < 20U; i += 2U) {
        sum += ((uint32_t)ip[i] << 8) | (uint32_t)ip[i + 1U];
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    uint16_t ip_csum = (uint16_t)~sum;
    ip[10] = (uint8_t)(ip_csum >> 8);
    ip[11] = (uint8_t)(ip_csum & 0xffU);
    hdr[34 + 12] = 0x50;
    hdr[34 + 13] = 0x18;
    frame_to_shared(pool0, hdr, sizeof(hdr));

    /* Slot 0: normal frame; Slot 1: invalid GSO (bad pool_slot=15); Slot 2: valid GSO; Slot 3: normal frame. */
    volatile uint8_t *s0 = slot(memory, TX_RING, 0);
    frame_to_shared(s0 + 4, valid, sizeof(valid));
    put32(s0, sizeof(valid));

    uint8_t bad_desc[TX_GSO_SLOT_DESC_BYTES] = {0};
    bad_desc[0] = 15; /* out of bounds pool_slot */
    volatile uint8_t *s1 = slot(memory, TX_RING, 1);
    frame_to_shared(s1 + 4, bad_desc, sizeof(bad_desc));
    put32(s1, TX_SLOT_GSO_BIT | TX_GSO_SLOT_DESC_BYTES);

    struct tx_gso_slot_desc good_desc = {
        .pool_slot = 0,
        .frame_len = gso_frame_len,
        .gso_size = 1460,
        .hdr_len = 54,
        .csum_start = 34,
        .csum_offset = 16,
        .flags = TX_GSO_FLAG_TCPV4,
        .reserved = 0,
    };
    uint8_t raw_desc[TX_GSO_SLOT_DESC_BYTES] = {
        (uint8_t)good_desc.pool_slot, 0, 0, 0,
        (uint8_t)(good_desc.frame_len & 0xffU), (uint8_t)((good_desc.frame_len >> 8) & 0xffU), 0, 0,
        (uint8_t)(good_desc.gso_size & 0xffU), (uint8_t)(good_desc.gso_size >> 8),
        (uint8_t)(good_desc.hdr_len & 0xffU), (uint8_t)(good_desc.hdr_len >> 8),
        (uint8_t)(good_desc.csum_start & 0xffU), (uint8_t)(good_desc.csum_start >> 8),
        (uint8_t)(good_desc.csum_offset & 0xffU), (uint8_t)(good_desc.csum_offset >> 8),
        (uint8_t)(good_desc.flags & 0xffU), (uint8_t)(good_desc.flags >> 8),
        0, 0,
    };
    volatile uint8_t *s2 = slot(memory, TX_RING, 2);
    frame_to_shared(s2 + 4, raw_desc, sizeof(raw_desc));
    put32(s2, TX_SLOT_GSO_BIT | TX_GSO_SLOT_DESC_BYTES);

    const uint8_t normal2[] = {4, 5, 6, 7};
    volatile uint8_t *s3 = slot(memory, TX_RING, 3);
    frame_to_shared(s3 + 4, normal2, sizeof(normal2));
    put32(s3, sizeof(normal2));

    put32(memory + TX_HEAD, 4);
    drain_tx(&raw, &net);
    assert(net.tx_tail == 4);
    assert(le32(memory + TX_TAIL) == 4);

    uint8_t rx_buf[4096];
    ssize_t n0 = recv(tx_normal[0], rx_buf, sizeof(rx_buf), MSG_DONTWAIT);
    assert(n0 == (ssize_t)sizeof(valid) && memcmp(rx_buf, valid, sizeof(valid)) == 0);
    ssize_t n2 = recv(tx_gso[0], rx_buf, sizeof(rx_buf), MSG_DONTWAIT);
    assert(n2 == (ssize_t)(sizeof(struct virtio_net_hdr) + gso_frame_len));
    struct virtio_net_hdr vhdr;
    memcpy(&vhdr, rx_buf, sizeof(vhdr));
    assert(vhdr.flags == VIRTIO_NET_HDR_F_NEEDS_CSUM);
    assert(vhdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4);
    assert(vhdr.hdr_len == 54 && vhdr.gso_size == 1460 && vhdr.csum_start == 34 && vhdr.csum_offset == 16);
    assert(memcmp(rx_buf + sizeof(vhdr), hdr, sizeof(hdr)) == 0);
    ssize_t n3 = recv(tx_normal[0], rx_buf, sizeof(rx_buf), MSG_DONTWAIT);
    assert(n3 == (ssize_t)sizeof(normal2) && memcmp(rx_buf, normal2, sizeof(normal2)) == 0);

    /* Malformed TCP SYN inside GSO must be rejected and dropped without wedging. */
    hdr[34 + 13] = 0x12; /* SYN|ACK */
    frame_to_shared(pool0, hdr, sizeof(hdr));
    volatile uint8_t *s4 = slot(memory, TX_RING, 4);
    frame_to_shared(s4 + 4, raw_desc, sizeof(raw_desc));
    put32(s4, TX_SLOT_GSO_BIT | TX_GSO_SLOT_DESC_BYTES);
    put32(memory + TX_HEAD, 5);
    drain_tx(&raw, &net);
    assert(net.tx_tail == 5);
    assert(recv(tx_gso[0], rx_buf, sizeof(rx_buf), MSG_DONTWAIT) == -1 && errno == EAGAIN);

    close(tx_normal[0]); close(tx_normal[1]);
    close(tx_gso[0]); close(tx_gso[1]);

    /* Verify transparent L2 MAC NAT for physical Ethernet/Wi-Fi uplinks. */
    const uint8_t phys_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint8_t arp[42] = {0};
    memset(arp, 0xff, 6);
    memcpy(arp + 6, RUSTOS_GUEST_MAC, 6);
    arp[12] = 0x08; arp[13] = 0x06;
    memcpy(arp + 22, RUSTOS_GUEST_MAC, 6);
    translate_tx_frame(arp, sizeof(arp), phys_mac);
    assert(memcmp(arp + 6, phys_mac, 6) == 0);
    assert(memcmp(arp + 22, phys_mac, 6) == 0);

    uint8_t arp_reply[42] = {0};
    memcpy(arp_reply, phys_mac, 6);
    arp_reply[12] = 0x08; arp_reply[13] = 0x06;
    memcpy(arp_reply + 32, phys_mac, 6);
    translate_rx_frame(arp_reply, sizeof(arp_reply), phys_mac);
    assert(memcmp(arp_reply, RUSTOS_GUEST_MAC, 6) == 0);
    assert(memcmp(arp_reply + 32, RUSTOS_GUEST_MAC, 6) == 0);

    /* Verify TAP gateway framing (bare-metal NAT mode) over SOCK_DGRAM pair. */
    int tap_pair[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, tap_pair) == 0);
    struct raw_endpoint tap = { .fd = tap_pair[1], .tx_gso_fd = -1, .is_tap = 1 };
    net.tx_tail = 0; put32(memory + TX_TAIL, 0); put32(memory + TX_HEAD, 1);
    volatile uint8_t *ts0 = slot(memory, TX_RING, 0);
    const uint8_t tap_frame[] = { 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02 };
    frame_to_shared(ts0 + 4, tap_frame, sizeof(tap_frame));
    put32(ts0, sizeof(tap_frame));
    drain_tx(&tap, &net);
    assert(net.tx_tail == 1);
    assert(read(tap_pair[0], rx_buf, sizeof(rx_buf)) == (ssize_t)sizeof(tap_frame));
    assert(memcmp(rx_buf, tap_frame, sizeof(tap_frame)) == 0);

    net.rx_head = 0; put32(memory + RX_HEAD, 0); put32(memory + RX_TAIL, 0);
    assert(write(tap_pair[0], oversized, sizeof(oversized)) == (ssize_t)sizeof(oversized));
    assert(write(tap_pair[0], tap_frame, sizeof(tap_frame)) == (ssize_t)sizeof(tap_frame));
    drain_rx(&tap, &net);
    assert(net.rx_head == 1);
    assert(le32(memory + RX_RING) == sizeof(tap_frame));
    assert(memcmp(memory + RX_RING + 4, tap_frame, sizeof(tap_frame)) == 0);
    close(tap_pair[0]);
    close(tap_pair[1]);

    /* Verify resolv.conf parser skips loopback and guest subnet, picks real DNS. */
    struct in_addr ns = {0};
    assert(resolve_upstream_dns_from_text("nameserver 127.0.0.53\nnameserver 10.0.2.3\nnameserver 192.168.0.1\n", &ns) == 0);
    assert(ntohl(ns.s_addr) == 0xc0a80001U);
    assert(resolve_upstream_dns_from_text("nameserver 127.0.0.1\nnameserver 10.0.2.2\n", &ns) != 0);

    /* Verify IPT_SO_SET_REPLACE NAT table layout matches Linux x_tables alignment. */
    uint8_t nat_buf[2048];
    struct xt_counters dummy_cnt[4] = {0};
    const unsigned int nat_hooks =
        (1U << NF_INET_PRE_ROUTING) | (1U << NF_INET_LOCAL_IN) |
        (1U << NF_INET_LOCAL_OUT) | (1U << NF_INET_POST_ROUTING);
    size_t nat_sz = build_nat_masquerade_table(nat_buf, sizeof(nat_buf), "rustos0", nat_hooks, 4U, dummy_cnt);
    assert(nat_sz > sizeof(struct ipt_replace));
    const struct ipt_replace *repl = (const struct ipt_replace *)nat_buf;
    assert(strcmp(repl->name, "nat") == 0);
    assert(repl->num_entries == 6U);
    assert(repl->hook_entry[NF_INET_POST_ROUTING] < repl->underflow[NF_INET_POST_ROUTING]);
    const struct ipt_entry *masq_e = (const struct ipt_entry *)((const uint8_t *)repl->entries + repl->hook_entry[NF_INET_POST_ROUTING]);
    assert(masq_e->ip.src.s_addr == htonl(0x0a000200U));
    assert(masq_e->ip.smsk.s_addr == htonl(0xffffff00U));
    assert(strcmp(masq_e->ip.outiface, "rustos0") == 0);
    assert(masq_e->ip.invflags == IPT_INV_VIA_OUT);
    const struct xt_entry_target *masq_t = (const struct xt_entry_target *)((const uint8_t *)masq_e + masq_e->target_offset);
    assert(strcmp(masq_t->u.user.name, "MASQUERADE") == 0);
    assert(masq_t->u.user.target_size ==
           XT_ALIGN(sizeof(struct xt_entry_target)) + XT_ALIGN(sizeof(struct nf_nat_ipv4_multi_range_compat)));

    free(memory);
    return 0;
}
