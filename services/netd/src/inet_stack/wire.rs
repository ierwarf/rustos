//! Local address classification, loopback neighbor seeding, checksums, and loopback reflection.
//!
//! - **Owner:** `netd` owns stack addressing, checksum validation/fill, and loopback reflection.
//! - **Boundary:** Ingress Ethernet/IP/L4 frames are untrusted wire bytes checked before delivery.
//! - **Lifecycle:** Pure helpers invoked during `BrokerDevice` RX/TX and stack initialization.
//! - **Concurrency:** Pure functions over byte slices or caller-owned loopback queues.
//! - **Failure:** Truncated or bad-checksum frames return `false` without mutating state.
//! - **Forbidden:** Accepting truncated headers or reflecting non-local traffic.
//! - **Evidence:** `inet_stack::tests`.

use super::*;

pub(crate) const LINK_LOCAL_IPV6: Ipv6Address =
    Ipv6Address::new(0xfe80, 0, 0, 0, 0x5054, 0x00ff, 0xfe12, 0x3456);

/// Whether `addr` is one of this stack's own addresses (loopback included).
pub(crate) fn is_local_address(addr: IpAddress) -> bool {
    match addr {
        IpAddress::Ipv4(addr) => is_local_ipv4(addr),
        IpAddress::Ipv6(addr) => is_local_ipv6(addr),
    }
}

pub(crate) fn is_local_ipv4(addr: Ipv4Address) -> bool {
    addr.octets()[0] == 127 || addr == QEMU_USERNET_ADDR
}

pub(crate) fn is_local_ipv6(addr: Ipv6Address) -> bool {
    addr.is_loopback() || addr == LINK_LOCAL_IPV6
}


pub(crate) fn seed_loopback_neighbors(loopback_rx: &mut VecDeque<Vec<u8>>) {
    let push_arp = |queue: &mut VecDeque<Vec<u8>>, src_ip: Ipv4Address| {
        let arp_repr = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: QEMU_USERNET_MAC,
            source_protocol_addr: src_ip,
            target_hardware_addr: QEMU_USERNET_MAC,
            target_protocol_addr: QEMU_USERNET_ADDR,
        };
        let eth_repr = EthernetRepr {
            src_addr: QEMU_USERNET_MAC,
            dst_addr: QEMU_USERNET_MAC,
            ethertype: EthernetProtocol::Arp,
        };
        let mut frame = vec![0_u8; eth_repr.buffer_len() + arp_repr.buffer_len()];
        let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
        eth_repr.emit(&mut eth_pkt);
        let mut arp_pkt = ArpPacket::new_unchecked(eth_pkt.payload_mut());
        arp_repr.emit(&mut arp_pkt);
        queue.push_back(frame);
    };
    let push_na = |queue: &mut VecDeque<Vec<u8>>, src_ip: Ipv6Address| {
        let advert = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
            flags: NdiscNeighborFlags::OVERRIDE,
            target_addr: src_ip,
            lladdr: Some(RawHardwareAddress::from_bytes(&QEMU_USERNET_MAC.0)),
        });
        let ip_repr = Ipv6Repr {
            src_addr: src_ip,
            dst_addr: Ipv6Address::LOCALHOST,
            next_header: IpProtocol::Icmpv6,
            payload_len: advert.buffer_len(),
            hop_limit: 255,
        };
        let eth_repr = EthernetRepr {
            src_addr: QEMU_USERNET_MAC,
            dst_addr: QEMU_USERNET_MAC,
            ethertype: EthernetProtocol::Ipv6,
        };
        let mut frame =
            vec![0_u8; eth_repr.buffer_len() + ip_repr.buffer_len() + advert.buffer_len()];
        let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
        eth_repr.emit(&mut eth_pkt);
        let mut ip_pkt = Ipv6Packet::new_unchecked(eth_pkt.payload_mut());
        ip_repr.emit(&mut ip_pkt);
        let mut icmp_pkt = Icmpv6Packet::new_unchecked(ip_pkt.payload_mut());
        advert.emit(
            &ip_repr.src_addr,
            &ip_repr.dst_addr,
            &mut icmp_pkt,
            &ChecksumCapabilities::default(),
        );
        queue.push_back(frame);
    };
    push_arp(loopback_rx, Ipv4Address::LOCALHOST);
    push_arp(loopback_rx, QEMU_USERNET_ADDR);
    push_na(loopback_rx, Ipv6Address::LOCALHOST);
    push_na(loopback_rx, LINK_LOCAL_IPV6);
}

/// Whether `frame` is a TCP or UDP segment addressed to this stack.
pub(crate) fn is_local_tcp_or_udp(frame: &[u8]) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return false;
    };
    match eth.ethertype() {
        EthernetProtocol::Ipv4 => Ipv4Packet::new_checked(eth.payload()).is_ok_and(|ip| {
            is_local_ipv4(ip.dst_addr())
                && matches!(ip.next_header(), IpProtocol::Tcp | IpProtocol::Udp)
        }),
        EthernetProtocol::Ipv6 => Ipv6Packet::new_checked(eth.payload()).is_ok_and(|ip| {
            is_local_ipv6(ip.dst_addr())
                && matches!(ip.next_header(), IpProtocol::Tcp | IpProtocol::Udp)
        }),
        _ => false,
    }
}

pub(crate) fn maybe_reflect_loopback(frame: &[u8], loopback_rx: &mut VecDeque<Vec<u8>>) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return false;
    };
    match eth.ethertype() {
        EthernetProtocol::Arp => {
            let Ok(arp) = ArpPacket::new_checked(eth.payload()) else {
                return false;
            };
            let Ok(ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Request,
                source_hardware_addr,
                source_protocol_addr,
                target_protocol_addr,
                ..
            }) = ArpRepr::parse(&arp) else {
                return false;
            };
            if !is_local_ipv4(target_protocol_addr) {
                return false;
            }
            let reply_repr = ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: QEMU_USERNET_MAC,
                source_protocol_addr: target_protocol_addr,
                target_hardware_addr: source_hardware_addr,
                target_protocol_addr: source_protocol_addr,
            };
            let eth_repr = EthernetRepr {
                src_addr: QEMU_USERNET_MAC,
                dst_addr: source_hardware_addr,
                ethertype: EthernetProtocol::Arp,
            };
            let mut reply = vec![0_u8; eth_repr.buffer_len() + reply_repr.buffer_len()];
            let mut eth_pkt = EthernetFrame::new_unchecked(&mut reply);
            eth_repr.emit(&mut eth_pkt);
            let mut arp_pkt = ArpPacket::new_unchecked(eth_pkt.payload_mut());
            reply_repr.emit(&mut arp_pkt);
            loopback_rx.push_back(reply);
            true
        }
        EthernetProtocol::Ipv4 => {
            let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
                return false;
            };
            if is_local_ipv4(ip.dst_addr()) {
                loopback_rx.push_back(frame.to_vec());
                true
            } else {
                false
            }
        }
        EthernetProtocol::Ipv6 => {
            let Ok(ip) = Ipv6Packet::new_checked(eth.payload()) else {
                return false;
            };
            if is_local_ipv6(ip.dst_addr()) {
                loopback_rx.push_back(frame.to_vec());
                return true;
            }
            if ip.next_header() == IpProtocol::Icmpv6 {
                if let Ok(icmp) = Icmpv6Packet::new_checked(ip.payload()) {
                    if let Ok(Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit { target_addr, .. })) =
                        Icmpv6Repr::parse(
                            &ip.src_addr(),
                            &ip.dst_addr(),
                            &icmp,
                            &ChecksumCapabilities::ignored(),
                        )
                    {
                        if is_local_ipv6(target_addr) {
                            let advert = Icmpv6Repr::Ndisc(NdiscRepr::NeighborAdvert {
                                flags: NdiscNeighborFlags::SOLICITED
                                    | NdiscNeighborFlags::OVERRIDE,
                                target_addr,
                                lladdr: Some(RawHardwareAddress::from_bytes(&QEMU_USERNET_MAC.0)),
                            });
                            let dst_ip = if ip.src_addr().is_unspecified() {
                                Ipv6Address::LOCALHOST
                            } else {
                                ip.src_addr()
                            };
                            let ip_repr = Ipv6Repr {
                                src_addr: target_addr,
                                dst_addr: dst_ip,
                                next_header: IpProtocol::Icmpv6,
                                payload_len: advert.buffer_len(),
                                hop_limit: 255,
                            };
                            let eth_repr = EthernetRepr {
                                src_addr: QEMU_USERNET_MAC,
                                dst_addr: eth.src_addr(),
                                ethertype: EthernetProtocol::Ipv6,
                            };
                            let total = eth_repr.buffer_len()
                                + ip_repr.buffer_len()
                                + advert.buffer_len();
                            let mut reply = vec![0_u8; total];
                            let mut eth_pkt = EthernetFrame::new_unchecked(&mut reply);
                            eth_repr.emit(&mut eth_pkt);
                            let mut ip_pkt = Ipv6Packet::new_unchecked(eth_pkt.payload_mut());
                            ip_repr.emit(&mut ip_pkt);
                            let mut icmp_pkt = Icmpv6Packet::new_unchecked(ip_pkt.payload_mut());
                            advert.emit(
                                &ip_repr.src_addr,
                                &ip_repr.dst_addr,
                                &mut icmp_pkt,
                                &ChecksumCapabilities::default(),
                            );
                            loopback_rx.push_back(reply);
                            return true;
                        }
                    }
                }
            }
            false
        }
        _ => false,
    }
}

#[inline(always)]
fn ipv6_l4_csum(ip_addrs: &[u8], next_hdr: u8, l4: &[u8]) -> u16 {
    let pseudo = csum_add_bytes(ip_addrs)
        + u64::from(u32::from_ne_bytes((l4.len() as u32).to_be_bytes()))
        + u64::from(u16::from_ne_bytes([0, next_hdr]));
    csum_finish(pseudo + csum_add_bytes(l4))
}

pub(crate) fn verify_rx_frame_checksum(frame: &[u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0800 => {
            let ip = &frame[14..];
            if ip.len() < 20 || ip[0] >> 4 != 4 {
                return false;
            }
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ihl > ip.len() {
                return false;
            }
            let tot = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if tot < ihl || tot > ip.len() {
                return false;
            }
            if csum_finish(csum_add_bytes(&ip[..ihl])) != 0xffff {
                return false;
            }
            if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
                return true;
            }
            let l4 = &ip[ihl..tot];
            match ip[9] {
                6 => l4.len() >= 20 && ipv4_l4_csum(&ip[12..20], 6, l4) == 0xffff,
                17 => {
                    l4.len() >= 8
                        && (l4[6..8] == [0, 0] || ipv4_l4_csum(&ip[12..20], 17, l4) == 0xffff)
                }
                1 => l4.len() >= 4 && csum_finish(csum_add_bytes(l4)) == 0xffff,
                _ => true,
            }
        }
        0x86dd => {
            let ip = &frame[14..];
            if ip.len() < 40 || ip[0] >> 4 != 6 {
                return false;
            }
            let plen = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            if 40 + plen > ip.len() {
                return false;
            }
            let l4 = &ip[40..40 + plen];
            match ip[6] {
                6 => l4.len() >= 20 && ipv6_l4_csum(&ip[8..40], 6, l4) == 0xffff,
                17 => {
                    l4.len() >= 8
                        && l4[6..8] != [0, 0]
                        && ipv6_l4_csum(&ip[8..40], 17, l4) == 0xffff
                }
                58 => l4.len() >= 4 && ipv6_l4_csum(&ip[8..40], 58, l4) == 0xffff,
                _ => true,
            }
        }
        _ => true,
    }
}

pub(crate) fn fill_tx_frame_checksum(frame: &mut [u8]) {
    if frame.len() < 14 {
        return;
    }
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0800 => {
            let ip = &mut frame[14..];
            if ip.len() < 20 || ip[0] >> 4 != 4 {
                return;
            }
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ihl > ip.len() {
                return;
            }
            let tot = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if tot < ihl || tot > ip.len() {
                return;
            }
            ip[10..12].fill(0);
            let hdr_csum = !csum_finish(csum_add_bytes(&ip[..ihl]));
            ip[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
            if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
                return;
            }
            let mut addrs = [0_u8; 8];
            addrs.copy_from_slice(&ip[12..20]);
            let proto = ip[9];
            let l4 = &mut ip[ihl..tot];
            match proto {
                6 if l4.len() >= 20 => {
                    l4[16..18].fill(0);
                    let sum = !ipv4_l4_csum(&addrs, 6, l4);
                    l4[16..18].copy_from_slice(&sum.to_be_bytes());
                }
                17 if l4.len() >= 8 => {
                    l4[6..8].fill(0);
                    let sum = !ipv4_l4_csum(&addrs, 17, l4);
                    let wire = if sum == 0 { 0xffff } else { sum };
                    l4[6..8].copy_from_slice(&wire.to_be_bytes());
                }
                1 if l4.len() >= 4 => {
                    l4[2..4].fill(0);
                    let sum = !csum_finish(csum_add_bytes(l4));
                    l4[2..4].copy_from_slice(&sum.to_be_bytes());
                }
                _ => {}
            }
        }
        0x86dd => {
            let ip = &mut frame[14..];
            if ip.len() < 40 || ip[0] >> 4 != 6 {
                return;
            }
            let plen = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            if 40 + plen > ip.len() {
                return;
            }
            let mut addrs = [0_u8; 32];
            addrs.copy_from_slice(&ip[8..40]);
            let next = ip[6];
            let l4 = &mut ip[40..40 + plen];
            match next {
                6 if l4.len() >= 20 => {
                    l4[16..18].fill(0);
                    let sum = !ipv6_l4_csum(&addrs, 6, l4);
                    l4[16..18].copy_from_slice(&sum.to_be_bytes());
                }
                17 if l4.len() >= 8 => {
                    l4[6..8].fill(0);
                    let sum = !ipv6_l4_csum(&addrs, 17, l4);
                    let wire = if sum == 0 { 0xffff } else { sum };
                    l4[6..8].copy_from_slice(&wire.to_be_bytes());
                }
                58 if l4.len() >= 4 => {
                    l4[2..4].fill(0);
                    let sum = !ipv6_l4_csum(&addrs, 58, l4);
                    l4[2..4].copy_from_slice(&sum.to_be_bytes());
                }
                _ => {}
            }
        }
        _ => {}
    }
}

