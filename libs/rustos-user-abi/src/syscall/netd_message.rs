//! Netd v8 message envelope. Addresses are copied bytes, never user pointers.
//! The four native-endian u32 fields are data length, control length, message
//! flags and address length, followed by data, control and a sockaddr_in.

pub const HEADER_SIZE: usize = 16;
pub const IPV4_ADDRESS_SIZE: usize = 16;
pub const IPV6_ADDRESS_SIZE: usize = 28;
pub const MIN_ADDRESS_SIZE: usize = 2;
pub const MAX_UNIX_ADDRESS_SIZE: usize = 110;

fn valid_address_len(len: usize) -> bool {
    len == 0 || (MIN_ADDRESS_SIZE..=MAX_UNIX_ADDRESS_SIZE).contains(&len)
}

#[derive(Debug, Eq, PartialEq)]
pub struct Message<'a> {
    pub data: &'a [u8],
    pub control: &'a [u8],
    pub flags: u32,
    pub address: &'a [u8],
}

pub fn decode(bytes: &[u8]) -> Option<Message<'_>> {
    let header = bytes.get(..HEADER_SIZE)?;
    let field = |offset| {
        u32::from_ne_bytes(header[offset..offset + 4].try_into().ok()?)
            .try_into()
            .ok()
    };
    let data_len: usize = field(0)?;
    let control_len: usize = field(4)?;
    let address_len: usize = field(12)?;
    if !valid_address_len(address_len) {
        return None;
    }
    let control_start = HEADER_SIZE.checked_add(data_len)?;
    let address_start = control_start.checked_add(control_len)?;
    let end = address_start.checked_add(address_len)?;
    if end != bytes.len() {
        return None;
    }
    Some(Message {
        data: bytes.get(HEADER_SIZE..control_start)?,
        control: bytes.get(control_start..address_start)?,
        flags: u32::from_ne_bytes(header[8..12].try_into().ok()?),
        address: bytes.get(address_start..end)?,
    })
}

pub fn encode(
    output: &mut [u8],
    data: &[u8],
    control: &[u8],
    flags: u32,
    address: &[u8],
) -> Option<usize> {
    if !valid_address_len(address.len()) {
        return None;
    }
    let control_start = HEADER_SIZE.checked_add(data.len())?;
    let address_start = control_start.checked_add(control.len())?;
    let end = address_start.checked_add(address.len())?;
    let output = output.get_mut(..end)?;
    for (index, value) in [data.len(), control.len(), flags as usize, address.len()]
        .into_iter()
        .enumerate()
    {
        let value = u32::try_from(value).ok()?;
        output[index * 4..index * 4 + 4].copy_from_slice(&value.to_ne_bytes());
    }
    output[HEADER_SIZE..control_start].copy_from_slice(data);
    output[control_start..address_start].copy_from_slice(control);
    output[address_start..end].copy_from_slice(address);
    Some(end)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn assert_bytes_eq<const N: usize>(actual: &[u8], expected: &[u8; N]) {
        assert_eq!(actual.len(), N);
        let mut i = 0;
        while i < N {
            assert_eq!(actual[i], expected[i]);
            i += 1;
        }
    }

    #[kani::proof]
    fn netd_message_encode_decode_round_trips_within_bounds() {
        const CAP: usize = HEADER_SIZE + 3 + 2 + IPV6_ADDRESS_SIZE;
        let flags: u32 = kani::any();
        let data_buf: [u8; 3] = kani::any();
        let ctrl_buf: [u8; 2] = kani::any();
        let addr_v4: [u8; IPV4_ADDRESS_SIZE] = kani::any();
        let addr_v6: [u8; IPV6_ADDRESS_SIZE] = kani::any();
        let mut output = [0_u8; CAP];

        let mode: u8 = kani::any();
        kani::assume(mode < 5);
        match mode {
            0 => {
                // Empty datagram, no control, no address.
                let written = encode(&mut output, &[], &[], flags, &[]).unwrap();
                assert_eq!(written, HEADER_SIZE);
                let decoded = decode(&output[..written]).unwrap();
                assert_eq!(decoded.data.len(), 0);
                assert_eq!(decoded.control.len(), 0);
                assert_eq!(decoded.flags, flags);
                assert_eq!(decoded.address.len(), 0);
                kani::cover!();
            }
            1 => {
                // IPv4 address with payload and control.
                let written = encode(&mut output, &data_buf, &ctrl_buf, flags, &addr_v4).unwrap();
                assert_eq!(written, HEADER_SIZE + 3 + 2 + IPV4_ADDRESS_SIZE);
                let decoded = decode(&output[..written]).unwrap();
                assert_bytes_eq(decoded.data, &data_buf);
                assert_bytes_eq(decoded.control, &ctrl_buf);
                assert_eq!(decoded.flags, flags);
                assert_bytes_eq(decoded.address, &addr_v4);
                kani::cover!();
            }
            2 => {
                // IPv6 address with payload and no control.
                let written = encode(&mut output, &data_buf, &[], flags, &addr_v6).unwrap();
                assert_eq!(written, HEADER_SIZE + 3 + IPV6_ADDRESS_SIZE);
                let decoded = decode(&output[..written]).unwrap();
                assert_bytes_eq(decoded.data, &data_buf);
                assert_eq!(decoded.control.len(), 0);
                assert_eq!(decoded.flags, flags);
                assert_bytes_eq(decoded.address, &addr_v6);
                kani::cover!();
            }
            3 => {
                // Invalid address length (1 byte) is rejected.
                assert!(encode(&mut output, &data_buf, &[], flags, &[addr_v4[0]]).is_none());
                kani::cover!();
            }
            _ => {
                // Output buffer too small is rejected.
                assert!(encode(&mut output[..HEADER_SIZE + 2], &data_buf, &[], flags, &[]).is_none());
                kani::cover!();
            }
        }
    }

    #[kani::proof]
    fn netd_message_decode_rejects_short_invalid_address_and_overflow() {
        let len: usize = kani::any();
        kani::assume(len <= 20);
        let raw: [u8; 20] = kani::any();
        let slice = &raw[..len];
        match decode(slice) {
            Some(msg) => {
                kani::cover!();
                assert!(len >= HEADER_SIZE);
                assert!(valid_address_len(msg.address.len()));
                assert_eq!(
                    HEADER_SIZE + msg.data.len() + msg.control.len() + msg.address.len(),
                    len
                );
            }
            None => {
                kani::cover!();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addressed_message_round_trip_and_empty_datagram() {
        let mut output = [0; 64];
        let address = [7; IPV4_ADDRESS_SIZE];
        for data in [&b"hello"[..], &b""[..]] {
            let len = encode(&mut output, data, &[], 0x20, &address).unwrap();
            let decoded = decode(&output[..len]).unwrap();
            assert_eq!(decoded.data, data);
            assert!(decoded.control.is_empty());
            assert_eq!(decoded.address, address);
            assert_eq!(decoded.flags, 0x20);
        }
    }

    #[test]
    fn rejects_short_overflowing_trailing_and_invalid_address_envelopes() {
        assert!(decode(&[0; 15]).is_none());
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(decode(&bytes).is_none());
        bytes.fill(0);
        assert!(decode(&bytes).is_none());
        bytes[12..16].copy_from_slice(&1_u32.to_ne_bytes());
        assert!(decode(&bytes[..17]).is_none());
        assert!(encode(&mut bytes, b"x", &[], 0, &[0; 16]).is_none());
    }
}
