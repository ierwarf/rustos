//! Control-channel framing, HMAC-SHA256 authentication, and strict policy-value parsers.
//!
//! - **Owner:** `rustos-driver-domain-host` owns bounded framing, constant-time HMAC verification, and strict key/value parsing.
//! - **Boundary:** Incoming vsock frames, hex strings, PCI BDFs, and domain/driver names are untrusted input.
//! - **Lifecycle:** Stateless helpers invoked during preflight and connection authentication.
//! - **Concurrency:** Pure helpers; setup socket I/O respects explicit monotonic deadlines.
//! - **Failure:** Oversized frames, invalid hex, duplicate keys, or bad proofs fail closed.
//! - **Forbidden:** No non-constant-time proof comparison and no unbounded frame reads.
//! - **Evidence:** `libs/driver-domain-host/src/tests.rs`.

use super::*;

pub(super) fn parse_launch_plan_values(source: &str, label: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for raw_line in source.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid {label} line {line:?}"))?;
        if key.is_empty()
            || value.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || values.insert(key.to_owned(), value.to_owned()).is_some()
        {
            bail!("invalid or duplicate {label} key {key:?}");
        }
    }
    Ok(values)
}

pub(super) fn launch_plan_value<'a>(
    values: &'a BTreeMap<String, String>,
    key: &str,
    label: &str,
) -> Result<&'a str> {
    values
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| anyhow!("missing {label} key {key}"))
}

pub(super) fn parse_sha256(value: &str, label: &str) -> Result<String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid SHA-256 value in {label}");
    }
    Ok(value.to_ascii_lowercase())
}

pub(super) fn parse_pci_bdf_list(value: &str, allow_none: bool, label: &str) -> Result<BTreeSet<String>> {
    if allow_none && value == "none" {
        return Ok(BTreeSet::new());
    }
    let mut bdfs = BTreeSet::new();
    for bdf in value.split(',') {
        validate_pci_bdf(bdf, label)?;
        if !bdfs.insert(bdf.to_owned()) {
            bail!("duplicate PCI BDF {bdf:?} in {label}");
        }
    }
    if bdfs.is_empty() {
        bail!("empty PCI BDF list in {label}");
    }
    Ok(bdfs)
}

pub(super) fn parse_fleet_member_pci_bdfs(value: &str, label: &str) -> Result<BTreeSet<String>> {
    let mut bdfs = BTreeSet::new();
    for bdf in value.split('+') {
        validate_pci_bdf(bdf, label)?;
        if !bdfs.insert(bdf.to_owned()) {
            bail!("duplicate PCI BDF {bdf:?} in {label} FLEET_MEMBERS entry");
        }
    }
    if bdfs.is_empty() {
        bail!("empty PCI BDF list in {label} FLEET_MEMBERS entry");
    }
    Ok(bdfs)
}

pub(super) fn validate_pci_bdf(bdf: &str, label: &str) -> Result<()> {
    let bytes = bdf.as_bytes();
    let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if bytes.len() != 12
        || bytes[4] != b':'
        || bytes[7] != b':'
        || bytes[10] != b'.'
        || ![0, 1, 2, 3, 5, 6, 8, 9, 11]
            .into_iter()
            .all(|index| hex(bytes[index]))
    {
        bail!("invalid PCI BDF {bdf:?} in {label}");
    }
    Ok(())
}

pub(super) fn validate_domain_id(domain_id: &str, label: &str) -> Result<()> {
    if domain_id.is_empty()
        || domain_id.len() > 64
        || !domain_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("invalid {label} DOMAIN_ID");
    }
    Ok(())
}

pub(super) fn validate_driver_name(driver: &str, label: &str) -> Result<()> {
    if driver.is_empty()
        || driver.len() > 64
        || !driver.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
    {
        bail!("invalid PCI driver {driver:?} in {label}");
    }
    Ok(())
}


pub(super) fn required(values: &BTreeMap<&str, &str>, key: &str, expected: &str, label: &str) -> Result<()> {
    if required_value(values, key, label)? != expected {
        bail!("unsupported {label} {key}");
    }
    Ok(())
}

pub(super) fn required_value<'a>(values: &'a BTreeMap<&str, &str>, key: &str, label: &str) -> Result<&'a str> {
    values
        .get(key)
        .copied()
        .ok_or_else(|| anyhow!("missing {label} key {key}"))
}

pub(super) fn remaining_setup(deadline: Option<Instant>) -> Result<Option<Duration>> {
    deadline.map(|end| {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() { bail!("Linux DVM setup deadline expired"); }
        Ok(remaining)
    }).transpose()
}

pub(super) fn socket_timeval(timeout: Option<Duration>) -> libc::timeval {
    // An all-zero timeval means "block forever" to SO_RCVTIMEO/SO_SNDTIMEO.
    // Only `None` may request that; a bounded sub-microsecond (or zero)
    // remainder must still be a real, minimal deadline.
    let timeout = match timeout {
        None => Duration::ZERO,
        Some(duration) => duration.max(Duration::from_micros(1)),
    };
    libc::timeval {
        tv_sec: timeout.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
        tv_usec: timeout.subsec_micros().into(),
    }
}

pub(super) fn configure_socket_timeout(connection: &std::fs::File, timeout: Option<Duration>) -> Result<()> {
    let timeout = socket_timeval(timeout);
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `timeout` is a live local timeval and the length is its exact size;
        // the descriptor is borrowed from `connection`, which outlives the call.
        let result = unsafe {
            libc::setsockopt(
                connection.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const timeout).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("configure DVM control socket timeout");
        }
    }
    Ok(())
}

pub(super) fn request(
    connection: &mut std::fs::File,
    id: u32,
    operation: &str,
    deadline: Option<Instant>,
) -> Result<BTreeMap<String, String>> {
    write_setup_message(connection, &format!("REQUEST\nid={id}\nop={operation}"), deadline)?;
    let response = parse_message(&read_setup_message(connection, deadline)?)?;
    if response.kind != "RESPONSE"
        || response.fields.get("id") != Some(&id.to_string())
        || response.fields.get("op") != Some(&operation.to_owned())
    {
        bail!("mismatched DVM control response");
    }
    Ok(response.fields)
}

pub(super) fn welcome_message(contract: &ControlContract) -> String {
    format!(
        "WELCOME\nprotocol={}\ncapabilities={}",
        contract.protocol,
        contract.capabilities.join(",")
    )
}

pub(super) fn has_exact_fields(fields: &BTreeMap<String, String>, expected: &[&str]) -> bool {
    fields.len() == expected.len() && expected.iter().all(|key| fields.contains_key(*key))
}

pub(super) fn validate_hello(source: &str, contract: &ControlContract) -> Result<()> {
    let hello = parse_message(source)?;
    if hello.kind != "HELLO"
        || !has_exact_fields(
            &hello.fields,
            &[
                "role",
                "protocol",
                "state",
                "transport",
                "authentication",
                "capabilities",
            ],
        )
        || hello.fields.get("role") != Some(&LINUX_DVM_ROLE.to_owned())
        || hello.fields.get("protocol") != Some(&contract.protocol)
        || hello.fields.get("state") != Some(&contract.state)
        || hello.fields.get("transport") != Some(&contract.transport)
        || hello.fields.get("authentication") != Some(&contract.authentication)
        || hello.fields.get("capabilities") != Some(&contract.capabilities.join(","))
    {
        bail!("rejected Linux DVM control hello");
    }
    Ok(())
}

pub(super) fn authenticate_control_peer(
    connection: &std::fs::File,
    hello: &str,
    control_secret: &ControlSecret,
    deadline: Option<Instant>,
) -> Result<()> {
    let mut nonce = [0_u8; CONTROL_SECRET_BYTES];
    fs::File::open("/dev/urandom")
        .context("open /dev/urandom for DVM control challenge")?
        .read_exact(&mut nonce)
        .context("read DVM control challenge")?;
    write_setup_message(
        connection,
        &format!("CHALLENGE\nnonce={}", encode_hex(&nonce)),
        deadline,
    )?;
    let proof = parse_message(&read_setup_message(connection, deadline)?)?;
    if proof.kind != "PROOF" || !has_exact_fields(&proof.fields, &["mac"]) {
        bail!("rejected Linux DVM control proof shape");
    }
    let supplied = decode_hex_exact(
        proof
            .fields
            .get("mac")
            .ok_or_else(|| anyhow!("DVM control proof omitted mac"))?,
        CONTROL_SECRET_BYTES,
    )?;
    let expected = control_proof(control_secret, &nonce, hello)?;
    if !constant_time_eq(&supplied, &expected) {
        bail!("rejected Linux DVM control proof");
    }
    Ok(())
}

pub(super) fn control_proof(
    control_secret: &ControlSecret,
    nonce: &[u8; CONTROL_SECRET_BYTES],
    hello: &str,
) -> Result<[u8; CONTROL_SECRET_BYTES]> {
    let mut transcript =
        Vec::with_capacity(CONTROL_PROOF_CONTEXT.len() + nonce.len() + hello.len());
    transcript.extend_from_slice(CONTROL_PROOF_CONTEXT);
    transcript.extend_from_slice(nonce);
    transcript.extend_from_slice(hello.as_bytes());
    hmac_sha256(&control_secret.bytes, &transcript)
}

/// RFC 2104 HMAC-SHA256 computed in-process. The host kernel's AF_ALG hash
/// interface is not a dependable dependency: a kernel that serves the hash
/// from a library implementation (`sha256-lib`) lists it in `/proc/crypto` yet
/// refuses `bind(2)` with `ENOENT`, which broke every DVM control handshake.
pub(super) fn hmac_sha256(
    key: &[u8; CONTROL_SECRET_BYTES],
    message: &[u8],
) -> Result<[u8; CONTROL_SECRET_BYTES]> {
    const BLOCK: usize = 64;
    let mut inner_pad = [0x36_u8; BLOCK];
    let mut outer_pad = [0x5c_u8; BLOCK];
    // The key is shorter than one block, so it is only zero-padded.
    for (index, byte) in key.iter().enumerate() {
        inner_pad[index] ^= byte;
        outer_pad[index] ^= byte;
    }
    let inner = Sha256::new()
        .chain_update(inner_pad)
        .chain_update(message)
        .finalize();
    Ok(Sha256::new()
        .chain_update(outer_pad)
        .chain_update(inner)
        .finalize()
        .into())
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

pub(super) fn decode_hex_exact(source: &str, expected_bytes: usize) -> Result<Vec<u8>> {
    if source.len() != expected_bytes * 2 || !source.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid hexadecimal DVM control proof");
    }
    source
        .as_bytes()
        .chunks_exact(2)
        .map(|chunk| Ok((hex_value(chunk[0])? << 4) | hex_value(chunk[1])?))
        .collect()
}

pub(super) fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => bail!("invalid hexadecimal digit"),
    }
}

pub(super) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut different = 0_u8;
    for (left, right) in left.iter().zip(right) {
        different |= left ^ right;
    }
    different == 0
}

pub(super) struct Message {
    pub(super) kind: String,
    pub(super) fields: BTreeMap<String, String>,
}

pub(super) fn parse_message(source: &str) -> Result<Message> {
    let mut lines = source.lines();
    let kind = lines
        .next()
        .filter(|kind| {
            !kind.is_empty()
                && kind
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
        })
        .ok_or_else(|| anyhow!("missing or invalid control message type"))?
        .to_owned();
    let mut fields = BTreeMap::new();
    for line in lines {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid control message field"))?;
        if key.is_empty()
            || value.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || fields.insert(key.to_owned(), value.to_owned()).is_some()
        {
            bail!("invalid or duplicate control message field");
        }
    }
    Ok(Message { kind, fields })
}

// MSG_DONTWAIT prevents a single fragmented socket operation from reminting
// SO_RCVTIMEO. Each poll and transfer uses the same absolute setup deadline.
pub(super) fn setup_transfer(connection: &std::fs::File, bytes: &mut [u8], write: bool, deadline: Option<Instant>) -> Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        let timeout = remaining_setup(deadline)?.map(|left| left.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32).unwrap_or(-1);
        let mut fd = libc::pollfd { fd: connection.as_raw_fd(), events: if write { libc::POLLOUT } else { libc::POLLIN }, revents: 0 };
        // SAFETY: `fd` is a live local pollfd and the count of 1 matches the single entry.
        let ready = unsafe { libc::poll(&mut fd, 1, timeout) };
        if ready == 0 { bail!("Linux DVM setup deadline expired"); }
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted { continue; }
            return Err(error).context("poll Linux DVM setup socket");
        }
        remaining_setup(deadline)?;
        // SAFETY: `bytes[offset..]` is a live slice borrowed for the call, and the length
        // passed is exactly its remaining size, so send reads / recv writes only
        // inside it; the descriptor is borrowed from `connection`. MSG_DONTWAIT
        // keeps the call bounded by the deadline checked above.
        let n = unsafe {
            if write { libc::send(connection.as_raw_fd(), bytes[offset..].as_ptr().cast(), bytes.len() - offset, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) }
            else { libc::recv(connection.as_raw_fd(), bytes[offset..].as_mut_ptr().cast(), bytes.len() - offset, libc::MSG_DONTWAIT) }
        };
        if n == 0 { bail!("Linux DVM setup socket closed"); }
        if n < 0 {
            let error = std::io::Error::last_os_error();
            if matches!(error.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) { continue; }
            return Err(error).context("transfer Linux DVM setup socket");
        }
        offset += n as usize;
    }
    remaining_setup(deadline)?;
    Ok(())
}

pub(super) fn read_setup_message(connection: &std::fs::File, deadline: Option<Instant>) -> Result<String> {
    let mut length = [0_u8; 4];
    setup_transfer(connection, &mut length, false, deadline)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_CONTROL_FRAME { bail!("invalid DVM control frame length {length}"); }
    let mut payload = vec![0; length];
    setup_transfer(connection, &mut payload, false, deadline)?;
    String::from_utf8(payload).context("DVM control frame is not UTF-8")
}

pub(super) fn write_setup_message(connection: &std::fs::File, message: &str, deadline: Option<Instant>) -> Result<()> {
    if message.is_empty() || message.len() > MAX_CONTROL_FRAME { bail!("invalid outbound DVM control frame length"); }
    let mut length = (message.len() as u32).to_be_bytes();
    setup_transfer(connection, &mut length, true, deadline)?;
    let mut payload = message.as_bytes().to_vec();
    setup_transfer(connection, &mut payload, true, deadline)
}

pub(super) fn read_message(connection: &mut std::fs::File) -> Result<String> {
    let mut length = [0_u8; 4];
    connection
        .read_exact(&mut length)
        .context("read DVM control frame length")?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_CONTROL_FRAME {
        bail!("invalid DVM control frame length {length}");
    }
    let mut payload = vec![0_u8; length];
    connection
        .read_exact(&mut payload)
        .context("read DVM control frame payload")?;
    String::from_utf8(payload).context("DVM control frame is not UTF-8")
}

