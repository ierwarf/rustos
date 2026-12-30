//! D-Bus binary wire v1 message codec, body reader/encoders, and match-rule parser.
//!
//! - **Owner:** `runtimed` parses and serializes D-Bus frames for its Ring3 buses.
//! - **Boundary:** Endianness, lengths, signatures, and UTF-8/NUL framing are untrusted.
//! - **Lifecycle:** Stateless decoding/encoding per frame.
//! - **Concurrency:** Pure helpers over byte slices; no shared state.
//! - **Failure:** Truncated, oversized, unterminated, or unsupported headers return `Err`.
//! - **Forbidden:** Unbounded lengths, embedded NULs in strings, or silent truncation.
//! - **Evidence:** `runtimed::dbus::tests`.

use super::{
    FIELD_DESTINATION, FIELD_ERROR_NAME, FIELD_INTERFACE, FIELD_MEMBER, FIELD_PATH,
    FIELD_REPLY_SERIAL, FIELD_SENDER, FIELD_SIGNATURE, MAX_MESSAGE_BYTES, MSG_ERROR,
    MSG_METHOD_CALL, MSG_METHOD_RETURN, MSG_SIGNAL,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct MatchRule {
    msg_type: Option<u8>,
    pub(super) sender: Option<String>,
    pub(super) interface: Option<String>,
    pub(super) member: Option<String>,
    pub(super) path: Option<String>,
    pub(super) destination: Option<String>,
    arg0: Option<String>,
}

impl MatchRule {
    pub(super) fn parse(spec: &str) -> Self {
        let mut rule = Self::default();
        for part in split_match_parts(spec) {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = unquote_match_value(v.trim());
            match key {
                "type" => {
                    rule.msg_type = match val.as_str() {
                        "signal" => Some(MSG_SIGNAL),
                        "method_call" => Some(MSG_METHOD_CALL),
                        "method_return" => Some(MSG_METHOD_RETURN),
                        "error" => Some(MSG_ERROR),
                        _ => None,
                    };
                }
                "sender" => rule.sender = Some(val),
                "interface" => rule.interface = Some(val),
                "member" => rule.member = Some(val),
                "path" => rule.path = Some(val),
                "destination" => rule.destination = Some(val),
                "arg0" => rule.arg0 = Some(val),
                _ => {}
            }
        }
        rule
    }

    pub(super) fn matches(&self, msg: &DbusMessage, sender_names: &[&str], arg0: Option<&str>) -> bool {
        if let Some(t) = self.msg_type {
            if msg.msg_type != t {
                return false;
            }
        }
        if let Some(ref iface) = self.interface {
            if msg.interface.as_deref() != Some(iface.as_str()) {
                return false;
            }
        }
        if let Some(ref member) = self.member {
            if msg.member.as_deref() != Some(member.as_str()) {
                return false;
            }
        }
        if let Some(ref path) = self.path {
            if msg.path.as_deref() != Some(path.as_str()) {
                return false;
            }
        }
        if let Some(ref dest) = self.destination {
            if msg.destination.as_deref() != Some(dest.as_str()) {
                return false;
            }
        }
        if let Some(ref want_sender) = self.sender {
            if !sender_names.iter().any(|name| *name == want_sender.as_str()) {
                return false;
            }
        }
        if let Some(ref want_arg0) = self.arg0 {
            if arg0 != Some(want_arg0.as_str()) {
                return false;
            }
        }
        true
    }
}

fn split_match_parts(spec: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => in_quotes = !in_quotes,
            b'\\' if in_quotes && i + 1 < bytes.len() => i += 1,
            b',' if !in_quotes => {
                parts.push(&spec[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start <= spec.len() {
        parts.push(&spec[start..]);
    }
    parts
}

fn unquote_match_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        raw[1..raw.len() - 1].to_owned()
    } else {
        raw.to_owned()
    }
}

#[derive(Clone, Debug)]
pub(super) struct DbusMessage {
    pub(super) endian: u8,
    pub(super) msg_type: u8,
    pub(super) flags: u8,
    pub(super) serial: u32,
    pub(super) path: Option<String>,
    pub(super) interface: Option<String>,
    pub(super) member: Option<String>,
    pub(super) error_name: Option<String>,
    pub(super) reply_serial: Option<u32>,
    pub(super) destination: Option<String>,
    pub(super) sender: Option<String>,
    pub(super) signature: String,
    pub(super) body: Vec<u8>,
}

impl DbusMessage {
    pub(super) fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>, &'static str> {
        if buf.len() < 16 {
            return Ok(None);
        }
        let endian = buf[0];
        if endian != b'l' && endian != b'B' {
            return Err("invalid endian");
        }
        let msg_type = buf[1];
        let flags = buf[2];
        let version = buf[3];
        if version != 1 || !(1..=4).contains(&msg_type) {
            return Err("invalid header");
        }
        let body_len = read_u32(endian, &buf[4..8]) as usize;
        let serial = read_u32(endian, &buf[8..12]);
        let fields_len = read_u32(endian, &buf[12..16]) as usize;
        if serial == 0 || fields_len > MAX_MESSAGE_BYTES || body_len > MAX_MESSAGE_BYTES {
            return Err("invalid lengths");
        }
        let header_end = align_up(16 + fields_len, 8);
        let total = header_end
            .checked_add(body_len)
            .ok_or("message length overflow")?;
        if total > MAX_MESSAGE_BYTES {
            return Err("oversized message");
        }
        if buf.len() < total {
            return Ok(None);
        }

        let mut msg = Self {
            endian,
            msg_type,
            flags,
            serial,
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: String::new(),
            body: buf[header_end..total].to_vec(),
        };

        let mut pos = 16;
        let fields_end = 16 + fields_len;
        while pos < fields_end {
            pos = align_up(pos, 8);
            if pos >= fields_end {
                break;
            }
            let code = buf[pos];
            pos += 1;
            if pos >= fields_end {
                return Err("truncated field signature");
            }
            let sig_len = buf[pos] as usize;
            pos += 1;
            if pos + sig_len + 1 > fields_end {
                return Err("truncated field signature body");
            }
            if buf[pos + sig_len] != 0 {
                return Err("unterminated field signature");
            }
            let sig = std::str::from_utf8(&buf[pos..pos + sig_len]).map_err(|_| "bad sig")?;
            pos += sig_len + 1; // + NUL
            match (code, sig) {
                (FIELD_PATH, "o") => msg.path = Some(read_dbus_string(endian, &buf[..fields_end], &mut pos)?),
                (FIELD_INTERFACE, "s") => msg.interface = Some(read_dbus_string(endian, &buf[..fields_end], &mut pos)?),
                (FIELD_MEMBER, "s") => msg.member = Some(read_dbus_string(endian, &buf[..fields_end], &mut pos)?),
                (FIELD_ERROR_NAME, "s") => msg.error_name = Some(read_dbus_string(endian, &buf[..fields_end], &mut pos)?),
                (FIELD_DESTINATION, "s") => msg.destination = Some(read_dbus_string(endian, &buf[..fields_end], &mut pos)?),
                (FIELD_SENDER, "s") => msg.sender = Some(read_dbus_string(endian, &buf[..fields_end], &mut pos)?),
                (FIELD_REPLY_SERIAL, "u") => {
                    pos = align_up(pos, 4);
                    if pos + 4 > fields_end {
                        return Err("truncated reply serial");
                    }
                    msg.reply_serial = Some(read_u32(endian, &buf[pos..pos + 4]));
                    pos += 4;
                }
                (FIELD_SIGNATURE, "g") => {
                    if pos >= fields_end {
                        return Err("truncated body signature");
                    }
                    let len = buf[pos] as usize;
                    pos += 1;
                    if pos + len + 1 > fields_end {
                        return Err("truncated body signature text");
                    }
                    if buf[pos + len] != 0 {
                        return Err("unterminated body signature");
                    }
                    msg.signature = std::str::from_utf8(&buf[pos..pos + len])
                        .map_err(|_| "bad body sig")?
                        .to_owned();
                    pos += len + 1;
                }
                (_, "s" | "o") => {
                    let _ = read_dbus_string(endian, &buf[..fields_end], &mut pos)?;
                }
                (_, "u" | "i") => {
                    pos = align_up(pos, 4);
                    if pos + 4 > fields_end {
                        return Err("truncated u32 field");
                    }
                    pos += 4;
                }
                (_, "g") => {
                    if pos >= fields_end {
                        return Err("truncated g field");
                    }
                    let len = buf[pos] as usize;
                    pos += 1;
                    if pos + len + 1 > fields_end {
                        return Err("truncated g field body");
                    }
                    if buf[pos + len] != 0 {
                        return Err("unterminated g field");
                    }
                    pos += len + 1;
                }
                (_, "y") => {
                    if pos >= fields_end {
                        return Err("truncated y field");
                    }
                    pos += 1;
                }
                _ => return Err("unsupported header field type"),
            }
        }
        Ok(Some((msg, total)))
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut fields = Vec::with_capacity(128);
        let endian = self.endian;
        let push_str_field = |fields: &mut Vec<u8>, code: u8, sig: &str, val: &str| {
            pad_to(fields, 8);
            fields.push(code);
            fields.push(sig.len() as u8);
            fields.extend_from_slice(sig.as_bytes());
            fields.push(0);
            pad_to(fields, 4);
            write_u32(endian, fields, val.len() as u32);
            fields.extend_from_slice(val.as_bytes());
            fields.push(0);
        };
        if let Some(ref p) = self.path {
            push_str_field(&mut fields, FIELD_PATH, "o", p);
        }
        if let Some(ref i) = self.interface {
            push_str_field(&mut fields, FIELD_INTERFACE, "s", i);
        }
        if let Some(ref m) = self.member {
            push_str_field(&mut fields, FIELD_MEMBER, "s", m);
        }
        if let Some(ref e) = self.error_name {
            push_str_field(&mut fields, FIELD_ERROR_NAME, "s", e);
        }
        if let Some(rs) = self.reply_serial {
            pad_to(&mut fields, 8);
            fields.push(FIELD_REPLY_SERIAL);
            fields.push(1);
            fields.push(b'u');
            fields.push(0);
            pad_to(&mut fields, 4);
            write_u32(endian, &mut fields, rs);
        }
        if let Some(ref d) = self.destination {
            push_str_field(&mut fields, FIELD_DESTINATION, "s", d);
        }
        if let Some(ref s) = self.sender {
            push_str_field(&mut fields, FIELD_SENDER, "s", s);
        }
        if !self.signature.is_empty() {
            pad_to(&mut fields, 8);
            fields.push(FIELD_SIGNATURE);
            fields.push(1);
            fields.push(b'g');
            fields.push(0);
            fields.push(self.signature.len() as u8);
            fields.extend_from_slice(self.signature.as_bytes());
            fields.push(0);
        }

        let mut out = Vec::with_capacity(align_up(16 + fields.len(), 8) + self.body.len());
        out.push(endian);
        out.push(self.msg_type);
        out.push(self.flags);
        out.push(1);
        write_u32(endian, &mut out, self.body.len() as u32);
        write_u32(endian, &mut out, self.serial);
        write_u32(endian, &mut out, fields.len() as u32);
        out.extend_from_slice(&fields);
        pad_to(&mut out, 8);
        out.extend_from_slice(&self.body);
        out
    }
}

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let target = align_up(buf.len(), align);
    buf.resize(target, 0);
}

pub(super) fn read_u32(endian: u8, bytes: &[u8]) -> u32 {
    let arr: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if endian == b'B' {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    }
}

pub(super) fn write_u32(endian: u8, out: &mut Vec<u8>, val: u32) {
    let bytes = if endian == b'B' {
        val.to_be_bytes()
    } else {
        val.to_le_bytes()
    };
    out.extend_from_slice(&bytes);
}

pub(super) fn read_dbus_string(endian: u8, buf: &[u8], pos: &mut usize) -> Result<String, &'static str> {
    read_dbus_str(endian, buf, pos).map(str::to_owned)
}

pub(super) fn read_dbus_str<'a>(endian: u8, buf: &'a [u8], pos: &mut usize) -> Result<&'a str, &'static str> {
    *pos = align_up(*pos, 4);
    let len_end = pos.checked_add(4).ok_or("truncated string length")?;
    if len_end > buf.len() {
        return Err("truncated string length");
    }
    let len = read_u32(endian, &buf[*pos..len_end]) as usize;
    *pos = len_end;
    let nul_pos = pos.checked_add(len).ok_or("truncated string bytes")?;
    let end = nul_pos.checked_add(1).ok_or("truncated string bytes")?;
    if end > buf.len() {
        return Err("truncated string bytes");
    }
    let bytes = &buf[*pos..nul_pos];
    if buf[nul_pos] != 0 || bytes.contains(&0) {
        return Err("invalid string termination");
    }
    let s = std::str::from_utf8(bytes).map_err(|_| "invalid utf8")?;
    *pos = end;
    Ok(s)
}

pub(super) struct BodyReader<'a> {
    pub(super) endian: u8,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BodyReader<'a> {
    pub(super) fn new(endian: u8, bytes: &'a [u8]) -> Self {
        Self {
            endian,
            bytes,
            pos: 0,
        }
    }

    pub(super) fn read_str(&mut self) -> Result<String, &'static str> {
        read_dbus_string(self.endian, self.bytes, &mut self.pos)
    }

    pub(super) fn read_str_ref(&mut self) -> Result<&'a str, &'static str> {
        read_dbus_str(self.endian, self.bytes, &mut self.pos)
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, &'static str> {
        self.pos = align_up(self.pos, 4);
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated u32");
        }
        let val = read_u32(self.endian, &self.bytes[self.pos..self.pos + 4]);
        self.pos += 4;
        Ok(val)
    }
}

pub(super) fn encode_string(buf: &mut Vec<u8>, s: &str) {
    pad_to(buf, 4);
    write_u32(b'l', buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

pub(super) fn encode_u32(buf: &mut Vec<u8>, val: u32) {
    pad_to(buf, 4);
    write_u32(b'l', buf, val);
}

pub(super) fn encode_bool(buf: &mut Vec<u8>, val: bool) {
    encode_u32(buf, u32::from(val));
}

pub(super) fn encode_string_array(buf: &mut Vec<u8>, items: &[String]) {
    pad_to(buf, 4);
    let len_pos = buf.len();
    write_u32(b'l', buf, 0);
    let start = buf.len();
    for item in items {
        encode_string(buf, item);
    }
    let byte_len = (buf.len() - start) as u32;
    buf[len_pos..len_pos + 4].copy_from_slice(&byte_len.to_le_bytes());
}

pub(super) fn encode_credentials_dict(buf: &mut Vec<u8>, uid: u32, pid: u32) {
    pad_to(buf, 4);
    let len_pos = buf.len();
    write_u32(b'l', buf, 0);
    pad_to(buf, 8);
    let start = buf.len();
    for (key, val) in [("UnixUserID", uid), ("ProcessID", pid)] {
        pad_to(buf, 8);
        encode_string(buf, key);
        buf.push(1);
        buf.push(b'u');
        buf.push(0);
        encode_u32(buf, val);
    }
    let byte_len = (buf.len() - start) as u32;
    buf[len_pos..len_pos + 4].copy_from_slice(&byte_len.to_le_bytes());
}

