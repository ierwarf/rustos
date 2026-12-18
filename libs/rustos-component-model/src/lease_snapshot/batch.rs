//! Bounded canonical supervisor batch: LE fields, zero reserved bits, exact
//! count, ordered unique service IDs. The rootd incarnation and serial stamp
//! the whole read; the challenge binds it to its one caller. No row grants
//! authority or replaces the exact service/PID reclaim transaction.

pub const MAX_ROWS: usize = 32;
pub const MAX_QUERY_BYTES: usize = 16 + MAX_ROWS * 8;
const REPLY_HEADER: usize = 32;
const ROW_BYTES: usize = 24;
pub const MAX_REPLY_BYTES: usize = REPLY_HEADER + MAX_ROWS * ROW_BYTES;
const VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Malformed;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stamp {
    pub rootd_pid: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Row {
    pub service: u64,
    pub pid: u64,
    pub state: u16,
}

#[derive(Debug)]
pub struct Query {
    pub challenge: u64,
    ids: [u64; MAX_ROWS],
    count: usize,
}

impl Query {
    pub fn services(&self) -> &[u64] {
        &self.ids[..self.count]
    }
}

#[derive(Debug)]
pub struct Reply {
    pub stamp: Stamp,
    rows: [Row; MAX_ROWS],
    count: usize,
}

impl Reply {
    pub fn rows(&self) -> &[Row] {
        &self.rows[..self.count]
    }
}

fn ids_valid(ids: &[u64]) -> bool {
    !ids.is_empty()
        && ids.len() <= MAX_ROWS
        && ids
            .iter()
            .enumerate()
            .all(|(i, id)| *id != 0 && !ids[..i].contains(id))
}

fn header(out: &mut [u8], challenge: u64, count: usize) {
    out[..8].copy_from_slice(&challenge.to_le_bytes());
    out[8..10].copy_from_slice(&VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&(count as u16).to_le_bytes());
    out[12..16].fill(0);
}

fn read_header(frame: &[u8]) -> Result<(u64, usize), Malformed> {
    let challenge = u64_at(frame, 0)?;
    let version = u16_at(frame, 8)?;
    let count = usize::from(u16_at(frame, 10)?);
    if challenge == 0
        || version != VERSION
        || count == 0
        || count > MAX_ROWS
        || frame.get(12..16) != Some(&[0; 4])
    {
        return Err(Malformed);
    }
    Ok((challenge, count))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, Malformed> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or(Malformed)?
            .try_into()
            .map_err(|_| Malformed)?,
    ))
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, Malformed> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or(Malformed)?
            .try_into()
            .map_err(|_| Malformed)?,
    ))
}

pub fn encode_query(out: &mut [u8], challenge: u64, ids: &[u64]) -> Result<usize, Malformed> {
    if challenge == 0 || !ids_valid(ids) {
        return Err(Malformed);
    }
    let len = 16 + ids.len() * 8;
    let out = out.get_mut(..len).ok_or(Malformed)?;
    header(out, challenge, ids.len());
    for (chunk, id) in out[16..].chunks_exact_mut(8).zip(ids) {
        chunk.copy_from_slice(&id.to_le_bytes());
    }
    Ok(len)
}

pub fn decode_query(frame: &[u8]) -> Result<Query, Malformed> {
    let (challenge, count) = read_header(frame)?;
    if frame.len() != 16 + count * 8 {
        return Err(Malformed);
    }
    let mut ids = [0; MAX_ROWS];
    for (i, id) in ids[..count].iter_mut().enumerate() {
        *id = u64_at(frame, 16 + i * 8)?;
    }
    if !ids_valid(&ids[..count]) {
        return Err(Malformed);
    }
    Ok(Query {
        challenge,
        ids,
        count,
    })
}

fn valid_row(row: Row) -> bool {
    // Empty=0, Running=1, Exited=2, RestartPending=3, Failed=4.
    match row.state {
        0 => row.pid == 0,
        1 | 2 => row.pid != 0,
        3 | 4 => true,
        _ => false,
    }
}

pub fn encode_reply(
    out: &mut [u8],
    query: &Query,
    stamp: Stamp,
    rows: &[Row],
) -> Result<usize, Malformed> {
    if stamp.rootd_pid == 0
        || stamp.generation == 0
        || rows.len() != query.count
        || !rows
            .iter()
            .zip(query.services())
            .all(|(row, &id)| row.service == id && valid_row(*row))
    {
        return Err(Malformed);
    }
    let len = REPLY_HEADER + rows.len() * ROW_BYTES;
    let out = out.get_mut(..len).ok_or(Malformed)?;
    header(out, query.challenge, rows.len());
    out[16..24].copy_from_slice(&stamp.rootd_pid.to_le_bytes());
    out[24..32].copy_from_slice(&stamp.generation.to_le_bytes());
    for (bytes, row) in out[REPLY_HEADER..].chunks_exact_mut(ROW_BYTES).zip(rows) {
        bytes[..8].copy_from_slice(&row.service.to_le_bytes());
        bytes[8..16].copy_from_slice(&row.pid.to_le_bytes());
        bytes[16..18].copy_from_slice(&row.state.to_le_bytes());
        bytes[18..].fill(0);
    }
    Ok(len)
}

pub fn decode_reply(frame: &[u8], challenge: u64, requested: &[u64]) -> Result<Reply, Malformed> {
    let (checked, count) = read_header(frame)?;
    if checked != challenge
        || !ids_valid(requested)
        || requested.len() != count
        || frame.len() != REPLY_HEADER + count * ROW_BYTES
    {
        return Err(Malformed);
    }
    let stamp = Stamp {
        rootd_pid: u64_at(frame, 16)?,
        generation: u64_at(frame, 24)?,
    };
    if stamp.rootd_pid == 0 || stamp.generation == 0 {
        return Err(Malformed);
    }
    let mut rows = [Row::default(); MAX_ROWS];
    for ((slot, &id), bytes) in rows
        .iter_mut()
        .zip(requested)
        .zip(frame[REPLY_HEADER..].chunks_exact(ROW_BYTES))
    {
        let row = Row {
            service: u64_at(bytes, 0)?,
            pid: u64_at(bytes, 8)?,
            state: u16_at(bytes, 16)?,
        };
        if row.service != id || !valid_row(row) || bytes[18..] != [0; 6] {
            return Err(Malformed);
        }
        *slot = row;
    }
    Ok(Reply { stamp, rows, count })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_binds_rows_and_stamp_to_the_exact_ordered_query() {
        let mut request = [0u8; MAX_QUERY_BYTES];
        let mut reply = [99u8; MAX_REPLY_BYTES];
        assert!(encode_query(&mut request, 7, &[3, 3]).is_err());
        let n = encode_query(&mut request, 7, &[3, 4]).unwrap();
        let query = decode_query(&request[..n]).unwrap();
        assert!(decode_query(&request[..n + 1]).is_err());
        let stamp = Stamp {
            rootd_pid: 41,
            generation: 8,
        };
        let rows = [
            Row {
                service: 3,
                pid: 91,
                state: 1,
            },
            Row {
                service: 4,
                pid: 0,
                state: 0,
            },
        ];
        let n = encode_reply(&mut reply, &query, stamp, &rows).unwrap();
        let decoded = decode_reply(&reply[..n], 7, &[3, 4]).unwrap();
        assert_eq!(decoded.stamp, stamp);
        assert_eq!(decoded.rows(), &rows);
        assert!(decode_reply(&reply[..n], 8, &[3, 4]).is_err());
        assert!(decode_reply(&reply[..n], 7, &[4, 3]).is_err());
        assert!(decode_reply(&reply[..n - 1], 7, &[3, 4]).is_err());
        reply[REPLY_HEADER + ROW_BYTES + 18] = 1;
        assert!(decode_reply(&reply[..n], 7, &[3, 4]).is_err());
    }
}
