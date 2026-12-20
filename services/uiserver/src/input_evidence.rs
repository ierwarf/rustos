use std::time::{Duration, Instant};

/// Checked export for frozen acceptance records, never for live UI logging.
/// The deadline covers the batch rather than allowing each row to wait again.
pub(crate) struct EvidenceLog {
    end: Instant,
}

impl EvidenceLog {
    pub(crate) fn new() -> Self {
        Self {
            // timing(expiry): one shared budget for exporting the frozen batch, not per row.
            end: Instant::now() + Duration::from_secs(2),
        }
    }

    pub(crate) fn line(&self, message: &str) -> bool {
        use rustos_svc_runtime::syscall::syscall2;
        use rustos_user_abi::syscall::SYS_RUSTOS_DEBUG_PRINT;
        self.line_with(
            message,
            |line| {
                // SAFETY: the nonblocking syscall copies only these live bytes.
                unsafe {
                    syscall2(
                        SYS_RUSTOS_DEBUG_PRINT,
                        line.as_ptr() as u64,
                        line.len() as u64,
                    )
                }
            },
            || Instant::now() < self.end,
            // timing(backoff): yield to the debug sink only after rc == EAGAIN.
            || std::thread::sleep(Duration::from_millis(1)),
        )
    }

    fn line_with(
        &self,
        message: &str,
        mut write: impl FnMut(&[u8]) -> i64,
        mut live: impl FnMut() -> bool,
        mut wait: impl FnMut(),
    ) -> bool {
        // The kernel splits at 256 input bytes. Keep one record per syscall
        // chunk; printable ASCII plus escaped newline also fits one envelope.
        let mut buffer = [0u8; 256];
        if message.len() >= buffer.len()
            || !message
                .bytes()
                .all(|b| matches!(b, 0x20..=0x7e) && b != b'"' && b != b'\\')
        {
            return false;
        }
        buffer[..message.len()].copy_from_slice(message.as_bytes());
        buffer[message.len()] = b'\n';
        let line = &buffer[..message.len() + 1];
        while live() {
            match write(line) {
                n if n == line.len() as i64 => return true,
                n if n == -i64::from(libc::EAGAIN) => wait(),
                // Partial acceptance is ambiguous for a framed record: do not
                // duplicate its prefix or report a successful batch.
                _ => return false,
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_export_retries_only_unaccepted_frames() {
        let log = EvidenceLog::new();
        let mut n = 0;
        assert!(log.line_with(
            "row",
            |line| {
                assert_eq!(line, b"row\n");
                n += 1;
                if n < 3 {
                    -i64::from(libc::EAGAIN)
                } else {
                    line.len() as i64
                }
            },
            || true,
            || {}
        ));
        assert_eq!(n, 3);
        assert!(!log.line_with("row", |_| 1, || true, || panic!("partial write is fatal")));
        assert!(!log.line_with("row", |_| panic!("expired"), || false, || {}));
        assert!(!log.line_with(&"x".repeat(256), |_| panic!("oversized"), || true, || {}));
    }
}
