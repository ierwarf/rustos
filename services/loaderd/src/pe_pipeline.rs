//! Receiver-local PE preparation. Only sealed snapshot acquisition runs ahead
//! (on vfsd's workers). The loader thread retains every ticket and is the sole
//! owner of image admission, placement, relocation and publication.

use alloc::{string::String, vec::Vec};
use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};
use rustos_user_abi::performance::EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS;

const ENOEXEC: i32 = 8;
const EAGAIN: i32 = 11;
const ETIMEDOUT: i32 = 110;

pub struct SystemDllEntry {
    pub path: String,
    pub base_name: String,
}

pub fn trim_dll_suffix(name: &[u8]) -> &[u8] {
    let (base, suffix) = name.split_at(name.len().saturating_sub(4));
    if suffix.eq_ignore_ascii_case(b".dll") {
        base
    } else {
        name
    }
}

pub fn dll_name_eq(actual: &[u8], expected: &[u8]) -> bool {
    trim_dll_suffix(actual).eq_ignore_ascii_case(trim_dll_suffix(expected))
}

/// Called only after probing ntdll for Wine's bootstrap entry. If present,
/// ntdll is already loaded. Only alias targets and the API-set schema belong
/// in this fallback; leave application-compat DLLs on disk until requested.
pub fn fallback_startup_dlls<'a>(
    registry: &'a [SystemDllEntry],
    aliases: &[(&str, &str)],
    slots_left: usize,
) -> Result<Vec<&'a SystemDllEntry>, i32> {
    let mut startup = Vec::<&SystemDllEntry>::new();
    for entry in registry {
        let name = entry.base_name.as_bytes();
        let required = dll_name_eq(name, b"apisetschema")
            || aliases
                .iter()
                .any(|(_, target)| dll_name_eq(name, target.as_bytes()));
        if !required
            || dll_name_eq(name, b"ntdll.dll")
            || startup
                .iter()
                .any(|prior| dll_name_eq(prior.base_name.as_bytes(), name))
        {
            continue;
        }
        if startup.len() >= slots_left {
            return Err(ENOEXEC);
        }
        startup.push(entry);
    }
    Ok(startup)
}

/// `Ok(None)` is exclusively a confirmed no-work OPEN refusal. A transport
/// error, including EAGAIN, or a failed POLL is never safe to replay.
pub trait SnapshotSource {
    type Ticket;
    type Snapshot;
    fn now_ns(&self) -> u64;
    fn begin(&self, path: &str, end: AbsoluteDeadline) -> Result<Option<Self::Ticket>, i32>;
    fn finish(&self, ticket: Self::Ticket) -> Result<Self::Snapshot, i32>;
}

struct Prefetch<'a, T> {
    path: &'a str,
    end: AbsoluteDeadline,
    started: Result<Option<T>, i32>,
}

fn check_deadline(source: &impl SnapshotSource, deadline: AbsoluteDeadline) -> Result<(), i32> {
    if source.now_ns() >= deadline.end_ns() {
        Err(ETIMEDOUT)
    } else {
        Ok(())
    }
}

fn start<'a, S: SnapshotSource>(
    source: &S,
    path: &'a str,
    parent: AbsoluteDeadline,
) -> Prefetch<'a, S::Ticket> {
    let now = source.now_ns();
    let cap = now.saturating_add(EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS * NANOS_PER_MILLI);
    let end = AbsoluteDeadline::at(parent.end_ns().min(cap));
    let started = if now >= end.end_ns() {
        Err(ETIMEDOUT)
    } else {
        source.begin(path, end)
    };
    Prefetch { path, end, started }
}

impl<T> Prefetch<'_, T> {
    /// Retry a refused lookahead only after the preceding ticket has drained,
    /// without extending even the per-file cap. Persistent pressure fails closed.
    fn admitted(self, source: &impl SnapshotSource<Ticket = T>) -> Result<T, i32> {
        let started = self.started?;
        check_deadline(source, self.end)?;
        match started {
            Some(ticket) => Ok(ticket),
            None => source.begin(self.path, self.end)?.ok_or(EAGAIN),
        }
    }
}

/// Keep main-image failure precedence. On failure the speculative registry
/// ticket drops on its originating thread, cancelling any outstanding work.
pub fn main_and_registry<S: SnapshotSource, M, R>(
    source: &S,
    registry_path: &str,
    deadline: AbsoluteDeadline,
    load_main: impl FnOnce() -> Result<M, i32>,
    read_registry: impl FnOnce(S::Snapshot) -> Result<R, i32>,
) -> Result<(M, R), i32> {
    let registry = start(source, registry_path, deadline);
    check_deadline(source, deadline)?;
    let main = load_main()?;
    let end = registry.end;
    let snapshot = source.finish(registry.admitted(source)?)?;
    check_deadline(source, end)?;
    let entries = read_registry(snapshot)?;
    check_deadline(source, deadline)?;
    Ok((main, entries))
}

/// One head and one lookahead match vfsd's two snapshot slots. Finish and
/// parse only the head: base assignment, binding and errors follow registry
/// order even when a later provider job completes first. No `Send` required.
pub fn preload<'a, S: SnapshotSource>(
    source: &S,
    paths: impl Iterator<Item = &'a str>,
    deadline: AbsoluteDeadline,
    mut parse: impl FnMut(&str, S::Snapshot) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut requests = paths.map(|path| start(source, path, deadline));
    let mut head = requests.next();
    let mut single_slot = false;
    while let Some(current) = head.take() {
        let (path, end) = (current.path, current.end);
        let ticket = current.admitted(source)?;
        if !single_slot {
            head = requests.next();
        }
        let snapshot = source.finish(ticket)?;
        check_deadline(source, end)?;
        if single_slot {
            // Under contention, reuse the released slot before parsing. This
            // still overlaps I/O with CPU without probing a full table per DLL.
            head = requests.next();
        } else if head
            .as_ref()
            .is_some_and(|next| matches!(next.started, Ok(None)))
        {
            single_slot = true;
        }
        check_deadline(source, deadline)?;
        parse(path, snapshot)?;
        check_deadline(source, deadline)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::rc::Rc;
    use core::cell::{Cell, RefCell};

    const END: AbsoluteDeadline = AbsoluteDeadline::at(100);

    #[test]
    fn fallback_preserves_registry_order_without_reopening_ntdll_or_compat_dlls() {
        let entries = [
            "ntdll.dll",
            "user32.DLL",
            "appcompat.dll",
            "APISetSchema",
            "USER32",
            "kernel32.dll",
        ]
        .map(|name| SystemDllEntry {
            path: name.into(),
            base_name: name.into(),
        });
        let aliases = [
            ("ntdll", "ntdll.dll"),
            ("kernel32", "kernel32.dll"),
            ("user32", "user32.dll"),
        ];
        let list = fallback_startup_dlls(&entries, &aliases, 3).unwrap();
        let paths: Vec<_> = list.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, ["user32.DLL", "APISetSchema", "kernel32.dll"]);
        assert!(matches!(
            fallback_startup_dlls(&entries, &aliases, 2),
            Err(ENOEXEC)
        ));
    }

    #[derive(Default)]
    struct Provider {
        now: Cell<u64>,
        capacity: usize,
        peak: Cell<usize>,
        active: Rc<Cell<usize>>,
        opens: RefCell<Vec<(String, u64)>>,
        polls: RefCell<Vec<String>>,
    }

    struct Ticket(String, Rc<Cell<usize>>);
    impl Drop for Ticket {
        fn drop(&mut self) {
            self.1.set(self.1.get() - 1);
        }
    }

    impl SnapshotSource for Provider {
        type Ticket = Ticket;
        type Snapshot = String;
        fn now_ns(&self) -> u64 {
            self.now.get()
        }
        fn begin(&self, path: &str, end: AbsoluteDeadline) -> Result<Option<Ticket>, i32> {
            self.opens.borrow_mut().push((path.into(), end.end_ns()));
            if path == "transport" {
                return Err(EAGAIN);
            }
            if self.active.get() == self.capacity {
                return Ok(None);
            }
            self.active.set(self.active.get() + 1);
            self.peak.set(self.peak.get().max(self.active.get()));
            Ok(Some(Ticket(path.into(), self.active.clone())))
        }
        fn finish(&self, ticket: Ticket) -> Result<String, i32> {
            self.polls.borrow_mut().push(ticket.0.clone());
            if ticket.0 == "failed" {
                return Err(EAGAIN);
            }
            Ok(ticket.0.clone())
        }
    }

    fn provider(capacity: usize) -> Provider {
        Provider {
            capacity,
            ..Provider::default()
        }
    }

    #[test]
    fn registry_is_in_flight_during_main_and_cancelled_on_main_failure() {
        let source = provider(2);
        for main in [Err(8), Ok(1)] {
            let result = main_and_registry(
                &source,
                "registry",
                END,
                || {
                    assert_eq!(source.active.get(), 1);
                    assert!(source.polls.borrow().is_empty());
                    main
                },
                Ok,
            );
            assert_eq!(result, main.map(|image| (image, "registry".into())));
            assert_eq!(source.active.get(), 0);
        }
        assert_eq!(*source.polls.borrow(), ["registry"]);
    }

    #[test]
    fn rolling_lookahead_overlaps_parse_but_never_reorders_or_exceeds_two() {
        let source = provider(4);
        let mut parsed = Vec::new();
        preload(
            &source,
            ["a", "b", "c", "d"].into_iter(),
            END,
            |path, snapshot| {
                assert_eq!(path, snapshot);
                assert_eq!(source.active.get(), usize::from(path != "d"));
                parsed.push(snapshot);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(source.peak.get(), 2);
        assert_eq!(parsed, ["a", "b", "c", "d"]);
        assert_eq!(*source.polls.borrow(), parsed);
        assert_eq!(source.opens.borrow().len(), 4);
    }

    #[test]
    fn one_slot_drains_then_retries_the_same_lease_and_stops_overbooking() {
        let source = provider(1);
        let cap = EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS * NANOS_PER_MILLI;
        preload(
            &source,
            ["a", "b", "c"].into_iter(),
            AbsoluteDeadline::at(cap * 2),
            |path, _| {
                if path == "a" {
                    source.now.set(10);
                }
                if path == "b" {
                    assert_eq!(source.active.get(), 1);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            *source.opens.borrow(),
            [
                ("a".into(), cap),
                ("b".into(), cap),
                ("b".into(), cap),
                ("c".into(), cap + 10),
            ]
        );
        assert_eq!(*source.polls.borrow(), ["a", "b", "c"]);
        let full = provider(0);
        assert_eq!(
            preload(&full, ["a"].into_iter(), END, |_, _| unreachable!()),
            Err(EAGAIN)
        );
        assert_eq!(full.opens.borrow().len(), 2);
    }

    #[test]
    fn errors_keep_head_precedence_and_never_replay_uncertain_or_terminal_results() {
        for (paths, parse_result, expected) in [
            (["a", "b"], Err(8), 8),
            (["a", "transport"], Err(8), 8),
            (["a", "transport"], Ok(()), EAGAIN),
            (["failed", "b"], Ok(()), EAGAIN),
        ] {
            let source = provider(2);
            assert_eq!(
                preload(&source, paths.into_iter(), END, |_, _| parse_result),
                Err(expected)
            );
            assert_eq!(source.active.get(), 0);
            assert_eq!(source.opens.borrow().len(), 2);
            assert_eq!(*source.polls.borrow(), [paths[0]]);
        }
    }

    #[test]
    fn expiry_drops_speculation_without_poll_retry_or_later_admission() {
        for capacity in [1, 2] {
            let source = provider(capacity);
            let result = preload(&source, ["a", "b", "c"].into_iter(), END, |_, _| {
                source.now.set(END.end_ns());
                Ok(())
            });
            assert_eq!(result, Err(ETIMEDOUT));
            assert_eq!(source.active.get(), 0);
            assert_eq!(
                *source.opens.borrow(),
                [("a".into(), 100), ("b".into(), 100)]
            );
            assert_eq!(*source.polls.borrow(), ["a"]);
        }
    }
}
