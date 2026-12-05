//! The mutex represents local IRQ masking and nonmigration, not a kernel lock.
use crate::lane_ps_retry_reply::lv::{ContextCustody, Pending, ReplyCompletion, ps_retry_reply_cell::Cell};
use loom::sync::{Arc, Mutex};
use loom::thread;

#[test]
fn pending_reply_cell_cpu_exclusion_preserves_rebound_payload_once() {
    loom::model(|| {
        let cell = Arc::new(Cell::new());
        let irq_mask = Arc::new(Mutex::new(()));
        let original = Pending {
            replier: 7,
            reply: 9,
            completion: ReplyCompletion {
                caller_task_id: 3,
                scheduling_context: Some(ContextCustody { slot: 11, generation: 1, owner: 12 }),
            },
        };
        let rebound = Pending {
            replier: 8,
            reply: 9,
            completion: ReplyCompletion {
                caller_task_id: 4,
                scheduling_context: Some(ContextCustody { slot: 11, generation: 2, owner: 13 }),
            },
        };
        assert!(cell.stash(original, || true));
        assert!(!cell.stash(rebound, || true));
        assert_eq!(cell.take(Some(7)), Some(original));
        assert!(cell.stash(rebound, || true));
        let mut threads = Vec::new();
        for selector in [Some(7), Some(8), None] {
            let cell = cell.clone();
            let irq_mask = irq_mask.clone();
            threads.push(thread::spawn(move || {
                let _masked = irq_mask.lock().unwrap();
                cell.take(selector)
            }));
        }
        let taken: Vec<_> = threads
            .into_iter()
            .filter_map(|t| t.join().unwrap())
            .collect();
        assert_eq!(taken, vec![rebound]);
        assert!(!cell.present());
        assert_eq!(cell.take(None), None);
    });
}
