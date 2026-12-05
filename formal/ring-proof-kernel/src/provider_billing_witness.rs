// Actual rootd ledger methods run under the supervisor's serialized receiver.
// Only the kernel syscall boundary is modeled: one tracked debit, with a
// committed charge/refund allowed to lose its reply. The mutex represents
// rootd serialization, not a kernel lock or IPC ordering guarantee.
use provider_billing::ProviderBilling;
use rustos_component_model::provider_sessions::{Client, Owner, ProviderKind, Ticket, Token};

struct BillingAndKernel {
    book: ProviderBilling,
    kernel: Payload, // (charged kernel token or zero, charges, refunds)
}

fn charge_cancel_lost_refund() {
    let owner = Owner { service: 3, pid: 51, lease: 9 };
    let client = Client { pid: 71, job: 0x100000003, job_generation: 3 };
    let token = Token { epoch: 9, nonce: 11 };
    let ticket = Ticket { provider: owner, client, token, session: 81, kind: ProviderKind::Socket };
    let state = Arc::new(Mutex::new(BillingAndKernel { book: ProviderBilling::new(), kernel: Payload::new() }));

    let a = state.clone();
    let charge = thread::spawn(move || {
        let mut state = a.lock().unwrap();
        let BillingAndKernel { book, kernel } = &mut *state;
        let result = book.charge(ticket, owner.pid, true, |c, pid, k| {
            assert_eq!((c, pid), (client, owner.pid));
            kernel.with_mut(|p| { assert_eq!(p.0, 0); p.0 = k; p.1 += 1; });
            Err(110) // kernel committed, reply lost
        });
        assert!(result == Err(110) || result == Err(116));
        if result == Err(110) { assert!(book.unknown(owner, token)); }
    });
    let b = state.clone();
    let cancel = thread::spawn(move || {
        let mut state = b.lock().unwrap();
        let BillingAndKernel { book, kernel } = &mut *state;
        let result = book.cancel(owner, token, owner.pid, client.pid, 81, ProviderKind::Socket, |pid, k| {
            assert_eq!(pid, owner.pid);
            kernel.with_mut(|p| { assert_eq!(p.0, k); p.0 = 0; p.2 += 1; });
            Err(110) // refund committed, reply lost
        });
        assert!(result == Ok(()) || result == Err(110));
        if result == Err(110) { assert_eq!(book.unsettled_count(), 1); }
    });
    charge.join().unwrap();
    cancel.join().unwrap();

    let mut state = state.lock().unwrap();
    let BillingAndKernel { book, kernel } = &mut *state;
    // A failed refund remains in rootd custody. Exact retry is idempotent at
    // the modeled kernel boundary and only then permits settlement.
    book.cancel(owner, token, owner.pid, client.pid, 81, ProviderKind::Socket, |pid, k| {
        assert_eq!(pid, owner.pid);
        kernel.with_mut(|p| { assert_eq!(p.0, 0); assert_eq!(k, 1); });
        Ok(())
    }).unwrap();
    assert_eq!(book.unsettled_count(), 0);
    assert_eq!(book.charge(ticket, owner.pid, true, |_, _, _| panic!("respend")), Err(116));
    book.acknowledge(owner, token, owner.pid, client.pid, 81, ProviderKind::Socket, 0, 0).unwrap();
    assert_eq!(book.charge(ticket, owner.pid, true, |_, _, _| panic!("compaction respend")), Err(116));
    kernel.with_mut(|p| { assert_eq!(p.0, 0); assert_eq!(p.1, p.2); assert!(p.1 <= 1); });
}

fn exact_epoch_and_refund_retry() {
    let owner = Owner { service: 3, pid: 51, lease: 9 };
    let client = Client { pid: 71, job: 0x100000003, job_generation: 3 };
    let token = Token { epoch: 9, nonce: 11 };
    let ticket = Ticket { provider: owner, client, token, session: 81, kind: ProviderKind::Socket };
    let mut book = ProviderBilling::new();
    let kernel = Payload::new();
    assert_eq!(book.charge(ticket, owner.pid, true, |_, _, k| {
        kernel.with_mut(|p| { p.0 = k; p.1 += 1; });
        Err(110)
    }), Err(110));
    assert!(book.unknown(owner, token));
    assert_eq!(book.reconcile_charge(owner, token, client, 81, ProviderKind::Socket, owner.pid,
        |c, pid, k| {
            assert_eq!((c, pid), (client, owner.pid));
            kernel.with_mut(|p| assert_eq!(p.0, k));
            Ok(42)
        }), Ok(42));
    // A different lease is a different owner, even with the same pid/nonce.
    let other = Owner { lease: 10, ..owner };
    let other_token = Token { epoch: 10, ..token };
    book.cancel(other, other_token, other.pid, client.pid, 81, ProviderKind::Socket,
        |_, _| panic!("other epoch must not refund")).unwrap();
    assert_eq!(book.release(owner, token, owner.pid + 1, client, 81, ProviderKind::Socket,
        |_, _, _| panic!("foreign sender")), Err(13));
    assert_eq!(book.release(owner, token, owner.pid, Client { job: client.job + 1, ..client }, 81,
        ProviderKind::Socket, |_, _, _| panic!("foreign job")), Err(13));
    assert_eq!(book.unsettled_count(), 1);
    assert_eq!(book.release(owner, token, owner.pid, client, 81, ProviderKind::Socket,
        |job, pid, k| {
            assert_eq!((job, pid), (client.job, owner.pid));
            kernel.with_mut(|p| { assert_eq!(p.0, k); p.0 = 0; p.2 += 1; });
            Err(110)
        }), Err(110));
    assert_eq!(book.unsettled_count(), 1);
    assert_eq!(book.charge(ticket, owner.pid, true, |_, _, _| panic!("uncertain refund respend")), Err(16));
    book.release(owner, token, owner.pid, client, 81, ProviderKind::Socket, |job, pid, k| {
        assert_eq!((job, pid, k), (client.job, owner.pid, 1));
        kernel.with_mut(|p| assert_eq!(p.0, 0));
        Ok(())
    }).unwrap();
    book.release(owner, token, owner.pid, client, 81, ProviderKind::Socket,
        |_, _, _| panic!("duplicate refund")).unwrap();
    kernel.with_mut(|p| assert_eq!(*p, (0, 1, 1)));
}
