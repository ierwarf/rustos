//! rootd's generic ledger for client-funded provider sessions (netd, vfsd).
//!
//! Dispatched by `provider_control` for ops 25-28 (canonical IDL 520). Its
//! inputs MUST come from the kernel-stamped sender identity, never from a
//! provider-supplied PID. The kernel Job token ledger is authoritative; this
//! book stores charge intent before every possibly ambiguous kernel call so a
//! lost reply is reconciled by the same token, and keeps per-owner nonce
//! watermarks so a spent token can never be charged again.
use alloc::vec::Vec;
use rustos_component_model::provider_sessions::{
    Client, Owner, ProviderKind, State, Ticket, Token,
};
const EINVAL:i32=22;
const EACCES:i32=13;
const ENOSPC:i32=28;
const ESTALE:i32=116;
const EBUSY:i32=16;
const MAX_PROVIDER_TICKETS:usize=4096;
const MAX_PROVIDER_OWNERS:usize=128;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Funded {
    provider:Owner,client:Client,kind:ProviderKind,
    session:u64,token:Token,kernel_token:u64,
    charge_id:u64,state:State,
}
pub(super) struct ProviderBilling {
    funded:Vec<Funded>,
    next_kernel_token:u64,
    // An ACKed terminal receipt can be discarded, but the provider-local
    // token watermark must survive until this exact PID exits. Otherwise a
    // reissued nonce could receive a FRESH kernel token and double-charge.
    owner_watermarks:Vec<(Owner,u64)>,
}
impl ProviderBilling {
    pub(super) const fn new()->Self {
        Self{funded:Vec::new(),next_kernel_token:0,
            owner_watermarks:Vec::new()}
    }
    #[cfg(test)]
    pub(super) fn unknown(&self,owner:Owner,token:Token)->bool {
        self.find(owner,token).is_some_and(|i|self.funded[i].state==State::ChargeUnknown)
    }
    #[cfg(test)]
    pub(super) fn find_ticket(&self,owner:Owner,token:Token)
        ->Option<(Client,u64,ProviderKind,State,u64)> {
        let e=self.funded[self.find(owner,token)?];
        Some((e.client,e.session,e.kind,e.state,e.charge_id))
    }
    fn owner_slot(&self, owner: Owner) -> Option<usize> {
        self.owner_watermarks.iter().position(|(o,_)| *o == owner)
    }
    fn admit_owner_nonce(&mut self,owner:Owner,nonce:u64)->Result<(),i32>{
        self.admit_owner_nonce_at(self.owner_slot(owner), owner, nonce)
    }
    // The caller computes `slot` in the same serialized rootd turn, while
    // holding exclusive ledger ownership. No external call can mutate it.
    fn admit_owner_nonce_at(&mut self,slot:Option<usize>,owner:Owner,nonce:u64)->Result<(),i32>{
        if let Some(i)=slot{
            let (recorded_owner,high)=&mut self.owner_watermarks[i];
            debug_assert_eq!(*recorded_owner,owner);
            if nonce<=*high{return Err(ESTALE)}
            *high=nonce;
            return Ok(())
        }
        if self.owner_watermarks.len()>=MAX_PROVIDER_OWNERS{return Err(ENOSPC)}
        self.owner_watermarks.try_reserve(1).map_err(|_|12)?;
        self.owner_watermarks.push((owner,nonce));
        Ok(())
    }
    fn find(&self,owner:Owner,token:Token)->Option<usize> {
        self.funded.iter().position(|x|x.provider==owner&&x.token==token)
    }
    /// Exact production charge/replay decision. Perform one ticket lookup;
    /// only a truly new ticket resolves the currently live client's Job.
    /// An already recorded debit, including ChargeUnknown, keeps its original
    /// Job even if that client exited before receiving the first reply.
    pub(super) fn charge_for_client(
        &mut self, owner: Owner, token: Token, client_pid: u64,
        session: u64, kind: ProviderKind, sender_pid: u64,
        resolve_client: impl FnOnce(u64) -> Result<Client, i32>,
        kernel_charge: impl FnOnce(Client,u64,u64) -> Result<u64,i32>,
    ) -> Result<(Client,u64), i32> {
        if !owner.valid() || !token.valid() || client_pid==0 || session==0 {
            return Err(EINVAL);
        }
        if sender_pid!=owner.pid {return Err(EACCES)}
        if let Some(index)=self.find(owner,token) {
            let prior=self.funded[index];
            if prior.client.pid!=client_pid || prior.session!=session || prior.kind!=kind{
                return Err(EACCES);
            }
            let receipt=self.retry_charge_at(index, kernel_charge)?;
            return Ok((prior.client,receipt));
        }
        let client=resolve_client(client_pid)?;
        if !client.valid() || client.pid!=client_pid {return Err(EACCES)}
        let ticket=Ticket{provider:owner,client,kind,session,token};
        let receipt=self.record_new_charge(ticket,kernel_charge)?;
        Ok((client,receipt))
    }

    /// Test/model adapter for the earlier explicit charge/refund turns. The
    /// production entry performs the same insertion with a live Job resolver.
    #[cfg(test)]
    pub(super) fn charge(
        &mut self,ticket:Ticket,kernel_sender_pid:u64,
        client_job_verified:bool,
        charge:impl FnOnce(Client,u64,u64)->Result<u64,i32>,
    )->Result<u64,i32> {
        if !ticket.provider.valid()||!ticket.client.valid()
           ||!ticket.token.valid()||ticket.session==0{return Err(EINVAL)}
        if kernel_sender_pid!=ticket.provider.pid || !client_job_verified {
            return Err(EACCES)
        }
        if let Some(idx)=self.find(ticket.provider,ticket.token) {
            let prior=self.funded[idx];
            if prior.client!=ticket.client || prior.session!=ticket.session
                || prior.kind!=ticket.kind{return Err(EACCES)}
            return match prior.state {
                State::Charged=>Ok(prior.charge_id),
                State::Settled=>Err(ESTALE),
                _=>Err(EBUSY),
            }
        }
        self.record_new_charge(ticket, charge)
    }

    /// The ticket was absent during this exclusive turn. Check its one owner
    /// watermark while preparing fallible capacity, then update that same slot.
    fn record_new_charge(
        &mut self,ticket:Ticket,
        charge:impl FnOnce(Client,u64,u64)->Result<u64,i32>,
    )->Result<u64,i32>{
        let slot=self.owner_slot(ticket.provider);
        if slot.is_some_and(|i|ticket.token.nonce<=self.owner_watermarks[i].1){
            return Err(ESTALE)
        }
        let mut evict=None;
        if self.funded.len()>=MAX_PROVIDER_TICKETS{
            // Receipt ACKs are best-effort compaction, so a provider that
            // lost them must not wedge. Only a Settled tombstone is
            // reclaimable: the owner watermark keeps its nonce spent, and
            // a replayed release/cancel/ack for it stays idempotent.
            // The tombstone is dropped only after every fallible check below
            // has passed, so a refused charge never loses a receipt.
            evict=Some(self.funded.iter()
                .position(|x|x.state==State::Settled).ok_or(ENOSPC)?);
        }
        // All fallible memory and token-overflow checks precede the kernel
        // charge; watermark advancement is conservatively irreversible.
        if evict.is_none(){self.funded.try_reserve(1).map_err(|_|12)?;}
        let kernel_token=self.next_kernel_token.checked_add(1).ok_or(75)?;
        self.admit_owner_nonce_at(slot,ticket.provider,ticket.token.nonce)?;
        // A kernel charge may commit even if the copyout fails. The callback
        // MUST reconcile by this token; it may not retry with a fresh token.
        // The token and ambiguous intent MUST be stored before an RPC can
        // commit the kernel charge. Error leaves ChargeUnknown in custody.
        self.next_kernel_token=kernel_token;
        if let Some(settled)=evict{self.funded.swap_remove(settled);}
        let slot=self.funded.len();
        self.funded.push(Funded{
            provider:ticket.provider,client:ticket.client,
            kind:ticket.kind,session:ticket.session,token:ticket.token,
            kernel_token,charge_id:0,state:State::ChargeUnknown,
        });
        match charge(ticket.client,ticket.provider.pid,kernel_token) {
            Ok(charge_id) if charge_id!=0 => {
                // The callback cannot borrow this serialized ledger; the
                // just-appended intent stays at this exact index throughout.
                self.funded[slot].charge_id=charge_id;
                self.funded[slot].state=State::Charged;
                Ok(charge_id)
            }
            Ok(_) => Err(ESTALE),
            Err(err) => Err(err),
        }
    }
    /// A lost ACK must retry with the SAME kernel token. The index was
    /// validated in this exclusive ledger turn and never crosses a callback
    /// which can mutate the ledger.
    fn retry_charge_at(
        &mut self,index:usize,
        retry:impl FnOnce(Client,u64,u64)->Result<u64,i32>,
    )->Result<u64,i32>{
        let entry=&mut self.funded[index];
        match entry.state{
            State::Charged=>return Ok(entry.charge_id),
            State::Settled=>return Err(ESTALE),
            State::ChargeUnknown=>{},
            _=>return Err(EBUSY),
        }
        let receipt=retry(entry.client,entry.provider.pid,entry.kernel_token)?;
        if receipt==0 {return Err(ESTALE)}
        entry.charge_id=receipt;
        entry.state=State::Charged;
        Ok(receipt)
    }

    #[cfg(test)]
    pub(super) fn reconcile_charge(
        &mut self, owner:Owner, token:Token, client:Client,
        session:u64, kind:ProviderKind, sender_pid:u64,
        retry:impl FnOnce(Client,u64,u64)->Result<u64,i32>,
    )->Result<u64,i32>{
        if sender_pid!=owner.pid {return Err(EACCES)}
        let idx=self.find(owner,token).ok_or(ESTALE)?;
        let e=self.funded[idx];
        if e.client!=client || e.session!=session || e.kind!=kind {
            return Err(EACCES)
        }
        self.retry_charge_at(idx,retry)
    }
    /// Record release only after a kernel-confirmed terminal refund. A
    /// timeout must leave the entry alive for exact-token reconciliation.
    pub(super) fn release(
        &mut self,owner:Owner,token:Token,kernel_sender_pid:u64,
        expected_client:Client,expected_session:u64,expected_kind:ProviderKind,
        mut refund:impl FnMut(u64,u64,u64)->Result<(),i32>,
    )->Result<(),i32> {
        if kernel_sender_pid!=owner.pid{return Err(EACCES)}
        let Some(idx)=self.find(owner,token) else {
            // Absent means no unsettled kernel charge exists for this token:
            // entries leave the book only after Settled (provider ACK or
            // pressure reclaim, both behind the owner watermark) or provider
            // exit (kernel drain), and a restarted rootd drains the whole
            // kernel token ledger before serving. Reporting ESTALE here made
            // every post-restart close fail forever. Fence the nonce so a
            // delayed CHARGE of this token can never create a new bill.
            return match self.admit_owner_nonce(owner,token.nonce){
                Ok(())|Err(ESTALE)=>Ok(()),
                Err(error)=>Err(error),
            }
        };
        let entry=self.funded[idx];
        if entry.client!=expected_client || entry.session!=expected_session
            || entry.kind!=expected_kind {return Err(EACCES)}
        match entry.state {
            State::Settled => return Ok(()),
            State::Charged|State::ReleaseUnknown=>{},
            _=>return Err(EBUSY),
        }
        self.funded[idx].state=State::ReleaseUnknown;
        refund(entry.client.job,owner.pid,entry.kernel_token)?;
        // A successful refund is not the same as a delivered rootd reply.
        // Keep the tombstone until provider exit, so retried releases receive
        // the same success and the old token cannot be re-charged.
        self.funded[idx].state=State::Settled;
        Ok(())
    }
    /// Cancellation of an uncertain CHARGE is NOT another CHARGE. Kernel
    /// RELEASE with no expected JobId fences the original rootd-owned token
    /// even if the original charge request never reached the kernel. It also
    /// refunds an already committed charge without needing an ACKed JobId.
    pub(super) fn cancel(
        &mut self,owner:Owner,token:Token,sender_pid:u64,
        client_pid:u64,session:u64,kind:ProviderKind,
        mut release_any:impl FnMut(u64,u64)->Result<(),i32>,
    )->Result<(),i32>{
        if sender_pid!=owner.pid{return Err(EACCES)}
        let Some(i)=self.find(owner,token) else {
            // No original charge was dispatched through rootd (or an old
            // cancellation was ACK-compacted). Reserve this nonce in the
            // provider watermark, so an in-flight late CHARGE may not create
            // a new kernel token after cancellation was accepted.
            return match self.admit_owner_nonce(owner,token.nonce){
                Ok(())|Err(ESTALE)=>Ok(()),
                Err(error)=>Err(error),
            };
        };
        let e=self.funded[i];
        if e.client.pid!=client_pid||e.session!=session||e.kind!=kind{
            return Err(EACCES)
        }
        if e.state==State::Settled{return Ok(())}
        if !matches!(e.state,State::ChargeUnknown|State::Charged|
            State::ReleaseUnknown){return Err(EBUSY)}
        self.funded[i].state=State::ReleaseUnknown;
        release_any(owner.pid,e.kernel_token)?;
        self.funded[i].state=State::Settled;
        Ok(())
    }

    /// An exact provider ACK is the only point at which rootd may compact a
    /// settled receipt. The owner watermark survives compaction.
    pub(super) fn acknowledge(
        &mut self,owner:Owner,token:Token,sender_pid:u64,
        client_pid:u64,session:u64,kind:ProviderKind,
        job:u64,generation:u32,
    )->Result<(),i32>{
        if sender_pid!=owner.pid{return Err(EACCES)}
        let Some(i)=self.find(owner,token) else {
            // Nothing is left to compact: a compacted receipt, a reclaimed
            // tombstone or a ledger rebuilt by a restarted rootd. The sender
            // is already authenticated and an ACK never changes accounting.
            return Ok(())
        };
        let e=self.funded[i];
        if e.client.pid!=client_pid||e.session!=session||e.kind!=kind{
            return Err(EACCES)
        }
        if job!=0 && (job!=e.client.job || generation!=e.client.job_generation){
            return Err(EACCES)
        }
        if e.state!=State::Settled{return Err(EBUSY)}
        self.funded.swap_remove(i);
        Ok(())
    }

    /// The rootd supervisor passes only a kernel-stamped lifecycle EXIT
    /// for a confirmed netd/vfsd lease. The kernel is authoritative for
    /// cleanup even when the provider's last IPC reply was lost.
    pub(super) fn owner_exit_pid(
        &mut self,pid:u64,
        mut kernel_drain:impl FnMut(u64)->Result<(),i32>,
    )->Result<usize,i32> {
        if pid==0{return Err(EINVAL)}
        let has_provider=self.funded.iter().any(|e|e.provider.pid==pid);
        if !has_provider{
            self.owner_watermarks.retain(|(o,_)|o.pid!=pid);
            return Ok(0)
        }
        kernel_drain(pid)?;
        let before=self.funded.len();
        self.funded.retain(|e|e.provider.pid!=pid);
        self.owner_watermarks.retain(|(o,_)|o.pid!=pid);
        Ok(before-self.funded.len())
    }
}
#[cfg(test)]
impl ProviderBilling {
    /// Test-only views of the book; production reconciles through the kernel
    /// ledger, never through these.
    pub(super) fn unknown_tokens_for_pid(&self,pid:u64)->usize {
        self.funded.iter().filter(|e|e.provider.pid==pid
            &&matches!(e.state,State::ChargeUnknown|State::ReleaseUnknown)).count()
    }
    pub(super) fn count(&self)->usize{self.funded.len()}
    pub(super) fn unsettled_count(&self)->usize{
        self.funded.iter().filter(|x|x.state!=State::Settled).count()
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn one_descent_charge_reuses_captured_job_and_receipt_without_resolving_again() {
        let owner=Owner{service:3,pid:51,lease:9};
        let client=Client{pid:71,job:0x100000003,job_generation:3};
        let token=Token{epoch:9,nonce:11};
        let mut book=ProviderBilling::new();
        let mut issued=0;
        assert_eq!(book.charge_for_client(owner,token,client.pid,81,ProviderKind::Socket,owner.pid,
            |pid|{assert_eq!(pid,client.pid);Ok(client)},
            |c,p,k|{assert_eq!((c,p),(client,owner.pid));issued=k;Err(110)}),Err(110));
        for (pid,session) in [(client.pid+1,81),(client.pid,82)]{
            assert_eq!(book.charge_for_client(owner,token,pid,session,ProviderKind::Socket,owner.pid,
                |_|panic!("foreign replay resolved Job"),|_,_,_|panic!("foreign debit")),
                Err(EACCES));
        }
        assert_eq!(book.charge_for_client(owner,token,client.pid,81,ProviderKind::Socket,owner.pid,
            |_|panic!("retry queried a possibly exited client"),
            |c,p,k|{assert_eq!((c,p,k),(client,owner.pid,issued));Ok(42)}),Ok((client,42)));
        assert_eq!(book.charge_for_client(owner,token,client.pid,81,ProviderKind::Socket,owner.pid,
            |_|panic!("exact replay queried Job"),|_,_,_|panic!("redispatched funded charge")),
            Ok((client,42)));
        assert_eq!(book.count(),1);
    }

    #[test]
    fn lower_or_equal_nonce_is_stale_via_owner_watermark_alone() {
        let owner=Owner{service:3,pid:8,lease:2};
        let client=Client{pid:40,job:22,job_generation:9};
        let mk=|epoch,nonce|Ticket{provider:owner,client,session:1,
            kind:ProviderKind::Socket,token:Token{epoch,nonce}};
        let mut book=ProviderBilling::new();
        book.charge(mk(2,5),8,true,|_,_,_|Ok(9)).unwrap();
        for t in [mk(2,5),mk(2,4),mk(3,4)] {
            if t.token==mk(2,5).token{continue}
            assert_eq!(book.charge(t,8,true,|_,_,_|panic!("stale")),Err(ESTALE));
        }
        assert_eq!(book.count(),1);
        book.charge(mk(2,6),8,true,|_,_,_|Ok(10)).unwrap();
        assert_eq!(book.count(),2);
    }

    #[test]
    fn billing_records_exact_client_not_provider() {
        let owner=Owner{service:3,pid:8,lease:2};
        let client=Client{pid:40,job:22,job_generation:9};
        let ticket=Ticket{provider:owner,client,session:1,
            kind:ProviderKind::Socket,token:Token{epoch:2,nonce:1}};
        let mut book=ProviderBilling::new();
        let mut calls=0;
        book.charge(ticket,8,true,|c,p,t|{
            assert_eq!(c,client);assert_eq!(p,8);assert_eq!(t,1);
            calls+=1;Ok(9)
        }).unwrap();
        book.charge(ticket,8,true,|_,_,_|panic!("must never double charge")).unwrap();
        assert_eq!(calls,1);
        book.release(owner,ticket.token,8,client,1,ProviderKind::Socket,|job,p,t|{
            assert_eq!((job,p,t),(22,8,1));Ok(())
        }).unwrap();
        assert_eq!(book.count(),1);
        assert_eq!(book.unsettled_count(),0);
        // Exact retry is acknowledged without running the refund a second time.
        book.release(owner,ticket.token,8,client,1,ProviderKind::Socket,
            |_,_,_|panic!("cannot refund twice")).unwrap();
        assert_eq!(book.charge(ticket,8,true,|_,_,_|panic!("cannot revive token")),
            Err(ESTALE));
    }

    #[test]
    fn a_provider_exit_drains_before_forgetting_receipts(){
        let owner=Owner{service:3,pid:19,lease:1};
        let client=Client{pid:44,job:0x100000001,job_generation:1};
        let ticket=Ticket{provider:owner,client,kind:ProviderKind::Socket,
            session:2,token:Token{epoch:1,nonce:2}};
        let mut book=ProviderBilling::new();
        book.charge(ticket,19,true,|_,_,t|Ok(t)).unwrap();
        let mut drains=0;
        assert_eq!(book.owner_exit_pid(19,|pid|{
            assert_eq!(pid,19);drains+=1;Ok(())
        }),Ok(1));
        assert_eq!(drains,1);
        assert_eq!(book.count(),0);
    }
    #[test]
    fn uncertain_charge_reuses_same_kernel_token() {
        let owner=Owner{service:3,pid:51,lease:9};
        let client=Client{pid:71,job:0x100000003,job_generation:3};
        let token=Token{epoch:9,nonce:11};
        let ticket=Ticket{provider:owner,client,kind:ProviderKind::Socket,
            session:81,token};
        let mut book=ProviderBilling::new();
        let mut issued=0;
        assert_eq!(book.charge(ticket,51,true,|_,_,kernel_token|{
            issued=kernel_token;Err(110)
        }),Err(110));
        assert_eq!(book.unknown_tokens_for_pid(51),1);
        assert_eq!(book.reconcile_charge(owner,token,client,81,
            ProviderKind::Socket,51,|_,pid,kernel_token|{
            assert_eq!(pid,51);
            assert_eq!(kernel_token,issued);
            Ok(kernel_token)
        }),Ok(issued));
        assert_eq!(book.unknown_tokens_for_pid(51),0);
    }

    #[test]
    fn uncertain_refund_never_recharges_a_settled_ticket() {
        let owner=Owner{service:2,pid:62,lease:3};
        let client=Client{pid:80,job:0x200000004,job_generation:4};
        let token=Token{epoch:3,nonce:1};
        let ticket=Ticket{provider:owner,client,kind:ProviderKind::OpenDescription,
            session:47,token};
        let mut book=ProviderBilling::new();
        book.charge(ticket,62,true,|_,_,k|Ok(k)).unwrap();
        assert_eq!(book.release(owner,token,62,client,47,
            ProviderKind::OpenDescription,|_,_,_|Err(110)),Err(110));
        assert_eq!(book.unknown_tokens_for_pid(62),1);
        assert_eq!(book.release(owner,token,62,client,47,
            ProviderKind::OpenDescription,|_,_,_|Ok(())),Ok(()));
        assert_eq!(book.release(owner,token,62,client,47,
            ProviderKind::OpenDescription,|_,_,_|Err(5)),Ok(()));
        assert_eq!(book.unsettled_count(),0);
    }

    #[test]
    fn wrong_client_job_or_session_cannot_claim_refund() {
        let owner=Owner{service:3,pid:13,lease:10};
        let client=Client{pid:9,job:0x300000001,job_generation:1};
        let token=Token{epoch:10,nonce:4};
        let ticket=Ticket{provider:owner,client,kind:ProviderKind::Socket,
            session:71,token};
        let mut book=ProviderBilling::new();
        book.charge(ticket,13,true,|_,_,k|Ok(k)).unwrap();
        assert_eq!(book.release(owner,token,13,
            Client{pid:12,..client},71,ProviderKind::Socket,
            |_,_,_|panic!("foreign refund")),Err(EACCES));
        assert_eq!(book.release(owner,token,13,client,72,
            ProviderKind::Socket,|_,_,_|panic!("wrong session")),Err(EACCES));
        assert_eq!(book.unsettled_count(),1);
    }

    #[test]
    fn failed_kernel_drain_keeps_provider_receipts() {
        let owner=Owner{service:3,pid:300,lease:40};
        let client=Client{pid:4,job:0x100000001,job_generation:1};
        let token=Token{epoch:40,nonce:1};
        let ticket=Ticket{provider:owner,client,kind:ProviderKind::Socket,
            session:2,token};
        let mut book=ProviderBilling::new();
        book.charge(ticket,300,true,|_,_,k|Ok(k)).unwrap();
        assert_eq!(book.owner_exit_pid(300,|_|Err(5)),Err(5));
        assert_eq!(book.count(),1);
        assert_eq!(book.owner_exit_pid(300,|_|Ok(())),Ok(1));
        assert_eq!(book.count(),0);
    }

    #[test]
    fn cancel_undelivered_charge_fences_late_same_nonce(){
        let owner=Owner{service:3,pid:42,lease:1};
        let client=Client{pid:10,job:0x100000001,job_generation:1};
        let token=Token{epoch:1,nonce:5};
        let ticket=Ticket{provider:owner,client,kind:ProviderKind::Socket,
            session:8,token};
        let mut book=ProviderBilling::new();
        book.cancel(owner,token,42,10,8,ProviderKind::Socket,
            |_,_|panic!("absent charge must not require refund")).unwrap();
        assert_eq!(book.charge(ticket,42,true,|_,_,_|panic!("late charge")),
            Err(ESTALE));
        book.acknowledge(owner,token,42,10,8,ProviderKind::Socket,0,0).unwrap();
    }

    #[test]
    fn settled_tombstones_are_reclaimed_under_pressure_without_unspending_tokens(){
        let owner=Owner{service:3,pid:90,lease:4};
        let client=Client{pid:5,job:0x100000001,job_generation:1};
        let mut b=ProviderBilling::new();
        let mk=|n:u64|Ticket{provider:owner,client,kind:ProviderKind::Socket,
            session:n,token:Token{epoch:4,nonce:n}};
        for n in 1..=MAX_PROVIDER_TICKETS as u64{
            b.charge(mk(n),90,true,|_,_,k|Ok(k)).unwrap();
            b.release(owner,mk(n).token,90,client,n,ProviderKind::Socket,
                |_,_,_|Ok(())).unwrap();
        }
        assert_eq!(b.count(),MAX_PROVIDER_TICKETS);
        // Every ACK was lost; the next charge still succeeds.
        let next=MAX_PROVIDER_TICKETS as u64+1;
        let capacity=b.funded.capacity();
        b.charge(mk(next),90,true,|_,_,k|Ok(k)).unwrap();
        assert_eq!(b.count(),MAX_PROVIDER_TICKETS);
        assert_eq!(b.funded.capacity(),capacity,"settled replacement needs no extra slot");
        // Retried release / cancel / ack of a reclaimed token stays final.
        let evicted=(1..=MAX_PROVIDER_TICKETS as u64)
            .find(|n|b.find_ticket(owner,mk(*n).token).is_none()).unwrap();
        b.release(owner,mk(evicted).token,90,client,evicted,ProviderKind::Socket,
            |_,_,_|panic!("no second refund")).unwrap();
        b.cancel(owner,mk(evicted).token,90,5,evicted,ProviderKind::Socket,
            |_,_|panic!("no second release")).unwrap();
        b.acknowledge(owner,mk(evicted).token,90,5,evicted,ProviderKind::Socket,
            0,0).unwrap();
        assert_eq!(b.charge(mk(evicted),90,true,|_,_,_|panic!("respend")),
            Err(ESTALE));
    }
    #[test]
    fn rootd_restart_does_not_wedge_provider_release_or_receipt_ack(){
        let owner=Owner{service:2,pid:70,lease:5};
        let client=Client{pid:8,job:0x100000002,job_generation:2};
        let token=Token{epoch:5,nonce:9};
        let ticket=Ticket{provider:owner,client,kind:ProviderKind::OpenDescription,
            session:33,token};
        // A fresh book models a restarted rootd: the kernel ledger was
        // drained at startup, the provider still holds a Funded token.
        let mut restarted=ProviderBilling::new();
        restarted.release(owner,token,70,client,33,ProviderKind::OpenDescription,
            |_,_,_|panic!("nothing is charged after the startup drain")).unwrap();
        restarted.release(owner,token,70,client,33,ProviderKind::OpenDescription,
            |_,_,_|panic!("idempotent")).unwrap();
        restarted.acknowledge(owner,token,70,8,33,ProviderKind::OpenDescription,
            client.job,client.job_generation).unwrap();
        // A delayed CHARGE carrying the released nonce can never bill.
        assert_eq!(restarted.charge(ticket,70,true,|_,_,_|panic!("revived")),
            Err(ESTALE));
        // Fresh nonces keep working and a foreign sender is still refused.
        let mut next=ticket;next.token.nonce=10;next.session=34;
        restarted.charge(next,70,true,|_,_,k|Ok(k)).unwrap();
        assert_eq!(restarted.release(owner,next.token,71,client,34,
            ProviderKind::OpenDescription,|_,_,_|Ok(())),Err(EACCES));
    }
    #[test]
    fn unsettled_table_exhaustion_still_refuses(){
        let owner=Owner{service:2,pid:91,lease:1};
        let client=Client{pid:6,job:0x100000001,job_generation:1};
        let mut b=ProviderBilling::new();
        for n in 1..=MAX_PROVIDER_TICKETS as u64{
            b.charge(Ticket{provider:owner,client,kind:ProviderKind::OpenDescription,
                session:n,token:Token{epoch:1,nonce:n}},91,true,|_,_,k|Ok(k)).unwrap();
        }
        let extra=MAX_PROVIDER_TICKETS as u64+1;
        assert_eq!(b.charge(Ticket{provider:owner,client,
            kind:ProviderKind::OpenDescription,session:extra,
            token:Token{epoch:1,nonce:extra}},91,true,|_,_,_|panic!("full")),
            Err(ENOSPC));
    }
    #[test]
    fn ack_compaction_preserves_the_spent_nonce_fence(){
        let owner=Owner{service:2,pid:62,lease:6};
        let client=Client{pid:7,job:0x200000001,job_generation:1};
        let token=Token{epoch:6,nonce:13};
        let ticket=Ticket{provider:owner,client,kind:ProviderKind::OpenDescription,
            session:22,token};
        let mut b=ProviderBilling::new();
        b.charge(ticket,62,true,|_,_,t|Ok(t)).unwrap();
        b.release(owner,token,62,client,22,ProviderKind::OpenDescription,
            |_,_,_|Ok(())).unwrap();
        b.acknowledge(owner,token,62,7,22,ProviderKind::OpenDescription,
            client.job,client.job_generation).unwrap();
        assert_eq!(b.count(),0);
        assert_eq!(b.charge(ticket,62,true,|_,_,_|panic!("double charge")),
            Err(ESTALE));
        assert_eq!(b.owner_exit_pid(62,|_|Ok(())),Ok(0));
    }

}
