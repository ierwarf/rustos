//! Live rootd generic provider-session accounting RPC (slow control only).
//!
//! This endpoint requires the exact kernel-stamped sender identity, positive
//! service grant, effective JobPolicy, and live Job membership. A raw service
//! number or payload is never authority. The old console RPC remains isolated.
//! Kernel JOB_SESSION holds the actual charge; this book only stages/retries.
use super::*;
use alloc::vec::Vec;
use rustos_component_model::provider_wire::{self, Frame, Operation, Phase};
use rustos_component_model::provider_sessions::{Client, Owner, ProviderKind, Token};
use rustos_component_model::policy_ops::SlowBrokerOperation;

fn kind(service:u64)->Result<ProviderKind,i32>{
    match service {
        IPC_SERVICE_NETD=>Ok(ProviderKind::Socket),
        IPC_SERVICE_VFSD=>Ok(ProviderKind::OpenDescription),
        _=>Err(13),
    }
}
fn exact_accounting_fields(request:&CommercialMaxProtocolRequest)
    ->Result<Frame,i32>{
    if request.arg0!=0||request.arg1!=0||request.arg2!=0||request.arg3!=0
        ||request.path_len!=0||request.payload_len as usize!=provider_wire::BYTES {
        return Err(22)
    }
    let control=provider_wire::decode(&request.payload[..provider_wire::BYTES])
        .map_err(|_|22)?;
    let intended=match request.header.op {
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE=>Operation::Charge,
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE=>Operation::Release,
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL=>Operation::Cancel,
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK=>{
            if !matches!(control.operation,Operation::Release|Operation::Cancel)
                ||control.phase!=Phase::Accepted
                ||control.kernel_receipt!=0||control.status!=0 {
                return Err(22)
            }
            return Ok(control)
        }
        _=>return Err(22),
    };
    if control.operation!=intended||control.phase!=Phase::Request
       ||control.kernel_receipt!=0||control.status!=0{return Err(22)}
    Ok(control)
}
/// Decode and shape-check a RECEIPT_ACK_BATCH payload. Every frame must pass
/// exactly the single-ACK shape check; one bad frame rejects the whole request.
fn decode_ack_batch(request:&CommercialMaxProtocolRequest)->Result<Vec<Frame>,i32>{
    let len=request.payload_len as usize;
    if request.arg0!=0||request.arg1!=0||request.arg2!=0||request.arg3!=0
        ||request.path_len!=0||len==0||len>request.payload.len()
        ||len%provider_wire::BYTES!=0
        ||len/provider_wire::BYTES>PROVIDER_RECEIPT_ACK_BATCH_MAX_FRAMES {
        return Err(22)
    }
    let mut frames=Vec::new();
    frames.try_reserve(len/provider_wire::BYTES).map_err(|_|12)?;
    for chunk in request.payload[..len].chunks_exact(provider_wire::BYTES){
        let f=provider_wire::decode(chunk).map_err(|_|22)?;
        if !matches!(f.operation,Operation::Release|Operation::Cancel)
            ||f.phase!=Phase::Accepted||f.kernel_receipt!=0||f.status!=0 {
            return Err(22)
        }
        frames.push(f);
    }
    Ok(frames)
}
/// Apply already shape-checked ACK frames in order. Ownership of every frame
/// (service, PID, lease/epoch) is checked as for a single ACK and a foreign
/// frame fails the whole request before any compaction. Per-frame rootd
/// refusals (`acknowledge` errors) are reported as clear mask bits, so the
/// provider keeps those receipts queued. Never touches the kernel ledger.
fn apply_ack_batch(
    book:&mut provider_billing::ProviderBilling,frames:&[Frame],
    service:u64,sender_pid:u64,kind:ProviderKind,
)->Result<u64,i32>{
    for req in frames{
        if req.provider_service!=service||req.provider_pid!=sender_pid
            ||req.provider_lease==0||req.token_epoch!=req.provider_lease
            ||!req.valid() {return Err(13)}
    }
    let mut mask=0u64;
    for (i,req) in frames.iter().enumerate(){
        let owner=Owner{service,pid:sender_pid,lease:req.provider_lease};
        let token=Token{epoch:req.token_epoch,nonce:req.token_nonce};
        if book.acknowledge(owner,token,sender_pid,req.client_pid,req.session,
            kind,req.client_job,req.client_job_generation).is_ok(){
            mask|=1<<i;
        }
    }
    Ok(mask)
}
/// Op 31. Same authorization as op 28, once for the whole batch.
/// Returns `(retired mask, frame count)`.
pub(super) fn execute_ack_batch(
    request:&CommercialMaxProtocolRequest,sender:IpcSenderIdentity,
    leases:&[Lease],post_init:&[PostInitLease],
    book:&mut provider_billing::ProviderBilling,
)->Result<(u64,u64),i32>{
    let frames=decode_ack_batch(request)?;
    let service=authorize_sender_slow_grant(
        leases,post_init,sender,SlowBrokerOperation::ChargeClientSession,
    )?;
    let kind=kind(service)?;
    let mask=apply_ack_batch(book,&frames,service,sender.pid,kind)?;
    Ok((mask,frames.len() as u64))
}
pub(super) fn validate_control_frame(req: Frame, sender_pid: u64, service: u64) -> Result<(), i32> {
    if req.provider_service != service
        || req.provider_pid != sender_pid
        || req.provider_lease == 0
        || req.token_epoch != req.provider_lease
    {
        return Err(13);
    }
    req.validate_request(sender_pid, req.provider_lease).map_err(|_| 13)?;
    if req.operation == Operation::Release
        && (req.client_job == 0 || req.client_job_generation == 0 || req.client_job_generation != req.client_job as u32)
    {
        return Err(22);
    }
    Ok(())
}

pub(super) fn execute_authorized_frame(
    req: Frame,
    sender_pid: u64,
    service: u64,
    kind: ProviderKind,
    book: &mut provider_billing::ProviderBilling,
) -> Result<Frame, i32> {
    let owner = Owner { service, pid: sender_pid, lease: req.provider_lease };
    let token = Token { epoch: req.token_epoch, nonce: req.token_nonce };
    let receipt;
    let (job, gen);
    if req.operation == Operation::Charge {
        let (client, charge_id) = book.charge_for_client(
            owner, token, req.client_pid, req.session, kind, sender_pid,
            |client_pid| {
                let actual = jobs::process_job(client_pid).map_err(|_| 13i32)?;
                if actual == 0 || actual as u32 == 0 {
                    return Err(116);
                }
                Ok(Client { pid: client_pid, job: actual, job_generation: actual as u32 })
            },
            |c, pid, kernel_token| {
                jobs::charge_client_session(c.pid, c.job, pid, kernel_token)
                    .map(|_| kernel_token)
                    .map_err(|e| e as i32)
            },
        )?;
        job = client.job;
        gen = client.job_generation;
        receipt = charge_id;
    } else if req.operation == Operation::Cancel {
        // A failed or ambiguous CHARGE is canceled with expected_job=0;
        // the kernel's per-provider token watermark fences delayed retries.
        book.cancel(
            owner,
            token,
            sender_pid,
            req.client_pid,
            req.session,
            kind,
            |pid, kernel_token| {
                jobs::release_client_session(0, pid, kernel_token)
                    .map(|_| ())
                    .map_err(|e| e as i32)
            },
        )?;
        job = 0;
        gen = 0;
        receipt = 0;
    } else {
        job = req.client_job;
        gen = req.client_job_generation;
        if job == 0 || gen == 0 || gen != job as u32 {
            return Err(22);
        }
        let client = Client { pid: req.client_pid, job, job_generation: gen };
        book.release(
            owner,
            token,
            sender_pid,
            client,
            req.session,
            kind,
            |j, p, t| {
                jobs::release_client_session(j, p, t)
                    .map(|_| ())
                    .map_err(|e| e as i32)
            },
        )?;
        receipt = 0;
    }
    Ok(Frame {
        operation: req.operation,
        phase: Phase::Committed,
        client_job: job,
        client_job_generation: gen,
        kernel_receipt: receipt,
        ..req
    })
}

fn authorize_provider_kind(
    sender: IpcSenderIdentity,
    leases: &[Lease],
    post_init: &[PostInitLease],
) -> Result<(u64, ProviderKind), i32> {
    let service = authorize_sender_slow_grant(
        leases,
        post_init,
        sender,
        SlowBrokerOperation::ChargeClientSession,
    )?;
    Ok((service, kind(service)?))
}

/// A fused billing/checkpoint turn still needs both grants. Authorize them
/// for the same authenticated sender and one current, noncached Job snapshot.
pub(super) fn authorize_checkpoint_provider(
    sender: IpcSenderIdentity,
    leases: &[Lease],
    post_init: &[PostInitLease],
    requested_service: u64,
) -> Result<(u64, ProviderKind), i32> {
    let service = authorize_sender_slow_grants(leases, post_init, sender, &[
        SlowBrokerOperation::ChargeClientSession,
        SlowBrokerOperation::WriteRecoveryCheckpoint,
    ])?;
    if requested_service != service {
        return Err(13);
    }
    Ok((service, kind(service)?))
}

pub(super) fn execute(
    request:&CommercialMaxProtocolRequest,sender:IpcSenderIdentity,
    leases:&[Lease],post_init:&[PostInitLease],
    book:&mut provider_billing::ProviderBilling,
)->Result<Vec<u8>,i32>{
    let req=exact_accounting_fields(request)?;
    // This is a slow supervisor RPC, never netd's TCP/IPC read/write path.
    let (service, kind) = authorize_provider_kind(sender, leases, post_init)?;
    let ack = if request.header.op==COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK {
        if req.provider_service!=service || req.provider_pid!=sender.pid
           ||req.provider_lease==0 || req.token_epoch!=req.provider_lease {
            return Err(13)
        }
        let owner=Owner{service,pid:sender.pid,lease:req.provider_lease};
        let token=Token{epoch:req.token_epoch,nonce:req.token_nonce};
        book.acknowledge(owner,token,sender.pid,req.client_pid,
            req.session,kind,req.client_job,req.client_job_generation)?;
        Frame {
            operation:req.operation,phase:Phase::Committed,
            client_job:req.client_job,client_job_generation:req.client_job_generation,kernel_receipt:0,
            ..req
        }
    } else {
        validate_control_frame(req, sender.pid, service)?;
        execute_authorized_frame(req, sender.pid, service, kind, book)?
    };
    provider_wire::encode(ack).map_err(|_|12)
}
#[cfg(test)]
mod tests {
    use super::*;
    use rustos_component_model::provider_sessions::Ticket;
    fn ack_frame(nonce:u64,session:u64)->Frame{
        Frame{operation:Operation::Release,phase:Phase::Accepted,request_id:nonce,
            provider_service:IPC_SERVICE_VFSD,provider_pid:50,provider_lease:7,
            client_pid:300,client_job:0x100000001,client_job_generation:1,
            session,token_epoch:7,token_nonce:nonce,kernel_receipt:0,status:0}
    }
    fn batch_request(frames:&[Frame])->CommercialMaxProtocolRequest{
        let mut r=CommercialMaxProtocolRequest::default();
        r.header.op=COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH;
        let mut n=0;
        for f in frames{
            let b=provider_wire::encode(*f).unwrap();
            r.payload[n..n+b.len()].copy_from_slice(&b);n+=b.len();
        }
        r.payload_len=n as u32;r
    }
    fn settled_book(count:u64)->provider_billing::ProviderBilling{
        let owner=Owner{service:IPC_SERVICE_VFSD,pid:50,lease:7};
        let client=Client{pid:300,job:0x100000001,job_generation:1};
        let mut book=provider_billing::ProviderBilling::new();
        for n in 1..=count{
            let t=Ticket{token:Token{epoch:7,nonce:n},provider:owner,client,
                kind:ProviderKind::OpenDescription,session:n+100};
            book.charge(t,50,true,|_,_,k|Ok(k)).unwrap();
            book.release(owner,t.token,50,client,n+100,
                ProviderKind::OpenDescription,|_,_,_|Ok(())).unwrap();
        }
        book
    }
    #[test]
    fn ack_batch_compacts_exactly_the_acknowledged_settled_receipts(){
        let mut book=settled_book(3);
        assert_eq!(book.count(),3);
        let frames=[ack_frame(1,101),ack_frame(2,102),ack_frame(3,103)];
        let decoded=decode_ack_batch(&batch_request(&frames)).unwrap();
        assert_eq!(decoded,frames);
        let mask=apply_ack_batch(&mut book,&decoded,IPC_SERVICE_VFSD,50,
            ProviderKind::OpenDescription).unwrap();
        assert_eq!(mask,0b111);
        assert_eq!(book.count(),0);
        // Replay after a lost reply is idempotent: absent receipts still retire.
        assert_eq!(apply_ack_batch(&mut book,&decoded,IPC_SERVICE_VFSD,50,
            ProviderKind::OpenDescription),Ok(0b111));
    }
    #[test]
    fn ack_batch_refusals_are_per_frame_and_foreign_frames_fail_closed(){
        let mut book=settled_book(2);
        // Wrong session on frame 1: rootd keeps it, the others compact.
        let frames=[ack_frame(1,101),ack_frame(2,999)];
        assert_eq!(apply_ack_batch(&mut book,&frames,IPC_SERVICE_VFSD,50,
            ProviderKind::OpenDescription),Ok(0b01));
        assert_eq!(book.count(),1);
        // A frame naming another provider PID/service/lease rejects all.
        for bad in [
            Frame{provider_pid:51,..ack_frame(2,102)},
            Frame{provider_service:IPC_SERVICE_NETD,..ack_frame(2,102)},
            Frame{token_epoch:6,..ack_frame(2,102)},
        ]{
            assert_eq!(apply_ack_batch(&mut book,&[ack_frame(2,102),bad],
                IPC_SERVICE_VFSD,50,ProviderKind::OpenDescription),Err(13));
        }
        assert_eq!(book.count(),1);
    }
    #[test]
    fn ack_batch_shape_is_exact(){
        let good=[ack_frame(1,101)];
        assert!(decode_ack_batch(&batch_request(&good)).is_ok());
        let mut r=batch_request(&good);r.payload_len-=1;
        assert_eq!(decode_ack_batch(&r),Err(22));
        let mut r=batch_request(&good);r.arg0=1;
        assert_eq!(decode_ack_batch(&r),Err(22));
        let mut r=batch_request(&good);r.payload_len=0;
        assert_eq!(decode_ack_batch(&r),Err(22));
        let mut r=batch_request(&good);r.path_len=1;
        assert_eq!(decode_ack_batch(&r),Err(22));
        // A Request-phase (not Accepted) frame is never an ACK.
        let req=Frame{phase:Phase::Request,..ack_frame(1,101)};
        assert_eq!(decode_ack_batch(&batch_request(&[req])),Err(22));
        let many:Vec<Frame>=(1..=17).map(|n|ack_frame(n,100+n)).collect();
        assert_eq!(decode_ack_batch(&batch_request(&many)),Err(22));
    }
    /// The two netd lifecycle workers serialize nonce allocation, not the
    /// first RPC arrival. Exercise both first-arrival orders against the real
    /// provider client and rootd ledger without changing the replay fence.
    #[test]
    fn concurrent_netd_first_arrivals_are_currently_order_sensitive() {
        use rustos_svc_runtime::provider_client::ProviderClient;

        const PROVIDER_PID: u64 = 50;
        let mut provider = ProviderClient::new(IPC_SERVICE_NETD, PROVIDER_PID, 7).unwrap();
        provider.begin_charge(101, 301).unwrap();
        let earlier = provider.dispatch_charge(101).unwrap();
        provider.begin_charge(102, 302).unwrap();
        let later = provider.dispatch_charge(102).unwrap();
        assert!(earlier.token_nonce < later.token_nonce);

        let job = 0x100000001;
        let mut in_order = provider_billing::ProviderBilling::new();
        let mut reversed = provider_billing::ProviderBilling::new();
        let debits = core::cell::Cell::new(0);
        let charge = |book: &mut provider_billing::ProviderBilling, frame: Frame| {
            validate_control_frame(frame, PROVIDER_PID, IPC_SERVICE_NETD).unwrap();
            book.charge_for_client(
                Owner { service: IPC_SERVICE_NETD, pid: PROVIDER_PID, lease: frame.provider_lease },
                Token { epoch: frame.token_epoch, nonce: frame.token_nonce },
                frame.client_pid,
                frame.session,
                ProviderKind::Socket,
                PROVIDER_PID,
                |pid| Ok(Client { pid, job, job_generation: 1 }),
                |client, provider, token| {
                    assert_eq!(client.pid, frame.client_pid);
                    assert_eq!(provider, PROVIDER_PID);
                    debits.set(debits.get() + 1);
                    Ok(token)
                },
            )
        };
        assert!(charge(&mut in_order, earlier).is_ok());
        assert!(charge(&mut in_order, later).is_ok());
        assert_eq!(debits.get(), 2);
        let ack = charge(&mut reversed, later).unwrap();
        assert_eq!(charge(&mut reversed, earlier), Err(116)); // ESTALE on first arrival
        assert_eq!(charge(&mut reversed, later), Ok(ack)); // exact retry is idempotent
        assert_eq!(debits.get(), 3); // no duplicate charge or substituted caller
        assert_eq!(reversed.count(), 1);
    }

    #[test]
    fn exact_shape_denies_scalar_and_wrong_operation(){
        let mut request=CommercialMaxProtocolRequest::default();
        request.header.op=COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE;
        assert!(exact_accounting_fields(&request).is_err());
        request.arg0=11;
        assert!(exact_accounting_fields(&request).is_err());
        assert_eq!(kind(IPC_SERVICE_NETD),Ok(ProviderKind::Socket));
        assert_eq!(kind(IPC_SERVICE_VFSD),Ok(ProviderKind::OpenDescription));
        assert!(kind(IPC_SERVICE_SESSION_RUNTIME).is_err());
    }
}
