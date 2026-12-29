#![no_main]

use driver_domain_protocol::{
    DVM_GPU_POOL_EXTENT_BYTES, DVM_GPU_POOL_MAX_BO_BYTES, DVM_GPU_POOL_MAX_EXTENTS,
    DVM_GPU_POOL_PAGE_BYTES, DVM_GPU_RPC_CTX_RING_COUNT, DVM_GPU_RPC_CTX_RING_DEPTH,
    DVM_GPU_RPC_FLAG_CTX_RINGS, DVM_GPU_RPC_FLAG_DVM_READY, DVM_GPU_RPC_FLAG_POOL_READY,
    DVM_GPU_RPC_FLAG_POOL_SIM, DVM_GPU_RPC_FLAG_RUSTOS_READY, DVM_GPU_RPC_INLINE_CMP_MAX_BYTES,
    DVM_GPU_RPC_INLINE_REQ_MAX_BYTES, DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES,
    DVM_GPU_RPC_TRANSPORT_HEADER_BYTES, DVM_GPU_RPC_TRANSPORT_RECORD_BYTES,
    DVM_GPU_RPC_TRANSPORT_SLOT_BYTES, DVM_GPU_RPC_TRANSPORT_SLOT_COUNT, DvmGpuPoolDescriptor,
    DvmGpuPoolShareReply, DvmGpuRpcCompletion, DvmGpuRpcIdentity, DvmGpuRpcInlineCompletion,
    DvmGpuRpcRequest, DvmGpuRpcTransportHeader, GpuPoolExtent, GpuPoolWindow,
    dvm_gpu_rpc_ctx_entry_offset, dvm_gpu_rpc_ctx_ring_offset, dvm_gpu_rpc_ring_entry_offset,
    dvm_gpu_rpc_slot_offset, encode_ctx_inline_ioctl, validate_extent_bytes,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Canonical transport header decode + round-trip invariant.
    if let Some(header) = DvmGpuRpcTransportHeader::decode(data) {
        let known_flags = DVM_GPU_RPC_FLAG_RUSTOS_READY
            | DVM_GPU_RPC_FLAG_DVM_READY
            | DVM_GPU_RPC_FLAG_POOL_READY
            | DVM_GPU_RPC_FLAG_POOL_SIM
            | DVM_GPU_RPC_FLAG_CTX_RINGS;
        assert_eq!(header.flags & !known_flags, 0);
        assert_ne!(header.generation, 0);
        assert!(header.req_doorbell_suppressed <= 1);
        assert!(header.cmp_doorbell_suppressed <= 1);
        let encoded = header.encode().expect("decoded header must re-encode");
        assert_eq!(&encoded[..], &data[..DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as usize]);
        let roundtrip = DvmGpuRpcTransportHeader::decode(&encoded).expect("re-decode");
        assert_eq!(roundtrip, header);
    }

    // 2. Request / completion / inline completion record decoders.
    if let Some(req) = DvmGpuRpcRequest::decode(data) {
        assert_eq!(data.len(), DVM_GPU_RPC_TRANSPORT_RECORD_BYTES);
        let encoded = req.encode().expect("decoded request must re-encode");
        assert_eq!(&encoded[..], data);
        assert_eq!(DvmGpuRpcRequest::decode(&encoded), Some(req));
    }
    if let Some(cmp) = DvmGpuRpcCompletion::decode(data) {
        assert_eq!(data.len(), DVM_GPU_RPC_TRANSPORT_RECORD_BYTES);
        let encoded = cmp.encode().expect("decoded completion must re-encode");
        assert_eq!(&encoded[..], data);
        assert_eq!(DvmGpuRpcCompletion::decode(&encoded), Some(cmp));
    }
    if let Some(inline_cmp) = DvmGpuRpcInlineCompletion::decode(data) {
        assert_eq!(data.len(), DVM_GPU_RPC_TRANSPORT_RECORD_BYTES);
        assert!(inline_cmp.payload_bytes as usize <= DVM_GPU_RPC_INLINE_CMP_MAX_BYTES);
        assert!(inline_cmp.status <= 0 && inline_cmp.status > -4096);
    }

    // 3. Identity & pool descriptor decoders.
    if let Some(identity) = DvmGpuRpcIdentity::decode(data) {
        assert_eq!(data.len(), DvmGpuRpcIdentity::ENCODED_BYTES);
        assert!(identity.is_valid() || identity.is_unpublished());
        let encoded = identity.encode();
        assert_eq!(&encoded[..], data);
    }
    if let Some(pool) = DvmGpuPoolDescriptor::decode(data) {
        assert_eq!(data.len(), DvmGpuPoolDescriptor::ENCODED_BYTES);
        assert!(pool.is_valid());
        assert!(pool.window().is_some());
        let encoded = pool.encode();
        assert_eq!(&encoded[..], data);
    }

    // 4. Extent validator & BO_SHARE reply validation (including overflow edges).
    if let Some((hdr, rest)) = data.split_at_checked(24) {
        let base = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let win_bytes = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let bo_bytes = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let window = GpuPoolWindow { base, bytes: win_bytes };
        if let Ok(pages) = validate_extent_bytes(window, bo_bytes, rest) {
            assert!(pages > 0);
            assert!(bo_bytes <= DVM_GPU_POOL_MAX_BO_BYTES);
            assert_eq!(pages.checked_mul(DVM_GPU_POOL_PAGE_BYTES), Some(bo_bytes));
            assert!(rest.len() / DVM_GPU_POOL_EXTENT_BYTES <= DVM_GPU_POOL_MAX_EXTENTS);
            for rec in rest.chunks_exact(DVM_GPU_POOL_EXTENT_BYTES) {
                let ext = GpuPoolExtent::decode(rec).expect("exact chunk");
                let idx = window.page_index(ext.pfn).expect("validated extent in window");
                let end = idx.checked_add(ext.pages - 1).expect("no overflow");
                assert!(end < window.pages());
            }
        }
    }

    if data.len() >= 104 {
        let mut results = [0u64; 12];
        for (i, word) in results.iter_mut().enumerate() {
            *word = u64::from_le_bytes(data[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        let expected_bytes = u64::from_le_bytes(data[96..104].try_into().unwrap());
        let payload_len = data.len() - 104;
        if let Some(reply) = DvmGpuPoolShareReply::from_results(&results, expected_bytes, payload_len)
        {
            assert_ne!(reply.share_id, 0);
            assert_eq!(reply.bytes, expected_bytes);
            assert_eq!(
                reply.extent_count * DVM_GPU_POOL_EXTENT_BYTES as u64,
                payload_len as u64
            );
        }
    }

    // 5. Inline request encoder and ring/slot offset bounds.
    if data.len() >= 20 {
        let context = u32::from_le_bytes(data[0..4].try_into().unwrap());
        let ticket = u64::from_le_bytes(data[4..12].try_into().unwrap());
        let cmd = u32::from_le_bytes(data[12..16].try_into().unwrap());
        let resp_cap = u32::from_le_bytes(data[16..20].try_into().unwrap());
        let payload = &data[20..];
        let encoded = encode_ctx_inline_ioctl(context, ticket, cmd, payload, resp_cap);
        let should_accept = context != 0
            && ticket != 0
            && cmd != 0
            && payload.len() <= DVM_GPU_RPC_INLINE_REQ_MAX_BYTES
            && resp_cap as usize <= DVM_GPU_RPC_INLINE_CMP_MAX_BYTES;
        assert_eq!(encoded.is_some(), should_accept);

        let slot = context % DVM_GPU_RPC_TRANSPORT_SLOT_COUNT;
        let slot_off = dvm_gpu_rpc_slot_offset(slot);
        assert!(
            slot_off + u64::from(DVM_GPU_RPC_TRANSPORT_SLOT_BYTES)
                <= DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES
        );
        let ctx_slot = cmd % DVM_GPU_RPC_CTX_RING_COUNT;
        let ctx_base = dvm_gpu_rpc_ctx_ring_offset(ctx_slot);
        let entry_off = dvm_gpu_rpc_ctx_entry_offset(ctx_base, ticket);
        assert!(
            entry_off + DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u64
                <= DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES
        );
        let ctrl_off = dvm_gpu_rpc_ring_entry_offset(
            u64::from(DVM_GPU_RPC_TRANSPORT_HEADER_BYTES),
            ticket % u64::from(DVM_GPU_RPC_CTX_RING_DEPTH),
        );
        assert!(
            ctrl_off + DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u64
                <= DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES
        );
    }
});
