#!/usr/bin/env bash
# Reject source drift at the boot/runtime IPC performance boundaries.
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

performance=libs/rustos-user-abi/src/performance.rs
for witness in \
    'BOOT_TO_UI_TARGET_MS: u64 = 3_000' \
    'BOOT_TO_UI_HARD_LIMIT_MS: u64 = 10_000' \
    'UI_FRAME_HARD_LIMIT_US: u64 = 16_667' \
    'UI_FRAME_CPU_TARGET_US: u64 = 8_000' \
    'UI_INPUT_TO_PRESENT_HARD_LIMIT_US: u64 = 50_000' \
    'UI_BOOT_GPU_ACTIVATION_BUDGET_MS: u64 = 750' \
    'IPC_READINESS_QUERY_HARD_LIMIT_MS: u64 = scaled_ms(16)' \
    'IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS: u64 = scaled_ms(100)' \
    'IPC_CONTROL_DRAIN_BUDGET: usize = 32' \
    'IPC_BOOT_CONTROL_HARD_LIMIT_MS: u64 = scaled_ms(5_000)' \
    'DVM_STORAGE_BOOT_READY_HARD_LIMIT_MS: u64 = scaled_ms(4_000)' \
    'IPC_BULK_DATA_HARD_LIMIT_MS: u64 = scaled_ms(30_000)' \
    'UI_FRAME_MAX_SYNCHRONOUS_POLICY_IPC: u32 = 0' \
    'SERVICE_LOOKUP_MAX_IPC_WITH_EXACT_GRANT: u32 = 0' \
    'SERVICE_ENDPOINT_STABLE_LOOKUP_MAX_LOCK_ACQUISITIONS: u32 = 0' \
    'USER_COPY_BATCH_MAX_ADDRESS_SPACE_BINDS: u32 = 1' \
    'IPC_RECEIVE_REPORT_MAX_ADDRESS_SPACE_BINDS: u32 = 2' \
    'IPC_REPLY_WAIT_POLLS_PER_TURN: u32 = 2' \
    'SCHEDULER_GUARD_MAX_DEBUG_SINK_RECORDS: u32 = 0' \
    'SCHEDULER_DISPATCH_MAX_CATALOG_ACQUISITIONS: u32 = 1' \
    'IPC_SYSCALL_MAX_PROCESS_TABLE_ACQUISITIONS: u32 = 2'
do
    rg -Fq "$witness" "$performance" || {
        echo "missing performance contract witness: $witness" >&2
        exit 1
    }
done

if rg -n 'pub\(super\) fn call_service_endpoint\(' \
    kernel/compat/src/user/syscall/linux >/dev/null; then
    echo "unclassified kernel service IPC helper returned" >&2
    exit 1
fi

mapfile -t raw_timeout_owners < <(
    rg -l 'call_service_endpoint_with_timeout\(' \
        kernel/compat/src/user/syscall/linux -g '*.rs' | sort
)
if [[ "${#raw_timeout_owners[@]}" -ne 1 \
    || "${raw_timeout_owners[0]}" != "kernel/compat/src/user/syscall/linux/ipc_ops/service_calls.rs" ]]; then
    printf 'raw service timeout escaped typed IPC owner:\n%s\n' \
        "${raw_timeout_owners[*]:-none}" >&2
    exit 1
fi

ipc_ops=kernel/compat/src/user/syscall/linux/ipc_ops.rs
ipc_service_calls=kernel/compat/src/user/syscall/linux/ipc_ops/service_calls.rs
ipc_reply_diagnostics=kernel/compat/src/user/syscall/linux/ipc_reply_diagnostics.rs
rg -Fq 'SYS_RUSTOS_IPC_CALL_BOUNDED' "$ipc_ops" "$ipc_service_calls" || {
    echo "explicit bounded userspace IPC syscall is missing" >&2
    exit 1
}
rg -Fq 'call_bounded(' services/inputd/src/main.rs services/inputd/src/main/*.rs || {
    echo "inputd-to-netd lifecycle call is not deadline-bounded" >&2
    exit 1
}
rg -Fq 'CALL_DEADLINE_MS' services/inputd/src/dvm_session_sync.rs \
    && rg -Fq 'timeout_ms,' services/inputd/src/main.rs services/inputd/src/main/*.rs || {
    echo "inputd-to-netd lifecycle call bypasses its owned deadline" >&2
    exit 1
}
rg -Fq 'rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS' \
    services/inputd/src/dvm_session_sync.rs || {
    echo "inputd-to-netd lifecycle mutation lacks the interactive-control rail" >&2
    exit 1
}
rg -Fq 'const SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS: usize = 3;' "$ipc_ops" || {
    echo "service endpoint stable-read bound drifted" >&2
    exit 1
}
# Check both the bounded lookup and the production double-read it invokes.
service_ownership=kernel/compat/src/user/syscall/linux/ipc_ops/service_ownership.rs
service_publication=kernel/compat/src/user/syscall/linux/ipc_ops/service_publication.rs
service_lookup_body=$(sed -n \
    '/^pub(in crate::user::syscall::linux) fn service_endpoint_raw(/,/^pub(in crate::user::syscall::linux) fn stable_service_endpoint_snapshot(/p' \
    "$service_ownership")
stable_read_body=$(sed -n '/^    pub(in crate::user::syscall::linux) fn read_stable(/,/^    }/p' "$service_publication")
if grep -Fq 'SERVICE_ENDPOINT_REGISTRY_MUTATION.lock()' <<<"$service_lookup_body$stable_read_body"; then
    echo "stable service endpoint lookup reacquired the global mutation lock" >&2
    exit 1
fi
grep -Fq 'service_publication_words(index).read_stable(SERVICE_ENDPOINT_STABLE_READ_ATTEMPTS)?' <<<"$service_lookup_body" &&
    grep -Fq 'endpoint_before == endpoint_after && epoch_before == epoch_after' <<<"$stable_read_body" || {
    echo "service endpoint lookup lost its epoch-stability recheck" >&2
    exit 1
}

rootd=services/rootd/src/main.rs
rootd_restart=services/rootd/src/main/restart.rs
rootd_drain=services/rootd/src/control_drain.rs
rg -Fq 'const ROOTD_REQUEST_DRAIN_BUDGET: usize = IPC_CONTROL_DRAIN_BUDGET;' "$rootd_drain" || {
    echo "rootd boot control burst drain bound drifted" >&2
    exit 1
}
if [[ "$(rg -Fc 'control_drain::drain_rootd_control_requests' "$rootd")" -ne 2 ]]; then
    echo "rootd early and steady-state loops must share the bounded control drain" >&2
    exit 1
fi
rg -Fq 'bootstrap_idle_boundary(' "$rootd" \
    && rg -Fq 'if served == 0 {' "$rootd_restart" || {
    echo "rootd lost its tested progress-aware bootstrap idle boundary" >&2
    exit 1
}
if rg -Fq 'ROOTD_SUPERVISOR_IDLE_POLL_MS' "$rootd" "$rootd_restart" "$performance"; then
    echo "rootd bootstrap supervisor regressed to a fixed idle poll slice" >&2
    exit 1
fi
rg -Fq 'fn bootstrap_idle_ms(' "$rootd_restart" || {
    echo "rootd bootstrap idle wait lost its owned-deadline computation" >&2
    exit 1
}
rootd_source="$(cat "$rootd")"
grep -Fq 'SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED' <<<"$rootd_source" || {
    echo "rootd steady-state supervisor stopped using the bounded IPC receive" >&2
    exit 1
}
grep -Fq 'Some(idle_ms)' <<<"$rootd_source" \
    && grep -Fq 'let due_ns = supervisor_due_ns(' <<<"$rootd_source" || {
    echo "rootd steady-state supervisor lost its bounded message-or-timeout deadline" >&2
    exit 1
}
if grep -Eq '^fn supervisor_idle\(\)' <<<"$rootd_source"; then
    echo "rootd steady-state supervisor regressed to the removed flat idle helper" >&2
    exit 1
fi

runtimed_main=services/runtimed/src/main.rs
rg -Fq 'const SESSION_REQUEST_DRAIN_BUDGET: usize = IPC_CONTROL_DRAIN_BUDGET;' "$runtimed_main" || {
    echo "runtimed session control burst drain bound drifted" >&2
    exit 1
}
rg -Fq 'drain_session_request_burst(broker.session_endpoint, &mut broker.state)' "$runtimed_main" || {
    echo "runtimed main loop stopped draining its ready session dependency burst" >&2
    exit 1
}
rg -Fq 'const ROOTD_LEASE_RECONCILIATION_INTERVAL: Duration = Duration::from_millis(100);' services/initd/src/main.rs \
    && rg -Fq 'pub(crate) const IDLE_BACKSTOP: Duration = Duration::from_millis(1_000);' "$runtimed_main" \
    && rg -Fq 'const PACKET_POLLING_ONLY_CADENCE: Duration = Duration::from_millis(10);' services/netd/src/main.rs || {
        echo "steady-state Ring3 pollers regained sub-10ms scheduler churn" >&2
        exit 1
    }

endpoint_priority=kernel/ipc-runtime/src/ipc/endpoint_priority.rs
rg -Fq 'super::MAX_ENDPOINT_PENDING_MESSAGES' "$endpoint_priority" \
    && rg -Fq 'IPC_CONTROL_DRAIN_BUDGET.saturating_mul(2)' "$endpoint_priority" || {
        echo "kernel endpoint admission no longer retains two control drain bursts" >&2
        exit 1
    }

typed_ipc=kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers.rs
typed_ipc_diagnostics=kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers_diagnostics.rs
rg -Fq 'static FAILED_SERVICE_CALL_LOG_RATE_STATE' "$typed_ipc_diagnostics" \
    && rg -Fq 'static SLOW_SERVICE_CALL_LOG_RATE_STATE' "$typed_ipc_diagnostics" \
    && rg -Fq 'diagnostics::log_failed_service_call(' "$typed_ipc" kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers/*.rs || {
        echo "terminal typed-service failures lost their independent bounded diagnostic lane" >&2
        exit 1
    }

ui_hot_paths=(
    services/uiserver/src/render.rs
    services/uiserver/src/render/*.rs
    services/uiserver/src/gpu_runtime.rs
    services/uiserver/src/gpu_runtime/*.rs
    services/uiserver/src/gpu_scene.rs
)
if rg -n \
    'SYS_RUSTOS_IPC_|lookup_service_endpoint|register_service_endpoint|VFS_IPC_OP_|IPC_SERVICE_' \
    "${ui_hot_paths[@]}" >/dev/null; then
    echo "UI frame/present path gained synchronous policy-service IPC" >&2
    exit 1
fi

for service in inputd storaged devmgrd netd; do
    source="services/$service/src/main.rs"
    if [[ "$service" == inputd ]]; then
        source="services/inputd/src/service_loop.rs"
    elif [[ "$service" == netd ]]; then
        source="services/netd/src/service_loop.rs"
    fi
    rg -Fq 'rustos_svc_runtime::ipc::register_service_endpoint' "$source" || {
        echo "$service does not use the single-attempt shared registration path" >&2
        exit 1
    }
    if rg -n 'fn register_service_endpoint|65_536' "$source" >/dev/null; then
        echo "$service reintroduced endpoint-registration retry amplification" >&2
        exit 1
    fi
done

runtimed=services/runtimed/src/session.rs
rg -Fq 'rustos_svc_runtime::ipc::register_service_endpoint' "$runtimed" || {
    echo "runtimed does not use the single-attempt shared registration path" >&2
    exit 1
}
if rg -n 'SERVICE_ENDPOINT_(READY|REGISTER)_ATTEMPTS|fn register_service_endpoint' \
    "$runtimed" >/dev/null; then
    echo "runtimed reintroduced service lookup/registration retry amplification" >&2
    exit 1
fi

ipc_helpers=kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers.rs
ipc_vfs_deferred=kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers/vfs_deferred.rs
ipc_vfs_ipc=kernel/compat/src/user/syscall/linux/service_ops/ipc_helpers/vfs_ipc.rs
rg -Fq 'const HOUSEKEEPING_VFS_MAINTENANCE_ATTEMPTS: usize = 1;' "$ipc_helpers" "$ipc_vfs_deferred" || {
    echo "housekeeping VFS maintenance attempt bound drifted" >&2
    exit 1
}
if rg -Fq 'then_some(30_000)' "$ipc_helpers" "$ipc_vfs_deferred" "$ipc_vfs_ipc"; then
    echo "VFS replay-safe call reintroduced an unclassified 30 s literal; use the request class limit" >&2
    exit 1
fi
rg -Fq 'IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS' "$ipc_helpers" "$ipc_vfs_deferred" || {
    echo "housekeeping VFS maintenance lost its bounded control deadline" >&2
    exit 1
}
if [[ "$(cat "$ipc_helpers" "$ipc_vfs_deferred" "$ipc_vfs_ipc" | rg -c 'drain_pending_vfs_mutations\(\)')" != 2 ]]; then
    echo "VFS deferred recovery escaped its sole housekeeping entrypoint" >&2
    exit 1
fi
vfs_socket=kernel/compat/src/user/syscall/linux/service_ops/vfs_socket.rs
if [[ "$(cat "$vfs_socket" kernel/compat/src/user/syscall/linux/service_ops/vfs_socket/*.rs | rg -Fc 'netd_refs::service()')" != 1 ]]; then
    echo "netd deferred recovery escaped its sole housekeeping entrypoint" >&2
    exit 1
fi
netd_refs=kernel/compat/src/user/syscall/linux/service_ops/vfs_socket/netd_refs.rs
for custody_anchor in \
    'const CLOSES_PER_TURN: usize = NETD_REF_CLOSE_MAX;' \
    '(Phase::Close, CLOSES_PER_TURN),' \
    'NETD_IPC_OP_REF_MAINTENANCE, task, deadline_ns,' \
    'IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS;' \
    'ipc_sender_ids_for_task(task) != Some((0, task))' \
    'registry.confirmed_close(work);' \
    'failed work retains capacity at the tail'; do
    rg -Fq "$custody_anchor" "$netd_refs" || {
        echo "netd reference custody or bounded kernel maintenance contract drifted: $custody_anchor" >&2
        exit 1
    }
done

if rg -Fq 'guest_deadline_reached' tools/xtask/src/kvm/{guest.rs,options.rs}; then
    echo "KVM regained an independent guest boot deadline during the SMP qualification run" >&2
    exit 1
fi
rg -Fq 'rustos_vcpus: 1' tools/xtask/src/kvm/guest.rs || {
    echo "default KVM topology regained an unrequested RustOS vCPU that contends with the DVM" >&2
    exit 1
}
rg -Fq '.arg(format!("boot={rustos_vcpus}"))' tools/xtask/src/kvm/guest.rs || {
    echo "explicit KVM SMP topology is no longer bound to the admitted RustOS vCPU count" >&2
    exit 1
}
rg -Fq 'const SYSTEM_READY_LATENCY_BOUND_MS: u64 = 2;' \
    kernel/ps/src/multitask/scheduler.rs || {
    echo "System dispatch latency rail exceeds the interactive frame budget" >&2
    exit 1
}
if rg -Fq 'USER_READY_LATENCY_BOUND_MS' kernel/ps/src/multitask/scheduler.rs; then
    echo "unadmitted User wall-clock deadline bypasses fair-share accounting" >&2
    exit 1
fi
reserved_user_gate=$(sed -n \
    '/pub(super) fn user_reservation_due(cpu: usize) -> bool {/,/^}/p' \
    kernel/ps/src/multitask/scheduler/local_dispatch.rs)
grep -Fq 'dispatch_policy::system_dispatch_streak(cpu) >= MAX_CONSECUTIVE_SYSTEM_DISPATCHES' <<<"$reserved_user_gate" || {
    echo "independent User reservation lost its exact CPU burst gate" >&2
    exit 1
}
if grep -Eq 'ticks|now|deadline|latency|ready_since' <<<"$reserved_user_gate"; then
    echo "User reservation is no longer isolated from wall-clock ready age" >&2
    exit 1
fi
rg -Fq 'current_slot: usize,' kernel/ps/src/multitask/scheduler/local_dispatch.rs || {
    echo "independent fair decision lost its current-slot input" >&2
    exit 1
}
rg -Fq 'background_probe_rank' services/runtimed/src/catalog.rs || {
    echo "background network probe can block the interactive launch path" >&2
    exit 1
}
rg -Fq 'launch_failure_counts' services/runtimed/src/socket/policy_launch.rs || {
    echo "runtimed launch failures can retry without a consecutive-failure circuit breaker" >&2
    exit 1
}
rg -Fq 'MAX_LAUNCH_RETRY_BACKOFF' services/runtimed/src/socket/policy_launch.rs || {
    echo "runtimed launch retry backoff is not explicitly capped" >&2
    exit 1
}
rg -Fq 'RUSTOS_GPU_ACTIVE_MARKER' tools/xtask/src/kvm/guest.rs || {
    echo "KVM interactive boot gate lost the first completed GPU frame witness" >&2
    exit 1
}
rg -Fq 'reserved: 0' services/uiserver/src/sys.rs || {
    echo "GPU ABI v5 commit regained a user pixel pointer" >&2
    exit 1
}
rg -Fq 'copy_atlas_damage_to_slot(' services/uiserver/src/gpu_runtime/damage.rs || {
    echo "uiserver no longer stages bounded damage into the exact DVM slot" >&2
    exit 1
}
rg -Fq 'accumulated[index].overlaps(merged)' services/uiserver/src/gpu_runtime/damage.rs || {
    echo "uiserver damage history can again amplify disjoint damage into a bounding copy" >&2
    exit 1
}
rg -Fq 'reconstruction_damage_within_budget(' services/uiserver/src/gpu_runtime/damage.rs || {
    echo "uiserver can again amplify a small update through an arbitrarily stale atlas slot" >&2
    exit 1
}
rg -Fq 'update_console_gpu_textures(' services/uiserver/src/gpu_runtime.rs services/uiserver/src/gpu_runtime/*.rs || {
    echo "console output can again force a complete GPU atlas rebuild" >&2
    exit 1
}
rg -Fq 'update_gpu_layer_destinations(' services/uiserver/src/gpu_runtime/submit.rs || {
    echo "window movement can again force a complete GPU atlas rebuild" >&2
    exit 1
}
rg -Fq 'scratch_atlas: Vec<u32>' services/uiserver/src/gpu_runtime.rs || {
    echo "GPU full-scene rebuild lost its reusable scratch atlas" >&2
    exit 1
}
if rg -Fq 'vec![0_u32; self.atlas.len()]' services/uiserver/src/gpu_runtime.rs; then
    echo "GPU full-scene rebuild regained a per-frame atlas allocation" >&2
    exit 1
fi
for forbidden in \
    'mix(window.frame.x as u64);' \
    'mix(window.frame.y as u64);'; do
    if rg -Fq "$forbidden" services/uiserver/src/render.rs; then
        echo "window position leaked back into the structural GPU scene signature" >&2
        exit 1
    fi
done
rg -Fq 'layer_index: usize' services/uiserver/src/render.rs || {
    echo "retained GPU movement lost its exact texture-layer binding" >&2
    exit 1
}
rg -Fq 'weight_micros = 1000' apps/wayclick/RUSTOS.package.toml || {
    echo "WayClick lost its ordinary foreground fair-share scheduling contract" >&2
    exit 1
}
rg -Fq 'const WAYLAND_FRAME_CALLBACK_INTERVAL: Duration = Duration::from_millis(15);' \
    services/uiserver/src/main.rs || {
    echo "Wayland callback pacing is no longer phase-locked to DVM presentation" >&2
    exit 1
}
rg -Fq 'sleep_deadline = sleep_deadline.min(wayland_callbacks.next_pulse);' \
    services/uiserver/src/main.rs || {
    echo "uiserver can sleep past a pending Wayland callback deadline" >&2
    exit 1
}
rg -Fq 'flush_pointer_motion(true)' services/uiserver/src/wayland.rs || {
    echo "Wayland pointer coalescing no longer preserves motion-before-button order" >&2
    exit 1
}
rg -Fq 'validate_ui_bootstrap_metadata(&programs)' services/runtimed/src/catalog.rs || {
    echo "sealed UI bootstrap defaults are no longer checked against the launch catalog" >&2
    exit 1
}
if rg -Fq 'load_desktop_program_entries(DEFAULT_APPLICATIONS_DIR)' \
    services/runtimed/src/session.rs; then
    echo "UI bootstrap again scans the complete applications directory" >&2
    exit 1
fi
rg -Fq 'init_exec_priority(RUNTIMED_EXEC_PATH) < init_exec_priority(STORAGED_EXEC_PATH)' \
    services/initd/src/boot_order.rs || {
    echo "immutable UI bootstrap is again ordered behind DVM-backed storaged" >&2
    exit 1
}
rg -Fq 'exec == RUNTIMED_EXEC_PATH' services/initd/src/boot_order.rs || {
    echo "runtimed lost its immediate pre-storaged activation boundary" >&2
    exit 1
}
rg -Fq 'const GPU_INITIALIZATION_RETAINS_BOOT_CLASS: bool = true;' \
    services/uiserver/src/gpu_runtime.rs services/uiserver/src/gpu_runtime/*.rs || {
    echo "mandatory GPU initialization can be demoted before its boot result" >&2
    exit 1
}
rg -Fq 'runqueue::weight::replace(pin.slot(), (weight & LOAD_WEIGHT_MASK).min(NICE_0_LOAD));' \
    kernel/ps/src/multitask/scheduler/current_class.rs || {
    echo "scheduler self-demotion no longer caps inherited permanent fair weight" >&2
    exit 1
}
input_reader_role_hits=$(rg -n 'UiThreadRole::InputReader' services/uiserver/src/ \
    | grep -v '^services/uiserver/src/sys\.rs:' \
    | grep -v '^services/uiserver/src/sys/tests\.rs:' || true)
input_reader_role_count=$(printf '%s\n' "$input_reader_role_hits" | sed '/^$/d' | wc -l)
if [[ "$input_reader_role_count" -ne 1 ]] \
    || ! grep -Fq 'services/uiserver/src/input_loop.rs:' <<<"$input_reader_role_hits" \
    || ! grep -Fq '"uiserver-input-reader"' <<<"$input_reader_role_hits"; then
    echo "UiThreadRole::InputReader must be used solely by uiserver-input-reader in input_loop.rs" >&2
    printf '%s\n' "$input_reader_role_hits" >&2
    exit 1
fi
scheduler_context=$(sed -n '/^struct TaskContext {/,/^}/p' kernel/ps/src/multitask/scheduler.rs)
for field in ready_since_ticks blocked blocked_since_ticks; do
    if grep -Eq "^[[:space:]]+$field:" <<<"$scheduler_context"; then
        echo "scheduler wait payload returned to the global TaskContext: $field" >&2
        exit 1
    fi
done
for witness in \
    'wait_ready_since: AtomicU64' \
    'wait_blocked_since: AtomicU64'; do
    rg -Fq "$witness" kernel/ps/src/multitask/task_table.rs || {
        echo "scheduler owner-generation-bound wait payload witness missing: $witness" >&2
        exit 1
    }
done
for witness in \
    'const OWNER_WAIT_REASON_MASK:' \
    'const OWNER_WAIT_ARMED_BIT:' \
    '.with_runnable(false)' \
    '.with_wait(false, observed.wait_reason_kind)'; do
    rg -Fq "$witness" kernel/ps/src/multitask/scheduler/runqueue/ownership.rs || {
        echo "scheduler atomic owner/wait commit witness missing: $witness" >&2
        exit 1
    }
done
if rg -n 'static (BLOCKED|ARM_STATE):' \
    kernel/ps/src/multitask/scheduler/runqueue/wait.rs >/dev/null; then
    echo "scheduler wait state escaped the authoritative owner word" >&2
    exit 1
fi
rg -Uq 'interrupts::without_interrupts\(\|\| \{[\s\S]{0,350}let committed = unsafe \{ super::scheduler::commit_current_wait\(\) \};' \
    kernel/ps/src/multitask/irq.rs || {
    echo "ordinary block commit lost its original masked Current-loan path" >&2
    exit 1
}
for witness in 'cpu_leases::owns_current(cpu, slot)' \
    'identity::execution::pin_current(cpu, slot, id)' \
    'binding: identity::execution::BindingPin'; do
    rg -Fq "$witness" kernel/ps/src/multitask/scheduler/current_wait.rs || {
        echo "Current wait lost its physical bank/backing loan: $witness" >&2
        exit 1
    }
done
if rg -q 'current_wait_commit_or_fallback|scheduler_mut\(\)\.commit_block_current_task' \
    kernel/ps/src/multitask/irq.rs; then
    echo "Current block commit regained legacy catalog fallback" >&2
    exit 1
fi
rg -Uq 'let reply = unsafe \{[\s\S]{0,700}rustos_svc_runtime::ipc::reply\([\s\S]{0,700}completion_demotion_due\(reply, handled\.demote_after_reply\)' \
    services/loaderd/src/main.rs || {
    echo "loaderd can demote before its terminal UI spawn reply completes" >&2
    exit 1
}
rg -Uq 'let reply = unsafe \{[\s\S]{0,1400}if ui_bootstrap_snapshot_reply_completed\(' \
    services/vfsd/src/main.rs || {
    echo "vfsd can demote before its terminal UI snapshot reply completes" >&2
    exit 1
}
rg -Fq '_mm_stream_si128' services/uiserver/src/gpu_runtime/damage.rs || {
    echo "large DVM atlas reconstruction lost its non-temporal streaming store path" >&2
    exit 1
}
rg -Fq 'copy_xrgb_opaque_row(' services/uiserver/src/gpu_scene.rs || {
    echo "GPU topology rebuild regained scalar per-pixel XRGB conversion" >&2
    exit 1
}
rg -Fq '_mm_sfence' services/uiserver/src/gpu_runtime/damage.rs || {
    echo "DVM atlas streaming stores are published without an ordering fence" >&2
    exit 1
}
rg -Fq 'gpu_atlas_slot_mapping' kernel/io-manager/src/io/dvm_display.rs || {
    echo "DVM atlas slots are not exposed as exact service capabilities" >&2
    exit 1
}
rg -Fq 'map_shared_write_back(phys_start, len)' kernel/io-manager/src/io/dvm_display.rs &&
atlas_map_body="$(sed -n '/\/\/ Both service-owned RAM and exact DVM atlas frames are WB\./,/^}/p' kernel/compat/src/user/syscall/linux/mm_broker_ops.rs)" &&
grep -Fq '.map_existing_user_pages_at(VirtAddr::new(start), &frames, page_flags)' <<<"$atlas_map_body" &&
! grep -Fq 'map_existing_user_pages_at_write_combine' <<<"$atlas_map_body" || {
    echo "DVM atlas user and kernel mappings must both be coherent WB" >&2
    exit 1
}
rg -Fq 'if !direct {' services/uiserver/src/gpu_runtime.rs services/uiserver/src/gpu_runtime/*.rs &&
rg -Fq 'self.mapped_atlas_slot == Some(slot_index)' services/uiserver/src/gpu_runtime.rs services/uiserver/src/gpu_runtime/*.rs &&
rg -Fq '!is_pending(slot_index) && self.slots[slot_index].content_epoch == predecessor' \
    services/uiserver/src/gpu_runtime.rs services/uiserver/src/gpu_runtime/*.rs || {
    echo "DVM atlas must author directly only in the cold or exact retired slot" >&2
    exit 1
}
protect_leaf_flags="$(sed -n '/^fn protect_4k_leaf_flags(/,/^}/p' kernel/mm/src/memory/address_space.rs)"
grep -Fq 'PageTableFlags::HUGE_PAGE' <<<"$protect_leaf_flags" &&
grep -Fq 'PageTableFlags::ACCESSED | PageTableFlags::DIRTY' <<<"$protect_leaf_flags" &&
rg -Fq 'frame | protect_4k_leaf_flags(flags, requested).bits()' \
    kernel/mm/src/memory/address_space/pager_fault_mapping.rs kernel/mm/src/memory/address_space/pager_fault_mapping/*.rs || {
    echo "mprotect must preserve 4-KiB PAT and hardware A/D in the live PTE update" >&2
    exit 1
}
if rg -n 'visit_user_read_spans|source_ptr' \
    kernel/io-manager/src/io/dvm_display.rs >/dev/null; then
    echo "ring0 regained per-frame atlas user-copy ownership" >&2
    exit 1
fi

heap_tracker=kernel/mm/src/memory/heap/tracker.rs
record_alloc_body="$(
    sed -n '/^    pub(super) fn record_alloc(/,/^    pub(super) fn begin_dealloc(/p' "$heap_tracker"
)"
grep -Fq 'self.insert_active(ptr, layout.size(), layout.align())' <<<"$record_alloc_body" || {
    echo "kernel allocation hot path lost its direct active-table insertion" >&2
    exit 1
}
if grep -Eq 'freed|quarantine|is_recently_freed|for |while ' <<<"$record_alloc_body"; then
    echo "kernel allocation hot path regained a quarantine scan" >&2
    exit 1
fi

wayclick=apps/wayclick/src/main.rs
rg -Fq '.include_cursor(self.cursor_x, self.cursor_y)' "$wayclick" || {
    echo "WayClick pointer motion lost its bounded damage accumulator" >&2
    exit 1
}
rg -Fq 'copy_wayland_bgra_row_uninit(src, dst, has_alpha)' \
    services/uiserver/src/wayland/snapshot.rs || {
    echo "Wayland shm rows regained per-channel scalar reconstruction" >&2
    exit 1
}
rg -Fq 'self.pending_damage.take()' "$wayclick" || {
    echo "WayClick does not consume exact accumulated damage at commit" >&2
    exit 1
}
rg -Fq 'wayclick: initial flush failed' "$wayclick" || {
    echo "WayClick can block before publishing its initial registry request" >&2
    exit 1
}
if rg -Fq 'surface.damage(0, 0, WIDTH as i32, HEIGHT as i32)' "$wayclick"; then
    echo "WayClick reintroduced unconditional full-surface damage" >&2
    exit 1
fi

rg -Fq 'const MAX_SLOW_IPC_LOGS_PER_SECOND: usize = 1;' "$ipc_ops" || {
    echo "generic IPC slow logging is no longer rate-bounded" >&2
    exit 1
}
rg -Fq 'const MAX_REPLY_REJECTION_SUMMARIES_PER_SECOND: u8 = 1;' "$ipc_reply_diagnostics" || {
    echo "late IPC reply rejection summaries are no longer rate-bounded" >&2
    exit 1
}
rg -Fq '"ipc-reply-rejected-summary"' "$ipc_reply_diagnostics" || {
    echo "late IPC reply rejection volume lost its cumulative summary" >&2
    exit 1
}
rg -Fq 'pub struct ReplyFailureDiagnostics' libs/rustos-svc-runtime/src/ipc.rs || {
    echo "service reply failure diagnostics lost their shared bounded owner" >&2
    exit 1
}
for service_group in \
    'services/netd/src/main.rs services/netd/src/service_loop.rs' \
    'services/inputd/src/main.rs services/inputd/src/main/dvm_ingress.rs services/inputd/src/service_loop.rs' \
    'services/devmgrd/src/main.rs'; do
    read -r -a service_sources <<<"$service_group"
    service="${service_sources[0]}"
    rg -Fq 'ReplyFailureDiagnostics::new()' "${service_sources[@]}" || {
        echo "$service no longer owns a bounded reply failure lane" >&2
        exit 1
    }
    rg -Fq 'REPLY_FAILURE_DIAGNOSTICS.record(' "${service_sources[@]}" || {
        echo "$service bypasses bounded reply failure reporting" >&2
        exit 1
    }
    if rg -Uq 'writeln!\([^;]{0,200}reply failed' "${service_sources[@]}"; then
        echo "$service regained synchronous per-failure reply logging" >&2
        exit 1
    fi
done
rg -Fq 'const MAX_SERVICE_CALL_LOGS_PER_SECOND: u8 = 1;' \
    "$typed_ipc_diagnostics" || {
    echo "typed service IPC slow logging is no longer rate-bounded" >&2
    exit 1
}
time_hot_path="$(
    sed -n '/^pub fn syscall_linux_nanosleep(/,/^fn rtc_datetime_to_unix_seconds(/p' \
        kernel/compat/src/user/syscall/linux/service_ops/process_time.rs
)"
grep -Fq 'validate_time_hot_path_locally' <<<"$time_hot_path" || {
    echo "Linux time hot path lost local fixed-envelope admission" >&2
    exit 1
}
if grep -Eq 'request_syscalld|with_current_user_process_state(_mut)?' <<<"$time_hot_path"; then
    echo "Linux time hot path regained synchronous policy or process-state latency" >&2
    exit 1
fi
if rg -Fq 'linux_clock_nanosleep_admission_cached' \
    kernel/compat/src/user/syscall/linux/syscalld_ops.rs; then
    echo "retired per-process Linux time admission cache was reintroduced" >&2
    exit 1
fi
storaged_engine=services/storaged/src/read_engine.rs
storaged_engine_impl=services/storaged/src/read_engine/engine.rs
rg -Fq 'const _: () = assert!(IN_FLIGHT_LIMIT < WINDOW_LIMIT);' \
    "$storaged_engine" || {
    echo "storaged read-ahead pipeline lost its cache headroom bound" >&2
    exit 1
}
rg -Fq 'if stream.depth == 0 {' "$storaged_engine_impl" || {
    echo "storaged random reads can amplify into the read-ahead pipeline" >&2
    exit 1
}
rg -Fq 'Some(State::InFlight { .. }) => ready = false,' \
    "$storaged_engine_impl" || {
    echo "storaged concurrent readers no longer share one in-flight window fetch" >&2
    exit 1
}
rg -Fq 'State::InFlight { stale, .. } => *stale = true,' \
    "$storaged_engine_impl" || {
    echo "storaged write invalidation no longer discards in-flight windows" >&2
    exit 1
}

for input_wake_source in \
    libs/driver-domain-protocol/src/input.rs \
    libs/driver-domain-host/src/lib.rs \
    kernel/io-manager/src/input/dvm_ring.rs; do
    rg -Fq 'DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET' "$input_wake_source" || {
        echo "DVM input lost its post-commit consumer wake-generation contract: $input_wake_source" >&2
        exit 1
    }
done
rg -Fq 'arm_consumer_wake()' \
    kernel/compat/src/user/syscall/linux/input_broker_ops.rs || {
    echo "inputd wait broker no longer publishes wake generation before cursor recheck" >&2
    exit 1
}
# A process in the pager control graph must retain eager backing even though
# its interval is now published into the one VMA authority. Otherwise a fault
# can park a service on the transport needed to resolve that same fault.
pager_admission=kernel/compat/src/user/syscall/linux/mm_broker_ops/pager_admission.rs
rg -Fq 'in_pager_control_graph(target_pid, policy)' "$pager_admission" || {
    echo "anonymous mmap broker lost its pager self-deadlock exclusion" >&2
    exit 1
}
rg -Fq 'AnonymousAdmission::Eager(reason)' "$pager_admission" || {
    echo "pager control-graph exclusion is no longer settled as eager backing" >&2
    exit 1
}
rg -Fq 'const INPUT_INGESTION_WATCHDOG_MS: u64 = 25;' \
    kernel/compat/src/user/syscall/linux/input_broker_ops.rs || {
    echo "inputd wait broker lost its sub-credit-timeout lost-interrupt watchdog" >&2
    exit 1
}
rg -Fq 'const INPUT_RING_RECOVERY_KICK_RECORDS: u64 = 2;' \
    libs/driver-domain-host/src/lib.rs || {
    echo "DVM input ring lost its bounded lost-edge producer recovery kick" >&2
    exit 1
}
rg -Fq 'arm_sleep_waiter_until(task_id, watchdog_deadline)' \
    kernel/compat/src/user/syscall/linux/input_broker_ops.rs || {
    echo "inputd lost-interrupt watchdog is not part of the armed wait contract" >&2
    exit 1
}
rg -Fq 'write_current_user_slice(args.out_records_ptr, &records[..count])' \
    kernel/compat/src/user/syscall/linux/input_broker_ops.rs || {
    echo "input ingestion regressed to per-record user-copy validation" >&2
    exit 1
}
inputd_main=services/inputd/src/main/queue.rs
inputd_handoff=services/inputd/src/queue_handoff.rs
for witness in \
    'queue_handoff::QueueHandoff<InputQueue>' \
    'InputQueueGuard::new(queue.reader()' \
    'InputQueueGuard::new(queue.ingress()'; do
    rg -Fq "$witness" "$inputd_main" || {
        echo "inputd no longer uses the verified queue handoff: $witness" >&2
        exit 1
    }
done
# Check the implementation that the Loom/Shuttle witnesses now import.
for witness in \
    'ingestion_waiting: Mutex<bool>' \
    'changed: Condvar' \
    'self.changed.wait(waiting)' \
    'if !*self.ingestion_waiting.lock().ok()?' \
    '*self.ingestion_waiting.lock().ok()? = true;' \
    'self.changed.notify_all();'; do
    rg -Fq "$witness" "$inputd_handoff" || {
        echo "inputd lost its worker-first queue handoff: $witness" >&2
        exit 1
    }
done
rg -Uq 'difference_damage_into\(\s*[&]*\*atlas,' \
    services/uiserver/src/gpu_runtime.rs services/uiserver/src/gpu_runtime/*.rs || {
    echo "uiserver topology rebuild lost retained-atlas differential damage" >&2
    exit 1
}
loaderd_main=services/loaderd/src/main.rs
rg -Fq 'fn trace_line(message: &str)' "$loaderd_main" &&
    rg -Fq 'option_env!("RUSTOS_LOGGING_BOOT_TRACE_ENABLED") == Some("true")' \
        "$loaderd_main" || {
    echo "loaderd success-path tracing is no longer controlled by the boot-trace contract" >&2
    exit 1
}
for phase in \
    'loaderd: open done' \
    'loaderd: validate done' \
    'loaderd: prepare begin' \
    'loaderd: commit begin'; do
    rg -Fq "trace_line(&format!(\"$phase" "$loaderd_main" || {
        echo "loaderd synchronous debug output regained a boot hot-path phase: $phase" >&2
        exit 1
    }
done
# Streaming snapshots poll repeatedly; progress output must stay rate bounded
# instead of printing once per Pending reply.
snapshot_client=services/loaderd/src/snapshot_client.rs
rg -Uq 'if completed >= self\.next_report \{\s*debug_line\(&format!\("loaderd: snapshot progress' \
    "$snapshot_client" &&
    rg -Fq 'self.next_report += 64 * 1024 * 1024;' "$snapshot_client" || {
    echo "loaderd snapshot progress output is no longer rate bounded" >&2
    exit 1
}
rg -Fq 'reply_failure_diagnostic_due(reply_failures)' services/vfsd/src/main.rs || {
    echo "vfsd reply cancellation diagnostics are no longer rate bounded" >&2
    exit 1
}
rg -Fq 'reply_failure_diagnostics_are_first_then_exponentially_rate_limited' \
    services/vfsd/src/lib.rs services/vfsd/src/policy_helpers.rs || {
    echo "vfsd reply diagnostic rate bound lost its executable witness" >&2
    exit 1
}
rg -Fq 'const LOCAL_MEMFD_IO_CHUNK_BYTES: usize = 64 * 1024;' \
    kernel/compat/src/user/syscall/linux/service_ops/local_memfd_io.rs || {
    echo "local memfd I/O regained sub-page lock and reschedule amplification" >&2
    exit 1
}
if rg -Fq 'let mut chunk = [0_u8; 256];' \
    kernel/compat/src/user/syscall/linux/service_ops/local_memfd_io.rs \
    kernel/compat/src/user/syscall/linux/service_ops/vfs_socket.rs; then
    echo "local memfd write regained its 256-byte scheduler amplification loop" >&2
    exit 1
fi
rg -Fq 'static SYNC_HANDOFFS: [nucleus_core::util::cache_padded::CachePadded<SyncHandoffLock>; MAX_TRACKED_CPUS]' \
    kernel/ps/src/multitask/scheduler/sync_handoff.rs || {
    echo "synchronous IPC peers no longer have complete bounded FIFO custody" >&2
    exit 1
}
# The original legacy dispatch body is deleted. Audit the ACTUAL independent
# priority/fair/Direct path, including incomplete-prefix refusal and generation
# retention; a stale source string in Scheduler is no longer evidence.
python3 formal/check-dispatch-source-contracts.py
if [ "$(rg -c '(complete_ipc_reply_wake_handoff_with_custody|publish_ipc_reply|recv_with_sender_blocking_prepared_after_fast_reply)\(' \
    kernel/compat/src/user/syscall/linux/{ipc_ops/reply_and_handles.rs,ipc_reply_recv.rs} | \
    awk -F: '{ total += $2 } END { print total + 0 }')" -ne 3 ]; then
    echo "one terminal IPC reply ABI bypasses the combined scheduling-context return/donation/wake handoff" >&2
    exit 1
fi
# Cold enqueue passes the exact endpoint AND receiver to the original owner
# producer, not the deleted global fused transaction. Its single typed pending
# phase admits funding before wake and retains physical loans through optional
# FIFO urgency; full FIFO may refuse a hint, never undo successful receiver wake.
# Sender wait remains a later wait_for_reply transaction.
rg -Fq 'commit_ipc_call_handoff(' \
    kernel/compat/src/user/syscall/linux/ipc_ops.rs kernel/compat/src/user/syscall/linux/ipc_ops/queued_call.rs || {
    echo "IPC call enqueue bypasses exact receiver handoff custody" >&2
    exit 1
}
rg -Uq 'commit_ipc_call_handoff\([[:space:]]*endpoint\.raw\(\),[[:space:]]*reply\.raw\(\),[[:space:]]*task_id,[[:space:]]*receiver_task_id,' \
    kernel/compat/src/user/syscall/linux/ipc_ops.rs kernel/compat/src/user/syscall/linux/ipc_ops/queued_call.rs || {
    echo "IPC call enqueue no longer commits handoff for the exact receiver task" >&2
    exit 1
}
rg -Fq 'super::scheduler::ipc_publication::call_before_arm(' \
    kernel/ps/src/multitask/current.rs || {
    echo "cold IPC adapter bypasses original Current/typed receiver producer" >&2
    exit 1
}
for original in 'receive_call(receiver, endpoint,' 'binding.original_pin()' \
    'sync_handoff::publish_original(target,' 'binding.slot(), binding.id()' \
    'drop(loans)' 'drop(sender)'; do
    rg -Fq "$original" kernel/ps/src/multitask/scheduler/ipc_publication.rs || {
        echo "cold IPC producer lost original funding/receiver/FIFO custody: $original" >&2
        exit 1
    }
done
if rg -Fq 'fn commit_ipc_call_handoff(' kernel/ps/src/multitask/scheduler.rs; then
    echo "deleted legacy fused IPC authority regained" >&2
    exit 1
fi
rg -Fq 'set_next_process_pick_hint(receiver_process_id)' \
    kernel/compat/src/user/syscall/linux/ipc_ops.rs kernel/compat/src/user/syscall/linux/ipc_ops/queued_call.rs || {
    echo "process-owned IPC call enqueue bypasses runnable receiver custody" >&2
    exit 1
}
rg -Fq 'synchronous_ipc_handoff_is_fifo_deduplicated_and_fairness_bounded' \
    kernel/ps/src/multitask/scheduler/synchronous_handoff_tests.rs || {
    echo "synchronous IPC handoff lost its executable fairness witness" >&2
    exit 1
}
scheduler_profile=kernel/ps/src/multitask/scheduler/runtime_profile.rs
scheduler_profile_owner=kernel/ps/src/multitask/scheduler/runtime_profile/owner.rs
scheduler_profile_report=kernel/ps/src/multitask/scheduler/runtime_profile/report.rs
rg -Fq 'const PROFILE_TOP_TASKS: usize = 4;' "$scheduler_profile" \
    && rg -Fq 'let window = owner::take(now, period)?;' "$scheduler_profile" \
    && rg -Fq 'observe_original_current(turn);' "$scheduler_profile" \
    && rg -Fq 'window: &owner::Counters' "$scheduler_profile_report" \
    && rg -Fq 'report.top[index..].rotate_right(1);' "$scheduler_profile_report" \
    && rg -Fq 'fn clear_window(&mut self)' "$scheduler_profile_owner" \
    && rg -Fq 'cell.with(|row| row.drain_into(counters));' "$scheduler_profile_owner" \
    && rg -Fq 'self.phase_lifetime_ns = phase_lifetime_ns;' "$scheduler_profile_owner" \
    && rg -Fq 'kernel-scheduler-entry' "$scheduler_profile" \
    && rg -Fq 'runtime_profile_is_windowed_ranked_and_destructive' "$scheduler_profile" || {
        echo "scheduler runtime attribution lost its bounded destructive snapshot" >&2
        exit 1
    }
if [[ "$(rg -Fc 'publish_scheduler_runtime_profile(runtime_profile);' kernel/ps/src/multitask/irq.rs)" -ne 5 ]] \
    || ! rg -Fq 'ps_api::drain_scheduler_runtime_profile();' kernel/executive/src/boot.rs \
    || ! rg -Fq 'pending_runtime_profile_is_single_slot_release_acquire_custody' "$scheduler_profile"; then
    echo "scheduler runtime attribution left its IRQ-to-housekeeping custody path" >&2
    exit 1
fi
rg -Uq 'let gpu_compositor = Some\(GpuCompositorRuntime::new\([\s\S]{0,900}diag_line\("uiserver: init open_input begin"\)' \
    services/uiserver/src/app/bootstrap.rs || {
    echo "mandatory GPU initialization no longer overlaps serial input/console/surface startup" >&2
    exit 1
}
irq_entry_count="$(rg -Fc 'runtime_profile::record_entry(' kernel/ps/src/multitask/irq.rs || true)"
if [[ "${irq_entry_count:-0}" -ne 5 ]] \
    || ! rg -Fq 'runtime_profile_entry_causes_are_exact_and_destructive' "$scheduler_profile"; then
    echo "scheduler entry-cause attribution is incomplete or lacks a destructive witness" >&2
    exit 1
fi
reply_recv_kernel=kernel/compat/src/user/syscall/linux/ipc_reply_recv.rs
rg -Fq 'SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER' \
    kernel/compat/src/user/syscall/linux/ipc_ops.rs || {
    echo "fused reply-receive syscall left compat dispatch" >&2
    exit 1
}
for witness in \
    'ipc_reply_recv_shape_valid(&args)' \
    'authorize_endpoint_receiver_for_process(' \
    'with_retained_user_access(' \
    'complete_endpoint_reply_payload_for_process_with_custody(' \
    'recv_with_sender_blocking_prepared_after_fast_reply(' \
    'IPC_REPLY_RECV_COMMITTED_ERROR_BASE + errno'; do
    rg -Fq "$witness" "$reply_recv_kernel" || {
        echo "fused reply-receive lost phase or custody witness: $witness" >&2
        exit 1
    }
done
rg -Uq 'authorize_endpoint_receiver_for_process\([\s\S]{0,3600}copy_payload_from_user\([\s\S]{0,3600}complete_endpoint_reply_payload_for_process_with_custody\([\s\S]{0,2600}finish_committed_reply_receive\(' \
    "$reply_recv_kernel" \
    && rg -Uq 'fn finish_committed_reply_receive\([\s\S]{0,1200}recv_with_sender_blocking_prepared_after_fast_reply\(' \
    "$reply_recv_kernel" || {
    echo "fused reply-receive no longer preflights before reply commit and receive" >&2
    exit 1
}
rg -Fq 'pub unsafe fn reply_recv_with_sender(' libs/rustos-svc-runtime/src/ipc.rs \
    && rg -Fq 'pub fn reply_recv_committed_errno(result: i64)' \
        libs/rustos-svc-runtime/src/ipc.rs \
    && rg -Fq 'reply_recv_input_request(' services/inputd/src/service_loop.rs \
    && rg -Fq 'let response = malformed_input_response();' services/inputd/src/service_loop.rs || {
    echo "inputd or service runtime bypasses fused reply-receive phase handling" >&2
    exit 1
}

# A milestone is rendered to the debug port, which is a VM exit per byte under
# KVM, and its emitter drains whatever deferred records are parked first. The
# scheduler's runtime accounting used to do that inside the global guard, which
# put an unbounded host cost inside the kernel's most serializing critical
# section: measured at 5.9-27 microseconds per dispatch and 59% of the guard's
# hold total. The event is latched and rendered by the profile drain instead,
# which already runs outside every tracked lock.
# See `rustos_user_abi::performance::SCHEDULER_GUARD_MAX_DEBUG_SINK_RECORDS`.
accounting_body="$(sed -n '/fn account(/,/fn validate(/p' kernel/ps/src/multitask/scheduler/current_return.rs)"
if rg -Fq 'record_milestone' <<<"$accounting_body"; then
    echo 'scheduler runtime accounting renders a debug-sink record inside the global guard' >&2
    exit 1
fi
if ! rg -Fq 'scheduling_context::latch_budget_exhaustion(' <<<"$accounting_body"; then
    echo 'scheduler budget exhaustion no longer latches its marker for the out-of-guard drain' >&2
    exit 1
fi
for witness in \
    'pub(super) fn latch_budget_exhaustion(' \
    'pub(super) fn take_latched_budget_exhaustion(' ; do
    rg -Fq "$witness" kernel/ps/src/multitask/scheduler/scheduling_context.rs || {
        echo "scheduler budget exhaustion latch witness missing: $witness" >&2
        exit 1
    }
done
rg -Fq 'super::scheduling_context::take_latched_budget_exhaustion()' \
    kernel/ps/src/multitask/scheduler/runtime_profile.rs || {
    echo 'latched budget exhaustion is never rendered outside the scheduler guard' >&2
    exit 1
}

# Which tracked lock class a workload pays for is a measurement, not a reading
# of the call graph. The per-class census is what found the global process
# table under the synchronous IPC path, ahead of the endpoint, the reply
# object, and the scheduler catalog. It is emitted from the profile drain
# because rendering a milestone takes the debug sink.
rg -Fq 'pub fn take_class_census()' kernel/nucleus-core/src/util/lockdep/work_budget.rs || {
    echo 'per-class tracked-lock census is missing' >&2
    exit 1
}
rg -Fq 'nucleus_core::util::lockdep::work_budget::take_class_census()' \
    kernel/ps/src/multitask/scheduler/runtime_profile.rs \
    kernel/ps/src/multitask/scheduler/runtime_profile || {
    echo 'per-class tracked-lock census is not drained outside the scheduler guard' >&2
    exit 1
}
runtime_profile_drain_body="$(
    sed -n '/^pub fn drain_scheduler_runtime_profile(/,/^}/p' \
        kernel/ps/src/multitask/scheduler/runtime_profile.rs
)"
if ! grep -Fq '#[cfg(rustos_lock_phase_profile)]' <<<"$runtime_profile_drain_body" \
    || ! grep -Fq 'lock_census::drain_class_and_site_census();' <<<"$runtime_profile_drain_body"; then
    echo 'ranked lock census rendering must remain restricted to diagnostic lock-profile builds' >&2
    exit 1
fi

# Shipping lock-cost ceilings remain executable, but a class with no live
# budget must not pay the diagnostic census write on every acquisition. The
# const-generic entry lets LLVM erase the counter path for every unregistered
# class; profile builds still charge all classes, and `declare` rejects a
# shipping budget whose class was not explicitly registered.
for witness in \
    'const SHIPPING_BUDGET_CLASS_MASK: u64 = 1_u64 << (LockClass::ProcessState as u8);' \
    'pub(crate) fn charge_acquire_for_class<const CLASS: u8>(cpu: usize)' \
    '#[cfg(rustos_lock_phase_profile)]' \
    'if is_shipping_budget_class(CLASS)' \
    'activate_budget(cpu, class_index);' \
    'deactivate_budget(self.active_cpu, self.class_index);' \
    'lock budget class is not registered for shipping counters' ; do
    rg -Fq "$witness" kernel/nucleus-core/src/util/lockdep/work_budget.rs || {
        echo "shipping lock-budget gate witness missing: $witness" >&2
        exit 1
    }
done
rg -Fq 'work_budget::charge_acquire_for_class::<CLASS>(acquire_cpu);' \
    kernel/nucleus-core/src/util/lockdep.rs || {
    echo 'const-generic tracked-lock acquisition no longer routes through the shipping budget gate' >&2
    exit 1
}

# Pin + saved-header reader admission is one resource leaf, with a real counted
# host witness. The owned guard must not reacquire the leaf on release/transfer.
for witness in \
    'FRAME_READ_MAX_RESOURCE_ACQUISITIONS: u32 = 1' \
    'unsafe fn pin_and_acquire(' \
    'cell.pin_locked(resources, task_id, view)' \
    'impl Drop for ReaderRegistration' \
    'fn owned_reader_uses_one_leaf_and_release_or_pin_transfer_use_none()' ; do
    rg -Fq "$witness" libs/rustos-user-abi/src/performance.rs \
        kernel/ps/src/multitask/scheduler/stack_resources/frame_readers.rs \
        kernel/ps/src/multitask/scheduler/stack_resources/frame_readers/tests.rs || {
        echo "combined frame-reader resource budget witness missing: $witness" >&2
        exit 1
    }
done

# Captured wait custody keeps its original UID/backing; accessor effects must
# not reopen Resources53. Selected frame consumption likewise keeps one reader.
for witness in \
    'CURRENT_WAIT_MAX_RESOURCE_REACQUISITIONS: u32 = 0' \
    'OUTGOING_IMAGE_MAX_RESOURCE_ACQUISITIONS: u32 = 1' \
    'fn actual_post_producer_image_uses_one_leaf_through_validation_and_architecture_reuse()' \
    'fn actual_current_wait_reuses_original_custody_without_resource_reacquisition()' \
    'fn actual_selection_consumes_same_guard_with_one_resource_admission()' \
    'fn actual_selection_promotes_only_its_own_reader_after_final_owner_cas()' ; do
    rg -Fq "$witness" libs/rustos-user-abi/src/performance.rs \
        kernel/ps/src/multitask/scheduler/current_wait/tests.rs \
        kernel/ps/src/multitask/scheduler/current_return/tests.rs \
        kernel/ps/src/multitask/scheduler/dispatch_claim/tests.rs || {
        echo "original custody acquisition budget witness missing: $witness" >&2
        exit 1
    }
done

# Detailed reply polling needs the endpoint-message lock before the reply lock.
# The published message id is only a lock-order hint: insertion publishes it,
# while the nested reply-slot access remains the authority for both generation
# and message-id validity. The exact host counter pins pending polls to one
# reply-slot acquisition instead of the former preliminary lookup plus check.
for witness in \
    'static REPLY_MIRROR: ReplyMirror<MAX_REPLY_OBJECTS>' \
    'fn insert_reply_object(reply_object: ReplyObject)' \
    'self.message_ids[index].store(message_id, Ordering::Release);' \
    'published_reply_message_id(reply.raw()).ok_or(IpcError::InvalidHandle)?' \
    'if reply_object.message_id != message_id || reply_object.consumed {' \
    'fn pending_detailed_response_takes_one_reply_lock()' ; do
    rg -Fq "$witness" kernel/ipc-runtime/src/ipc/mod.rs \
        kernel/ipc-runtime/src/ipc/endpoint_reply.rs \
        kernel/ipc-runtime/src/ipc/endpoint_receive.rs \
        kernel/ipc-runtime/src/ipc/fast_call.rs \
        kernel/ipc-runtime/src/ipc/reply_publication.rs \
        kernel/ipc-runtime/src/ipc/reply_mirror.rs \
        kernel/ipc-runtime/src/ipc/tests/reply_publication_tests.rs || {
        echo "published reply message-id performance witness missing: $witness" >&2
        exit 1
    }
done

# Own-process access keeps the zero process-table acquisition ceiling, but its
# physical lifetime is now an exact atomic allocation pin, not task membership.
# Pin before pointer capture; cached state-lock allocation survives retirement.
# MM generation/visibility checks still reject an exec-stale mapping.
for witness in \
    'pub(in crate::multitask) fn own_process_ref(' \
    'retain_pinned_process(handle, Some(process_id))' \
    'let allocation = super::pin_owner::pin(handle)?;' \
    'let state = published_process_state(handle)?;' \
    '_allocation: allocation,' \
    'ProcessRefPin::Counted(state) | ProcessRefPin::Pinned { state, .. } => {' \
    'if matches!(self.pin, ProcessRefPin::Counted(_)) {' ; do
    rg -Fq "$witness" kernel/ps/src/multitask/process_table/identity.rs || {
        echo "own-thread process pin witness missing: $witness" >&2
        exit 1
    }
done
for witness in \
    'pub const EXACT_PROCESS_IDENTITY_MAX_PROCESS_TABLE_ACQUISITIONS: u32 = 0;' \
    'published_live_process_identity(handle).or_else(|| locked_live_process_identity(handle))' \
    'fn exact_live_identity_validation_never_reenters_the_process_table()' \
    'fn missing_identity_publication_is_detected_and_falls_back_to_authority()' ; do
    rg -Fq "$witness" libs/rustos-user-abi/src/performance.rs \
        kernel/ps/src/multitask/process_table/identity.rs \
        kernel/ps/src/multitask/process_table/tests/identity_tests.rs || {
        echo "exact process identity performance witness missing: $witness" >&2
        exit 1
    }
done
rg -Fq 'process_table::own_process_ref(process_handle, process_id)' \
    kernel/ps/src/multitask/current.rs || {
    echo 'current-task address-space bind reopened the counted process retain' >&2
    exit 1
}

# The busiest tracked-lock acquisition site in the kernel was one global table
# lock plus a full slot walk to read one bool, asked several times per
# synchronous IPC syscall. The live answer must come from publication alone,
# and only the live direction may -- publication cannot tell an exiting process
# from a mid-exec one or an unknown PID, so serving a negative answer from it
# would make the accelerator a second lifecycle authority.
for witness in \
    'pub const LIVE_PROCESS_EXIT_QUERY_MAX_PROCESS_TABLE_ACQUISITIONS: u32 = 0;' \
    'if identity::published_process_is_live_by_pid(process_id) {' \
    'pub(super) fn published_process_is_live_by_pid(process_id: u64) -> bool {' \
    'fn a_live_process_exit_query_never_enters_the_table_and_exiting_still_reaches_authority()' ; do
    rg -Fq "$witness" libs/rustos-user-abi/src/performance.rs \
        kernel/ps/src/multitask/process_table.rs \
        kernel/ps/src/multitask/process_table/lifecycle.rs \
        kernel/ps/src/multitask/process_table/termination.rs \
        kernel/ps/src/multitask/process_table/identity.rs \
        kernel/ps/src/multitask/process_table/tests/identity_tests.rs || {
        echo "live process exit query performance witness missing: $witness" >&2
        exit 1
    }
done

# The wait clock must start at the first failed attempt. Reading it before the
# first attempt charged every uncontended acquisition -- nearly all of them, and
# what the IPC round trip is made of -- for a timestamp it never reads.
rg -Fq 'let mut wait_start_tsc = 0_u64;' \
    kernel/nucleus-core/src/util/lockdep.rs || {
    echo 'tracked spin acquire reopened an unconditional wait timestamp' >&2
    exit 1
}

printf 'performance contract source checks passed\n'
