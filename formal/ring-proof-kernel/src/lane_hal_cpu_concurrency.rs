//! Models the actual registry with two admitted CPU descriptors. Hardware GDT,
//! trampoline, and interrupt entry are not executed by these schedulers.
macro_rules! cpu_registry_model {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_hal_cpu::$variant::{acpi::{CpuDescriptor, CpuTopology}, hal_cpu_registry::{CpuLifecycleRegistry, CpuLifecycleState}};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn cpu_registry_publication_and_generation() {
                $run(|| {
                    let registry = Arc::new(CpuLifecycleRegistry::new());
                    let writer = registry.clone();
                    let publisher = thread::spawn(move || {
                        writer.publish_discovered(CpuTopology([
                            CpuDescriptor { logical_index: 0, firmware_uid: 7, apic_id: 3, uses_x2apic_id: false },
                            CpuDescriptor { logical_index: 1, firmware_uid: 42, apic_id: 0x1234, uses_x2apic_id: true },
                        ]));
                        writer.transition(1, 1, CpuLifecycleState::Starting);
                        writer.transition(1, 1, CpuLifecycleState::Failed);
                    });
                    let reader = registry.clone();
                    let observer = thread::spawn(move || {
                        if let Some(cpu) = reader.snapshot(1) {
                            assert_eq!((cpu.firmware_uid, cpu.apic_id, cpu.uses_x2apic_id, cpu.generation), (42, 0x1234, true, 1));
                            assert!(matches!(cpu.state, CpuLifecycleState::Discovered | CpuLifecycleState::Starting | CpuLifecycleState::Failed));
                            assert_eq!(reader.cpu_count(), 2);
                        }
                    });
                    publisher.join().unwrap();
                    observer.join().unwrap();
                    assert_eq!(registry.snapshot(1).unwrap().state, CpuLifecycleState::Failed);
                });
            }
        }
    };
}
cpu_registry_model!(loom_model, lv, loom, crate::ring3_concurrency::loom_run);
cpu_registry_model!(shuttle_model, sv, shuttle, crate::ring3_concurrency::shuttle_run);

// The lifecycle state is the synchronization edge for CPU-local setup, not
// merely the registry's boot-time publication. Loom tracks the non-atomic
// payload and detects a missing happens-before edge.
#[test]
fn cpu_online_parked_publishes_cpu_local_payload_loom() {
    use crate::lane_hal_cpu::lv::{acpi::{CpuDescriptor, CpuTopology}, hal_cpu_registry::{CpuLifecycleRegistry, CpuLifecycleState}};
    use loom::{cell::UnsafeCell, sync::Arc, thread};
    struct Payload(UnsafeCell<u32>);
    unsafe impl Sync for Payload {}
    crate::ring3_concurrency::loom_run(|| {
        let registry = Arc::new(CpuLifecycleRegistry::new());
        registry.publish_discovered(CpuTopology([
            CpuDescriptor { logical_index: 0, firmware_uid: 7, apic_id: 3, uses_x2apic_id: false },
            CpuDescriptor { logical_index: 1, firmware_uid: 42, apic_id: 0x1234, uses_x2apic_id: true },
        ]));
        registry.transition(1, 1, CpuLifecycleState::Starting);
        let payload = Arc::new(Payload(UnsafeCell::new(0)));
        let producer_registry = registry.clone();
        let producer_payload = payload.clone();
        let producer = thread::spawn(move || {
            producer_payload.0.with_mut(|p| unsafe { *p = 17 });
            producer_registry.transition(1, 1, CpuLifecycleState::OnlineParked);
        });
        let observer = thread::spawn(move || {
            if registry.snapshot(1).unwrap().state == CpuLifecycleState::OnlineParked {
                payload.0.with(|p| assert_eq!(unsafe { *p }, 17));
            }
        });
        producer.join().unwrap();
        observer.join().unwrap();
    });
}
