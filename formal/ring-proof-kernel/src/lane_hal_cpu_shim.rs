// Admitted two-CPU topology boundary. ACPI parsing and hardware identity are
// outside this model; production registry validation is retained.
pub mod acpi {
    pub const MAX_SUPPORTED_CPUS: usize = 2;
    #[derive(Clone, Copy)]
    pub struct CpuDescriptor {
        pub logical_index: u8,
        pub firmware_uid: u32,
        pub apic_id: u32,
        pub uses_x2apic_id: bool,
    }
    #[derive(Clone, Copy)]
    pub struct CpuTopology(pub [CpuDescriptor; 2]);
    impl CpuTopology {
        pub fn cpu_count(self) -> usize { 2 }
        pub fn cpus(&self) -> &[CpuDescriptor] { &self.0 }
    }
    pub fn cpu_topology() -> Option<CpuTopology> { None }
}
// Startup functions compile but are not invoked by these models.
pub mod nucleus_core {
    pub mod util { pub mod lockdep {
        pub fn register_cpu_identity(_: u8, _: u32) {}
        pub fn finalize_cpu_identities(_: usize) {}
        pub fn hardware_apic_id() -> u32 { 0 }
    }}
}
