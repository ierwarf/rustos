//! The rootd/initd shared declarative service roster.
//!
//! Names and paths select only a policy record, never kernel authority.
//! The actual sender has to be proven against the current Job/lease graph
//! before a descriptor, route or service endpoint can be delivered.
//!
//! Service IDs are stable public ABI IDs; rootd preflight cross-checks this
//! catalog against the kernel's versioned service namespace at boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Service {
    pub id: u64,
    pub parent_id: u64,
    pub exec: &'static str,
    pub critical: bool,
    pub bootstrap: bool,
}

pub const ROOT_SERVICE_ID: u64 = 10;
pub const INIT_SERVICE_ID: u64 = 15;

/// Historical IPC_SERVICE_SESSIOND number; the live endpoint is runtimed's.
pub const SESSION_RUNTIME_SERVICE_ID: u64 = 11;

macro_rules! service_exec_paths {
    ($($name:ident => $path:literal),+ $(,)?) => {
        pub mod exec { $(pub const $name: &str = $path;)+ }
        pub mod exec_nul { $(pub const $name: &[u8] = concat!($path, "\0").as_bytes();)+ }
    };
}

// Manifests need plain text and boot syscalls need NUL termination. Both
// representations come from one spelling in this catalog.
service_exec_paths! {
    SYSCALLD => "services/syscalld/syscalld.elf",
    VFSD => "services/vfsd/vfsd.elf",
    LOADERD => "services/loaderd/loaderd.elf",
    PROCD => "services/procd/procd.elf",
    PAGERD => "services/pagerd/pagerd.elf",
    INITD => "services/initd/initd.elf",
    NETD => "services/netd/netd.elf",
    DEVMGRD => "services/devmgrd/devmgrd.elf",
    INPUTD => "services/inputd/inputd.elf",
    STORAGED => "services/storaged/storaged.elf",
    RUNTIMED => "services/runtimed/runtimed.elf",
    UISERVER => "services/uiserver/uiserver.elf",
}

// Only one declaration of the supervisor-parent edges and executable names.
// Non-boot descendants must be parent-before-child in this slice.
pub const SERVICES: [Service; 12] = [
    Service { id: 1, parent_id: ROOT_SERVICE_ID, exec: exec::SYSCALLD, critical: true, bootstrap: true },
    Service { id: 2, parent_id: ROOT_SERVICE_ID, exec: exec::VFSD, critical: true, bootstrap: true },
    Service { id: 6, parent_id: ROOT_SERVICE_ID, exec: exec::LOADERD, critical: true, bootstrap: true },
    Service { id: 9, parent_id: ROOT_SERVICE_ID, exec: exec::PROCD, critical: true, bootstrap: true },
    Service { id: 12, parent_id: ROOT_SERVICE_ID, exec: exec::PAGERD, critical: true, bootstrap: true },
    Service { id: 15, parent_id: ROOT_SERVICE_ID, exec: exec::INITD, critical: true, bootstrap: true },
    Service { id: 3, parent_id: INIT_SERVICE_ID, exec: exec::NETD, critical: false, bootstrap: false },
    Service { id: 4, parent_id: INIT_SERVICE_ID, exec: exec::DEVMGRD, critical: true, bootstrap: false },
    Service { id: 8, parent_id: INIT_SERVICE_ID, exec: exec::INPUTD, critical: true, bootstrap: false },
    Service { id: 7, parent_id: INIT_SERVICE_ID, exec: exec::STORAGED, critical: false, bootstrap: false },
    Service { id: SESSION_RUNTIME_SERVICE_ID, parent_id: INIT_SERVICE_ID, exec: exec::RUNTIMED, critical: true, bootstrap: false },
    Service { id: 14, parent_id: SESSION_RUNTIME_SERVICE_ID, exec: exec::UISERVER, critical: true, bootstrap: false },
];

pub fn by_id(id: u64) -> Option<Service> {
    SERVICES.iter().copied().find(|spec| spec.id == id)
}

pub fn by_exec(exec: &str) -> Option<Service> {
    SERVICES.iter().copied().find(|spec| spec.exec == exec)
}

pub fn initd_owned_id_for_exec(exec: &str) -> Option<u64> {
    by_exec(exec).filter(|spec| spec.parent_id == INIT_SERVICE_ID).map(|spec| spec.id)
}

pub fn initd_owned_exec_for_id(id: u64) -> Option<&'static str> {
    by_id(id).filter(|spec| spec.parent_id == INIT_SERVICE_ID).map(|spec| spec.exec)
}

pub fn service_parent(id: u64) -> Option<u64> {
    by_id(id).map(|spec| spec.parent_id)
}

pub fn validate() -> Result<(), ()> {
    for (i, node) in SERVICES.iter().enumerate() {
        if node.id == 0 || node.parent_id == node.id
            || !node.exec.starts_with("services/")
            || !node.exec.ends_with(".elf")
            || node.exec.contains("..")
            || SERVICES[..i].iter().any(|prev| prev.id == node.id || prev.exec == node.exec)
        {
            return Err(());
        }
        if !node.bootstrap
            && !SERVICES[..i].iter().any(|prev| prev.id == node.parent_id)
        {
            return Err(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn declarative_parent_edges_are_single_source_of_truth() {
        assert_eq!(validate(), Ok(()));
        assert_eq!(initd_owned_id_for_exec("services/netd/netd.elf"), Some(3));
        assert_eq!(initd_owned_exec_for_id(SESSION_RUNTIME_SERVICE_ID), Some(exec::RUNTIMED));
        assert_eq!(exec_nul::RUNTIMED.strip_suffix(&[0]), Some(exec::RUNTIMED.as_bytes()));
        assert_eq!(initd_owned_id_for_exec("services/uiserver/uiserver.elf"), None);
        assert_eq!(service_parent(14), Some(11));
        assert_eq!(SERVICES.len(), 12);
    }
}
