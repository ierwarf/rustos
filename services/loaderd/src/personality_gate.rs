//! Checks the kernel-held `rootd`-installed service policy to verify this
//! loader incarnation may launch an image of the given personality.
//!
//! The format of the validated image decides the personality (ELF -> Linux,
//! PE -> Windows); `rootd` installs exact-incarnation personality grants once
//! at boot via `SYS_RUSTOS_SERVICE_POLICY`, and `loaderd` queries that table
//! directly instead of paying a per-spawn IPC round trip to `rootd`. A refusal
//! or unbound caller fails closed.
use rustos_component_model::personality::Personality;
use rustos_user_abi::deadline::AbsoluteDeadline;
use rustos_user_abi::syscall::{
    RustosServicePolicyArgs, PROC_BROKER_FORMAT_ELF64, PROC_BROKER_FORMAT_PE64,
    SERVICE_PERSONALITY_LINUX, SERVICE_PERSONALITY_WINDOWS, SERVICE_POLICY_ABI_VERSION,
    SERVICE_POLICY_OP_CHECK_PERSONALITY, SYS_RUSTOS_SERVICE_POLICY,
};

const EACCES: i32 = 13;
const EINVAL: i32 = 22;
const ETIMEDOUT: i32 = 110;
const SYS_GETPID: u64 = 39;

pub fn personality_for_format(format: u16) -> Option<Personality> {
    match format {
        PROC_BROKER_FORMAT_ELF64 => Some(Personality::Linux),
        PROC_BROKER_FORMAT_PE64 => Some(Personality::Windows),
        _ => None,
    }
}

pub fn wire_personality(personality: Personality) -> Result<u8, i32> {
    match personality {
        Personality::Linux => Ok(SERVICE_PERSONALITY_LINUX),
        Personality::Windows => Ok(SERVICE_PERSONALITY_WINDOWS),
        Personality::Native => Err(EACCES),
    }
}

/// Fail closed unless the kernel-held `rootd`-installed service policy grants
/// this loader incarnation and personality before the launch lease ended.
/// Uses `SYS_RUSTOS_SERVICE_POLICY` (`SERVICE_POLICY_OP_CHECK_PERSONALITY`)
/// directly instead of paying a per-spawn `loaderd -> rootd` IPC round trip.
pub fn authorize_launch(format: u16, deadline: AbsoluteDeadline) -> Result<(), i32> {
    use rustos_svc_runtime::syscall::monotonic_nanos;

    let personality = personality_for_format(format).ok_or(EINVAL)?;
    if deadline.remaining_ns(monotonic_nanos()).is_none() {
        return Err(ETIMEDOUT);
    }
    let pid = unsafe { rustos_svc_runtime::syscall::syscall0(SYS_GETPID) };
    if pid <= 0 {
        return Err(EINVAL);
    }
    let wire = wire_personality(personality)?;
    let args = RustosServicePolicyArgs {
        abi_version: SERVICE_POLICY_ABI_VERSION,
        op: SERVICE_POLICY_OP_CHECK_PERSONALITY,
        principal_pid: pid as u64,
        principal_service: u64::from(wire),
        ..RustosServicePolicyArgs::default()
    };
    let status = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_SERVICE_POLICY,
            (&args as *const RustosServicePolicyArgs) as u64,
        )
    };
    if status < 0 {
        Err((-status) as i32)
    } else if deadline.remaining_ns(monotonic_nanos()).is_none() {
        Err(ETIMEDOUT)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_image_format_decides_the_personality() {
        assert_eq!(personality_for_format(PROC_BROKER_FORMAT_ELF64), Some(Personality::Linux));
        assert_eq!(personality_for_format(PROC_BROKER_FORMAT_PE64), Some(Personality::Windows));
        assert_eq!(personality_for_format(0), None);
        assert_eq!(personality_for_format(99), None);
    }

    #[test]
    fn native_personality_is_refused_for_loader_launches() {
        assert_eq!(wire_personality(Personality::Linux), Ok(SERVICE_PERSONALITY_LINUX));
        assert_eq!(wire_personality(Personality::Windows), Ok(SERVICE_PERSONALITY_WINDOWS));
        assert_eq!(wire_personality(Personality::Native), Err(EACCES));
    }
}
