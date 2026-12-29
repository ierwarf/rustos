#![no_std]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use spin::Mutex;

/// Closed set of fault boundaries implemented by the current RustOS source.
///
/// Configuration admission and the guest runtime both reject unknown names so
/// a misspelled or retired rule cannot masquerade as exercised recovery.
pub const REGISTERED_FAULT_POINTS: &[&str] = &[
    "alloc.frame",
    "block.flush",
    "block.read",
    "block.write",
    "display.present",
    "display.provider.register",
    "handle.commit",
    "handle.reserve",
    "ipc.endpoint.enqueue",
    "ipc.endpoint.reply",
    "kernel.stack.guard_fault",
    "process.spawn",
    "rootd.memory.census",
    "waitset.register",
];

pub fn is_registered_fault_point(location: &str) -> bool {
    REGISTERED_FAULT_POINTS.contains(&location)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultRule {
    pub location: String,
    pub action: FaultAction,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FaultAction {
    Fail,
    Off,
    DropEvery(u32),
    FailAfter(u64),
    RatePermille(u16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParseFaultRuleError {
    Empty,
    MissingEquals,
    InvalidLocation,
    InvalidAction,
    InvalidNumber,
    RateOutOfRange,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InstallFaultRulesError {
    Parse(ParseFaultRuleError),
    UnknownLocation(String),
    DuplicateLocation(String),
    OutOfMemory,
}

impl fmt::Display for InstallFaultRulesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(error) => write!(f, "{error}"),
            Self::UnknownLocation(location) => {
                write!(f, "unknown fault location {location}")
            }
            Self::DuplicateLocation(location) => {
                write!(f, "duplicate fault location {location}")
            }
            Self::OutOfMemory => f.write_str("fault rule installation ran out of memory"),
        }
    }
}

impl fmt::Display for ParseFaultRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("fault rule is empty"),
            Self::MissingEquals => f.write_str("fault rule must be location=action"),
            Self::InvalidLocation => f.write_str("fault location contains an invalid character"),
            Self::InvalidAction => f.write_str("fault action is not supported"),
            Self::InvalidNumber => f.write_str("fault action number is invalid"),
            Self::RateOutOfRange => f.write_str("fault action rate must be in 0..=1000 permille"),
        }
    }
}

pub fn parse_rules(spec: &str) -> Result<Vec<FaultRule>, ParseFaultRuleError> {
    let mut rules = Vec::new();
    for item in spec.split([';', ',', '\n']) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        rules.push(parse_rule(trimmed)?);
    }
    Ok(rules)
}

pub fn parse_rule(spec: &str) -> Result<FaultRule, ParseFaultRuleError> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(ParseFaultRuleError::Empty);
    }
    let Some((location, action)) = spec.split_once('=') else {
        return Err(ParseFaultRuleError::MissingEquals);
    };
    let location = location.trim();
    let action = action.trim();
    if location.is_empty() || !location.bytes().all(is_location_byte) {
        return Err(ParseFaultRuleError::InvalidLocation);
    }
    Ok(FaultRule {
        location: location.to_string(),
        action: parse_action(action)?,
    })
}

fn parse_action(action: &str) -> Result<FaultAction, ParseFaultRuleError> {
    match action {
        "fail" => return Ok(FaultAction::Fail),
        "off" => return Ok(FaultAction::Off),
        _ => {}
    }
    if let Some(value) = action.strip_prefix("drop-every:") {
        let value = parse_u32(value)?;
        if value == 0 {
            return Err(ParseFaultRuleError::InvalidNumber);
        }
        return Ok(FaultAction::DropEvery(value));
    }
    if let Some(value) = action.strip_prefix("fail-after:") {
        return Ok(FaultAction::FailAfter(parse_u64(value)?));
    }
    if let Some(value) = action.strip_prefix("rate:") {
        let value = parse_u16(value)?;
        if value > 1000 {
            return Err(ParseFaultRuleError::RateOutOfRange);
        }
        return Ok(FaultAction::RatePermille(value));
    }
    Err(ParseFaultRuleError::InvalidAction)
}

fn is_location_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':' | b'/')
}

fn parse_u16(value: &str) -> Result<u16, ParseFaultRuleError> {
    value
        .parse::<u16>()
        .map_err(|_| ParseFaultRuleError::InvalidNumber)
}

fn parse_u32(value: &str) -> Result<u32, ParseFaultRuleError> {
    value
        .parse::<u32>()
        .map_err(|_| ParseFaultRuleError::InvalidNumber)
}

fn parse_u64(value: &str) -> Result<u64, ParseFaultRuleError> {
    value
        .parse::<u64>()
        .map_err(|_| ParseFaultRuleError::InvalidNumber)
}

const ACTION_NONE: u8 = 0;
const ACTION_FAIL: u8 = 1;
const ACTION_OFF: u8 = 2;
const ACTION_DROP_EVERY: u8 = 3;
const ACTION_FAIL_AFTER: u8 = 4;
const ACTION_RATE_PERMILLE: u8 = 5;

#[repr(C, align(64))]
struct FaultSlot {
    action: AtomicU8,
    param: AtomicU64,
    hits: AtomicU64,
    rng: AtomicU64,
}

impl FaultSlot {
    const fn empty() -> Self {
        Self {
            action: AtomicU8::new(ACTION_NONE),
            param: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            rng: AtomicU64::new(1),
        }
    }

    fn clear(&self) {
        self.action.store(ACTION_NONE, Ordering::Release);
    }

    fn install(&self, action: &FaultAction, seed: u64) {
        let (tag, param) = match *action {
            FaultAction::Fail => (ACTION_FAIL, 0),
            FaultAction::Off => (ACTION_OFF, 0),
            FaultAction::DropEvery(interval) => (ACTION_DROP_EVERY, u64::from(interval)),
            FaultAction::FailAfter(hits) => (ACTION_FAIL_AFTER, hits),
            FaultAction::RatePermille(rate) => (ACTION_RATE_PERMILLE, u64::from(rate)),
        };
        // Quiesce before updating parameters so lock-free readers never observe
        // a new tag paired with a previous campaign's param/hits/rng.
        self.action.store(ACTION_NONE, Ordering::Release);
        self.param.store(param, Ordering::Relaxed);
        self.hits.store(0, Ordering::Relaxed);
        self.rng.store(seed | 1, Ordering::Relaxed);
        self.action.store(tag, Ordering::Release);
    }

    fn next_should_fail(&self) -> bool {
        let tag = self.action.load(Ordering::Acquire);
        if tag == ACTION_NONE || tag == ACTION_OFF {
            return false;
        }
        let param = self.param.load(Ordering::Relaxed);
        let hits = self.hits.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        // Re-check tag after counting so a concurrent clear/replace suppresses
        // evaluating a stale parameter.
        if self.action.load(Ordering::Acquire) != tag {
            return false;
        }
        match tag {
            ACTION_FAIL => true,
            ACTION_DROP_EVERY => param != 0 && hits.is_multiple_of(param),
            ACTION_FAIL_AFTER => hits > param,
            ACTION_RATE_PERMILLE => {
                if param == 0 {
                    return false;
                }
                if param >= 1000 {
                    return true;
                }
                let sample = self.next_rng_lock_free();
                sample % 1000 < param
            }
            _ => false,
        }
    }

    fn next_rng_lock_free(&self) -> u64 {
        let mut cur = self.rng.load(Ordering::Relaxed);
        loop {
            let mut next = cur | 1;
            next = next_rng(&mut next);
            match self
                .rng
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return next,
                Err(observed) => cur = observed,
            }
        }
    }
}

fn fault_point_index(location: &str) -> Option<usize> {
    REGISTERED_FAULT_POINTS.binary_search(&location).ok()
}

static RUNTIME_ENABLED: AtomicBool = AtomicBool::new(false);
// Serializes install/clear writers only; `should_fail_slow` is completely
// lock-free so preempted or IF=0 callers (including TLB shootdown ACK paths)
// can never deadlock on fault injection.
static RUNTIME_WRITE_LOCK: Mutex<()> = Mutex::new(());
static RUNTIME_SLOTS: [FaultSlot; REGISTERED_FAULT_POINTS.len()] =
    [const { FaultSlot::empty() }; REGISTERED_FAULT_POINTS.len()];

/// Atomically replaces the process-local development fault campaign.
///
/// Each linked image gets its own rule engine. The kernel initializes its
/// instance from the QEMU-only transport, while a service may initialize its
/// own instance from an owner-controlled launch contract. Invalid or duplicate
/// rules leave the previous campaign untouched.
pub fn install_runtime_rules(spec: &str) -> Result<usize, InstallFaultRulesError> {
    let parsed = parse_rules(spec).map_err(InstallFaultRulesError::Parse)?;
    let mut indices = Vec::new();
    indices
        .try_reserve_exact(parsed.len())
        .map_err(|_| InstallFaultRulesError::OutOfMemory)?;
    for (index, rule) in parsed.iter().enumerate() {
        let Some(slot_index) = fault_point_index(rule.location.as_str()) else {
            return Err(InstallFaultRulesError::UnknownLocation(
                rule.location.clone(),
            ));
        };
        if parsed[..index]
            .iter()
            .any(|prior| prior.location == rule.location)
        {
            return Err(InstallFaultRulesError::DuplicateLocation(
                rule.location.clone(),
            ));
        }
        indices.push(slot_index);
    }
    let count = parsed.len();
    let _write = RUNTIME_WRITE_LOCK.lock();
    for (slot_index, slot) in RUNTIME_SLOTS.iter().enumerate() {
        if !indices.contains(&slot_index) {
            slot.clear();
        }
    }
    for (slot_index, rule) in indices.into_iter().zip(parsed.iter()) {
        RUNTIME_SLOTS[slot_index].install(&rule.action, seed_for_location(rule.location.as_bytes()));
    }
    RUNTIME_ENABLED.store(count != 0, Ordering::Release);
    Ok(count)
}

pub fn clear_runtime_rules() {
    let _write = RUNTIME_WRITE_LOCK.lock();
    RUNTIME_ENABLED.store(false, Ordering::Release);
    for slot in &RUNTIME_SLOTS {
        slot.clear();
    }
}

#[inline(always)]
pub fn runtime_rules_enabled() -> bool {
    RUNTIME_ENABLED.load(Ordering::Relaxed)
}

pub fn configured_runtime_rule_count() -> usize {
    RUNTIME_SLOTS
        .iter()
        .filter(|slot| slot.action.load(Ordering::Acquire) != ACTION_NONE)
        .count()
}

#[inline(always)]
pub fn should_fail(location: &str) -> bool {
    if !runtime_rules_enabled() {
        return false;
    }
    should_fail_slow(location)
}

#[cold]
#[inline(never)]
fn should_fail_slow(location: &str) -> bool {
    let Some(index) = fault_point_index(location) else {
        return false;
    };
    RUNTIME_SLOTS[index].next_should_fail()
}

fn seed_for_location(location: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in location {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash | 1
}

fn next_rng(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[cfg(test)]
mod tests {
    use super::{
        FaultAction, REGISTERED_FAULT_POINTS, clear_runtime_rules, configured_runtime_rule_count,
        install_runtime_rules, is_registered_fault_point, parse_rule, parse_rules, should_fail,
    };

    #[test]
    fn parses_fault_rule_actions() {
        assert_eq!(
            parse_rule("display.present=drop-every:20").unwrap().action,
            FaultAction::DropEvery(20)
        );
        assert_eq!(
            parse_rule("pci.config.read=fail-after:3").unwrap().action,
            FaultAction::FailAfter(3)
        );
        assert_eq!(
            parse_rule("alloc.page=rate:25").unwrap().action,
            FaultAction::RatePermille(25)
        );
        assert!(parse_rule("virtio.queue=unsupported-action").is_err());
    }

    #[test]
    fn parses_multiple_rules() {
        let rules = parse_rules("display.present=fail; pci.read=off\nvirtio.queue=rate:1")
            .expect("fault rules");
        assert_eq!(rules.len(), 3);
    }

    #[test]
    fn rejects_invalid_rules() {
        assert!(parse_rule("display present=fail").is_err());
        assert!(parse_rule("display.present=drop-every:0").is_err());
        assert!(parse_rule("display.present=rate:1001").is_err());
    }

    #[test]
    fn registered_fault_points_are_sorted_unique_and_closed() {
        assert!(
            REGISTERED_FAULT_POINTS
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
        assert!(is_registered_fault_point("block.flush"));
        assert!(!is_registered_fault_point("socket.send"));
        assert!(!is_registered_fault_point("virtio-gpu.control.submit"));
    }

    #[test]
    fn runtime_campaign_replacement_is_atomic_and_deterministic() {
        clear_runtime_rules();
        assert_eq!(
            install_runtime_rules("process.spawn=fail-after:1").unwrap(),
            1
        );
        assert!(!should_fail("process.spawn"));
        assert!(should_fail("process.spawn"));
        assert!(install_runtime_rules("process.spawn=fail;process.spawn=off").is_err());
        assert_eq!(configured_runtime_rule_count(), 1);
        assert!(should_fail("process.spawn"));
        clear_runtime_rules();
        assert_eq!(configured_runtime_rule_count(), 0);
        assert!(!should_fail("process.spawn"));
    }
}
