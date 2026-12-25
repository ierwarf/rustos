//! Small exact-key cache for the immutable boot image's INFO broker only.
//! It never describes a mounted volume, namespace admission, or a live handle.

use alloc::string::String;
use rustos_user_abi::syscall::EARLY_SYSTEM_BROKER_PATH_CAPACITY;
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

const SLOTS: usize = 128;

struct Entry {
    path: String,
    len: Option<u64>,
}

pub struct EarlyInfoCache {
    slots: Mutex<[Option<Entry>; SLOTS]>,
}

impl EarlyInfoCache {
    pub const fn new() -> Self {
        Self {
            slots: Mutex::new([const { None }; SLOTS]),
        }
    }

    pub fn get_or_query(
        &self,
        path: &str,
        query: impl FnOnce() -> Result<Option<u64>, i32>,
    ) -> Result<Option<u64>, i32> {
        if path.is_empty()
            || path.len() > EARLY_SYSTEM_BROKER_PATH_CAPACITY
            || path.as_bytes().contains(&0)
        {
            return query();
        }
        let index = slot(path);
        if let Some(entry) = &self.slots.lock()[index] {
            if entry.path == path {
                return Ok(entry.len);
            }
        }
        // Miss and digest checks may enter the kernel. Do not hold a cache
        // lock across the broker or allocator. Concurrent misses may replace
        // one another; every definitive answer describes the same boot image.
        let len = query()?;
        let mut key = String::new();
        if key.try_reserve_exact(path.len()).is_ok() {
            key.push_str(path);
            let old = self.slots.lock()[index].replace(Entry { path: key, len });
            drop(old);
        }
        Ok(len)
    }
}

impl Default for EarlyInfoCache {
    fn default() -> Self {
        Self::new()
    }
}

fn slot(path: &str) -> usize {
    // Hash chooses a slot only; paths are always compared byte for byte.
    (crate::path::path_inode_exact(path.as_bytes()) as usize) % SLOTS
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn caches_positive_and_definitive_absent_answers() {
        let cache = EarlyInfoCache::new();
        assert_eq!(cache.get_or_query("A", || Ok(Some(73))), Ok(Some(73)));
        assert_eq!(
            cache.get_or_query("A", || panic!("positive miss")),
            Ok(Some(73))
        );
        assert_eq!(cache.get_or_query("a", || Ok(None)), Ok(None));
        assert_eq!(
            cache.get_or_query("a", || panic!("negative miss")),
            Ok(None)
        );
    }

    #[test]
    fn collisions_and_broker_errors_do_not_change_meaning() {
        let cache = EarlyInfoCache::new();
        let a = "apps/first";
        let b = (0..1024)
            .map(|n| format!("apps/{n}"))
            .find(|b| slot(a) == slot(b))
            .unwrap();
        assert_eq!(cache.get_or_query(a, || Ok(Some(1))), Ok(Some(1)));
        assert_eq!(cache.get_or_query(&b, || Err(5)), Err(5));
        assert_eq!(
            cache.get_or_query(a, || panic!("error replaced entry")),
            Ok(Some(1))
        );
        assert_eq!(cache.get_or_query(&b, || Ok(None)), Ok(None));
        assert_eq!(cache.get_or_query(a, || Ok(Some(1))), Ok(Some(1)));
        assert_eq!(cache.get_or_query(&b, || Ok(None)), Ok(None));
    }
}
