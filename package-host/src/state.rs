//! Where an install's `state` lives: a few small values by key, `limit`
//! octets in all, each for `ttl` seconds or until replaced (`ttl` 0). A
//! service keeps it in its own store; tests and `pulzr-package-host test` in
//! memory.

use crate::Clock;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

pub trait StateStore: Send + Sync {
    /// The value, or None.
    fn get(&self, install: &str, key: &[u8]) -> Option<Vec<u8>>;
    /// Stores `value` (None deletes). False, storing nothing, when the
    /// install would hold more than `limit` octets of keys and values.
    fn set(&self, install: &str, key: &[u8], value: Option<&[u8]>, limit: usize, ttl: u64) -> bool;
    /// Octets the install holds now, keys and values.
    fn size(&self, install: &str) -> usize;
}

type Values = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Default)]
struct Inner {
    values: HashMap<String, Values>,
    expires: HashMap<(String, Vec<u8>), f64>,
}

impl Inner {
    fn live(&mut self, install: &str, now: f64) -> Values {
        let Some(mine) = self.values.get_mut(install) else {
            return Values::new();
        };
        let dead: Vec<Vec<u8>> = mine
            .keys()
            .filter(|k| {
                self.expires
                    .get(&(install.to_string(), (*k).clone()))
                    .is_some_and(|t| *t <= now)
            })
            .cloned()
            .collect();
        for k in dead {
            mine.remove(&k);
            self.expires.remove(&(install.to_string(), k));
        }
        mine.clone()
    }
}

pub struct MemoryState {
    clock: Clock,
    inner: Mutex<Inner>,
}

impl MemoryState {
    pub fn new(clock: Clock) -> Self {
        MemoryState {
            clock,
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn system() -> Self {
        Self::new(crate::system_clock())
    }

    /// Every install's values as they are held (expired ones included until
    /// next read), for tests.
    pub fn values(&self) -> HashMap<String, Values> {
        self.inner.lock().unwrap().values.clone()
    }
}

impl Default for MemoryState {
    fn default() -> Self {
        Self::system()
    }
}

fn octets(v: &Values) -> usize {
    v.iter().map(|(k, x)| k.len() + x.len()).sum()
}

impl StateStore for MemoryState {
    fn get(&self, install: &str, key: &[u8]) -> Option<Vec<u8>> {
        let now = (self.clock)();
        self.inner.lock().unwrap().live(install, now).remove(key)
    }

    fn set(&self, install: &str, key: &[u8], value: Option<&[u8]>, limit: usize, ttl: u64) -> bool {
        let now = (self.clock)();
        let mut inner = self.inner.lock().unwrap();
        let mut mine = inner.live(install, now);
        match value {
            None => {
                mine.remove(key);
            }
            Some(v) => {
                mine.insert(key.to_vec(), v.to_vec());
            }
        }
        if octets(&mine) > limit {
            return false;
        }
        inner.values.insert(install.to_string(), mine);
        let at = (install.to_string(), key.to_vec());
        if ttl > 0 && value.is_some() {
            inner.expires.insert(at, now + ttl as f64);
        } else {
            inner.expires.remove(&at);
        }
        true
    }

    fn size(&self, install: &str) -> usize {
        let now = (self.clock)();
        octets(&self.inner.lock().unwrap().live(install, now))
    }
}

impl<T: StateStore + ?Sized> StateStore for Arc<T> {
    fn get(&self, install: &str, key: &[u8]) -> Option<Vec<u8>> {
        (**self).get(install, key)
    }
    fn set(&self, install: &str, key: &[u8], value: Option<&[u8]>, limit: usize, ttl: u64) -> bool {
        (**self).set(install, key, value, limit, ttl)
    }
    fn size(&self, install: &str) -> usize {
        (**self).size(install)
    }
}
