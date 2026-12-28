//! What modules cost, per (install, module, UTC day), with the labels the
//! caller gave the instance: calls, fuel used, CPU milliseconds, traps (and of
//! them timeouts: fuel run out), the peak of linear memory, HTTP requests
//! made, answered from cache and timed out, octets sent and received, and the
//! state held at the day's last call. `drain()` hands the totals to the
//! caller's metering.

use crate::Clock;
use indexmap::IndexMap;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;

pub const FIELDS: [&str; 12] = [
    "calls",
    "fuel",
    "cpu_ms",
    "traps",
    "timeouts",
    "peak_memory",
    "http_requests",
    "http_cached",
    "http_timeouts",
    "http_bytes_out",
    "http_bytes_in",
    "state_bytes",
];

/// One call's counts: only what the call set is present, as in a Counter.
pub type Counts = BTreeMap<&'static str, u64>;

/// Adds `n` to a count.
pub fn bump(c: &mut Counts, field: &'static str, n: u64) {
    *c.entry(field).or_insert(0) += n;
}

#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub install: String,
    pub module: String,
    pub day: String,
    /// Every field of [`FIELDS`], 0 when nothing counted it.
    pub counts: BTreeMap<&'static str, u64>,
    pub labels: Map<String, Value>,
}

type Key = (String, String, String);

#[derive(Default)]
struct Inner {
    rows: IndexMap<Key, Counts>,
    labels: IndexMap<(String, String), Map<String, Value>>,
}

pub struct Usage {
    clock: Clock,
    inner: Mutex<Inner>,
}

/// `YYYY-MM-DD`, UTC, of seconds since 1970.
pub fn utc_day(secs: f64) -> String {
    let days = (secs / 86400.0).floor() as i64;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

impl Usage {
    pub fn new(clock: Clock) -> Self {
        Usage {
            clock,
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn add(&self, install: &str, module: &str, counts: &Counts, labels: &Map<String, Value>) {
        let day = utc_day((self.clock)());
        let mut inner = self.inner.lock().unwrap();
        inner
            .labels
            .insert((install.to_string(), module.to_string()), labels.clone());
        let row = inner
            .rows
            .entry((install.to_string(), module.to_string(), day))
            .or_default();
        for (&k, &v) in counts {
            match k {
                "peak_memory" => {
                    let e = row.entry(k).or_insert(0);
                    *e = (*e).max(v);
                }
                "state_bytes" => {
                    row.insert(k, v);
                }
                _ => bump(row, k, v),
            }
        }
    }

    /// Every row, and nothing kept.
    pub fn drain(&self) -> Vec<Row> {
        let mut inner = self.inner.lock().unwrap();
        let rows = std::mem::take(&mut inner.rows);
        let labels = inner.labels.clone();
        rows.into_iter()
            .map(|((install, module, day), c)| Row {
                counts: FIELDS
                    .iter()
                    .map(|f| (*f, c.get(f).copied().unwrap_or(0)))
                    .collect(),
                labels: labels
                    .get(&(install.clone(), module.clone()))
                    .cloned()
                    .unwrap_or_default(),
                install,
                module,
                day,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn days() {
        assert_eq!(super::utc_day(0.0), "1970-01-01");
        assert_eq!(super::utc_day(1795000000.0), "2026-11-18");
        assert_eq!(super::utc_day(951782400.0), "2000-02-29");
    }
}
