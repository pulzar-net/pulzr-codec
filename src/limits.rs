//! What a codec may use, and how a limit it hit is told apart from a bug.

use wasmtime::ResourceLimiter;

/// Caps an instance's linear memory. QuickJS's own malloc limit (decoder-
/// runtime's memoryBytes) is what a JS codec normally hits, as an "out of
/// memory" exception; this is the hard ceiling under it, and the only one a
/// native codec has. `denied` tells a trap that followed a refused grow apart
/// from any other.
pub struct Limiter {
    cap: usize,
    pub denied: bool,
}

impl Limiter {
    pub fn new(cap: usize) -> Self {
        Limiter { cap, denied: false }
    }
}

impl ResourceLimiter for Limiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _max: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let ok = desired <= self.cap;
        if !ok {
            self.denied = true;
        }
        Ok(ok)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _max: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= 100_000)
    }
}
