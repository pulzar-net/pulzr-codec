//! Pre-initializes the JS engine with Wizer (wasmtime-wizer, the Bytecode
//! Alliance's Wizer as it now ships with wasmtime): `wizer-initialize` runs
//! once here, and its heap becomes the module's data, the snapshot every
//! instance starts from.

use crate::host::{self, State};
use wasmtime::Result;
use wasmtime::{Engine, Linker, Store};

pub fn initialize(wasm: &[u8]) -> Result<Vec<u8>> {
    let engine = Engine::default();
    let mut linker = Linker::new(&engine);
    wasmtime_wasi::p1::add_to_linker_async(&mut linker, |s: &mut State| {
        s.wasi.as_mut().expect("WASI")
    })?;
    host::add_to_linker(&mut linker)?;
    let mut store = Store::new(&engine, State::new(usize::MAX, true));
    let rt = tokio::runtime::Builder::new_current_thread().build()?;
    rt.block_on(
        wasmtime_wizer::Wizer::new().run(&mut store, wasm, async |store, module| {
            linker.instantiate_async(store, module).await
        }),
    )
}
