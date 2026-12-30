//! Runs codecs: every one a WASM instance on wasmtime, JS codecs on the shared
//! QuickJS engine and native ones on their own module, both against the same
//! host API (host.rs).
//!
//! An instance is created from the engine's Wizer snapshot (copy-on-write,
//! from the pooling allocator) plus the codec's artifact, which evaluates the
//! codec's top level from bytecode. It is kept warm for the next call to the
//! same codec and thrown away whole after any failure, so a codec that threw,
//! looped or ran out of memory is answered by a fresh instance next time,
//! exactly as the earlier runtime dropped a runtime that a failure had unwound.
//!
//! Two pools share the engine and nothing else: customer codecs (every
//! LoRaWAN uplink, src/sandbox.js's limits) and library codecs (the device
//! libraries' codecs, src/library.js's limits, async calls, the source sent
//! once). What each answers, and every error's wording, is the earlier runtime's.

use crate::artifact;
use crate::host::{self, State};
use indexmap::IndexMap;
use lru::LruCache;
use serde_json::value::RawValue;
use std::sync::{Arc, Mutex};
use wasmtime::*;

/// A codec's answer: its own top-level keys in its own order, each value kept
/// as the text its engine wrote, so nothing is re-encoded on the way out.
pub type Answer = IndexMap<String, Box<RawValue>>;

pub enum Outcome {
    Answer(Answer),
    /// A library codec this runtime does not hold, called without its source.
    Missing,
}

pub enum Code<'a> {
    Js(&'a str),
    Native(&'a [u8]),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Customer,
    Library,
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub time_ms: u64,
    pub memory_bytes: usize,
    pub stack_bytes: usize,
    pub load_ms: u64,
    pub max_source_bytes: usize,
    pub max_output_bytes: usize,
    /// Warm instances kept (customer), or what their memories may add up to
    /// (library, LIBRARY_CACHE_BYTES).
    pub cache_entries: usize,
    pub cache_bytes: usize,
    /// What compiled artifacts may add up to.
    pub artifact_bytes: usize,
}

fn env<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

impl Limits {
    pub fn customer() -> Self {
        Limits {
            time_ms: env("DECODER_TIME_MS", 50),
            memory_bytes: env("DECODER_MEMORY_BYTES", 16 << 20),
            stack_bytes: 512 * 1024,
            load_ms: 500,
            max_source_bytes: 256 * 1024,
            max_output_bytes: 1024 * 1024,
            cache_entries: env("DECODER_CACHE_ENTRIES", 1024),
            cache_bytes: usize::MAX,
            artifact_bytes: env("DECODER_ARTIFACT_BYTES", 256 << 20),
        }
    }

    pub fn library() -> Self {
        Limits {
            time_ms: env("LIBRARY_TIME_MS", 1000),
            memory_bytes: env("LIBRARY_MEMORY_BYTES", 32 << 20),
            stack_bytes: 1024 * 1024,
            load_ms: env("LIBRARY_LOAD_MS", 3000),
            max_source_bytes: 4 * 1024 * 1024,
            max_output_bytes: 1024 * 1024,
            cache_entries: usize::MAX,
            cache_bytes: env("LIBRARY_CACHE_BYTES", 192 << 20),
            artifact_bytes: env("LIBRARY_ARTIFACT_BYTES", 256 << 20),
        }
    }
}

struct Artifact {
    module: Module,
    native: bool,
    digest: String,
    bytes: usize,
}

enum Entry {
    Js {
        memory: Memory,
        alloc: TypedFunc<u32, u32>,
        call: TypedFunc<(i32, u32, u32, u32, u32), i32>,
        ret_ptr: TypedFunc<(), u32>,
        ret_len: TypedFunc<(), u32>,
    },
    Native {
        memory: Memory,
        alloc: TypedFunc<u32, u32>,
        decode: Option<TypedFunc<(u32, u32, i32), i32>>,
    },
}

struct Live {
    store: Store<State>,
    entry: Entry,
    artifact: Arc<Artifact>,
}

impl Live {
    fn bytes(&self) -> usize {
        match &self.entry {
            Entry::Js { memory, .. } | Entry::Native { memory, .. } => {
                memory.data_size(&self.store)
            }
        }
    }
}

struct Sized<V> {
    lru: LruCache<String, V>,
    bytes: usize,
}

impl<V> Sized<V> {
    fn new() -> Self {
        Sized {
            lru: LruCache::unbounded(),
            bytes: 0,
        }
    }
}

pub struct Pool {
    pub kind: Kind,
    pub limits: Limits,
    artifacts: Mutex<Sized<Arc<Artifact>>>,
    warm: Mutex<Sized<Live>>,
}

pub struct Runtime {
    pub engine: Engine,
    native_linker: Linker<State>,
    js: InstancePre<State>,
    js_floor: usize,
    pub engine_name: String,
    pub customer: Pool,
    pub library: Pool,
}

/// The source's digest in a cache key. BLAKE3, not the earlier runtime's
/// SHA-256: it is never stored or compared outside this process, and a
/// library codec's 2.6 MB took 6 ms to SHA-256 here, longer than its call.
pub fn digest(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

pub fn raw(s: impl Into<String>) -> Box<RawValue> {
    RawValue::from_string(s.into()).expect("valid JSON")
}

pub fn fail(msg: impl AsRef<str>) -> Outcome {
    let mut a = Answer::new();
    a.insert("warnings".into(), raw("[]"));
    a.insert(
        "errors".into(),
        raw(serde_json::to_string(&[msg.as_ref()]).unwrap()),
    );
    Outcome::Answer(a)
}

/// the earlier runtime's `/\bBuffer\b/`: only a codec that names Buffer gets it.
fn names_buffer(src: &str) -> bool {
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let b = src.as_bytes();
    src.match_indices("Buffer")
        .any(|(i, _)| (i == 0 || !word(b[i - 1])) && b.get(i + 6).is_none_or(|c| !word(*c)))
}

/// A JSON value's truthiness, as `if (parsed.__missing)` reads it.
fn truthy(v: &RawValue) -> bool {
    !matches!(
        v.get().trim(),
        "false" | "0" | "-0" | "\"\"" | "null" | "0.0"
    )
}

pub struct EngineConfig {
    /// How many instances may be alive at once, across both pools.
    pub instances: u32,
    pub max_memory: usize,
}

impl Runtime {
    pub fn new(engine_wasm: &[u8]) -> Result<Self> {
        let customer = Limits::customer();
        let library = Limits::library();
        let workers: u32 = env("DECODER_WORKERS", 4) + env("LIBRARY_WORKERS", 1);
        // Warm customer instances, library ones (192 MiB of 20 to 40 MB
        // each), the ones running and the ones compiling.
        let instances = (customer.cache_entries as u32).saturating_add(64 + 4 * workers);
        Self::with(
            engine_wasm,
            EngineConfig {
                instances,
                max_memory: 256 << 20,
            },
            customer,
            library,
        )
    }

    pub fn with(
        engine_wasm: &[u8],
        cfg: EngineConfig,
        customer: Limits,
        library: Limits,
    ) -> Result<Self> {
        let mut c = Config::new();
        c.epoch_interruption(true);
        // QuickJS-ng has no stack limit on WASI, so recursion ends here, as a
        // trap; the host threads that run codecs have 16 MB stacks for it.
        // 3 MB: wasmtime 52's x86-64 frames fit 2,460 of a JS recursion in
        // 2 MB where 51's fit 2,722, and codecs were promised 2,500.
        let stack = env("PULZR_WASM_STACK", 3 << 20);
        c.max_wasm_stack(stack);
        // The Wizer snapshot runs async, on a fiber this big.
        c.async_stack_size(stack + (1 << 20));
        let mut p = PoolingAllocationConfig::default();
        p.total_core_instances(cfg.instances * 2)
            .total_memories(cfg.instances)
            .total_tables(cfg.instances)
            .max_memory_size(cfg.max_memory)
            .max_tables_per_module(1)
            .max_memories_per_module(1)
            .table_elements(8192)
            // A reused slot is reset to its module's image; this much of its
            // memory stays mapped instead of being returned to the kernel.
            .linear_memory_keep_resident(64 << 10);
        c.allocation_strategy(InstanceAllocationStrategy::Pooling(p));
        // 4 GiB of address space a slot, so loads need no bounds check (22%
        // faster on allocation-heavy JS than a 256 MiB reservation, measured).
        // It is address space, never memory: 4,096 slots are 16 TiB of the
        // 128 TiB a 64-bit process has, and none of it is resident.
        c.memory_reservation(env("PULZR_MEMORY_RESERVATION", 4 << 30));
        c.memory_guard_size(env("PULZR_MEMORY_GUARD", 32 << 20));
        c.memory_reservation_for_growth(0);
        let engine = Engine::new(&c)?;

        // The epoch is the clock every deadline is counted in: one tick a ms.
        let ticker = engine.weak();
        std::thread::Builder::new()
            .name("epoch".into())
            .spawn(move || {
                while let Some(e) = ticker.upgrade() {
                    e.increment_epoch();
                    drop(e);
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            })?;

        let module = Module::new(&engine, engine_wasm)?;
        let js_floor = module
            .exports()
            .find_map(|e| match e.ty() {
                ExternType::Memory(m) => Some(m.minimum() as usize * 65536),
                _ => None,
            })
            .unwrap_or(0);
        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p1::add_to_linker_sync(&mut linker, |s: &mut State| {
            s.wasi.as_mut().expect("WASI")
        })?;
        host::add_to_linker(&mut linker)?;
        let js = linker.instantiate_pre(&module)?;
        let mut native_linker = Linker::new(&engine);
        host::add_to_linker(&mut native_linker)?;

        let pool = |kind, limits| Pool {
            kind,
            limits,
            artifacts: Mutex::new(Sized::new()),
            warm: Mutex::new(Sized::new()),
        };
        Ok(Runtime {
            engine,
            native_linker,
            js,
            js_floor,
            engine_name: format!(
                "pulzr-codec@{} quickjs-ng@0.15.1",
                env!("CARGO_PKG_VERSION")
            ),
            customer: pool(Kind::Customer, customer),
            library: pool(Kind::Library, library),
        })
    }

    pub fn pool(&self, kind: Kind) -> &Pool {
        match kind {
            Kind::Customer => &self.customer,
            Kind::Library => &self.library,
        }
    }

    fn store(&self, pool: &Pool, native: bool) -> Store<State> {
        let cap = if native {
            pool.limits.memory_bytes
        } else {
            self.js_floor + pool.limits.memory_bytes + (8 << 20)
        };
        self.store_with(pool, native, cap)
    }

    fn store_with(&self, pool: &Pool, native: bool, cap: usize) -> Store<State> {
        let mut s = Store::new(&self.engine, State::new(cap, !native));
        s.limiter(|s| &mut s.limiter);
        s.epoch_deadline_trap();
        s.set_epoch_deadline(pool.limits.load_ms);
        s
    }

    /// Compiles a JS codec's source to bytecode, in an engine instance of its
    /// own, and wraps it as an artifact module.
    pub fn compile_js(&self, pool: &Pool, source: &str) -> std::result::Result<Vec<u8>, String> {
        let p = pool.prefix();
        // Compiling runs none of the codec's code, only QuickJS's parser, which
        // holds the source three times over and its parse tree beside the
        // bytecode: a 2.6 MB herdsman bundle peaks near 48 MB. The codec's own
        // limit is for what its code allocates, at load and per call.
        let cap = self.js_floor + pool.limits.memory_bytes.max(source.len() * 16) + (16 << 20);
        let mut store = self.store_with(pool, false, cap);
        let run = |store: &mut Store<State>| -> Result<std::result::Result<Vec<u8>, String>> {
            let inst = self.js.instantiate(&mut *store)?;
            let memory = inst
                .get_memory(&mut *store, "memory")
                .ok_or_else(|| format_err!("no memory"))?;
            let alloc = inst.get_typed_func::<u32, u32>(&mut *store, "pulzr_alloc")?;
            let compile =
                inst.get_typed_func::<(u32, u32, i32), i32>(&mut *store, "pulzr_compile")?;
            let ptr = alloc.call(&mut *store, source.len() as u32)?;
            memory.write(&mut *store, ptr as usize, source.as_bytes())?;
            let status = compile.call(
                &mut *store,
                (
                    ptr,
                    source.len() as u32,
                    (pool.kind == Kind::Library) as i32,
                ),
            )?;
            let out = ret(&inst, store)?;
            Ok(if status == 0 {
                Ok(out)
            } else {
                Err(String::from_utf8_lossy(&out).into_owned())
            })
        };
        match run(&mut store) {
            Ok(Ok(bytecode)) => {
                let buffer = pool.kind == Kind::Customer && names_buffer(source);
                Ok(artifact::js(&bytecode, buffer, &self.engine_name))
            }
            Ok(Err(msg)) => Err(format!("{p} failed to load: {msg}")),
            Err(e) => Err(load_trap(p, &e, &store)),
        }
    }

    fn instantiate(&self, pool: &Pool, art: Arc<Artifact>) -> std::result::Result<Live, String> {
        let p = pool.prefix();
        let mut store = self.store(pool, art.native);
        if art.native {
            let run = |store: &mut Store<State>| -> Result<Entry> {
                let inst = self.native_linker.instantiate(&mut *store, &art.module)?;
                Ok(Entry::Native {
                    memory: inst
                        .get_memory(&mut *store, "memory")
                        .ok_or_else(|| format_err!("a native codec exports its memory"))?,
                    alloc: inst.get_typed_func(&mut *store, "pulzr_alloc")?,
                    decode: inst.get_typed_func(&mut *store, "pulzr_decode").ok(),
                })
            };
            return match run(&mut store) {
                Ok(entry) => Ok(Live {
                    store,
                    entry,
                    artifact: art,
                }),
                Err(e) => Err(load_trap(p, &e, &store)),
            };
        }
        let run = |store: &mut Store<State>| -> Result<std::result::Result<Entry, String>> {
            let eng = self.js.instantiate(&mut *store)?;
            let memory = eng
                .get_memory(&mut *store, "memory")
                .ok_or_else(|| format_err!("no memory"))?;
            let alloc = eng
                .get_func(&mut *store, "pulzr_alloc")
                .ok_or_else(|| format_err!("no pulzr_alloc"))?;
            let load = eng
                .get_func(&mut *store, "pulzr_load")
                .ok_or_else(|| format_err!("no pulzr_load"))?;
            let codec = Instance::new(
                &mut *store,
                &art.module,
                &[memory.into(), alloc.into(), load.into()],
            )?;
            let start = codec.get_typed_func::<u32, i32>(&mut *store, artifact::LOAD_EXPORT)?;
            let status = start.call(&mut *store, pool.limits.memory_bytes as u32)?;
            if std::env::var("PULZR_DEBUG_HEAP").is_ok() {
                let h = eng
                    .get_typed_func::<(), u32>(&mut *store, "pulzr_heap")?
                    .call(&mut *store, ())?;
                eprintln!(
                    "loaded: quickjs heap {} KB, linear memory {} KB",
                    h >> 10,
                    memory.data_size(&*store) >> 10
                );
            }
            if status != 0 {
                return Ok(Err(String::from_utf8_lossy(&ret(&eng, store)?).into_owned()));
            }
            Ok(Ok(Entry::Js {
                memory,
                alloc: alloc.typed(&*store)?,
                call: eng.get_typed_func(&mut *store, "pulzr_call")?,
                ret_ptr: eng.get_typed_func(&mut *store, "pulzr_ret_ptr")?,
                ret_len: eng.get_typed_func(&mut *store, "pulzr_ret_len")?,
            }))
        };
        match run(&mut store) {
            Ok(Ok(entry)) => Ok(Live {
                store,
                entry,
                artifact: art,
            }),
            Ok(Err(msg)) if msg.starts_with("Buffer failed to load") => Err(msg),
            Ok(Err(msg)) => Err(format!("{p} failed to load: {msg}")),
            Err(e) => Err(load_trap(p, &e, &store)),
        }
    }

    /// Calls `decodeUplink` or `encodeDownlink`. Never fails: every failure
    /// is an `errors` entry, because a frame is kept whatever the codec does.
    pub fn run(
        &self,
        kind: Kind,
        func: &str,
        package_hash: &str,
        code: Option<Code<'_>>,
        input: &str,
    ) -> Outcome {
        let pool = self.pool(kind);
        let l = &pool.limits;
        let size = match &code {
            Some(Code::Js(s)) => s.len(),
            Some(Code::Native(b)) => b.len(),
            None => 0,
        };
        match kind {
            Kind::Customer if code.is_none() || size > l.max_source_bytes => {
                return fail("decoder source missing or too large");
            }
            Kind::Library if package_hash.is_empty() => return fail("package_hash is required"),
            Kind::Library if size > l.max_source_bytes => return fail("codec source too large"),
            _ => {}
        }
        let digest = code.as_ref().map(|c| match c {
            Code::Js(s) => digest(s.as_bytes()),
            Code::Native(b) => digest(b),
        });
        // Customer codecs are keyed by hash and source digest, so a caller that
        // sends a different decoder under a known hash is never answered by
        // another's copy; library codecs by hash alone, so the source can be
        // left out, and a different source under a known hash is loaded afresh.
        let key = match kind {
            Kind::Customer => format!("{package_hash}:{}", digest.as_deref().unwrap_or("")),
            Kind::Library => package_hash.to_string(),
        };

        let mut live = pool.take_warm(&key, digest.as_deref());
        if live.is_none() {
            let art = match pool.artifact(&key, digest.as_deref()) {
                Some(a) => a,
                None => {
                    let Some(code) = code else {
                        return Outcome::Missing;
                    };
                    let wasm = match code {
                        Code::Js(src) => match self.compile_js(pool, src) {
                            Ok(w) => w,
                            Err(msg) => return fail(msg),
                        },
                        Code::Native(b) => match native_check(b) {
                            Ok(()) => b.to_vec(),
                            Err(msg) => {
                                return fail(format!("{} failed to load: {msg}", pool.prefix()));
                            }
                        },
                    };
                    let module = match Module::new(&self.engine, &wasm) {
                        Ok(m) => m,
                        Err(e) => return fail(format!("{} failed to load: {e}", pool.prefix())),
                    };
                    let native = matches!(code, Code::Native(_));
                    let art = Arc::new(Artifact {
                        module,
                        native,
                        digest: digest.clone().unwrap_or_default(),
                        bytes: wasm.len(),
                    });
                    pool.keep_artifact(&key, art.clone());
                    art
                }
            };
            match self.instantiate(pool, art) {
                Ok(l) => live = Some(l),
                Err(msg) => return fail(msg),
            }
        }
        let mut live = live.unwrap();
        let (outcome, broken) = pool.call(&mut live, func, input);
        if !broken {
            pool.keep_warm(key, live);
        }
        outcome
    }

    pub fn stats(&self) -> serde_json::Value {
        let s = |p: &Pool| {
            let w = p.warm.lock().unwrap_or_else(|e| e.into_inner());
            let a = p.artifacts.lock().unwrap_or_else(|e| e.into_inner());
            serde_json::json!({"warm": w.lru.len(), "warmBytes": w.bytes, "artifacts": a.lru.len(), "artifactBytes": a.bytes})
        };
        serde_json::json!({"customer": s(&self.customer), "library": s(&self.library)})
    }

    /// Drops the warm instances and keeps the compiled artifacts: the next
    /// call starts from the snapshot without compiling.
    pub fn drop_warm(&self) {
        for p in [&self.customer, &self.library] {
            *p.warm.lock().unwrap_or_else(|e| e.into_inner()) = Sized::new();
        }
    }

    pub fn clear(&self) {
        for p in [&self.customer, &self.library] {
            *p.warm.lock().unwrap_or_else(|e| e.into_inner()) = Sized::new();
            *p.artifacts.lock().unwrap_or_else(|e| e.into_inner()) = Sized::new();
        }
    }
}

/// The engine's answer buffer.
fn ret(inst: &Instance, store: &mut Store<State>) -> Result<Vec<u8>> {
    let ptr = inst
        .get_typed_func::<(), u32>(&mut *store, "pulzr_ret_ptr")?
        .call(&mut *store, ())?;
    let len = inst
        .get_typed_func::<(), u32>(&mut *store, "pulzr_ret_len")?
        .call(&mut *store, ())?;
    let memory = inst
        .get_memory(&mut *store, "memory")
        .ok_or_else(|| format_err!("no memory"))?;
    let mut out = vec![0; len as usize];
    memory.read(&*store, ptr as usize, &mut out)?;
    Ok(out)
}

/// A load that trapped, worded as the earlier runtime's load of the same failure
/// was: QuickJS's own exception inside "failed to load".
fn load_trap(p: &str, e: &wasmtime::Error, store: &Store<State>) -> String {
    if store.data().limiter.denied {
        return format!("{p} failed to load: InternalError: out of memory");
    }
    match e.downcast_ref::<Trap>() {
        Some(Trap::Interrupt) => format!("{p} failed to load: InternalError: interrupted"),
        Some(Trap::StackOverflow) | Some(Trap::MemoryOutOfBounds) => {
            format!("{p} failed to load: InternalError: stack overflow")
        }
        _ => format!("{p} failed to load: {e:#}"),
    }
}

/// A native codec imports nothing but the codec API, and has the exports the
/// host calls.
fn native_check(wasm: &[u8]) -> std::result::Result<(), String> {
    let mut exports = Vec::new();
    for payload in wasmparser::Parser::new(0).parse_all(wasm) {
        match payload.map_err(|e| e.to_string())? {
            wasmparser::Payload::ImportSection(s) => {
                for i in s.into_imports() {
                    let i = i.map_err(|e| e.to_string())?;
                    if i.module != host::MODULE {
                        return Err(format!(
                            "imports {}, which this runtime does not have (it has {})",
                            i.module,
                            host::MODULE
                        ));
                    }
                    if !host::CALLS.contains(&i.name) {
                        return Err(format!(
                            "imports {} from {}, which has no such call",
                            i.name,
                            host::MODULE
                        ));
                    }
                }
            }
            wasmparser::Payload::ExportSection(s) => {
                for e in s {
                    exports.push(e.map_err(|e| e.to_string())?.name.to_string());
                }
            }
            _ => {}
        }
    }
    for need in ["memory", "pulzr_alloc"] {
        if !exports.iter().any(|e| e == need) {
            return Err(format!("a native codec exports {need}"));
        }
    }
    Ok(())
}

impl Pool {
    fn prefix(&self) -> &'static str {
        match self.kind {
            Kind::Customer => "decoder",
            Kind::Library => "codec",
        }
    }

    fn take_warm(&self, key: &str, digest: Option<&str>) -> Option<Live> {
        let mut w = self.warm.lock().unwrap_or_else(|e| e.into_inner());
        let live = w.lru.pop(key)?;
        w.bytes -= live.bytes().min(w.bytes);
        if digest.is_some_and(|d| d != live.artifact.digest) {
            return None;
        }
        Some(live)
    }

    fn keep_warm(&self, key: String, live: Live) {
        let bytes = live.bytes();
        let mut w = self.warm.lock().unwrap_or_else(|e| e.into_inner());
        // Two calls of one codec at once each had an instance; one is kept.
        if let Some(old) = w.lru.put(key.clone(), live) {
            w.bytes -= old.bytes().min(w.bytes);
        }
        w.bytes += bytes;
        // Never evict the one just kept: a single instance over the budget
        // still runs, and is the next to go.
        while (w.lru.len() > self.limits.cache_entries || w.bytes > self.limits.cache_bytes)
            && w.lru.len() > 1
        {
            match w.lru.peek_lru() {
                Some((k, _)) if *k == key => break,
                _ => {}
            }
            if let Some((_, old)) = w.lru.pop_lru() {
                w.bytes -= old.bytes().min(w.bytes);
            }
        }
    }

    fn artifact(&self, key: &str, digest: Option<&str>) -> Option<Arc<Artifact>> {
        let mut a = self.artifacts.lock().unwrap_or_else(|e| e.into_inner());
        let art = a.lru.get(key)?.clone();
        if digest.is_some_and(|d| d != art.digest) {
            a.lru.pop(key);
            a.bytes -= art.bytes.min(a.bytes);
            return None;
        }
        Some(art)
    }

    fn keep_artifact(&self, key: &str, art: Arc<Artifact>) {
        let mut a = self.artifacts.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = art.bytes;
        if let Some(old) = a.lru.put(key.to_string(), art) {
            a.bytes -= old.bytes.min(a.bytes);
        }
        a.bytes += bytes;
        while a.bytes > self.limits.artifact_bytes && a.lru.len() > 1 {
            if let Some((_, old)) = a.lru.pop_lru() {
                a.bytes -= old.bytes.min(a.bytes);
            }
        }
    }

    fn call(&self, live: &mut Live, func: &str, input: &str) -> (Outcome, bool) {
        let store = &mut live.store;
        store.set_epoch_deadline(self.limits.time_ms);
        let p = self.prefix();
        match &live.entry {
            Entry::Js {
                memory,
                alloc,
                call,
                ret_ptr,
                ret_len,
            } => {
                let r = (|| -> Result<(i32, u32)> {
                    let put = |store: &mut Store<State>, b: &[u8]| -> Result<u32> {
                        let ptr = alloc.call(&mut *store, b.len() as u32)?;
                        memory.write(&mut *store, ptr as usize, b)?;
                        Ok(ptr)
                    };
                    let np = put(store, func.as_bytes())?;
                    let jp = put(store, input.as_bytes())?;
                    let kind = (self.kind == Kind::Library) as i32;
                    let status = call.call(
                        &mut *store,
                        (kind, np, func.len() as u32, jp, input.len() as u32),
                    )?;
                    Ok((status, ret_len.call(&mut *store, ())?))
                })();
                let (status, len) = match r {
                    Ok(x) => x,
                    Err(e) => return (fail(self.trap(&e, store)), true),
                };
                if status != 1 && len as usize > self.limits.max_output_bytes {
                    return (fail(format!("{p} output too large")), false);
                }
                let mut text = vec![0; len as usize];
                let ok = ret_ptr
                    .call(&mut *store, ())
                    .and_then(|ptr| Ok(memory.read(&*store, ptr as usize, &mut text)?));
                if let Err(e) = ok {
                    return (fail(format!("{p} failed: {e}")), true);
                }
                let text = String::from_utf8_lossy(&text);
                if status == 1 {
                    return (fail(self.classify(&text)), true);
                }
                (self.answer(func, &text), false)
            }
            Entry::Native {
                memory,
                alloc,
                decode,
            } => {
                let Some(decode) = decode.clone().filter(|_| func == "decodeUplink") else {
                    return (fail(format!("{p} does not define {func}")), false);
                };
                let v: serde_json::Value = serde_json::from_str(input).unwrap_or_default();
                let bytes: Vec<u8> = v["bytes"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|x| x.as_f64().unwrap_or(0.0) as i64 as u8)
                            .collect()
                    })
                    .unwrap_or_default();
                let port = v["fPort"].as_i64().unwrap_or(0) as i32;
                let r = (|| -> Result<i32> {
                    let ptr = alloc.call(&mut *store, bytes.len() as u32)?;
                    memory.write(&mut *store, ptr as usize, &bytes)?;
                    decode.call(&mut *store, (ptr, bytes.len() as u32, port))
                })();
                let s = store.data_mut();
                let readings = std::mem::take(&mut s.readings);
                let warnings = std::mem::take(&mut s.warnings);
                let mut errors = std::mem::take(&mut s.errors);
                let status = match r {
                    Ok(x) => x,
                    Err(e) => return (fail(self.trap(&e, store)), true),
                };
                if status != 0 && errors.is_empty() {
                    errors.push(format!("{p} returned {status}"));
                }
                let mut a = Answer::new();
                if status == 0 {
                    a.insert(
                        "data".into(),
                        raw(serde_json::to_string(&readings).unwrap()),
                    );
                }
                a.insert(
                    "warnings".into(),
                    raw(serde_json::to_string(&warnings).unwrap()),
                );
                a.insert(
                    "errors".into(),
                    raw(serde_json::to_string(&errors).unwrap()),
                );
                (Outcome::Answer(a), false)
            }
        }
    }

    /// A JS exception the call ended in, as the earlier runtime words it.
    fn classify(&self, msg: &str) -> String {
        let p = self.prefix();
        let lower = msg.to_ascii_lowercase();
        if lower.contains("interrupted") {
            format!("{p} exceeded {} ms", self.limits.time_ms)
        } else if lower.contains("out of memory") {
            format!("{p} exceeded {} MB", self.limits.memory_bytes >> 20)
        } else {
            format!("{p} threw: {msg}")
        }
    }

    /// A call that trapped: the deadline, the memory cap or the stack.
    fn trap(&self, e: &wasmtime::Error, store: &Store<State>) -> String {
        let p = self.prefix();
        if store.data().limiter.denied {
            return format!("{p} exceeded {} MB", self.limits.memory_bytes >> 20);
        }
        match e.downcast_ref::<Trap>() {
            Some(Trap::Interrupt) => format!("{p} exceeded {} ms", self.limits.time_ms),
            Some(Trap::StackOverflow) | Some(Trap::MemoryOutOfBounds) => {
                format!("{p} threw: InternalError: stack overflow")
            }
            _ => format!("{p} failed: {e:#}"),
        }
    }

    fn answer(&self, func: &str, text: &str) -> Outcome {
        let p = self.prefix();
        let parsed: Option<Answer> = serde_json::from_str(text).ok();
        if let Some(m) = &parsed {
            let flag = |k: &str| m.get(k).is_some_and(|v| truthy(v));
            if flag("__missing") {
                return fail(format!("{p} does not define {func}"));
            }
            if self.kind == Kind::Library {
                if flag("__stuck") {
                    return fail(format!(
                        "{func} never settled and the codec says nothing about why"
                    ));
                }
                if flag("__threw") {
                    let t: String =
                        serde_json::from_str::<String>(m["__threw"].get()).unwrap_or_default();
                    return fail(format!("codec threw: {}", slice_utf16(&t, 500)));
                }
            }
        }
        let Some(mut m) = parsed else {
            return fail(format!("{func} must return an object"));
        };
        for k in ["warnings", "errors"] {
            match m.get_mut(k) {
                Some(v) if v.get() != "null" => {}
                Some(v) => *v = raw("[]"),
                None => {
                    m.insert(k.into(), raw("[]"));
                }
            }
        }
        Outcome::Answer(m)
    }
}

/// `s.slice(0, n)`, counted in UTF-16 units as JS counts them.
fn slice_utf16(s: &str, n: usize) -> String {
    let units: Vec<u16> = s.encode_utf16().take(n).collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_is_named_as_a_word() {
        assert!(names_buffer("Buffer.from(x)"));
        assert!(names_buffer("x = new Buffer(2)"));
        assert!(!names_buffer("ArrayBuffer(4)"));
        assert!(!names_buffer("myBuffers"));
        assert!(!names_buffer("Buffer_x"));
    }
}
