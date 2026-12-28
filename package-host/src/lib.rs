//! pulzr-package-host: the host side of the pulzr-package-sdk extension ABI
//! (`abi.html` in its docs), on the same wasmtime as pulzr-codec. Load a
//! module, run one instance of it per install, lend it the host functions its
//! manifest declares, and meter what it costs.
//!
//! ```no_run
//! use pulzr_package_host::{Host, InstanceOptions};
//! use serde_json::json;
//!
//! let host = Host::new(100_000_000).unwrap();
//! # let wasm: Vec<u8> = vec![];
//! let module = host.load(&wasm, &json!({"imports": ["state"]}), "acme-gateway 1.0.0").unwrap();
//! let mut instance = module.instance("org-a/acme-gateway", InstanceOptions::default());
//! let answer = instance.call(&json!({"event": "tick", "now": 1795000000.0}), None);
//! let rows = host.usage().drain(); // per install, module and day, for the caller's metering
//! ```
//!
//! It is pulzr_host (the SDK's Python host) in Rust, call for call: the same
//! limits, the same octets written into a module (events and `pz.http`
//! answers are encoded as Python's `json` encodes them), the same answers and
//! failures, the same metering. `pulzr-package-host test` runs a package's
//! `tests/*.jsonl` as `pulzr-pkg test` does; CI runs both on the SDK's
//! examples and compares them case by case.
//!
//! What a kind's events mean, which install an event belongs to and which of
//! an answer's parts are taken is the caller's: this runs a module and
//! nothing else. A call blocks its thread (on the module and on `pz.http`):
//! from async code, call it in `spawn_blocking`.

pub mod http;
pub mod login;
pub mod pyjson;
pub mod runner;
pub mod state;
pub mod usage;

use crate::http::{Cache, Http, HttpClient, MemoryCache};
use crate::pyjson::{str_of, truthy};
use crate::state::{MemoryState, StateStore};
use crate::usage::{Counts, Usage, bump};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use wasmtime::{
    Caller, Config, Engine, Extern, ExternType, FuncType, InstancePre, Linker, Memory, Store,
    StoreLimits, StoreLimitsBuilder, Trap, ValType, format_err,
};

pub const ABI_VERSIONS: [i32; 2] = [1, 2];
/// A service's own cap may be lower (adapter-ingest's is 100 million, about
/// 65 ms of an Apple M1 core spent to the last unit).
pub const MAX_FUEL: u64 = 2_000_000_000;
pub const MAX_MEMORY_MIB: i64 = 256;
pub const DEFAULT_FUEL: u64 = 50_000_000;
pub const DEFAULT_MEMORY_MIB: i64 = 32;
pub const DEFAULT_STATE_KIB: i64 = 64;
pub const MAX_STATE_KIB: i64 = 1024;
pub const MAX_KEY: i32 = 64;
pub const MAX_TTL_S: i64 = 30 * 86400;
pub const BREAKER_FAILURES: u32 = 5;
pub const BREAKER_SECONDS: f64 = 60.0;
pub const MAX_ANSWER: usize = 4 * 1024 * 1024;

/// Seconds, as a host function or a store reads them.
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;
/// An install's opened credentials, by field.
pub type Credentials = Map<String, Value>;

/// Seconds since 1970 UTC.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    })
}

/// Seconds since the process first asked.
pub fn monotonic_clock() -> Clock {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now);
    Arc::new(|| START.get_or_init(Instant::now).elapsed().as_secs_f64())
}

#[derive(Clone, Copy, PartialEq)]
enum T {
    I32,
    F64,
}

/// What each declared import lends, and its signature.
const IMPORTS: &[(&str, &str, &[T], &[T])] = &[
    ("log", "log", &[T::I32, T::I32, T::I32], &[]),
    ("now", "now", &[], &[T::F64]),
    ("state", "state_get", &[T::I32; 4], &[T::I32]),
    ("state", "state_set", &[T::I32; 5], &[T::I32]),
    ("http", "http", &[T::I32, T::I32], &[T::I32]),
    ("http", "http_take", &[T::I32], &[]),
];
pub const EXPORTS: [&str; 4] = ["memory", "pz_abi", "pz_alloc", "pz_handle"];

fn signature_is(ft: &FuncType, params: &[T], results: &[T]) -> bool {
    let same =
        |v: ValType, t: &T| matches!((v, t), (ValType::I32, T::I32) | (ValType::F64, T::F64));
    ft.params().len() == params.len()
        && ft.results().len() == results.len()
        && ft.params().zip(params).all(|(v, t)| same(v, t))
        && ft.results().zip(results).all(|(v, t)| same(v, t))
}

/// A module that cannot be run, worded for its author.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadError(pub String);

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoadError {}

fn first_line(e: &wasmtime::Error) -> String {
    format!("{e:#}").lines().next().unwrap_or("").to_string()
}

struct HostInner {
    engine: Engine,
    max_fuel: u64,
    usage: Usage,
    http: OnceLock<Arc<dyn HttpClient>>,
}

/// One wasmtime engine, with fuel metering, for every module it loads.
#[derive(Clone)]
pub struct Host {
    inner: Arc<HostInner>,
}

pub struct HostBuilder {
    max_fuel: u64,
    clock: Option<Clock>,
    http: Option<Arc<dyn HttpClient>>,
}

impl HostBuilder {
    /// The most fuel a call may have, whatever a manifest asks for.
    pub fn max_fuel(mut self, n: u64) -> Self {
        self.max_fuel = n;
        self
    }

    /// The clock metering's days are counted by.
    pub fn clock(mut self, c: Clock) -> Self {
        self.clock = Some(c);
        self
    }

    /// The `pz.http` client for every instance that brings none of its own.
    pub fn http(mut self, h: Arc<dyn HttpClient>) -> Self {
        self.http = Some(h);
        self
    }

    pub fn build(self) -> wasmtime::Result<Host> {
        let mut c = Config::new();
        // Fuel, not epochs: a call's limit is a count of instructions, the
        // same on any machine, and what metering bills. pulzr-codec's codecs
        // run on epochs in an engine of their own; fuel would slow them.
        c.consume_fuel(true);
        let engine = Engine::new(&c)?;
        let http = OnceLock::new();
        if let Some(h) = self.http {
            let _ = http.set(h);
        }
        Ok(Host {
            inner: Arc::new(HostInner {
                engine,
                max_fuel: self.max_fuel,
                usage: Usage::new(self.clock.unwrap_or_else(system_clock)),
                http,
            }),
        })
    }
}

#[cfg(feature = "reqwest")]
fn default_client() -> Arc<dyn HttpClient> {
    Arc::new(http::ReqwestClient::new())
}

#[cfg(not(feature = "reqwest"))]
fn default_client() -> Arc<dyn HttpClient> {
    struct None_;
    impl HttpClient for None_ {
        fn request(
            &self,
            _: &http::OutRequest,
            _: usize,
        ) -> Result<http::RawResponse, http::Failure> {
            Err(http::Failure::Other("ConnectionError".into()))
        }
    }
    Arc::new(None_)
}

impl Host {
    pub fn new(max_fuel: u64) -> wasmtime::Result<Host> {
        Host::builder().max_fuel(max_fuel).build()
    }

    pub fn builder() -> HostBuilder {
        HostBuilder {
            max_fuel: MAX_FUEL,
            clock: None,
            http: None,
        }
    }

    pub fn engine(&self) -> &Engine {
        &self.inner.engine
    }

    pub fn max_fuel(&self) -> u64 {
        self.inner.max_fuel
    }

    pub fn usage(&self) -> &Usage {
        &self.inner.usage
    }

    fn http_client(&self) -> Arc<dyn HttpClient> {
        self.inner.http.get_or_init(default_client).clone()
    }

    /// A compiled module, checked against its manifest's module object
    /// `spec`: the exports the ABI needs, and no import it did not declare.
    pub fn load(&self, wasm: &[u8], spec: &Value, name: &str) -> Result<Module, LoadError> {
        let compiled = wasmtime::Module::from_binary(&self.inner.engine, wasm).map_err(|e| {
            LoadError(format!(
                "{name}: not a WebAssembly module: {}",
                first_line(&e)
            ))
        })?;
        let declared: BTreeSet<String> = spec
            .get("imports")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let mut imported = BTreeSet::new();
        for imp in compiled.imports() {
            let allowed = IMPORTS.iter().find(|(d, f, _, _)| {
                imp.module() == "pz" && *f == imp.name() && declared.contains(*d)
            });
            let Some((_, f, params, results)) = allowed else {
                return Err(LoadError(format!(
                    "{name}: imports {}.{}, which its manifest does not declare",
                    imp.module(),
                    imp.name()
                )));
            };
            let ok = match imp.ty() {
                ExternType::Func(ft) => signature_is(&ft, params, results),
                _ => false,
            };
            if !ok {
                return Err(LoadError(format!("{name}: pz.{f} has the wrong signature")));
            }
            imported.insert(f.to_string());
        }
        let exported: BTreeSet<String> = compiled.exports().map(|e| e.name().to_string()).collect();
        let missing: Vec<&str> = EXPORTS
            .iter()
            .copied()
            .filter(|e| !exported.contains(*e))
            .collect();
        if !missing.is_empty() {
            return Err(LoadError(format!(
                "{name}: does not export {}",
                missing.join(", ")
            )));
        }
        let pre = linker(&self.inner.engine, &imported)
            .and_then(|l| l.instantiate_pre(&compiled))
            .map_err(|e| LoadError(format!("{name}: {}", first_line(&e))))?;
        let limit = |key: &str| -> Option<i64> {
            let v = spec.get("limits")?.get(key)?;
            if !truthy(v) {
                return None;
            }
            match v {
                Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
                Value::String(s) => s.trim().parse().ok(),
                Value::Bool(_) => Some(1),
                _ => None,
            }
        };
        let fuel = limit("fuel")
            .map_or(DEFAULT_FUEL, |f| f.max(0) as u64)
            .min(self.inner.max_fuel);
        let memory = (limit("memoryMiB")
            .unwrap_or(DEFAULT_MEMORY_MIB)
            .clamp(0, MAX_MEMORY_MIB) as usize)
            << 20;
        let state_bytes = (limit("stateKiB")
            .unwrap_or(DEFAULT_STATE_KIB)
            .clamp(0, MAX_STATE_KIB) as usize)
            << 10;
        let hosts = spec
            .get("http")
            .and_then(|h| h.get("hosts"))
            .and_then(Value::as_array)
            .map(|a| a.iter().map(str_of).collect())
            .unwrap_or_default();
        Ok(Module {
            inner: Arc::new(ModuleInner {
                host: self.clone(),
                compiled,
                pre,
                spec: spec.clone(),
                name: name.to_string(),
                imported,
                fuel,
                memory,
                state_bytes,
                hosts,
            }),
        })
    }
}

struct ModuleInner {
    host: Host,
    compiled: wasmtime::Module,
    pre: InstancePre<Ctx>,
    spec: Value,
    name: String,
    imported: BTreeSet<String>,
    fuel: u64,
    memory: usize,
    state_bytes: usize,
    hosts: Vec<String>,
}

/// A loaded module: compiled once, instanced per install.
#[derive(Clone)]
pub struct Module {
    inner: Arc<ModuleInner>,
}

/// How one install's instance is kept apart and labelled. Everything is
/// optional; pulzr_host's defaults fill the rest.
#[derive(Default, Clone)]
pub struct InstanceOptions {
    /// Keeps its state (a [`MemoryState`] on the instance's clock by default).
    pub state: Option<Arc<dyn StateStore>>,
    /// Keeps its cached GETs (a [`MemoryCache`] by default).
    pub cache: Option<Arc<dyn Cache>>,
    /// Makes its `pz.http` requests (the host's client by default).
    pub http: Option<Arc<dyn HttpClient>>,
    /// Its opened credentials, by field, unless a call brings its own.
    pub credentials: Credentials,
    /// `pz.now`, seconds since 1970.
    pub clock: Option<Clock>,
    /// The breaker's clock.
    pub monotonic: Option<Clock>,
    /// Organization, package, version: into its metering rows.
    pub labels: Map<String, Value>,
}

impl Module {
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// Fuel per call.
    pub fn fuel(&self) -> u64 {
        self.inner.fuel
    }

    /// Linear memory's cap, in octets.
    pub fn memory_limit(&self) -> usize {
        self.inner.memory
    }

    /// `state`'s cap per install, in octets.
    pub fn state_limit(&self) -> usize {
        self.inner.state_bytes
    }

    /// The `pz` functions it imports.
    pub fn imported(&self) -> &BTreeSet<String> {
        &self.inner.imported
    }

    /// The manifest's module object it was loaded with.
    pub fn spec(&self) -> &Value {
        &self.inner.spec
    }

    pub(crate) fn compiled(&self) -> &wasmtime::Module {
        &self.inner.compiled
    }

    pub(crate) fn host(&self) -> &Host {
        &self.inner.host
    }

    /// One install's instance. `install` is the caller's opaque key for
    /// everything kept apart (state, the GET cache, metering): a gateway
    /// package's `<org>/<package>`, a carrier's provider id, since one
    /// organization may add the same carrier twice.
    pub fn instance(&self, install: &str, opts: InstanceOptions) -> Instance {
        let m = &self.inner;
        let clock = opts.clock.unwrap_or_else(system_clock);
        let http = m.imported.contains("http").then(|| {
            Arc::new(Http::new(
                &m.hosts,
                opts.http.unwrap_or_else(|| m.host.http_client()),
                Some(
                    opts.cache
                        .unwrap_or_else(|| Arc::new(MemoryCache::default()) as Arc<dyn Cache>),
                ),
            ))
        });
        Instance {
            module: self.clone(),
            install: install.to_string(),
            name: format!("{} for {install}", m.name),
            labels: opts.labels,
            state: opts.state.unwrap_or_else(|| {
                Arc::new(MemoryState::new(clock.clone())) as Arc<dyn StateStore>
            }),
            http,
            credentials: opts.credentials,
            clock,
            monotonic: opts.monotonic.unwrap_or_else(monotonic_clock),
            live: None,
            failures: 0,
            resting_until: 0.0,
        }
    }
}

/// This call's credentials, `pz.http` budget and pending answer, and meter.
#[derive(Default)]
struct CallCtx {
    credentials: Credentials,
    requests: usize,
    pending: Option<Vec<u8>>,
    meter: Arc<Mutex<Counts>>,
}

struct Ctx {
    limits: StoreLimits,
    install: String,
    name: String,
    state: Arc<dyn StateStore>,
    state_limit: usize,
    http: Option<Arc<Http>>,
    clock: Clock,
    call: CallCtx,
}

fn memory(c: &mut Caller<'_, Ctx>) -> wasmtime::Result<Memory> {
    match c.get_export("memory") {
        Some(Extern::Memory(m)) => Ok(m),
        _ => Err(format_err!("no memory")),
    }
}

fn read(c: &mut Caller<'_, Ctx>, ptr: i32, len: i32) -> wasmtime::Result<Vec<u8>> {
    let m = memory(c)?;
    let size = m.data_size(&*c) as i64;
    if len < 0 || ptr < 0 || ptr as i64 + len as i64 > size {
        return Err(format_err!("outside the module's memory"));
    }
    Ok(m.data(&*c)[ptr as usize..ptr as usize + len as usize].to_vec())
}

fn write(c: &mut Caller<'_, Ctx>, ptr: i32, data: &[u8]) -> wasmtime::Result<()> {
    let m = memory(c)?;
    if ptr < 0 || ptr as i64 + data.len() as i64 > m.data_size(&*c) as i64 {
        return Err(format_err!("outside the module's memory"));
    }
    m.write(&mut *c, ptr as usize, data)
        .map_err(|e| format_err!("{e}"))
}

fn linker(engine: &Engine, imported: &BTreeSet<String>) -> wasmtime::Result<Linker<Ctx>> {
    let mut l = Linker::new(engine);
    if imported.contains("log") {
        l.func_wrap(
            "pz",
            "log",
            |mut c: Caller<'_, Ctx>, level: i32, ptr: i32, len: i32| -> wasmtime::Result<()> {
                let text = read(&mut c, ptr, len.min(4096))?;
                let level = match level.clamp(0, 3) {
                    0 => log::Level::Debug,
                    1 => log::Level::Info,
                    2 => log::Level::Warn,
                    _ => log::Level::Error,
                };
                log::log!(target: "pulzr_host", level, "{}: {}", c.data().name, String::from_utf8_lossy(&text));
                Ok(())
            },
        )?;
    }
    if imported.contains("now") {
        l.func_wrap("pz", "now", |c: Caller<'_, Ctx>| -> f64 {
            (c.data().clock)()
        })?;
    }
    if imported.contains("state_get") {
        l.func_wrap(
            "pz",
            "state_get",
            |mut c: Caller<'_, Ctx>,
             kp: i32,
             kl: i32,
             out: i32,
             cap: i32|
             -> wasmtime::Result<i32> {
                if !(0 < kl && kl <= MAX_KEY) {
                    return Ok(-1);
                }
                let key = read(&mut c, kp, kl)?;
                let d = c.data();
                let Some(value) = d.state.get(&d.install, &key) else {
                    return Ok(-1);
                };
                if value.len() as i64 <= cap as i64 {
                    write(&mut c, out, &value)?;
                }
                Ok(value.len() as i32)
            },
        )?;
    }
    if imported.contains("state_set") {
        l.func_wrap(
            "pz",
            "state_set",
            |mut c: Caller<'_, Ctx>,
             kp: i32,
             kl: i32,
             vp: i32,
             vl: i32,
             ttl: i32|
             -> wasmtime::Result<i32> {
                if !(0 < kl && kl <= MAX_KEY) || ttl < 0 {
                    return Ok(-1);
                }
                let value = read(&mut c, vp, vl)?;
                let key = read(&mut c, kp, kl)?;
                let d = c.data();
                let ok = d.state.set(
                    &d.install,
                    &key,
                    (!value.is_empty()).then_some(&value[..]),
                    d.state_limit,
                    (ttl as i64).min(MAX_TTL_S) as u64,
                );
                Ok(if ok { 0 } else { -1 })
            },
        )?;
    }
    if imported.contains("http") {
        l.func_wrap(
            "pz",
            "http",
            |mut c: Caller<'_, Ctx>, ptr: i32, len: i32| -> wasmtime::Result<i32> {
                let raw = read(&mut c, ptr, len)?;
                let Ok(req) = serde_json::from_slice::<Value>(&raw) else {
                    let p =
                        http::encode(&json!({"status": 0, "error": "The request is not JSON."}));
                    let n = p.len() as i32;
                    c.data_mut().call.pending = Some(p);
                    return Ok(n);
                };
                let n = match &req {
                    Value::Array(a) => a.len(),
                    _ => 1,
                };
                let d = c.data_mut();
                d.call.requests += n;
                if d.call.requests > http::MAX_REQUESTS || n > http::MAX_BATCH {
                    d.call.pending = None;
                    return Ok(-1);
                }
                let h = d.http.clone().ok_or_else(|| format_err!("no http"))?;
                let creds = d.call.credentials.clone();
                let ns = format!("{}:", d.install);
                let meter = d.call.meter.clone();
                let out = match &req {
                    Value::Array(a) => Value::Array(
                        h.batch(a, &creds, &ns, &meter)
                            .map_err(|t| format_err!("{}", t.0))?,
                    ),
                    other => h
                        .perform(other, &creds, &ns, &meter)
                        .map_err(|t| format_err!("{}", t.0))?,
                };
                let p = http::encode(&out);
                let n = p.len() as i32;
                c.data_mut().call.pending = Some(p);
                Ok(n)
            },
        )?;
    }
    if imported.contains("http_take") {
        l.func_wrap(
            "pz",
            "http_take",
            |mut c: Caller<'_, Ctx>, ptr: i32| -> wasmtime::Result<()> {
                let data = c.data().call.pending.clone().unwrap_or_default();
                write(&mut c, ptr, &data)
                    .map_err(|_| format_err!("http_take outside the module's memory"))?;
                c.data_mut().call.pending = None;
                Ok(())
            },
        )?;
    }
    Ok(l)
}

struct Live {
    store: Store<Ctx>,
    instance: wasmtime::Instance,
}

/// A module's instance for one install, made again after any failure. Calls
/// take `&mut self`: one at a time, as pulzr_host's lock has them.
pub struct Instance {
    module: Module,
    install: String,
    name: String,
    labels: Map<String, Value>,
    state: Arc<dyn StateStore>,
    http: Option<Arc<Http>>,
    credentials: Credentials,
    clock: Clock,
    monotonic: Clock,
    live: Option<Live>,
    failures: u32,
    resting_until: f64,
}

fn is_out_of_fuel(e: &wasmtime::Error) -> bool {
    matches!(e.downcast_ref::<Trap>(), Some(Trap::OutOfFuel)) || format!("{e:#}").contains("fuel")
}

impl Instance {
    pub fn install(&self) -> &str {
        &self.install
    }

    /// `<module> for <install>`, as its log lines name it.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// While the breaker rests it (monotonic seconds), calls answer None.
    pub fn resting_until(&self) -> f64 {
        self.resting_until
    }

    /// Its linear memory's size in 64 KiB pages, while it has an instance.
    pub fn memory_pages(&mut self) -> Option<u64> {
        let live = self.live.as_mut()?;
        let m = live.instance.get_memory(&mut live.store, "memory")?;
        Some(m.size(&live.store))
    }

    fn make(&mut self, call: CallCtx) -> wasmtime::Result<Live> {
        let m = &self.module.inner;
        let ctx = Ctx {
            limits: StoreLimitsBuilder::new().memory_size(m.memory).build(),
            install: self.install.clone(),
            name: self.name.clone(),
            state: self.state.clone(),
            state_limit: m.state_bytes,
            http: self.http.clone(),
            clock: self.clock.clone(),
            call,
        };
        let mut store = Store::new(&m.host.inner.engine, ctx);
        store.limiter(|c| &mut c.limits);
        // A start function and pz_abi run on fuel too.
        store.set_fuel(m.fuel)?;
        let instance = m.pre.instantiate(&mut store)?;
        let abi = instance
            .get_typed_func::<(), i32>(&mut store, "pz_abi")?
            .call(&mut store, ())?;
        if !ABI_VERSIONS.contains(&abi) {
            return Err(format_err!("{}: pz_abi is not one of (1, 2)", self.name));
        }
        Ok(Live { store, instance })
    }

    fn run(
        &mut self,
        data: &[u8],
        call: CallCtx,
        meter: &Mutex<Counts>,
    ) -> wasmtime::Result<Map<String, Value>> {
        if let Some(live) = self.live.as_mut() {
            live.store.data_mut().call = call;
        } else {
            let live = self.make(call)?;
            self.live = Some(live);
        }
        let fuel = self.module.inner.fuel;
        let live = self.live.as_mut().unwrap();
        let store = &mut live.store;
        store.set_fuel(fuel)?;
        let memory = live
            .instance
            .get_memory(&mut *store, "memory")
            .ok_or_else(|| format_err!("memory is not a memory"))?;
        let alloc = live
            .instance
            .get_typed_func::<i32, i32>(&mut *store, "pz_alloc")?;
        let handle = live
            .instance
            .get_typed_func::<(i32, i32), i64>(&mut *store, "pz_handle")?;
        let ptr = alloc.call(&mut *store, data.len() as i32)?;
        if ptr < 0 {
            return Err(format_err!("pz_alloc gave {ptr}"));
        }
        memory
            .write(&mut *store, ptr as usize, data)
            .map_err(|e| format_err!("{e}"))?;
        let packed = handle.call(&mut *store, (ptr, data.len() as i32))? as u64;
        let (start, length) = ((packed >> 32) as usize, (packed & 0xffff_ffff) as usize);
        if length > MAX_ANSWER || start + length > memory.data_size(&*store) {
            return Err(format_err!("the answer is outside its memory"));
        }
        let answer: Value = serde_json::from_slice(&memory.data(&*store)[start..start + length])
            .map_err(|e| format_err!("{e}"))?;
        let Value::Object(answer) = answer else {
            return Err(format_err!("the answer is not an object"));
        };
        // An answer is an answer, an `{"error"}` one included (a carrier's
        // outage): only traps and malformed answers rest a module.
        self.failures = 0;
        {
            let mut m = meter.lock().unwrap();
            m.insert("fuel", fuel - store.get_fuel()?);
            m.insert("peak_memory", memory.data_size(&*store) as u64);
        }
        if let (Some(h), Some(Value::Array(inv))) = (&self.http, answer.get("invalidate")) {
            if let Some(cache) = &h.cache {
                let ns = format!("{}:", self.install);
                let keys: Vec<String> = inv
                    .iter()
                    .take(256)
                    .map(|u| http::cache_key(&ns, &str_of(u)))
                    .collect();
                cache.remove(&keys);
            }
        }
        Ok(answer)
    }

    /// The module's answer to one event, or None after any failure: logged by
    /// the event's kind, never its payload, and the instance made again at
    /// the next call. `credentials` (opened, by field) fill this call's
    /// `pz.http` placeholders, else the instance's.
    pub fn call(
        &mut self,
        event: &Value,
        credentials: Option<&Credentials>,
    ) -> Option<Map<String, Value>> {
        let data = pyjson::dumps(event, false).into_bytes();
        if (self.monotonic)() < self.resting_until {
            return None;
        }
        let meter = Arc::new(Mutex::new(Counts::new()));
        bump(&mut meter.lock().unwrap(), "calls", 1);
        let call = CallCtx {
            credentials: credentials
                .cloned()
                .unwrap_or_else(|| self.credentials.clone()),
            requests: 0,
            pending: None,
            meter: meter.clone(),
        };
        let started = Instant::now();
        let out = match self.run(&data, call, &meter) {
            Ok(answer) => Some(answer),
            Err(e) => {
                self.failed(event, &e, &meter);
                None
            }
        };
        let mut counts = meter.lock().unwrap().clone();
        counts.insert("cpu_ms", started.elapsed().as_millis() as u64);
        let imp = &self.module.inner.imported;
        if imp.contains("state_get") || imp.contains("state_set") {
            counts.insert("state_bytes", self.state.size(&self.install) as u64);
        }
        self.module.inner.host.inner.usage.add(
            &self.install,
            &self.module.inner.name,
            &counts,
            &self.labels,
        );
        if let Some(live) = &mut self.live {
            live.store.data_mut().call = CallCtx::default();
        }
        out
    }

    fn failed(&mut self, event: &Value, e: &wasmtime::Error, meter: &Mutex<Counts>) {
        let first: String = first_line(e).chars().take(200).collect();
        let kind = [event.get("event"), event.get("op")]
            .into_iter()
            .flatten()
            .find(|v| truthy(v))
            .map_or_else(|| "None".to_string(), str_of);
        log::warn!(target: "pulzr_host", "{}: {kind} event failed ({first}); the instance is made again", self.name);
        let fuel = self.module.inner.fuel;
        {
            let mut m = meter.lock().unwrap();
            m.insert("traps", 1);
            if is_out_of_fuel(e) {
                m.insert("timeouts", 1);
            }
            if let Some(live) = &mut self.live {
                let mem = live.instance.get_memory(&mut live.store, "memory");
                match (live.store.get_fuel(), mem) {
                    (Ok(left), Some(mem)) => {
                        m.insert("fuel", fuel - left);
                        m.insert("peak_memory", mem.data_size(&live.store) as u64);
                    }
                    _ => {
                        m.insert("fuel", fuel);
                    }
                }
            }
        }
        self.live = None;
        self.failures += 1;
        if self.failures >= BREAKER_FAILURES {
            self.resting_until = (self.monotonic)() + BREAKER_SECONDS;
            self.failures = 0;
            log::error!(target: "pulzr_host", "{}: {BREAKER_FAILURES} failures in a row; resting {BREAKER_SECONDS}s", self.name);
        }
    }
}
