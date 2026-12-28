//! `pulzr_package_host._core`: pulzr-package-host, as the Python package
//! calls it.
//!
//! Thin, as pulzros-manager's binding is: events, answers, specs and usage
//! cross as JSON text, and the Python package keeps pulzr_host's names. What a
//! service brings in Python (its state store, its GET cache, a requests
//! session, a clock) is called back from here with the GIL taken; a call into
//! a module runs with it released.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use pulzr_package_host::http::{Cache, Failure, HttpClient, OutRequest, RawResponse};
use pulzr_package_host::state::{MemoryState, StateStore};
use pulzr_package_host::{self as host, Clock, Credentials, InstanceOptions};
use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};
use serde_json::{Map, Value};

create_exception!(
    _core,
    LoadError,
    PyValueError,
    "A module the host will not run: not WebAssembly, not the ABI, or an import its manifest does not declare."
);

fn parse(text: &str) -> PyResult<Value> {
    serde_json::from_str(text).map_err(|e| PyValueError::new_err(format!("not JSON: {e}")))
}

fn object(text: Option<&str>) -> PyResult<Map<String, Value>> {
    match text {
        None => Ok(Map::new()),
        Some(t) => match parse(t)? {
            Value::Object(m) => Ok(m),
            Value::Null => Ok(Map::new()),
            _ => Err(PyValueError::new_err("not a JSON object")),
        },
    }
}

/// A Python callable returning seconds, as a [`Clock`].
fn py_clock(f: Py<PyAny>) -> Clock {
    Arc::new(move || {
        Python::attach(|py| {
            f.call0(py)
                .ok()
                .and_then(|v| v.extract::<f64>(py).ok())
                .unwrap_or(0.0)
        })
    })
}

/// What a callback into Python raised, logged: the host carries on as when a
/// store or cache is unavailable.
fn raised(py: Python<'_>, what: &str, e: PyErr) {
    log::warn!(
        "{what} raised {}",
        e.get_type(py)
            .name()
            .map(|n| n.to_string())
            .unwrap_or_default()
    );
}

/// A Python `StateStore` (get, set, size, keys and values as bytes).
struct PyState(Py<PyAny>);

impl StateStore for PyState {
    fn get(&self, install: &str, key: &[u8]) -> Option<Vec<u8>> {
        Python::attach(|py| {
            match self
                .0
                .call_method1(py, "get", (install, PyBytes::new(py, key)))
            {
                Ok(v) => v
                    .bind(py)
                    .cast::<PyBytes>()
                    .ok()
                    .map(|b| b.as_bytes().to_vec()),
                Err(e) => {
                    raised(py, "state.get", e);
                    None
                }
            }
        })
    }

    fn set(&self, install: &str, key: &[u8], value: Option<&[u8]>, limit: usize, ttl: u64) -> bool {
        Python::attach(|py| {
            let value = value.map(|v| PyBytes::new(py, v));
            match self.0.call_method1(
                py,
                "set",
                (install, PyBytes::new(py, key), value, limit, ttl),
            ) {
                Ok(v) => v.bind(py).is_truthy().unwrap_or(false),
                Err(e) => {
                    raised(py, "state.set", e);
                    false
                }
            }
        })
    }

    fn size(&self, install: &str) -> usize {
        Python::attach(|py| match self.0.call_method1(py, "size", (install,)) {
            Ok(v) => v.extract::<usize>(py).unwrap_or(0),
            Err(e) => {
                raised(py, "state.size", e);
                0
            }
        })
    }
}

/// The Python package's adapter over a service's `Cache`: values as JSON text.
struct PyCache(Py<PyAny>);

impl Cache for PyCache {
    fn get(&self, key: &str) -> Option<Value> {
        Python::attach(|py| match self.0.call_method1(py, "get", (key,)) {
            Ok(v) => v
                .extract::<Option<String>>(py)
                .ok()
                .flatten()
                .and_then(|t| serde_json::from_str(&t).ok()),
            Err(e) => {
                raised(py, "cache.get", e);
                None
            }
        })
    }

    fn put(&self, key: &str, value: &Value, ttl: u64) {
        Python::attach(|py| {
            if let Err(e) = self
                .0
                .call_method1(py, "put", (key, value.to_string(), ttl))
            {
                raised(py, "cache.put", e);
            }
        })
    }

    fn remove(&self, keys: &[String]) {
        Python::attach(|py| {
            let args = match PyTuple::new(py, keys) {
                Ok(t) => t,
                Err(e) => return raised(py, "cache.drop", e),
            };
            if let Err(e) = self.0.call_method1(py, "drop", args) {
                raised(py, "cache.drop", e);
            }
        })
    }
}

/// The Python package's adapter over a requests session: `send(method, url,
/// headers, body, timeout_s, max_body)` gives `("ok", status, headers,
/// body)`, `("timeout",)` or `("error", name)`.
struct PyHttp(Py<PyAny>);

impl HttpClient for PyHttp {
    fn request(&self, req: &OutRequest, max_body: usize) -> Result<RawResponse, Failure> {
        Python::attach(|py| {
            let body = req.body.as_deref().map(|b| PyBytes::new(py, b));
            let got = self
                .0
                .call1(
                    py,
                    (
                        req.method.as_str(),
                        req.url.as_str(),
                        req.headers.clone(),
                        body,
                        req.timeout.as_secs_f64(),
                        max_body,
                    ),
                )
                .map_err(|e| {
                    Failure::Other(
                        e.get_type(py)
                            .name()
                            .map(|n| n.to_string())
                            .unwrap_or_default(),
                    )
                })?;
            let got = got.bind(py);
            let item = |i: usize| {
                got.get_item(i)
                    .map_err(|_| Failure::Other("Bad answer".into()))
            };
            match item(0)?.extract::<String>().as_deref() {
                Ok("ok") => Ok(RawResponse {
                    status: item(1)?
                        .extract::<u16>()
                        .map_err(|_| Failure::Other("Bad status".into()))?,
                    headers: item(2)?
                        .extract::<Vec<(String, String)>>()
                        .map_err(|_| Failure::Other("Bad headers".into()))?,
                    body: item(3)?
                        .cast::<PyBytes>()
                        .map(|b| b.as_bytes().to_vec())
                        .map_err(|_| Failure::Other("Bad body".into()))?,
                }),
                Ok("timeout") => Err(Failure::Timeout),
                _ => Err(Failure::Other(
                    item(1)?
                        .extract::<String>()
                        .unwrap_or_else(|_| "Error".into()),
                )),
            }
        })
    }
}

/// pulzr_host's `MemoryState`, kept here: an instance given one uses it
/// without calling back into Python.
#[pyclass(frozen, module = "pulzr_package_host._core")]
struct NativeMemoryState {
    inner: Arc<MemoryState>,
}

#[pymethods]
impl NativeMemoryState {
    #[new]
    #[pyo3(signature = (clock=None))]
    fn new(clock: Option<Py<PyAny>>) -> Self {
        let inner = match clock {
            Some(c) => MemoryState::new(py_clock(c)),
            None => MemoryState::system(),
        };
        NativeMemoryState {
            inner: Arc::new(inner),
        }
    }

    fn get<'py>(&self, py: Python<'py>, install: &str, key: &[u8]) -> Option<Bound<'py, PyBytes>> {
        self.inner.get(install, key).map(|v| PyBytes::new(py, &v))
    }

    #[pyo3(signature = (install, key, value, limit, ttl=0))]
    fn set(&self, install: &str, key: &[u8], value: Option<&[u8]>, limit: usize, ttl: u64) -> bool {
        self.inner.set(install, key, value, limit, ttl)
    }

    fn size(&self, install: &str) -> usize {
        self.inner.size(install)
    }

    /// Every install's values as held (expired ones until next read): a copy.
    fn values(
        &self,
    ) -> std::collections::HashMap<String, std::collections::BTreeMap<Vec<u8>, Vec<u8>>> {
        self.inner.values()
    }
}

#[pyclass(frozen, module = "pulzr_package_host._core")]
struct Host {
    inner: host::Host,
}

#[pymethods]
impl Host {
    #[new]
    #[pyo3(signature = (max_fuel=host::MAX_FUEL, clock=None))]
    fn new(max_fuel: u64, clock: Option<Py<PyAny>>) -> PyResult<Self> {
        let mut b = host::Host::builder().max_fuel(max_fuel);
        if let Some(c) = clock {
            b = b.clock(py_clock(c));
        }
        b.build()
            .map(|inner| Host { inner })
            .map_err(|e| PyValueError::new_err(format!("{e:#}")))
    }

    #[getter]
    fn max_fuel(&self) -> u64 {
        self.inner.max_fuel()
    }

    /// The module compiled and checked against `spec` (JSON), or LoadError.
    #[pyo3(signature = (wasm, spec, name="module"))]
    fn load(&self, py: Python<'_>, wasm: &[u8], spec: &str, name: &str) -> PyResult<Module> {
        let spec = parse(spec)?;
        let wasm = wasm.to_vec();
        let name = name.to_string();
        let inner = &self.inner;
        py.detach(|| inner.load(&wasm, &spec, &name))
            .map(|inner| Module { inner })
            .map_err(|e| LoadError::new_err(e.0))
    }

    /// The usage rows since the last drain, as JSON: `[[install, module, day,
    /// counts, labels]]`.
    fn drain_usage(&self) -> String {
        let rows: Vec<Value> = self
            .inner
            .usage()
            .drain()
            .into_iter()
            .map(|r| serde_json::json!([r.install, r.module, r.day, r.counts, r.labels]))
            .collect();
        Value::Array(rows).to_string()
    }
}

#[pyclass(frozen, module = "pulzr_package_host._core")]
struct Module {
    inner: host::Module,
}

#[pymethods]
impl Module {
    #[getter]
    fn name(&self) -> &str {
        self.inner.name()
    }

    #[getter]
    fn imported(&self) -> Vec<String> {
        self.inner.imported().iter().cloned().collect()
    }

    #[getter]
    fn spec(&self) -> String {
        self.inner.spec().to_string()
    }

    #[getter]
    fn fuel(&self) -> u64 {
        self.inner.fuel()
    }

    #[getter]
    fn memory_limit(&self) -> usize {
        self.inner.memory_limit()
    }

    #[getter]
    fn state_limit(&self) -> usize {
        self.inner.state_limit()
    }

    /// One install's instance. `state` is a NativeMemoryState or a Python
    /// store, `cache` the package's JSON adapter, `http` its session adapter;
    /// None for each is the host's own. Credentials and labels are JSON.
    #[pyo3(signature = (install, state=None, cache=None, http=None, credentials=None,
                        clock=None, monotonic=None, labels=None))]
    #[allow(clippy::too_many_arguments)]
    fn instance(
        &self,
        install: &str,
        state: Option<Bound<'_, PyAny>>,
        cache: Option<Py<PyAny>>,
        http: Option<Py<PyAny>>,
        credentials: Option<&str>,
        clock: Option<Py<PyAny>>,
        monotonic: Option<Py<PyAny>>,
        labels: Option<&str>,
    ) -> PyResult<Instance> {
        let state: Option<Arc<dyn StateStore>> = state.map(|s| {
            let native = s
                .cast::<NativeMemoryState>()
                .ok()
                .map(|m| m.get().inner.clone());
            match native {
                Some(m) => m as Arc<dyn StateStore>,
                None => Arc::new(PyState(s.unbind())) as Arc<dyn StateStore>,
            }
        });
        let opts = InstanceOptions {
            state,
            cache: cache.map(|c| Arc::new(PyCache(c)) as Arc<dyn Cache>),
            http: http.map(|h| Arc::new(PyHttp(h)) as Arc<dyn HttpClient>),
            credentials: object(credentials)?,
            clock: clock.map(py_clock),
            monotonic: monotonic.map(py_clock),
            labels: object(labels)?,
        };
        let inner = self.inner.instance(install, opts);
        Ok(Instance {
            name: inner.name().to_string(),
            install: inner.install().to_string(),
            resting_until: AtomicU64::new(inner.resting_until().to_bits()),
            inner: Mutex::new(inner),
        })
    }
}

/// The instance's lock is only ever waited on with the GIL released: a call
/// holds it while its Python callbacks take the GIL. What getters read is
/// kept outside it, so they never wait out a call.
#[pyclass(frozen, module = "pulzr_package_host._core")]
struct Instance {
    name: String,
    install: String,
    resting_until: AtomicU64,
    inner: Mutex<host::Instance>,
}

/// A panic in one call leaves the instance usable for the next.
fn lock(m: &Mutex<host::Instance>) -> MutexGuard<'_, host::Instance> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[pymethods]
impl Instance {
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    #[getter]
    fn install(&self) -> &str {
        &self.install
    }

    #[getter]
    fn resting_until(&self) -> f64 {
        f64::from_bits(self.resting_until.load(Ordering::Acquire))
    }

    /// The live instance's memory in 64 KiB pages, or None between instances.
    /// Waits for a call in progress, with the GIL released.
    fn memory_pages(&self, py: Python<'_>) -> Option<u64> {
        py.detach(|| lock(&self.inner).memory_pages())
    }

    /// The answer to `event` (JSON) as JSON, or None after any failure.
    #[pyo3(signature = (event, credentials=None))]
    fn call(
        &self,
        py: Python<'_>,
        event: &str,
        credentials: Option<&str>,
    ) -> PyResult<Option<String>> {
        let event = parse(event)?;
        let creds: Option<Credentials> = credentials.map(|c| object(Some(c))).transpose()?;
        let answer = py.detach(|| {
            let mut inner = lock(&self.inner);
            let answer = inner.call(&event, creds.as_ref());
            self.resting_until
                .store(inner.resting_until().to_bits(), Ordering::Release);
            answer
        });
        Ok(answer.map(|a| Value::Object(a).to_string()))
    }
}

/// The host's log, into Python's `logging` as `pulzr_host`, the logger the
/// services already configure.
struct PyLog;

impl log::Log for PyLog {
    fn enabled(&self, m: &log::Metadata<'_>) -> bool {
        m.level() <= log::Level::Info
    }

    fn log(&self, r: &log::Record<'_>) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let level = match r.level() {
            log::Level::Error => 40,
            log::Level::Warn => 30,
            log::Level::Info => 20,
            _ => 10,
        };
        let message = r.args().to_string();
        Python::attach(|py| {
            let _ = py
                .import("logging")
                .and_then(|l| l.call_method1("getLogger", ("pulzr_host",)))
                .and_then(|l| l.call_method1("log", (level, message)));
        });
    }

    fn flush(&self) {}
}

#[pymodule]
mod _core {
    #[pymodule_export]
    use super::{Host, Instance, LoadError, Module, NativeMemoryState};

    use pyo3::prelude::*;

    #[pymodule_init]
    fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
        if log::set_logger(&super::PyLog).is_ok() {
            log::set_max_level(log::LevelFilter::Info);
        }
        m.add("MAX_FUEL", pulzr_package_host::MAX_FUEL)?;
        m.add("MAX_MEMORY_MIB", pulzr_package_host::MAX_MEMORY_MIB)?;
        m.add("DEFAULT_FUEL", pulzr_package_host::DEFAULT_FUEL)?;
        m.add("DEFAULT_MEMORY_MIB", pulzr_package_host::DEFAULT_MEMORY_MIB)?;
        m.add("DEFAULT_STATE_KIB", pulzr_package_host::DEFAULT_STATE_KIB)?;
        m.add("MAX_STATE_KIB", pulzr_package_host::MAX_STATE_KIB)?;
        m.add("MAX_KEY", pulzr_package_host::MAX_KEY)?;
        m.add("MAX_TTL_S", pulzr_package_host::MAX_TTL_S)?;
        m.add("BREAKER_FAILURES", pulzr_package_host::BREAKER_FAILURES)?;
        m.add("BREAKER_SECONDS", pulzr_package_host::BREAKER_SECONDS)?;
        m.add("MAX_ANSWER", pulzr_package_host::MAX_ANSWER)?;
        m.add("ABI_VERSIONS", pulzr_package_host::ABI_VERSIONS.to_vec())?;
        m.add("HTTP_TIMEOUT_S", pulzr_package_host::http::TIMEOUT_S)?;
        m.add("HTTP_MAX_BODY", pulzr_package_host::http::MAX_BODY)?;
        m.add("HTTP_MAX_REQUESTS", pulzr_package_host::http::MAX_REQUESTS)?;
        m.add("HTTP_MAX_BATCH", pulzr_package_host::http::MAX_BATCH)?;
        m.add("HTTP_MAX_CACHE_S", pulzr_package_host::http::MAX_CACHE_S)?;
        Ok(())
    }
}
