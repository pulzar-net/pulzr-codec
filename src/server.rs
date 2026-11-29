//! The HTTP API: the same routes, bodies, status codes and error texts as the
//! quickjs-emscripten runtime it replaced, so a caller of that one calls this
//! unchanged.
//!
//!   POST /decode, /encode           {package_hash, decoder_source | decoder_wasm, input}
//!   POST /library/decode, /encode   {package_hash, decoder_source?, input}
//!   GET  /health
//!
//! `decoder_wasm` (a native codec's module, base64) is the one addition; a
//! body without it is read exactly as before.

use crate::auth::Auth;
use crate::runtime::{self, Code, Kind, Outcome, Runtime};
use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode, header};
use base64::Engine as _;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Semaphore;

const MAX_BODY: usize = 512 * 1024;

/// The earlier runtime's worker pool, as a bound on calls running at once and a
/// bound on calls waiting: past the queue the caller gets 503 and keeps the
/// frame raw, which is cheaper for everyone than a queue that outlives its
/// callers.
pub struct Gate {
    sem: Semaphore,
    pub busy: AtomicUsize,
    pub queued: AtomicUsize,
    max_queue: usize,
}

impl Gate {
    pub fn new(workers: usize, max_queue: usize) -> Self {
        Gate {
            sem: Semaphore::new(workers),
            busy: AtomicUsize::new(0),
            queued: AtomicUsize::new(0),
            max_queue,
        }
    }

    async fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let permit = match self.sem.try_acquire() {
            Ok(p) => p,
            Err(_) => {
                if self.queued.fetch_add(1, Ordering::SeqCst) >= self.max_queue {
                    self.queued.fetch_sub(1, Ordering::SeqCst);
                    return None;
                }
                let p = self.sem.acquire().await.expect("open");
                self.queued.fetch_sub(1, Ordering::SeqCst);
                p
            }
        };
        self.busy.fetch_add(1, Ordering::SeqCst);
        let out = tokio::task::spawn_blocking(f).await.ok();
        self.busy.fetch_sub(1, Ordering::SeqCst);
        drop(permit);
        out
    }
}

pub struct App {
    pub rt: Arc<Runtime>,
    pub auth: Auth,
    pub customer: Gate,
    pub library: Gate,
}

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

impl App {
    pub fn new(rt: Arc<Runtime>) -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        App {
            rt,
            auth: Auth::from_env(),
            customer: Gate::new(
                env("DECODER_WORKERS", cpus.min(4)),
                env("DECODER_MAX_QUEUE", 64),
            ),
            library: Gate::new(env("LIBRARY_WORKERS", 1), env("LIBRARY_MAX_QUEUE", 32)),
        }
    }
}

fn send(status: u16, body: impl serde::Serialize) -> Response<Body> {
    let text = serde_json::to_string(&body).unwrap();
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, text.len())
        .body(Body::from(text))
        .unwrap()
}

fn error(status: u16, msg: &str) -> Response<Body> {
    send(status, json!({ "error": msg }))
}

pub async fn handle(app: Arc<App>, req: Request<Body>) -> Response<Body> {
    let path = req.uri().path().to_string();
    let post = req.method() == "POST";
    if path == "/health" && req.method() == "GET" {
        return health(&app);
    }
    if path == "/bundle" && post {
        return bundle(&app, req).await;
    }
    let (kind, func) = match path.as_str() {
        "/decode" => (Kind::Customer, "decodeUplink"),
        "/encode" => (Kind::Customer, "encodeDownlink"),
        "/library/decode" => (Kind::Library, "decodeUplink"),
        "/library/encode" => (Kind::Library, "encodeDownlink"),
        _ => return error(404, "Not found"),
    };
    if !post {
        return error(404, "Not found");
    }
    if !app.auth.configured() {
        return error(503, app.auth.missing());
    }
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(String::from);
    if !app.auth.verify(auth.as_deref()).await {
        return error(401, "Unauthorized");
    }
    let max = match kind {
        Kind::Customer => MAX_BODY,
        Kind::Library => app.rt.library.limits.max_source_bytes + 512 * 1024,
    };
    let bytes = match to_bytes(req.into_body(), max).await {
        Ok(b) => b,
        Err(_) => return error(413, "body too large"),
    };
    let Ok(body) = serde_json::from_slice::<Value>(&bytes) else {
        return error(400, "invalid JSON");
    };
    let str_field = |k: &str| body.get(k).and_then(Value::as_str).map(String::from);
    let hash = str_field("package_hash");
    let source = str_field("decoder_source");
    let wasm = match body.get("decoder_wasm") {
        None => None,
        Some(v) => match v
            .as_str()
            .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        {
            Some(w) => Some(w),
            None => return error(400, "decoder_wasm must be a WASM module in base64"),
        },
    };
    let valid = match kind {
        Kind::Customer => hash.is_some() && (source.is_some() || wasm.is_some()),
        Kind::Library => {
            hash.is_some() && (body.get("decoder_source").is_none() || source.is_some())
        }
    };
    if !body.is_object() || !valid {
        return error(
            400,
            match kind {
                Kind::Customer => "package_hash and decoder_source are required",
                Kind::Library => {
                    "package_hash is required, and decoder_source must be a string when sent"
                }
            },
        );
    }
    // `input ?? {}`, as the codec's own JSON.parse will read it: the text as
    // sent, not `body`'s Value written out again, which changed the last
    // digit of a 17-digit float (12.479639053344727 came out ...728).
    let input = input_text(&bytes);
    let hash = hash.unwrap();
    let rt = app.rt.clone();
    let gate = match kind {
        Kind::Customer => &app.customer,
        Kind::Library => &app.library,
    };
    let out = gate
        .run(move || {
            let code = match (&wasm, &source) {
                (Some(w), _) => Some(Code::Native(w)),
                (None, Some(s)) => Some(Code::Js(s)),
                _ => None,
            };
            // A panic in the host is the one failure wasmtime does not contain.
            // It ends this call as an error, like any codec failure, and never
            // the process or another call.
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                rt.run(kind, func, &hash, code, &input)
            }))
            .unwrap_or_else(|_| {
                runtime::fail(match kind {
                    Kind::Customer => "decoder failed: the runtime failed on this call",
                    Kind::Library => "codec failed: the runtime failed on this call",
                })
            })
        })
        .await;
    match out {
        None => error(503, "overloaded"),
        Some(Outcome::Missing) => error(409, "source required"),
        // 200 even with errors: the codec's failure is a result, not a fault
        // of this service, and the caller keeps the frame either way.
        Some(Outcome::Answer(mut a)) => {
            a.insert(
                "engine".into(),
                runtime::raw(serde_json::to_string(&app.rt.engine_name).unwrap()),
            );
            send(200, a)
        }
    }
}

/// A codec with its libraries' modules ahead of it (bundle.rs). The caller
/// fetched the libraries: `{codec, libraries: {name: {label, manifest,
/// files: {path: text}}}}` in, `{source, sha256, modules}` out, 422 with the
/// author's error when it cannot be bundled.
async fn bundle(app: &App, req: Request<Body>) -> Response<Body> {
    if !app.auth.configured() {
        return error(503, app.auth.missing());
    }
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(String::from);
    if !app.auth.verify(auth.as_deref()).await {
        return error(401, "Unauthorized");
    }
    let Ok(bytes) = to_bytes(req.into_body(), 4 * 1024 * 1024).await else {
        return error(413, "body too large");
    };
    let Ok(body) = serde_json::from_slice::<Value>(&bytes) else {
        return error(400, "invalid JSON");
    };
    let Some(codec) = body.get("codec").and_then(Value::as_str) else {
        return error(400, "codec is required");
    };
    let mut libs = std::collections::BTreeMap::new();
    for (name, lib) in body
        .get("libraries")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let files = lib.get("files").and_then(Value::as_object).map(|f| {
            f.iter()
                .filter_map(|(k, v)| v.as_str().map(|t| (k.clone(), t.to_string())))
                .collect()
        });
        let (Some(files), Some(manifest)) = (files, lib.get("manifest")) else {
            return error(400, "each library is {label, manifest, files}");
        };
        let label = lib
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or(name)
            .to_string();
        libs.insert(
            name.clone(),
            crate::bundle::Library {
                label,
                manifest: manifest.clone(),
                files,
            },
        );
    }
    match crate::bundle::bundle(codec, &libs) {
        Ok(b) => {
            use sha2::Digest;
            let sha = hex::encode(sha2::Sha256::digest(b.source.as_bytes()));
            send(
                200,
                json!({"source": b.source, "sha256": sha, "modules": b.modules}),
            )
        }
        Err(e) => error(422, &e),
    }
}

fn health(app: &App) -> Response<Body> {
    let c = &app.rt.customer.limits;
    let l = &app.rt.library.limits;
    let n = |g: &Gate| {
        (
            g.busy.load(Ordering::SeqCst),
            g.queued.load(Ordering::SeqCst),
        )
    };
    let (cb, cq) = n(&app.customer);
    let (lb, lq) = n(&app.library);
    send(
        200,
        json!({
            "status": "ok", "engine": app.rt.engine_name, "busy": cb, "queued": cq,
            "limits": {"timeMs": c.time_ms, "memoryBytes": c.memory_bytes, "stackBytes": c.stack_bytes,
                "cacheEntries": c.cache_entries, "maxOutputBytes": c.max_output_bytes, "maxSourceBytes": c.max_source_bytes},
            "library": {"busy": lb, "queued": lq, "limits": {"timeMs": l.time_ms, "memoryBytes": l.memory_bytes,
                "stackBytes": l.stack_bytes, "loadMs": l.load_ms, "maxSourceBytes": l.max_source_bytes,
                "maxOutputBytes": l.max_output_bytes, "cacheBytes": l.cache_bytes}},
        }),
    )
}

/// The request's `input` as sent, `{}` when absent or null.
fn input_text(body: &[u8]) -> String {
    match serde_json::from_slice::<std::collections::HashMap<String, &serde_json::value::RawValue>>(
        body,
    )
    .ok()
    .and_then(|m| m.get("input").map(|r| r.get().to_string()))
    {
        Some(t) if t != "null" => t,
        _ => "{}".to_string(),
    }
}

#[test]
fn input_reaches_the_codec_as_sent() {
    assert_eq!(
        input_text(br#"{"input":{"x":12.479639053344727}}"#),
        r#"{"x":12.479639053344727}"#
    );
    assert_eq!(input_text(br#"{"input":null}"#), "{}");
    assert_eq!(input_text(br#"{"package_hash":"h"}"#), "{}");
}
