//! A compile service for an editor of native codecs: one file of Rust against
//! pulzr-codec-sdk, to the native codec the runtime loads.
//!
//!   POST /build   {source}  ->  {wasm, bytes, warnings} | {errors}
//!   GET  /health
//!
//! rustc directly, not cargo: the only crate a codec can use is the SDK,
//! prebuilt into the image (PULZR_SDK_RLIB), so there is no registry, no
//! Cargo.toml and no build script to run. What a source can still do at
//! compile time is read files (`include_bytes!`, `include_str!`) and burn
//! CPU. So:
//!
//! - rustc runs with an empty environment, under ulimit, and the service is
//!   meant to run where there is nothing to read: no secrets in its
//!   environment or on its disk, no service account token, a read-only root.
//! - One build at a time by default (BUILD_WORKERS), each in a directory with
//!   an unguessable name, removed when it ends: a source cannot read another
//!   caller's source by its path, or through /proc/<pid>/cwd, while both
//!   build. Raise BUILD_WORKERS only where every caller may read every other
//!   caller's code.
//!
//! The runtime checks the module it gets as it checks any native codec.

use crate::auth::Auth;
use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode, header};
use base64::Engine as _;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

/// The largest source taken.
const MAX_SOURCE: usize = 256 * 1024;
/// What fits a /decode body (512 KB) as base64 with room for the input.
const MAX_WASM: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);

pub struct Builder {
    pub auth: Auth,
    rustc: String,
    sdk: PathBuf,
    gate: Semaphore,
    // ponytail: a 32-entry memo for Run-then-Save of the same source; an LRU if builds pile up.
    memo: Mutex<Vec<([u8; 32], Value)>>,
}

impl Builder {
    pub fn from_env() -> Self {
        let var = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
        Builder {
            auth: Auth::from_env(),
            rustc: var("RUSTC", "rustc"),
            sdk: var("PULZR_SDK_RLIB", "/opt/pulzr/libpulzr_codec_sdk.rlib").into(),
            gate: Semaphore::new(var("BUILD_WORKERS", "1").parse().unwrap_or(1)),
            memo: Mutex::new(Vec::new()),
        }
    }

    /// The answer for one source: never an Err, a compiler's complaint is
    /// `{errors}` like a codec's own.
    pub async fn build(&self, source: &str) -> Value {
        let key = *blake3::hash(source.as_bytes()).as_bytes();
        if let Some((_, v)) = self.memo.lock().unwrap().iter().find(|(k, _)| *k == key) {
            return v.clone();
        }
        let _permit = self.gate.acquire().await.expect("open");
        let out = match self.compile(source).await {
            Ok(v) | Err(v) => v,
        };
        let mut memo = self.memo.lock().unwrap();
        memo.retain(|(k, _)| *k != key);
        memo.push((key, out.clone()));
        if memo.len() > 32 {
            memo.remove(0);
        }
        out
    }

    async fn compile(&self, source: &str) -> Result<Value, Value> {
        let fail = |m: String| json!({"errors": [{"message": m}]});
        let dir = tempdir().map_err(|e| fail(format!("no room to build: {e}")))?;
        let _clean = Cleanup(dir.clone());
        std::fs::write(dir.join("decoder.rs"), source).map_err(|e| fail(e.to_string()))?;
        let sdk = self.sdk.display().to_string();
        // ulimit: 2 GB of address space and 60 s of CPU, so a source that
        // makes rustc spin or balloon ends its own build and not the pod.
        let script = format!(
            "ulimit -v 2097152 -t 60; exec {} decoder.rs --crate-name codec --crate-type cdylib --edition 2024 \
             --target wasm32-unknown-unknown -C opt-level=s -C lto -C panic=abort -C strip=symbols \
             -C codegen-units=1 --extern pulzr_codec_sdk={sdk} -L dependency={} \
             --error-format=json -o codec.wasm",
            self.rustc,
            self.sdk
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        );
        let child = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .current_dir(&dir)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| fail(format!("rustc did not start: {e}")))?;
        let out = tokio::time::timeout(TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| {
                fail(format!(
                    "the build took longer than {} s",
                    TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| fail(e.to_string()))?;
        let (errors, warnings) = diagnostics(&String::from_utf8_lossy(&out.stderr));
        if !out.status.success() {
            // Nothing rustc could word as a diagnostic (killed by a limit, or
            // not started): its own last words.
            let errors = if errors.is_empty() {
                let text = String::from_utf8_lossy(&out.stderr);
                let plain: Vec<&str> = text.lines().filter(|l| !l.starts_with('{')).collect();
                vec![
                    json!({"message": if plain.is_empty() { "rustc failed".to_string() } else { plain.join("\n") }}),
                ]
            } else {
                errors
            };
            return Err(json!({"errors": errors, "warnings": warnings}));
        }
        let wasm = std::fs::read(dir.join("codec.wasm")).map_err(|e| fail(e.to_string()))?;
        if wasm.len() > MAX_WASM {
            return Err(fail(format!(
                "the module is {} KB; a codec is at most {} KB",
                wasm.len() / 1024,
                MAX_WASM / 1024
            )));
        }
        Ok(json!({
            "wasm": base64::engine::general_purpose::STANDARD.encode(&wasm),
            "bytes": wasm.len(),
            "warnings": warnings,
        }))
    }
}

/// rustc's JSON diagnostics as the editor marks them: where (in decoder.rs),
/// what, and rustc's own rendering of it.
fn diagnostics(stderr: &str) -> (Vec<Value>, Vec<Value>) {
    let (mut errors, mut warnings) = (Vec::new(), Vec::new());
    for line in stderr.lines() {
        let Ok(d) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let level = d["level"].as_str().unwrap_or("");
        let message = d["message"].as_str().unwrap_or("").to_string();
        // "aborting due to 2 previous errors" says nothing the errors did not.
        if message.starts_with("aborting due to") || level.is_empty() {
            continue;
        }
        let span = d["spans"].as_array().and_then(|s| {
            s.iter()
                .find(|s| s["is_primary"].as_bool() == Some(true) && s["file_name"] == "decoder.rs")
        });
        let mut entry =
            json!({"message": message, "rendered": d["rendered"].as_str().unwrap_or("")});
        if let Some(s) = span {
            for (k, from) in [
                ("line", "line_start"),
                ("column", "column_start"),
                ("endLine", "line_end"),
                ("endColumn", "column_end"),
            ] {
                entry[k] = s[from].clone();
            }
        }
        match level {
            "error" | "error: internal compiler error" => errors.push(entry),
            "warning" => warnings.push(entry),
            _ => {}
        }
    }
    (errors, warnings)
}

/// A fresh directory named by 128 random bits, readable by this user alone.
fn tempdir() -> std::io::Result<PathBuf> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let dir = std::env::temp_dir().join(format!("pulzr-build-{}", hex::encode(bytes)));
    std::fs::create_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn send(status: StatusCode, body: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

pub async fn handle(b: Arc<Builder>, req: Request<Body>) -> Response<Body> {
    let err = |s: StatusCode, m: &str| send(s, json!({"error": m}));
    match (req.method().as_str(), req.uri().path()) {
        ("GET", "/health") => {
            return send(
                StatusCode::OK,
                json!({"status": "ok", "sdk": b.sdk.exists()}),
            );
        }
        ("POST", "/build") => {}
        _ => return err(StatusCode::NOT_FOUND, "Not found"),
    }
    if !b.auth.configured() {
        return err(StatusCode::SERVICE_UNAVAILABLE, b.auth.missing());
    }
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(String::from);
    if !b.auth.verify(auth.as_deref()).await {
        return err(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let Ok(bytes) = to_bytes(req.into_body(), MAX_SOURCE + 4096).await else {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
    };
    let source = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v["source"].as_str().map(String::from));
    let Some(source) = source.filter(|s| !s.trim().is_empty()) else {
        return err(StatusCode::BAD_REQUEST, "source is the Rust to build");
    };
    send(StatusCode::OK, b.build(&source).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_point_into_the_source() {
        let stderr = r#"{"$message_type":"diagnostic","message":"cannot find value `x` in this scope","level":"error","spans":[{"file_name":"decoder.rs","line_start":3,"line_end":3,"column_start":5,"column_end":6,"is_primary":true}],"rendered":"error[E0425]: ..."}
{"$message_type":"diagnostic","message":"unused variable: `b`","level":"warning","spans":[{"file_name":"decoder.rs","line_start":1,"line_end":1,"column_start":11,"column_end":12,"is_primary":true}],"rendered":"warning: ..."}
{"$message_type":"diagnostic","message":"aborting due to 1 previous error","level":"error","spans":[],"rendered":"error: aborting"}"#;
        let (e, w) = diagnostics(stderr);
        assert_eq!(e.len(), 1);
        assert_eq!(
            (e[0]["line"].as_u64(), e[0]["column"].as_u64()),
            (Some(3), Some(5))
        );
        assert_eq!(w.len(), 1);
    }
}
