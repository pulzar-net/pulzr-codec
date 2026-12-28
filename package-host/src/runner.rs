//! `pulzr-package-host test`: a package's `tests/*.jsonl` through this host,
//! read and checked as `pulzr-pkg test` reads and checks them. One instance
//! per install named in a file, state shared across files, the instance's
//! clock and credentials from the case that made it.
//!
//! What it does not do is `pulzr-pkg validate`'s JSON Schema work (the
//! manifest, and a gateway answer's protocol bodies against the protocol's
//! schema): that is the validator's, and stays in pulzr-pkg. Everything the
//! host decides is here.
//!
//! `--dump FILE` writes each case's answer and metering as JSON lines,
//! `conformance/pulzr_host_dump.py` writes the same from pulzr_host, and CI
//! compares the two.

use crate::pyjson::{self, eq, str_of};
use crate::{Host, InstanceOptions, MAX_FUEL};
use serde_json::{Map, Value, json};
use sha2::Digest;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const KINDS: [(&str, &str, &str); 3] = [
    ("gateway.json", "gateway", "adapter"),
    ("driver.json", "carrier", "driver"),
    ("integration.json", "integration", "module"),
];
pub const PROTOCOL_KINDS: [&str; 5] = ["up", "state", "settings", "event", "cmd/res"];

#[derive(Default)]
pub struct Options {
    /// The manifest, if not one of [`KINDS`], relative to the package.
    pub manifest: Option<PathBuf>,
    pub verbose: bool,
    pub dump: Option<PathBuf>,
}

fn manifest_path(dir: &Path, opts: &Options) -> Result<PathBuf, String> {
    if let Some(m) = &opts.manifest {
        return Ok(dir.join(m));
    }
    KINDS
        .iter()
        .map(|(f, _, _)| dir.join(f))
        .find(|p| p.exists())
        .ok_or_else(|| {
            "no gateway.json, driver.json or integration.json here (--manifest names another)"
                .into()
        })
}

/// The kind and the key of its module object.
pub fn kind_of(path: &Path, manifest: &Value) -> Result<(&'static str, String), String> {
    let file = path.file_name().and_then(|f| f.to_str()).unwrap_or("");
    let (kind, key) = match KINDS.iter().find(|(f, _, _)| *f == file) {
        Some((_, k, key)) => (*k, Some(key.to_string())),
        None => (
            "other",
            manifest.as_object().and_then(|m| {
                m.iter()
                    .find(|(_, v)| v.get("runtime").and_then(Value::as_str) == Some("wasm"))
                    .map(|(k, _)| k.clone())
            }),
        ),
    };
    match key {
        Some(k) if manifest.get(&k).is_some_and(Value::is_object) => Ok((kind, k)),
        _ => Err(format!(
            "{}: no module object (adapter, driver, module, or one with \"runtime\": \"wasm\")",
            path.display()
        )),
    }
}

fn topic_matches(filter: &str, topic: &str) -> bool {
    let f: Vec<&str> = filter.split('/').collect();
    let t: Vec<&str> = topic.split('/').collect();
    for (i, level) in f.iter().enumerate() {
        if *level == "#" {
            return true;
        }
        if i >= t.len() || !(*level == "+" || *level == t[i]) {
            return false;
        }
    }
    f.len() == t.len()
}

fn repr(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(s)) => format!("'{s}'"),
        Some(other) => str_of(other),
    }
}

/// What the platform would refuse in a gateway package's answer, but for its
/// protocol bodies and device keys against the protocol's schema
/// (`pulzr-pkg test` checks those).
pub fn check_gateway_answer(manifest: &Value, answer: &Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    let prefix = manifest
        .pointer("/adapter/prefix")
        .map(str_of)
        .unwrap_or_default();
    for m in answer
        .get("protocol")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let kind = m.get("kind");
        if !kind
            .and_then(Value::as_str)
            .is_some_and(|k| PROTOCOL_KINDS.contains(&k))
        {
            out.push(format!("protocol kind {} is not one", repr(kind)));
            continue;
        }
        let adapter = m.get("adapter").map(str_of).unwrap_or_default();
        if !adapter.starts_with(&format!("{prefix}-")) {
            out.push(format!("speaks as {adapter}, not as {prefix}-"));
        }
    }
    let grants: Vec<String> = manifest
        .pointer("/broker/adapter")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|g| g.get("allow").and_then(Value::as_str) == Some("publish"))
        .filter_map(|g| g.get("topic").and_then(Value::as_str).map(String::from))
        .collect();
    for p in answer
        .get("publish")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let topic = p.get("topic").and_then(Value::as_str).unwrap_or("");
        if !grants.iter().any(|f| topic_matches(f, topic)) {
            out.push(format!(
                "may not publish on {}",
                p.get("topic").map_or_else(|| "None".to_string(), str_of)
            ));
        }
    }
    out
}

/// What the connectivity service would refuse in a carrier driver's answer,
/// and what the platform refuses in an integration's answer to an operation.
pub fn check_ok_error_answer(answer: &Map<String, Value>, who: &str) -> Vec<String> {
    let mut out = Vec::new();
    if answer.contains_key("ok") == answer.contains_key("error") {
        out.push(format!("{who} answer has exactly one of ok and error"));
    }
    if let Some(error) = answer.get("error").filter(|e| !e.is_null()) {
        match error.get("message") {
            Some(Value::String(_)) => {
                let status = error.get("status");
                let ok = match status {
                    Some(Value::Number(n)) => n.as_i64().is_some_and(|s| (400..600).contains(&s)),
                    _ => false,
                };
                if !ok {
                    out.push(format!(
                        "error status {} is not 400 to 599 (the caller would get 502)",
                        repr(status)
                    ));
                }
            }
            _ => out.push(r#"error is {"message": text, "status": 400 to 599}"#.into()),
        }
    }
    if let Some(stale) = answer.get("invalidate").filter(|v| !v.is_null()) {
        if !stale
            .as_array()
            .is_some_and(|a| a.iter().all(Value::is_string))
        {
            out.push("invalidate is a list of URLs".into());
        }
    }
    out
}

pub fn check_carrier_answer(answer: &Map<String, Value>) -> Vec<String> {
    check_ok_error_answer(answer, "a carrier")
}

/// What the platform refuses in an integration's answer to `event`: an
/// operation's is a carrier's shape, a login's is [`crate::login`]'s.
pub fn check_integration_answer(event: &Value, answer: &Map<String, Value>) -> Vec<String> {
    if event.get("op").is_some() {
        return check_ok_error_answer(answer, "an integration");
    }
    if event.get("event").and_then(Value::as_str) == Some("login") {
        return match crate::login::read_answer(answer) {
            Ok(_) => vec![],
            Err(e) => vec![e],
        };
    }
    vec![]
}

/// What the platform refuses in an integration's login recipes beyond their
/// schema: [`crate::login::Recipe::validate`]'s, a second recipe by one id, a
/// credential the manifest does not declare, a wasm recipe without a module.
pub fn check_recipes(manifest: &Value) -> Vec<String> {
    let recipes = match crate::login::Recipe::all(manifest) {
        Ok(r) => r,
        Err(e) => return vec![e],
    };
    let fields = manifest
        .pointer("/credentials/properties")
        .and_then(Value::as_object);
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (i, r) in recipes.iter().enumerate() {
        if !seen.insert(r.id.as_str()) {
            out.push(format!("login/{i}: a second recipe {}", r.id));
        }
        for c in &r.credentials {
            if !fields.is_some_and(|f| f.contains_key(c)) {
                out.push(format!(
                    "login/{i}: names credential {c}, which credentials does not declare"
                ));
            }
        }
        if r.wasm.is_some() && !manifest.get("module").is_some_and(Value::is_object) {
            out.push(format!("login/{i}: a wasm recipe needs the module"));
        }
    }
    out
}

/// `got` holds everything `want` says (lists in order, objects by key).
pub fn matches(want: &Value, got: &Value) -> bool {
    match want {
        Value::Object(w) => got.as_object().is_some_and(|g| {
            w.iter()
                .all(|(k, v)| g.get(k).is_some_and(|x| matches(v, x)))
        }),
        Value::Array(w) => got
            .as_array()
            .is_some_and(|g| w.len() == g.len() && w.iter().zip(g).all(|(a, b)| matches(a, b))),
        _ => eq(want, got),
    }
}

/// Runs the package in `dir`; Ok when every case passed. Lines go to `out`.
pub fn run(dir: &Path, opts: &Options, out: &mut dyn Write) -> Result<(usize, usize), String> {
    let path = manifest_path(dir, opts)?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let manifest: Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let (kind, key) = kind_of(&path, &manifest)?;
    let module = &manifest[&key];
    let mut problems = Vec::new();
    let file = module.get("module").map(str_of).unwrap_or_default();
    let wasm_path = dir.join("dist").join(&file);
    let host = Host::new(MAX_FUEL).map_err(|e| format!("{e:#}"))?;
    let name = manifest.get("id").map(str_of).unwrap_or_else(|| {
        path.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module")
            .to_string()
    });
    let mut loaded = None;
    match std::fs::read(&wasm_path) {
        Err(_) => problems.push(format!("dist/{file}: missing (pulzr-pkg build)")),
        Ok(wasm) => {
            let digest = hex::encode(sha2::Sha256::digest(&wasm));
            if module.get("sha256").and_then(Value::as_str) != Some(digest.as_str()) {
                problems.push(format!(
                    "dist/{file} does not match {key}.sha256 (pulzr-pkg build writes it)"
                ));
            }
            match host.load(&wasm, module, &name) {
                Ok(m) => loaded = Some(m),
                Err(e) => problems.push(e.0),
            }
        }
    }
    if let Some(fuel) = module.pointer("/limits/fuel").and_then(Value::as_u64) {
        if fuel > MAX_FUEL {
            problems.push(format!(
                "{key}.limits.fuel {fuel} is past the platform's {MAX_FUEL}; calls get the platform's"
            ));
        }
    }
    if kind == "integration" {
        problems.extend(
            check_recipes(&manifest)
                .into_iter()
                .map(|p| format!("{}: {p}", path.display())),
        );
    }
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    let loaded = loaded.unwrap();
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir.join("tests"))
        .map(|d| {
            d.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    if files.is_empty() {
        return Err("no tests/*.jsonl".into());
    }
    let mut dump = match &opts.dump {
        Some(p) => Some(std::fs::File::create(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    };
    let state: Arc<dyn crate::state::StateStore> = Arc::new(crate::state::MemoryState::system());
    let (mut failures, mut total) = (0usize, 0usize);
    for f in &files {
        let fname = f
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let mut instances: HashMap<String, crate::Instance> = HashMap::new();
        let body = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        for (n, line) in body.lines().enumerate() {
            let n = n + 1;
            if line.trim().is_empty() || line.trim_start().starts_with("//") {
                continue;
            }
            let case: Value =
                serde_json::from_str(line).map_err(|e| format!("{fname}:{n}: {e}"))?;
            let install = case
                .get("install")
                .map(str_of)
                .unwrap_or_else(|| "test".into());
            let inst = instances.entry(install.clone()).or_insert_with(|| {
                let now = case.get("now").and_then(Value::as_f64).unwrap_or(0.0);
                let mut labels = Map::new();
                labels.insert("org".into(), Value::String(install.clone()));
                labels.insert(
                    "package".into(),
                    manifest.get("id").cloned().unwrap_or(Value::Null),
                );
                labels.insert(
                    "version".into(),
                    manifest.get("version").cloned().unwrap_or(Value::Null),
                );
                loaded.instance(
                    &install,
                    InstanceOptions {
                        state: Some(state.clone()),
                        labels,
                        credentials: case
                            .get("credentials")
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default(),
                        clock: Some(Arc::new(move || now)),
                        ..Default::default()
                    },
                )
            });
            total += 1;
            let event = case
                .get("event")
                .ok_or_else(|| format!("{fname}:{n}: no event"))?;
            let answer = inst.call(event, None);
            let mut problems = Vec::new();
            match &answer {
                None => problems.push("the module failed (see the log above)".to_string()),
                Some(a) => {
                    match kind {
                        "gateway" => problems.extend(check_gateway_answer(&manifest, a)),
                        "carrier" => problems.extend(check_carrier_answer(a)),
                        "integration" => problems.extend(check_integration_answer(event, a)),
                        _ => {}
                    }
                    let got = Value::Object(a.clone());
                    if let Some(want) = case.get("expect") {
                        if !eq(want, &got) {
                            problems.push(format!(
                                "expected {}\n           got {}",
                                pyjson::dumps(want, true),
                                pyjson::dumps(&got, true)
                            ));
                        }
                    }
                    if let Some(want) = case.get("expect_contains") {
                        if !matches(want, &got) {
                            problems.push(format!(
                                "expected at least {}\n           got {}",
                                pyjson::dumps(want, true),
                                pyjson::dumps(&got, true)
                            ));
                        }
                    }
                }
            }
            let name = case
                .get("name")
                .map(str_of)
                .unwrap_or_else(|| format!("{fname}:{n}"));
            if let Some(d) = &mut dump {
                let usage: Vec<Value> = host
                    .usage()
                    .drain()
                    .into_iter()
                    .map(|r| {
                        let counts: Map<String, Value> = r
                            .counts
                            .iter()
                            .filter(|(k, _)| **k != "cpu_ms")
                            .map(|(k, v)| (k.to_string(), json!(v)))
                            .collect();
                        json!({"install": r.install, "module": r.module, "counts": counts, "labels": r.labels})
                    })
                    .collect();
                let row = json!({"file": fname, "line": n, "name": name,
                                 "answer": answer.clone().map(Value::Object), "usage": usage});
                writeln!(d, "{row}").map_err(|e| e.to_string())?;
            }
            if !problems.is_empty() {
                failures += 1;
                let _ = writeln!(out, "FAIL {name}\n  {}", problems.join("\n  "));
            } else if opts.verbose {
                let _ = writeln!(out, "ok   {name}");
            }
        }
    }
    let _ = writeln!(out, "{} of {total} passed", total - failures);
    if failures > 0 {
        return Err(format!("{failures} failed"));
    }
    Ok((total, failures))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_as_pulzr_pkg_makes_them() {
        assert!(matches(
            &json!({"a": [{"b": 1}]}),
            &json!({"a": [{"b": 1, "c": 2}], "d": 3})
        ));
        assert!(!matches(
            &json!({"a": [{"b": 1}]}),
            &json!({"a": [{"b": 1}, {"b": 2}]})
        ));
        assert!(topic_matches("a/+/c", "a/b/c") && !topic_matches("a/+", "a/b/c"));
        assert!(topic_matches("a/#", "a/b/c"));
        let a = |v: Value| v.as_object().unwrap().clone();
        assert!(check_carrier_answer(&a(json!({"ok": {"iccid": "1"}}))).is_empty());
        assert!(
            check_carrier_answer(&a(json!({"error": {"message": "x", "status": 404}}))).is_empty()
        );
        assert!(!check_carrier_answer(&a(json!({}))).is_empty());
        assert!(!check_carrier_answer(&a(json!({"ok": 1, "error": {}}))).is_empty());
        assert!(
            check_carrier_answer(&a(json!({"error": {"message": "x", "status": 200}})))
                .iter()
                .any(|p| p.contains("400 to 599"))
        );
        assert!(
            !check_carrier_answer(&a(json!({"ok": null, "invalidate": "https://x"}))).is_empty()
        );
        let manifest = json!({"adapter": {"prefix": "exbg"},
            "broker": {"adapter": [{"allow": "publish", "topic": "example/down/+"}]}});
        let bad = a(
            json!({"protocol": [{"adapter": "other-1", "kind": "up"}, {"adapter": "exbg-1", "kind": "shout"}],
                           "publish": [{"topic": "elsewhere/x", "payload": ""}]}),
        );
        let p = check_gateway_answer(&manifest, &bad);
        assert!(p.iter().any(|p| p.contains("not as exbg-")), "{p:?}");
        assert!(p.iter().any(|p| p.contains("'shout'")), "{p:?}");
        assert!(
            p.iter().any(|p| p == "may not publish on elsewhere/x"),
            "{p:?}"
        );
    }
}
