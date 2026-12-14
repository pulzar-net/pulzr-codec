//! `pulzr-codec bundle` and `pulzr-codec test`: a package directory's codec
//! with its libraries, and its examples run as Pulzr runs them. For authors,
//! their CI and agents; the platform bundles through `/bundle` with what it
//! fetched itself.
//!
//! A package directory holds `device.json` and `decoder.js` (README,
//! "Libraries"). A library comes from a directory given as `name=path`, or
//! from GitHub at the ref `device.json` names, resolved to its commit.

use crate::bundle::{self, Bundle, Library};
use crate::runtime::{Code, Kind, Outcome, Runtime};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MANIFEST: &str = "pulzr-library.json";

/// `device.json`'s `libraries`: name to {repo, ref}.
pub fn declared(device: &Value) -> Result<BTreeMap<String, (String, String)>> {
    let mut out = BTreeMap::new();
    let Some(libs) = device.get("libraries") else {
        return Ok(out);
    };
    let libs = libs
        .as_object()
        .ok_or_else(|| anyhow!("device.json: libraries is an object"))?;
    for (name, spec) in libs {
        let repo = spec.get("repo").and_then(Value::as_str);
        let r#ref = spec.get("ref").and_then(Value::as_str);
        match (repo, r#ref) {
            (Some(repo), Some(r)) if repo.split('/').count() == 2 => {
                out.insert(name.clone(), (repo.to_string(), r.to_string()));
            }
            _ => bail!(
                "device.json: libraries.{name} is {{\"repo\": \"owner/name\", \"ref\": \"<tag>\"}}"
            ),
        }
    }
    Ok(out)
}

fn from_dir(dir: &Path) -> Result<Library> {
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join(MANIFEST))
            .with_context(|| format!("{}/{MANIFEST}", dir.display()))?,
    )?;
    let mut files = BTreeMap::new();
    if let Some(modules) = manifest.get("modules").and_then(Value::as_object) {
        for path in modules.values().filter_map(Value::as_str) {
            files.insert(
                path.to_string(),
                std::fs::read_to_string(dir.join(path)).with_context(|| path.to_string())?,
            );
        }
    }
    Ok(Library {
        label: format!("{} (local)", dir.display()),
        manifest,
        files,
    })
}

async fn from_github(client: &reqwest::Client, repo: &str, r#ref: &str) -> Result<Library> {
    let get = |url: String, accept: &'static str| {
        let mut req = client
            .get(url)
            .header("User-Agent", "pulzr-codec")
            .header("Accept", accept);
        if let Ok(t) = std::env::var("GITHUB_TOKEN") {
            req = req.bearer_auth(t);
        }
        req
    };
    let commit = get(
        format!("https://api.github.com/repos/{repo}/commits/{}", r#ref),
        "application/vnd.github.sha",
    )
    .send()
    .await?
    .error_for_status()
    .with_context(|| format!("{repo}@{}", r#ref))?
    .text()
    .await?;
    let raw = |path: &str| {
        get(
            format!("https://raw.githubusercontent.com/{repo}/{commit}/{path}"),
            "text/plain",
        )
    };
    let manifest: Value = serde_json::from_str(
        &raw(MANIFEST)
            .send()
            .await?
            .error_for_status()
            .with_context(|| format!("{repo}@{}: {MANIFEST}", r#ref))?
            .text()
            .await?,
    )?;
    let mut files = BTreeMap::new();
    if let Some(modules) = manifest.get("modules").and_then(Value::as_object) {
        for path in modules.values().filter_map(Value::as_str) {
            let text = raw(path)
                .send()
                .await?
                .error_for_status()
                .with_context(|| format!("{repo}: {path}"))?
                .text()
                .await?;
            files.insert(path.to_string(), text);
        }
    }
    Ok(Library {
        label: format!("{repo}@{}", &commit[..12.min(commit.len())]),
        manifest,
        files,
    })
}

/// The package's codec, bundled with its libraries. `local` overrides a
/// library with a directory (`tuya=../pulzr-tuya`).
pub fn bundle_dir(dir: &Path, local: &[String]) -> Result<Bundle> {
    let device: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("device.json")).context("device.json")?,
    )?;
    let codec = std::fs::read_to_string(dir.join("decoder.js")).context("decoder.js")?;
    let mut overrides: BTreeMap<String, PathBuf> = BTreeMap::new();
    for l in local {
        let (name, path) = l
            .split_once('=')
            .ok_or_else(|| anyhow!("{l}: a local library is name=path"))?;
        overrides.insert(name.to_string(), path.into());
    }
    let wanted = declared(&device)?;
    let client = reqwest::Client::new();
    let libs = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut libs = BTreeMap::new();
            for (name, (repo, r#ref)) in &wanted {
                let lib = match overrides.get(name) {
                    Some(p) => from_dir(p)?,
                    None => from_github(&client, repo, r#ref).await?,
                };
                libs.insert(name.clone(), lib);
            }
            if let Some(name) = overrides.keys().find(|n| !libs.contains_key(*n)) {
                bail!("{name}: device.json does not name this library");
            }
            Ok::<_, anyhow::Error>(libs)
        })?;
    bundle::bundle(&codec, &libs).map_err(|e| anyhow!(e))
}

/// Whether `got` has everything `want` says, recursively: an object's keys
/// not in `want` are not compared, so an example states what matters.
pub fn matches(want: &Value, got: &Value) -> bool {
    match (want, got) {
        (Value::Object(w), Value::Object(g)) => w
            .iter()
            .all(|(k, v)| g.get(k).is_some_and(|gv| matches(v, gv))),
        (Value::Array(w), Value::Array(g)) => {
            w.len() == g.len() && w.iter().zip(g).all(|(a, b)| matches(a, b))
        }
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        _ => want == got,
    }
}

/// One call through the customer pool, as Pulzr calls a codec (an uplink's
/// decode and an IP command's rounds alike), its answer as JSON.
fn call(rt: &Runtime, hash: &str, source: &str, func: &str, input: &Value) -> Result<Value> {
    let input = serde_json::to_string(input)?;
    Ok(
        match rt.run(Kind::Customer, func, hash, Some(Code::Js(source)), &input) {
            Outcome::Answer(a) => serde_json::from_str(&serde_json::to_string(&a)?)?,
            Outcome::Missing => Value::Null,
        },
    )
}

/// The package's tests: each `examples/*.json` ({"fn", "input", "expect"}),
/// then each vector in `tests.json` (`vector`), through the bundled codec.
/// Prints one line a test; Err when any fails, or when there are none.
pub fn test_dir(rt: &Runtime, dir: &Path, local: &[String]) -> Result<()> {
    let b = bundle_dir(dir, local)?;
    if !b.modules.is_empty() {
        println!("libraries: {}", b.modules.join(", "));
    }
    let mut paths: Vec<PathBuf> = match std::fs::read_dir(dir.join("examples")) {
        Ok(entries) => entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).context("examples/"),
    };
    paths.sort();
    let vectors: Vec<Value> = match std::fs::read_to_string(dir.join(TESTS)) {
        Ok(text) => {
            match serde_json::from_str::<Value>(&text).with_context(|| TESTS.to_string())? {
                Value::Array(v) => v,
                _ => bail!("{TESTS} is a list of vectors"),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).context(TESTS),
    };
    if paths.is_empty() && vectors.is_empty() {
        bail!("no tests: neither examples/*.json nor {TESTS}");
    }
    let hash = format!("test:{}", blake3::hash(b.source.as_bytes()).to_hex());
    let mut failed = 0;
    for p in &paths {
        let ex: Value = serde_json::from_str(&std::fs::read_to_string(p)?)
            .with_context(|| p.display().to_string())?;
        let func = ex
            .get("fn")
            .and_then(Value::as_str)
            .unwrap_or("encodeDownlink");
        let got = call(
            rt,
            &hash,
            &b.source,
            func,
            ex.get("input").unwrap_or(&Value::Null),
        )?;
        let name = p.file_name().unwrap().to_string_lossy();
        let want = ex.get("expect").cloned().unwrap_or(Value::Null);
        if matches(&want, &got) {
            println!("ok    {name}");
        } else {
            failed += 1;
            println!("FAIL  {name}\n  want {want}\n  got  {got}");
        }
    }
    for (i, v) in vectors.iter().enumerate() {
        let name = v
            .get("name")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| format!("#{}", i + 1));
        match vector(rt, &hash, &b.source, v) {
            Ok(()) => println!("ok    {TESTS}: {name}"),
            Err(why) => {
                failed += 1;
                println!("FAIL  {TESTS}: {name}\n  {why}");
            }
        }
    }
    let total = paths.len() + vectors.len();
    if failed > 0 {
        bail!("{failed} of {total} tests failed");
    }
    Ok(())
}

const TESTS: &str = "tests.json";

/// Rounds an IP vector may take: a command that never ends stops here. An
/// adoption over a slow login is about twenty.
const IP_MAX_ROUNDS: usize = 40;
const IP_MAX_RESULTS: usize = 200;

/// What the runtime itself words, as opposed to a codec's own `errors`: a
/// throw, a limit, a codec that does not load or answer.
const RUNTIME_SAID: [&str; 9] = [
    "decoder threw: ",
    "decoder exceeded ",
    "decoder failed",
    "decoder does not define ",
    "decodeUplink must return",
    "encodeDownlink must return",
    "decoder source missing",
    "decoder output too large",
    "Buffer failed to load",
];

fn runtime_said(errors: &[Value]) -> Option<&str> {
    errors
        .iter()
        .filter_map(Value::as_str)
        .find(|e| RUNTIME_SAID.iter().any(|p| e.starts_with(p)))
}

/// One vector of `tests.json`: a frame (`bytes`), or an IP command's whole
/// run (`command`). Err says why it failed.
fn vector(rt: &Runtime, hash: &str, source: &str, v: &Value) -> Result<(), String> {
    let v = v.as_object().ok_or("a test vector is an object")?;
    let ran = if v.contains_key("command") && !v.contains_key("bytes") {
        ip_vector(rt, hash, source, v)
    } else {
        frame_vector(rt, hash, source, v)
    };
    ran.map_err(|e| e.to_string()).and_then(|r| r)
}

/// A frame and what it decodes to, judged as Pulzr's codec editor judges
/// it: `expect` null means the codec must report errors, no `expect` that it
/// must not, an object that those top-level keys match (numbers within 1e-6,
/// anything else exactly) with no errors.
fn frame_vector(
    rt: &Runtime,
    hash: &str,
    source: &str,
    v: &serde_json::Map<String, Value>,
) -> Result<Result<(), String>> {
    let clean: String = v
        .get("bytes")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect();
    let Ok(bytes) = hex::decode(&clean) else {
        return Ok(Err(format!("bytes has an odd length: {clean}")));
    };
    let input = serde_json::json!({
        "bytes": bytes,
        "fPort": v.get("fPort").cloned().filter(|p| !p.is_null()).unwrap_or(1.into()),
        "recvTime": v.get("recvTime").cloned().unwrap_or_else(|| now().into()),
        "variables": {},
    });
    let out = call(rt, hash, source, "decodeUplink", &input)?;
    Ok(judge_frame(v.get("expect"), &out))
}

fn judge_frame(expect: Option<&Value>, out: &Value) -> Result<(), String> {
    let errors = out
        .get("errors")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(said) = runtime_said(&errors) {
        return if expect == Some(&Value::Null) {
            Ok(())
        } else {
            Err(said.to_string())
        };
    }
    let errors: Vec<String> = errors
        .iter()
        .map(|e| {
            e.as_str()
                .map(String::from)
                .unwrap_or_else(|| e.to_string())
        })
        .collect();
    match expect {
        Some(Value::Null) if errors.is_empty() => Err("decoded; expected an error".into()),
        Some(Value::Null) => Ok(()),
        _ if !errors.is_empty() => Err(errors.join("; ")),
        None | Some(Value::Bool(false)) => Ok(()),
        Some(Value::Object(want)) => {
            let data = out.get("data").unwrap_or(&Value::Null);
            let wrong: Vec<String> = want
                .iter()
                .filter(|(k, w)| {
                    let got = data.get(k.as_str());
                    !match (w, got) {
                        (Value::Number(a), Some(Value::Number(b))) => {
                            (a.as_f64().unwrap_or(f64::NAN) - b.as_f64().unwrap_or(f64::NAN)).abs()
                                < 1e-6
                        }
                        (w, Some(g)) => same(w, g),
                        (_, None) => false,
                    }
                })
                .map(|(k, w)| format!("{k}: want {w}, got {}", show(data.get(k.as_str()))))
                .collect();
            if wrong.is_empty() {
                Ok(())
            } else {
                Err(wrong.join(" · "))
            }
        }
        Some(_) => Err("expect is an object, or null for a frame to refuse".into()),
    }
}

/// JSON equality with numbers by value, as JSON.stringify sees them.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| same(v, w)))
        }
        _ => a == b,
    }
}

fn show(v: Option<&Value>) -> String {
    v.map_or_else(|| "nothing".into(), Value::to_string)
}

/// An IP command run to the end as Pulzr runs it (README, "Testing an IP
/// codec"): `encodeDownlink({ip: {command, params, device, results, memo}})`
/// round after round, the i-th intent asked for answered with `results[i]`,
/// the memo it gives back the next round's, `login` and `wifi` kept as given.
fn ip_vector(
    rt: &Runtime,
    hash: &str,
    source: &str,
    v: &serde_json::Map<String, Value>,
) -> Result<Result<(), String>> {
    let Some(command) = v
        .get("command")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
    else {
        return Ok(Err("command is the command to run".into()));
    };
    let params = v
        .get("params")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let device = v
        .get("device")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if !params.is_object() || !device.is_object() {
        return Ok(Err("params and device are objects".into()));
    }
    let script = match v.get("results") {
        None => Vec::new(),
        Some(Value::Array(a)) if a.len() <= IP_MAX_RESULTS => a.clone(),
        Some(_) => {
            return Ok(Err(format!(
                "results is a list of at most {IP_MAX_RESULTS} answers"
            )));
        }
    };
    let secrets: Vec<&str> = ["password", "wifi_key"]
        .iter()
        .filter_map(|k| device.get("fresh")?.get(k)?.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    let mut memo = v.get("memo").cloned().unwrap_or(Value::Null);
    let mut kept = serde_json::json!({"login": null, "wifi": null, "memo": null});
    let mut intents: Vec<Value> = Vec::new();
    for _ in 0..IP_MAX_ROUNDS {
        let input = serde_json::json!({"ip": {
            "command": command, "params": params, "device": device,
            "results": &script[..intents.len()], "memo": memo,
        }});
        let out = call(rt, hash, source, "encodeDownlink", &input)?;
        let errors = out
            .get("errors")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(said) = runtime_said(&errors) {
            return Ok(Err(said.to_string()));
        }
        if leaks(&out, &secrets) {
            return Ok(Err(
                "the codec put device.fresh's password or Wi-Fi key where a person reads it".into(),
            ));
        }
        if let Some(m) = out.get("memo").filter(|m| !m.is_null()) {
            memo = m.clone();
            kept["memo"] = m.clone();
        }
        for k in ["login", "wifi"] {
            if let Some(x) = out.get(k).filter(|x| x.is_object()) {
                kept[k] = x.clone();
            }
        }
        let answer = if errors.is_empty() {
            out.get("data")
                .filter(|d| d.is_object())
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}))
        } else {
            let text: Vec<String> = errors
                .iter()
                .map(|e| {
                    e.as_str()
                        .map(String::from)
                        .unwrap_or_else(|| e.to_string())
                })
                .collect();
            serde_json::json!({"status": "failed", "error": text.join("; ")})
        };
        if answer.get("status").and_then(Value::as_str) != Some("pending") {
            let unasked = script.len() - intents.len();
            return Ok(judge_ip(v.get("expect"), &answer, &intents, &kept, unasked));
        }
        let Some(asked) = answer
            .get("intents")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        else {
            return Ok(Err("the codec answered pending with no intents".into()));
        };
        intents.extend(asked.iter().cloned());
        if intents.len() > script.len() {
            return Ok(Err(format!(
                "the codec asked for answer {}, and results has {}: {}",
                intents.len(),
                script.len(),
                intents[script.len()]
            )));
        }
    }
    Ok(Err(format!("still pending after {IP_MAX_ROUNDS} rounds")))
}

/// Whether a run's fresh secret shows anywhere but the intents, the login and
/// the Wi-Fi network, which Pulzr seals: as Pulzr fails such a run.
fn leaks(out: &Value, secrets: &[&str]) -> bool {
    let mut visible = out.clone();
    if let Some(o) = visible.as_object_mut() {
        o.remove("login");
        o.remove("wifi");
        if let Some(d) = o.get_mut("data").and_then(Value::as_object_mut) {
            d.remove("intents");
        }
    }
    let text = visible.to_string();
    secrets.iter().any(|s| {
        let quoted = Value::from(*s).to_string();
        text.contains(&quoted[1..quoted.len() - 1])
    })
}

/// The last answer against `expect`: `status` (`done` when left out),
/// `reason` exactly, `error` contained in it, `data` and `state` by
/// `matches`; `intents` every intent asked, in order; `login`, `wifi` and
/// `memo` the last given, null for none. Answers scripted and never asked
/// for fail it too: the run was not the one written.
fn judge_ip(
    expect: Option<&Value>,
    answer: &Value,
    intents: &[Value],
    kept: &Value,
    unasked: usize,
) -> Result<(), String> {
    let expect = match expect {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(e)) => e.clone(),
        Some(_) => return Err("expect is an object".into()),
    };
    let mut wrong = Vec::new();
    let status = expect
        .get("status")
        .cloned()
        .unwrap_or_else(|| "done".into());
    if answer.get("status") != Some(&status) {
        let error = answer
            .get("error")
            .map(|e| {
                format!(
                    " ({})",
                    e.as_str()
                        .map(String::from)
                        .unwrap_or_else(|| e.to_string())
                )
            })
            .unwrap_or_default();
        wrong.push(format!(
            "status: want {status}, got {}{error}",
            show(answer.get("status"))
        ));
    }
    if let Some(r) = expect.get("reason") {
        if answer.get("reason") != Some(r) {
            wrong.push(format!(
                "reason: want {r}, got {}",
                show(answer.get("reason"))
            ));
        }
    }
    if let Some(e) = expect.get("error") {
        let want = e
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| e.to_string());
        let got = answer.get("error").and_then(Value::as_str).unwrap_or("");
        if !got.contains(&want) {
            wrong.push(format!(
                "error: want it to contain {e}, got {}",
                show(answer.get("error"))
            ));
        }
    }
    for k in ["data", "state"] {
        if let Some(w) = expect.get(k) {
            let got = answer.get(k).unwrap_or(&Value::Null);
            if !matches(w, got) {
                wrong.push(format!("{k}: want {w}, got {got}"));
            }
        }
    }
    if let Some(w) = expect.get("intents") {
        let got = Value::Array(intents.to_vec());
        if !matches(w, &got) {
            wrong.push(format!("intents: want {w}, got {got}"));
        }
    }
    for k in ["login", "wifi", "memo"] {
        if let Some(w) = expect.get(k) {
            if !matches(w, &kept[k]) {
                wrong.push(format!("{k}: want {w}, got {}", kept[k]));
            }
        }
    }
    if unasked > 0 {
        wrong.push(format!(
            "results: {unasked} answers never asked for ({} intents asked)",
            intents.len()
        ));
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("\n  "))
    }
}

/// Now, as a frame's `recvTime` (RFC 3339, UTC, milliseconds).
fn now() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Days to a civil date (H. Hinnant, chrono-Compatible Low-Level Date Algorithms).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

#[test]
fn frames_are_judged_as_the_editor_judges_them() {
    use serde_json::json;
    let out = json!({"data": {"t": 23.4500001, "n": [1.0], "o": {"a": 1}}, "errors": []});
    assert_eq!(
        judge_frame(Some(&json!({"t": 23.45, "n": [1]})), &out),
        Ok(())
    );
    assert!(
        judge_frame(Some(&json!({"o": {}})), &out).is_err(),
        "nested objects compare whole"
    );
    assert_eq!(judge_frame(None, &out), Ok(()));
    assert!(judge_frame(Some(&Value::Null), &out).is_err());
    let refused = json!({"errors": ["too short"]});
    assert_eq!(judge_frame(Some(&Value::Null), &refused), Ok(()));
    assert_eq!(judge_frame(None, &refused), Err("too short".into()));
    let threw = json!({"errors": ["decoder threw: boom"]});
    assert_eq!(
        judge_frame(Some(&json!({})), &threw),
        Err("decoder threw: boom".into())
    );
}

#[test]
fn ip_runs_are_judged_on_their_last_answer() {
    use serde_json::json;
    let kept = json!({"login": {"username": "admin", "password": "p"}, "wifi": null, "memo": null});
    let done = json!({"status": "done", "data": {"up": true, "signal": 45}});
    let asked = [json!({"op": "ip.http", "path": "/a"})];
    assert_eq!(judge_ip(None, &done, &asked, &kept, 0), Ok(()));
    assert_eq!(
        judge_ip(
            Some(
                &json!({"data": {"signal": 45}, "login": {"username": "admin"}, "wifi": null,
                         "intents": [{"path": "/a"}]})
            ),
            &done,
            &asked,
            &kept,
            0
        ),
        Ok(())
    );
    assert!(
        judge_ip(
            Some(&json!({"data": {"signal": 44}})),
            &done,
            &asked,
            &kept,
            0
        )
        .is_err()
    );
    assert!(judge_ip(Some(&json!({"intents": []})), &done, &asked, &kept, 0).is_err());
    assert!(
        judge_ip(None, &done, &asked, &kept, 1).is_err(),
        "an answer never asked for"
    );
    let failed =
        json!({"status": "failed", "reason": "undeliverable", "error": "no answer: timed out"});
    assert_eq!(
        judge_ip(
            Some(&json!({"status": "failed", "reason": "undeliverable", "error": "timed out"})),
            &failed,
            &asked,
            &kept,
            0
        ),
        Ok(())
    );
    let why = judge_ip(None, &failed, &asked, &kept, 0).unwrap_err();
    assert!(why.contains("timed out"), "{why}");
    assert!(leaks(
        &json!({"data": {"status": "done", "data": {"pw": "s3cret"}}}),
        &["s3cret"]
    ));
    assert!(!leaks(
        &json!({"data": {"status": "pending", "intents": [{"body": "s3cret"}]}, "login": {"password": "s3cret"}}),
        &["s3cret"]
    ));
    assert_eq!(now().len(), "2026-12-13T00:00:00.000Z".len());
}

#[test]
fn examples_compare_what_they_state() {
    use serde_json::json;
    assert!(matches(
        &json!({"data": {"on": true}}),
        &json!({"data": {"on": true, "dps": {"1": true}}, "memo": {}})
    ));
    assert!(!matches(
        &json!({"data": {"on": true}}),
        &json!({"data": {"on": false}})
    ));
    assert!(matches(&json!({"n": 1}), &json!({"n": 1.0})));
    assert!(!matches(&json!([1, 2]), &json!([1, 2, 3])));
}
