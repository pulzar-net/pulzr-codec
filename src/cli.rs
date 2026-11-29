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

/// Each `examples/*.json` ({"fn", "input", "expect"}) through the bundled
/// codec. Prints one line an example; Err when any fails.
pub fn test_dir(rt: &Runtime, dir: &Path, local: &[String]) -> Result<()> {
    let b = bundle_dir(dir, local)?;
    if !b.modules.is_empty() {
        println!("libraries: {}", b.modules.join(", "));
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir.join("examples"))
        .context("examples/")?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    if paths.is_empty() {
        bail!("examples/ has no .json examples");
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
        let input = serde_json::to_string(ex.get("input").unwrap_or(&Value::Null))?;
        let got: Value = match rt.run(
            Kind::Customer,
            func,
            &hash,
            Some(Code::Js(&b.source)),
            &input,
        ) {
            Outcome::Answer(a) => serde_json::from_str(&serde_json::to_string(&a)?)?,
            Outcome::Missing => Value::Null,
        };
        let name = p.file_name().unwrap().to_string_lossy();
        let want = ex.get("expect").cloned().unwrap_or(Value::Null);
        if matches(&want, &got) {
            println!("ok    {name}");
        } else {
            failed += 1;
            println!("FAIL  {name}\n  want {want}\n  got  {got}");
        }
    }
    if failed > 0 {
        bail!("{failed} of {} examples failed", paths.len());
    }
    Ok(())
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
