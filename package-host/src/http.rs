//! `pz.http`: HTTPS to the hosts a manifest declares, credentials filled in by
//! the host and never handed to the module. The client that makes the request
//! is the embedder's ([`HttpClient`]); [`ReqwestClient`] is the default.

use crate::pyjson::{self, str_of, truthy};
use crate::usage::{Counts, bump};
use crate::{Clock, Credentials};
use base64::Engine as _;
use serde_json::{Map, Value, json};
use sha2::Digest;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const TIMEOUT_S: f64 = 15.0;
pub const MAX_BODY: usize = 4 * 1024 * 1024;
/// Per call.
pub const MAX_REQUESTS: usize = 512;
/// Per array.
pub const MAX_BATCH: usize = 128;
pub const BATCH_WORKERS: usize = 24;
pub const MAX_CACHE_S: u64 = 3600;
pub const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// A request the host decided to make.
#[derive(Debug, Clone, PartialEq)]
pub struct OutRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

/// What came back: at most `max_body` + 1 octets of the body, decoded.
#[derive(Debug, Clone, PartialEq)]
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    Timeout,
    /// The failure's name as the module reads it: `ConnectionError`,
    /// `InvalidHeader`, `ChunkedEncodingError`, ...
    Other(String),
}

/// Makes one request, following no redirect. Called from the thread running
/// the module (and from up to [`BATCH_WORKERS`] threads for an array).
pub trait HttpClient: Send + Sync {
    fn request(&self, req: &OutRequest, max_body: usize) -> Result<RawResponse, Failure>;
}

/// A GET's answer kept for `cache` seconds, per install.
pub trait Cache: Send + Sync {
    fn get(&self, key: &str) -> Option<Value>;
    fn put(&self, key: &str, value: &Value, ttl: u64);
    fn remove(&self, keys: &[String]);
}

pub struct MemoryCache {
    clock: Clock,
    items: Mutex<HashMap<String, (Value, f64)>>,
}

impl MemoryCache {
    /// `clock` is monotonic seconds.
    pub fn new(clock: Clock) -> Self {
        MemoryCache {
            clock,
            items: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemoryCache {
    fn default() -> Self {
        Self::new(crate::monotonic_clock())
    }
}

impl Cache for MemoryCache {
    fn get(&self, key: &str) -> Option<Value> {
        let now = (self.clock)();
        let mut items = self.items.lock().unwrap();
        match items.get(key) {
            Some((v, until)) if *until >= now => Some(v.clone()),
            _ => {
                items.remove(key);
                None
            }
        }
    }

    fn put(&self, key: &str, value: &Value, ttl: u64) {
        let until = (self.clock)() + ttl as f64;
        self.items
            .lock()
            .unwrap()
            .insert(key.to_string(), (value.clone(), until));
    }

    fn remove(&self, keys: &[String]) {
        let mut items = self.items.lock().unwrap();
        for k in keys {
            items.remove(k);
        }
    }
}

pub fn cache_key(namespace: &str, url: &str) -> String {
    format!(
        "{namespace}http:{}",
        hex::encode(sha2::Sha256::digest(url.as_bytes()))
    )
}

/// A request refused before it was made; answered to the module.
struct Refused(String);

/// A name of `[a-z_][a-z0-9_]{0,63}` at the start of `s`, if one ends there.
fn name(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    if !b
        .first()
        .is_some_and(|c| c.is_ascii_lowercase() || *c == b'_')
    {
        return None;
    }
    let n = b
        .iter()
        .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || **c == b'_')
        .count();
    (n <= 64).then(|| &s[..n])
}

enum Placeholder<'a> {
    Credential(&'a str),
    Basic(&'a str, &'a str),
}

/// The placeholder at the start of `s` (`{{credential.x}}` or
/// `{{basic:u:p}}`) and its length.
fn placeholder(s: &str) -> Option<(Placeholder<'_>, usize)> {
    let inner = s.strip_prefix("{{")?;
    if let Some(rest) = inner.strip_prefix("credential.") {
        let n = name(rest)?;
        rest[n.len()..]
            .starts_with("}}")
            .then(|| (Placeholder::Credential(n), 2 + 11 + n.len() + 2))
    } else if let Some(rest) = inner.strip_prefix("basic:") {
        let u = name(rest)?;
        let rest2 = rest[u.len()..].strip_prefix(':')?;
        let p = name(rest2)?;
        rest2[p.len()..]
            .starts_with("}}")
            .then(|| (Placeholder::Basic(u, p), 2 + 6 + u.len() + 1 + p.len() + 2))
    } else {
        None
    }
}

pub fn has_placeholder(text: &str) -> bool {
    text.match_indices("{{")
        .any(|(i, _)| placeholder(&text[i..]).is_some())
}

fn substitute(
    text: &str,
    creds: &Credentials,
    used: &mut BTreeSet<String>,
) -> Result<String, Refused> {
    let mut out = String::new();
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with("{{") {
            if let Some((p, n)) = placeholder(&text[i..]) {
                match p {
                    Placeholder::Credential(name) => {
                        let v = creds
                            .get(name)
                            .ok_or_else(|| Refused(format!("no credential {name}")))?;
                        let v = str_of(v);
                        used.insert(v.clone());
                        out.push_str(&v);
                    }
                    Placeholder::Basic(u, p) => {
                        let (Some(u), Some(p)) = (creds.get(u), creds.get(p)) else {
                            return Err(Refused("no credential for that basic placeholder".into()));
                        };
                        let (u, p) = (str_of(u), str_of(p));
                        let encoded =
                            base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                        out.push_str(&encoded);
                        used.insert(encoded);
                        used.insert(u);
                        used.insert(p);
                    }
                }
                i += n;
                continue;
            }
        }
        let c = text[i..].chars().next().unwrap();
        out.push(c);
        i += c.len_utf8();
    }
    Ok(out)
}

/// The host of an `https://` URL as pulzr_host's pattern reads it
/// (`^https://([^/:?#@]+)(:443)?([/?#].*)?$`).
fn url_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    // A host that a URL parser could read otherwise (`\\`, `%`) never passes.
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    let mut tail = &rest[end..];
    if let Some(t) = tail.strip_prefix(":443") {
        tail = t;
    }
    if tail.is_empty() {
        return Some(&rest[..end]);
    }
    if !tail.starts_with(['/', '?', '#']) {
        return None;
    }
    // `.*$`: no line break, but for one at the very end.
    let body = tail.strip_suffix('\n').unwrap_or(tail);
    (!body.contains('\n')).then_some(&rest[..end])
}

/// Whether the URL parser the request is made with reads `host` from `url`.
fn dialled(url: &str, host: &str) -> bool {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case(host)))
        .unwrap_or(false)
}

/// One install's requests to the `hosts` its manifest declares.
pub struct Http {
    pub hosts: BTreeSet<String>,
    pub client: Arc<dyn HttpClient>,
    pub cache: Option<Arc<dyn Cache>>,
}

fn soft(r: Refused) -> Result<Refused, Trap> {
    Ok(r)
}

fn hard(m: String) -> Result<Refused, Trap> {
    Err(Trap(m))
}

/// A failure of the host function itself: the call traps, as pulzr_host's
/// does for an exception that is not a refused request.
pub struct Trap(pub String);

impl Http {
    pub fn new(
        hosts: &[String],
        client: Arc<dyn HttpClient>,
        cache: Option<Arc<dyn Cache>>,
    ) -> Self {
        Http {
            hosts: hosts.iter().map(|h| h.to_lowercase()).collect(),
            client,
            cache,
        }
    }

    pub fn allowed(&self, host: &str) -> bool {
        let host = host.to_lowercase();
        self.hosts.iter().any(|h| {
            host == *h
                || (h.starts_with("*.")
                    && host.ends_with(&h[1..])
                    && host.matches('.').count() >= h.matches('.').count())
        })
    }

    /// One request object to its response object.
    pub fn perform(
        &self,
        req: &Value,
        creds: &Credentials,
        namespace: &str,
        meter: &Mutex<Counts>,
    ) -> Result<Value, Trap> {
        let empty = Map::new();
        let req = req.as_object().unwrap_or(&empty);
        match self.perform_inner(req, creds, namespace, meter) {
            Ok(v) => Ok(v),
            Err(Ok(Refused(e))) => Ok(json!({"status": 0, "error": e})),
            Err(Err(t)) => Err(t),
        }
    }

    /// An array, made concurrently, answered in its order.
    pub fn batch(
        &self,
        reqs: &[Value],
        creds: &Credentials,
        namespace: &str,
        meter: &Mutex<Counts>,
    ) -> Result<Vec<Value>, Trap> {
        let workers = BATCH_WORKERS.min(reqs.len().max(1));
        let next = Mutex::new(0usize);
        let results: Vec<Mutex<Option<Result<Value, Trap>>>> =
            reqs.iter().map(|_| Mutex::new(None)).collect();
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        let i = {
                            let mut n = next.lock().unwrap();
                            let i = *n;
                            *n += 1;
                            i
                        };
                        if i >= reqs.len() {
                            break;
                        }
                        let r = self.perform(&reqs[i], creds, namespace, meter);
                        *results[i].lock().unwrap() = Some(r);
                    }
                });
            }
        });
        results
            .into_iter()
            .map(|r| {
                r.into_inner()
                    .unwrap()
                    .unwrap_or_else(|| Err(Trap("lost".into())))
            })
            .collect()
    }

    #[allow(clippy::type_complexity)]
    fn perform_inner(
        &self,
        req: &Map<String, Value>,
        creds: &Credentials,
        namespace: &str,
        meter: &Mutex<Counts>,
    ) -> Result<Value, Result<Refused, Trap>> {
        let refuse = |m: String| -> Result<Value, Result<Refused, Trap>> { Err(Ok(Refused(m))) };
        let get = |k: &str| req.get(k).filter(|v| truthy(v));
        let method = get("method")
            .map(str_of)
            .unwrap_or_else(|| "GET".into())
            .to_uppercase();
        let url = get("url").map(str_of).unwrap_or_default();
        match url_host(&url) {
            Some(h) if self.allowed(h) && dialled(&url, h) => {}
            _ => {
                let hosts: Vec<&str> = self.hosts.iter().map(String::as_str).collect();
                let hosts = if hosts.is_empty() {
                    "no host".to_string()
                } else {
                    hosts.join(", ")
                };
                return refuse(format!("only {hosts}, over HTTPS"));
            }
        }
        if has_placeholder(&url) {
            return refuse("a credential may not go in a URL".into());
        }
        if !METHODS.contains(&method.as_str()) {
            return refuse(format!("{method} is not a request the host makes"));
        }
        let ttl: i64 = match req.get("cache") {
            Some(Value::Number(n)) if method == "GET" && n.is_i64() => n.as_i64().unwrap(),
            Some(Value::Bool(b)) if method == "GET" => i64::from(*b),
            _ => 0,
        };
        let key = cache_key(namespace, &url);
        if ttl > 0 {
            if let Some(cache) = &self.cache {
                if let Some(Value::Object(mut held)) = cache.get(&key) {
                    bump(&mut meter.lock().unwrap(), "http_cached", 1);
                    held.insert("cached".into(), Value::Bool(true));
                    return Ok(Value::Object(held));
                }
            }
        }
        let mut used = BTreeSet::new();
        let mut headers = Vec::new();
        match get("headers") {
            None => {}
            Some(Value::Object(h)) => {
                for (k, v) in h {
                    let v = substitute(&str_of(v), creds, &mut used).map_err(soft)?;
                    headers.push((k.clone(), v));
                }
            }
            Some(_) => return Err(Err(Trap("headers is not an object".into()))),
        }
        let body = match req.get("body") {
            Some(Value::String(b)) => {
                Some(substitute(b, creds, &mut used).map_err(soft)?.into_bytes())
            }
            _ => None,
        };
        let timeout_ms = match get("timeout_ms") {
            None => TIMEOUT_S * 1000.0,
            Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
            Some(Value::Bool(_)) => 1.0,
            Some(Value::String(s)) => s
                .trim()
                .parse::<f64>()
                .map_err(|_| hard(format!("timeout_ms {s:?} is not a number")))?,
            Some(_) => return Err(Err(Trap("timeout_ms is not a number".into()))),
        };
        let timeout = (timeout_ms / 1000.0).min(TIMEOUT_S);
        if !(timeout > 0.0) {
            return Err(Err(Trap("a timeout is more than 0".into())));
        }
        {
            let mut m = meter.lock().unwrap();
            bump(&mut m, "http_requests", 1);
            bump(
                &mut m,
                "http_bytes_out",
                body.as_ref().map_or(0, Vec::len) as u64,
            );
        }
        let out = OutRequest {
            method,
            url,
            headers,
            body,
            timeout: Duration::from_secs_f64(timeout),
        };
        let r = match self.client.request(&out, MAX_BODY) {
            Ok(r) => r,
            Err(Failure::Timeout) => {
                bump(&mut meter.lock().unwrap(), "http_timeouts", 1);
                return Ok(json!({"status": 0, "error": "Timeout"}));
            }
            Err(Failure::Other(name)) => return Ok(json!({"status": 0, "error": name})),
        };
        bump(
            &mut meter.lock().unwrap(),
            "http_bytes_in",
            r.body.len() as u64,
        );
        if r.body.len() > MAX_BODY {
            return Ok(json!({"status": 0, "error": "The response is too large."}));
        }
        let mut secrets: Vec<String> = used.into_iter().collect();
        secrets.extend(creds.values().map(str_of));
        secrets.retain(|s| s.chars().count() >= 4);
        secrets.sort_by_key(|s| (std::cmp::Reverse(s.chars().count()), s.clone()));
        secrets.dedup();
        let scrub = |mut text: String| {
            for s in &secrets {
                text = text.replace(s.as_str(), "[credential]");
            }
            text
        };
        let text = scrub(String::from_utf8_lossy(&r.body).into_owned());
        let mut hs = Map::new();
        for (k, v) in r.headers {
            let k = k.to_lowercase();
            match hs.get_mut(&k) {
                Some(Value::String(prev)) => {
                    prev.push_str(", ");
                    prev.push_str(&v);
                }
                _ => {
                    hs.insert(k, Value::String(v));
                }
            }
        }
        for v in hs.values_mut() {
            if let Value::String(s) = v {
                *s = scrub(std::mem::take(s));
            }
        }
        let out = json!({"status": r.status, "headers": hs, "body": text});
        if ttl > 0 && r.status == 200 {
            if let Some(cache) = &self.cache {
                cache.put(&key, &out, (ttl as u64).min(MAX_CACHE_S));
            }
        }
        Ok(out)
    }
}

/// `json.dumps` of a `pz.http` answer, as the module reads it.
pub fn encode(v: &Value) -> Vec<u8> {
    pyjson::dumps(v, true).into_bytes()
}

#[cfg(feature = "reqwest")]
pub use client::ReqwestClient;

#[cfg(feature = "reqwest")]
mod client {
    use super::*;
    use std::io::Read;

    /// The default client: rustls, no redirects, no proxy from the
    /// environment. Blocking: call modules from a thread that may block
    /// (`tokio::task::spawn_blocking` in an async service).
    pub struct ReqwestClient(reqwest::blocking::Client);

    impl ReqwestClient {
        pub fn new() -> Self {
            ReqwestClient(
                reqwest::blocking::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .user_agent(concat!("pulzr-package-host/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .expect("a TLS backend"),
            )
        }
    }

    impl Default for ReqwestClient {
        fn default() -> Self {
            Self::new()
        }
    }

    fn failure(e: &reqwest::Error) -> Failure {
        if e.is_timeout() {
            Failure::Timeout
        } else if e.is_builder() {
            Failure::Other("InvalidHeader".into())
        } else if e.is_body() || e.is_decode() {
            Failure::Other("ChunkedEncodingError".into())
        } else {
            Failure::Other("ConnectionError".into())
        }
    }

    /// Header values as octets, read as Latin-1 the way HTTP/1.1 defines them.
    fn latin1(b: &[u8]) -> String {
        b.iter().map(|c| *c as char).collect()
    }

    impl HttpClient for ReqwestClient {
        fn request(&self, req: &OutRequest, max_body: usize) -> Result<RawResponse, Failure> {
            let method = reqwest::Method::from_bytes(req.method.as_bytes())
                .map_err(|_| Failure::Other("InvalidHeader".into()))?;
            let mut b = self.0.request(method, &req.url).timeout(req.timeout);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            if let Some(body) = &req.body {
                b = b.body(body.clone());
            }
            let resp = b.send().map_err(|e| failure(&e))?;
            let status = resp.status().as_u16();
            let headers = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), latin1(v.as_bytes())))
                .collect();
            let mut body = Vec::new();
            resp.take(max_body as u64 + 1)
                .read_to_end(&mut body)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::TimedOut {
                        Failure::Timeout
                    } else {
                        Failure::Other("ChunkedEncodingError".into())
                    }
                })?;
            Ok(RawResponse {
                status,
                headers,
                body,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_as_pulzr_host_reads_them() {
        assert_eq!(
            url_host("https://api.example.com/v1"),
            Some("api.example.com")
        );
        assert_eq!(
            url_host("https://api.example.com:443"),
            Some("api.example.com")
        );
        assert_eq!(
            url_host("https://api.example.com/x\n"),
            Some("api.example.com")
        );
        for bad in [
            "http://api.example.com/",
            "https://user@api.example.com/",
            "https://api.example.com:8443/",
            "https:///x",
            "https://api.example.com/a\nb",
        ] {
            assert_eq!(url_host(bad), None, "{bad}");
        }
    }

    #[test]
    fn placeholders() {
        let creds: Credentials =
            serde_json::from_value(json!({"api_key": "k1", "u": "me", "p": 7})).unwrap();
        let mut used = BTreeSet::new();
        let s = |t: &str, used: &mut BTreeSet<String>| {
            substitute(t, &creds, used).map_err(|Refused(e)| e)
        };
        assert_eq!(
            s("Bearer {{credential.api_key}}", &mut used).unwrap(),
            "Bearer k1"
        );
        assert_eq!(s("{{{credential.api_key}}}", &mut used).unwrap(), "{k1}");
        assert_eq!(
            s("Basic {{basic:u:p}}", &mut used).unwrap(),
            "Basic bWU6Nw=="
        );
        assert_eq!(
            s("{{credential.Nope}}", &mut used).unwrap(),
            "{{credential.Nope}}"
        );
        assert_eq!(
            s("{{credential.x}}", &mut used).unwrap_err(),
            "no credential x"
        );
        assert!(has_placeholder("https://a/{{credential.k}}"));
        assert!(!has_placeholder("https://a/{{credential.}}"));
        assert_eq!(
            used.into_iter().collect::<Vec<_>>(),
            ["7", "bWU6Nw==", "k1", "me"]
        );
    }
}
