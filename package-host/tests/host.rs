//! pulzr_host's own tests (pulzr-package-sdk `python/tests/test_host.py`),
//! one for one, against this host: small modules written by hand in the
//! WebAssembly text format, one per thing under test.

use pulzr_package_host::http::{Failure, HttpClient, OutRequest, RawResponse};
use pulzr_package_host::state::{MemoryState, StateStore};
use pulzr_package_host::{BREAKER_FAILURES, Clock, Host, InstanceOptions, MAX_FUEL};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// A module answering `answer` from its data, after running `body`.
fn wat_full(body: &str, imports: &str, data: &str, answer: &str, abi: i32) -> Vec<u8> {
    let esc = answer.replace('\\', "\\\\").replace('"', "\\\"");
    let len = answer.len();
    wat::parse_str(format!(
        r#"(module {imports}
      (memory (export "memory") 1)
      (data (i32.const 1024) "{esc}")
      {data}
      (global $bump (mut i32) (i32.const 32768))
      (func (export "pz_alloc") (param $n i32) (result i32) (local $p i32)
        global.get $bump local.set $p
        global.get $bump local.get $n i32.add global.set $bump local.get $p)
      (func (export "pz_abi") (result i32) i32.const {abi})
      (func (export "pz_handle") (param i32 i32) (result i64)
        {body}
        i64.const 1024 i64.const 32 i64.shl i64.const {len} i64.or))"#
    ))
    .unwrap()
}

fn wat(body: &str) -> Vec<u8> {
    wat_full(body, "", "", "{}", 2)
}

fn answer_is(answer: &str) -> Vec<u8> {
    wat_full("", "", "", answer, 2)
}

fn host() -> Host {
    Host::new(MAX_FUEL).unwrap()
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn tick() -> Value {
    json!({"event": "tick"})
}

fn clock(at: f64) -> Clock {
    Arc::new(move || at)
}

/// The host's log lines, kept.
fn logged() -> &'static Mutex<Vec<String>> {
    static LINES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    struct Keep;
    impl log::Log for Keep {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }
        fn log(&self, r: &log::Record<'_>) {
            logged().lock().unwrap().push(format!("{}", r.args()));
        }
        fn flush(&self) {}
    }
    LINES.get_or_init(|| {
        let _ = log::set_logger(&Keep).map(|()| log::set_max_level(log::LevelFilter::Trace));
        Mutex::new(Vec::new())
    })
}

#[test]
fn a_module_that_imports_nothing() {
    let h = host();
    let m = h
        .load(&answer_is(r#"{"publish":[]}"#), &json!({}), "module")
        .unwrap();
    let mut i = m.instance("org-a", InstanceOptions::default());
    assert_eq!(
        i.call(&json!({"event": "tick", "now": 0}), None),
        Some(obj(json!({"publish": []})))
    );
    // ABI 1 is run the same way.
    let m1 = h
        .load(&wat_full("", "", "", "{}", 1), &json!({}), "module")
        .unwrap();
    assert_eq!(
        m1.instance("x", InstanceOptions::default())
            .call(&tick(), None),
        Some(Map::new())
    );
}

#[test]
fn what_cannot_load() {
    let h = host();
    let log_import = r#"(import "pz" "log" (func (param i32 i32 i32)))"#;
    let err = |wasm: Vec<u8>, spec: Value| h.load(&wasm, &spec, "module").err().unwrap().0;
    assert!(err(wat_full("", log_import, "", "{}", 2), json!({})).contains("does not declare"));
    assert!(
        err(
            wat_full("", r#"(import "env" "x" (func))"#, "", "{}", 2),
            json!({"imports": ["log"]})
        )
        .contains("does not declare")
    );
    assert!(
        err(
            wat_full("", r#"(import "pz" "log" (func (param i32)))"#, "", "{}", 2),
            json!({"imports": ["log"]})
        )
        .contains("wrong signature")
    );
    assert!(
        err(
            wat::parse_str(r#"(module (memory (export "memory") 1))"#).unwrap(),
            json!({})
        )
        .contains("does not export")
    );
    assert!(err(b"nonsense".to_vec(), json!({})).contains("not a WebAssembly"));
    let bad_abi = h
        .load(&wat_full("", "", "", "{}", 9), &json!({}), "module")
        .unwrap();
    assert_eq!(
        bad_abi
            .instance("x", InstanceOptions::default())
            .call(&tick(), None),
        None
    );
}

#[test]
fn log_and_now() {
    let imports = r#"(import "pz" "log" (func $log (param i32 i32 i32)))
                     (import "pz" "now" (func $now (result f64)))"#;
    let data = r#"(data (i32.const 2048) "hello")"#;
    let body = "i32.const 1 i32.const 2048 i32.const 5 call $log
                call $now f64.const 42 f64.ne if unreachable end";
    let h = host();
    let m = h
        .load(
            &wat_full(body, imports, data, "{}", 2),
            &json!({"imports": ["log", "now"]}),
            "ex",
        )
        .unwrap();
    logged();
    let opts = |at| InstanceOptions {
        clock: Some(clock(at)),
        ..Default::default()
    };
    assert_eq!(
        m.instance("org-a", opts(42.0)).call(&tick(), None),
        Some(Map::new())
    );
    assert!(
        logged()
            .lock()
            .unwrap()
            .iter()
            .any(|l| l == "ex for org-a: hello")
    );
    assert_eq!(
        m.instance("org-a", opts(41.0)).call(&tick(), None),
        None,
        "now was not lent"
    );
}

const STATE: &str = r#"(import "pz" "state_get" (func $get (param i32 i32 i32 i32) (result i32)))
           (import "pz" "state_set" (func $set (param i32 i32 i32 i32 i32) (result i32)))"#;

#[test]
fn state_per_install_its_quota_and_ttl() {
    let data =
        r#"(data (i32.const 2048) "k") (data (i32.const 2056) "v") (data (i32.const 2064) "t")"#;
    // Read k: on a first call set it, and t for 60 s; on a later one k must be "v".
    let body = r#"(if (i32.eq (call $get (i32.const 2048) (i32.const 1) (i32.const 3000) (i32.const 8)) (i32.const -1))
                (then (drop (call $set (i32.const 2048) (i32.const 1) (i32.const 2056) (i32.const 1) (i32.const 0)))
                      (drop (call $set (i32.const 2064) (i32.const 1) (i32.const 2056) (i32.const 1) (i32.const 60))))
                (else (if (i32.ne (i32.load8_u (i32.const 3000)) (i32.const 118)) (then unreachable))))
              ;; 2000 octets is past a 1 KiB quota: refused.
              (if (i32.ne (call $set (i32.const 2048) (i32.const 1) (i32.const 4000) (i32.const 2000) (i32.const 0))
                          (i32.const -1))
                (then unreachable))"#;
    let h = host();
    let m = h
        .load(
            &wat_full(body, STATE, data, "{}", 2),
            &json!({"imports": ["state"], "limits": {"stateKiB": 1}}),
            "module",
        )
        .unwrap();
    let now = Arc::new(Mutex::new(1000.0f64));
    let n = now.clone();
    let store = Arc::new(MemoryState::new(Arc::new(move || *n.lock().unwrap())));
    let opts = || InstanceOptions {
        state: Some(store.clone()),
        ..Default::default()
    };
    let (mut a, mut b) = (m.instance("org-a", opts()), m.instance("org-b", opts()));
    assert_eq!(a.call(&tick(), None), Some(Map::new()));
    assert_eq!(a.call(&tick(), None), Some(Map::new()));
    let both: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = [
        (b"k".to_vec(), b"v".to_vec()),
        (b"t".to_vec(), b"v".to_vec()),
    ]
    .into();
    assert_eq!(
        store.values(),
        HashMap::from([("org-a".to_string(), both.clone())])
    );
    assert_eq!(b.call(&tick(), None), Some(Map::new()));
    assert_eq!(store.values()["org-b"], both, "one install each");
    *now.lock().unwrap() += 61.0;
    assert_eq!(store.get("org-a", b"t"), None, "the ttl");
    assert_eq!(store.get("org-a", b"k"), Some(b"v".to_vec()));
    // It survives the instance: a restart keeps state.
    assert_eq!(
        m.instance("org-a", opts()).call(&tick(), None),
        Some(Map::new())
    );
    let usage: HashMap<String, u64> = h
        .usage()
        .drain()
        .into_iter()
        .map(|r| (r.install, r.counts["state_bytes"]))
        .collect();
    assert_eq!((usage["org-a"], usage["org-b"]), (2, 4));
}

struct FakeSession {
    requests: Mutex<Vec<OutRequest>>,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

impl FakeSession {
    fn new(body: &[u8]) -> Arc<FakeSession> {
        FakeSession::with_headers(body, &[("Content-Type", "text/plain")])
    }

    fn with_headers(body: &[u8], headers: &[(&str, &str)]) -> Arc<FakeSession> {
        Arc::new(FakeSession {
            requests: Mutex::new(Vec::new()),
            body: body.to_vec(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        })
    }

    fn requests(&self) -> Vec<OutRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl HttpClient for FakeSession {
    fn request(&self, req: &OutRequest, _max: usize) -> Result<RawResponse, Failure> {
        self.requests.lock().unwrap().push(req.clone());
        Ok(RawResponse {
            status: 200,
            headers: self.headers.clone(),
            body: self.body.clone(),
        })
    }
}

/// A module that makes `request` (an object or an array) and answers the
/// response, read back with http_take.
fn http_module(h: &Host, request: &Value) -> pulzr_package_host::Module {
    http_module_to(h, request, &["api.example.com"])
}

fn http_module_to(h: &Host, request: &Value, hosts: &[&str]) -> pulzr_package_host::Module {
    let req = request.to_string();
    let esc = req.replace('\\', "\\\\").replace('"', "\\\"");
    let source = format!(
        r#"(module
      (import "pz" "http" (func $http (param i32 i32) (result i32)))
      (import "pz" "http_take" (func $take (param i32)))
      (memory (export "memory") 1)
      (data (i32.const 1024) "{esc}")
      (func (export "pz_alloc") (param i32) (result i32) i32.const 32768)
      (func (export "pz_abi") (result i32) i32.const 2)
      (func (export "pz_handle") (param i32 i32) (result i64) (local $n i32)
        (local.set $n (call $http (i32.const 1024) (i32.const {})))
        (call $take (i32.const 16384))
        i64.const 16384 i64.const 32 i64.shl local.get $n i64.extend_i32_u i64.or))"#,
        req.len()
    );
    let spec = json!({"imports": ["http"], "http": {"hosts": hosts}});
    h.load(&wat::parse_str(source).unwrap(), &spec, "module")
        .unwrap()
}

fn with_http(session: &Arc<FakeSession>) -> InstanceOptions {
    InstanceOptions {
        http: Some(session.clone()),
        ..Default::default()
    }
}

fn creds(v: Value) -> Map<String, Value> {
    obj(v)
}

#[test]
fn http_fills_credentials_and_hides_them() {
    let h = host();
    let session = FakeSession::new(b"pong s3cret");
    let m = http_module(
        &h,
        &json!({"method": "POST", "url": "https://api.example.com/v1/ping",
                "headers": {"Authorization": "Bearer {{credential.api_key}}"},
                "body": "{\"key\": \"{{credential.api_key}}\"}"}),
    );
    let answer = m
        .instance("org-a", with_http(&session))
        .call(&tick(), Some(&creds(json!({"api_key": "s3cret"}))));
    let r = &session.requests()[0];
    assert_eq!(
        (
            r.method.as_str(),
            r.url.as_str(),
            r.headers.clone(),
            r.body.clone()
        ),
        (
            "POST",
            "https://api.example.com/v1/ping",
            vec![("Authorization".to_string(), "Bearer s3cret".to_string())],
            Some(br#"{"key": "s3cret"}"#.to_vec())
        )
    );
    assert_eq!(
        answer,
        Some(obj(
            json!({"status": 200, "headers": {"content-type": "text/plain"}, "body": "pong [credential]"})
        )),
        "an echoed secret is hidden from the module"
    );
    // Another organization's own, or none.
    m.instance("org-b", with_http(&session))
        .call(&tick(), Some(&creds(json!({"api_key": "other"}))));
    assert_eq!(session.requests()[1].headers[0].1, "Bearer other");
    assert_eq!(
        m.instance("org-c", with_http(&session)).call(&tick(), None),
        Some(obj(json!({"status": 0, "error": "no credential api_key"})))
    );
}

#[test]
fn http_refuses_what_is_not_declared() {
    let h = host();
    let session = FakeSession::new(b"pong s3cret");
    for req in [
        json!({"url": "https://evil.example.org/"}),
        json!({"url": "http://api.example.com/"}),
        json!({"url": "https://api.example.com/{{credential.api_key}}"}),
        json!({"method": "TRACE", "url": "https://api.example.com/"}),
        json!({"url": "https://user@api.example.com/"}),
    ] {
        let answer = http_module(&h, &req)
            .instance("x", with_http(&session))
            .call(&tick(), Some(&creds(json!({"api_key": "k"}))))
            .unwrap();
        assert_eq!(answer["status"], 0, "{req}");
        assert!(
            answer["error"].as_str().is_some_and(|e| !e.is_empty()),
            "{req}"
        );
    }
    assert!(session.requests().is_empty());
}

#[test]
fn http_refuses_a_host_a_url_parser_reads_otherwise() {
    let h = host();
    let session = FakeSession::new(b"pong s3cret");
    for url in [
        "https://evil.com\\.example.com/x",
        "https://evil.com%2f.example.com/",
        "https://evil.com\t.example.com/",
        "https://evil.com_.example.com/",
    ] {
        let answer = http_module_to(&h, &json!({ "url": url }), &["*.example.com"])
            .instance("x", with_http(&session))
            .call(&tick(), Some(&creds(json!({"api_key": "k"}))))
            .unwrap();
        assert_eq!(
            Value::Object(answer),
            json!({"status": 0, "error": "only *.example.com, over HTTPS"}),
            "{url}"
        );
    }
    assert!(session.requests().is_empty());
}

#[test]
fn http_hides_what_it_filled_in_wherever_it_is_echoed() {
    let h = host();
    let basic = "czNjcmV0OnMzY3JldA=="; // base64 of s3cret:s3cret
    let auth = format!("Basic {basic}");
    let session = FakeSession::with_headers(
        auth.as_bytes(),
        &[("X-Echo", "s3cret"), ("X-Auth", auth.as_str())],
    );
    let m = http_module(
        &h,
        &json!({"url": "https://api.example.com/",
                "headers": {"Authorization": "Basic {{basic:api_key:api_key}}"}}),
    );
    let answer = m
        .instance("org-a", with_http(&session))
        .call(&tick(), Some(&creds(json!({"api_key": "s3cret"}))))
        .unwrap();
    assert_eq!(
        Value::Object(answer),
        json!({"status": 200, "headers": {"x-echo": "[credential]", "x-auth": "Basic [credential]"},
               "body": "Basic [credential]"})
    );
}

#[test]
fn http_batches_and_caches() {
    let h = host();
    let session = FakeSession::new(b"{}");
    let reqs: Vec<Value> = (0..3)
        .map(|i| json!({"url": format!("https://api.example.com/sims/{i}"), "cache": 60}))
        .collect();
    let mut inst = http_module(&h, &Value::Array(reqs)).instance("org-a", with_http(&session));
    // The module answers the array itself, which is not an answer object: the
    // requests are what is under test here.
    inst.call(&tick(), None);
    inst.call(&tick(), None);
    assert_eq!(
        session.requests().len(),
        3,
        "the second batch was answered from the cache"
    );
    let usage: HashMap<String, _> = h
        .usage()
        .drain()
        .into_iter()
        .map(|r| (r.install, r.counts))
        .collect();
    let a = &usage["org-a"];
    assert_eq!(
        (a["http_requests"], a["http_cached"], a["calls"], a["traps"]),
        (3, 3, 2, 2)
    );
}

#[test]
fn usage_is_metered_per_install_and_day() {
    let h = host();
    let m = h.load(&wat(""), &json!({}), "module").unwrap();
    m.instance("org-a", InstanceOptions::default())
        .call(&tick(), None);
    m.instance("org-a", InstanceOptions::default())
        .call(&tick(), None);
    m.instance("org-b", InstanceOptions::default())
        .call(&tick(), None);
    let looping = h
        .load(
            &wat("(loop $l (br $l))"),
            &json!({"limits": {"fuel": 1_000_000}}),
            "loop",
        )
        .unwrap();
    looping
        .instance("org-a", InstanceOptions::default())
        .call(&tick(), None);
    let labels = obj(json!({"org": "org-a", "package": "onece", "version": "2.0.0"}));
    m.instance(
        "provider-7",
        InstanceOptions {
            labels: labels.clone(),
            ..Default::default()
        },
    )
    .call(&tick(), None);
    let drained = h.usage().drain();
    let rows: HashMap<(String, String), _> = drained
        .iter()
        .map(|r| ((r.install.clone(), r.module.clone()), r.counts.clone()))
        .collect();
    let row = |i: &str, n: &str| rows[&(i.to_string(), n.to_string())].clone();
    assert_eq!(
        drained
            .iter()
            .find(|r| r.install == "provider-7")
            .unwrap()
            .labels,
        labels,
        "the caller's labels"
    );
    assert_eq!(row("org-a", "module")["calls"], 2);
    assert_eq!(row("org-b", "module")["calls"], 1);
    assert_eq!(row("org-a", "module")["peak_memory"], 65536);
    let l = row("org-a", "loop");
    assert_eq!((l["traps"], l["timeouts"], l["fuel"]), (1, 1, 1_000_000));
    assert!(h.usage().drain().is_empty(), "drained");
}

#[test]
fn fuel_memory_and_the_breaker() {
    let h = host();
    let looping = h
        .load(
            &wat("(loop $l (br $l))"),
            &json!({"limits": {"fuel": 1_000_000}}),
            "module",
        )
        .unwrap();
    let mut inst = looping.instance(
        "x",
        InstanceOptions {
            monotonic: Some(clock(0.0)),
            ..Default::default()
        },
    );
    for _ in 0..BREAKER_FAILURES {
        assert_eq!(inst.call(&tick(), None), None);
    }
    assert_eq!(inst.resting_until(), 60.0);
    assert_eq!(
        h.load(
            &wat(""),
            &json!({"limits": {"fuel": 1_000_000_000_000u64}}),
            "module"
        )
        .unwrap()
        .fuel(),
        MAX_FUEL
    );
    let grow = "(drop (memory.grow (i32.const 2000)))";
    for (mib, pages) in [(1, 1), (256, 2001)] {
        let mut inst = h
            .load(&wat(grow), &json!({"limits": {"memoryMiB": mib}}), "module")
            .unwrap()
            .instance("x", InstanceOptions::default());
        assert_eq!(inst.call(&tick(), None), Some(Map::new()));
        assert_eq!(inst.memory_pages(), Some(pages));
    }
    let list = h.load(&answer_is("[1]"), &json!({}), "module").unwrap();
    assert_eq!(
        list.instance("x", InstanceOptions::default())
            .call(&tick(), None),
        None
    );
}

/// A carrier's outage is answered `{"error": ...}` call after call: those
/// are answers, and only traps and malformed answers count toward resting.
#[test]
fn an_error_answer_never_rests_a_module() {
    let h = host();
    let answer = r#"{"error": {"message": "the carrier is down", "status": 503}}"#;
    let mut inst = h
        .load(&answer_is(answer), &json!({}), "module")
        .unwrap()
        .instance("p", InstanceOptions::default());
    for _ in 0..10 {
        assert_eq!(
            inst.call(&json!({"op": "list_sims"}), None),
            Some(obj(
                json!({"error": {"message": "the carrier is down", "status": 503}})
            ))
        );
    }
    assert_eq!(inst.resting_until(), 0.0);
}

/// Beyond pulzr_host's tests: the event reaches the module as pulzr_host
/// writes it, octet for octet (ASCII-escaped, Python's float repr), so a
/// module spends the same fuel on it.
#[test]
fn the_event_is_written_as_pulzr_host_writes_it() {
    // Answers the event it was given, whole.
    let echo = wat::parse_str(
        r#"(module (memory (export "memory") 1)
      (func (export "pz_alloc") (param i32) (result i32) i32.const 4096)
      (func (export "pz_abi") (result i32) i32.const 2)
      (func (export "pz_handle") (param $p i32) (param $n i32) (result i64)
        local.get $p i64.extend_i32_u i64.const 32 i64.shl local.get $n i64.extend_i32_u i64.or))"#,
    )
    .unwrap();
    let h = host();
    let mut inst = h
        .load(&echo, &json!({}), "module")
        .unwrap()
        .instance("x", InstanceOptions::default());
    let event = json!({"event": "tick", "now": 1795000000.0, "name": "Café"});
    assert_eq!(inst.call(&event, None), Some(obj(event.clone())));
    let rows = h.usage().drain();
    // {"event":"tick","now":1795000000.0,"name":"Caf\u00e9"}: 54 octets.
    assert_eq!(rows[0].counts["calls"], 1);
    assert_eq!(
        pulzr_package_host::pyjson::dumps(&event, false),
        r#"{"event":"tick","now":1795000000.0,"name":"Caf\u00e9"}"#
    );
}
