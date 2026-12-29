//! Login recipes against a made-up device: a form with a CSRF token, and a
//! module's challenge-response in its sealed instance.

use pulzr_package_host::login::{
    self, Cookie, LoginRequest, LoginResponse, Recipe, Session, Transport,
};
use pulzr_package_host::{Host, MAX_FUEL};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Mutex;

/// Runs a future that never waits (every transport here answers at once).
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn header<'a>(r: &'a LoginRequest, name: &str) -> &'a str {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map_or("", |(_, v)| v.as_str())
}

fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> LoginResponse {
    LoginResponse {
        status,
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.as_bytes().to_vec(),
    }
}

/// A device whose sign-in page hands out a CSRF token and a cookie, and
/// whose form takes them back with the password.
#[derive(Default)]
struct Device {
    seen: Mutex<Vec<LoginRequest>>,
}

impl Transport for Device {
    async fn send(&self, r: LoginRequest) -> Result<LoginResponse, String> {
        self.seen.lock().unwrap().push(r.clone());
        let body = String::from_utf8(r.body.clone().unwrap_or_default()).unwrap();
        Ok(match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/login") => answer(
                200,
                &[("Set-Cookie", "pre=1; Path=/")],
                r#"<form><input name="csrf" value="tok123"></form>"#,
            ),
            ("POST", "/login")
                if body == "user=admin&pass=s3cret%21&csrf=tok123"
                    && header(&r, "cookie") == "pre=1" =>
            {
                answer(
                    302,
                    &[("Set-Cookie", "SID=abc; HttpOnly"), ("Location", "/home")],
                    "",
                )
            }
            ("POST", "/login") => answer(200, &[], "Invalid password"),
            ("GET", "/api/status") if header(&r, "cookie").contains("SID=abc") => {
                answer(200, &[], "{}")
            }
            _ => answer(401, &[], ""),
        })
    }
}

/// A test device's sign-in fields: `given` is what its form is sent.
fn creds(given: &str) -> Map<String, Value> {
    json!({"username": "admin", "password": given, "unrelated": "do-not-send"})
        .as_object()
        .unwrap()
        .clone()
}

fn form_recipe() -> Recipe {
    Recipe::from_value(&json!({
        "id": "web", "credentials": ["username", "password"],
        "form": {
            "steps": [
                {"path": "/login",
                 "capture": {"csrf": {"from": "body", "after": "name=\"csrf\" value=\"", "before": "\""}}},
                {"method": "POST", "path": "/login",
                 "headers": {"content-type": "application/x-www-form-urlencoded"},
                 "body": "user={{urlenc:credential.username}}&pass={{urlenc:credential.password}}&csrf={{var.csrf}}",
                 "expect": {"status": [302], "cookie": "SID", "not_body": "Invalid password"}}
            ],
            "session": {"headers": {"x-csrf-token": "{{var.csrf}}"}}
        },
        "check": {"path": "/api/status"},
        "expired": {"status": [401, 403], "location": "/login"}
    }))
    .unwrap()
}

#[test]
fn a_form_signs_in_and_its_session_replays() {
    let device = Device::default();
    let recipe = form_recipe();
    let session = block_on(login::run(
        &recipe,
        None,
        &creds("s3cret!"),
        "https://10.0.0.5",
        &device,
    ))
    .unwrap();
    assert_eq!(
        session,
        Session {
            cookies: vec![
                Cookie {
                    name: "pre".into(),
                    value: "1".into(),
                    path: Some("/".into())
                },
                Cookie {
                    name: "SID".into(),
                    value: "abc".into(),
                    path: None
                },
            ],
            headers: vec![("x-csrf-token".into(), "tok123".into())],
            vars: [("csrf".to_string(), "tok123".to_string())]
                .into_iter()
                .collect(),
        }
    );
    let seen = device.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "two steps and the check");
    assert!(
        seen.iter()
            .all(|r| !format!("{r:?}").contains("do-not-send")),
        "only what it names"
    );
    let mut headers = vec![("accept".to_string(), "*/*".to_string())];
    session.apply(&mut headers);
    assert_eq!(headers[1], ("cookie".into(), "pre=1; SID=abc".into()));
    assert!(login::expired(
        &recipe,
        302,
        &[("Location".into(), "/login?next=/".into())],
        b""
    ));
    assert!(login::expired(&recipe, 403, &[], b""));
    assert!(!login::expired(&recipe, 200, &[], b""));
}

#[test]
fn a_wrong_password_fails_without_saying_it() {
    let err = block_on(login::run(
        &form_recipe(),
        None,
        &creds("wrong-one"),
        "https://10.0.0.5",
        &Device::default(),
    ))
    .unwrap_err();
    assert_eq!(err.0, "step 1: status 200");
}

/// The made-up device, broken at `path`: a 5xx there.
struct Broken(&'static str, u16);

impl Transport for Broken {
    async fn send(&self, r: LoginRequest) -> Result<LoginResponse, String> {
        if r.path == self.0 && (self.0 != "/login" || r.method == "POST") {
            return Ok(answer(self.1, &[], "Internal error"));
        }
        Device::default().send(r).await
    }
}

#[test]
fn a_device_s_5xx_is_not_a_refused_login() {
    let run = |t: &Broken| {
        block_on(login::run(
            &form_recipe(),
            None,
            &creds("s3cret!"),
            "https://10.0.0.5",
            t,
        ))
        .unwrap_err()
    };
    let err = run(&Broken("/login", 503));
    assert_eq!(err.0, "step 1: status 503: the device failed");
    assert!(err.device_failed());
    let err = run(&Broken("/api/status", 500));
    assert_eq!(err.0, "check: status 500: the device failed");
    assert!(err.device_failed());
    let err = run(&Broken("/api/status", 404));
    assert_eq!(err.0, "check: status 404: the session does not work");
    assert!(!err.device_failed());
    let err = block_on(login::run(
        &form_recipe(),
        None,
        &creds("wrong-one"),
        "https://10.0.0.5",
        &Device::default(),
    ))
    .unwrap_err();
    assert!(!err.device_failed(), "a wrong password is refused");
}

#[test]
fn what_a_recipe_may_not_do() {
    let refused = |r: Value| Recipe::from_value(&r).unwrap_err();
    let step = |s: Value| json!({"id": "web", "credentials": ["password"], "form": {"steps": [s]}});
    assert!(
        refused(step(json!({"path": "/x?p={{credential.password}}"})))
            .contains("may not hold a credential")
    );
    assert!(refused(step(json!({"path": "https://elsewhere/"}))).contains("a path on the device"));
    assert!(refused(step(json!({"path": "//elsewhere/"}))).contains("a path on the device"));
    assert!(
        refused(step(
            json!({"path": "/", "body": "{{credential.username}}"})
        ))
        .contains("does not name")
    );
    assert!(
        refused(step(json!({"path": "/", "body": "{{shell:rm}}"}))).contains("not a placeholder")
    );
    assert!(
        refused(json!({"id": "web", "credentials": ["password"],
                       "form": {"steps": [{"path": "/"}], "session": {"headers": {"x": "{{credential.password}}"}}}}))
        .contains("may not hold a credential")
    );
    assert!(
        refused(json!({"id": "web", "wasm": {}, "form": {"steps": [{"path": "/"}]}}))
            .contains("exactly one")
    );
    assert!(refused(json!({"id": "web", "wasm": {}, "steal": true})).contains("unknown field"));
}

/// Records what it was asked and answers a challenge.
#[derive(Default)]
struct Challenger {
    seen: Mutex<Vec<LoginRequest>>,
}

impl Transport for Challenger {
    async fn send(&self, r: LoginRequest) -> Result<LoginResponse, String> {
        self.seen.lock().unwrap().push(r.clone());
        Ok(answer(
            200,
            &[("Set-Cookie", "nonce=n1")],
            r#"{"nonce": "n1"}"#,
        ))
    }
}

/// A module answering `first`, then `second` on every later call. It imports
/// `pz.http` and `pz.state`, and traps unless both are inert.
fn two_answers(first: &str, second: &str) -> Vec<u8> {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    wat::parse_str(format!(
        r#"(module
      (import "pz" "http" (func $http (param i32 i32) (result i32)))
      (import "pz" "http_take" (func $take (param i32)))
      (import "pz" "state_set" (func $set (param i32 i32 i32 i32 i32) (result i32)))
      (import "pz" "state_get" (func $get (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 1024) "{a}")
      (data (i32.const 8192) "{b}")
      (global $n (mut i32) (i32.const 0))
      (func (export "pz_alloc") (param i32) (result i32) i32.const 32768)
      (func (export "pz_abi") (result i32) i32.const 2)
      (func (export "pz_handle") (param i32 i32) (result i64)
        (if (i32.ne (call $http (i32.const 1024) (i32.const 2)) (i32.const -1)) (then unreachable))
        (if (i32.ne (call $set (i32.const 1024) (i32.const 1) (i32.const 1024) (i32.const 1) (i32.const 0))
                    (i32.const -1)) (then unreachable))
        (if (result i64) (i32.eqz (global.get $n))
          (then (global.set $n (i32.const 1))
                i64.const 1024 i64.const 32 i64.shl i64.const {al} i64.or)
          (else i64.const 8192 i64.const 32 i64.shl i64.const {bl} i64.or))))"#,
        a = esc(first),
        al = first.len(),
        b = esc(second),
        bl = second.len(),
    ))
    .unwrap()
}

fn wasm_recipe() -> Recipe {
    Recipe::from_value(&json!({"id": "challenge", "credentials": ["password"], "wasm": {}}))
        .unwrap()
}

fn module(wasm: &[u8]) -> pulzr_package_host::Module {
    let spec = json!({"imports": ["http", "state"], "http": {"hosts": ["api.example.com"]}});
    Host::new(MAX_FUEL)
        .unwrap()
        .load(wasm, &spec, "acme")
        .unwrap()
}

#[test]
fn a_module_answers_a_challenge_sealed() {
    let m = module(&two_answers(
        r#"{"login": {"requests": [{"path": "/challenge", "headers": {"x-digest": "{{sha256hex:'n1' ':' credential.password}}"}}]}}"#,
        r#"{"login": {"session": {"cookies": true, "headers": {"x-token": "derived"}}}}"#,
    ));
    let device = Challenger::default();
    let session = block_on(login::run(
        &wasm_recipe(),
        Some(&m),
        &creds("s3cret!"),
        "https://10.0.0.5",
        &device,
    ))
    .unwrap();
    assert_eq!(
        session.cookies,
        vec![Cookie {
            name: "nonce".into(),
            value: "n1".into(),
            path: None
        }]
    );
    assert_eq!(
        session.headers,
        vec![("x-token".to_string(), "derived".to_string())]
    );
    let seen = device.seen.lock().unwrap();
    assert_eq!(seen[0].path, "/challenge");
    assert_eq!(
        seen[0].headers,
        vec![(
            "x-digest".to_string(),
            "e06deb1b84c65fb82f467388e0eac8c507e1290b400ccce648500bd60660bbd2".to_string()
        )],
        "the placeholder filled in by the host, the module never holding the password"
    );
}

#[test]
fn a_session_holding_a_credential_is_refused() {
    let m = module(&two_answers(
        r#"{"login": {"session": {"headers": {"x-token": "s3cret!"}}}}"#,
        "{}",
    ));
    let err = block_on(login::run(
        &wasm_recipe(),
        Some(&m),
        &creds("s3cret!"),
        "https://d",
        &Challenger::default(),
    ))
    .unwrap_err();
    assert_eq!(err.0, "the session holds a credential; refused");
    let leak = module(&two_answers(
        r#"{"login": {"error": "bad password s3cret!"}}"#,
        "{}",
    ));
    let err = block_on(login::run(
        &wasm_recipe(),
        Some(&leak),
        &creds("s3cret!"),
        "https://d",
        &Challenger::default(),
    ))
    .unwrap_err();
    assert_eq!(err.0, "step 0: bad password [credential]");
    let in_path = module(&two_answers(
        r#"{"login": {"requests": [{"path": "/login?p={{credential.password}}"}]}}"#,
        "{}",
    ));
    let err = block_on(login::run(
        &wasm_recipe(),
        Some(&in_path),
        &creds("s3cret!"),
        "https://d",
        &Challenger::default(),
    ))
    .unwrap_err();
    assert_eq!(err.0, "step 0: a path may not hold a credential");
    let elsewhere = module(&two_answers(
        r#"{"login": {"requests": [{"path": "https://evil/"}]}}"#,
        "{}",
    ));
    let err = block_on(login::run(
        &wasm_recipe(),
        Some(&elsewhere),
        &creds("s3cret!"),
        "https://d",
        &Challenger::default(),
    ))
    .unwrap_err();
    assert!(err.0.contains("a path on the device"), "{err}");
}

#[test]
fn a_telnet_recipe_is_planned_for_the_forwarder() {
    let recipe = Recipe::from_value(&json!({
        "id": "console", "credentials": ["username", "password"],
        "telnet": {"user": "{{credential.username}}", "password": "{{credential.password}}",
                   "failure": "Login incorrect"}
    }))
    .unwrap();
    let plan = login::telnet_plan(&recipe, &creds("s3cret!")).unwrap();
    assert_eq!(
        (plan.user.as_str(), plan.password.as_str()),
        ("admin", "s3cret!")
    );
    assert_eq!(plan.login_prompts, ["login:", "user name:"]);
    assert_eq!(plan.password_prompts, ["password:"]);
    assert!(login::ends_with_prompt(
        "Welcome\r\nUser Name: ",
        &plan.login_prompts
    ));
    assert!(!login::ends_with_prompt(
        "login: admin\r\n",
        &plan.login_prompts
    ));
    assert!(login::holds(
        "\r\nlogin incorrect\r\n",
        plan.failure.as_deref().unwrap()
    ));
    let err = block_on(login::run(
        &recipe,
        None,
        &creds("s3cret!"),
        "telnet://10.0.0.5",
        &Device::default(),
    ))
    .unwrap_err();
    assert!(err.0.contains("telnet_plan"), "{err}");
    let refused = |v: Value| Recipe::from_value(&v).unwrap_err();
    assert_eq!(
        refused(json!({"id": "c", "credentials": ["password"],
                       "telnet": {"user": "admin", "password": "{{credential.password}}"},
                       "check": {"path": "/"}})),
        "a telnet recipe has no check or expired: those are HTTP's"
    );
    assert_eq!(
        refused(json!({"id": "c", "credentials": ["password"],
                       "telnet": {"user": "admin", "password": "{{credential.pin}}"}})),
        "telnet: password uses credential pin, which the recipe does not name"
    );
    assert_eq!(
        refused(json!({"id": "c", "wasm": {},
                       "telnet": {"user": "a", "password": "b"}})),
        "a recipe is a form, a wasm, a telnet, an http or an inject one, exactly one"
    );
}

/// A device that answers each request with what `f` makes of it.
struct Answers(fn(&LoginRequest) -> LoginResponse);

impl Transport for Answers {
    async fn send(&self, r: LoginRequest) -> Result<LoginResponse, String> {
        Ok((self.0)(&r))
    }
}

#[test]
fn a_rendered_path_is_checked_again() {
    let recipe = Recipe::from_value(&json!({
        "id": "web", "credentials": ["username", "password"],
        "form": {
            "steps": [
                {"path": "/start", "capture": {"next": {"from": "body", "after": "next=", "before": ";"}}},
                {"method": "POST", "path": "/{{var.next}}", "body": "p={{credential.password}}"}
            ],
            "session": {"cookies": true}
        }
    }))
    .unwrap();
    for (next, want) in [
        ("/evil.com/x", "step 1: the path is not one on the device"),
        ("\\evil.com", "step 1: the path is not one on the device"),
        ("x?p=s3cret!", "step 1: a path may not hold a credential"),
    ] {
        static NEXT: Mutex<String> = Mutex::new(String::new());
        *NEXT.lock().unwrap() = next.to_string();
        let device = Answers(|_| answer(200, &[], &format!("next={};", NEXT.lock().unwrap())));
        let err = block_on(login::run(
            &recipe,
            None,
            &creds("s3cret!"),
            "https://10.0.0.5",
            &device,
        ))
        .unwrap_err();
        assert_eq!(err.0, want, "{next}");
    }
    assert_eq!(
        Recipe::from_value(
            &json!({"id": "web", "form": {"steps": [{"path": "/\\evil.com"}],
                                                          "session": {"cookies": true}}})
        )
        .unwrap_err(),
        "step 0: path is a path on the device, starting with /"
    );
}

#[test]
fn a_credential_the_manifest_does_not_mark_secret_may_be_in_a_session() {
    let manifest = json!({
        "credentials": {"type": "object", "properties": {
            "username": {"type": "string"},
            "password": {"type": "string", "writeOnly": true}}},
        "login": [{"id": "web", "credentials": ["username", "password"],
                   "form": {"steps": [{"method": "POST", "path": "/login",
                                       "body": "u={{credential.username}}&p={{credential.password}}"}],
                            "session": {"cookies": true}}}]
    });
    let device = Answers(|_| answer(200, &[("Set-Cookie", "user=admin")], "/administrator"));
    let recipes = Recipe::all(&manifest).unwrap();
    assert_eq!(recipes[0].public, BTreeSet::from(["username".to_string()]));
    let session = block_on(login::run(
        &recipes[0],
        None,
        &creds("s3cret!"),
        "https://10.0.0.5",
        &device,
    ))
    .unwrap();
    assert_eq!(session.cookies[0].value, "admin");
    // Read alone, with no manifest to say so, every credential is secret.
    let alone = Recipe::from_value(&manifest["login"][0]).unwrap();
    let err = block_on(login::run(
        &alone,
        None,
        &creds("s3cret!"),
        "https://10.0.0.5",
        &device,
    ))
    .unwrap_err();
    assert_eq!(err.0, "the session holds a credential; refused");
    // A manifest that marks none secret has every one secret.
    let mut unmarked = manifest.clone();
    unmarked["credentials"]["properties"]["password"] = json!({"type": "string"});
    assert!(login::public_credentials(&unmarked).is_empty());
}

#[test]
fn what_reads_a_secret_back_is_kept_out_of_a_session() {
    for body in [
        "t={{b64:credential.password}}",
        "t={{basic:username:password}}",
        "t={{urlenc:credential.password}}",
    ] {
        let recipe = Recipe::from_value(&json!({
            "id": "web", "credentials": ["username", "password"],
            "form": {"steps": [{"method": "POST", "path": "/login", "body": body}],
                     "session": {"cookies": true}}
        }))
        .unwrap();
        // The device sets what it was sent as its session cookie.
        let device = Answers(|r| {
            let sent = String::from_utf8(r.body.clone().unwrap_or_default()).unwrap();
            let cookie = format!("tok={}", sent.strip_prefix("t=").unwrap());
            answer(200, &[("Set-Cookie", cookie.as_str())], "")
        });
        let err = block_on(login::run(
            &recipe,
            None,
            &creds("s3cret!"),
            "https://10.0.0.5",
            &device,
        ))
        .unwrap_err();
        assert_eq!(err.0, "the session holds a credential; refused", "{body}");
    }
}

/// The SDK's table of login answers (python/tests/login_answers.json), which
/// its checker is tested against too. The package-host job sets the path.
#[test]
fn login_answers_as_the_sdk_s_shared_table_has_them() {
    let Ok(path) = std::env::var("PULZR_SDK_LOGIN_ANSWERS") else {
        eprintln!("PULZR_SDK_LOGIN_ANSWERS is not set: the package-host job checks the table");
        return;
    };
    let table: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = table["cases"].as_array().unwrap();
    assert!(cases.len() > 40);
    for case in cases {
        let got = login::read_answer(case["answer"].as_object().unwrap()).err();
        assert_eq!(
            got.as_deref(),
            case["refused"].as_str(),
            "{}",
            case["answer"]
        );
    }
}

#[test]
fn a_logout_ends_the_session_from_captured_values() {
    let mut v = json!({
        "id": "web", "credentials": ["username", "password"],
        "form": {
            "steps": [{"method": "POST", "path": "/login", "body": "p={{credential.password}}",
                       "capture": {"token": {"from": "body", "after": "token=", "before": ";"},
                                   "echo": {"from": "body", "after": "echo=", "before": ";"}}}],
            "session": {"cookies": true}
        },
        "logout": {"method": "POST", "path": "/logout?t={{urlenc:var.token}}",
                   "headers": {"x-token": "{{var.token}}"}}
    });
    let recipe = Recipe::from_value(&v).unwrap();
    let device = Answers(|_| answer(200, &[("Set-Cookie", "SID=abc")], "token=t 1;echo=s3cret!;"));
    let session = block_on(login::run(
        &recipe,
        None,
        &creds("s3cret!"),
        "https://10.0.0.5",
        &device,
    ))
    .unwrap();
    // A captured value that holds a secret is not kept.
    assert_eq!(
        session.vars.iter().collect::<Vec<_>>(),
        [(&"token".to_string(), &"t 1".to_string())]
    );
    let out = login::logout_request(&recipe, &session).unwrap().unwrap();
    assert_eq!(
        (out.method.as_str(), out.path.as_str()),
        ("POST", "/logout?t=t%201")
    );
    assert_eq!(
        out.headers,
        [
            ("x-token".to_string(), "t 1".to_string()),
            ("cookie".to_string(), "SID=abc".to_string())
        ]
    );
    assert_eq!(
        login::logout_request(&form_recipe(), &session).unwrap(),
        None
    );
    v["logout"] = json!({"path": "/logout", "body": "p={{credential.password}}"});
    assert_eq!(
        Recipe::from_value(&v).unwrap_err(),
        "logout: body may not hold a credential"
    );
    v["logout"] = json!({"path": "//evil.com/"});
    assert_eq!(
        Recipe::from_value(&v).unwrap_err(),
        "logout: path is a path on the device, starting with /"
    );
}

#[test]
fn json_escapes_text_for_a_json_string_and_is_kept_out_too() {
    let recipe = Recipe::from_value(&json!({
        "id": "web", "credentials": ["username", "password"],
        "form": {"steps": [{"method": "POST", "path": "/login",
                            "body": "{\"user\":\"{{json:credential.username}}\",\"pass\":\"{{json:credential.password}}\"}"}],
                 "session": {"cookies": true}}
    }))
    .unwrap();
    // The device sets what it was sent as its session cookie, so the session is refused.
    let device = Device::default();
    let _ = block_on(login::run(
        &recipe,
        None,
        &creds("a\"b\\c\n\u{1}é"),
        "https://10.0.0.5",
        &device,
    ));
    let sent = device.seen.lock().unwrap()[0].body.clone().unwrap();
    let sent = String::from_utf8(sent).unwrap();
    assert_eq!(sent, r#"{"user":"admin","pass":"a\"b\\c\n\u0001é"}"#);
    let parsed: Value = serde_json::from_str(&sent).unwrap();
    assert_eq!(parsed["pass"], "a\"b\\c\n\u{1}é");
    let echo = Answers(|r| {
        let sent = String::from_utf8(r.body.clone().unwrap_or_default()).unwrap();
        let pass = sent
            .split("\"pass\":\"")
            .nth(1)
            .unwrap()
            .trim_end_matches("\"}");
        let cookie = format!("tok={pass}");
        answer(200, &[("Set-Cookie", cookie.as_str())], "")
    });
    let err = block_on(login::run(
        &recipe,
        None,
        &creds("pa\"ss"),
        "https://10.0.0.5",
        &echo,
    ))
    .unwrap_err();
    assert_eq!(err.0, "the session holds a credential; refused");
}

fn rotate_recipe() -> Value {
    json!({
        "id": "web", "credentials": ["username", "password"],
        "form": {
            "steps": [{"method": "POST", "path": "/login", "body": "p={{urlenc:credential.password}}",
                       "capture": {"csrf": {"from": "body", "after": "csrf=", "before": ";"}}}],
            "session": {"cookies": true, "headers": {"x-csrf": "{{var.csrf}}"}}
        },
        "check": {"path": "/status"},
        "rotate": {
            "steps": [{"method": "POST", "path": "/password",
                       "body": "old={{urlenc:credential.password}}&new={{urlenc:credential.new_password}}&csrf={{var.csrf}}",
                       "expect": {"status": [200], "not_body": "rejected"}},
                      {"method": "POST", "path": "/confirm", "headers": {"x-csrf": "own"}}],
            "password": {"length": 16}
        }
    })
}

#[test]
fn a_rotation_runs_in_the_session_with_the_new_password() {
    let recipe = Recipe::from_value(&rotate_recipe()).unwrap();
    let device = Answers(|r| {
        match (
            r.path.as_str(),
            r.headers.iter().find(|(k, _)| k == "cookie"),
        ) {
            ("/login", _) => answer(200, &[("Set-Cookie", "SID=abc")], "csrf=c1;"),
            ("/status", Some((_, c))) if c == "SID=abc" => answer(200, &[], "{}"),
            // The session's header, unless a step sets its own.
            ("/confirm", _) if header(r, "x-csrf") == "own" => answer(200, &[], ""),
            ("/password", Some((_, c))) if c == "SID=abc" && header(r, "x-csrf") == "c1" => {
                let sent = String::from_utf8(r.body.clone().unwrap()).unwrap();
                if sent == "old=s3cret%21&new=N3w-pass_word.1&csrf=c1" {
                    answer(200, &[], "done")
                } else {
                    answer(200, &[], "rejected")
                }
            }
            _ => answer(401, &[], ""),
        }
    });
    let session = block_on(login::run(
        &recipe,
        None,
        &creds("s3cret!"),
        "https://10.0.0.5",
        &device,
    ))
    .unwrap();
    block_on(login::rotate(
        &recipe,
        &creds("s3cret!"),
        "N3w-pass_word.1",
        &session,
        &device,
    ))
    .unwrap();
    let err = block_on(login::rotate(
        &recipe,
        &creds("s3cret!"),
        "Other-pass_word.2",
        &session,
        &device,
    ))
    .unwrap_err();
    assert_eq!(
        err.0,
        "rotate: step 0: the device refused the password change"
    );
    assert!(!err.device_failed());
    let broken = Answers(|_| answer(503, &[], ""));
    let err = block_on(login::rotate(
        &recipe,
        &creds("s3cret!"),
        "Other-pass_word.2",
        &session,
        &broken,
    ))
    .unwrap_err();
    assert_eq!(err.0, "rotate: step 0: status 503: the device failed");
    assert!(err.device_failed());
}

#[test]
fn a_rotation_is_checked() {
    let refused = |edit: fn(&mut Value)| {
        let mut v = rotate_recipe();
        edit(&mut v);
        Recipe::from_value(&v).unwrap_err()
    };
    assert_eq!(
        refused(|v| v["rotate"]["password"]["length"] = json!(8)),
        "rotate: password.length is 12 to 64"
    );
    assert_eq!(
        refused(|v| v["rotate"]["steps"][0]["path"] = json!("/p?n={{credential.new_password}}")),
        "rotate: step 0: path may not hold a credential"
    );
    assert_eq!(
        refused(|v| v["form"]["steps"][0]["body"] = json!("p={{credential.new_password}}")),
        "step 0: body uses credential new_password, which the recipe does not name"
    );
    assert_eq!(
        refused(|v| v["credentials"] = json!(["username", "password", "new_password"])),
        "new_password is the platform's to make, not a credential a recipe names"
    );
    assert_eq!(
        refused(|v| {
            v.as_object_mut().unwrap().remove("check");
        }),
        "rotate needs a check: it proves the new password"
    );
    assert_eq!(
        refused(|v| v["rotate"]["steps"][0]["body"] =
            json!("n={{credential.new_password}}&t={{var.nope}}")),
        "rotate: step 0: body uses var nope, which no step before it captures"
    );
    assert_eq!(
        refused(|v| v["logout"] = json!({"path": "/logout?t={{var.nope}}"})),
        "logout: path uses var nope, which no form step captures"
    );
    assert_eq!(
        refused(|v| v["rotate"]["steps"] = json!([])),
        "rotate has 1 to 16 steps"
    );
    let mut wasm = rotate_recipe();
    let rotate = wasm["rotate"].clone();
    wasm = json!({"id": "admin", "credentials": ["password"], "wasm": {}, "rotate": rotate});
    assert_eq!(
        Recipe::from_value(&wasm).unwrap_err(),
        "rotate is for form recipes only"
    );
}

#[test]
fn a_new_password_is_secret_whatever_the_manifest_says() {
    // A manifest may not declare it...
    let manifest = json!({
        "credentials": {"type": "object", "properties": {
            "username": {"type": "string"},
            "password": {"type": "string", "writeOnly": true},
            "new_password": {"type": "string"}}},
        "login": [rotate_recipe()]
    });
    assert_eq!(
        Recipe::all(&manifest).unwrap_err(),
        "credentials declares new_password, which is the platform's to make"
    );
    // ...and even marked public, an echo of it never reaches a path.
    let mut v = rotate_recipe();
    v["rotate"]["steps"] = json!([
        {"method": "POST", "path": "/password", "body": "n={{urlenc:credential.new_password}}",
         "capture": {"echo": {"from": "body", "after": "echo=", "before": ";"}}},
        {"path": "/x?e={{var.echo}}"}
    ]);
    let mut recipe = Recipe::from_value(&v).unwrap();
    recipe.public = BTreeSet::from(["username".to_string(), "new_password".to_string()]);
    let device = Answers(|r| match r.path.as_str() {
        "/password" => answer(200, &[], "echo=N3w-pass_word.1;"),
        _ => answer(200, &[], ""),
    });
    let err = block_on(login::rotate(
        &recipe,
        &creds("s3cret!"),
        "N3w-pass_word.1",
        &Session::default(),
        &device,
    ))
    .unwrap_err();
    assert_eq!(err.0, "rotate: step 1: a path may not hold a credential");
}

/// pulzr-package-sdk's shared table of login recipes and what they do:
/// what the checker refuses, what a template renders to, an inject recipe's
/// rules on a request and an answer, and the answer to an HTTP challenge.
/// pulzr_pkg.login and wg-gateway-link are tested against it too. The
/// package-host job sets the path.
#[test]
fn login_recipes_as_the_sdk_s_shared_table_has_them() {
    let Ok(path) = std::env::var("PULZR_SDK_LOGIN_RECIPES") else {
        eprintln!("PULZR_SDK_LOGIN_RECIPES is not set: the package-host job checks the table");
        return;
    };
    let table: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let creds = |c: &Value| c.as_object().unwrap().clone();
    for case in table["recipes"].as_array().unwrap() {
        let got = Recipe::from_value(&case["recipe"]).err();
        assert_eq!(
            got.as_deref(),
            case["refused"].as_str(),
            "{}",
            case["about"]
        );
    }
    for case in table["templates"].as_array().unwrap() {
        let got = login::render_template(
            case["template"].as_str().unwrap(),
            &creds(&case["credentials"]),
        );
        assert_eq!(
            got.as_deref(),
            Ok(case["rendered"].as_str().unwrap()),
            "{}",
            case["about"]
        );
    }
    let rules: login::Inject = serde_json::from_value(table["rules"].clone()).unwrap();
    for case in table["inject"].as_array().unwrap() {
        let c = creds(&case["credentials"]);
        let about = &case["about"];
        let text = |v: &Value| v.as_str().unwrap().to_string();
        if let Some(b) = case.get("body") {
            let got = login::inject_body(text(&b["in"]).as_bytes(), &rules, &c).unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), text(&b["out"]), "{about}");
        } else if let Some(q) = case.get("query") {
            let pairs = |v: &Value| -> Vec<(String, String)> {
                v.as_array()
                    .unwrap()
                    .iter()
                    .map(|p| (text(&p[0]), text(&p[1])))
                    .collect()
            };
            let got =
                login::inject_query(q["path"].as_str().unwrap(), &pairs(&q["in"]), &rules, &c);
            assert_eq!(got.unwrap(), pairs(&q["out"]), "{about}");
        } else if let Some(k) = case.get("cookie") {
            let got = login::inject_cookie(k["in"].as_str().unwrap(), &rules, &c).unwrap();
            assert_eq!(got, text(&k["out"]), "{about}");
        } else if let Some(a) = case.get("answer") {
            let got = login::inject_answer(
                a["path"].as_str().unwrap(),
                text(&a["in"]).as_bytes(),
                &rules,
                &c,
            );
            assert_eq!(String::from_utf8(got).unwrap(), text(&a["out"]), "{about}");
        } else {
            let r = &case["refused"];
            let got = login::inject_refused(&rules, text(&r["in"]).as_bytes());
            assert_eq!(got, r["is"].as_bool().unwrap(), "{about}");
        }
    }
    for case in table["challenges"].as_array().unwrap() {
        let c = &case["credentials"];
        let got = login::challenge(case["challenge"].as_str().unwrap()).and_then(|ch| {
            login::challenge_answer(
                &ch,
                case["method"].as_str().unwrap(),
                case["uri"].as_str().unwrap(),
                c["username"].as_str().unwrap(),
                c["password"].as_str().unwrap(),
                case["nc"].as_u64().unwrap() as u32,
                case["cnonce"].as_str().unwrap(),
            )
        });
        assert_eq!(
            got.as_deref(),
            case["authorization"].as_str(),
            "{}",
            case["about"]
        );
    }
    for case in table["stale"].as_array().unwrap() {
        let header = case["challenge"].as_str().unwrap();
        assert_eq!(
            login::stale(header),
            case["stale"].as_bool().unwrap(),
            "{header}"
        );
    }
}

#[test]
fn an_http_or_inject_recipe_makes_no_session_to_run() {
    let creds: Map<String, Value> = json!({"username": "admin", "password": "secret"})
        .as_object()
        .unwrap()
        .clone();
    for v in [
        json!({"id": "cam", "credentials": ["username", "password"], "http": {}}),
        json!({"id": "cam", "credentials": ["username", "password"],
               "inject": {"cookies": [{"name": "pw", "value": "{{credential.password}}"}]}}),
    ] {
        let recipe = Recipe::from_value(&v).unwrap();
        let err = block_on(login::run(
            &recipe,
            None,
            &creds,
            "http://device",
            &Answers(|_| panic!("nothing is sent")),
        ))
        .unwrap_err();
        assert!(err.0.contains("makes no session"), "{err}");
    }
}

#[test]
fn an_inject_marker_is_never_empty() {
    let v = json!({"id": "cam", "credentials": ["password"],
                   "inject": {"body": [{"between": ["", "</p>"], "value": "{{credential.password}}"}]}});
    assert_eq!(
        Recipe::from_value(&v).unwrap_err(),
        "inject: body 0: between: a marker is 1 to 128 characters"
    );
}
