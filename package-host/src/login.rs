//! Login recipes: how to sign in to a device's own web UI, from an
//! integration package's manifest (`login`, pulzr-package-sdk's
//! `integration.schema.json`), run here so that every forwarder signs in the
//! same way.
//!
//! A recipe is either declarative (`form`: steps on the device's origin,
//! values captured from one step and used in the next, then the session to
//! replay) or the package's own module (`wasm`: a sealed `login` event for
//! schemes a recipe cannot say). The forwarder brings the HTTP ([`Transport`],
//! bound to the device's origin) and the credentials the recipe names; it gets
//! back a [`Session`] to keep server-side and replay, and asks [`expired`]
//! whether a proxied answer means signing in again.
//!
//! The module sees the credentials in a `login` event, so a login runs in an
//! instance of its own, made for it and dropped after it: `pz.log`,
//! `pz.state` and `pz.http` are linked but inert (nothing is logged, kept or
//! sent anywhere but the origin), requests go only to the origin, by path,
//! and a session holding a credential is refused.

use crate::pyjson::{self, str_of};
use crate::{Credentials, Module, system_clock};
use base64::Engine as _;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Mutex;
use wasmtime::{Caller, Linker, Store, StoreLimits, StoreLimitsBuilder, format_err};

/// The most steps a recipe has, and a module may take.
pub const MAX_STEPS: usize = 16;
/// The most requests a module asks for at once.
pub const MAX_REQUESTS: usize = 8;
/// The most of a response's body a capture or a module reads.
pub const MAX_BODY: usize = 1024 * 1024;
/// The longest prompt or reply a telnet recipe waits for.
pub const MAX_PROMPT: usize = 64;
/// What a telnet device asks for a user and a password with, by default.
pub const LOGIN_PROMPTS: [&str; 2] = ["login:", "user name:"];
pub const PASSWORD_PROMPTS: [&str; 1] = ["password:"];

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Which of a device's web servers it is for; the forwarder picks.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub matches: Option<Value>,
    /// The fields of the manifest's `credentials` it uses; it is given no other.
    #[serde(default)]
    pub credentials: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<Form>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telnet: Option<Telnet>,
    /// The credentials it names that the manifest says are not secret
    /// (`Recipe::all` reads them); every other one is kept out of what a
    /// login hands on.
    #[serde(skip)]
    pub public: BTreeSet<String>,
    /// A request that shows the session works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<Probe>,
    /// How a proxied answer shows the session is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<Expired>,
    /// The request that ends a session, sent as the forwarder closes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logout: Option<Logout>,
    /// How a form recipe's device takes a new password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate: Option<Rotate>,
}

fn yes() -> bool {
    true
}

fn get() -> String {
    "GET".into()
}

/// A telnet sign-in: the user at the login prompt, the password at the
/// password prompt, then `success` or `failure` if given. Literal text,
/// matched case-insensitively at the end of what the device sent, never a
/// pattern.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Telnet {
    /// Templates, as a form's body: `{{credential.username}}`.
    pub user: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

/// A telnet recipe made ready for the forwarder's session: what to wait for
/// and what to send, the credentials filled in.
#[derive(Debug, Clone, PartialEq)]
pub struct TelnetPlan {
    pub login_prompts: Vec<String>,
    pub password_prompts: Vec<String>,
    pub user: String,
    pub password: String,
    pub success: Option<String>,
    pub failure: Option<String>,
}

/// Whether `received` ends with one of `prompts`, case and trailing space
/// aside.
pub fn ends_with_prompt(received: &str, prompts: &[String]) -> bool {
    let r = received.trim_end().to_lowercase();
    prompts
        .iter()
        .any(|p| r.ends_with(&p.trim_end().to_lowercase()))
}

/// Whether `received` holds `text`, case aside.
pub fn holds(received: &str, text: &str) -> bool {
    received.to_lowercase().contains(&text.to_lowercase())
}

/// `recipe`'s telnet sign-in with `creds` (only those it names), for the
/// forwarder to run on its own session to the device.
pub fn telnet_plan(recipe: &Recipe, creds: &Credentials) -> Result<TelnetPlan, LoginError> {
    let creds: Credentials = creds
        .iter()
        .filter(|(k, _)| recipe.credentials.contains(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let secrets = Secrets::new(recipe, &creds);
    let plan = (|| {
        recipe.validate()?;
        let t = recipe.telnet.as_ref().ok_or("not a telnet recipe")?;
        let none = IndexMap::new();
        let v = Values {
            creds: &creds,
            vars: &none,
            secrets: &secrets,
        };
        let or = |p: &Option<String>, d: &[&str]| match p {
            Some(p) => vec![p.clone()],
            None => d.iter().map(|s| s.to_string()).collect(),
        };
        Ok::<TelnetPlan, String>(TelnetPlan {
            login_prompts: or(&t.login_prompt, &LOGIN_PROMPTS),
            password_prompts: or(&t.password_prompt, &PASSWORD_PROMPTS),
            user: render(&t.user, &v)?,
            password: render(&t.password, &v)?,
            success: t.success.clone(),
            failure: t.failure.clone(),
        })
    })();
    plan.map_err(|e| LoginError(scrub_all(&e, &creds, &secrets)))
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Form {
    pub steps: Vec<Step>,
    #[serde(default)]
    pub session: SessionSpec,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(default = "get")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: IndexMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default)]
    pub capture: IndexMap<String, Capture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<Expect>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    /// `body`, `json`, `header`, `cookie` or `location`.
    pub from: String,
    /// The text between `after` and `before` (`body`, `header`, `location`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// RFC 6901, for `json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    /// The header's or cookie's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    #[serde(default)]
    pub status: Vec<u16>,
    /// A cookie of this name is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<String>,
    /// The body says this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The body does not say this (a "wrong password" page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSpec {
    /// Replay the cookies the steps were given.
    #[serde(default = "yes")]
    pub cookies: bool,
    /// Headers to replay, from captured values (`{{var.x}}`), never a credential.
    #[serde(default)]
    pub headers: IndexMap<String, String>,
}

impl Default for SessionSpec {
    fn default() -> Self {
        SessionSpec {
            cookies: true,
            headers: IndexMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    #[serde(default = "get")]
    pub method: String,
    pub path: String,
    /// Default: any of 200 to 299.
    #[serde(default)]
    pub status: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Expired {
    #[serde(default)]
    pub status: Vec<u16>,
    /// A redirect whose Location says this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// A body that says this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

/// A request on the device's origin: a path, never a URL.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LoginRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// One header line per pair (two `set-cookie` lines are two pairs).
#[derive(Debug, Clone, PartialEq)]
pub struct LoginResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// The forwarder's HTTP to the device's origin. Redirects are not followed.
pub trait Transport {
    fn send(&self, req: LoginRequest)
    -> impl Future<Output = Result<LoginResponse, String>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// The credential a rotation's steps name for the password it sets: made by
/// the platform, never declared, always secret.
pub const NEW_PASSWORD: &str = "new_password";

/// A form recipe's `rotate`: steps run in a signed-in session, with its
/// captured values and `{{credential.new_password}}`, and the password to make.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rotate {
    pub steps: Vec<Step>,
    #[serde(default)]
    pub password: PasswordRule,
}

/// What a rotation's new password is made as.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordRule {
    #[serde(default = "password_length")]
    pub length: u32,
    #[serde(default)]
    pub symbols: bool,
}

fn password_length() -> u32 {
    24
}

impl Default for PasswordRule {
    fn default() -> Self {
        PasswordRule {
            length: password_length(),
            symbols: false,
        }
    }
}

/// A recipe's `logout`: from captured values only, never a credential.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Logout {
    #[serde(default = "get")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: IndexMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

/// What the forwarder keeps and replays on every proxied request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Session {
    pub cookies: Vec<Cookie>,
    pub headers: Vec<(String, String)>,
    /// What a form's steps captured, for its `logout`; none that holds a
    /// secret.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub vars: IndexMap<String, String>,
}

impl Session {
    /// Adds the session to a proxied request's headers (its `cookie` joined
    /// to any the request has).
    pub fn apply(&self, headers: &mut Vec<(String, String)>) {
        if !self.cookies.is_empty() {
            let mine = self
                .cookies
                .iter()
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>()
                .join("; ");
            match headers
                .iter_mut()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            {
                Some((_, v)) => {
                    v.push_str("; ");
                    v.push_str(&mine);
                }
                None => headers.push(("cookie".into(), mine)),
            }
        }
        for (k, v) in &self.headers {
            headers.retain(|(h, _)| !h.eq_ignore_ascii_case(k));
            headers.push((k.clone(), v.clone()));
        }
    }
}

/// Why signing in failed, worded without the response's body and with every
/// credential replaced by `[credential]`.
#[derive(Debug, Clone, PartialEq)]
pub struct LoginError(pub String);

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoginError {}

// -- templates -----------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Term {
    Credential(String),
    Var(String),
    Literal(String),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Func {
    Md5Hex,
    Sha1Hex,
    Sha256Hex,
    B64,
    UrlEnc,
    Json,
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Terms(Vec<Term>),
    Basic(String, String),
    Apply(Func, Box<Expr>),
}

fn ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn parse_expr(s: &str) -> Result<Expr, String> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("basic:") {
        if let Some((u, p)) = rest.split_once(':') {
            if ident(u) && ident(p) {
                return Ok(Expr::Basic(u.into(), p.into()));
            }
        }
    }
    for (name, f) in [
        ("md5hex:", Func::Md5Hex),
        ("sha1hex:", Func::Sha1Hex),
        ("sha256hex:", Func::Sha256Hex),
        ("b64:", Func::B64),
        ("urlenc:", Func::UrlEnc),
        ("json:", Func::Json),
    ] {
        if let Some(rest) = s.strip_prefix(name) {
            return Ok(Expr::Apply(f, Box::new(parse_expr(rest)?)));
        }
    }
    let mut terms = Vec::new();
    let mut rest = s;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('\'') {
            let end = r.find('\'').ok_or("a literal without its closing '")?;
            terms.push(Term::Literal(r[..end].into()));
            rest = r[end + 1..].trim_start();
            continue;
        }
        let end = rest.find(' ').unwrap_or(rest.len());
        let word = &rest[..end];
        rest = rest[end..].trim_start();
        if let Some(n) = word.strip_prefix("credential.").filter(|n| ident(n)) {
            terms.push(Term::Credential(n.into()));
        } else if let Some(n) = word.strip_prefix("var.").filter(|n| ident(n)) {
            terms.push(Term::Var(n.into()));
        } else {
            return Err(format!("{{{{{s}}}}} is not a placeholder"));
        }
    }
    if terms.is_empty() {
        return Err("an empty placeholder".into());
    }
    Ok(Expr::Terms(terms))
}

#[derive(Debug, Clone, PartialEq)]
enum Piece {
    Text(String),
    Expr(Expr),
}

fn parse_template(t: &str) -> Result<Vec<Piece>, String> {
    let mut out = Vec::new();
    let mut rest = t;
    while let Some(i) = rest.find("{{") {
        if i > 0 {
            out.push(Piece::Text(rest[..i].into()));
        }
        let after = &rest[i + 2..];
        let end = after
            .find("}}")
            .ok_or_else(|| format!("{t}: a placeholder without its }}}}"))?;
        out.push(Piece::Expr(parse_expr(&after[..end])?));
        rest = &after[end + 2..];
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest.into()));
    }
    Ok(out)
}

fn names_credential(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Terms(ts) => out.extend(ts.iter().filter_map(|t| match t {
            Term::Credential(n) => Some(n.clone()),
            _ => None,
        })),
        Expr::Basic(u, p) => out.extend([u.clone(), p.clone()]),
        Expr::Apply(_, e) => names_credential(e, out),
    }
}

fn names_var(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Terms(ts) => out.extend(ts.iter().filter_map(|t| match t {
            Term::Var(n) => Some(n.clone()),
            _ => None,
        })),
        Expr::Basic(..) => {}
        Expr::Apply(_, e) => names_var(e, out),
    }
}

/// The captured values a template uses.
fn vars_in(t: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for p in parse_template(t)? {
        if let Piece::Expr(e) = p {
            names_var(&e, &mut out);
        }
    }
    Ok(out)
}

/// That every `{{var.x}}` in `step`'s templates is in `known`, so a rotation
/// or a logout never fails halfway on one.
fn uses_known_vars(
    at: &str,
    path: &str,
    headers: &IndexMap<String, String>,
    body: Option<&String>,
    known: &BTreeSet<String>,
    whence: &str,
) -> Result<(), String> {
    let mut parts = vec![("path", path)];
    parts.extend(headers.values().map(|h| ("a header", h.as_str())));
    parts.extend(body.map(|b| ("body", b.as_str())));
    for (what, t) in parts {
        for v in vars_in(t)? {
            if !known.contains(&v) {
                return Err(format!("{at}: {what} uses var {v}, which {whence}"));
            }
        }
    }
    Ok(())
}

/// The credentials a template names.
fn credentials_in(t: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for p in parse_template(t)? {
        if let Piece::Expr(e) = p {
            names_credential(&e, &mut out);
        }
    }
    Ok(out)
}

/// `b` as the inside of a JSON string: `"`, `\\` and control characters
/// escaped, as Python's `json.dumps(s, ensure_ascii=False)` escapes them.
fn json_text(b: &[u8]) -> String {
    let s = serde_json::to_string(&String::from_utf8_lossy(b)).unwrap_or_default();
    s[1..s.len() - 1].to_string()
}

fn urlenc(b: &[u8]) -> String {
    let mut out = String::new();
    for c in b {
        if c.is_ascii_alphanumeric() || b"-._~".contains(c) {
            out.push(*c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

struct Values<'a> {
    creds: &'a Credentials,
    vars: &'a IndexMap<String, String>,
    secrets: &'a Secrets,
}

/// An expression's bytes, and whether they hold a secret credential. What
/// reads a secret back (basic, `b64:`, `urlenc:`, `json:`) joins the secrets.
fn eval(e: &Expr, v: &Values<'_>) -> Result<(Vec<u8>, bool), String> {
    use sha2::Digest;
    let secret = |n: &String| v.secrets.names.contains(n);
    Ok(match e {
        Expr::Terms(ts) => {
            let mut out = Vec::new();
            let mut held = false;
            for t in ts {
                match t {
                    Term::Credential(n) => {
                        held |= secret(n);
                        out.extend(
                            str_of(v.creds.get(n).ok_or_else(|| format!("no credential {n}"))?)
                                .into_bytes(),
                        )
                    }
                    Term::Var(n) => out.extend(
                        v.vars
                            .get(n)
                            .ok_or_else(|| format!("nothing captured as {n}"))?
                            .as_bytes(),
                    ),
                    Term::Literal(s) => out.extend(s.as_bytes()),
                }
            }
            (out, held)
        }
        Expr::Basic(u, p) => {
            let get = |n: &String| {
                v.creds
                    .get(n)
                    .map(str_of)
                    .ok_or_else(|| format!("no credential {n}"))
            };
            let out = base64::engine::general_purpose::STANDARD.encode(format!(
                "{}:{}",
                get(u)?,
                get(p)?
            ));
            let held = secret(u) || secret(p);
            if held {
                v.secrets.add(out.clone());
            }
            (out.into_bytes(), held)
        }
        Expr::Apply(f, inner) => {
            let (x, held) = eval(inner, v)?;
            let readable = |out: String| {
                if held {
                    v.secrets.add(out.clone());
                }
                (out.into_bytes(), held)
            };
            match f {
                // A digest does not give the secret back.
                Func::Md5Hex => (hex::encode(md5::Md5::digest(&x)).into_bytes(), false),
                Func::Sha1Hex => (hex::encode(sha1::Sha1::digest(&x)).into_bytes(), false),
                Func::Sha256Hex => (hex::encode(sha2::Sha256::digest(&x)).into_bytes(), false),
                Func::B64 => readable(base64::engine::general_purpose::STANDARD.encode(&x)),
                Func::UrlEnc => readable(urlenc(&x)),
                Func::Json => readable(json_text(&x)),
            }
        }
    })
}

fn render(t: &str, v: &Values<'_>) -> Result<String, String> {
    let mut out = Vec::new();
    for p in parse_template(t)? {
        match p {
            Piece::Text(s) => out.extend(s.into_bytes()),
            Piece::Expr(e) => out.extend(eval(&e, v)?.0),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

// -- checking a recipe -----------------------------------------------------------------

fn is_path(p: &str) -> bool {
    p.starts_with('/') && !p.starts_with("//") && !p.contains(['\r', '\n', '\\'])
}

impl Recipe {
    /// Reads a recipe from a manifest's `login` array.
    pub fn from_value(v: &Value) -> Result<Recipe, String> {
        let r: Recipe = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
        r.validate()?;
        Ok(r)
    }

    /// Every recipe in a manifest's `login`.
    pub fn all(manifest: &Value) -> Result<Vec<Recipe>, String> {
        if manifest
            .pointer(&format!("/credentials/properties/{NEW_PASSWORD}"))
            .is_some()
        {
            return Err(format!(
                "credentials declares {NEW_PASSWORD}, which is the platform's to make"
            ));
        }
        let mut out = Vec::new();
        for (i, v) in manifest
            .get("login")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let mut r = Recipe::from_value(v).map_err(|e| format!("login/{i}: {e}"))?;
            r.public = public_credentials(manifest);
            out.push(r);
        }
        Ok(out)
    }

    /// What a form's steps capture.
    fn form_captures(&self) -> BTreeSet<String> {
        self.form
            .iter()
            .flat_map(|f| f.steps.iter().flat_map(|s| s.capture.keys().cloned()))
            .collect()
    }

    /// A form's or a rotation's steps; `extra` is a credential the platform
    /// gives them besides those the recipe names.
    fn check_steps(&self, steps: &[Step], prefix: &str, extra: Option<&str>) -> Result<(), String> {
        let named = |t: &str, what: &str| -> Result<(), String> {
            for c in credentials_in(t)? {
                if !self.credentials.contains(&c) && Some(c.as_str()) != extra {
                    return Err(format!(
                        "{what} uses credential {c}, which the recipe does not name"
                    ));
                }
            }
            Ok(())
        };
        let no_credential = |t: &str, what: &str| -> Result<(), String> {
            if credentials_in(t)?.is_empty() {
                Ok(())
            } else {
                Err(format!("{what} may not hold a credential"))
            }
        };
        for (i, s) in steps.iter().enumerate() {
            let at = format!("{prefix}step {i}");
            if !crate::http::METHODS.contains(&s.method.as_str()) {
                return Err(format!("{at}: {} is not a method a recipe uses", s.method));
            }
            if !is_path(&s.path) {
                return Err(format!(
                    "{at}: path is a path on the device, starting with /"
                ));
            }
            no_credential(&s.path, &format!("{at}: path"))?;
            for v in s.headers.values() {
                named(v, &format!("{at}: a header"))?;
            }
            if let Some(b) = &s.body {
                named(b, &format!("{at}: body"))?;
            }
            for (name, c) in &s.capture {
                if !ident(name) {
                    return Err(format!("{at}: {name:?} is not a capture's name"));
                }
                let ok = match c.from.as_str() {
                    "body" => c.after.is_some() && c.before.is_some(),
                    "json" => c.pointer.is_some(),
                    "header" | "cookie" => c.name.is_some(),
                    "location" => c.after.is_some() == c.before.is_some(),
                    _ => false,
                };
                if !ok {
                    return Err(format!(
                        "{at}: capture {name}: body takes after and before, json a pointer, \
                         header and cookie a name, location after and before or neither"
                    ));
                }
            }
        }
        Ok(())
    }

    /// What the platform refuses in a recipe beyond its schema.
    pub fn validate(&self) -> Result<(), String> {
        if !ident(&self.id.replace('-', "_")) {
            return Err(format!("{:?} is not a recipe id", self.id));
        }
        if [
            self.form.is_some(),
            self.wasm.is_some(),
            self.telnet.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count()
            != 1
        {
            return Err("a recipe is a form, a wasm or a telnet one, exactly one".into());
        }
        let named = |t: &str, what: &str| -> Result<(), String> {
            for c in credentials_in(t)? {
                if !self.credentials.contains(&c) {
                    return Err(format!(
                        "{what} uses credential {c}, which the recipe does not name"
                    ));
                }
            }
            Ok(())
        };
        let no_credential = |t: &str, what: &str| -> Result<(), String> {
            if credentials_in(t)?.is_empty() {
                Ok(())
            } else {
                Err(format!("{what} may not hold a credential"))
            }
        };
        if let Some(t) = &self.telnet {
            named(&t.user, "telnet: user")?;
            named(&t.password, "telnet: password")?;
            for (what, p) in [
                ("login_prompt", &t.login_prompt),
                ("password_prompt", &t.password_prompt),
                ("success", &t.success),
                ("failure", &t.failure),
            ] {
                if let Some(p) = p {
                    if p.trim().is_empty() || p.chars().count() > MAX_PROMPT {
                        return Err(format!("telnet: {what} is 1 to {MAX_PROMPT} characters"));
                    }
                }
            }
            if self.check.is_some() || self.expired.is_some() {
                return Err("a telnet recipe has no check or expired: those are HTTP's".into());
            }
        }
        if let Some(form) = &self.form {
            if form.steps.is_empty() || form.steps.len() > MAX_STEPS {
                return Err(format!("a form has 1 to {MAX_STEPS} steps"));
            }
            self.check_steps(&form.steps, "", None)?;
            for v in form.session.headers.values() {
                no_credential(v, "a session header")?;
                parse_template(v)?;
            }
        }
        if let Some(p) = &self.check {
            if !is_path(&p.path) {
                return Err("check: path is a path on the device, starting with /".into());
            }
            no_credential(&p.path, "check: path")?;
        }
        if self.credentials.iter().any(|c| c == NEW_PASSWORD) {
            return Err(format!(
                "{NEW_PASSWORD} is the platform's to make, not a credential a recipe names"
            ));
        }
        if let Some(r) = &self.rotate {
            if self.form.is_none() {
                return Err("rotate is for form recipes only".into());
            }
            if self.check.is_none() {
                return Err("rotate needs a check: it proves the new password".into());
            }
            if r.steps.is_empty() || r.steps.len() > MAX_STEPS {
                return Err(format!("rotate has 1 to {MAX_STEPS} steps"));
            }
            self.check_steps(&r.steps, "rotate: ", Some(NEW_PASSWORD))?;
            let mut known = self.form_captures();
            for (i, st) in r.steps.iter().enumerate() {
                uses_known_vars(
                    &format!("rotate: step {i}"),
                    &st.path,
                    &st.headers,
                    st.body.as_ref(),
                    &known,
                    "no step before it captures",
                )?;
                known.extend(st.capture.keys().cloned());
            }
            if !(12..=64).contains(&r.password.length) {
                return Err("rotate: password.length is 12 to 64".into());
            }
        }
        if let Some(l) = &self.logout {
            if self.telnet.is_some() {
                return Err("a telnet recipe has no logout: closing its session ends it".into());
            }
            if !crate::http::METHODS.contains(&l.method.as_str()) {
                return Err(format!(
                    "logout: {} is not a method a recipe uses",
                    l.method
                ));
            }
            if !is_path(&l.path) {
                return Err("logout: path is a path on the device, starting with /".into());
            }
            no_credential(&l.path, "logout: path")?;
            for v in l.headers.values() {
                no_credential(v, "logout: a header")?;
            }
            if let Some(b) = &l.body {
                no_credential(b, "logout: body")?;
            }
            uses_known_vars(
                "logout",
                &l.path,
                &l.headers,
                l.body.as_ref(),
                &self.form_captures(),
                "no form step captures",
            )?;
        }
        Ok(())
    }
}

// -- running one -----------------------------------------------------------------------

#[derive(Default)]
struct Jar(IndexMap<String, Cookie>);

impl Jar {
    fn absorb(&mut self, r: &LoginResponse) {
        for (k, v) in &r.headers {
            if !k.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let mut parts = v.split(';');
            let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else {
                continue;
            };
            let (name, value) = (name.trim().to_string(), value.trim().to_string());
            let mut path = None;
            let mut gone = value.is_empty();
            for a in parts {
                let (ak, av) = a.split_once('=').unwrap_or((a, ""));
                match ak.trim().to_ascii_lowercase().as_str() {
                    "path" => path = Some(av.trim().to_string()),
                    "max-age" => gone |= av.trim().starts_with('-') || av.trim() == "0",
                    _ => {}
                }
            }
            if gone {
                self.0.shift_remove(&name);
            } else {
                self.0.insert(name.clone(), Cookie { name, value, path });
            }
        }
    }

    fn header(&self) -> Option<String> {
        (!self.0.is_empty()).then(|| {
            self.0
                .values()
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>()
                .join("; ")
        })
    }
}

fn header<'a>(r: &'a LoginResponse, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn between(text: &str, after: &str, before: &str) -> Option<String> {
    let start = text.find(after)? + after.len();
    let len = text[start..].find(before)?;
    Some(text[start..start + len].to_string())
}

fn capture(c: &Capture, r: &LoginResponse, jar: &Jar) -> Option<String> {
    let body = || String::from_utf8_lossy(&r.body[..r.body.len().min(MAX_BODY)]).into_owned();
    match c.from.as_str() {
        "body" => between(&body(), c.after.as_deref()?, c.before.as_deref()?),
        "json" => serde_json::from_slice::<Value>(&r.body)
            .ok()?
            .pointer(c.pointer.as_deref()?)
            .map(str_of),
        "header" => header(r, c.name.as_deref()?).map(String::from),
        "cookie" => jar.0.get(c.name.as_deref()?).map(|c| c.value.clone()),
        "location" => {
            let l = header(r, "location")?;
            match (&c.after, &c.before) {
                (Some(a), Some(b)) => between(l, a, b),
                _ => Some(l.to_string()),
            }
        }
        _ => None,
    }
}

/// The credentials a manifest describes and does not mark secret
/// (`writeOnly`, `format: password`). A manifest that marks none has every
/// one secret.
pub fn public_credentials(manifest: &Value) -> BTreeSet<String> {
    let Some(props) = manifest
        .pointer("/credentials/properties")
        .and_then(Value::as_object)
    else {
        return BTreeSet::new();
    };
    let marked = |p: &Value| {
        p.get("writeOnly") == Some(&Value::Bool(true))
            || p.get("format").and_then(Value::as_str) == Some("password")
    };
    if !props.values().any(marked) {
        return BTreeSet::new();
    }
    props
        .iter()
        .filter(|(_, p)| !marked(p))
        .map(|(k, _)| k.clone())
        .collect()
}

/// What a login keeps out of what it hands on, and refuses in a session: the
/// secret credentials' values of four characters or more, and what a
/// template made of them that reads them back.
struct Secrets {
    names: BTreeSet<String>,
    values: Mutex<Vec<String>>,
}

impl Secrets {
    fn new(recipe: &Recipe, creds: &Credentials) -> Secrets {
        let s = Secrets {
            names: creds
                .keys()
                .filter(|k| !recipe.public.contains(*k))
                .cloned()
                .collect(),
            values: Mutex::new(Vec::new()),
        };
        for (k, v) in creds {
            if s.names.contains(k) {
                s.add(str_of(v));
            }
        }
        s
    }

    fn add(&self, v: String) {
        let mut l = self.values.lock().unwrap_or_else(|e| e.into_inner());
        if v.chars().count() >= 4 && !l.contains(&v) {
            l.push(v);
            l.sort_by_key(|s| std::cmp::Reverse(s.len()));
        }
    }

    fn list(&self) -> Vec<String> {
        self.values
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn scrub(&self, text: &str) -> String {
        let mut t = text.to_string();
        for s in self.list() {
            t = t.replace(&s, "[credential]");
        }
        t
    }

    fn holds(&self, text: &str) -> bool {
        self.list().iter().any(|s| text.contains(s.as_str()))
    }
}

/// An error as it is reported: every credential value hidden, secret or not.
fn scrub_all(text: &str, creds: &Credentials, secrets: &Secrets) -> String {
    let mut all: Vec<String> = creds
        .values()
        .map(str_of)
        .filter(|v| v.chars().count() >= 4)
        .collect();
    all.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut t = secrets.scrub(text);
    for s in all {
        t = t.replace(&s, "[credential]");
    }
    t
}

/// A device's response as the module reads it: any secret it echoes
/// replaced, as `pz.http` replaces it.
fn scrub_value(v: Value, secrets: &Secrets) -> Value {
    match v {
        Value::String(s) => Value::String(secrets.scrub(&s)),
        Value::Array(a) => Value::Array(a.into_iter().map(|v| scrub_value(v, secrets)).collect()),
        Value::Object(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| (k, scrub_value(v, secrets)))
                .collect(),
        ),
        other => other,
    }
}

fn refuse_credentials(s: &Session, secrets: &Secrets) -> Result<(), String> {
    if s.cookies.iter().any(|c| secrets.holds(&c.value))
        || s.headers.iter().any(|(_, v)| secrets.holds(v))
    {
        return Err("the session holds a credential; refused".into());
    }
    Ok(())
}

fn status_ok(want: &[u16], got: u16) -> bool {
    if want.is_empty() {
        (200..400).contains(&got)
    } else {
        want.contains(&got)
    }
}

/// Signs in with `recipe` on the origin `t` sends to; `origin` is what a
/// module is told (`https://10.0.0.5`), `module` the package's for a `wasm`
/// recipe. `creds` may hold more than the recipe names: it is given only those.
///
/// A `wasm` recipe runs the module on the polling thread, each step for up to
/// its fuel: poll this from a thread an executor can spare
/// (`spawn_blocking`), not from one of its workers.
pub async fn run<T: Transport>(
    recipe: &Recipe,
    module: Option<&Module>,
    creds: &Credentials,
    origin: &str,
    t: &T,
) -> Result<Session, LoginError> {
    let creds: Credentials = creds
        .iter()
        .filter(|(k, _)| recipe.credentials.contains(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let secrets = Secrets::new(recipe, &creds);
    let out = async {
        recipe.validate()?;
        let session = match (&recipe.form, &recipe.wasm) {
            (Some(form), _) => run_form(form, &creds, &secrets, t).await?,
            (None, Some(_)) => {
                let m = module.ok_or("a wasm recipe needs the package's module")?;
                run_wasm(&recipe.id, m, &creds, &secrets, origin, t).await?
            }
            _ => {
                return Err(
                    "a telnet recipe is run on the forwarder's own session (telnet_plan)".into(),
                );
            }
        };
        refuse_credentials(&session, &secrets)?;
        if let Some(p) = &recipe.check {
            let mut headers = Vec::new();
            session.apply(&mut headers);
            let r = t
                .send(LoginRequest {
                    method: p.method.clone(),
                    path: p.path.clone(),
                    headers,
                    body: None,
                })
                .await?;
            if !status_ok(&p.status, r.status) {
                return Err(format!(
                    "check: status {}: the session does not work",
                    r.status
                ));
            }
        }
        Ok::<Session, String>(session)
    }
    .await;
    out.map_err(|e| LoginError(scrub_all(&e, &creds, &secrets)))
}

/// Runs `steps` in order, capturing into `vars` and keeping cookies in `jar`;
/// `extra` headers go on every request that does not set its own.
#[allow(clippy::too_many_arguments)]
async fn run_steps<T: Transport>(
    steps: &[Step],
    prefix: &str,
    act: &str,
    creds: &Credentials,
    secrets: &Secrets,
    vars: &mut IndexMap<String, String>,
    jar: &mut Jar,
    extra: &[(String, String)],
    t: &T,
) -> Result<(), String> {
    for (i, s) in steps.iter().enumerate() {
        let at = format!("{prefix}step {i}");
        let v = Values {
            creds,
            vars: &*vars,
            secrets,
        };
        let path = render(&s.path, &v).map_err(|e| format!("{at}: {e}"))?;
        // A capture can make `/{{var.x}}` another origin, or echo a secret.
        if !is_path(&path) {
            return Err(format!("{at}: the path is not one on the device"));
        }
        if secrets.holds(&path) {
            return Err(format!("{at}: a path may not hold a credential"));
        }
        let mut headers = Vec::new();
        for (k, h) in &s.headers {
            headers.push((k.clone(), render(h, &v).map_err(|e| format!("{at}: {e}"))?));
        }
        if let Some(c) = jar.header() {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            {
                headers.push(("cookie".into(), c));
            }
        }
        for (k, h) in extra {
            if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) {
                headers.push((k.clone(), h.clone()));
            }
        }
        let body = match &s.body {
            Some(b) => Some(
                render(b, &v)
                    .map_err(|e| format!("{at}: {e}"))?
                    .into_bytes(),
            ),
            None => None,
        };
        let r = t
            .send(LoginRequest {
                method: s.method.clone(),
                path,
                headers,
                body,
            })
            .await
            .map_err(|e| format!("{at}: {e}"))?;
        jar.absorb(&r);
        let e = s.expect.clone().unwrap_or_default();
        if !status_ok(&e.status, r.status) {
            return Err(format!("{at}: status {}", r.status));
        }
        if let Some(c) = &e.cookie {
            if !jar.0.contains_key(c) {
                return Err(format!("{at}: no cookie {c}"));
            }
        }
        let text = String::from_utf8_lossy(&r.body[..r.body.len().min(MAX_BODY)]).into_owned();
        if e.body.as_ref().is_some_and(|b| !text.contains(b.as_str())) {
            return Err(format!("{at}: the page is not the one a {act} leads to"));
        }
        if e.not_body
            .as_ref()
            .is_some_and(|b| text.contains(b.as_str()))
        {
            return Err(format!("{at}: the device refused the {act}"));
        }
        for (name, c) in &s.capture {
            let got =
                capture(c, &r, jar).ok_or_else(|| format!("{at}: nothing to capture as {name}"))?;
            vars.insert(name.clone(), got);
        }
    }
    Ok(())
}

async fn run_form<T: Transport>(
    form: &Form,
    creds: &Credentials,
    secrets: &Secrets,
    t: &T,
) -> Result<Session, String> {
    let mut vars: IndexMap<String, String> = IndexMap::new();
    let mut jar = Jar::default();
    run_steps(
        &form.steps,
        "",
        "sign-in",
        creds,
        secrets,
        &mut vars,
        &mut jar,
        &[],
        t,
    )
    .await?;
    let v = Values {
        creds,
        vars: &vars,
        secrets,
    };
    let mut headers = Vec::new();
    for (k, h) in &form.session.headers {
        headers.push((k.clone(), render(h, &v)?));
    }
    Ok(Session {
        cookies: if form.session.cookies {
            jar.0.into_values().collect()
        } else {
            vec![]
        },
        headers,
        vars: vars
            .into_iter()
            .filter(|(_, v)| !secrets.holds(v))
            .collect(),
    })
}

/// Runs `recipe`'s `rotate` steps in `session`, signed in with `creds`, with
/// `new_password` as `{{credential.new_password}}`: always secret, never
/// declared. The caller then signs in afresh with the new password in place
/// of the old (and the recipe's check) to prove it took.
///
/// The device may have taken the new password before any error here (a later
/// step's failure, a capture dropped for holding a secret): roll back on any
/// error from this, not only on a failed check.
pub async fn rotate<T: Transport>(
    recipe: &Recipe,
    creds: &Credentials,
    new_password: &str,
    session: &Session,
    t: &T,
) -> Result<(), LoginError> {
    let mut creds: Credentials = creds
        .iter()
        .filter(|(k, _)| recipe.credentials.contains(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    creds.insert(NEW_PASSWORD.into(), Value::String(new_password.into()));
    let mut secrets = Secrets::new(recipe, &creds);
    // Secret whatever the manifest says.
    secrets.names.insert(NEW_PASSWORD.into());
    secrets.add(new_password.into());
    let out = async {
        recipe.validate()?;
        let r = recipe.rotate.as_ref().ok_or("the recipe has no rotate")?;
        let mut vars = session.vars.clone();
        let mut jar = Jar::default();
        for c in &session.cookies {
            jar.0.insert(c.name.clone(), c.clone());
        }
        run_steps(
            &r.steps,
            "rotate: ",
            "password change",
            &creds,
            &secrets,
            &mut vars,
            &mut jar,
            &session.headers,
            t,
        )
        .await
    }
    .await;
    out.map_err(|e| LoginError(scrub_all(&e, &creds, &secrets)))
}

/// The request that ends `session`, for the forwarder to send as it closes
/// it, or None when the recipe has no `logout`. It carries the session.
pub fn logout_request(
    recipe: &Recipe,
    session: &Session,
) -> Result<Option<LoginRequest>, LoginError> {
    let Some(l) = &recipe.logout else {
        return Ok(None);
    };
    let none = Credentials::new();
    let secrets = Secrets::new(recipe, &none);
    let v = Values {
        creds: &none,
        vars: &session.vars,
        secrets: &secrets,
    };
    let request = (|| {
        let path = render(&l.path, &v).map_err(|e| format!("logout: {e}"))?;
        if !is_path(&path) {
            return Err("logout: the path is not one on the device".to_string());
        }
        let mut headers = Vec::new();
        for (k, h) in &l.headers {
            headers.push((
                k.clone(),
                render(h, &v).map_err(|e| format!("logout: {e}"))?,
            ));
        }
        session.apply(&mut headers);
        let body = match &l.body {
            Some(b) => Some(
                render(b, &v)
                    .map_err(|e| format!("logout: {e}"))?
                    .into_bytes(),
            ),
            None => None,
        };
        Ok(LoginRequest {
            method: l.method.clone(),
            path,
            headers,
            body,
        })
    })();
    request.map(Some).map_err(LoginError)
}

/// What a module answers to a `login` event.
#[derive(Debug, Clone, PartialEq)]
pub enum LoginAnswer {
    Requests(Vec<LoginRequest>),
    /// The session, `cookies: true` meaning every cookie the steps were given.
    Session {
        jar: bool,
        cookies: Vec<Cookie>,
        headers: Vec<(String, String)>,
    },
    Error(String),
}

fn string_map(v: Option<&Value>, what: &str) -> Result<Vec<(String, String)>, String> {
    match v {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| match v {
                Value::String(s) => Ok((k.clone(), s.clone())),
                _ => Err(format!("{what} are text")),
            })
            .collect(),
        Some(_) => Err(format!("{what} are an object")),
    }
}

/// Reads an answer's `login` member, or says what is wrong with it.
pub fn read_answer(answer: &Map<String, Value>) -> Result<LoginAnswer, String> {
    let Some(Value::Object(l)) = answer.get("login") else {
        return Err("a login answer is {\"login\": {...}}".into());
    };
    let n = ["requests", "session", "error"]
        .iter()
        .filter(|k| l.contains_key(**k))
        .count();
    if n != 1 {
        return Err("login has exactly one of requests, session and error".into());
    }
    if let Some(e) = l.get("error") {
        return Ok(LoginAnswer::Error(str_of(e)));
    }
    if let Some(r) = l.get("requests") {
        let Some(a) = r
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= MAX_REQUESTS)
        else {
            return Err(format!("login.requests is 1 to {MAX_REQUESTS} requests"));
        };
        let mut out = Vec::new();
        for r in a {
            let Some(r) = r.as_object() else {
                return Err("a login request is an object".into());
            };
            let method = match r.get("method") {
                None => "GET".to_string(),
                Some(Value::String(m)) => m.clone(),
                Some(_) => return Err("a login request's method is text".into()),
            };
            if !crate::http::METHODS.contains(&method.as_str()) {
                return Err(format!("{method} is not a request a login makes"));
            }
            let Some(path) = r.get("path").and_then(Value::as_str).filter(|p| is_path(p)) else {
                return Err("a login request is a path on the device, starting with /".into());
            };
            let body = match r.get("body") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone().into_bytes()),
                Some(_) => return Err("a login request's body is text".into()),
            };
            out.push(LoginRequest {
                method,
                path: path.into(),
                headers: string_map(r.get("headers"), "a login request's headers")?,
                body,
            });
        }
        return Ok(LoginAnswer::Requests(out));
    }
    let Some(s) = l["session"].as_object() else {
        return Err("login.session is an object".into());
    };
    let (jar, cookies) = match s.get("cookies") {
        None | Some(Value::Null) => (false, vec![]),
        Some(Value::Bool(b)) => (*b, vec![]),
        Some(Value::Array(a)) => (
            false,
            a.iter()
                .map(|c| serde_json::from_value::<Cookie>(c.clone()))
                .collect::<Result<_, _>>()
                .map_err(|_| "session.cookies is true or [{name, value, path?}]".to_string())?,
        ),
        Some(_) => return Err("session.cookies is true or [{name, value, path?}]".into()),
    };
    Ok(LoginAnswer::Session {
        jar,
        cookies,
        headers: string_map(s.get("headers"), "session.headers")?,
    })
}

struct Sealed {
    limits: StoreLimits,
}

/// One login's own instance of the module: every import it has linked inert
/// but `now`.
struct SealedInstance {
    store: Store<Sealed>,
    instance: wasmtime::Instance,
    fuel: u64,
}

impl SealedInstance {
    fn new(m: &Module) -> wasmtime::Result<Self> {
        let engine = m.host().engine();
        let mut l: Linker<Sealed> = Linker::new(engine);
        let clock = system_clock();
        for f in m.imported() {
            match f.as_str() {
                "log" => {
                    l.func_wrap("pz", "log", |_: i32, _: i32, _: i32| {})?;
                }
                "now" => {
                    let c = clock.clone();
                    l.func_wrap("pz", "now", move || -> f64 { c() })?;
                }
                "state_get" => {
                    l.func_wrap("pz", "state_get", |_: i32, _: i32, _: i32, _: i32| -> i32 {
                        -1
                    })?;
                }
                "state_set" => {
                    l.func_wrap(
                        "pz",
                        "state_set",
                        |_: i32, _: i32, _: i32, _: i32, _: i32| -> i32 { -1 },
                    )?;
                }
                "http" => {
                    l.func_wrap("pz", "http", |_: i32, _: i32| -> i32 { -1 })?;
                }
                "http_take" => {
                    l.func_wrap("pz", "http_take", |_: Caller<'_, Sealed>, _: i32| {})?;
                }
                _ => {}
            }
        }
        let mut store = Store::new(
            engine,
            Sealed {
                limits: StoreLimitsBuilder::new()
                    .memory_size(m.memory_limit())
                    .build(),
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_fuel(m.fuel())?;
        let instance = l.instantiate(&mut store, m.compiled())?;
        let abi = instance
            .get_typed_func::<(), i32>(&mut store, "pz_abi")?
            .call(&mut store, ())?;
        if !crate::ABI_VERSIONS.contains(&abi) {
            return Err(format_err!("pz_abi is not one of (1, 2)"));
        }
        Ok(SealedInstance {
            store,
            instance,
            fuel: m.fuel(),
        })
    }

    fn call(&mut self, event: &Value) -> wasmtime::Result<Map<String, Value>> {
        let data = pyjson::dumps(event, false).into_bytes();
        let store = &mut self.store;
        store.set_fuel(self.fuel)?;
        let memory = self
            .instance
            .get_memory(&mut *store, "memory")
            .ok_or_else(|| format_err!("memory is not a memory"))?;
        let alloc = self
            .instance
            .get_typed_func::<i32, i32>(&mut *store, "pz_alloc")?;
        let handle = self
            .instance
            .get_typed_func::<(i32, i32), i64>(&mut *store, "pz_handle")?;
        let ptr = alloc.call(&mut *store, data.len() as i32)?;
        if ptr < 0 {
            return Err(format_err!("pz_alloc gave {ptr}"));
        }
        memory
            .write(&mut *store, ptr as usize, &data)
            .map_err(|e| format_err!("{e}"))?;
        let packed = handle.call(&mut *store, (ptr, data.len() as i32))? as u64;
        let (start, len) = ((packed >> 32) as usize, (packed & 0xffff_ffff) as usize);
        if len > crate::MAX_ANSWER || start + len > memory.data_size(&*store) {
            return Err(format_err!("the answer is outside its memory"));
        }
        match serde_json::from_slice(&memory.data(&*store)[start..start + len]) {
            Ok(Value::Object(m)) => Ok(m),
            _ => Err(format_err!("the answer is not an object")),
        }
    }
}

fn response_value(r: &LoginResponse) -> Value {
    let mut headers = Map::new();
    for (k, v) in &r.headers {
        let k = k.to_ascii_lowercase();
        match headers.get_mut(&k) {
            Some(Value::String(prev)) => {
                prev.push_str(", ");
                prev.push_str(v);
            }
            _ => {
                headers.insert(k, Value::String(v.clone()));
            }
        }
    }
    json!({"status": r.status, "headers": headers,
           "body": String::from_utf8_lossy(&r.body[..r.body.len().min(MAX_BODY)])})
}

async fn run_wasm<T: Transport>(
    id: &str,
    m: &Module,
    creds: &Credentials,
    secrets: &Secrets,
    origin: &str,
    t: &T,
) -> Result<Session, String> {
    let mut sealed = SealedInstance::new(m).map_err(|e| format!("the module: {e:#}"))?;
    let mut jar = Jar::default();
    let mut responses: Vec<Value> = Vec::new();
    // The module is told which credentials there are, never what they hold:
    // its requests name them as placeholders, filled in here.
    let names: Vec<&String> = creds.keys().collect();
    let none = IndexMap::new();
    let values = Values {
        creds,
        vars: &none,
        secrets,
    };
    for step in 0..MAX_STEPS {
        let event = json!({"event": "login", "recipe": id, "origin": origin,
                           "credentials": names, "step": step, "responses": responses});
        let answer = sealed.call(&event).map_err(|e| {
            format!(
                "step {step}: the module failed: {}",
                format!("{e:#}").lines().next().unwrap_or("")
            )
        })?;
        match read_answer(&answer).map_err(|e| format!("step {step}: {e}"))? {
            LoginAnswer::Error(e) => return Err(format!("step {step}: {e}")),
            LoginAnswer::Session {
                jar: all,
                mut cookies,
                headers,
            } => {
                if all {
                    cookies = jar.0.into_values().collect();
                }
                return Ok(Session {
                    cookies,
                    headers,
                    vars: IndexMap::new(),
                });
            }
            LoginAnswer::Requests(reqs) => {
                responses.clear();
                for mut r in reqs {
                    if !credentials_in(&r.path)
                        .map_err(|e| format!("step {step}: {e}"))?
                        .is_empty()
                    {
                        return Err(format!("step {step}: a path may not hold a credential"));
                    }
                    for (_, v) in r.headers.iter_mut() {
                        *v = render(v, &values).map_err(|e| format!("step {step}: {e}"))?;
                    }
                    if let Some(b) = r.body.take() {
                        let text = String::from_utf8(b)
                            .map_err(|_| format!("step {step}: a login request's body is text"))?;
                        r.body = Some(
                            render(&text, &values)
                                .map_err(|e| format!("step {step}: {e}"))?
                                .into_bytes(),
                        );
                    }
                    if let Some(c) = jar.header() {
                        if !r
                            .headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                        {
                            r.headers.push(("cookie".into(), c));
                        }
                    }
                    let resp = t.send(r).await.map_err(|e| format!("step {step}: {e}"))?;
                    jar.absorb(&resp);
                    responses.push(scrub_value(response_value(&resp), secrets));
                }
            }
        }
    }
    Err(format!("no session after {MAX_STEPS} steps"))
}

/// Whether a proxied answer from the device means its session is gone and
/// the recipe should run again. Without `expired`, a 401.
pub fn expired(recipe: &Recipe, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
    let Some(e) = &recipe.expired else {
        return status == 401;
    };
    if e.status.contains(&status) {
        return true;
    }
    if let Some(l) = &e.location {
        if (300..400).contains(&status)
            && headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("location") && v.contains(l.as_str()))
        {
            return true;
        }
    }
    if let Some(b) = &e.body {
        return String::from_utf8_lossy(&body[..body.len().min(MAX_BODY)]).contains(b.as_str());
    }
    false
}
