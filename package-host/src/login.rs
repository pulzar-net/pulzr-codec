//! Login recipes: how to sign in to a device's own web UI, from an
//! integration package's manifest (`login`, pulzr-package-sdk's
//! `integration.schema.json`), run here so that every forwarder signs in the
//! same way.
//!
//! A recipe is either declarative (`form`: steps on the device's origin,
//! values captured from one step and used in the next, then the session to
//! replay) or the package's own module (`wasm`: a sealed `login` event for
//! schemes a recipe cannot say). `http` and `inject` recipes have no session
//! to make: the forwarder answers the device's challenge on each request
//! ([`challenge_answer`]), or puts the login into each request
//! ([`inject_body`] and the others). The forwarder brings the HTTP ([`Transport`],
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
    /// The device's own Basic or Digest challenge, answered: `{}` for now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<Map<String, Value>>,
    /// The login put into each request the device's page sends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject: Option<Inject>,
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

/// The most rules of each kind an inject recipe has.
pub const MAX_RULES: usize = 16;

/// For a device whose page keeps no session and sends the login in every
/// request: the page signs in with stand-ins, and the forwarder puts the
/// login in on the way to the device.
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inject {
    /// For the platform's page script, never a credential: what to fill in
    /// and the button to press.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autofill: Option<Autofill>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body: Vec<BodyRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<QueryRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<CookieRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<AnswerRule>,
    /// A short answer whose whole body is one of these: the login refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Autofill {
    pub fields: IndexMap<String, String>,
    pub submit: String,
}

/// What is between each pair of markers in a request body becomes `value`.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BodyRule {
    pub between: [String; 2],
    pub value: String,
}

/// Query parameters set on a path.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRule {
    pub path: String,
    pub params: IndexMap<String, String>,
}

/// The value of each cookie whose name matches (`*` and `?` as wildcards).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CookieRule {
    pub name: String,
    pub value: String,
}

/// In the device's answers on a path, the stored username between the
/// markers reads as the stand-in.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerRule {
    pub path: String,
    pub between: [String; 2],
    pub username: String,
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
    plan.map_err(|e| LoginError(scrub_all(&e, &creds, &secrets), false))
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
pub struct LoginError(pub String, bool);

impl LoginError {
    /// A step or the check got a 5xx it did not expect: the device broke, not
    /// the login. Keep the login (a rotation counts the device unreachable);
    /// a rotation still rolls back.
    pub fn device_failed(&self) -> bool {
        self.1
    }
}

/// A failure inside a login run: the login refused, or the device broken.
struct Fail {
    msg: String,
    device: bool,
}

impl From<String> for Fail {
    fn from(msg: String) -> Self {
        Fail { msg, device: false }
    }
}

impl From<&str> for Fail {
    fn from(msg: &str) -> Self {
        msg.to_string().into()
    }
}

impl Fail {
    fn scrubbed(self, creds: &Credentials, secrets: &Secrets) -> LoginError {
        LoginError(scrub_all(&self.msg, creds, secrets), self.device)
    }
}

/// A status a step or the check did not expect: a 5xx is the device broken.
fn not_taken(at: &str, status: u16, refused: String) -> Fail {
    if status >= 500 {
        Fail {
            msg: format!("{at}: status {status}: the device failed"),
            device: true,
        }
    } else {
        refused.into()
    }
}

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
    Latin1,
    Utf8,
    Md5,
    Hex,
    Alnum,
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Terms(Vec<Term>),
    Basic(String, String),
    Apply(Func, Box<Expr>),
    /// DES-ECB with an 8-byte key.
    Des([u8; 8], Box<Expr>),
}

/// A des-ecb key: 8 printable ASCII characters, none of them `:` `{` or `}`.
fn des_key(k: &[u8]) -> Option<[u8; 8]> {
    let k: [u8; 8] = k.try_into().ok()?;
    k.iter()
        .all(|c| (0x21..0x7f).contains(c) && !b":{}".contains(c))
        .then_some(k)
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
    if let Some(rest) = s.strip_prefix("des-ecb:") {
        let b = rest.as_bytes();
        let key = b.get(..8).and_then(des_key);
        return match key {
            Some(key) if b.get(8) == Some(&b':') => {
                Ok(Expr::Des(key, Box::new(parse_expr(&rest[9..])?)))
            }
            _ => Err("des-ecb takes an 8-character key: des-ecb:<key>:".into()),
        };
    }
    for (name, f) in [
        ("md5hex:", Func::Md5Hex),
        ("sha1hex:", Func::Sha1Hex),
        ("sha256hex:", Func::Sha256Hex),
        ("b64:", Func::B64),
        ("urlenc:", Func::UrlEnc),
        ("json:", Func::Json),
        ("latin1:", Func::Latin1),
        ("utf8:", Func::Utf8),
        ("md5:", Func::Md5),
        ("hex:", Func::Hex),
        ("alnum:", Func::Alnum),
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
        Expr::Apply(_, e) | Expr::Des(_, e) => names_credential(e, out),
    }
}

fn names_var(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Terms(ts) => out.extend(ts.iter().filter_map(|t| match t {
            Term::Var(n) => Some(n.clone()),
            _ => None,
        })),
        Expr::Basic(..) => {}
        Expr::Apply(_, e) | Expr::Des(_, e) => names_var(e, out),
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
fn json_text(t: &str) -> String {
    let s = serde_json::to_string(t).unwrap_or_default();
    s[1..s.len() - 1].to_string()
}

/// A template's value: text, or the bytes a function made.
#[derive(Debug, Clone, PartialEq)]
enum Val {
    Text(String),
    Bytes(Vec<u8>),
}

impl Val {
    /// Text as UTF-8; bytes as they are.
    fn bytes(&self) -> Vec<u8> {
        match self {
            Val::Text(t) => t.as_bytes().to_vec(),
            Val::Bytes(b) => b.clone(),
        }
    }

    /// Bytes read as Latin-1; text as it is.
    fn text(&self) -> String {
        match self {
            Val::Text(t) => t.clone(),
            Val::Bytes(b) => b.iter().map(|c| *c as char).collect(),
        }
    }
}

/// DES-ECB, zero padded to whole blocks, nothing for nothing: as some
/// devices' pages send a password. It protects nothing.
fn des_ecb(data: &[u8], key: &[u8; 8]) -> Vec<u8> {
    use des::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
    let cipher = des::Des::new(GenericArray::from_slice(key));
    let mut out = data.to_vec();
    out.resize(data.len().div_ceil(8) * 8, 0);
    for block in out.chunks_mut(8) {
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
    }
    out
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

/// An expression's value, and whether it holds a secret credential. What
/// reads a secret back (all but a digest) joins the secrets.
fn eval(e: &Expr, v: &Values<'_>) -> Result<(Val, bool), String> {
    use sha2::Digest;
    let secret = |n: &String| v.secrets.names.contains(n);
    Ok(match e {
        Expr::Terms(ts) => {
            let mut out = String::new();
            let mut held = false;
            for t in ts {
                match t {
                    Term::Credential(n) => {
                        held |= secret(n);
                        out.push_str(&str_of(
                            v.creds.get(n).ok_or_else(|| format!("no credential {n}"))?,
                        ))
                    }
                    Term::Var(n) => out.push_str(
                        v.vars
                            .get(n)
                            .ok_or_else(|| format!("nothing captured as {n}"))?,
                    ),
                    Term::Literal(s) => out.push_str(s),
                }
            }
            (Val::Text(out), held)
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
            (Val::Text(out), held)
        }
        Expr::Des(key, inner) => {
            let (x, held) = eval(inner, v)?;
            let out = Val::Bytes(des_ecb(&x.bytes(), key));
            if held {
                v.secrets.add(out.text());
            }
            (out, held)
        }
        Expr::Apply(f, inner) => {
            let (x, held) = eval(inner, v)?;
            let text = Val::Text;
            let out = match f {
                // A digest does not give the secret back.
                Func::Md5Hex => return Ok((text(hex::encode(md5::Md5::digest(x.bytes()))), false)),
                Func::Sha1Hex => {
                    return Ok((text(hex::encode(sha1::Sha1::digest(x.bytes()))), false));
                }
                Func::Sha256Hex => {
                    return Ok((text(hex::encode(sha2::Sha256::digest(x.bytes()))), false));
                }
                Func::Md5 => return Ok((Val::Bytes(md5::Md5::digest(x.bytes()).to_vec()), false)),
                Func::B64 => text(base64::engine::general_purpose::STANDARD.encode(x.bytes())),
                Func::UrlEnc => text(urlenc(&x.bytes())),
                Func::Json => text(json_text(&x.text())),
                Func::Latin1 => match x {
                    Val::Text(t) => Val::Bytes(
                        t.chars()
                            .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
                            .collect(),
                    ),
                    b => b,
                },
                Func::Utf8 => Val::Bytes(x.bytes()),
                Func::Hex => text(hex::encode(x.bytes())),
                Func::Alnum => text(
                    x.text()
                        .chars()
                        .filter(char::is_ascii_alphanumeric)
                        .collect(),
                ),
            };
            if held {
                v.secrets.add(out.text());
            }
            (out, held)
        }
    })
}

fn render(t: &str, v: &Values<'_>) -> Result<String, String> {
    let mut out = String::new();
    for p in parse_template(t)? {
        match p {
            Piece::Text(s) => out.push_str(&s),
            Piece::Expr(e) => out.push_str(&eval(&e, v)?.0.text()),
        }
    }
    Ok(out)
}

/// A template with the credentials filled in, as an inject rule's value is:
/// on the forwarder's side, where nothing it makes is handed on.
pub fn render_template(t: &str, creds: &Credentials) -> Result<String, String> {
    let secrets = Secrets {
        names: BTreeSet::new(),
        values: Mutex::new(Vec::new()),
    };
    render(
        t,
        &Values {
            creds,
            vars: &IndexMap::new(),
            secrets: &secrets,
        },
    )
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
            self.http.is_some(),
            self.inject.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count()
            != 1
        {
            return Err(
                "a recipe is a form, a wasm, a telnet, an http or an inject one, exactly one"
                    .into(),
            );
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
        if self.http.is_some() {
            if !self.credentials.iter().any(|c| c == "password")
                || self
                    .credentials
                    .iter()
                    .any(|c| c != "username" && c != "password")
            {
                return Err(
                    "an http recipe names password, and username if the device asks for one".into(),
                );
            }
            if self.expired.is_some() || self.logout.is_some() || self.rotate.is_some() {
                return Err(
                    "an http recipe answers each challenge: it has no expired, logout or rotate"
                        .into(),
                );
            }
        }
        if let Some(inject) = &self.inject {
            if self.check.is_some()
                || self.expired.is_some()
                || self.logout.is_some()
                || self.rotate.is_some()
            {
                return Err("an inject recipe carries the login in each request: \
                            it has no check, expired, logout or rotate"
                    .into());
            }
            check_inject(
                inject,
                &named,
                &no_credential,
                self.credentials.iter().any(|c| c == "username"),
            )?;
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

/// An inject recipe's rules, beyond the schema.
fn check_inject(
    rules: &Inject,
    named: &dyn Fn(&str, &str) -> Result<(), String>,
    no_credential: &dyn Fn(&str, &str) -> Result<(), String>,
    has_username: bool,
) -> Result<(), String> {
    if let Some(a) = &rules.autofill {
        if a.fields
            .values()
            .chain([&a.submit])
            .any(|v| v.contains("{{"))
        {
            return Err("inject: autofill fills in stand-ins, never a credential".into());
        }
    }
    for (what, n) in [
        ("body", rules.body.len()),
        ("query", rules.query.len()),
        ("cookies", rules.cookies.len()),
        ("answers", rules.answers.len()),
        ("refused", rules.refused.len()),
    ] {
        if n > MAX_RULES {
            return Err(format!("inject: {what} is a list of at most {MAX_RULES}"));
        }
    }
    let markers = rules
        .body
        .iter()
        .enumerate()
        .map(|(i, r)| (format!("inject: body {i}: between"), &r.between))
        .chain(
            rules
                .answers
                .iter()
                .enumerate()
                .map(|(i, r)| (format!("inject: answers {i}: between"), &r.between)),
        );
    for (what, between) in markers {
        if between
            .iter()
            .any(|m| !(1..=128).contains(&m.chars().count()))
        {
            return Err(format!("{what}: a marker is 1 to 128 characters"));
        }
    }
    for (i, r) in rules.body.iter().enumerate() {
        named(&r.value, &format!("inject: body {i}: value"))?;
    }
    for (i, r) in rules.query.iter().enumerate() {
        if !is_path(&r.path) {
            return Err(format!(
                "inject: query {i}: path is a path on the device, starting with /"
            ));
        }
        no_credential(&r.path, &format!("inject: query {i}: path"))?;
        for (name, value) in &r.params {
            named(value, &format!("inject: query {i}: {name}"))?;
        }
    }
    for (i, r) in rules.cookies.iter().enumerate() {
        if !cookie_glob(&r.name) {
            return Err(format!(
                "inject: cookies {i}: name is a cookie name, with * and ? as wildcards"
            ));
        }
        named(&r.value, &format!("inject: cookies {i}: value"))?;
    }
    for (i, r) in rules.answers.iter().enumerate() {
        if !is_path(&r.path) {
            return Err(format!(
                "inject: answers {i}: path is a path on the device, starting with /"
            ));
        }
        if r.username.contains("{{") {
            return Err(format!(
                "inject: answers {i}: username is a stand-in, never a credential"
            ));
        }
    }
    if !rules.answers.is_empty() && !has_username {
        return Err("inject: answers need the recipe to name username".into());
    }
    if rules.body.is_empty() && rules.query.is_empty() && rules.cookies.is_empty() {
        return Err(
            "inject needs a body, query or cookies rule, or nothing carries the login".into(),
        );
    }
    Ok(())
}

/// A cookie name, with `*` and `?` as wildcards: 1 to 128 of a token's
/// characters.
fn cookie_glob(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~?-".contains(&c))
}

// -- inject: the login put into each request -----------------------------------------

/// `name` against a glob of `*` (anything) and `?` (one character).
fn glob_match(glob: &str, name: &str) -> bool {
    let (g, n): (Vec<char>, Vec<char>) = (glob.chars().collect(), name.chars().collect());
    let (mut gi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if gi < g.len() && (g[gi] == '?' || g[gi] == n[ni]) {
            gi += 1;
            ni += 1;
        } else if gi < g.len() && g[gi] == '*' {
            star = Some(gi);
            mark = ni;
            gi += 1;
        } else if let Some(s) = star {
            gi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    g[gi..].iter().all(|c| *c == '*')
}

/// Whether two paths are one, slashes at either end aside.
fn same_path(a: &str, b: &str) -> bool {
    a.trim_matches('/') == b.trim_matches('/')
}

/// Percent-encoded as a cookie value: all but `A-Z a-z 0-9 _ . - ~ /`.
fn cookie_value(v: &str) -> String {
    let mut out = String::new();
    for c in v.bytes() {
        if c.is_ascii_alphanumeric() || b"_.-~/".contains(&c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() || needle.is_empty() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// A request body with what is between each pair of markers made the rule's
/// value, every pair, the end marker kept.
pub fn inject_body(body: &[u8], rules: &Inject, creds: &Credentials) -> Result<Vec<u8>, String> {
    let mut body = body.to_vec();
    for r in &rules.body {
        if body.is_empty() {
            break;
        }
        let (s, e) = (r.between[0].as_bytes(), r.between[1].as_bytes());
        let value = render_template(&r.value, creds)?;
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(i) = find(&body, s, at) {
            let Some(j) = find(&body, e, i + s.len()) else {
                break;
            };
            out.extend_from_slice(&body[at..i + s.len()]);
            out.extend_from_slice(value.as_bytes());
            at = j;
        }
        out.extend_from_slice(&body[at..]);
        body = out;
    }
    Ok(body)
}

/// A request's query, as decoded pairs, with the rules for its path set:
/// the first of a name takes the value, later ones go, a missing one is
/// added at the end.
pub fn inject_query(
    path: &str,
    pairs: &[(String, String)],
    rules: &Inject,
    creds: &Credentials,
) -> Result<Vec<(String, String)>, String> {
    let mut pairs = pairs.to_vec();
    for r in rules.query.iter().filter(|r| same_path(&r.path, path)) {
        for (name, t) in &r.params {
            let value = render_template(t, creds)?;
            match pairs.iter().position(|(n, _)| n == name) {
                Some(first) => {
                    pairs[first].1 = value;
                    let mut i = 0;
                    pairs.retain(|(n, _)| {
                        i += 1;
                        i - 1 == first || n != name
                    });
                }
                None => pairs.push((name.clone(), value)),
            }
        }
    }
    Ok(pairs)
}

/// A request's Cookie header with each cookie a rule matches given its
/// value. None is added.
pub fn inject_cookie(header: &str, rules: &Inject, creds: &Credentials) -> Result<String, String> {
    if header.is_empty() || rules.cookies.is_empty() {
        return Ok(header.into());
    }
    let mut out = Vec::new();
    for pair in header.split(';') {
        let pair = pair.trim();
        let rule = pair.split_once('=').and_then(|(name, _)| {
            rules
                .cookies
                .iter()
                .find(|r| glob_match(&r.name, name))
                .map(|r| (name, r))
        });
        match rule {
            Some((name, r)) => out.push(format!(
                "{name}={}",
                cookie_value(&render_template(&r.value, creds)?)
            )),
            None if !pair.is_empty() => out.push(pair.into()),
            None => {}
        }
    }
    Ok(out.join("; "))
}

/// A device's answer on `path` with the stored username between a rule's
/// markers read as its stand-in.
pub fn inject_answer(path: &str, body: &[u8], rules: &Inject, creds: &Credentials) -> Vec<u8> {
    let kept = creds.get("username").map(str_of).unwrap_or_default();
    let mut body = body.to_vec();
    if kept.is_empty() {
        return body;
    }
    for r in rules.answers.iter().filter(|r| same_path(&r.path, path)) {
        let (s, e) = (r.between[0].as_bytes(), r.between[1].as_bytes());
        let from = [s, kept.as_bytes(), e].concat();
        let to = [s, r.username.as_bytes(), e].concat();
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(i) = find(&body, &from, at) {
            out.extend_from_slice(&body[at..i]);
            out.extend_from_slice(&to);
            at = i + from.len();
        }
        out.extend_from_slice(&body[at..]);
        body = out;
    }
    body
}

/// Whether a short answer's whole body, white space aside, is one a rule
/// calls refused. The forwarder asks only of a 200 of at most 64 bytes.
pub fn inject_refused(rules: &Inject, body: &[u8]) -> bool {
    let t: String = body
        .iter()
        .map(|c| *c as char)
        .collect::<String>()
        .trim_matches([' ', '\t', '\r', '\n'])
        .into();
    rules.refused.iter().any(|r| *r == t)
}

// -- http: the device's challenge answered ------------------------------------------

/// What a `WWW-Authenticate` asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum Challenge {
    Basic,
    /// The challenge's parameters; a name given without a value is `None`.
    Digest(IndexMap<String, Option<String>>),
}

/// A header's comma-separated list, quoted strings kept whole (urllib's
/// `parse_http_list`).
fn http_list(s: &str) -> Vec<String> {
    let (mut out, mut part, mut esc, mut quoted) = (Vec::new(), String::new(), false, false);
    for c in s.chars() {
        if esc {
            part.push(c);
            esc = false;
        } else if quoted {
            if c == '\\' {
                esc = true;
                continue;
            }
            if c == '"' {
                quoted = false;
            }
            part.push(c);
        } else if c == ',' {
            out.push(std::mem::take(&mut part));
        } else {
            if c == '"' {
                quoted = true;
            }
            part.push(c);
        }
    }
    if !part.is_empty() {
        out.push(part);
    }
    out.into_iter().map(|p| p.trim().to_string()).collect()
}

/// A challenge's parameters (requests' `parse_dict_header`).
fn http_dict(s: &str) -> IndexMap<String, Option<String>> {
    let mut out = IndexMap::new();
    for item in http_list(s) {
        match item.split_once('=') {
            None => {
                out.insert(item, None);
            }
            Some((n, v)) => {
                let v = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                    &v[1..v.len() - 1]
                } else if v == "\"" {
                    ""
                } else {
                    v
                };
                out.insert(n.to_string(), Some(v.to_string()));
            }
        }
    }
    out
}

fn ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

/// What a challenge asks for: Digest when it is offered, else Basic, else
/// nothing an http recipe answers.
pub fn challenge(header: &str) -> Option<Challenge> {
    let lower = header.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("digest").map(|i| i + from) {
        let before = lower[..i].chars().next_back();
        let after = lower[i + 6..].chars().next();
        if before.is_none_or(|c| ascii_space(c) || c == ',') && after.is_some_and(ascii_space) {
            return Some(Challenge::Digest(http_dict(&header[i + 7..])));
        }
        from = i + 6;
    }
    let mut from = 0;
    while let Some(i) = lower[from..].find("basic").map(|i| i + from) {
        let lead = lower[..i].trim_end_matches(ascii_space);
        let after = lower[i + 5..].chars().next();
        if (lead.is_empty() || lead.ends_with(',')) && after.is_none_or(ascii_space) {
            return Some(Challenge::Basic);
        }
        from = i + 5;
    }
    None
}

/// A Digest challenge that says only the nonce expired.
pub fn stale(header: &str) -> bool {
    let lower = header.to_ascii_lowercase();
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(i) = lower[from..].find("stale").map(|i| i + from) {
        from = i + 5;
        if lower[..i].chars().next_back().is_some_and(word) {
            continue;
        }
        let rest = lower[i + 5..].trim_start_matches(ascii_space);
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start_matches(ascii_space);
        if rest.strip_prefix('"').unwrap_or(rest).starts_with("true") {
            return true;
        }
    }
    false
}

/// The Authorization that answers `challenge` for one request, as requests'
/// `HTTPDigestAuth` builds it (MD5, MD5-sess, SHA, SHA-256, SHA-512; qop
/// auth), or `None` when it cannot be answered. `nc` counts the requests
/// on this nonce, from 1.
pub fn challenge_answer(
    challenge: &Challenge,
    method: &str,
    uri: &str,
    username: &str,
    password: &str,
    nc: u32,
    cnonce: &str,
) -> Option<String> {
    use sha2::Digest;
    let chal = match challenge {
        Challenge::Basic => {
            return Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
            ));
        }
        Challenge::Digest(c) => c,
    };
    let get = |n: &str| chal.get(n).cloned().flatten();
    let (realm, nonce) = (get("realm")?, get("nonce")?);
    let qop = get("qop").filter(|q| !q.is_empty());
    let algorithm = get("algorithm").filter(|a| !a.is_empty());
    let opaque = get("opaque").filter(|o| !o.is_empty());
    let alg = algorithm.as_deref().unwrap_or("MD5").to_ascii_uppercase();
    let h: fn(&[u8]) -> String = match alg.as_str() {
        "MD5" | "MD5-SESS" => |b| hex::encode(md5::Md5::digest(b)),
        "SHA" => |b| hex::encode(sha1::Sha1::digest(b)),
        "SHA-256" => |b| hex::encode(sha2::Sha256::digest(b)),
        "SHA-512" => |b| hex::encode(sha2::Sha512::digest(b)),
        _ => return None,
    };
    let mut ha1 = h(format!("{username}:{realm}:{password}").as_bytes());
    let ha2 = h(format!("{method}:{uri}").as_bytes());
    let ncv = format!("{nc:08x}");
    if alg == "MD5-SESS" {
        ha1 = h(format!("{ha1}:{nonce}:{cnonce}").as_bytes());
    }
    let response = match &qop {
        None => h(format!("{ha1}:{nonce}:{ha2}").as_bytes()),
        Some(q) if q.split(',').any(|q| q == "auth") => {
            h(format!("{ha1}:{nonce}:{ncv}:{cnonce}:auth:{ha2}").as_bytes())
        }
        Some(_) => return None,
    };
    let mut out = format!(
        "Digest username=\"{username}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", \
         response=\"{response}\""
    );
    if let Some(o) = opaque {
        out.push_str(&format!(", opaque=\"{o}\""));
    }
    if let Some(a) = algorithm {
        out.push_str(&format!(", algorithm=\"{a}\""));
    }
    if qop.is_some() {
        out.push_str(&format!(", qop=\"auth\", nc={ncv}, cnonce=\"{cnonce}\""));
    }
    Some(out)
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
            _ if recipe.telnet.is_some() => {
                return Err(
                    "a telnet recipe is run on the forwarder's own session (telnet_plan)".into(),
                );
            }
            _ => {
                return Err(
                    "an http or inject recipe makes no session: the forwarder answers \
                            each request (challenge_answer, inject_body and the others)"
                        .into(),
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
                return Err(not_taken(
                    "check",
                    r.status,
                    format!("check: status {}: the session does not work", r.status),
                ));
            }
        }
        Ok::<Session, Fail>(session)
    }
    .await;
    out.map_err(|e| e.scrubbed(&creds, &secrets))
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
) -> Result<(), Fail> {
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
            return Err(format!("{at}: the path is not one on the device").into());
        }
        if secrets.holds(&path) {
            return Err(format!("{at}: a path may not hold a credential").into());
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
            return Err(not_taken(
                &at,
                r.status,
                format!("{at}: status {}", r.status),
            ));
        }
        if let Some(c) = &e.cookie {
            if !jar.0.contains_key(c) {
                return Err(format!("{at}: no cookie {c}").into());
            }
        }
        let text = String::from_utf8_lossy(&r.body[..r.body.len().min(MAX_BODY)]).into_owned();
        if e.body.as_ref().is_some_and(|b| !text.contains(b.as_str())) {
            return Err(format!("{at}: the page is not the one a {act} leads to").into());
        }
        if e.not_body
            .as_ref()
            .is_some_and(|b| text.contains(b.as_str()))
        {
            return Err(format!("{at}: the device refused the {act}").into());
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
) -> Result<Session, Fail> {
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
    out.map_err(|e| e.scrubbed(&creds, &secrets))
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
    request.map(Some).map_err(|e| LoginError(e, false))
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
