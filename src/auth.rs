//! Who may call the service (`serve` and `build-serve`), set by the
//! environment:
//!
//! | `PULZR_CODEC_AUTH` | Who may call |
//! |---|---|
//! | `oidc` (the default when `OIDC_ISSUER` is set) | A bearer token signed (RS256) by a key from `OIDC_JWKS_URL`, issued by one of `OIDC_ISSUER` (comma-separated), carrying `OIDC_ROLE` in `resource_access[OIDC_CLIENT_ID].roles`: a Keycloak client role, as a service account gets it |
//! | `none` | Anyone who can reach it: the server then binds 127.0.0.1 unless `BIND` names another address, so a laptop or a gateway serves itself |
//! | neither | Nobody: every call is refused, so a deployment that forgot its settings is closed, not open |
//!
//! The key set is fetched on first use, kept, and fetched again for a key id
//! it does not hold (at most every 30 s) or once it is ten minutes old.

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Oidc,
    None,
    Unset,
}

pub struct Auth {
    pub mode: Mode,
    issuers: Vec<String>,
    jwks_url: String,
    client_id: String,
    role: String,
    http: reqwest::Client,
    keys: RwLock<(Option<JwkSet>, Option<Instant>)>,
}

const COOLDOWN: Duration = Duration::from_secs(30);
const MAX_AGE: Duration = Duration::from_secs(600);

impl Auth {
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).unwrap_or_default();
        let issuers: Vec<String> = var("OIDC_ISSUER")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let mode = match var("PULZR_CODEC_AUTH").as_str() {
            "none" => Mode::None,
            "oidc" => Mode::Oidc,
            "" if !issuers.is_empty() => Mode::Oidc,
            _ => Mode::Unset,
        };
        // Some edges (Cloudflare among them) refuse a client's default user
        // agent when it fetches the key set.
        let agent = format!("pulzr-codec/{}", env!("CARGO_PKG_VERSION"));
        Auth {
            mode,
            issuers,
            jwks_url: var("OIDC_JWKS_URL"),
            client_id: var("OIDC_CLIENT_ID"),
            role: var("OIDC_ROLE"),
            http: reqwest::Client::builder()
                .user_agent(agent)
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
            keys: RwLock::new((None, None)),
        }
    }

    /// Whether calls can be accepted at all; an OIDC mode missing any of its
    /// settings is not.
    pub fn configured(&self) -> bool {
        match self.mode {
            Mode::None => true,
            Mode::Oidc => {
                !self.issuers.is_empty()
                    && !self.jwks_url.is_empty()
                    && !self.client_id.is_empty()
                    && !self.role.is_empty()
            }
            Mode::Unset => false,
        }
    }

    /// What the refusal says when `configured` is false.
    pub fn missing(&self) -> &'static str {
        "set PULZR_CODEC_AUTH=none to serve without tokens, or OIDC_ISSUER, OIDC_JWKS_URL, OIDC_CLIENT_ID and OIDC_ROLE"
    }

    async fn refresh(&self, force: bool) {
        let mut k = self.keys.write().await;
        let stale = k.1.is_none_or(|t| t.elapsed() > MAX_AGE);
        let cooled = k.1.is_none_or(|t| t.elapsed() > COOLDOWN);
        if !(stale || (force && cooled)) {
            return;
        }
        k.1 = Some(Instant::now());
        if let Ok(r) = self.http.get(&self.jwks_url).send().await
            && let Ok(set) = r.error_for_status().map(|r| r.json::<JwkSet>())
            && let Ok(set) = set.await
        {
            k.0 = Some(set);
        }
    }

    fn key(set: &JwkSet, kid: Option<&str>) -> Option<DecodingKey> {
        let jwk = match kid {
            Some(kid) => set.find(kid)?,
            // No key id: jose takes the one RSA key there is, if there is one.
            None => {
                let rsa: Vec<_> = set
                    .keys
                    .iter()
                    .filter(|k| {
                        matches!(k.algorithm, jsonwebtoken::jwk::AlgorithmParameters::RSA(_))
                    })
                    .collect();
                if rsa.len() != 1 {
                    return None;
                }
                rsa[0]
            }
        };
        DecodingKey::from_jwk(jwk).ok()
    }

    pub async fn verify(&self, header: Option<&str>) -> bool {
        match self.mode {
            Mode::None => return true,
            Mode::Unset => return false,
            Mode::Oidc => {}
        }
        let Some(token) = header
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::trim)
        else {
            return false;
        };
        let Ok(h) = decode_header(token) else {
            return false;
        };
        if h.alg != Algorithm::RS256 {
            return false;
        }
        self.refresh(false).await;
        let mut key = self
            .keys
            .read()
            .await
            .0
            .as_ref()
            .and_then(|s| Self::key(s, h.kid.as_deref()));
        if key.is_none() {
            self.refresh(true).await;
            key = self
                .keys
                .read()
                .await
                .0
                .as_ref()
                .and_then(|s| Self::key(s, h.kid.as_deref()));
        }
        key.is_some_and(|key| self.accepts(token, &key))
    }

    fn accepts(&self, token: &str, key: &DecodingKey) -> bool {
        let mut v = Validation::new(Algorithm::RS256);
        v.set_issuer(&self.issuers);
        v.set_required_spec_claims(&["exp", "iss", "sub"]);
        v.leeway = 0;
        v.validate_nbf = true;
        v.validate_aud = false;
        let Ok(t) = decode::<serde_json::Value>(token, key, &v) else {
            return false;
        };
        t.claims["resource_access"][&self.client_id]["roles"]
            .as_array()
            .is_some_and(|r| r.iter().any(|x| x.as_str() == Some(&self.role)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;

    // A throwaway RSA key made for this test (PKCS#1 DER) and its public half as a JWK.
    const KEY: &[u8] = include_bytes!("testdata/auth-rs256.der");
    const N: &str = "pFKqJfCcQez_OWb1nInq0w_D9BRydjIDDCSNVK0YMSkGoOYCAvSyLzO2PZ-0CrlRkZDN338kv8g6j4vNAoa-EWPEsP2JmfPvoOxjr5igFN_jpNFqrJYqi-JMoSUsq_6ZQoAJ0nZ7afHt0fXXowGejVzAyc9BTvmA8TYCjLZQLpqijUbOVZol24G4tbO_V7SNd8gcvh9ErIcnAhUnbiIUceerCqB5nzI85_oayfbuKcVZFzn5W_RG6oTdnHaFDVE-kBLcnpmavAHji0UnbDCMEcWHQPlfbICsAGfCrInoeOvwlILHysiBlfiZIe_sCMZxGd_INWExvSjnPAqaGVmBfw";

    fn auth() -> Auth {
        Auth {
            mode: Mode::Oidc,
            issuers: vec!["https://issuer.test/realms/net".into()],
            jwks_url: "https://issuer.test/certs".into(),
            client_id: "services".into(),
            role: "internal-service".into(),
            http: reqwest::Client::new(),
            keys: RwLock::new((None, None)),
        }
    }

    fn set() -> JwkSet {
        serde_json::from_value(json!({"keys": [{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": N, "e": "AQAB"}]})).unwrap()
    }

    fn token(claims: serde_json::Value) -> String {
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some("k1".into());
        encode(&h, &claims, &EncodingKey::from_rsa_der(KEY)).unwrap()
    }

    fn claims(exp: serde_json::Value, roles: &[&str]) -> serde_json::Value {
        json!({"iss": "https://issuer.test/realms/net", "sub": "svc", "exp": exp,
               "resource_access": {"services": {"roles": roles}}})
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn accepts_a_service_token_with_the_role() {
        let a = auth();
        let key = Auth::key(&set(), Some("k1")).unwrap();
        assert!(a.accepts(
            &token(claims(json!(now() + 300), &["internal-service"])),
            &key
        ));
        // No key id: the one RSA key in the set.
        assert!(Auth::key(&set(), None).is_some());
    }

    #[test]
    fn refuses_a_missing_role_an_expired_token_and_a_string_exp() {
        let a = auth();
        let key = Auth::key(&set(), Some("k1")).unwrap();
        assert!(!a.accepts(&token(claims(json!(now() + 300), &["other"])), &key));
        assert!(!a.accepts(
            &token(claims(json!(now() - 10), &["internal-service"])),
            &key
        ));
        // jsonwebtoken < 10.3 skipped the check for a claim of the wrong type.
        assert!(!a.accepts(
            &token(claims(json!("9999999999"), &["internal-service"])),
            &key
        ));
        let mut other = claims(json!(now() + 300), &["internal-service"]);
        other["iss"] = json!("https://elsewhere.test/realms/net");
        assert!(!a.accepts(&token(other), &key));
    }
}
