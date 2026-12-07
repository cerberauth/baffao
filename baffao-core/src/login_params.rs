//! Per-login authorization request parameters chosen at runtime (`prompt`, `max_age`,
//! `login_hint`, `acr_values`, `ui_locales`).
//!
//! The login endpoint is reachable by anyone, so parameters taken from its query string are
//! allow-listed and validated by a [`LoginParamsPolicy`]. The accepted values are stored in
//! the server-side login transaction and checked again against the ID Token on the callback
//! ([`LoginParamsPolicy::verify_id_token`]); nothing is trusted from the callback request.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::error::{Error, Result};

/// Parameters this module handles.
pub const LOGIN_PARAMS: &[&str] = &["prompt", "max_age", "login_hint", "acr_values", "ui_locales"];

/// `prompt` values defined by OpenID Connect Core §3.1.2.1 and Initiating User Registration.
pub const PROMPT_VALUES: &[&str] = &["none", "login", "consent", "select_account", "create"];

fn default_hint_length() -> usize {
    256
}

fn default_locales_length() -> usize {
    64
}

/// `prompt`: allowed values.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptPolicy {
    /// Values the login endpoint accepts, among [`PROMPT_VALUES`].
    pub values: Vec<String>,
}

/// `max_age`: upper bound, and whether the ID Token `auth_time` is enforced.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaxAgePolicy {
    /// Largest accepted value, in seconds.
    pub max: u64,
    /// Reject the login when the ID Token has no `auth_time`, or one older than the
    /// requested `max_age` (OpenID Connect Core §3.1.2.1).
    #[serde(default)]
    pub enforce: bool,
}

/// `acr_values`: allowed values, and whether the ID Token `acr` is enforced.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcrValuesPolicy {
    /// Authentication context class references the login endpoint accepts.
    pub values: Vec<String>,
    /// Reject the login when the ID Token `acr` is not one of the requested values.
    #[serde(default)]
    pub enforce: bool,
}

/// `login_hint`: length limit.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginHintPolicy {
    /// Maximum length in bytes (default 256).
    #[serde(default = "default_hint_length")]
    pub max_length: usize,
}

/// `ui_locales`: length limit.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiLocalesPolicy {
    /// Maximum length in bytes (default 64).
    #[serde(default = "default_locales_length")]
    pub max_length: usize,
}

/// Which per-login parameters the login endpoint accepts. A parameter that is not
/// configured is rejected when present in the query string.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginParamsPolicy {
    /// `prompt`.
    #[serde(default)]
    pub prompt: Option<PromptPolicy>,
    /// `max_age`.
    #[serde(default)]
    pub max_age: Option<MaxAgePolicy>,
    /// `login_hint`.
    #[serde(default)]
    pub login_hint: Option<LoginHintPolicy>,
    /// `acr_values`.
    #[serde(default)]
    pub acr_values: Option<AcrValuesPolicy>,
    /// `ui_locales`.
    #[serde(default)]
    pub ui_locales: Option<UiLocalesPolicy>,
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::InvalidRequest(msg.into())
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

/// Splits a space-separated list, rejecting empty or repeated entries.
fn space_list<'a>(name: &str, value: &'a str) -> Result<Vec<&'a str>> {
    let items: Vec<&str> = value.split(' ').collect();
    if items.iter().any(|i| i.is_empty()) {
        return Err(invalid(format!("{name} must be a space-separated list")));
    }
    for (i, item) in items.iter().enumerate() {
        if items[..i].contains(item) {
            return Err(invalid(format!("repeated {name} value")));
        }
    }
    Ok(items)
}

impl LoginParamsPolicy {
    /// Whether no parameter is accepted.
    pub fn is_empty(&self) -> bool {
        self.prompt.is_none()
            && self.max_age.is_none()
            && self.login_hint.is_none()
            && self.acr_values.is_none()
            && self.ui_locales.is_none()
    }

    /// Names of the accepted parameters.
    pub fn accepted(&self) -> Vec<&'static str> {
        let flags = [
            self.prompt.is_some(),
            self.max_age.is_some(),
            self.login_hint.is_some(),
            self.acr_values.is_some(),
            self.ui_locales.is_some(),
        ];
        LOGIN_PARAMS.iter().zip(flags).filter(|(_, on)| *on).map(|(n, _)| *n).collect()
    }

    /// Validates the policy itself.
    pub fn validate_config(&self) -> Result<()> {
        if let Some(p) = &self.prompt {
            if p.values.is_empty() {
                return Err(Error::Config("allowed_login_params.prompt.values must not be empty".into()));
            }
            if let Some(v) = p.values.iter().find(|v| !PROMPT_VALUES.contains(&v.as_str())) {
                return Err(Error::Config(format!("allowed_login_params.prompt: unknown value {v:?}")));
            }
        }
        if let Some(a) = &self.acr_values {
            if a.values.is_empty() || a.values.iter().any(|v| !is_token(v)) {
                return Err(Error::Config(
                    "allowed_login_params.acr_values.values must be non-empty and contain no spaces".into(),
                ));
            }
        }
        if self.login_hint.as_ref().is_some_and(|l| l.max_length == 0 || l.max_length > 2048)
            || self.ui_locales.as_ref().is_some_and(|l| l.max_length == 0 || l.max_length > 256)
        {
            return Err(Error::Config("allowed_login_params max_length is out of range".into()));
        }
        Ok(())
    }

    /// Extracts and validates the per-login parameters of a login request query string.
    /// Other parameters (e.g. `return_to`) are ignored. A parameter that is not allowed,
    /// repeated or invalid is an error.
    pub fn from_query(&self, query: &str) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            let Some(name) = LOGIN_PARAMS.iter().find(|n| **n == k) else { continue };
            if out.contains_key(*name) {
                return Err(invalid(format!("repeated parameter {name}")));
            }
            let value = self.validate_param(name, &v)?;
            out.insert((*name).to_owned(), value);
        }
        Ok(out)
    }

    fn validate_param(&self, name: &str, value: &str) -> Result<String> {
        let not_allowed = || invalid(format!("parameter {name} is not allowed"));
        match name {
            "prompt" => {
                let policy = self.prompt.as_ref().ok_or_else(not_allowed)?;
                let items = space_list(name, value)?;
                if let Some(v) = items.iter().find(|v| !policy.values.iter().any(|a| a == *v)) {
                    return Err(invalid(format!("prompt value {v:?} is not allowed")));
                }
                if items.len() > 1 && items.contains(&"none") {
                    return Err(invalid("prompt=none cannot be combined with other values"));
                }
            }
            "max_age" => {
                let policy = self.max_age.as_ref().ok_or_else(not_allowed)?;
                let n: u64 = value
                    .parse()
                    .ok()
                    .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or_else(|| invalid("max_age must be a non-negative integer"))?;
                if n > policy.max {
                    return Err(invalid("max_age is too large"));
                }
                return Ok(n.to_string());
            }
            "login_hint" => {
                let policy = self.login_hint.as_ref().ok_or_else(not_allowed)?;
                if value.is_empty() || value.len() > policy.max_length || value.chars().any(char::is_control) {
                    return Err(invalid("invalid login_hint"));
                }
            }
            "acr_values" => {
                let policy = self.acr_values.as_ref().ok_or_else(not_allowed)?;
                for v in space_list(name, value)? {
                    if !policy.values.iter().any(|a| a == v) {
                        return Err(invalid(format!("acr value {v:?} is not allowed")));
                    }
                }
            }
            "ui_locales" => {
                let policy = self.ui_locales.as_ref().ok_or_else(not_allowed)?;
                let valid_tag = |t: &str| t.len() <= 35 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
                if value.len() > policy.max_length || !space_list(name, value)?.into_iter().all(valid_tag) {
                    return Err(invalid("invalid ui_locales"));
                }
            }
            _ => return Err(not_allowed()),
        }
        Ok(value.to_owned())
    }

    /// Checks the validated ID Token claims against the parameters stored in the login
    /// transaction: `auth_time` for a requested `max_age`, and `acr` for requested
    /// `acr_values`, when the policy enforces them.
    pub fn verify_id_token(
        &self,
        requested: &BTreeMap<String, String>,
        claims: &Map<String, Value>,
        now: i64,
        leeway_secs: u64,
    ) -> Result<()> {
        let leeway = leeway_secs as i64;
        if let (Some(policy), Some(max_age)) = (&self.max_age, requested.get("max_age")) {
            if policy.enforce {
                let max_age: i64 = max_age.parse().map_err(|_| Error::Config("stored max_age".into()))?;
                let auth_time = claims
                    .get("auth_time")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| Error::InvalidIdToken("auth_time missing although max_age was requested".into()))?;
                if auth_time > now + leeway {
                    return Err(Error::InvalidIdToken("auth_time is in the future".into()));
                }
                if auth_time.saturating_add(max_age).saturating_add(leeway) < now {
                    return Err(Error::InvalidIdToken("authentication is older than the requested max_age".into()));
                }
            }
        }
        if let (Some(policy), Some(acr_values)) = (&self.acr_values, requested.get("acr_values")) {
            if policy.enforce {
                let acr = claims.get("acr").and_then(Value::as_str).unwrap_or("");
                if !acr_values.split(' ').any(|v| v == acr) {
                    return Err(Error::InvalidIdToken("acr does not match the requested acr_values".into()));
                }
            }
        }
        Ok(())
    }
}

/// Validates the static OIDC `claims` request parameter (OpenID Connect Core §5.5): an
/// object whose members are `userinfo` and/or `id_token` objects.
pub fn validate_claims_request(claims: &Value) -> Result<()> {
    let obj = claims.as_object().ok_or_else(|| Error::Config("oauth.claims must be a JSON object".into()))?;
    if obj.is_empty() {
        return Err(Error::Config("oauth.claims must not be empty".into()));
    }
    for (k, v) in obj {
        if !matches!(k.as_str(), "userinfo" | "id_token") || !v.is_object() {
            return Err(Error::Config("oauth.claims members must be `userinfo` and `id_token` objects".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn policy() -> LoginParamsPolicy {
        serde_json::from_value(json!({
            "prompt": {"values": ["login", "select_account", "none"]},
            "max_age": {"max": 3600, "enforce": true},
            "login_hint": {"max_length": 32},
            "acr_values": {"values": ["mfa", "phr"], "enforce": true},
            "ui_locales": {}
        }))
        .unwrap()
    }

    #[test]
    fn allow_list() {
        let empty = LoginParamsPolicy::default();
        assert!(empty.from_query("return_to=/app&utm=x").unwrap().is_empty());
        for q in ["prompt=login", "max_age=1", "login_hint=a", "acr_values=mfa", "ui_locales=fr"] {
            assert!(empty.from_query(q).is_err(), "{q} must be refused when not configured");
        }
        let p = policy();
        let got = p.from_query("prompt=login&max_age=60&login_hint=alice%40example.com&return_to=/x").unwrap();
        assert_eq!(got["prompt"], "login");
        assert_eq!(got["max_age"], "60");
        assert_eq!(got["login_hint"], "alice@example.com");
        assert!(!got.contains_key("return_to"));
        assert_eq!(p.accepted(), LOGIN_PARAMS.to_vec());
    }

    #[test]
    fn value_validation() {
        let p = policy();
        for bad in [
            "prompt=consent",
            "prompt=login%20none",
            "prompt=login%20login",
            "prompt=",
            "prompt=login&prompt=login",
            "max_age=3601",
            "max_age=-1",
            "max_age=%2B5",
            "max_age=1e3",
            "max_age=99999999999999999999999",
            "login_hint=",
            "login_hint=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "login_hint=a%0Ab",
            "acr_values=gold",
            "acr_values=mfa%20%20phr",
            "ui_locales=fr%3Bq",
        ] {
            assert!(p.from_query(bad).is_err(), "{bad} must be rejected");
        }
        for good in [
            "prompt=select_account%20login",
            "prompt=none",
            "max_age=0",
            "acr_values=phr%20mfa",
            "ui_locales=fr-CA%20en",
        ] {
            assert!(p.from_query(good).is_ok(), "{good} must be accepted");
        }
    }

    #[test]
    fn config_validation() {
        assert!(policy().validate_config().is_ok());
        let bad: LoginParamsPolicy = serde_json::from_value(json!({"prompt": {"values": ["always"]}})).unwrap();
        assert!(bad.validate_config().is_err());
        let bad: LoginParamsPolicy = serde_json::from_value(json!({"acr_values": {"values": ["a b"]}})).unwrap();
        assert!(bad.validate_config().is_err());
        assert!(serde_json::from_value::<LoginParamsPolicy>(json!({"nonce": {}})).is_err());
        assert!(validate_claims_request(&json!({"id_token": {"acr": {"essential": true}}})).is_ok());
        assert!(validate_claims_request(&json!({"id_token": "x"})).is_err());
        assert!(validate_claims_request(&json!({"other": {}})).is_err());
        assert!(validate_claims_request(&json!([])).is_err());
    }

    #[test]
    fn callback_checks() {
        let p = policy();
        let now = 1_000_000;
        let req: BTreeMap<String, String> =
            [("max_age".into(), "300".into()), ("acr_values".into(), "mfa phr".into())].into();
        let claims = |v: Value| v.as_object().unwrap().clone();
        assert!(p.verify_id_token(&req, &claims(json!({"auth_time": now - 100, "acr": "mfa"})), now, 60).is_ok());
        // Stale, missing or future auth_time.
        assert!(p.verify_id_token(&req, &claims(json!({"auth_time": now - 1000, "acr": "mfa"})), now, 60).is_err());
        assert!(p.verify_id_token(&req, &claims(json!({"acr": "mfa"})), now, 60).is_err());
        assert!(p.verify_id_token(&req, &claims(json!({"auth_time": now + 600, "acr": "mfa"})), now, 60).is_err());
        // acr not among the requested values.
        assert!(p.verify_id_token(&req, &claims(json!({"auth_time": now, "acr": "pwd"})), now, 60).is_err());
        assert!(p.verify_id_token(&req, &claims(json!({"auth_time": now})), now, 60).is_err());
        // Nothing requested, or not enforced: nothing checked.
        assert!(p.verify_id_token(&BTreeMap::new(), &claims(json!({})), now, 60).is_ok());
        let lax: LoginParamsPolicy =
            serde_json::from_value(json!({"max_age": {"max": 10}, "acr_values": {"values": ["mfa"]}})).unwrap();
        assert!(lax.verify_id_token(&req, &claims(json!({})), now, 60).is_ok());
    }
}
