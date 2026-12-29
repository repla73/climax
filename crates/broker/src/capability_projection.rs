//! Private local-client discovery framing; no independent authorization policy.
use climax_contracts::canonical::canonical;
use climax_ipc::{Result, keys, need, text};
use serde_json::{Value, json};

pub(super) const REQUEST_SCHEMA: &str = "climax.external-capability-request/1";
pub(super) const RESPONSE_SCHEMA: &str = "climax.external-capability-projection/1";
pub(super) const REQUEST_BYTES: usize = 18_432;
pub(super) const RESPONSE_BYTES: usize = 1_024;

pub(super) struct Request<'a> {
    pub authorization: &'a str,
    pub target: &'a Value,
}

pub(super) fn request(value: &Value) -> Result<Request<'_>> {
    need(canonical(value)?.len() <= REQUEST_BYTES, "bounds_exceeded")?;
    keys(value, &["schema", "authorization", "target"])?;
    need(value["schema"] == REQUEST_SCHEMA, "unsupported_version")?;
    let authorization = text(&value["authorization"])?;
    need(
        authorization.len() > 7
            && authorization.len() <= 16_384
            && authorization.starts_with("Bearer ")
            && authorization[7..].bytes().all(|b| b.is_ascii_graphic()),
        "invalid_token",
    )?;
    crate::external_identity::target(&value["target"])?;
    Ok(Request {
        authorization,
        target: &value["target"],
    })
}

/// Only Host::fresh_state supplies scopes. A true flag is not an admission grant.
pub(super) fn project(target: &Value, scopes: &[String]) -> Result<Value> {
    crate::external_identity::target(target)?;
    need(
        scopes.len() <= 3
            && scopes
                .iter()
                .all(|s| ["climax:read", "climax:execute", "climax:control"].contains(&s.as_str())),
        "schema_invalid",
    )?;
    let has = |s: &str| scopes.iter().any(|v| v == s);
    let value = json!({"schema":RESPONSE_SCHEMA,"authority":"capability_projection_only",
        "target":target,"capabilities":{"read":has("climax:read"),
            "execute":has("climax:execute"),"control":has("climax:control")}});
    need(
        canonical(&value)?.len() <= RESPONSE_BYTES,
        "projection_limit",
    )?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target() -> Value {
        json!({"project_id":"project","host_ref":"host","host_generation":"9"})
    }
    #[test]
    fn closed_request_and_response_bounds() {
        let base =
            json!({"schema":REQUEST_SCHEMA,"authorization":"Bearer fixture","target":target()});
        assert!(request(&base).is_ok());
        for key in [
            "principal",
            "scopes",
            "grant",
            "socket",
            "url",
            "request",
            "request_id",
        ] {
            let mut v = base.clone();
            v[key] = json!("injected");
            assert!(request(&v).is_err());
        }
        for token in [
            "".to_owned(),
            "Bearer ".into(),
            "Bearer two words".into(),
            "Bearer x\n".into(),
            format!("Bearer {}", "a".repeat(16_378)),
        ] {
            let mut v = base.clone();
            v["authorization"] = json!(token);
            assert!(request(&v).is_err());
        }
        let mut maximum = base.clone();
        maximum["authorization"] = json!(format!("Bearer {}", "a".repeat(16_377)));
        assert!(request(&maximum).is_ok());
        let mut big = base.clone();
        big["padding"] = json!("x".repeat(REQUEST_BYTES));
        assert!(request(&big).is_err());
        for t in [
            Value::Null,
            json!({"project_id":"project","host_ref":"host","host_generation":"09"}),
            json!({"project_id":"project","host_ref":"host","host_generation":"9","principal":"forged"}),
        ] {
            let mut v = base.clone();
            v["target"] = t;
            assert!(request(&v).is_err());
        }
        let value = project(&target(), &["climax:read".into(), "climax:control".into()]).unwrap();
        assert_eq!(
            value["capabilities"],
            json!({"read":true,"execute":false,"control":true})
        );
        assert_eq!(value.as_object().unwrap().len(), 4);
        assert!(canonical(&value).unwrap().len() <= RESPONSE_BYTES);
        assert!(project(&target(), &["arbitrary".into()]).is_err());
    }
}
