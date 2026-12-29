//! Logical authorization lifetime. Internal credentials always keep finite expiry.
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Validity {
    UntilRevoked {},
    ExpiresAt { expires_ms: u64 },
}
impl Validity {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::ExpiresAt { expires_ms } if *expires_ms == 0 || *expires_ms > 9_007_199_254_740_991 => Err("schema_invalid"),
            _ => Ok(()),
        }
    }
    pub fn contains(&self, start: u64, now: u64, skew: u64) -> Result<()> {
        self.validate()?;
        if now.checked_sub(skew).is_none_or(|t| t < start) { return Err("untrusted_time"); }
        if let Self::ExpiresAt { expires_ms } = self {
            if now.checked_add(skew).is_none_or(|t| t >= *expires_ms) { return Err("expired"); }
        }
        Ok(())
    }
    /// Bound a finite credential without manufacturing a permanent timestamp.
    pub fn cap(&self, finite: u64) -> u64 {
        match self { Self::UntilRevoked {} => finite, Self::ExpiresAt { expires_ms } => finite.min(*expires_ms) }
    }
    pub fn narrows(&self, parent: &Self) -> bool {
        match (self, parent) {
            (_, Self::UntilRevoked {}) => true,
            (Self::ExpiresAt { expires_ms: a }, Self::ExpiresAt { expires_ms: b }) => a <= b,
            _ => false,
        }
    }
}
/// Old signed records retain their exact finite meaning. No implicit upgrade.
pub fn entitlement(value: &Value) -> Result<Validity> {
    let validity = match value["schema"].as_str() {
        Some("climax.execution-entitlement/1") if value.get("validity").is_none() =>
            Validity::ExpiresAt { expires_ms: value["expires_ms"].as_u64().ok_or("schema_invalid")? },
        Some("climax.execution-entitlement/2") if value.get("expires_ms").is_none() =>
            serde_json::from_value(value["validity"].clone()).map_err(|_| "schema_invalid")?,
        _ => return Err("unsupported_schema"),
    };
    validity.validate()?;
    Ok(validity)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn standing_is_not_a_token_or_a_sentinel() {
        let v = Validity::UntilRevoked {};
        assert_eq!(serde_json::to_value(&v).unwrap(), json!({"kind":"until_revoked"}));
        assert_eq!(v.cap(30000), 30000);
        assert!(v.contains(10, 9, 0).is_err());
        assert!(v.contains(10, 9000000000000, 0).is_ok());
        assert!(!v.narrows(&Validity::ExpiresAt { expires_ms: 100 }));
        assert!(Validity::ExpiresAt { expires_ms: 100 }.narrows(&v));
    }
    #[test]
    fn historical_expiry_and_malformed_new_records_fail_closed() {
        let old = json!({"schema":"climax.execution-entitlement/1","expires_ms":100});
        assert!(entitlement(&old).unwrap().contains(1,100,0).is_err());
        assert!(entitlement(&json!({"schema":"climax.execution-entitlement/2","expires_ms":100,"validity":{"kind":"until_revoked"}})).is_err());
        assert!(serde_json::from_value::<Validity>(json!({"kind":"until_revoked","expires_ms":100})).is_err());
        assert!(Validity::ExpiresAt { expires_ms:100 }.contains(1,99,1).is_err());
    }
}
