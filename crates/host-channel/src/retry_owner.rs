//! Private, read-only original-owner discovery. These messages cannot be used
//! as execution evidence and do not alter any execution or receipt contract.
use crate::{Result, Signed, require};
use climax_contracts::{native as n, schema};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const ADMISSION_DOMAIN: &str = "climax.native.retry-owner-query-admission/1";
pub const CONTEXT_DOMAIN: &str = "climax.native.retry-owner-context/1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Selector { pub scope: Value, pub namespace: String, pub key: String }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema: String,
    pub request_id: String,
    pub target: Value,
    pub selector: Selector,
    // Required null or comparison constraint, never the authenticated subject.
    pub expected_subject: Value,
}
impl Query {
    pub fn validate(&self) -> Result<()> {
        require(self.schema == "climax.retry-owner-query/1", "unsupported_version")?;
        schema::validate(&json!(self.request_id), "id")?;
        n::validate(&self.target, "target")?;
        require(self.selector.namespace == "configured-command", "unsupported_version")?;
        require(self.selector.scope["host_ref"] == self.target["host_ref"], "scope_changed")?;
        schema::validate(&self.selector.scope, "scope")?;
        schema::validate(&json!(self.selector.key), "id")?;
        if !self.expected_subject.is_null() { n::validate(&self.expected_subject, "native-subject")?; }
        Ok(())
    }
    pub fn retry(&self, subject: &Value) -> Result<Value> {
        let retry = json!({"schema":"climax.retry-identity/2","principal":subject,
            "scope":self.selector.scope,"namespace":self.selector.namespace,"key":self.selector.key,
            "request_contract":"climax.public-request/2"});
        n::validate(&retry, "retry_identity")?;
        Ok(retry)
    }
    pub fn digest(&self) -> Result<String> {
        Ok(crate::hash(&crate::encode(self)?))
    }
    pub fn subject(&self, subject: &Value) -> Result<()> {
        n::validate(subject, "native-subject")?;
        require(self.expected_subject.is_null() || self.expected_subject == *subject, "scope_changed")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Validity { pub issued_ms: u64, pub not_before_ms: u64, pub expires_ms: u64 }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub schema: String,
    pub query_digest: String,
    pub policy: Value,
    pub actor: Value,
    pub target: Value,
    pub validity: Validity,
}
impl Admission {
    pub fn validate(&self, query: &Query) -> Result<()> {
        query.validate()?;
        require(self.schema == "climax.retry-owner-query-admission/1", "unsupported_version")?;
        n::validate(&self.policy, "policy-identity")?;
        n::validate(&self.actor, "actor")?;
        query.subject(&self.actor["subject"])?;
        require(self.query_digest == query.digest()? && self.target == query.target
            && self.actor["subject"]["authority_id"] == self.policy["authority_id"], "binding_mismatch")?;
        let v = &self.validity;
        require(v.not_before_ms <= v.issued_ms && v.issued_ms < v.expires_ms
            && v.expires_ms - v.not_before_ms <= 60_000
            && self.actor["credential_expires_ms"].as_u64().is_some_and(|t| v.expires_ms <= t), "expired")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub schema: String,
    pub query_digest: String,
    pub subject: Value,
    pub selector: Selector,
    pub original_request_fingerprint: String,
    pub owner: Value,
    pub history: Signed,
}
impl Context {
    pub fn validate(&self, query: &Query, subject: &Value) -> Result<()> {
        query.validate()?;
        query.subject(subject)?;
        require(self.schema == "climax.retry-owner-context/1" && self.query_digest == query.digest()?
            && self.subject == *subject && self.selector == query.selector, "binding_mismatch")?;
        schema::validate(&self.owner, "owner")?;
        schema::validate(&json!(self.original_request_fingerprint), "digest")?;
        require(self.owner["broker_ref"] == query.target["broker_ref"]
            && self.owner["broker_generation"] == query.target["broker_generation"], "scope_changed")
    }
}
