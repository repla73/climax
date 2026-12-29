//! Explicit v2 liveness observations of an already applied policy head. These
//! records are transport-bound observations, never policy or execution authority.
use crate::{Result, decode, hash, online, require};
use climax_contracts::{canonical::hex, native, schema};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PROBE_SCHEMA: &str = "climax.online-idle-probe/2";
pub const OBSERVATION_SCHEMA: &str = "climax.online-idle-observation/2";
const MAX_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyHead {
    pub authority_id: String,
    pub authority_generation: u64,
    pub target: Value,
    pub control_revision: u64,
    pub update_digest: String,
}
impl PolicyHead {
    /// Extract only the closed update shape and canonical payload commitment.
    /// Callers must independently authenticate and apply the signed publication;
    /// this helper does not verify its signature or grant any authority.
    pub fn from_publication(publication: &online::Publication) -> Result<Self> {
        require(
            publication.schema == "climax.online-policy-publication/1",
            "unsupported_version",
        )?;
        schema::validate(&json!(publication.channel_binding), "digest")?;
        require(publication.update.signature.len() == 64, "schema_invalid")?;
        let update: Value = decode(&publication.update.payload)?;
        online::validate_update(&update)?;
        let head = Self {
            authority_id: update["authority_id"].as_str().ok_or("schema_invalid")?.into(),
            authority_generation: update["authority_generation"].as_u64().ok_or("schema_invalid")?,
            target: update["host"].clone(),
            control_revision: update["control_revision"].as_u64().ok_or("schema_invalid")?,
            update_digest: hash(&publication.update.payload),
        };
        head.validate()?;
        Ok(head)
    }
    fn validate(&self) -> Result<()> {
        schema::validate(&json!(self.authority_id), "id")?;
        require(
            (1..=MAX_INTEGER).contains(&self.authority_generation)
                && (1..=MAX_INTEGER).contains(&self.control_revision),
            "schema_invalid",
        )?;
        native::validate(&self.target, "target")?;
        schema::validate(&json!(self.update_digest), "digest")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub schema: String,
    pub nonce: String,
    pub head: PolicyHead,
}
impl Probe {
    pub fn new(head: PolicyHead) -> Result<Self> {
        head.validate()?;
        let mut nonce = [0u8; 32];
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| "crypto")?;
        Ok(Self { schema: PROBE_SCHEMA.into(), nonce: hex(&nonce), head })
    }
    pub fn validate(&self) -> Result<()> {
        require(self.schema == PROBE_SCHEMA, "unsupported_version")?;
        schema::validate(&json!(self.nonce), "digest")?;
        self.head.validate()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub schema: String,
    pub nonce: String,
    pub channel_binding: String,
    pub head: PolicyHead,
}
impl Observation {
    pub fn new(probe: &Probe, head: &PolicyHead, channel_binding: &str) -> Result<Self> {
        probe.validate()?;
        head.validate()?;
        require(&probe.head == head, "binding_mismatch")?;
        schema::validate(&json!(channel_binding), "digest")?;
        Ok(Self {
            schema: OBSERVATION_SCHEMA.into(), nonce: probe.nonce.clone(),
            channel_binding: channel_binding.into(), head: head.clone(),
        })
    }
    pub fn verify(&self, probe: &Probe, channel_binding: &str) -> Result<()> {
        probe.validate()?;
        self.validate()?;
        schema::validate(&json!(channel_binding), "digest")?;
        require(
            self.nonce == probe.nonce && self.channel_binding == channel_binding
                && self.head == probe.head,
            "binding_mismatch",
        )
    }
    fn validate(&self) -> Result<()> {
        require(self.schema == OBSERVATION_SCHEMA, "unsupported_version")?;
        schema::validate(&json!(self.nonce), "digest")?;
        schema::validate(&json!(self.channel_binding), "digest")?;
        self.head.validate()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
pub enum Message {
    Application(online::Message),
    Probe(Probe),
    Observed(Observation),
}
impl Message {
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            // The existing full application exchange remains responsible for
            // signature, policy, time, and application acknowledgement checks.
            Self::Application(_) => Ok(()),
            Self::Probe(probe) => probe.validate(),
            Self::Observed(observation) => observation.validate(),
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/idle_wire.rs"]
mod tests;
