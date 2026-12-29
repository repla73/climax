//! V3 host-only lifecycle observations. No dispatch or execution evidence variant.
use crate::{Result, Signed, encode, hash, require};
use crate::idle::PolicyHead;
use climax_contracts::{authorization as az, native, schema};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const CAPABILITY: &str = "session-continuity/2";
pub const INDEXED_CAPABILITY: &str = "session-continuity/3";
pub const PROTOCOL: &str = "climax.online-continuity/3";
pub const DOMAIN: &str = "climax.retained-session-resolution/2";
pub const LEGACY_DOMAIN: &str = "climax.retained-session-resolution/1";
pub const INDEXED_DOMAIN: &str = "climax.retained-session-resolution/3";
pub const MAX_REFERENCES: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema: String,
    pub head: PolicyHead,
    pub nonce: String,
    pub broker_revision: u64,
    pub deadline_ms: u64,
    pub actors: Vec<Value>,
}
impl Query {
    pub fn validate(&self) -> Result<()> {
        require(self.schema == "climax.retained-session-query/1", "unsupported_version")?;
        schema::validate(&json!(self.nonce), "digest")?;
        require(self.actors.len() <= MAX_REFERENCES
            && self.deadline_ms <= 9_007_199_254_740_991, "backpressure")?;
        let mut references = BTreeSet::new();
        for actor in &self.actors {
            native::validate(actor, "actor")?;
            require(actor["subject"]["authority_id"] == self.head.authority_id
                && actor["profile"]["id"] == "native-local"
                && references.insert(actor["application"]["session_ref"].as_str().ok_or("authentication")?),
                "authentication")?;
        }
        // Also validates the closed head without manufacturing a publication.
        let probe = crate::idle::Probe { schema: crate::idle::PROBE_SCHEMA.into(),
            nonce: self.nonce.clone(), head: self.head.clone() };
        probe.validate()?;
        encode(self).map(|_| ())
    }
    pub fn digest(&self) -> Result<String> { self.validate()?; Ok(hash(&encode(self)?)) }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome { Renewed { issued_ms: u64, expires_ms: u64 }, Unknown }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProtectedHead { pub sequence: u64, pub digest: String }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub schema: String,
    pub query_digest: String,
    pub nonce: String,
    pub head: PolicyHead,
    pub channel_binding: String,
    pub floor_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_head: Option<ProtectedHead>,
    pub fence_revision: Option<u64>,
    pub issued_ms: u64,
    pub not_before_ms: u64,
    pub expires_ms: u64,
    pub outcomes: BTreeMap<String, Outcome>,
}
impl Answer {
    pub fn verify_indexed(&self, query: &Query, channel_binding: &str, minimum_floor: u64, time: az::Time) -> Result<()> {
        self.verify_domain(INDEXED_DOMAIN, query, channel_binding, minimum_floor, time)
    }
    pub fn verify(&self, query: &Query, channel_binding: &str, minimum_floor: u64, time: az::Time) -> Result<()> {
        self.verify_domain(DOMAIN, query, channel_binding, minimum_floor, time)
    }
    /// Explicit /1 reader path; callers must reject it after /2 adoption.
    pub fn verify_legacy(&self, query: &Query, channel_binding: &str, minimum_floor: u64, time: az::Time) -> Result<()> {
        self.verify_domain(LEGACY_DOMAIN, query, channel_binding, minimum_floor, time)
    }
    fn verify_domain(&self, domain: &str, query: &Query, channel_binding: &str, minimum_floor: u64, time: az::Time) -> Result<()> {
        query.validate()?;
        if domain == INDEXED_DOMAIN {
            let head = self.protected_head.as_ref().ok_or("unready")?;
            schema::validate(&json!(head.digest), "digest")?;
            require(head.sequence == self.floor_sequence && self.fence_revision.is_some(), "stale_policy")?;
        } else { require(self.protected_head.is_none(), "unsupported_version")?; }
        schema::validate(&json!(self.channel_binding), "digest")?;
        require(self.schema == domain && self.query_digest == query.digest()?
            && self.nonce == query.nonce && self.head == query.head
            && self.channel_binding == channel_binding && self.floor_sequence >= minimum_floor
            && self.fence_revision.is_none_or(|revision| revision > 0 && revision <= self.head.control_revision)
            && (self.fence_revision.is_some() || self.outcomes.values().all(|outcome| *outcome == Outcome::Unknown))
            && self.not_before_ms <= self.issued_ms && self.issued_ms < self.expires_ms
            && self.expires_ms <= self.issued_ms.checked_add(30_000).ok_or("untrusted_time")?
            && self.expires_ms <= query.deadline_ms, "stale_policy")?;
        let expected: BTreeSet<_> = query.actors.iter().map(|a| a["application"]["session_ref"].as_str().unwrap()).collect();
        require(self.outcomes.keys().map(String::as_str).collect::<BTreeSet<_>>() == expected, "binding_mismatch")?;
        time.contains(self.not_before_ms, self.expires_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn query(count: usize) -> Query {
        let corpus: Value = serde_json::from_str(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let actor = &corpus["fixtures"]["actor"];
        let actors = (0..count).map(|i| {
            let mut actor = actor.clone();actor["profile"]["id"] = json!("native-local");
            actor["application"]["session_ref"] = json!(format!("{i:064x}"));actor
        }).collect();
        Query { schema: "climax.retained-session-query/1".into(),
            head: PolicyHead { authority_id: actor["subject"]["authority_id"].as_str().unwrap().into(),
                authority_generation: 1, target: corpus["fixtures"]["target"].clone(),
                control_revision: 3, update_digest: hash(b"selected-update") },
            nonce: hash(b"query-nonce"), broker_revision: 4, deadline_ms: 9_000, actors }
    }
    #[test]
    fn bounded_closed_query_and_observation_are_never_execution_evidence() {
        query(0).validate().unwrap();query(32).validate().unwrap();
        assert_eq!(query(33).validate(), Err("backpressure"));
        let mut duplicate = query(2);duplicate.actors[1] = duplicate.actors[0].clone();
        assert_eq!(duplicate.validate(), Err("authentication"));
        let query = query(1);
        assert!(native::Record::from_value(serde_json::to_value(&query).unwrap(), "online-authorization").is_err());
        assert!(crate::decode::<crate::online::Message>(&encode(&Message::Resolve(query)).unwrap()).is_err());
    }
    #[test]
    fn resolution_binding_expiry_floor_and_complete_result_set_are_independent_guards() {
        let query = query(1);
        // Unknown is deliberately non-authorizing: this tests the wire binding,
        // not renewal provenance or a fabricated native issuance receipt.
        let answer = Answer { schema: DOMAIN.into(), query_digest: query.digest().unwrap(), nonce: query.nonce.clone(),
            head: query.head.clone(), channel_binding: hash(b"channel"), floor_sequence: 7, protected_head: None, fence_revision: Some(2),
            issued_ms: 5_000, not_before_ms: 5_000, expires_ms: 9_000,
            outcomes: BTreeMap::from([(query.actors[0]["application"]["session_ref"].as_str().unwrap().into(), Outcome::Unknown)]) };
        let now = az::Time { now_ms: 6_000, skew_ms: 0 };
        answer.verify(&query, &answer.channel_binding, 7, now).unwrap();
        let mut old_semantics = answer.clone();old_semantics.schema = "climax.retained-session-resolution/1".into();
        assert_eq!(old_semantics.verify(&query, &answer.channel_binding, 7, now), Err("stale_policy"));
        old_semantics.verify_legacy(&query, &answer.channel_binding, 7, now).unwrap();
        let mut indexed=answer.clone();indexed.schema=INDEXED_DOMAIN.into();
        assert_eq!(indexed.verify_indexed(&query,&answer.channel_binding,7,now),Err("unready"));
        indexed.protected_head=Some(ProtectedHead{sequence:7,digest:hash(b"protected-state")});
        indexed.verify_indexed(&query,&answer.channel_binding,7,now).unwrap();
        indexed.protected_head.as_mut().unwrap().sequence=6;
        assert_eq!(indexed.verify_indexed(&query,&answer.channel_binding,7,now),Err("stale_policy"));
        assert_eq!(answer.verify(&query, &answer.channel_binding, 8, now), Err("stale_policy"));
        assert_eq!(answer.verify(&query, &answer.channel_binding, 7, az::Time { now_ms: 9_000, skew_ms: 0 }), Err("expired"));
        assert_eq!(answer.verify(&query, &hash(b"other-channel"), 7, now), Err("stale_policy"));
        let mut wrong = query.clone();wrong.broker_revision += 1;
        assert_eq!(answer.verify(&wrong, &answer.channel_binding, 7, now), Err("stale_policy"));
        wrong = query.clone();wrong.nonce = hash(b"other-nonce");
        assert_eq!(answer.verify(&wrong, &answer.channel_binding, 7, now), Err("stale_policy"));
        let mut incomplete = answer.clone();incomplete.outcomes.clear();
        assert_eq!(incomplete.verify(&query, &answer.channel_binding, 7, now), Err("binding_mismatch"));
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
pub enum Message {
    Application(crate::online::Message),
    Probe(crate::idle::Probe),
    Observed(crate::idle::Observation),
    Resolve(Query),
    Resolved(Signed),
}
impl Message {
    pub(crate) fn kind(&self) -> &'static str {
        match self { Self::Application(_) => "application", Self::Probe(_) => "probe", Self::Observed(_) => "observed",
            Self::Resolve(_) => "resolve", Self::Resolved(_) => "resolved" }
    }
    pub(crate) fn validate(&self) -> Result<()> {
        match self {
            Self::Resolve(query) => query.validate(),
            Self::Probe(probe) => probe.validate(),
            Self::Observed(observation) => observation.verify(&crate::idle::Probe {
                schema: crate::idle::PROBE_SCHEMA.into(), nonce: observation.nonce.clone(), head: observation.head.clone(),
            }, &observation.channel_binding),
            Self::Resolved(signed) => require(signed.payload.len() <= 262_144 && signed.signature.len() == 64, "backpressure"),
            Self::Application(_) => Ok(()),
        }
    }
}
