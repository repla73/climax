//! Pure endpoint-consumption model with separate ownership. No physical start,
//! receipt fabrication, helper mechanism, IPC, durable storage or OS interaction.
use crate::{
    broker::IssuedPermit,
    decisions::{self as d, require},
    plan::{self, CheckStage, HostAuthority},
};
use climax_contracts::{Result, canonical::digest, schema::Record};
use serde_json::json;
use std::collections::BTreeMap;
#[derive(Debug, PartialEq, Eq)]
pub enum Consumption {
    First(Record),
    Existing(Record),
}
pub struct FakeConsumer {
    endpoint: Record,
    consumed: BTreeMap<String, Record>,
    nonces: BTreeMap<String, String>,
    sequence: i64,
}
impl FakeConsumer {
    pub fn new(endpoint: Record) -> Result<Self> {
        require(endpoint.definition() == "component", "schema_invalid")?;
        Ok(Self {
            endpoint,
            consumed: BTreeMap::new(),
            nonces: BTreeMap::new(),
            sequence: 0,
        })
    }
    pub fn consume(
        &mut self,
        permit: &IssuedPermit,
        host: &impl HostAuthority,
    ) -> Result<Consumption> {
        let p = permit.record.value();
        require(p["endpoint"] == *self.endpoint.value(), "binding_mismatch")?;
        let hash = digest("permit", p)?;
        // Authenticated owner status lookup remains mandatory even after expiry.
        host.authorize_control(&permit.plan, crate::plan::Control::Status)?;
        if let Some(c) = self.consumed.get(&hash) {
            return Ok(Consumption::Existing(c.clone()));
        }
        require(
            !self.nonces.contains_key(d::text(&p["nonce"])),
            "invalid_transition",
        )?;
        let f = plan::verify(
            &permit.plan,
            &permit.t0.value()["locks"],
            host,
            CheckStage::Start,
        )?;
        d::start_decision(
            permit.t0.value(),
            p,
            permit.plan.value(),
            None,
            f.now_ms,
            true,
            &f.identity,
            true,
            true,
            false,
            false,
        )?;
        let skew = d::num(&f.authority["max_clock_skew_ms"]);
        require(
            d::num(&p["not_before_ms"]) <= f.now_ms - skew
                && f.now_ms + skew < d::num(&p["expires_ms"]),
            "authority_denied",
        )?;
        let sequence = self
            .sequence
            .checked_add(1)
            .filter(|n| *n <= 9_007_199_254_740_991)
            .ok_or("bounds_exceeded")?;
        let c = Record::from_value(
            json!({
"schema":"climax.consumption/1",
"owner":p["owner"],
"attempt_id":p["attempt_id"],
"permit_digest":hash,
"endpoint":p["endpoint"],
"sequence":sequence,
"possible_start":true}),
            "consumption",
        )?;
        self.sequence = sequence;
        self.nonces
            .insert(d::text(&p["nonce"]).into(), hash.clone());
        self.consumed.insert(hash, c.clone());
        Ok(Consumption::First(c))
    }
}
