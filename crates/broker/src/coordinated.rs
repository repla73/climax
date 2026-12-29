//! Host-owned coordinated authentication adapter. Verified delegation is only one
//! input to the unchanged serialized broker T0/T1 checks. It has no storage/effect
//! API and never bypasses the local HostAuthority implementation.
use crate::{
    decisions as d,
    plan::{
        CheckStage, Control, CurrentFacts, HostAuthority, RecoveryProof, Resolution, ResolvedPlan,
    },
};
use climax_contracts::{
    Result,
    canonical::{canonical, committed, digest, unhex},
    schema::{Record, validate},
};
use climax_host_channel::{transport::AuthenticatedPeer, *};
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};
/// Installed owner-approved bindings, supplied locally rather than taken from a
/// wire message. Exactly one membership authority/epoch for this project domain.
pub struct HostEnrollment {
    pub coordinator: Identity,
    pub coordinator_certificate: String,
    pub coordinator_key_ref: String,
    pub coordinator_public_key: Vec<u8>,
    pub host: Identity,
    pub broker: Identity,
    pub membership_epoch: String,
    pub principal: Value,
    pub local_ceiling: Value,
}
pub struct Delegations {
    enrollment: HostEnrollment,
    session: Option<(String, String)>,
    records: BTreeMap<String, Signed>,
    nonces: BTreeSet<String>,
    revoked: BTreeSet<String>,
    dependencies: BTreeMap<Vec<u8>, (Vec<u8>, Signed)>,
    last_now: RefCell<i64>,
}
impl Delegations {
    pub fn new(enrollment: HostEnrollment) -> Result<Self> {
        enrollment.coordinator.validate()?;
        enrollment.host.validate()?;
        enrollment.broker.validate()?;
        validate(&enrollment.principal, "principal")?;
        validate(&enrollment.local_ceiling, "bounds")?;
        require(
            enrollment.coordinator_public_key.len() == 32
                && enrollment.local_ceiling["scope"]["host_ref"] == enrollment.host.id,
            "binding_mismatch",
        )?;
        Ok(Self {
            enrollment,
            session: None,
            records: BTreeMap::new(),
            nonces: BTreeSet::new(),
            revoked: BTreeSet::new(),
            dependencies: BTreeMap::new(),
            last_now: RefCell::new(0),
        })
    }
    pub fn bind(
        &mut self,
        peer: &AuthenticatedPeer,
        hello: &Hello,
        welcome: &Welcome,
    ) -> Result<()> {
        hello.validate()?;
        require(
            peer.fingerprint() == self.enrollment.coordinator_certificate
                && peer.binding() == hello.channel_binding
                && hello.coordinator == self.enrollment.coordinator
                && hello.host == self.enrollment.host
                && hello.broker == self.enrollment.broker
                && hello.membership_epoch == self.enrollment.membership_epoch
                && welcome.session == hello.nonce
                && welcome.version == VERSION
                && CAPABILITIES
                    .iter()
                    .all(|c| welcome.capabilities.iter().any(|v| v == c)),
            "authentication",
        )?;
        self.session = Some((welcome.session.clone(), peer.binding().into()));
        Ok(())
    }
    pub fn channel_session(&self) -> Option<(&str, &str)> {
        self.session.as_ref().map(|(s, b)| (s.as_str(), b.as_str()))
    }
    pub fn disconnect(&mut self) {
        self.session = None;
    }
    /// Dependency keys are installed by the host's approved owner directory, not
    /// supplied by the coordinator's dependency wrapper.
    pub fn dependency(
        &mut self,
        expected_owner: Value,
        approved_host_key: Vec<u8>,
        signed: Signed,
    ) -> Result<()> {
        validate(&expected_owner, "owner")?;
        let e: HostEvidence = signed.verify(EVIDENCE_DOMAIN, &approved_host_key)?;
        let t2 = committed(&e.t2)?;
        validate(&t2, "t2")?;
        require(
            t2["owner"] == expected_owner
                && t2["owner"]["broker_ref"] == e.broker.id
                && t2["owner"]["broker_generation"] == e.broker.generation
                && t2["owner"]["operation_id"] == e.child
                && t2["plan_digest"] == e.plan_digest,
            "binding_mismatch",
        )?;
        require(self.dependencies.len() < MAX_OUTSTANDING, "backpressure")?;
        self.dependencies
            .insert(canonical(&expected_owner)?, (approved_host_key, signed));
        Ok(())
    }
    fn verify(&self, signed: &Signed, plan: &Value, clock: Option<Clock>) -> Result<Record> {
        let clock = clock.ok_or("untrusted_time")?;
        require(clock.now_ms >= *self.last_now.borrow(), "untrusted_time")?;
        let route: DelegatedRoute =
            signed.verify(DELEGATION_DOMAIN, &self.enrollment.coordinator_public_key)?;
        require(
            route.coordinator == self.enrollment.coordinator
                && route.broker == self.enrollment.broker
                && route.key_ref == self.enrollment.coordinator_key_ref,
            "stale_generation",
        )?;
        validate(&route.route, "coordinator-route")?;
        let r = &route.route;
        let record = Record::decode(
            &unhex(r["delegation_hex"].as_str().ok_or("schema_invalid")?)?,
            "delegation",
            true,
        )?;
        let delegation = record.value();
        require(
            r["coordinator_ref"] == self.enrollment.coordinator.id
                && r["membership_epoch"] == self.enrollment.membership_epoch
                && r["host_ref"] == self.enrollment.host.id
                && r["host_generation"] == self.enrollment.host.generation
                && plan["identity"]["broker"]["ref"] == self.enrollment.broker.id
                && plan["identity"]["broker"]["generation"] == self.enrollment.broker.generation
                && plan["identity"]["principal"] == self.enrollment.principal,
            "binding_mismatch",
        )?;
        require(
            delegation["parent_operation"] == r["parent_operation"]
                && delegation["child_operation"] == r["child_operation"]
                && delegation["plan_digest"] == r["plan_digest"]
                && delegation["evidence_ref"] == plan["authority"]["delegation_ref"]
                && delegation["dependencies_digest"] == digest("dependencies", &r["dependencies"])?,
            "binding_mismatch",
        )?;
        require(
            clock.skew_ms == d::num(&plan["authority"]["max_clock_skew_ms"])
                && clock.max_lifetime_ms == d::num(&plan["authority"]["max_grant_lifetime_ms"]),
            "untrusted_time",
        )?;
        clock.interval(
            d::num(&delegation["not_before_ms"]),
            d::num(&delegation["expires_ms"]),
        )?;
        d::delegation_decision(
            delegation,
            plan,
            clock.now_ms,
            true,
            &self.enrollment.coordinator.id,
            &self.enrollment.membership_epoch,
        )?;
        d::within(&plan["bounds"], &self.enrollment.local_ceiling)?;
        let mut owners = BTreeSet::new();
        for dep in r["dependencies"].as_array().ok_or("schema_invalid")? {
            let owner = canonical(&dep["owner"])?;
            require(
                owners.insert(owner.clone()) && dep["owner"] != plan["owner"],
                "binding_mismatch",
            )?;
            let (key, signed) = self
                .dependencies
                .get(&owner)
                .ok_or("dependency_unsettled")?;
            let e: HostEvidence = signed.verify(EVIDENCE_DOMAIN, key)?;
            let t2 = committed(&e.t2)?;
            require(
                t2["owner"] == dep["owner"]
                    && t2["terminal"] == true
                    && t2["outcome"] == "success"
                    && digest("settlement", &t2)? == dep["required_settlement_digest"],
                "dependency_unsettled",
            )?;
        }
        *self.last_now.borrow_mut() = clock.now_ms;
        Ok(record)
    }
    /// Accept exactly once per nonce/session; replay never creates a fresh grant.
    /// Once admitted, repeated T1 checks consult the same retained record. A broker
    /// restart loses this cache and denies starts until fresh authenticated recovery;
    /// its existing durable retry/T0/T1 ownership remains the source of truth.
    pub fn accept(
        &mut self,
        session: &str,
        signed: Signed,
        plan: &Value,
        clock: Option<Clock>,
    ) -> Result<()> {
        require(
            self.session.as_ref().is_some_and(|(s, _)| s == session),
            "disconnected",
        )?;
        validate(plan, "plan")?;
        let route: DelegatedRoute =
            signed.verify(DELEGATION_DOMAIN, &self.enrollment.coordinator_public_key)?;
        require(
            self.channel_session()
                == Some((route.session.as_str(), route.channel_binding.as_str())),
            "stale_session",
        )?;
        let record = self.verify(&signed, plan, clock)?;
        let nonce = d::text(&record.value()["nonce"]).to_string();
        let id = d::text(&plan["operation_id"]).to_string();
        require(
            !self.nonces.contains(&nonce) && !self.records.contains_key(&id),
            "replay",
        )?;
        require(self.records.len() < MAX_OUTSTANDING, "backpressure")?;
        self.nonces.insert(nonce);
        self.records.insert(id, signed);
        Ok(())
    }
    pub fn control(&mut self, session: &str, request: &ControlRequest) -> Result<()> {
        require(
            self.session.as_ref().is_some_and(|(s, _)| s == session),
            "disconnected",
        )?;
        require(
            self.revoked.len() < MAX_OUTSTANDING || self.revoked.contains(&request.child),
            "backpressure",
        )?;
        // Cancellation prevents a new start here; running-work cancellation must
        // separately call the host broker/supervisor and await owner settlement.
        self.revoked.insert(request.child.clone());
        Ok(())
    }
    pub fn current(&self, plan: &Value, clock: Option<Clock>) -> Result<Record> {
        let id = d::text(&plan["operation_id"]);
        require(!self.revoked.contains(id), "revoked")?;
        self.verify(self.records.get(id).ok_or("authority_denied")?, plan, clock)
    }
}
pub struct CoordinatedAuthority<H> {
    pub local: H,
    pub delegations: Delegations,
}
impl<H: HostAuthority> HostAuthority for CoordinatedAuthority<H> {
    fn authenticate_retry(&self, r: &Record, b: &[u8]) -> Result<()> {
        self.local.authenticate_retry(r, b)
    }
    fn resolve(&self, r: &Record) -> Result<Resolution> {
        self.local.resolve(r)
    }
    fn current(&self, p: &ResolvedPlan, l: &Value, s: CheckStage) -> Result<CurrentFacts> {
        let mut f = self.local.current(p, l, s)?;
        require(
            f.trusted_time && f.authority["membership_mode"] == "coordinated",
            "authority_denied",
        )?;
        f.delegation = Some(self.delegations.current(
            p.value(),
            Some(Clock {
                now_ms: f.now_ms,
                skew_ms: d::num(&f.authority["max_clock_skew_ms"]),
                max_lifetime_ms: d::num(&f.authority["max_grant_lifetime_ms"]),
            }),
        )?);
        Ok(f)
    }
    fn authorize_control(&self, p: &ResolvedPlan, c: Control) -> Result<()> {
        self.local.authorize_control(p, c)
    }
    fn verify_evidence(&self, p: &ResolvedPlan, e: &Record) -> Result<()> {
        self.local.verify_evidence(p, e)
    }
    fn compare_legacy(&self, c: &Record, b: &[u8]) -> Result<bool> {
        self.local.compare_legacy(c, b)
    }
    fn verify_absence(&self, p: &ResolvedPlan, r: &RecoveryProof) -> Result<()> {
        self.local.verify_absence(p, r)
    }
    fn authorize_retry_actor(&self, p: &ResolvedPlan, a: &str) -> Result<()> {
        self.local.authorize_retry_actor(p, a)
    }
}
