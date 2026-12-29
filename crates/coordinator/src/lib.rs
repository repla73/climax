//! Optional separate M12 coordinator. It owns coordinator truth only. No broker,
//! supervisor or helper crate dependency, DB path, permit API or effect executor.
pub mod control;
pub mod store;
pub mod worker;
use climax_contracts::{
    canonical::{canonical, committed, digest, unhex},
    schema::validate,
};
use climax_host_channel::{transport::AuthenticatedPeer, *};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use store::{Floor, Store};
pub const COMPONENT: &str = "climax-coordinator";
pub const CONTRACT_SCHEMA_ID: &str = climax_contracts::SCHEMA_ID;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub host: Identity,
    pub broker: Identity,
    pub key_ref: String,
    pub certificate_sha256: String,
    pub evidence_key: Vec<u8>,
    pub membership_epoch: String,
    pub principal: Value,
    pub ceiling: Value,
}
impl Enrollment {
    fn validate(&self) -> Result<()> {
        self.host.validate()?;
        self.broker.validate()?;
        validate(&Value::String(self.key_ref.clone()), "id")?;
        validate(&Value::String(self.certificate_sha256.clone()), "digest")?;
        validate(&Value::String(self.membership_epoch.clone()), "generation")?;
        validate(&self.principal, "principal")?;
        validate(&self.ceiling, "bounds")?;
        require(
            self.evidence_key.len() == 32 && self.ceiling["scope"]["host_ref"] == self.host.id,
            "binding_mismatch",
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentProof {
    pub coordinator: Identity,
    pub enrollment: Enrollment,
    pub challenge: String,
    pub expires_ms: i64,
}
pub use climax_host_channel::Inventory;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub enrollment: Enrollment,
    pub quarantined: bool,
    pub revoked: bool,
    pub inventory: Option<Inventory>,
    pub session: Option<Session>,
    pub cursor: u64,
    pub evidence: BTreeMap<u64, Signed>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub id: String,
    pub binding: String,
    pub connected: bool,
    pub ready: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChildState {
    Queued,
    Uncertain,
    Terminal,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Child {
    pub host: Identity,
    pub broker: Identity,
    pub parent: String,
    pub plan_digest: String,
    pub delegation: Signed,
    pub nonce: String,
    pub expires_ms: i64,
    pub state: ChildState,
    pub cancelled: bool,
    pub revocation_requested: bool,
    pub revocation_ack: bool,
    pub terminal: Option<Signed>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub identity: Identity,
    pub key_ref: String,
    pub signing_public_key: Vec<u8>,
    pub max_lifetime_ms: i64,
    pub max_skew_ms: i64,
    pub last_now_ms: i64,
    pub hosts: BTreeMap<String, Host>,
    pub challenges: BTreeMap<String, i64>,
    pub used_challenges: BTreeSet<String>,
    pub nonces: BTreeSet<String>,
    pub session_nonces: BTreeSet<String>,
    pub sealed_parents: BTreeSet<String>,
    pub children: BTreeMap<String, Child>,
    pub controls: BTreeMap<String, Vec<ControlRequest>>,
}
impl Snapshot {
    pub fn new(
        identity: Identity,
        key_ref: String,
        signing_public_key: Vec<u8>,
        max_lifetime_ms: i64,
        max_skew_ms: i64,
    ) -> Self {
        Self {
            identity,
            key_ref,
            signing_public_key,
            max_lifetime_ms,
            max_skew_ms,
            last_now_ms: 0,
            hosts: BTreeMap::new(),
            challenges: BTreeMap::new(),
            used_challenges: BTreeSet::new(),
            nonces: BTreeSet::new(),
            session_nonces: BTreeSet::new(),
            sealed_parents: BTreeSet::new(),
            children: BTreeMap::new(),
            controls: BTreeMap::new(),
        }
    }
    fn clock(&mut self, clock: Option<Clock>) -> Result<Clock> {
        let c = clock.ok_or("untrusted_time")?;
        require(
            c.skew_ms == self.max_skew_ms
                && c.max_lifetime_ms == self.max_lifetime_ms
                && c.now_ms >= self.last_now_ms,
            "untrusted_time",
        )?;
        require(
            c.now_ms.checked_add(c.skew_ms).is_some() && c.now_ms >= c.skew_ms,
            "untrusted_time",
        )?;
        self.last_now_ms = c.now_ms;
        Ok(c)
    }
    /// Shared by live ingestion and recovery. Coordinator history authentication
    /// never substitutes for the original host's signature and exact T2 binding.
    fn authenticated_evidence(&self, h: &Host, signed: &Signed) -> Result<(HostEvidence, Value)> {
        let e: HostEvidence = signed.verify(EVIDENCE_DOMAIN, &h.enrollment.evidence_key)?;
        require(
            e.host == h.enrollment.host
                && e.broker == h.enrollment.broker
                && e.key_ref == h.enrollment.key_ref,
            "authentication",
        )?;
        let t2 = committed(&e.t2)?;
        validate(&t2, "t2")?;
        let child = self.children.get(&e.child).ok_or("unknown_child")?;
        require(
            t2["owner"]["broker_ref"] == e.broker.id
                && t2["owner"]["broker_generation"] == e.broker.generation
                && t2["owner"]["operation_id"] == e.child
                && t2["plan_digest"] == e.plan_digest
                && child.host == e.host
                && child.broker == e.broker
                && child.plan_digest == e.plan_digest,
            "binding_mismatch",
        )?;
        Ok((e, t2))
    }
    fn validate(&self) -> Result<()> {
        self.identity.validate()?;
        validate(&Value::String(self.key_ref.clone()), "id")?;
        require(
            self.signing_public_key.len() == 32
                && self.max_lifetime_ms > 0
                && self.max_lifetime_ms <= 300_000
                && self.max_skew_ms >= 0
                && self.max_skew_ms < self.max_lifetime_ms,
            "binding_mismatch",
        )?;
        require(
            self.hosts.len() <= 32
                && self.children.len() <= MAX_OUTSTANDING
                && self.challenges.len() <= 32
                && self.nonces.len() <= 1024
                && self.session_nonces.len() <= 1024
                && self.used_challenges.len() <= 1024,
            "backpressure",
        )?;
        let mut terminal_evidence = BTreeMap::new();
        for (id, h) in &self.hosts {
            h.enrollment.validate()?;
            require(
                *id == h.enrollment.host.id
                    && h.evidence.len() <= 128
                    && h.cursor == h.evidence.len() as u64,
                "binding_mismatch",
            )?;
            for (index, (cursor, signed)) in h.evidence.iter().enumerate() {
                let (e, t2) = self.authenticated_evidence(h, signed)?;
                require(
                    *cursor == index as u64 + 1
                        && e.cursor == *cursor
                        && self.children[&e.child].state != ChildState::Queued
                        && !terminal_evidence.contains_key(&e.child),
                    "binding_mismatch",
                )?;
                if t2["terminal"] == true && t2["outcome"] != "outcome_unknown" {
                    terminal_evidence.insert(e.child, signed);
                }
            }
        }
        for c in self.controls.values() {
            require(c.len() <= MAX_CONTROL, "backpressure")?;
        }
        for (id, c) in &self.children {
            let host = self.hosts.get(&c.host.id).ok_or("binding_mismatch")?;
            require(
                c.host == host.enrollment.host
                    && c.broker == host.enrollment.broker
                    && self.nonces.contains(&c.nonce),
                "binding_mismatch",
            )?;
            let route: DelegatedRoute = c
                .delegation
                .verify(DELEGATION_DOMAIN, &self.signing_public_key)?;
            require(
                route.route["child_operation"] == *id
                    && route.route["plan_digest"] == c.plan_digest
                    && route.route["parent_operation"] == c.parent,
                "binding_mismatch",
            )?;
            require(
                (c.state == ChildState::Terminal) == c.terminal.is_some()
                    && c.terminal.as_ref() == terminal_evidence.get(id).copied(),
                "binding_mismatch",
            )?;
        }
        Ok(())
    }
    fn successor(&self, old: &Self) -> Result<()> {
        require(
            self.sealed_parents.is_superset(&old.sealed_parents)
                && self.identity == old.identity
                && self.key_ref == old.key_ref
                && self.signing_public_key == old.signing_public_key
                && self.max_lifetime_ms == old.max_lifetime_ms
                && self.max_skew_ms == old.max_skew_ms
                && self.last_now_ms >= old.last_now_ms
                && self.nonces.is_superset(&old.nonces)
                && self.session_nonces.is_superset(&old.session_nonces)
                && self.used_challenges.is_superset(&old.used_challenges),
            "quarantined",
        )?;
        for (id, c) in &old.children {
            let n = self.children.get(id).ok_or("quarantined")?;
            require(
                n.host == c.host
                    && n.broker == c.broker
                    && n.parent == c.parent
                    && n.plan_digest == c.plan_digest
                    && n.delegation == c.delegation
                    && n.nonce == c.nonce
                    && n.expires_ms == c.expires_ms
                    && (!c.cancelled || n.cancelled)
                    && (!c.revocation_requested || n.revocation_requested)
                    && (!c.revocation_ack || n.revocation_ack),
                "quarantined",
            )?;
            require(
                matches!(
                    (&c.state, &n.state),
                    (
                        ChildState::Queued,
                        ChildState::Queued | ChildState::Uncertain
                    ) | (
                        ChildState::Uncertain,
                        ChildState::Uncertain | ChildState::Terminal
                    ) | (ChildState::Terminal, ChildState::Terminal)
                ) && (c.terminal.is_none() || n.terminal == c.terminal),
                "quarantined",
            )?;
        }
        for (id, c) in &self.children {
            require(
                old.children.contains_key(id) || c.state == ChildState::Queued,
                "quarantined",
            )?;
        }
        for (id, h) in &old.hosts {
            let n = self.hosts.get(id).ok_or("quarantined")?;
            require(
                n.enrollment == h.enrollment
                    && n.cursor >= h.cursor
                    && (!h.quarantined || n.quarantined)
                    && (!h.revoked || n.revoked),
                "quarantined",
            )?;
            for (cursor, e) in &h.evidence {
                require(n.evidence.get(cursor) == Some(e), "quarantined")?;
            }
        }
        Ok(())
    }
}
pub struct Coordinator {
    store: Store,
    signing: SigningKey,
}
impl Coordinator {
    pub fn create_synthetic(path: &Path, state: Snapshot, signing: SigningKey) -> Result<Self> {
        require(
            state.signing_public_key == signing.public_key(),
            "authentication",
        )?;
        Ok(Self {
            store: Store::create_synthetic(path, state, &signing)?,
            signing,
        })
    }
    pub fn open(
        path: &Path,
        identity: &Identity,
        floor: &Floor,
        signing: SigningKey,
    ) -> Result<Self> {
        let mut store = Store::open(path, identity, floor, &signing.public_key())?;
        require(
            store.state.signing_public_key == signing.public_key(),
            "authentication",
        )?;
        store.update(&signing, |s| {
            for h in s.hosts.values_mut() {
                if let Some(session) = &mut h.session {
                    session.connected = false;
                    session.ready = false;
                }
            }
            Ok(())
        })?;
        Ok(Self { store, signing })
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.store.state
    }
    pub fn floor(&self) -> Floor {
        self.store.floor()
    }
    /// Protected owner-approved enrollment challenge. Never a public wire command.
    pub fn challenge(&mut self, nonce: String, expires: i64, clock: Option<Clock>) -> Result<()> {
        self.store.update(&self.signing, |s| {
            let c = s.clock(clock)?;
            c.interval(c.now_ms - c.skew_ms, expires)?;
            validate(&Value::String(nonce.clone()), "id")?;
            require(
                !s.challenges.contains_key(&nonce) && !s.used_challenges.contains(&nonce),
                "replay",
            )?;
            s.challenges.insert(nonce, expires);
            Ok(())
        })
    }
    /// Approval is an exact local argument from the owner authority; signed proof
    /// demonstrates possession at the intended synthetic installation.
    pub fn enroll(
        &mut self,
        approved: &EnrollmentProof,
        proof: &Signed,
        clock: Option<Clock>,
    ) -> Result<()> {
        self.store.update(&self.signing, |s| {
            let c = s.clock(clock)?;
            approved.enrollment.validate()?;
            let proven: EnrollmentProof =
                proof.verify(ENROLLMENT_DOMAIN, &approved.enrollment.evidence_key)?;
            require(
                proven == *approved && approved.coordinator == s.identity,
                "authentication",
            )?;
            require(
                s.challenges.get(&approved.challenge) == Some(&approved.expires_ms),
                "replay",
            )?;
            c.interval(c.now_ms - c.skew_ms, approved.expires_ms)?;
            require(
                !s.hosts.contains_key(&approved.enrollment.host.id),
                "stale_generation",
            )?;
            s.challenges.remove(&approved.challenge);
            s.used_challenges.insert(approved.challenge.clone());
            s.hosts.insert(
                approved.enrollment.host.id.clone(),
                Host {
                    enrollment: approved.enrollment.clone(),
                    quarantined: false,
                    revoked: false,
                    inventory: None,
                    session: None,
                    cursor: 0,
                    evidence: BTreeMap::new(),
                },
            );
            Ok(())
        })
    }
    pub fn revoke_membership(&mut self, host: &str) -> Result<()> {
        self.store.update(&self.signing, |s| {
            s.hosts.get_mut(host).ok_or("unknown_host")?.revoked = true;
            Ok(())
        })
    }
    pub fn connect(&mut self, peer: &AuthenticatedPeer, hello: Hello) -> Result<Welcome> {
        hello.validate()?;
        // A conflicting authenticated incarnation quarantines the existing route;
        // never discard uncertainty or silently enroll the new broker generation.
        let h = self
            .store
            .state
            .hosts
            .get(&hello.host.id)
            .ok_or("unknown_host")?;
        require(
            peer.fingerprint() == h.enrollment.certificate_sha256
                && peer.binding() == hello.channel_binding,
            "authentication",
        )?;
        if h.enrollment.broker != hello.broker || h.session.as_ref().is_some_and(|s| s.connected) {
            self.store.update(&self.signing, |s| {
                s.hosts
                    .get_mut(&hello.host.id)
                    .ok_or("unknown_host")?
                    .quarantined = true;
                Ok(())
            })?;
            return Err("duplicate_incarnation");
        }
        self.store.update(&self.signing, |s| {
            require(hello.coordinator == s.identity, "stale_generation")?;
            require(s.session_nonces.insert(hello.nonce.clone()), "replay")?;
            let outstanding: Vec<String> = s
                .children
                .iter()
                .filter(|(_, c)| c.host == hello.host && c.state == ChildState::Uncertain)
                .map(|(id, _)| id.clone())
                .collect();
            let h = s.hosts.get_mut(&hello.host.id).ok_or("unknown_host")?;
            require(
                !h.quarantined
                    && !h.revoked
                    && h.enrollment.host == hello.host
                    && h.enrollment.membership_epoch == hello.membership_epoch
                    && h.enrollment.key_ref == hello.key_ref,
                "stale_generation",
            )?;
            require(hello.evidence_cursor <= h.cursor, "cursor_gap")?;
            // Host may know work whose T0 response was lost; coordinator requires it
            // to be one of the fixed owned children, never accepts a new owner.
            require(
                hello.outstanding.iter().all(|id| {
                    s.children
                        .get(id)
                        .is_some_and(|c| c.host == hello.host && c.state != ChildState::Queued)
                }),
                "binding_mismatch",
            )?;
            h.session = Some(Session {
                id: hello.nonce.clone(),
                binding: hello.channel_binding,
                connected: true,
                ready: false,
            });
            Ok(Welcome {
                version: VERSION,
                capabilities: CAPABILITIES.iter().map(|s| s.to_string()).collect(),
                session: hello.nonce,
                cursor: h.cursor,
                outstanding,
            })
        })
    }
    fn session<'a>(s: &'a mut Snapshot, host: &str, session: &str) -> Result<&'a mut Host> {
        let h = s.hosts.get_mut(host).ok_or("unknown_host")?;
        require(
            !h.quarantined
                && !h.revoked
                && h.session
                    .as_ref()
                    .is_some_and(|x| x.id == session && x.connected),
            "disconnected",
        )?;
        Ok(h)
    }
    pub fn confirm_cursor(&mut self, host: &str, session: &str, cursor: u64) -> Result<()> {
        self.store.update(&self.signing, |s| {
            let h = Self::session(s, host, session)?;
            require(cursor == h.cursor, "cursor_gap")?;
            h.session.as_mut().ok_or("disconnected")?.ready = true;
            Ok(())
        })
    }
    pub fn partition(&mut self, host: &str, session: &str) -> Result<()> {
        self.store.update(&self.signing, |s| {
            let h = s.hosts.get_mut(host).ok_or("unknown_host")?;
            require(
                h.session.as_ref().is_some_and(|x| x.id == session),
                "stale_session",
            )?;
            let x = h.session.as_mut().ok_or("disconnected")?;
            x.connected = false;
            x.ready = false;
            Ok(())
        })
    }
    pub fn inventory(
        &mut self,
        host: &str,
        session: &str,
        inventory: Inventory,
        clock: Option<Clock>,
    ) -> Result<()> {
        self.store.update(&self.signing, |s| {
            let c = s.clock(clock)?;
            c.interval(inventory.observed_ms, inventory.expires_ms)?;
            require(
                inventory.capabilities.len() <= 16
                    && inventory.profiles.len() <= 32
                    && inventory.sequence > 0,
                "backpressure",
            )?;
            for p in &inventory.profiles {
                validate(&Value::String(p.clone()), "digest")?;
            }
            let h = Self::session(s, host, session)?;
            require(
                h.inventory.as_ref().is_none_or(|old| {
                    inventory.sequence > old.sequence && inventory.observed_ms >= old.observed_ms
                }),
                "stale_inventory",
            )?;
            h.inventory = Some(inventory);
            Ok(())
        })
    }
    /// Discovery only: no return value promises host admission.
    pub fn routes(&self, profile: &str, clock: Option<Clock>) -> Result<Vec<Identity>> {
        let mut s = self.store.state.clone();
        let c = s.clock(clock)?;
        Ok(s.hosts
            .values()
            .filter(|h| {
                !h.quarantined
                    && !h.revoked
                    && h.session.as_ref().is_some_and(|x| x.connected && x.ready)
                    && h.inventory.as_ref().is_some_and(|i| {
                        c.interval(i.observed_ms, i.expires_ms).is_ok()
                            && i.profiles.iter().any(|p| p == profile)
                            && i.capabilities.iter().any(|p| p == "general.execute")
                    })
            })
            .map(|h| h.enrollment.host.clone())
            .collect())
    }
    /// A local membership-authority request, not an ingress-supplied assertion.
    /// Delegation ceiling must equal the enrolled approved ceiling; requested plan
    /// can be narrower and is independently checked by the host broker.
    pub fn schedule(&mut self, route: Value, clock: Option<Clock>) -> Result<()> {
        validate(&route, "coordinator-route")?;
        let delegation = committed(&unhex(
            route["delegation_hex"].as_str().ok_or("schema_invalid")?,
        )?)?;
        validate(&delegation, "delegation")?;
        let coordinator = self.store.state.identity.clone();
        let key_ref = self.store.state.key_ref.clone();
        let h = self
            .store
            .state
            .hosts
            .get(route["host_ref"].as_str().ok_or("schema_invalid")?)
            .ok_or("unknown_host")?;
        let signed = self.signing.sign(
            DELEGATION_DOMAIN,
            &DelegatedRoute {
                session: h.session.as_ref().ok_or("disconnected")?.id.clone(),
                channel_binding: h.session.as_ref().ok_or("disconnected")?.binding.clone(),
                coordinator,
                broker: h.enrollment.broker.clone(),
                key_ref,
                route: route.clone(),
            },
        )?;
        self.store.update(&self.signing, |s| {
            let c = s.clock(clock)?;
            let id = route["child_operation"]
                .as_str()
                .ok_or("schema_invalid")?
                .to_string();
            require(!s.children.contains_key(&id), "owned_child")?;
            require(
                !s.sealed_parents
                    .contains(route["parent_operation"].as_str().ok_or("schema_invalid")?),
                "sealed_parent",
            )?;
            require(
                s.children
                    .values()
                    .filter(|c| c.state == ChildState::Queued)
                    .count()
                    < MAX_QUEUE,
                "backpressure",
            )?;
            let host = route["host_ref"].as_str().ok_or("schema_invalid")?;
            let h = s.hosts.get(host).ok_or("unknown_host")?;
            require(
                !h.quarantined
                    && !h.revoked
                    && h.session.as_ref().is_some_and(|x| x.connected && x.ready),
                "disconnected",
            )?;
            let inventory = h.inventory.as_ref().ok_or("stale_inventory")?;
            c.interval(inventory.observed_ms, inventory.expires_ms)?;
            require(
                inventory
                    .profiles
                    .iter()
                    .any(|p| delegation["ceiling"]["profile_digest"] == *p)
                    && inventory
                        .capabilities
                        .iter()
                        .any(|p| p == "general.execute"),
                "unsupported_capability",
            )?;
            require(
                route["coordinator_ref"] == s.identity.id
                    && delegation["issuer"] == s.identity.id
                    && route["membership_epoch"] == h.enrollment.membership_epoch
                    && delegation["membership_epoch"] == route["membership_epoch"]
                    && route["host_generation"] == h.enrollment.host.generation
                    && delegation["host_ref"] == route["host_ref"]
                    && delegation["host_generation"] == route["host_generation"]
                    && delegation["audience"] == h.enrollment.broker.id
                    && delegation["principal"] == h.enrollment.principal
                    && delegation["ceiling"] == h.enrollment.ceiling,
                "binding_mismatch",
            )?;
            require(
                delegation["child_operation"] == route["child_operation"]
                    && delegation["parent_operation"] == route["parent_operation"]
                    && delegation["plan_digest"] == route["plan_digest"]
                    && delegation["dependencies_digest"]
                        == digest("dependencies", &route["dependencies"])?,
                "binding_mismatch",
            )?;
            let start = delegation["not_before_ms"]
                .as_i64()
                .ok_or("schema_invalid")?;
            let expires = delegation["expires_ms"].as_i64().ok_or("schema_invalid")?;
            c.interval(start, expires)?;
            Self::dependencies(s, &route)?;
            let nonce = delegation["nonce"]
                .as_str()
                .ok_or("schema_invalid")?
                .to_string();
            require(s.nonces.insert(nonce.clone()), "replay")?;
            let h = s.hosts.get(host).ok_or("unknown_host")?;
            s.children.insert(
                id,
                Child {
                    host: h.enrollment.host.clone(),
                    broker: h.enrollment.broker.clone(),
                    parent: route["parent_operation"]
                        .as_str()
                        .ok_or("schema_invalid")?
                        .to_string(),
                    plan_digest: route["plan_digest"]
                        .as_str()
                        .ok_or("schema_invalid")?
                        .to_string(),
                    delegation: signed,
                    nonce,
                    expires_ms: expires,
                    state: ChildState::Queued,
                    cancelled: false,
                    revocation_requested: false,
                    revocation_ack: false,
                    terminal: None,
                },
            );
            Ok(())
        })
    }
    fn dependencies(s: &Snapshot, route: &Value) -> Result<()> {
        let mut owners = BTreeSet::new();
        for dependency in route["dependencies"].as_array().ok_or("schema_invalid")? {
            let id = dependency["owner"]["operation_id"]
                .as_str()
                .ok_or("schema_invalid")?;
            require(
                route["child_operation"] != id && owners.insert(canonical(&dependency["owner"])?),
                "binding_mismatch",
            )?;
            let child = s.children.get(id).ok_or("dependency_unsettled")?;
            let signed = child.terminal.as_ref().ok_or("dependency_unsettled")?;
            let h = s.hosts.get(&child.host.id).ok_or("unknown_host")?;
            let e: HostEvidence = signed.verify(EVIDENCE_DOMAIN, &h.enrollment.evidence_key)?;
            let t2 = committed(&e.t2)?;
            require(
                t2["owner"] == dependency["owner"]
                    && t2["outcome"] == "success"
                    && t2["terminal"] == true
                    && digest("settlement", &t2)? == dependency["required_settlement_digest"],
                "dependency_unsettled",
            )?;
        }
        Ok(())
    }
    /// Persist possible delivery BEFORE returning bytes to the worker. A lost
    /// response, failed send or crash never returns this child to a dispatch queue.
    pub fn dispatch(
        &mut self,
        host: &str,
        session: &str,
        clock: Option<Clock>,
    ) -> Result<Option<Signed>> {
        self.store.update(&self.signing, |s| {
            let clock = s.clock(clock)?;
            let h = Self::session(s, host, session)?;
            require(h.session.as_ref().is_some_and(|x| x.ready), "cursor_gap")?;
            let inventory = h.inventory.as_ref().ok_or("stale_inventory")?;
            clock.interval(inventory.observed_ms, inventory.expires_ms)?;
            let next = s.children.values_mut().find(|c| {
                c.host.id == host
                    && c.state == ChildState::Queued
                    && !c.cancelled
                    && !c.revocation_requested
                    && clock.now_ms + clock.skew_ms < c.expires_ms
            });
            if let Some(child) = next {
                child.state = ChildState::Uncertain;
                Ok(Some(child.delegation.clone()))
            } else {
                Ok(None)
            }
        })
    }
    pub fn control(&mut self, request: ControlRequest) -> Result<()> {
        validate(&Value::String(request.request_id.clone()), "id")?;
        self.store.update(&self.signing, |s| {
            let child = s.children.get_mut(&request.child).ok_or("unknown_child")?;
            let queue = s.controls.entry(child.host.id.clone()).or_default();
            if queue.contains(&request) {
                return Ok(());
            }
            require(
                queue.len() < MAX_CONTROL
                    && !queue.iter().any(|r| r.request_id == request.request_id),
                "backpressure",
            )?;
            match request.kind {
                ControlKind::Cancel => child.cancelled = true,
                ControlKind::Revoke => child.revocation_requested = true,
            }
            queue.push(request);
            Ok(())
        })
    }
    pub fn next_message(
        &mut self,
        host: &str,
        session: &str,
        clock: Option<Clock>,
    ) -> Result<Option<Message>> {
        Self::session(&mut self.store.state, host, session)?;
        if let Some(control) = self.pending_controls(host).first() {
            return Ok(Some(Message::Control(control.clone())));
        }
        self.dispatch(host, session, clock)
            .map(|d| d.map(Message::Delegation))
    }
    pub fn pending_controls(&self, host: &str) -> Vec<ControlRequest> {
        self.store
            .state
            .controls
            .get(host)
            .cloned()
            .unwrap_or_default()
    }
    pub fn control_ack(
        &mut self,
        host: &str,
        session: &str,
        request: &ControlRequest,
    ) -> Result<()> {
        self.store.update(&self.signing, |s| {
            Self::session(s, host, session)?;
            let q = s.controls.get_mut(host).ok_or("unknown_control")?;
            let index = q
                .iter()
                .position(|r| r == request)
                .ok_or("unknown_control")?;
            q.remove(index);
            if request.kind == ControlKind::Revoke {
                s.children
                    .get_mut(&request.child)
                    .ok_or("unknown_child")?
                    .revocation_ack = true;
            }
            Ok(())
        })
    }
    pub fn evidence(&mut self, host: &str, session: &str, signed: Signed) -> Result<u64> {
        self.store.update(&self.signing, |s| {
            Self::session(s, host, session)?;
            let h = s.hosts.get(host).ok_or("unknown_host")?;
            let (e, t2) = s.authenticated_evidence(h, &signed)?;
            if e.cursor <= h.cursor {
                require(h.evidence.get(&e.cursor) == Some(&signed), "replay")?;
                return Ok(h.cursor);
            }
            require(e.cursor == h.cursor + 1, "cursor_gap")?;
            let child = s.children.get_mut(&e.child).ok_or("unknown_child")?;
            require(child.state == ChildState::Uncertain, "binding_mismatch")?;
            // Even terminal unknown remains uncertainty in the parent. No success
            // is inferred from a timeout, cancellation ack or missing evidence.
            if t2["terminal"] == true && t2["outcome"] != "outcome_unknown" {
                child.state = ChildState::Terminal;
                child.terminal = Some(signed.clone());
            }
            let h = s.hosts.get_mut(host).ok_or("unknown_host")?;
            h.cursor = e.cursor;
            h.evidence.insert(e.cursor, signed);
            Ok(h.cursor)
        })
    }
    pub fn seal_parent(&mut self, parent: &str) -> Result<()> {
        self.store.update(&self.signing, |s| {
            require(
                s.children.values().any(|c| c.parent == parent),
                "unknown_parent",
            )?;
            s.sealed_parents.insert(parent.into());
            Ok(())
        })
    }
    pub fn parent(&self, parent: &str) -> Result<&'static str> {
        let children: Vec<_> = self
            .store
            .state
            .children
            .values()
            .filter(|c| c.parent == parent)
            .collect();
        require(!children.is_empty(), "unknown_parent")?;
        if children.iter().any(|c| c.state == ChildState::Uncertain) {
            Ok("outcome_unknown")
        } else if self.store.state.sealed_parents.contains(parent)
            && children.iter().all(|c| c.state == ChildState::Terminal)
        {
            Ok("terminal_host_evidence")
        } else {
            Ok("pending")
        }
    }
}
