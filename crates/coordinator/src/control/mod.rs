//! Canonical ControlAuthority core of the coordinator domain (ADR-0019 / S2).
//! Protected in-process APIs, not a public network protocol. No host execution,
//! offline lease issuance, provider callback, or presentation adapter is enabled.
pub(crate) mod auth;
mod management;
mod groups;
pub use groups::GroupDefinition;
pub mod configuration;
pub(crate) mod configuration_observation;
pub mod configuration_v2;
pub mod installed_profile;
mod local_session;
pub use local_session::{LocalAdmissionRequest, OwnerConnection};
mod online;
mod continuity;
pub(crate) mod continuity_index;
mod offline;
pub mod providers;
pub mod tailscale;
pub mod service;
pub mod public_views;
pub use online::PlanApproval;
pub(crate) mod model;
pub use crate::store::control::{ControlFloor, ControlInspection};

/// Native image capabilities reported by the executable. The installer negotiates the enabled subset.
pub const AUTHORITY_IMAGE_CAPABILITIES: &[&str] = &[
    "control-authority/2", "managed-files/1", "authority.access-projection/2", "configuration/3",
    "owner-connection/1", "owner-connection/2", "owner-connection/3", "owner-connection/4",
    "provider-verified-local-session/1", "permission-group/1", "authority-restore-intent/1",
    "session-continuity/1", "session-continuity/2", "session-continuity/3",
    crate::store::control::ARCHIVE_CAPABILITY, crate::store::control::REDUCTION_CAPABILITY,
];
use crate::store::control::ControlStore;
use auth::*;
pub use auth::{
    Actor, LocalPeer, LoginContext, LoginProof, NoExternalProviders, ProviderVerifier, Secret,
    Time, VerifiedLogin,
};
use climax_contracts::canonical::canonical;
use climax_host_channel::{Result, Signed, SigningKey, encode, hash, require};
use management::*;
pub use management::{Mutation, PrincipalKind};
use model::*;
pub use model::{
    ACTIONS, FILE_ACTIONS, ApplicationSession, HOST_ACK_DOMAIN, HOST_PROOF_DOMAIN, HostRecord, HostRegistration,
    Installation, Lifecycle, ManagementResult, Mode, PolicyUpdate, UPDATE_DOMAIN,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub struct ControlAuthority {
    store: ControlStore,
    signing: SigningKey,
    verifier: Box<dyn ProviderVerifier>,
    highwater: u64,
    pending_links: BTreeMap<String, (String, LoginProof)>,
    // Process-owned scheduling only, keyed by the complete durable metadata sequence.
    idle_expiry_cache: std::cell::Cell<Option<(u64, Option<u64>)>>,
    // Authenticated live v2 credential deadlines only; never serialized.
    idle_credential_expiries: BTreeSet<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    pub request_id: String,
    pub expected_revision: u64,
    pub application: String,
    pub application_session: String,
    pub session_generation: u64,
    pub frontend_expires_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HostApplication {
    pub schema: String,
    pub authority_id: String,
    pub authority_generation: u64,
    pub target: Value,
    pub revision: u64,
    pub digest: String,
    pub observed_ms: u64,
    pub expires_ms: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct RecoveryStatus {
    pub installation: Installation,
    pub observed: ControlFloor,
    pub protected: ControlFloor,
    pub reconciliation_required: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct ApplicationState {
    pub committed_revision: u64,
    pub applied_revision: Option<u64>,
    pub status: String,
    pub mode_available: bool,
}
impl ControlAuthority {
    /// Installer-only fresh root. Secrets are returned only to the local custodian.
    pub fn create(
        path: &Path,
        protection: &Path,
        peer: &LocalPeer,
        signing: SigningKey,
        verifier: Box<dyn ProviderVerifier>,
    ) -> Result<(Self, Secret)> {
        let authority = random_id()?;
        let recovery = Secret::generate()?;
        let state = State::new(
            authority.clone(),
            peer.uid,
            recovery.verifier("recovery", &authority),
            signing.public_key(),
        );
        let store = ControlStore::create(path, protection, state, &signing)?;
        Ok((
            Self {
                store,
                signing,
                verifier,
                highwater: 0,
                pending_links: BTreeMap::new(),
                idle_expiry_cache: std::cell::Cell::new(None),
                idle_credential_expiries: BTreeSet::new(),
            },
            recovery,
        ))
    }
    /// Installer custody is persisted before this unchanged native genesis.
    /// Explicit identity/recovery input is private local installation material,
    /// never an alternate principal or grant authority.
    #[allow(clippy::too_many_arguments)]
    pub fn create_prepared(path:&Path, protection:&Path, peer:&LocalPeer, signing:SigningKey,
        verifier:Box<dyn ProviderVerifier>, authority:&str, recovery:&Secret, expected_intent:&Value) -> Result<Self> {
        scalar(authority,"id")?;
        let state=State::new(authority.into(),peer.uid,recovery.verifier("recovery",authority),signing.public_key());
        let store=ControlStore::create_prepared(path,protection,state,&signing,expected_intent)?;
        let highwater=store.renewal_clock_floor(&signing)?;
        Ok(Self{store,signing,verifier,highwater,pending_links:BTreeMap::new(), idle_expiry_cache:std::cell::Cell::new(None), idle_credential_expiries:BTreeSet::new()})
    }
    /// Resume only the exact prepared local-owner ceremony and original native
    /// request IDs. The distinct saved claim makes response loss recoverable.
    #[allow(clippy::too_many_arguments)]
    pub fn setup_prepared(&mut self,peer:&LocalPeer,authority:&str,recovery:&Secret,
        intent:&str,claim:&Secret,display_name:&str,time:Time) -> Result<ManagementResult> {
        self.local(peer)?;
        require(self.store.state.installation.authority_id==authority
            && self.store.state.recovery_verifier==recovery.verifier("recovery",authority),"prepared_custody_mismatch")?;
        scalar(intent,"id")?;
        let (revision,begin)=prepared_setup_selection(&self.store.state,intent,claim,time)?;
        let finish=format!("{intent}-finish-{revision}");
        self.begin_setup_inner(peer,&begin,revision,None,Some(claim),time)?;
        self.finish_setup(peer,&finish,revision.checked_add(1).ok_or("conflict")?,&begin,claim,display_name,None,time)
    }
    pub fn open(
        path: &Path,
        protection: &Path,
        signing: SigningKey,
        verifier: Box<dyn ProviderVerifier>,
    ) -> Result<Self> {
        let store = ControlStore::open(path, protection, &signing, false)?;
        let highwater = store.renewal_clock_floor(&signing)?;
        Ok(Self {
            store,
            signing,
            verifier,
            highwater,
            pending_links: BTreeMap::new(),
            idle_expiry_cache: std::cell::Cell::new(None),
            idle_credential_expiries: BTreeSet::new(),
        })
    }
    /// Production caller supplies the protected installation activation explicitly.
    pub fn open_admitted(path: &Path, protection: &Path, signing: SigningKey,
        verifier: Box<dyn ProviderVerifier>, activation: &Path) -> Result<Self> {
        Self::open_admitted_mode(path, protection, signing, verifier, activation, false)
    }
    pub fn open_admitted_recovery(path: &Path, protection: &Path, signing: SigningKey,
        verifier: Box<dyn ProviderVerifier>, activation: &Path) -> Result<Self> {
        Self::open_admitted_mode(path, protection, signing, verifier, activation, true)
    }
    fn open_admitted_mode(path: &Path, protection: &Path, signing: SigningKey,
        verifier: Box<dyn ProviderVerifier>, activation: &Path, recovery: bool) -> Result<Self> {
        let store = ControlStore::open_admitted(path, protection, &signing, recovery, activation)?;
        let highwater = store.renewal_clock_floor(&signing)?;
        Ok(Self {store, signing, verifier, highwater, pending_links: BTreeMap::new(), idle_expiry_cache: std::cell::Cell::new(None), idle_credential_expiries: BTreeSet::new()})
    }
    pub fn inspect(path: &Path, protection: &Path, signing: &SigningKey) -> Result<ControlInspection> {
        ControlStore::inspect(path, protection, signing)
    }
    /// Inspect one original enrollment receipt under the signed source/floor
    /// lease. This path never opens a writer, renews a setup claim or returns
    /// a management receipt payload.
    #[allow(clippy::too_many_arguments)]
    pub fn prepared_registration_observed(path:&Path,protection:&Path,signing:&SigningKey,
        peer:&LocalPeer,authority:&str,recovery:&Secret,intent:&str,claim:&Secret,display_name:&str,
        principal:&str,review_revision:u64,review_sha:&str,time:Time)->Result<Value> {
        scalar(intent,"id")?;
        scalar(review_sha,"digest")?;
        let (inspection,result)=ControlStore::inspect_state(path,protection,signing,|state|{
            require(state.local_uid==peer.uid && state.installation.authority_id==authority
                && state.recovery_verifier==recovery.verifier("recovery",authority)
                && state.installation.initialized && !state.installation.maintenance && !state.installation.issuer_fenced
                && !state.recovery_open && review_revision<=state.installation.control_revision,"prepared_custody_mismatch")?;
            let (revision,begin)=prepared_setup_selection(state,intent,claim,time)?;
            let change=Self::body("finish_setup",&json!({"transaction":begin,
                "claim_verifier":claim.verifier(&format!("setup:{begin}"),authority),
                "display_name":display_name,"external":null}))?;
            let finish=state.prior_result(&format!("setup-local:{}",peer.uid),&format!("{intent}-finish-{revision}"),
                revision.checked_add(1).ok_or("conflict")?,&change)?.ok_or("prepared_owner_required")?;
            let actor=Actor{authentication:Authentication::Local{uid:peer.uid,authority:authority.into(),
                credential_generation:state.recovery_generation}};
            let current=authenticate(state,&actor,time)?;
            require(finish.object_ids.as_slice()==[principal] && current.principal==principal,"prepared_owner_required")?;
            let id=format!("{intent}-h-{review_revision}-{review_sha}-r");
            let original=service::management_receipt(state,&actor,&id,time)?;
            Ok(json!({"revision":original["revision"],"registered":!original.get("result").ok_or("schema_invalid")?.is_null()}))
        })?;
        let report=inspection.report();
        require(report["floor"]==report["protected_floor"] && report["restoration"]["intent"].is_null(),
            "snapshot_inconclusive")?;
        inspection.check()?;
        Ok(result)
    }
    pub fn finish_committed_floor(&mut self, peer: &LocalPeer, recovery: &Secret,
        previous: &ControlFloor, selected: &ControlFloor, time: Time) -> Result<ControlFloor> {
        self.store.finish_committed_floor(peer, recovery, &self.signing, previous, selected, time)?;
        Ok(self.store.floor())
    }
    pub fn recovery_status(
        path: &Path,
        protection: &Path,
        peer: &LocalPeer,
        signing: &SigningKey,
    ) -> Result<RecoveryStatus> {
        let (held, installation) = ControlStore::inspect_state(path, protection, signing, |s| {
            require(peer.uid == s.local_uid, "authentication")?;
            Ok(s.installation.clone())
        })?;
        let floor = |name: &str| serde_json::from_value::<ControlFloor>(held.report()[name].clone())
            .map_err(|_| "recovery_required");
        let observed = floor("floor")?;
        let protected = floor("protected_floor")?;
        held.check()?;
        Ok(RecoveryStatus {
            installation,
            reconciliation_required: observed != protected,
            observed,
            protected,
        })
    }
    pub fn floor(&self) -> ControlFloor {
        self.store.floor()
    }
    fn observe_time(&mut self, time: Time) -> Result<()> {
        self.store.healthy()?;
        self.observe_checked_time(time)
    }
    fn observe_checked_time(&mut self, time: Time) -> Result<()> {
        require(
            time.now_ms >= self.highwater
                && time.now_ms >= self.store.state.last_now_ms
                && time.uncertainty_ms <= 60_000
                && time.now_ms >= time.uncertainty_ms
                && time
                    .now_ms
                    .checked_add(time.uncertainty_ms)
                    .is_some_and(|n| n <= 9_007_199_254_740_991),
            "untrusted_time",
        )?;
        self.highwater = time.now_ms;
        Ok(())
    }
    /// One synchronous diagnostic scope. Mutable owner/floor/activation checks
    /// are fresh; package custody has independent absolute watch/sweep coverage.
    /// A real expiry commit still enters the original full write admission.
    fn observe_readonly_time(&mut self, time: Time) -> Result<()> {
        self.store.healthy_observation()?;
        self.observe_checked_time(time)?;
        self.persist_observed_expiry(time)
    }
    // The host idle boundary authenticates its peer after the protected clock
    // observation, but before entering this potentially durable transition.
    fn persist_observed_expiry(&mut self, time: Time) -> Result<()> {
        self.persist_idle_expiry(time)?;
        if self.store.configuration_observations.local_expiry.into_iter()
            .chain(self.store.configuration_observations.configuration_expiry).any(|expiry|expiry<=time.now_ms) {
            let mut next=self.store.state.clone();next.last_now_ms=time.now_ms;
            self.store.commit_recovery_metadata(next,&self.signing)?;
        }
        Ok(())
    }
    /// Canonical owner only: full fallback coverage and watcher invalidation.
    pub fn check_observation_custody(&self) -> Result<()> { self.store.check_observation_custody() }
    pub fn observation_custody_paths(&self) -> Vec<std::path::PathBuf> { self.store.observation_custody_paths() }
    fn time(&mut self, time: Time) -> Result<()> {
        self.observe_time(time)?;
        // Remember an observed local-credential expiry across restart. This is
        // clock-floor metadata, not a policy mutation or an implicit renewal.
        let state = &self.store.state;
        if state.sessions.values().any(|s| s.local_admission.is_some() && s.expires_ms > state.last_now_ms && s.expires_ms <= time.now_ms)
            || state.local_admissions.values().any(|a| a.request.lifetime().is_ok_and(|v| matches!(v, climax_contracts::validity::Validity::ExpiresAt {expires_ms} if expires_ms > state.last_now_ms && expires_ms <= time.now_ms))) {
            let mut next = state.clone(); next.last_now_ms = time.now_ms;
            self.store.commit(next, &self.signing)?;
        }
        Ok(())
    }
    fn local(&self, peer: &LocalPeer) -> Result<()> {
        self.store.healthy()?;
        require(peer.uid == self.store.state.local_uid, "authentication")
    }
    /// One synchronous local Inspect, borrowing this canonical owner throughout.
    /// Header validation stays after trusted time/expiry processing and before
    /// peer authentication. Neither callback can retain a borrowed admission;
    /// every subsequent request starts again at the full time() fence.
    fn with_local_inspection<T>(
        &mut self,
        peer: &LocalPeer,
        time: Time,
        validate_header: impl FnOnce() -> Result<()>,
        inspect: impl FnOnce(&mut Self, &Actor, Time) -> Result<T>,
    ) -> Result<T> {
        self.time(time)?;
        validate_header()?;
        require(peer.uid == self.store.state.local_uid, "authentication")?;
        let actor = Actor {
            authentication: Authentication::Local {
                uid: peer.uid,
                authority: self.store.state.installation.authority_id.clone(),
                credential_generation: self.store.state.recovery_generation,
            },
        };
        let result = inspect(self, &actor, Time { uncertainty_ms: 0, ..time })?;
        // Projection is not permission to release success after custody changes.
        // This remains full admission, not the watch/sweep observation contract.
        self.store.healthy()?;
        Ok(result)
    }
    fn body<T: Serialize>(kind: &str, body: &T) -> Result<String> {
        Ok(hash(&canonical(
            &json!({"schema":"climax.management-request/1","kind":kind,"body":body}),
        )?))
    }
    fn prior(
        &self,
        actor: &str,
        id: &str,
        expected: u64,
        digest: &str,
    ) -> Result<Option<ManagementResult>> {
        self.store.state.prior_result(actor, id, expected, digest)
    }

    fn candidate(&self, time: Time) -> Result<State> {
        let mut s = self.store.state.clone();
        s.installation.control_revision = s
            .installation
            .control_revision
            .checked_add(1)
            .ok_or("backpressure")?;
        s.last_now_ms = time.now_ms;
        Ok(s)
    }
    fn commit(
        &mut self,
        s: State,
        actor: &str,
        id: &str,
        expected: u64,
        digest: &str,
        objects: Vec<String>,
    ) -> Result<ManagementResult> {
        self.commit_mode(s, actor, id, expected, digest, objects, false, false)
    }
    #[allow(clippy::too_many_arguments)]
    fn commit_mode(&mut self, mut s: State, actor: &str, id: &str, expected: u64,
        digest: &str, objects: Vec<String>, recovery: bool, reduction: bool) -> Result<ManagementResult> {
        let r = ManagementResult {
            schema: "climax.management-result/1".into(),
            actor: actor.into(),
            request_id: id.into(),
            change_digest: digest.into(),
            expected_revision: expected,
            committed_revision: s.installation.control_revision,
            object_ids: objects,
        };
        require(
            s.results
                .insert(State::result_key(actor, id), r.clone())
                .is_none(),
            "request_conflict",
        )?;
        s.publish(&self.signing, r.object_ids.iter().cloned().collect())?;
        if recovery { self.store.commit_recovery(s, &self.signing)?; }
        else if reduction { self.store.commit_reduction(s, &self.signing)?; }
        else { self.store.commit(s, &self.signing)?; }
        Ok(r)
    }
    fn exit_maintenance(&mut self, peer: &LocalPeer, id: &str, expected: u64,
        entered_by: &str, entry_id: &str, time: Time) -> Result<ManagementResult> {
        self.local(peer)?;
        let state = &self.store.state;
        require(state.installation.initialized && !state.recovery_open && !state.installation.issuer_fenced,
            "maintenance")?;
        let principal = auth::local_principal(state, peer.uid)?;
        require(state.owner(&principal), "permission_denied")?;
        let digest = Self::body("exit_maintenance", &(entered_by, entry_id))?;
        if let Some(original) = self.prior(&principal, id, expected, &digest)? {
            return Ok(original);
        }
        require(state.installation.maintenance, "maintenance")?;
        let reason = state.recovery_reason.clone().ok_or("maintenance")?;
        let entry = state.results.get(&State::result_key(entered_by, entry_id)).ok_or("maintenance_receipt")?;
        require(entry.committed_revision == expected && entry.actor == entered_by && entry.request_id == entry_id
            && entry.change_digest == Self::body("mutation", &Mutation::EnterMaintenance { reason })?,
            "maintenance_receipt")?;
        let mut next = self.candidate(time)?;
        next.installation.maintenance = false;
        next.recovery_reason = None;
        last_path_guard(&next, time)?;
        self.commit(next, &principal, id, expected, &digest, vec![])
    }

    pub fn local_actor(&self, peer: &LocalPeer) -> Result<Actor> {
        self.local(peer)?;
        Ok(Actor {
            authentication: Authentication::Local {
                uid: peer.uid,
                authority: self.store.state.installation.authority_id.clone(),
                credential_generation: self.store.state.recovery_generation,
            },
        })
    }
    pub fn session_actor(
        &mut self,
        handle: &Secret,
        application: &str,
        application_session: &str,
        generation: u64,
        time: Time,
    ) -> Result<Actor> {
        self.time(time)?;
        let actor = Actor {
            authentication: Authentication::Session {
                verifier: handle.verifier("session", &self.store.state.installation.authority_id),
                application: application.into(),
                application_session: application_session.into(),
                generation,
            },
        };
        authenticate(&self.store.state, &actor, time)?;
        Ok(actor)
    }
    pub fn inspect_installation(&mut self, actor: &Actor, time: Time) -> Result<Installation> {
        self.time(time)?;
        authenticate(&self.store.state, actor, time)?;
        Ok(self.store.state.installation.clone())
    }
    pub fn inspect_self(&mut self, actor: &Actor, time: Time) -> Result<Value> {
        self.time(time)?;
        let a = authenticate(&self.store.state, actor, time)?;
        let s = &self.store.state;
        let m = s.eligible(&a.principal)?;
        Ok(
            json!({"principal":m.principal,"membership":m.membership,"access":s.access.iter().filter(|(id,b)|b["subject"] == s.subject(&a.principal) && !s.revoked_access.contains(*id) && !s.revalidation_required.contains(*id)).map(|(_,b)|b).collect::<Vec<_>>(),"execution_entitlements":s.entitlements.values().filter(|e|!e.revoked && e.contract["subject"] == s.subject(&a.principal)).map(|e|&e.contract).collect::<Vec<_>>()}),
        )
    }
    pub fn list_principals(&mut self, actor: &Actor, time: Time) -> Result<Vec<Value>> {
        self.time(time)?;
        authenticate(&self.store.state, actor, time)?.require(&self.store.state, "users.manage")?;
        Ok(self
            .store
            .state
            .members
            .values()
            .map(|m| json!({"principal":m.principal,"membership":m.membership}))
            .collect())
    }
    /// Returns status alongside immutable bindings, including retained revoked records.
    pub fn inspect_access(
        &mut self,
        actor: &Actor,
        principal: &str,
        time: Time,
    ) -> Result<Vec<Value>> {
        self.time(time)?;
        let a = authenticate(&self.store.state, actor, time)?;
        if a.principal != principal {
            a.require(&self.store.state, "access.assign")?;
        }
        Ok(self
            .store
            .state
            .access
            .iter()
            .filter(|(_, b)| b["subject"] == self.store.state.subject(principal))
            .map(|(id, b)| json!({"binding":b,"revoked":self.store.state.revoked_access.contains(id),"requires_revalidation":self.store.state.revalidation_required.contains(id)}))
            .collect())
    }
    pub fn manage(
        &mut self,
        actor: &Actor,
        request_id: &str,
        expected_revision: u64,
        mutation: Mutation,
        time: Time,
    ) -> Result<ManagementResult> {
        self.time(time)?;
        let a = authenticate(&self.store.state, actor, time)?;
        if matches!(&mutation, Mutation::EnableSessionContinuity | Mutation::EnableIndexedSessionContinuity | Mutation::AdmitLocalApplication { .. } | Mutation::RevokeLocalApplication { .. } | Mutation::Configure { .. } | Mutation::ConfigurationApplied { .. } | Mutation::AuthorizeConnection { .. } | Mutation::AuthorizeProfile { .. }) {
            require_local_operator(&self.store.state,actor,&a)?;
        }
        if self.local_session_record(actor).is_some() && !self.dedicated_tunnel_session(actor) {
            require(matches!(&mutation, Mutation::RevokeSession { verifier } if matches!(&actor.authentication, Authentication::Session { verifier: own, .. } if own == verifier)), "permission_denied")?;
        }
        if self.dedicated_tunnel_session(actor) {
            // Remote management requires an explicit installation-wide admission
            // as well as the ordinary action/delegation checks below.
            self.local_resource(actor, &json!({"kind":"installation","authority_id":self.store.state.installation.authority_id}), time)?;
        }
        let self_link =
            matches!(&mutation,Mutation::LinkLogin{principal,..} if principal == &a.principal);
        let self_session = matches!(&mutation,Mutation::RevokeSession{verifier} if self.store.state.sessions.get(verifier).is_some_and(|s|s.principal_id==a.principal));
        if !self_link && !self_session {
            a.require(&self.store.state, mutation.action())?;
        }
        authorize(&self.store.state, &a, &mutation)?;
        let digest = Self::body("mutation", &mutation)?;
        if let Some(r) = self.prior(&a.principal, request_id, expected_revision, &digest)? {
            return Ok(r);
        }
        let mut s = self.candidate(time)?;
        let objects = apply(&mut s, &a, &mutation, self.verifier.as_ref(), time)?;
        last_path_guard(&s, time)?;
        let reduction = mutation.reduces_authority(&self.store.state, &s);
        self.commit_mode(s, &a.principal, request_id, expected_revision, &digest,
            objects, false, reduction)
    }
    pub fn logout(
        &mut self,
        actor: &Actor,
        request_id: &str,
        expected_revision: u64,
        time: Time,
    ) -> Result<ManagementResult> {
        let Authentication::Session { verifier, .. } = &actor.authentication else {
            return Err("application_session_required");
        };
        self.manage(
            actor,
            request_id,
            expected_revision,
            Mutation::RevokeSession {
                verifier: verifier.clone(),
            },
            time,
        )
    }
    pub fn selected_policy(&mut self, actor: &Actor, time: Time) -> Result<(Value, String)> {
        self.time(time)?;
        authenticate(&self.store.state, actor, time)?
            .require(&self.store.state, "policy.manage")?;
        let value = self.store.state.policy();
        let digest = hash(&canonical(&value)?);
        Ok((value, digest))
    }
    pub fn begin_setup(
        &mut self,
        peer: &LocalPeer,
        request_id: &str,
        expected_revision: u64,
        profile: Option<Value>,
        time: Time,
    ) -> Result<(ManagementResult, Option<Secret>)> {
        self.begin_setup_inner(peer,request_id,expected_revision,profile,None,time)
    }
    #[allow(clippy::too_many_arguments)]
    fn begin_setup_inner(&mut self,peer:&LocalPeer,request_id:&str,expected_revision:u64,
        profile:Option<Value>,prepared:Option<&Secret>,time:Time) -> Result<(ManagementResult,Option<Secret>)> {
        self.time(time)?;
        self.local(peer)?;
        let actor = format!("setup-local:{}", peer.uid);
        let digest = if let Some(claim)=prepared {
            Self::body("begin_setup_prepared",&json!({"profile":profile,
                "claim_verifier":claim.verifier(&format!("setup:{request_id}"),&self.store.state.installation.authority_id)}))?
        }else{Self::body("begin_setup", &profile)?};
        if let Some(r) = self.prior(&actor, request_id, expected_revision, &digest)? {
            return Ok((r, None));
        }
        require(
            !self.store.state.installation.initialized
                && !self.store.state.installation.maintenance,
            "bootstrap_closed",
        )?;
        if let Some(p) = &profile {
            native(p, "provider-profile")?;
            require(
                p["provenance"] == "local_bootstrap"
                    && p["generation"] == "1"
                    && p["mechanism"] != "native_local",
                "authentication",
            )?;
            self.verifier.validate_profile(p)?;
        }
        let secret = if let Some(value)=prepared {Secret::from_bytes(*value.expose())}else{Secret::generate()?};
        let mut s = self.candidate(time)?;
        let issued = time.now_ms - time.uncertainty_ms;
        let expires = issued.checked_add(300_000).ok_or("expired")?;
        s.setups.insert(
            request_id.into(),
            Setup {
                verifier: secret
                    .verifier(&format!("setup:{request_id}"), &s.installation.authority_id),
                transaction: request_id.into(),
                issued_ms: issued,
                expires_ms: expires,
                profile,
                consumed: false,
            },
        );
        let r = self.commit(
            s,
            &actor,
            request_id,
            expected_revision,
            &digest,
            vec![request_id.into()],
        )?;
        Ok((r, Some(secret)))
    }
    fn setup(&self, transaction: &str, claim: &Secret, time: Time) -> Result<&Setup> {
        require(
            !self.store.state.installation.initialized,
            "bootstrap_closed",
        )?;
        let s = self
            .store
            .state
            .setups
            .get(transaction)
            .ok_or("authentication")?;
        require(
            !s.consumed
                && s.verifier
                    == claim.verifier(
                        &format!("setup:{transaction}"),
                        &self.store.state.installation.authority_id,
                    ),
            "authentication",
        )?;
        time.interval(s.issued_ms, s.expires_ms)?;
        Ok(s)
    }
    pub fn prove_bootstrap_login(
        &mut self,
        peer: &LocalPeer,
        transaction: &str,
        claim: &Secret,
        evidence: &[u8],
        context: &LoginContext,
        time: Time,
    ) -> Result<LoginProof> {
        self.time(time)?;
        self.local(peer)?;
        let profile = self
            .setup(transaction, claim, time)?
            .profile
            .as_ref()
            .ok_or("authentication")?;
        prove(
            &self.store.state,
            profile,
            self.verifier.as_ref(),
            evidence,
            context,
            time,
        )
    }
    // Keep independent local custody proofs explicit at this non-wire API boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_setup(
        &mut self,
        peer: &LocalPeer,
        request_id: &str,
        expected_revision: u64,
        transaction: &str,
        claim: &Secret,
        display_name: &str,
        external: Option<LoginProof>,
        time: Time,
    ) -> Result<ManagementResult> {
        self.time(time)?;
        self.local(peer)?;
        let actor = format!("setup-local:{}", peer.uid);
        let digest = Self::body(
            "finish_setup",
            &json!({"transaction":transaction,"claim_verifier":claim.verifier(&format!("setup:{transaction}"),&self.store.state.installation.authority_id),"display_name":display_name,"external":external}),
        )?;
        if let Some(r) = self.prior(&actor, request_id, expected_revision, &digest)? {
            return Ok(r);
        }
        let setup = self.setup(transaction, claim, time)?.clone();
        let mut s = self.candidate(time)?;
        s.installation.initialized = true;
        let owner = create_member(&mut s, PrincipalKind::Human, display_name)?;
        add_owner(&mut s, &owner)?;
        let account = local_account(&s, peer.uid);
        add_link(
            &mut s,
            &owner,
            account,
            vec![],
            &hash(b"protected-local-peer"),
            &digest,
        )?;
        if let Some(proof) = external {
            require(
                proof.authority == s.installation.authority_id
                    && proof.authority_generation == s.installation.authority_generation
                    && setup.profile.as_ref() == Some(&proof.profile),
                "authentication",
            )?;
            time.interval(proof.issued_ms, proof.expires_ms)?;
            let id = string(&proof.profile["id"])?.to_owned();
            s.profiles.insert(
                id.clone(),
                Profile {
                    contract: proof.profile.clone(),
                    retired: false,
                    successor: None,
                    changed_revision: s.installation.control_revision,
                    overlap_expires_ms: None,
                },
            );
            add_link(
                &mut s,
                &owner,
                proof.account,
                vec![id],
                &proof.context.context_digest,
                &digest,
            )?;
            s.used_proofs.insert(proof.nonce);
        } else {
            require(setup.profile.is_none(), "external_owner_proof_required")?;
        }
        for c in s.setups.values_mut() {
            c.consumed = true;
        }
        self.commit(
            s,
            &actor,
            request_id,
            expected_revision,
            &digest,
            vec![owner],
        )
    }
    pub fn prove_login(
        &mut self,
        profile: &str,
        evidence: &[u8],
        context: &LoginContext,
        time: Time,
    ) -> Result<LoginProof> {
        self.time(time)?;
        let s = &self.store.state;
        require(
            s.installation.initialized
                && !s.installation.maintenance
                && !s.installation.issuer_fenced,
            "maintenance",
        )?;
        let p = s.profiles.get(profile).ok_or("authentication")?;
        require(!p.retired, "authentication")?;
        let mut proof = prove(
            s,
            &p.contract,
            self.verifier.as_ref(),
            evidence,
            context,
            time,
        )?;
        proof.expires_ms = p.valid_until(proof.issued_ms, proof.expires_ms, time)?;
        Ok(proof)
    }
    pub fn issue_session(
        &mut self,
        proof: LoginProof,
        request: SessionRequest,
        time: Time,
    ) -> Result<(ManagementResult, Option<Secret>)> {
        self.time(time)?;
        let s = &self.store.state;
        require(
            !s.installation.maintenance && !s.installation.issuer_fenced,
            "maintenance",
        )?;
        let (link_id, link) = s
            .links
            .iter()
            .find(|(_, l)| {
                l["account"] == proof.account
                    && l["status"] == "active"
                    && contains(
                        &l["profile_ids"],
                        proof.profile["id"].as_str().unwrap_or(""),
                    )
            })
            .ok_or("not_admitted")?;
        let principal = string(&link["subject"]["principal_id"])?.to_owned();
        s.eligible(&principal)?;
        let digest = Self::body(
            "session",
            &json!({"request":request,"profile":proof.profile,"account":proof.account,"context":proof.context,"issued_ms":proof.issued_ms,"expires_ms":proof.expires_ms,"ceiling":proof.ceiling}),
        )?;
        let prior = self.prior(
            &principal,
            &request.request_id,
            request.expected_revision,
            &digest,
        )?;
        let mut check = s.clone();
        if prior.is_some() {
            check.used_proofs.remove(&proof.nonce);
        }
        proof.validate(&check, time)?;
        if let Some(r) = prior {
            return Ok((r, None));
        }
        require(
            request.application == proof.context.frontend
                && request.session_generation > 0
                && link["context_digest"] == proof.context.context_digest,
            "authentication",
        )?;
        scalar(&request.application_session, "id")?;
        let app_generation = *s
            .applications
            .get(&request.application)
            .ok_or("authentication")?;
        let expires = proof.expires_ms.min(request.frontend_expires_ms);
        time.interval(proof.issued_ms, expires)?;
        let secret = Secret::generate()?;
        let verifier = secret.verifier("session", &s.installation.authority_id);
        let m = s.eligible(&principal)?;
        let session = ApplicationSession {
            schema: "climax.application-session/1".into(),
            verifier: verifier.clone(),
            authority_id: s.installation.authority_id.clone(),
            authority_generation: s.installation.authority_generation,
            principal_id: principal.clone(),
            principal_generation: string(&m.principal["generation"])?.into(),
            membership_revision: string(&m.membership["revision"])?.into(),
            link_id: link_id.clone(),
            link_generation: string(&link["generation"])?.into(),
            profile_id: string(&proof.profile["id"])?.into(),
            profile_generation: string(&proof.profile["generation"])?.into(),
            application: request.application.clone(),
            application_generation: app_generation,
            application_session: request.application_session.clone(),
            session_generation: request.session_generation,
            ceiling: proof.ceiling,
            issued_ms: proof.issued_ms,
            expires_ms: expires,
            provider_expires_ms: Some(proof.expires_ms),
            local_admission: None,
            creation_revision: s.installation.control_revision + 1,
            revocation_revision: None,
        };
        let mut next = self.candidate(time)?;
        for old in next.sessions.values_mut().filter(|s| {
            s.application == request.application
                && s.application_session == request.application_session
        }) {
            require(
                old.session_generation < request.session_generation,
                "stale_generation",
            )?;
            old.revocation_revision
                .get_or_insert(next.installation.control_revision);
        }
        next.sessions.insert(verifier.clone(), session);
        require(next.used_proofs.insert(proof.nonce), "replay")?;
        let result = self.commit(
            next,
            &principal,
            &request.request_id,
            request.expected_revision,
            &digest,
            vec![verifier],
        )?;
        Ok((result, Some(secret)))
    }
    pub fn pending_updates(&mut self, actor: &Actor, time: Time) -> Result<Vec<Signed>> {
        self.time(time)?;
        authenticate(&self.store.state, actor, time)?
            .require(&self.store.state, "policy.manage")?;
        Ok(self
            .store
            .state
            .outbox
            .values()
            .filter(|p| !p.applied)
            .map(|p| p.signed.clone())
            .collect())
    }
    /// Exact update for one relationship, including a retained revocation notice.
    pub fn pending_update(
        &mut self,
        actor: &Actor,
        host: &str,
        time: Time,
    ) -> Result<Option<Signed>> {
        self.time(time)?;
        authenticate(&self.store.state, actor, time)?
            .require(&self.store.state, "policy.manage")?;
        let h = self.store.state.hosts.get(host).ok_or("unknown_host")?;
        Ok(h.revocation_update.clone().or_else(|| {
            self.store
                .state
                .outbox
                .get(&publication_key(
                    self.store.state.installation.control_revision,
                    host,
                ))
                .map(|p| p.signed.clone())
        }))
    }
    pub fn list_hosts(&mut self, actor: &Actor, time: Time) -> Result<Vec<HostRecord>> {
        self.time(time)?;
        authenticate(&self.store.state, actor, time)?.require(&self.store.state, "hosts.enroll")?;
        Ok(self.store.state.hosts.values().cloned().collect())
    }
    pub fn inspect_application(
        &mut self,
        actor: &Actor,
        host: &str,
        time: Time,
    ) -> Result<ApplicationState> {
        self.time(time)?;
        authenticate(&self.store.state, actor, time)?
            .require(&self.store.state, "policy.manage")?;
        let h = self.store.state.hosts.get(host).ok_or("unknown_host")?;
        if let Some(signed) = &h.revocation_update {
            let update: PolicyUpdate =
                signed.verify(UPDATE_DOMAIN, &self.store.state.installation.signing_key)?;
            return Ok(ApplicationState {
                committed_revision: self.store.state.installation.control_revision,
                applied_revision: h.applied_revision,
                status: if h.applied_revision == Some(update.control_revision)
                    && h.applied_digest.as_ref() == Some(&hash(&signed.payload))
                    && h.accepted_generation == Some(update.authority_generation)
                    && update.authority_generation
                        == self.store.state.installation.authority_generation
                {
                    "revocation_applied"
                } else {
                    "revocation_pending"
                }
                .into(),
                mode_available: false,
            });
        }
        let applied = h.applied_revision == Some(self.store.state.installation.control_revision)
            && h.accepted_generation == Some(self.store.state.installation.authority_generation);
        Ok(ApplicationState {
            committed_revision: self.store.state.installation.control_revision,
            applied_revision: h.applied_revision,
            status: if applied { "applied" } else { "pending" }.into(),
            mode_available: false,
        })
    }
    /// Signed host observation is application metadata, not physical execution.
    pub fn acknowledge(&mut self, host: &str, signed: &Signed, time: Time) -> Result<()> {
        self.time(time)?;
        let s = &self.store.state;
        require(
            !s.installation.maintenance && !s.installation.issuer_fenced,
            "maintenance",
        )?;
        let h = s.hosts.get(host).ok_or("unknown_host")?;
        let a: HostApplication = signed.verify(HOST_ACK_DOMAIN, &h.registration.evidence_key)?;
        require(
            a.schema == "climax.host-application/1"
                && a.authority_id == s.installation.authority_id
                && a.authority_generation == s.installation.authority_generation
                && a.target == h.registration.enrollment["target"]
                && a.expires_ms.saturating_sub(a.observed_ms) <= 60_000,
            "binding_mismatch",
        )?;
        time.interval(a.observed_ms, a.expires_ms)?;
        // Authenticate the current notice before the duplicate fast path: a
        // new generation label cannot reconcile an old notice's revision/digest.
        if h.revoked {
            let signed = h.revocation_update.as_ref().ok_or("unknown_publication")?;
            let update: PolicyUpdate = signed.verify(UPDATE_DOMAIN, &s.installation.signing_key)?;
            require(
                update.control_revision == a.revision
                    && update.authority_generation == a.authority_generation
                    && hash(&signed.payload) == a.digest,
                "publication_conflict",
            )?;
        }
        if h.applied_revision == Some(a.revision) {
            return require(
                h.applied_digest.as_ref() == Some(&a.digest)
                    && h.accepted_generation == Some(a.authority_generation),
                "publication_conflict",
            );
        }
        require(
            h.applied_revision.is_none_or(|r| a.revision > r),
            "stale_revision",
        )?;
        let mut next = s.clone();
        if !h.revoked {
            let p = next
                .outbox
                .get_mut(&publication_key(a.revision, host))
                .ok_or("unknown_publication")?;
            require(p.digest == a.digest, "publication_conflict")?;
            p.applied = true;
        }
        // Only the latest complete replacement occupies live delivery capacity.
        next.outbox.retain(|_, p| {
            p.update.host["host_ref"] != host || p.update.control_revision >= a.revision
        });
        let h = next.hosts.get_mut(host).unwrap();
        h.applied_revision = Some(a.revision);
        h.applied_digest = Some(a.digest);
        h.accepted_generation = Some(a.authority_generation);
        h.last_application_observed_ms = Some(time.now_ms);
        next.last_now_ms = time.now_ms;
        self.store.commit(next, &self.signing)
    }
    pub fn backup(&self, peer: &LocalPeer, destination: &Path, backup_key: &Secret) -> Result<()> {
        self.local(peer)?;
        self.store.backup(destination, backup_key)
    }
    /// The local custodian supplies the replacement before consuming recovery.
    // Keep independent local custody proofs explicit at this non-wire API boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn recover(
        path: &Path,
        protection: &Path,
        peer: &LocalPeer,
        old_secret: &Secret,
        replacement: &Secret,
        signing: SigningKey,
        verifier: Box<dyn ProviderVerifier>,
        request_id: &str,
        expected_revision: u64,
        reason: &str,
        old_issuer_fence_digest: &str,
        time: Time,
    ) -> Result<(Self, ManagementResult)> {
        let store = ControlStore::open(path, protection, &signing, true)?;
        let highwater = store.renewal_clock_floor(&signing)?;
        let mut authority = Self {
            store,
            signing,
            verifier,
            highwater,
            pending_links: BTreeMap::new(),
            idle_expiry_cache: std::cell::Cell::new(None),
            idle_credential_expiries: BTreeSet::new(),
        };
        let result = authority.begin_recovery(
            peer,
            old_secret,
            replacement,
            request_id,
            expected_revision,
            reason,
            old_issuer_fence_digest,
            time,
        )?;
        Ok((authority, result))
    }
    // Keep independent local custody proofs explicit at this non-wire API boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_recovery(
        &mut self,
        peer: &LocalPeer,
        old: &Secret,
        replacement: &Secret,
        request_id: &str,
        expected: u64,
        reason: &str,
        fence: &str,
        time: Time,
    ) -> Result<ManagementResult> {
        self.local(peer)?;
        // Recovery records this observation in its own fenced commit; do not
        // attempt an unrelated active-mode clock-floor write first.
        self.observe_time(time)?;
        scalar(fence, "digest")?;
        require(!reason.is_empty() && reason.len() <= 1024, "schema_invalid")?;
        let s = &self.store.state;
        let old_hash = old.verifier("recovery", &s.installation.authority_id);
        let new_hash = replacement.verifier("recovery", &s.installation.authority_id);
        let actor = format!("recovery-local:{}", peer.uid);
        let digest = Self::body(
            "recover",
            &json!({"old":old_hash,"replacement":new_hash,"reason":reason,"old_issuer_fence_digest":fence}),
        )?;
        require(
            old_hash == s.recovery_verifier || new_hash == s.recovery_verifier,
            "authentication",
        )?;
        if let Some(r) = self.prior(&actor, request_id, expected, &digest)? {
            return Ok(r);
        }
        require(
            old_hash == s.recovery_verifier && new_hash != old_hash,
            "authentication",
        )?;
        let retained_owner = s
            .links
            .values()
            .find(|link| link["account"] == local_account(s, peer.uid))
            .and_then(|link| link["subject"]["principal_id"].as_str())
            .filter(|id| {
                s.members.get(*id).is_some_and(|m| {
                    m.principal["status"] != "retired" && m.membership["status"] != "retired"
                })
            })
            .map(str::to_owned);
        let mut next = self.candidate(time)?;
        next.installation.initialized = true;
        next.installation.maintenance = true;
        next.installation.issuer_fenced = true;
        next.installation.authority_generation += 1;
        next.recovery_open = true;
        next.recovery_verifier = new_hash;
        next.recovery_generation += 1;
        next.recovery_reason = Some(format!("{reason}; old issuer fence={fence}"));
        next.revoke_sessions(None, None, None);
        for link in next.links.values_mut() {
            link["status"] = json!("revoked");
            link["generation"] = json!((number(&link["generation"])? + 1).to_string());
        }
        for setup in next.setups.values_mut() {
            setup.consumed = true;
        }
        next.revalidation_required.extend(
            next.access
                .keys()
                .filter(|id| !next.revoked_access.contains(*id))
                .cloned(),
        );
        for e in next.entitlements.values_mut() {
            e.revoked = true;
        }
        for h in next.hosts.values_mut() {
            h.last_application_observed_ms = None;
            h.accepted_generation = None;
        }
        // Recovery rotates credentials, not the identity of a retained local person.
        // A retired principal remains a tombstone and needs a new identity.
        let owner = if let Some(owner) = retained_owner {
            let m = next.members.get_mut(&owner).unwrap();
            m.principal["status"] = json!("active");
            m.principal["generation"] =
                json!((number(&m.principal["generation"])? + 1).to_string());
            m.membership["status"] = json!("eligible");
            m.membership["revision"] = json!(next.installation.control_revision.to_string());
            owner
        } else {
            create_member(&mut next, PrincipalKind::Human, "Recovered local owner")?
        };
        add_owner(&mut next, &owner)?;
        let account = local_account(&next, peer.uid);
        add_link(
            &mut next,
            &owner,
            account,
            vec![],
            &hash(b"protected-local-recovery"),
            &digest,
        )?;
        self.commit_mode(next, &actor, request_id, expected, &digest, vec![owner], true, false)
    }
    pub fn finish_recovery(
        &mut self,
        peer: &LocalPeer,
        recovery: &Secret,
        request_id: &str,
        expected: u64,
        revalidate: BTreeSet<String>,
        time: Time,
    ) -> Result<ManagementResult> {
        self.local(peer)?;
        self.time(time)?;
        require(
            recovery.verifier("recovery", &self.store.state.installation.authority_id)
                == self.store.state.recovery_verifier,
            "authentication",
        )?;
        let actor = format!("recovery-local:{}", peer.uid);
        let digest = Self::body("finish_recovery", &revalidate)?;
        if let Some(r) = self.prior(&actor, request_id, expected, &digest)? {
            return Ok(r);
        }
        require(
            self.store.state.installation.maintenance
                && self.store.state.installation.initialized
                && self.store.state.recovery_open,
            "maintenance_required",
        )?;
        let mut next = self.candidate(time)?;
        for id in &revalidate {
            let b = next.access.get(id).ok_or("not_admitted")?;
            next.eligible(string(&b["subject"]["principal_id"])?)?;
            require(
                !next.revoked_access.contains(id) && !contains(&b["actions"], "execution.submit"),
                "explicit_new_execution_grant_required",
            )?;
            require(
                next.revalidation_required.remove(id),
                "not_pending_revalidation",
            )?;
        }
        next.recovery_open = false;
        next.installation.maintenance = false;
        next.installation.issuer_fenced = false;
        last_path_guard(&next, time)?;
        self.commit(next, &actor, request_id, expected, &digest, vec![])
    }
    #[allow(clippy::too_many_arguments)]
    pub fn restore_planned_admitted(backup: &Path, path: &Path, source: &Path, protection: &Path,
        peer: &LocalPeer, recovery: &Secret, backup_key: &Secret, signing: SigningKey,
        verifier: Box<dyn ProviderVerifier>, activation: &Path) -> Result<Self> {
        let store = ControlStore::restore_admitted(backup, path, source, protection, &signing, peer, recovery, backup_key, activation)?;
        let highwater = store.renewal_clock_floor(&signing)?;
        // Deliberately no active writer admission follows an inode change.
        // The native inspector supplies signed continuity to lifecycle rebind.
        Ok(Self {store, signing, verifier, highwater, pending_links:BTreeMap::new(), idle_expiry_cache:std::cell::Cell::new(None), idle_credential_expiries:BTreeSet::new()})
    }
    // Keep independent local custody proofs explicit at this non-wire API boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_planned(
        backup: &Path,
        path: &Path,
        protection: &Path,
        peer: &LocalPeer,
        recovery: &Secret,
        backup_key: &Secret,
        signing: SigningKey,
        verifier: Box<dyn ProviderVerifier>,
    ) -> Result<Self> {
        let store = ControlStore::restore(
            backup, path, protection, &signing, peer, recovery, backup_key,
        )?;
        let highwater = store.renewal_clock_floor(&signing)?;
        Ok(Self {
            store,
            signing,
            verifier,
            highwater,
            pending_links: BTreeMap::new(),
            idle_expiry_cache: std::cell::Cell::new(None),
            idle_credential_expiries: BTreeSet::new(),
        })
    }
}
#[cfg(test)]
mod tests {
    include!("tests.rs");
    mod online_idle {
        include!("online_idle_tests.rs");
    }
    mod groups {
        include!("groups_tests.rs");
    }
    mod profile_authorization {
        include!("profile_authorization_tests.rs");
    }
    mod local_inspect_scope {
        include!("local_inspect_scope_tests.rs");
    }
}

fn prepared_setup_selection(state:&State,intent:&str,claim:&Secret,time:Time)->Result<(u64,String)> {
    let prefix=format!("{intent}-begin-");
    let mut latest=None;
    for (id,setup) in &state.setups {
        let revision=id.strip_prefix(&prefix).and_then(|v|v.parse::<u64>().ok()).ok_or("prepared_setup_changed")?;
        require(id==&format!("{prefix}{revision}") && setup.transaction==*id && setup.profile.is_none()
        && setup.verifier==claim.verifier(&format!("setup:{id}"),&state.installation.authority_id),"prepared_setup_changed")?;
        if latest.as_ref().is_none_or(|(old,_,_)|revision>*old){latest=Some((revision,id.clone(),setup.expires_ms));}
    }
    let selected=if let Some((revision,id,expires))=latest {
        if !state.installation.initialized && time.now_ms.saturating_sub(time.uncertainty_ms)>=expires {
        // This explicit resume renews only a definitely expired, exact
        // custody-owned native ceremony. It cannot replace a lost
        // successful finish or bypass the original five-minute bound.
        require(state.installation.control_revision==revision.checked_add(1).ok_or("conflict")?,"prepared_setup_changed")?;
        let next=state.installation.control_revision;(next,format!("{prefix}{next}"))
        }else{(revision,id)}
    }else{
        require(state.installation.control_revision==0,"prepared_setup_changed")?;
        (0,format!("{prefix}0"))
    };
    Ok(selected)
}

#[cfg(test)]
mod prepared_setup_tests;
