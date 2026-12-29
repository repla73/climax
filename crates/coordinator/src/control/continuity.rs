//! Read-only prospective session renewal provenance over authenticated history.
use super::*;
use climax_host_channel::{continuity::{Answer, Outcome, Query, DOMAIN, LEGACY_DOMAIN, INDEXED_DOMAIN, ProtectedHead}, transport::AuthenticatedPeer};
use std::time::{Duration, Instant};
#[path = "resolve_diagnostic.rs"]
pub(super) mod resolve_diagnostic;
use resolve_diagnostic::{Observation, Phase};

// Error-only test injection after genuine signing. No production clock or
// acceptance hook: the normal final deadline check must still reject.
#[cfg(test)]
thread_local! {static EXHAUST_AFTER_SIGN: std::cell::Cell<Option<bool>>=const {std::cell::Cell::new(None)};}
#[cfg(test)]
pub(super) fn with_exhausted_signing_budget<T>(action: impl FnOnce()->T)->(T,bool) {
    struct Reset(Option<bool>);
    impl Drop for Reset {fn drop(&mut self){EXHAUST_AFTER_SIGN.with(|v|v.set(self.0));}}
    let reset=Reset(EXHAUST_AFTER_SIGN.with(|v|v.replace(Some(false))));
    let result=action();let reached=EXHAUST_AFTER_SIGN.with(|v|v.get()==Some(true));
    drop(reset);(result,reached)
}

// Error-only test hook: expires the existing window before its first actor check.
#[cfg(test)]
thread_local! {static EXHAUST_BEFORE_ACTOR: std::cell::Cell<Option<bool>>=const {std::cell::Cell::new(None)};}
#[cfg(test)]
pub(super) fn with_exhausted_actor_budget<T>(action: impl FnOnce()->T)->(T,bool) {
    struct Reset(Option<bool>);
    impl Drop for Reset {fn drop(&mut self){EXHAUST_BEFORE_ACTOR.with(|v|v.set(self.0));}}
    let reset=Reset(EXHAUST_BEFORE_ACTOR.with(|v|v.replace(Some(false))));
    let result=action();let reached=EXHAUST_BEFORE_ACTOR.with(|v|v.get()==Some(true));
    drop(reset);(result,reached)
}

// Error-only custody mutations in synthetic tests. No callback exists in a
// normal build, and neither stage can bypass the final production check.
#[cfg(test)]
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum ResolveCustodyStage { BeforeSigning, BeforeFinalCustody }
#[cfg(test)]
thread_local! {static RESOLVE_CUSTODY_ACTION: std::cell::RefCell<Option<(ResolveCustodyStage,Box<dyn FnOnce()>)>>=
    const {std::cell::RefCell::new(None)};}
#[cfg(test)]
pub(super) fn with_resolve_custody_action<T>(stage:ResolveCustodyStage,action:impl FnOnce()+'static,
    run:impl FnOnce()->T)->T {
    struct Reset;
    impl Drop for Reset {fn drop(&mut self){RESOLVE_CUSTODY_ACTION.with(|v|{v.borrow_mut().take();});}}
    RESOLVE_CUSTODY_ACTION.with(|v|{assert!(v.borrow().is_none());*v.borrow_mut()=Some((stage,Box::new(action)));});
    let _reset=Reset;run()
}
#[cfg(test)]
fn resolve_custody_action(stage:ResolveCustodyStage) {
    let action=RESOLVE_CUSTODY_ACTION.with(|v|{
        let mut value=v.borrow_mut();
        if value.as_ref().is_some_and(|(selected,_)|*selected==stage){value.take().map(|(_,action)|action)}else{None}
    });
    if let Some(action)=action {action();}
}

pub(super) const MAX_VISITS: usize = 65_536;
pub(super) struct Budget { visits: usize, limit: usize, until: Instant }
impl Budget {
    pub(super) fn new(limit: usize, milliseconds: u64) -> Self {
        Self { visits: 0, limit: limit.min(MAX_VISITS),
            until: Instant::now() + Duration::from_millis(milliseconds.min(100)) }
    }
    fn visit(&mut self) -> Result<()> {
        self.visits += 1;
        require(self.visits <= self.limit && (self.visits % 64 != 0 || Instant::now() < self.until), "backpressure")
    }
    fn complete(&self) -> bool { self.visits <= self.limit && Instant::now() < self.until }
}
fn capacity_after_renewal(state: &State, limit: usize) -> bool {
    // One ordinary issuance adds one retained session and one result. This is
    // snapshot headroom, NOT a reservation against later unrelated history growth.
    state.sessions.len().checked_add(1).and_then(|n| n.checked_mul(2))
        .and_then(|n| state.results.len().checked_add(1).and_then(|r| n.checked_add(r)))
        .is_some_and(|n| n <= limit)
}
fn issuance_family<'a>(session: &'a ApplicationSession) -> (&'a str, &'a str) {
    // This is exactly the key ordinary issuance supersedes. Context, ceiling,
    // generation or admission changes must not turn a legacy family into fresh.
    (&session.application, &session.application_session)
}
pub(super) fn issuance_receipt(receipt: &ManagementResult, session: &ApplicationSession) -> bool {
    receipt.actor == session.principal_id && receipt.object_ids == [session.verifier.clone()]
}
fn family_proof(state: &State, session: &ApplicationSession, fence: u64, time: Time,
    budget: &mut Budget) -> Result<()> {
    require(capacity_after_renewal(state, budget.limit), "backpressure")?;
    eligible(state, session, fence, time)?;
    require(session.revocation_revision.is_none(), "authentication")?;
    let mut first = session;
    for candidate in state.sessions.values() {
        budget.visit()?;
        if issuance_family(candidate) == issuance_family(session) && candidate.creation_revision < first.creation_revision {
            first = candidate;
        }
    }
    require(first.creation_revision >= fence, "authentication")?;
    let revoke = ControlAuthority::body("mutation", &Mutation::RevokeSession { verifier: session.verifier.clone() })?;
    let (mut genesis, mut current, mut denied) = (0usize, 0usize, false);
    for receipt in state.results.values() {
        budget.visit()?;
        if receipt.change_digest == revoke { denied = true; }
        if receipt.committed_revision == first.creation_revision {
            if issuance_receipt(receipt, first) { genesis += 1; } else { denied = true; }
        }
        if receipt.committed_revision == session.creation_revision {
            if issuance_receipt(receipt, session) { current += 1; } else { denied = true; }
        }
    }
    require(budget.complete() && !denied && genesis == 1 && current == 1, "authentication")
}
/// Recheck at the actual issuance snapshot, before predecessor revocation can
/// commit. Classification comes from the existing complete replacement loop;
/// legacy/new keys do not acquire an additional proof-scan availability gate.
/// This closes growth between check_session and rotation. It does not promise
/// that unrelated history growth AFTER rotation can never exhaust resolution.
pub(super) fn require_safe_family_renewal(state: &State, origin: u64, current: Option<&ApplicationSession>,
    time: Time, budget: &mut Budget) -> Result<()> {
    if state.session_continuity_version != Some(2) { return Ok(()); }
    let fence = state.session_continuity_revision.ok_or("authentication")?;
    // A truly new family (or one with no live predecessor) invalidates no live
    // row; legacy families keep their prior semantics, never the exception.
    let Some(current) = current else { return Ok(()); };
    if origin < fence { return Ok(()); }
    require(origin <= current.creation_revision, "authentication")?;
    family_proof(state, current, fence, time, budget).map_err(|_| "backpressure")
}
pub(super) fn reference(session: &ApplicationSession) -> String {
    hash(format!("climax.session-reference/1\0{}", session.verifier).as_bytes())
}
pub(super) fn family(session: &ApplicationSession) -> Result<Vec<u8>> {
    // Generation and issuance/revocation times are deliberately not family keys.
    encode(&json!([session.authority_id, session.authority_generation, session.principal_id,
        session.principal_generation, session.membership_revision, session.link_id, session.link_generation,
        session.profile_id, session.profile_generation, session.application, session.application_generation,
        session.application_session, session.ceiling, session.local_admission]))
}
pub(super) fn matches_actor(state: &State, session: &ApplicationSession, actor: &Value) -> bool {
    let ceiling: Vec<_> = session.ceiling.iter().map(|v| json!(v)).collect();
    let expected = json!({"schema":"climax.authenticated-actor/1","subject":state.subject(&session.principal_id),
        "principal_generation":session.principal_generation,"membership_revision":session.membership_revision,
        "link":{"id":session.link_id,"generation":session.link_generation},
        "profile":{"id":session.profile_id,"generation":session.profile_generation},
        "application":{"id":session.application,"session_ref":reference(session),"generation":session.session_generation.to_string()},
        "credential_ceiling":actor["credential_ceiling"],"credential_expires_ms":actor["credential_expires_ms"]});
    expected == *actor && actor["credential_expires_ms"].as_u64().is_some_and(|expiry|
        session.issued_ms < expiry && expiry <= session.expires_ms)
        && actor["credential_ceiling"].as_array().is_some_and(|values| values.iter().all(|v| ceiling.contains(v)))
}
pub(super) fn structurally_eligible(state: &State, session: &ApplicationSession, fence: u64) -> bool {
    session.schema == "climax.application-session/2" && session.provider_expires_ms.is_none()
        && session.creation_revision >= fence && session.authority_generation == state.installation.authority_generation
        && session.local_admission.as_ref().and_then(|id| state.local_admissions.get(id))
            .is_some_and(|a| a.request.owner_connection.as_ref().is_some_and(OwnerConnection::dedicated_tunnel))
        && super::local_session::valid_local_session(state, session)
}
pub(super) fn eligible<'a>(state: &'a State, session: &ApplicationSession, fence: u64, time: Time)
    -> Result<&'a super::local_session::LocalAdmission>
{
    require(structurally_eligible(state, session, fence), "authentication")?;
    super::local_session::current_admission(state, session.local_admission.as_deref().ok_or("authentication")?, time)
}
pub(super) fn current_deadline(state: &State, admission: &super::local_session::LocalAdmission, deadline: u64) -> Result<u64> {
    let mut deadline = admission.request.lifetime()?.cap(deadline);
    if let Some(configuration) = &state.configuration {
        if let Some(connection) = configuration.desired.connections.values()
            .find(|c| c.application == admission.request.application) {
            deadline = connection.validity.cap(deadline);
            deadline = configuration.desired.profiles.get(&connection.profile).ok_or("config_profile")?.validity.cap(deadline);
        }
    }
    Ok(deadline)
}
impl ControlAuthority {
    pub(super) fn indexed_session_continuity_available(&self, actor: &Actor, time: Time) -> Result<bool> {
        let index = self.store.lineage_index()?;
        if !self.dedicated_tunnel_session(actor) { return Ok(false); }
        let Authentication::Session { verifier, .. } = &actor.authentication else { return Ok(false); };
        let session = self.store.state.sessions.get(verifier).ok_or("authentication")?;
        let available = index.selected(&self.store.state, session, time)?;
        self.store.lineage_index()?;
        Ok(available)
    }
    pub(super) fn session_continuity_available(&self, actor: &Actor, time: Time) -> bool {
        let state = &self.store.state;
        if state.session_continuity_version != Some(2) || !self.dedicated_tunnel_session(actor) { return false; }
        let Some(fence) = state.session_continuity_revision else { return false; };
        let Authentication::Session { verifier, .. } = &actor.authentication else { return false; };
        state.sessions.get(verifier).is_some_and(|session|
            family_proof(state, session, fence, time, &mut Budget::new(MAX_VISITS, 100)).is_ok())
    }
    pub fn resolve_retained_sessions(&mut self, peer: &AuthenticatedPeer, host: &str, query: &Query, time: Time) -> Result<Signed> {
        let mut observation = Observation::new(query.actors.len());
        let result = self.resolve_retained_sessions_observed(peer, host, query, time, &mut observation);
        if let Err(error) = &result { observation.failure(error).emit(); }
        result
    }
    pub(super) fn resolve_retained_sessions_observed(&mut self, peer: &AuthenticatedPeer, host: &str,
        query: &Query, time: Time, observation: &mut Observation) -> Result<Signed> {
        query.validate()?;
        observation.enter(Phase::TimeAndCustody);
        self.observe_time(time)?;
        observation.enter(Phase::OwnerValidation);
        self.validate_host_peer(peer, host)?;
        let floor = self.store.floor();
        let state = &self.store.state;
        let record = state.hosts.get(host).ok_or("unknown_host")?;
        require(!record.revoked && query.head.target == record.registration.enrollment["target"]
            && query.head.authority_id == state.installation.authority_id
            && query.head.authority_generation == state.installation.authority_generation
            && query.head.control_revision == state.installation.control_revision
            && !state.installation.maintenance && !state.installation.issuer_fenced
            && state.installation.mode == Mode::Online, "stale_policy")?;
        let publication = state.outbox.get(&publication_key(query.head.control_revision, host)).ok_or("unready")?;
        require(query.head.update_digest == publication.digest, "stale_policy")?;
        // Registration consent expiry is an enrollment deadline, not the
        // standing enrolled-host lifetime. The v3 transport bounds the query by
        // its actual authenticated certificate-chain expiry before dispatch.
        let mut expires = time.now_ms.checked_add(30_000).ok_or("untrusted_time")?.min(query.deadline_ms);
        time.interval(time.now_ms.saturating_sub(time.uncertainty_ms), expires)?;
        let remaining = expires.saturating_sub(time.now_ms.saturating_add(time.uncertainty_ms));
        let mut budget = Budget::new(MAX_VISITS, remaining.min(100));
        let mut outcomes: BTreeMap<String, Outcome> = query.actors.iter()
            .map(|a| (a["application"]["session_ref"].as_str().unwrap().into(), Outcome::Unknown)).collect();
        if state.session_continuity_version == Some(3) {
            observation.enter(Phase::InitialCustody);
            let index = self.store.lineage_index()?;
            let window = Instant::now();
            let until = window + Duration::from_millis(remaining.min(100));
            observation.window(window, remaining.min(100));
            #[cfg(test)]
            let until=EXHAUST_BEFORE_ACTOR.with(|v|if v.get().is_some(){v.set(Some(true));Instant::now()}else{until});
            for actor in &query.actors {
                observation.enter(Phase::ActorBudget);
                require(Instant::now() < until, "backpressure")?;
                observation.enter(Phase::ActorLookup);
                if let Some(original) = index.renewed(state, actor, time)? {
                    let _fence = state.session_continuity_revision.ok_or("unready")?;
                    expires = current_deadline(state, index.eligible(state, original, time)?, expires)?;
                    outcomes.insert(reference(original), Outcome::Renewed { issued_ms: original.issued_ms, expires_ms: original.expires_ms });
                }
            }
            observation.enter(Phase::WindowAndFloor);
            require(Instant::now() < until && self.store.floor() == floor, "stale_policy")?;
            // InitialCustody pinned the same immutably borrowed state/index.
            // Do not repeat the full retained-catalogue custody pass inside the
            // bounded actor/signing window. No await, state write or answer
            // output occurs here: FinalCustody still repeats EVERY admission,
            // floor and index check before the local signature can escape.
            // A concurrent custody violation may now cause discarded signing
            // before rejection; it can never yield an admitted Signed answer.
            #[cfg(test)]
            resolve_custody_action(ResolveCustodyStage::BeforeSigning);
            observation.enter(Phase::AnswerValidity);
            time.interval(time.now_ms.saturating_sub(time.uncertainty_ms), expires)?;
            let answer = self.signing.sign(INDEXED_DOMAIN, &Answer { schema: INDEXED_DOMAIN.into(),
                query_digest: {
                    observation.enter(Phase::QueryDigest);
                    let digest = query.digest()?;
                    observation.enter(Phase::AnswerEncodingAndSigning);
                    digest
                }, nonce: query.nonce.clone(), head: query.head.clone(),
                channel_binding: peer.binding().into(), floor_sequence: floor.sequence,
                protected_head: Some(ProtectedHead { sequence: floor.sequence, digest: floor.digest.clone() }),
                fence_revision: state.session_continuity_revision, issued_ms: time.now_ms,
                not_before_ms: time.now_ms.saturating_sub(time.uncertainty_ms), expires_ms: expires, outcomes })?;
            observation.signed_payload(answer.payload.len());
            #[cfg(test)]
            let until=EXHAUST_AFTER_SIGN.with(|v|if v.get().is_some(){v.set(Some(true));Instant::now()}else{until});
            observation.enter(Phase::PostsignBudget);
            require(Instant::now() < until, "backpressure")?;
            observation.enter(Phase::FinalCustody);
            #[cfg(test)]
            resolve_custody_action(ResolveCustodyStage::BeforeFinalCustody);
            self.store.lineage_index()?;
            return Ok(answer);
        }
        observation.enter(Phase::LegacyResolve);
        let v2 = state.session_continuity_version == Some(2);
        let admitted_fence = state.session_continuity_revision;
        if let Some(fence) = admitted_fence.filter(|_| !query.actors.is_empty()) {
            // Two bounded borrowed session passes, then ONE COMPLETE receipt pass.
            // No history clone, per-operation scan, or published ancestry map.
            let refs: BTreeMap<_, _> = query.actors.iter().enumerate()
                .map(|(i,a)| (a["application"]["session_ref"].as_str().unwrap(), i)).collect();
            let mut originals = vec![None; query.actors.len()];
            let scan = (|| -> Result<()> {
                for session in state.sessions.values() {
                    budget.visit()?;
                    if let Some(&index) = refs.get(reference(session).as_str()) {
                        if matches_actor(state, session, &query.actors[index]) && eligible(state, session, fence, time).is_ok() {
                            originals[index] = Some(session);
                        }
                    }
                }
                let mut expected: BTreeMap<(u64, Vec<u8>), Vec<usize>> = BTreeMap::new();
                let mut revoke_digests: BTreeMap<String, Vec<usize>> = BTreeMap::new();
                for (index, original) in originals.iter().enumerate() {
                    if let Some(original) = original {
                        if let Some(revision) = original.revocation_revision {
                            expected.entry((revision, family(original)?)).or_default().push(index);
                        }
                        revoke_digests.entry(Self::body("mutation", &Mutation::RevokeSession { verifier: original.verifier.clone() })?)
                            .or_default().push(index);
                    }
                }
                let mut firsts: BTreeMap<_, _> = originals.iter().flatten()
                    .map(|original| (issuance_family(original), *original)).collect();
                let mut successors = vec![None; originals.len()];
                let mut ambiguous = vec![false; originals.len()];
                for session in state.sessions.values() {
                    budget.visit()?;
                    if let Some(first) = firsts.get_mut(&issuance_family(session)).filter(|_| v2) {
                        if session.creation_revision < first.creation_revision { *first = session; }
                    }
                    if let Some(indices) = expected.get(&(session.creation_revision, family(session)?)) {
                        for &index in indices {
                            let original = originals[index].unwrap();
                            if session.session_generation > original.session_generation && eligible(state, session, fence, time).is_ok() {
                                ambiguous[index] |= successors[index].is_some();
                                successors[index] = Some(session);
                            }
                        }
                    }
                }
                let mut genesis = vec![0usize; originals.len()];
                let mut original_issued = vec![0usize; originals.len()];
                let mut issued = vec![0usize; originals.len()];
                let mut denied = vec![false; originals.len()];
                let mut genesis_revisions: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
                let mut original_revisions: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
                for (index, original) in originals.iter().enumerate() {
                    if let Some(original) = original.filter(|_| v2) {
                        let first = firsts[&issuance_family(original)];
                        genesis_revisions.entry(first.creation_revision).or_default().push(index);
                        original_revisions.entry(original.creation_revision).or_default().push(index);
                    }
                }
                let mut revisions: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
                for (index, successor) in successors.iter().enumerate() {
                    if let Some(successor) = successor { revisions.entry(successor.creation_revision).or_default().push(index); }
                }
                for receipt in state.results.values() {
                    budget.visit()?;
                    if let Some(indices) = revoke_digests.get(&receipt.change_digest) {
                        for &index in indices { denied[index] = true; }
                    }
                    if let Some(indices) = genesis_revisions.get(&receipt.committed_revision) {
                        for &index in indices {
                            let first = firsts[&issuance_family(originals[index].unwrap())];
                            if issuance_receipt(receipt, first) { genesis[index] += 1; } else { denied[index] = true; }
                        }
                    }
                    if let Some(indices) = original_revisions.get(&receipt.committed_revision) {
                        for &index in indices {
                            if issuance_receipt(receipt, originals[index].unwrap()) { original_issued[index] += 1; }
                            else { denied[index] = true; }
                        }
                    }
                    if let Some(indices) = revisions.get(&receipt.committed_revision) {
                        for &index in indices {
                            let successor = successors[index].unwrap();
                            if receipt.actor == successor.principal_id && receipt.object_ids == [successor.verifier.clone()] {
                                issued[index] += 1;
                            } else { denied[index] = true; }
                        }
                    }
                }
                require(budget.complete(), "backpressure")?;
                for (index, original) in originals.iter().enumerate() {
                    if let Some(original) = original {
                        if (!v2 || firsts[&issuance_family(original)].creation_revision >= fence)
                            && successors[index].is_some() && !ambiguous[index] && !denied[index]
                            && (!v2 || (genesis[index] == 1 && original_issued[index] == 1)) && issued[index] == 1 {
                            expires = current_deadline(state, eligible(state, original, fence, time)?, expires)?;
                            outcomes.insert(reference(original), Outcome::Renewed {
                                issued_ms: original.issued_ms, expires_ms: original.expires_ms });
                        }
                    }
                }
                Ok(())
            })();
            // An incomplete scan must erase every tentative positive result.
            if scan.is_err() { outcomes.values_mut().for_each(|outcome| *outcome = Outcome::Unknown); }
        }
        require(self.store.floor() == floor && self.store.state.installation.control_revision == query.head.control_revision,
            "stale_policy")?;
        time.interval(time.now_ms.saturating_sub(time.uncertainty_ms), expires)?;
        let domain = if v2 { DOMAIN } else { LEGACY_DOMAIN };
        self.signing.sign(domain, &Answer { schema: domain.into(), query_digest: query.digest()?, nonce: query.nonce.clone(),
            head: query.head.clone(), channel_binding: peer.binding().into(), floor_sequence: floor.sequence, protected_head: None,
            fence_revision: admitted_fence,
            issued_ms: time.now_ms, not_before_ms: time.now_ms.saturating_sub(time.uncertainty_ms), expires_ms: expires, outcomes })
    }
}
