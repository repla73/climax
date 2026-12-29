//! Complete process-owned facts from one authenticated State; never a cache of
//! authorization, a parallel durable store, or a request-path history scan.
use super::*;
use super::continuity::{structurally_eligible, family, issuance_receipt, matches_actor, reference};

#[derive(Clone)]
enum Unique { One(String), Ambiguous }
impl Unique {
    fn add(&mut self) { *self = Self::Ambiguous; }
    fn key(&self) -> Option<&str> { match self { Self::One(key) => Some(key), Self::Ambiguous => None } }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_or_wrong_head_projection_is_error_never_negative_lineage() {
        // Private projection guard only; no authenticated issuance is claimed.
        let mut state=State::new("a".repeat(32),1000,"b".repeat(64),vec![3;32]);
        state.session_continuity_version=Some(3);state.session_continuity_revision=Some(1);
        state.installation.control_revision=1;let floor=ControlFloor{sequence:1,digest:"c".repeat(64)};
        let mut index=LineageIndex::build(&state,&floor).unwrap().unwrap();index.check(&state,&floor).unwrap();
        index.complete=false;assert_eq!(index.check(&state,&floor),Err("unready"));
        assert_eq!(index.checked_owner_for_test(&state,&floor,"absent"),Err("unready"));
        index.complete=true;let mut wrong=floor.clone();wrong.digest="d".repeat(64);
        assert_eq!(index.check(&state,&wrong),Err("stale_policy"));
        assert_eq!(index.checked_owner_for_test(&state,&wrong,"absent"),Err("stale_policy"));
    }
}
#[derive(Clone, Default)]
struct Candidates { rows: usize, viable: Option<Unique> }
impl Candidates {
    fn merge(&mut self, other: &Self) -> Result<()> {
        self.rows = self.rows.checked_add(other.rows).ok_or("backpressure")?;
        if let Some(value) = &other.viable {
            match &mut self.viable { Some(prior) => prior.add(), None => self.viable = Some(value.clone()) }
        }
        Ok(())
    }
}
#[derive(Clone)]
struct Origin { revision: u64, row: Unique }
#[derive(Clone)]
struct Receipt { count: usize, value: ManagementResult }
#[derive(Clone)]
pub(crate) struct LineageIndex {
    floor: ControlFloor, authority: String, generation: u64, signing_key: Vec<u8>,
    revision: u64, now: u64, fence: u64, sessions: usize, results: usize, complete: bool,
    // Complete active IDs, in the original State.access order. Derived at every
    // verified open/commit, never a durable or positive authorization cache.
    active_access: Vec<String>,
    origins: BTreeMap<(String, String), Origin>, references: BTreeMap<String, Unique>,
    successors: BTreeMap<(u64, Vec<u8>), BTreeMap<u64, Candidates>>, receipts: BTreeMap<u64, Receipt>, changes: BTreeSet<String>,
}
impl LineageIndex {
    /// Native verified-state boundary only. Legacy images add no build/gate.
    pub(crate) fn build(state: &State, floor: &ControlFloor) -> Result<Option<Self>> {
        if state.session_continuity_version != Some(3) { return Ok(None); }
        let mut index = Self { floor: floor.clone(), authority: state.installation.authority_id.clone(),
            generation: state.installation.authority_generation, signing_key: state.installation.signing_key.clone(),
            revision: state.installation.control_revision, now: state.last_now_ms,
            fence: state.session_continuity_revision.ok_or("unready")?, sessions: state.sessions.len(),
            results: state.results.len(), complete: false,
            active_access: state.access.keys().filter(|id|
                !state.revoked_access.contains(*id) && !state.revalidation_required.contains(*id)).cloned().collect(),
            origins: BTreeMap::new(),
            references: BTreeMap::new(), successors: BTreeMap::new(), receipts: BTreeMap::new(), changes: BTreeSet::new() };
        for (key, session) in &state.sessions {
            let rotation = (session.application.clone(), session.application_session.clone());
            match index.origins.get_mut(&rotation) {
                None => { index.origins.insert(rotation, Origin { revision: session.creation_revision, row: Unique::One(key.clone()) }); }
                Some(first) if session.creation_revision < first.revision => {
                    *first = Origin { revision: session.creation_revision, row: Unique::One(key.clone()) };
                }
                Some(first) if session.creation_revision == first.revision => first.row.add(),
                Some(_) => {}
            }
            index.references.entry(reference(session)).and_modify(Unique::add).or_insert_with(|| Unique::One(key.clone()));
            let rows = index.successors.entry((session.creation_revision, family(session)?)).or_default();
            let candidate = Candidates { rows: 1, viable: structurally_eligible(state, session, index.fence)
                .then(|| Unique::One(key.clone())) };
            rows.entry(session.session_generation).or_default().merge(&candidate)?;
        }
        // Complete suffix summaries preserve lower-generation exclusions and
        // every invalid/ambiguous row without a request-path bucket/chain walk.
        // Dynamic admission/time facts are shared by a security-family key and
        // are rechecked against the original and selected successor at query time.
        for rows in index.successors.values_mut() {
            let mut suffix = Candidates::default();
            for value in rows.values_mut().rev() { suffix.merge(value)?;*value = suffix.clone(); }
        }
        for value in state.results.values() {
            index.changes.insert(value.change_digest.clone());
            match index.receipts.get_mut(&value.committed_revision) {
                None => { index.receipts.insert(value.committed_revision, Receipt { count: 1, value: value.clone() }); }
                Some(receipt) => { receipt.count = receipt.count.checked_add(1).ok_or("backpressure")?; }
            }
        }
        index.complete = true;
        Ok(Some(index))
    }
    pub(crate) fn check(&self, state: &State, floor: &ControlFloor) -> Result<()> {
        require(self.complete, "unready")?;
        require(state.session_continuity_version == Some(3) && self.floor == *floor
            && self.authority == state.installation.authority_id && self.generation == state.installation.authority_generation
            && self.signing_key == state.installation.signing_key && self.revision == state.installation.control_revision
            && self.now == state.last_now_ms && Some(self.fence) == state.session_continuity_revision
            && self.sessions == state.sessions.len() && self.results == state.results.len(), "stale_policy")
    }
    fn first<'a>(&self, state: &'a State, session: &ApplicationSession) -> Option<&'a ApplicationSession> {
        let origin = self.origins.get(&(session.application.clone(), session.application_session.clone()))?;
        state.sessions.get(origin.row.key()?)
    }
    fn issued(&self, session: &ApplicationSession) -> bool {
        self.receipts.get(&session.creation_revision).is_some_and(|r| r.count == 1 && issuance_receipt(&r.value, session))
    }
    fn revoked(&self, session: &ApplicationSession) -> Result<bool> {
        Ok(self.changes.contains(&ControlAuthority::body("mutation", &Mutation::RevokeSession { verifier: session.verifier.clone() })?))
    }
    #[cfg(test)]
    pub(super) fn checked_owner_for_test(&self, state: &State, floor: &ControlFloor, principal: &str) -> Result<(bool, usize)> {
        self.check(state, floor)?;
        Ok((self.owner(state, principal), self.active_access.len()))
    }
    fn owner(&self, state: &State, principal: &str) -> bool {
        state.owner_from_access(principal, &self.active_access)
    }
    pub(super) fn eligible<'a>(&self, state: &'a State, session: &ApplicationSession, time: Time)
        -> Result<&'a super::local_session::LocalAdmission> {
        require(structurally_eligible(state, session, self.fence), "authentication")?;
        super::local_session::current_admission_with_owner(state,
            session.local_admission.as_deref().ok_or("authentication")?, time,
            &|principal| self.owner(state, principal))
    }
    fn eligible_fact(&self, state: &State, session: &ApplicationSession, time: Time) -> Result<bool> {
        match self.eligible(state, session, time) {
            Ok(_) => Ok(true),
            Err("authentication" | "not_admitted" | "expired" | "config_connection_denied"
                | "config_apply_pending" | "config_authentication_profile") => Ok(false),
            Err(error) => Err(error), // Unavailable/malformed owner state is never a signed negative.
        }
    }
    pub(super) fn selected(&self, state: &State, session: &ApplicationSession, time: Time) -> Result<bool> {
        let Some(first) = self.first(state, session) else { return Ok(false); };
        Ok(first.creation_revision >= self.fence && session.revocation_revision.is_none()
            && self.eligible_fact(state, session, time)? && self.issued(first) && self.issued(session)
            && !self.revoked(session)?)
    }
    /// Fixed tree lookups / bounded record hashes per wire reference (max32).
    /// Complete ambiguous buckets are negatives, never convenient matches.
    pub(super) fn renewed<'a>(&self, state: &'a State, actor: &Value, time: Time) -> Result<Option<&'a ApplicationSession>> {
        let name = actor["application"]["session_ref"].as_str().ok_or("authentication")?;
        let Some(original) = self.references.get(name).and_then(Unique::key).and_then(|key| state.sessions.get(key)) else { return Ok(None); };
        if !matches_actor(state, original, actor) || !self.eligible_fact(state, original, time)? { return Ok(None); }
        let Some(first) = self.first(state, original) else { return Ok(None); };
        if first.creation_revision < self.fence || !self.issued(first) || !self.issued(original) || self.revoked(original)? { return Ok(None); }
        let Some(revision) = original.revocation_revision else { return Ok(None); };
        let Some(successor) = self.successors.get(&(revision, family(original)?))
            .and_then(|rows| rows.range((std::ops::Bound::Excluded(original.session_generation), std::ops::Bound::Unbounded)).next())
            .and_then(|(_, facts)| facts.viable.as_ref()).and_then(Unique::key)
            .and_then(|key| state.sessions.get(key)) else { return Ok(None); };
        if successor.session_generation <= original.session_generation || !self.eligible_fact(state, successor, time)?
            || !self.issued(successor) { return Ok(None); }
        Ok(Some(original))
    }
}
