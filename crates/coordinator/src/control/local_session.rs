//! Operator-authorized, online application admission. Historical semantics are preserved. This private
//! record delegates use of an existing native login; it creates no identity,
//! provider, access binding or execution entitlement.
use super::*;

/// An explicit whole-connection binding, never a caller-selected principal or
/// provider token. The Application lane authenticates the isolated backend UID.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OwnerConnection {
    pub schema: String,
    #[serde(default, skip_serializing_if="String::is_empty")]
    pub tunnel_id: String,
    pub app_id: String,
    pub boundary_ref: String,
    pub context_digest: String,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub generation: Option<u64>,
}
impl OwnerConnection {
    pub(super) fn dedicated_tunnel(&self) -> bool { self.schema == "climax.owner-connection/3" }
    pub(super) fn provider_connection(&self) -> bool { self.schema == "climax.owner-connection/4" }
    pub(super) fn principal_connection(&self) -> bool { self.dedicated_tunnel() || self.provider_connection() }
    fn read_only_trial(&self) -> bool { self.schema == "climax.owner-connection/2" }
    fn validate(&self) -> Result<()> {
        if self.provider_connection() {
            require(self.tunnel_id.is_empty() && matches!(self.provider.as_deref(), Some("cloudflare_tunnel" | "tailscale"))
                && self.generation.is_some_and(|generation| generation > 0 && generation <= 9_007_199_254_740_991), "schema_invalid")?;
            for value in [&self.app_id, &self.boundary_ref, self.connection_id.as_ref().ok_or("schema_invalid")?] { scalar(value, "id")?; }
            return scalar(&self.context_digest, "digest");
        }
        require(self.provider.is_none() && self.connection_id.is_none() && self.generation.is_none(), "schema_invalid")?;
        require(self.schema == "climax.owner-connection/1" || self.read_only_trial() || self.dedicated_tunnel(), "unsupported_version")?;
        for v in [&self.app_id, &self.boundary_ref] { scalar(v, "id")?; }
        let valid_tunnel=self.tunnel_id.strip_prefix("tunnel_").is_some_and(|tail| {
            let canonical=|v:&str|v.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit());
            // Keep historical unnamespaced records, and add only the canonical
            // upstream namespace form. Do not broaden to arbitrary underscores.
            !tail.is_empty() && self.tunnel_id.len()<=128 && (tail.bytes().all(|c|c.is_ascii_alphanumeric())
                || (tail.is_ascii() && tail.len()==37 && tail.as_bytes()[4]==b'_' && canonical(&tail[..4]) && canonical(&tail[5..])))
        });
        require(valid_tunnel
            && self.context_digest.len() == 64 && self.context_digest.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "schema_invalid")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LocalAdmissionRequest {
    pub id: String,
    pub application: String,
    pub application_generation: u64,
    pub peer_uid: u32,
    pub principal: String,
    pub access_binding: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validity: Option<climax_contracts::validity::Validity>,
    pub max_session_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_connection: Option<OwnerConnection>,
}
impl LocalAdmissionRequest {
    pub fn lifetime(&self) -> Result<climax_contracts::validity::Validity> {
        use climax_contracts::validity::Validity;
        let v = match (&self.validity, self.expires_ms) {
            (Some(v), None) => v.clone(),
            (None, Some(expires_ms)) => Validity::ExpiresAt { expires_ms },
            _ => return Err("schema_invalid"),
        };
        v.validate()?;
        Ok(v)
    }
    fn current(&self, issued: u64, time: Time) -> Result<()> {
        self.lifetime()?.contains(issued, time.now_ms, time.uncertainty_ms)
    }
    fn active(&self, now: u64) -> bool {
        self.lifetime().is_ok_and(|v| v.contains(0, now, 0).is_ok())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalAdmission {
    pub request: LocalAdmissionRequest,
    pub authority_generation: u64,
    pub credential_generation: u64,
    pub principal_generation: String,
    pub membership_revision: String,
    pub link_id: String,
    pub link_generation: String,
    pub issued_ms: u64,
    pub creation_revision: u64,
    pub revocation_revision: Option<u64>,
}
fn binding<'a>(s: &'a State, r: &LocalAdmissionRequest) -> Result<&'a Value> {
    let b = s.access.get(&r.access_binding).ok_or("not_admitted")?;
    let actions = strings(&b["actions"])?;
    require(b["subject"] == s.subject(&r.principal) && b["initiator"] == "any"
        && b["assignable_actions"] == json!([]) && contains(&b["actions"], "identity.self"), "permission_denied")?;
    if let Some(connection) = &r.owner_connection {
        connection.validate()?;
        if connection.principal_connection() {
            // The local operator admits this exact connection only after provider
            // access restrictions are established. Configuration and metadata
            // cannot issue an admission. Current native grants still apply.
            require(connection.app_id == r.application
                && actions == vec!["identity.self"] && b["entitlement_ids"] == json!([]), "permission_denied")?;
            return Ok(b);
        }
        // v2 is the explicitly bounded association-metadata trial. It may
        // identify an existing eligible principal but cannot carry execution,
        // operation/output reads, cancellation, inventory or management rights.
        require((!connection.read_only_trial() || actions.iter().all(|a| *a == "identity.self"))
            && connection.app_id == r.application && (connection.read_only_trial() || s.owner(&r.principal))
            && ["host", "workspace"].contains(&b["resource"]["kind"].as_str().unwrap_or(""))
            && b["resource"]["include_descendants"] != true
            && actions.iter().all(|a| ["identity.self", "inventory.read", "execution.submit", "operation.read", "operation.output.read", "operation.cancel"].contains(a)), "permission_denied")?;
    } else {
        require(b["resource"]["kind"] == "host" && b["resource"]["include_descendants"] == false
            && b["entitlement_ids"] == json!([])
            && actions.iter().all(|a| ["identity.self", "inventory.read"].contains(a)), "permission_denied")?;
    }
    Ok(b)
}
// A dedicated tunnel authenticates one native principal. Its admission is an
// identity-only anchor, not a broad operation/access grant. Native policy still
// authorizes each action/resource/initiator using that principal's real grants.
fn session_ceiling(s: &State, r: &LocalAdmissionRequest) -> Result<BTreeSet<String>> {
    let b = binding(s, r)?;
    Ok(if r.owner_connection.as_ref().is_some_and(OwnerConnection::principal_connection) {
        ACTIONS.iter().chain(FILE_ACTIONS).map(|a| (*a).to_owned()).collect()
    } else { strings(&b["actions"] )?.into_iter().map(str::to_owned).collect() })
}
// Whole-tunnel delegation is explicitly made by the existing native
// operator. Retain its real login as the revocable authority anchor; do not
// manufacture a provider login for the target principal. v1 remains unchanged.
fn admission_login(s: &State, r: &LocalAdmissionRequest, l: &Value) -> bool {
    admission_login_with_owner(s, r, l, &|id| s.owner(id))
}
fn admission_login_with_owner(s: &State, r: &LocalAdmissionRequest, l: &Value,
    owner: &impl Fn(&str) -> bool) -> bool {
    if r.owner_connection.as_ref().is_some_and(|c| c.read_only_trial() || c.principal_connection()) {
        l["subject"]["principal_id"].as_str().is_some_and(owner)
            && l["subject"]["authority_id"] == s.installation.authority_id
    } else { l["subject"] == s.subject(&r.principal) }
}
pub(super) fn admit(s: &mut State, r: &LocalAdmissionRequest, time: Time) -> Result<Vec<String>> {
    scalar(&r.id, "id")?;
    scalar(&r.application, "id")?;
    require(
        !s.local_admissions.contains_key(&r.id)
            && r.peer_uid != s.local_uid
            && s.applications.get(&r.application) == Some(&r.application_generation)
            && (1..=86_400_000).contains(&r.max_session_ms)
,
        "authentication",
    )?;
    let issued = time
        .now_ms
        .checked_sub(time.uncertainty_ms)
        .ok_or("untrusted_time")?;
    r.current(issued, time)?;
    require(
        !s.local_admissions.values().any(|a| {
            a.revocation_revision.is_none()
                && a.request.application == r.application
                && a.request.application_generation == r.application_generation
                && a.request.active(time.now_ms)
        }),
        "admission_conflict",
    )?;
    binding(s, r)?;
    require(
        !s.revoked_access.contains(&r.access_binding)
            && !s.revalidation_required.contains(&r.access_binding),
        "not_admitted",
    )?;
    let m = s.eligible(&r.principal)?;
    let (id, l) = s
        .links
        .iter()
        .find(|(_, l)| {
            l["status"] == "active"
                && admission_login(s, r, l)
                && l["account"] == local_account(s, s.local_uid)
                && l["profile_ids"] == json!([])
        })
        .ok_or("native_login_required")?;
    let a = LocalAdmission {
        request: r.clone(),
        authority_generation: s.installation.authority_generation,
        credential_generation: s.recovery_generation,
        principal_generation: string(&m.principal["generation"])?.into(),
        membership_revision: string(&m.membership["revision"])?.into(),
        link_id: id.clone(),
        link_generation: string(&l["generation"])?.into(),
        issued_ms: issued,
        creation_revision: s.installation.control_revision,
        revocation_revision: None,
    };
    s.local_admissions.insert(r.id.clone(), a);
    Ok(vec![r.id.clone()])
}
pub(super) fn current_admission<'a>(
    s: &'a State,
    id: &str,
    time: Time,
) -> Result<&'a LocalAdmission> {
    current_admission_with_owner(s, id, time, &|principal| s.owner(principal))
}
pub(super) fn current_admission_with_owner<'a>(s: &'a State, id: &str, time: Time,
    owner: &impl Fn(&str) -> bool) -> Result<&'a LocalAdmission> {
    let a = s.local_admissions.get(id).ok_or("authentication")?;
    let r = &a.request;
    super::configuration::admission(s, r, time)?;
    let m = s.eligible(&r.principal)?;
    let l = s.links.get(&a.link_id).ok_or("authentication")?;
    require(
        s.installation.initialized
            && !s.installation.maintenance
            && !s.installation.issuer_fenced
            && s.installation.mode == Mode::Online
            && a.revocation_revision.is_none()
            && a.authority_generation == s.installation.authority_generation
            && a.credential_generation == s.recovery_generation
            && s.applications.get(&r.application) == Some(&r.application_generation)
            && m.principal["generation"] == a.principal_generation
            && m.membership["revision"] == a.membership_revision
            && l["status"] == "active"
            && l["generation"] == a.link_generation
            && admission_login_with_owner(s, r, l, owner)
            && l["account"] == local_account(s, s.local_uid)
            && !s.revoked_access.contains(&r.access_binding)
            && !s.revalidation_required.contains(&r.access_binding),
        "authentication",
    )?;
    binding(s, r)?;
    r.current(a.issued_ms, time)?;
    Ok(a)
}
pub(super) fn valid_local_session(s: &State, c: &ApplicationSession) -> bool {
    let Some(a) = c
        .local_admission
        .as_ref()
        .and_then(|id| s.local_admissions.get(id))
    else {
        return false;
    };
    let Ok(ceiling) = session_ceiling(s, &a.request) else {
        return false;
    };
    c.schema == "climax.application-session/2"
        && if a.request.owner_connection.as_ref().is_some_and(OwnerConnection::provider_connection) {
            c.provider_expires_ms.is_some_and(|expires| c.expires_ms <= expires)
        } else {c.provider_expires_ms.is_none()}
        && c.profile_id == "native-local"
        && c.profile_generation == a.credential_generation.to_string()
        && c.authority_generation == a.authority_generation
        && c.principal_id == a.request.principal
        && c.principal_generation == a.principal_generation
        && c.membership_revision == a.membership_revision
        && c.link_id == a.link_id
        && c.link_generation == a.link_generation
        && c.application == a.request.application
        && c.application_generation == a.request.application_generation
        && c.session_generation > 0
        && c.issued_ms >= a.issued_ms
        && a.request.lifetime().is_ok_and(|v| v.cap(c.expires_ms) == c.expires_ms)
        && c.expires_ms.saturating_sub(c.issued_ms) <= a.request.max_session_ms
        && if a.request.owner_connection.as_ref().is_some_and(OwnerConnection::provider_connection) {
            c.ceiling.is_subset(&ceiling)
        } else {
            // Preserve exactly the original upper bound for sessions issued
            // before file actions existed. A new grant needs a fresh login.
            ceiling == c.ceiling || (a.request.owner_connection.as_ref()
                .is_some_and(OwnerConnection::principal_connection)
                && ceiling.iter().filter(|k| !matches!(k.as_str(), "files.read" | "files.write"))
                    .eq(c.ceiling.iter()))
        }
}
pub(super) fn validate_admissions(s: &State) -> Result<()> {
    require(
        s.local_admissions
            .values()
            .filter(|a| a.revocation_revision.is_none() && a.request.active(s.last_now_ms))
            .count()
            <= MAX_RECORDS,
        "backpressure",
    )?;
    for (id, a) in &s.local_admissions {
        scalar(id, "id")?;
        scalar(&a.request.application, "id")?;
        binding(s, &a.request)?;
        require(
            id == &a.request.id
                && a.request.peer_uid != s.local_uid
                && a.request.application_generation > 0
                && (1..=86_400_000).contains(&a.request.max_session_ms)
                && a.request.lifetime().is_ok_and(|v| v.contains(a.issued_ms, a.issued_ms, 0).is_ok())
                && a.creation_revision <= s.installation.control_revision
                && a.authority_generation <= s.installation.authority_generation
                && a.credential_generation <= s.recovery_generation
                && s.links.contains_key(&a.link_id)
                && s.applications.contains_key(&a.request.application)
                && a.revocation_revision.is_none_or(|r| {
                    r >= a.creation_revision && r <= s.installation.control_revision
                }),
            "binding_mismatch",
        )?;
    }
    Ok(())
}
pub(super) fn validate_successor(s: &State, old: &State) -> Result<()> {
    for (id, a) in &old.local_admissions {
        let n = s.local_admissions.get(id).ok_or("recovery_required")?;
        let mut expected = a.clone();
        expected.revocation_revision = n.revocation_revision;
        require(
            *n == expected
                && (a.revocation_revision.is_none()
                    || a.revocation_revision == n.revocation_revision),
            "recovery_required",
        )?;
    }
    Ok(())
}
impl ControlAuthority {
    pub(super) fn local_session_record(&self, actor: &Actor) -> Option<&ApplicationSession> {
        match &actor.authentication {
            Authentication::Session { verifier, .. } => self
                .store
                .state
                .sessions
                .get(verifier)
                .filter(|s| s.local_admission.is_some()),
            _ => None,
        }
    }
    pub(super) fn dedicated_tunnel_session(&self, actor: &Actor) -> bool {
        self.local_session_record(actor).and_then(|s| s.local_admission.as_ref())
            .and_then(|id| self.store.state.local_admissions.get(id))
            .and_then(|a| a.request.owner_connection.as_ref())
            .is_some_and(OwnerConnection::principal_connection)
    }
    pub(super) fn local_session_peer(
        &self,
        actor: &Actor,
        peer: &LocalPeer,
        time: Time,
    ) -> Result<()> {
        if let Some(c) = self.local_session_record(actor) {
            let a =
                current_admission(&self.store.state, c.local_admission.as_ref().unwrap(), time)?;
            require(peer.uid == a.request.peer_uid, "authentication")?;
        }
        Ok(())
    }
    pub(super) fn local_resource(&self, actor: &Actor, resource: &Value, time: Time) -> Result<()> {
        if let Some(c) = self.local_session_record(actor) {
            let a =
                current_admission(&self.store.state, c.local_admission.as_ref().unwrap(), time)?;
            require(
                if a.request.owner_connection.as_ref().is_some_and(OwnerConnection::principal_connection) {
                    climax_contracts::authorization::scope_contains(
                        &binding(&self.store.state, &a.request)?["resource"], resource,
                        &self.store.state.installation.authority_id, None)
                } else { binding(&self.store.state, &a.request)?["resource"] == *resource },
                "permission_denied",
            )?;
        }
        Ok(())
    }
    /// Read-only readiness on the statically selected Application lane. Uses the
    /// exact issuance admission checks without creating a credential/session.
    pub(super) fn local_admission_status(
        &mut self, peer: &LocalPeer, application: &str, generation: u64, time: Time,
    ) -> Result<Value> {
        self.time(time)?;
        let s = &self.store.state;
        let a = s.local_admissions.values().find(|a| a.revocation_revision.is_none()
            && a.request.application == application && a.request.application_generation == generation
            && a.request.active(time.now_ms)).ok_or("authentication")?;
        let a = current_admission(s, &a.request.id, time)?;
        require(peer.uid == a.request.peer_uid, "authentication")?;
        let b = binding(s, &a.request)?;
        Ok(json!({"authority_id":s.installation.authority_id,"authority_generation":s.installation.authority_generation,
            "application":application,"application_generation":generation,"admission_expires_ms":a.request.expires_ms.or_else(|| match a.request.lifetime().ok()? { climax_contracts::validity::Validity::ExpiresAt {expires_ms} => Some(expires_ms), _ => None }),"validity":a.request.lifetime()?,
            "max_session_ms":a.request.max_session_ms,"principal_id":a.request.principal,"actions":b["actions"],"resource":b["resource"]}))
    }
    /// An application can surrender only its own admitted tunnel generation.
    /// The kernel-selected listener supplies the name and peer. Neither the
    /// caller nor a retained receipt gets to choose a replacement generation.
    pub(super) fn invalidate_tunnel(&mut self, peer: &LocalPeer, application: &str,
        generation: u64, context: &str, time: Time) -> Result<Value> {
        let state = &self.store.state;
        require(state.local_admissions.values().any(|row| {
            let r = &row.request;
            r.application == application && r.peer_uid == peer.uid
                && r.application_generation == generation
                && r.owner_connection.as_ref().is_some_and(|c|
                    (c.dedicated_tunnel() || c.read_only_trial()) && c.app_id == application
                        && c.context_digest == context)
        }), "authentication")?;
        let current = *state.applications.get(application).ok_or("authentication")?;
        require(generation <= current, "stale_generation")?;
        // This is a statement about the selected generation, not a claim
        // about who advanced it. A lost reply cannot rotate its successor.
        let retired = json!({"retired_generation": generation});
        if generation < current { return Ok(retired); }
        let expected = state.installation.control_revision;
        let mut next = self.candidate(time)?;
        let objects = management::advance_application(&mut next, application,
            generation.checked_add(1).ok_or("stale_generation")?)?;
        for row in next.local_admissions.values_mut().filter(|a|
            a.request.application == application && a.request.application_generation == generation) {
            row.revocation_revision.get_or_insert(next.installation.control_revision);
        }
        management::last_path_guard(&next, time)?;
        let digest = Self::body("invalidate_tunnel", &json!({"application":application,
            "generation":generation,"peer_uid":peer.uid,"context_digest":context}))?;
        let actor = format!("application-{}", hash(application.as_bytes()));
        self.commit_mode(next, &actor, &digest, expected, &digest, objects, false, true)?;
        Ok(retired)
    }
    pub fn issue_local_session(
        &mut self,
        peer: &LocalPeer,
        generation: u64,
        request: SessionRequest,
        time: Time,
    ) -> Result<(ManagementResult, Option<Secret>)> {
        self.issue_connection_session(peer, generation, request, None, time)
    }
    pub fn issue_connection_session(
        &mut self, peer: &LocalPeer, generation: u64, request: SessionRequest,
        connection: Option<&OwnerConnection>, time: Time,
    ) -> Result<(ManagementResult, Option<Secret>)> {
        require(!connection.is_some_and(OwnerConnection::provider_connection), "provider_evidence_required")?;
        self.issue_connection_session_inner(peer, generation, request, connection, None, time)
    }
    pub fn issue_verified_provider_session(&mut self, peer: &LocalPeer, generation: u64,
        request: SessionRequest, connection: &OwnerConnection, evidence: &providers::ProviderEvidence,
        context: &LoginContext, time: Time) -> Result<(ManagementResult, Option<Secret>)> {
        let proof = configuration_v2::verify_provider_connection(&self.store.state,peer, &request.application, generation,
            connection, evidence, context, time)?;
        self.issue_connection_session_inner(peer, generation, request, Some(connection), Some(proof), time)
    }
    fn issue_connection_session_inner(&mut self, peer: &LocalPeer, generation: u64, request: SessionRequest,
        connection: Option<&OwnerConnection>, proof: Option<VerifiedLogin>, time: Time,
    ) -> Result<(ManagementResult, Option<Secret>)> {
        require(connection.is_some_and(OwnerConnection::provider_connection) == proof.is_some(), "authentication")?;
        self.time(time)?;
        let s = &self.store.state;
        let a = s
            .local_admissions
            .values()
            .find(|a| {
                a.revocation_revision.is_none()
                    && a.request.application == request.application
                    && a.request.application_generation == generation
                    && a.request.active(time.now_ms)
            })
            .ok_or("authentication")?;
        let a = current_admission(s, &a.request.id, time)?;
        require(
            peer.uid == a.request.peer_uid && request.session_generation > 0
                && a.request.owner_connection.as_ref() == connection,
            "authentication",
        )?;
        scalar(&request.application_session, "id")?;
        let principal = a.request.principal.clone();
        let mut committed = json!({"admission":a.request.id,"request":request,"peer_uid":peer.uid});
        if let Some(proof) = &proof {
            committed["provider"] = json!({"issuer":proof.issuer,"subject":proof.subject,
                "context":proof.context,"issued_ms":proof.issued_ms,"expires_ms":proof.expires_ms,"ceiling":proof.ceiling});
        }
        let digest = Self::body("local_application_session", &committed)?;
        if let Some(r) = self.prior(
            &principal,
            &request.request_id,
            request.expected_revision,
            &digest,
        )? {
            return Ok((r, None));
        }
        let issued = time
            .now_ms
            .checked_sub(time.uncertainty_ms)
            .ok_or("untrusted_time")?;
        let expires = a.request.lifetime()?.cap(issued
            .checked_add(a.request.max_session_ms)
            .ok_or("untrusted_time")?
            .min(request.frontend_expires_ms)
            .min(proof.as_ref().map_or(u64::MAX, |proof| proof.expires_ms)));
        time.interval(issued, expires)?;
        let mut next = self.candidate(time)?;
        let mut origin = u64::MAX;
        let (mut current_generation, mut current_verifier) = (0, None);
        for old in next.sessions.values_mut().filter(|s| {
            s.application == request.application
                && s.application_session == request.application_session
        }) {
            require(
                old.session_generation < request.session_generation,
                "stale_generation",
            )?;
            // Complete classification piggybacks on the EXISTING ordinary
            // replacement loop: no extra count/deadline gate for legacy/new keys.
            origin = origin.min(old.creation_revision);
            if old.revocation_revision.is_none() && old.session_generation > current_generation {
                current_generation = old.session_generation;current_verifier = Some(old.verifier.clone());
            }
            old.revocation_revision
                .get_or_insert(next.installation.control_revision);
        }
        if a.request.owner_connection.as_ref().is_some_and(OwnerConnection::dedicated_tunnel) && proof.is_none() {
            let current = current_verifier.as_ref().map(|id| s.sessions.get(id).ok_or("authentication")).transpose()?;
            let mut budget = super::continuity::Budget::new(super::continuity::MAX_VISITS, 100);
            if s.session_continuity_version == Some(3) {
                if let Some(current) = current.filter(|_| origin >= s.session_continuity_revision.unwrap_or(u64::MAX)) {
                    require(self.store.lineage_index()?.selected(s, current, time)?, "authentication")?;
                }
            } else { super::continuity::require_safe_family_renewal(s, origin, current, time, &mut budget)?; }
        }
        // Only an unpublished candidate was edited above. No secret or durable
        // predecessor revocation exists if the guard rejected the request.
        let handle = Secret::generate()?;
        let verifier = handle.verifier("session", &s.installation.authority_id);
        let c = ApplicationSession {
            schema: "climax.application-session/2".into(),
            verifier: verifier.clone(),
            authority_id: s.installation.authority_id.clone(),
            authority_generation: a.authority_generation,
            principal_id: principal.clone(),
            principal_generation: a.principal_generation.clone(),
            membership_revision: a.membership_revision.clone(),
            link_id: a.link_id.clone(),
            link_generation: a.link_generation.clone(),
            profile_id: "native-local".into(),
            profile_generation: a.credential_generation.to_string(),
            application: request.application.clone(),
            application_generation: generation,
            application_session: request.application_session.clone(),
            session_generation: request.session_generation,
            ceiling: {
                let mut ceiling = session_ceiling(s, &a.request)?;
                // An older update controller can select the new reader while
                // retaining legacy write gates. A file grant itself requires
                // the new gate. Ordinary logins must not introduce its format.
                if a.request.owner_connection.as_ref().is_some_and(OwnerConnection::principal_connection)
                    && !s.access.iter().any(|(id, binding)| {
                        !s.revoked_access.contains(id) && !s.revalidation_required.contains(id)
                            && binding["subject"]["principal_id"] == principal
                            && FILE_ACTIONS.iter().any(|file| contains(&binding["actions"], file))
                    }) {
                    ceiling.retain(|action| !FILE_ACTIONS.contains(&action.as_str()));
                }
                if let Some(proof) = &proof { ceiling.retain(|action|proof.ceiling.contains(action)); }
                ceiling
            },
            issued_ms: issued,
            expires_ms: expires,
            provider_expires_ms: proof.as_ref().map(|proof|proof.expires_ms),
            creation_revision: s.installation.control_revision + 1,
            revocation_revision: None,
            local_admission: Some(a.request.id.clone()),
        };
        next.sessions.insert(verifier.clone(), c);
        let result = self.commit(
            next,
            &principal,
            &request.request_id,
            request.expected_revision,
            &digest,
            vec![verifier],
        )?;
        Ok((result, Some(handle)))
    }
}

#[cfg(test)]
mod tunnel_id_tests {
    use super::*;
    #[test]
    fn owner_connections_keep_legacy_ids_and_accept_only_canonical_namespaces() {
        for schema in ["climax.owner-connection/1","climax.owner-connection/2","climax.owner-connection/3"] {
            let connection=OwnerConnection {schema:schema.into(),tunnel_id:"tunnel_Legacy1".into(),
                app_id:"app".into(),boundary_ref:"stdio".into(),context_digest:"a".repeat(64),
                provider:None,connection_id:None,generation:None};
            for id in ["tunnel_Legacy1","tunnel_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
                let mut c=connection.clone();c.tunnel_id=id.into();assert!(c.validate().is_ok());
            }
            for id in ["tunnel_","tunnel_legacy_id","tunnel_AB12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "tunnel_abc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
                "tunnel_ab12_Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_éééé_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
                let mut c=connection.clone();c.tunnel_id=id.into();assert!(c.validate().is_err(),"{id:?}");
            }
        }
    }
}
