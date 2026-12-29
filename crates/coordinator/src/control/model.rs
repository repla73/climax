use super::*;

pub const SCHEMA: &str = "climax.control-authority/2";
pub const SEMANTICS: &str = "climax.authorization/1";
pub const UPDATE_DOMAIN: &str = "climax.control-policy-update/1";
pub const HOST_PROOF_DOMAIN: &str = "climax.control-host-consent/1";
pub const HOST_ACK_DOMAIN: &str = "climax.control-host-application/1";
pub const MAX_RECORDS: usize = 128;
// Four distinct connection grants per instance and 32 installation-management grants.
pub const MAX_ACCESS_BINDINGS: usize = 4 * 32 + 32;
pub const MAX_OUTBOX: usize = 128;
pub const FILE_ACTIONS: &[&str] = &["files.read", "files.write"];
pub const ACTIONS: &[&str] = &[
    "identity.self",
    "inventory.read",
    "operation.read",
    "operation.output.read",
    "execution.submit",
    "operation.cancel",
    "users.manage",
    "access.assign",
    "policy.manage",
    "hosts.enroll",
    "host.policy.manage",
];
pub const ADMIN: &[&str] = &[
    "identity.self",
    "users.manage",
    "access.assign",
    "policy.manage",
    "hosts.enroll",
    "host.policy.manage",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub authority_id: String,
    pub authority_generation: u64,
    pub control_revision: u64,
    pub initialized: bool,
    pub maintenance: bool,
    pub issuer_fenced: bool,
    pub signing_key: Vec<u8>,
    pub mode: Mode,
    pub offline_window_ms: u64,
    pub semantics: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Online,
    BoundedOffline,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Active,
    Suspended,
    Retired,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Member {
    pub principal: Value,
    pub membership: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    pub contract: Value,
    pub retired: bool,
    pub successor: Option<String>,
    pub changed_revision: u64,
    pub overlap_expires_ms: Option<u64>,
}
impl Profile {
    pub(super) fn valid_until(&self, issued: u64, expires: u64, time: Time) -> Result<u64> {
        require(!self.retired, "authentication")?;
        let limit = number(&self.contract["verification_expires_ms"])?;
        let end = expires.min(limit).min(self.overlap_expires_ms.unwrap_or(limit));
        time.interval(issued, end)?;
        Ok(end)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entitlement {
    pub contract: Value,
    pub revoked: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSession {
    pub schema: String,
    pub verifier: String,
    pub authority_id: String,
    pub authority_generation: u64,
    pub principal_id: String,
    pub principal_generation: String,
    pub membership_revision: String,
    pub link_id: String,
    pub link_generation: String,
    pub profile_id: String,
    pub profile_generation: String,
    pub application: String,
    pub application_generation: u64,
    pub application_session: String,
    pub session_generation: u64,
    pub ceiling: BTreeSet<String>,
    pub issued_ms: u64,
    pub expires_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_expires_ms: Option<u64>,
    pub creation_revision: u64,
    pub revocation_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_admission: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HostRegistration {
    pub enrollment: Value,
    pub evidence_key: Vec<u8>,
    pub channel_fingerprint: String,
    pub supported_modes: BTreeSet<String>,
    pub consent: Signed,
    pub challenge: String,
    pub expires_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HostRecord {
    pub registration: HostRegistration,
    pub revoked: bool,
    pub revocation_update: Option<Signed>,
    pub last_application_observed_ms: Option<u64>,
    pub accepted_generation: Option<u64>,
    pub applied_revision: Option<u64>,
    pub applied_digest: Option<String>,
    pub last_evidence_expiry_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_lease_retained: Option<bool>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PolicyUpdate {
    pub schema: String,
    pub authority_id: String,
    pub authority_generation: u64,
    pub control_revision: u64,
    pub semantics: String,
    pub policy_digest: String,
    pub host: Value,
    pub observed_ceiling_digest: String,
    pub mode: Mode,
    pub offline_window_ms: u64,
    pub maintenance: bool,
    pub affected: BTreeSet<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Publication {
    // Exact signed replacement, frozen at its control revision. Historical S2
    // rows remain readable; a missing native image cannot be used for issuance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Value>,
    pub update: PolicyUpdate,
    pub digest: String,
    pub signed: Signed,
    pub applied: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagementResult {
    pub schema: String,
    pub actor: String,
    pub request_id: String,
    pub change_digest: String,
    pub expected_revision: u64,
    pub committed_revision: u64,
    pub object_ids: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Setup {
    pub verifier: String,
    pub transaction: String,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub profile: Option<Value>,
    pub consumed: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub schema: String,
    /// Prospective writer epoch. Absence never implies historical provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_continuity_revision: Option<u64>,
    /// Explicit admitted coexistence semantics; absent means frozen /1 history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_continuity_version: Option<u8>,
    pub installation: Installation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<super::configuration::ManagedConfiguration>,
    pub local_uid: u32,
    pub recovery_verifier: String,
    pub recovery_generation: u64,
    pub recovery_reason: Option<String>,
    pub recovery_open: bool,
    pub host_challenges: BTreeMap<String, Value>,
    pub last_now_ms: u64,
    pub members: BTreeMap<String, Member>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, super::groups::PermissionGroup>,
    pub links: BTreeMap<String, Value>,
    pub profiles: BTreeMap<String, Profile>,
    pub sessions: BTreeMap<String, ApplicationSession>,
    pub applications: BTreeMap<String, u64>,
    pub access: BTreeMap<String, Value>,
    pub revoked_access: BTreeSet<String>,
    pub entitlements: BTreeMap<String, Entitlement>,
    pub hosts: BTreeMap<String, HostRecord>,
    pub results: BTreeMap<String, ManagementResult>,
    pub setups: BTreeMap<String, Setup>,
    pub used_proofs: BTreeSet<String>,
    pub outbox: BTreeMap<String, Publication>,
    pub revalidation_required: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub local_admissions: BTreeMap<String, super::local_session::LocalAdmission>,
}
impl State {
    pub fn new(
        authority_id: String,
        local_uid: u32,
        recovery_verifier: String,
        key: Vec<u8>,
    ) -> Self {
        Self {
            schema: SCHEMA.into(),
            session_continuity_revision: None,
            session_continuity_version: None,
            installation: Installation {
                authority_id,
                authority_generation: 1,
                control_revision: 0,
                initialized: false,
                maintenance: false,
                issuer_fenced: false,
                signing_key: key,
                mode: Mode::Online,
                offline_window_ms: 900_000,
                semantics: SEMANTICS.into(),
            },
            configuration: None,
            local_uid,
            recovery_verifier,
            recovery_generation: 1,
            recovery_reason: None,
            recovery_open: false,
            host_challenges: BTreeMap::new(),
            last_now_ms: 0,
            members: BTreeMap::new(),
            groups: BTreeMap::new(),
            links: BTreeMap::new(),
            profiles: BTreeMap::new(),
            sessions: BTreeMap::new(),
            applications: BTreeMap::new(),
            access: BTreeMap::new(),
            revoked_access: BTreeSet::new(),
            entitlements: BTreeMap::new(),
            hosts: BTreeMap::new(),
            results: BTreeMap::new(),
            setups: BTreeMap::new(),
            used_proofs: BTreeSet::new(),
            outbox: BTreeMap::new(),
            revalidation_required: BTreeSet::new(),
            local_admissions: BTreeMap::new(),
        }
    }
    pub fn subject(&self, principal: &str) -> Value {
        json!({"schema":"climax.native-subject/1","authority_id":self.installation.authority_id,"principal_id":principal})
    }
    pub fn eligible(&self, principal: &str) -> Result<&Member> {
        let m = self.members.get(principal).ok_or("not_admitted")?;
        require(
            m.principal["status"] == "active" && m.membership["status"] == "eligible",
            "not_admitted",
        )?;
        Ok(m)
    }
    pub fn owner(&self, principal: &str) -> bool {
        self.eligible(principal).is_ok()
            && ["users.manage", "access.assign", "policy.manage"]
                .iter()
                .all(|a| self.allows(principal, a))
    }
    pub fn allows(&self, principal: &str, action: &str) -> bool {
        self.eligible(principal).is_ok() && self.access.iter().any(|(id, b)| self.binding_allows_owner_action(principal, action, id, b))
    }
    // Candidate IDs are a complete, ordered active projection of the checked
    // immutable State, not authorization results. Recheck every live predicate.
    pub(super) fn owner_from_access(&self, principal: &str, access: &[String]) -> bool {
        self.eligible(principal).is_ok()
            && ["users.manage", "access.assign", "policy.manage"].iter()
                .all(|action| self.allows_from_access(principal, action, access))
    }
    fn allows_from_access(&self, principal: &str, action: &str, access: &[String]) -> bool {
        self.eligible(principal).is_ok() && access.iter().any(|id|
            self.access.get(id).is_some_and(|binding|
                self.binding_allows_owner_action(principal, action, id, binding)))
    }
    fn binding_allows_owner_action(&self, principal: &str, action: &str, id: &str, b: &Value) -> bool {
            !self.revoked_access.contains(id)
                && !self.revalidation_required.contains(id)
                && climax_contracts::authorization::binding_allows(
                    b,
                    &self.subject(principal),
                    action,
                    &json!({"kind":"installation","authority_id":self.installation.authority_id}),
                    &self.installation.authority_id,
                    None,
                )
    }

    // Lifecycle changes can restore access even when the target cannot act now.
    // Use the same binding, revocation and revalidation rules as a live check.
    pub(super) fn retained_privilege(&self, principal: &str) -> bool {
        ADMIN[1..].iter().any(|action| self.access.iter().any(|(id, binding)|
            self.binding_allows_owner_action(principal, action, id, binding)))
    }
    pub fn result_key(actor: &str, id: &str) -> String {
        hash(format!("{actor}\0{id}").as_bytes())
    }
    pub(super) fn prior_result(&self, actor: &str, id: &str, expected: u64,
        digest: &str) -> Result<Option<ManagementResult>> {
        scalar(id, "id")?;
        if let Some(result) = self.results.get(&Self::result_key(actor, id)) {
            require(result.change_digest == digest && result.expected_revision == expected,
                "request_conflict")?;
            return Ok(Some(result.clone()));
        }
        require(expected == self.installation.control_revision, "revision_conflict")?;
        Ok(None)
    }
    pub(crate) fn active_access_count(&self) -> usize {
        self.access.keys().filter(|id| !self.revoked_access.contains(*id)
            && !self.revalidation_required.contains(*id)).count()
    }

    pub fn validate(&self) -> Result<()> {
        require(self.session_continuity_version.is_none_or(|version|
            [2,3].contains(&version) && self.session_continuity_revision.is_some()), "unsupported_schema")?;
        require(self.session_continuity_revision.is_none_or(|revision|
            revision > 0 && revision <= self.installation.control_revision), "schema_invalid")?;
        require(
            self.schema == SCHEMA && self.installation.semantics == SEMANTICS,
            "unsupported_schema",
        )?;
        native(
            &self.subject("00000000000000000000000000000000"),
            "native-subject",
        )?;
        require(
            self.installation.authority_generation > 0
                && self.installation.control_revision <= 9_007_199_254_740_991
                && self.installation.signing_key.len() == 32
                && self.recovery_generation > 0
                && (1000..=86_400_000).contains(&self.installation.offline_window_ms),
            "schema_invalid",
        )?;
        scalar(&self.recovery_verifier, "digest")?;
        // These bound current configuration, not the installation's lifetime.
        // Closed records remain authenticated matching/replay/tombstone history.
        require(
            self.members
                .values()
                .filter(|m| {
                    m.principal["status"] != "retired" && m.membership["status"] != "retired"
                })
                .count()
                <= MAX_RECORDS
                && self
                    .links
                    .values()
                    .filter(|l| l["status"] == "active")
                    .count()
                    <= MAX_RECORDS
                && self.profiles.values().filter(|p| !p.retired).count() <= 32
                && self
                    .sessions
                    .values()
                    .filter(|s| s.revocation_revision.is_none() && s.expires_ms > self.last_now_ms)
                    .count()
                    <= MAX_RECORDS
                && self.active_access_count() <= MAX_ACCESS_BINDINGS
                && self
                    .entitlements
                    .values()
                    .filter(|e| {
                        !e.revoked
                            && climax_contracts::validity::entitlement(&e.contract)
                                .is_ok_and(|v| v.contains(0, self.last_now_ms, 0).is_ok())
                    })
                    .count()
                    <= MAX_RECORDS
                && self.hosts.values().filter(|h| !h.revoked).count() <= 32
                && self
                    .setups
                    .values()
                    .filter(|s| !s.consumed && s.expires_ms > self.last_now_ms)
                    .count()
                    <= 8
                && self.outbox.len() <= MAX_OUTBOX
                && self
                    .host_challenges
                    .values()
                    .filter(|c| {
                        c["expires_ms"]
                            .as_u64()
                            .is_some_and(|end| end > self.last_now_ms)
                    })
                    .count()
                    <= 32,
            "backpressure",
        )?;
        require(
            self.installation.initialized || (self.members.is_empty() && self.groups.is_empty()),
            "recovery_required",
        )?;
        for (id, m) in &self.members {
            native(&m.principal, "principal")?;
            native(&m.membership, "membership")?;
            require(
                m.principal["subject"] == self.subject(id)
                    && m.membership["subject"] == self.subject(id),
                "binding_mismatch",
            )?;
        }
        let mut accounts = BTreeMap::new();
        let mut active_accounts = BTreeSet::new();
        for (id, l) in &self.links {
            native(l, "login-link")?;
            let principal = string(&l["subject"]["principal_id"])?;
            require(
                l["id"] == *id
                    && l["subject"] == self.subject(principal)
                    && self.members.contains_key(principal),
                "binding_mismatch",
            )?;
            // Preserve account ownership even after revocation; replacement never reassigns a person.
            let account = canonical(&l["account"])?;
            if let Some(owner) = accounts.insert(account.clone(), principal) {
                require(owner == principal, "account_conflict")?;
            }
            if l["status"] == "active" {
                require(active_accounts.insert(account), "account_conflict")?;
            }
            for p in strings(&l["profile_ids"])? {
                require(self.profiles.contains_key(p), "binding_mismatch")?;
            }
        }
        for (id, p) in &self.profiles {
            native(&p.contract, "provider-profile")?;
            require(p.contract["id"] == *id, "binding_mismatch")?;
        }
        for (id, b) in &self.access {
            native(b, "access-binding")?;
            let p = string(&b["subject"]["principal_id"])?;
            require(
                b["id"] == *id && b["subject"] == self.subject(p) && self.members.contains_key(p),
                "binding_mismatch",
            )?;
            for e in strings(&b["entitlement_ids"])? {
                let e = self.entitlements.get(e).ok_or("binding_mismatch")?;
                require(
                    e.contract["subject"] == b["subject"]
                        && e.contract["resource"] == b["resource"],
                    "binding_mismatch",
                )?;
            }
        }
        for (id, e) in &self.entitlements {
            native(&e.contract, "execution-entitlement")?;
            let p = string(&e.contract["subject"]["principal_id"])?;
            require(
                e.contract["id"] == *id
                    && e.contract["subject"] == self.subject(p)
                    && self.members.contains_key(p),
                "binding_mismatch",
            )?;
        }
        require(
            self.revoked_access
                .iter()
                .all(|id| self.access.contains_key(id))
                && self
                    .revalidation_required
                    .iter()
                    .all(|id| self.access.contains_key(id)),
            "binding_mismatch",
        )?;
        super::groups::validate(self)?;
        super::local_session::validate_admissions(self)?;
        super::configuration::validate(self)?;
        for (id, s) in &self.sessions {
            scalar(id, "digest")?;
            require(
                ((s.local_admission.is_none() && s.schema == "climax.application-session/1"
                        && s.provider_expires_ms.is_some_and(|end| s.expires_ms <= end)
                        && self.profiles.contains_key(&s.profile_id))
                        || super::local_session::valid_local_session(self, s))
                    && *id == s.verifier
                    && s.authority_id == self.installation.authority_id
                    && s.authority_generation <= self.installation.authority_generation
                    && s.issued_ms < s.expires_ms
                    && self.members.contains_key(&s.principal_id)
                    && self.links.contains_key(&s.link_id)
                    && s.creation_revision <= self.installation.control_revision,
                "binding_mismatch",
            )?;
            require(
                s.ceiling.iter().all(|a| ACTIONS.contains(&a.as_str()) || FILE_ACTIONS.contains(&a.as_str())),
                "schema_invalid",
            )?;
        }
        for (id, h) in &self.hosts {
            require(h.policy_lease_retained.is_none() || h.policy_lease_retained==Some(true),"schema_invalid")?;
            let r = &h.registration;
            native(&r.enrollment, "host-enrollment")?;
            let consent: Value = r.consent.verify(HOST_PROOF_DOMAIN, &r.evidence_key)?;
            require(
                consent
                    == json!({"enrollment":r.enrollment,"channel_fingerprint":r.channel_fingerprint,"supported_modes":r.supported_modes,"challenge":r.challenge,"expires_ms":r.expires_ms})
                    && self.used_proofs.contains(&format!("host:{}", r.challenge)),
                "authentication",
            )?;
            require(
                h.applied_revision.is_some() == h.applied_digest.is_some()
                    && h.applied_revision
                        .is_none_or(|rev| rev <= self.installation.control_revision)
                    && h.accepted_generation.is_none_or(|generation| {
                        generation <= self.installation.authority_generation
                    }),
                "binding_mismatch",
            )?;
            require(
                h.registration.enrollment["target"]["host_ref"] == *id
                    && h.registration.enrollment["policy"]["authority_id"]
                        == self.installation.authority_id
                    && h.registration.evidence_key.len() == 32,
                "binding_mismatch",
            )?;
            scalar(&h.registration.channel_fingerprint, "digest")?;
            require(
                h.revoked == h.revocation_update.is_some(),
                "binding_mismatch",
            )?;
            if let Some(signed) = &h.revocation_update {
                let update: PolicyUpdate =
                    signed.verify(UPDATE_DOMAIN, &self.installation.signing_key)?;
                require(
                    update.schema == "climax.control-policy-update/1"
                        && update.semantics == SEMANTICS
                        && update.host == h.registration.enrollment["target"]
                        && update.authority_id == self.installation.authority_id
                        && update.authority_generation == self.installation.authority_generation
                        && update.observed_ceiling_digest
                            == h.registration.enrollment["local_ceiling_digest"]
                        && update.maintenance
                        && update.control_revision <= self.installation.control_revision,
                    "binding_mismatch",
                )?;
            }
        }
        for (key, r) in &self.results {
            require(
                *key == Self::result_key(&r.actor, &r.request_id)
                    && r.schema == "climax.management-result/1"
                    && r.expected_revision <= r.committed_revision
                    && r.committed_revision <= self.installation.control_revision,
                "binding_mismatch",
            )?;
            scalar(&r.request_id, "id")?;
            scalar(&r.change_digest, "digest")?;
        }
        for (id, s) in &self.setups {
            require(
                *id == s.transaction
                    && s.issued_ms < s.expires_ms
                    && s.expires_ms - s.issued_ms <= 300_000
                    && (!self.installation.initialized || s.consumed),
                "binding_mismatch",
            )?;
            scalar(&s.verifier, "digest")?;
            if let Some(p) = &s.profile {
                native(p, "provider-profile")?;
            }
        }
        for (id, p) in &self.outbox {
            if let Some(policy) = &p.policy {
                require(
                    hash(&climax_contracts::authorization::snapshot_bytes(policy)?)
                        == p.update.policy_digest,
                    "binding_mismatch",
                )?;
                climax_contracts::authorization::Policy::new(policy.clone())?;
            }
            require(
                *id == publication_key(
                    p.update.control_revision,
                    string(&p.update.host["host_ref"])?,
                ) && p.digest == hash(&encode(&p.update)?)
                    && p.update.authority_id == self.installation.authority_id
                    && p.update.control_revision <= self.installation.control_revision,
                "binding_mismatch",
            )?;
            let decoded: PolicyUpdate = p
                .signed
                .verify(UPDATE_DOMAIN, &self.installation.signing_key)?;
            require(decoded == p.update, "authentication")?;
        }
        // Complete native images validate their individual records, without
        // applying one wire-record limit to retained security state.
        climax_contracts::authorization::Policy::new(self.policy())?;
        Ok(())
    }
    pub fn successor(&self, old: &Self) -> Result<()> {
        require(old.session_continuity_version.is_none()
            || self.session_continuity_version == old.session_continuity_version
            || (old.session_continuity_version == Some(2) && self.session_continuity_version == Some(3)), "recovery_required")?;
        require(self.session_continuity_version.is_none_or(|version|
            [2,3].contains(&version) && self.session_continuity_revision.is_some()), "recovery_required")?;
        require(old.session_continuity_revision.is_none()
            || self.session_continuity_revision == old.session_continuity_revision,
            "recovery_required")?;
        if let Some(revision) = self.session_continuity_revision {
            require(revision > 0 && revision <= self.installation.control_revision,
                "recovery_required")?;
            if old.session_continuity_revision.is_none() {
                require(revision == self.installation.control_revision
                    && (self.session_continuity_version.is_some() || old.sessions.is_empty()),
                    "legacy_session_continuity_unqualified")?;
            }
        }
        require(
            self.installation.authority_id == old.installation.authority_id
                && self.local_uid == old.local_uid
                && self.installation.signing_key == old.installation.signing_key
                && self.installation.authority_generation >= old.installation.authority_generation
                && self.installation.control_revision >= old.installation.control_revision
                && self.last_now_ms >= old.last_now_ms
                && (!old.installation.initialized || self.installation.initialized)
                && self.recovery_generation >= old.recovery_generation
                && self.used_proofs.is_superset(&old.used_proofs)
                && self.revoked_access.is_superset(&old.revoked_access),
            "recovery_required",
        )?;
        for (id, m) in &old.members {
            let n = self.members.get(id).ok_or("recovery_required")?;
            require(
                n.principal["subject"] == m.principal["subject"]
                    && n.principal["kind"] == m.principal["kind"]
                    && number(&n.principal["generation"])? >= number(&m.principal["generation"])?
                    && (m.principal["status"] != "retired" || n.principal["status"] == "retired")
                    && (m.membership["status"] != "retired" || n.membership["status"] == "retired"),
                "recovery_required",
            )?;
        }
        for (id, l) in &old.links {
            let n = self.links.get(id).ok_or("recovery_required")?;
            require(
                n["account"] == l["account"]
                    && n["subject"] == l["subject"]
                    && (l["status"] != "revoked" || n["status"] == "revoked")
                    && number(&n["generation"])? >= number(&l["generation"])?,
                "recovery_required",
            )?;
        }
        for (id, p) in &old.profiles {
            let n = self.profiles.get(id).ok_or("recovery_required")?;
            require(
                (!p.retired || n.retired)
                    && number(&n.contract["generation"])? >= number(&p.contract["generation"])?,
                "recovery_required",
            )?;
        }
        for (id, e) in &old.entitlements {
            let n = self.entitlements.get(id).ok_or("recovery_required")?;
            require(
                n.contract == e.contract && (!e.revoked || n.revoked),
                "recovery_required",
            )?;
        }
        for (id, b) in &old.access {
            require(self.access.get(id) == Some(b), "recovery_required")?;
        }
        for (id, host) in &old.hosts {
            if host.policy_lease_retained==Some(true) {require(self.hosts.get(id).is_some_and(|h|h.policy_lease_retained==Some(true)),"invalid_transition")?;}
            let next = self.hosts.get(id).ok_or("recovery_required")?;
            require(
                next.registration == host.registration
                    && (!host.revoked || next.revoked)
                    && host
                        .applied_revision
                        .is_none_or(|r| next.applied_revision.is_some_and(|n| n >= r)),
                "recovery_required",
            )?;
            if let Some(previous) = &host.revocation_update {
                let signed = next.revocation_update.as_ref().ok_or("recovery_required")?;
                if signed != previous {
                    let renewed: PolicyUpdate =
                        signed.verify(UPDATE_DOMAIN, &self.installation.signing_key)?;
                    // A new generation needs a new delivery identity. The permanent
                    // revocation/registration above survives; routine revisions may
                    // not rewrite an already issued notice in the same generation.
                    require(
                        self.installation.authority_generation
                            > old.installation.authority_generation
                            && renewed.authority_generation
                                == self.installation.authority_generation
                            && renewed.control_revision == self.installation.control_revision
                            && renewed.control_revision > old.installation.control_revision,
                        "recovery_required",
                    )?;
                }
            }
        }
        for (id, generation) in &old.applications {
            require(
                self.applications.get(id).is_some_and(|n| n >= generation),
                "recovery_required",
            )?;
        }
        super::groups::successor(self, old)?;
        super::local_session::validate_successor(self, old)?;
        for (id, r) in &old.results {
            require(self.results.get(id) == Some(r), "recovery_required")?;
        }
        for (id, s) in &old.sessions {
            let n = self.sessions.get(id).ok_or("recovery_required")?;
            let mut expected = s.clone();
            expected.revocation_revision = n.revocation_revision;
            require(
                *n == expected
                    && (s.revocation_revision.is_none()
                        || s.revocation_revision == n.revocation_revision),
                "recovery_required",
            )?;
        }
        Ok(())
    }
    pub fn revoke_sessions(
        &mut self,
        principal: Option<&str>,
        profile: Option<&str>,
        link: Option<&str>,
    ) {
        let revision = self.installation.control_revision;
        for s in self.sessions.values_mut() {
            if principal.is_none_or(|p| s.principal_id == p)
                && profile.is_none_or(|p| s.profile_id == p)
                && link.is_none_or(|l| s.link_id == l)
            {
                s.revocation_revision.get_or_insert(revision);
            }
        }
    }
    pub fn policy(&self) -> Value {
        let members: BTreeMap<_, _> = self
            .members
            .iter()
            .filter(|(id, _)| self.eligible(id).is_ok())
            .collect();
        let links: BTreeMap<_, _> = self
            .links
            .iter()
            .filter(|(_, l)| {
                l["status"] == "active"
                    && l["subject"]["principal_id"]
                        .as_str()
                        .is_some_and(|id| members.contains_key(&id.to_owned()))
            })
            .collect();
        let profiles: BTreeMap<_, _> = self.profiles.iter().filter(|(_, p)| !p.retired).collect();
        let access: BTreeMap<_, _> = self
            .access
            .iter()
            .filter(|(id, b)| {
                !self.revoked_access.contains(*id)
                    && !self.revalidation_required.contains(*id)
                    && b["subject"]["principal_id"]
                        .as_str()
                        .is_some_and(|id| members.contains_key(&id.to_owned()))
            })
            .collect();
        // Expiry denies new admission in the evaluator. Retain unrevoked rows
        // so an unrelated publication cannot turn admission expiry into a
        // cancellation of already issued work.
        let entitlements: BTreeMap<_, _> = self
            .entitlements
            .iter()
            .filter(|(_, e)| {
                !e.revoked
                    && e.contract["subject"]["principal_id"]
                        .as_str()
                        .is_some_and(|id| members.contains_key(&id.to_owned()))
            })
            .collect();
        let credentials:BTreeMap<_,_>=self.sessions.values().filter(|s|(s.local_admission.is_none() || s.local_admission.as_ref().is_some_and(|id|
            super::local_session::current_admission(self,id,Time{now_ms:self.last_now_ms,uncertainty_ms:0})
                .is_ok_and(|a|a.request.owner_connection.as_ref().is_some_and(OwnerConnection::principal_connection)
                    && super::local_session::valid_local_session(self,s)))) && s.revocation_revision.is_none()
            && s.authority_generation==self.installation.authority_generation
            && members.contains_key(&s.principal_id) && self.applications.get(&s.application)==Some(&s.application_generation))
            .map(|s|{
                let reference=hash(format!("climax.session-reference/1\0{}",s.verifier).as_bytes());
                let actor=json!({"schema":"climax.authenticated-actor/1","subject":self.subject(&s.principal_id),
                    "principal_generation":s.principal_generation,"membership_revision":s.membership_revision,
                    "link":{"id":s.link_id,"generation":s.link_generation},"profile":{"id":s.profile_id,"generation":s.profile_generation},
                    "application":{"id":s.application,"session_ref":reference,"generation":s.session_generation.to_string()},
                    "credential_ceiling":s.ceiling,"credential_expires_ms":s.expires_ms});
                (reference,actor)
            }).collect();
        json!({"schema":"climax.control-policy/3","installation":self.installation,"members":members,"links":links,"profiles":profiles,"access":access,"entitlements":entitlements,
            "credentials":credentials,"local_credential_generation":self.recovery_generation})
    }
    pub fn publish(&mut self, signing: &SigningKey, affected: BTreeSet<String>) -> Result<()> {
        // Complete replacement snapshots supersede delivery work, not retained
        // identity/history. One pending update per currently enrolled host.
        self.outbox.clear();
        let policy = self.policy();
        let bytes = climax_contracts::authorization::snapshot_bytes(&policy)?;
        climax_host_channel::snapshot::check_snapshot_size(bytes.len())?;
        let policy_digest = hash(&bytes);
        for (id, h) in &mut self.hosts {
            if let Some(signed) = &h.revocation_update {
                let notice: PolicyUpdate =
                    signed.verify(UPDATE_DOMAIN, &self.installation.signing_key)?;
                if notice.authority_generation == self.installation.authority_generation {
                    continue;
                }
            }
            let update = PolicyUpdate {
                schema: "climax.control-policy-update/1".into(),
                authority_id: self.installation.authority_id.clone(),
                authority_generation: self.installation.authority_generation,
                control_revision: self.installation.control_revision,
                semantics: SEMANTICS.into(),
                policy_digest: policy_digest.clone(),
                host: h.registration.enrollment["target"].clone(),
                observed_ceiling_digest: string(
                    &h.registration.enrollment["local_ceiling_digest"],
                )?
                .into(),
                mode: self.installation.mode,
                offline_window_ms: self.installation.offline_window_ms,
                maintenance: self.installation.maintenance
                    || self.installation.issuer_fenced
                    || h.revoked,
                affected: affected.clone(),
            };
            let p = Publication {
                policy: Some(policy.clone()),
                digest: hash(&encode(&update)?),
                signed: signing.sign(UPDATE_DOMAIN, &update)?,
                update,
                applied: false,
            };
            if h.revoked {
                // Retain one exact notice for the current authority generation.
                // Recovery renews delivery without clearing the host tombstone or
                // making disconnected retired hosts occupy live delivery slots.
                h.revocation_update = Some(p.signed);
                continue;
            }
            require(
                self.outbox
                    .insert(publication_key(self.installation.control_revision, id), p)
                    .is_none(),
                "revision_conflict",
            )?;
        }
        require(self.outbox.len() <= MAX_OUTBOX, "backpressure")
    }
}
pub(crate) fn publication_key(revision: u64, host: &str) -> String {
    format!("{revision}:{host}")
}
pub(crate) fn scalar(v: &str, name: &str) -> Result<()> {
    climax_contracts::schema::validate(&json!(v), name)
}
pub(crate) fn native(v: &Value, name: &str) -> Result<()> {
    climax_contracts::native::Record::decode(&canonical(v)?, name, true).map(|_| ())
}
pub(crate) fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or("schema_invalid")
}
pub(crate) fn number(v: &Value) -> Result<u64> {
    v.as_u64()
        .map(Ok)
        .unwrap_or_else(|| string(v)?.parse().map_err(|_| "schema_invalid"))
}
pub(crate) fn strings(v: &Value) -> Result<Vec<&str>> {
    v.as_array()
        .ok_or("schema_invalid")?
        .iter()
        .map(string)
        .collect()
}
pub(crate) fn contains(v: &Value, a: &str) -> bool {
    v.as_array().is_some_and(|v| v.iter().any(|s| s == a))
}
