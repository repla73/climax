use super::*;
use std::{fs::File, io::Read, os::unix::net::UnixStream};

/// Secret material has no Debug/Serialize implementation. Only the protected
/// local operator or server-side session custodian receives these bytes once.
pub struct Secret([u8; 32]);
impl Secret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn random() -> Result<Self> {
        Self::generate()
    }
    pub(crate) fn generate() -> Result<Self> {
        let mut bytes = [0; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|_| "entropy_unavailable")?;
        Ok(Self(bytes))
    }
    pub(crate) fn verifier(&self, purpose: &str, authority: &str) -> String {
        let mut bytes = format!("climax.control-secret/1\0{purpose}\0{authority}\0").into_bytes();
        bytes.extend(self.0);
        hash(&bytes)
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
pub(crate) fn random_id() -> Result<String> {
    Ok(climax_contracts::canonical::hex(
        &Secret::generate()?.0[..16],
    ))
}

/// Obtained from a connected protected Unix socket, never from a request UID.
/// The installer owns endpoint permissions; applications cannot serialize this.
pub struct LocalPeer {
    pub(crate) uid: u32,
}
impl LocalPeer {
    #[cfg(target_os = "linux")]
    pub fn from_stream(stream: &UnixStream) -> Result<Self> {
        let c = rustix::net::sockopt::socket_peercred(stream).map_err(|_| "authentication")?;
        Ok(Self {
            uid: c.uid.as_raw(),
        })
    }
    #[cfg(not(target_os = "linux"))]
    pub fn from_stream(_stream: &UnixStream) -> Result<Self> {
        Err("unsupported_local_peer")
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Time {
    pub now_ms: u64,
    pub uncertainty_ms: u64,
}
impl Time {
    pub(crate) fn interval(self, issued: u64, expires: u64) -> Result<()> {
        require(
            self.now_ms
                .checked_sub(self.uncertainty_ms)
                .is_some_and(|n| n >= issued)
                && self
                    .now_ms
                    .checked_add(self.uncertainty_ms)
                    .is_some_and(|n| n < expires),
            "expired",
        )
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoginContext {
    pub audience: String,
    pub resource: String,
    pub client: String,
    pub frontend: String,
    pub context_digest: String,
}
/// Output of an authority-owned verifier, never a decoded management request.
/// S4 adapters must independently validate original credentials. The core also
/// checks every returned issuer/context/lifetime/ceiling against selected trust.
pub struct VerifiedLogin {
    pub issuer: String,
    pub subject: String,
    pub token_type: String,
    pub context: LoginContext,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub ceiling: BTreeSet<String>,
}
pub trait ProviderVerifier: Send + Sync {
    fn validate_profile(&self, profile: &Value) -> Result<()>;
    fn verify(
        &self,
        profile: &Value,
        original_evidence: &[u8],
        context: &LoginContext,
        time: Time,
    ) -> Result<VerifiedLogin>;
}
/// Default release boundary: no external provider is advertised as verified.
pub struct NoExternalProviders;
impl ProviderVerifier for NoExternalProviders {
    fn validate_profile(&self, _: &Value) -> Result<()> {
        Err("unsupported_verifier")
    }
    fn verify(&self, _: &Value, _: &[u8], _: &LoginContext, _: Time) -> Result<VerifiedLogin> {
        Err("unsupported_verifier")
    }
}
/// In-process, non-deserializable proof, freshly produced by this authority.
#[derive(Clone, Serialize)]
pub struct LoginProof {
    pub(super) authority: String,
    pub(super) authority_generation: u64,
    pub(super) nonce: String,
    pub(super) profile: Value,
    pub(super) account: Value,
    pub(super) context: LoginContext,
    pub(super) issued_ms: u64,
    pub(super) expires_ms: u64,
    pub(super) ceiling: BTreeSet<String>,
}
impl LoginProof {
    pub(crate) fn validate(&self, state: &State, time: Time) -> Result<()> {
        require(
            self.authority == state.installation.authority_id
                && self.authority_generation == state.installation.authority_generation
                && !state.used_proofs.contains(&self.nonce),
            "authentication",
        )?;
        time.interval(self.issued_ms, self.expires_ms)?;
        let p = state
            .profiles
            .get(string(&self.profile["id"])?)
            .ok_or("authentication")?;
        require(p.contract == self.profile, "authentication")?;
        p.valid_until(self.issued_ms, self.expires_ms, time)?;
        Ok(())
    }
}
pub(crate) fn prove(
    state: &State,
    profile: &Value,
    verifier: &dyn ProviderVerifier,
    evidence: &[u8],
    context: &LoginContext,
    time: Time,
) -> Result<LoginProof> {
    native(profile, "provider-profile")?;
    require(
        profile["mechanism"] != "native_local" && evidence.len() <= 131072,
        "authentication",
    )?;
    verifier.validate_profile(profile)?;
    let login = verifier.verify(profile, evidence, context, time)?;
    require(
        login.issuer == profile["issuer"]
            && login.token_type == profile["token_type"]
            && login.context == *context
            && contains(&profile["audiences"], &context.audience)
            && contains(&profile["resources"], &context.resource)
            && contains(&profile["clients"], &context.client)
            && contains(&profile["frontend_ids"], &context.frontend)
            && profile["required_context_digest"] == context.context_digest,
        "authentication",
    )?;
    scalar(&login.subject, "id")?;
    require(
        login.expires_ms > login.issued_ms
            && login.expires_ms - login.issued_ms <= number(&profile["max_lifetime_ms"])?
            && login.expires_ms <= number(&profile["verification_expires_ms"])?
            && login
                .ceiling
                .iter()
                .all(|a| contains(&profile["credential_ceiling"], a)),
        "authentication",
    )?;
    time.interval(login.issued_ms, login.expires_ms)?;
    Ok(LoginProof {
        authority: state.installation.authority_id.clone(),
        authority_generation: state.installation.authority_generation,
        nonce: random_id()?,
        profile: profile.clone(),
        account: json!({"issuer":login.issuer,"subject":login.subject}),
        context: context.clone(),
        issued_ms: login.issued_ms,
        expires_ms: login.expires_ms,
        ceiling: login.ceiling,
    })
}
/// Authentication references are not cached authorization. Every use resolves
/// their current lifecycle and access through the active writer again.
pub struct Actor {
    pub(super) authentication: Authentication,
}
pub(super) enum Authentication {
    Local {
        uid: u32,
        authority: String,
        credential_generation: u64,
    },
    Session {
        verifier: String,
        application: String,
        application_session: String,
        generation: u64,
    },
}
pub(super) struct CurrentActor {
    pub principal: String,
    pub profile: Option<String>,
    pub ceiling: BTreeSet<String>,
    pub authenticated_ms: u64,
}
impl CurrentActor {
    pub fn require(&self, state: &State, action: &str) -> Result<()> {
        require(
            self.ceiling.contains(action) && state.allows(&self.principal, action),
            "permission_denied",
        )
    }
}
pub(super) fn authenticate(state: &State, actor: &Actor, time: Time) -> Result<CurrentActor> {
    require(
        state.installation.initialized
            && !state.installation.maintenance
            && !state.installation.issuer_fenced,
        "maintenance",
    )?;
    match &actor.authentication {
        Authentication::Local {
            uid,
            authority,
            credential_generation,
        } => {
            require(
                *uid == state.local_uid
                    && *authority == state.installation.authority_id
                    && *credential_generation == state.recovery_generation,
                "authentication",
            )?;
            let principal = local_principal(state, *uid)?;
            Ok(CurrentActor {
                principal,
                profile: None,
                ceiling: ACTIONS.iter().chain(FILE_ACTIONS).map(|s| s.to_string()).collect(),
                authenticated_ms: time.now_ms,
            })
        }
        Authentication::Session {
            verifier,
            application,
            application_session,
            generation,
        } => {
            let s = state.sessions.get(verifier).ok_or("authentication")?;
            require(
                s.revocation_revision.is_none()
                    && s.authority_generation == state.installation.authority_generation
                    && &s.application == application
                    && &s.application_session == application_session
                    && s.session_generation == *generation
                    && state.applications.get(application) == Some(&s.application_generation),
                "authentication",
            )?;
            time.interval(s.issued_ms, s.expires_ms)?;
            let m = state.eligible(&s.principal_id)?;
            let l = state.links.get(&s.link_id).ok_or("authentication")?;
            if let Some(id) = &s.local_admission {
                super::local_session::current_admission(state, id, time)?;
                require(super::local_session::valid_local_session(state, s), "authentication")?;
                return Ok(CurrentActor { principal: s.principal_id.clone(), profile: None, ceiling: s.ceiling.clone(), authenticated_ms: s.issued_ms });
            }
            let p = state.profiles.get(&s.profile_id).ok_or("authentication")?;
            p.valid_until(s.issued_ms, s.expires_ms, time)?;
            require(
                m.principal["generation"] == s.principal_generation
                    && m.membership["revision"] == s.membership_revision
                    && l["status"] == "active"
                    && l["generation"] == s.link_generation
                    && l["subject"] == state.subject(&s.principal_id)
                    && !p.retired
                    && p.contract["generation"] == s.profile_generation
                    && contains(&l["profile_ids"], &s.profile_id),
                "authentication",
            )?;
            Ok(CurrentActor {
                principal: s.principal_id.clone(),
                profile: Some(s.profile_id.clone()),
                ceiling: s.ceiling.clone(),
                authenticated_ms: s.issued_ms,
            })
        }
    }
}
pub(super) fn local_principal(state: &State, uid: u32) -> Result<String> {
    let account = local_account(state, uid);
    let link = state.links.values().find(|l| l["account"] == account && l["status"] == "active")
        .ok_or("authentication")?;
    let principal = string(&link["subject"]["principal_id"])?;
    state.eligible(principal)?;
    Ok(principal.to_owned())
}
pub(super) fn local_account(state: &State, uid: u32) -> Value {
    json!({"issuer":format!("native-local:{}",state.installation.authority_id),"subject":format!("uid:{uid}:{}",state.recovery_generation)})
}
