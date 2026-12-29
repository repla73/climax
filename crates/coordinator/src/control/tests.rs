use super::*;
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    os::unix::net::UnixStream,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
fn root() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let root = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit test scratch"));
    let p = root.join(format!(
        "s2-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&p).unwrap();
    p
}
fn peer() -> LocalPeer {
    let (a, _b) = UnixStream::pair().unwrap();
    LocalPeer::from_stream(&a).unwrap()
}
fn clock() -> Time {
    Time {
        now_ms: 10_000,
        uncertainty_ms: 0,
    }
}
fn fixture_key() -> SigningKey {
    // Public RFC 8032 test vector, never a deployed credential.
    SigningKey::from_pkcs8(&climax_contracts::canonical::unhex("302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap()).unwrap()
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    issuer: String,
    subject: String,
    token_type: String,
    context: LoginContext,
    issued_ms: u64,
    expires_ms: u64,
    ceiling: BTreeSet<String>,
}
struct FixtureVerifier;
impl ProviderVerifier for FixtureVerifier {
    fn validate_profile(&self, p: &Value) -> Result<()> {
        require(
            p["mechanism"] == "oidc" && p["public_keys"].as_array().is_some_and(|a| !a.is_empty()),
            "unsupported_verifier",
        )?;
        for k in p["public_keys"].as_array().unwrap() {
            require(
                k["algorithm"] == "Ed25519" && k["encoding"] == "spki-der",
                "unsupported_verifier",
            )?;
            let b = climax_contracts::canonical::unhex(string(&k["key_hex"])?)?;
            require(
                b.len() == 44
                    && b[..12] == climax_contracts::canonical::unhex("302a300506032b6570032100")?,
                "invalid_key",
            )?;
        }
        Ok(())
    }
    fn verify(
        &self,
        p: &Value,
        evidence: &[u8],
        _: &LoginContext,
        _: Time,
    ) -> Result<VerifiedLogin> {
        self.validate_profile(p)?;
        let signed: Signed = climax_host_channel::decode(evidence)?;
        let claims = p["public_keys"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|k| {
                let key = climax_contracts::canonical::unhex(k["key_hex"].as_str()?).ok()?;
                signed
                    .verify::<Claims>("climax.test-original-provider-evidence/1", &key[12..])
                    .ok()
            })
            .ok_or("authentication")?;
        Ok(VerifiedLogin {
            issuer: claims.issuer,
            subject: claims.subject,
            token_type: claims.token_type,
            context: claims.context,
            issued_ms: claims.issued_ms,
            expires_ms: claims.expires_ms,
            ceiling: claims.ceiling,
        })
    }
}
fn context() -> LoginContext {
    LoginContext {
        audience: "test-audience".into(),
        resource: "test-resource".into(),
        client: "test-client".into(),
        frontend: "test-app".into(),
        context_digest: hash(b"exact-claim-context"),
    }
}
fn profile(id: &str, key: &SigningKey, provenance: &str) -> Value {
    json!({"schema":"climax.provider-profile/1","id":id,"generation":"1","mechanism":"oidc","token_type":"test-original","issuer":format!("https://{id}.invalid"),"audiences":["test-audience"],"resources":["test-resource"],"clients":["test-client"],"required_context_digest":context().context_digest,
    "public_keys":[{"id":"key-1","algorithm":"Ed25519","encoding":"spki-der","key_hex":format!("302a300506032b6570032100{}",climax_contracts::canonical::hex(&key.public_key()))}],
    "credential_ceiling":ACTIONS,"max_lifetime_ms":600000,"verification_expires_ms":900000,"frontend_ids":["test-app"],"provenance":provenance})
}
fn evidence(key: &SigningKey, p: &str, subject: &str) -> Vec<u8> {
    encode(
        &key.sign(
            "climax.test-original-provider-evidence/1",
            &Claims {
                issuer: format!("https://{p}.invalid"),
                subject: subject.into(),
                token_type: "test-original".into(),
                context: context(),
                issued_ms: 9_000,
                expires_ms: 500_000,
                ceiling: ACTIONS.iter().map(|s| s.to_string()).collect(),
            },
        )
        .unwrap(),
    )
    .unwrap()
}
#[path = "../../../ipc/tests/support/activation_fixture.rs"]
mod activation_fixture;
const AUTHORITY_CAPABILITIES: &[&str] = &[crate::store::control::REDUCTION_CAPABILITY, "control-authority/2", "managed-files/1", "authority.access-projection/2", "configuration/3",
    "owner-connection/1", "owner-connection/2", "owner-connection/3", "owner-connection/4", "provider-verified-local-session/1", "permission-group/1", "authority-restore-intent/1", "session-continuity/1", "session-continuity/2", "session-continuity/3"];
struct Fixture {
    c: ControlAuthority,
    root: PathBuf,
    key: SigningKey,
    recovery: Secret,
    owner: String,
    provider: SigningKey,
    n: u64,
    activation: Option<activation_fixture::ActivationFixture>,
}
impl Fixture {
    fn fresh() -> Self { Self::fresh_at("protected") }
    fn fresh_at(protection: &str) -> Self {
        let root = root();
        let key = fixture_key();
        let (c, recovery) = ControlAuthority::create(
            &root.join("db"),
            &root.join(protection),
            &peer(),
            key.clone(),
            Box::new(FixtureVerifier),
        )
        .unwrap();
        Self {
            c,
            root,
            key,
            recovery,
            owner: String::new(),
            provider: SigningKey::ephemeral().unwrap(),
            n: 0,
            activation: None,
        }
    }
    fn new() -> Self { Self::fresh().initialized() }
    fn initialized(self) -> Self {
        let mut f = self;
        let (_, claim) = f.c.begin_setup(&peer(), "setup", 0, None, clock()).unwrap();
        f.owner =
            f.c.finish_setup(
                &peer(),
                "owner",
                1,
                "setup",
                &claim.unwrap(),
                "Owner",
                None,
                clock(),
            )
            .unwrap()
            .object_ids[0]
                .clone();
        f
    }
    fn revision(&self) -> u64 {
        self.c.store.state.installation.control_revision
    }
    fn act(&mut self, m: Mutation) -> Result<ManagementResult> {
        self.act_at(m, clock())
    }
    // Advancing-clock fixtures must pass their explicit observation. Never
    // infer a trusted time from authority state or clamp a backwards clock.
    fn act_at(&mut self, m: Mutation, time: Time) -> Result<ManagementResult> {
        self.n += 1;
        let actor = self.c.local_actor(&peer())?;
        self.c.manage(
            &actor,
            &format!("request-{}", self.n),
            self.revision(),
            m,
            time,
        )
    }
    fn user(&mut self, name: &str) -> String {
        self.user_at(name, clock())
    }
    fn user_at(&mut self, name: &str, time: Time) -> String {
        self.act_at(Mutation::CreatePrincipal {
            kind: PrincipalKind::Human,
            display_name: name.into(),
        }, time)
        .unwrap()
        .object_ids[0]
            .clone()
    }
    fn trust(&mut self) {
        self.act(Mutation::AddProvider {
            profile: profile("provider", &self.provider, "policy_mutation"),
        })
        .unwrap();
        self.act(Mutation::ApplicationGeneration {
            application: "test-app".into(),
            generation: 1,
        })
        .unwrap();
    }
    fn link(&mut self, user: &str, subject: &str) -> String {
        let p = self
            .c
            .prove_login(
                "provider",
                &evidence(&self.provider, "provider", subject),
                &context(),
                clock(),
            )
            .unwrap();
        self.act(Mutation::LinkLogin {
            principal: user.into(),
            proof: p,
            replace: None,
            owner_recovery_reason: Some("explicit local owner invitation".into()),
        })
        .unwrap()
        .object_ids[0]
            .clone()
    }
    fn session(&mut self, subject: &str, name: &str, generation: u64) -> Secret {
        let proof = self
            .c
            .prove_login(
                "provider",
                &evidence(&self.provider, "provider", subject),
                &context(),
                clock(),
            )
            .unwrap();
        self.n += 1;
        let request = SessionRequest {
            request_id: format!("session-{}", self.n),
            expected_revision: self.revision(),
            application: "test-app".into(),
            application_session: name.into(),
            session_generation: generation,
            frontend_expires_ms: 400_000,
        };
        self.c
            .issue_session(proof, request, clock())
            .unwrap()
            .1
            .unwrap()
    }
    fn binding(&self, id: &str, user: &str, actions: &[&str], assignable: &[&str]) -> Value {
        json!({"schema":"climax.access-binding/1","id":id,"subject":self.c.store.state.subject(user),"revision":(self.revision()+1).to_string(),"resource":{"kind":"installation","authority_id":self.c.store.state.installation.authority_id},"actions":actions,"initiator":"any","entitlement_ids":[],"assignable_actions":assignable})
    }
    fn admitted(self) -> Self { self.admitted_with(AUTHORITY_CAPABILITIES) }
    fn admitted_with(mut self, capabilities: &[&str]) -> Self {
        let (owner, floor) = crate::store::control::ControlStore::activation_identity(&self.root.join("db"), &self.root.join("protected"), &self.key).unwrap();
        self.activation = Some(activation_fixture::ActivationFixture::new("authority",owner,serde_json::to_value(floor).unwrap(),
            capabilities,capabilities,&["authority-recovery/1","configuration-adoption/1"]));
        self.reopen()
    }
    fn reopen(self) -> Self { self.reopen_with_writes(None) }
    fn reopen_with_writes(self, writes: Option<&[&str]>) -> Self {
        let Self {
            c,
            root,
            key,
            recovery,
            owner,
            provider,
            n,
            mut activation,
        } = self;
        drop(c);
        if let Some(writes) = writes {
            let gate = activation.as_mut().expect("explicit admission fixture");
            gate.value["requirements"]["domains"]["authority"]["enabled_writes"] = json!(writes);
            gate.publish();
        }
        let c = if let Some(gate) = &activation {
            ControlAuthority::open_admitted(&root.join("db"), &root.join("protected"), key.clone(), Box::new(FixtureVerifier), &gate.path).unwrap()
        } else { ControlAuthority::open(&root.join("db"), &root.join("protected"), key.clone(), Box::new(FixtureVerifier)).unwrap() };
        Self {
            c,
            root,
            key,
            recovery,
            owner,
            provider,
            n,
            activation,
        }
    }
}
#[test]
fn zero_access_principal_membership_and_owner_persist_without_execution() {
    let mut f = Fixture::new();
    let user = f.user("same-email@example.invalid");
    f.trust();
    f.link(&user, "account-a");
    let handle = f.session("account-a", "browser-a", 1);
    let mut f = f.reopen();
    let actor =
        f.c.session_actor(&handle, "test-app", "browser-a", 1, clock())
            .unwrap();
    let view = f.c.inspect_self(&actor, clock()).unwrap();
    assert_eq!(view["principal"]["subject"]["principal_id"], user);
    assert_eq!(view["access"], json!([]));
    assert_eq!(view["execution_entitlements"], json!([]));
    assert!(f.c.list_principals(&actor, clock()).is_err());
    assert!(f.c.store.state.entitlements.is_empty());
    let other = f.user("same-email@example.invalid");
    assert_ne!(user, other);
    assert_eq!(f.c.store.state.members.len(), 3);
}

#[test]
fn session_continuity_fence_is_prospective_admitted_and_retained_on_reopen() {
    let mut f = Fixture::new();
    let floor = f.c.floor();
    assert_eq!(f.act(Mutation::EnableSessionContinuity).unwrap_err(), "activation_required");
    assert_eq!(f.c.floor(), floor, "missing writer capability cannot establish the fence");
    assert!(f.c.store.state.session_continuity_revision.is_none());
    let mut f = f.admitted();
    let result = f.act(Mutation::EnableSessionContinuity).unwrap();
    let revision = result.committed_revision;
    assert_eq!(f.c.store.state.session_continuity_revision, Some(revision));
    assert_eq!(f.c.store.state.session_continuity_version, Some(2));
    let mut f = f.reopen();
    assert_eq!(f.c.store.state.session_continuity_revision, Some(revision));
    assert_eq!(f.c.store.state.session_continuity_version, Some(2));
    assert_eq!(f.act(Mutation::EnableSessionContinuity).unwrap_err(), "legacy_session_continuity_unqualified");
    assert_eq!(f.c.store.state.session_continuity_revision, Some(revision));

    let mut legacy = Fixture::new();
    legacy.trust();
    let owner = legacy.owner.clone();
    legacy.link(&owner, "legacy-owner");
    let handle = legacy.session("legacy-owner", "legacy-presentation", 1);
    let mut legacy = legacy.admitted();
    let before = legacy.c.store.state.clone();
    let result = legacy.act(Mutation::EnableSessionContinuity).unwrap();
    assert_eq!(legacy.c.store.state.sessions, before.sessions, "activation does not edit historical credentials");
    for (key, receipt) in &before.results {
        assert_eq!(legacy.c.store.state.results.get(key), Some(receipt), "prior receipts remain exact");
    }
    for field in ["members", "links", "profiles", "access", "entitlements", "credentials", "local_credential_generation"] {
        assert_eq!(legacy.c.store.state.policy()[field], before.policy()[field], "activation changed {field}");
    }
    assert_eq!(legacy.c.store.state.session_continuity_revision, Some(result.committed_revision));
    let mut legacy = legacy.reopen();
    let actor = legacy.c.session_actor(&handle, "test-app", "legacy-presentation", 1, clock()).unwrap();
    assert!(!legacy.c.session_continuity_available(&actor, clock()), "activation never promotes a legacy family");
    let current = legacy.c.store.state.clone();
    let mut unknown_version = current.clone();unknown_version.session_continuity_version = Some(4);
    assert_eq!(unknown_version.validate(), Err("unsupported_schema"));
    for remove_version in [false, true] {
        let mut rollback = current.clone();
        if remove_version { rollback.session_continuity_version = None; }
        else { rollback.session_continuity_revision = None; }
        assert_eq!(rollback.successor(&current), Err("recovery_required"));
    }
}
#[test]
fn bootstrap_exact_claim_expiry_replay_racing_claims_and_permanent_closure() {
    let mut f = Fixture::fresh();
    let (_, a) =
        f.c.begin_setup(&peer(), "setup-a", 0, None, clock())
            .unwrap();
    let a = a.unwrap();
    let (_, b) =
        f.c.begin_setup(&peer(), "setup-b", 1, None, clock())
            .unwrap();
    let b = b.unwrap();
    assert!(
        f.c.finish_setup(&peer(), "wrong", 2, "setup-a", &b, "Owner", None, clock())
            .is_err()
    );
    assert!(
        f.c.finish_setup(
            &peer(),
            "wrong-installation",
            2,
            "setup-a",
            &Secret::generate().unwrap(),
            "Owner",
            None,
            clock()
        )
        .is_err()
    );
    let winner =
        f.c.finish_setup(&peer(), "winner", 2, "setup-a", &a, "Owner", None, clock())
            .unwrap();
    assert_eq!(
        f.c.finish_setup(&peer(), "winner", 2, "setup-a", &a, "Owner", None, clock())
            .unwrap(),
        winner
    );
    assert!(
        f.c.finish_setup(&peer(), "loser", 3, "setup-b", &b, "Owner", None, clock())
            .is_err()
    );
    let mut f = f.reopen();
    assert!(f.c.begin_setup(&peer(), "again", 3, None, clock()).is_err());
    assert_eq!(f.c.store.state.members.len(), 1);
    let mut expired = Fixture::fresh();
    let (_, claim) = expired
        .c
        .begin_setup(&peer(), "setup", 0, None, clock())
        .unwrap();
    assert!(
        expired
            .c
            .finish_setup(
                &peer(),
                "expired",
                1,
                "setup",
                &claim.unwrap(),
                "Owner",
                None,
                Time {
                    now_ms: 310_000,
                    uncertainty_ms: 0
                }
            )
            .is_err()
    );
    assert!(!expired.c.store.state.installation.initialized);
}
#[test]
fn management_idempotency_cas_and_current_authority_are_transactional() {
    let mut f = Fixture::new();
    let actor = f.c.local_actor(&peer()).unwrap();
    let mutation = Mutation::CreatePrincipal {
        kind: PrincipalKind::Service,
        display_name: "service".into(),
    };
    let before = f.revision();
    let one =
        f.c.manage(&actor, "stable", before, mutation.clone(), clock())
            .unwrap();
    let mut f = f.reopen();
    let actor = f.c.local_actor(&peer()).unwrap();
    assert_eq!(
        one,
        f.c.manage(&actor, "stable", before, mutation, clock())
            .unwrap()
    );
    assert_eq!(f.revision(), before + 1);
    assert_eq!(
        f.c.manage(
            &actor,
            "stable",
            before,
            Mutation::CreatePrincipal {
                kind: PrincipalKind::Human,
                display_name: "other".into()
            },
            clock()
        ),
        Err("request_conflict")
    );
    assert_eq!(
        f.c.manage(
            &actor,
            "new",
            before,
            Mutation::CreatePrincipal {
                kind: PrincipalKind::Human,
                display_name: "other".into()
            },
            clock()
        ),
        Err("revision_conflict")
    );
    assert_eq!(f.c.store.state.members.len(), 2);
}
#[test]
fn lifecycle_invalidates_sessions_and_retirement_cannot_resurrect_identity() {
    let mut f = Fixture::new();
    f.trust();
    let user = f.user("person");
    f.link(&user, "account");
    let handle = f.session("account", "browser", 1);
    f.act(Mutation::MembershipLifecycle {
        principal: user.clone(),
        status: Lifecycle::Suspended,
    })
    .unwrap();
    assert!(
        f.c.session_actor(&handle, "test-app", "browser", 1, clock())
            .is_err()
    );
    f.act(Mutation::MembershipLifecycle {
        principal: user.clone(),
        status: Lifecycle::Active,
    })
    .unwrap();
    assert!(
        f.c.session_actor(&handle, "test-app", "browser", 1, clock())
            .is_err()
    );
    let fresh = f.session("account", "browser", 2);
    f.act(Mutation::PrincipalLifecycle {
        principal: user.clone(),
        status: Lifecycle::Suspended,
    })
    .unwrap();
    assert!(
        f.c.session_actor(&fresh, "test-app", "browser", 2, clock())
            .is_err()
    );
    f.act(Mutation::PrincipalLifecycle {
        principal: user.clone(),
        status: Lifecycle::Active,
    })
    .unwrap();
    f.act(Mutation::PrincipalLifecycle {
        principal: user.clone(),
        status: Lifecycle::Retired,
    })
    .unwrap();
    assert!(
        f.act(Mutation::PrincipalLifecycle {
            principal: user.clone(),
            status: Lifecycle::Active
        })
        .is_err()
    );
    assert_ne!(user, f.user("person"));
    assert!(
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "account"),
            &context(),
            clock()
        )
        .is_ok()
    );
    let proof =
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "account"),
            &context(),
            clock(),
        )
        .unwrap();
    assert!(
        f.c.issue_session(
            proof,
            SessionRequest {
                request_id: "retired".into(),
                expected_revision: f.revision(),
                application: "test-app".into(),
                application_session: "retired".into(),
                session_generation: 1,
                frontend_expires_ms: 400_000
            },
            clock()
        )
        .is_err()
    );
}
#[test]
fn links_proof_account_conflict_replacement_and_privileged_target_guards() {
    let mut f = Fixture::new();
    f.trust();
    let user = f.user("person");
    let other = f.user("person");
    let link = f.link(&user, "old");
    let session = f.session("old", "browser", 1);
    let proof =
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "old"),
            &context(),
            clock(),
        )
        .unwrap();
    assert_eq!(
        f.act(Mutation::LinkLogin {
            principal: other,
            proof,
            replace: None,
            owner_recovery_reason: Some("reassign".into())
        }),
        Err("account_conflict")
    );
    let actor =
        f.c.session_actor(&session, "test-app", "browser", 1, clock())
            .unwrap();
    let proof =
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "new"),
            &context(),
            clock(),
        )
        .unwrap();
    f.c.manage(
        &actor,
        "replace-own",
        f.revision(),
        Mutation::LinkLogin {
            principal: user.clone(),
            proof,
            replace: Some(link),
            owner_recovery_reason: None,
        },
        clock(),
    )
    .unwrap();
    assert!(
        f.c.session_actor(&session, "test-app", "browser", 1, clock())
            .is_err()
    );
    let fresh = f.session("new", "browser-new", 1);
    assert!(
        f.c.session_actor(&fresh, "test-app", "browser-new", 1, clock())
            .is_ok()
    );
    let bad = evidence(&SigningKey::ephemeral().unwrap(), "provider", "attacker");
    assert!(
        f.c.prove_login("provider", &bad, &context(), clock())
            .is_err()
    );
    let mut wrong = context();
    wrong.client = "wrong-client".into();
    assert!(
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "new"),
            &wrong,
            clock()
        )
        .is_err()
    );
}
#[test]
fn external_first_bootstrap_pins_trust_before_accepting_owner() {
    let mut f = Fixture::fresh();
    let profile = profile("provider", &f.provider, "local_bootstrap");
    let (_, claim) =
        f.c.begin_setup(&peer(), "setup", 0, Some(profile), clock())
            .unwrap();
    let claim = claim.unwrap();
    assert!(
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "owner"),
            &context(),
            clock()
        )
        .is_err()
    );
    let bad = evidence(&SigningKey::ephemeral().unwrap(), "provider", "owner");
    assert!(
        f.c.prove_bootstrap_login(&peer(), "setup", &claim, &bad, &context(), clock())
            .is_err()
    );
    let proof =
        f.c.prove_bootstrap_login(
            &peer(),
            "setup",
            &claim,
            &evidence(&f.provider, "provider", "owner"),
            &context(),
            clock(),
        )
        .unwrap();
    f.c.finish_setup(
        &peer(),
        "owner",
        1,
        "setup",
        &claim,
        "Owner",
        Some(proof),
        clock(),
    )
    .unwrap();
    assert_eq!(f.c.store.state.profiles.len(), 1);
    assert_eq!(f.c.store.state.links.len(), 2);
    assert!(f.c.store.state.entitlements.is_empty());
}
#[test]
fn rotation_funds_earlier_trust_expiry_even_without_sessions() {
    let mut f = Fixture::new();
    f.trust();
    let before = f.c.store.state.clone();
    let mut rotated = profile("provider", &f.provider, "policy_mutation");
    rotated["generation"] = json!("2");
    rotated["verification_expires_ms"] = json!(800_000);
    let change = Mutation::RotateProvider {profile:rotated, overlap_until_ms:200_000};
    f.act(change.clone()).unwrap();
    assert_eq!(before.sessions, f.c.store.state.sessions);
    assert!(change.reduces_authority(&before, &f.c.store.state));
}

#[test]
fn provider_rotate_replace_retire_invalidate_bound_state_and_need_unaffected_proof() {
    let mut f = Fixture::new();
    f.trust();
    let owner = f.owner.clone();
    f.link(&owner, "owner");
    let handle = f.session("owner", "owner-browser", 1);
    let actor =
        f.c.session_actor(&handle, "test-app", "owner-browser", 1, clock())
            .unwrap();
    assert_eq!(
        f.c.manage(
            &actor,
            "self-retire",
            f.revision(),
            Mutation::RetireProvider {
                profile: "provider".into()
            },
            clock()
        ),
        Err("unaffected_authentication_required")
    );
    let replacement = SigningKey::ephemeral().unwrap();
    let mut rotated = profile("provider", &f.provider, "policy_mutation");
    rotated["generation"] = json!("2");
    rotated["public_keys"]
        .as_array_mut()
        .unwrap()
        .push(profile("new", &replacement, "policy_mutation")["public_keys"][0].clone());
    rotated["public_keys"][1]["id"] = json!("key-2");
    f.act(Mutation::RotateProvider {
        profile: rotated,
        overlap_until_ms: 200_000,
    })
    .unwrap();
    assert!(
        f.c.session_actor(&handle, "test-app", "owner-browser", 1, clock())
            .is_err()
    );
    let proof =
        f.c.prove_login(
            "provider",
            &evidence(&replacement, "provider", "owner"),
            &context(),
            clock(),
        )
        .unwrap();
    assert_eq!(proof.expires_ms, 200_000);
    let mut next = f.c.store.state.profiles["provider"].contract.clone();
    next["generation"] = json!("3");
    assert_eq!(f.act(Mutation::RotateProvider {
        profile: next, overlap_until_ms: 210_000,
    }), Err("key_overlap_required"));
    f.act(Mutation::ReplaceProvider {
        old_profile: "provider".into(),
        successor: profile("successor", &replacement, "policy_mutation"),
    })
    .unwrap();
    assert!(
        f.c.prove_login(
            "provider",
            &evidence(&replacement, "provider", "owner"),
            &context(),
            clock()
        )
        .is_err()
    );
    assert!(
        f.c.store
            .state
            .links
            .values()
            .filter(|l| contains(&l["profile_ids"], "provider"))
            .all(|l| l["status"] == "revoked")
    );
    f.act(Mutation::RetireProvider {
        profile: "successor".into(),
    })
    .unwrap();
    let f = f.reopen();
    assert!(f.c.store.state.profiles["successor"].retired);
}
#[test]
fn ordinary_maintenance_exit_matches_entry_and_replays_only_original_receipt() {
    let mut f = Fixture::new();
    let entry = f.act(Mutation::EnterMaintenance { reason: "service inspection".into() }).unwrap();
    let rev = f.revision();
    assert_eq!(f.c.exit_maintenance(&peer(), "exit-hold", rev, &entry.actor, "wrong-id", clock()), Err("maintenance_receipt"));
    assert_eq!(rev, f.revision());
    let original = f.c.exit_maintenance(&peer(), "exit-hold", rev, &entry.actor, &entry.request_id, clock()).unwrap();
    assert!(!f.c.store.state.installation.maintenance);
    let mut f = f.reopen();
    assert_eq!(f.c.exit_maintenance(&peer(), "exit-hold", rev, &entry.actor, &entry.request_id, clock()), Ok(original));
    let fenced = f.act(Mutation::PrepareRelocation { reason: "move".into() }).unwrap();
    assert_eq!(f.c.exit_maintenance(&peer(), "exit-relocation", f.revision(), &fenced.actor, &fenced.request_id, clock()), Err("maintenance"));
}

#[test]
fn permission_changes_use_current_policy_without_relogin_and_sessions_are_bounded() {
    let mut f = Fixture::new();
    f.trust();
    let user = f.user("user");
    f.link(&user, "account");
    let h = f.session("account", "browser", 1);
    let actor =
        f.c.session_actor(&h, "test-app", "browser", 1, clock())
            .unwrap();
    assert!(f.c.list_principals(&actor, clock()).is_err());
    let binding = f.binding("user-manager", &user, &["users.manage"], &[]);
    f.act(Mutation::AssignAccess { binding }).unwrap();
    assert!(f.c.list_principals(&actor, clock()).is_ok());
    f.act(Mutation::RevokeAccess {
        binding: "user-manager".into(),
    })
    .unwrap();
    assert!(f.c.list_principals(&actor, clock()).is_err());
    assert!(f.c.inspect_self(&actor, clock()).is_ok());
    assert!(
        f.c.session_actor(&h, "wrong-app", "browser", 1, clock())
            .is_err()
    );
    assert!(
        f.c.session_actor(&h, "test-app", "browser", 2, clock())
            .is_err()
    );
    assert!(
        f.c.session_actor(
            &Secret::generate().unwrap(),
            "test-app",
            "browser",
            1,
            clock()
        )
        .is_err()
    );
    let mut f = f.reopen();
    assert!(
        f.c.session_actor(&h, "test-app", "browser", 1, clock())
            .is_ok()
    );
    f.act(Mutation::ApplicationGeneration {
        application: "test-app".into(),
        generation: 2,
    })
    .unwrap();
    assert!(
        f.c.session_actor(&h, "test-app", "browser", 1, clock())
            .is_err()
    );
    let h = f.session("account", "new-browser", 1);
    let actor =
        f.c.session_actor(&h, "test-app", "new-browser", 1, clock())
            .unwrap();
    assert!(
        f.c.inspect_self(
            &actor,
            Time {
                now_ms: 400_000,
                uncertainty_ms: 0
            }
        )
        .is_err()
    );
}
fn check_privileged_restoration(membership: bool) {
    let mut f = Fixture::new();
    f.trust();
    let manager = f.user("manager");
    let target = f.user("policy-admin");
    f.link(&manager, "manager");
    f.link(&target, "admin");
    let binding = f.binding("limited", &manager, &["users.manage"], &[]);
    f.act(Mutation::AssignAccess { binding }).unwrap();
    let binding = f.binding("privileged", &target, &["policy.manage"], &[]);
    f.act(Mutation::AssignAccess { binding }).unwrap();
    let old = f.session("admin", "admin-browser", 1);
    let handle = f.session("manager", "browser", 1);
    let actor = f.c.session_actor(&handle, "test-app", "browser", 1, clock()).unwrap();
    let change = |status| {
        if membership {
            Mutation::MembershipLifecycle { principal: target.clone(), status }
        } else {
            Mutation::PrincipalLifecycle { principal: target.clone(), status }
        }
    };
    assert!(f.c.store.state.allows(&target, "policy.manage"));
    f.act(change(Lifecycle::Suspended)).unwrap();
    assert!(f.c.list_principals(&actor, clock()).is_ok());
    assert!(!f.c.store.state.owner(&manager));
    let before = f.revision();
    assert_eq!(
        f.c.manage(&actor, "restore", before, change(Lifecycle::Active), clock()),
        Err("permission_denied")
    );
    assert_eq!(f.revision(), before);
    assert!(!f.c.store.state.allows(&target, "policy.manage"));
    f.act(change(Lifecycle::Active)).unwrap();
    assert!(f.c.store.state.allows(&target, "policy.manage"));
    assert!(f.c.session_actor(&old, "test-app", "admin-browser", 1, clock()).is_err());
}
#[test]
fn manager_cannot_restore_privileged_principal() {
    check_privileged_restoration(false);
}
#[test]
fn manager_cannot_restore_privileged_membership() {
    check_privileged_restoration(true);
}
#[test]
fn scoped_manager_cannot_self_assign_take_owner_link_or_expand_delegation() {
    let mut f = Fixture::new();
    f.trust();
    let user = f.user("manager");
    let target = f.user("ordinary");
    f.link(&user, "manager");
    let h = f.session("manager", "browser", 1);
    let b = f.binding(
        "limited",
        &user,
        &["users.manage", "access.assign"],
        &["inventory.read"],
    );
    f.act(Mutation::AssignAccess { binding: b }).unwrap();
    let actor =
        f.c.session_actor(&h, "test-app", "browser", 1, clock())
            .unwrap();
    let b = f.binding("allowed", &target, &["inventory.read"], &[]);
    f.c.manage(
        &actor,
        "delegated",
        f.revision(),
        Mutation::AssignAccess { binding: b },
        clock(),
    )
    .unwrap();
    let b = f.binding("widen", &target, &["policy.manage"], &[]);
    assert!(
        f.c.manage(
            &actor,
            "widen",
            f.revision(),
            Mutation::AssignAccess { binding: b },
            clock()
        )
        .is_err()
    );
    let b = f.binding("self", &user, &["inventory.read"], &[]);
    assert_eq!(
        f.c.manage(
            &actor,
            "self",
            f.revision(),
            Mutation::AssignAccess { binding: b },
            clock()
        ),
        Err("self_assignment_denied")
    );
    assert!(
        f.c.manage(
            &actor,
            "owner-retire",
            f.revision(),
            Mutation::PrincipalLifecycle {
                principal: f.owner.clone(),
                status: Lifecycle::Retired
            },
            clock()
        )
        .is_err()
    );
    let proof =
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "attacker"),
            &context(),
            clock(),
        )
        .unwrap();
    assert!(
        f.c.manage(
            &actor,
            "owner-link",
            f.revision(),
            Mutation::LinkLogin {
                principal: f.owner.clone(),
                proof,
                replace: None,
                owner_recovery_reason: Some("claim owner".into())
            },
            clock()
        )
        .is_err()
    );
    let old = f.revision();
    let m = Mutation::CreatePrincipal {
        kind: PrincipalKind::Human,
        display_name: "new".into(),
    };
    f.c.manage(&actor, "old-result", old, m.clone(), clock())
        .unwrap();
    f.act(Mutation::RevokeAccess {
        binding: "limited".into(),
    })
    .unwrap();
    assert!(f.c.manage(&actor, "old-result", old, m, clock()).is_err());
}
#[test]
fn last_owner_and_tombstones_survive_explicit_recovery_without_execution() {
    let mut f = Fixture::new();
    let owner = f.owner.clone();
    assert_eq!(
        f.act(Mutation::PrincipalLifecycle {
            principal: owner.clone(),
            status: Lifecycle::Retired
        }),
        Err("last_owner_path")
    );
    let user = f.user("retired");
    f.act(Mutation::PrincipalLifecycle {
        principal: user.clone(),
        status: Lifecycle::Retired,
    })
    .unwrap();
    let new = Secret::generate().unwrap();
    let before = f.revision();
    let prior_generation = f.c.store.state.installation.authority_generation;
    let r =
        f.c.begin_recovery(
            &peer(),
            &f.recovery,
            &new,
            "recovery",
            before,
            "owner recovery",
            &hash(b"explicit old signer fence"),
            clock(),
        )
        .unwrap();
    let local = f.c.local_actor(&peer()).unwrap();
    assert!(f.c.inspect_self(&local, clock()).is_err());
    assert!(f.c.store.state.installation.maintenance);
    assert_eq!(
        f.c.store.state.installation.authority_generation,
        prior_generation + 1
    );
    assert_eq!(
        f.c.begin_recovery(
            &peer(),
            &f.recovery,
            &new,
            "recovery",
            before,
            "owner recovery",
            &hash(b"explicit old signer fence"),
            clock()
        )
        .unwrap(),
        r
    );
    assert!(
        f.c.begin_recovery(
            &peer(),
            &f.recovery,
            &Secret::generate().unwrap(),
            "reuse",
            f.revision(),
            "bad",
            &hash(b"fence"),
            clock()
        )
        .is_err()
    );
    f.c.finish_recovery(
        &peer(),
        &new,
        "finish",
        f.revision(),
        BTreeSet::new(),
        clock(),
    )
    .unwrap();
    let local = f.c.local_actor(&peer()).unwrap();
    let view = f.c.inspect_self(&local, clock()).unwrap();
    assert_eq!(view["principal"]["subject"]["principal_id"], owner);
    assert_eq!(view["execution_entitlements"], json!([]));
    assert_eq!(
        f.c.store.state.members[&user].principal["status"],
        "retired"
    );
    assert!(!f.c.store.state.revalidation_required.is_empty());
    assert!(
        f.c.begin_setup(&peer(), "bootstrap", f.revision(), None, clock())
            .is_err()
    );
}
fn registration(f: &mut Fixture, key: &SigningKey) -> HostRegistration {
    registration_for(f, key, "host-a")
}
fn registration_for(f: &mut Fixture, key: &SigningKey, host: &str) -> HostRegistration {
    let target = json!({"host_ref":host,"host_generation":"1","broker_ref":"broker-a","broker_generation":"1"});
    let challenge = f
        .act(Mutation::BeginHostEnrollment {
            target: target.clone(),
            evidence_key: key.public_key(),
            expires_ms: 50_000,
        })
        .unwrap()
        .object_ids[0]
        .clone();
    let enrollment = json!({"schema":"climax.host-enrollment/3","policy":{"authority_id":f.c.store.state.installation.authority_id,"authority_generation":f.c.store.state.installation.authority_generation.to_string(),"control_revision":f.revision().to_string(),"policy_semantics":SEMANTICS,"policy_digest":hash(&canonical(&f.c.store.state.policy()).unwrap())},"target":target,"local_ceiling_digest":hash(b"host ceiling"),"legacy_bootstrap":null,"mode":"online","supported_contracts":["climax.control-policy-update/1"]});
    let modes = BTreeSet::from(["online".to_string()]);
    let fingerprint = hash(b"host channel");
    let consent=key.sign(HOST_PROOF_DOMAIN,&json!({"enrollment":enrollment,"channel_fingerprint":fingerprint,"supported_modes":modes,"challenge":challenge,"expires_ms":50_000})).unwrap();
    HostRegistration {
        enrollment,
        evidence_key: key.public_key(),
        channel_fingerprint: fingerprint,
        supported_modes: modes,
        consent,
        challenge,
        expires_ms: 50_000,
    }
}
fn ack(f: &Fixture, key: &SigningKey, revision: u64) -> Signed {
    let p = &f.c.store.state.outbox[&publication_key(revision, "host-a")];
    key.sign(
        HOST_ACK_DOMAIN,
        &HostApplication {
            schema: "climax.host-application/1".into(),
            authority_id: f.c.store.state.installation.authority_id.clone(),
            authority_generation: f.c.store.state.installation.authority_generation,
            target: p.update.host.clone(),
            revision,
            digest: p.digest.clone(),
            observed_ms: 10_000,
            expires_ms: 20_000,
        },
    )
    .unwrap()
}
#[test]
fn host_consent_outbox_atomicity_duplicate_order_conflict_and_application_tracking() {
    let mut f = Fixture::new();
    let key = SigningKey::ephemeral().unwrap();
    let r = registration(&mut f, &key);
    let mut bad = r.clone();
    bad.enrollment["target"]["host_generation"] = json!("2");
    assert!(f.act(Mutation::RegisterHost { registration: bad }).is_err());
    f.act(Mutation::RegisterHost { registration: r }).unwrap();
    let actor = f.c.local_actor(&peer()).unwrap();
    assert_eq!(
        f.c.inspect_application(&actor, "host-a", clock())
            .unwrap()
            .status,
        "pending"
    );
    let first = f.revision();
    let a = ack(&f, &key, first);
    f.c.acknowledge("host-a", &a, clock()).unwrap();
    let floor = f.c.floor();
    f.c.acknowledge("host-a", &a, clock()).unwrap();
    assert_eq!(f.c.floor(), floor);
    assert_eq!(
        f.c.inspect_application(&actor, "host-a", clock())
            .unwrap()
            .status,
        "applied"
    );
    f.act(Mutation::SetMode {
        mode: Mode::BoundedOffline,
        offline_window_ms: 10_000,
    })
    .unwrap();
    let skipped = f.revision();
    f.act(Mutation::SetMode {
        mode: Mode::Online,
        offline_window_ms: 15_000,
    })
    .unwrap();
    let second = f.revision();
    let mut contents: HostApplication = a.verify(HOST_ACK_DOMAIN, &key.public_key()).unwrap();
    contents.digest = hash(b"conflict");
    assert!(
        f.c.acknowledge(
            "host-a",
            &key.sign(HOST_ACK_DOMAIN, &contents).unwrap(),
            clock()
        )
        .is_err()
    );
    let next = ack(&f, &key, second);
    f.c.acknowledge("host-a", &next, clock()).unwrap();
    assert!(
        !f.c.store
            .state
            .outbox
            .contains_key(&publication_key(skipped, "host-a"))
    );
    let (policy, digest) = f.c.selected_policy(&actor, clock()).unwrap();
    assert_eq!(hash(&canonical(&policy).unwrap()), digest);
    assert_eq!(
        f.c.store.state.outbox[&publication_key(second, "host-a")]
            .update
            .policy_digest,
        digest
    );
    assert!(f.c.acknowledge("host-a", &a, clock()).is_err());
    assert!(
        !f.c.inspect_application(&actor, "host-a", clock())
            .unwrap()
            .mode_available
    );
    let f = f.reopen();
    assert_eq!(
        f.c.store.state.hosts["host-a"].applied_revision,
        Some(second)
    );
}
#[test]
fn process_child() {
    let Some(root) = std::env::var_os("CLIMAX_S2_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let mut c = match ControlAuthority::open(
        &root.join("db"),
        &root.join("protected"),
        fixture_key(),
        Box::new(FixtureVerifier),
    ) {
        Ok(c) => c,
        // Read-only preflight can lose its shared lease before promotion.
        // Both outcomes refuse this opener before it can become a writer.
        Err("writer_busy" | "snapshot_inconclusive") => std::process::exit(23),
        Err(e) => panic!("open: {e}"),
    };
    let mode = std::env::var("CLIMAX_S2_MODE").unwrap();
    if mode == "race" {
        let bytes =
            climax_contracts::canonical::unhex(&std::env::var("CLIMAX_S2_CLAIM").unwrap()).unwrap();
        let claim = Secret::from_bytes(bytes.try_into().unwrap());
        match c.finish_setup(
            &peer(),
            "racing-owner",
            1,
            "setup",
            &claim,
            "Owner",
            None,
            clock(),
        ) {
            Ok(_) => {}
            Err("bootstrap_closed" | "revision_conflict") => std::process::exit(23),
            Err(e) => panic!("{e}"),
        }
    } else if mode == "recover-revoked" {
        let revision = c.store.state.installation.control_revision;
        let result = c.begin_recovery(
            &peer(),
            &Secret::from_bytes([41; 32]),
            &Secret::from_bytes([42; 32]),
            "notice-crash",
            revision,
            "revocation notice recovery",
            &hash(b"old issuer fenced"),
            clock(),
        );
        if std::env::var_os("CLIMAX_CONTROL_FAULT").is_some() {
            assert_eq!(result, Err("recovery_required"));
            assert!(c.local_actor(&peer()).is_err());
        } else {
            result.unwrap();
        }
    } else {
        let actor = c.local_actor(&peer()).unwrap();
        let result = c.manage(
            &actor,
            "crash",
            2,
            Mutation::CreatePrincipal {
                kind: PrincipalKind::Human,
                display_name: "after-crash".into(),
            },
            clock(),
        );
        if std::env::var_os("CLIMAX_CONTROL_FAULT").is_some() {
            assert_eq!(result, Err("recovery_required"));
            assert!(c.inspect_self(&actor, clock()).is_err());
            assert!(c.local_actor(&peer()).is_err());
        } else {
            result.unwrap();
        }
    }
}
fn child(root: &Path, mode: &str) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", "control::tests::process_child", "--nocapture"])
        .env("CLIMAX_S2_ROOT", root)
        .env("CLIMAX_S2_MODE", mode);
    c
}
#[test]
fn two_process_bootstrap_racers_have_one_winner_and_one_writer() {
    let mut f = Fixture::fresh();
    let (_, claim) = f.c.begin_setup(&peer(), "setup", 0, None, clock()).unwrap();
    let claim = claim.unwrap();
    let root = f.root.clone();
    drop(f.c);
    let text = climax_contracts::canonical::hex(claim.expose());
    let mut a = child(&root, "race")
        .env("CLIMAX_S2_CLAIM", &text)
        .spawn()
        .unwrap();
    let mut b = child(&root, "race")
        .env("CLIMAX_S2_CLAIM", &text)
        .spawn()
        .unwrap();
    let statuses = [
        a.wait().unwrap().code().unwrap(),
        b.wait().unwrap().code().unwrap(),
    ];
    // The same logical setup request can reconcile to one winner result after
    // the first process releases its lock; either loser path creates no owner.
    assert!(statuses.iter().all(|s| [0, 23].contains(s)));
    assert!(statuses.contains(&0));
    let c = ControlAuthority::open(
        &root.join("db"),
        &root.join("protected"),
        fixture_key(),
        Box::new(FixtureVerifier),
    )
    .unwrap();
    assert_eq!(c.store.state.members.len(), 1);
    assert_eq!(c.store.state.installation.control_revision, 2);
}
#[test]
fn crashes_and_io_ambiguity_poison_until_exact_local_reconciliation() {
    for stage in [
        "before_checkpoint",
        "after_checkpoint",
        "before_commit",
        "after_commit",
        "before_floor",
        "after_floor",
    ] {
        for crash in [true, false] {
            let f = Fixture::new();
            let root = f.root.clone();
            let recovery = f.recovery;
            drop(f.c);
            let status = child(&root, "record")
                .env(
                    if crash {
                        "CLIMAX_CONTROL_CRASH"
                    } else {
                        "CLIMAX_CONTROL_FAULT"
                    },
                    stage,
                )
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(if crash { 86 } else { 0 }));
            let open = ControlAuthority::open(
                &root.join("db"),
                &root.join("protected"),
                fixture_key(),
                Box::new(FixtureVerifier),
            );
            if matches!(
                stage,
                "before_checkpoint" | "after_checkpoint" | "before_commit"
            ) {
                let c = open.unwrap();
                assert_eq!(c.store.state.members.len(), 1);
                assert_eq!(c.store.state.installation.control_revision, 2);
            } else if stage == "after_floor" {
                let mut c = open.unwrap();
                let actor = c.local_actor(&peer()).unwrap();
                let result = c
                    .manage(
                        &actor,
                        "crash",
                        2,
                        Mutation::CreatePrincipal {
                            kind: PrincipalKind::Human,
                            display_name: "after-crash".into(),
                        },
                        clock(),
                    )
                    .unwrap();
                assert_eq!(result.committed_revision, 3);
                assert_eq!(c.store.state.members.len(), 2);
            } else {
                assert!(matches!(open, Err("recovery_required")));
                let info = ControlAuthority::recovery_status(
                    &root.join("db"),
                    &root.join("protected"),
                    &peer(),
                    &fixture_key(),
                )
                .unwrap();
                assert!(info.reconciliation_required);
                assert_eq!(info.installation.control_revision, 3);
                let next = Secret::generate().unwrap();
                let (mut c, _) = ControlAuthority::recover(
                    &root.join("db"),
                    &root.join("protected"),
                    &peer(),
                    &recovery,
                    &next,
                    fixture_key(),
                    Box::new(FixtureVerifier),
                    "recover",
                    3,
                    "floor reconciliation",
                    &hash(b"stopped original writer"),
                    clock(),
                )
                .unwrap();
                assert!(c.store.state.installation.maintenance);
                let actor = c.local_actor(&peer()).unwrap();
                assert!(c.inspect_self(&actor, clock()).is_err());
                c.finish_recovery(&peer(), &next, "exit", 4, BTreeSet::new(), clock())
                    .unwrap();
                assert_eq!(c.store.state.members.len(), 2);
            }
        }
    }
}
#[test]
fn sqlite_schema_constraints_writer_lock_missing_corrupt_and_rewind_are_closed() {
    let f = Fixture::new();
    let root = f.root.clone();
    assert!(matches!(
        ControlAuthority::open(
            &root.join("db"),
            &root.join("protected"),
            fixture_key(),
            Box::new(FixtureVerifier)
        ),
        Err("writer_busy" | "snapshot_inconclusive")
    ));
    let raw = rusqlite::Connection::open(root.join("db/coordinator.sqlite3")).unwrap();
    raw.busy_timeout(std::time::Duration::from_millis(5))
        .unwrap();
    assert!(raw.execute("DELETE FROM history", []).is_err());
    drop(raw);
    drop(f.c);
    let original = fs::read(root.join("db/coordinator.sqlite3")).unwrap();
    for corruption in ["schema", "projection", "missing", "corrupt"] {
        fs::write(root.join("db/coordinator.sqlite3"), &original).unwrap();
        fs::set_permissions(
            root.join("db/coordinator.sqlite3"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        if corruption == "missing" {
            fs::remove_file(root.join("db/coordinator.sqlite3")).unwrap();
        } else if corruption == "corrupt" {
            fs::write(root.join("db/coordinator.sqlite3"), b"broken").unwrap();
        } else {
            let raw = rusqlite::Connection::open(root.join("db/coordinator.sqlite3")).unwrap();
            raw.execute_batch(if corruption == "schema" {
                "PRAGMA user_version=99"
            } else {
                "UPDATE principals SET lifecycle='retired'"
            })
            .unwrap();
        }
        assert!(
            ControlAuthority::open(
                &root.join("db"),
                &root.join("protected"),
                fixture_key(),
                Box::new(FixtureVerifier)
            )
            .is_err(),
            "{corruption}"
        );
        assert!(
            ControlAuthority::create(
                &root.join("db"),
                &root.join("protected"),
                &peer(),
                fixture_key(),
                Box::new(FixtureVerifier)
            )
            .is_err()
        );
    }
    fs::write(root.join("db/coordinator.sqlite3"), &original).unwrap();
    fs::set_permissions(
        root.join("db/coordinator.sqlite3"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let mut c = ControlAuthority::open(
        &root.join("db"),
        &root.join("protected"),
        fixture_key(),
        Box::new(FixtureVerifier),
    )
    .unwrap();
    let actor = c.local_actor(&peer()).unwrap();
    c.manage(
        &actor,
        "advance",
        2,
        Mutation::CreatePrincipal {
            kind: PrincipalKind::Human,
            display_name: "later".into(),
        },
        clock(),
    )
    .unwrap();
    drop(c);
    fs::write(root.join("db/coordinator.sqlite3"), original).unwrap();
    assert!(
        ControlAuthority::open(
            &root.join("db"),
            &root.join("protected"),
            fixture_key(),
            Box::new(FixtureVerifier)
        )
        .is_err()
    );
}
#[test]
fn planned_backup_restore_advances_generation_and_fences_old_path() {
    let mut f = Fixture::new();
    f.user("retained");
    f.act(Mutation::PrepareRelocation {
        reason: "planned move".into(),
    })
    .unwrap();
    let backup = f.root.join("backup");
    let backup_key = Secret::random().unwrap();
    f.c.backup(&peer(), &backup, &backup_key).unwrap();
    let before = f.revision();
    let root = f.root.clone();
    let recovery = f.recovery;
    drop(f.c);
    let destination = root.join("restored");
    let mut c = ControlAuthority::restore_planned(
        &backup,
        &destination,
        &root.join("protected"),
        &peer(),
        &recovery,
        &backup_key,
        fixture_key(),
        Box::new(FixtureVerifier),
    )
    .unwrap();
    assert!(c.store.state.installation.maintenance);
    let local = c.local_actor(&peer()).unwrap();
    assert!(c.inspect_self(&local, clock()).is_err());
    assert!(
        c.finish_recovery(
            &peer(),
            &recovery,
            "premature-exit",
            before,
            BTreeSet::new(),
            clock()
        )
        .is_err()
    );
    let next = Secret::generate().unwrap();
    c.begin_recovery(
        &peer(),
        &recovery,
        &next,
        "move-recover",
        before,
        "fenced prior location",
        &hash(b"old process stopped and credentials fenced"),
        clock(),
    )
    .unwrap();
    c.finish_recovery(
        &peer(),
        &next,
        "move-finish",
        before + 1,
        BTreeSet::new(),
        clock(),
    )
    .unwrap();
    assert_eq!(c.store.state.installation.authority_generation, 2);
    assert_eq!(c.store.state.members.len(), 2);
    drop(c);
    assert!(
        ControlAuthority::open(
            &root.join("db"),
            &root.join("protected"),
            fixture_key(),
            Box::new(FixtureVerifier)
        )
        .is_err()
    );
    assert!(
        ControlAuthority::open(
            &destination,
            &root.join("protected"),
            fixture_key(),
            Box::new(FixtureVerifier)
        )
        .is_ok()
    );
}

#[test]
fn logout_requires_no_permissions_and_account_reproof_never_changes_person() {
    let mut f = Fixture::new();
    f.trust();
    let user = f.user("zero access");
    let link = f.link(&user, "account");
    let handle = f.session("account", "logout", 1);
    let actor =
        f.c.session_actor(&handle, "test-app", "logout", 1, clock())
            .unwrap();
    f.c.logout(&actor, "logout", f.revision(), clock()).unwrap();
    assert!(f.c.inspect_self(&actor, clock()).is_err());
    f.act(Mutation::RevokeLogin { link: link.clone() }).unwrap();
    let replacement = f.link(&user, "account");
    assert_ne!(link, replacement);
    assert!(
        number(&f.c.store.state.links[&replacement]["generation"]).unwrap()
            > number(&f.c.store.state.links[&link]["generation"]).unwrap()
    );
    let stranger = f.user("same display");
    let proof =
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "account"),
            &context(),
            clock(),
        )
        .unwrap();
    assert_eq!(
        f.act(Mutation::LinkLogin {
            principal: stranger,
            proof,
            replace: None,
            owner_recovery_reason: Some("cannot reassign another person".into())
        }),
        Err("account_conflict")
    );
    assert!(f.c.store.state.entitlements.is_empty());
}
#[test]
fn explicit_entitlements_are_separate_revocable_and_subject_bound() {
    let mut f = Fixture::new();
    let user = f.user("execution candidate");
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap();
    let mut e = corpus["fixtures"]["execution-entitlement"].clone();
    e["id"] = json!("explicit-entitlement");
    e["subject"] = f.c.store.state.subject(&user);
    e["revision"] = json!((f.revision() + 1).to_string());
    e["not_before_ms"] = json!(9000);
    e["expires_ms"] = json!(500000);
    f.act(Mutation::CreateEntitlement {
        entitlement: e.clone(),
    })
    .unwrap();
    assert!(!f.c.store.state.allows(&user, "execution.submit"));
    let mut b = f.binding("explicit-access", &user, &["execution.submit"], &[]);
    b["resource"] = e["resource"].clone();
    b["entitlement_ids"] = json!(["explicit-entitlement"]);
    let other = f.user("other");
    b["revision"] = json!((f.revision() + 1).to_string());
    let mut wrong = b.clone();
    wrong["subject"] = f.c.store.state.subject(&other);
    assert_eq!(
        f.act(Mutation::AssignAccess { binding: wrong }),
        Err("binding_mismatch")
    );
    f.act(Mutation::AssignAccess { binding: b }).unwrap();
    f.act(Mutation::RevokeEntitlement {
        entitlement: "explicit-entitlement".into(),
    })
    .unwrap();
    assert!(f.c.store.state.entitlements["explicit-entitlement"].revoked);
    e["revision"] = json!((f.revision() + 1).to_string());
    assert_eq!(
        f.act(Mutation::CreateEntitlement { entitlement: e }),
        Err("identity_conflict")
    );
    let f = f.reopen();
    assert!(f.c.store.state.entitlements["explicit-entitlement"].revoked);
}
#[test]
fn backup_authentication_and_replaced_writer_lock_fail_closed() {
    let mut f = Fixture::new();
    f.act(Mutation::PrepareRelocation {
        reason: "backup".into(),
    })
    .unwrap();
    let backup = f.root.join("encrypted");
    let key = Secret::random().unwrap();
    f.c.backup(&peer(), &backup, &key).unwrap();
    let encrypted = fs::read(backup.join("snapshot.aead")).unwrap();
    assert!(!encrypted.windows(16).any(|w| w == b"SQLite format 3\0"));
    let root = f.root.clone();
    drop(f.c);
    assert!(
        ControlAuthority::restore_planned(
            &backup,
            &root.join("wrong-key"),
            &root.join("protected"),
            &peer(),
            &f.recovery,
            &Secret::random().unwrap(),
            fixture_key(),
            Box::new(FixtureVerifier)
        )
        .is_err()
    );
    let mut bad = encrypted.clone();
    bad[20] ^= 1;
    fs::write(backup.join("snapshot.aead"), bad).unwrap();
    assert!(
        ControlAuthority::restore_planned(
            &backup,
            &root.join("tampered"),
            &root.join("protected"),
            &peer(),
            &f.recovery,
            &key,
            fixture_key(),
            Box::new(FixtureVerifier)
        )
        .is_err()
    );
    assert!(!root.join("tampered").exists());
    let mut f = Fixture::new();
    let actor = f.c.local_actor(&peer()).unwrap();
    let lock = f.root.join("db/writer.lock");
    fs::rename(&lock, f.root.join("held-lock")).unwrap();
    fs::write(&lock, []).unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(f.c.inspect_self(&actor, clock()), Err("writer_fenced"));
    assert_eq!(
        f.act(Mutation::CreatePrincipal {
            kind: PrincipalKind::Human,
            display_name: "fenced".into()
        }),
        Err("writer_fenced")
    );
}

#[test]
fn recovery_preserves_person_rotates_local_actor_and_does_not_unretire() {
    let mut f = Fixture::new();
    let actor = f.c.local_actor(&peer()).unwrap();
    let before = f.owner.clone();
    let replacement = Secret::random().unwrap();
    f.c.begin_recovery(
        &peer(),
        &f.recovery,
        &replacement,
        "recover",
        f.revision(),
        "retain person",
        &hash(b"fenced"),
        clock(),
    )
    .unwrap();
    f.c.finish_recovery(
        &peer(),
        &replacement,
        "finish",
        f.revision(),
        BTreeSet::new(),
        clock(),
    )
    .unwrap();
    assert_eq!(f.c.inspect_self(&actor, clock()), Err("authentication"));
    let actor = f.c.local_actor(&peer()).unwrap();
    assert_eq!(
        f.c.inspect_self(&actor, clock()).unwrap()["principal"]["subject"]["principal_id"],
        before
    );
    assert!(
        f.c.inspect_access(&actor, &before, clock())
            .unwrap()
            .iter()
            .any(|b| b["requires_revalidation"] == true)
    );
    let mut f = Fixture::new();
    f.trust();
    let other = f.user("another usable owner");
    f.link(&other, "another-owner");
    f.act(Mutation::AssignAccess {
        binding: f.binding("second-owner", &other, ADMIN, ACTIONS),
    })
    .unwrap();
    let old = f.owner.clone();
    f.act(Mutation::PrincipalLifecycle {
        principal: old.clone(),
        status: Lifecycle::Retired,
    })
    .unwrap();
    let replacement = Secret::random().unwrap();
    let result =
        f.c.begin_recovery(
            &peer(),
            &f.recovery,
            &replacement,
            "recover-retired",
            f.revision(),
            "retirement retained",
            &hash(b"fenced"),
            clock(),
        )
        .unwrap();
    assert_ne!(result.object_ids[0], old);
    assert_eq!(f.c.store.state.members[&old].principal["status"], "retired");
}

fn limited_owner_session(f: &mut Fixture, name: &str, ceiling: &[&str]) -> Actor {
    let mut claims: Claims =
        climax_host_channel::decode::<Signed>(&evidence(&f.provider, "provider", "owner-login"))
            .unwrap()
            .verify(
                "climax.test-original-provider-evidence/1",
                &f.provider.public_key(),
            )
            .unwrap();
    claims.ceiling = ceiling.iter().map(|s| s.to_string()).collect();
    let evidence = encode(
        &f.provider
            .sign("climax.test-original-provider-evidence/1", &claims)
            .unwrap(),
    )
    .unwrap();
    let proof =
        f.c.prove_login("provider", &evidence, &context(), clock())
            .unwrap();
    let (_, handle) =
        f.c.issue_session(
            proof,
            SessionRequest {
                request_id: name.into(),
                expected_revision: f.revision(),
                application: "test-app".into(),
                application_session: name.into(),
                session_generation: 1,
                frontend_expires_ms: 400_000,
            },
            clock(),
        )
        .unwrap();
    f.c.session_actor(&handle.unwrap(), "test-app", name, 1, clock())
        .unwrap()
}
#[test]
fn r01_f02_owner_delegation_never_repairs_a_missing_credential_ceiling() {
    let mut f = Fixture::new();
    f.trust();
    let owner = f.owner.clone();
    f.link(&owner, "owner-login");
    let recipient = f.user("recipient");
    let narrow = limited_owner_session(&mut f, "narrow-owner", &["access.assign"]);
    assert!(f.c.store.state.owner(&owner));
    for (id, actions, onward) in [
        ("policy", vec!["policy.manage"], vec![]),
        ("execute", vec!["execution.submit"], vec![]),
        ("onward", vec!["access.assign"], vec!["policy.manage"]),
    ] {
        let binding = f.binding(id, &recipient, &actions, &onward);
        let floor = f.c.floor();
        assert_eq!(
            f.c.manage(
                &narrow,
                id,
                f.revision(),
                Mutation::AssignAccess { binding },
                clock()
            ),
            Err("permission_denied")
        );
        assert_eq!(f.c.floor(), floor);
    }
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap();
    let mut entitlement = corpus["fixtures"]["execution-entitlement"].clone();
    entitlement["subject"] = f.c.store.state.subject(&recipient);
    entitlement["revision"] = json!((f.revision() + 1).to_string());
    assert_eq!(
        f.c.manage(
            &narrow,
            "narrow-entitlement",
            f.revision(),
            Mutation::CreateEntitlement { entitlement },
            clock()
        ),
        Err("permission_denied")
    );
    let binding = f.binding("within-ceiling", &recipient, &["access.assign"], &[]);
    f.c.manage(
        &narrow,
        "within-ceiling",
        f.revision(),
        Mutation::AssignAccess { binding },
        clock(),
    )
    .unwrap();
    let broad = limited_owner_session(&mut f, "broad-owner", ACTIONS);
    let binding = f.binding("broad-policy", &recipient, &["policy.manage"], &[]);
    let before = f.revision();
    let mutation = Mutation::AssignAccess { binding };
    let result =
        f.c.manage(&broad, "broad-grant", before, mutation.clone(), clock())
            .unwrap();
    assert_eq!(
        f.c.manage(&broad, "broad-grant", before, mutation.clone(), clock())
            .unwrap(),
        result
    );
    assert_eq!(
        f.c.manage(&narrow, "broad-grant", before, mutation, clock()),
        Err("permission_denied")
    );
}
#[test]
fn r01_f01_retained_history_does_not_consume_live_sessions_grants_or_request_capacity() {
    let mut f = Fixture::new();
    f.trust();
    let user = f.user("retained user");
    f.link(&user, "churn");
    let first = f.session("churn", "renewal", 1);
    for generation in 2..=650 {
        f.session("churn", "renewal", generation);
    }
    assert!(
        f.c.session_actor(&first, "test-app", "renewal", 1, clock())
            .is_err()
    );
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap();
    let mut original = None;
    for n in 0..140 {
        let id = format!("entitlement-{n}");
        let mut e = corpus["fixtures"]["execution-entitlement"].clone();
        e["id"] = json!(id);
        e["subject"] = f.c.store.state.subject(&user);
        e["revision"] = json!((f.revision() + 1).to_string());
        f.act(Mutation::CreateEntitlement {
            entitlement: e.clone(),
        })
        .unwrap();
        let mut b = f.binding(&format!("binding-{n}"), &user, &["execution.submit"], &[]);
        b["resource"] = e["resource"].clone();
        b["entitlement_ids"] = json!([id]);
        let mutation = Mutation::AssignAccess { binding: b };
        let revision = f.revision();
        let request = format!("request-{}", f.n + 1);
        let result = f.act(mutation.clone()).unwrap();
        if n == 0 {
            original = Some((mutation, revision, request, result));
        }
        f.act(Mutation::RevokeAccess {
            binding: format!("binding-{n}"),
        })
        .unwrap();
        f.act(Mutation::RevokeEntitlement { entitlement: id })
            .unwrap();
    }
    assert!(
        f.c.store.state.sessions.len() > 128
            && f.c.store.state.results.len() > 512
            && f.c.store.state.used_proofs.len() > 512
    );
    assert!(serde_json::to_vec(&f.c.store.state).unwrap().len() > 1_048_576);
    assert!(canonical(&f.c.store.state.policy()).unwrap().len() < 65_536);
    let mut f = f.reopen();
    let (mutation, revision, request, result) = original.unwrap();
    let actor = f.c.local_actor(&peer()).unwrap();
    assert_eq!(
        f.c.manage(&actor, &request, revision, mutation, clock())
            .unwrap(),
        result
    );
    assert_eq!(
        f.c.manage(
            &actor,
            &request,
            revision,
            Mutation::SetMode {
                mode: Mode::Online,
                offline_window_ms: 1000
            },
            clock()
        ),
        Err("request_conflict")
    );
    f.session("churn", "renewal", 651);
    let next = Secret::random().unwrap();
    f.c.begin_recovery(
        &peer(),
        &f.recovery,
        &next,
        "after-churn",
        f.revision(),
        "retained history recovery",
        &hash(b"fence"),
        clock(),
    )
    .unwrap();
    f.c.finish_recovery(
        &peer(),
        &next,
        "after-churn-finish",
        f.revision(),
        BTreeSet::new(),
        clock(),
    )
    .unwrap();
    assert!(f.c.store.state.entitlements.values().all(|e| e.revoked));
    assert!(f.c.store.state.results.len() > 1200);
    f.act(Mutation::PrepareRelocation {
        reason: "large retained checkpoint".into(),
    })
    .unwrap();
    let backup = f.root.join("large-backup");
    let key = Secret::random().unwrap();
    f.c.backup(&peer(), &backup, &key).unwrap();
    let expected = serde_json::to_vec(&f.c.store.state).unwrap();
    let floor = f.c.floor();
    let root = f.root.clone();
    drop(f.c);
    let restored = ControlAuthority::restore_planned(
        &backup,
        &root.join("restored"),
        &root.join("protected"),
        &peer(),
        &next,
        &key,
        fixture_key(),
        Box::new(FixtureVerifier),
    )
    .unwrap();
    assert_eq!(serde_json::to_vec(&restored.store.state).unwrap(), expected);
    assert_eq!(restored.floor(), floor);
}
#[test]
fn r01_f01_checkpoint_crosses_old_commit_limit_and_retains_exact_floor_and_results() {
    let mut f = Fixture::new();
    let actor = f.c.local_actor(&peer()).unwrap();
    let request = Mutation::CreatePrincipal {
        kind: PrincipalKind::Human,
        display_name: "retained".into(),
    };
    let result =
        f.c.manage(&actor, "original", 2, request.clone(), clock())
            .unwrap();
    for _ in 0..10_010 {
        let next = f.c.store.state.clone();
        f.c.store.commit(next, &f.key).unwrap();
    }
    let floor = f.c.floor();
    assert!(floor.sequence > 10_000);
    let root = f.root.clone();
    let key = f.key.clone();
    let mut f = f.reopen();
    let actor = f.c.local_actor(&peer()).unwrap();
    assert_eq!(
        f.c.manage(&actor, "original", 2, request, clock()).unwrap(),
        result
    );
    assert_eq!(f.c.floor(), floor);
    drop(f.c);
    let raw = rusqlite::Connection::open(root.join("db/coordinator.sqlite3")).unwrap();
    let count: i64 = raw
        .query_row("SELECT count(*) FROM history", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
    let first: i64 = raw
        .query_row("SELECT min(sequence) FROM history", [], |r| r.get(0))
        .unwrap();
    assert!(first > 10_000);
    raw.execute(
        "DELETE FROM history WHERE sequence=?1",
        [floor.sequence as i64],
    )
    .unwrap();
    drop(raw);
    assert!(
        ControlAuthority::open(
            &root.join("db"),
            &root.join("protected"),
            key,
            Box::new(FixtureVerifier)
        )
        .is_err()
    );
}
#[test]
fn extended_access_projection_requires_negotiation_and_round_trips_above_wire_map_limit() {
    let f = Fixture::new().admitted();
    let legacy = AUTHORITY_CAPABILITIES.iter().copied().filter(|name| *name != "authority.access-projection/2")
        .collect::<Vec<_>>();
    let mut f = f.reopen_with_writes(Some(&legacy));
    let user = f.user("limited member");
    let binding = f.binding("limited-manager", &user, &["users.manage"], &[]);
    f.act(Mutation::AssignAccess { binding }).unwrap();
    let mut next = f.c.store.state.clone();
    let sample = next.access.values().next().unwrap().clone();
    next.installation.control_revision += 1;
    while next.active_access_count() < MAX_ACCESS_BINDINGS {
        let id = format!("bounded-{}",next.access.len());
        let mut binding = sample.clone();
        binding["id"] = json!(id);
        binding["revision"] = json!(next.installation.control_revision.to_string());
        next.access.insert(id,binding);
    }
    let before = f.c.store.floor();
    assert_eq!(f.c.store.commit(next.clone(),&f.key), Err("activation_capability"));
    assert_eq!(f.c.store.floor(),before);
    let mut f = f.reopen_with_writes(Some(AUTHORITY_CAPABILITIES));
    next.publish(&f.key,BTreeSet::new()).unwrap();
    let policy = climax_contracts::authorization::snapshot_bytes(&next.policy()).unwrap();
    assert_eq!(climax_contracts::authorization::snapshot_read(&policy).unwrap(),next.policy());
    println!("active_access={} policy_bytes={}", next.active_access_count(), policy.len());
    f.c.store.commit(next.clone(),&f.key).unwrap();
    let f = f.reopen();
    assert_eq!(f.c.store.state.active_access_count(),MAX_ACCESS_BINDINGS);
    let mut extra = sample;
    extra["id"] = json!("overflow");
    next.access.insert("overflow".into(),extra);
    assert_eq!(next.validate(),Err("backpressure"));

    let mut f = f;
    let before = f.c.floor();
    let overflow = f.binding("one-too-many", &user, &["users.manage"], &[]);
    assert_eq!(f.act(Mutation::AssignAccess { binding: overflow }), Err("backpressure"));
    assert_eq!(f.c.floor(), before);

    let revision = f.revision();
    let request = "revoke-at-capacity";
    let revoke = || Mutation::RevokeAccess { binding: "limited-manager".into() };
    let owner = f.c.local_actor(&peer()).unwrap();
    let receipt = f.c.manage(&owner, request, revision, revoke(), clock()).unwrap();
    assert_eq!(receipt.object_ids, ["limited-manager"]);
    assert_eq!(f.c.store.state.active_access_count(), MAX_ACCESS_BINDINGS - 1);
    let floor = f.c.floor();
    let mut f = f.reopen();
    let owner = f.c.local_actor(&peer()).unwrap();
    assert_eq!(f.c.manage(&owner, request, revision, revoke(), clock()).unwrap(), receipt);
    assert_eq!(f.c.floor(), floor);
    assert!(f.c.store.state.revoked_access.contains("limited-manager"));
    let replacement = f.binding("fresh-manager", &user, &["users.manage"], &[]);
    f.act(Mutation::AssignAccess { binding: replacement }).unwrap();
    assert_eq!(f.c.store.state.active_access_count(), MAX_ACCESS_BINDINGS);
}

#[test]
fn sqlite_exhaustion_during_revocation_preserves_the_original_for_forward_recovery() {
    let mut f = Fixture::new();
    let user = f.user("member");
    for n in 0..16 {
        let binding = f.binding(&format!("manager-{n}"), &user, &["users.manage"], &[]);
        f.act(Mutation::AssignAccess {binding}).unwrap();
    }
    // Only this disposable connection is constrained. No host disk is filled.
    f.c.store.limit_database_growth_for_test();
    for n in 0..16 {
        let id = format!("manager-{n}");
        let request = format!("withdraw-{n}");
        let rev = f.revision();
        let prior = f.c.floor();
        let mutation = || Mutation::RevokeAccess {binding:id.clone()};
        let actor = f.c.local_actor(&peer()).unwrap();
        match f.c.manage(&actor, &request, rev, mutation(), clock()) {
            Ok(receipt) => assert_eq!(receipt.object_ids, [id]),
            Err(error) => {
                assert_eq!(error, "snapshot_resource_exhausted");
                assert_eq!(f.c.store.healthy(), Err("recovery_required"));
                let mut f = f.reopen();
                assert_eq!(f.c.floor().sequence, prior.sequence + 1);
                assert!(f.c.store.state.revoked_access.contains(&id));
                let recovered = f.c.floor();
                let actor = f.c.local_actor(&peer()).unwrap();
                let receipt = f.c.manage(&actor,&request,rev,mutation(),clock()).unwrap();
                let floor = f.c.floor();
                let mut f = f.reopen();
                let actor = f.c.local_actor(&peer()).unwrap();
                assert_eq!(receipt, f.c.manage(&actor,&request,rev,mutation(),clock()).unwrap());
                assert_eq!(f.c.floor(),floor);
                assert_eq!(floor, recovered);
                assert!(f.c.store.state.revoked_access.contains(&id));
                println!("SQLite refused revocation {n}. Original request {request} recovered exactly once after restoring capacity.");
                return;
            }
        }
    }
    panic!("fixture did not exercise SQLITE_FULL on revocation");
}

#[test]
fn r01_f01_live_capacity_is_releasable_and_expiry_is_not_a_lifetime_count() {
    let mut f = Fixture::new();
    f.trust();
    let user = f.user("user");
    f.link(&user, "account");
    let mut handles = Vec::new();
    for n in 0..128 {
        handles.push(f.session("account", &format!("live-{n}"), 1));
    }
    let proof =
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "account"),
            &context(),
            clock(),
        )
        .unwrap();
    let request = SessionRequest {
        request_id: "overflow".into(),
        expected_revision: f.revision(),
        application: "test-app".into(),
        application_session: "overflow".into(),
        session_generation: 1,
        frontend_expires_ms: 400_000,
    };
    assert!(matches!(
        f.c.issue_session(proof, request, clock()),
        Err("backpressure")
    ));
    let actor =
        f.c.session_actor(&handles[0], "test-app", "live-0", 1, clock())
            .unwrap();
    f.c.logout(&actor, "release", f.revision(), clock())
        .unwrap();
    f.session("account", "replacement", 1);
    let later = Time {
        now_ms: 410_000,
        uncertainty_ms: 0,
    };
    let proof =
        f.c.prove_login(
            "provider",
            &evidence(&f.provider, "provider", "account"),
            &context(),
            later,
        )
        .unwrap();
    f.c.issue_session(
        proof,
        SessionRequest {
            request_id: "after-expiry".into(),
            expected_revision: f.revision(),
            application: "test-app".into(),
            application_session: "after-expiry".into(),
            session_generation: 1,
            frontend_expires_ms: 490_000,
        },
        later,
    )
    .unwrap();
    assert!(f.c.store.state.sessions.len() > 128);
}

#[test]
fn r01_f01_disconnected_hosts_coalesce_and_revocations_release_delivery_capacity() {
    let mut f = Fixture::new();
    let key = SigningKey::ephemeral().unwrap();
    let registration = registration(&mut f, &key);
    f.act(Mutation::RegisterHost { registration }).unwrap();
    let stale = ack(&f, &key, f.revision());
    for n in 0..140 {
        f.act(Mutation::SetMode {
            mode: Mode::Online,
            offline_window_ms: 1000 + n,
        })
        .unwrap();
        assert_eq!(f.c.store.state.outbox.len(), 1);
    }
    assert!(f.c.acknowledge("host-a", &stale, clock()).is_err());
    let actor = f.c.local_actor(&peer()).unwrap();
    let pending = f.c.pending_updates(&actor, clock()).unwrap();
    assert_eq!(pending.len(), 1);
    let current: PolicyUpdate = pending[0]
        .verify(UPDATE_DOMAIN, &f.key.public_key())
        .unwrap();
    assert_eq!(current.control_revision, f.revision());
    assert_eq!(
        current.policy_digest,
        f.c.selected_policy(&actor, clock()).unwrap().1
    );
    f.act(Mutation::RevokeHost {
        host: "host-a".into(),
    })
    .unwrap();
    let notice =
        f.c.pending_update(&actor, "host-a", clock())
            .unwrap()
            .unwrap();
    let update: PolicyUpdate = notice.verify(UPDATE_DOMAIN, &f.key.public_key()).unwrap();
    assert!(update.maintenance);
    assert!(f.c.pending_updates(&actor, clock()).unwrap().is_empty());
    // More than the former lifetime host bound, without acknowledging any of them.
    for n in 0..40 {
        let host = format!("retired-{n}");
        let registration = registration_for(&mut f, &key, &host);
        f.act(Mutation::RegisterHost { registration }).unwrap();
        f.act(Mutation::RevokeHost { host }).unwrap();
        assert!(f.c.store.state.outbox.is_empty());
    }
    let mut f = f.reopen();
    let actor = f.c.local_actor(&peer()).unwrap();
    assert_eq!(
        f.c.pending_update(&actor, "host-a", clock()).unwrap(),
        Some(notice.clone())
    );
    assert_eq!(
        f.c.inspect_application(&actor, "host-a", clock())
            .unwrap()
            .status,
        "revocation_pending"
    );
    let application = HostApplication {
        schema: "climax.host-application/1".into(),
        authority_id: update.authority_id,
        authority_generation: update.authority_generation,
        target: update.host,
        revision: update.control_revision,
        digest: hash(&notice.payload),
        observed_ms: 10_000,
        expires_ms: 20_000,
    };
    let signed = key.sign(HOST_ACK_DOMAIN, &application).unwrap();
    f.c.acknowledge("host-a", &signed, clock()).unwrap();
    let floor = f.c.floor();
    f.c.acknowledge("host-a", &signed, clock()).unwrap();
    assert_eq!(floor, f.c.floor());
    let state = f.c.inspect_application(&actor, "host-a", clock()).unwrap();
    assert_eq!(state.status, "revocation_applied");
    assert!(!state.mode_available);
    let mut conflict = application;
    conflict.digest = hash(b"wrong notice");
    assert!(
        f.c.acknowledge(
            "host-a",
            &key.sign(HOST_ACK_DOMAIN, &conflict).unwrap(),
            clock()
        )
        .is_err()
    );
}

#[test]
fn r01_f01_repeated_recovery_retains_closed_credentials_without_exhausting_admin() {
    let mut f = Fixture::new();
    let old_actor = f.c.local_actor(&peer()).unwrap();
    for n in 0..130 {
        let next = Secret::random().unwrap();
        f.c.begin_recovery(
            &peer(),
            &f.recovery,
            &next,
            &format!("recovery-{n}"),
            f.revision(),
            "qualified recovery",
            &hash(b"old issuer fenced"),
            clock(),
        )
        .unwrap();
        f.c.finish_recovery(
            &peer(),
            &next,
            &format!("finish-{n}"),
            f.revision(),
            BTreeSet::new(),
            clock(),
        )
        .unwrap();
        f.recovery = next;
    }
    let mut f = f.reopen();
    assert!(f.c.store.state.links.len() > 128);
    assert!(f.c.store.state.access.len() > 128);
    assert!(f.c.inspect_self(&old_actor, clock()).is_err());
    let actor = f.c.local_actor(&peer()).unwrap();
    let view = f.c.inspect_self(&actor, clock()).unwrap();
    assert_eq!(view["principal"]["subject"]["principal_id"], f.owner);
    assert_eq!(view["execution_entitlements"], json!([]));
    f.user("management remains usable");
}

fn revocation_ack(f: &Fixture, key: &SigningKey, notice: &Signed) -> Signed {
    let update: PolicyUpdate = notice.verify(UPDATE_DOMAIN, &f.key.public_key()).unwrap();
    key.sign(
        HOST_ACK_DOMAIN,
        &HostApplication {
            schema: "climax.host-application/1".into(),
            authority_id: update.authority_id,
            authority_generation: update.authority_generation,
            target: update.host,
            revision: update.control_revision,
            digest: hash(&notice.payload),
            observed_ms: 10_000,
            expires_ms: 20_000,
        },
    )
    .unwrap()
}

#[test]
fn r01_f03_revoked_host_notice_renews_across_recovery_without_reviving_host() {
    for initially_applied in [false, true] {
        let mut f = Fixture::new();
        let key = SigningKey::ephemeral().unwrap();
        let registration = registration(&mut f, &key);
        f.act(Mutation::RegisterHost { registration }).unwrap();
        let original_registration = f.c.store.state.hosts["host-a"].registration.clone();
        f.act(Mutation::RevokeHost {
            host: "host-a".into(),
        })
        .unwrap();
        let mut notice = f.c.store.state.hosts["host-a"]
            .revocation_update
            .clone()
            .unwrap();
        if initially_applied {
            let ack = revocation_ack(&f, &key, &notice);
            f.c.acknowledge("host-a", &ack, clock()).unwrap();
        }
        for generation in 2..=4 {
            let old_ack = revocation_ack(&f, &key, &notice);
            let old_revision = f.revision();
            let replacement = Secret::random().unwrap();
            let request = format!("notice-recovery-{generation}");
            let result =
                f.c.begin_recovery(
                    &peer(),
                    &f.recovery,
                    &replacement,
                    &request,
                    old_revision,
                    "revoked host recovery",
                    &hash(b"old issuer fenced"),
                    clock(),
                )
                .unwrap();
            let renewed = f.c.store.state.hosts["host-a"]
                .revocation_update
                .clone()
                .unwrap();
            let update: PolicyUpdate = renewed.verify(UPDATE_DOMAIN, &f.key.public_key()).unwrap();
            assert!(
                renewed != notice,
                "recovery must renew the revocation notice"
            );
            assert_eq!(update.authority_generation, generation);
            assert_eq!(update.control_revision, result.committed_revision);
            assert!(update.maintenance);
            let floor = f.c.floor();
            assert_eq!(
                f.c.begin_recovery(
                    &peer(),
                    &f.recovery,
                    &replacement,
                    &request,
                    old_revision,
                    "revoked host recovery",
                    &hash(b"old issuer fenced"),
                    clock()
                )
                .unwrap(),
                result
            );
            assert_eq!(f.c.floor(), floor);
            f = f.reopen();
            assert_eq!(
                f.c.store.state.hosts["host-a"].revocation_update,
                Some(renewed.clone())
            );
            let current_ack = revocation_ack(&f, &key, &renewed);
            assert_eq!(
                f.c.acknowledge("host-a", &current_ack, clock()),
                Err("maintenance")
            );
            f.c.finish_recovery(
                &peer(),
                &replacement,
                &format!("notice-finish-{generation}"),
                f.revision(),
                BTreeSet::new(),
                clock(),
            )
            .unwrap();
            f.recovery = replacement;
            let actor = f.c.local_actor(&peer()).unwrap();
            assert_eq!(
                f.c.pending_update(&actor, "host-a", clock()).unwrap(),
                Some(renewed.clone())
            );
            let pending = f.c.inspect_application(&actor, "host-a", clock()).unwrap();
            assert_eq!(pending.status, "revocation_pending");
            assert!(!pending.mode_available);
            let floor = f.c.floor();
            assert!(f.c.acknowledge("host-a", &old_ack, clock()).is_err());
            // A new generation label cannot make old revision/digest evidence current,
            // including the duplicate path for a previously acknowledged notice.
            let mut relabelled: HostApplication =
                old_ack.verify(HOST_ACK_DOMAIN, &key.public_key()).unwrap();
            relabelled.authority_generation = generation;
            assert!(
                f.c.acknowledge(
                    "host-a",
                    &key.sign(HOST_ACK_DOMAIN, &relabelled).unwrap(),
                    clock()
                )
                .is_err()
            );
            let mut wrong: HostApplication = current_ack
                .verify(HOST_ACK_DOMAIN, &key.public_key())
                .unwrap();
            wrong.digest = hash(b"conflicting current notice");
            assert!(
                f.c.acknowledge(
                    "host-a",
                    &key.sign(HOST_ACK_DOMAIN, &wrong).unwrap(),
                    clock()
                )
                .is_err()
            );
            assert_eq!(f.c.floor(), floor);
            f.c.acknowledge("host-a", &current_ack, clock()).unwrap();
            let floor = f.c.floor();
            f.c.acknowledge("host-a", &current_ack, clock()).unwrap();
            assert_eq!(f.c.floor(), floor);
            f.act(Mutation::SetMode {
                mode: Mode::Online,
                offline_window_ms: 1000,
            })
            .unwrap();
            f = f.reopen();
            let actor = f.c.local_actor(&peer()).unwrap();
            assert_eq!(
                f.c.pending_update(&actor, "host-a", clock()).unwrap(),
                Some(renewed.clone())
            );
            let applied = f.c.inspect_application(&actor, "host-a", clock()).unwrap();
            assert_eq!(applied.status, "revocation_applied");
            assert!(!applied.mode_available);
            assert!(f.c.store.state.hosts["host-a"].revoked);
            assert_eq!(
                f.c.store.state.hosts["host-a"].registration,
                original_registration
            );
            assert!(f.c.pending_updates(&actor, clock()).unwrap().is_empty());
            notice = renewed;
        }
    }
}

#[test]
fn r01_f03_store_rejects_stale_notice_and_same_generation_rewrite() {
    let mut f = Fixture::new();
    let key = SigningKey::ephemeral().unwrap();
    let registration = registration(&mut f, &key);
    f.act(Mutation::RegisterHost { registration }).unwrap();
    f.act(Mutation::RevokeHost {
        host: "host-a".into(),
    })
    .unwrap();
    let old = f.c.store.state.clone();
    let mut next = old.clone();
    next.installation.control_revision += 1;
    let mut notice: PolicyUpdate = next.hosts["host-a"]
        .revocation_update
        .as_ref()
        .unwrap()
        .verify(UPDATE_DOMAIN, &f.key.public_key())
        .unwrap();
    notice.control_revision = next.installation.control_revision;
    notice.policy_digest = hash(&canonical(&next.policy()).unwrap());
    next.hosts.get_mut("host-a").unwrap().revocation_update =
        Some(f.key.sign(UPDATE_DOMAIN, &notice).unwrap());
    next.validate().unwrap();
    assert_eq!(next.successor(&old), Err("recovery_required"));
    next.installation.authority_generation += 1;
    assert_eq!(next.validate(), Err("binding_mismatch"));
    next.publish(&f.key, BTreeSet::new()).unwrap();
    next.validate().unwrap();
    next.successor(&old).unwrap();
    for mutation in ["unrevoke", "remove", "permissive", "target", "generation"] {
        let mut invalid = next.clone();
        if mutation == "unrevoke" {
            let host = invalid.hosts.get_mut("host-a").unwrap();
            host.revoked = false;
            host.revocation_update = None;
            assert_eq!(invalid.successor(&old), Err("recovery_required"));
            continue;
        }
        if mutation == "remove" {
            invalid.hosts.get_mut("host-a").unwrap().revocation_update = None;
        } else {
            let mut notice: PolicyUpdate = invalid.hosts["host-a"]
                .revocation_update
                .as_ref()
                .unwrap()
                .verify(UPDATE_DOMAIN, &f.key.public_key())
                .unwrap();
            match mutation {
                "permissive" => notice.maintenance = false,
                "target" => notice.host["host_generation"] = json!("2"),
                "generation" => notice.authority_generation += 1,
                _ => unreachable!(),
            }
            invalid.hosts.get_mut("host-a").unwrap().revocation_update =
                Some(f.key.sign(UPDATE_DOMAIN, &notice).unwrap());
        }
        assert_eq!(invalid.validate(), Err("binding_mismatch"));
    }
}

#[test]
fn r01_f03_interrupted_recovery_retains_acknowledgeable_revocation() {
    for stage in ["after_commit", "before_floor", "after_floor"] {
        for crash in [false, true] {
            let mut f = Fixture::new();
            let old = Secret::from_bytes([41; 32]);
            f.c.begin_recovery(
                &peer(),
                &f.recovery,
                &old,
                "prepare",
                f.revision(),
                "fixture recovery custody",
                &hash(b"fenced"),
                clock(),
            )
            .unwrap();
            f.c.finish_recovery(
                &peer(),
                &old,
                "prepare-finish",
                f.revision(),
                BTreeSet::new(),
                clock(),
            )
            .unwrap();
            let host_key = SigningKey::ephemeral().unwrap();
            let registration = registration(&mut f, &host_key);
            f.act(Mutation::RegisterHost { registration }).unwrap();
            f.act(Mutation::RevokeHost {
                host: "host-a".into(),
            })
            .unwrap();
            let old_notice = f.c.store.state.hosts["host-a"]
                .revocation_update
                .clone()
                .unwrap();
            let old_ack = revocation_ack(&f, &host_key, &old_notice);
            let root = f.root.clone();
            let revision = f.revision();
            drop(f.c);
            let status = child(&root, "recover-revoked")
                .env(
                    if crash {
                        "CLIMAX_CONTROL_CRASH"
                    } else {
                        "CLIMAX_CONTROL_FAULT"
                    },
                    stage,
                )
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(if crash { 86 } else { 0 }));
            let open = ControlAuthority::open(
                &root.join("db"),
                &root.join("protected"),
                fixture_key(),
                Box::new(FixtureVerifier),
            );
            let (mut c, recovery) = if stage == "after_floor" {
                (open.unwrap(), Secret::from_bytes([42; 32]))
            } else {
                assert!(matches!(open, Err("recovery_required")));
                let replacement = Secret::from_bytes([43; 32]);
                let (c, _) = ControlAuthority::recover(
                    &root.join("db"),
                    &root.join("protected"),
                    &peer(),
                    &Secret::from_bytes([42; 32]),
                    &replacement,
                    fixture_key(),
                    Box::new(FixtureVerifier),
                    "reconcile-notice",
                    revision + 1,
                    "reconcile protected floor",
                    &hash(b"old issuer fenced"),
                    clock(),
                )
                .unwrap();
                (c, replacement)
            };
            let revision = c.store.state.installation.control_revision;
            c.finish_recovery(
                &peer(),
                &recovery,
                "finish-notice",
                revision,
                BTreeSet::new(),
                clock(),
            )
            .unwrap();
            let actor = c.local_actor(&peer()).unwrap();
            let notice = c
                .pending_update(&actor, "host-a", clock())
                .unwrap()
                .unwrap();
            let update: PolicyUpdate = notice
                .verify(UPDATE_DOMAIN, &fixture_key().public_key())
                .unwrap();
            assert_eq!(
                update.authority_generation,
                c.store.state.installation.authority_generation
            );
            assert!(update.maintenance);
            assert_eq!(
                c.inspect_application(&actor, "host-a", clock())
                    .unwrap()
                    .status,
                "revocation_pending"
            );
            assert!(c.acknowledge("host-a", &old_ack, clock()).is_err());
            let ack = host_key
                .sign(
                    HOST_ACK_DOMAIN,
                    &HostApplication {
                        schema: "climax.host-application/1".into(),
                        authority_id: update.authority_id,
                        authority_generation: update.authority_generation,
                        target: update.host,
                        revision: update.control_revision,
                        digest: hash(&notice.payload),
                        observed_ms: 10_000,
                        expires_ms: 20_000,
                    },
                )
                .unwrap();
            c.acknowledge("host-a", &ack, clock()).unwrap();
            let floor = c.floor();
            drop(c);
            let mut c = ControlAuthority::open(
                &root.join("db"),
                &root.join("protected"),
                fixture_key(),
                Box::new(FixtureVerifier),
            )
            .unwrap();
            let actor = c.local_actor(&peer()).unwrap();
            let state = c.inspect_application(&actor, "host-a", clock()).unwrap();
            assert_eq!(state.status, "revocation_applied");
            assert!(!state.mode_available);
            c.acknowledge("host-a", &ack, clock()).unwrap();
            assert_eq!(c.floor(), floor);
            assert!(c.store.state.hosts["host-a"].revoked);
            assert!(c.store.state.outbox.is_empty());
        }
    }
}

#[path = "online_tests.rs"]
mod online_tests;

#[path = "service_tests.rs"]
mod released;

#[path = "local_session_tests.rs"]
mod local_sessions;

#[path = "public_views_tests.rs"]
mod public_views_tests;

#[path = "tailscale_tests.rs"]
mod tailscale_login;

#[path = "configuration_tests.rs"]
mod configuration_tests;

#[path = "active_access_projection_tests.rs"]
mod active_access_projection;

#[test]
fn funded_revocation_recovers_original_on_either_side_of_sqlite_commit() {
    for cut in ["before_wal_prepare","before_commit","after_commit","after_floor"] {
        let mut f = Fixture::new();
        let registration = registration(&mut f, &fixture_key());
        f.act(Mutation::RegisterHost { registration }).unwrap();
        let user = f.user("member");
        let binding = f.binding("withdrawn",&user,&["users.manage"],&[]);
        f.act(Mutation::AssignAccess { binding }).unwrap();
        let rev=f.revision();
        let before=f.c.floor();
        let actor=f.c.local_actor(&peer()).unwrap();
        let revoke=|| Mutation::RevokeAccess{binding:"withdrawn".into()};
        assert_eq!(crate::store::control::with_restore_fault(cut, ||
            f.c.manage(&actor,"same-withdrawal",rev,revoke(),clock())), Err("recovery_required"));
        let data=f.root.join("db");
        let protection=f.root.join("protected");
        let key=f.key.clone();
        drop(f.c);
        if cut != "after_floor" {
            assert!(matches!(ControlAuthority::inspect(&data,&protection,&key),Err("revocation_recovery_required")));
            assert!(matches!(crate::store::control::ControlStore::open_checked(&data,&protection,&key,true,
                || panic!("ordinary restore must not consume a selected reduction")),Err("revocation_recovery_required")));
        }
        let mut reopened=ControlAuthority::open(&data,&protection,key.clone(),Box::new(FixtureVerifier)).unwrap();
        assert!(reopened.store.state.revoked_access.contains("withdrawn"));
        let actor=reopened.local_actor(&peer()).unwrap();
        let selected=reopened.floor();
        assert_eq!(selected.sequence,before.sequence+1);
        let original=reopened.manage(&actor,"same-withdrawal",rev,revoke(),clock()).unwrap();
        assert_eq!(original.committed_revision,rev+1);
        assert_eq!(reopened.floor(),selected);
        drop(reopened);
        let reopened=ControlAuthority::open(&data,&protection,key,Box::new(FixtureVerifier)).unwrap();
        assert_eq!(reopened.floor(),selected);
        assert!(reopened.store.state.revoked_access.contains("withdrawn"));
    }
}

#[test]
fn funded_revocation_recovers_archive_and_host_publication_under_activation() {
    let mut writes = AUTHORITY_CAPABILITIES.to_vec();
    writes.push(crate::store::control::ARCHIVE_CAPABILITY);
    let mut f = Fixture::new().admitted_with(&writes);
    let registration = registration(&mut f, &fixture_key());
    f.act(Mutation::RegisterHost { registration }).unwrap();
    let user = f.user("member");
    let binding = f.binding("withdrawn", &user, &["users.manage"], &[]);
    f.act(Mutation::AssignAccess { binding }).unwrap();
    let rev = f.revision();
    let before = f.c.floor();
    let actor = f.c.local_actor(&peer()).unwrap();
    let revoke = || Mutation::RevokeAccess { binding: "withdrawn".into() };
    assert_eq!(crate::store::control::with_restore_fault("before_commit", ||
        f.c.manage(&actor, "archive-withdrawal",rev,revoke(),clock())), Err("recovery_required"));
    f = f.reopen();
    assert!(f.c.store.state.revoked_access.contains("withdrawn"));
    assert!(!f.c.store.state.outbox.is_empty());
    let selected = f.c.floor();
    assert_eq!(selected.sequence, before.sequence + 1);
    assert_eq!(f.c.manage(&actor,"archive-withdrawal",rev,revoke(),clock()).unwrap().committed_revision,rev+1);
    assert_eq!(f.c.floor(),selected);
}

#[cfg(target_os="linux")]
#[test]
#[ignore = "requires a dedicated opt-in disposable ext4 mount of at most 16 MiB"]
fn funded_revocation_with_zero_available_filesystem_blocks() {
    full_revocation("funded_revocation_with_zero_available_filesystem_blocks", || {
        let mut f = Fixture::new();
        let user = f.user("member");
        let binding = f.binding("withdrawn", &user, &["users.manage"], &[]);
        f.act(Mutation::AssignAccess { binding }).unwrap();
        (f, Mutation::RevokeAccess { binding: "withdrawn".into() })
    }, |c| assert!(c.store.state.revoked_access.contains("withdrawn")));
}

#[cfg(target_os="linux")]
#[test]
#[ignore = "requires a dedicated opt-in disposable ext4 mount of at most 16 MiB"]
fn group_removal_with_zero_available_filesystem_blocks() {
    full_revocation("group_removal_with_zero_available_filesystem_blocks", groups::member_removal, |c| {
        let s = &c.store.state;
        let group = &s.groups["readers"];
        assert!(group.definition.members.is_empty() && group.grants.is_empty());
        assert_eq!(group.owned_access.len(), 1);
        assert!(group.owned_access.keys().all(|id| s.revoked_access.contains(id)));
    });
}

#[cfg(target_os="linux")]
#[test]
#[ignore = "requires a dedicated opt-in disposable ext4 mount of at most 16 MiB"]
fn connection_removal_with_zero_available_filesystem_blocks() {
    full_revocation("connection_removal_with_zero_available_filesystem_blocks",
        configuration_tests::connection_removal, configuration_tests::check_connection_removal);
}

#[cfg(target_os="linux")]
fn full_revocation(test: &str, prepare: fn() -> (Fixture, Mutation), check: fn(&mut ControlAuthority)) {
    use std::os::unix::fs::MetadataExt;
    let root=PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
    assert_eq!(Some(root.as_os_str().to_owned()),std::env::var_os("CLIMAX_TEST_FULL_AUTHORITY_ROOT"));
    assert_eq!(fs::canonicalize(&root).unwrap(),root);
    assert_ne!(fs::metadata(&root).unwrap().dev(),fs::metadata(root.parent().unwrap()).unwrap().dev());
    assert_ne!(rustix::process::geteuid().as_raw(),0);
    let initial=rustix::fs::statvfs(&root).unwrap();
    assert!(initial.f_blocks*initial.f_frsize<=16*1024*1024);
    let open = |path: &std::path::Path, gate: Option<&std::path::Path>| {
        let (db, protected) = (path.join("db"), path.join("protected"));
        match gate {
            Some(gate) => ControlAuthority::open_admitted(&db, &protected, fixture_key(), Box::new(FixtureVerifier), gate),
            None => ControlAuthority::open(&db, &protected, fixture_key(), Box::new(FixtureVerifier)),
        }
    };
    if let Some(path) = std::env::var_os("CLIMAX_TEST_REOPEN_REDUCTION") {
        let path = PathBuf::from(path);
        assert_eq!(path.parent(), Some(root.as_path()));
        let gate = std::env::var_os("CLIMAX_TEST_REOPEN_GATE").map(PathBuf::from);
        match open(&path, gate.as_deref()) {
            Ok(mut c) => {
                check(&mut c);
                println!("REOPENED_REVOKED");
            }
            Err(e) => {
                // Restart can release SQLite pages. The initial write must see
                // zero free blocks, but recovery must prove the signed fence
                // until it can actually finish the original reduction.
                assert!(fs::metadata(path.join("test-allocation")).unwrap().len() > 0);
                assert!(matches!(e, "snapshot_resource_exhausted" | "snapshot_inconclusive"), "{e}");
                assert!(matches!(ControlAuthority::inspect(&path.join("db"), &path.join("protected"),
                    &fixture_key()), Err("revocation_recovery_required")));
                println!("REOPENED_FENCED {e} free_blocks={}", rustix::fs::statvfs(&root).unwrap().f_bavail);
            }
        }
        return;
    }
    let (mut f, request) = prepare();
    let gate = f.activation.as_ref().map(|g| g.path.as_path());
    let before=f.c.floor();
    let rev=f.revision();let actor=f.c.local_actor(&peer()).unwrap();
    let data=f.root.join("db");let protection=f.root.join("protected");
    let filler=fs::File::create_new(f.root.join("test-allocation")).unwrap();
    let mut offset=0;
    for blocks in [64,1] { loop {
        let len=initial.f_frsize*blocks;
        match rustix::fs::fallocate(&filler,rustix::fs::FallocateFlags::empty(),offset,len) {
            Ok(())=>offset+=len,
            Err(rustix::io::Errno::NOSPC)=>break,
            Err(err)=>panic!("{err}"),
        }
    }}
    filler.sync_all().unwrap();
    let free=rustix::fs::statvfs(&root).unwrap().f_bavail;
    assert_eq!(free,0);
    let initial_result=f.c.manage(&actor,"disk-full-withdrawal",rev,request.clone(),clock());
    drop(f.c);
    if initial_result.is_err() {
        assert!(matches!(ControlAuthority::inspect(&data,&protection,&f.key),Err("revocation_recovery_required")));
    }
    let restart = || {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.env_remove("CLIMAX_TEST_REOPEN_GATE");
        if let Some(path) = gate { child.env("CLIMAX_TEST_REOPEN_GATE", path); }
        let result = child.args(["--exact", &format!("control::tests::{test}"), "--ignored", "--nocapture"])
            .env("CLIMAX_TEST_REOPEN_REDUCTION", &f.root).output().unwrap();
        let out = String::from_utf8_lossy(&result.stdout);
        assert!(result.status.success() && out.contains("REOPENED_"), "{out} {}", String::from_utf8_lossy(&result.stderr));
        println!("{test} {}", out.lines().find(|l| l.contains("REOPENED_")).unwrap());
    };
    restart();
    filler.set_len(0).unwrap();filler.sync_all().unwrap();
    restart();
    let mut recovered = open(&f.root, gate).unwrap();
    check(&mut recovered);
    let floor=recovered.floor();
    assert_eq!(floor.sequence,before.sequence+1);
    let actor=recovered.local_actor(&peer()).unwrap();
    let receipt=recovered.manage(&actor,"disk-full-withdrawal",rev,request.clone(),clock()).unwrap();
    assert_eq!(receipt.committed_revision, rev + 1);
    if let Ok(initial) = &initial_result { assert_eq!(&receipt, initial); }
    assert_eq!(receipt, recovered.manage(&actor,"disk-full-withdrawal",rev,request,clock()).unwrap());
    assert_eq!(floor,recovered.floor());
    println!("FUNDED_REDUCTION available_blocks={free} withdrawal={:?} original={} protected_sequence={} digest={}",
        initial_result.err(),receipt.request_id,floor.sequence,floor.digest);
}

#[cfg(target_os="linux")]
#[test]
#[ignore = "requires the digest-pinned predecessor authority executable"]
fn funded_revocation_fences_predecessor_and_reopens_clean_history() {
    use std::{os::unix::fs::PermissionsExt, process::Command};
    let binary=PathBuf::from(std::env::var_os("CLIMAX_TEST_LEGACY_AUTHORITY").unwrap());
    assert_eq!(hash(&fs::read(&binary).unwrap()),std::env::var("CLIMAX_TEST_LEGACY_AUTHORITY_SHA256").unwrap());
    let mut f=Fixture::fresh_at("protection").initialized();
    fs::set_permissions(&f.root, fs::Permissions::from_mode(0o700)).unwrap();
    let user=f.user("member");
    let binding=f.binding("withdrawn",&user,&["users.manage"],&[]);
    f.act(Mutation::AssignAccess{binding}).unwrap();
    let rev=f.revision();let actor=f.c.local_actor(&peer()).unwrap();
    let data=f.root.join("db");let protection=f.root.join("protection");
    let seed=climax_contracts::canonical::unhex("302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
    fs::write(f.root.join("signing.pk8"),seed).unwrap();
    fs::set_permissions(f.root.join("signing.pk8"),fs::Permissions::from_mode(0o600)).unwrap();
    let inspect=||Command::new(&binary).arg("inspect").arg(&f.root).arg("--data").arg(&data).output().unwrap();
    drop(f.c);
    let baseline=inspect();assert!(baseline.status.success(),"{}",String::from_utf8_lossy(&baseline.stderr));
    let mut c=ControlAuthority::open(&data,&protection,f.key.clone(),Box::new(FixtureVerifier)).unwrap();
    assert_eq!(crate::store::control::with_restore_fault("before_commit",||c.manage(&actor,"withdraw",rev,
        Mutation::RevokeAccess{binding:"withdrawn".into()},clock())),Err("recovery_required"));
    drop(c);
    let floor=fs::read(protection.join("FLOOR")).unwrap();
    let db=fs::read(data.join("coordinator.sqlite3")).unwrap();
    let rejected=inspect();
    assert!(!rejected.status.success() && rejected.stdout.is_empty());
    assert_eq!(fs::read(protection.join("FLOOR")).unwrap(),floor);
    assert_eq!(fs::read(data.join("coordinator.sqlite3")).unwrap(),db);
    // An authenticated intent cannot be cleared by an invalid or partial redo.
    let image=protection.join("reduction.image");
    let original=fs::read(&image).unwrap();
    let mut bad=original.clone();bad[0]^=1;fs::write(&image,bad).unwrap();
    assert!(ControlAuthority::open(&data,&protection,f.key.clone(),Box::new(FixtureVerifier)).is_err());
    assert_eq!(fs::read(protection.join("FLOOR")).unwrap(),floor);
    fs::write(image,original).unwrap();
    let c=ControlAuthority::open(&data,&protection,f.key.clone(),Box::new(FixtureVerifier)).unwrap();
    assert!(c.store.state.revoked_access.contains("withdrawn"));drop(c);
    let final_read=inspect();assert!(final_read.status.success(),"{}",String::from_utf8_lossy(&final_read.stderr));
    println!("LEGACY_READER before=verified during={} after=verified original=withdraw",
        String::from_utf8_lossy(&rejected.stderr).trim());
}
