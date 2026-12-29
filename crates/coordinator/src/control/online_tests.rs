// S3 tests cross the actual S2 writer, signed channel, shared evaluator, and
// existing broker transaction. No test-provided allow bit substitutes for policy.
use super::*;
use climax_broker::{
    broker::{Admission, Broker},
    host_admin::{LocalAdminPeer, LocalChange, RecoverySecret},
    online::Resources,
    plan::{CheckStage, CurrentFacts, Resolution, ResolvedPlan},
    sqlite::SqliteStore,
    store::DomainStore,
};
use climax_contracts::{
    authorization as az,
    canonical::{hex, raw_digest},
    native as n,
};
use climax_host_channel::{
    online::{CurrentPolicyReader, Message},
    transport::Channel,
};
use std::cell::Cell;
#[path = "../../../host-channel/tests/support/mod.rs"]
mod tls;
#[path = "../../../ipc/tests/support/genesis_fixture.rs"]
mod genesis_fixture;
fn fixture(name: &str) -> Value {
    let c: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap();
    c["fixtures"][name].clone()
}
fn time() -> az::Time {
    az::Time {
        now_ms: 10_000,
        skew_ms: 0,
    }
}
fn admin() -> LocalAdminPeer {
    let (a, _b) = UnixStream::pair().unwrap();
    LocalAdminPeer::from_stream(&a).unwrap()
}
struct Material {
    identity: Value,
    components: Value,
    now: Cell<u64>,
    skew: Cell<u64>,
    counter: Cell<u64>,
    actual: bool,
    prestart_fixture: Option<(Value,Value)>,
    absence: Cell<bool>,
    retry_actor: Cell<bool>,
}
impl Resources for Material {
    fn authorize_retry(&self, p: &ResolvedPlan, actor: &str) -> climax_contracts::Result<()> {
        climax_broker::plan::HostAuthority::authorize_retry_actor(self, p, actor)
    }
    fn resolve(&self, q: &n::Record) -> climax_contracts::Result<Resolution> {
        self.counter.set(self.counter.get() + 1);
        Ok(Resolution {
            operation_id: format!("operation-{}", self.counter.get()),
            identity: q.value()["target_identity"].clone(),
            components: self.components.clone(),
            authority: Value::Null,
            material_inputs: json!([]),
            executable_digests: q.value()["invocation"]["commands"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    if self.actual {
                        raw_digest(&fs::read(c["executable"].as_str().unwrap()).unwrap())
                    } else {
                        raw_digest(b"test executable")
                    }
                })
                .collect(),
            locks: json!([]),
            now_ms: self.now.get() as i64,
        })
    }
    fn current(
        &self,
        p: &ResolvedPlan,
        l: &Value,
        _: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        let mut identity = self.identity.clone();
        for k in [
            "principal",
            "principal_generation",
            "membership_revision",
            "authority_generation",
            "policy_epoch",
        ] {
            identity[k] = p.value()["identity"][k].clone();
        }
        Ok(CurrentFacts {
            identity,
            authority: p.value()["authority"].clone(),
            components: self.components.clone(),
            material_inputs: json!([]),
            locks: l.clone(),
            now_ms: self.now.get() as i64,
            trusted_time: true,
            ready: true,
            approval_plan_digest: None,
            delegation: None,
            max_permit_lifetime_ms: 20_000,
        })
    }
}
struct Online {
    f: Fixture,
    b: Broker<climax_broker::production::Durable>,
    material: Material,
    request: Value,
    host_key: SigningKey,
    host: Channel<tokio::net::UnixStream>,
    server: Channel<tokio::net::UnixStream>,
    recovery: RecoverySecret,
    provider_generation: Option<String>,
}
impl Online {
    async fn new() -> Self {
        Self::setup("restricted", 10_000).await
    }
    async fn setup(kind: &str, now: u64) -> Self {
        Self::setup_with_certificates(kind, now).await.0
    }
    async fn setup_with_certificates(kind: &str, now: u64) -> (Self, tls::Certificates) {
        Self::setup_with_format(kind, now, false).await
    }
    async fn setup_with_format(kind: &str, now: u64, checkpoint: bool) -> (Self, tls::Certificates) {
        Self::setup_with_format_and_key(kind,now,checkpoint,SigningKey::ephemeral().unwrap()).await
    }
    async fn setup_with_format_and_key(kind: &str, now: u64, checkpoint: bool, host_key: SigningKey) -> (Self, tls::Certificates) {
        let mut f = Fixture::new();
        fs::set_permissions(&f.root, fs::Permissions::from_mode(0o700)).unwrap();
        let cert = tls::Certificates::new();
        let (a, b) = tokio::net::UnixStream::pair().unwrap();
        let server_hash = hash(cert.server.as_ref());
        let host_hash = hash(cert.host.as_ref());
        let server_name = cert.authority_server_name();
        let (h, c) = tokio::join!(
            Channel::connect_host(a, cert.host_credentials(), &server_name, &server_hash),
            Channel::accept_host(b, cert.server_credentials(), &host_hash)
        );
        let host = h.unwrap();
        let server = c.unwrap();
        let mut request = fixture("public-request");
        let i = &mut request["target_identity"];
        i["principal"] = f.c.store.state.subject(&f.owner);
        i["membership_revision"] = f.c.store.state.members[&f.owner].membership["revision"].clone();
        i["host_generation"] = json!("1");
        i["broker"] = json!({"ref":"broker-a","generation":"1"});
        request["retry"]["principal"] = request["target_identity"]["principal"].clone();
        if kind == "directory" {
            request["bounds"]["effects"] = json!(["observe","workspace_mutate"]);
        }
        if !matches!(kind,"restricted"|"prepared_provider"|"directory") {
            request["target_identity"]["workspace"] = Value::Null;
            request["bounds"]["scope"] = json!({"kind":"host","host_ref":"host-a"});
            request["bounds"]["trust"] = json!("trusted_host");
            request["bounds"]["native_privilege"] = json!(if kind.starts_with("helper") {
                "host_root"
            } else {
                "host_user"
            });
            request["bounds"]["filesystem"] = json!(["task-root"]);
            request["bounds"]["effects"] = json!(if kind.starts_with("helper") {
                vec!["host_mutate"]
            } else {
                vec!["observe"]
            });
            request["retry"]["scope"] = request["bounds"]["scope"].clone();
        }
        if kind.starts_with("supervisor") {
            use std::os::unix::fs::MetadataExt;
            let dir = f.root.join("physical");
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            for name in ["printf", "sleep"] {
                fs::copy(format!("/usr/bin/{name}"), dir.join(name)).unwrap();
                fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o700)).unwrap();
            }
            request["invocation"]["commands"][0]["executable"] = json!(dir.join("printf"));
            let m = fs::metadata(&dir).unwrap();
            request["invocation"]["cwd"] = json!({"path":dir,"root_identity":raw_digest(format!("{}:{}",m.dev(),m.ino()).as_bytes())});
            request["invocation"]["commands"][0]["argv"] = json!(["printf", "%s", "s3-qualified"]);
            let run_as = format!("uid-{}", rustix::process::geteuid().as_raw());
            request["target_identity"]["run_as"]["ref"] = json!(run_as);
            request["bounds"]["run_as"] = json!(run_as);
            request["bounds"]["limits"]["memory_bytes"] = json!(67_108_864);
        }
        if kind.ends_with("_recover") {
            request["bounds"]["recovery"] = json!({"classification":"query_before_retry","native_key":null,"query_contract":"3".repeat(64),"complete_predicate":"4".repeat(64),"absent_predicate":"5".repeat(64)});
        }
        if kind.ends_with("_finish") {
            request["bounds"]["interruption"] = json!("finish_bounded");
        }
        request["bounds"]["lifetime"]["deadline_ms"] =
            json!(now + if kind.ends_with("_short") { 30 } else { 90_000 });
        request["invocation"]["commands"][0]["executable_digest"] = Value::Null;
        if kind == "prepared_provider" {
            request["target_identity"]["run_as"]["ref"] = json!("uid-1001");
            request["bounds"]["run_as"] = json!("uid-1001");
            request["bounds"]["native_privilege"] = json!("host_user");
            request["bounds"]["trust"] = json!("trusted_host");
            request["bounds"]["limits"]["memory_bytes"] = json!(67_108_864);
            request["bounds"]["lifetime"] = json!({"kind":"until_revoked"});
        }
        let mut components = fixture("plan")["components"].clone();
        components["broker"]["ref"] = json!("broker-a");
        components["broker"]["generation"] = json!("1");
        components["broker"]["build_digest"] = json!(genesis_fixture::image());
        if kind.starts_with("helper") {
            components["helper"] = fixture("helper-authorization")["audience"].clone();
        }
        if kind.starts_with("supervisor") {
            let build = raw_digest(&fs::read(std::env::current_exe().unwrap()).unwrap());
            components["broker"]["build_digest"] = json!(build);
            components["supervisor"]["build_digest"] = json!(build);
        }
        let target = json!({"host_ref":"host-a","host_generation":"1","broker_ref":"broker-a","broker_generation":"1"});
        let resource = if matches!(kind,"restricted"|"prepared_provider"|"directory") {
            json!({"kind":"workspace","host_ref":"host-a","host_generation":"1","workspace_ref":"workspace-a","workspace_generation":"4"})
        } else {
            json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false})
        };
        // The joined provider test obtains its grant through AuthorizeConnection.
        if kind != "prepared_provider" {
            let mut e = fixture("execution-entitlement");
            e["subject"] = request["retry"]["principal"].clone();
            e["target"] = target.clone();
            e["resource"] = resource.clone();
            e["bounds"] = request["bounds"].clone();
            e["revision"] = json!((f.revision() + 1).to_string());
            e["expires_ms"] = json!(now + 60_000);
            f.act(Mutation::CreateEntitlement { entitlement: e })
                .unwrap();
            let mut binding = f.binding("execution", &f.owner, &["execution.submit"], &[]);
            binding["entitlement_ids"] = json!(["entitlement-a"]);
            binding["resource"] = resource;
            f.act(Mutation::AssignAccess { binding }).unwrap();
        }
        let mut r = registration(&mut f, &host_key);
        r.channel_fingerprint = hash(cert.host.as_ref());
        r.supported_modes.insert("bounded_offline".into());
        r.consent = host_key
            .sign(
                HOST_PROOF_DOMAIN,
                &json!({"enrollment":r.enrollment,"channel_fingerprint":r.channel_fingerprint,
            "supported_modes":r.supported_modes,"challenge":r.challenge,"expires_ms":r.expires_ms}),
            )
            .unwrap();
        f.act(Mutation::RegisterHost { registration: r }).unwrap();
        let broker_owner=climax_contracts::schema::Record::from_value(components["broker"].clone(),"component").unwrap();
        let mut creation=if checkpoint {
            genesis_fixture::ActivationFixture::new_with_policy("broker",broker_owner.value().clone(),Value::Null,
                climax_contracts::canonical::parse(climax_ipc::production::CHECKPOINT_COMPATIBILITY).unwrap())
        } else {genesis_fixture::ActivationFixture::new("broker",broker_owner.value().clone(),Value::Null,
            &["broker.history/1"],&["broker.history/1"],&[])};
        genesis_fixture::initialize(&mut creation,"broker",&f.root.join("broker"),&f.root.join("broker-floor.json"),None);
        let admission=climax_ipc::production::InitializationAdmission::open(&creation.path,"broker",broker_owner.value(),
            &f.root.join("broker"),&f.root.join("broker-floor.json"),None).unwrap();
        let mut store=climax_broker::production::Durable::create_or_resume(&admission,&broker_owner).unwrap();
        drop(admission);drop(creation);
        let provider_generation=if kind=="prepared_provider" {
            Some(climax_broker::production::integration_start_generation(&mut store,&broker_owner).unwrap())
        } else {None};
        let mut b = Broker::new(store);
        let mut local = request["target_identity"].clone();
        for k in [
            "principal",
            "principal_generation",
            "membership_revision",
            "authority_generation",
            "policy_epoch",
        ] {
            local.as_object_mut().unwrap().remove(k);
        }
        let profiles = json!([{"identity":local,"ceiling":request["bounds"],"workspace_ceiling":request["bounds"],"run_as_ceiling":request["bounds"]}]);
        let recovery = RecoverySecret::random().unwrap();
        b.bootstrap_host(0, &admin(), profiles, &recovery).unwrap();
        let trust = json!({"authority_id":f.c.store.state.installation.authority_id,"authority_generation":"1","key_ref":hash(&f.key.public_key()),
            "public_key_hex":hex(&f.key.public_key()),"channel_fingerprint":hash(cert.server.as_ref()),
            "target":target,"enrollment_ceiling_digest":hash(b"host ceiling")});
        b.local_host_change(1, 1, &admin(), 1, LocalChange::Trust(trust))
            .unwrap();
        let material = Material {
            identity: request["target_identity"].clone(),
            components,
            now: Cell::new(now),
            skew: Cell::new(0),
            counter: Cell::new(0),
            actual: kind.starts_with("supervisor"),
            prestart_fixture: None,
            absence: Cell::new(false),
            retry_actor: Cell::new(false),
        };
        let mut s = Self {
            f,
            b,
            material,
            request,
            host_key,
            host,
            server,
            recovery,
            provider_generation,
        };
        s.publish().await;
        s.local(LocalChange::Quarantine(false));
        s.refresh_request();
        (s, cert)
    }
    fn clock(&self) -> Time {
        Time {
            now_ms: self.material.now.get(),
            uncertainty_ms: self.material.skew.get(),
        }
    }
    fn time(&self) -> az::Time {
        az::Time {
            now_ms: self.material.now.get(),
            skew_ms: self.material.skew.get(),
        }
    }
    fn rev(&self) -> u64 {
        self.b.store().snapshot().unwrap().revision()
    }
    fn view(&self) -> Value {
        let mut view=self.b.store().snapshot().unwrap().native_policy().unwrap().clone();
        if let Some(lease)=self.b.offline_lease().unwrap(){view["offline"]["lease"]=lease.value().clone();}
        view
    }
    fn local(&mut self, change: LocalChange) {
        let p = self.view();
        self.b
            .local_host_change(
                self.rev(),
                p["revision"].as_u64().unwrap(),
                &admin(),
                p["admin"]["generation"].as_u64().unwrap(),
                change,
            )
            .unwrap();
    }
    fn refresh_request(&mut self) {
        self.request["target_identity"]["policy_epoch"] =
            json!(self.view()["revision"].as_u64().unwrap().to_string());
        self.request["target_identity"]["membership_revision"] =
            self.f.c.store.state.members[&self.f.owner].membership["revision"].clone();
        self.material.identity = self.request["target_identity"].clone();
    }
    async fn publish(&mut self) {
        let p = self
            .f
            .c
            .host_publication(self.server.peer(), "host-a", self.clock())
            .unwrap();
        self.server.send_online(&Message::Policy(p)).await.unwrap();
        let Message::Policy(p) = self.host.receive_online().await.unwrap() else {
            panic!()
        };
        let ack = self
            .b
            .apply_online_policy(
                self.rev(),
                &p,
                self.host.peer(),
                &self.host_key,
                self.time(),
            )
            .unwrap();
        self.host.send_online(&Message::Applied(ack)).await.unwrap();
        let Message::Applied(ack) = self.server.receive_online().await.unwrap() else {
            panic!()
        };
        self.f.c.acknowledge("host-a", &ack, self.clock()).unwrap();
        self.server.send_online(&Message::Applied(ack.clone())).await.unwrap();
        assert_eq!(self.host.receive_online().await.unwrap(), Message::Applied(ack));
    }
    fn evidence(&mut self) -> n::Record {
        let a = self.f.c.local_actor(&peer()).unwrap();
        self.f
            .c
            .authorize_execution(
                &a,
                &n::Record::from_value(self.request.clone(), "public-request").unwrap(),
                None,
                None,
                self.clock(),
            )
            .unwrap()
    }
    fn admit(&mut self, e: &n::Record) -> Value {
        let r = n::Record::from_value(self.request["retry"].clone(), "retry_identity").unwrap();
        match self
            .b
            .admit_online(
                self.rev(),
                &r,
                &canonical(&self.request).unwrap(),
                e,
                &self.material,
                self.time(),
            )
            .unwrap()
        {
            Admission::Reserved { owner, .. } => owner,
            _ => panic!("expected reservation"),
        }
    }
}
#[tokio::test]
async fn managed_home_request_tag_cannot_elevate_a_local_actor() {
    let mut s=Online::new().await;
    let a=s.f.c.local_actor(&peer()).unwrap();
    s.request["retry"]["namespace"]=json!("configured-command");
    s.request["retry"]["key"]=json!(format!("g-{}.mh1-{}","c".repeat(64),"a".repeat(48)));
    let q=n::Record::from_value(s.request.clone(),"public-request").unwrap();
    assert!(n::home_call(&q.value()["retry"]).is_some());
    assert_eq!(s.f.c.authorize_execution(&a,&q,None,None,s.clock()).unwrap_err(),"authentication");
    assert!(s.b.store().snapshot().unwrap().operations().is_empty());
}

#[tokio::test]
async fn online_current_policy_reservation_retransmission_and_t1_revocation() {
    let mut s = Online::new().await;
    let e = s.evidence();
    let owner = s.admit(&e);
    let before = s.b.store().snapshot().unwrap();
    let retry = n::Record::from_value(s.request["retry"].clone(), "retry_identity").unwrap();
    assert!(matches!(
        s.b.admit_online(
            s.rev(),
            &retry,
            &canonical(&s.request).unwrap(),
            &e,
            &s.material,
            time()
        )
        .unwrap(),
        Admission::Existing { .. }
    ));
    assert_eq!(
        s.material.counter.get(),
        1,
        "retry must not resolve a new operation"
    );
    let issued =
        s.b.issue_online(
            s.rev(),
            &owner,
            "attempt-a",
            "nonce-a",
            20_000,
            &s.material,
            time(),
        )
        .unwrap();
    assert_eq!(issued.record().value()["schema"], "climax.t1/2");
    assert_eq!(
        issued.record().value()["owner"],
        before
            .operations()
            .get(owner["operation_id"].as_str().unwrap())
            .unwrap()
            .plan()
            .value()["owner"]
    );
    assert!(
        s.b.issue_online(
            s.rev(),
            &owner,
            "attempt-b",
            "nonce-b",
            20_000,
            &s.material,
            time()
        )
        .is_err()
    );
    // An unrelated revision is not a revocation of already issued work.
    s.f.user("unrelated");
    s.publish().await;
    assert!(
        !s.b.store()
            .snapshot()
            .unwrap()
            .operations()
            .get(owner["operation_id"].as_str().unwrap())
            .unwrap()
            .cancel_requested()
    );
    // A fresh exact request uses the new floor; an intervening revocation denies T1.
    s.refresh_request();
    s.request["retry"]["key"] = json!("second");
    let e2 = s.evidence();
    // The first permit is still live. A second admission on the same
    // physical owner must be refused without consuming the retry identity.
    let retry=n::Record::from_value(s.request["retry"].clone(),"retry_identity").unwrap();
    let before=s.b.store().snapshot().unwrap();
    assert!(matches!(s.b.admit_online(s.rev(),&retry,&canonical(&s.request).unwrap(),
        &e2,&s.material,s.time()),Err("physical_owner_busy")));
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    s.f.act(Mutation::RevokeEntitlement{entitlement:"entitlement-a".into()}).unwrap();
    s.publish().await;
    let first=s.b.store().snapshot().unwrap();
    // Exercise the distinct T0-before-revoke boundary on an idle owner.
    let mut s=Online::new().await;
    s.f.user("unrelated");
    s.publish().await;
    s.refresh_request();
    s.request["retry"]["key"]=json!("second");
    let e2=s.evidence();
    let second = s.admit(&e2);
    s.f.act(Mutation::RevokeEntitlement {
        entitlement: "entitlement-a".into(),
    })
    .unwrap();
    s.publish().await;
    assert!(
        s.b.issue_online(
            s.rev(),
            &second,
            "second-attempt",
            "second-nonce",
            20_000,
            &s.material,
            time()
        )
        .is_err()
    );
    let final_state=s.b.store().snapshot().unwrap();
    for (snapshot,o) in [(&first,&owner), (&final_state,&second)] {
        let op=&snapshot.operations()[o["operation_id"].as_str().unwrap()];
        assert!(op.cancel_requested());
        assert!(op.settlement().is_none(),"application is never T2");
    }
}
#[tokio::test]
async fn host_local_recovery_and_bounded_management() {
    use climax_host_channel::online::{ActionRequest, HostChange};
    let mut s = Online::new().await;
    let original = s.view();
    let actor = s.f.c.local_actor(&peer()).unwrap();
    let mut profiles = original["profiles"].clone();
    profiles[0]["ceiling"]["limits"]["stdout_bytes"] = json!(500);
    let q = ActionRequest {
            file: None,
        schema: "climax.host-action-request/1".into(),
        request_id: "remote-a".into(),
        action: "host.policy.manage".into(),
        resource: json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false}),
        target: original["trust"]["target"].clone(),
        change: Some(HostChange {
            expected_revision: original["revision"].as_u64().unwrap(),
            delegation_generation: 1,
            successor_digest: raw_digest(&canonical(&profiles).unwrap()),
        }),
    };
    let signed =
        s.f.c
            .authorize_host_action(&actor, q.clone(), clock())
            .unwrap();
    let pending =
        s.b.host_action_online(s.rev(), &q, &signed, Some(profiles.clone()), time())
            .unwrap();
    assert_eq!(pending["status"], "pending_local_approval");
    assert_eq!(s.view()["profiles"], original["profiles"]);
    let delegation = json!({"generation":1,"active":true,"authority_id":original["trust"]["authority_id"],
        "authority_generation":"1","operations":["profiles"],"maximum":original["maximum"]});
    s.local(LocalChange::Delegation(delegation));
    let mut q = q;
    q.request_id = "remote-b".into();
    q.change.as_mut().unwrap().expected_revision = s.view()["revision"].as_u64().unwrap();
    let signed =
        s.f.c
            .authorize_host_action(&actor, q.clone(), clock())
            .unwrap();
    let applied =
        s.b.host_action_online(s.rev(), &q, &signed, Some(profiles.clone()), time())
            .unwrap();
    assert_eq!(applied["status"], "applied");
    assert_eq!(
        s.b.host_action_online(s.rev(), &q, &signed, Some(profiles.clone()), time())
            .unwrap(),
        applied,
        "reconciliation after auth"
    );
    assert_eq!(s.view()["maximum"], original["maximum"]);
    profiles[0]["ceiling"]["limits"]["stdout_bytes"] = json!(10001);
    q.request_id = "too-wide".into();
    let c = q.change.as_mut().unwrap();
    c.expected_revision = s.view()["revision"].as_u64().unwrap();
    c.successor_digest = raw_digest(&canonical(&profiles).unwrap());
    let signed =
        s.f.c
            .authorize_host_action(&actor, q.clone(), clock())
            .unwrap();
    assert!(
        s.b.host_action_online(s.rev(), &q, &signed, Some(profiles), time())
            .is_err()
    );
    let replacement = RecoverySecret::random().unwrap();
    let p = s.view();
    s.b.recover_host(
        s.rev(),
        p["revision"].as_u64().unwrap(),
        &admin(),
        &s.recovery,
        &replacement,
    )
    .unwrap();
    assert_eq!(s.view()["quarantine"], true);
    assert!(s.view()["delegation"].is_null());
    assert!(
        s.b.recover_host(
            s.rev(),
            s.view()["revision"].as_u64().unwrap(),
            &admin(),
            &s.recovery,
            &replacement
        )
        .is_err()
    );
    assert_eq!(s.view()["admin"]["generation"], 2);
    assert!(
        s.b.local_host_change(
            s.rev(),
            s.view()["revision"].as_u64().unwrap(),
            &admin(),
            1,
            LocalChange::Quarantine(false)
        )
        .is_err()
    );
}

#[tokio::test]
async fn fixed_action_matrix_credential_ceiling_self_and_ambiguity() {
    let mut s = Online::new().await;
    let evidence = s.evidence();
    let actor = climax_host_channel::verify_native(
        &evidence,
        "online-authorization",
        &hash(&s.f.key.public_key()),
        &s.f.key.public_key(),
    )
    .unwrap()
    .value()["actor"]
        .clone();
    let original = s.f.c.store.state.policy();
    let owner = fixture("plan")["owner"].clone();
    let target = s.view()["trust"]["target"].clone();
    let workspace = fixture("execution-entitlement")["resource"].clone();
    let history = az::History {
        owner: &owner,
        initiator: &actor["subject"],
        target: &target,
        workspace: Some(&workspace),
    };
    for action in ACTIONS {
        let mut policy = original.clone();
        policy["access"] = json!({});
        let resource = if action.starts_with("operation.") {
            json!({"kind":"operation","owner":owner})
        } else if *action == "execution.submit" {
            policy["entitlements"]["entitlement-a"]["contract"]["resource"].clone()
        } else {
            json!({"kind":"installation","authority_id":actor["subject"]["authority_id"]})
        };
        let binding = json!({"schema":"climax.access-binding/1","id":"matrix","subject":actor["subject"],"revision":"1",
            "resource":resource,"actions":[action],"initiator":"any","entitlement_ids":if *action=="execution.submit"{json!(["entitlement-a"])}else{json!([])},"assignable_actions":[]});
        policy["access"]["matrix"] = binding;
        let evaluator = az::Policy::new(policy.clone()).unwrap();
        let evaluate = |actor: &Value, action: &str| {
            evaluator.authorize(az::Input {
                actor,
                action,
                resource: &resource,
                history: Some(&history),
                execution: if action == "execution.submit" {
                    Some(az::Execution {
                        target: &target,
                        bounds: &s.request["bounds"],
                    })
                } else {
                    None
                },
                time: time(),
            })
        };
        assert!(evaluate(&actor, action).is_ok(), "{action}");
        let mut restricted = actor.clone();
        restricted["credential_ceiling"] = json!([]);
        assert!(
            evaluate(&restricted, action).is_err(),
            "{action}: credential ceiling"
        );
        for other in ACTIONS.iter().filter(|other| *other != action) {
            assert!(
                evaluate(&actor, other).is_err(),
                "{action} must not imply {other}"
            );
        }
        if action.starts_with("operation.") {
            policy["access"]["matrix"]["initiator"] = json!("self");
            let own = az::Policy::new(policy).unwrap();
            assert!(
                own.authorize(az::Input {
                    actor: &actor,
                    action,
                    resource: &resource,
                    history: Some(&history),
                    execution: None,
                    time: time()
                })
                .is_ok()
            );
            let other = json!({"schema":"climax.native-subject/1","authority_id":actor["subject"]["authority_id"],"principal_id":"00000000000000000000000000000001"});
            let history = az::History {
                owner: &owner,
                initiator: &other,
                target: &target,
                workspace: Some(&workspace),
            };
            assert!(
                own.authorize(az::Input {
                    actor: &actor,
                    action,
                    resource: &resource,
                    history: Some(&history),
                    execution: None,
                    time: time()
                })
                .is_err()
            );
        }
    }
    let resource = original["entitlements"]["entitlement-a"]["contract"]["resource"].clone();
    for variant in [
        "absent",
        "wrong-target",
        "wrong-profile",
        "wrong-run-as",
        "expired",
        "ambiguous",
    ] {
        let mut p = original.clone();
        match variant {
            "absent" => p["entitlements"] = json!({}),
            "wrong-target" => {
                p["entitlements"]["entitlement-a"]["contract"]["target"]["broker_generation"] =
                    json!("2")
            }
            "wrong-profile" => {
                p["entitlements"]["entitlement-a"]["contract"]["bounds"]["profile_digest"] =
                    json!("0".repeat(64))
            }
            "wrong-run-as" => {
                p["entitlements"]["entitlement-a"]["contract"]["bounds"]["run_as"] =
                    json!("somebody-else")
            }
            "expired" => {
                p["entitlements"]["entitlement-a"]["contract"]["expires_ms"] = json!(10_000)
            }
            _ => {
                p["entitlements"]["second"] = p["entitlements"]["entitlement-a"].clone();
                p["entitlements"]["second"]["contract"]["id"] = json!("second");
                p["access"]["execution"]["entitlement_ids"] = json!(["entitlement-a", "second"]);
            }
        }
        let result = az::Policy::new(p).and_then(|p| {
            p.authorize(az::Input {
                actor: &actor,
                action: "execution.submit",
                resource: &resource,
                history: None,
                execution: Some(az::Execution {
                    target: &target,
                    bounds: &s.request["bounds"],
                }),
                time: time(),
            })
        });
        assert!(result.is_err(), "{variant}");
    }
}

#[tokio::test]
async fn publication_exact_duplicate_conflict_rollback_key_generation_and_reconnect() {
    let mut s = Online::new().await;
    let p =
        s.f.c
            .host_publication(s.server.peer(), "host-a", clock())
            .unwrap();
    let before = s.view();
    s.b.apply_online_policy(s.rev(), &p, s.host.peer(), &s.host_key, time())
        .unwrap();
    assert_eq!(s.view()["revision"], before["revision"]);
    for variant in ["channel", "key", "generation", "digest", "target", "mode"] {
        let mut bad = p.clone();
        if variant == "channel" {
            bad.channel_binding = "0".repeat(64);
        } else {
            let mut u: Value = bad
                .update
                .verify(UPDATE_DOMAIN, &s.f.key.public_key())
                .unwrap();
            match variant {
                "generation" => u["authority_generation"] = json!(2),
                "digest" => u["policy_digest"] = json!("0".repeat(64)),
                "target" => u["host"]["host_generation"] = json!("2"),
                "mode" => u["mode"] = json!("bounded_offline"),
                _ => {}
            }
            bad.update = if variant == "key" {
                SigningKey::ephemeral()
                    .unwrap()
                    .sign(UPDATE_DOMAIN, &u)
                    .unwrap()
            } else {
                s.f.key.sign(UPDATE_DOMAIN, &u).unwrap()
            };
        }
        assert!(
            s.b.apply_online_policy(s.rev(), &bad, s.host.peer(), &s.host_key, time())
                .is_err(),
            "{variant}"
        );
    }
    s.f.user("next");
    s.publish().await;
    assert!(
        s.b.apply_online_policy(s.rev(), &p, s.host.peer(), &s.host_key, time())
            .is_err()
    );
    // A transport session binding belongs to this connection, not the certificate.
    let cert = tls::Certificates::new();
    let (host, server) = cert.pair().await;
    assert!(
        s.f.c
            .host_publication(server.peer(), "host-a", clock())
            .is_err()
    );
    assert!(
        s.b.apply_online_policy(s.rev(), &p, host.peer(), &s.host_key, time())
            .is_err()
    );
    // Exclusive lock and exact external floor survive close/reopen.
    let floor = s.b.store().floor().unwrap();
    let identity = s.material.components["broker"].clone();
    let identity = climax_contracts::schema::Record::from_value(identity, "component").unwrap();
    assert!(SqliteStore::open(&s.f.root.join("broker"), &identity, &floor).is_err());
    let expected = s.b.store().snapshot().unwrap();
    drop(s.b);
    let reopened = climax_broker::production::Durable::open(&s.f.root, &identity, false).unwrap();
    assert_eq!(reopened.snapshot().unwrap(), expected);
}

#[tokio::test]
async fn signed_online_binding_negatives_and_whole_clock_interval() {
    let mut s = Online::new().await;
    let e = s.evidence();
    let r = n::Record::from_value(s.request["retry"].clone(), "retry_identity").unwrap();
    let original = canonical(&s.request).unwrap();
    for variant in [
        "signature",
        "signer",
        "target",
        "request",
        "actor",
        "policy",
        "expired",
        "future",
        "uncertainty",
    ] {
        let mut t = time();
        let bad;
        if variant == "signature" {
            let mut v = e.value().clone();
            v["signature_hex"] = json!("00".repeat(64));
            bad = n::Record::from_value(v, "signed-evidence").unwrap();
        } else {
            let mut v = climax_host_channel::verify_native(
                &e,
                "online-authorization",
                &hash(&s.f.key.public_key()),
                &s.f.key.public_key(),
            )
            .unwrap()
            .value()
            .clone();
            match variant {
                "target" => v["target"]["host_generation"] = json!("2"),
                "request" => v["binding"]["request_digest"] = json!("0".repeat(64)),
                "actor" => {
                    v["actor"]["subject"]["principal_id"] =
                        json!("00000000000000000000000000000001")
                }
                "policy" => v["policy"]["control_revision"] = json!("999"),
                "expired" => t.now_ms = 40_000,
                "future" => t.now_ms = 9_999,
                "uncertainty" => t.skew_ms = 1,
                _ => {}
            }
            let record = n::Record::from_value(v, "online-authorization");
            if let Ok(record) = record {
                bad = climax_host_channel::sign_native(
                    if variant == "signer" {
                        &s.host_key
                    } else {
                        &s.f.key
                    },
                    &record,
                )
                .unwrap();
            } else {
                continue;
            }
        }
        let result =
            s.b.admit_online(s.rev(), &r, &original, &bad, &s.material, t);
        assert!(result.is_err(), "{variant}");
        assert!(s.b.store().snapshot().unwrap().operations().is_empty());
    }
    let owner = s.admit(&e);
    assert!(
        s.b.issue_online(
            s.rev(),
            &owner,
            "too-long",
            "too-long",
            30_001,
            &s.material,
            time()
        )
        .is_err(),
        "local 20-second maximum"
    );
    assert!(
        s.b.issue_online(
            s.rev(),
            &owner,
            "past-evidence",
            "past-evidence",
            40_001,
            &s.material,
            time()
        )
        .is_err()
    );
}

#[tokio::test]
async fn application_session_revocation_is_visible_without_relabeling() {
    let mut s = Online::new().await;
    s.f.trust();
    let user = s.f.user("operator");
    s.f.link(&user, "operator");
    let session = s.f.session("operator", "browser", 1);
    let actor =
        s.f.c
            .session_actor(&session, "test-app", "browser", 1, clock())
            .unwrap();
    let mut e = s.f.c.store.state.entitlements["entitlement-a"]
        .contract
        .clone();
    e["subject"] = s.f.c.store.state.subject(&user);
    e["id"] = json!("user-entitlement");
    e["revision"] = json!((s.f.revision() + 1).to_string());
    s.f.act(Mutation::CreateEntitlement {
        entitlement: e.clone(),
    })
    .unwrap();
    let mut b = s.f.binding("user-exec", &user, &["execution.submit"], &[]);
    b["resource"] = e["resource"].clone();
    b["entitlement_ids"] = json!(["user-entitlement"]);
    s.f.act(Mutation::AssignAccess { binding: b }).unwrap();
    s.publish().await;
    s.refresh_request();
    s.request["target_identity"]["principal"] = e["subject"].clone();
    s.request["target_identity"]["membership_revision"] =
        s.f.c.store.state.members[&user].membership["revision"].clone();
    s.request["retry"]["principal"] = e["subject"].clone();
    let request = n::Record::from_value(s.request.clone(), "public-request").unwrap();
    let envelope =
        s.f.c
            .authorize_execution(&actor, &request, None, None, clock())
            .unwrap();
    let owner = s.admit(&envelope);
    let original = s.b.store().snapshot().unwrap().operations()
        [owner["operation_id"].as_str().unwrap()]
    .plan()
    .clone();
    let verifier = match &actor.authentication {
        Authentication::Session { verifier, .. } => verifier.clone(),
        _ => panic!(),
    };
    s.f.act(Mutation::RevokeSession { verifier }).unwrap();
    s.publish().await;
    let state = s.b.store().snapshot().unwrap();
    let operation = &state.operations()[owner["operation_id"].as_str().unwrap()];
    assert!(operation.cancel_requested());
    assert_eq!(*operation.plan(), original);
    assert!(
        s.f.c
            .authorize_execution(&actor, &request, None, None, clock())
            .is_err()
    );
}

fn peer_config(pid: u32) -> Value {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let ticks = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse::<u64>()
        .unwrap();
    json!({"pid":pid,"uid":rustix::process::geteuid().as_raw(),"gid":rustix::process::getegid().as_raw(),"start_ticks":ticks})
}
fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
impl climax_broker::plan::HostAuthority for Material {
    fn online_clock(&self) -> climax_contracts::Result<az::Time> {
        if self.actual {
            self.now.set(wall());
        }
        Ok(az::Time {
            now_ms: self.now.get(),
            skew_ms: self.skew.get(),
        })
    }
    fn authenticate_retry(
        &self,
        _: &climax_contracts::schema::Record,
        _: &[u8],
    ) -> climax_contracts::Result<()> {
        Ok(())
    }
    fn resolve(
        &self,
        _: &climax_contracts::schema::Record,
    ) -> climax_contracts::Result<Resolution> {
        Err("unsupported_version")
    }
    fn current(
        &self,
        p: &ResolvedPlan,
        l: &Value,
        s: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        Resources::current(self, p, l, s)
    }
    fn authorize_control(
        &self,
        p: &ResolvedPlan,
        _: climax_broker::plan::Control,
    ) -> climax_contracts::Result<()> {
        if p.value()["components"] == self.components {
            Ok(())
        } else {
            Err("stale_identity")
        }
    }
    fn verify_evidence(
        &self,
        plan: &ResolvedPlan,
        record: &climax_contracts::schema::Record,
    ) -> climax_contracts::Result<()> {
        // An explicit prestart fixture can stand in for only this exact
        // original. Never accept an attempted execution receipt here.
        if let Some((owner,facts))=&self.prestart_fixture {
            let e=record.value();
            if record.definition()=="prestart-evidence" && &plan.value()["owner"]==owner
                && &e["owner"]==owner && e["plan_digest"]==plan.digest()
                && e["no_t1_issued"]==true && e["dispatch_absent"]==true
                && e["disposition"]=="preparation_failed" && e["facts"]==*facts {
                return Ok(());
            }
        }
        Err("authentication")
    }
    fn compare_legacy(
        &self,
        _: &climax_contracts::schema::Record,
        _: &[u8],
    ) -> climax_contracts::Result<bool> {
        Err("retry_unverifiable")
    }
    // Synthetic physical-proof seam only. OS fence behavior is qualified by
    // the existing physical writer suites; absence is never inferred from a row.
    fn verify_absence(
        &self,
        _: &ResolvedPlan,
        p: &climax_broker::plan::RecoveryProof,
    ) -> climax_contracts::Result<()> {
        if self.absence.get() && p.proof_ref == "verified-original-target-absence" {
            Ok(())
        } else {
            Err("outcome_unknown")
        }
    }
    fn authorize_retry_actor(&self, _: &ResolvedPlan, actor: &str) -> climax_contracts::Result<()> {
        if self.retry_actor.get() && actor == "recovery-actor" {
            Ok(())
        } else {
            Err("authority_denied")
        }
    }
}

#[tokio::test]
async fn helper_native_sealed_authority_current_policy_peer_and_durable_receipt() {
    use climax_helper::{Helper, Simulation};
    let (mut s, installation, sealed, owner) = helper_inputs("helper").await;
    let root = s.f.root.join("helper");
    let mut helper = Helper::create(&root, installation.clone()).unwrap();
    let (client, mut server) = UnixStream::pair().unwrap();
    let cfg = peer_config(std::process::id());
    let view = s.view();
    let peer_cfg = cfg.clone();
    let service = std::thread::spawn(move || {
        climax_ipc::online::serve_policy_once(
            &mut server,
            &climax_ipc::Peer::pin(&peer_cfg).unwrap(),
            || Ok(view),
        )
        .unwrap()
    });
    let reader =
        climax_ipc::online::PolicyReader::new(client, climax_ipc::Peer::pin(&cfg).unwrap())
            .unwrap();
    let (entrance, _caller) = UnixStream::pair().unwrap();
    let mut wrong = cfg.clone();
    wrong["uid"] = json!(rustix::process::geteuid().as_raw() + 1);
    assert!(
        helper
            .submit_online_from_peer(
                &climax_ipc::Peer::pin(&wrong).unwrap(),
                &entrance,
                &sealed,
                &[],
                time(),
                Simulation::Success,
                &reader
            )
            .is_err()
    );
    let result = helper
        .submit_online_from_peer(
            &climax_ipc::Peer::pin(&cfg).unwrap(),
            &entrance,
            &sealed,
            &[],
            time(),
            Simulation::Success,
            &reader,
        )
        .unwrap();
    service.join().unwrap();
    assert_eq!(
        result.receipt.as_ref().unwrap().value()["schema"],
        "climax.receipt/2"
    );
    assert_eq!(result.receipt.as_ref().unwrap().value()["owner"], owner);
    assert_eq!(
        result.receipt.as_ref().unwrap().value()["facts"]["start"],
        "started"
    );
    let floor = helper.floor();
    drop(helper);
    let mut helper = Helper::open(&root, installation, &floor).unwrap();
    // A disconnected current-policy reader may reconcile the already consumed
    // request, but cannot manufacture a fresh start. Original receipt is stable.
    let repeat = helper
        .submit_online_from_peer(
            &climax_ipc::Peer::pin(&cfg).unwrap(),
            &entrance,
            &sealed,
            &[],
            az::Time {
                now_ms: 90_000,
                skew_ms: 0,
            },
            Simulation::Success,
            &reader,
        )
        .unwrap();
    assert_eq!(repeat, result);
    // Reconciliation authenticates retained physical evidence even when fresh
    // authority has expired and the controller's reader is disconnected.
    s.material.now.set(90_000);
    struct Observed<'a> {
        material: &'a Material,
        helper: &'a Helper,
        evidence: &'a climax_helper::Evidence,
    }
    impl climax_broker::plan::HostAuthority for Observed<'_> {
        fn authenticate_retry(
            &self,
            _: &climax_contracts::schema::Record,
            _: &[u8],
        ) -> climax_contracts::Result<()> {
            Err("authentication")
        }
        fn resolve(
            &self,
            _: &climax_contracts::schema::Record,
        ) -> climax_contracts::Result<Resolution> {
            Err("unsupported_version")
        }
        fn current(
            &self,
            p: &ResolvedPlan,
            l: &Value,
            s: CheckStage,
        ) -> climax_contracts::Result<CurrentFacts> {
            Resources::current(self.material, p, l, s)
        }
        fn authorize_control(
            &self,
            p: &ResolvedPlan,
            c: climax_broker::plan::Control,
        ) -> climax_contracts::Result<()> {
            climax_broker::plan::HostAuthority::authorize_control(self.material, p, c)
        }
        fn verify_evidence(
            &self,
            _: &ResolvedPlan,
            r: &climax_contracts::schema::Record,
        ) -> climax_contracts::Result<()> {
            let receipt = self.evidence.receipt.as_ref().ok_or("authentication")?;
            self.helper
                .verify_receipt(
                    receipt.original_bytes(),
                    self.evidence.receipt_tag.as_ref().ok_or("authentication")?,
                )
                .map_err(|_| "authentication")?;
            if self.evidence.receipt.as_ref() == Some(r)
                || self.evidence.consumption.as_ref() == Some(r)
            {
                Ok(())
            } else {
                Err("authentication")
            }
        }
        fn compare_legacy(
            &self,
            _: &climax_contracts::schema::Record,
            _: &[u8],
        ) -> climax_contracts::Result<bool> {
            Err("retry_unverifiable")
        }
        fn verify_absence(
            &self,
            _: &ResolvedPlan,
            _: &climax_broker::plan::RecoveryProof,
        ) -> climax_contracts::Result<()> {
            Err("outcome_unknown")
        }
        fn authorize_retry_actor(&self, _: &ResolvedPlan, _: &str) -> climax_contracts::Result<()> {
            Err("authority_denied")
        }
    }
    let observed = Observed {
        material: &s.material,
        helper: &helper,
        evidence: &repeat,
    };
    s.b.observe_consumption(
        s.b.store().snapshot().unwrap().revision(),
        &owner,
        repeat.consumption.clone().unwrap(),
        &observed,
    )
    .unwrap();
    let t2 =
        s.b.settle(
            s.b.store().snapshot().unwrap().revision(),
            &owner,
            repeat.receipt.clone().unwrap(),
            &observed,
        )
        .unwrap();
    assert_eq!(t2.value()["schema"], "climax.t2/2");
    assert_eq!(t2.value()["owner"], owner);
    assert_eq!(t2.value()["terminal"], true);
}

// Explicit subprocess harness: isolated stores, pinned kernel peer, existing
// framing and native dispatcher. This is not a service entrypoint or deployment.
#[test]
fn s3_physical_child() {
    use std::io::Read;
    if std::env::var("CLIMAX_S3_CHILD").as_deref() != Ok("supervisor") {
        return;
    }
    let mut raw = Vec::new();
    std::io::stdin().read_to_end(&mut raw).unwrap();
    let cfg: Value = serde_json::from_slice(&raw).unwrap();
    let root = PathBuf::from(cfg["root"].as_str().unwrap());
    assert!(root.starts_with(std::env::var_os("CLIMAX_TEST_ROOT").unwrap()));
    let context = climax_supervisor::model::SyntheticContext::decode_online(
        &canonical(&cfg["context"]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        context.writer()["build_digest"],
        raw_digest(&fs::read(std::env::current_exe().unwrap()).unwrap())
    );
    let broker = climax_ipc::Peer::pin(&cfg["peer"]).unwrap();
    let policy = UnixStream::connect(cfg["policy_socket"].as_str().unwrap()).unwrap();
    let reader =
        climax_ipc::online::PolicyReader::new(policy, climax_ipc::Peer::pin(&cfg["peer"]).unwrap())
            .unwrap();
    let store = if cfg["floor"].is_null() {
        climax_supervisor::storage::ReceiptStore::create(&root.join("receipts"), context).unwrap()
    } else {
        climax_supervisor::storage::ReceiptStore::open(
            &root.join("receipts"),
            context,
            &climax_supervisor::storage::Floor::decode(&cfg["floor"]).unwrap(),
        )
        .unwrap()
    };
    let mut supervisor = climax_supervisor::supervisor::Supervisor::new(store, None).unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async{
        let endpoint=climax_ipc::Endpoint::bind(std::path::Path::new(cfg["socket"].as_str().unwrap())).unwrap();
        fs::write(root.join("ready"),canonical(&supervisor.store().floor().value()).unwrap()).unwrap();
        let mut ticks=tokio::time::interval(std::time::Duration::from_millis(2));
        loop {tokio::select!{
            _=ticks.tick()=>{supervisor.tick().await.unwrap();endpoint.check().unwrap();},
            connection=endpoint.listener.accept()=>{
                let(stream,_)=connection.unwrap();
                if broker.verify(&stream).is_err(){continue;}
                let raw=climax_ipc::read_frame(&stream).await.unwrap();broker.verify(&stream).unwrap();
                let q=climax_ipc::decode(&raw).unwrap();
                if q["schema"]=="climax.s3-test-stop/1" {
                    assert!(!supervisor.active());
                    climax_ipc::write_frame(&stream,&canonical(&supervisor.store().floor().value()).unwrap()).await.unwrap();
                    supervisor.store().checkpoint().unwrap();break;
                }
                let response=climax_supervisor::ipc::control_online(&mut supervisor,&raw,&reader,az::Time{now_ms:wall(),skew_ms:cfg["skew_ms"].as_u64().unwrap()});
                climax_ipc::write_frame(&stream,&canonical(&response).unwrap()).await.unwrap();
            }
        }}
    });
}

struct ChildGuard(Option<std::process::Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
struct Physical {
    child: ChildGuard,
    local: climax_broker::local::LocalSupervisor,
    peer: Value,
    socket: PathBuf,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Physical {
    async fn launch(s: &Online, floor: Option<Value>, reads: usize) -> Self {
        Self::launch_with_skew(s, floor, reads, 0).await
    }
    async fn launch_with_skew(
        s: &Online,
        floor: Option<Value>,
        reads: usize,
        skew_ms: u64,
    ) -> Self {
        Self::launch_with_view(s, floor, reads, skew_ms, s.view()).await
    }
    async fn launch_with_view(
        s: &Online,
        floor: Option<Value>,
        reads: usize,
        skew_ms: u64,
        view: Value,
    ) -> Self {
        use std::io::Write;
        let root = PathBuf::from(s.request["invocation"]["cwd"]["path"].as_str().unwrap());
        let socket = s.f.root.join("s.sock");
        let policy_socket = s.f.root.join("p.sock");
        if root.join("ready").exists() {
            fs::remove_file(root.join("ready")).unwrap();
        }
        if policy_socket.exists() {
            fs::remove_file(&policy_socket).unwrap();
        }
        let listener = std::os::unix::net::UnixListener::bind(&policy_socket).unwrap();
        let context = json!({"schema":"climax.supervisor-online-context/1","writer":s.material.components["supervisor"],"peer":s.material.components["broker"],
            "identity":s.request["target_identity"],"root":root,"run_as":s.request["bounds"]["run_as"],"profile_digest":s.request["bounds"]["profile_digest"]});
        let cfg = json!({"root":root,"context":context,"peer":peer_config(std::process::id()),"socket":socket,"policy_socket":policy_socket,"floor":floor,"skew_ms":skew_ms});
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "control::tests::online_tests::s3_physical_child",
                "--nocapture",
            ])
            .env("CLIMAX_S3_CHILD", "supervisor")
            .stdin(std::process::Stdio::piped())
            .stdout(fs::File::create(s.f.root.join("supervisor-child.log")).unwrap())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap();
        let pin = peer_config(child.id());
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&cfg).unwrap())
            .unwrap();
        let mut guard = ChildGuard(Some(child));
        let child_pin = pin.clone();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let peer = climax_ipc::Peer::pin(&child_pin).unwrap();
            for _ in 0..reads {
                climax_ipc::online::serve_policy_once(&mut stream, &peer, || Ok(view.clone()))
                    .unwrap();
            }
        });
        for _ in 0..100 {
            if root.join("ready").exists() {
                break;
            }
            assert!(
                guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
                "child exited"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(root.join("ready").exists(), "supervisor ready timeout");
        let local = climax_broker::local::LocalSupervisor::new(
            socket.clone(),
            climax_ipc::Peer::pin(&pin).unwrap(),
            s.material.components["broker"].clone(),
            s.material.components["supervisor"].clone(),
        )
        .unwrap();
        Self {
            child: guard,
            local,
            peer: pin,
            socket,
            thread: Some(thread),
        }
    }
    async fn stop(mut self) -> Value {
        let stream = climax_ipc::connect(&self.socket, &climax_ipc::Peer::pin(&self.peer).unwrap())
            .await
            .unwrap();
        climax_ipc::write_frame(
            &stream,
            &canonical(&json!({"schema":"climax.s3-test-stop/1"})).unwrap(),
        )
        .await
        .unwrap();
        let floor = climax_ipc::decode(&climax_ipc::read_frame(&stream).await.unwrap()).unwrap();
        assert!(self.child.0.take().unwrap().wait().unwrap().success());
        self.thread.take().unwrap().join().unwrap();
        floor
    }
}
fn command<'a>(action: &'a str, id: &'a str) -> climax_broker::local::Command<'a> {
    climax_broker::local::Command {
        action,
        attempt: "physical-attempt",
        request_id: id,
        nonce: if action == "start" {
            Some("physical-nonce")
        } else {
            None
        },
        actor: None,
        cursor: 0,
        stdin: &[],
        pretty: false,
    }
}

#[tokio::test]
async fn real_supervisor_peer_current_policy_material_boundary_and_restart() {
    let mut s = Online::setup("supervisor", wall()).await;
    let e = s.evidence();
    let owner = s.admit(&e);
    let mut physical = Physical::launch(&s, None, 1).await;
    let result = physical
        .local
        .control(&mut s.b, &owner, command("prepare", "prepare"), &s.material)
        .await;
    assert_eq!(
        result.unwrap_err(),
        "endpoint_rejected:verity_authority_required"
    );
    assert!(
        s.b.store().snapshot().unwrap().operations()[owner["operation_id"].as_str().unwrap()]
            .attempts()
            .is_empty()
    );
    let floor = physical.stop().await;
    let reopened = Physical::launch(&s, Some(floor.clone()), 0).await;
    let next = reopened.stop().await;
    assert_eq!(
        next, floor,
        "reopen cannot turn material denial into a receipt"
    );
}

async fn helper_inputs(
    kind: &str,
) -> (
    Online,
    climax_helper::FixtureInstallation,
    climax_helper::protected::SealedAuthorization,
    Value,
) {
    helper_inputs_with_skew(kind, 0).await
}
async fn helper_inputs_with_skew(
    kind: &str,
    skew_ms: u64,
) -> (
    Online,
    climax_helper::FixtureInstallation,
    climax_helper::protected::SealedAuthorization,
    Value,
) {
    use climax_helper::{FixtureInstallation, InstalledComponents, protected::FixtureBroker};
    let mut s = Online::setup(kind, 10_000).await;
    s.material.skew.set(skew_ms);
    let e = s.evidence();
    let owner = s.admit(&e);
    let permit =
        s.b.issue_online(
            s.rev(),
            &owner,
            "helper-attempt",
            "helper-nonce",
            20_000,
            &s.material,
            s.time(),
        )
        .unwrap();
    let state = s.b.store().snapshot().unwrap();
    let op = &state.operations()[owner["operation_id"].as_str().unwrap()];
    let p = op.plan().value();
    let target = json!({"uid":1234,"gid":2345,"groups":[],"run_as":p["identity"]["run_as"],"profile":p["identity"]["profile"],"cwd":p["invocation"]["cwd"]});
    let installation = FixtureInstallation::new_online(
        op.plan().record().original_bytes(),
        permit.record().original_bytes(),
        op.t0().original_bytes(),
        InstalledComponents::new(
            s.material.components["broker"].clone(),
            s.material.components["helper"].clone(),
        )
        .unwrap(),
        s.request["bounds"].clone(),
        target,
        None,
        [0x42; 32],
        [0x91; 32],
    )
    .unwrap();
    let mut q = fixture("helper-authorization");
    q["issuer"] = s.material.components["broker"].clone();
    q["audience"] = s.material.components["helper"].clone();
    q["owner"] = owner.clone();
    q["attempt_id"] = json!("helper-attempt");
    q["nonce"] = json!("helper-nonce");
    q["plan_digest"] = json!(op.plan().digest());
    q["plan_hex"] = json!(hex(op.plan().record().original_bytes()));
    q["permit_hex"] = json!(hex(permit.record().original_bytes()));
    q["expires_ms"] = json!(20_000);
    q["authority_evidence_hex"] = json!(hex(e.original_bytes()));
    q["lease_derivation_hex"] = Value::Null;
    let raw = canonical(&q).unwrap();
    let sealed = FixtureBroker::new([0x42; 32]).seal_native(&raw).unwrap();
    (s, installation, sealed, owner)
}
struct Selected(Value);
impl CurrentPolicyReader for Selected {
    fn selected(&self) -> climax_contracts::Result<Value> {
        Ok(self.0.clone())
    }
}
#[tokio::test]
async fn cancel_on_revoke_dispatches_to_helper_while_finish_bounded_does_not() {
    use climax_helper::{Helper, Simulation};
    for kind in ["helper", "helper_finish"] {
        let (mut s, installation, sealed, owner) = helper_inputs(kind).await;
        let mut helper = Helper::create(&s.f.root.join("helper"), installation).unwrap();
        assert!(
            helper
                .submit_online(
                    &sealed,
                    &[],
                    time(),
                    Simulation::CrashDuringLaunch,
                    &Selected(s.view())
                )
                .is_err()
        );
        s.f.act(Mutation::RevokeEntitlement {
            entitlement: "entitlement-a".into(),
        })
        .unwrap();
        s.publish().await;
        let (stream, _remote) = UnixStream::pair().unwrap();
        let pin = climax_ipc::Peer::pin(&peer_config(std::process::id())).unwrap();
        struct Dispatch<'a> {
            helper: &'a mut Helper,
            sealed: &'a climax_helper::protected::SealedAuthorization,
            stream: &'a UnixStream,
            peer: &'a climax_ipc::Peer,
            owner: &'a Value,
            calls: u64,
        }
        impl climax_broker::online::CancellationDispatcher for Dispatch<'_> {
            fn cancel(
                &mut self,
                op: &climax_broker::store::Operation,
            ) -> climax_contracts::Result<Value> {
                assert_eq!(&op.plan().value()["owner"], self.owner);
                self.calls += 1;
                let e = self
                    .helper
                    .cancel_from_peer(self.peer, self.stream, self.sealed, &[])
                    .map_err(|_| "dispatch_failed")?;
                Ok(e.receipt.unwrap().value().clone())
            }
        }
        let mut dispatcher = Dispatch {
            helper: &mut helper,
            sealed: &sealed,
            stream: &stream,
            peer: &pin,
            owner: &owner,
            calls: 0,
        };
        let result = s.b.dispatch_online_cancellations(&mut dispatcher).unwrap();
        if kind == "helper" {
            assert_eq!(dispatcher.calls, 1);
            assert_eq!(result[0]["dispatch"], "delivered");
            assert_eq!(result[0]["result"]["facts"]["cancel"], "requested");
            assert_eq!(
                result[0]["result"]["facts"]["exit"], "unknown",
                "request is not termination"
            );
            s.b.dispatch_online_cancellations(&mut dispatcher).unwrap();
            assert_eq!(dispatcher.calls, 2);
        } else {
            assert_eq!(dispatcher.calls, 0);
            assert_eq!(result, json!([]).as_array().unwrap().clone());
        }
        assert!(
            s.b.store().snapshot().unwrap().operations()[owner["operation_id"].as_str().unwrap()]
                .settlement()
                .is_none()
        );
    }
}
#[tokio::test]
async fn exact_plan_approval_is_bound_to_final_resolved_bytes() {
    let mut s = Online::new().await;
    s.f.act(Mutation::RevokeEntitlement {
        entitlement: "entitlement-a".into(),
    })
    .unwrap();
    let mut entitlement = s.f.c.store.state.entitlements["entitlement-a"]
        .contract
        .clone();
    entitlement["id"] = json!("approved");
    entitlement["approval"] = json!("exact_plan");
    entitlement["revision"] = json!((s.f.revision() + 1).to_string());
    s.f.act(Mutation::CreateEntitlement {
        entitlement: entitlement.clone(),
    })
    .unwrap();
    let mut binding = s.f.binding("exact", &s.f.owner, &["execution.submit"], &[]);
    binding["resource"] = entitlement["resource"].clone();
    binding["entitlement_ids"] = json!(["approved"]);
    s.f.act(Mutation::AssignAccess { binding }).unwrap();
    s.publish().await;
    s.refresh_request();
    let actor = s.f.c.local_actor(&peer()).unwrap();
    let context =
        s.f.c
            .execution_context(
                &actor,
                &entitlement["resource"],
                &entitlement["target"],
                &s.request["bounds"],
                clock(),
            )
            .unwrap();
    let request = n::Record::from_value(s.request.clone(), "public-request").unwrap();
    assert!(
        s.f.c
            .authorize_execution(&actor, &request, None, None, clock())
            .is_err()
    );
    let mut resolution = s.material.resolve(&request).unwrap();
    let local = &s.view()["profiles"][0];
    resolution.authority = json!({"actor":context.actor,"policy":context.policy,"entitlement":context.entitlement,
        "local_ceiling":local["ceiling"],"workspace_ceiling":local["workspace_ceiling"],"run_as_ceiling":local["run_as_ceiling"],
        "evidence_kind":"online","evidence_id":"approval-a","approval_evidence_ref":"approval-a","delegation_ref":null,"max_authority_lifetime_ms":60_000,"max_clock_skew_ms":0});
    let candidate = ResolvedPlan::candidate_online(request.clone(), &resolution).unwrap();
    let plan = n::Record::decode(candidate.record().original_bytes(), "plan", true).unwrap();
    struct Approved(String);
    impl PlanApproval for Approved {
        fn verify(&self, _: &Value, p: &n::Record, _: Time) -> Result<()> {
            require(
                n::digest_v2("plan", p.value())? == self.0,
                "approval_required",
            )
        }
    }
    assert!(
        s.f.c
            .authorize_execution(&actor, &request, Some(&plan), None, clock())
            .is_err()
    );
    assert!(
        s.f.c
            .authorize_execution(
                &actor,
                &request,
                Some(&plan),
                Some(&Approved("0".repeat(64))),
                clock()
            )
            .is_err()
    );
    s.material.now.set(10_001);
    let e =
        s.f.c
            .authorize_execution(
                &actor,
                &request,
                Some(&plan),
                Some(&Approved(candidate.digest())),
                s.clock(),
            )
            .unwrap();
    let retry = n::Record::from_value(s.request["retry"].clone(), "retry_identity").unwrap();
    let result =
        s.b.admit_approved_online(
            s.rev(),
            &retry,
            request.original_bytes(),
            &e,
            &plan,
            &s.material,
            s.time(),
        )
        .unwrap();
    let Admission::Reserved { owner, plan_digest } = result else {
        panic!()
    };
    assert_eq!(plan_digest, candidate.digest());
    assert_eq!(
        *s.b.store().snapshot().unwrap().operations()[owner["operation_id"].as_str().unwrap()]
            .plan()
            .record(),
        *candidate.record()
    );
}

#[tokio::test]
async fn associated_retry_slots_collide_both_directions_before_new_decode() {
    let mut s = Online::new().await;
    let mut link = fixture("legacy-principal-link");
    link["native"] = s.request["retry"]["principal"].clone();
    s.local(LocalChange::LegacyLink(link.clone()));
    s.refresh_request();
    let e = s.evidence();
    let owner = s.admit(&e);
    let state = s.b.store().snapshot().unwrap();
    assert_eq!(state.retry_aliases().len(), 2);
    let mut old = s.request["retry"].clone();
    old["schema"] = json!("climax.retry-identity/1");
    old["principal"] = link["legacy"].clone();
    old["request_contract"] = json!("climax.public-request/1");
    let old = climax_contracts::schema::Record::from_value(old, "retry_identity").unwrap();
    assert_eq!(
        s.b.admit(s.rev(), &old, b"unsupported new request bytes", &s.material),
        Err("retry_conflict")
    );
    assert_eq!(s.material.counter.get(), 1);
    let initial = s.b.store().snapshot().unwrap();
    let rev = s.rev();
    let p = s.view();
    assert!(
        s.b.local_host_change(
            rev,
            p["revision"].as_u64().unwrap(),
            &admin(),
            1,
            LocalChange::LegacyLink(link.clone())
        )
        .is_err()
    );
    assert_eq!(s.b.store().snapshot().unwrap(), initial);
    let corpus: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    let claim = climax_contracts::schema::Record::from_value(
        corpus["fixtures"]["retry-claim"].clone(),
        "retry-claim",
    )
    .unwrap();
    for complete in [true, false] {
        let mut foreign = Broker::new(
            SqliteStore::create_synthetic(
                &s.f.root
                    .join(if complete { "foreign" } else { "incomplete" }),
                climax_contracts::schema::Record::from_value(
                    s.material.components["broker"].clone(),
                    "component",
                )
                .unwrap(),
                vec![claim.clone()],
                complete,
            )
            .unwrap(),
        );
        foreign
            .bootstrap_host(0, &admin(), p["maximum"].clone(), &s.recovery)
            .unwrap();
        foreign
            .local_host_change(1, 1, &admin(), 1, LocalChange::Trust(p["trust"].clone()))
            .unwrap();
        let publication =
            s.f.c
                .host_publication(s.server.peer(), "host-a", clock())
                .unwrap();
        foreign
            .apply_online_policy(2, &publication, s.host.peer(), &s.host_key, time())
            .unwrap();
        foreign
            .local_host_change(3, 3, &admin(), 1, LocalChange::Quarantine(false))
            .unwrap();
        foreign
            .local_host_change(4, 4, &admin(), 1, LocalChange::LegacyLink(link.clone()))
            .unwrap();
        let retry = n::Record::from_value(s.request["retry"].clone(), "retry_identity").unwrap();
        assert_eq!(
            foreign.admit_online(
                5,
                &retry,
                b"new decoder must not run",
                &e,
                &s.material,
                time()
            ),
            Err(if complete {
                "retry_conflict"
            } else {
                "retry_unverifiable"
            })
        );
        assert_eq!(
            foreign
                .store()
                .snapshot()
                .unwrap()
                .claims()
                .values()
                .next()
                .unwrap(),
            &claim
        );
        assert!(foreign.store().snapshot().unwrap().operations().is_empty());
        if complete {
            let retry = climax_contracts::schema::Record::from_value(
                claim.value()["retry"].clone(),
                "retry_identity",
            )
            .unwrap();
            let raw = climax_contracts::canonical::unhex(
                claim.value()["original_request_hex"].as_str().unwrap(),
            )
            .unwrap();
            assert!(matches!(
                foreign.admit(5, &retry, &raw, &s.material).unwrap(),
                Admission::Existing {
                    disposition: "route_foreign_owner",
                    ..
                }
            ));
        }
    }
    let mut forbidden = link;
    forbidden["legacy"]["subject"] = json!("");
    assert!(
        s.b.local_host_change(
            s.rev(),
            s.view()["revision"].as_u64().unwrap(),
            &admin(),
            1,
            LocalChange::LegacyLink(forbidden)
        )
        .is_err()
    );
    assert_eq!(
        s.b.store().snapshot().unwrap().operations()[owner["operation_id"].as_str().unwrap()]
            .plan()
            .value()["identity"]["principal"],
        s.request["retry"]["principal"]
    );
}

#[tokio::test]
async fn current_historical_control_records_actor_and_preserves_initiator() {
    let mut s = Online::new().await;
    let e = s.evidence();
    let owner = s.admit(&e);
    let original = s.b.store().snapshot().unwrap().operations()
        [owner["operation_id"].as_str().unwrap()]
    .plan()
    .clone();
    let actor = s.f.c.local_actor(&peer()).unwrap();
    let mut q = fixture("ingress-control");
    q["actor"] = s.request["retry"]["principal"].clone();
    q["owner"] = owner.clone();
    q["action"] = json!("status");
    let request = n::Record::from_value(q.clone(), "ingress-control").unwrap();
    let context = s.b.operation_context(&owner, &s.host_key, time()).unwrap();
    assert!(
        s.f.c
            .authorize_operation(&actor, &request, &context, clock())
            .is_err(),
        "execution is not metadata authority"
    );
    let b =
        s.f.binding("metadata", &s.f.owner, &["operation.read"], &[]);
    s.f.act(Mutation::AssignAccess { binding: b }).unwrap();
    s.publish().await;
    let e =
        s.f.c
            .authorize_operation(&actor, &request, &context, clock())
            .unwrap();
    let result = s.b.control_online(s.rev(), &request, &e, time()).unwrap();
    assert_eq!(result["initiator"], q["actor"]);
    assert!(result.get("plan").is_none());
    q["action"] = json!("collect");
    q["request_id"] = json!("collect");
    assert!(
        s.f.c
            .authorize_operation(
                &actor,
                &n::Record::from_value(q.clone(), "ingress-control").unwrap(),
                &context,
                clock()
            )
            .is_err()
    );
    // A separate currently authenticated administrator gets explicit cross-user scope.
    s.f.trust();
    let admin_id = s.f.user("Administrator");
    s.f.link(&admin_id, "admin-account");
    let session = s.f.session("admin-account", "admin-browser", 1);
    let administrator =
        s.f.c
            .session_actor(&session, "test-app", "admin-browser", 1, clock())
            .unwrap();
    let binding =
        s.f.binding("intervention", &admin_id, &["operation.cancel"], &[]);
    s.f.act(Mutation::AssignAccess { binding }).unwrap();
    s.publish().await;
    q["actor"] = s.f.c.store.state.subject(&admin_id);
    q["action"] = json!("cancel");
    q["request_id"] = json!("intervene");
    let q = n::Record::from_value(q, "ingress-control").unwrap();
    let e =
        s.f.c
            .authorize_operation(&administrator, &q, &context, clock())
            .unwrap();
    let result = s.b.control_online(s.rev(), &q, &e, time()).unwrap();
    assert_eq!(result["actor"], s.f.c.store.state.subject(&admin_id));
    assert_eq!(s.b.control_online(s.rev(), &q, &e, time()).unwrap(), result);
    let state = s.b.store().snapshot().unwrap();
    assert_eq!(
        *state.operations()[owner["operation_id"].as_str().unwrap()].plan(),
        original
    );
    assert!(
        state.native_policy().unwrap()["results"]
            .as_object()
            .unwrap()
            .values()
            .any(|r| r["actor"] == q.value()["actor"] && r["result"] == result)
    );
    s.f.act(Mutation::RevokeAccess {
        binding: "intervention".into(),
    })
    .unwrap();
    s.publish().await;
    assert!(
        s.b.control_online(s.rev(), &q, &e, time()).is_err(),
        "old authorized result cannot bypass current authority"
    );
}

// Separate-process reopen proves that selected policy is retained by the same
// durable domain/floor, rather than by a process-global cache.
#[test]
fn s3_broker_reopen_child() {
    use std::io::Read;
    if std::env::var("CLIMAX_S3_CHILD").as_deref() != Ok("broker") {
        return;
    }
    let mut raw = Vec::new();
    std::io::stdin().read_to_end(&mut raw).unwrap();
    let cfg: Value = serde_json::from_slice(&raw).unwrap();
    let root = PathBuf::from(cfg["root"].as_str().unwrap());
    assert!(root.starts_with(std::env::var_os("CLIMAX_TEST_ROOT").unwrap()));
    let component =
        climax_contracts::schema::Record::from_value(cfg["component"].clone(), "component")
            .unwrap();
    let store = climax_broker::production::Durable::open(&root, &component, false).unwrap();
    assert_eq!(
        store.snapshot().unwrap().native_policy().unwrap(),
        &cfg["selected"]
    );
    assert_eq!(
        store.snapshot().unwrap().revision(),
        cfg["revision"].as_u64().unwrap()
    );
}
#[tokio::test]
async fn selected_policy_reopens_in_a_new_broker_process() {
    use std::io::Write;
    let s = Online::new().await;
    let cfg = json!({"root":s.f.root,"component":s.material.components["broker"],"selected":s.view(),"revision":s.rev()});
    drop(s.b);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "control::tests::online_tests::s3_broker_reopen_child",
            "--nocapture",
        ])
        .env("CLIMAX_S3_CHILD", "broker")
        .stdin(std::process::Stdio::piped())
        .stdout(fs::File::create(s.f.root.join("broker-child.log")).unwrap())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&canonical(&cfg).unwrap())
        .unwrap();
    let mut guard = ChildGuard(Some(child));
    assert!(guard.0.as_mut().unwrap().wait().unwrap().success());
    guard.0.take();
}

#[tokio::test]
async fn native_retry_preserves_positive_absence_actor_and_one_use_rules() {
    let mut s = Online::setup("helper_recover", 10_000).await;
    let e = s.evidence();
    let owner = s.admit(&e);
    s.b.issue_online(
        s.rev(),
        &owner,
        "first",
        "first-nonce",
        20_000,
        &s.material,
        s.time(),
    )
    .unwrap();
    let state = s.b.store().snapshot().unwrap();
    let plan = state.operations()[owner["operation_id"].as_str().unwrap()]
        .plan()
        .clone();
    let proof = climax_broker::plan::RecoveryProof {
        owner: owner.clone(),
        plan_digest: plan.digest(),
        attempt_id: "first".into(),
        actor: "recovery-actor".into(),
        proof_ref: "verified-original-target-absence".into(),
        query_contract: json!("3".repeat(64)),
        absent_predicate: json!("5".repeat(64)),
    };
    s.material.absence.set(true);
    s.material.retry_actor.set(true);
    assert!(
        s.b.authorize_retry(s.rev(), &owner, proof.clone(), &s.material)
            .is_err(),
        "old permit may still dispatch"
    );
    s.material.now.set(20_000);
    s.material.absence.set(false);
    assert!(
        s.b.authorize_retry(s.rev(), &owner, proof.clone(), &s.material)
            .is_err(),
        "expiry alone is not absence"
    );
    s.material.absence.set(true);
    s.material.retry_actor.set(false);
    assert!(
        s.b.authorize_retry(s.rev(), &owner, proof.clone(), &s.material)
            .is_err(),
        "physical absence is not actor authority"
    );
    s.material.retry_actor.set(true);
    s.b.authorize_retry(s.rev(), &owner, proof, &s.material)
        .unwrap();
    assert!(
        s.b.issue_online_retry(
            s.rev(),
            &owner,
            "second",
            "second-nonce",
            30_000,
            "other",
            &s.material,
            s.time()
        )
        .is_err()
    );
    s.material.retry_actor.set(false);
    assert!(
        s.b.issue_online_retry(
            s.rev(),
            &owner,
            "second",
            "second-nonce",
            30_000,
            "recovery-actor",
            &s.material,
            s.time()
        )
        .is_err(),
        "fresh actor check"
    );
    s.material.retry_actor.set(true);
    s.b.issue_online_retry(
        s.rev(),
        &owner,
        "second",
        "second-nonce",
        30_000,
        "recovery-actor",
        &s.material,
        s.time(),
    )
    .unwrap();
    assert!(
        s.b.issue_online_retry(
            s.rev(),
            &owner,
            "third",
            "third-nonce",
            30_000,
            "recovery-actor",
            &s.material,
            s.time()
        )
        .is_err()
    );
    let state = s.b.store().snapshot().unwrap();
    let op = &state.operations()[owner["operation_id"].as_str().unwrap()];
    assert_eq!(*op.plan(), plan);
    assert_eq!(op.attempts().len(), 2);
}

#[tokio::test]
async fn issuance_and_ack_time_do_not_rewrite_the_selected_policy_image() {
    let mut s = Online::new().await;
    let before =
        s.f.c
            .host_publication(s.server.peer(), "host-a", s.clock())
            .unwrap();
    s.material.now.set(10_001);
    let e = s.evidence();
    let after =
        s.f.c
            .host_publication(s.server.peer(), "host-a", s.clock())
            .unwrap();
    assert_eq!(before, after);
    s.publish().await;
    assert_eq!(
        s.f.c
            .host_publication(s.server.peer(), "host-a", s.clock())
            .unwrap(),
        before
    );
    s.admit(&e);
}

#[tokio::test]
async fn idle_hidden_shorter_evidence_expiry_survives_both_durable_owner_reopens() {
    let mut s = Online::setup("restricted", 100_000).await;
    let short = s.evidence();
    let short_body = climax_host_channel::verify_native(
        &short, "online-authorization", &hash(&s.f.key.public_key()), &s.f.key.public_key(),
    ).unwrap();
    assert_eq!(short_body.value()["validity"]["issued_ms"], 100_000);
    assert_eq!(short_body.value()["validity"]["expires_ms"], 130_000);
    s.material.now.set(120_000);
    let later = s.evidence();
    let later_body = climax_host_channel::verify_native(
        &later, "online-authorization", &hash(&s.f.key.public_key()), &s.f.key.public_key(),
    ).unwrap();
    assert_eq!(later_body.value()["validity"]["issued_ms"], 120_000);
    assert_eq!(later_body.value()["validity"]["expires_ms"], 150_000);
    assert_ne!(short_body.value()["id"], later_body.value()["id"]);
    assert_eq!(s.f.c.store.state.hosts["host-a"].last_evidence_expiry_ms, Some(150_000));
    assert_eq!(s.f.c.next_idle_expiry_ms(), Some(150_000));
    let authority_floor = s.f.c.floor();
    let authority_protected = fs::read(s.f.root.join("protected/FLOOR")).unwrap();
    let selected = s.view()["selected"].clone();
    let broker_before = s.b.store().floor().unwrap();

    s.material.now.set(140_000);
    assert!(s.f.c.host_idle_head(s.server.peer(), "host-a", s.clock()).unwrap().is_none());
    assert_eq!(s.f.c.floor(), authority_floor, "T130 is hidden behind the retained T150 maximum");
    // None must run the real unchanged Policy/apply/Applied/exact-echo exchange.
    // apply_online_policy delegates to the real apply_native_policy transaction.
    s.publish().await;
    assert_eq!(s.view()["selected"], selected);
    assert_eq!(s.view()["last_now_ms"], 140_000);
    assert_eq!(s.b.store().floor().unwrap().revision, broker_before.revision + 1);
    // Duplicate Authority acknowledgements keep their original metadata behavior.
    // The cross-owner barrier is Broker T140 plus Authority's still-ineligible
    // T150 exposure peak, not an invented second Authority checkpoint at T140.
    assert_eq!(s.f.c.store.state.last_now_ms, 120_000);
    assert_eq!(s.f.c.floor(), authority_floor);
    assert_eq!(fs::read(s.f.root.join("protected/FLOOR")).unwrap(), authority_protected);
    let broker_floor = s.b.store().floor().unwrap();
    let broker_protected = fs::read(s.f.root.join("broker-floor.json")).unwrap();
    let broker_state = s.b.store().snapshot().unwrap();
    assert!(broker_state.operations().is_empty(), "both signed authorizations remain unconsumed");

    // Discard both owner instances before the T150 peak is serviced. Reopening
    // uses their actual protected stores; no cached highwater or allow flag is
    // supplied. This is an owner close/reopen regression, not a fault-injection
    // test of an interrupted SQLite transaction or a new TLS handshake.
    let component = climax_contracts::schema::Record::from_value(
        s.material.components["broker"].clone(), "component",
    ).unwrap();
    drop(s.b);
    s.f = s.f.reopen();
    s.b = Broker::new(climax_broker::production::Durable::open(&s.f.root, &component, false).unwrap());
    assert_eq!(s.f.c.floor(), authority_floor);
    assert_eq!(s.f.c.store.state.last_now_ms, 120_000);
    assert_eq!(s.b.store().floor().unwrap(), broker_floor);
    assert_eq!(s.b.store().snapshot().unwrap(), broker_state);
    assert_eq!(fs::read(s.f.root.join("protected/FLOOR")).unwrap(), authority_protected);
    assert_eq!(fs::read(s.f.root.join("broker-floor.json")).unwrap(), broker_protected);

    s.material.now.set(120_000);
    s.time().contains(100_000, 130_000).unwrap(); // the old signature's interval alone would pass
    assert!(s.f.c.host_idle_head(s.server.peer(), "host-a", s.clock()).unwrap().is_none());
    let publication = recovery_view(&mut s).await; // actual authenticated Policy frame
    assert_eq!(s.b.apply_native_policy(s.rev(), &publication, None, s.host.peer(), &s.host_key, s.time()).err(),
        Some("untrusted_time"), "the mandatory reconnect application cannot lower Broker T140");
    let retry = n::Record::from_value(s.request["retry"].clone(), "retry_identity").unwrap();
    assert_eq!(s.b.admit_online(s.rev(), &retry, &canonical(&s.request).unwrap(), &short, &s.material, s.time()).err(),
        Some("untrusted_time"), "T100/T130 evidence cannot become usable again at rollback T120");
    assert_eq!(s.material.counter.get(), 0, "rollback fails before material resolution or reservation");
    assert_eq!(s.b.store().floor().unwrap(), broker_floor);
    assert_eq!(s.b.store().snapshot().unwrap(), broker_state);
    assert_eq!(s.f.c.floor(), authority_floor);
}

#[tokio::test]
async fn local_admin_last_recovery_path_and_delegation_tombstone_survive_rotation() {
    let mut s = Online::new().await;
    let p = s.view();
    let mut delegation = json!({"generation":1,"active":true,"authority_id":p["trust"]["authority_id"],
        "authority_generation":"1","operations":["profiles"],"maximum":p["maximum"]});
    s.local(LocalChange::Delegation(delegation.clone()));
    s.local(LocalChange::Delegation(Value::Null));
    let p = s.view();
    assert!(
        s.b.local_host_change(
            s.rev(),
            p["revision"].as_u64().unwrap(),
            &admin(),
            1,
            LocalChange::Delegation(delegation.clone())
        )
        .is_err()
    );
    delegation["generation"] = json!(2);
    s.local(LocalChange::Delegation(delegation));
    s.local(LocalChange::RotateAdmin {
        uid: rustix::process::geteuid().as_raw(),
        active: false,
    });
    let p = s.view();
    assert!(
        s.b.local_host_change(
            s.rev(),
            p["revision"].as_u64().unwrap(),
            &admin(),
            2,
            LocalChange::Quarantine(false)
        )
        .is_err()
    );
    let replacement = RecoverySecret::random().unwrap();
    assert!(
        s.b.recover_host(
            s.rev(),
            p["revision"].as_u64().unwrap(),
            &admin(),
            &replacement,
            &s.recovery
        )
        .is_err()
    );
    s.b.recover_host(
        s.rev(),
        p["revision"].as_u64().unwrap(),
        &admin(),
        &s.recovery,
        &replacement,
    )
    .unwrap();
    assert_eq!(s.view()["admin"]["active"], true);
    assert_eq!(s.view()["admin"]["generation"], 3);
    assert_eq!(s.view()["delegation_generation"], 2);
    assert!(s.view()["delegation"].is_null());
    assert_eq!(s.view()["quarantine"], true);
}

#[tokio::test]
async fn expired_admission_followed_by_unrelated_update_does_not_cancel_issued_work() {
    let mut s = Online::new().await;
    let e = s.evidence();
    let owner = s.admit(&e);
    s.b.issue_online(
        s.rev(),
        &owner,
        "first",
        "nonce",
        20_000,
        &s.material,
        s.time(),
    )
    .unwrap();
    s.material.now.set(71_000);
    let actor = s.f.c.local_actor(&peer()).unwrap();
    s.f.c
        .manage(
            &actor,
            "unrelated-after-expiry",
            s.f.revision(),
            Mutation::CreatePrincipal {
                kind: PrincipalKind::Human,
                display_name: "unrelated".into(),
            },
            s.clock(),
        )
        .unwrap();
    s.publish().await;
    let state = s.b.store().snapshot().unwrap();
    assert!(!state.operations()[owner["operation_id"].as_str().unwrap()].cancel_requested());
    assert!(
        s.b.issue_online(
            s.rev(),
            &owner,
            "second",
            "second",
            80_000,
            &s.material,
            s.time()
        )
        .is_err()
    );
}

#[tokio::test]
async fn complete_policy_chunks_cross_wire_row_limits_without_transferring_host_history() {
    let mut s = Online::new().await;
    s.f.trust();
    let user = s.f.user("session user");
    s.f.link(&user, "session-account");
    s.f.session("session-account", "browser", 1);
    s.publish().await;
    let mut publication =
        s.f.c
            .host_publication(s.server.peer(), "host-a", s.clock())
            .unwrap();
    let policy = publication.policy.as_mut().unwrap();
    let actor = policy["credentials"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    for i in 0..600 {
        let reference = raw_digest(format!("retained-session-{i}").as_bytes());
        let mut a = actor.clone();
        a["application"]["session_ref"] = json!(reference);
        policy["credentials"][reference] = a;
    }
    policy["installation"]["control_revision"] =
        json!(policy["installation"]["control_revision"].as_u64().unwrap() + 1);
    az::Policy::new(policy.clone()).unwrap();
    assert!(
        canonical(policy).is_err(),
        "S1 individual record limits stay unchanged"
    );
    let mut update: Value = publication
        .update
        .verify(UPDATE_DOMAIN, &s.f.key.public_key())
        .unwrap();
    update["control_revision"] = policy["installation"]["control_revision"].clone();
    update["policy_digest"] = json!(raw_digest(&az::snapshot_bytes(policy).unwrap()));
    publication.update = s.f.key.sign(UPDATE_DOMAIN, &update).unwrap();
    let message = Message::Policy(publication.clone());
    assert!(
        az::snapshot_bytes(&serde_json::to_value(&message).unwrap())
            .unwrap()
            .len()
            > climax_host_channel::MAX_MESSAGE
    );
    let (sent, received) = tokio::join!(s.server.send_online(&message), s.host.receive_online());
    sent.unwrap();
    assert_eq!(received.unwrap(), message);
    s.b.apply_online_policy(s.rev(), &publication, s.host.peer(), &s.host_key, s.time())
        .unwrap();
    let full = s.view();
    let expected = climax_host_channel::online::execution_policy_view(&full);
    let (client, mut server) = UnixStream::pair().unwrap();
    let cfg = peer_config(std::process::id());
    let peer_cfg = cfg.clone();
    let service = std::thread::spawn(move || {
        climax_ipc::online::serve_policy_once(
            &mut server,
            &climax_ipc::Peer::pin(&peer_cfg).unwrap(),
            || Ok(full),
        )
        .unwrap()
    });
    let reader =
        climax_ipc::online::PolicyReader::new(client, climax_ipc::Peer::pin(&cfg).unwrap())
            .unwrap();
    let received = reader.selected().unwrap();
    service.join().unwrap();
    assert_eq!(received, expected);
    for field in ["recovery_verifier", "results", "evidence_owners", "admin"] {
        assert!(received.get(field).is_none());
    }
    let mut malformed = az::snapshot_bytes(&received).unwrap();
    malformed.push(b' ');
    assert!(az::snapshot_read(&malformed).is_err());
}

#[tokio::test]
async fn frozen_skew_bounds_broker_t1_and_lifetime_interval() {
    for frozen in [0, 5] {
        let mut s = Online::setup("helper_short", 10_000).await;
        s.material.skew.set(frozen);
        let e = s.evidence();
        let owner = s.admit(&e);
        let before = s.b.store().snapshot().unwrap();
        s.material.skew.set(frozen + 1);
        assert_eq!(
            s.b.issue_online(
                s.rev(),
                &owner,
                "attempt",
                "nonce",
                10_025,
                &s.material,
                s.time()
            )
            .err(),
            Some("untrusted_time")
        );
        assert_eq!(
            s.rev(),
            before.revision(),
            "denial commits no permit or nonce"
        );
        s.material.skew.set(frozen);
        s.material.now.set(10_030 - frozen);
        assert_eq!(
            s.b.issue_online(
                s.rev(),
                &owner,
                "attempt",
                "nonce",
                10_030,
                &s.material,
                s.time()
            )
            .err(),
            Some("expired"),
            "whole frozen interval must precede deadline"
        );
        s.material.now.set(10_001);
        // Equal uncertainty succeeds, as does a reduction on a separately admitted plan.
        s.b.issue_online(
            s.rev(),
            &owner,
            "attempt",
            "nonce",
            10_025,
            &s.material,
            s.time(),
        )
        .unwrap();
    }
    let mut s = Online::new().await;
    s.material.skew.set(5);
    let e = s.evidence();
    let owner = s.admit(&e);
    s.material.skew.set(0);
    s.b.issue_online(
        s.rev(),
        &owner,
        "attempt",
        "nonce",
        20_000,
        &s.material,
        s.time(),
    )
    .unwrap();
}

#[tokio::test]
async fn frozen_skew_bounds_helper_before_consumption_over_real_policy_socket() {
    use climax_helper::{Helper, Simulation};
    for frozen in [0, 5] {
        for current in [0, frozen] {
            let (s, installation, sealed, _) = helper_inputs_with_skew("helper", frozen).await;
            let mut helper = Helper::create(&s.f.root.join("helper"), installation).unwrap();
            let (client, mut server) = UnixStream::pair().unwrap();
            let cfg = peer_config(std::process::id());
            let view = s.view();
            let pin = cfg.clone();
            let service = std::thread::spawn(move || {
                for _ in 0..2 {
                    climax_ipc::online::serve_policy_once(
                        &mut server,
                        &climax_ipc::Peer::pin(&pin).unwrap(),
                        || Ok(view.clone()),
                    )
                    .unwrap();
                }
            });
            let reader =
                climax_ipc::online::PolicyReader::new(client, climax_ipc::Peer::pin(&cfg).unwrap())
                    .unwrap();
            let (entrance, _caller) = UnixStream::pair().unwrap();
            let peer = climax_ipc::Peer::pin(&cfg).unwrap();
            let floor = helper.floor();
            assert_eq!(
                helper
                    .submit_online_from_peer(
                        &peer,
                        &entrance,
                        &sealed,
                        &[],
                        az::Time {
                            now_ms: 10_010,
                            skew_ms: frozen + 1
                        },
                        Simulation::Success,
                        &reader
                    )
                    .err()
                    .map(|e| e.to_string())
                    .as_deref(),
                Some("untrusted_time")
            );
            assert_eq!(helper.floor(), floor, "denied skew cannot consume a permit");
            let result = helper
                .submit_online_from_peer(
                    &peer,
                    &entrance,
                    &sealed,
                    &[],
                    az::Time {
                        now_ms: 10_010,
                        skew_ms: current,
                    },
                    Simulation::Success,
                    &reader,
                )
                .unwrap();
            assert_eq!(result.receipt.unwrap().value()["facts"]["start"], "started");
            service.join().unwrap();
        }
    }
}

#[tokio::test]
async fn frozen_skew_bounds_real_supervisor_before_preparation() {
    let mut s = Online::setup("supervisor", wall()).await;
    let e = s.evidence();
    let owner = s.admit(&e);
    let mut physical = Physical::launch_with_skew(&s, None, 1, 1).await;
    assert_eq!(
        physical
            .local
            .control(
                &mut s.b,
                &owner,
                command("prepare", "skew-prepare"),
                &s.material
            )
            .await
            .err()
            .as_deref(),
        Some("endpoint_rejected:untrusted_time")
    );
    let floor = physical.stop().await;
    let reopened = Physical::launch(&s, Some(floor.clone()), 0).await;
    assert_eq!(
        reopened.stop().await,
        floor,
        "denied preparation writes no physical receipt"
    );
}

fn host_proposal(s: &Online, id: &str) -> (climax_host_channel::online::ActionRequest, Value) {
    use climax_host_channel::online::{ActionRequest, HostChange};
    let p = s.view();
    let mut profiles = p["profiles"].clone();
    profiles[0]["ceiling"]["limits"]["stdout_bytes"] = json!(500);
    (
        ActionRequest {
            file: None,
            schema: "climax.host-action-request/1".into(),
            request_id: id.into(),
            action: "host.policy.manage".into(),
            resource: json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false}),
            target: p["trust"]["target"].clone(),
            change: Some(HostChange {
                expected_revision: p["revision"].as_u64().unwrap(),
                delegation_generation: 1,
                successor_digest: raw_digest(&canonical(&profiles).unwrap()),
            }),
        },
        profiles,
    )
}

#[tokio::test]
async fn pending_host_proposal_reopens_then_local_admin_approves_exactly_once() {
    let mut s = Online::new().await;
    let (q, profiles) = host_proposal(&s, "local-approval");
    let actor = s.f.c.local_actor(&peer()).unwrap();
    let subject = s.f.c.store.state.subject(&s.f.owner);
    let signed =
        s.f.c
            .authorize_host_action(&actor, q.clone(), s.clock())
            .unwrap();
    let original = s.view();
    let pending =
        s.b.host_action_online(s.rev(), &q, &signed, Some(profiles.clone()), s.time())
            .unwrap();
    assert_eq!(pending["status"], "pending_local_approval");
    assert!(
        pending.get("proposal").is_none(),
        "private retained signed envelope is not a response field"
    );
    assert_eq!(s.view()["revision"], original["revision"]);
    assert_eq!(s.view()["profiles"], original["profiles"]);
    assert_eq!(
        s.b.host_action_online(s.rev(), &q, &signed, Some(profiles.clone()), s.time())
            .unwrap(),
        pending
    );
    let retained = s.view();
    let component = climax_contracts::schema::Record::from_value(
        s.material.components["broker"].clone(),
        "component",
    )
    .unwrap();
    drop(s.b);
    s.b = Broker::new(
        climax_broker::production::Durable::open(&s.f.root, &component, false).unwrap(),
    );
    assert_eq!(s.view(), retained);
    // Wrong local credential generation, actor, request ID, signed body, target,
    // and successor never approve or replace the retained request.
    assert_eq!(
        s.b.approve_host_action_online(s.rev(), &admin(), 2, &subject, &q, s.time())
            .err(),
        Some("authentication")
    );
    let mut other = subject.clone();
    other["principal_id"] = json!("f".repeat(32));
    assert!(
        s.b.approve_host_action_online(s.rev(), &admin(), 1, &other, &q, s.time())
            .is_err()
    );
    for variant in ["id", "revision", "successor", "target"] {
        let mut wrong = q.clone();
        match variant {
            "id" => wrong.request_id = "other-request".into(),
            "revision" => wrong.change.as_mut().unwrap().expected_revision += 1,
            "successor" => wrong.change.as_mut().unwrap().successor_digest = "a".repeat(64),
            _ => {
                wrong.target["host_ref"] = json!("other-host");
                wrong.resource["host_ref"] = json!("other-host");
            }
        }
        assert!(
            s.b.approve_host_action_online(s.rev(), &admin(), 1, &subject, &wrong, s.time())
                .is_err(),
            "{variant}"
        );
    }
    let mut conflict = q.clone();
    conflict.change.as_mut().unwrap().delegation_generation += 1;
    let conflicting =
        s.f.c
            .authorize_host_action(&actor, conflict.clone(), s.clock())
            .unwrap();
    assert_eq!(
        s.b.host_action_online(
            s.rev(),
            &conflict,
            &conflicting,
            Some(profiles.clone()),
            s.time()
        )
        .err(),
        Some("retry_conflict")
    );
    assert_eq!(s.view(), retained);
    let applied =
        s.b.approve_host_action_online(s.rev(), &admin(), 1, &subject, &q, s.time())
            .unwrap();
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["actor"], subject);
    assert_eq!(
        applied["local_approval"]["uid"],
        rustix::process::geteuid().as_raw()
    );
    let after = s.view();
    assert_eq!(after["profiles"], profiles);
    assert_eq!(
        after["revision"].as_u64().unwrap(),
        original["revision"].as_u64().unwrap() + 1
    );
    for field in [
        "maximum",
        "trust",
        "admin",
        "recovery_verifier",
        "recovery_generation",
        "delegation",
        "delegation_generation",
    ] {
        assert_eq!(after[field], original[field], "{field} must not change");
    }
    assert!(after["delegation"].is_null());
    assert_eq!(
        s.b.host_action_online(s.rev(), &q, &signed, Some(profiles), s.time())
            .unwrap(),
        applied
    );
    // Local reconciliation does not reapply expired evidence or advance host revision.
    assert_eq!(
        s.b.approve_host_action_online(
            s.rev(),
            &admin(),
            1,
            &subject,
            &q,
            az::Time {
                now_ms: 90_000,
                skew_ms: 0
            }
        )
        .unwrap(),
        applied
    );
    assert_eq!(s.view(), after);
    drop(s.b);
    s.b = Broker::new(
        climax_broker::production::Durable::open(&s.f.root, &component, false).unwrap(),
    );
    assert_eq!(s.view(), after);
    assert_eq!(
        s.b.approve_host_action_online(s.rev(), &admin(), 1, &subject, &q, s.time())
            .unwrap(),
        applied
    );
}

#[tokio::test]
async fn pending_host_approval_rechecks_fresh_authority_and_local_state() {
    for case in [
        "expired",
        "clock_rollback",
        "policy",
        "revoked_host",
        "revision",
        "maximum",
        "recovery",
        "wrong_peer",
    ] {
        let mut s = Online::new().await;
        let (q, profiles) = host_proposal(&s, "pending-negative");
        let actor = s.f.c.local_actor(&peer()).unwrap();
        let subject = s.f.c.store.state.subject(&s.f.owner);
        let signed =
            s.f.c
                .authorize_host_action(&actor, q.clone(), s.clock())
                .unwrap();
        s.b.host_action_online(s.rev(), &q, &signed, Some(profiles), s.time())
            .unwrap();
        let mut admin_generation = 1;
        let mut t = s.time();
        match case {
            "expired" => t.now_ms = 40_000,
            "clock_rollback" => t.now_ms -= 1,
            "policy" => {
                s.f.act(Mutation::SetMode {
                    mode: Mode::Online,
                    offline_window_ms: 1000,
                })
                .unwrap();
                s.publish().await;
            }
            "revoked_host" => {
                s.f.act(Mutation::RevokeHost {
                    host: "host-a".into(),
                })
                .unwrap();
                s.publish().await;
            }
            "revision" => s.local(LocalChange::Quarantine(false)),
            "maximum" => {
                let mut max = s.view()["maximum"].clone();
                max[0]["ceiling"]["limits"]["stdout_bytes"] = json!(100);
                s.local(LocalChange::Maximum(max));
            }
            "wrong_peer" => {
                s.local(LocalChange::RotateAdmin {
                    uid: rustix::process::geteuid().as_raw() + 1,
                    active: true,
                });
                admin_generation = 2;
            }
            _ => {
                s.b.recover_host(
                    s.rev(),
                    s.view()["revision"].as_u64().unwrap(),
                    &admin(),
                    &s.recovery,
                    &RecoverySecret::random().unwrap(),
                )
                .unwrap();
                admin_generation = 2;
            }
        }
        let before = s.view();
        let revision = s.rev();
        assert!(
            s.b.approve_host_action_online(s.rev(), &admin(), admin_generation, &subject, &q, t)
                .is_err(),
            "{case}"
        );
        assert_eq!(s.view(), before, "{case}");
        assert_eq!(s.rev(), revision);
    }
}

#[tokio::test]
async fn released_signed_login_no_execution_until_explicit_current_entitlement() {
    use super::released::{call, install, link, login};
    let mut s = Online::new().await;
    let rules = install(&mut s.f);
    let user = s.f.user("Released user");
    assert!(
        link(&mut s.f, &rules, &user, "released-user")
            .get("ok")
            .is_some()
    );
    let session = login(&mut s.f, &rules, "released-user", "native-presentation");
    let read = s.f.binding(
        "native-read",
        &user,
        &["identity.self", "inventory.read"],
        &[],
    );
    s.f.act(Mutation::AssignAccess { binding: read }).unwrap();
    s.publish().await;
    let self_view = call(
        &mut s.f,
        true,
        session.clone(),
        json!({"command":"inspect","view":"self","principal":null}),
    );
    assert_eq!(self_view["ok"]["execution"]["assigned"], false);
    assert!(
        self_view["ok"]["actions"]
            .as_array()
            .unwrap()
            .contains(&json!("inventory.read"))
    );
    let target = json!({"host_ref":"host-a","host_generation":"1","broker_ref":"broker-a","broker_generation":"1"});
    let capabilities = json!({"command":"capabilities","target":target,"resource":s.f.c.store.state.entitlements["entitlement-a"].contract["resource"]});
    let current = call(&mut s.f, true, session.clone(), capabilities.clone());
    assert_eq!(current["ok"]["read"], true, "{current}");
    assert_eq!(current["ok"]["execute"], false);
    assert_eq!(current["ok"]["control"], "requires_operation");
    let inventory = json!({"command":"authorize_inventory","request":{"schema":"climax.host-action-request/1",
        "request_id":"released-inventory","action":"inventory.read","resource":{"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false},"target":target,"change":null}});
    let authorized = call(&mut s.f, true, session.clone(), inventory.clone());
    let q: climax_host_channel::online::ActionRequest =
        serde_json::from_value(authorized["ok"]["request"].clone()).unwrap();
    let signed: Signed = serde_json::from_value(authorized["ok"]["authorization"].clone()).unwrap();
    assert_eq!(
        s.b.host_action_online(s.rev(), &q, &signed, None, s.time())
            .unwrap()["target"],
        target
    );
    let mut wrong = capabilities.clone();
    wrong["target"]["host_generation"] = json!("999");
    assert!(
        call(&mut s.f, true, session.clone(), wrong)
            .get("error")
            .is_some()
    );
    let mut wrong = capabilities.clone();
    wrong["resource"]["host_ref"] = json!("another-host");
    assert!(
        call(&mut s.f, true, session.clone(), wrong)
            .get("error")
            .is_some()
    );
    let mut request = s.request.clone();
    for k in [
        "principal",
        "principal_generation",
        "membership_revision",
        "authority_generation",
    ] {
        request["target_identity"]
            .as_object_mut()
            .unwrap()
            .remove(k);
    }
    request["retry"]
        .as_object_mut()
        .unwrap()
        .remove("principal");
    let command = json!({"command":"authorize_execution","request":request});
    assert!(
        call(&mut s.f, true, session.clone(), command.clone())
            .get("error")
            .is_some()
    );
    let execute = s.f.binding(
        "native-execute-no-entitlement",
        &user,
        &["execution.submit"],
        &[],
    );
    assert!(
        s.f.act(Mutation::AssignAccess { binding: execute })
            .is_err()
    );
    s.publish().await;
    assert!(
        call(&mut s.f, true, session.clone(), command.clone())
            .get("error")
            .is_some()
    );
    let mut entitlement = s.f.c.store.state.entitlements["entitlement-a"]
        .contract
        .clone();
    entitlement["id"] = json!("released-entitlement");
    entitlement["subject"] = s.f.c.store.state.subject(&user);
    entitlement["revision"] = json!((s.f.revision() + 1).to_string());
    let resource = entitlement["resource"].clone();
    s.f.act(Mutation::CreateEntitlement { entitlement })
        .unwrap();
    let mut execute =
        s.f.binding("native-execute-entitled", &user, &["execution.submit"], &[]);
    execute["resource"] = resource;
    execute["entitlement_ids"] = json!(["released-entitlement"]);
    s.f.act(Mutation::AssignAccess { binding: execute })
        .unwrap();
    s.publish().await;
    assert_eq!(
        call(&mut s.f, true, session.clone(), capabilities.clone())["ok"]["execute"],
        true
    );
    let accepted = call(&mut s.f, true, session.clone(), command.clone());
    assert!(accepted.get("ok").is_some(), "{accepted}");
    assert_eq!(
        accepted["ok"]["request"]["retry"]["principal"],
        s.f.c.store.state.subject(&user)
    );
    let mut asserted = command.clone();
    asserted["request"]["retry"]["principal"] = s.f.c.store.state.subject(&user);
    assert_eq!(
        call(&mut s.f, true, session.clone(), asserted)["error"],
        "actor_assertion_forbidden"
    );
    s.f.act(Mutation::RevokeEntitlement {
        entitlement: "released-entitlement".into(),
    })
    .unwrap();
    s.publish().await;
    assert!(
        call(&mut s.f, true, session.clone(), command)
            .get("error")
            .is_some()
    );
    assert_eq!(
        call(&mut s.f, true, session.clone(), capabilities.clone())["ok"]["execute"],
        false
    );
    s.f.act(Mutation::RevokeAccess {
        binding: "native-read".into(),
    })
    .unwrap();
    s.publish().await;
    assert_eq!(
        call(&mut s.f, true, session.clone(), capabilities.clone())["ok"]["read"],
        false
    );
    assert!(
        call(&mut s.f, true, session.clone(), inventory.clone())
            .get("error")
            .is_some()
    );
    s.f.act(Mutation::PrincipalLifecycle {
        principal: user,
        status: Lifecycle::Suspended,
    })
    .unwrap();
    for command in [json!({"command":"check_session"}), capabilities, inventory] {
        assert!(
            call(&mut s.f, true, session.clone(), command)
                .get("error")
                .is_some()
        );
    }
}

#[path="offline_tests.rs"]
mod offline_tests;

#[tokio::test]
async fn local_admission_signed_read_preserves_host_and_execution_boundaries() {
    let mut s=Online::new().await;
    let app="direct-local";
    s.f.act(Mutation::ApplicationGeneration {application:app.into(),generation:1}).unwrap();
    let resource=json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
    let mut binding=s.f.binding("local-read",&s.f.owner,&["identity.self","inventory.read"],&[]);binding["resource"]=resource.clone();
    s.f.act(Mutation::AssignAccess {binding}).unwrap();
    s.f.act(Mutation::AdmitLocalApplication {admission:LocalAdmissionRequest {id:"local-app".into(),application:app.into(),application_generation:1,peer_uid:peer().uid+1,principal:s.f.owner.clone(),access_binding:"local-read".into(),expires_ms:Some(100_000),validity:None,max_session_ms:30_000,owner_connection:None}}).unwrap();
    let q=SessionRequest {request_id:"local-login".into(),expected_revision:s.f.revision(),application:app.into(),application_session:"local-browser".into(),session_generation:1,frontend_expires_ms:50_000};
    let h=s.f.c.issue_local_session(&LocalPeer{uid:peer().uid+1},1,q,clock()).unwrap().1.unwrap();
    let actor=s.f.c.session_actor(&h,app,"local-browser",1,clock()).unwrap();
    s.publish().await;
    let target=json!({"host_ref":"host-a","host_generation":"1","broker_ref":"broker-a","broker_generation":"1"});
    let request=climax_host_channel::online::ActionRequest {file:None,schema:"climax.host-action-request/1".into(),request_id:"local-inventory".into(),action:"inventory.read".into(),resource:resource.clone(),target:target.clone(),change:None};
    let signed=s.f.c.authorize_host_action(&actor,request.clone(),clock()).unwrap();
    assert_eq!(s.b.host_action_online(s.rev(),&request,&signed,None,s.time()).unwrap()["target"],target);
    assert!(s.f.c.execution_context(&actor,&resource,&target,&s.request["bounds"],clock()).is_err());
    let mut wrong=request.clone();wrong.resource["include_descendants"]=json!(true);assert!(s.f.c.authorize_host_action(&actor,wrong,clock()).is_err());
    s.f.act(Mutation::RevokeLocalApplication {admission:"local-app".into()}).unwrap();s.publish().await;
    assert!(s.f.c.authorize_host_action(&actor,request.clone(),clock()).is_err());
    assert!(s.b.host_action_online(s.rev(),&request,&signed,None,s.time()).is_err());
}

#[tokio::test]
async fn cached_session_inventory_admission_expires_before_execution_reservation() {
    use climax_host_channel::online::{ACTION_DOMAIN, ActionAuthorization, ActionRequest};

    let mut s = Online::new().await;
    let app = "expiry-inventory";
    let resource = json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
    s.f.act(Mutation::ApplicationGeneration {
        application: app.into(),
        generation: 1,
    })
    .unwrap();
    let mut binding = s.f.binding("expiry-read", &s.f.owner, &["identity.self", "inventory.read"], &[]);
    binding["resource"] = resource.clone();
    s.f.act(Mutation::AssignAccess { binding }).unwrap();
    s.f.act(Mutation::AdmitLocalApplication {
        admission: LocalAdmissionRequest {
            id: "expiry-app".into(),
            application: app.into(),
            application_generation: 1,
            peer_uid: peer().uid + 1,
            principal: s.f.owner.clone(),
            access_binding: "expiry-read".into(),
            expires_ms: Some(100_000),
            validity: None,
            max_session_ms: 30_000,
            owner_connection: None,
        },
    })
    .unwrap();
    let request = SessionRequest {
        request_id: "expiry-login".into(),
        expected_revision: s.f.revision(),
        application: app.into(),
        application_session: "cached-inventory-session".into(),
        session_generation: 1,
        frontend_expires_ms: 50_000,
    };
    let handle = s.f.c.issue_local_session(
        &LocalPeer { uid: peer().uid + 1 }, 1, request, s.clock(),
    ).unwrap().1.unwrap();

    // Reuse the actual credential issued at 10,000, without renewing it. Its
    // remaining 6,000 ms exceeds the carrier's 5,000 ms preflight threshold.
    s.material.now.set(34_000);
    let actor = s.f.c.session_actor(&handle, app, "cached-inventory-session", 1, s.clock()).unwrap();
    s.publish().await;
    let target = json!({"host_ref":"host-a","host_generation":"1","broker_ref":"broker-a","broker_generation":"1"});
    let request = ActionRequest {
            file: None,
        schema: "climax.host-action-request/1".into(),
        request_id: "expiring-inventory".into(),
        action: "inventory.read".into(),
        resource,
        target: target.clone(),
        change: None,
    };
    let signed = s.f.c.authorize_host_action(&actor, request.clone(), s.clock()).unwrap();
    let admission: ActionAuthorization = signed.verify(ACTION_DOMAIN, &s.f.key.public_key()).unwrap();
    assert_eq!(admission.issued_ms, 34_000);
    assert_eq!(admission.actor["credential_expires_ms"], 40_000);
    assert_eq!(admission.expires_ms, 40_000);
    assert_eq!(admission.expires_ms - admission.issued_ms, 6_000);

    // The same signed admission succeeds immediately before its session cap.
    // This control excludes signature, selected-policy, scope and grant errors.
    s.material.now.set(39_999);
    assert_eq!(s.b.host_action_online(s.rev(), &request, &signed, None, s.time()).unwrap()["target"], target);
    let before = s.b.store().snapshot().unwrap();
    assert!(before.operations().is_empty());
    assert!(before.claims().is_empty());

    // No command construction or Execute admission is invoked by this fixture.
    // Only the native inventory boundary is exercised, still well inside the
    // nominal issued+30,000 admission window. Expiry must remain fail closed.
    s.material.now.set(40_001);
    assert!(s.material.now.get() < admission.issued_ms + 30_000);
    assert_eq!(s.b.host_action_online(s.rev(), &request, &signed, None, s.time()), Err("expired"));
    assert_eq!(s.b.store().snapshot().unwrap(), before);
    assert_eq!(s.material.counter.get(), 0, "inventory must not resolve an execution plan");
}

#[tokio::test]
async fn owner_connection_uses_existing_signed_execution_and_requires_entitlement() {
    for (version, wrong_scope) in [("climax.owner-connection/1",false), ("climax.owner-connection/3",false), ("climax.owner-connection/3",true)] {
    let mut s=Online::new().await;
    s.f.act(Mutation::ApplicationGeneration{application:"personal".into(),generation:1}).unwrap();
    let mut binding=s.f.binding("personal",&s.f.owner,&["identity.self","execution.submit"],&[]);
    binding["resource"]=s.f.c.store.state.access["execution"]["resource"].clone();
    binding["entitlement_ids"]=json!(["entitlement-a"]);
    if version == "climax.owner-connection/3" {binding["actions"]=json!(["identity.self"]);binding["entitlement_ids"]=json!([]);}
    if wrong_scope {binding["resource"]=json!({"kind":"host","host_ref":"another-host","host_generation":"1","include_descendants":true});}
    s.f.act(Mutation::AssignAccess{binding}).unwrap();
    let connection=OwnerConnection{provider:None,connection_id:None,generation:None,schema:version.into(),tunnel_id:"tunnel_fixture".into(),app_id:"personal".into(),boundary_ref:"stdio".into(),context_digest:"a".repeat(64)};
    s.f.act(Mutation::AdmitLocalApplication{admission:LocalAdmissionRequest{id:"owner-app".into(),application:"personal".into(),application_generation:1,peer_uid:peer().uid+1,
        principal:s.f.owner.clone(),access_binding:"personal".into(),expires_ms:Some(100_000),validity:None,max_session_ms:30_000,owner_connection:Some(connection.clone())}}).unwrap();
    let request=SessionRequest{request_id:"owner-login".into(),expected_revision:s.f.revision(),application:"personal".into(),application_session:"owner-presentation".into(),session_generation:1,frontend_expires_ms:50_000};
    let h=s.f.c.issue_connection_session(&LocalPeer{uid:peer().uid+1},1,request,Some(&connection),clock()).unwrap().1.unwrap();
    let actor=s.f.c.session_actor(&h,"personal","owner-presentation",1,clock()).unwrap();
    s.publish().await;s.refresh_request();
    let request=n::Record::from_value(s.request.clone(),"public-request").unwrap();
    if wrong_scope {assert!(s.f.c.authorize_execution(&actor,&request,None,None,clock()).is_err());continue;}
    let evidence=s.f.c.authorize_execution(&actor,&request,None,None,clock()).unwrap();
    let owner=s.admit(&evidence);
    assert_eq!(owner["broker_ref"],"broker-a");
    s.f.act(Mutation::RevokeEntitlement{entitlement:"entitlement-a".into()}).unwrap();
    s.publish().await;s.refresh_request();
    let request=n::Record::from_value(s.request.clone(),"public-request").unwrap();
    assert!(s.f.c.authorize_execution(&actor,&request,None,None,clock()).is_err());
}
}

#[tokio::test]
async fn same_family_session_renewal_preserves_issued_cancel_on_revoke_work() {
    let (mut s, certificates) = Online::setup_with_format("restricted", 10_000, true).await;
    s.f = s.f.admitted();
    s.f.act(Mutation::EnableSessionContinuity).unwrap();
    let app = "renewal-owner";
    s.f.act(Mutation::ApplicationGeneration {
        application: app.into(),
        generation: 1,
    })
    .unwrap();
    let mut binding = s.f.binding("renewal-owner", &s.f.owner, &["identity.self"], &[]);
    binding["resource"] = s.f.c.store.state.access["execution"]["resource"].clone();
    s.f.act(Mutation::AssignAccess { binding }).unwrap();
    let connection = OwnerConnection {
        provider: None,
        connection_id: None,
        generation: None,
        schema: "climax.owner-connection/3".into(),
        tunnel_id: "tunnel_fixture".into(),
        app_id: app.into(),
        boundary_ref: "stdio".into(),
        context_digest: "a".repeat(64),
    };
    s.f.act(Mutation::AdmitLocalApplication {
        admission: LocalAdmissionRequest {
            id: "renewal-owner-app".into(),
            application: app.into(),
            application_generation: 1,
            peer_uid: peer().uid + 1,
            principal: s.f.owner.clone(),
            access_binding: "renewal-owner".into(),
            expires_ms: Some(100_000),
            validity: None,
            max_session_ms: 30_000,
            owner_connection: Some(connection.clone()),
        },
    })
    .unwrap();
    let request = SessionRequest {
        request_id: "renewal-login-1".into(),
        expected_revision: s.f.revision(),
        application: app.into(),
        application_session: "same-owner-session".into(),
        session_generation: 1,
        frontend_expires_ms: 60_000,
    };
    let handle = s.f.c.issue_connection_session(
        &LocalPeer { uid: peer().uid + 1 }, 1, request, Some(&connection), s.clock(),
    ).unwrap().1.unwrap();
    let actor = s.f.c.session_actor(&handle, app, "same-owner-session", 1, s.clock()).unwrap();
    s.publish().await;
    s.refresh_request();
    let request = n::Record::from_value(s.request.clone(), "public-request").unwrap();
    let evidence = s.f.c.authorize_execution(&actor, &request, None, None, s.clock()).unwrap();
    let owner = s.admit(&evidence);
    s.b.issue_online(s.rev(), &owner, "renewal-attempt", "renewal-nonce", 20_000, &s.material, s.time()).unwrap();
    let operation_id = owner["operation_id"].as_str().unwrap();
    let original = s.b.store().snapshot().unwrap().operations()[operation_id].clone();
    let original_actor = &original.plan().value()["authority"]["actor"];
    assert_eq!(original.plan().value()["created_ms"], 10_000);
    assert_eq!(original.plan().value()["bounds"]["interruption"], "cancel_on_revoke");
    assert_eq!(original.attempts().len(), 1);
    assert!(original.attempts()[0].receipt().is_none());
    assert!(!original.terminal());
    assert!(!original.cancel_requested());
    // Execution authority does not imply metadata read. Prove the ordinary
    // current-caller denial, then prepare only this operation's own read scope
    // before the policy snapshot and the renewal under test.
    let read = recovery_request(&s, &owner, "status", "renewal-read-not-granted");
    let reader = s.f.c.local_actor(&peer()).unwrap();
    let history = s.b.operation_context(&owner, &s.host_key, s.time()).unwrap();
    assert_eq!(s.f.c.authorize_operation(&reader, &read, &history, s.clock()).unwrap_err(),
        "permission_denied", "fixture: execution does not grant operation metadata read");
    let mut recovery = s.f.binding("renewal-recovery-read", &s.f.owner, &["operation.read"], &[]);
    recovery["resource"] = json!({"kind":"operation","owner":owner.clone()});
    recovery["initiator"] = json!("self");
    s.f.act(Mutation::AssignAccess { binding: recovery }).unwrap();
    s.publish().await;
    let original_policy = s.view()["selected"]["policy"].clone();

    // Rotate only this session family, while both the old credential and its
    // issued T1 are still unexpired. No grant, principal or entitlement changes.
    s.material.now.set(11_000);
    let request = SessionRequest {
        request_id: "renewal-login-2".into(),
        expected_revision: s.f.revision(),
        application: app.into(),
        application_session: "same-owner-session".into(),
        session_generation: 2,
        frontend_expires_ms: 60_000,
    };
    let renewed_handle = s.f.c.issue_connection_session(
        &LocalPeer { uid: peer().uid + 1 }, 1, request, Some(&connection), s.clock(),
    ).unwrap().1.unwrap();
    let renewed = s.f.c.session_actor(&renewed_handle, app, "same-owner-session", 2, s.clock()).unwrap();
    let renewed_actor = s.f.c.online_actor(&renewed, s.clock()).unwrap();
    assert_eq!(original_actor["credential_expires_ms"], 40_000);
    assert_eq!(renewed_actor["credential_expires_ms"], 41_000);
    assert_eq!(renewed_actor["subject"], original_actor["subject"]);
    assert_eq!(renewed_actor["application"]["generation"], "2");
    let publication = recovery_view(&mut s).await;
    let policy = publication.policy.as_ref().unwrap();
    for field in ["members", "links", "profiles", "access", "entitlements", "local_credential_generation"] {
        assert_eq!(policy[field], original_policy[field], "renewal changed {field}");
    }
    let old_reference = original_actor["application"]["session_ref"].as_str().unwrap();
    let new_reference = renewed_actor["application"]["session_ref"].as_str().unwrap();
    assert_ne!(old_reference, new_reference);
    assert!(policy["credentials"].get(old_reference).is_none());
    assert_eq!(policy["credentials"][new_reference], renewed_actor);
    let floor = s.f.c.floor();
    assert_eq!(s.f.c.manage(&actor,"rotated-logout",s.f.revision(),
        Mutation::RevokeSession { verifier: handle.verifier("session", &s.f.c.store.state.installation.authority_id) },
        s.clock()).unwrap_err(), "authentication");
    assert_eq!(s.f.c.floor(),floor,"a rotated credential cannot create a successful logout receipt");
    let evaluator = az::Policy::new(policy.clone()).unwrap();
    // The real evaluator denies the omitted original credential even at the
    // original plan time. A renewed credential still has the same execution right.
    assert_eq!(evaluator.actor(original_actor, time()), Err("authentication"));
    assert_eq!(evaluator.actor_evaluation(original_actor,time()), Err(az::ActorRejection::MissingPublishedCredential));
    // Pure negative classifier input, never published or admitted: a present
    // mismatched row and a malformed actor cannot acquire the absence token.
    let mut present = policy.clone();let mut mismatched = original_actor.clone();
    mismatched["profile"]["generation"] = json!("999");
    present["credentials"][old_reference] = mismatched;
    let present = az::Policy::new(present).unwrap();
    assert_eq!(present.actor_evaluation(original_actor,time()), Err(az::ActorRejection::Rejected("authentication")));
    assert!(present.missing_published_credential(original_actor,time()).is_err());
    let mut malformed = original_actor.clone();malformed.as_object_mut().unwrap().remove("subject");
    assert!(!matches!(evaluator.actor_evaluation(&malformed,time()), Err(az::ActorRejection::MissingPublishedCredential)));
    let entitlement = &original.plan().value()["authority"]["entitlement"];
    let decision = evaluator.authorize(az::Input {
        actor: &renewed_actor,
        action: "execution.submit",
        resource: &entitlement["resource"],
        history: None,
        execution: Some(az::Execution {
            target: &entitlement["target"],
            bounds: &original.plan().value()["bounds"],
        }),
        time: s.time(),
    }).unwrap();
    assert_eq!(decision.entitlement.as_ref(), Some(entitlement));
    assert_eq!(&s.b.store().snapshot().unwrap().operations()[operation_id], &original);

    let query = s.b.retained_session_query(&publication, s.host.peer(), s.time(), 16_000).unwrap().unwrap();
    let answer = s.f.c.resolve_retained_sessions(s.server.peer(), "host-a", &query, s.clock()).unwrap();
    let mut wrong_nonce = query.clone(); wrong_nonce.nonce = "f".repeat(64);
    let before = s.b.store().snapshot().unwrap();
    assert_eq!(s.b.apply_native_policy_with_resolution(s.rev(), &publication, None, s.host.peer(),
        &s.host_key, s.time(), Some((&wrong_nonce,&answer))).unwrap_err(), "stale_policy");
    assert_eq!(s.b.store().snapshot().unwrap(), before, "invalid continuation cannot mutate history");
    // Recovery previews consume the same fact while retaining ordinary current
    // caller authorization and leaving durable dispatch selection unchanged.
    let control = recovery_request(&s, &owner, "status", "renewal-status");
    let control_evidence = recovery_evidence(&mut s, &owner, &control);
    let selected = s.view()["selected"].clone();
    let query = s.b.retained_session_query(&publication, s.host.peer(), s.time(), 16_000).unwrap().unwrap();
    let answer = s.f.c.resolve_retained_sessions(s.server.peer(), "host-a", &query, s.clock()).unwrap();
    s.b.control_recovery_online_with_resolution(s.rev(), &control, &control_evidence, &publication, None,
        s.host.peer(), &s.host_key, s.time(), Some((&query,&answer))).unwrap();
    assert_eq!(s.view()["selected"], selected, "a recovery preview cannot acknowledge durable dispatch selection");
    assert!(!s.b.store().snapshot().unwrap().operations()[operation_id].cancel_requested());
    let query = s.b.retained_session_query(&publication, s.host.peer(), s.time(), 16_000).unwrap().unwrap();
    let answer = s.f.c.resolve_retained_sessions(s.server.peer(), "host-a", &query, s.clock()).unwrap();
    s.b.apply_native_policy_with_resolution(s.rev(), &publication, None, s.host.peer(), &s.host_key,
        s.time(), Some((&query,&answer))).unwrap();
    let after = s.b.store().snapshot().unwrap();
    let retained = &after.operations()[operation_id];
    assert_eq!(retained.plan(), original.plan());
    assert_eq!(retained.attempts(), original.attempts());
    assert!(!retained.terminal());
    // Desired contract; expected to FAIL on 7ce at this exact policy-application
    // boundary. This is issued, nonterminal work, not proof of a running process.
    assert!(!retained.cancel_requested(), "same-family renewal cancelled retained work despite unchanged execution authority");
    let before = s.b.store().snapshot().unwrap();
    assert_eq!(s.b.apply_native_policy(s.rev(),&publication,None,s.host.peer(),&s.host_key,s.time()).unwrap_err(),
        "session_continuity_required", "an adopted owner cannot silently fall back to a legacy application");
    assert_eq!(s.b.store().snapshot().unwrap(),before);

    // Exact individual revoke: revoking only the successor does not revoke the
    // predecessor's independently admitted work. Receipts are real owner writes.
    let authority = s.f.c.store.state.installation.authority_id.clone();
    s.f.act_at(Mutation::RevokeSession { verifier: renewed_handle.verifier("session", &authority) }, s.clock()).unwrap();
    idle_growth::continuity_application(&mut s, &certificates, 11_000).await;
    assert!(!s.b.store().snapshot().unwrap().operations()[operation_id].cancel_requested());

    // Current admission remains finite even though the old credential interval
    // is evaluated at immutable plan time. Idle expiry changes the protected
    // floor here without manufacturing a new policy identity.
    s.material.now.set(99_000);
    let policy_revision = s.f.revision();let floor = s.f.c.floor();
    s.f.c.process_idle_expiry(s.clock()).unwrap();
    assert_eq!(s.f.revision(),policy_revision);assert!(s.f.c.floor().sequence > floor.sequence);
    let publication = recovery_view(&mut s).await;
    let query = s.b.retained_session_query(&publication,s.host.peer(),s.time(),104_000).unwrap().unwrap();
    let signed = s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()).unwrap();
    let answer: climax_host_channel::continuity::Answer = signed.verify(climax_host_channel::continuity::DOMAIN,&s.f.key.public_key()).unwrap();
    assert_eq!(answer.expires_ms,100_000,"current finite admission caps the fact, not the old 40,000 credential expiry");
    assert!(matches!(answer.outcomes.get(old_reference),Some(climax_host_channel::continuity::Outcome::Renewed{issued_ms:10_000,expires_ms:40_000})));
    let before = s.b.store().snapshot().unwrap();
    assert_eq!(s.b.apply_native_policy_with_resolution(s.rev(),&publication,None,s.host.peer(),&s.host_key,
        az::Time{now_ms:100_000,skew_ms:0},Some((&query,&signed))).unwrap_err(),"expired");
    assert_eq!(s.b.store().snapshot().unwrap(),before,"delayed adoption cannot revive an expired admission");

    // The old verifier can still be explicitly revoked after rotation. This
    // receipt is later than the issuance receipt and must be found by the scan.
    s.f.act_at(Mutation::RevokeSession { verifier: handle.verifier("session", &authority) }, s.clock()).unwrap();
    let publication = recovery_view(&mut s).await;
    let query = s.b.retained_session_query(&publication, s.host.peer(), s.time(), 104_000).unwrap().unwrap();
    let answer = s.f.c.resolve_retained_sessions(s.server.peer(), "host-a", &query, s.clock()).unwrap();
    s.b.apply_native_policy_with_resolution(s.rev(), &publication, None, s.host.peer(), &s.host_key,
        s.time(), Some((&query,&answer))).unwrap();
    assert!(s.b.store().snapshot().unwrap().operations()[operation_id].cancel_requested(),
        "an explicit revoke of the exact old verifier must cancel its work");
    // Negative lifecycle changes still commit without a positive online fact;
    // the feature fence must never obstruct maintenance/revocation delivery.
    s.f.act_at(Mutation::EnterMaintenance { reason: "continuity fixture complete".into() },s.clock()).unwrap();
    let publication = recovery_view(&mut s).await;
    assert!(s.b.retained_session_query(&publication,s.host.peer(),s.time(),104_000).unwrap().is_none());
    s.b.apply_native_policy(s.rev(),&publication,None,s.host.peer(),&s.host_key,s.time()).unwrap();
    assert_eq!(s.view()["selected"]["update"]["maintenance"],true);
}

#[tokio::test]
async fn standing_entitlement_and_host_ceilings_issue_only_finite_execution_and_revoke() {
    let mut s=Online::new().await;
    let mut entitlement=s.f.c.store.state.entitlements["entitlement-a"].contract.clone();
    s.f.act(Mutation::RevokeAccess{binding:"execution".into()}).unwrap();
    s.f.act(Mutation::RevokeEntitlement{entitlement:"entitlement-a".into()}).unwrap();
    entitlement["schema"]=json!("climax.execution-entitlement/2");
    entitlement["id"]=json!("standing-entitlement");
    entitlement.as_object_mut().unwrap().remove("expires_ms");
    entitlement["validity"]=json!({"kind":"until_revoked"});
    entitlement["bounds"]["lifetime"]=json!({"kind":"until_revoked"});
    entitlement["revision"]=json!((s.f.revision()+1).to_string());
    s.f.act(Mutation::CreateEntitlement{entitlement:entitlement.clone()}).unwrap();
    let mut access=s.f.binding("standing-access",&s.f.owner,&["execution.submit"],&[]);
    access["resource"]=entitlement["resource"].clone();access["entitlement_ids"]=json!(["standing-entitlement"]);
    s.f.act(Mutation::AssignAccess{binding:access}).unwrap();
    let mut profiles=s.view()["maximum"].clone();
    for profile in profiles.as_array_mut().unwrap() {
        for key in ["ceiling","workspace_ceiling","run_as_ceiling"] {profile[key]["lifetime"]=json!({"kind":"until_revoked"});}
    }
    s.local(LocalChange::Maximum(profiles));
    // Well beyond the original finite entitlement and every original ceiling.
    s.material.now.set(200000);
    s.request["bounds"]["lifetime"]["deadline_ms"]=json!(210000);
    s.publish().await;s.refresh_request();
    let evidence=s.evidence();
    let key=hash(&s.f.key.public_key());
    let decoded=climax_host_channel::verify_native(&evidence,"online-authorization",&key,&s.f.key.public_key()).unwrap();
    assert!(decoded.value()["validity"]["expires_ms"].as_u64().unwrap()<=230000);
    let owner=s.admit(&evidence);assert_eq!(owner["broker_ref"],"broker-a");
    let actor=s.f.c.local_actor(&peer()).unwrap();
    s.f.c.manage(&actor,"revoke-standing",s.f.revision(),Mutation::RevokeEntitlement{entitlement:"standing-entitlement".into()},s.clock()).unwrap();
    s.publish().await;s.refresh_request();
    let q=n::Record::from_value(s.request.clone(),"public-request").unwrap();
    assert!(s.f.c.authorize_execution(&actor,&q,None,None,s.clock()).is_err());
}


async fn recovery_view(s:&mut Online) -> climax_host_channel::online::Publication {
    let publication=s.f.c.host_publication(s.server.peer(),"host-a",s.clock()).unwrap();
    s.server.send_online(&Message::Policy(publication)).await.unwrap();
    let Message::Policy(publication)=s.host.receive_online().await.unwrap() else {panic!()};
    publication
}
fn recovery_request(s:&Online,owner:&Value,action:&str,id:&str) -> n::Record {
    let mut value=fixture("ingress-control");value["actor"]=s.request["retry"]["principal"].clone();
    value["owner"]=owner.clone();value["action"]=json!(action);value["request_id"]=json!(id);
    n::Record::from_value(value,"ingress-control").unwrap()
}
fn recovery_evidence(s:&mut Online,owner:&Value,request:&n::Record) -> n::Record {
    let actor=s.f.c.local_actor(&peer()).unwrap();
    let context=s.b.operation_context(owner,&s.host_key,s.time()).unwrap();
    s.f.c.authorize_operation(&actor,request,&context,s.clock()).unwrap()
}
fn recover(s:&mut Online,request:&n::Record,evidence:&n::Record,publication:&climax_host_channel::online::Publication)->climax_contracts::Result<Value>{
    s.b.control_recovery_online(s.rev(),request,evidence,publication,None,s.host.peer(),&s.host_key,s.time())
}
fn recovery_policy_without_bookkeeping(value:&Value)->Value {
    let mut value=value.clone();
    for key in ["last_now_ms","results","evidence_owners"] {value.as_object_mut().unwrap().remove(key);}
    value
}

#[tokio::test]
async fn recovery_current_auth_and_unrelated_new_publication_preserve_dispatch_selection() {
    let mut s=Online::new().await;
    let submission=s.evidence();let owner=s.admit(&submission);
    let grant=s.f.binding("recovery",&s.f.owner,&["operation.read","operation.cancel","operation.output.read"],&[]);
    s.f.act(Mutation::AssignAccess{binding:grant}).unwrap();s.publish().await;
    let original=s.b.store().snapshot().unwrap().operations().get(owner["operation_id"].as_str().unwrap()).unwrap().plan().clone();
    let retained=s.b.store().snapshot().unwrap().native_policy().unwrap().clone();
    for (index,action) in ["status","collect","cancel"].into_iter().enumerate() {
        s.material.now.set(10_001+index as u64);
        if index==1 {
            // A fixture clock rollback must still fail without changing policy.
            let before=s.f.c.store.state.clone();
            assert_eq!(s.f.act(Mutation::CreatePrincipal {kind:PrincipalKind::Human,
                display_name:"Stale test time must not create a person".into()}),Err("untrusted_time"));
            assert_eq!(s.f.c.store.state,before);
            let time=s.clock();s.f.user_at("Unrelated new principal",time);
        }
        let request=recovery_request(&s,&owner,action,&format!("recovery-{index}"));
        let evidence=recovery_evidence(&mut s,&owner,&request);
        let publication=recovery_view(&mut s).await;
        let result=recover(&mut s,&request,&evidence,&publication).unwrap();
        assert_eq!(result["owner"],owner);
        let state=s.b.store().snapshot().unwrap();
        assert_eq!(state.operations().get(owner["operation_id"].as_str().unwrap()).unwrap().plan(),&original);
        assert_eq!(recovery_policy_without_bookkeeping(state.native_policy().unwrap()),recovery_policy_without_bookkeeping(&retained));
        assert_eq!(state.operations().len(),1);
    }
    let state=s.b.store().snapshot().unwrap();
    assert!(state.operations().get(owner["operation_id"].as_str().unwrap()).unwrap().cancel_requested());
    assert!(state.operations().get(owner["operation_id"].as_str().unwrap()).unwrap().attempts().is_empty());
    // Recovery evidence may be issued before a new dispatch selection is applied.
    // This must never weaken the existing new-execution acknowledgement fence.
    let actor=s.f.c.local_actor(&peer()).unwrap();
    assert!(s.f.c.authorize_execution(&actor,&n::Record::from_value(s.request.clone(),"public-request").unwrap(),None,None,s.clock()).is_err());
}

#[tokio::test]
async fn recovery_denials_preserve_owner_state_and_issuer_dispatch_fence() {
    let mut s=Online::new().await;
    let submission=s.evidence();let owner=s.admit(&submission);
    let grant=s.f.binding("recovery",&s.f.owner,&["operation.read","operation.cancel"],&[]);
    s.f.act(Mutation::AssignAccess{binding:grant}).unwrap();s.publish().await;
    let request=recovery_request(&s,&owner,"cancel","denial-cancel");
    let evidence=recovery_evidence(&mut s,&owner,&request);
    let publication=recovery_view(&mut s).await;
    let before=s.b.store().snapshot().unwrap();
    for action in ["prepare","start","retry"] {
        let mut forbidden=request.value().clone();forbidden["action"]=json!(action);
        assert!(n::Record::from_value(forbidden,"ingress-control").is_err());
        assert_eq!(s.b.store().snapshot().unwrap(),before);
    }
    let mut wrong=request.value().clone();wrong["owner"]["operation_id"]=json!("unknown-owner");
    assert!(recover(&mut s,&n::Record::from_value(wrong,"ingress-control").unwrap(),&evidence,&publication).is_err());
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    let mut tampered=publication.clone();tampered.channel_binding="0".repeat(64);
    assert!(recover(&mut s,&request,&evidence,&tampered).is_err());
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    // Prove current permission is still valid while testing each target fence.
    let actor=s.f.c.local_actor(&peer()).unwrap();
    let context=s.b.operation_context(&owner,&s.host_key,s.time()).unwrap();
    s.f.c.authorize_operation(&actor,&request,&context,s.clock()).unwrap();
    s.f.c.store.state.hosts.get_mut("host-a").unwrap().revoked=true;
    assert_eq!(s.f.c.authorize_operation(&actor,&request,&context,s.clock()).unwrap_err(),"unready");
    s.f.c.store.state.hosts.get_mut("host-a").unwrap().revoked=false;
    let generation=s.f.c.store.state.hosts["host-a"].accepted_generation;
    s.f.c.store.state.hosts.get_mut("host-a").unwrap().accepted_generation=Some(99);
    assert_eq!(s.f.c.authorize_operation(&actor,&request,&context,s.clock()).unwrap_err(),"unready");
    s.f.c.store.state.hosts.get_mut("host-a").unwrap().accepted_generation=generation;
    s.f.c.authorize_operation(&actor,&request,&context,s.clock()).unwrap();
    // Revoked current recovery permission cannot reuse a previously signed result.
    s.f.act(Mutation::RevokeAccess{binding:"recovery".into()}).unwrap();
    let newer=recovery_view(&mut s).await;
    assert!(recover(&mut s,&request,&evidence,&newer).is_err());
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    assert!(s.f.c.authorize_operation(&actor,&request,&context,s.clock()).is_err());
    assert_eq!(s.b.store().snapshot().unwrap(),before);
}

#[tokio::test]
async fn recovery_cancel_replay_renews_auth_without_repeating_operation_effect() {
    let mut s=Online::new().await;
    let submission=s.evidence();let owner=s.admit(&submission);
    let grant=s.f.binding("recovery-replay",&s.f.owner,&["operation.read","operation.cancel"],&[]);
    s.f.act(Mutation::AssignAccess{binding:grant}).unwrap();s.publish().await;
    let request=recovery_request(&s,&owner,"cancel","exact-cancel-replay");
    let mut results=Vec::new();let mut evidence_ids=std::collections::BTreeSet::new();
    let retained=s.b.store().snapshot().unwrap().native_policy().unwrap().clone();
    let mut first_operation=None;
    for index in 0..3 {
        s.material.now.set(10_001+index);
        if index==2 {
            let time=s.clock();s.f.user_at("Unrelated publication between cancel retries",time);
        }
        let evidence=recovery_evidence(&mut s,&owner,&request);
        let decoded=climax_host_channel::verify_native(&evidence,"online-authorization",&hash(&s.f.key.public_key()),&s.f.key.public_key()).unwrap();
        let evidence_id=decoded.value()["id"].as_str().unwrap().to_owned();assert!(evidence_ids.insert(evidence_id.clone()));
        let publication=recovery_view(&mut s).await;
        results.push(recover(&mut s,&request,&evidence,&publication).unwrap());
        let state=s.b.store().snapshot().unwrap();
        assert_eq!(state.native_policy().unwrap()["evidence_owners"][&evidence_id],owner);
        assert_eq!(recovery_policy_without_bookkeeping(state.native_policy().unwrap()),recovery_policy_without_bookkeeping(&retained));
        let operation=state.operations().get(owner["operation_id"].as_str().unwrap()).unwrap().clone();
        if let Some(first)=&first_operation{assert_eq!(&operation,first);}else{first_operation=Some(operation);}
        assert_eq!(state.operations().len(),1);
    }
    assert!(results.iter().all(|result|result==&results[0]));
    let before=s.b.store().snapshot().unwrap();
    let mut conflicting=request.value().clone();conflicting["cursor"]=json!(1);
    let conflicting=n::Record::from_value(conflicting,"ingress-control").unwrap();
    let evidence=recovery_evidence(&mut s,&owner,&conflicting);let publication=recovery_view(&mut s).await;
    assert_eq!(recover(&mut s,&conflicting,&evidence,&publication).unwrap_err(),"retry_conflict");
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    let mut wrong=request.value().clone();wrong["owner"]["operation_id"]=json!("wrong-owner");
    assert!(recover(&mut s,&n::Record::from_value(wrong,"ingress-control").unwrap(),&evidence,&publication).is_err());
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    let time=s.clock();s.f.act_at(Mutation::RevokeAccess{binding:"recovery-replay".into()},time).unwrap();
    let publication=recovery_view(&mut s).await;
    assert!(recover(&mut s,&request,&evidence,&publication).is_err());
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    let actor=s.f.c.local_actor(&peer()).unwrap();let context=s.b.operation_context(&owner,&s.host_key,s.time()).unwrap();
    assert!(s.f.c.authorize_operation(&actor,&request,&context,s.clock()).is_err());
}


#[tokio::test]
async fn retry_owner_query_reads_existing_union_with_current_operation_permission_only() {
    use climax_host_channel::retry_owner::{Query,Context,CONTEXT_DOMAIN};
    let mut s=Online::new().await;
    s.request["retry"]["namespace"]=json!("configured-command");
    let actor=s.f.c.local_actor(&peer()).unwrap();
    let query:Query=serde_json::from_value(json!({"schema":"climax.retry-owner-query/1","request_id":"find-original",
        "target":s.view()["trust"]["target"],"selector":{"scope":s.request["retry"]["scope"],"namespace":"configured-command","key":s.request["retry"]["key"]},
        "expected_subject":null})).unwrap();
    let admission=s.f.c.authorize_retry_query(&actor,&query,clock()).unwrap();
    let before=s.b.store().snapshot().unwrap();
    assert_eq!(s.b.retry_owner_context(&query,&admission,&s.host_key,time()).unwrap(),json!({"state":"unconfirmed","owner":null}));
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    let e=s.evidence();let owner=s.admit(&e);
    let before=s.b.store().snapshot().unwrap();
    assert_eq!(s.b.retry_owner_context(&query,&admission,&s.host_key,time()).unwrap(),
        json!({"state":"unconfirmed","owner":null}),"Execute alone must not reveal existence");
    assert_eq!(s.b.store().snapshot().unwrap(),before);
    let binding=s.f.binding("retry-metadata",&s.f.owner,&["operation.read"],&[]);
    s.f.act(Mutation::AssignAccess{binding}).unwrap();s.publish().await;
    let admission=s.f.c.authorize_retry_query(&actor,&query,clock()).unwrap();
    let before=s.b.store().snapshot().unwrap();
    for _ in 0..2 {
        let publication=s.f.c.host_publication(s.server.peer(),"host-a",clock()).unwrap();
        let result=s.b.retry_owner_recovery(&query,&admission,&publication,None,s.host.peer(),&s.host_key,time()).unwrap();
        assert_eq!(result["state"],"existing");
        let signed:climax_host_channel::Signed=serde_json::from_value(result["context"].clone()).unwrap();
        let context:Context=signed.verify(CONTEXT_DOMAIN,&s.host_key.public_key()).unwrap();
        assert_eq!(context.owner,owner);assert_eq!(context.query_digest,query.digest().unwrap());
        assert_eq!(json!(context.original_request_fingerprint),before.claims().values().next().unwrap().value()["request_fingerprint"]);
        let authorized=s.f.c.authorize_retry_owner(&actor,&query,&signed,clock()).unwrap();
        assert_eq!(authorized["request"]["action"],"status");assert_eq!(authorized["request"]["owner"],owner);
        assert_eq!(s.b.store().snapshot().unwrap(),before,"lookup cannot write native state");
        // The authority must reject a valid host signature for another subject,
        // selector, target, or original-history owner.
        for kind in ["subject","selector","history"] {
            let mut changed=context.clone();
            if kind=="subject" {changed.subject["principal_id"]=json!("cccccccccccccccccccccccccccccccc");}
            if kind=="selector" {changed.selector.key="other".into();}
            if kind=="history" {
                let mut h:Value=changed.history.verify(climax_host_channel::online::HISTORY_DOMAIN,&s.host_key.public_key()).unwrap();
                h["owner"]["operation_id"]=json!("other");
                changed.history=s.host_key.sign(climax_host_channel::online::HISTORY_DOMAIN,&h).unwrap();
            }
            let altered=s.host_key.sign(CONTEXT_DOMAIN,&changed).unwrap();
            assert!(s.f.c.authorize_retry_owner(&actor,&query,&altered,clock()).is_err());
        }
    }
    let mut changed=query.clone();changed.expected_subject=s.request["retry"]["principal"].clone();
    changed.expected_subject["principal_id"]=json!("cccccccccccccccccccccccccccccccc");
    assert_eq!(s.f.c.authorize_retry_query(&actor,&changed,clock()).unwrap_err(),"scope_changed");
    let mut changed=query.clone();changed.target["host_generation"]=json!("99");
    assert!(s.f.c.authorize_retry_query(&actor,&changed,clock()).is_err());
    let wrong_domain=s.f.key.sign(climax_host_channel::online::HISTORY_DOMAIN,&json!({})).unwrap();
    assert!(s.b.retry_owner_context(&query,&wrong_domain,&s.host_key,time()).is_err());
    s.f.act(Mutation::RevokeAccess{binding:"retry-metadata".into()}).unwrap();s.publish().await;
    let before=s.b.store().snapshot().unwrap();
    let mut absent=query.clone();absent.selector.key="absent-after-revocation".into();
    let publication=s.f.c.host_publication(s.server.peer(),"host-a",clock()).unwrap();
    for query in [&query,&absent] {
        let admission=s.f.c.authorize_retry_query(&actor,query,clock()).unwrap();
        let expected=json!({"state":"unconfirmed","owner":null});
        assert_eq!(s.b.retry_owner_context(query,&admission,&s.host_key,time()).unwrap(),expected);
        assert_eq!(s.b.retry_owner_recovery(query,&admission,&publication,None,s.host.peer(),&s.host_key,time()).unwrap(),expected);
        assert!(s.b.retry_owner_context(query,&wrong_domain,&s.host_key,time()).is_err(),"invalid authentication must remain an error");
        let mut wrong=query.clone();wrong.target["host_generation"]=json!("99");
        assert!(s.b.retry_owner_context(&wrong,&admission,&s.host_key,time()).is_err(),"target mismatch must remain an error");
        assert_eq!(s.b.store().snapshot().unwrap(),before,"denied discovery cannot write or reserve");
    }
    assert_eq!(before.operations().len(),1);
}

#[tokio::test]
async fn native_inspection_requires_current_action_specific_read_authorization() {
    let mut s=Online::new().await;let submission=s.evidence();let owner=s.admit(&submission);
    let read=s.f.binding("native-summary",&s.f.owner,&["operation.read"],&[]);
    s.f.act(Mutation::AssignAccess{binding:read}).unwrap();s.publish().await;
    let request=recovery_request(&s,&owner,"status","native-summary");
    let evidence=recovery_evidence(&mut s,&owner,&request);
    s.b.control_online(s.rev(),&request,&evidence,s.time()).unwrap();
    let before=s.b.store().snapshot().unwrap();
    let op=before.operations().get(owner["operation_id"].as_str().unwrap()).unwrap();
    assert_eq!(op.plan().value()["owner"],owner);
    let observed=climax_broker::native_inspection::observation(op,request.value(),None).unwrap();
    assert_eq!(observed["inspection"]["view"],"summary");
    assert_eq!(observed["inspection"]["output"],Value::Null);
    assert!(observed["inspection"].get("commands").is_none());
    assert_eq!(observed["settlement"]["state"],"not_proven");
    assert_eq!(before,s.b.store().snapshot().unwrap());
    let collect=recovery_request(&s,&owner,"collect","native-collect");
    let actor=s.f.c.local_actor(&peer()).unwrap();
    let history=s.b.operation_context(&owner,&s.host_key,s.time()).unwrap();
    assert!(s.f.c.authorize_operation(&actor,&collect,&history,s.clock()).is_err(),"read does not grant output");
    let output=s.f.binding("native-output",&s.f.owner,&["operation.output.read"],&[]);
    s.f.act(Mutation::AssignAccess{binding:output}).unwrap();s.publish().await;
    let evidence=recovery_evidence(&mut s,&owner,&collect);
    s.b.control_online(s.rev(),&collect,&evidence,s.time()).unwrap();
    s.f.act(Mutation::RevokeAccess{binding:"native-output".into()}).unwrap();s.publish().await;
    assert!(s.b.control_online(s.rev(),&collect,&evidence,s.time()).is_err(),"current output revocation fences disclosure");
    s.f.act(Mutation::RevokeAccess{binding:"native-summary".into()}).unwrap();s.publish().await;
    let history=s.b.operation_context(&owner,&s.host_key,s.time()).unwrap();
    assert!(s.f.c.authorize_operation(&actor,&request,&history,s.clock()).is_err());
}

#[path = "idle_growth_tests.rs"]
mod idle_growth;
#[path = "continuity_authority_negative_tests.rs"]
mod continuity_authority_negative;
#[path = "prospective_coexistence_tests.rs"]
mod prospective_coexistence;

#[path = "provider_handoff_tests.rs"]
mod provider_handoff_tests;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn directory_signed_cas_and_original_recovery() {
    use climax_host_channel::online::{ActionRequest, FileAction};
    let mut s = Online::setup("directory", 10_000).await;
    s.f = s.f.admitted();
    let actor = s.f.c.local_actor(&peer()).unwrap();
    let ordinary = s.f.c.online_actor(&actor, s.clock()).unwrap();
    assert!(!climax_contracts::native::has_file_actions(&ordinary));
    let root = s.f.root.join("protected-files");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let enrollment = json!({"schema":"climax.packaged-native-host/2",
        "identity":s.material.identity, "workspace":root});
    let resource = s.f.c.store.state.access["execution"]["resource"].clone();
    let target = s.view()["trust"]["target"].clone();
    let request = |id:&str,file:FileAction| ActionRequest {
        schema:"climax.host-action-request/1".into(), request_id:id.into(),
        action:file.action().into(), resource:resource.clone(), target:target.clone(), file:Some(file), change:None,
    };
    let name = "a.txt".to_string();
    let create = request("create-file",FileAction::Create{name:name.clone(),digest:raw_digest(b"one")});
    let read = request("read-file",FileAction::Read{name:name.clone()});
    assert!(s.f.c.authorize_host_action(&actor,create.clone(),s.clock()).is_err());
    for invalid in ["../escape", "/etc/passwd", ".", "a/b", "x\0y", ".pending"] {
        assert!(request("bad",FileAction::Read{name:invalid.into()}).validate().is_err());
    }
    // Issue a dedicated credential under the predecessor gates before
    // allowing the paired capability. It cannot inherit later permissions.
    let legacy: Vec<_> = AUTHORITY_CAPABILITIES.iter().copied().filter(|c| *c!="managed-files/1").collect();
    s.f = s.f.reopen_with_writes(Some(&legacy));
    let application="directory-app".to_owned();
    s.f.act(Mutation::ApplicationGeneration{application:application.clone(),generation:1}).unwrap();
    let login=s.f.binding("directory-login",&s.f.owner,&["identity.self"],&[]);
    s.f.act(Mutation::AssignAccess{binding:login}).unwrap();
    let connection=OwnerConnection{provider:None,connection_id:None,generation:None,
        schema:"climax.owner-connection/3".into(),tunnel_id:"tunnel_directory".into(),
        app_id:application.clone(),boundary_ref:"directory-pipe".into(),context_digest:"a".repeat(64)};
    let remote=LocalPeer{uid:peer().uid+1};
    let admission=LocalAdmissionRequest{id:"directory-admission".into(),application:application.clone(),
        application_generation:1,peer_uid:remote.uid,principal:s.f.owner.clone(),access_binding:"directory-login".into(),
        expires_ms:Some(100_000),validity:None,max_session_ms:30_000,owner_connection:Some(connection.clone())};
    s.f.act(Mutation::AdmitLocalApplication{admission}).unwrap();
    let issue=|s:&mut Online,label:&str| {
        let q=SessionRequest{request_id:format!("issue-{label}"),expected_revision:s.f.revision(),
            application:application.clone(),application_session:label.into(),session_generation:1,frontend_expires_ms:90_000};
        let key=s.f.c.issue_connection_session(&remote,1,q,Some(&connection),s.clock()).unwrap().1.unwrap();
        s.f.c.session_actor(&key,&application,label,1,s.clock()).unwrap()
    };
    let old_session=issue(&mut s,"before");
    assert!(!climax_contracts::native::has_file_actions(&s.f.c.online_actor(&old_session,s.clock()).unwrap()));
    s.f=s.f.reopen_with_writes(Some(AUTHORITY_CAPABILITIES));
    let mut binding = s.f.binding("writer",&s.f.owner,&["files.write"],&[]);
    binding["resource"]=resource.clone();
    s.f.act(Mutation::AssignAccess { binding }).unwrap();
    let fresh_session=issue(&mut s,"after");
    s.publish().await;
    assert!(s.f.c.authorize_host_action(&old_session,create.clone(),s.clock()).is_err());
    assert!(s.f.c.authorize_host_action(&actor,read.clone(),s.clock()).is_err());
    let signed = s.f.c.authorize_host_action(&actor,create.clone(),s.clock()).unwrap();
    assert!(s.b.file_online(s.rev(),&create,&signed,&json!(hex(b"two")),&enrollment,s.time()).is_err());
    assert!(!root.join(".climax-files").exists());
    let write = |s:&mut Online,q:&ActionRequest,data:&[u8]| {
        let signed = s.f.c.authorize_host_action(&actor,q.clone(),s.clock()).unwrap();
        s.b.file_online(s.rev(),q,&signed,&json!(hex(data)),&enrollment,s.time())
    };
    let signed = s.f.c.authorize_host_action(&fresh_session,create.clone(),s.clock()).unwrap();
    let first = s.b.file_online(s.rev(),&create,&signed,&json!(hex(b"one")),&enrollment,s.time()).unwrap();
    let ordinary = s.f.c.online_actor(&actor, s.clock()).unwrap();
    assert!(!climax_contracts::native::has_file_actions(&ordinary));
    let version=first["version"].as_str().unwrap().to_owned();
    let replace=|id:&str,bytes:&[u8]| request(id,FileAction::Replace{name:name.clone(),
        expected:version.clone(),digest:raw_digest(bytes)});
    let second=write(&mut s,&replace("replace-a",b"two"),b"two").unwrap();
    assert_eq!(write(&mut s,&replace("replace-b",b"three"),b"three"),Err("file_conflict"));
    assert_eq!(write(&mut s,&replace("replace-a",b"three"),b"three"),Err("retry_conflict"));
    let component=climax_contracts::schema::Record::from_value(s.material.components["broker"].clone(),"component").unwrap();
    drop(s.b);
    s.b=Broker::new(climax_broker::production::Durable::open(&s.f.root,&component,false).unwrap());
    assert_eq!(write(&mut s,&create,b"one").unwrap(),first);
    let mut binding=s.f.binding("reader",&s.f.owner,&["files.read"],&[]);
    binding["resource"]=resource.clone();
    s.f.act(Mutation::AssignAccess{binding}).unwrap();
    s.publish().await;
    let signed=s.f.c.authorize_host_action(&actor,read.clone(),s.clock()).unwrap();
    let observed=s.b.file_online(s.rev(),&read,&signed,&Value::Null,&enrollment,s.time()).unwrap();
    assert_eq!(observed["version"],second["version"]);
    assert_eq!(observed["content_hex"],hex(b"two"));
    let query = |s:&mut Online,q:&ActionRequest| {
        let signed = s.f.c.authorize_host_action(&actor,q.clone(),s.clock()).unwrap();
        s.b.file_online(s.rev(),q,&signed,&Value::Null,&enrollment,s.time())
    };
    let status=request("lookup",FileAction::Status{original:"create-file".into()});
    assert_eq!(query(&mut s,&status).unwrap(),first);
    let list=request("list",FileAction::List{prefix:"a".into(),after:String::new()});
    assert_eq!(query(&mut s,&list).unwrap()["entries"][0]["version"], second["version"]);
    let dir=root.join(".climax-files");
    let held=root.join("held");
    fs::rename(&dir,&held).unwrap();
    std::os::unix::fs::symlink(&held,&dir).unwrap();
    assert!(query(&mut s,&read).is_err());
    fs::remove_file(&dir).unwrap();
    fs::rename(&held,&dir).unwrap();
    let blob=dir.join(raw_digest(b"two"));
    fs::rename(&blob,&held).unwrap();
    std::os::unix::fs::symlink(&held,&blob).unwrap();
    assert!(query(&mut s,&read).is_err());
    fs::remove_file(&blob).unwrap();
    fs::rename(&held,&blob).unwrap();
    let delete=request("delete",FileAction::Delete{name:name.clone(),expected:second["version"].as_str().unwrap().into()});
    let removed=query(&mut s,&delete).unwrap();
    assert!(removed["digest"].is_null());
    assert_eq!(query(&mut s,&read),Err("file_missing"));
    assert_eq!(query(&mut s,&delete).unwrap(),removed);
    let stale=s.f.c.authorize_host_action(&actor,create.clone(),s.clock()).unwrap();
    s.f.act(Mutation::RevokeAccess{binding:"writer".into()}).unwrap();
    s.publish().await;
    assert!(s.f.c.authorize_host_action(&actor,create.clone(),s.clock()).is_err());
    assert!(s.b.file_online(s.rev(),&create,&stale,&json!(hex(b"one")),&enrollment,s.time()).is_err());
}
