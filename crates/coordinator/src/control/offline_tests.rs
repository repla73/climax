//! S6 cross-owner regressions; use the accepted S3 fixture and real protected stores/channel.
use super::*;
use climax_host_channel::offline as ev;
impl Online {
    async fn bounded(&mut self, window: u64) -> n::Record {
        self.local(LocalChange::OfflineMaximum(window));
        self.offline_mode(window);
        self.material.skew.set(100);
        self.renew().await
    }
    fn offline_mode(&mut self, window: u64) {
        self.f.n += 1;
        let actor = self.f.c.local_actor(&peer()).unwrap();
        self.f
            .c
            .manage(
                &actor,
                &format!("request-{}", self.f.n),
                self.f.revision(),
                Mutation::SetMode {
                    mode: Mode::BoundedOffline,
                    offline_window_ms: window,
                },
                self.clock(),
            )
            .unwrap();
    }
    async fn renew(&mut self) -> n::Record {
        let p = self
            .f
            .c
            .host_publication(self.server.peer(), "host-a", self.clock())
            .unwrap();
        let lease = self
            .f
            .c
            .issue_policy_lease(self.server.peer(), "host-a", self.clock())
            .unwrap();
        self.server
            .send_online(&Message::BoundedPolicy {
                publication: p,
                lease: lease.value().clone(),
            })
            .await
            .unwrap();
        let Message::BoundedPolicy {
            publication,
            lease: l,
        } = self.host.receive_online().await.unwrap()
        else {
            panic!()
        };
        let received = n::Record::from_value(l, "signed-evidence").unwrap();
        let ack = self
            .b
            .apply_native_policy(
                self.rev(),
                &publication,
                Some(&received),
                self.host.peer(),
                &self.host_key,
                self.time(),
            )
            .unwrap();
        self.f.c.acknowledge("host-a", &ack, self.clock()).unwrap();
        self.refresh_request();
        lease
    }
    fn attestation(&mut self) -> n::Record {
        let actor = self.f.c.local_actor(&peer()).unwrap();
        let target = self.view()["trust"]["target"].clone();
        self.f
            .c
            .attest_offline_identity(&actor, &target, self.clock())
            .unwrap()
    }
    fn offline_admit(&mut self, proof: &n::Record) -> climax_contracts::Result<Admission> {
        let retry = n::Record::from_value(self.request["retry"].clone(), "retry_identity").unwrap();
        self.b.admit_offline(
            self.rev(),
            &retry,
            &canonical(&self.request).unwrap(),
            proof,
            &self.material,
            self.time(),
        )
    }
}
#[tokio::test]
async fn s6_lease_caller_t0_t1_renewal_and_restart_gate() {
    let mut s = Online::new().await;
    let lease = s.bounded(60_000).await;
    let proof = s.attestation();
    assert!(
        s.offline_admit(&lease).is_err(),
        "a lease is never caller authentication"
    );
    let owner = match s.offline_admit(&proof).unwrap() {
        Admission::Reserved { owner, .. } => owner,
        _ => panic!(),
    };
    assert!(matches!(
        s.offline_admit(&proof).unwrap(),
        Admission::Existing { .. }
    ));
    let epoch = s.view()["revision"].clone();
    s.material.now.set(s.material.now.get() + 1);
    let next = s.renew().await;
    let first = ev::lease(&s.view(), &lease, s.time()).unwrap();
    let renewed = ev::lease(&s.view(), &next, s.time()).unwrap();
    assert!(
        renewed.value()["validity"]["expires_ms"].as_u64()
            > first.value()["validity"]["expires_ms"].as_u64()
    );
    assert_ne!(lease, next);
    assert_eq!(
        s.view()["revision"],
        epoch,
        "same-policy renewal is not a local registry change"
    );
    let permit =
        s.b.issue_online(
            s.rev(),
            &owner,
            "offline-attempt",
            "offline-nonce",
            s.material.now.get() + 1000,
            &s.material,
            s.time(),
        )
        .unwrap();
    assert!(!permit.record().value()["lease_derivation_digest"].is_null());
    let before = s.b.store().snapshot().unwrap();
    // New broker instance has no live renewal anchor, even on the same open durable store.
    s.b = Broker::new(s.b.into_store());
    assert_eq!(s.offline_admit(&proof), Err("online_renewal_required"));
    assert_eq!(
        s.b.store().snapshot().unwrap().operations().len(),
        before.operations().len()
    );
    s.renew().await;
    assert!(matches!(
        s.offline_admit(&proof).unwrap(),
        Admission::Existing { .. }
    ));
}
#[tokio::test]
async fn s6_caller_target_signature_expiry_floor_and_mode_denials() {
    let mut s = Online::new().await;
    let lease = s.bounded(60_000).await;
    let proof = s.attestation();
    let p = s.view();
    let target = p["trust"]["target"].clone();
    let e = ev::lease(&p, &lease, s.time()).unwrap();
    assert!(ev::lease(
        &p,
        &lease,
        az::Time {
            now_ms: e.value()["validity"]["expires_ms"].as_u64().unwrap(),
            skew_ms: 0
        }
    )
    .is_err());
    let mut forged = proof.value().clone();
    forged["signature"] = json!("00".repeat(64));
    assert!(n::Record::from_value(forged, "signed-evidence")
        .and_then(|e| ev::caller(&p, &e, s.time()))
        .is_err());
    let mut wrong = p.clone();
    wrong["trust"]["target"]["host_generation"] = json!("2");
    assert!(ev::caller(&wrong, &proof, s.time()).is_err());
    let mut payload = climax_contracts::native::Record::decode(
        &climax_contracts::canonical::unhex(lease.value()["payload_hex"].as_str().unwrap())
            .unwrap(),
        "policy-lease",
        true,
    )
    .unwrap()
    .value()
    .clone();
    payload["validity"]["expires_ms"] =
        json!(payload["validity"]["expires_ms"].as_u64().unwrap() - 1);
    let conflict = climax_host_channel::sign_native(
        &s.f.key,
        &n::Record::from_value(payload, "policy-lease").unwrap(),
    )
    .unwrap();
    assert_eq!(
        s.b.select_offline_lease(s.rev(), &conflict, s.host.peer(), s.time()),
        Err("publication_conflict")
    );
    s.f.act(Mutation::SetMode {
        mode: Mode::Online,
        offline_window_ms: 60_000,
    })
    .unwrap();
    s.publish().await;
    assert!(s.offline_admit(&proof).is_err());
    assert_eq!(s.view()["selected"]["update"]["mode"], "online");
    assert_eq!(s.view()["trust"]["target"], target);
}
#[test]
fn s6_monotonic_time_rollbacks_suspend_skew_and_poison() {
    let t = |now_ms, skew_ms| az::Time { now_ms, skew_ms };
    let mut a = ev::TimeAnchor::renewed(t(1000, 10), 100);
    assert!(a.check(t(1100, 10), 200).is_ok());
    assert_eq!(a.check(t(1099, 10), 201), Err("untrusted_time"));
    assert_eq!(a.check(t(1200, 10), 300), Err("untrusted_time"));
    let mut a = ev::TimeAnchor::renewed(t(1000, 10), 100);
    assert_eq!(a.check(t(1001, 11), 101), Err("untrusted_time"));
    let mut a = ev::TimeAnchor::renewed(t(1000, 10), 100);
    assert_eq!(a.check(t(1010, 10), 10000), Err("untrusted_time"));
    let mut a = ev::TimeAnchor::renewed(t(1000, 10), 100);
    assert!(
        a.check(t(10000, 10), 9100).is_ok(),
        "suspend advances elapsed time, never extends a lease"
    );
}

fn physical_request(
    s: &Online,
    owner: &Value,
    permit: &climax_broker::broker::IssuedPermit,
) -> n::Record {
    let snapshot = s.b.store().snapshot().unwrap();
    let op = snapshot
        .operations()
        .get(owner["operation_id"].as_str().unwrap())
        .unwrap();
    let mut q = fixture("supervisor-request");
    q["owner"] = owner.clone();
    q["action"] = json!("start");
    q["request_id"] = json!("offline-physical");
    q["plan_digest"] = json!(op.plan().digest());
    q["plan_hex"] = json!(hex(op.plan().record().original_bytes()));
    q["permit_hex"] = json!(hex(permit.record().original_bytes()));
    q["attempt_id"] = permit.record().value()["attempt_id"].clone();
    q["authority_evidence_hex"] = json!(hex(op.plan().online_evidence().unwrap().original_bytes()));
    q["lease_derivation_hex"] = json!(hex(op
        .plan()
        .lease_derivation()
        .unwrap()
        .unwrap()
        .original_bytes()));
    n::Record::from_value(q, "supervisor-request").unwrap()
}
fn verified_view(s: &Online) -> Value {
    let mut v = s.view();
    v["offline_runtime_digest"] = json!(raw_digest(&canonical(&v["offline"]["lease"]).unwrap()));
    v
}
#[tokio::test]
async fn s6_physical_t1_complete_interval_floor_and_restart_denials() {
    use climax_host_channel::online::verify_execution;
    let mut s = Online::new().await;
    let lease = s.bounded(2000).await;
    let proof = s.attestation();
    let owner = match s.offline_admit(&proof).unwrap() {
        Admission::Reserved { owner, .. } => owner,
        _ => panic!(),
    };
    let permit =
        s.b.issue_online(
            s.rev(),
            &owner,
            "off-attempt",
            "off-nonce",
            11_000,
            &s.material,
            s.time(),
        )
        .unwrap();
    let q = physical_request(&s, &owner, &permit);
    let view = verified_view(&s);
    // The permit becomes usable only when the entire uncertainty interval starts.
    let t = az::Time {
        now_ms: 10_101,
        skew_ms: 100,
    };
    verify_execution(&Selected(view.clone()), &q, t).unwrap();
    // A floor crossing the caller's pre-read sample is legitimate only if
    // the post-read clock also reaches it, within the original permit.
    let mut advanced = view.clone();
    advanced["last_now_ms"] = json!(t.now_ms + 1);
    assert!(matches!(verify_execution(&Selected(advanced.clone()), &q, t), Err("untrusted_time")));
    let after = az::Time { now_ms: t.now_ms + 1, ..t };
    verify_execution(&Selected(advanced.clone()), &q, after).unwrap();
    let expired = az::Time { now_ms: 10_900, ..t };
    assert!(matches!(verify_execution(&Selected(advanced), &q, expired), Err("expired")));
    let mut closed = view.clone();
    closed["quarantine"] = json!(true);
    closed["offline_runtime_digest"] = Value::Null;
    assert!(
        verify_execution(&Selected(closed), &q, t).is_err(),
        "failed live gate response is explicitly denied"
    );
    for time in [
        az::Time {
            now_ms: 10_900,
            skew_ms: 100,
        },
        az::Time {
            now_ms: 10_101,
            skew_ms: 101,
        },
        az::Time {
            now_ms: 12_000,
            skew_ms: 0,
        },
    ] {
        assert!(verify_execution(&Selected(view.clone()), &q, time).is_err());
    }
    assert!(
        verify_execution(&Selected(s.view()), &q, t).is_err(),
        "retained lease cannot reconstruct volatile renewal"
    );
    s.f.act(Mutation::SetMode {
        mode: Mode::BoundedOffline,
        offline_window_ms: 1000,
    })
    .unwrap();
    s.renew().await;
    assert!(
        ev::lease(&s.view(), &lease, s.time()).is_err(),
        "new selected floor rejects old issuance"
    );
    assert!(s
        .b
        .issue_online(
            s.rev(),
            &owner,
            "next-attempt",
            "next-nonce",
            11_000,
            &s.material,
            s.time()
        )
        .is_err());
    assert!(verify_execution(&Selected(verified_view(&s)), &q, t).is_err());
}
#[tokio::test]
async fn s6_union_retry_namespace_survives_mode_and_route_changes() {
    let mut s = Online::new().await;
    let evidence = s.evidence(); // ordinary online authorization through S2
    let raw = canonical(&s.request).unwrap();
    let retry = n::Record::from_value(s.request["retry"].clone(), "retry_identity").unwrap();
    let first =
        s.b.admit_online(s.rev(), &retry, &raw, &evidence, &s.material, s.time())
            .unwrap();
    let owner = match first {
        Admission::Reserved { owner, .. } => owner,
        _ => panic!(),
    };
    s.bounded(60_000).await;
    let proof = s.attestation();
    let answer =
        s.b.admit_offline(s.rev(), &retry, &raw, &proof, &s.material, s.time())
            .unwrap();
    let Admission::Existing { claim, .. } = answer else {
        panic!()
    };
    assert_eq!(claim.value()["owner"], owner);
    let mut different = raw.clone();
    different.push(b' ');
    assert!(
        matches!(
            s.b.admit_offline(s.rev(), &retry, &different, &proof, &s.material, s.time())
                .unwrap(),
            Admission::Existing { .. }
        ),
        "the occupied oracle precedes new decoding and never creates another owner"
    );
    assert_eq!(s.b.store().snapshot().unwrap().operations().len(), 1);
}
#[tokio::test]
async fn s6_stale_access_is_finite_and_updates_preserve_interruption_semantics() {
    for kind in ["helper", "helper_finish"] {
        let mut s = Online::setup(kind, 10_000).await;
        s.bounded(60_000).await;
        let proof = s.attestation();
        let owner = match s.offline_admit(&proof).unwrap() {
            Admission::Reserved { owner, .. } => owner,
            _ => panic!(),
        };
        // Removing authority at the writer alone cannot magically cross a partition.
        s.f.act(Mutation::RevokeEntitlement {
            entitlement: "entitlement-a".into(),
        })
        .unwrap();
        assert!(matches!(
            s.offline_admit(&proof).unwrap(),
            Admission::Existing { .. }
        ));
        s.renew().await;
        assert!(s.offline_admit(&proof).is_err());
        let state = s.b.store().snapshot().unwrap();
        assert_eq!(
            state
                .operations()
                .get(owner["operation_id"].as_str().unwrap())
                .unwrap()
                .cancel_requested(),
            kind == "helper"
        );
    }
}

#[tokio::test]
async fn s6_zero_uncertainty_clock_pair_survives_store_and_verification_latency() {
    let mut s = Online::new().await;
    s.bounded(60_000).await;
    s.material.skew.set(0);
    s.renew().await;
    let proof = s.attestation();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    s.material.now.set(s.material.now.get() + 30);
    let owner = match s.offline_admit(&proof).unwrap() {
        Admission::Reserved { owner, .. } => owner,
        _ => panic!(),
    };
    s.b.issue_online(
        s.rev(),
        &owner,
        "zero-skew-attempt",
        "zero-skew-nonce",
        s.material.now.get() + 500,
        &s.material,
        s.time(),
    )
    .unwrap();
}

// A pinned subprocess reads the selected floor over the existing protected
// policy channel and uses actual host wall time at physical T1. Neither denial
// requires executable material or permission to launch a workload.
#[tokio::test]
async fn s6_supervisor_process_rechecks_expiry_and_selected_floor() {
    for expired in [true, false] {
        let mut s = Online::setup("supervisor", wall()).await;
        s.bounded(30_000).await;
        let proof = s.attestation();
        let owner = match s.offline_admit(&proof).unwrap() {
            Admission::Reserved { owner, .. } => owner,
            _ => panic!(),
        };
        let expiry = wall() + if expired { 700 } else { 5_000 };
        let permit =
            s.b.issue_online(
                s.rev(),
                &owner,
                "physical-attempt",
                "physical-nonce",
                expiry,
                &s.material,
                s.time(),
            )
            .unwrap();
        let request = physical_request(&s, &owner, &permit).value().clone();
        if !expired {
            s.offline_mode(20_000);
            s.renew().await;
        }
        let physical = Physical::launch_with_view(&s, None, 1, 0, verified_view(&s)).await;
        if expired {
            tokio::time::sleep(std::time::Duration::from_millis(
                expiry.saturating_sub(wall()) + 2,
            ))
            .await;
        }
        let snap = s.b.store().snapshot().unwrap();
        let op = &snap.operations()[owner["operation_id"].as_str().unwrap()];
        let wire = json!({"schema":"climax.local-call/2","sender":s.material.components["broker"],"recipient":s.material.components["supervisor"],
            "t0_hex":hex(op.t0().original_bytes()),"request_hex":hex(&canonical(&request).unwrap()),"stdin_hex":""});
        let stream = climax_ipc::connect(
            &physical.socket,
            &climax_ipc::Peer::pin(&physical.peer).unwrap(),
        )
        .await
        .unwrap();
        climax_ipc::write_frame(&stream, &canonical(&wire).unwrap())
            .await
            .unwrap();
        let response = climax_ipc::decode(&climax_ipc::read_frame(&stream).await.unwrap()).unwrap();
        assert_eq!(
            response["error"],
            if expired { "expired" } else { "stale_policy" },
            "physical T1 must deny for the selected boundary"
        );
        assert!(response["result"].is_null());
        let floor = physical.stop().await;
        assert_eq!(
            floor, response["floor"],
            "denial cannot create a physical receipt"
        );
    }
}

#[tokio::test]
async fn s6_r1_steady_renewal_has_bounded_retention_and_no_policy_history_growth() {
    let mut s=Online::new().await;
    s.bounded(60_000).await;
    let broker=s.b.store().snapshot().unwrap();
    let authority=s.f.c.floor();
    let floor=fs::read(s.f.root.join("broker-floor.json")).unwrap();
    let policy=broker.native_policy().unwrap().clone();
    let lease_path=s.f.root.join("broker/offline-lease.json");
    let initial_size=fs::metadata(&lease_path).unwrap().len();
    let target=policy["trust"]["target"].clone();
    let publication=s.f.c.host_publication(s.server.peer(),"host-a",s.clock()).unwrap();
    let protected_lease=s.f.root.join("protected").join(format!("policy-lease-{}.json",hash(&canonical(&target).unwrap())));
    let authority_size=fs::metadata(&protected_lease).unwrap().len();
    let mut last=None;
    // 12,288 normal renewals, 30 seconds apart: over four simulated days,
    // hundreds of expired windows and beyond former lifetime history limits.
    for index in 0..12_288 {
        s.material.now.set(s.material.now.get()+30_000);
        let lease=s.f.c.issue_policy_lease(s.server.peer(),"host-a",s.clock()).unwrap();
        let ack=s.b.apply_native_policy(s.rev(),&publication,Some(&lease),s.host.peer(),&s.host_key,s.time()).unwrap();
        s.f.c.acknowledge("host-a",&ack,s.clock()).unwrap();
        if index%256==0 {
            assert_eq!(s.rev(),broker.revision());
            assert_eq!(s.f.c.floor(),authority);
            assert_eq!(s.b.store().snapshot().unwrap().native_policy(),Some(&policy));
            assert!(fs::metadata(&lease_path).unwrap().len()<=initial_size+128);
            assert!(fs::metadata(&protected_lease).unwrap().len()<=authority_size+256);
        }
        last=Some(lease);
    }
    let lease=last.unwrap();
    assert_eq!(fs::read(&lease_path).unwrap(),lease.original_bytes());
    assert_eq!(fs::read(s.f.root.join("broker-floor.json")).unwrap(),floor);
    assert_eq!(s.f.c.floor(),authority);
    let decoded=ev::lease(&s.view(),&lease,s.time()).unwrap();
    assert_eq!(s.f.c.store.policy_lease_expiry(&target,&s.f.key).unwrap(),decoded.value()["validity"]["expires_ms"].as_u64());
    assert_eq!(fs::read_dir(s.f.root.join("protected")).unwrap().filter(|p|p.as_ref().unwrap().file_name().to_string_lossy().starts_with("policy-lease-")).count(),1);
    // A real later security change is still commit-capable, with both original
    // histories and policy floors intact; renewal did not consume capacity.
    s.offline_mode(30_000);s.renew().await;
    assert!(s.rev()>broker.revision());assert!(s.f.c.floor().sequence>authority.sequence);
    let proof=s.attestation();
    s.b=Broker::new(s.b.into_store());
    assert_eq!(s.offline_admit(&proof),Err("online_renewal_required"));
    s.renew().await;
    assert!(s.b.offline_actor(&proof,s.time()).is_ok());
}

#[tokio::test]
async fn s6_r1_invalid_caller_is_readiness_only_without_policy_or_grant_disclosure() {
    let mut s=Online::new().await;s.bounded(60_000).await;
    let proof=s.attestation();
    let resource=json!({"kind":"host","host_ref":"host-a","host_generation":"1","include_descendants":false});
    let ready=s.b.offline_capabilities(&proof,&resource,s.time()).unwrap();
    assert_eq!(ready["caller_evidence_valid"],true);assert_eq!(ready["route_reachable"],true);
    let mut forged=proof.value().clone();forged["signature_hex"]=json!("00".repeat(64));
    let forged=n::Record::from_value(forged,"signed-evidence").unwrap();
    for (e,time) in [(&forged,s.time()),(&proof,az::Time{now_ms:s.time().now_ms+60_000,skew_ms:0})] {
        let response=s.b.offline_capabilities(e,&resource,time).unwrap();
        assert_eq!(response["caller_evidence_valid"],false);assert_eq!(response["route_reachable"],true);
        assert_eq!(response["read"],false);assert_eq!(response["execute"],false);
        assert!(response["revision"].is_null());assert!(response["lease_expires_ms"].is_null());
        assert!(!response.to_string().contains("payload_hex"));
    }
    assert!(s.offline_admit(&forged).is_err());
}

#[tokio::test]
async fn s6_r1_protected_renewal_clock_peak_expiry_and_interrupted_cache_reopen() {
    let mut s=Online::new().await;s.bounded(60_000).await;
    s.material.now.set(40_000);let longest=s.renew().await;
    let peak=ev::lease(&s.view(),&longest,s.time()).unwrap().value()["validity"]["expires_ms"].as_u64().unwrap();
    s.material.now.set(40_500);s.offline_mode(1000);s.renew().await;
    s.material.now.set(41_500);s.renew().await;
    let target=s.view()["trust"]["target"].clone();
    assert_eq!(s.f.c.store.policy_lease_expiry(&target,&s.f.key).unwrap(),Some(peak));
    let authority_floor=s.f.c.floor();let broker_floor=s.b.store().snapshot().unwrap();
    let proof=s.attestation(); // a real issued identity assertion can append history
    let authority_floor_after_proof=s.f.c.floor();
    s.material.now.set(41_600);
    let lease = s.renew().await;
    let cached=s.f.root.join("protected").join(format!("policy-lease-{}.json",hash(&canonical(&target).unwrap())));
    let broker_pending=s.f.root.join("broker/offline-lease.pending");let authority_pending=cached.with_extension("pending");
    // Only a prefix of the same signed lease can resume an interrupted write.
    let bytes = canonical(lease.value()).unwrap();
    for path in [&broker_pending, &authority_pending] {
        fs::write(path, &bytes[..bytes.len() / 2]).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let identity=climax_contracts::schema::Record::from_value(s.material.components["broker"].clone(),"component").unwrap();
    drop(s.b.into_store());
    s.b=Broker::new(climax_broker::production::Durable::open(&s.f.root,&identity,false).unwrap());
    assert_eq!(s.offline_admit(&proof),Err("online_renewal_required"));
    drop(s.f.c);
    s.f.c=ControlAuthority::open(&s.f.root.join("db"),&s.f.root.join("protected"),s.f.key.clone(),Box::new(FixtureVerifier)).unwrap();
    assert_eq!(s.f.c.issue_policy_lease(s.server.peer(),"host-a",Time{now_ms:41_550,uncertainty_ms:100}),Err("untrusted_time"));
    s.renew().await;
    assert!(!broker_pending.exists()&&!authority_pending.exists());
    assert_eq!(s.rev(),broker_floor.revision());assert_eq!(s.f.c.floor(),authority_floor_after_proof);
    assert!(authority_floor_after_proof.sequence>=authority_floor.sequence);
    assert_eq!(s.f.c.store.policy_lease_expiry(&target,&s.f.key).unwrap(),Some(peak));
}
