//! Source regressions only: real native Authority/Broker fixtures, plus labelled
//! detached projection negatives. No physical workload or old-binary claim.
use super::*;
use super::super::super::super::continuity_index::LineageIndex;
use super::super::super::super::continuity as rules;

#[path = "indexed_qualification_tests.rs"]
mod qualification;

fn complete_scan_rule(state: &State, actor: &Value, time: Time) -> bool {
    // Independent, deliberately linear /3 specification for small fixture
    // comparisons. No evaluator mock, index buckets or production query hook.
    let Some(fence)=state.session_continuity_revision else {return false;};
    let Some(name)=actor["application"]["session_ref"].as_str() else{return false;};
    let originals:Vec<_>=state.sessions.values().filter(|s| rules::reference(s)==name
        && rules::matches_actor(state,s,actor) && rules::eligible(state,s,fence,time).is_ok()).collect();
    if originals.len()!=1{return false;}let original=originals[0];
    let rows:Vec<_>=state.sessions.values().filter(|s|s.application==original.application
        && s.application_session==original.application_session).collect();
    let Some(first)=rows.iter().map(|s|s.creation_revision).min() else{return false;};
    let genesis:Vec<_>=rows.into_iter().filter(|s|s.creation_revision==first).collect();
    if genesis.len()!=1||first<fence{return false;}
    let Some(revision)=original.revocation_revision else{return false;};
    let family=rules::family(original).unwrap();
    let successors:Vec<_>=state.sessions.values().filter(|s|s.creation_revision==revision
        && s.session_generation>original.session_generation && rules::family(s).unwrap()==family
        && rules::eligible(state,s,fence,time).is_ok()).collect();
    if successors.len()!=1{return false;}
    for session in [genesis[0],original,successors[0]] {
        let receipts:Vec<_>=state.results.values().filter(|r|r.committed_revision==session.creation_revision).collect();
        if receipts.len()!=1||!rules::issuance_receipt(receipts[0],session){return false;}
    }
    let revoke=ControlAuthority::body("mutation",&Mutation::RevokeSession{verifier:original.verifier.clone()}).unwrap();
    !state.results.values().any(|r|r.change_digest==revoke)
}

async fn renewed() -> (Coexistence, Value, StoredOperation, Actor) {
    let mut f = Coexistence::new().await;
    f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    let actor = f.issue(FRESH, 1);
    assert!(f.online.f.c.indexed_session_continuity_available(&actor, f.online.clock()).unwrap());
    let (owner, original) = f.work(&actor, "indexed-original").await;
    f.online.material.now.set(11_000);let current = f.issue(FRESH, 2);
    let (_, _, _, answer) = f.resolution().await;
    assert_eq!(answer.schema, INDEXED_DOMAIN);
    assert_eq!(answer.protected_head.as_ref().unwrap().sequence, f.online.f.c.floor().sequence);
    f.adopt().await;f.retained(&owner, &original, false);
    (f, owner, original, current)
}
fn original_actor(original: &StoredOperation) -> Value { original.plan().value()["authority"]["actor"].clone() }
fn positive(answer: &Answer, original: &StoredOperation) {
    assert_eq!(answer.outcomes.get(original_actor(original)["application"]["session_ref"].as_str().unwrap()),
        Some(&Outcome::Renewed { issued_ms: 10_000, expires_ms: 40_000 }));
}

#[tokio::test]
async fn indexed_renewal_preserves_work_after_unrelated_growth_and_still_honors_revoke() {
    let (mut f, owner, original, _) = renewed().await;
    let before = f.online.f.c.store.state.clone();
    // A downward-only private /2 budget shows the old cutoff counterexample
    // without 65K operations. These detached version-2 clones are never stored.
    let limit = 2 * (before.sessions.len() + 1) + before.results.len() + 1;
    let observed_time = f.online.clock();
    let legacy_guard = |state: &State| {
        let mut clone = state.clone();clone.session_continuity_version = Some(2);
        let current = clone.sessions.values().find(|s| s.application_session == FRESH && s.session_generation == 2).unwrap();
        let origin = clone.sessions.values().filter(|s| s.application_session == FRESH).map(|s| s.creation_revision).min().unwrap();
        super::super::super::super::continuity::require_safe_family_renewal(&clone, origin, Some(current),
            observed_time, &mut super::super::super::super::continuity::Budget::new(limit, 100))
    };
    legacy_guard(&before).unwrap();
    let time = f.online.clock();f.online.f.user_at("unrelated indexed growth", time);
    assert_eq!(legacy_guard(&f.online.f.c.store.state), Err("backpressure"));
    let (publication, query, signed, answer) = f.resolution().await;positive(&answer, &original);
    f.apply(&publication, &query, &signed);f.retained(&owner, &original, false);
    let verifier = before.sessions.values().find(|s| s.application_session == FRESH && s.session_generation == 1).unwrap().verifier.clone();
    let time = f.online.clock();f.online.f.act_at(Mutation::RevokeSession { verifier }, time).unwrap();
    let (publication, query, signed, answer) = f.resolution().await;
    assert_eq!(answer.outcomes.get(original_actor(&original)["application"]["session_ref"].as_str().unwrap()), Some(&Outcome::Unknown));
    f.apply(&publication, &query, &signed);f.retained(&owner, &original, true);
}

#[tokio::test]
async fn indexed_activation_preserves_legacy_work_without_promoting_its_family() {
    let mut f=Coexistence::new().await;let legacy=f.issue(LEGACY,1);
    let (owner,original)=f.work(&legacy,"legacy-before-index").await;
    let old=f.online.f.c.store.state.clone();
    f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    assert_eq!(f.online.f.c.store.state.sessions,old.sessions);
    assert!(!f.online.f.c.indexed_session_continuity_available(&legacy,f.online.clock()).unwrap());
    let fresh=f.issue(FRESH,1);let (new_owner,new_work)=f.work_on_owner(&fresh,"fresh-after-index",true).await;
    f.online.material.now.set(11_000);f.issue(FRESH,2);f.adopt().await;
    f.retained(&owner,&original,false);f.retained(&new_owner,&new_work,false);
    let second=f.issue(LEGACY,2);
    assert!(!f.online.f.c.indexed_session_continuity_available(&second,f.online.clock()).unwrap(),
        "a post-fence successor row cannot promote its legacy origin");
}

#[tokio::test]
async fn indexed_positive_lineage_does_not_replace_current_execution_grant() {
    let (mut f,owner,original,_)=renewed().await;
    let time=f.online.clock();f.online.f.act_at(Mutation::RevokeEntitlement{entitlement:"entitlement-a".into()},time).unwrap();
    let (publication,query,signed,answer)=f.resolution().await;positive(&answer,&original);
    f.apply(&publication,&query,&signed);f.retained(&owner,&original,true);
}

#[tokio::test]
async fn indexed_recovery_preview_and_background_use_same_proof_and_atomic_errors() {
    let (mut f,owner,original,_)=renewed().await;
    // Normal exact-owner metadata entitlement, as in the existing recovery
    // fixture: execution.submit alone must never imply operation.read.
    let mut binding=f.online.f.binding("indexed-operation-read",&f.online.f.owner,&["operation.read"],&[]);
    binding["resource"]=json!({"kind":"operation","owner":owner});binding["initiator"]=json!("self");
    let time=f.online.clock();f.online.f.act_at(Mutation::AssignAccess{binding},time).unwrap();
    let (publication,query,signed,answer)=f.resolution().await;positive(&answer,&original);
    let request=recovery_request(&f.online,&owner,"status","indexed-preview");
    let evidence=recovery_evidence(&mut f.online,&owner,&request);
    let s=&mut f.online;let before=s.b.store().snapshot().unwrap();let floor=s.b.observed_continuity_floor();
    let mut missing=answer;missing.protected_head=None;let missing=s.f.key.sign(INDEXED_DOMAIN,&missing).unwrap();
    assert_eq!(s.b.control_recovery_online_with_resolution(s.rev(),&request,&evidence,&publication,None,
        s.host.peer(),&s.host_key,s.time(),Some((&query,&missing))).unwrap_err(),"unready");
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),floor);
    let selected=s.view()["selected"].clone();
    s.b.control_recovery_online_with_resolution(s.rev(),&request,&evidence,&publication,None,
        s.host.peer(),&s.host_key,s.time(),Some((&query,&signed))).unwrap();
    assert_eq!(s.view()["selected"],selected,"preview cannot acknowledge dispatch selection");
    f.retained(&owner,&original,false);
    super::super::idle_growth::continuity_application(&mut f.online,&f.certificates,11_000).await;
    f.retained(&owner,&original,false);
}

#[tokio::test]
async fn indexed_missing_stale_or_expired_proof_leaves_selection_and_volatile_floor_unchanged() {
    let (mut f, owner, original, _) = renewed().await;
    let saved = f.online.f.c.store.lineage.clone().unwrap();
    let time = f.online.clock();f.online.f.user_at("new indexed head", time);
    let current = f.online.f.c.store.lineage.take().unwrap();
    let publication = recovery_view(&mut f.online).await;
    let s = &mut f.online;
    let query = s.b.retained_session_query(&publication,s.host.peer(),s.time(),16_000).unwrap().unwrap();
    let before = s.b.store().snapshot().unwrap();let floor = s.b.observed_continuity_floor();
    assert_eq!(s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()).err(),Some("unready"));
    s.f.c.store.lineage = Some(saved);
    assert_eq!(s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()).err(),Some("stale_policy"));
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),floor);
    s.f.c.store.lineage = Some(current);
    let signed = s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()).unwrap();
    let answer: Answer = signed.verify(INDEXED_DOMAIN,&s.f.key.public_key()).unwrap();
    let mut old=answer.clone();old.schema=DOMAIN.into();old.protected_head=None;
    let old=s.f.key.sign(DOMAIN,&old).unwrap();
    assert_eq!(s.b.apply_native_policy_with_resolution(s.rev(),&publication,None,s.host.peer(),&s.host_key,s.time(),
        Some((&query,&old))).unwrap_err(),"unsupported_downgrade");
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),floor);
    let mut missing = answer.clone();missing.protected_head = None;
    let missing = s.f.key.sign(INDEXED_DOMAIN,&missing).unwrap();
    assert_eq!(s.b.apply_native_policy_with_resolution(s.rev(),&publication,None,s.host.peer(),&s.host_key,s.time(),
        Some((&query,&missing))).unwrap_err(),"unready");
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),floor);
    assert_eq!(s.b.apply_native_policy_with_resolution(s.rev(),&publication,None,s.host.peer(),&s.host_key,
        az::Time {now_ms:answer.expires_ms,skew_ms:0},Some((&query,&signed))).unwrap_err(),"expired");
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),floor);
    f.retained(&owner,&original,false);
}

#[tokio::test]
async fn indexed_complete_facts_reject_missing_foreign_conflicting_receipts_and_cross_family() {
    let (mut f, owner, original, _) = renewed().await;
    let time = f.online.clock();let foreign = f.online.f.user_at("foreign receipt actor",time);
    let state = f.online.f.c.store.state.clone();let floor = f.online.f.c.floor();let actor = original_actor(&original);
    let good = LineageIndex::build(&state,&floor).unwrap().unwrap();good.check(&state,&floor).unwrap();
    assert!(good.renewed(&state,&actor,time).unwrap().is_some(),"real-signed positive prerequisite");
    assert!(complete_scan_rule(&state,&actor,time));
    let verifier = state.sessions.values().find(|s| s.application_session == FRESH && s.session_generation == 1).unwrap().verifier.clone();
    let revision = state.sessions[&verifier].creation_revision;
    for fault in ["missing","foreign","foreign-object","duplicate","cross-family","successor-ambiguity"] {
        // Detached immutable guard inputs only; no altered history is inserted
        // into the signed store or represented as a genuine issuance receipt.
        let mut bad = state.clone();
        let key = bad.results.iter().find(|(_,r)|r.committed_revision==revision).unwrap().0.clone();
        match fault {
            "missing" => {bad.results.remove(&key);},
            "foreign" => {bad.results.get_mut(&key).unwrap().actor = foreign.clone();},
            "foreign-object" => {
                let objects=vec![hash(b"foreign receipt object")];assert_ne!(bad.results[&key].object_ids,objects);
                bad.results.get_mut(&key).unwrap().object_ids=objects;
            },
            "duplicate" => {
                let mut receipt = bad.results[&key].clone();receipt.request_id = "conflicting-index-receipt".into();
                bad.results.insert(State::result_key(&receipt.actor,&receipt.request_id),receipt);
            },
            "cross-family" => {bad.sessions.get_mut(&verifier).unwrap().application_session = "foreign-family".into();},
            _ => {
                let mut extra=bad.sessions.values().find(|s|s.application_session==FRESH&&s.session_generation==2).unwrap().clone();
                extra.verifier=hash(b"foreign extra successor");assert!(!bad.sessions.contains_key(&extra.verifier));
                extra.session_generation=3;bad.sessions.insert(extra.verifier.clone(),extra);
            },
        }
        let index = LineageIndex::build(&bad,&floor).unwrap().unwrap();
        assert!(index.renewed(&bad,&actor,time).unwrap().is_none(),"{fault} cannot obtain continuity");
        assert_eq!(index.renewed(&bad,&actor,time).unwrap().is_some(),complete_scan_rule(&bad,&actor,time),"complete-scan equivalence: {fault}");
    }
    f.retained(&owner,&original,false);
}

#[tokio::test]
async fn indexed_after_durable_floor_cut_rebuilds_before_owner_readiness() {
    let (mut f,owner,original,current)=renewed().await;let time=f.online.clock();
    let failed=crate::store::control::with_restore_fault("after_floor",||f.online.f.act_at(
        Mutation::CreatePrincipal{kind:PrincipalKind::Human,display_name:"after-floor-cut".into()},time));
    assert_eq!(failed.err(),Some("recovery_required"));
    assert_eq!(f.online.f.c.store.lineage_index().err(),Some("recovery_required"));
    let committed=encode(&f.online.f.c.store.state).unwrap();f.retained(&owner,&original,false);
    let Fixture{c,root,key,activation,..}=f.online.f;drop(c);let activation=activation.unwrap();
    let c=ControlAuthority::open_admitted(&root.join("db"),&root.join("protected"),key,
        Box::new(FixtureVerifier),&activation.path).unwrap();
    assert_eq!(encode(&c.store.state).unwrap(),committed);c.store.lineage_index().unwrap();
    assert!(c.indexed_session_continuity_available(&current,time).unwrap());
}

#[tokio::test]
async fn indexed_projection_publication_failure_poison_reopen_and_recovery_follow_native_lifecycle() {
    let (mut f, owner, original, current) = renewed().await;
    let before = encode(&f.online.f.c.store.state).unwrap();let floor = f.online.f.c.floor();
    let request = f.request(FRESH,3);let time = f.online.clock();let connection = f.connection.clone();
    let failed = crate::store::control::with_restore_fault("after_lineage_projection",||
        f.online.f.c.issue_connection_session(&LocalPeer{uid:peer().uid+1},1,request,Some(&connection),time));
    assert_eq!(failed.err(),Some("recovery_required"));
    assert_eq!(encode(&f.online.f.c.store.state).unwrap(),before);assert_eq!(f.online.f.c.floor(),floor);
    assert!(f.online.f.c.indexed_session_continuity_available(&current,time).unwrap());
    let revision = f.online.f.revision();let mut metadata = f.online.f.c.store.state.clone();metadata.last_now_ms=12_000;
    f.online.f.c.store.commit_recovery_metadata(metadata,&f.online.f.key).unwrap();f.online.material.now.set(12_000);
    assert_eq!(f.online.f.revision(),revision);assert_ne!(f.online.f.c.floor(),floor);
    f.online.f.c.store.lineage_index().unwrap();f.online.f=f.online.f.reopen();f.online.f.c.store.lineage_index().unwrap();
    let time = f.online.clock();
    let failed = crate::store::control::with_restore_fault("before_floor",|| f.online.f.act_at(
        Mutation::CreatePrincipal{kind:PrincipalKind::Human,display_name:"floor-cut".into()},time));
    assert_eq!(failed.err(),Some("recovery_required"));
    assert_eq!(f.online.f.c.store.lineage_index().err(),Some("recovery_required"));
    f.retained(&owner,&original,false); // No broker application was accepted.
    let Fixture {c,root,key,recovery,activation,..}=f.online.f;drop(c);
    let activation=activation.unwrap();
    let mut c=ControlAuthority::open_admitted_recovery(&root.join("db"),&root.join("protected"),key,
        Box::new(FixtureVerifier),&activation.path).unwrap();
    assert_eq!(c.store.lineage_index().err(),Some("recovery_required"),"observed DB head ahead of protected floor is not usable proof");
    let replacement=Secret::random().unwrap();let revision=c.store.state.installation.control_revision;
    c.begin_recovery(&peer(),&recovery,&replacement,"indexed-recovery",revision,"index floor-cut recovery",&hash(b"old issuer fenced"),time).unwrap();
    assert_eq!(c.store.state.session_continuity_version,Some(3));c.store.lineage_index().unwrap();
}
