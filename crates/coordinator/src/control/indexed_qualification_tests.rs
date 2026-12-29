//! Unrun qualification sources. Detached state negatives are never persisted;
//! crash cases kill an actual child at a cfg(test)-only native commit barrier.
use super::*;
use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};
use std::time::Duration;

#[path = "indexed_measurement_tests.rs"]
mod measurement;

#[tokio::test]
async fn indexed_generation_origin_and_reference_ambiguities_fail_closed() {
    let mut f=Coexistence::new().await;f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    f.issue(FRESH,1);let predecessor_actor=f.issue(FRESH,2);
    let (owner,original)=f.work(&predecessor_actor,"generation-two-original").await;
    f.issue(FRESH,3);f.adopt().await;f.retained(&owner,&original,false);
    let state=&f.online.f.c.store.state;let floor=f.online.f.c.floor();
    let actor=original_actor(&original);let time=f.online.clock();
    assert!(LineageIndex::build(state,&floor).unwrap().unwrap().renewed(state,&actor,time).unwrap().is_some());
    assert!(complete_scan_rule(state,&actor,time));
    for fault in ["lower-generation","equal-generation","equal-earliest","duplicate-reference"] {
        let mut bad=state.clone();
        let predecessor=bad.sessions.values().find(|s|s.application_session==FRESH&&s.session_generation==2).unwrap().clone();
        let successor=bad.sessions.values().find(|s|s.application_session==FRESH&&s.session_generation==3).unwrap().verifier.clone();
        match fault {
            "lower-generation"=>bad.sessions.get_mut(&successor).unwrap().session_generation=1,
            "equal-generation"=>bad.sessions.get_mut(&successor).unwrap().session_generation=2,
            "equal-earliest"=>{
                let mut other=bad.sessions.values().find(|s|s.application_session==FRESH&&s.session_generation==1).unwrap().clone();
                other.verifier=hash(b"tied origin guard");
                bad.sessions.insert(other.verifier.clone(),other);
            },
            _=>{
                // Deliberately inconsistent map key, NOT a claimed hash
                // collision or a valid stored/signed Authority history.
                bad.sessions.insert(hash(b"duplicate reference guard key"),predecessor);
            },
        }
        let actual=LineageIndex::build(&bad,&floor).unwrap().unwrap().renewed(&bad,&actor,time).unwrap();
        assert!(actual.is_none(),"{fault}");
        assert_eq!(actual.is_some(),complete_scan_rule(&bad,&actor,time),"independent full-rule control: {fault}");
    }
    f.retained(&owner,&original,false);
}

#[tokio::test]
async fn indexed_local_admission_revocation_cancels_real_retained_work() {
    let (mut f,owner,original,_)=renewed().await;
    let (_,_,_,answer)=f.resolution().await;positive(&answer,&original);
    let time=f.online.clock();
    f.online.f.act_at(Mutation::RevokeLocalApplication{admission:APP.into()},time).unwrap();
    let (publication,query,signed,answer)=f.resolution().await;
    assert_eq!(answer.outcomes.get(original_actor(&original)["application"]["session_ref"].as_str().unwrap()),Some(&Outcome::Unknown));
    f.apply(&publication,&query,&signed);f.retained(&owner,&original,true);
}

#[tokio::test]
async fn indexed_expired_query_and_post_sign_budget_return_no_accepted_result() {
    let (mut f,owner,original,_)=renewed().await;
    let (_,query,_,answer)=f.resolution().await;positive(&answer,&original);
    let s=&mut f.online;let before=s.b.store().snapshot().unwrap();let floor=s.b.observed_continuity_floor();
    let mut expired=query.clone();expired.deadline_ms=s.clock().now_ms;
    expired.validate().unwrap();
    assert_eq!(s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&expired,s.clock()).err(),Some("expired"));
    let (result,reached)=rules::with_exhausted_signing_budget(||
        s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()));
    assert!(reached,"must reach real signing, not fail fixture preflight");
    assert_eq!(result.err(),Some("backpressure"));
    assert_eq!(s.b.store().snapshot().unwrap(),before);assert_eq!(s.b.observed_continuity_floor(),floor);
    let signed=s.f.c.resolve_retained_sessions(s.server.peer(),"host-a",&query,s.clock()).unwrap();
    let answer:Answer=signed.verify(INDEXED_DOMAIN,&s.f.key.public_key()).unwrap();positive(&answer,&original);
    f.retained(&owner,&original,false);
}

struct CrashChild(Child);
impl Drop for CrashChild {fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}

// Invoked only by the parent below, never a standalone passing qualification.
#[test]
#[ignore = "internal synchronized child; run indexed_real_sigkill_commit_cuts_reopen_or_require_recovery"]
fn indexed_crash_child() {
    let root=PathBuf::from(std::env::var_os("CLIMAX_INDEXED_CHILD_ROOT").expect("parent-owned root"));
    let activation=PathBuf::from(std::env::var_os("CLIMAX_INDEXED_CHILD_ACTIVATION").expect("parent activation"));
    let mut c=ControlAuthority::open_admitted(&root.join("db"),&root.join("protected"),fixture_key(),Box::new(FixtureVerifier),&activation).unwrap();
    c.store.lineage_index().unwrap();
    let time=Time{now_ms:c.store.state.last_now_ms,uncertainty_ms:0};
    let local=c.local_actor(&peer()).unwrap();let revision=c.store.state.installation.control_revision;
    c.manage(&local,"sigkill-cut",revision,Mutation::CreatePrincipal{kind:PrincipalKind::Human,display_name:"sigkill cut".into()},time).unwrap();
    panic!("selected native cut was not reached");
}

#[tokio::test]
async fn indexed_real_sigkill_commit_cuts_reopen_or_require_recovery() {
    use std::os::unix::process::ExitStatusExt;
    for cut in ["after_lineage_projection","before_checkpoint","before_commit","after_commit","before_floor","after_floor"] {
        let (f,owner,original,_)=renewed().await;
        let broker_before=f.online.b.store().snapshot().unwrap();let broker_floor=f.online.b.observed_continuity_floor();
        let old_state=encode(&f.online.f.c.store.state).unwrap();let old_floor=f.online.f.c.floor();
        f.retained(&owner,&original,false);
        let Fixture{c,root,key,recovery,activation,..}=f.online.f;drop(c);let activation=activation.unwrap();
        let selector=concat!("control::tests::online_tests::prospective_coexistence::indexed::qualification::", "indexed_crash_child");
        let mut child=CrashChild(Command::new(std::env::current_exe().unwrap())
            .args(["--exact",selector,"--ignored","--nocapture","--test-threads=1"])
            .env("CLIMAX_INDEXED_CHILD_ROOT",&root).env("CLIMAX_INDEXED_CHILD_ACTIVATION",&activation.path)
            .env("CLIMAX_CONTROL_BARRIER",cut).env_remove("CLIMAX_CONTROL_CRASH").env_remove("CLIMAX_CONTROL_FAULT")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap());
        let stdout=child.0.stdout.take().unwrap();let sentinel=format!("CLIMAX_CONTROL_BARRIER_READY:{cut}");
        let (tx,rx)=std::sync::mpsc::channel();
        let reader=std::thread::spawn(move||{
            for line in BufReader::new(stdout).lines() {
                let line=line.unwrap();println!("child: {line}");
                if line.ends_with(&sentinel){tx.send(()).unwrap();return;}
            }
        });
        // Harness synchronization ceiling, not an application readiness SLA.
        rx.recv_timeout(Duration::from_secs(30)).expect("child must reach exact cut");
        child.0.kill().unwrap();let exit=child.0.wait().unwrap();assert_eq!(exit.signal(),Some(9));reader.join().unwrap();
        let open=||ControlAuthority::open_admitted(&root.join("db"),&root.join("protected"),key.clone(),Box::new(FixtureVerifier),&activation.path);
        if matches!(cut,"after_commit"|"before_floor") {
            assert_eq!(open().err(),Some("recovery_required"));
            let mut c=ControlAuthority::open_admitted_recovery(&root.join("db"),&root.join("protected"),key.clone(),Box::new(FixtureVerifier),&activation.path).unwrap();
            assert_eq!(c.store.lineage_index().err(),Some("recovery_required"));
            let replacement=Secret::random().unwrap();let revision=c.store.state.installation.control_revision;
            c.begin_recovery(&peer(),&recovery,&replacement,"crash-recovery",revision,"killed fixture writer",&hash(b"fixture writer killed and reaped"),Time{now_ms:11_000,uncertainty_ms:0}).unwrap();
            c.store.lineage_index().unwrap();assert_eq!(c.store.state.session_continuity_version,Some(3));
            // Root recovery deliberately fences credentials; no claim that
            // old work is execution-authorized after that recovery.
        } else {
            let c=open().unwrap();c.store.lineage_index().unwrap();
            if cut=="after_floor" {
                assert_eq!(c.floor().sequence,old_floor.sequence+1);
                assert!(c.store.state.members.values().any(|p|p.principal["display_name"]=="sigkill cut"));
            } else {assert_eq!(encode(&c.store.state).unwrap(),old_state);assert_eq!(c.floor(),old_floor);}
            let actor=original_actor(&original);
            assert!(c.store.lineage_index().unwrap().renewed(&c.store.state,&actor,Time{now_ms:11_000,uncertainty_ms:0}).unwrap().is_some());
        }
        assert_eq!(f.online.b.store().snapshot().unwrap(),broker_before,"no policy application accepted at {cut}");
        assert_eq!(f.online.b.observed_continuity_floor(),broker_floor);
        println!("INDEXED_CRASH_RESULT:{}",json!({"cut":cut,"signal":9,"recovered":true}));
    }
}

#[tokio::test]
async fn indexed_admitted_backup_restore_preserves_complete_facts_and_requires_rebind() {
    let (mut f,owner,original,_)=renewed().await;
    let time=f.online.clock();f.online.f.act_at(Mutation::PrepareRelocation{reason:"indexed fixture restore".into()},time).unwrap();
    let stale_backup=f.online.f.root.join("indexed-stale-backup");let backup_key=Secret::random().unwrap();
    f.online.f.c.backup(&peer(),&stale_backup,&backup_key).unwrap();
    let mut metadata=f.online.f.c.store.state.clone();metadata.last_now_ms+=1;
    f.online.f.c.store.commit_recovery_metadata(metadata,&f.online.f.key).unwrap();
    let before=f.online.f.c.store.state.clone();let floor=f.online.f.c.floor();
    let backup=f.online.f.root.join("indexed-backup");
    f.online.f.c.backup(&peer(),&backup,&backup_key).unwrap();
    let encrypted=fs::read(backup.join("snapshot.aead")).unwrap();assert!(!encrypted.is_empty());
    let broker_before=f.online.b.store().snapshot().unwrap();f.retained(&owner,&original,false);
    let Fixture{c,root,key,recovery,activation,..}=f.online.f;drop(c);let activation=activation.unwrap();
    let destination=root.join("indexed-restored");
    let restore=|backup_key:&Secret|ControlAuthority::restore_planned_admitted(&backup,&destination,&root.join("db"),&root.join("protected"),&peer(),&recovery,backup_key,key.clone(),Box::new(FixtureVerifier),&activation.path);
    assert_eq!(ControlAuthority::restore_planned_admitted(&stale_backup,&destination,&root.join("db"),&root.join("protected"),&peer(),&recovery,&backup_key,key.clone(),Box::new(FixtureVerifier),&activation.path).err(),Some("stale_restore"));
    assert!(!destination.exists(),"stale archive must not roll back the protected head");
    assert_eq!(restore(&Secret::random().unwrap()).err(),Some("authentication"));
    assert!(!destination.exists(),"foreign key must fail before destination effects");
    let mut corrupted=encrypted.clone();let end=corrupted.len()-1;corrupted[end]^=1;
    fs::write(backup.join("snapshot.aead"),&corrupted).unwrap();
    assert_eq!(restore(&backup_key).err(),Some("authentication"));assert!(!destination.exists());
    fs::write(backup.join("snapshot.aead"),&encrypted[..12]).unwrap();
    assert_eq!(restore(&backup_key).err(),Some("backup_capacity"));assert!(!destination.exists());
    fs::write(backup.join("snapshot.aead"),&encrypted).unwrap();
    let saved_floor=fs::read(backup.join("FLOOR")).unwrap();
    // Schema-valid foreign floor bytes change AEAD associated data; the
    // actual authenticated archive must reject before a destination exists.
    let mut foreign_floor:Signed=serde_json::from_slice(&saved_floor).unwrap();
    foreign_floor.signature[0]^=1;
    assert_ne!(serde_json::to_vec(&foreign_floor).unwrap(),saved_floor);
    fs::write(backup.join("FLOOR"),serde_json::to_vec(&foreign_floor).unwrap()).unwrap();
    assert_eq!(restore(&backup_key).err(),Some("authentication"));assert!(!destination.exists());
    fs::write(backup.join("FLOOR"),&saved_floor).unwrap();
    let mut restored=restore(&backup_key).unwrap();
    assert_eq!(encode(&restored.store.state).unwrap(),encode(&before).unwrap());assert_eq!(restored.floor(),floor);
    assert_eq!(restored.store.state.session_continuity_version,Some(3));
    assert_eq!(restored.store.state.sessions,before.sessions);assert_eq!(restored.store.state.results,before.results);
    assert!(restored.store.state.installation.maintenance&&restored.store.state.installation.issuer_fenced);
    // Projection is rebuilt from authenticated restored bytes. It does not
    // grant writer admission for this different inode-bound owner.
    restored.store.lineage_index().unwrap();
    let mut next=restored.store.state.clone();next.last_now_ms+=1;
    assert_eq!(restored.store.commit(next,&key),Err("activation_required"));drop(restored);
    let inspection=ControlAuthority::inspect(&destination,&root.join("protected"),&key).unwrap();inspection.check().unwrap();drop(inspection);
    assert!(ControlAuthority::open_admitted(&root.join("db"),&root.join("protected"),key.clone(),Box::new(FixtureVerifier),&activation.path).is_err());
    assert_eq!(fs::read(backup.join("snapshot.aead")).unwrap(),encrypted);
    assert_eq!(f.online.b.store().snapshot().unwrap(),broker_before,"restore is not broker policy adoption");
}
