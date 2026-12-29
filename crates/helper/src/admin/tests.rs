use super::*;
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf,
    sync::atomic::{AtomicUsize,Ordering}};
const KEY:[u8;32]=[0x6a;32];
struct Inputs { installation: Installation, request:Record, t0:Record }
impl Inputs {
    fn new(enabled:bool)->Self {
        let corpus:Value=serde_json::from_slice(include_bytes!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let f=&corpus["fixtures"];let mut p=f["plan"].clone();
        p["identity"]["workspace"]=Value::Null;
        p["identity"]["run_as"]=json!({"ref":"uid-0","generation":"1"});
        p["identity"]["profile"]=json!({"ref":PROFILE_REF,"generation":"1","policy_digest":raw_digest(PROFILE)});
        p["components"]["helper"]=f["helper-authorization"]["audience"].clone();
        p["components"]["pi"]=Value::Null;
        p["invocation"]["cwd"]["path"]=json!("/var/empty");
        p["invocation_digest"]=json!(climax_contracts::canonical::digest("invocation",&p["invocation"]).unwrap());
        p["bounds"]["scope"]=json!({"kind":"host","host_ref":p["identity"]["host_ref"]});
        p["bounds"]["run_as"]=json!("uid-0");
        p["bounds"]["native_privilege"]=json!("host_root");p["bounds"]["trust"]=json!("trusted_host");
        p["bounds"]["profile_digest"]=json!(raw_digest(PROFILE));
        p["bounds"]["effects"]=json!(["host_mutate","observe"]);
        p["retry"]["scope"]=p["bounds"]["scope"].clone();
        let b=p["bounds"].clone();
        for field in ["local_ceiling","workspace_ceiling","run_as_ceiling"] {p["authority"][field]=b.clone();}
        p["authority"]["entitlement"]["bounds"]=b.clone();
        p["authority"]["entitlement"]["resource"]=json!({"kind":"host","host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"],"include_descendants":false});
        let mut evidence=f["online-authorization"].clone();
        evidence["entitlement"]=p["authority"]["entitlement"].clone();
        evidence["resource"]=p["authority"]["entitlement"]["resource"].clone();
        let mut envelope=f["signed-evidence"].clone();
        envelope["payload_hex"]=json!(hex(&canonical(&evidence).unwrap()));
        let ed=n::digest_v2("authority-evidence",&envelope).unwrap();
        let pd=n::digest_v2("plan",&p).unwrap();
        let mut t=f["t1"].clone();let mut z=f["t0"].clone();
        for field in ["owner","identity","invocation_digest"]{t[field]=p[field].clone();z[field]=p[field].clone();}
        for v in [&mut t,&mut z]{v["plan_digest"]=json!(pd);v["authority_evidence_digest"]=json!(ed);}
        t["endpoint"]=p["components"]["helper"].clone();
        z["retry_slot"]=json!(climax_contracts::migration::slot(&p["retry"]).unwrap());
        let mut q=f["helper-authorization"].clone();
        q["issuer"]=p["components"]["broker"].clone();q["audience"]=p["components"]["helper"].clone();
        q["plan_hex"]=json!(hex(&canonical(&p).unwrap()));q["plan_digest"]=json!(pd);
        q["permit_hex"]=json!(hex(&canonical(&t).unwrap()));q["authority_evidence_hex"]=json!(hex(&canonical(&envelope).unwrap()));
        q["delegation_hex"]=Value::Null;q["lease_derivation_hex"]=Value::Null;
        let installation=Installation::decode(&canonical(&json!({"schema":"climax.admin-installation/1","enabled":enabled,
            "broker":p["components"]["broker"],"helper":p["components"]["helper"],
            "identity":{"host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"],
                "run_as":p["identity"]["run_as"],"profile":p["identity"]["profile"]},"ceiling":b,
            "target":{"uid":0,"gid":0,"groups":[],"capabilities":[0,1],"cwd":p["invocation"]["cwd"]}})).unwrap()).unwrap();
        Self{installation,request:Record::from_value(q,"helper-authorization").unwrap(),t0:Record::from_value(z,"t0").unwrap()}
    }
    fn event(&self,kind:&str)->Value{json!({"kind":kind,"authorization_hex":hex(self.request.original_bytes()),"t0_hex":hex(self.t0.original_bytes()),"now_ms":1000})}
    fn key(&self)->String{Attempt::decode(&self.request,&self.t0).unwrap().key().unwrap()}
    fn token(&self,owner:&Owner)->AdmittedLaunch {
        let key=self.key();let a=&owner.state.attempts[&key];
        AdmittedLaunch{key,consumption:n::digest_v2("consumption",a.consumption.as_ref().unwrap().value()).unwrap(),
            plan:a.plan.clone(),request:a.request.clone(),target:self.installation.target().clone()}
    }
}
struct Root(PathBuf);
impl Root {
    fn new()->Self {
        static NEXT:AtomicUsize=AtomicUsize::new(0);
        let p=std::env::temp_dir().join(format!("climax-admin-owner-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)));
        fs::create_dir(&p).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).unwrap();Self(p)
    }
    fn store(&self)->PathBuf{self.0.join("state")}
}
impl Drop for Root {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
struct Denied;
impl CurrentPolicyReader for Denied {fn selected(&self)->climax_host_channel::Result<Value>{Err("fixture_current_policy_unavailable".into())}}
fn completed()->Completion{Completion{exit:Exit::Nonzero,exit_code:Some(23),cleanup:true,residue:false,stdout_eof:true,stderr_eof:true,cancelled:false}}

#[test]
fn admin_profile_is_closed_explicit_and_never_a_simulated_profile(){
    let input=Inputs::new(false);assert!(!input.installation.enabled());
    assert!(climax_linux::helper_profile(PROFILE_REF).is_err());
    let p=rec_hex(input.request.value(),"plan_hex","plan").unwrap();
    assert!(input.installation.validate_plan(p.value()).is_err());
    for (pointer,value) in [("/enabled",json!("true")),("/target/uid",json!(1000)),("/target/groups",json!([0])),
        ("/target/capabilities",json!([1,1])),("/target/capabilities",json!([64])),
        ("/identity/profile/ref",json!("climax-separated-workload-verity-v1")),
        ("/ceiling/native_privilege",json!("scoped_admin"))] {
        let mut changed=input.installation.value().clone();*changed.pointer_mut(pointer).unwrap()=value;
        assert!(Installation::decode(&canonical(&changed).unwrap()).is_err(),"{pointer}");
    }
    let mut extra=input.installation.value().clone();extra["grant"]=json!(true);
    assert!(Installation::decode(&canonical(&extra).unwrap()).is_err());
}
#[test]
fn independently_installed_component_and_run_as_pins_are_required(){
    let input=Inputs::new(true);
    assert!(input.installation.bind(&input.request,&input.t0,&[]).is_ok());
    let plan=rec_hex(input.request.value(),"plan_hex","plan").unwrap();
    assert!(input.installation.validate_plan(plan.value()).is_ok());
    let mut installed=input.installation.value().clone();installed["helper"]["build_digest"]=json!("a".repeat(64));
    let different=Installation::decode(&canonical(&installed).unwrap()).unwrap();
    assert!(different.bind(&input.request,&input.t0,&[]).is_err());
    assert_eq!(different.fingerprint(),input.installation.fingerprint());
}
#[test]
fn disabled_or_unavailable_current_policy_never_consumes(){
    for enabled in [false,true] {
        let input=Inputs::new(enabled);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
        let floor=owner.floor();
        assert!(owner.consume(&input.request,&input.t0,&[],|| Ok(Time{now_ms:1000,skew_ms:0}),&Denied).is_err());
        assert_eq!(owner.floor(),floor);assert!(owner.state.attempts.is_empty());
    }
}
#[test]
fn consume_receipt_precedes_any_start_and_replay_cannot_launch(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    owner.append(input.event("consume")).unwrap();let key=input.key();
    assert_eq!(owner.evidence_for(&key).unwrap().value()["state"],"possible_start");
    assert_eq!(owner.evidence_for(&key).unwrap().value()["receipt"]["facts"]["exit"],"unknown");
    let floor=owner.floor();
    assert!(matches!(owner.consume(&input.request,&input.t0,&[],|| Ok(Time{now_ms:u64::MAX,skew_ms:0}),&Denied).unwrap(),StartDecision::Replay(_)));
    assert_eq!(owner.floor(),floor);
    assert!(owner.append(input.event("consume")).is_err());
}
#[test]
fn output_exit_eof_and_original_owner_are_retained_across_restart(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    owner.append(input.event("consume")).unwrap();let token=input.token(&owner);owner.started(&token).unwrap();
    owner.output(&token,Stream::Stdout,b"hello\n").unwrap();owner.output(&token,Stream::Stderr,b"failure\n").unwrap();
    let checkpoint=owner.state.attempts[&input.key()].receipt.clone().unwrap();
    owner.command_exit(&token,0,Exit::Nonzero,Some(23)).unwrap();
    let e=owner.complete(&token,completed()).unwrap().value();
    assert_eq!(e["exit_code"],23);assert_eq!(e["receipt"]["facts"]["command_exit_codes"],json!([23]));assert_eq!(e["stdout_hex"],hex(b"hello\n"));assert_eq!(e["stderr_hex"],hex(b"failure\n"));
    assert_eq!(e["receipt"]["facts"]["output"],"proven");assert_eq!(e["terminal"],false);
    let floor=owner.floor();drop(owner);
    let reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    reopened.verify_checkpoint(&checkpoint).unwrap();assert_eq!(reopened.evidence_for(&input.key()).unwrap().value(),e);
    assert!(reopened.evidence(&json!({}),"attempt-a",string(&input.request.value()["plan_digest"]).unwrap()).is_err());
    assert!(reopened.evidence(&input.request.value()["owner"],"attempt-b",string(&input.request.value()["plan_digest"]).unwrap()).is_err());
}
#[test]
fn crash_after_consume_reopens_unknown_without_relaunch(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    owner.append(input.event("consume")).unwrap();let floor=owner.floor();drop(owner);
    let mut reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    assert_eq!(reopened.evidence_for(&input.key()).unwrap().value()["state"],"unknown");
    let after=reopened.floor();
    assert!(matches!(reopened.consume(&input.request,&input.t0,&[],|| Ok(Time{now_ms:99999,skew_ms:0}),&Denied).unwrap(),StartDecision::Replay(_)));
    assert_eq!(reopened.floor(),after);
}
#[test]
fn preconsume_cancellation_has_authenticated_unconsumed_fence_receipt(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let e=owner.fence(&input.request,&input.t0,&[],1000).unwrap().value();
    assert_eq!(e["cancelled_before_consume"],true);assert!(e["consumption"].is_null());assert!(e["receipt"]["consumption_digest"].is_null());
    assert_eq!(e["receipt"]["facts"]["start"],"not_started");assert_eq!(e["receipt"]["facts"]["cancel"],"confirmed");
    assert!(e["receipt"]["facts"]["absence_proof"].is_string());
    let receipt=unhex(string(&e["receipt_hex"]).unwrap()).unwrap();
    let tag=unhex(string(&e["receipt_tag_hex"]).unwrap()).unwrap();
    owner.verify_receipt(&e["owner"],string(&e["attempt_id"]).unwrap(),&receipt,&tag).unwrap();
    assert!(owner.verify_receipt(&e["owner"],string(&e["attempt_id"]).unwrap(),&receipt,&[0;32]).is_err());
    assert!(matches!(owner.consume(&input.request,&input.t0,&[],|| Ok(Time{now_ms:1000,skew_ms:0}),&Denied).unwrap(),StartDecision::Replay(_)));
}
#[test]
fn truncation_is_bounded_and_semantic_success_is_never_inferred(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    owner.append(input.event("consume")).unwrap();let token=input.token(&owner);owner.started(&token).unwrap();
    owner.output(&token,Stream::Stdout,&vec![b'x';MAX_OUTPUT_EVENT]).unwrap();
    let sequence=owner.floor().sequence;
    owner.output(&token,Stream::Stdout,&vec![b'y';MAX_OUTPUT_EVENT]).unwrap();assert_eq!(owner.floor().sequence,sequence);
    owner.command_exit(&token,0,Exit::Nonzero,Some(23)).unwrap();
    let e=owner.complete(&token,completed()).unwrap().value();
    assert_eq!(e["receipt"]["stdout"]["retained_bytes"],10000);assert_eq!(e["receipt"]["facts"]["truncated"],true);
    assert_eq!(e["receipt"]["facts"]["publication"],"not_applicable");
}
#[test]
fn floors_and_authenticated_history_reject_rollback_wrong_key_and_missing_store(){
    let input=Inputs::new(true);let root=Root::new();let owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let initial=owner.floor();drop(owner);
    assert!(Owner::open(&root.store(),&input.installation,[0x22;32],&initial).is_err());
    let mut future=initial.clone();future.sequence=1;
    assert!(Owner::open(&root.store(),&input.installation,KEY,&future).is_err());
    assert!(Owner::open(&root.0.join("missing"),&input.installation,KEY,&initial).is_err());
    assert_eq!(Floor::decode(&initial.value()).unwrap(),initial);
}
fn initial_checkpoint(root:&Root,floor:&Floor)->PathBuf {
    let path=root.0.join("retained-floor.json");
    fs::write(&path,canonical(&floor.value()).unwrap()).unwrap();
    fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();path
}
#[test]
fn external_spend_floor_advances_before_admission_can_return(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
    owner.append(input.event("consume")).unwrap();
    let retained=Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap();
    assert_eq!(retained,owner.floor());assert_eq!(retained.sequence,1);
    assert!(!root.0.join(".retained-floor.json.pending").exists());
    assert!(!root.0.join(".retained-floor.json.replacement").exists());
}
#[test]
fn interrupted_external_floor_advancement_reconciles_only_exact_retained_successor(){
    for renamed in [false,true] {
        let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
        let initial=owner.floor();let checkpoint=initial_checkpoint(&root,&initial);
        owner.append(input.event("consume")).unwrap();let successor=owner.floor();
        let pending=root.0.join(".retained-floor.json.pending");
        fs::write(&pending,canonical(&json!({"schema":"climax.admin-checkpoint-update/1","previous":initial.value(),"next":successor.value()})).unwrap()).unwrap();
        fs::set_permissions(&pending,fs::Permissions::from_mode(0o600)).unwrap();
        if renamed {fs::write(&checkpoint,canonical(&successor.value()).unwrap()).unwrap();}
        drop(owner);
        let minimum=if renamed {&successor}else{&initial};
        let mut reopened=Owner::open(&root.store(),&input.installation,KEY,minimum).unwrap();
        reopened.attach_checkpoint(&checkpoint).unwrap();
        assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),reopened.floor());
        assert_eq!(reopened.evidence_for(&input.key()).unwrap().value()["state"],"unknown");
        assert!(!pending.exists());
    }
}
#[test]
fn external_floor_publication_failure_poisoned_after_consumption_never_relaunches(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let initial=owner.floor();let checkpoint=initial_checkpoint(&root,&initial);owner.attach_checkpoint(&checkpoint).unwrap();
    std::os::unix::fs::symlink(&checkpoint,root.0.join(".retained-floor.json.replacement")).unwrap();
    assert!(owner.append(input.event("consume")).is_err());assert!(owner.checkpoint_poisoned);
    assert_eq!(owner.floor().sequence,1);assert!(owner.state.attempts[&input.key()].consumption.is_some());
    let token=input.token(&owner);assert!(owner.started(&token).is_err());
    assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),initial);
}
#[test]
fn per_command_numeric_exit_is_bound_to_immutable_receipt_and_aggregate(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    owner.append(input.event("consume")).unwrap();let token=input.token(&owner);owner.started(&token).unwrap();
    assert!(owner.command_exit(&token,1,Exit::Nonzero,Some(23)).is_err());
    assert!(owner.command_exit(&token,0,Exit::Zero,Some(23)).is_err());
    owner.command_exit(&token,0,Exit::Nonzero,Some(23)).unwrap();
    let mut wrong=completed();wrong.exit_code=Some(24);assert!(owner.complete(&token,wrong).is_err());
    let e=owner.complete(&token,completed()).unwrap().value();
    assert_eq!(e["receipt"]["facts"]["command_exit_codes"],json!([23]));assert_eq!(e["exit_code"],23);
}
#[test]
fn lifecycle_retains_original_owner_after_disable_narrowing_expiry_and_code_update(){
    let input=Inputs::new(true);let root=Root::new();
    let owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();let initial=owner.floor();drop(owner);
    let mut installed=input.installation.value().clone();installed["enabled"]=json!(false);
    installed["ceiling"]["limits"]["stdout_bytes"]=json!(1);
    installed["broker"]["build_digest"]=json!("b".repeat(64));
    installed["helper"]["build_digest"]=json!("a".repeat(64));
    let narrowed=Installation::decode(&canonical(&installed).unwrap()).unwrap();
    assert_eq!(narrowed.fingerprint(),input.installation.fingerprint());
    assert!(narrowed.bind(&input.request,&input.t0,&[]).is_err());
    let mut owner=Owner::open(&root.store(),&narrowed,KEY,&initial).unwrap();
    // Fencing the historical permit needs neither its expired start grant nor
    // today's build/ceiling. It grants no execution and retains its actual writer.
    let e=owner.fence(&input.request,&input.t0,&[],9_007_199_254_740_990).unwrap().value();
    assert_eq!(e["receipt"]["writer"],input.request.value()["audience"]);
    assert_eq!(e["receipt"]["facts"]["start"],"not_started");
    let floor=owner.floor();drop(owner);
    let mut reopened=Owner::open(&root.store(),&narrowed,KEY,&floor).unwrap();
    assert_eq!(reopened.replay(&input.request,&input.t0,&[]).unwrap().unwrap().value(),e);
    assert!(matches!(reopened.consume(&input.request,&input.t0,&[],|| Ok(Time{now_ms:u64::MAX,skew_ms:0}),&Denied).unwrap(),StartDecision::Replay(_)));
    assert_eq!(reopened.floor(),floor);
}
#[test]
fn stable_owner_generation_changes_cannot_adopt_historical_state(){
    let input=Inputs::new(true);let root=Root::new();
    let owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();let floor=owner.floor();drop(owner);
    for pointer in ["/broker/store_generation","/helper/store_generation","/identity/host_generation",
        "/identity/run_as/generation","/identity/profile/generation"] {
        let mut installed=input.installation.value().clone();*installed.pointer_mut(pointer).unwrap()=json!("999999");
        let other=Installation::decode(&canonical(&installed).unwrap()).unwrap();
        assert_ne!(other.fingerprint(),input.installation.fingerprint());
        assert!(other.bind_lifecycle(&input.request,&input.t0,&[]).is_err(),"{pointer}");
        assert!(Owner::open(&root.store(),&other,KEY,&floor).is_err(),"{pointer}");
    }
}
#[test]
fn cancellation_after_completed_attempt_preserves_immutable_terminal_receipt(){
    let input=Inputs::new(true);let root=Root::new();let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    owner.append(input.event("consume")).unwrap();let token=input.token(&owner);owner.started(&token).unwrap();
    owner.command_exit(&token,0,Exit::Nonzero,Some(23)).unwrap();let before=owner.complete(&token,completed()).unwrap().value();
    let after=owner.cancel(&input.request.value()["owner"],string(&input.request.value()["attempt_id"]).unwrap(),
        string(&input.request.value()["plan_digest"]).unwrap()).unwrap().value();
    assert_eq!(before,after);assert_eq!(owner.floor().value(),before["floor"]);
}
#[test]
fn resolved_target_changes_are_not_hot_ceiling_edits_or_owner_migrations(){
    let input=Inputs::new(true);let root=Root::new();
    let owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();let floor=owner.floor();drop(owner);
    for (pointer,value) in [("/target/capabilities",json!([0])),("/target/cwd/path",json!("/var/other-admin-root")),
        ("/target/cwd/root_identity",json!("c".repeat(64)))] {
        let mut installed=input.installation.value().clone();installed["enabled"]=json!(false);
        *installed.pointer_mut(pointer).unwrap()=value;
        let different=Installation::decode(&canonical(&installed).unwrap()).unwrap();
        assert_ne!(different.fingerprint(),input.installation.fingerprint(),"{pointer}");
        assert!(Owner::open(&root.store(),&different,KEY,&floor).is_err(),"{pointer}");
    }
    // A rejected reconfiguration did not replace, erase or adopt the old owner.
    assert!(Owner::open(&root.store(),&input.installation,KEY,&floor).is_ok());
}

struct Selected(Value);
impl CurrentPolicyReader for Selected {
    fn selected(&self)->climax_host_channel::Result<Value>{Ok(self.0.clone())}
}
/// Ephemeral test authority only; exercises the real native signature, policy,
/// owner and checkpoint entrance without root, subprocesses or fixture admission.
fn signed_inputs(revoked:bool)->(Inputs,Selected) {
    let mut input=Inputs::new(true);
    let corpus:Value=serde_json::from_slice(include_bytes!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let f=&corpus["fixtures"];
    let mut p=rec_hex(input.request.value(),"plan_hex","plan").unwrap().value().clone();
    p["authority"]["max_clock_skew_ms"]=json!(0);
    let key=climax_host_channel::SigningKey::ephemeral().unwrap();
    let actor=p["authority"]["actor"].clone();let entitlement=p["authority"]["entitlement"].clone();
    let mut access=f["access-binding"].clone();access["resource"]=entitlement["resource"].clone();
    let mut members=json!({});members[string(&actor["subject"]["principal_id"]).unwrap()]=json!({"principal":f["principal"],"membership":f["membership"]});
    let mut links=json!({});links[string(&actor["link"]["id"]).unwrap()]=f["login-link"].clone();
    let mut profiles=json!({});profiles[string(&actor["profile"]["id"]).unwrap()]=json!({"contract":f["provider-profile"],"retired":false,
        "successor":null,"changed_revision":7,"overlap_expires_ms":null});
    let mut bindings=json!({});bindings[string(&access["id"]).unwrap()]=access.clone();
    let mut entitlements=json!({});entitlements[string(&entitlement["id"]).unwrap()]=json!({"contract":entitlement,"revoked":revoked});
    let mut credentials=json!({});credentials[string(&actor["application"]["session_ref"]).unwrap()]=actor.clone();
    let policy=az::Policy::new(json!({"schema":"climax.control-policy/3","installation":{
        "authority_id":actor["subject"]["authority_id"],"authority_generation":1,"control_revision":7,
        "initialized":true,"maintenance":false,"issuer_fenced":false,"signing_key":key.public_key(),
        "mode":"online","offline_window_ms":1000,"semantics":"climax.authorization/1"},
        "members":members,"links":links,"profiles":profiles,"access":bindings,"entitlements":entitlements,
        "credentials":credentials,"local_credential_generation":1})).unwrap();
    p["authority"]["policy"]=policy.identity().clone();
    let mut authority=f["online-authorization"].clone();
    authority["policy"]=policy.identity().clone();authority["actor"]=actor;
    authority["entitlement"]=p["authority"]["entitlement"].clone();
    authority["resource"]=p["authority"]["entitlement"]["resource"].clone();
    authority["validity"]=json!({"issued_ms":500,"not_before_ms":0,"expires_ms":8000});
    let authority=Record::from_value(authority,"online-authorization").unwrap();
    let envelope=climax_host_channel::sign_native(&key,&authority).unwrap();
    let pd=n::digest_v2("plan",&p).unwrap();let ed=n::digest_v2("authority-evidence",envelope.value()).unwrap();
    let mut t=rec_hex(input.request.value(),"permit_hex","t1").unwrap().value().clone();
    let mut z=input.t0.value().clone();
    for v in [&mut t,&mut z] {v["plan_digest"]=json!(pd);v["authority_evidence_digest"]=json!(ed);}
    let mut q=input.request.value().clone();q["plan_hex"]=json!(hex(&canonical(&p).unwrap()));q["plan_digest"]=json!(pd);
    q["permit_hex"]=json!(hex(&canonical(&t).unwrap()));q["authority_evidence_hex"]=json!(hex(envelope.original_bytes()));
    input.request=Record::from_value(q,"helper-authorization").unwrap();input.t0=Record::from_value(z,"t0").unwrap();
    let target=authority.value()["target"].clone();let ceiling=raw_digest(&canonical(&p["authority"]["local_ceiling"]).unwrap());
    let update=json!({"schema":"climax.control-policy-update/1","authority_id":policy.identity()["authority_id"],
        "authority_generation":1,"control_revision":7,"semantics":"climax.authorization/1",
        "policy_digest":policy.identity()["policy_digest"],"host":target,"observed_ceiling_digest":ceiling,
        "mode":"online","offline_window_ms":1000,"maintenance":false,"affected":[]});
    let selected=json!({"trust":{"authority_id":policy.identity()["authority_id"],"authority_generation":"1",
        "public_key_hex":hex(&key.public_key()),"key_ref":authority.value()["key_ref"],"target":target,
        "enrollment_ceiling_digest":ceiling},"selected":{"policy":policy.value(),"update":update,
            "signed":key.sign("climax.control-policy-update/1",&update).unwrap()},"quarantine":false,
        "revision":8,"last_now_ms":0,"profiles":[{"identity":p["identity"],"ceiling":p["authority"]["local_ceiling"],
            "workspace_ceiling":p["authority"]["workspace_ceiling"],"run_as_ceiling":p["authority"]["run_as_ceiling"]}]});
    (input,Selected(selected))
}
#[test]
fn real_signed_admission_publishes_external_spend_floor_before_launch_token(){
    let (input,reader)=signed_inputs(false);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
    let plan=rec_hex(input.request.value(),"plan_hex","plan").unwrap();
    owner.reserve_admission(&plan,&input.t0,&[],string(&input.request.value()["attempt_id"]).unwrap(),
        string(&input.request.value()["nonce"]).unwrap(),1000).unwrap();
    let token=match owner.consume(&input.request,&input.t0,&[],|| Ok(Time{now_ms:1000,skew_ms:0}),&reader).unwrap(){
        StartDecision::Start(token)=>token,StartDecision::Replay(_)=>panic!("fresh admission unexpectedly replayed"),
    };
    assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),owner.floor());
    assert_eq!(owner.floor().sequence,2);assert_eq!(owner.evidence_for(token.key()).unwrap().value()["state"],"possible_start");
    let floor=owner.floor();drop(token);
    assert!(matches!(owner.consume(&input.request,&input.t0,&[],|| Ok(Time{now_ms:100_000,skew_ms:0}),&Denied).unwrap(),StartDecision::Replay(_)));
    assert_eq!(owner.floor(),floor);
}
// A hostile authority/time fixture must first satisfy logical admission. A
// missing reservation must never be an alternate reason for these tests to pass.
fn reserve_signed_input(owner:&mut Owner,input:&Inputs)->Floor {
    let plan=rec_hex(input.request.value(),"plan_hex","plan").unwrap();
    let ack=owner.reserve_admission(&plan,&input.t0,&[],string(&input.request.value()["attempt_id"]).unwrap(),
        string(&input.request.value()["nonce"]).unwrap(),1000).unwrap();
    assert_eq!(ack["schema"],"climax.admin-reservation/1");
    assert_eq!(ack["capability"],RESERVATION_CAPABILITY);assert_eq!(ack["status"],"reserved");
    assert_eq!(ack["owner"],plan.value()["owner"]);
    assert_eq!(ack["attempt_id"],input.request.value()["attempt_id"]);
    assert_eq!(ack["nonce"],input.request.value()["nonce"]);
    let floor=owner.floor();assert_eq!(floor.sequence,1);assert_eq!(ack["floor"],floor.value());
    assert_eq!(owner.state.reservations.len(),1);assert!(owner.state.attempts.is_empty());
    floor
}
#[test]
fn signed_but_revoked_or_expired_authority_never_consumes(){
    for (revoked,now) in [(true,1000),(false,8000)] {
        let (input,reader)=signed_inputs(revoked);let root=Root::new();
        let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
        let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
        let initial=reserve_signed_input(&mut owner,&input);
        let error=owner.consume(&input.request,&input.t0,&[],|| Ok(Time{now_ms:now,skew_ms:0}),&reader)
            .err().unwrap().to_string();
        assert_eq!(error,if revoked {"entitlement_required"}else{"expired"});
        assert_eq!(owner.floor(),initial);assert!(owner.state.attempts.is_empty());
        assert_eq!(owner.state.reservations.len(),1);
        assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),initial);
    }
}

fn another_attempt(input:&Inputs)->Record {
    let mut q=input.request.value().clone();
    let mut t=rec_hex(&q,"permit_hex","t1").unwrap().value().clone();
    t["attempt_id"]=json!("attempt-after-completion");t["nonce"]=json!("nonce-after-completion");
    q["attempt_id"]=t["attempt_id"].clone();q["nonce"]=t["nonce"].clone();
    q["permit_hex"]=json!(hex(&canonical(&t).unwrap()));
    Record::from_value(q,"helper-authorization").unwrap()
}
#[test]
fn unproven_physical_cleanup_blocks_new_admission_after_reopen(){
    for (exit,cleanup,residue) in [(Exit::Unknown,false,true),(Exit::Nonzero,false,true),(Exit::Nonzero,false,false)] {
        let input=Inputs::new(true);let root=Root::new();
        let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
        owner.append(input.event("consume")).unwrap();let token=input.token(&owner);owner.started(&token).unwrap();
        let code=if exit==Exit::Nonzero {owner.command_exit(&token,0,exit,Some(23)).unwrap();Some(23)}else{None};
        let before=owner.complete(&token,Completion{exit,exit_code:code,cleanup,residue,
            stdout_eof:true,stderr_eof:true,cancelled:false}).unwrap().value();
        assert!(owner.state.attempts[&input.key()].completed);
        assert!(!owner.state.attempts[&input.key()].physically_resolved());
        let next=another_attempt(&input);let floor=owner.floor();
        let result=owner.consume(&next,&input.t0,&[],|| panic!("unresolved owner must deny before clock"),&Denied);
        assert_eq!(result.err().unwrap().to_string(),"admin_outcome_unknown");
        assert_eq!(owner.floor(),floor);drop(owner);
        let mut reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
        // Do not replace the original unknown/failed-cleanup receipt with a
        // fabricated clean absence or forget it merely because the monitor died.
        assert_eq!(reopened.floor(),floor);
        assert_eq!(reopened.evidence_for(&input.key()).unwrap().value(),before);
        let result=reopened.consume(&next,&input.t0,&[],|| panic!("reopen must retain the physical barrier"),&Denied);
        assert_eq!(result.err().unwrap().to_string(),"admin_outcome_unknown");
        assert!(matches!(reopened.consume(&input.request,&input.t0,&[],
            || panic!("retained replay is not fresh admission"),&Denied).unwrap(),StartDecision::Replay(_)));
        assert_eq!(reopened.floor(),floor);
    }
}
#[test]
fn known_exit_and_proven_process_cleanup_resolves_only_the_physical_barrier(){
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    owner.append(input.event("consume")).unwrap();let token=input.token(&owner);owner.started(&token).unwrap();
    owner.command_exit(&token,0,Exit::Nonzero,Some(23)).unwrap();
    let mut completion=completed();completion.stdout_eof=false;completion.stderr_eof=false;
    let evidence=owner.complete(&token,completion).unwrap().value();
    assert!(owner.state.attempts[&input.key()].physically_resolved());
    assert_eq!(evidence["receipt"]["facts"]["output"],"unknown");
    let floor=owner.floor();drop(owner);
    let mut reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    let next=another_attempt(&input);
    let result=reopened.consume(&next,&input.t0,&[],|| Ok(Time{now_ms:1000,skew_ms:0}),&Denied);
    assert_eq!(result.err().unwrap().to_string(),"fixture_current_policy_unavailable");
    assert_eq!(reopened.evidence_for(&input.key()).unwrap().value(),evidence);
    assert_eq!(reopened.floor(),floor);
}

struct AdvancingReader<'a> {
    selected:&'a Selected,now:&'a std::cell::Cell<u64>,advance_to:u64,calls:std::cell::Cell<usize>,
}
impl CurrentPolicyReader for AdvancingReader<'_> {
    fn selected(&self)->climax_host_channel::Result<Value>{
        self.calls.set(self.calls.get()+1);self.now.set(self.advance_to);self.selected.selected()
    }
}
#[test]
fn permit_or_evidence_expiring_during_protected_policy_read_never_consumes(){
    for expiry in [7000,8000] {
        let (input,selected)=signed_inputs(false);let root=Root::new();
        let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
        let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
        let initial=reserve_signed_input(&mut owner,&input);let now=std::cell::Cell::new(1000);
        let reader=AdvancingReader{selected:&selected,now:&now,advance_to:expiry,calls:std::cell::Cell::new(0)};
        let clock_calls=std::cell::Cell::new(0);
        let result=owner.consume(&input.request,&input.t0,&[],|| {
            clock_calls.set(clock_calls.get()+1);Ok(Time{now_ms:now.get(),skew_ms:0})
        },&reader);
        assert_eq!(result.err().unwrap().to_string(),"expired",
            "expiry {expiry} must reject at the intended time guard");
        assert_eq!(reader.calls.get(),1);assert_eq!(clock_calls.get(),2);
        assert_eq!(owner.floor(),initial);assert!(owner.state.attempts.is_empty());
        assert_eq!(owner.state.reservations.len(),1);
        assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),initial);
    }
}
#[test]
fn final_clock_is_sampled_after_validation_and_must_not_rollback_or_fail(){
    for final_now in [None,Some(999),Some(7000)] {
        let (input,reader)=signed_inputs(false);let root=Root::new();
        let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
        let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
        let initial=reserve_signed_input(&mut owner,&input);
        let mut calls=0;
        let result=owner.consume(&input.request,&input.t0,&[],|| {
            calls+=1;
            if calls==1 {Ok(Time{now_ms:1000,skew_ms:0})}
            else {final_now.map(|now_ms|Time{now_ms,skew_ms:0}).ok_or_else(||"fixture_clock_failed".into())}
        },&reader);
        let expected=match final_now {None=>"fixture_clock_failed",Some(999)=>"untrusted_time",Some(7000)=>"expired",_=>unreachable!()};
        assert_eq!(result.err().unwrap().to_string(),expected);assert_eq!(calls,2);
        assert_eq!(owner.floor(),initial);assert!(owner.state.attempts.is_empty());
        assert_eq!(owner.state.reservations.len(),1);
        assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),initial);
    }
}
#[test]
fn delayed_policy_read_consumes_at_fresh_post_validation_time_from_one_snapshot(){
    let (input,selected)=signed_inputs(false);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
    let plan=rec_hex(input.request.value(),"plan_hex","plan").unwrap();
    owner.reserve_admission(&plan,&input.t0,&[],string(&input.request.value()["attempt_id"]).unwrap(),
        string(&input.request.value()["nonce"]).unwrap(),1000).unwrap();
    let now=std::cell::Cell::new(1000);
    let reader=AdvancingReader{selected:&selected,now:&now,advance_to:2000,calls:std::cell::Cell::new(0)};
    let mut calls=0;
    assert!(matches!(owner.consume(&input.request,&input.t0,&[],|| {
        calls+=1;Ok(Time{now_ms:now.get(),skew_ms:0})
    },&reader).unwrap(),StartDecision::Start(_)));
    assert_eq!(calls,2);assert_eq!(reader.calls.get(),1);
    assert_eq!(owner.state.last_now_ms,2000);assert_eq!(owner.store.events.last().unwrap().1["now_ms"],2000);
    assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),owner.floor());
}

#[path = "prestart_tests.rs"]
mod prestart_tests;

#[path = "policy_update_tests.rs"]
mod policy_update_tests;

#[path = "reservation_tests.rs"]
mod reservation_tests;

#[test]
fn capacity_guard_refuses_before_admin_journal_and_acknowledges_only_after_floor_and_wal() {
    use std::cell::Cell;
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
    let initial=owner.floor();let calls=Cell::new(0);
    let database=fs::read(root.store().join("helper.sqlite3")).unwrap();
    let external=fs::read(&checkpoint).unwrap();
    let error=owner.append_guarded(input.event("consume"),|pending| {
        let (state,event)=(pending.before,pending.event);
        calls.set(calls.get()+1);assert!(state.attempts.is_empty());assert_eq!(event["kind"],"consume");
        Err::<(),_>("capacity_completion_exhausted".into())
    },|()|panic!("refusal cannot acknowledge")).unwrap_err();
    assert_eq!(error.to_string(),"capacity_completion_exhausted");assert_eq!(calls.get(),1);
    assert_eq!(owner.floor(),initial);assert!(!owner.checkpoint_poisoned);
    assert_eq!(fs::read(root.store().join("helper.sqlite3")).unwrap(),database);
    assert_eq!(fs::read(&checkpoint).unwrap(),external);
    owner.append_guarded(input.event("consume"),|_| {
        assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),initial);
        Ok("original")
    },|original| {
        assert_eq!(original,"original");
        assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap().sequence,1);
        assert_eq!(fs::metadata(root.store().join("helper.sqlite3-wal")).unwrap().len(),0);Ok(())
    }).unwrap();
    let token=input.token(&owner);
    assert!(owner.append_guarded(json!({"kind":"started","key":token.key}),|_|Ok(()),
        |()|Err("capacity_ack_failed".into())).is_err());
    assert!(owner.checkpoint_poisoned);assert!(owner.complete(&token,completed()).is_err());
    let minimum=Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap();
    assert_eq!(minimum.sequence,2);drop(owner);
    let mut reopened=Owner::open(&root.store(),&input.installation,KEY,&minimum).unwrap();
    reopened.attach_checkpoint(&checkpoint).unwrap();
    assert_eq!(reopened.evidence_for(&input.key()).unwrap().value()["state"],"unknown");
    assert!(matches!(reopened.consume(&input.request,&input.t0,&[],||Ok(Time{now_ms:u64::MAX,skew_ms:0}),&Denied).unwrap(),StartDecision::Replay(_)));
}

#[test]
fn completion_capacity_admin_charges_exact_original_and_mac_floor() {
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
    let plan=rec_hex(input.request.value(),"plan_hex","plan").unwrap();
    let p=plan.value();
    let original=json!({"host":{"host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"]},
        "broker":p["components"]["broker"],"operation_id":p["owner"]["operation_id"],
        "request_digest":p["request_fingerprint"],"retry_digest":input.t0.value()["retry_slot"],
        "route":"admin","generation":1,"native_owner":p["components"]["helper"]});
    let limits=json!({"events":store::MAX_EVENTS,"attempts":MAX_ATTEMPTS,"exchanges":0});
    let append=|owner:&mut Owner,event:Value,charge:&str| {
        let before=owner.floor();
        owner.append_guarded(event,|pending| {
            let actual=capacity::describe(pending,&limits)?;
            assert_eq!(actual.charge,charge);assert_eq!(actual.original,original);
            assert_eq!(actual.before["floor_sha256"],raw_digest(&canonical(&before.value()).unwrap()));
            assert_eq!(actual.after["floor_sha256"],raw_digest(&canonical(&pending.after_floor.value()).unwrap()));
            assert_eq!(actual.after["used"]["events"],before.sequence+1);
            assert_eq!(actual.after["used"]["attempts"],1);
            assert_eq!(actual.after["used"]["exchanges"],0);
            Ok(())
        },|()|Ok(())).unwrap();
        assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),owner.floor());
        assert_eq!(fs::metadata(root.store().join("helper.sqlite3-wal")).unwrap().len(),0);
    };
    let reservation=json!({"kind":"reserve","semantics":RESERVATION_CAPABILITY,
        "plan_hex":hex(plan.original_bytes()),"t0_hex":hex(input.t0.original_bytes()),
        "attempt_id":input.request.value()["attempt_id"],"nonce":input.request.value()["nonce"],
        "transition_bytes":reservation::transition_bytes(&plan,&input.t0).unwrap(),"now_ms":1000});
    append(&mut owner,reservation,"grant");
    append(&mut owner,input.event("consume"),"grant");
    let token=input.token(&owner);
    append(&mut owner,json!({"kind":"started","key":token.key}),"operation");
    append(&mut owner,json!({"kind":"output","key":token.key,"stream":"stdout","bytes_hex":hex(b"original-output"),"truncated":false}),"operation");
    append(&mut owner,json!({"kind":"command_exit","key":token.key,"index":0,"exit":"zero","exit_code":0}),"operation");
    append(&mut owner,json!({"kind":"complete","key":token.key,"exit":"zero","exit_code":0,
        "cleanup":true,"residue":false,"stdout_eof":true,"stderr_eof":true,"cancelled":false}),"operation");
    let evidence=owner.evidence_for(&input.key()).unwrap().value().clone();let floor=owner.floor();
    drop(owner);
    let mut reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    reopened.attach_checkpoint(&checkpoint).unwrap();
    assert_eq!(reopened.evidence_for(&input.key()).unwrap().value(),evidence);
    assert_eq!(reopened.floor(),floor);
    println!("ADMIN_NATIVE_CAPACITY exact_original=true reserve_and_consume_grants=true MAC_floor=true output=true final_receipt=true restart=true captured_eof_only=true no_execution=true");
}
#[test]
fn completion_capacity_admin_uncertain_prepare_preserves_original_journal() {
    let input=Inputs::new(true);let root=Root::new();
    let mut owner=Owner::create(&root.store(),&input.installation,KEY).unwrap();
    let checkpoint=initial_checkpoint(&root,&owner.floor());owner.attach_checkpoint(&checkpoint).unwrap();
    let floor=owner.floor();let before=fs::read(root.store().join("helper.sqlite3")).unwrap();
    assert_eq!(owner.append_guarded(input.event("consume"),|_|Err::<(),_>("capacity_prepare_uncertain".into()),
        |()|panic!("uncertain preparation cannot acknowledge")).unwrap_err().to_string(),"capacity_prepare_uncertain");
    assert_eq!(owner.floor(),floor);assert!(owner.checkpoint_poisoned);
    assert_eq!(fs::read(root.store().join("helper.sqlite3")).unwrap(),before);
    assert_eq!(Floor::decode(&committed(&fs::read(&checkpoint).unwrap()).unwrap()).unwrap(),floor);
    drop(owner);
    let reopened=Owner::open(&root.store(),&input.installation,KEY,&floor).unwrap();
    assert!(reopened.state.attempts.is_empty());
}

#[path="capacity_runtime_tests.rs"]
mod capacity_runtime_tests;
