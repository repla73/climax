use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64,Ordering};
struct Scratch(PathBuf);
impl Scratch {fn new()->Self{static NEXT:AtomicU64=AtomicU64::new(0);let p=PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("private fixture root"))
    .join(format!("bootstrap-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
    fs::create_dir(&p).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).unwrap();Self(p)}}
impl Drop for Scratch{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn request()->Value{json!({"plan_sha256":"a".repeat(64),"display_name":"Explicit owner"})}
fn fixture()->(Scratch,PathBuf,PathBuf,Value){let s=Scratch::new();let root=s.0.join("native");let custody=s.0.join("custody.json");let r=prepare(&root,&custody,&request()).unwrap();(s,root,custody,r)}
#[test]
fn private_custody_precedes_genesis_and_receipt_never_discloses_secrets(){
    let(_s,root,custody,r)=fixture();assert!(!root.exists());assert_eq!(prepare(&root,&custody,&request()).unwrap(),r);
    let(saved,_,_)=load(&custody,&root,None).unwrap();let out=r.to_string();
    for secret in [&saved.signing_key_hex,&saved.recovery,&saved.setup_claim]{assert!(!out.contains(secret));}
    assert_eq!(fs::metadata(&custody).unwrap().mode()&0o777,0o600);
    for input in [json!({"plan_sha256":"b".repeat(64),"display_name":"Explicit owner"}),json!({"plan_sha256":"a".repeat(64),"display_name":"Someone else"})]{
        let before=bytes(&custody).unwrap();assert!(prepare(&root,&custody,&input).is_err());assert_eq!(bytes(&custody).unwrap(),before);}
}
#[test]
fn custody_publication_response_loss_reuses_exact_native_identity(){
    for stage in ["after_custody_pending","after_custody"]{let s=Scratch::new();let root=s.0.join("native");let custody=s.0.join("custody.json");
        FAULT.with(|f|f.set(Some(stage)));assert_eq!(prepare(&root,&custody,&request()).unwrap_err(),"prepared_test_fault");FAULT.with(|f|f.set(None));
        let original=if custody.exists(){bytes(&custody).unwrap()}else{bytes(&custody.with_extension("pending")).unwrap()};
        let result=prepare(&root,&custody,&request()).unwrap();assert_eq!(bytes(&custody).unwrap(),original);assert_eq!(result["custody_sha256"],hash(&original));assert!(!root.exists());}
}
fn sync_points(parent:&Path)->Vec<(PathBuf,usize)> {
    let mut seen=std::collections::BTreeMap::<PathBuf,usize>::new();
    SYNC_EVENTS.with(|events|events.borrow().iter().map(|path|{
        let relative=path.strip_prefix(parent).unwrap().to_path_buf();
        let count=seen.entry(relative.clone()).or_default();let occurrence=*count;*count+=1;(relative,occurrence)
    }).collect())
}
fn sync_failure(path:PathBuf,occurrence:usize){
    SYNC_EVENTS.with(|events|events.borrow_mut().clear());
    SYNC_FAILURE.with(|failure|*failure.borrow_mut()=Some((path,occurrence)));
}
fn clear_sync(){
    SYNC_EVENTS.with(|events|events.borrow_mut().clear());
    SYNC_FAILURE.with(|failure|*failure.borrow_mut()=None);
}
#[test]
fn custody_real_write_and_rename_sync_errors_preserve_original_identity(){
    // Every actual fsync site is exercised with one injected failure. This is
    // process-visible retry evidence, not a simulated power-loss qualification.
    let baseline=Scratch::new();clear_sync();
    prepare(&baseline.0.join("native"),&baseline.0.join("custody.json"),&request()).unwrap();
    let points=sync_points(&baseline.0);assert!(points.len()>=7);
    for(relative,occurrence)in points{
        let s=Scratch::new();let root=s.0.join("native");let custody=s.0.join("custody.json");
        sync_failure(s.0.join(relative),occurrence);
        assert_eq!(prepare(&root,&custody,&request()).unwrap_err(),"prepared_test_sync_fault");
        let retained=if custody.exists(){Some(custody.clone())}else if custody.with_extension("pending").exists(){Some(custody.with_extension("pending"))}else{None};
        let original=retained.map(|p|(fs::metadata(&p).unwrap().ino(),bytes(&p).unwrap()));
        clear_sync();prepare(&root,&custody,&request()).unwrap();
        if let Some((inode,raw))=original{assert_eq!(fs::metadata(&custody).unwrap().ino(),inode);assert_eq!(bytes(&custody).unwrap(),raw);}
        // An exact visible final file cannot bypass either retry barrier.
        for(path,occurrence)in [(custody.clone(),0),(s.0.clone(),1)]{
            sync_failure(path,occurrence);assert_eq!(prepare(&root,&custody,&request()).unwrap_err(),"prepared_test_sync_fault");
        }
        clear_sync();prepare(&root,&custody,&request()).unwrap();assert!(!root.exists());
    }
}
#[test]
fn root_key_and_custody_barriers_resume_fresh_and_exact_existing_files(){
    for reuse in [false,true]{
        let(s,root,custody,r)=fixture();let(saved,_,_)=load(&custody,&root,None).unwrap();
        let original_intent=saved.intent.clone();let input=json!({"custody_sha256":r["custody_sha256"],"clock_uncertainty_ms":0});
        FAULT.with(|f|f.set(Some("before_genesis")));
        if reuse{assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_test_fault");}
        clear_sync();assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_test_fault");
        let points=sync_points(&s.0);assert!(points.len()>=8);FAULT.with(|f|f.set(None));
        for(relative,occurrence)in points{
            let(s,root,custody,r)=fixture();let(saved,_,_)=load(&custody,&root,None).unwrap();
            let input=json!({"custody_sha256":r["custody_sha256"],"clock_uncertainty_ms":0});
            FAULT.with(|f|f.set(Some("before_genesis")));
            if reuse{assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_test_fault");}
            let relative=relative.to_string_lossy().replace(&original_intent,&saved.intent);
            sync_failure(s.0.join(relative),occurrence);
            assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_test_sync_fault");
            let retained=[custody.clone(),root.join("SETUP-INTENT"),root.join("signing.pk8")].into_iter()
                .filter(|path|path.exists()).map(|path|{let inode=fs::metadata(&path).unwrap().ino();let raw=bytes(&path).unwrap();(path,inode,raw)}).collect::<Vec<_>>();
            clear_sync();assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_test_fault");
            for(path,inode,raw)in retained{assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(bytes(&path).unwrap(),raw);}
            assert!(!root.join("GENESIS").exists());FAULT.with(|f|f.set(None));
        }
    }
}
#[test]
fn custody_known_key_and_root_proof_continue_actual_empty_and_partial_writes(){
    for key_file in [false,true]{for cut in [0,1,7,31]{
        let(_s,root,custody,r)=fixture();let(saved,_,_)=load(&custody,&root,None).unwrap();
        let path=if key_file{root.join("signing.pk8")}else{
            root.with_file_name(format!(".native-{}",saved.intent)).join("SETUP-INTENT.pending")};
        let input=json!({"custody_sha256":r["custody_sha256"],"clock_uncertainty_ms":0});
        WRITE_FAILURE.with(|f|*f.borrow_mut()=Some((path.clone(),cut)));
        assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_custody");
        let inode=fs::metadata(&path).unwrap().ino();let prefix=bytes(&path).unwrap();assert_eq!(prefix.len(),cut);
        FAULT.with(|f|f.set(Some("before_genesis")));
        assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_test_fault");FAULT.with(|f|f.set(None));
        let final_path=if key_file{root.join("signing.pk8")}else{root.join("SETUP-INTENT")};
        assert_eq!(fs::metadata(&final_path).unwrap().ino(),inode);assert!(bytes(&final_path).unwrap().starts_with(&prefix));
        if key_file{assert_eq!(bytes(&final_path).unwrap(),unhex(&saved.signing_key_hex).unwrap());}
        assert!(!root.join("GENESIS").exists());
    }}
}
#[test]
fn unknown_first_custody_short_write_is_retained_without_regenerating_identity(){
    for cut in [0,1,31]{let s=Scratch::new();let root=s.0.join("native");let custody=s.0.join("custody.json");
        let pending=custody.with_extension("pending");WRITE_FAILURE.with(|f|*f.borrow_mut()=Some((pending.clone(),cut)));
        assert_eq!(prepare(&root,&custody,&request()).unwrap_err(),"prepared_custody");
        let before=(fs::metadata(&pending).unwrap().ino(),bytes(&pending).unwrap());
        assert!(prepare(&root,&custody,&request()).is_err());
        assert_eq!((fs::metadata(&pending).unwrap().ino(),bytes(&pending).unwrap()),before);assert!(!root.exists());assert!(!custody.exists());
    }
}
#[test]
fn known_key_refuses_foreign_prefix_mode_and_symlink_without_mutation(){
    let(s,root,custody,r)=fixture();let(saved,key,fingerprint)=load(&custody,&root,None).unwrap();
    prepared_root(&root,&saved,&key,&fingerprint).unwrap();let path=root.join("signing.pk8");write_new(&path,b"foreign").unwrap();
    let input=json!({"custody_sha256":r["custody_sha256"],"clock_uncertainty_ms":0});let inode=fs::metadata(&path).unwrap().ino();
    assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_custody_mismatch");
    assert_eq!(bytes(&path).unwrap(),b"foreign");assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    // The following explicit fixture edits construct rejected test inputs only.
    fs::write(&path,[]).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();
    assert!(initialize(&root,&custody,&input).is_err());assert_eq!(fs::metadata(&path).unwrap().len(),0);
    fs::remove_file(&path).unwrap();let outside=s.0.join("outside");write_new(&outside,b"").unwrap();std::os::unix::fs::symlink(&outside,&path).unwrap();
    assert!(initialize(&root,&custody,&input).is_err());assert!(bytes(&outside).unwrap().is_empty());
}
#[test]
fn custody_and_root_rename_errors_retry_exact_published_inodes(){
    for after in [false,true]{
        let s=Scratch::new();let root=s.0.join("native");let custody=s.0.join("custody.json");
        RENAME_FAILURE.with(|f|*f.borrow_mut()=Some((custody.clone(),after)));
        assert_eq!(prepare(&root,&custody,&request()).unwrap_err(),"prepared_custody");
        let retained=if after{custody.clone()}else{custody.with_extension("pending")};
        let inode=fs::metadata(&retained).unwrap().ino();let raw=bytes(&retained).unwrap();
        prepare(&root,&custody,&request()).unwrap();assert_eq!(fs::metadata(&custody).unwrap().ino(),inode);assert_eq!(bytes(&custody).unwrap(),raw);
        for marker in [false,true]{
            let(_s,root,custody,_)=fixture();let(saved,key,fingerprint)=load(&custody,&root,None).unwrap();
            let stage=root.with_file_name(format!(".native-{}",saved.intent));
            let destination=if marker{stage.join("SETUP-INTENT")}else{root.clone()};
            RENAME_FAILURE.with(|f|*f.borrow_mut()=Some((destination,after)));
            assert_eq!(prepared_root(&root,&saved,&key,&fingerprint).unwrap_err(),"prepared_custody");
            let retained=if root.exists(){root.join("SETUP-INTENT")}else if stage.join("SETUP-INTENT").exists(){stage.join("SETUP-INTENT")}else{stage.join("SETUP-INTENT.pending")};
            let before=(fs::metadata(&retained).unwrap().ino(),bytes(&retained).unwrap());
            prepared_root(&root,&saved,&key,&fingerprint).unwrap();let final_path=root.join("SETUP-INTENT");
            assert_eq!((fs::metadata(&final_path).unwrap().ino(),bytes(&final_path).unwrap()),before);
        }
    }
}
#[test]
fn root_publication_resumes_same_intent_without_adopting_foreign_state(){
    for stage in ["after_root_reservation","after_root_proof","before_root_publication","after_root_publication"]{
        let(_s,root,custody,r)=fixture();let(saved,key,fingerprint)=load(&custody,&root,None).unwrap();
        FAULT.with(|f|f.set(Some(stage)));assert_eq!(prepared_root(&root,&saved,&key,&fingerprint).unwrap_err(),"prepared_test_fault");FAULT.with(|f|f.set(None));
        let marker=prepared_root(&root,&saved,&key,&fingerprint).unwrap();assert_eq!(marker["custody_sha256"],r["custody_sha256"]);
        assert_eq!(verify_root(&root,&saved,&key,&fingerprint).unwrap(),marker);
    }
    let(_s,root,custody,_)=fixture();fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
    write_new(&root.join("unrelated"),b"retain").unwrap();let(saved,key,fingerprint)=load(&custody,&root,None).unwrap();
    assert!(prepared_root(&root,&saved,&key,&fingerprint).is_err());assert_eq!(bytes(&root.join("unrelated")).unwrap(),b"retain");
}
#[test]
fn custody_tamper_symlink_and_path_collisions_fail_before_native_bytes(){
    let(s,root,custody,_)=fixture();let raw=bytes(&custody).unwrap();
    let mut altered:Value=serde_json::from_slice(&raw).unwrap();altered["authority"]=json!("not-canonical-authority-1234567890");
    fs::write(&custody,canonical(&altered).unwrap()).unwrap();assert!(load(&custody,&root,None).is_err());assert!(!root.exists());
    fs::write(&custody,&raw).unwrap();let alias=s.0.join("alias.json");std::os::unix::fs::symlink(&custody,&alias).unwrap();assert!(prepare(&root,&alias,&request()).is_err());
    assert_eq!(prepare(&root,&s.0.join("collision.lock"),&request()).unwrap_err(),"prepared_path_collision");
    fs::set_permissions(&custody,fs::Permissions::from_mode(0o644)).unwrap();assert!(load(&custody,&root,None).is_err());assert!(!root.exists());
}
fn profiles()->Value{
    let corpus:Value=serde_json::from_slice(include_bytes!("../../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let request=&corpus["fixtures"]["public-request"];let mut physical=serde_json::Map::new();
    for field in ["host_ref","host_generation","workspace","run_as","profile","broker"]{physical.insert(field.into(),request["target_identity"][field].clone());}
    json!([{"identity":physical,"ceiling":request["bounds"],"workspace_ceiling":request["bounds"],"run_as_ceiling":request["bounds"]}])
}
#[test]
fn maximum_uses_native_meet_and_exact_physical_identity(){
    let p=profiles();let report=check_maximum(&json!({"profiles":p})).unwrap();assert_eq!(report["bounds"][0],p[0]["ceiling"]);
    let mut bad=p.clone();bad[0]["ceiling"]["run_as"]=json!("another");assert!(check_maximum(&json!({"profiles":bad})).is_err());
    let mut bad=p.clone();bad[0]["identity"]["workspace"]["ref"]=json!("another");assert!(check_maximum(&json!({"profiles":bad})).is_err());
    assert!(check_maximum(&json!({"profiles":[p[0].clone(),p[0].clone()]})).is_err());
}
#[test]
fn prepared_control_rejects_foreign_intent_and_general_admin_operations(){
    let(_s,root,custody,_)=fixture();let(mut saved,_,_)=load(&custody,&root,None).unwrap();let profiles=profiles();
    let plan=json!({"schema":"climax.bootstrap-plan/1","installation":{"layout":{"authority_root":root}},"choices":{"display_name":saved.display_name},
        "profiles":profiles,"identity":profiles[0]["identity"]});saved.plan_sha256=hash(&canonical(&plan).unwrap());
    assert!(command_allowed(&plan,&saved,"owner",&json!({"command":"status"}),None).is_ok());
    for command in [json!({"command":"finish_setup"}),json!({"command":"inspect","view":"sessions"}),
        json!({"command":"manage","mutation":{"operation":"create_principal"}}),json!({"command":"manage","mutation":{"operation":"configure"}})]{
        assert!(command_allowed(&plan,&saved,"owner",&command,None).is_err());}
    let mut changed=plan.clone();changed["choices"]["display_name"]=json!("other");assert!(command_allowed(&changed,&saved,"owner",&json!({"command":"status"}),None).is_err());
}
#[test]
fn prepared_registration_status_is_private_and_bound_to_the_original_review(){
    let scratch=Scratch::new();
    let root=scratch.0.join("native");
    let custody=scratch.0.join("custody.json");
    let setup=scratch.0.join("setup");
    fs::create_dir(&setup).unwrap();
    fs::set_permissions(&setup,fs::Permissions::from_mode(0o700)).unwrap();
    let plan=json!({"schema":"climax.bootstrap-plan/1","installation":{"layout":{"authority_root":root}},
        "choices":{"display_name":"Local owner","clock_uncertainty_ms":0},"identity":{
            "host_ref":"host","host_generation":"1","broker":{"ref":"broker","generation":"1"}}});
    let plan_sha=hash(&canonical(&plan).unwrap());
    let receipt=prepare(&root,&custody,&json!({"plan_sha256":plan_sha,"display_name":"Local owner"})).unwrap();
    let initialized=initialize(&root,&custody,&json!({"custody_sha256":receipt["custody_sha256"],"clock_uncertainty_ms":0})).unwrap();
    let run=|command:Value|control(&root,&custody,&json!({"plan":plan,"command":command}));
    let status=run(json!({"command":"status"})).unwrap();
    let attempt="1".repeat(32);
    let review=json!({"schema":"climax.host-bootstrap-review/1","review_attempt":attempt,
        "plan_sha256":plan_sha,"authority":receipt["authority"],"principal":initialized["owner"]["object_ids"][0],
        "target":{"host_ref":"host","host_generation":"1","broker_ref":"broker","broker_generation":"1"},
        "revision":status["revision"]});
    let raw=canonical(&review).unwrap();
    write_new(&setup.join(format!("host-review-{attempt}.json")),&raw).unwrap();
    let query=json!({"command":"host_registration_status","attempt":attempt,"review_sha256":hash(&raw)});
    assert_eq!(run(query.clone()).unwrap(),json!({"revision":status["revision"],"registered":false}));
    for (key,value) in [("attempt",json!("../custody")),("review_sha256",json!("0".repeat(64))),("request_id",json!("foreign"))]{
        let mut changed=query.clone();changed[key]=value;assert!(run(changed).is_err());
    }
    assert!(run(json!({"command":"management_receipt","request_id":"foreign"})).is_err());
    assert_eq!(run(json!({"command":"status"})).unwrap(),status);
}
#[test]
fn completed_bootstrap_replays_original_challenge_but_refuses_new_one(){
    let plan=json!({"identity":{"host_ref":"chosen-host"}});
    let hosts=json!({"next":null,"items":[{"id":"chosen-host","value":{"registration":{"enrollment":{"policy":{"control_revision":"3"}}}}}]});
    assert!(completed_challenge_allowed(&plan,&json!({"expected_revision":2}),&hosts).is_ok());
    for revision in [0,1,3,4,u64::MAX]{
        assert!(completed_challenge_allowed(&plan,&json!({"expected_revision":revision}),&hosts).is_err());
    }
    let mut incomplete=hosts.clone();incomplete["next"]=json!("more");
    assert!(completed_challenge_allowed(&plan,&json!({"expected_revision":2}),&incomplete).is_err());
}
#[test]
fn review_digest_request_ids_keep_native_length_and_exact_revision_scope(){
    let intent="a".repeat(32);let review="b".repeat(64);
    for revision in [0,2,u64::MAX]{for begin in [false,true]{
        let id=format!("{intent}-h-{revision}-{review}-{}",if begin{"b"}else{"r"});assert!(id.len()<=128);
        assert!(prepared_request_id(&json!(id),&intent,revision,begin));
        assert!(!prepared_request_id(&json!(id),&intent,revision,!begin));
        assert!(!prepared_request_id(&json!(id),&"c".repeat(32),revision,begin));
    }}
    assert!(!prepared_request_id(&json!(format!("{intent}-h-2-not-a-review-b")),&intent,2,true));
    assert!(!prepared_request_id(&json!(format!("{intent}-host-2-begin")),&intent,2,true));
}
#[test]
#[ignore="requires qualified ext4/XFS/Btrfs and private CLIMAX_TEST_ROOT; no filesystem bypass"]
fn durable_prepared_genesis_owner_and_publication_resume(){
    for stage in ["before_genesis","after_genesis","after_owner","before_publication"]{
        let(_s,root,custody,r)=fixture();let input=json!({"custody_sha256":r["custody_sha256"],"clock_uncertainty_ms":0});
        FAULT.with(|f|f.set(Some(stage)));assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_test_fault");FAULT.with(|f|f.set(None));
        let first=initialize(&root,&custody,&input).unwrap();let second=initialize(&root,&custody,&input).unwrap();assert_eq!(first["owner"],second["owner"]);
        assert_eq!(first["owner"]["object_ids"].as_array().unwrap().len(),1);assert_eq!(first["floor"],second["floor"]);
    }
    for cut in [0,17]{
        let(_s,root,custody,r)=fixture();let key_path=root.join("signing.pk8");
        let input=json!({"custody_sha256":r["custody_sha256"],"clock_uncertainty_ms":0});
        WRITE_FAILURE.with(|f|*f.borrow_mut()=Some((key_path.clone(),cut)));
        assert_eq!(initialize(&root,&custody,&input).unwrap_err(),"prepared_custody");
        let inode=fs::metadata(&key_path).unwrap().ino();let first=initialize(&root,&custody,&input).unwrap();
        let second=initialize(&root,&custody,&input).unwrap();assert_eq!(first["owner"],second["owner"]);
        assert_eq!(fs::metadata(&key_path).unwrap().ino(),inode);assert_eq!(first["floor"],second["floor"]);
    }
}
