use super::*;
#[test]
fn reservation_policy_version_is_not_an_enable_disable_or_narrow_migration() {
    let old=policy(false);let mut next=old.clone();next["schema"]=json!("climax.admin-launcher-policy/2");
    launcher::validate_policy(&next).unwrap();
    for operation in ["disable","narrow"] {
        assert_eq!(policy_update::check(&old,&next,operation).err().unwrap().to_string(),"admin_update_immutable");
    }
    let mut enabled=next.clone();enabled["enabled"]=json!(true);enabled["installation"]["enabled"]=json!(true);
    assert_eq!(policy_update::check(&old,&enabled,"enable").err().unwrap().to_string(),"admin_update_immutable");
    assert!(policy_update::check(&next,&next,"disable").is_ok());
}
fn policy(enabled:bool)->Value {
    let input=Inputs::new(enabled);
    json!({"schema":"climax.admin-launcher-policy/1","enabled":enabled,"installation":input.installation.value(),
        "broker_peer":{"uid":1000,"gid":1000,"image_sha256":"a".repeat(64)},"launcher_sha256":"b".repeat(64),
        "state_root":"/var/lib/climax/admin/state","floor_path":"/var/lib/climax/admin/floor.json",
        "journal_key_path":"/var/lib/climax/admin/journal.key",
        "activation":{"path":"/var/lib/climax/control/lifecycle/activation.json","sha256":"c".repeat(64),"uid":1000},
        "release":{"manifest_path":"/opt/climax/release/manifest.json","sha256":"d".repeat(64)},
        "executables":[{"path":"/bin/sh","sha256":"e".repeat(64),"material":{"ref":"material","digest":"f".repeat(64)}}],
        "execution_store":{},"host_runtime":[{"path":"/usr/lib/libc.so.6","sha256":"1".repeat(64)}]})
}
fn enabled(value:&mut Value,enabled:bool){value["enabled"]=json!(enabled);value["installation"]["enabled"]=json!(enabled);}
#[test]
fn policy_update_enable_disable_and_true_narrowing_use_exact_existing_bounds() {
    let old=policy(false);let mut new=old.clone();enabled(&mut new,true);
    let result=policy_update::check(&old,&new,"enable").unwrap();
    assert_eq!(result["old_sha256"],raw_digest(&canonical(&old).unwrap()));
    assert_eq!(result["new_sha256"],raw_digest(&canonical(&new).unwrap()));
    assert!(policy_update::check(&new,&old,"disable").is_ok());
    assert!(policy_update::check(&old,&old,"disable").is_ok());
    let old=new.clone();let n=new["installation"]["ceiling"]["limits"]["stdout_bytes"].as_u64().unwrap();
    new["installation"]["ceiling"]["limits"]["stdout_bytes"]=json!(n-1);
    assert!(policy_update::check(&old,&new,"narrow").is_ok());
    assert!(policy_update::check(&new,&old,"narrow").is_err());
    assert!(policy_update::check(&old,&new,"disable").is_err());
    enabled(&mut new,false);assert!(policy_update::check(&old,&new,"narrow").is_ok());
}
#[test]
fn policy_update_cannot_change_any_installed_pin_or_enable_under_narrow() {
    let old=policy(false);let mut new=old.clone();enabled(&mut new,true);
    assert!(policy_update::check(&old,&new,"narrow").is_err());
    assert!(policy_update::check(&new,&new,"enable").is_err());
    for (pointer,replacement) in [("/activation/sha256",json!("d".repeat(64))),
        ("/release/sha256",json!("e".repeat(64))), ("/state_root",json!("/var/lib/climax/other")),
        ("/journal_key_path",json!("/var/lib/climax/other.key")),
        ("/installation/target/capabilities",json!([0])),
        ("/installation/helper/store_generation",json!("other")),
        ("/broker_peer/uid",json!(2000))] {
        let mut changed=new.clone();*changed.pointer_mut(pointer).unwrap()=replacement;
        assert!(policy_update::check(&old,&changed,"enable").is_err(),"{pointer}");
    }
    let mut mismatched=old.clone();mismatched["enabled"]=json!(true);
    assert!(policy_update::check(&old,&mismatched,"enable").is_err());
}
#[test]
fn policy_update_request_is_closed_bounded_and_not_an_execution_token() {
    let old=policy(false);let q=json!({"old_policy":old,"new_policy":old,"operation":"disable"});
    let result=policy_update::request(&canonical(&q).unwrap()).unwrap();
    assert_eq!(result.as_object().unwrap().len(),4);assert!(result.get("consumption").is_none());
    let mut changed=q.clone();changed["command"]=json!("ignored");
    assert!(policy_update::request(&canonical(&changed).unwrap()).is_err());
    let mut changed=q;changed["operation"]=json!("install");
    assert!(policy_update::request(&canonical(&changed).unwrap()).is_err());
    assert!(policy_update::request(&vec![b' ';2_097_152+1025]).is_err());
    assert!(policy_update::request(b" {}").is_err());
}
