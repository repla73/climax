use super::*;
fn state()->State{State::new("a".repeat(32),rustix::process::geteuid().as_raw(),"b".repeat(64),vec![1;32])}
fn claim()->Secret{Secret::from_bytes([7;32])}
fn time(now:u64)->Time{Time{now_ms:now,uncertainty_ms:0}}
fn pending(s:&mut State,id:&str,c:&Secret){s.installation.control_revision=1;s.setups.insert(id.into(),Setup{
    verifier:c.verifier(&format!("setup:{id}"),&s.installation.authority_id),transaction:id.into(),issued_ms:10,expires_ms:300010,profile:None,consumed:false});}
#[test]
fn prepared_claim_selection_retains_expiry_and_exact_original_revision(){
    let mut s=state();let c=claim();assert_eq!(prepared_setup_selection(&s,"intent",&c,time(100)).unwrap(),(0,"intent-begin-0".into()));
    pending(&mut s,"intent-begin-0",&c);
    assert_eq!(prepared_setup_selection(&s,"intent",&c,time(300009)).unwrap(),(0,"intent-begin-0".into()));
    assert_eq!(prepared_setup_selection(&s,"intent",&c,time(300010)).unwrap(),(1,"intent-begin-1".into()));
    assert_eq!(prepared_setup_selection(&s,"intent",&c,Time{now_ms:300010,uncertainty_ms:100}).unwrap(),(0,"intent-begin-0".into()));
    s.installation.initialized=true;s.installation.control_revision=2;
    assert_eq!(prepared_setup_selection(&s,"intent",&c,time(900000)).unwrap(),(0,"intent-begin-0".into()));
}
#[test]
fn prepared_claim_selection_rejects_foreign_or_changed_native_ceremony(){
    let mut s=state();let c=claim();pending(&mut s,"intent-begin-0",&c);
    assert!(prepared_setup_selection(&s,"foreign",&c,time(1)).is_err());
    assert!(prepared_setup_selection(&s,"intent",&Secret::from_bytes([8;32]),time(1)).is_err());
    s.installation.control_revision=2;assert!(prepared_setup_selection(&s,"intent",&c,time(400000)).is_err());
    s.installation.control_revision=1;s.setups.get_mut("intent-begin-0").unwrap().profile=Some(json!({}));
    assert!(prepared_setup_selection(&s,"intent",&c,time(1)).is_err());
}
#[test]
#[ignore="requires qualified ext4/XFS/Btrfs and private CLIMAX_TEST_ROOT; no filesystem bypass"]
fn durable_prepared_claim_expiry_renews_native_cas_without_second_owner(){
    use std::{fs,os::unix::{fs::PermissionsExt,net::UnixStream}};
    let root=std::path::PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("private scratch")).join(format!("prepared-claim-{}",std::process::id()));
    fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
    let(stream,_)=UnixStream::pair().unwrap();let peer=LocalPeer::from_stream(&stream).unwrap();
    let key=SigningKey::ephemeral().unwrap();let(mut core,recovery)=ControlAuthority::create(&root.join("data"),&root.join("protection"),&peer,key,Box::new(NoExternalProviders)).unwrap();
    let authority=core.store.state.installation.authority_id.clone();let c=claim();
    core.begin_setup_inner(&peer,"intent-begin-0",0,None,Some(&c),time(10000)).unwrap();
    let owner=core.setup_prepared(&peer,&authority,&recovery,"intent",&c,"Chosen owner",time(400000)).unwrap();
    assert_eq!(core.store.state.installation.control_revision,3);assert_eq!(core.store.state.members.len(),1);
    assert_eq!(core.setup_prepared(&peer,&authority,&recovery,"intent",&c,"Chosen owner",time(900000)).unwrap().object_ids,owner.object_ids);
    let before=core.store.state.installation.control_revision;
    assert!(core.setup_prepared(&peer,&authority,&recovery,"intent",&c,"Another owner",time(900000)).is_err());
    assert_eq!(core.store.state.installation.control_revision,before);drop(core);fs::remove_dir_all(root).unwrap();
}
