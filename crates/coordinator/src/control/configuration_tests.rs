use super::*;

pub(super) fn connection_removal() -> (Fixture, Mutation) {
    let (f, mut config) = admitted();
    config.connections.remove("connection-0").unwrap();
    (f, Mutation::Configure { configuration: config })
}

pub(super) fn check_connection_removal(c: &mut ControlAuthority) {
    let removed = LocalPeer { uid: peer().uid + 1 };
    let retained = LocalPeer { uid: peer().uid + 2 };
    assert_eq!(c.local_admission_status(&removed, "configured-0", 1, clock()), Err("authentication"));
    c.local_admission_status(&retained, "configured-1", 1, clock()).unwrap();
    let s = &c.store.state;
    let desired = &s.configuration.as_ref().unwrap().desired.connections;
    assert_eq!(desired.keys().map(String::as_str).collect::<Vec<_>>(), ["connection-1"]);
    assert!(s.local_admissions["admission-0"].revocation_revision.is_some());
    let admission = &s.local_admissions["admission-1"];
    assert!(admission.revocation_revision.is_none());
    let prefix = admission.request.access_binding.strip_suffix("-identity").unwrap();
    let active = |id: &str| !s.revoked_access.contains(id) && !s.revalidation_required.contains(id);
    let read = format!("{prefix}-read");
    let submit = format!("{prefix}-submit");
    assert!(active(&read) && active(&submit));
    assert_eq!(s.access[&read]["actions"], json!(["identity.self","inventory.read"]));
    assert_eq!(s.access[&submit]["actions"], json!(["execution.submit"]));
    let grant = s.access[&submit]["entitlement_ids"][0].as_str().unwrap();
    assert!(!s.entitlements[grant].revoked);
    assert_eq!(s.entitlements[grant].contract["bounds"], s.configuration.as_ref().unwrap().desired.profiles["normal"].bounds);
    // These two connections share an original-self control grant.
    assert!(s.access.iter().any(|(id, b)| id.ends_with("-control") && active(id)
        && b["subject"] == s.access[&submit]["subject"] && b["initiator"] == "self"
        && b["actions"] == json!(["operation.read", "operation.output.read", "operation.cancel"])));
}

#[test]
fn funded_revocation_recovers_connection_removal() {
    let (mut f, request) = connection_removal();
    let actor = f.c.local_actor(&peer()).unwrap();
    let rev = f.revision();
    let before = f.c.floor();
    assert_eq!(crate::store::control::with_restore_fault("before_commit", ||
        f.c.manage(&actor, "remove-connection", rev, request.clone(), clock())),
        Err("recovery_required"));
    f = f.reopen();
    check_connection_removal(&mut f.c);
    let selected = f.c.floor();
    assert_eq!(selected.sequence, before.sequence + 1);
    let result = f.c.manage(&actor, "remove-connection", rev, request, clock()).unwrap();
    assert_eq!(result.committed_revision, rev + 1);
    assert_eq!(f.reopen().c.floor(), selected);
}
#[test]
fn current_configuration_and_removed_pages_bind_the_original_revision() {
    use crate::control::service::{Command as ServiceCommand,Lane,Request};
    fn inspect(f:&mut Fixture,view:&str,after:Option<&str>)->Result<Value> {
        f.c.dispatch(&peer(),Lane::Local,Request{schema:"climax.control-service/1".into(),
            session:None,correlation_id:None,body:ServiceCommand::Inspect{view:view.into(),
                principal:None,after:after.map(str::to_owned)}},clock())
    }
    let mut f=Fixture::new().admitted();
    let mut config=configured_state_count(&f.c.store.state,&f.owner,20);
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    config.connections.retain(|id,_|id=="connection-0");
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    let active=inspect(&mut f,"configuration_active",None).unwrap();
    assert_eq!(active["configuration"]["components"].as_object().unwrap().len(),1);
    let original=inspect(&mut f,"configuration",None).unwrap();
    assert_eq!(original["configuration"]["components"].as_object().unwrap().len(),20);
    let first=inspect(&mut f,"configuration_removed",None).unwrap();
    assert_eq!(first["items"].as_array().unwrap().len(),16);
    let cursor=first["next"].as_str().unwrap();
    f=f.reopen();
    let second=inspect(&mut f,"configuration_removed",Some(cursor)).unwrap();
    assert_eq!(second["items"].as_array().unwrap().len(),3);
    assert!(second["next"].is_null());
    let mut ids=std::collections::BTreeSet::new();
    for row in first["items"].as_array().unwrap().iter().chain(second["items"].as_array().unwrap()) {
        let id=row["id"].as_str().unwrap();
        assert_ne!(id,"connection-0");
        assert!(ids.insert(id.to_owned()));
        assert_eq!(row["value"],original["configuration"]["components"][id]);
    }
    config.diagnostics.max_events+=1;
    f.act(Mutation::Configure{configuration:config}).unwrap();
    assert_eq!(inspect(&mut f,"configuration_removed",Some(cursor)),Err("stale_revision"));
}
fn empty_config() -> configuration::Configuration {
    serde_json::from_value(json!({"schema":"climax.configuration/3","connections":{},"profiles":{},
        "diagnostics":{"enabled":true,"max_events":100,"retention_ms":60000}})).unwrap()
}
#[test]
fn configuration_uses_existing_authenticated_cas_receipts_and_survives_restart() {
    let mut f=Fixture::new().admitted(); let config=empty_config(); let rev=f.revision();
    let actor=f.c.local_actor(&peer()).unwrap();
    let first=f.c.manage(&actor,"configure",rev,Mutation::Configure {configuration:config.clone()},clock()).unwrap();
    assert_eq!(f.c.store.state.configuration.as_ref().unwrap().desired,config);
    let second=f.c.manage(&actor,"configure",rev,Mutation::Configure {configuration:config.clone()},clock()).unwrap();
    assert_eq!(first,second);
    assert!(f.c.manage(&actor,"stale",rev,Mutation::Configure {configuration:config.clone()},clock()).is_err());
    let before=f.c.store.state.configuration.clone();
    let mut invalid=config; invalid.diagnostics.max_events=0;
    assert!(f.act(Mutation::Configure {configuration:invalid}).is_err());
    assert_eq!(f.c.store.state.configuration,before);
    f=f.reopen();assert_eq!(f.c.store.state.configuration,before);
}
#[test]
fn configuration_never_accepts_unknown_fields_or_embedded_credentials() {
    let mut value=serde_json::to_value(empty_config()).unwrap();
    value["token"]=json!("secret");
    assert!(serde_json::from_value::<configuration::Configuration>(value).is_err());
}

fn configured(f: &Fixture) -> configuration::Configuration {
    configured_state(&f.c.store.state, &f.owner)
}
fn configured_state(state:&State, owner:&str) -> configuration::Configuration {
    configured_state_count(state,owner,2)
}
fn configured_state_count(state:&State, owner:&str, count:u32) -> configuration::Configuration {
    let corpus:Value=serde_json::from_slice(include_bytes!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let mut identity=corpus["fixtures"]["public-request"]["target_identity"].clone();
    identity["principal"]=state.subject(owner);identity["run_as"]["ref"]=json!("uid-1001");
    let mut bounds=corpus["fixtures"]["execution-entitlement"]["bounds"].clone();
    bounds["native_privilege"]=json!("host_user");bounds["trust"]=json!("trusted_host");bounds["run_as"]=json!("uid-1001");
    bounds["lifetime"]=json!({"kind":"until_revoked"});
    let target=json!({"host_ref":identity["host_ref"],"host_generation":identity["host_generation"],
        "broker_ref":identity["broker"]["ref"],"broker_generation":identity["broker"]["generation"]});
    let mut value=serde_json::to_value(empty_config()).unwrap();
    value["profiles"]["normal"]=json!({"target":target,"identity":identity,"bounds":bounds,"workspace":"/private/workspace",
        "shell":"/bin/sh","timeout_ms":1000,"validity":{"kind":"until_revoked"}});
    for i in 0..count {
        let application=format!("configured-{i}");let uid=peer().uid+1+i;
        let mut settings=json!({"authentication":{"schema":"climax.authentication-config/1","mode":"single_owner","owner_principal":owner,"carriers":{"chatgpt":{"identity":"owner_binding",
                "tunnel_id":format!("tunnel_{i:032}"),"app_id":application,"boundary_ref":format!("stdio-{i}")}}},
            "native":{"uid":peer().uid,"gid":peer().uid,"application":application,"application_generation":1,"session_ms":1000,"socket":format!("/private/app-{i}")},
            "boundary":{"uid":uid,"transport":"tunnel_stdio","audit_path":format!("/private/audit-{i}"),
                "context_digest":"a".repeat(64)},
            "connection":{"schema":"climax.dedicated-tunnel/1","scope":"provider_permitted_callers","associations":{
                "id":format!("tunnel_{i:032}"),"organization_ids":["org"],"workspace_ids":["workspace"],"tenant_ids":[]},"metadata_credential":format!("/private/secret-{i}")},
            "brokers":{string(&target["host_ref"]).unwrap():{"socket":"/private/broker","uid":peer().uid,"project_id":"fixture","host_generation":target["host_generation"],
                "owner":{"broker_ref":target["broker_ref"],"broker_generation":target["broker_generation"]}}}});
        let b=&settings["boundary"];
        let committed=json!({"schema":"climax.openai-connection-context/3","scope":"provider_permitted_callers","associations":settings["connection"]["associations"],"principal":owner,
            "connection":settings["authentication"]["carriers"]["chatgpt"],"native":settings["native"],"brokers":settings["brokers"],
            "audit_path":b["audit_path"],"transport":{"transport":b["transport"],"uid":b["uid"]}});
        settings["boundary"]["context_digest"]=json!(hash(&canonical(&committed).unwrap()));
        value["connections"][format!("connection-{i}")]=json!({"enabled":true,"transport":"openai_tunnel","principal":owner,
            "application":application,"application_generation":1,"peer_uid":uid,"admission":format!("admission-{i}"),"profile":"normal",
            "configuration_ref":format!("/private/config-{i}"),"settings":settings,"session_ms":1000,"validity":{"kind":"until_revoked"},
            "instance":{"generation":1,"exposure":"provider_permitted_callers",
                "routes":{"primary":{"project_id":"fixture","target":target,"protocol":"climax.native/1","profile":"normal"}},
                "lifecycle":{"on_disable":"finish","drain_timeout_ms":30000,"reconnect_backoff_ms":1000},
                "health":{"interval_ms":10000,"timeout_ms":2000},
                "secret_refs":{"metadata":{"provider":"openai_tunnel","instance":format!("connection-{i}"),"operation":"metadata","path":format!("/private/secret-{i}")},
                    "tunnel":{"provider":"openai_tunnel","instance":format!("connection-{i}"),"operation":"tunnel","path":format!("/private/tunnel-secret-{i}")}}}});
    }
    serde_json::from_value(value).unwrap()
}
#[test]
fn two_configured_instances_native_grant_pending_apply_disable_and_no_history_reset() {
    let mut f=Fixture::new().admitted();let config=configured(&f);
    f.act(Mutation::Configure {configuration:config.clone()}).unwrap();
    let desired=f.revision();
    for i in 0..2 {
        let connection=format!("connection-{i}");
        f.act(Mutation::AuthorizeConnection{connection:connection.clone()}).unwrap();
        let app=format!("configured-{i}");
        assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1+i},&app,1,clock()).is_err());
        f.act(Mutation::ConfigurationApplied{component:connection.clone(),desired_revision:desired,error:None}).unwrap();
        ack_component(&mut f,&connection);
        assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1+i},&app,1,clock()).is_ok());
    }
    assert_eq!(f.c.store.state.entitlements.len(),1); // Same principal/profile, distinct admissions.
    assert!(f.c.store.state.entitlements.values().all(|e|e.contract["validity"]==json!({"kind":"until_revoked"})&&e.contract.get("expires_ms").is_none()));
    let mut changed=config.clone();changed.connections.get_mut("connection-0").unwrap().enabled=false;
    f.act(Mutation::Configure{configuration:changed}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+2},"configured-1",1,clock()).is_ok());
    let history=f.c.store.state.local_admissions.clone();
    f=f.reopen();assert_eq!(f.c.store.state.local_admissions,history);
    let mut ambiguous=config;ambiguous.connections.get_mut("connection-1").unwrap().peer_uid=peer().uid+1;
    assert!(f.act(Mutation::Configure{configuration:ambiguous}).is_err());
}

#[test]
fn configured_profile_change_retires_grants_until_explicit_connection_consent() {
    let mut f=Fixture::new().admitted();let mut config=configured(&f);
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    let desired=f.revision();
    for i in 0..2 {
        f.act(Mutation::AuthorizeConnection{connection:format!("connection-{i}")}).unwrap();
        f.act(Mutation::ConfigurationApplied{component:format!("connection-{i}"),desired_revision:desired,error:None}).unwrap();
        ack_component(&mut f,&format!("connection-{i}"));
    }
    let historical=f.c.store.state.local_admissions.clone();
    let prior=config.profiles["normal"].bounds["limits"]["wall_ms"].as_u64().unwrap();
    config.profiles.get_mut("normal").unwrap().bounds["limits"]["wall_ms"]=json!(prior+1000);
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    let desired=f.revision();
    assert_eq!(f.c.store.state.entitlements.values().filter(|e|!e.revoked).count(),0);
    for i in 0..2 {
        let connection=format!("connection-{i}");
        f.act(Mutation::ConfigurationApplied{component:connection.clone(),desired_revision:desired,error:None}).unwrap();
        ack_component(&mut f,&connection);
        assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1+i},&format!("configured-{i}"),1,clock()).is_err());
        f.act(Mutation::AuthorizeConnection{connection}).unwrap();
        assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1+i},&format!("configured-{i}"),1,clock()).is_ok());
    }
    let active:Vec<_>=f.c.store.state.entitlements.values().filter(|e|!e.revoked).collect();
    assert_eq!(active.len(),1);
    assert_eq!(active[0].contract["bounds"],config.profiles["normal"].bounds,"obsolete native grant remained effective");
    for (id,old) in historical {let now=&f.c.store.state.local_admissions[&id];assert_eq!(old.request,now.request);}
    f=f.reopen();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_ok());
}

fn admitted() -> (Fixture,configuration::Configuration) {
    let mut f=Fixture::new().admitted();let config=configured(&f);
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();let rev=f.revision();
    for i in 0..2 {
        f.act(Mutation::AuthorizeConnection{connection:format!("connection-{i}")}).unwrap();
        f.act(Mutation::ConfigurationApplied{component:format!("connection-{i}"),desired_revision:rev,error:None}).unwrap();
        ack_component(&mut f,&format!("connection-{i}"));
    }
    (f,config)
}
fn recommit(c:&mut configuration::Connection) {
    let v=&c.settings;let b=&v["boundary"];
    let value=json!({"schema":"climax.openai-connection-context/3","scope":"provider_permitted_callers","associations":v["connection"]["associations"],
        "principal":c.principal,"connection":v["authentication"]["carriers"]["chatgpt"],"native":v["native"],"brokers":v["brokers"],
        "audit_path":b["audit_path"],"transport":{"transport":b["transport"],"uid":b["uid"]}});
    c.settings["boundary"]["context_digest"]=json!(hash(&canonical(&value).unwrap()));
}
#[test]
fn timeout_edit_preserves_withdrawn_read_and_shared_control_across_replay() {
    for (suffix, shared) in [("-read", false), ("-control", false), ("-control", true)] {
        let mut f = Fixture::new().admitted();
        let mut config = configured(&f);
        if !shared { config.connections.remove("connection-1"); }
        f.act(Mutation::Configure { configuration: config.clone() }).unwrap();
        for id in config.connections.keys() {
            f.act(Mutation::AuthorizeConnection { connection: id.clone() }).unwrap();
        }
        let original: Vec<_> = f.c.store.state.access.keys()
            .filter(|id| id.ends_with(suffix)).cloned().collect();
        assert_eq!(original.len(), 1);
        f.act(Mutation::RevokeAccess { binding: original[0].clone() }).unwrap();
        let row = config.connections.get_mut("connection-0").unwrap();
        row.settings["native"]["request_timeout_ms"] = json!(10000);
        recommit(row);
        let actor = f.c.local_actor(&peer()).unwrap();
        let rev = f.revision();
        let request = Mutation::Configure { configuration: config };
        let result = f.c.manage(&actor, "timeout-edit", rev, request.clone(), clock()).unwrap();
        let selected = f.c.floor();
        f = f.reopen();
        assert_eq!(f.c.manage(&actor, "timeout-edit", rev, request, clock()).unwrap(), result);
        assert_eq!(f.c.floor(), selected);
        let state = &f.c.store.state;
        assert!(state.revoked_access.contains(&original[0]));
        assert!(!state.access.keys().any(|id| id.ends_with(suffix) && !state.revoked_access.contains(id)));
        f.act(Mutation::AuthorizeConnection { connection: "connection-0".into() }).unwrap();
        let state = &f.c.store.state;
        assert_eq!(state.access.keys().filter(|id|
            id.ends_with(suffix) && !state.revoked_access.contains(*id)).count(), 1);
    }
}

#[test]
fn equivalent_connections_share_one_receipt_backed_control_grant() {
    let (mut f, mut config) = admitted();
    let controls: Vec<_> = f.c.store.state.access.iter().filter(|(id, b)|
        id.ends_with("-control") && b["initiator"] == "self").collect();
    assert_eq!(controls.len(), 1);
    assert!(f.c.store.state.results.values().any(|r| r.object_ids.contains(controls[0].0)));
    let original = controls[0].0.clone();
    config.connections.remove("connection-0");
    f.act(Mutation::Configure { configuration: config }).unwrap();
    f.act(Mutation::AuthorizeConnection { connection: "connection-1".into() }).unwrap();
    let retained = f.c.store.state.access.keys().filter(|id| id.ends_with("-control")).collect::<Vec<_>>();
    assert_eq!(retained, vec![&original]);
    assert!(!f.c.store.state.revoked_access.contains(&original));
}
fn apply_component(f:&mut Fixture,id:&str) {
    let revision=f.c.store.state.configuration.as_ref().unwrap().components[id].desired_revision;
    f.act(Mutation::ConfigurationApplied{component:id.into(),desired_revision:revision,error:None}).unwrap();
    if f.c.store.state.configuration.as_ref().unwrap().desired.connections.get(id).is_some_and(|c|c.enabled){ack_component(f,id);}
}
#[test]
fn settings_reconcile_admission_without_regrant_and_leave_other_instance_unchanged() {
    let (mut f,mut config)=admitted();
    // Current-install recovery reconstructs missing projection references only
    // from exact existing native IDs, without recreating their records.
    let mut legacy=serde_json::to_value(&f.c.store.state.configuration).unwrap();
    for row in legacy["components"].as_object_mut().unwrap().values_mut(){row.as_object_mut().unwrap().remove("authorization");}
    f.c.store.state.configuration=serde_json::from_value(legacy).unwrap();
    let untouched=f.c.store.state.local_admissions["admission-1"].clone();
    let c=config.connections.get_mut("connection-0").unwrap();
    c.settings["native"]["request_timeout_ms"]=json!(10000);recommit(c);
    f.act(Mutation::Configure{configuration:config}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    assert_eq!(f.c.store.state.local_admissions["admission-1"],untouched);
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+2},"configured-1",1,clock()).is_ok());
    apply_component(&mut f,"connection-0");
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_ok());
    assert_eq!(f.c.store.state.entitlements.values().filter(|e|!e.revoked).count(),1);
    let count=f.c.store.state.local_admissions.len();
    f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap();
    assert_eq!(f.c.store.state.local_admissions.len(),count,"idempotent authorization created duplicate native grants");
}
#[test]
fn identity_changes_require_explicit_admission_and_do_not_transfer_authority() {
    let (mut f,mut config)=admitted();
    let c=config.connections.get_mut("connection-0").unwrap();
    c.peer_uid+=10;c.settings["boundary"]["uid"]=json!(c.peer_uid);recommit(c);let uid=c.peer_uid;
    f.act(Mutation::Configure{configuration:config}).unwrap();apply_component(&mut f,"connection-0");
    assert!(f.c.local_admission_status(&LocalPeer{uid},"configured-0",1,clock()).is_err());
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+2},"configured-1",1,clock()).is_ok());
    f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid},"configured-0",1,clock()).is_ok());
    assert!(f.c.store.state.local_admissions["admission-0"].revocation_revision.is_some());
}
#[test]
fn configuration_disable_enable_remove_and_explicit_revocation_preserve_history() {
    let (mut f,mut config)=admitted();
    config.connections.get_mut("connection-0").unwrap().enabled=false;
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();apply_component(&mut f,"connection-0");
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    config.connections.get_mut("connection-0").unwrap().enabled=true;
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();apply_component(&mut f,"connection-0");
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_ok());
    let admission=f.c.store.state.local_admissions.values().find(|a|a.request.application=="configured-0"&&a.revocation_revision.is_none()).unwrap().request.id.clone();
    f.act(Mutation::RevokeLocalApplication{admission}).unwrap();
    config.diagnostics.max_events+=1;
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    apply_component(&mut f,"connection-0");apply_component(&mut f,"connection-1");
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err(),"configuration reactivated revoked authority");
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+2},"configured-1",1,clock()).is_ok());
    let history=f.c.store.state.local_admissions.len();
    config.connections.clear();f.act(Mutation::Configure{configuration:config}).unwrap();
    assert_eq!(f.c.store.state.local_admissions.len(),history);
    assert_eq!(f.c.store.state.entitlements.values().filter(|e|!e.revoked).count(),0);
    assert!(f.c.store.state.access.iter().any(|(id,b)|!f.c.store.state.revoked_access.contains(id)&&b["initiator"]=="self"&&b["actions"].as_array().unwrap().contains(&json!("operation.cancel"))),"lost original-owner recovery grants");
}
#[test]
fn conflicting_same_principal_profiles_fail_atomically_without_ambiguous_grants() {
    let (mut f,mut config)=admitted();let before=f.c.store.state.configuration.clone();
    let mut p=config.profiles["normal"].clone();p.bounds["limits"]["wall_ms"]=json!(6000);
    config.profiles.insert("different".into(),p);config.connections.get_mut("connection-1").unwrap().profile="different".into();
    config.connections.get_mut("connection-1").unwrap().instance.as_mut().unwrap().routes.get_mut("primary").unwrap().profile="different".into();
    assert_eq!(f.act(Mutation::Configure{configuration:config}).unwrap_err(),"config_authorization_conflict");
    assert_eq!(f.c.store.state.configuration,before);
    assert_eq!(f.c.store.state.entitlements.values().filter(|e|!e.revoked).count(),1);
}

#[test]
fn disjoint_native_run_as_profiles_do_not_require_shared_grants() {
    let mut f=Fixture::new().admitted();let mut config=configured(&f);
    let mut other=config.profiles["normal"].clone();
    other.bounds["run_as"]=json!("uid-2002");other.identity["run_as"]["ref"]=json!("uid-2002");
    config.profiles.insert("other".into(),other);config.connections.get_mut("connection-1").unwrap().profile="other".into();
    config.connections.get_mut("connection-1").unwrap().instance.as_mut().unwrap().routes.get_mut("primary").unwrap().profile="other".into();
    f.act(Mutation::Configure{configuration:config}).unwrap();
    for i in 0..2 {
        f.act(Mutation::AuthorizeConnection{connection:format!("connection-{i}")}).unwrap();
        apply_component(&mut f,&format!("connection-{i}"));
    }
    assert_eq!(f.c.store.state.entitlements.values().filter(|e|!e.revoked).count(),2);
}


fn ack_component(f:&mut Fixture,id:&str) {
    let c=f.c.store.state.configuration.as_ref().unwrap().desired.connections[id].clone();
    let reply=f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,c.application_generation,None,clock()).unwrap();
    f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,c.application_generation,
        Some((reply["revision"].as_u64().unwrap(),reply["settings_digest"].as_str().unwrap(),None)),clock()).unwrap();
}
#[test]
fn runtime_adoption_requires_own_peer_exact_revision_and_settings_not_staging() {
    let mut f=Fixture::new().admitted();let config=configured(&f);
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap();
    let c=&config.connections["connection-0"];
    let rev=f.c.store.state.configuration.as_ref().unwrap().components["connection-0"].desired_revision;
    f.act(Mutation::ConfigurationApplied{component:"connection-0".into(),desired_revision:rev,error:None}).unwrap();
    assert_eq!(f.c.store.state.configuration.as_ref().unwrap().components["connection-0"].applied_revision,None,
        "staged settings were falsely reported as applied");
    let probe=f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,1,None,clock()).unwrap();
    let digest=probe["settings_digest"].as_str().unwrap();
    for (uid,r,d) in [(c.peer_uid+1,rev,digest),(c.peer_uid,rev+1,digest),(c.peer_uid,rev,"wrong")] {
        assert!(f.c.runtime_configuration(&LocalPeer{uid},&c.application,1,Some((r,d,None)),clock()).is_err());
    }
    f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,1,Some((rev,digest,Some("runtime_reload_failed"))),clock()).unwrap();
    assert_eq!(f.c.store.state.configuration.as_ref().unwrap().components["connection-0"].applied_revision,None);
    assert!(f.c.local_admission_status(&LocalPeer{uid:c.peer_uid},&c.application,1,clock()).is_err());
    f.act(Mutation::ConfigurationApplied{component:"connection-0".into(),desired_revision:rev,error:None}).unwrap();
    ack_component(&mut f,"connection-0");
    assert!(f.c.local_admission_status(&LocalPeer{uid:c.peer_uid},&c.application,1,clock()).is_ok());
    let before=f.c.store.state.configuration.clone();f=f.reopen();
    assert_eq!(f.c.store.state.configuration,before);
}

#[path = "configuration_v2_tests.rs"]
pub(super) mod provider_neutral;

#[test]
fn audit_path_is_immutable_within_native_application_generation_and_rejection_is_atomic() {
    let (mut f,mut config)=admitted();
    let before=serde_json::to_value(&f.c.store.state).unwrap();
    let c=config.connections.get_mut("connection-0").unwrap();
    c.settings["boundary"]["audit_path"]=json!("/private/replacement-audit");recommit(c);
    assert_eq!(f.act(Mutation::Configure{configuration:config}).unwrap_err(),"config_audit_binding");
    assert_eq!(serde_json::to_value(&f.c.store.state).unwrap(),before);
    f=f.reopen();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_ok());
}

#[test]
fn audit_binding_cannot_be_bypassed_by_connection_rename() {
    let (mut f,mut config)=admitted();
    let mut c=config.connections.remove("connection-0").unwrap();
    for reference in c.instance.as_mut().unwrap().secret_refs.values_mut(){reference.instance="renamed".into();}
    c.settings["boundary"]["audit_path"]=json!("/private/renamed-audit");recommit(&mut c);
    config.connections.insert("renamed".into(),c);
    let before=f.c.store.state.configuration.clone();
    assert_eq!(f.act(Mutation::Configure{configuration:config.clone()}).unwrap_err(),"config_audit_binding");
    assert_eq!(f.c.store.state.configuration,before);
    let c=config.connections.get_mut("renamed").unwrap();
    c.settings["boundary"]["audit_path"]=json!("/private/audit-0");recommit(c);
    f.act(Mutation::Configure{configuration:config}).unwrap();apply_component(&mut f,"renamed");
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    f.act(Mutation::AuthorizeConnection{connection:"renamed".into()}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_ok());
}

#[test]
fn removed_connection_uses_revoked_native_history_only_as_exact_binding_evidence() {
    let (mut f,config)=admitted();
    let mut removed=config.clone();removed.connections.remove("connection-0");
    f.act(Mutation::Configure{configuration:removed}).unwrap();f=f.reopen();
    assert!(f.c.store.state.local_admissions["admission-0"].revocation_revision.is_some());
    let history=f.c.store.state.local_admissions.clone();
    let mut changed=config.clone();
    let c=changed.connections.get_mut("connection-0").unwrap();
    c.settings["boundary"]["audit_path"]=json!("/private/readded-audit");recommit(c);
    assert_eq!(f.act(Mutation::Configure{configuration:changed}).unwrap_err(),"config_audit_binding");
    // The exact /3 commitment proves the old path, but grants no permission.
    f.act(Mutation::Configure{configuration:config}).unwrap();apply_component(&mut f,"connection-0");
    assert_eq!(f.c.store.state.local_admissions,history);
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_ok());
    assert!(f.c.store.state.local_admissions["admission-0"].revocation_revision.is_some());
    assert_eq!(f.c.store.state.local_admissions.len(),history.len()+1);
}

#[test]
fn tunnel_loss_retires_only_the_authenticated_generation_through_recovery() {
    let (mut f, mut config) = admitted();
    let app = "configured-0";
    let backend = LocalPeer { uid: peer().uid + 1 };
    let owner = f.c.store.state.local_admissions["admission-0"].request.owner_connection.clone().unwrap();
    let session = SessionRequest { request_id:"test-tunnel-session".into(), expected_revision:f.revision(),
        application:app.into(), application_session:"presentation".into(),
        session_generation:1, frontend_expires_ms:90_000 };
    let handle = f.c.issue_connection_session(&backend, 1, session.clone(), Some(&owner), clock()).unwrap().1.unwrap();
    assert!(f.c.session_actor(&handle, app, "presentation", 1, clock()).is_ok());
    let revoke = |f: &mut Fixture, lane: &str, uid, generation: u64, context: &str| {
        let request: service::Request = serde_json::from_value(json!({"schema":"climax.control-service/1",
            "session":null,"body":{"command":"invalidate_tunnel", "application_generation":generation,
                "context_digest":context}})).unwrap();
        f.c.dispatch(&backend, service::Lane::Application {uid, application:lane}, request, clock())
    };
    let digest = &owner.context_digest;
    let before = f.c.floor();
    assert!(revoke(&mut f, app, backend.uid + 1, 1, digest).is_err());
    assert!(revoke(&mut f, "configured-1", backend.uid, 1, digest).is_err());
    assert!(revoke(&mut f, app, backend.uid, 2, digest).is_err());
    assert!(revoke(&mut f, app, backend.uid, 1, &"a".repeat(64)).is_err());
    assert_eq!(f.c.floor(), before);
    assert_eq!(crate::store::control::with_restore_fault("before_commit", ||
        revoke(&mut f, app, backend.uid, 1, digest)), Err("recovery_required"));
    f = f.reopen();
    let committed = f.c.floor();
    assert_eq!(committed.sequence, before.sequence + 1);
    assert_eq!(revoke(&mut f, app, backend.uid, 1, digest).unwrap(), json!({"retired_generation":1}));
    assert_eq!(committed, f.c.floor());
    assert!(f.c.session_actor(&handle, app, "presentation", 1, clock()).is_err());
    assert!(f.c.issue_connection_session(&backend, 1, session, Some(&owner), clock()).is_err());
    assert!(f.c.local_admission_status(&backend, app, 1, clock()).is_err());
    assert!(f.c.runtime_configuration(&backend, app, 1, None, clock()).is_err());
    assert!(observe_runtime(&mut f, app, backend.uid, 1, None, clock()).is_err());
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+2},"configured-1",1,clock()).is_ok());
    let revision = f.c.store.state.configuration.as_ref().unwrap().components["connection-0"].desired_revision;
    for view in ["configuration", "configuration_active"] {
        let query = service::Request { schema:"climax.control-service/1".into(), session:None,
            correlation_id:None, body:service::Command::Inspect {view:view.into(), principal:None, after:None} };
        let snapshot = f.c.dispatch(&peer(),service::Lane::Local,query,clock()).unwrap();
        let rows = &snapshot["configuration"]["components"];
        assert_eq!(rows["connection-0"]["error"], "application_generation_retired");
        assert!(rows["connection-0"]["applied_revision"].is_null());
        assert!(rows["connection-0"]["authorization"].is_null());
        assert!(rows["connection-1"]["error"].is_null());
    }
    assert_eq!(f.act(Mutation::ConfigurationApplied { component:"connection-0".into(),
        desired_revision:revision,error:None }).unwrap_err(),"application_generation_retired");
    assert_eq!(committed, f.c.floor());
    let mut removed = config.clone();
    removed.connections.remove("connection-0");
    f.act(Mutation::Configure { configuration:removed }).unwrap();
    let query = |principal: Option<&str>, after: Option<&str>| service::Request {
        schema:"climax.control-service/1".into(), session:None, correlation_id:None,
        body:service::Command::Inspect {view:"application_generation".into(),
            principal:principal.map(str::to_owned), after:after.map(str::to_owned)} };
    let before = f.c.floor();
    let selected = f.c.dispatch(&peer(),service::Lane::Local,query(Some(app),None),clock()).unwrap();
    assert_eq!(selected,json!({"application":app,"generation":2,"revision":f.revision()}));
    let fresh = f.c.dispatch(&peer(),service::Lane::Local,query(Some("unused"),None),clock()).unwrap();
    assert!(fresh["generation"].is_null());
    assert!(f.c.dispatch(&peer(),service::Lane::Local,query(None,None),clock()).is_err());
    assert!(f.c.dispatch(&peer(),service::Lane::Local,query(Some(app),Some(app)),clock()).is_err());
    assert!(f.c.dispatch(&backend,service::Lane::Application {uid:backend.uid, application:app},
        query(Some(app),None),clock()).is_err());
    assert_eq!(before, f.c.floor());
    assert_eq!(f.act(Mutation::Configure { configuration:config.clone() }).unwrap_err(), "stale_generation");
    let c = config.connections.get_mut("connection-0").unwrap();
    c.application_generation = 2;
    c.settings["native"]["application_generation"] = json!(2);
    recommit(c);
    f.act(Mutation::Configure { configuration:config }).unwrap();
    apply_component(&mut f, "connection-0");
    assert!(f.c.local_admission_status(&backend, app, 2, clock()).is_err());
    f.act(Mutation::AuthorizeConnection { connection:"connection-0".into() }).unwrap();
    let successor = f.c.floor();
    assert_eq!(revoke(&mut f, app, backend.uid, 1, digest).unwrap(), json!({"retired_generation":1}));
    assert_eq!(f.c.floor(), successor);
    assert!(f.c.local_admission_status(&backend, app, 2, clock()).is_ok());
}

#[test]
fn audit_replacement_in_new_generation_requires_native_advance_and_explicit_consent() {
    let (mut f,mut config)=admitted();
    let c=config.connections.get_mut("connection-0").unwrap();
    c.application_generation=2;c.settings["native"]["application_generation"]=json!(2);
    c.settings["boundary"]["audit_path"]=json!("/private/next-generation-audit");recommit(c);
    f.act(Mutation::Configure{configuration:config}).unwrap();apply_component(&mut f,"connection-0");
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",2,clock()).is_err());
    assert_eq!(f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap_err(),"stale_generation");
    f.act(Mutation::ApplicationGeneration{application:"configured-0".into(),generation:2}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",2,clock()).is_err());
    f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",2,clock()).is_ok());
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+2},"configured-1",1,clock()).is_ok());
}

#[test]
fn application_id_swap_cannot_inherit_consent_or_erase_original_generation_binding() {
    let (mut f,config)=admitted();
    let mut swapped=config.clone();let c=swapped.connections.get_mut("connection-0").unwrap();
    c.application="replacement-app".into();c.settings["native"]["application"]=json!(c.application);
    c.settings["authentication"]["carriers"]["chatgpt"]["app_id"]=json!(c.application);
    c.settings["boundary"]["audit_path"]=json!("/private/replacement-app-audit");recommit(c);
    f.act(Mutation::Configure{configuration:swapped}).unwrap();apply_component(&mut f,"connection-0");
    assert!(!f.c.store.state.applications.contains_key("replacement-app"));
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"replacement-app",1,clock()).is_err());
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"replacement-app",1,clock()).is_ok());
    let mut restored=config;let c=restored.connections.get_mut("connection-0").unwrap();
    c.settings["boundary"]["audit_path"]=json!("/private/hidden-escape-audit");recommit(c);
    assert_eq!(f.act(Mutation::Configure{configuration:restored}).unwrap_err(),"config_audit_binding");
}

#[test]
fn unchanged_audit_path_and_timeout_reduction_preserve_consent_without_new_admission() {
    let (mut f,mut config)=admitted();
    let history=f.c.store.state.local_admissions.clone();
    config.profiles.get_mut("normal").unwrap().timeout_ms=500;
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    for i in 0..2 {
        apply_component(&mut f,&format!("connection-{i}"));
        assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1+i},&format!("configured-{i}"),1,clock()).is_ok());
    }
    assert_eq!(f.c.store.state.local_admissions,history);
    let revision=f.c.store.state.configuration.as_ref().unwrap().components["connection-0"].desired_revision;
    f.act(Mutation::Configure{configuration:config}).unwrap();
    assert_eq!(f.c.store.state.configuration.as_ref().unwrap().components["connection-0"].desired_revision,revision);
    assert_eq!(f.c.store.state.local_admissions,history);
}

#[test]
fn fresh_configuration_and_apply_never_authorize_a_connection() {
    let mut f=Fixture::new().admitted();let mut config=configured(&f);
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();apply_component(&mut f,"connection-0");
    config.profiles.get_mut("normal").unwrap().timeout_ms=500;
    f.act(Mutation::Configure{configuration:config}).unwrap();apply_component(&mut f,"connection-0");
    assert!(!f.c.store.state.applications.contains_key("configured-0"));
    assert!(!f.c.store.state.local_admissions.values().any(|a|a.request.application=="configured-0"));
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
}

#[test]
fn actual_runtime_audit_path_is_part_of_exact_native_session_commitment() {
    let (mut f,mut config)=admitted();
    let expected=f.c.store.state.local_admissions["admission-0"].request.owner_connection.clone().unwrap();
    let c=config.connections.get_mut("connection-0").unwrap();
    c.settings["boundary"]["audit_path"]=json!("/private/substituted-runtime-audit");
    assert_eq!(config.validate(&f.c.store.state).unwrap_err(),"config_identity");
    let c=config.connections.get_mut("connection-0").unwrap();recommit(c);
    let mut substituted=expected.clone();substituted.context_digest=string(&c.settings["boundary"]["context_digest"]).unwrap().into();
    assert_ne!(substituted.context_digest,expected.context_digest);
    let request=SessionRequest{request_id:"audit-bound-session".into(),expected_revision:f.revision(),
        application:"configured-0".into(),application_session:"audit-bound-presentation".into(),
        session_generation:1,frontend_expires_ms:90_000};
    assert_eq!(f.c.issue_connection_session(&LocalPeer{uid:peer().uid+1},1,request.clone(),Some(&substituted),clock()).err(),Some("authentication"));
    assert!(f.c.issue_connection_session(&LocalPeer{uid:peer().uid+1},1,request,Some(&expected),clock()).is_ok());
}

fn recommit_whole_tunnel(c:&mut configuration::Connection) {
    let v=&c.settings;let b=&v["boundary"];
    let value=json!({"schema":"climax.openai-connection-context/4","connection_schema":"climax.dedicated-tunnel/2",
        "scope":"provider_permitted_callers","trust_mode":"provider_tunnel_id","tunnel":v["connection"]["tunnel"],
        "principal":v["authentication"]["owner_principal"],"connection":v["authentication"]["carriers"]["chatgpt"],
        "native":v["native"],"brokers":v["brokers"],"audit_path":b["audit_path"],
        "transport":{"transport":b["transport"],"uid":b["uid"]}});
    // These runtime fixtures are ASCII; independent Unicode/DEL Python goldens
    // exercise the serializer in configuration::commitment_tests.
    c.settings["boundary"]["context_digest"]=json!(hash(&canonical(&value).unwrap()));
}
fn select_whole_tunnel(c:&mut configuration::Connection) {
    let tunnel=c.settings["authentication"]["carriers"]["chatgpt"]["tunnel_id"].clone();
    c.settings["connection"]=json!({"schema":"climax.dedicated-tunnel/2","scope":"provider_permitted_callers",
        "trust_mode":"provider_tunnel_id","tunnel":{"id":tunnel,"organization_id":null},
        "metadata_credential":c.settings["connection"]["metadata_credential"]});
    recommit_whole_tunnel(c);
}
#[test]
fn whole_tunnel_runtime_validates_closed_context_and_exact_commitment() {
    let f=Fixture::new().admitted();let mut config=configured(&f);
    let c=config.connections.get_mut("connection-0").unwrap();select_whole_tunnel(c);
    c.settings["authentication"]["carriers"]["chatgpt"]["tunnel_id"]=json!("tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    c.settings["connection"]["tunnel"]["id"]=c.settings["authentication"]["carriers"]["chatgpt"]["tunnel_id"].clone();
    recommit_whole_tunnel(c);
    assert!(config.validate(&f.c.store.state).is_ok());
    let base=config.clone();
    config.connections.get_mut("connection-0").unwrap().settings["connection"]["tunnel"]["organization_id"]=json!("org_123");
    assert_eq!(config.validate(&f.c.store.state).unwrap_err(),"config_identity");
    recommit_whole_tunnel(config.connections.get_mut("connection-0").unwrap());
    assert!(config.validate(&f.c.store.state).is_ok());
    config=base.clone();config.connections.get_mut("connection-0").unwrap().settings["connection"]["tunnel"]["id"]=json!("tunnel_ab12_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    recommit_whole_tunnel(config.connections.get_mut("connection-0").unwrap());
    assert_eq!(config.validate(&f.c.store.state).unwrap_err(),"config_identity");
    config=base.clone();config.connections.get_mut("connection-0").unwrap().settings["connection"]["associations"]=Value::Null;
    assert!(config.validate(&f.c.store.state).is_err());
    config=base;config.connections.get_mut("connection-0").unwrap().settings["connection"]["tunnel"].as_object_mut().unwrap().remove("organization_id");
    assert!(config.validate(&f.c.store.state).is_err());
}
#[test]
fn whole_tunnel_consent_compares_mode_id_and_organization_but_allows_credential_rotation() {
    let f=Fixture::new().admitted();let config=configured(&f);let p=&config.profiles["normal"];
    let legacy=&config.connections["connection-0"];let mut base=legacy.clone();select_whole_tunnel(&mut base);
    assert!(configuration::same_identity(&base,&base,p,p));
    assert!(!configuration::same_identity(legacy,&base,p,p));
    assert!(!configuration::same_identity(&base,legacy,p,p));
    let mut rotated=base.clone();rotated.settings["connection"]["metadata_credential"]=json!("/private/rotated-key");
    rotated.instance.as_mut().unwrap().secret_refs.get_mut("metadata").unwrap().path="/private/rotated-key".into();
    assert!(configuration::same_identity(&base,&rotated,p,p));
    for (key,value) in [("organization_id",json!("org_123")),("id",json!("tunnel_ab12_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))] {
        let mut changed=base.clone();changed.settings["connection"]["tunnel"][key]=value;recommit_whole_tunnel(&mut changed);
        assert!(!configuration::same_identity(&base,&changed,p,p));
    }
    let mut missing=base.clone();missing.settings["connection"].as_object_mut().unwrap().remove("tunnel");
    assert!(!configuration::same_identity(&missing,&missing,p,p));
}
#[test]
fn switching_to_whole_tunnel_requires_fresh_consent_and_retains_other_admission() {
    let (mut f,mut config)=admitted();let other=f.c.store.state.local_admissions["admission-1"].clone();
    select_whole_tunnel(config.connections.get_mut("connection-0").unwrap());
    f.act(Mutation::Configure{configuration:config}).unwrap();apply_component(&mut f,"connection-0");
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_err());
    assert_eq!(f.c.store.state.local_admissions["admission-1"],other);
    f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap();
    assert!(f.c.local_admission_status(&LocalPeer{uid:peer().uid+1},"configured-0",1,clock()).is_ok());
    assert!(f.c.store.state.local_admissions["admission-0"].revocation_revision.is_some());
}

#[test]
fn namespaced_whole_tunnel_owner_session_still_requires_the_exact_admitted_digest() {
    let mut f=Fixture::new().admitted();let mut config=configured(&f);
    let c=config.connections.get_mut("connection-0").unwrap();select_whole_tunnel(c);
    c.settings["authentication"]["carriers"]["chatgpt"]["tunnel_id"]=json!("tunnel_ab12_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    c.settings["connection"]["tunnel"]["id"]=c.settings["authentication"]["carriers"]["chatgpt"]["tunnel_id"].clone();
    c.settings["connection"]["tunnel"]["organization_id"]=json!("Org_123-abc");recommit_whole_tunnel(c);
    f.act(Mutation::Configure{configuration:config}).unwrap();
    f.act(Mutation::AuthorizeConnection{connection:"connection-0".into()}).unwrap();apply_component(&mut f,"connection-0");
    let expected=f.c.store.state.local_admissions["admission-0"].request.owner_connection.clone().unwrap();
    assert_eq!(expected.schema,"climax.owner-connection/3");
    let request=SessionRequest{request_id:"whole-tunnel-session".into(),expected_revision:f.revision(),
        application:"configured-0".into(),application_session:"whole-tunnel-presentation".into(),
        session_generation:1,frontend_expires_ms:90_000};
    let mut changed=expected.clone();changed.context_digest="0".repeat(64);
    assert_eq!(f.c.issue_connection_session(&LocalPeer{uid:peer().uid+1},1,request.clone(),Some(&changed),clock()).err(),Some("authentication"));
    assert!(f.c.issue_connection_session(&LocalPeer{uid:peer().uid+1},1,request,Some(&expected),clock()).is_ok());
}

fn observe_runtime(f:&mut Fixture, application:&str, uid:u32, generation:u64, previous:Option<&str>, time:Time) -> Result<Value> {
    let request:service::Request=serde_json::from_value(json!({"schema":"climax.control-service/1","session":null,
        "body":{"command":"configuration_observe","application_generation":generation,"if_observation":previous}})).unwrap();
    f.c.dispatch(&LocalPeer{uid},service::Lane::Application{uid,application},request,time)
}
#[test]
fn conditional_configuration_has_one_fixed_readonly_scope_at_one_and_ten_carriers() {
    for count in [1,10] {
        let mut f=Fixture::new().admitted();
        let config=configured_state_count(&f.c.store.state,&f.owner,count);
        f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
        f.c.check_observation_custody().unwrap();
        let mut tags=Vec::new();
        for c in config.connections.values() {
            let original=f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,1,None,clock()).unwrap();
            let observed=observe_runtime(&mut f,&c.application,c.peer_uid,1,None,clock()).unwrap();
            assert_eq!(observed["configuration"],original);
            assert_eq!(observed["unchanged"],false);
            tags.push(observed["observation"].as_str().unwrap().to_owned());
        }
        let writes=f.c.store.observations();
        let build_count=f.c.store.observation_work().3;
        // Each batch models four observations per carrier. Renew the explicit
        // owner sweep before a batch so slow CI never pretends wall-time coverage
        // is virtual. Full sweeps are accounted separately from query work.
        for _ in 0..100 {
            f.c.check_observation_custody().unwrap();
            let before=f.c.store.observation_work();
            for _ in 0..4 {
                for (c,tag) in config.connections.values().zip(&tags) {
                    let reply=observe_runtime(&mut f,&c.application,c.peer_uid,1,Some(tag),clock()).unwrap();
                    assert_eq!(reply,json!({"observation":tag,"unchanged":true}));
                    assert!(canonical(&reply).unwrap().len()<128);
                }
            }
            let after=f.c.store.observation_work();
            assert_eq!(after.0,before.0,"query entered full history/package fence");
            assert_eq!(after.1-before.1,u64::from(count)*4,"one continuity scope per query");
            assert_eq!(after.2,before.2,"unchanged protected bytes must reuse verified signature");
            assert_eq!(after.3,build_count,"queries must not rebuild configuration facts");
        }
        assert_eq!(f.c.store.observations(),writes,"quiet observation is not a durable mutation");
    }
}
#[test]
fn conditional_configuration_invalidates_for_diagnostics_adoption_disable_and_restart() {
    let (mut f,mut config)=admitted();let c=config.connections["connection-0"].clone();
    f.c.check_observation_custody().unwrap();
    let first=observe_runtime(&mut f,&c.application,c.peer_uid,1,None,clock()).unwrap();
    let tag=first["observation"].as_str().unwrap().to_owned();
    config.diagnostics.max_events+=1;
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    let changed=observe_runtime(&mut f,&c.application,c.peer_uid,1,Some(&tag),clock()).unwrap();
    assert_eq!(changed["unchanged"],false);assert_ne!(changed["observation"],tag);
    let tag=changed["observation"].as_str().unwrap().to_owned();
    apply_component(&mut f,"connection-0");
    let adopted=observe_runtime(&mut f,&c.application,c.peer_uid,1,Some(&tag),clock()).unwrap();
    assert_eq!(adopted["unchanged"],false);
    let tag=adopted["observation"].as_str().unwrap().to_owned();
    f=f.reopen();f.c.check_observation_custody().unwrap();
    let restarted=observe_runtime(&mut f,&c.application,c.peer_uid,1,Some(&tag),clock()).unwrap();
    assert_eq!(restarted["unchanged"],false);assert_ne!(restarted["observation"],tag);
    config.connections.get_mut("connection-0").unwrap().enabled=false;
    f.act(Mutation::Configure{configuration:config}).unwrap();
    let disabled=observe_runtime(&mut f,&c.application,c.peer_uid,1,None,clock()).unwrap();
    assert_eq!(disabled["configuration"]["enabled"],false);
    let again=observe_runtime(&mut f,&c.application,c.peer_uid,1,disabled["observation"].as_str(),clock()).unwrap();
    assert_eq!(again["unchanged"],false);
}
#[test]
fn conditional_configuration_preserves_errors_clock_fences_and_expiry_transition() {
    let mut f=Fixture::new().admitted();
    // This test changes one lifetime. Two overlapping same-principal carriers
    // must share effective validity and correctly reject unequal lifetimes.
    let mut config=configured_state_count(&f.c.store.state,&f.owner,1);
    config.connections.get_mut("connection-0").unwrap().validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:20_000};
    let c=config.connections["connection-0"].clone();
    f.act(Mutation::Configure{configuration:config}).unwrap();f.c.check_observation_custody().unwrap();
    let first=observe_runtime(&mut f,&c.application,c.peer_uid,1,None,clock()).unwrap();
    let tag=first["observation"].as_str().unwrap().to_owned();
    assert!(observe_runtime(&mut f,&c.application,c.peer_uid+99,1,Some(&tag),clock()).is_err());
    assert!(observe_runtime(&mut f,&c.application,c.peer_uid,2,Some(&tag),clock()).is_err());
    assert!(observe_runtime(&mut f,"absent",c.peer_uid,1,Some(&tag),clock()).is_err());
    assert!(observe_runtime(&mut f,&c.application,c.peer_uid,1,Some("malformed"),clock()).is_err());
    let later=Time{now_ms:20_001,uncertainty_ms:0};
    let expired=observe_runtime(&mut f,&c.application,c.peer_uid,1,Some(&tag),later).unwrap();
    assert_eq!(expired["unchanged"],false,"finite expiry cannot preserve the previous tag");
    assert_ne!(expired["observation"],tag);
    assert_eq!(expired["configuration"],f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,1,None,later).unwrap(),
        "diagnostic visibility is not session authorization");
    assert_eq!(observe_runtime(&mut f,&c.application,c.peer_uid,1,None,clock()).unwrap_err(),"untrusted_time");
    let path=f.root.join("protected/FLOOR");let old=fs::read(&path).unwrap();
    let mut corrupt=old.clone();corrupt.push(b' ');fs::write(&path,corrupt).unwrap();
    assert!(observe_runtime(&mut f,&c.application,c.peer_uid,1,expired["observation"].as_str(),later).is_err(),
        "changed protected bytes must not reuse a cached signature result");
}
#[test]
fn conditional_configuration_revocation_changes_diagnostics_without_granting_a_session() {
    let (mut f,config)=admitted();let c=config.connections["connection-0"].clone();
    f.c.check_observation_custody().unwrap();
    let first=observe_runtime(&mut f,&c.application,c.peer_uid,1,None,clock()).unwrap();
    f.act(Mutation::RevokeLocalApplication{admission:c.admission.clone()}).unwrap();
    let changed=observe_runtime(&mut f,&c.application,c.peer_uid,1,first["observation"].as_str(),clock()).unwrap();
    assert_eq!(changed["unchanged"],false);
    assert_eq!(changed["configuration"],f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,1,None,clock()).unwrap());
    assert!(f.c.local_admission_status(&LocalPeer{uid:c.peer_uid},&c.application,1,clock()).is_err(),
        "a diagnostic configuration must not revive a revoked admission");
}
#[test]
fn conditional_configuration_without_owner_coverage_keeps_full_fence() {
    let mut f=Fixture::new().admitted();let config=configured(&f);let c=config.connections["connection-0"].clone();
    f.act(Mutation::Configure{configuration:config}).unwrap();
    let before=f.c.store.observation_work();
    observe_runtime(&mut f,&c.application,c.peer_uid,1,None,clock()).unwrap();
    let after=f.c.store.observation_work();
    assert_eq!(after.0,before.0+1,"a library caller cannot assume the production sweep exists");
    let request:service::Request=serde_json::from_value(json!({"schema":"climax.control-service/1","session":null,
        "body":{"command":"configuration_observe","application_generation":1,"if_observation":null}})).unwrap();
    assert_eq!(f.c.dispatch(&LocalPeer{uid:c.peer_uid},service::Lane::Local,request,clock()).unwrap_err(),"authentication");
}


/// Paired with the unprivileged, different-uid Python client in
/// the interrupted-activation test, in a disposable namespace only.
#[test]
#[ignore = "requires a separate listener principal and the torn audit client"]
fn torn_audit_withdrawal_crosses_real_socket_and_recovers_generation() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::time::{Duration, Instant};
    let (mut f, _) = admitted();
    let app = "configured-0";
    let backend = LocalPeer { uid: peer().uid + 1 };
    let owner = f.c.store.state.local_admissions["admission-0"].request.owner_connection.clone().unwrap();
    let session = SessionRequest { request_id:"test-tunnel-session".into(), expected_revision:f.revision(),
        application:app.into(), application_session:"presentation".into(),
        session_generation:1, frontend_expires_ms:90_000 };
    let handle = f.c.issue_connection_session(&backend, 1, session.clone(), Some(&owner), clock()).unwrap().1.unwrap();
    assert!(f.c.session_actor(&handle, app, "presentation", 1, clock()).is_ok());
    let dir = std::path::PathBuf::from(std::env::var_os("CLIMAX_TUNNEL_FIXTURE").unwrap());
    let socket = dir.join("control");
    let context = dir.join("context");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).unwrap();
    std::fs::write(&context, owner.context_digest.as_bytes()).unwrap();
    std::fs::set_permissions(context, std::fs::Permissions::from_mode(0o444)).unwrap();
    let before = f.c.floor();
    for lose_reply in [true, false] {
        let until = Instant::now() + Duration::from_secs(45);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until =>
                    std::thread::sleep(Duration::from_millis(20)),
                Err(e) => panic!("missing listener client: {e}"),
            }
        };
        if lose_reply {
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let lane = service::Lane::Application { uid: backend.uid, application: app };
        let result = service::serve_one(&mut f.c, &mut stream, lane, clock());
        drop(stream);
        assert_eq!(result, if lose_reply { Err("transport") } else { Ok(()) });
        f = f.reopen();
        assert_eq!(f.c.floor().sequence, before.sequence + 1);
        assert!(f.c.session_actor(&handle, app, "presentation", 1, clock()).is_err());
        assert!(f.c.issue_connection_session(&backend, 1, session.clone(), Some(&owner), clock()).is_err());
        assert!(f.c.local_admission_status(&backend, app, 1, clock()).is_err());
        assert!(f.c.local_admission_status(&LocalPeer {uid:peer().uid+2}, "configured-1", 1, clock()).is_ok());
    }
}
