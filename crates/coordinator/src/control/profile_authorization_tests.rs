use super::*;
use climax_contracts::{authorization as az, validity::Validity};

// Portable tests exercise the actual native authentication, mutation primitives,
// policy evaluator, and matching logic without weakening filesystem qualification.
struct Portable {
    state: State,
    actor: Actor,
    current: CurrentActor,
    profile: configuration::ExecutionProfile,
}
impl Portable {
    fn new() -> Self {
        let key=fixture_key();
        let mut state=State::new("a".repeat(32),1001,"b".repeat(64),key.public_key());
        state.installation.control_revision=1;state.installation.initialized=true;
        let principal=create_member(&mut state,PrincipalKind::Human,"Local operator").unwrap();
        add_owner(&mut state,&principal).unwrap();
        let account=local_account(&state,1001);
        add_link(&mut state,&principal,account,vec![],&hash(b"local-peer"),&hash(b"setup")).unwrap();
        let actor=Actor{authentication:Authentication::Local{uid:1001,authority:state.installation.authority_id.clone(),credential_generation:1}};
        let current=authenticate(&state,&actor,clock()).unwrap();
        let corpus:Value=serde_json::from_slice(include_bytes!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let mut identity=corpus["fixtures"]["public-request"]["target_identity"].clone();
        identity["principal"]=state.subject(&principal);
        identity["principal_generation"]=state.members[&principal].principal["generation"].clone();
        identity["membership_revision"]=state.members[&principal].membership["revision"].clone();
        identity["authority_generation"]=json!("1");identity["policy_epoch"]=json!("1");
        identity["host_generation"]=json!("1");identity["broker"]=json!({"ref":"broker-a","generation":"1"});
        identity["run_as"]["ref"]=json!("uid-1001");
        let target=json!({"host_ref":identity["host_ref"],"host_generation":identity["host_generation"],"broker_ref":"broker-a","broker_generation":"1"});
        let mut bounds=corpus["fixtures"]["execution-entitlement"]["bounds"].clone();
        bounds["native_privilege"]=json!("host_user");bounds["trust"]=json!("trusted_host");bounds["run_as"]=json!("uid-1001");
        bounds["lifetime"]=json!({"kind":"until_revoked"});
        let profile=configuration::ExecutionProfile{target:target.clone(),identity,bounds,workspace:"/private/workspace".into(),
            shell:"/bin/sh".into(),timeout_ms:1000,validity:Validity::UntilRevoked{}};
        let challenge=apply(&mut state,&current,&Mutation::BeginHostEnrollment{target:target.clone(),evidence_key:key.public_key(),expires_ms:50000},&NoExternalProviders,clock()).unwrap()[0].clone();
        let enrollment=json!({"schema":"climax.host-enrollment/3","policy":{"authority_id":state.installation.authority_id,"authority_generation":"1","control_revision":"1","policy_semantics":SEMANTICS,"policy_digest":hash(&canonical(&state.policy()).unwrap())},
            "target":target,"local_ceiling_digest":hash(b"host ceiling"),"legacy_bootstrap":null,"mode":"online","supported_contracts":["climax.control-policy-update/1"]});
        let modes=BTreeSet::from(["online".to_string()]);let fingerprint=hash(b"host channel");
        let consent=key.sign(HOST_PROOF_DOMAIN,&json!({"enrollment":enrollment,"channel_fingerprint":fingerprint,"supported_modes":modes,"challenge":challenge,"expires_ms":50000})).unwrap();
        let registration=HostRegistration{enrollment,evidence_key:key.public_key(),channel_fingerprint:fingerprint,supported_modes:modes,consent,challenge,expires_ms:50000};
        state.installation.control_revision+=1;
        apply(&mut state,&current,&Mutation::RegisterHost{registration},&NoExternalProviders,clock()).unwrap();
        let mut f=Self{state,actor,current,profile};f.configure();f
    }
    fn configure(&mut self) {
        let config=configuration::Configuration{schema:"climax.configuration/3".into(),connections:BTreeMap::new(),
            profiles:BTreeMap::from([("normal".into(),self.profile.clone())]),
            diagnostics:configuration::Diagnostics{enabled:true,max_events:100,retention_ms:60000}};
        self.change(Mutation::Configure{configuration:config}).unwrap();
    }
    fn digest(&self)->String {hash(&canonical(&serde_json::to_value(&self.profile).unwrap()).unwrap())}
    fn mutation(&self)->Mutation {Mutation::AuthorizeProfile{profile:"normal".into(),profile_sha256:self.digest()}}
    fn change(&mut self,mutation:Mutation)->Result<Vec<String>> {
        let current=authenticate(&self.state,&self.actor,clock())?;
        require_local_operator(&self.state,&self.actor,&current)?;
        current.require(&self.state,mutation.action())?;
        authorize(&self.state,&current,&mutation)?;
        let mut next=self.state.clone();next.installation.control_revision+=1;
        let objects=apply(&mut next,&current,&mutation,&NoExternalProviders,clock())?;
        self.state=next;Ok(objects)
    }
    fn authenticated(&self)->Value {
        let subject=self.state.subject(&self.current.principal);
        let member=&self.state.members[&self.current.principal];let link=self.state.links.values().next().unwrap();
        json!({"schema":"climax.authenticated-actor/1","subject":subject,"principal_generation":member.principal["generation"],"membership_revision":member.membership["revision"],
            "link":{"id":link["id"],"generation":link["generation"]},"profile":{"id":"native-local","generation":"1"},"application":null,"credential_ceiling":ACTIONS,"credential_expires_ms":70000})
    }
    fn resource(&self)->Value {
        let i=&self.profile.identity;
        json!({"kind":"workspace","host_ref":i["host_ref"],"host_generation":i["host_generation"],"workspace_ref":i["workspace"]["ref"],"workspace_generation":i["workspace"]["generation"]})
    }
    fn execution(&self)->climax_contracts::Result<az::Decision> {
        az::Policy::new(self.state.policy())?.authorize(az::Input{actor:&self.authenticated(),action:"execution.submit",resource:&self.resource(),history:None,
            execution:Some(az::Execution{target:&self.profile.target,bounds:&self.profile.bounds}),time:az::Time{now_ms:10000,skew_ms:0}})
    }
}

#[test]
fn profile_authorization_explicit_native_grant_preserves_exact_profile_and_authentication() {
    let mut f=Portable::new();assert!(f.execution().is_err());
    let before=f.state.clone();let ids=f.change(f.mutation()).unwrap();assert_eq!(ids.len(),5);
    let grant=&f.state.entitlements[&ids[0]].contract;
    assert_eq!(grant["subject"],f.state.subject(&f.current.principal));
    assert_eq!(grant["target"],f.profile.target);assert_eq!(grant["bounds"],f.profile.bounds);
    assert_eq!(grant["validity"],json!({"kind":"until_revoked"}));assert_eq!(grant["approval"],"standing");
    assert_eq!(f.state.access[&ids[4]]["initiator"],"self");assert!(f.execution().is_ok());
    assert_eq!(f.state.sessions,before.sessions);assert_eq!(f.state.profiles,before.profiles);
    assert_eq!(f.state.links,before.links);assert_eq!(f.state.local_admissions,before.local_admissions);
    assert_eq!(f.state.applications,before.applications);assert_eq!(f.state.members,before.members);
    assert_eq!(f.state.configuration,before.configuration);
    let again=f.change(f.mutation()).unwrap();assert_eq!(ids,again);
    assert_eq!(f.state.entitlements.len(),1);assert_eq!(f.state.access.len(),before.access.len()+4);
}

#[test]
fn profile_authorization_rejects_wrong_native_peer_remote_authentication_and_nonowner() {
    let mut f=Portable::new();
    let wrong=Actor{authentication:Authentication::Local{uid:1002,authority:f.state.installation.authority_id.clone(),credential_generation:1}};
    assert!(authenticate(&f.state,&wrong,clock()).is_err());
    let session=Actor{authentication:Authentication::Session{verifier:"x".into(),application:"app".into(),application_session:"session".into(),generation:1}};
    assert_eq!(require_local_operator(&f.state,&session,&f.current),Err("local_operator_required"));
    let principal=create_member(&mut f.state,PrincipalKind::Human,"Other user").unwrap();
    let other=CurrentActor{principal,profile:None,ceiling:f.current.ceiling.clone(),authenticated_ms:10000};
    assert_eq!(require_local_operator(&f.state,&f.actor,&other),Err("local_operator_required"));
    let link=f.state.links.values_mut().next().unwrap();link["status"]=json!("revoked");
    assert!(authenticate(&f.state,&f.actor,clock()).is_err());
}

#[test]
fn profile_authorization_rejects_missing_changed_and_foreign_profile_atomically() {
    let mut f=Portable::new();let before=f.state.clone();
    assert_eq!(f.change(Mutation::AuthorizeProfile{profile:"missing".into(),profile_sha256:f.digest()}),Err("config_profile"));
    assert_eq!(f.change(Mutation::AuthorizeProfile{profile:"normal".into(),profile_sha256:"0".repeat(64)}),Err("config_conflict"));
    assert_eq!(f.state,before);
    let old=f.mutation();f.profile.timeout_ms-=1;f.configure();assert_eq!(f.change(old),Err("config_conflict"));
    let other=create_member(&mut f.state,PrincipalKind::Human,"Other").unwrap();
    f.profile.identity["principal"]=f.state.subject(&other);f.configure();let before=f.state.clone();
    assert_eq!(f.change(f.mutation()),Err("config_identity"));assert_eq!(f.state,before);
}

#[test]
fn profile_authorization_requires_current_enrolled_target_and_identity_generations() {
    for field in ["principal_generation","membership_revision","authority_generation"] {
        let mut f=Portable::new();f.profile.identity[field]=json!("999");f.configure();
        assert_eq!(f.change(f.mutation()),Err("config_identity"));
    }
    let mut f=Portable::new();f.state.hosts.clear();assert_eq!(f.change(f.mutation()),Err("registered_host_required"));
    let mut f=Portable::new();f.state.hosts.values_mut().next().unwrap().revoked=true;
    assert_eq!(f.change(f.mutation()),Err("registered_host_changed"));
    let mut f=Portable::new();f.state.hosts.values_mut().next().unwrap().registration.enrollment["target"]["broker_generation"]=json!("2");
    assert_eq!(f.change(f.mutation()),Err("registered_host_changed"));
}

#[test]
fn profile_authorization_preserves_finite_validity_and_rejects_expiry() {
    let mut f=Portable::new();f.profile.validity=Validity::ExpiresAt{expires_ms:20000};f.configure();
    let ids=f.change(f.mutation()).unwrap();assert_eq!(f.state.entitlements[&ids[0]].contract["validity"],json!({"kind":"expires_at","expires_ms":20000}));
    assert_eq!(f.state.entitlements[&ids[0]].contract["bounds"],f.profile.bounds);
    f.profile.validity=Validity::ExpiresAt{expires_ms:10000};f.configure();let before=f.state.clone();
    assert_eq!(f.change(f.mutation()),Err("expired"));assert_eq!(f.state,before);
}

#[test]
fn profile_authorization_reuses_exact_entitlement_and_rejects_parallel_or_overlapping_grants() {
    let mut f=Portable::new();let ids=f.change(f.mutation()).unwrap();
    let mut duplicate=f.state.entitlements[&ids[0]].clone();duplicate.contract["id"]=json!("duplicate");
    f.state.entitlements.insert("duplicate".into(),duplicate);let before=f.state.clone();
    assert_eq!(f.change(f.mutation()),Err("ambiguous_entitlement"));assert_eq!(f.state,before);
    let mut f=Portable::new();f.change(f.mutation()).unwrap();
    f.profile.bounds["limits"]["wall_ms"]=json!(f.profile.bounds["limits"]["wall_ms"].as_u64().unwrap()-1);f.configure();let before=f.state.clone();
    assert_eq!(f.change(f.mutation()),Err("config_authorization_conflict"));assert_eq!(f.state,before);
}

#[test]
fn profile_authorization_revocation_stops_execution_and_preserves_original_self_controls() {
    let mut f=Portable::new();let ids=f.change(f.mutation()).unwrap();assert!(f.execution().is_ok());
    f.change(Mutation::RevokeEntitlement{entitlement:ids[0].clone()}).unwrap();assert!(f.execution().is_err());
    let owner=json!({"runtime":"climax-target","broker_ref":"broker-a","broker_generation":"1","store_uuid":"broker-store-a","store_generation":"1","operation_id":"original"});
    let resource=json!({"kind":"operation","owner":owner});let subject=f.state.subject(&f.current.principal);let workspace=f.resource();
    for action in ["operation.read","operation.output.read","operation.cancel"] {
        let history=az::History{owner:&owner,initiator:&subject,target:&f.profile.target,workspace:Some(&workspace)};
        assert!(az::Policy::new(f.state.policy()).unwrap().authorize(az::Input{actor:&f.authenticated(),action,resource:&resource,history:Some(&history),execution:None,time:az::Time{now_ms:10000,skew_ms:0}}).is_ok());
        let other=f.state.subject(&"c".repeat(32));let foreign=az::History{initiator:&other,..history};
        assert!(az::Policy::new(f.state.policy()).unwrap().authorize(az::Input{actor:&f.authenticated(),action,resource:&resource,history:Some(&foreign),execution:None,time:az::Time{now_ms:10000,skew_ms:0}}).is_err());
    }
    let replacement=f.change(f.mutation()).unwrap();assert_ne!(replacement[0],ids[0]);assert_eq!(replacement[4],ids[4]);
    assert!(f.state.entitlements[&ids[0]].revoked);assert!(f.execution().is_ok());
}

#[test]
fn profile_authorization_typed_command_rejects_unreviewed_fields_and_binds_request_digest() {
    let command=json!({"operation":"authorize_profile","profile":"normal","profile_sha256":"a".repeat(64)});
    assert!(serde_json::from_value::<service::ManagementCommand>(command.clone()).is_ok());
    let mut unknown=command.clone();unknown["principal"]=json!("injected");assert!(serde_json::from_value::<service::ManagementCommand>(unknown).is_err());
    let mut missing=command;missing.as_object_mut().unwrap().remove("profile_sha256");assert!(serde_json::from_value::<service::ManagementCommand>(missing).is_err());
    let a=Mutation::AuthorizeProfile{profile:"normal".into(),profile_sha256:"a".repeat(64)};
    let b=Mutation::AuthorizeProfile{profile:"normal".into(),profile_sha256:"b".repeat(64)};
    assert_ne!(ControlAuthority::body("mutation",&a).unwrap(),ControlAuthority::body("mutation",&b).unwrap());
}

#[test]
#[ignore="requires qualified ext4/XFS/Btrfs and private CLIMAX_TEST_ROOT; no filesystem bypass"]
fn profile_authorization_durable_original_request_replay_and_cas() {
    for provider_first in [true,false] {
        let mut f=Fixture::new().admitted();let key=fixture_key();let registration=registration(&mut f,&key);
        f.act(Mutation::RegisterHost{registration}).unwrap();
        let portable=Portable::new();let mut profile=portable.profile;
        profile.identity["principal"]=f.c.store.state.subject(&f.owner);
        profile.identity["principal_generation"]=f.c.store.state.members[&f.owner].principal["generation"].clone();
        profile.identity["membership_revision"]=f.c.store.state.members[&f.owner].membership["revision"].clone();
        let mut configuration=provider_configuration(&f.c.store.state,&f.owner,&profile);
        f.act(Mutation::Configure{configuration:configuration.clone()}).unwrap();
        if provider_first {f.act(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();}
        let mutation=Mutation::AuthorizeProfile{profile:"normal".into(),profile_sha256:hash(&canonical(&serde_json::to_value(profile).unwrap()).unwrap())};
        let actor=f.c.local_actor(&peer()).unwrap();let expected=f.revision();
        let first=f.c.manage(&actor,"reviewed-profile",expected,mutation.clone(),clock()).unwrap();
        assert_eq!(f.c.manage(&actor,"reviewed-profile",expected,mutation.clone(),clock()).unwrap(),first);
        assert_eq!(f.c.manage(&actor,"different-request",expected,mutation.clone(),clock()),Err("revision_conflict"));
        if !provider_first {f.act(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();}
        let provider=projection_bindings(&f.c.store.state);
        assert!(first.object_ids[1..].iter().all(|id|!provider.contains(id)));
        configuration.connections.get_mut("provider").unwrap().enabled=false;
        f.act(Mutation::Configure{configuration:configuration.clone()}).unwrap();
        configuration.connections.clear();f.act(Mutation::Configure{configuration}).unwrap();
        f=f.reopen();let actor=f.c.local_actor(&peer()).unwrap();
        let before=f.c.store.state.clone();
        assert_eq!(f.c.manage(&actor,"reviewed-profile",expected,mutation.clone(),clock()).unwrap(),first);
        assert_eq!(f.c.store.state,before,"exact request replay mutated native state after provider retirement/reopen");
        for id in &first.object_ids[1..] {assert!(!f.c.store.state.revoked_access.contains(id));}
        assert!(!f.c.store.state.entitlements[&first.object_ids[0]].revoked);
        let changed=Mutation::AuthorizeProfile{profile:"normal".into(),profile_sha256:"f".repeat(64)};
        assert!(f.c.manage(&actor,"reviewed-profile",expected,changed,clock()).is_err());
        assert_eq!(f.c.store.state,before);
    }
}

#[test]
fn profile_authorization_receipt_lookup_is_read_only_local_and_original_actor_scoped() {
    let mut f=Portable::new();let ids=f.change(f.mutation()).unwrap();
    let receipt=ManagementResult{schema:"climax.management-result/1".into(),actor:f.current.principal.clone(),request_id:"approved".into(),
        change_digest:ControlAuthority::body("mutation",&f.mutation()).unwrap(),expected_revision:f.state.installation.control_revision-1,
        committed_revision:f.state.installation.control_revision,object_ids:ids};
    f.state.results.insert(State::result_key(&f.current.principal,"approved"),receipt.clone());
    let before=f.state.clone();
    let found=service::management_receipt(&f.state,&f.actor,"approved",clock()).unwrap();
    assert_eq!(found["result"],serde_json::to_value(&receipt).unwrap());
    assert!(service::management_receipt(&f.state,&f.actor,"missing",clock()).unwrap()["result"].is_null());
    let remote=Actor{authentication:Authentication::Session{verifier:"unproved".into(),application:"app".into(),application_session:"s".into(),generation:1}};
    assert!(service::management_receipt(&f.state,&remote,"approved",clock()).is_err());
    assert_eq!(f.state,before);
    let other=create_member(&mut f.state,PrincipalKind::Human,"Other native identity").unwrap();
    f.state.links.values_mut().next().unwrap()["subject"]=f.state.subject(&other);
    assert!(service::management_receipt(&f.state,&f.actor,"approved",clock()).unwrap()["result"].is_null());
}

// This fixture supplies only a normal configuration document. All grants and
// retirement below go through the actual native mutation/projection functions.
fn provider_configuration(state:&State,owner:&str,profile:&configuration::ExecutionProfile)->configuration::Configuration {
    let uid=state.local_uid;let backend=uid+1;let application="provider-app";let tunnel=format!("tunnel_{}","0".repeat(32));
    let mut settings=json!({"authentication":{"schema":"climax.authentication-config/1","mode":"single_owner","owner_principal":owner,
        "carriers":{"chatgpt":{"identity":"owner_binding","tunnel_id":tunnel,"app_id":application,"boundary_ref":"provider-boundary"}}},
        "native":{"uid":uid,"gid":uid,"application":application,"application_generation":1,"session_ms":1000,"socket":"/private/provider.sock"},
        "boundary":{"uid":backend,"transport":"tunnel_stdio","audit_path":"/private/provider-audit","context_digest":"a".repeat(64)},
        "connection":{"schema":"climax.dedicated-tunnel/1","scope":"provider_permitted_callers",
            "associations":{"id":tunnel,"organization_ids":["org"],"workspace_ids":["workspace"],"tenant_ids":[]},"metadata_credential":"/private/provider-metadata"},
        "brokers":{string(&profile.target["host_ref"]).unwrap():{"socket":"/private/broker","uid":uid,"project_id":"fixture",
            "host_generation":profile.target["host_generation"],"owner":{"broker_ref":profile.target["broker_ref"],"broker_generation":profile.target["broker_generation"]}}}});
    let committed=json!({"schema":"climax.openai-connection-context/3","scope":"provider_permitted_callers","associations":settings["connection"]["associations"],
        "principal":owner,"connection":settings["authentication"]["carriers"]["chatgpt"],"native":settings["native"],"brokers":settings["brokers"],
        "audit_path":settings["boundary"]["audit_path"],"transport":{"transport":"tunnel_stdio","uid":backend}});
    settings["boundary"]["context_digest"]=json!(hash(&canonical(&committed).unwrap()));
    let connection:configuration::Connection=serde_json::from_value(json!({"enabled":true,"transport":"openai_tunnel","principal":owner,
        "application":application,"application_generation":1,"peer_uid":backend,"admission":"provider-admission","profile":"normal",
        "configuration_ref":"/private/provider-config","settings":settings,"session_ms":1000,"validity":profile.validity,
        "instance":{"generation":1,"exposure":"provider_permitted_callers",
            "routes":{"primary":{"project_id":"fixture","target":profile.target,"protocol":"climax.native/1","profile":"normal"}},
            "lifecycle":{"on_disable":"finish","drain_timeout_ms":30000,"reconnect_backoff_ms":1000},"health":{"interval_ms":10000,"timeout_ms":2000},
            "secret_refs":{"metadata":{"provider":"openai_tunnel","instance":"provider","operation":"metadata","path":"/private/provider-metadata"},
                "tunnel":{"provider":"openai_tunnel","instance":"provider","operation":"tunnel","path":"/private/provider-tunnel"}}}})).unwrap();
    configuration::Configuration{schema:"climax.configuration/3".into(),connections:BTreeMap::from([("provider".into(),connection)]),
        profiles:BTreeMap::from([("normal".into(),profile.clone())]),diagnostics:configuration::Diagnostics{enabled:true,max_events:100,retention_ms:60000}}
}
fn projected(state:&State)->Value {
    serde_json::to_value(&state.configuration.as_ref().unwrap().components["provider"]).unwrap()["authorization"].clone()
}
fn projection_bindings(state:&State)->Vec<String> {
    let projection=projected(state);let mut ids:Vec<_>=["identity","submit","read"].iter().map(|key|projection[key].as_str().unwrap().to_owned()).collect();
    ids.push(format!("{}-control",projection["submit"].as_str().unwrap().strip_suffix("-submit").unwrap()));ids
}
fn assert_local_retained(f:&Portable,local:&[String],exact:&BTreeMap<String,Value>) {
    for id in &local[1..] {
        assert!(!f.state.revoked_access.contains(id),"connection lifecycle revoked independently approved local binding {id}");
        assert_eq!(f.state.access[id],exact[id]);
    }
    assert!(!f.state.entitlements[&local[0]].revoked);
    assert_eq!(f.state.entitlements.values().filter(|e|!e.revoked).count(),1);
    assert!(f.execution().is_ok());f.state.validate().unwrap();
}

#[test]
fn profile_authorization_provider_and_local_orders_keep_independent_rows_through_connection_lifecycle() {
    for provider_first in [true,false] {
        for change in ["disable","remove","reconfigure"] {
            let mut f=Portable::new();let config=provider_configuration(&f.state,&f.current.principal,&f.profile);
            f.change(Mutation::Configure{configuration:config.clone()}).unwrap();
            if provider_first {f.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();}
            let local=f.change(f.mutation()).unwrap();
            if !provider_first {f.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();}
            let provider=projection_bindings(&f.state);
            assert!(local[1..].iter().all(|id|!provider.contains(id)),"local approval reused a connection-owned binding");
            assert_eq!(json!(local[0]),projected(&f.state)["entitlement"]);
            let access=f.state.access.clone();let exact:BTreeMap<_,_>=local[1..].iter().map(|id|(id.clone(),access[id].clone())).collect();
            assert_eq!(f.change(f.mutation()).unwrap(),local);assert_eq!(f.state.access,access);
            let mut changed=config.clone();
            match change {
                "disable"=>changed.connections.get_mut("provider").unwrap().enabled=false,
                "remove"=>changed.connections.clear(),
                _=>changed.connections.get_mut("provider").unwrap().instance.as_mut().unwrap().health.interval_ms+=1000,
            }
            f.change(Mutation::Configure{configuration:changed}).unwrap();
            assert_local_retained(&f,&local,&exact);
            assert!(f.state.revoked_access.contains(&provider[1]));
            // Both disable/re-enable and remove/re-add keep exact local consent.
            f.change(Mutation::Configure{configuration:config}).unwrap();
            f.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();
            assert_local_retained(&f,&local,&exact);
            assert_eq!(projected(&f.state)["entitlement"],json!(local[0]));
            assert_eq!(f.change(f.mutation()).unwrap(),local);
        }
    }
}

#[test]
fn profile_authorization_while_provider_suspended_survives_removal_and_readd() {
    let mut f=Portable::new();let config=provider_configuration(&f.state,&f.current.principal,&f.profile);
    f.change(Mutation::Configure{configuration:config.clone()}).unwrap();
    f.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();
    let prior=projection_bindings(&f.state);let mut disabled=config.clone();disabled.connections.get_mut("provider").unwrap().enabled=false;
    f.change(Mutation::Configure{configuration:disabled.clone()}).unwrap();
    assert!(f.state.revoked_access.contains(&prior[1]));
    let local=f.change(f.mutation()).unwrap();assert!(local[1..].iter().all(|id|!prior.contains(id)));
    let exact:BTreeMap<_,_>=local[1..].iter().map(|id|(id.clone(),f.state.access[id].clone())).collect();
    disabled.connections.clear();f.change(Mutation::Configure{configuration:disabled}).unwrap();assert_local_retained(&f,&local,&exact);
    f.change(Mutation::Configure{configuration:config}).unwrap();f.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();
    assert_local_retained(&f,&local,&exact);assert_eq!(f.change(f.mutation()).unwrap(),local);
    assert_eq!(projected(&f.state)["entitlement"],json!(local[0]));
}

#[test]
fn profile_authorization_local_row_revocation_is_independent_and_shared_entitlement_revocation_stays_global() {
    for provider_first in [true,false] {
        let mut f=Portable::new();let mut config=provider_configuration(&f.state,&f.current.principal,&f.profile);
        f.change(Mutation::Configure{configuration:config.clone()}).unwrap();
        if provider_first {f.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();}
        let local=f.change(f.mutation()).unwrap();
        if !provider_first {f.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();}
        let provider=projection_bindings(&f.state);let provider_before:Vec<_>=provider.iter().map(|id|f.state.access[id].clone()).collect();
        let mut unrelated=f.state.access[&local[3]].clone();unrelated["id"]=json!("unrelated-inventory");unrelated["actions"]=json!(["inventory.read"]);unrelated["revision"]=json!((f.state.installation.control_revision+1).to_string());
        f.change(Mutation::AssignAccess{binding:unrelated.clone()}).unwrap();
        f.change(Mutation::RevokeAccess{binding:local[2].clone()}).unwrap();
        assert!(f.state.revoked_access.contains(&local[2]));
        for (id,binding) in provider.iter().zip(&provider_before) {assert!(!f.state.revoked_access.contains(id));assert_eq!(&f.state.access[id],binding);}
        // Native permissions belong to the principal: another still-active
        // provider grant may still authorize it. Row revocation is not a lane ban.
        assert!(f.execution().is_ok());
        config.connections.clear();f.change(Mutation::Configure{configuration:config.clone()}).unwrap();
        assert!(f.execution().is_err());assert_eq!(f.state.access["unrelated-inventory"],unrelated);
        assert!(!f.state.revoked_access.contains("unrelated-inventory"));
        config=provider_configuration(&f.state,&f.current.principal,&f.profile);
        f.change(Mutation::Configure{configuration:config.clone()}).unwrap();f.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();
        assert!(f.state.revoked_access.contains(&local[2]),"ordinary provider lifecycle restored revoked local row");
        let active=f.change(f.mutation()).unwrap();assert_ne!(active[2],local[2]);assert!(f.state.revoked_access.contains(&local[2]));
        assert_eq!(projected(&f.state)["entitlement"],json!(active[0]));
        f.change(Mutation::RevokeEntitlement{entitlement:active[0].clone()}).unwrap();assert!(f.execution().is_err());
        config.connections.get_mut("provider").unwrap().instance.as_mut().unwrap().health.interval_ms+=1000;
        f.change(Mutation::Configure{configuration:config}).unwrap();
        assert!(f.state.entitlements[&active[0]].revoked);assert!(f.execution().is_err());
        assert_eq!(f.state.access["unrelated-inventory"],unrelated);assert!(!f.state.revoked_access.contains("unrelated-inventory"));
        assert_eq!(f.state.entitlements.values().filter(|e|!e.revoked).count(),0);
        f.state.validate().unwrap();
    }
}


#[test]
fn profile_authorization_and_groups_never_borrow_each_others_revocable_consent() {
    fn group(f: &Portable) -> GroupDefinition {
        GroupDefinition { id:"executors".into(),display_name:"Executors".into(),members:BTreeSet::from([f.current.principal.clone()]),
            access:BTreeMap::from([("execute".into(),json!({"resource":f.resource(),"actions":["execution.submit"],
                "initiator":"any","entitlement_ids":["execute"],"assignable_actions":[]}))]),
            entitlements:BTreeMap::from([("execute".into(),json!({"schema":"climax.execution-entitlement/2",
                "target":f.profile.target,"resource":f.resource(),"bounds":f.profile.bounds,"approval":"standing",
                "not_before_ms":10000,"validity":f.profile.validity}))]) }
    }
    for provider in [false,true] {
        let mut f = Portable::new(); f.state.last_now_ms=clock().now_ms;
        if provider {
            let configuration=provider_configuration(&f.state,&f.current.principal,&f.profile);
            f.change(Mutation::Configure{configuration}).unwrap();
        }
        let authorization = if provider {Mutation::AuthorizeConnection{connection:"provider".into()}} else {f.mutation()};
        f.change(Mutation::ReplaceGroup{group:group(&f)}).unwrap();
        let before=f.state.clone();
        assert_eq!(f.change(authorization.clone()),Err("group_authorization_conflict"));assert_eq!(f.state,before);
        f.change(Mutation::RetireGroup{group:"executors".into()}).unwrap();
        f.change(authorization).unwrap();assert!(f.execution().is_ok());
        let mut reverse=Portable::new();reverse.state.last_now_ms=clock().now_ms;
        if provider {
            let configuration=provider_configuration(&reverse.state,&reverse.current.principal,&reverse.profile);
            reverse.change(Mutation::Configure{configuration}).unwrap();
            reverse.change(Mutation::AuthorizeConnection{connection:"provider".into()}).unwrap();
        } else { reverse.change(reverse.mutation()).unwrap(); }
        let before=reverse.state.clone();
        assert_eq!(reverse.change(Mutation::ReplaceGroup{group:group(&reverse)}),Err("group_execution_conflict"));
        assert_eq!(reverse.state,before);assert!(reverse.execution().is_ok());
    }
}
