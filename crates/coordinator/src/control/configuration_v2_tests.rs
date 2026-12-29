use super::*;
use crate::control::providers::{ProviderContext, ProviderEvidence};
use aws_lc_rs::{encoding::{AsDer, PublicKeyX509Der}, rsa::KeySize,
    signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair}};
use std::sync::OnceLock;
fn rsa() -> &'static RsaKeyPair {
    static KEY:OnceLock<RsaKeyPair>=OnceLock::new();
    KEY.get_or_init(||RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
}
fn profile(provider:&str,application:&str)->(Value,Value,Value) {
    let rules=ProviderContext {schema:"climax.provider-context/1".into(),
        adapter:if provider=="tailscale" {"tailscale-whois/1"}else{"cloudflare-access-human/1"}.into(),
        client_claim:None,required_claims:BTreeMap::new(),action_scopes:BTreeMap::new()};
    let issuer=if provider=="tailscale" {"tailnet-a"}else{"https://provider.invalid"};
    let audience=if provider=="tailscale" {"tailnet-a"}else{"audience-a"};
    let key:PublicKeyX509Der<'static>=rsa().public_key().as_der().unwrap();
    let keys=if provider=="tailscale" {json!([])}else{json!([{"id":"key-1","algorithm":"RS256","encoding":"spki-der","key_hex":climax_contracts::canonical::hex(key.as_ref())}])};
    let profile=json!({"schema":"climax.provider-profile/1","id":format!("profile-{application}"),"generation":"1",
        "mechanism":"access","token_type":rules.adapter,"issuer":issuer,"audiences":[audience],"resources":[audience],"clients":[audience],
        "required_context_digest":rules.digest().unwrap(),"public_keys":keys,
        "credential_ceiling":["identity.self","inventory.read","execution.submit","operation.read","operation.output.read","operation.cancel"],
        "max_lifetime_ms":300000,"verification_expires_ms":900000,"frontend_ids":[application],"provenance":"policy_mutation"});
    let context=json!({"audience":audience,"resource":audience,"client":audience,"frontend":application,"context_digest":rules.digest().unwrap()});
    (profile,serde_json::to_value(rules).unwrap(),context)
}
fn neutral(f:&Fixture,providers:&[&str])->configuration::Configuration {neutral_state(&f.c.store.state,&f.owner,providers)}
pub(in crate::control::tests) fn neutral_state(state:&State,owner:&str,providers:&[&str])->configuration::Configuration {
    let old=configured_state(state,owner);let mut template=old.connections["connection-0"].clone();
    let target=&old.profiles["normal"].target;
    template.settings["brokers"]=json!({string(&target["host_ref"]).unwrap():{"socket":"/private/broker","uid":peer().uid,"project_id":"fixture","host_generation":target["host_generation"],"owner":{"broker_ref":target["broker_ref"],"broker_generation":target["broker_generation"]}}});
    let mut result=old.clone();result.schema="climax.configuration/3".into();result.connections.clear();
    for (index,provider) in providers.iter().enumerate() {
        let id=format!("instance-{index}");let application=format!("app-{index}");
        let mut c=template.clone();c.transport=(*provider).into();c.application=application.clone();c.peer_uid=peer().uid+1+index as u32;
        c.admission=format!("admission-{index}");c.configuration_ref=format!("/private/config-{index}");
        let exposure=match *provider {"openai_tunnel"=>"provider_permitted_callers","tailscale"=>"private_tailnet",_=>"public"};
        let operations:&[&str]=match *provider {"openai_tunnel"=>&["metadata","tunnel"],"tailscale"=>&["tls_cert","tls_key"],_=>&["tunnel"]};
        c.instance=Some(serde_json::from_value(json!({"generation":1,"exposure":exposure,
            "routes":{"primary":{"project_id":"fixture","target":result.profiles["normal"].target,"protocol":"climax.native/1","profile":"normal"}},
            "lifecycle":{"on_disable":"finish","drain_timeout_ms":30000,"reconnect_backoff_ms":1000},"health":{"interval_ms":10000,"timeout_ms":2000},
            "secret_refs":operations.iter().map(|op|((*op).to_owned(),json!({"provider":provider,"instance":id,"operation":op,"path":format!("/private/{id}-{op}")}))).collect::<BTreeMap<_,_>>()})).unwrap());
        if *provider=="openai_tunnel" {
            c.settings["authentication"]["carriers"]["chatgpt"]["app_id"]=json!(application);
            c.settings["authentication"]["carriers"]["chatgpt"]["tunnel_id"]=json!(format!("tunnel_{index:032}"));
            c.settings["authentication"]["carriers"]["chatgpt"]["boundary_ref"]=json!(id);
            c.settings["connection"]["associations"]["id"]=json!(format!("tunnel_{index:032}"));
            c.settings["connection"]["metadata_credential"]=json!(c.instance.as_ref().unwrap().secret_refs["metadata"].path);
            c.settings["boundary"]["uid"]=json!(c.peer_uid);c.settings["boundary"]["audit_path"]=json!(format!("/private/audit-{index}"));
            c.settings["native"]["application"]=json!(application);c.settings["native"]["socket"]=json!(format!("/private/socket-{index}"));
            recommit(&mut c);
        } else {
            let (profile,rules,context)=profile(provider,&application);
            let mut auth=json!({"schema":"climax.authentication-config/2","mode":"single_owner","owner_principal":owner,
                "profile":profile,"rules":rules,"context":context,
                "subjects":if *provider=="tailscale" {json!(["user:17"])} else {json!(["11111111-1111-1111-1111-111111111111"])} });
            let boundary=json!({"transport":if *provider=="tailscale" {"tailnet_direct_tls"}else{"protected_http"},
                "uid":c.peer_uid,"context_digest":"","audit_path":format!("/private/audit-{index}"),"boundary_ref":id});
            let mut connection=json!({"schema":"climax.provider-connection/1","provider":provider,"instance":id,"generation":1,
                "endpoint":if *provider=="tailscale" {format!("instance-{index}.tailnet.ts.net:{}",8443+index)}else{format!("instance-{index}.example.invalid/mcp")},
                "listen":{"host":if *provider=="tailscale" {format!("100.64.0.{}",index+1)}else{"127.0.0.1".into()},"port":8443+index}});
            connection["endpoint"]=json!(if *provider=="tailscale" {format!("https://instance-{index}.tailnet.ts.net:{}/mcp",8443+index)}else{format!("https://instance-{index}.example.invalid/mcp")});
            if *provider=="tailscale" {
                auth["local_api"]=json!({"socket_path":"/private/tailscaled.sock","owner_uid":peer().uid,"issuer":"tailnet-a","client":"tailnet-a","application":application,"max_session_ms":300000});
                auth["nodes"]=json!(["node-a"]);
            } else {connection["tunnel_id"]=json!(format!("tunnel-{index}"));}
            c.settings=json!({"schema":"climax.connection-settings/3","authentication":auth,"boundary":boundary,
                "native":{"uid":peer().uid,"gid":peer().uid,"application":application,"application_generation":1,"session_ms":c.session_ms,"request_timeout_ms":5000,"socket":format!("/private/socket-{index}")},
                "connection":connection,"brokers":template.settings["brokers"]});
            recommit_provider(&mut c);
        }
        result.connections.insert(id,c);
    }
    result
}
pub(in crate::control::tests) fn recommit_provider(c:&mut configuration::Connection) {
    c.settings["boundary"]["context_digest"]=json!(configuration_v2::context_digest(&c.settings).unwrap());
}
pub(in crate::control::tests) fn grant_apply(f:&mut Fixture,config:&configuration::Configuration) {
    let instances=config.connections.iter().filter(|(_,c)|c.transport=="tailscale").map(|(id,c)|
        (id.clone(),serde_json::from_value(c.settings["authentication"]["local_api"].clone()).unwrap())).collect();
    f.c.verifier=Box::new(tailscale::Configurations{schema:"climax.tailscale-verifiers/1".into(),instances});
    for c in config.connections.values().filter(|c|c.transport!="openai_tunnel") {
        f.act(Mutation::AddProvider{profile:c.settings["authentication"]["profile"].clone()}).unwrap();
    }
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    for (id,c) in &config.connections {
        if c.enabled {f.act(Mutation::AuthorizeConnection{connection:id.clone()}).unwrap();}
        apply_component(f,id);
    }
}
#[test]
fn thirty_two_distinct_authorized_connections_reopen_with_measured_policy() {
    let mut writes = AUTHORITY_CAPABILITIES.to_vec();
    writes.push(crate::store::control::ARCHIVE_CAPABILITY);
    let mut f = Fixture::new().admitted_with(&writes);
    let mut config = neutral(&f, &["openai_tunnel";32]);
    let template = config.profiles.remove("normal").unwrap();
    for (index,(id,c)) in config.connections.iter_mut().enumerate() {
        let principal = f.user(&format!("member-{index}"));
        let mut profile = template.clone();
        profile.identity["principal"] = f.c.store.state.subject(&principal);
        c.profile = format!("profile-{id}");
        c.instance.as_mut().unwrap().routes.get_mut("primary").unwrap().profile = c.profile.clone();
        c.principal = principal.clone();
        c.settings["authentication"]["owner_principal"] = json!(principal);
        recommit(c);
        config.profiles.insert(c.profile.clone(),profile);
    }
    grant_apply(&mut f,&config);
    let results = f.c.store.state.results.clone();
    let mut f = f.reopen();
    assert_eq!(f.c.store.state.results, results);
    assert!(f.c.store.state.active_access_count() >= 129);
    assert_eq!(f.c.configured_listeners().len(),32);
    for c in config.connections.values() {
        f.c.local_admission_status(&LocalPeer{uid:c.peer_uid},&c.application,1,clock()).unwrap();
    }
    let state = &f.c.store.state;
    println!("instances={} active_access={} policy_bytes={}",config.connections.len(),
        state.active_access_count(),climax_contracts::authorization::snapshot_bytes(&state.policy()).unwrap().len());
}

#[test]
fn all_eight_provider_combinations_and_same_provider_instances_are_independent_and_durable() {
    let providers=["openai_tunnel","cloudflare_tunnel","tailscale"];
    for mask in 0..8 {
        let mut f=Fixture::new().admitted();let mut config=neutral(&f,&providers);
        for (index,c) in config.connections.values_mut().enumerate(){c.enabled=mask&(1<<index)!=0;}
        grant_apply(&mut f,&config);
        for c in config.connections.values() {assert_eq!(f.c.local_admission_status(&LocalPeer{uid:c.peer_uid},&c.application,1,clock()).is_ok(),c.enabled);}
        assert_eq!(f.c.configured_listeners().len(),(mask as u32).count_ones() as usize);
        assert_eq!(f.c.store.state.entitlements.len(),usize::from(mask!=0));
        let before=f.c.store.state.clone();f=f.reopen();assert_eq!(f.c.store.state.configuration,before.configuration);
        assert_eq!(f.c.store.state.local_admissions,before.local_admissions);
    }
    for provider in providers {let mut f=Fixture::new().admitted();let config=neutral(&f,&[provider,provider]);grant_apply(&mut f,&config);assert_eq!(f.c.configured_listeners().len(),2);}
}
#[test]
fn local_only_then_first_provider_uses_same_authority_without_implicit_admission() {
    let providers=["openai_tunnel","cloudflare_tunnel","tailscale"];
    for mask in 0..8 {
        let mut f=Fixture::new().admitted();
        let identity=f.c.store.state.installation.authority_id.clone();
        let owner=f.owner.clone();
        f.act(Mutation::Configure{configuration:empty_config()}).unwrap();
        assert!(f.c.configured_listeners().is_empty());
        assert!(f.c.store.state.local_admissions.is_empty());
        assert!(f.c.store.state.entitlements.is_empty());
        let selected:Vec<_>=providers.iter().enumerate().filter(|(i,_)|mask&(1<<i)!=0).map(|(_,p)|*p).collect();
        let config=neutral(&f,&selected);
        // This is the same Configure path used by the running local management
        // lane; the serving loop reads these routes without reopening authority.
        f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
        assert_eq!(f.c.configured_listeners().len(),selected.len());
        assert_eq!(f.c.store.state.installation.authority_id,identity);
        assert_eq!(f.owner,owner);
        assert!(f.c.store.state.local_admissions.is_empty());
        assert!(f.c.store.state.entitlements.is_empty());
        for c in config.connections.values() {
            assert!(f.c.local_admission_status(&LocalPeer{uid:c.peer_uid},&c.application,1,clock()).is_err());
        }
        f=f.reopen();
        assert_eq!(f.c.store.state.installation.authority_id,identity);
        assert_eq!(f.c.configured_listeners().len(),selected.len());
    }
}
#[test]
fn conflicting_routes_endpoints_secrets_and_unknown_provider_fail_atomically() {
    let mut f=Fixture::new().admitted();let config=neutral(&f,&["cloudflare_tunnel","tailscale"]);grant_apply(&mut f,&config);
    for fault in ["route","profile","endpoint","secret_scope","secret_alias","secret_value","provider","public_tailnet","outside_tailnet","rules"] {
        let mut bad=config.clone();let c=bad.connections.get_mut("instance-1").unwrap();
        match fault {
            "route"=>c.instance.as_mut().unwrap().routes.get_mut("primary").unwrap().target["broker_generation"]=json!("2"),
            "profile"=>c.instance.as_mut().unwrap().routes.get_mut("primary").unwrap().profile="missing".into(),
            "endpoint"=>c.settings["connection"]["endpoint"]=json!("https://outside.example/mcp"),
            "secret_scope"=>c.instance.as_mut().unwrap().secret_refs.get_mut("tls_key").unwrap().instance="instance-0".into(),
            "secret_alias"=>c.instance.as_mut().unwrap().secret_refs.get_mut("tls_key").unwrap().path=config.connections["instance-0"].instance.as_ref().unwrap().secret_refs["tunnel"].path.clone(),
            "secret_value"=>c.settings["authentication"]["token"]=json!("SENTINEL-SECRET"),
            "provider"=>c.transport="unknown".into(),
            "public_tailnet"=>c.instance.as_mut().unwrap().exposure="public".into(),
            "outside_tailnet"=>c.settings["connection"]["listen"]["host"]=json!("0.0.0.0"),
            "rules"=>c.settings["authentication"]["rules"]["required_claims"]=json!({"email":"owner@example.invalid"}),
            _=>unreachable!(),
        }
        recommit_provider(c);let before=f.c.store.state.clone();
        assert!(f.act(Mutation::Configure{configuration:bad}).is_err(),"{fault}");
        assert_eq!(f.c.store.state.configuration,before.configuration);assert_eq!(f.c.store.state.outbox.len(),before.outbox.len());
        assert_eq!(f.c.store.state.local_admissions,before.local_admissions);
    }
}
#[test]
fn native_v2_is_explicit_configuration_v3_route_without_downgrade() {
    let f=Fixture::new().admitted();let config=neutral(&f,&["openai_tunnel"]);
    let mut connection=config.connections["instance-0"].clone();
    assert_eq!(connection.instance.as_ref().unwrap().routes["primary"].protocol,"climax.native/1");
    connection.instance.as_mut().unwrap().routes.get_mut("primary").unwrap().protocol="climax.native/2".into();
    assert!(configuration_v2::validate_instance("instance-0",&connection,&config.profiles).is_ok());
    connection.instance.as_mut().unwrap().routes.get_mut("primary").unwrap().protocol="climax.native/99".into();
    assert!(configuration_v2::validate_instance("instance-0",&connection,&config.profiles).is_err());
    assert_eq!(config.connections["instance-0"].instance.as_ref().unwrap().routes["primary"].protocol,"climax.native/1");
}
#[test]
fn failed_apply_and_removal_leave_other_instances_ready_and_receipts_intact() {
    let mut f=Fixture::new().admitted();let mut config=neutral(&f,&["openai_tunnel","cloudflare_tunnel","tailscale"]);grant_apply(&mut f,&config);
    let untouched=f.c.store.state.configuration.as_ref().unwrap().components["instance-0"].clone();
    let old=f.c.store.state.local_admissions.clone();
    config.connections.get_mut("instance-1").unwrap().instance.as_mut().unwrap().health.interval_ms=12000;
    f.act(Mutation::Configure{configuration:config.clone()}).unwrap();
    let revision=f.c.store.state.configuration.as_ref().unwrap().components["instance-1"].desired_revision;
    f.act(Mutation::ConfigurationApplied{component:"instance-1".into(),desired_revision:revision,error:Some("apply_failed".into())}).unwrap();
    assert_eq!(f.c.store.state.configuration.as_ref().unwrap().components["instance-0"],untouched);
    let c=&config.connections["instance-1"];
    assert!(f.c.local_admission_status(&LocalPeer{uid:c.peer_uid},&c.application,1,clock()).is_err());
    for id in ["instance-0","instance-2"] {let c=&config.connections[id];assert!(f.c.local_admission_status(&LocalPeer{uid:c.peer_uid},&c.application,1,clock()).is_ok());}
    config.connections.remove("instance-1");f.act(Mutation::Configure{configuration:config}).unwrap();
    for (id,before) in old {assert_eq!(f.c.store.state.local_admissions[&id].request,before.request);}
    let history=f.c.store.state.local_admissions.clone();f=f.reopen();assert_eq!(f.c.store.state.local_admissions,history);
}
#[test]
fn current_cas_replay_stale_revision_and_application_peer_are_fenced() {
    let mut f=Fixture::new().admitted();let config=neutral(&f,&["cloudflare_tunnel","tailscale"]);let revision=f.revision();let actor=f.c.local_actor(&peer()).unwrap();
    let first=f.c.manage(&actor,"current-once",revision,Mutation::Configure{configuration:config.clone()},clock()).unwrap();
    assert_eq!(first,f.c.manage(&actor,"current-once",revision,Mutation::Configure{configuration:config.clone()},clock()).unwrap());
    assert!(f.c.manage(&actor,"current-stale",revision,Mutation::Configure{configuration:config.clone()},clock()).is_err());
    let mut different=config.clone();different.connections.remove("instance-1");
    assert!(f.c.manage(&actor,"current-once",revision,Mutation::Configure{configuration:different},clock()).is_err());
    let c=&config.connections["instance-0"];
    assert!(f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid+1},&c.application,1,None,clock()).is_err());
    assert!(f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,2,None,clock()).is_err());
}
fn b64(bytes:&[u8])->String {
    const ALPHABET:&[u8]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out=String::new();let mut value=0u32;let mut bits=0;
    for byte in bytes {value=(value<<8)|u32::from(*byte);bits+=8;while bits>=6 {bits-=6;out.push(ALPHABET[((value>>bits)&63)as usize] as char);}value&=(1<<bits)-1;}
    if bits>0 {out.push(ALPHABET[(value<<(6-bits))as usize]as char);}out
}
pub(in crate::control::tests) fn evidence(c:&configuration::Connection,subject:&str)->ProviderEvidence {
    evidence_at(c, subject, 9, 100)
}
pub(in crate::control::tests) fn evidence_at(c:&configuration::Connection,subject:&str,issued:u64,expires:u64)->ProviderEvidence {
    let mut claims=json!({"iss":"https://provider.invalid","sub":subject,"aud":"audience-a","type":"app","iat":issued,"nbf":issued,"exp":expires});
    if let Some(name)=subject.strip_prefix("service:") {
        claims["sub"]=json!("");
        claims["common_name"]=json!(name);
    }
    let unsigned=format!("{}.{}",b64(&canonical(&json!({"alg":"RS256","kid":"key-1","typ":"JWT"})).unwrap()),b64(&canonical(&claims).unwrap()));
    let mut signature=vec![0;rsa().public_modulus_len()];rsa().sign(&RSA_PKCS1_SHA256,&aws_lc_rs::rand::SystemRandom::new(),unsigned.as_bytes(),&mut signature).unwrap();
    ProviderEvidence {token:format!("{unsigned}.{}",b64(&signature)),rules:serde_json::from_value(c.settings["authentication"]["rules"].clone()).unwrap()}
}
#[test]
fn provider_v4_requires_native_verified_proof_and_never_infers_principal() {
    let mut f=Fixture::new().admitted();let config=neutral(&f,&["cloudflare_tunnel"]);grant_apply(&mut f,&config);
    let c=&config.connections["instance-0"];let binding=configuration_v2::owner_connection("instance-0",c).unwrap();
    let request=SessionRequest {request_id:"verified".into(),expected_revision:f.revision(),application:c.application.clone(),application_session:"provider-session".into(),session_generation:1,frontend_expires_ms:200000};
    assert_eq!(f.c.issue_connection_session(&LocalPeer{uid:c.peer_uid},1,request.clone(),Some(&binding),clock()).err().unwrap(),"provider_evidence_required");
    let context=serde_json::from_value(c.settings["authentication"]["context"].clone()).unwrap();
    let wrong=evidence(c,"22222222-2222-2222-2222-222222222222");
    assert!(f.c.issue_verified_provider_session(&LocalPeer{uid:c.peer_uid},1,request.clone(),&binding,&wrong,&context,clock()).is_err());
    let valid=evidence(c,"11111111-1111-1111-1111-111111111111");
    assert!(f.c.issue_verified_provider_session(&LocalPeer{uid:c.peer_uid+1},1,request.clone(),&binding,&valid,&context,clock()).is_err());
    let (result,handle)=f.c.issue_verified_provider_session(&LocalPeer{uid:c.peer_uid},1,request,&binding,&valid,&context,clock()).unwrap();
    let session=&f.c.store.state.sessions[&result.object_ids[0]];
    assert_eq!(session.principal_id,f.owner);assert_eq!(session.provider_expires_ms,Some(100000));
    assert!(session.expires_ms<=100000);assert!(!session.ceiling.contains("policy.manage"));
    let actor = f.c.session_actor(&handle.unwrap(),&c.application,"provider-session",1,clock()).unwrap();
    let current = authenticate(&f.c.store.state,&actor,clock()).unwrap();
    let target = &config.profiles[&c.profile].target;
    let floor = f.c.floor();
    let revision = f.revision();
    let view = f.c.preparation_profile(&actor,&current,revision,target).unwrap();
    assert_eq!(view["connection"],"instance-0");
    assert_eq!(view["profile"]["target"],*target);
    assert!(view["settings_digest"].is_string());
    assert_eq!(view["control_revision"],revision);
    assert_eq!(f.c.preparation_profile(&actor,&current,revision-1,target),Err("stale_policy"));
    assert_eq!(f.c.preparation_profile(&actor,&current,revision,&json!({})),Err("binding_mismatch"));
    let local = f.c.local_actor(&peer()).unwrap();
    assert_eq!(f.c.preparation_profile(&local,&current,revision,target),Err("authentication"));
    let mut read = |schema:&str, body:Value| {
        let runtime: service::Request = serde_json::from_value(json!({"schema":schema,
            "session":null,"body":body})).unwrap();
        f.c.dispatch(&LocalPeer{uid:c.peer_uid},service::Lane::Application {
            application:&c.application,uid:c.peer_uid},runtime,clock())
    };
    let body = json!({"command":"configuration_runtime","application_generation":1});
    let original = read("climax.control-service/1",body.clone()).unwrap();
    let keys = ["connection","revision","enabled","apply_requested","applied","error","settings_digest",
        "settings","instance","projection","configuration_ref","diagnostics"];
    assert_eq!(original.as_object().unwrap().len(),keys.len());
    assert!(keys.iter().all(|&k|original.get(k).is_some()));
    let mut observed = read("climax.configuration-preparation/1",body).unwrap();
    assert_eq!(observed.as_object_mut().unwrap().remove("preparation_revision"),Some(json!(revision)));
    assert_eq!(observed,original);
    assert_eq!(observed["settings_digest"],view["settings_digest"]);
    assert_eq!(read("climax.configuration-preparation/1",json!({"command":"status"})),Err("unsupported_version"));
    assert_eq!(f.c.floor(),floor);
    let retained=f.c.store.state.sessions.clone();f=f.reopen();assert_eq!(f.c.store.state.sessions,retained);
}
#[test]
fn owner_connection_three_shape_remains_current_and_configuration_requires_instances() {
    let legacy=json!({"schema":"climax.owner-connection/3","tunnel_id":"tunnel_fixture","app_id":"old","boundary_ref":"old-boundary","context_digest":"a".repeat(64)});
    let decoded:OwnerConnection=serde_json::from_value(legacy.clone()).unwrap();assert_eq!(serde_json::to_value(decoded).unwrap(),legacy);
    let f=Fixture::new();let config=configured(&f);let value=serde_json::to_value(config).unwrap();
    assert_eq!(value["schema"],"climax.configuration/3");assert!(value["connections"]["connection-0"].get("instance").is_some());
}


fn validation_state()->(State,String) {
    let mut state=State::new("a".repeat(32),peer().uid,"a".repeat(64),fixture_key().public_key());
    state.installation.control_revision=1;
    let owner=crate::control::management::create_member(&mut state,PrincipalKind::Human,"Fixture owner").unwrap();
    (state,owner)
}
#[test]
fn pure_validator_accepts_every_provider_combination_without_filesystem_or_network() {
    let (state,owner)=validation_state();let providers=["openai_tunnel","cloudflare_tunnel","tailscale"];
    for mask in 0..8 {
        let selected=providers.iter().enumerate().filter_map(|(i,p)|if mask&(1<<i)!=0{Some(*p)}else{None}).collect::<Vec<_>>();
        neutral_state(&state,&owner,&selected).validate(&state).unwrap();
        let mut present=neutral_state(&state,&owner,&providers);
        for (index,c) in present.connections.values_mut().enumerate(){c.enabled=mask&(1<<index)!=0;}
        present.validate(&state).unwrap();
    }
    for provider in providers {neutral_state(&state,&owner,&[provider,provider]).validate(&state).unwrap();}
}
#[test]
fn pure_validator_rejects_ambiguous_route_cross_instance_secret_and_bad_commitment() {
    let (state,owner)=validation_state();let config=neutral_state(&state,&owner,&["cloudflare_tunnel","tailscale"]);
    config.validate(&state).unwrap();
    let mut bad=config.clone();bad.connections.get_mut("instance-1").unwrap().instance.as_mut().unwrap().routes.get_mut("primary").unwrap().target["broker_generation"]=json!("2");
    assert_eq!(bad.validate(&state),Err("config_route"));
    let mut bad=config.clone();let secret=config.connections["instance-0"].instance.as_ref().unwrap().secret_refs["tunnel"].path.clone();
    bad.connections.get_mut("instance-1").unwrap().instance.as_mut().unwrap().secret_refs.get_mut("tls_key").unwrap().path=secret;
    assert_eq!(bad.validate(&state),Err("config_secret_scope"));
    let mut bad=config;bad.connections.get_mut("instance-1").unwrap().settings["authentication"]["subjects"]=json!(["user:99"]);
    assert_eq!(bad.validate(&state),Err("config_identity"));
}
#[test]
fn pure_current_configuration_reencoding_preserves_exact_bytes() {
    let (state,owner)=validation_state();let config=configured_state(&state,&owner);
    config.validate(&state).unwrap();let encoded=canonical(&serde_json::to_value(&config).unwrap()).unwrap();
    let decoded:configuration::Configuration=serde_json::from_slice(&encoded).unwrap();
    assert_eq!(canonical(&serde_json::to_value(decoded).unwrap()).unwrap(),encoded);
    assert!(String::from_utf8(encoded).unwrap().contains("instance"));
}

#[test]
fn pure_native_provider_verification_pins_profile_subject_lane_and_expiry() {
    let (mut state,owner)=validation_state();let config=neutral_state(&state,&owner,&["cloudflare_tunnel"]);
    let c=config.connections["instance-0"].clone();let profile=c.settings["authentication"]["profile"].clone();
    let profile_id=string(&profile["id"]).unwrap().to_owned();
    state.profiles.insert(profile_id.clone(),Profile {contract:profile,retired:false,successor:None,changed_revision:1,overlap_expires_ms:None});
    state.configuration=Some(configuration::ManagedConfiguration {desired_revision:1,desired:config,components:BTreeMap::new()});
    let binding=configuration_v2::owner_connection("instance-0",&c).unwrap();
    let context:LoginContext=serde_json::from_value(c.settings["authentication"]["context"].clone()).unwrap();
    let valid=evidence(&c,"11111111-1111-1111-1111-111111111111");
    let proof=configuration_v2::verify_provider_connection(&state,&LocalPeer{uid:c.peer_uid},&c.application,1,&binding,&valid,&context,clock()).unwrap();
    assert_eq!(proof.subject,"11111111-1111-1111-1111-111111111111");assert_eq!(proof.expires_ms,100000);
    let mut limited = state.clone();
    let end = clock().now_ms + 2_000;
    limited.profiles.get_mut(&profile_id).unwrap().overlap_expires_ms = Some(end);
    let verify = |time| configuration_v2::verify_provider_connection(&limited, &LocalPeer {uid:c.peer_uid},
        &c.application, 1, &binding, &valid, &context, time);
    assert_eq!(verify(clock()).unwrap().expires_ms, end);
    assert_eq!(verify(Time {now_ms:end-1, uncertainty_ms:1}).err(), Some("expired"));
    for fault in ["peer","subject","issuer","audience","signature","expiry","native_profile_revoked","native_profile_rotated"] {
        let mut state=state.clone();let mut invalid=evidence(&c,if fault=="subject" {"22222222-2222-2222-2222-222222222222"} else {"11111111-1111-1111-1111-111111111111"});
        let mut context=context.clone();let mut time=clock();let mut peer=LocalPeer{uid:c.peer_uid};
        match fault {
            "peer"=>peer.uid+=1,
            "issuer"=>{state.configuration.as_mut().unwrap().desired.connections.get_mut("instance-0").unwrap().settings["authentication"]["profile"]["issuer"]=json!("https://wrong.invalid");},
            "audience"=>context.audience="wrong".into(),
            "signature"=>invalid.token.push('A'),
            "expiry"=>time.now_ms=100001,
            "native_profile_revoked"=>state.profiles.get_mut(&profile_id).unwrap().retired=true,
            "native_profile_rotated"=>state.profiles.get_mut(&profile_id).unwrap().contract["generation"]=json!("2"),
            _=>{},
        }
        assert!(configuration_v2::verify_provider_connection(&state,&peer,&c.application,1,&binding,&invalid,&context,time).is_err(),"{fault}");
    }
}

#[test]
fn pure_native_projection_reuses_grants_and_preserves_session_verification_invariants() {
    let (mut state,owner)=validation_state();state.installation.initialized=true;state.last_now_ms=clock().now_ms;
    crate::control::management::add_owner(&mut state,&owner).unwrap();
    let account=crate::control::auth::local_account(&state,state.local_uid);
    crate::control::management::add_link(&mut state,&owner,account,vec![],&"a".repeat(64),&"b".repeat(64)).unwrap();
    let actor=CurrentActor {principal:owner.clone(),profile:None,ceiling:ACTIONS.iter().map(|action|(*action).into()).collect(),authenticated_ms:clock().now_ms};
    let config=neutral_state(&state,&owner,&["openai_tunnel","cloudflare_tunnel","tailscale"]);
    let instances=config.connections.iter().filter(|(_,c)|c.transport=="tailscale").map(|(id,c)|
        (id.clone(),serde_json::from_value(c.settings["authentication"]["local_api"].clone()).unwrap())).collect();
    let verifier=tailscale::Configurations{schema:"climax.tailscale-verifiers/1".into(),instances};
    for c in config.connections.values().filter(|c|c.transport!="openai_tunnel") {
        state.installation.control_revision+=1;
        crate::control::management::apply(&mut state,&actor,&Mutation::AddProvider{profile:c.settings["authentication"]["profile"].clone()},&verifier,clock()).unwrap();
    }
    state.installation.control_revision+=1;
    configuration::replace(&mut state,&config,&actor,&verifier,clock()).unwrap();
    for id in config.connections.keys() {
        state.installation.control_revision+=1;
        configuration::authorize_connection(&mut state,&actor,id,&verifier,clock()).unwrap();
    }
    assert_eq!(state.entitlements.len(),1);assert_eq!(state.local_admissions.len(),3);
    state.validate().unwrap();
    let c=&config.connections["instance-1"];
    let admission=state.local_admissions.values().find(|a|a.request.application==c.application).unwrap().clone();
    let mut session=ApplicationSession {schema:"climax.application-session/2".into(),verifier:"a".repeat(64),
        authority_id:state.installation.authority_id.clone(),authority_generation:admission.authority_generation,
        principal_id:owner,principal_generation:admission.principal_generation.clone(),membership_revision:admission.membership_revision.clone(),
        link_id:admission.link_id.clone(),link_generation:admission.link_generation.clone(),profile_id:"native-local".into(),profile_generation:admission.credential_generation.to_string(),
        application:c.application.clone(),application_generation:1,application_session:"verified-native".into(),session_generation:1,
        ceiling:BTreeSet::from(["identity.self".into()]),issued_ms:clock().now_ms,expires_ms:clock().now_ms+500,
        provider_expires_ms:Some(clock().now_ms+500),creation_revision:state.installation.control_revision,revocation_revision:None,
        local_admission:Some(admission.request.id.clone())};
    assert!(crate::control::local_session::valid_local_session(&state,&session));
    session.provider_expires_ms=None;assert!(!crate::control::local_session::valid_local_session(&state,&session));
    session.provider_expires_ms=Some(clock().now_ms+400);assert!(!crate::control::local_session::valid_local_session(&state,&session));
}

#[test]
fn missing_activation_rejects_new_configuration_without_history_or_outbox_mutation() {
    let mut f=Fixture::new();let config=neutral(&f,&["openai_tunnel"]);
    let before=serde_json::to_vec(&f.c.store.state).unwrap();let floor=f.c.floor();
    assert_eq!(f.act(Mutation::Configure{configuration:config}).unwrap_err(),"activation_required");
    assert_eq!(serde_json::to_vec(&f.c.store.state).unwrap(),before);assert_eq!(f.c.floor(),floor);
}

#[test]
fn authority_open_callback_failure_and_inspection_leave_source_files_unchanged() {
    fn image(root:&std::path::Path)->BTreeMap<String,Vec<u8>> {
        fn visit(root:&std::path::Path,base:&std::path::Path,out:&mut BTreeMap<String,Vec<u8>>) {
            for entry in std::fs::read_dir(root).unwrap() {let path=entry.unwrap().path();
                if path.is_dir(){visit(&path,base,out)}else{out.insert(path.strip_prefix(base).unwrap().to_str().unwrap().into(),std::fs::read(path).unwrap());}}
        }
        let mut out=BTreeMap::new();visit(root,root,&mut out);out
    }
    let f=Fixture::new();let root=f.root.clone();let key=f.key.clone();drop(f.c);
    let before=image(&root);
    let rejected=crate::store::control::ControlStore::open_checked(&root.join("db"),&root.join("protected"),&key,false,||Err("activation_changed"));
    assert!(matches!(rejected,Err("activation_changed")));assert_eq!(image(&root),before);
    let inspected=ControlAuthority::inspect(&root.join("db"),&root.join("protected"),&key).unwrap();
    assert_eq!(inspected.report()["outcome"],"verified");inspected.check().unwrap();drop(inspected);
    assert_eq!(image(&root),before);
}

#[test]
fn capability_gate_covers_management_adoption_clock_and_host_ack_commits() {
    let mut f=Fixture::new().admitted();let key=SigningKey::ephemeral().unwrap();
    let registration=registration(&mut f,&key);f.act(Mutation::RegisterHost{registration}).unwrap();
    let mut config=neutral(&f,&["openai_tunnel"]);
    config.connections.get_mut("instance-0").unwrap().validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:20000};
    grant_apply(&mut f,&config);
    let host_ack=ack(&f,&key,f.revision());
    let writes=AUTHORITY_CAPABILITIES.iter().copied().filter(|cap|*cap!="configuration/3").collect::<Vec<_>>();
    f=f.reopen_with_writes(Some(&writes));
    let before=serde_json::to_vec(&f.c.store.state).unwrap();let floor=f.c.floor();
    assert_eq!(f.act(Mutation::Configure{configuration:config.clone()}).unwrap_err(),"activation_capability");
    let c=&config.connections["instance-0"];
    let view=f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,1,None,clock()).unwrap();
    assert_eq!(f.c.runtime_configuration(&LocalPeer{uid:c.peer_uid},&c.application,1,
        Some((view["revision"].as_u64().unwrap(),view["settings_digest"].as_str().unwrap(),Some("runtime_reload_failed"))),clock()).unwrap_err(),"activation_capability");
    assert_eq!(f.c.acknowledge("host-a",&host_ack,clock()).unwrap_err(),"activation_capability");
    let mut raw=f.c.store.state.clone();raw.last_now_ms+=1;
    assert_eq!(f.c.store.commit(raw,&f.key),Err("activation_capability"));
    assert_eq!(f.c.time(Time{now_ms:20000,uncertainty_ms:0}),Err("activation_capability"));
    assert_eq!(serde_json::to_vec(&f.c.store.state).unwrap(),before);assert_eq!(f.c.floor(),floor);
}

fn installed_source(schema:&str)->(State,String,crate::control::installed_profile::Source) {
    let (mut state,owner)=validation_state();let config=configured_state(&state,&owner);let p=&config.profiles["normal"];
    let mut identity=p.identity.clone();for key in ["principal","principal_generation","membership_revision","authority_generation","policy_epoch"] {identity.as_object_mut().unwrap().remove(key);}
    let mut workspace=p.bounds.clone();workspace["limits"]["wall_ms"]=json!(2000);
    let mut run_as=p.bounds.clone();run_as["limits"]["wall_ms"]=json!(1500);
    let profile=json!({"identity":identity,"ceiling":p.bounds,"workspace_ceiling":workspace,"run_as_ceiling":run_as});
    let shell=json!({"path":p.shell,"sha256":"a".repeat(64),"material":{"ref":"climax.execution-binding/1/0","digest":"b".repeat(64)}});
    let mut enrollment=json!({"schema":schema,"identity":p.identity,"executables":[shell]});
    if schema=="climax.host-enrollment/1" {enrollment["authority"]=json!({"local_ceiling":p.bounds,"workspace_ceiling":workspace,"run_as_ceiling":run_as});}
    if schema=="climax.host-enrollment/2" {enrollment["native_authorities"]=json!([{"identity":p.identity,"authority":{"local_ceiling":p.bounds,"workspace_ceiling":workspace,"run_as_ceiling":run_as}}]);}
    let digest=hash(&canonical(&enrollment).unwrap());let historical=schema.starts_with("climax.host-enrollment/");
    let registered=json!({"schema":"climax.host-enrollment/3","target":p.target,"policy":{"authority_id":state.installation.authority_id,
        "authority_generation":state.installation.authority_generation.to_string()},"mode":"online","local_ceiling_digest":hash(&canonical(&json!([profile])).unwrap()),
        "legacy_bootstrap":if historical{json!({"schema":schema,"raw_digest":digest})}else{Value::Null}});
    let registration=HostRegistration{enrollment:registered,evidence_key:fixture_key().public_key(),channel_fingerprint:"c".repeat(64),
        supported_modes:BTreeSet::from(["online".into()]),consent:fixture_key().sign(HOST_PROOF_DOMAIN,&json!({"fixture":"pure-profile-commitment"})).unwrap(),
        challenge:"fixture".into(),expires_ms:50000};
    state.hosts.insert(p.target["host_ref"].as_str().unwrap().into(),HostRecord{registration,revoked:false,revocation_update:None,
        last_application_observed_ms:None,accepted_generation:None,applied_revision:None,applied_digest:None,last_evidence_expiry_ms:None,policy_lease_retained:None});
    let source=serde_json::from_value(json!({"schema":"climax.installed-profile-source/1","release_sha256":"d".repeat(64),"enrollment_sha256":digest,
        "enrollment_path":"/protected/enrollment.json","enrollment":enrollment,"profiles":[profile],"profile_index":0,"profile":profile,
        "target":p.target,"workspace":p.workspace,"shell":shell,"timeout_ms":1000,"validity":{"kind":"until_revoked"}})).unwrap();
    (state,owner,source)
}
#[test]
fn pure_installed_profile_uses_registered_exact_native_ceiling_meet_for_all_enrollment_formats() {
    for schema in ["climax.host-enrollment/1","climax.host-enrollment/2","climax.packaged-native-host/1","climax.packaged-native-host/2"] {
        let (state,owner,source)=installed_source(schema);
        let derived=crate::control::installed_profile::derive(&state,&source,&owner).unwrap();
        assert_eq!(derived.bounds["limits"]["wall_ms"],1500);assert_eq!(derived.identity["principal"],state.subject(&owner));
        assert_eq!(derived.identity["run_as"],source.profile.identity["run_as"]);assert_eq!(derived.shell,source.shell.path);
        assert_eq!(derived.validity,source.validity);
    }
}
#[test]
fn pure_installed_profile_rejects_stale_host_digest_scope_and_shell_substitutions() {
    let (state,owner,source)=installed_source("climax.host-enrollment/1");
    for fault in ["registered","revoked","authority","profiles","bootstrap","target","shell","principal"] {
        let mut state=state.clone();let mut bad=source.clone();let host=state.hosts.values_mut().next().unwrap();
        match fault {
            "registered"=>host.registration.enrollment["local_ceiling_digest"]=json!("0".repeat(64)),
            "revoked"=>host.revoked=true,
            "authority"=>host.registration.enrollment["policy"]["authority_generation"]=json!("999"),
            "profiles"=>bad.profile.ceiling["limits"]["wall_ms"]=json!(999999),
            "bootstrap"=>host.registration.enrollment["legacy_bootstrap"]["raw_digest"]=json!("0".repeat(64)),
            "target"=>bad.target["broker_generation"]=json!("999"),
            "shell"=>bad.shell.path="/unmeasured/sh".into(),
            _=>{state.members.remove(&owner);},
        }
        assert!(crate::control::installed_profile::derive(&state,&bad,&owner).is_err(),"{fault}");
    }
    let (mut state,owner,source)=installed_source("climax.host-enrollment/1");
    state.hosts.values_mut().next().unwrap().registration.enrollment["local_ceiling_digest"]=json!(hash(&canonical(&source.profile.ceiling).unwrap()));
    crate::control::installed_profile::derive(&state,&source,&owner).unwrap();
}

#[test]
fn admitted_restore_retries_owned_staging_and_rebinds_only_after_signed_floor() {
    use std::os::unix::fs::PermissionsExt;
    for stage in ["restore_after_intent","restore_after_copy","restore_before_floor","restore_after_floor"] {
        let mut f=Fixture::new().admitted();let config=neutral(&f,&["openai_tunnel"]);grant_apply(&mut f,&config);
        let replacement=Secret::generate().unwrap();let revision=f.revision();
        f.c.begin_recovery(&peer(),&f.recovery,&replacement,"restore-recovery",revision,"controlled fixture recovery",&"a".repeat(64),clock()).unwrap();
        let backup_key=Secret::generate().unwrap();let backup=f.root.join("backup");f.c.backup(&peer(),&backup,&backup_key).unwrap();
        let expected=serde_json::to_vec(&f.c.store.state).unwrap();let expected_floor=f.c.floor();
        let source=f.root.join("db");let protected=f.root.join("protected");let destination=f.root.join("restored");
        let activation=f.activation.as_ref().unwrap().path.clone();let owner=f.activation.as_ref().unwrap().value["domains"]["authority"]["owner"].clone();
        drop(f.c);
        // Restoring requires stopped/readable source custody, not source write access.
        let original=std::fs::read_dir(&source).unwrap().map(|entry|{let path=entry.unwrap().path();
            let bytes=std::fs::read(&path).unwrap();std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o400)).unwrap();(path,bytes)}).collect::<Vec<_>>();
        std::fs::set_permissions(&source,std::fs::Permissions::from_mode(0o500)).unwrap();
        let restore=||ControlAuthority::restore_planned_admitted(&backup,&destination,&source,&protected,&peer(),&replacement,
            &backup_key,f.key.clone(),Box::new(FixtureVerifier),&activation);
        assert!(crate::store::control::with_restore_fault(stage,restore).is_err(),"{stage}");
        let mut recovered=restore().unwrap();assert_eq!(serde_json::to_vec(&recovered.store.state).unwrap(),expected);
        assert_eq!(recovered.floor(),expected_floor);assert!(recovered.store.state.installation.issuer_fenced);
        let mut next=recovered.store.state.clone();next.last_now_ms+=1;
        assert_eq!(recovered.store.commit(next,&f.key),Err("activation_required"));
        drop(recovered);
        let inspection=ControlAuthority::inspect(&destination,&protected,&f.key).unwrap();
        assert_eq!(inspection.report()["restoration"]["original_owner"],owner);
        assert_eq!(inspection.report()["restoration"]["intent"]["destination_binding"],inspection.report()["owner"]["database_binding"]);
        assert!(inspection.report()["history"].as_array().unwrap().contains(&json!("authority-restore-intent/1")));
        inspection.check().unwrap();drop(inspection);
        // A completed retry is read/verification only; old credentials/obligations are not reset.
        let repeated=restore().unwrap();assert_eq!(repeated.floor(),expected_floor);drop(repeated);
        assert!(ControlAuthority::restore_planned_admitted(&backup,&destination,&source,&protected,&peer(),&replacement,
            &Secret::generate().unwrap(),f.key.clone(),Box::new(FixtureVerifier),&activation).is_err());
        for (path,bytes) in original {assert_eq!(std::fs::read(&path).unwrap(),bytes);}
    }
}

#[test]
fn pure_provider_endpoint_validation_rejects_ambiguous_authorities() {
    let (state,owner)=validation_state();let configured=neutral_state(&state,&owner,&["cloudflare_tunnel"]);
    for endpoint in ["https://bad::443/mcp","https://bad..example/mcp","https://-bad.example/mcp",
        "https://good.example:0/mcp","https://good.example:0443/mcp","https://good.example:65536/mcp",
        "https://good.example/mcp#fragment","https://user@good.example/mcp"] {
        let mut bad=configured.clone();let c=bad.connections.get_mut("instance-0").unwrap();
        c.settings["connection"]["endpoint"]=json!(endpoint);recommit_provider(c);
        assert_eq!(bad.validate(&state),Err("config_endpoint"),"{endpoint}");
    }
}

#[test]
fn pure_named_instance_identity_changes_require_reauthorization_for_each_provider() {
    let (state,owner)=validation_state();
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        let config=neutral_state(&state,&owner,&[provider]);let c=&config.connections["instance-0"];let p=&config.profiles["normal"];
        assert!(configuration::same_identity(c,c,p,p));
        for field in ["generation","route","exposure"] {
            let mut changed=c.clone();let instance=changed.instance.as_mut().unwrap();
            match field {"generation"=>instance.generation+=1,"route"=>instance.routes.get_mut("primary").unwrap().project_id="different".into(),_=>instance.exposure="different".into()}
            assert!(!configuration::same_identity(c,&changed,p,p),"{provider}:{field}");
        }
        let mut wrong_group=c.clone();
        wrong_group.settings["native"]["gid"]=json!(c.settings["native"]["gid"].as_u64().unwrap_or(0)+1);
        assert!(!configuration::same_identity(c,&wrong_group,p,p),"{provider}:native_gid");
        let mut operational=c.clone();operational.instance.as_mut().unwrap().health.interval_ms+=1000;
        assert!(configuration::same_identity(c,&operational,p,p));
        if provider=="openai_tunnel" {
            let mut legacy=c.clone();legacy.instance=None;
            assert!(!configuration::same_identity(&legacy,c,p,p));
            assert!(!configuration::same_identity(c,&legacy,p,p));
        }
        let mut wrong=config.clone();wrong.profiles.get_mut("normal").unwrap().identity["principal"]["principal_id"]=json!("0".repeat(32));
        assert_eq!(wrong.validate(&state),Err("config_identity"));
        let mut wrong=config;wrong.profiles.get_mut("normal").unwrap().identity["broker"]["generation"]=json!("999");
        assert_eq!(wrong.validate(&state),Err("config_execution_profile"));
    }
}

#[test]
fn current_schema_cannot_downgrade_or_allow_ungated_writes() {
    let mut f=Fixture::new().admitted();
    f.act(Mutation::Configure{configuration:empty_config()}).unwrap();
    for schema in ["climax.configuration/1","climax.configuration/2"] {
        let mut old=empty_config();old.schema=schema.into();
        let before=serde_json::to_vec(&f.c.store.state).unwrap();let floor=f.c.floor();
        assert_eq!(f.act(Mutation::Configure{configuration:old}).unwrap_err(),"unsupported_schema");
        assert_eq!(serde_json::to_vec(&f.c.store.state).unwrap(),before);assert_eq!(f.c.floor(),floor);
    }
    let root=f.root.clone();let key=f.key.clone();drop(f.c);
    let inspected=ControlAuthority::inspect(&root.join("db"),&root.join("protected"),&key).unwrap();
    assert!(inspected.report()["history"].as_array().unwrap().contains(&json!("configuration/3")));
    inspected.check().unwrap();drop(inspected);
    assert_eq!(crate::store::control::ControlStore::open(&root.join("db"),&root.join("protected"),&key,false).err(),Some("activation_required"));
}

#[test]
fn pure_current_configuration_rejects_prior_versions_missing_instances_and_desired_code_pins() {
    let (state,owner)=validation_state();
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        let config=neutral_state(&state,&owner,&[provider]);config.validate(&state).unwrap();
        for schema in ["climax.configuration/1","climax.configuration/2"] {
            let mut bad=config.clone();bad.schema=schema.into();
            assert_eq!(bad.validate(&state),Err("unsupported_schema"));
        }
        let mut missing=config.clone();missing.connections.get_mut("instance-0").unwrap().instance=None;
        assert_eq!(missing.validate(&state),Err("config_instance"));
        // Even a correct semantic context commitment cannot smuggle deployment
        // instructions through ordinary configuration CAS.
        for field in ["tunnel_client","tunnel_client_sha256","client","client_sha256"] {
            let mut bad=config.clone();let c=bad.connections.get_mut("instance-0").unwrap();
            c.settings["boundary"][field]=json!(if field.ends_with("sha256") {"0".repeat(64)} else {"/attacker/client".into()});
            if provider=="openai_tunnel" {recommit(c);} else {recommit_provider(c);}
            assert_eq!(bad.validate(&state),Err("config_runtime"),"{provider}:{field}");
        }
    }
}

#[test]
fn pure_context_domains_reject_pre_split_commitments() {
    let (state,owner)=validation_state();
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        let mut config=neutral_state(&state,&owner,&[provider]);let c=config.connections.get_mut("instance-0").unwrap();
        let current=c.settings["boundary"]["context_digest"].clone();
        let mut old=if provider=="openai_tunnel" {
            let v=&c.settings;
            json!({"scope":"provider_permitted_callers","associations":v["connection"]["associations"],
                "principal":c.principal,"connection":v["authentication"]["carriers"]["chatgpt"],"native":v["native"],"brokers":v["brokers"],
                "transport":{"transport":v["boundary"]["transport"],"uid":v["boundary"]["uid"]}})
        } else {
            let mut settings=c.settings.clone();settings["boundary"].as_object_mut().unwrap().remove("context_digest");
            json!({"schema":"climax.provider-connection-context/1","settings":settings})
        };
        c.settings["boundary"]["context_digest"]=json!(hash(&canonical(&old).unwrap()));
        assert_ne!(c.settings["boundary"]["context_digest"],current);
        assert_eq!(config.validate(&state),Err("config_identity"));
        // A legacy code-bearing context is not accepted either.
        if provider=="openai_tunnel" {
            old["transport"]["tunnel_client"]=json!("/private/client");
            old["transport"]["tunnel_client_sha256"]=json!("a".repeat(64));
            config.connections.get_mut("instance-0").unwrap().settings["boundary"]["context_digest"]=json!(hash(&canonical(&old).unwrap()));
            assert_eq!(config.validate(&state),Err("config_identity"));
        }
    }
}

fn pure_managed_state()->(State,String,CurrentActor) {
    let (mut state,owner)=validation_state();state.installation.initialized=true;state.last_now_ms=clock().now_ms;
    crate::control::management::add_owner(&mut state,&owner).unwrap();
    let account=crate::control::auth::local_account(&state,state.local_uid);
    crate::control::management::add_link(&mut state,&owner,account,vec![],&"a".repeat(64),&"b".repeat(64)).unwrap();
    let actor=CurrentActor {principal:owner.clone(),profile:None,
        ceiling:ACTIONS.iter().map(|action|(*action).into()).collect(),authenticated_ms:clock().now_ms};
    (state,owner,actor)
}
fn pure_install_providers(state:&mut State,actor:&CurrentActor,config:&configuration::Configuration)->tailscale::Configurations {
    let instances=config.connections.iter().filter(|(_,c)|c.transport=="tailscale").map(|(id,c)|
        (id.clone(),serde_json::from_value(c.settings["authentication"]["local_api"].clone()).unwrap())).collect();
    let verifier=tailscale::Configurations{schema:"climax.tailscale-verifiers/1".into(),instances};
    for c in config.connections.values().filter(|c|c.transport!="openai_tunnel") {
        state.installation.control_revision+=1;
        crate::control::management::apply(state,actor,&Mutation::AddProvider{profile:c.settings["authentication"]["profile"].clone()},&verifier,clock()).unwrap();
    }
    verifier
}
fn pure_replace(state:&mut State,actor:&CurrentActor,config:&configuration::Configuration,verifier:&dyn ProviderVerifier) {
    state.installation.control_revision+=1;
    configuration::replace(state,config,actor,verifier,clock()).unwrap();
}

#[test]
fn pure_all_six_provider_add_orders_preserve_existing_exact_admissions() {
    for order in [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]] {
        let (mut state,owner,actor)=pure_managed_state();
        let all=neutral_state(&state,&owner,&["openai_tunnel","cloudflare_tunnel","tailscale"]);
        let verifier=pure_install_providers(&mut state,&actor,&all);
        let mut desired=all.clone();desired.connections.clear();
        pure_replace(&mut state,&actor,&desired,&verifier);
        for index in order {
            let id=format!("instance-{index}");let before=state.local_admissions.clone();
            desired.connections.insert(id.clone(),all.connections[&id].clone());
            pure_replace(&mut state,&actor,&desired,&verifier);
            assert_eq!(state.local_admissions,before,"configuration granted authority in {order:?}");
            state.installation.control_revision+=1;
            configuration::authorize_connection(&mut state,&actor,&id,&verifier,clock()).unwrap();
            for (id,admission) in before {assert_eq!(state.local_admissions[&id],admission);}
            state.validate().unwrap();
        }
        assert_eq!(state.local_admissions.len(),3);assert_eq!(state.entitlements.len(),1);
    }
}

#[test]
fn pure_identical_semantic_projection_preserves_grants_revocations_and_expiry() {
    let (mut state,owner,actor)=pure_managed_state();
    let mut desired=neutral_state(&state,&owner,&["openai_tunnel","cloudflare_tunnel","tailscale"]);
    for c in desired.connections.values_mut() {c.validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+1000};}
    let verifier=pure_install_providers(&mut state,&actor,&desired);
    pure_replace(&mut state,&actor,&desired,&verifier);
    for id in desired.connections.keys() {
        state.installation.control_revision+=1;
        configuration::authorize_connection(&mut state,&actor,id,&verifier,clock()).unwrap();
    }
    let admissions=state.local_admissions.clone();let access=state.access.clone();
    let entitlements=serde_json::to_value(&state.entitlements).unwrap();
    let components=state.configuration.as_ref().unwrap().components.clone();
    let projections:Vec<_>=desired.connections.values().map(configuration::runtime_projection).collect();
    // A root-only deployment update has no field in this semantic desired input.
    // Reapplying the identical desired projection cannot renew or add authority.
    pure_replace(&mut state,&actor,&desired,&verifier);
    assert_eq!(state.local_admissions,admissions);assert_eq!(state.access,access);
    assert_eq!(serde_json::to_value(&state.entitlements).unwrap(),entitlements);
    assert_eq!(state.configuration.as_ref().unwrap().components,components);
    assert_eq!(desired.connections.values().map(configuration::runtime_projection).collect::<Vec<_>>(),projections);
    assert!(projections.iter().all(|p|p["schema"]=="climax.connection-projection/3"));
    state.installation.control_revision+=1;
    crate::control::management::apply(&mut state,&actor,&Mutation::RevokeLocalApplication{admission:"admission-0".into()},&verifier,clock()).unwrap();
    let revoked=state.local_admissions.clone();let access=state.revoked_access.clone();
    pure_replace(&mut state,&actor,&desired,&verifier);
    assert_eq!(state.local_admissions,revoked);assert_eq!(state.revoked_access,access);
    assert!(state.local_admissions["admission-0"].revocation_revision.is_some());
    let expired=Time{now_ms:clock().now_ms+1000,uncertainty_ms:0};
    for admission in state.local_admissions.values() {
        assert!(admission.request.lifetime().unwrap().contains(admission.issued_ms,expired.now_ms,0).is_err());
    }
    state.installation.control_revision+=1;
    configuration::replace(&mut state,&desired,&actor,&verifier,expired).unwrap();
    assert_eq!(state.local_admissions,revoked);
    assert!(configuration::authorize_connection(&mut state,&actor,"instance-1",&verifier,expired).is_err());
}

#[test]
fn pure_genuine_provider_changes_retire_old_admission_until_explicit_consent() {
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        let (mut state,owner,actor)=pure_managed_state();
        let mut desired=neutral_state(&state,&owner,&[provider]);
        let verifier=pure_install_providers(&mut state,&actor,&desired);
        pure_replace(&mut state,&actor,&desired,&verifier);
        state.installation.control_revision+=1;
        configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
        let old=state.local_admissions["admission-0"].clone();
        let c=desired.connections.get_mut("instance-0").unwrap();
        match provider {
            "openai_tunnel"=>{
                c.settings["authentication"]["carriers"]["chatgpt"]["tunnel_id"]=json!(format!("tunnel_{:032}",99));
                c.settings["connection"]["associations"]["id"]=json!(format!("tunnel_{:032}",99));recommit(c);
            },
            "cloudflare_tunnel"=>{c.settings["connection"]["tunnel_id"]=json!("replacement-tunnel");recommit_provider(c);},
            _=>{c.settings["authentication"]["subjects"]=json!(["user:99"]);recommit_provider(c);},
        }
        pure_replace(&mut state,&actor,&desired,&verifier);
        assert_eq!(state.local_admissions.len(),1);assert_eq!(state.local_admissions["admission-0"].request,old.request);
        assert!(state.local_admissions["admission-0"].revocation_revision.is_some());
        state.installation.control_revision+=1;
        configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
        assert_eq!(state.local_admissions.len(),2);
        let active=state.local_admissions.values().find(|a|a.revocation_revision.is_none()).unwrap();
        assert_eq!(active.request.owner_connection.as_ref().unwrap().context_digest,
            desired.connections["instance-0"].settings["boundary"]["context_digest"]);
        state.validate().unwrap();
    }
}

#[test]
fn pure_all_stable_authority_fields_require_explicit_connection_reauthorization() {
    let (state,owner)=validation_state();
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        let config=neutral_state(&state,&owner,&[provider]);
        let c=&config.connections["instance-0"];let p=&config.profiles["normal"];
        for field in ["application","application_generation","admission","principal","peer_uid",
            "native_socket","native_uid","native_gid","broker_route","authentication_scope"] {
            let mut changed=c.clone();
            match field {
                "application"=>changed.application="changed-app".into(),
                "application_generation"=>changed.application_generation+=1,
                "admission"=>changed.admission="changed-admission".into(),
                "principal"=>changed.principal="changed-principal".into(),
                "peer_uid"=>changed.peer_uid+=1,
                "native_socket"=>changed.settings["native"]["socket"]=json!("/private/changed.sock"),
                "native_uid"=>changed.settings["native"]["uid"]=json!(c.settings["native"]["uid"].as_u64().unwrap()+1),
                "native_gid"=>changed.settings["native"]["gid"]=json!(c.settings["native"]["gid"].as_u64().unwrap_or(0)+1),
                "broker_route"=>changed.settings["brokers"].as_object_mut().unwrap().values_mut().next().unwrap()["project_id"]=json!("changed-project"),
                _=>if provider=="openai_tunnel" {
                    changed.settings["authentication"]["carriers"]["chatgpt"]["boundary_ref"]=json!("changed-boundary");
                } else {changed.settings["authentication"]["subjects"]=json!(["changed-subject"]);},
            }
            assert!(!configuration::same_identity(c,&changed,p,p),"{provider}:{field}");
        }
        if provider!="openai_tunnel" {
            for field in ["issuer","audiences","clients","resources","required_context_digest","credential_ceiling"] {
                let mut changed=c.clone();changed.settings["authentication"]["profile"][field]=json!("changed");
                assert!(!configuration::same_identity(c,&changed,p,p),"{provider}:proof_{field}");
            }
        }
    }
}

#[test]
fn pure_permission_profile_expansion_requires_new_explicit_consent() {
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        for change in ["bounds_expand","resources_expand","evidence_remove","profile_validity_expand","connection_validity_expand",
            "session_expand","timeout_expand","workspace","shell"] {
            let (mut state,owner,actor)=pure_managed_state();
            let mut desired=neutral_state(&state,&owner,&[provider]);
            let c=desired.connections.get_mut("instance-0").unwrap();
            c.session_ms=2000;c.settings["native"]["session_ms"]=json!(2000);
            if change.starts_with("connection_validity") {
                c.validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+4000};
            }
            if provider=="openai_tunnel" {recommit(c);} else {recommit_provider(c);}
            if change.starts_with("profile_validity") {
                desired.profiles.get_mut("normal").unwrap().validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+4000};
            }
            let verifier=pure_install_providers(&mut state,&actor,&desired);
            pure_replace(&mut state,&actor,&desired,&verifier);
            state.installation.control_revision+=1;
            configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
            let original=state.local_admissions["admission-0"].clone();
            let old_submit=state.access.iter().filter(|(_,binding)|contains(&binding["actions"],"execution.submit"))
                .map(|(id,_)|id.clone()).collect::<Vec<_>>();
            let c=desired.connections.get_mut("instance-0").unwrap();
            let p=desired.profiles.get_mut("normal").unwrap();
            match change {
                "bounds_expand"=>p.bounds["limits"]["wall_ms"]=json!(p.bounds["limits"]["wall_ms"].as_u64().unwrap()+1000),
                "resources_expand"=>p.bounds["filesystem"].as_array_mut().unwrap().push(json!("workspace-root-z")),
                "evidence_remove"=>{p.bounds["required_evidence"].as_array_mut().unwrap().pop();},
                "profile_validity_expand"=>p.validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+6000},
                "connection_validity_expand"=>c.validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+6000},
                "session_expand"=>{c.session_ms=3000;c.settings["native"]["session_ms"]=json!(3000);},
                "timeout_expand"=>p.timeout_ms+=500,
                "workspace"=>p.workspace="/private/changed-workspace".into(),
                "shell"=>p.shell="/private/changed-shell".into(),
                _=>unreachable!(),
            }
            if provider=="openai_tunnel" {recommit(c);} else {recommit_provider(c);}
            pure_replace(&mut state,&actor,&desired,&verifier);
            assert_eq!(state.local_admissions.len(),1,"{provider}:{change}");
            assert_eq!(state.local_admissions["admission-0"].request,original.request);
            assert!(state.local_admissions["admission-0"].revocation_revision.is_some(),"{provider}:{change}");
            assert!(old_submit.iter().all(|id|state.revoked_access.contains(id)),"{provider}:{change}");
            assert_eq!(state.entitlements.values().filter(|e|!e.revoked).count(),0,"{provider}:{change}");
            // Repeating desired state or consenting to a different name never
            // reactivates the old broader grant or authorizes the new profile.
            pure_replace(&mut state,&actor,&desired,&verifier);
            let before=serde_json::to_vec(&state).unwrap();
            assert_eq!(configuration::authorize_connection(&mut state,&actor,"wrong-instance",&verifier,clock()),Err("config_component"));
            assert_eq!(serde_json::to_vec(&state).unwrap(),before);
            state.installation.control_revision+=1;
            configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
            assert_eq!(state.local_admissions.len(),2,"{provider}:{change}");
            let current=state.local_admissions.values().find(|a|a.revocation_revision.is_none()).unwrap();
            assert_ne!(current.request.id,original.request.id);
            assert_eq!(current.request.max_session_ms,desired.connections["instance-0"].session_ms);
            let expected=if desired.connections["instance-0"].validity.narrows(&desired.profiles["normal"].validity) {
                desired.connections["instance-0"].validity.clone()
            } else {desired.profiles["normal"].validity.clone()};
            assert_eq!(current.request.lifetime().unwrap(),expected);
            let active=state.entitlements.values().filter(|e|!e.revoked).collect::<Vec<_>>();
            assert_eq!(active.len(),1);assert_eq!(active[0].contract["bounds"],desired.profiles["normal"].bounds);
            assert!(state.local_admissions["admission-0"].revocation_revision.is_some());
            state.validate().unwrap();
        }
    }
}

#[test]
fn pure_operational_changes_preserve_current_consent_but_not_revoked_or_expired_rights() {
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        for standing in ["active","revoked","expired"] {
            let (mut state,owner,actor)=pure_managed_state();
            let mut desired=neutral_state(&state,&owner,&[provider]);
            desired.connections.get_mut("instance-0").unwrap().validity=
                climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+4000};
            let verifier=pure_install_providers(&mut state,&actor,&desired);
            pure_replace(&mut state,&actor,&desired,&verifier);
            state.installation.control_revision+=1;
            configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
            if standing=="revoked" {
                state.installation.control_revision+=1;
                crate::control::management::apply(&mut state,&actor,&Mutation::RevokeLocalApplication{admission:"admission-0".into()},&verifier,clock()).unwrap();
            }
            let time=if standing=="expired" {Time{now_ms:clock().now_ms+4000,uncertainty_ms:0}} else {clock()};
            let c=desired.connections.get_mut("instance-0").unwrap();
            c.instance.as_mut().unwrap().health.interval_ms+=1000;
            c.settings["native"]["request_timeout_ms"]=json!(10000);
            if provider=="openai_tunnel" {recommit(c);} else {recommit_provider(c);}
            state.installation.control_revision+=1;
            configuration::replace(&mut state,&desired,&actor,&verifier,time).unwrap();
            assert_eq!(state.local_admissions.values().filter(|a|a.revocation_revision.is_none()).count(),usize::from(standing=="active"),"{provider}:{standing}");
            assert_eq!(state.local_admissions.len(),if standing=="active"{2}else{1});
            if standing=="expired" {
                let before=serde_json::to_vec(&state).unwrap();
                assert!(configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,time).is_err());
                assert_eq!(serde_json::to_vec(&state).unwrap(),before);
            }
        }
    }
}

#[test]
fn pure_provable_permission_reductions_apply_without_consent_but_cannot_restore_broader_rights() {
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        for change in ["bounds","filesystem","profile_validity","connection_validity","session","timeout"] {
            let (mut state,owner,actor)=pure_managed_state();
            let mut original=neutral_state(&state,&owner,&[provider]);
            let c=original.connections.get_mut("instance-0").unwrap();
            c.session_ms=2000;c.settings["native"]["session_ms"]=json!(2000);
            c.validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+4000};
            if provider=="openai_tunnel" {recommit(c);} else {recommit_provider(c);}
            let verifier=pure_install_providers(&mut state,&actor,&original);
            pure_replace(&mut state,&actor,&original,&verifier);
            state.installation.control_revision+=1;
            configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
            let prior_submit=state.access.iter().filter(|(_,binding)|contains(&binding["actions"],"execution.submit"))
                .map(|(id,_)|id.clone()).collect::<Vec<_>>();
            let mut reduced=original.clone();
            let p=reduced.profiles.get_mut("normal").unwrap();
            let c=reduced.connections.get_mut("instance-0").unwrap();
            match change {
                "bounds"=>p.bounds["limits"]["wall_ms"]=json!(p.bounds["limits"]["wall_ms"].as_u64().unwrap()-1),
                "filesystem"=>p.bounds["filesystem"]=json!([]),
                "profile_validity"=>p.validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+2000},
                "connection_validity"=>c.validity=climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms+2000},
                "session"=>{c.session_ms=1000;c.settings["native"]["session_ms"]=json!(1000);},
                "timeout"=>p.timeout_ms-=500,
                _=>unreachable!(),
            }
            if provider=="openai_tunnel" {recommit(c);} else {recommit_provider(c);}
            assert!(configuration::same_identity(&original.connections["instance-0"],c,&original.profiles["normal"],p));
            pure_replace(&mut state,&actor,&reduced,&verifier);
            assert!(prior_submit.iter().all(|id|state.revoked_access.contains(id)),"{provider}:{change}");
            let active=state.entitlements.values().filter(|e|!e.revoked).collect::<Vec<_>>();
            assert_eq!(active.len(),1,"{provider}:{change}");assert_eq!(active[0].contract["bounds"],reduced.profiles["normal"].bounds);
            let active=state.local_admissions.values().filter(|a|a.revocation_revision.is_none()).collect::<Vec<_>>();
            assert_eq!(active.len(),1,"{provider}:{change}");
            assert_eq!(active[0].request.max_session_ms,reduced.connections["instance-0"].session_ms);
            let expected=if reduced.connections["instance-0"].validity.narrows(&reduced.profiles["normal"].validity) {
                reduced.connections["instance-0"].validity.clone()
            } else {reduced.profiles["normal"].validity.clone()};
            assert_eq!(active[0].request.lifetime().unwrap(),expected);
            let admissions=state.local_admissions.clone();
            pure_replace(&mut state,&actor,&reduced,&verifier);
            assert_eq!(state.local_admissions,admissions);state.validate().unwrap();
            // A former wider grant is historical evidence only; putting its
            // previous settings back cannot reverse the effective reduction.
            pure_replace(&mut state,&actor,&original,&verifier);
            assert_eq!(state.local_admissions.values().filter(|a|a.revocation_revision.is_none()).count(),0,"{provider}:{change}");
            assert_eq!(state.entitlements.values().filter(|e|!e.revoked).count(),0);
            state.installation.control_revision+=1;
            configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
            assert_eq!(state.local_admissions.values().filter(|a|a.revocation_revision.is_none()).count(),1);
            state.validate().unwrap();
        }
    }
}

#[test]
fn pure_validity_reduction_to_expired_retires_rights_without_reconsent() {
    for provider in ["openai_tunnel","cloudflare_tunnel","tailscale"] {
        let (mut state,owner,actor)=pure_managed_state();let mut desired=neutral_state(&state,&owner,&[provider]);
        let verifier=pure_install_providers(&mut state,&actor,&desired);
        pure_replace(&mut state,&actor,&desired,&verifier);state.installation.control_revision+=1;
        configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
        desired.connections.get_mut("instance-0").unwrap().validity=
            climax_contracts::validity::Validity::ExpiresAt{expires_ms:clock().now_ms-1};
        pure_replace(&mut state,&actor,&desired,&verifier);
        assert!(state.local_admissions["admission-0"].revocation_revision.is_some());
        assert_eq!(state.entitlements.values().filter(|e|!e.revoked).count(),0);
        let before=serde_json::to_vec(&state).unwrap();
        assert!(configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).is_err());
        assert_eq!(serde_json::to_vec(&state).unwrap(),before);
    }
}

#[test]
fn pure_current_openai_configuration_requires_explicit_native_group() {
    let (state,owner)=validation_state();let config=neutral_state(&state,&owner,&["openai_tunnel"]);
    config.validate(&state).unwrap();
    for group in [None,Some(Value::Null),Some(json!(u64::from(u32::MAX)+1))] {
        let mut bad=config.clone();let c=bad.connections.get_mut("instance-0").unwrap();
        c.settings["native"].as_object_mut().unwrap().remove("gid");
        if let Some(group)=group {c.settings["native"]["gid"]=group;}
        recommit(c);assert_eq!(bad.validate(&state),Err("config_runtime"));
    }
}

#[test]
fn pure_explicit_provider_key_rotation_keeps_unchanged_connection_permission_consent() {
    for provider in ["cloudflare_tunnel","tailscale"] {
        let (mut state,owner,actor)=pure_managed_state();let mut desired=neutral_state(&state,&owner,&[provider]);
        let verifier=pure_install_providers(&mut state,&actor,&desired);
        pure_replace(&mut state,&actor,&desired,&verifier);state.installation.control_revision+=1;
        configuration::authorize_connection(&mut state,&actor,"instance-0",&verifier,clock()).unwrap();
        let old=desired.connections["instance-0"].clone();
        let mut rotated=old.settings["authentication"]["profile"].clone();
        rotated["generation"]=json!("2");rotated["verification_expires_ms"]=json!(1000000);
        if provider=="cloudflare_tunnel" {
            let key=RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
            let public:PublicKeyX509Der<'static>=key.public_key().as_der().unwrap();
            rotated["public_keys"].as_array_mut().unwrap().push(json!({"id":"key-2","algorithm":"RS256", "encoding":"spki-der",
                "key_hex":climax_contracts::canonical::hex(public.as_ref())}));
        }
        state.installation.control_revision+=1;
        crate::control::management::apply(&mut state,&actor,&Mutation::RotateProvider{
            profile:rotated.clone(),overlap_until_ms:clock().now_ms+10000},&verifier,clock()).unwrap();
        let c=desired.connections.get_mut("instance-0").unwrap();
        c.settings["authentication"]["profile"]=rotated;recommit_provider(c);
        assert!(configuration::same_identity(&old,c,&desired.profiles["normal"],&desired.profiles["normal"]));
        pure_replace(&mut state,&actor,&desired,&verifier);
        assert_eq!(state.local_admissions.values().filter(|a|a.revocation_revision.is_none()).count(),1);
        let active=state.entitlements.values().filter(|e|!e.revoked).collect::<Vec<_>>();
        assert_eq!(active.len(),1);assert_eq!(active[0].contract["bounds"],desired.profiles["normal"].bounds);
        state.validate().unwrap();
    }
}

#[test]
fn native_generation_audit_binding_survives_provider_changes() {
    for provider in ["cloudflare_tunnel","tailscale"] {
        let mut f=Fixture::new().admitted();
        let original=neutral(&f,&["openai_tunnel"]);grant_apply(&mut f,&original);
        let mut changed=neutral(&f,&[provider]);
        let c=changed.connections.get_mut("instance-0").unwrap();
        c.settings["boundary"]["audit_path"]=json!("/private/provider-swap-audit");recommit_provider(c);
        let before=f.c.store.state.configuration.clone();
        assert_eq!(f.act(Mutation::Configure{configuration:changed.clone()}).unwrap_err(),"config_audit_binding");
        assert_eq!(f.c.store.state.configuration,before);
        let c=changed.connections.get_mut("instance-0").unwrap();
        c.settings["boundary"]["audit_path"]=json!("/private/audit-0");recommit_provider(c);
        f.act(Mutation::Configure{configuration:changed}).unwrap();
        let mut restored=original;let c=restored.connections.get_mut("instance-0").unwrap();
        c.settings["boundary"]["audit_path"]=json!("/private/returned-provider-audit");recommit(c);
        assert_eq!(f.act(Mutation::Configure{configuration:restored}).unwrap_err(),"config_audit_binding");
    }
}
