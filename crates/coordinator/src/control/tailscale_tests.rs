use super::*;
use crate::control::{providers::ProviderContext, tailscale::{Configuration, Providers}};
use std::{io::{Read,Write}, os::unix::net::UnixListener, sync::{Arc,Mutex,atomic::AtomicBool}};

struct WhoIs { path:PathBuf, value:Arc<Mutex<Value>>, stop:Arc<AtomicBool>, thread:Option<std::thread::JoinHandle<()>> }
impl WhoIs {
    fn new(base:&Path) -> Self {
        // Durable test data and protected LocalAPI sockets can require different filesystems.
        let path = match std::env::var_os("CLIMAX_TEST_TMPDIR") {
            Some(dir) => PathBuf::from(dir).join(base.file_name().unwrap()).with_extension("sock"),
            None => base.join("who.sock"),
        };
        let listener=UnixListener::bind(&path).unwrap();
        let value=Arc::new(Mutex::new(json!({"Node":{"ID":1,"StableID":"node-a","User":17,"Addresses":["100.64.0.1/32"]},"UserProfile":{"ID":17,"LoginName":"ignored@example.invalid"}})));
        let stop=Arc::new(AtomicBool::new(false));let v=value.clone();let s=stop.clone();
        let thread=std::thread::spawn(move || for stream in listener.incoming() {
            if s.load(Ordering::SeqCst) { break; }
            let mut stream=stream.unwrap();let mut request=Vec::new();
            while !request.ends_with(b"\r\n\r\n") {let mut b=[0];stream.read_exact(&mut b).unwrap();request.push(b[0]);assert!(request.len()<4096);}
            assert!(request.starts_with(b"GET /localapi/v0/whois?addr=100.64.0.1%3A0 HTTP/1.1"));
            let body=serde_json::to_vec(&*v.lock().unwrap()).unwrap();
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",body.len()).unwrap();stream.write_all(&body).unwrap();
        });
        Self{path,value,stop,thread:Some(thread)}
    }
    fn cfg(&self)->Configuration {Configuration{socket_path:self.path.to_str().unwrap().into(),owner_uid:rustix::process::getuid().as_raw(),issuer:"tailnet-a".into(),client:"client-a".into(),application:"direct-a".into(),max_session_ms:300000}}
}
impl Drop for WhoIs {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        self.thread.take().unwrap().join().unwrap();
        fs::remove_file(&self.path).unwrap();
    }
}
fn rules()->ProviderContext {ProviderContext{schema:"climax.provider-context/1".into(),adapter:"tailscale-whois/1".into(),client_claim:None,required_claims:BTreeMap::new(),action_scopes:BTreeMap::new()}}
fn context()->LoginContext {LoginContext{audience:"tailnet-a".into(),resource:"tailnet-a".into(),client:"client-a".into(),frontend:"direct-a".into(),context_digest:rules().digest().unwrap()}}
fn profile()->Value {json!({"schema":"climax.provider-profile/1","id":"tailnet","generation":"1","mechanism":"access","token_type":"tailscale-whois/1","issuer":"tailnet-a","audiences":["tailnet-a"],"resources":["tailnet-a"],"clients":["client-a"],"required_context_digest":rules().digest().unwrap(),"public_keys":[],"credential_ceiling":["identity.self","inventory.read","execution.submit","operation.read","operation.output.read","operation.cancel"],"max_lifetime_ms":300000,"verification_expires_ms":900000,"frontend_ids":["direct-a"],"provenance":"policy_mutation"})}
fn evidence(node:&str)->Value {json!({"token":String::from_utf8(canonical(&json!({"address":"100.64.0.1","node":node})).unwrap()).unwrap(),"rules":rules()})}
fn exchange(f:&mut Fixture)->Value {let revision=f.revision();released::call(f,true,Value::Null,json!({"command":"exchange","profile":"tailnet","evidence":evidence("node-a"),"context":context(),"request":{"request_id":"tailnet-login","expected_revision":revision,"application":"direct-a","application_session":"tailnet-session","session_generation":1,"frontend_expires_ms":200000}}))}
#[test]
fn tailscale_native_explicit_link_no_implicit_access_and_revocation() {
    let mut f=Fixture::new();let who=WhoIs::new(&f.root);f.c.verifier=Box::new(Providers(who.cfg()));
    f.act(Mutation::AddProvider{profile:profile()}).unwrap();
    f.act(Mutation::ApplicationGeneration{application:"direct-a".into(),generation:1}).unwrap();
    assert_eq!(exchange(&mut f)["error"],"not_admitted");
    let user=f.user("Tailnet ordinary");
    let proof=f.c.prove_login("tailnet",&canonical(&evidence("node-a")).unwrap(),&context(),clock()).unwrap();
    let link=f.act(Mutation::LinkLogin{principal:user.clone(),proof,replace:None,owner_recovery_reason:Some("disposable explicit link".into())}).unwrap().object_ids[0].clone();
    let login=exchange(&mut f);assert_eq!(login["ok"]["principal_id"],user);assert_eq!(login["ok"]["application_generation"],1);
    let session=json!({"handle":login["ok"]["handle"],"application":"direct-a","application_session":"tailnet-session","generation":1});
    let me=released::call(&mut f,true,session.clone(),json!({"command":"inspect","view":"self","principal":null}));
    assert_eq!(me["ok"]["execution"]["assigned"],false);
    assert!(released::call(&mut f,true,session.clone(),json!({"command":"inspect","view":"principals","principal":null})).get("error").is_some());
    f.act(Mutation::RevokeLogin{link}).unwrap();
    assert!(released::call(&mut f,true,session,json!({"command":"check_session"})).get("error").is_some());
    assert_eq!(exchange(&mut f)["error"],"not_admitted");
}
#[test]
fn tailscale_whois_keeps_exact_localapi_ids_out_of_signed_numbers() {
    let base = root();
    let who = WhoIs::new(&base);
    let verifier = Providers(who.cfg());
    let verify = || verifier.verify(&profile(), &canonical(&evidence("node-a")).unwrap(), &context(), clock());
    for id in [36_028_797_018_963_969_i64, i64::MAX] {
        {
            let mut reply = who.value.lock().unwrap();
            reply["UserProfile"]["ID"] = json!(id);
            reply["Node"]["User"] = json!(id);
            reply["Node"]["ID"] = json!(id);
            assert!(canonical(&reply).is_err());
            assert!(climax_contracts::canonical::parse(&serde_json::to_vec(&*reply).unwrap()).is_err());
        }
        assert_eq!(verify().unwrap().subject, format!("user:{id}"));
        who.value.lock().unwrap()["Node"]["User"] = json!(id - 1);
        assert!(verify().is_err());
    }
    for invalid in [json!(0),json!(true),json!("17"),json!(1.0),json!(1_u64 << 63)] {
        who.value.lock().unwrap()["Node"]["User"] = invalid.clone();
        who.value.lock().unwrap()["UserProfile"]["ID"] = invalid;
        assert!(verify().is_err());
    }
    assert!(climax_contracts::canonical::parse_localapi(br#"{"ID":1,"ID":2}"#).is_err());
}
#[test]
fn tailscale_whois_identity_and_context_fail_closed() {
    let base=root();let who=WhoIs::new(&base);let verifier=Providers(who.cfg());let p=profile();
    let original=who.value.lock().unwrap().clone();
    assert_eq!(verifier.verify(&p,&canonical(&evidence("node-a")).unwrap(),&context(),clock()).unwrap().subject,"user:17");
    assert!(verifier.verify(&p,&canonical(&evidence("node-spoof")).unwrap(),&context(),clock()).is_err());
    for changed in [json!({"ID":18}),json!({"ID":0})] {who.value.lock().unwrap()["UserProfile"]=changed;assert!(verifier.verify(&p,&canonical(&evidence("node-a")).unwrap(),&context(),clock()).is_err());}
    *who.value.lock().unwrap()=original.clone();who.value.lock().unwrap()["Node"]["Addresses"]=json!(["100.64.0.2/32"]);
    assert!(verifier.verify(&p,&canonical(&evidence("node-a")).unwrap(),&context(),clock()).is_err());
    let mut bad=p.clone();bad["credential_ceiling"]=json!(["policy.manage"]);assert!(verifier.validate_profile(&bad).is_err());
    let mut cfg=who.cfg();cfg.owner_uid+=1;assert!(Providers(cfg).verify(&p,&canonical(&evidence("node-a")).unwrap(),&context(),clock()).is_err());
    let mut c=context();c.client="wrong-client".into();assert!(verifier.verify(&p,&canonical(&evidence("node-a")).unwrap(),&c,clock()).is_err());
    assert!(crate::control::providers::ReleasedProviders.validate_profile(&p).is_err());
}
#[test]
fn tailscale_native_sessions_obey_profile_membership_application_and_expiry() {
    for boundary in ["profile","membership","application","expiry"] {
        let mut f=Fixture::new();let who=WhoIs::new(&f.root);f.c.verifier=Box::new(Providers(who.cfg()));
        f.act(Mutation::AddProvider{profile:profile()}).unwrap();f.act(Mutation::ApplicationGeneration{application:"direct-a".into(),generation:1}).unwrap();
        let user=f.user("Tailnet ordinary");let proof=f.c.prove_login("tailnet",&canonical(&evidence("node-a")).unwrap(),&context(),clock()).unwrap();
        f.act(Mutation::LinkLogin{principal:user.clone(),proof,replace:None,owner_recovery_reason:Some("disposable explicit link".into())}).unwrap();
        let login=exchange(&mut f);assert!(login.get("ok").is_some());
        let session=json!({"handle":login["ok"]["handle"],"application":"direct-a","application_session":"tailnet-session","generation":1});
        match boundary {
            "profile"=>{f.act(Mutation::RetireProvider{profile:"tailnet".into()}).unwrap();},
            "membership"=>{f.act(Mutation::MembershipLifecycle{principal:user,status:Lifecycle::Suspended}).unwrap();},
            "application"=>{f.act(Mutation::ApplicationGeneration{application:"direct-a".into(),generation:2}).unwrap();},
            _=>{let t=Time{now_ms:200001,uncertainty_ms:0};assert!(f.c.session_actor(&Secret::from_bytes(climax_contracts::canonical::unhex(login["ok"]["handle"].as_str().unwrap()).unwrap().try_into().unwrap()),"direct-a","tailnet-session",1,t).is_err());continue;}
        }
        assert!(released::call(&mut f,true,session,json!({"command":"check_session"})).get("error").is_some());
    }
}

#[test]
fn named_localapi_verifiers_select_exact_profile_without_cross_instance_fallback() {
    let first=root();let second=root();let a=WhoIs::new(&first);let b=WhoIs::new(&second);
    let mut b_config=b.cfg();b_config.application="direct-b".into();b_config.client="client-b".into();
    let registry=crate::control::tailscale::Configurations {schema:"climax.tailscale-verifiers/1".into(),
        instances:BTreeMap::from([("tailnet-a".into(),a.cfg()),("tailnet-b".into(),b_config.clone())])};
    registry.validate().unwrap();
    let mut second_profile=profile();second_profile["clients"]=json!(["client-b"]);second_profile["frontend_ids"]=json!(["direct-b"]);
    let mut second_context=context();second_context.client="client-b".into();second_context.frontend="direct-b".into();
    let raw=canonical(&evidence("node-a")).unwrap();
    assert!(registry.verify(&profile(),&raw,&context(),clock()).is_ok());
    assert!(registry.verify(&second_profile,&raw,&second_context,clock()).is_ok());
    b.value.lock().unwrap()["Node"]["StableID"]=json!("wrong-node");
    assert!(registry.verify(&second_profile,&raw,&second_context,clock()).is_err());
    assert!(registry.verify(&profile(),&raw,&context(),clock()).is_ok());
    assert!(registry.verify(&second_profile,&raw,&context(),clock()).is_err());
    let duplicate=crate::control::tailscale::Configurations {schema:"climax.tailscale-verifiers/1".into(),
        instances:BTreeMap::from([("a".into(),a.cfg()),("b".into(),a.cfg())])};
    assert!(duplicate.validate().is_err());
}

#[test]
#[ignore = "requires a separate parent PID namespace test listener"]
fn tailscale_external_namespace_whois() {
    let socket_path = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap()).join("who.sock");
    let cfg = Configuration {
        socket_path: socket_path.to_str().unwrap().into(),
        owner_uid: rustix::process::getuid().as_raw(),
        issuer: "tailnet-a".into(), client: "client-a".into(), application: "direct-a".into(),
        max_session_ms: 300000,
    };
    let verify = || Providers(cfg.clone()).verify(&profile(), &canonical(&evidence("node-a")).unwrap(), &context(), clock());
    assert_eq!(verify().unwrap().subject, "user:17");
    assert!(verify().is_err(), "different node");
    assert!(verify().is_err(), "malformed response");
    assert!(verify().is_err(), "stalled response");
}
