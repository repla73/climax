//! Joined provider and native admission regression. The fixture stops at the
//! durable broker reservation. No physical execution is synthesized here.
use super::*;
use super::super::configuration_tests::provider_neutral;
use std::io::{Read,Write};
use std::os::unix::{fs::{PermissionsExt,chown},net::{UnixListener, UnixStream}};
use std::net::Shutdown;
use std::time::{Duration,Instant};

fn wire<T: serde::de::DeserializeOwned>(v:&Value)->T {
    serde_json::from_value(v.clone()).unwrap()
}

impl Online {
    async fn provider_broker_frame(&mut self,q:&Value,generation:&str)->Value {
        let query=&q["request"];
        let revision=self.rev();
        match (q["schema"].as_str().unwrap(),q["action"].as_str()) {
            ("climax.packaged-host-binding/1",None)=>{
                // Deliver the real signed publication over the enrolled mTLS
                // channel exactly where the application asks to refresh it.
                self.publish().await;
                let view=self.view();
                assert!(q["workspace"].is_null());
                assert_eq!(q["target"]["host_ref"],view["trust"]["target"]["host_ref"]);
                json!({"target":view["trust"]["target"]})
            }
            ("climax.packaged-online-request/1",Some("inventory"))=>{
                let mut v=self.b.host_action_online(revision,&wire(query),&wire(&q["evidence"]),None,self.time()).unwrap();
                v["execution_generation"]=json!(generation);
                v["executables"]=json!([{"path":"/usr/bin/printf","sha256":raw_digest(b"test executable"),"role":"executable"}]);
                v
            }
            ("climax.packaged-online-request/1",Some("submit"))=>{
                let retry=n::Record::from_value(query["retry"].clone(),"retry_identity").unwrap();
                let bytes=climax_contracts::canonical::unhex(query["request_hex"].as_str().unwrap()).unwrap();
                let evidence=n::Record::from_value(q["evidence"].clone(),"signed-evidence").unwrap();
                match self.b.admit_online(revision,&retry,&bytes,&evidence,&self.material,self.time()).unwrap() {
                    Admission::Reserved{owner,..}=>json!({"owner":owner,"existing":false}),
                    _=>panic!("expected one new reservation"),
                }
            }
            ("climax.packaged-retry-owner-query/1",None)=>{
                let publication=self.f.c.host_publication(self.server.peer(),"host-a",self.clock()).unwrap();
                self.b.retry_owner_recovery(&wire(&q["query"]),&wire(&q["admission"]),&publication,None,
                    self.host.peer(),&self.host_key,self.time()).unwrap()
            }
            ("climax.packaged-online-request/1",Some("history"))=>
                json!(self.b.operation_context(query,&self.host_key,self.time()).unwrap()),
            ("climax.packaged-native-inspection/1",None)|("climax.packaged-online-request/1",Some("control"))=>{
                let request=n::Record::from_value(query.clone(),"ingress-control").unwrap();
                let evidence=n::Record::from_value(q["evidence"].clone(),"signed-evidence").unwrap();
                let result=self.b.control_online(revision,&request,&evidence,self.time()).unwrap();
                if q["schema"]=="climax.packaged-native-inspection/1" {
                    let store=self.b.store().snapshot().unwrap();
                    let op=&store.operations()[query["owner"]["operation_id"].as_str().unwrap()];
                    climax_broker::native_inspection::observation(op,query,None).unwrap()
                } else { result }
            }
            other=>panic!("unexpected broker method {other:?}"),
        }
    }
}

#[tokio::test]
#[ignore="requires the bundled provider client, a private namespace and two separate OS identities"]
async fn prepared_provider_admission_and_original_lookup() {
    let service_uid = peer().uid;
    assert_ne!(service_uid, 0);
    let launcher = std::env::var("CLIMAX_TEST_PROVIDER_LAUNCHER").unwrap();
    for protocol in ["climax.native/1","climax.native/2"] {
        let mut s=Online::setup("prepared_provider",10_000).await;
        s.f=s.f.admitted();
        let mut config=provider_neutral::neutral_state(&s.f.c.store.state,&s.f.owner,&["cloudflare_tunnel"]);
        let target=s.view()["trust"]["target"].clone();
        let profile=config.profiles.get_mut("normal").unwrap();
        profile.identity=s.request["target_identity"].clone();
        profile.bounds=s.request["bounds"].clone();
        profile.target=target.clone();
        let c=config.connections.get_mut("instance-0").unwrap();
        let dir=s.f.root.with_extension("sockets");
        fs::create_dir(&dir).unwrap(); fs::set_permissions(&dir,fs::Permissions::from_mode(0o750)).unwrap();
        chown(&dir,None,Some(c.peer_uid)).unwrap();
        let binding=|name:&str| {
            let path=dir.join(name);
            let listener=UnixListener::bind(&path).unwrap();
            chown(&path,None,Some(c.peer_uid)).unwrap();
            fs::set_permissions(&path,fs::Permissions::from_mode(0o660)).unwrap();
            listener.set_nonblocking(true).unwrap();(path,listener)
        };
        let (app,authority)=binding("authority");let (broker_path,broker)=binding("broker");
        c.settings["native"]["socket"]=json!(app);
        c.settings["native"]["session_ms"]=json!(60000);c.session_ms=60000;
        c.settings["brokers"]=json!({"host-a":{"socket":broker_path,"uid":service_uid,"project_id":"fixture","host_generation":"1","owner":{"broker_ref":"broker-a","broker_generation":"1"}}});
        let route=c.instance.as_mut().unwrap().routes.get_mut("primary").unwrap();
        route.protocol=protocol.into();route.target=target;
        provider_neutral::recommit_provider(c);
        let projection=configuration::runtime_projection(c);
        let token=provider_neutral::evidence(c,"11111111-1111-1111-1111-111111111111");
        let uid=c.peer_uid;
        let application=c.application.clone();
        provider_neutral::grant_apply(&mut s.f,&config);
        s.publish().await;
        let generation=s.provider_generation.clone().unwrap();
        let original_revision=s.view()["revision"].as_u64().unwrap();
        let mut client = UnixStream::connect(&launcher).unwrap();
        serde_json::to_writer(&client, &json!({"projection":projection,"evidence":token})).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let output = std::thread::spawn(move || {
            let mut report = String::new();
            client.read_to_string(&mut report).unwrap();
            report
        });
        let start=Instant::now();
        loop {
            assert!(start.elapsed()<Duration::from_secs(75),"provider handoff timed out");
            s.material.now.set(10000+u64::try_from(start.elapsed().as_millis()).unwrap());
            if let Ok((mut stream,_))=authority.accept() {
                let time=s.clock();
                service::serve_one(&mut s.f.c,&mut stream,service::Lane::Application{uid,application:&application},time).unwrap();
            }
            if let Ok((mut stream,_))=broker.accept() {
                assert_eq!(LocalPeer::from_stream(&stream).unwrap().uid,uid);
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut length=[0;4];stream.read_exact(&mut length).unwrap();
                let n=u32::from_be_bytes(length) as usize;assert!(n<=262144);
                let mut payload=vec![0;n];stream.read_exact(&mut payload).unwrap();
                let q:Value=serde_json::from_slice(&payload).unwrap();
                let mut reply=json!({"error":null,"result":s.provider_broker_frame(&q,&generation).await});
                if let Some(id)=q.get("correlation_id"){reply["correlation_id"]=id.clone();}
                let bytes=canonical(&reply).unwrap();stream.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
                stream.write_all(&bytes).unwrap();
            }
            if output.is_finished() { break; }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let report = output.join().unwrap();
        let report:Value=serde_json::from_str(&report).unwrap();
        assert!(s.view()["revision"].as_u64().unwrap()>original_revision);
        let db=s.b.store().snapshot().unwrap();assert_eq!(db.operations().len(),1);
        let op=&db.operations()[report["owner"]["operation_id"].as_str().unwrap()];
        assert_eq!(op.t0().value()["request_fingerprint"],report["fingerprint"]);
        println!("{}",json!({"protocol":protocol,"pre_credential_host_revision":original_revision,
            "admission_epoch":op.plan().value()["identity"]["policy_epoch"],"result":report}));
    }
}


/// Exercise a real service-profile session and both signed native controls.
/// A prestart failure is the terminal fixture. No workload or provider is contacted.
#[tokio::test]
async fn managed_home_service_reservation_and_signed_retirement() {
    let mut s=Online::setup("prepared_provider",10_000).await;
    s.f=s.f.admitted();
    let mut config=provider_neutral::neutral_state(&s.f.c.store.state,&s.f.owner,&["cloudflare_tunnel"]);
    let target=s.view()["trust"]["target"].clone();
    let profile=config.profiles.get_mut("normal").unwrap();
    profile.identity=s.request["target_identity"].clone();
    profile.bounds=s.request["bounds"].clone();
    profile.target=target.clone();
    let c=config.connections.get_mut("instance-0").unwrap();
    // Keep a full second between the short proof and the session deadline.
    c.session_ms=2000;
    c.settings["native"]["session_ms"]=json!(c.session_ms);
    let route=c.instance.as_mut().unwrap().routes.get_mut("primary").unwrap();
    route.protocol="climax.native/2".into();
    route.target=target.clone();
    c.settings["brokers"]=json!({target["host_ref"].as_str().unwrap():{
        "socket":"/private/broker","uid":peer().uid,"project_id":route.project_id,
        "host_generation":target["host_generation"],"owner":{"broker_ref":target["broker_ref"],
            "broker_generation":target["broker_generation"]}}});
    let auth=&mut c.settings["authentication"];
    auth["subjects"]=json!(["service:client.access"]);
    auth["profile"]["token_type"]=json!("cloudflare-access-service/1");
    auth["rules"]["adapter"]=auth["profile"]["token_type"].clone();
    let rules:crate::control::providers::ProviderContext=wire(&auth["rules"]);
    auth["context"]["context_digest"]=json!(rules.digest().unwrap());
    auth["profile"]["required_context_digest"]=auth["context"]["context_digest"].clone();
    let context=wire(&auth["context"]);
    provider_neutral::recommit_provider(c);
    let token=provider_neutral::evidence(c,"service:client.access");
    let binding=configuration_v2::owner_connection("instance-0",c).unwrap();
    let backend=LocalPeer{uid:c.peer_uid};
    let app=c.application.clone();
    provider_neutral::grant_apply(&mut s.f,&config);
    let login=SessionRequest {request_id:"home-login".into(),expected_revision:s.f.revision(),
        application:app.clone(),application_session:"service-session".into(),session_generation:1,frontend_expires_ms:100000};
    let handle=s.f.c.issue_verified_provider_session(&backend,1,login,&binding,&token,&context,clock()).unwrap().1.unwrap();
    let actor=s.f.c.session_actor(&handle,&app,"service-session",1,clock()).unwrap();
    s.publish().await;
    s.refresh_request();
    s.request["bounds"]["lifetime"]=json!({"kind":"bounded","deadline_ms":15000});
    s.request["invocation"]["cwd"]["path"]=json!(config.profiles["normal"].workspace);
    let call=format!("pih-{}","a".repeat(64));
    let token="c".repeat(48);
    let commitment=raw_digest(&canonical(&json!(token)).unwrap());
    let digest=raw_digest(format!("{call}.{commitment}").as_bytes());
    s.request["retry"]["namespace"]=json!("configured-command");
    s.request["retry"]["key"]=json!(format!("g-{}.mh1-{}",s.provider_generation.as_ref().unwrap(),&digest[..48]));
    let request=n::Record::from_value(s.request.clone(),"public-request").unwrap();
    // A new Cloudflare assertion arrives after the request has frozen its epoch.
    // Verify on the original authenticated peer without issuing a new session.
    let frozen = s.f.revision();
    let connection = &config.connections["instance-0"];
    let check = |evidence: providers::ProviderEvidence| service::Request {
        schema: "climax.control-service/1".into(), correlation_id: None,
        session: Some(service::SessionCredential {
            handle: climax_contracts::canonical::hex(handle.expose()), application: app.clone(),
            application_session: "service-session".into(), generation: 1,
        }),
        body: service::Command::CheckServiceAssertion {
            evidence, context: wire(&connection.settings["authentication"]["context"]),
        },
    };
    let lane = || service::Lane::Application { uid: backend.uid, application: &app };
    let assertion = || provider_neutral::evidence_at(connection, "service:client.access", 8, 100);
    let valid = assertion();
    let invalid = [
        provider_neutral::evidence(connection, "service:other.access"),
        provider_neutral::evidence_at(connection, "service:client.access", 8, 9),
        provider_neutral::evidence_at(connection, "service:client.access", 8, 11),
        { let mut proof = assertion(); proof.token.push('x'); proof },
    ];
    assert_eq!(s.f.c.local_session_record(&actor).unwrap().expires_ms, 12_000);
    for (i, proof) in invalid.into_iter().enumerate() {
        assert!(s.f.c.dispatch(&backend, lane(), check(proof), clock()).is_err(), "invalid assertion {i}");
    }
    let other = LocalPeer { uid: backend.uid + 1 };
    assert!(s.f.c.dispatch(&other, lane(), check(assertion()), clock()).is_err());
    let checked = s.f.c.dispatch(&backend, lane(), check(valid), clock()).unwrap();
    assert_eq!(checked["revision"], frozen);
    assert_eq!(checked["expires_ms"], s.f.c.local_session_record(&actor).unwrap().expires_ms);
    assert_eq!(s.f.revision(), frozen);
    let signed=s.f.c.authorize_execution(&actor,&request,None,None,clock()).unwrap();
    let owner=s.admit(&signed);
    let id=owner["operation_id"].as_str().unwrap();
    let facts=json!({"start":"not_started","exit":"not_applicable","output":"proven","truncated":false,
        "cleanup":"proven","residue":"none","publication":"not_applicable","semantic":"not_required",
        "cancel":"none","absence_proof":"2".repeat(64),"transfer_receipt":null});
    s.material.prestart_fixture=Some((owner.clone(),facts.clone()));
    s.b.prestart(s.rev(),&owner,"preparation_failed",&"0".repeat(64),facts,&s.material).unwrap();
    s.material.prestart_fixture=None;
    let before=s.b.store().snapshot().unwrap();
    let op=&before.operations()[id];
    let verdict=climax_broker::native_inspection::settlement_verdict(op).unwrap();
    assert_eq!(verdict["state"],"quiescent");
    let marker=format!("{}{}",n::HOME_RELEASE,op.plan().digest());
    let request_id=format!("{}{}",n::HOME_RELEASE,verdict["settlement_digest"].as_str().unwrap());
    for secret in ["d".repeat(48),token.clone(),token] {
        let mut q=recovery_request(&s,&owner,"status",&request_id).value().clone();
        q["cursor"]=json!(0);
        q["auth_evidence_ref"]=json!(format!("{call}.{secret}"));
        let request=n::Record::from_value(q,"ingress-control").unwrap();
        let history=s.b.operation_context(&owner,&s.host_key,s.time()).unwrap();
        let authorization=s.f.c.authorize_operation(&actor,&request,&history,clock()).unwrap();
        let reply=s.b.control_online(s.rev(),&request,&authorization,s.time());
        let after=s.b.store().snapshot().unwrap();
        if secret.starts_with('d') {
            assert_eq!(reply.unwrap_err(),"binding_mismatch");
            assert_eq!(before,after);
        } else {
            reply.unwrap();
            assert_eq!(after.native_policy().unwrap()["evidence_owners"][&marker],owner);
            assert_eq!(after.operations()[id].settlement(),op.settlement());
            assert_eq!(after.operations().len(),1);
        }
    }
}
