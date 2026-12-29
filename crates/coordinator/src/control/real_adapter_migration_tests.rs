//! Real durable native owners + exact production Authority session/custody/dispatch
//! and Broker shared v3 exchange plus actual initial refresh_applied function.
//! Shared-exchange cases use fixture time 10_000; startup cases use wall time.
//! This is NOT packaged --online/installer/systemd qualification.
//! No fabricated owner replies or native allow facts.
use super::*;
use climax_host_channel::{Result, require, idle, transport::{AuthenticatedPeer, CertificateDer, Credentials, PrivateKeyDer}};
use climax_ipc::owned_socket::OwnedSocket;
use serde::Deserialize;
use std::{fs, os::unix::{fs::{MetadataExt, PermissionsExt}, net::UnixStream}, path::{Path, PathBuf}, sync::Arc, time::Duration};
use tokio::sync::{mpsc, oneshot};
const OWNER_DEADLINE: Duration = Duration::from_secs(5);
const MAILBOX_CAPACITY: usize = 4;
#[path = "../bin/authority_model1/custody.rs"]
mod custody;
#[path = "../bin/authority_model1/dispatch.rs"]
mod dispatch;
#[path = "../bin/authority_model1/session.rs"]
mod session;
#[path = "../../../broker/src/idle_exchange.rs"]
mod exchange;
use custody::{Config, FilePin, SessionCustody, private};
use dispatch::{Operation, Reply, dispatch};
use session::{Request, Session};
#[path = "../bin/authority_model1/diagnostic.rs"]
mod diagnostic;
// Exact production Endpoint at its original lexical privacy boundary. No fake
// owner reply loop, custody override, protocol switch or injected application clock.
include!("../bin/authority_model1/endpoint.rs");
fn now(uncertainty_ms: u64) -> Result<Time> {
    require(uncertainty_ms <= 60000, "untrusted_time")?;
    let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "untrusted_time")?.as_millis().try_into().map_err(|_| "untrusted_time")?;
    Ok(Time { now_ms, uncertainty_ms })
}

struct Wire {
    host: Channel<tokio::net::UnixStream>,
    requests: mpsc::Receiver<session::Request>,
    server: tokio::task::JoinHandle<Result<()>>,
    _listener: Arc<OwnedSocket>,
    root: PathBuf,
}
impl Wire {
    async fn connect(f: &Coexistence, suffix: &str) -> Self {
        let root=f.online.f.root.join(suffix);fs::create_dir(&root).unwrap();
        fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
        let write=|name:&str, bytes:&[u8]| {
            let p=root.join(name);fs::write(&p,bytes).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
            p.to_str().unwrap().to_owned()
        };
        let certificates=&f.certificates;
        let credentials=certificates.server_credentials();
        let config=json!({"socket":root.join("channel.sock"),"host":"host-a",
            "channel_fingerprint":hash(certificates.host.as_ref()),
            "certificate_chain":[write("server.der",certificates.server.as_ref())],
            "private_key":write("server.key",credentials.key.secret_der()),
            "roots":[write("root.der",certificates.ca.as_ref())]});
        let config_path=write("channel.json",&serde_json::to_vec(&config).unwrap());
        let (pin,raw)=FilePin::read(&config_path).unwrap();let config:Config=serde_json::from_slice(&raw).unwrap();
        let listener=Arc::new(OwnedSocket::bind(Path::new(&config.socket),0o600).unwrap());
        let client=UnixStream::connect(&config.socket).unwrap();let (server,_)=listener.listener.accept().unwrap();
        client.set_nonblocking(true).unwrap();server.set_nonblocking(true).unwrap();
        let (custody,credentials)=SessionCustody::new(&config,pin,listener.clone(),&server).unwrap();
        let (send,requests)=mpsc::channel(MAILBOX_CAPACITY);let fingerprint=config.channel_fingerprint.clone();
        let server=tokio::spawn(async move {session::serve(server,credentials,&fingerprint,custody,send).await});
        let client=tokio::net::UnixStream::from_std(client).unwrap();
        let host=Channel::connect_host_v3(client,certificates.host_credentials(),&certificates.authority_server_name(),
            &hash(certificates.server.as_ref())).await.unwrap();
        Self {host,requests,server,_listener:listener,root}
    }
    async fn close(self) {
        self.server.abort();let _=self.server.await;drop(self.host);drop(self._listener);
        fs::remove_dir_all(self.root).unwrap();
    }
}
#[derive(Clone,Copy)]
enum Fault { None, WrongResolveTarget, LoseResolvedReply }

async fn run_wire(f: &mut Coexistence, wire: &mut Wire, fault: Fault) -> (std::result::Result<(),String>, Vec<(&'static str,Option<&'static str>)>) {
    let now=f.online.clock();
    let Online { f:owner,b,host_key,.. }=&mut f.online;
    let broker=std::cell::RefCell::new(b);let mut head=None;
    let requests=&mut wire.requests;
    let owner_task=async {
        let mut stages=Vec::new();
        while let Some(request)=requests.recv().await {
            let stage=match &request.operation { Operation::Publication{..}=>"publication",Operation::Resolve(_)=>"resolve",
                Operation::Applied(_)=>"applied",Operation::Probe(_)=>"probe" };
            // Same custody check and exact canonical production dispatch as the
            // endpoint owner; no allow result is supplied by this fixture.
            let result=request.custody.check().and_then(|_| dispatch::dispatch(&mut owner.c,"host-a",&request.peer,request.operation,now));
            let error=result.as_ref().err().copied();stages.push((stage,error));
            eprintln!("real owner stage={stage} code={}",error.unwrap_or("ok"));
            if stage=="resolve" && matches!(fault,Fault::LoseResolvedReply) {
                assert!(matches!(result,Ok(Reply::Resolved(_))));drop(request.reply);break;
            }
            let _=request.reply.send(result);
            if error.is_some() || stage=="applied" {break;}
        }
        stages
    };
    let broker_task=exchange::exchange_with_resolution(&mut wire.host,&mut head,
        |channel| channel.check_session_identity().map_err(str::to_owned),
        |publication,peer| {
            let mut query=broker.borrow().retained_session_query(publication,peer,
                az::Time{now_ms:now.now_ms,skew_ms:0},now.now_ms+5_000).map_err(str::to_owned)?;
            if matches!(fault,Fault::WrongResolveTarget) {
                query.as_mut().unwrap().head.target["broker_ref"]=json!("wrong-broker");
            }
            Ok(query)
        },
        |publication,lease,peer,resolution| {
            let mut b=broker.borrow_mut();let revision=b.store().snapshot().unwrap().revision();
            b.apply_native_policy_with_required_continuity(revision,publication,lease,peer,host_key,
                az::Time{now_ms:now.now_ms,skew_ms:0},resolution,Some(3)).map_err(str::to_owned)
        });
    let (result,stages)=tokio::time::timeout(Duration::from_secs(10),async {tokio::join!(broker_task,owner_task)}).await.unwrap();
    (result.map(|(delivery,close)| {assert!(matches!(delivery,exchange::Delivery::Applied(_)));assert!(!close);}),stages)
}
async fn migration_fixture() -> (Coexistence,Value,StoredOperation,u64) {
    let mut f=Coexistence::new().await;
    let legacy=f.issue(LEGACY,1);let (owner,operation)=f.work(&legacy,"real-adapter-retained").await;
    let writes=AUTHORITY_CAPABILITIES.iter().copied().filter(|c| !matches!(*c,"session-continuity/1"|"session-continuity/2"))
        .collect::<Vec<_>>();
    f.online.f=f.online.f.reopen_with_writes(Some(&writes));
    assert!(writes.contains(&"session-continuity/3"));
    assert!(!writes.contains(&"session-continuity/1") && !writes.contains(&"session-continuity/2"));
    assert!(f.online.view().get("session_continuity_revision").is_none());
    let result=f.online.f.act(Mutation::EnableIndexedSessionContinuity).unwrap();
    assert_eq!(f.online.f.c.store.state.session_continuity_revision,Some(result.committed_revision));
    (f,owner,operation,result.committed_revision)
}
#[tokio::test]
#[ignore = "requires qualified protected Linux socket/test scratch"]
async fn real_adapter_migration_retains_original_and_commits_acknowledged_indexed_policy() {
    let (mut f,owner,operation,fence)=migration_fixture().await;
    let mut wire=Wire::connect(&f,"v3-success").await;
    let (result,stages)=run_wire(&mut f,&mut wire,Fault::None).await;
    result.unwrap();assert_eq!(stages,vec![("publication",None),("resolve",None),("applied",None)]);
    assert_eq!(f.online.view()["session_continuity_version"],3);
    assert_eq!(f.online.view()["session_continuity_revision"],fence);
    let host=&f.online.f.c.store.state.hosts["host-a"];
    assert_eq!(host.applied_revision,Some(fence));
    assert_eq!(f.online.view()["selected"]["update"]["control_revision"],fence);
    let signed:Signed=serde_json::from_value(f.online.view()["selected"]["signed"].clone()).unwrap();
    assert_eq!(host.applied_digest.as_deref(),Some(hash(&signed.payload).as_str()));
    f.retained(&owner,&operation,false);wire.close().await;
}
#[tokio::test]
#[ignore = "requires qualified protected Linux socket/test scratch"]
async fn real_adapter_precommit_failure_preserves_old_selection_and_original_forward_resume() {
    for (suffix,fault,expected) in [("wrong-target",Fault::WrongResolveTarget,Some("stale_policy")),
        ("lost-resolved",Fault::LoseResolvedReply,None)] {
        let (mut f,owner,operation,fence)=migration_fixture().await;
        let before=f.online.b.store().snapshot().unwrap();let applied=f.online.f.c.store.state.hosts["host-a"].applied_revision;
        let mut wire=Wire::connect(&f,suffix).await;
        let (result,stages)=run_wire(&mut f,&mut wire,fault).await;
        let peer=result.unwrap_err();assert!(["protocol","disconnected"].contains(&peer.as_str()));
        assert_eq!(stages,vec![("publication",None),("resolve",expected)]);
        assert_eq!(f.online.b.store().snapshot().unwrap(),before);
        assert_eq!(f.online.f.c.store.state.hosts["host-a"].applied_revision,applied);
        assert_eq!(f.online.f.c.store.state.session_continuity_revision,Some(fence));
        f.retained(&owner,&operation,false);wire.close().await;
        // Reconnect using the SAME already adopted native authority; no new
        // EnableIndexed effect, mutation ID, owner issuance, or workload replay.
        let mut resumed=Wire::connect(&f,"original-forward-resume").await;
        let (result,stages)=run_wire(&mut f,&mut resumed,Fault::None).await;
        result.unwrap();assert_eq!(stages.last(),Some(&("applied",None)));
        assert_eq!(f.online.f.c.store.state.hosts["host-a"].applied_revision,Some(fence));
        assert_eq!(f.online.view()["session_continuity_revision"],fence);
        assert_eq!(f.online.view()["selected"]["update"]["control_revision"],fence);
        let signed:Signed=serde_json::from_value(f.online.view()["selected"]["signed"].clone()).unwrap();
        assert_eq!(f.online.f.c.store.state.hosts["host-a"].applied_digest.as_deref(),Some(hash(&signed.payload).as_str()));
        f.retained(&owner,&operation,false);resumed.close().await;
    }
}

// Initial startup path: these cases call the unchanged production
// production_model1::refresh_applied through a separate non-default test feature.
// No application clock is injected: both real native owners use wall time here.
fn wall_time() -> Time {
    Time { now_ms: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis().try_into().unwrap(), uncertainty_ms:0 }
}
fn public_fixture_host_key() -> Vec<u8> {
    // Public deterministic test seed, never a retained/deployed credential.
    let mut der=climax_contracts::canonical::unhex("302e020100300506032b657004220420").unwrap();
    der.extend([7u8;32]);der
}
struct StartupWire {
    cfg:Value, requests:mpsc::Receiver<session::Request>, server:tokio::task::JoinHandle<Result<()>>,
    listener:Arc<OwnedSocket>, root:PathBuf,
}
impl StartupWire {
    fn listen(f:&Coexistence,suffix:&str,key:&[u8])->Self {
        let root=f.online.f.root.join(suffix);fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
        let write=|name:&str,raw:&[u8]| {let p=root.join(name);fs::write(&p,raw).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();p.to_str().unwrap().to_owned()};
        let c=&f.certificates;let server_credentials=c.server_credentials();let host_credentials=c.host_credentials();
        let roots=write("ca.der",c.ca.as_ref());
        let authority=json!({"socket":root.join("channel.sock"),"host":"host-a","channel_fingerprint":hash(c.host.as_ref()),
            "certificate_chain":[write("server.der",c.server.as_ref())],"private_key":write("server.key",server_credentials.key.secret_der()),"roots":[roots]});
        let config_path=write("authority-channel.json",&serde_json::to_vec(&authority).unwrap());
        let (pin,raw)=FilePin::read(&config_path).unwrap();let config:Config=serde_json::from_slice(&raw).unwrap();
        let listener=Arc::new(OwnedSocket::bind(Path::new(&config.socket),0o600).unwrap());
        listener.listener.set_nonblocking(true).unwrap();
        let ready=tokio::net::UnixListener::from_std(listener.listener.try_clone().unwrap()).unwrap();
        let cfg=json!({"idle_protocol":"climax.online-idle/2","continuity_protocol":"climax.online-continuity/3","required_continuity_version":3,
            "authority_server_name":c.authority_server_name().as_str(),"clock_uncertainty_ms":0,"signing_key":write("host-evidence.pk8",key),
            "channel":{"socket":config.socket,"certificate_chain":[write("host.der",c.host.as_ref())],
                "private_key":write("host.key",host_credentials.key.secret_der()),"roots":[roots],"fingerprint":hash(c.server.as_ref())}});
        let (send,requests)=mpsc::channel(MAILBOX_CAPACITY);let held=listener.clone();
        let server=tokio::spawn(async move {
            let (stream,_)=ready.accept().await.map_err(|_|"transport")?;let stream=stream.into_std().map_err(|_|"transport")?;
            let (custody,credentials)=SessionCustody::new(&config,pin,held,&stream)?;
            session::serve(stream,credentials,&config.channel_fingerprint,custody,send).await
        });
        Self {cfg,requests,server,listener,root}
    }
    async fn close(self) {self.server.abort();let _=self.server.await;drop(self.listener);fs::remove_dir_all(self.root).unwrap();}
}
#[derive(Clone,Copy)]
enum StartupFault { None, RevisionChangesBeforeResolve, LoseResolvedReply }
async fn startup_exchange(f:&mut Coexistence,wire:&mut StartupWire,fault:StartupFault)
    -> (std::result::Result<(),String>,Vec<(&'static str,Option<&'static str>)>) {
    let Online {f:owner,b,..}=&mut f.online;let requests=&mut wire.requests;
    let serve_owner=async {
        let mut stages=Vec::new();
        while let Some(request)=requests.recv().await {
            let stage=match &request.operation {Operation::Publication{..}=>"publication",Operation::Resolve(_)=>"resolve",Operation::Applied(_)=>"applied",Operation::Probe(_)=>"probe"};
            if stage=="resolve" && matches!(fault,StartupFault::RevisionChangesBeforeResolve) {
                // A real unrelated native mutation, not a fabricated reply or
                // raw-state edit, makes the already-delivered head stale.
                owner.act_at(Mutation::CreatePrincipal {kind:PrincipalKind::Human,display_name:"Concurrent fixture principal".into()},wall_time()).unwrap();
            }
            let result=request.custody.check().and_then(|_|dispatch::dispatch(&mut owner.c,"host-a",&request.peer,request.operation,wall_time()));
            let error=result.as_ref().err().copied();stages.push((stage,error));
            eprintln!("real startup owner stage={stage} code={}",error.unwrap_or("ok"));
            if stage=="resolve" && matches!(fault,StartupFault::LoseResolvedReply) {
                assert!(matches!(result,Ok(Reply::Resolved(_))));drop(request.reply);break;
            }
            let _=request.reply.send(result);if error.is_some() || stage=="applied" {break;}
        }
        stages
    };
    let refresh=climax_broker::production::integration_startup_refresh(b,&wire.cfg);
    let (result,stages)=tokio::time::timeout(Duration::from_secs(15),async {tokio::join!(refresh,serve_owner)}).await.unwrap();
    (result.map(|_|()),stages)
}
async fn wall_clock_migration_fixture()->(Coexistence,Value,StoredOperation,u64,Vec<u8>) {
    let key=public_fixture_host_key();let mut f=Coexistence::new_with_clock_and_key(wall_time().now_ms,SigningKey::from_pkcs8(&key).unwrap()).await;
    // Active entitlement/work/admission/session/frontend deadlines are all
    // derived from this real fixture time, not stale 10_000-era limits.
    let legacy=f.issue(LEGACY,1);let (owner,operation)=f.work(&legacy,"startup-retained").await;
    let writes=AUTHORITY_CAPABILITIES.iter().copied().filter(|c|!matches!(*c,"session-continuity/1"|"session-continuity/2")).collect::<Vec<_>>();
    f.online.f=f.online.f.reopen_with_writes(Some(&writes));
    let result=f.online.f.act_at(Mutation::EnableIndexedSessionContinuity,wall_time()).unwrap();
    assert!(f.online.view().get("session_continuity_revision").is_none());
    (f,owner,operation,result.committed_revision,key)
}
fn assert_actual_selection(f:&Coexistence,fence:u64) {
    let view=f.online.view();let revision=f.online.f.revision();let signed:Signed=serde_json::from_value(view["selected"]["signed"].clone()).unwrap();
    assert_eq!(view["session_continuity_version"],3);assert_eq!(view["session_continuity_revision"],fence);
    assert_eq!(view["selected"]["update"]["control_revision"],revision);
    let host=&f.online.f.c.store.state.hosts["host-a"];assert_eq!(host.applied_revision,Some(revision));
    assert_eq!(host.applied_digest.as_deref(),Some(hash(&signed.payload).as_str()));
}
#[tokio::test]
#[ignore = "requires qualified protected Linux socket/test scratch"]
async fn real_initial_startup_applies_indexed_migration_through_actual_refresh_function() {
    let (mut f,owner,operation,fence,key)=wall_clock_migration_fixture().await;
    let mut wire=StartupWire::listen(&f,"startup-positive",&key);
    let (result,stages)=startup_exchange(&mut f,&mut wire,StartupFault::None).await;
    result.unwrap();assert_eq!(stages,vec![("publication",None),("resolve",None),("applied",None)]);
    assert_actual_selection(&f,fence);f.retained(&owner,&operation,false);wire.close().await;
}
#[tokio::test]
#[ignore = "requires qualified protected Linux socket/test scratch"]
async fn real_initial_startup_precommit_failure_and_same_authority_forward_reconnect() {
    for (suffix,fault,expected) in [("startup-stale",StartupFault::RevisionChangesBeforeResolve,Some("stale_policy")),
        ("startup-lost",StartupFault::LoseResolvedReply,None)] {
        let (mut f,owner,operation,fence,key)=wall_clock_migration_fixture().await;
        let before=f.online.b.store().snapshot().unwrap();let old_ack=f.online.f.c.store.state.hosts["host-a"].applied_revision;
        let mut wire=StartupWire::listen(&f,suffix,&key);
        let (result,stages)=startup_exchange(&mut f,&mut wire,fault).await;
        let error=result.unwrap_err();assert!(["protocol","disconnected"].contains(&error.as_str()),"{error}");
        assert_eq!(stages,vec![("publication",None),("resolve",expected)]);
        assert_eq!(f.online.b.store().snapshot().unwrap(),before);assert_eq!(f.online.f.c.store.state.hosts["host-a"].applied_revision,old_ack);
        assert_eq!(f.online.f.c.store.state.session_continuity_revision,Some(fence));f.retained(&owner,&operation,false);wire.close().await;
        let mut resumed=StartupWire::listen(&f,"startup-forward-reconnect",&key);
        let (result,stages)=startup_exchange(&mut f,&mut resumed,StartupFault::None).await;
        result.unwrap();assert_eq!(stages.last(),Some(&("applied",None)));
        assert_actual_selection(&f,fence);f.retained(&owner,&operation,false);resumed.close().await;
    }
}

// Actual production Endpoint owner scheduling, not only session::serve.
struct EndpointFixture { endpoint: Endpoint, cfg: Value, root: PathBuf }
impl EndpointFixture {
    fn new(f: &Coexistence, suffix: &str, key: &[u8]) -> Self {
        let root=f.online.f.root.join(suffix);fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
        let write=|name:&str,raw:&[u8]| {let p=root.join(name);fs::write(&p,raw).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();p.to_str().unwrap().to_owned()};
        let c=&f.certificates;let server_credentials=c.server_credentials();let host_credentials=c.host_credentials();
        let roots=write("ca.der",c.ca.as_ref());
        let authority=json!({"socket":root.join("channel.sock"),"host":"host-a","channel_fingerprint":hash(c.host.as_ref()),
            "certificate_chain":[write("server.der",c.server.as_ref())],"private_key":write("server.key",server_credentials.key.secret_der()),"roots":[roots]});
        let path=write("authority-channel.json",&serde_json::to_vec(&authority).unwrap());
        let cfg=json!({"idle_protocol":"climax.online-idle/2","continuity_protocol":"climax.online-continuity/3","required_continuity_version":3,
            "authority_server_name":c.authority_server_name().as_str(),"clock_uncertainty_ms":0,"signing_key":write("host-evidence.pk8",key),
            "channel":{"socket":authority["socket"],"certificate_chain":[write("host.der",c.host.as_ref())],
                "private_key":write("host.key",host_credentials.key.secret_der()),"roots":[roots],"fingerprint":hash(c.server.as_ref())}});
        Self {endpoint:Endpoint::open(&path).unwrap(),cfg,root}
    }
    async fn close(mut self) {self.endpoint.stop().await;drop(self.endpoint);fs::remove_dir_all(self.root).unwrap();}
}
async fn run_endpoint(f:&mut Coexistence,wire:&mut EndpointFixture,stale:bool) -> std::result::Result<(),String> {
    let Online {f:owner,b,..}=&mut f.online;
    let endpoint=&mut wire.endpoint;
    let owner_loop=async {
        loop {
            let event=endpoint.next().await.unwrap();
            let applied=matches!(&event,Event::Request(request) if matches!(&request.operation,Operation::Applied(_)));
            if stale && matches!(&event,Event::Request(request) if matches!(&request.operation,Operation::Resolve(_))) {
                owner.act_at(Mutation::CreatePrincipal {kind:PrincipalKind::Human,display_name:"Concurrent endpoint fixture principal".into()},wall_time()).unwrap();
            }
            endpoint.apply(&mut owner.c,event);
            if endpoint.last_diagnostic.is_some() || applied {break;}
        }
    };
    let refresh=climax_broker::production::integration_startup_refresh(b,&wire.cfg);
    let (result,())=tokio::time::timeout(Duration::from_secs(15),async {tokio::join!(refresh,owner_loop)}).await.unwrap();
    result.map(|_|())
}
#[tokio::test]
#[ignore = "requires qualified protected Linux socket/test scratch"]
async fn real_endpoint_resolve_failure_is_observed_and_original_forward_reconnect_succeeds() {
    let (mut f,owner,operation,fence,key)=wall_clock_migration_fixture().await;
    let before=f.online.b.store().snapshot().unwrap();let old_ack=f.online.f.c.store.state.hosts["host-a"].applied_revision;
    let mut wire=EndpointFixture::new(&f,"actual-endpoint",&key);
    let error=run_endpoint(&mut f,&mut wire,true).await.unwrap_err();
    assert!(["protocol","disconnected"].contains(&error.as_str()));
    assert_eq!(wire.endpoint.last_diagnostic,Some(diagnostic::Diagnostic {
        stage:"resolve",error:"stale_policy",owner_dispatch_reached:true }));
    assert_eq!(f.online.b.store().snapshot().unwrap(),before);
    assert_eq!(f.online.f.c.store.state.hosts["host-a"].applied_revision,old_ack);
    assert_eq!(f.online.f.c.store.state.session_continuity_revision,Some(fence));
    f.retained(&owner,&operation,false);
    // Same Endpoint/listener/config, native Authority adoption and retained owner.
    // Only the test observation is cleared; no native effect or request is replayed.
    wire.endpoint.last_diagnostic=None;
    run_endpoint(&mut f,&mut wire,false).await.unwrap();
    assert!(wire.endpoint.last_diagnostic.is_none());
    assert_actual_selection(&f,fence);f.retained(&owner,&operation,false);wire.close().await;
}
#[tokio::test]
#[ignore = "requires qualified protected Linux socket/test scratch"]
async fn real_endpoint_peer_termination_before_dispatch_has_false_owner_flag() {
    let (f,_,_,_,key)=wall_clock_migration_fixture().await;
    let mut wire=EndpointFixture::new(&f,"endpoint-before-dispatch",&key);
    let before=f.online.f.c.floor();
    let peer=UnixStream::connect(wire.cfg["channel"]["socket"].as_str().unwrap()).unwrap();drop(peer);
    assert!(matches!(wire.endpoint.next().await.unwrap(),Event::Transport));
    assert!(matches!(tokio::time::timeout(Duration::from_secs(10),wire.endpoint.next()).await.unwrap().unwrap(),Event::Transport));
    let diagnostic=wire.endpoint.last_diagnostic.unwrap();assert_eq!(diagnostic.stage,"handshake");
    assert!(!diagnostic.owner_dispatch_reached);assert_eq!(f.online.f.c.floor(),before);
    wire.close().await;
}
