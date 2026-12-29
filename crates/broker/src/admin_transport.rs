//! Private inherited-FD transport for the explicitly selected root helper.
//! No listener, shell, policy-path argument, executable fallback or grant issuer.
use climax_contracts::canonical::{canonical, committed, raw_digest};
use climax_helper::{admin::{Installation, launcher}, execution_store::{self, Pinned}};
use climax_ipc::{self as ipc, Result, err, keys, need};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::Read,
    os::{fd::AsRawFd, unix::{fs::MetadataExt, net::UnixStream as StdStream}},
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::UnixStream, process::Child};

pub type PolicySource = Arc<dyn Fn() -> Result<Value> + Send + Sync>;

/// One broker-owned administrative admission gate and handle ledger. A session
/// disappearing from `Client::active` is not proof that its child/thread exited.
#[derive(Clone, Default)]
pub(crate) struct Lifecycle(Arc<Mutex<LifecycleState>>);
#[derive(Default)]
struct LifecycleState { fenced:bool, failed:bool, live:usize, retained:Vec<Resources> }
struct Worker { thread:Option<std::thread::JoinHandle<()>>, exited:mpsc::Receiver<()>, failed:bool }
struct Resources { child:Child, policy_interrupt:StdStream, worker:Option<Worker> }
struct Custody { lifecycle:Lifecycle, resources:Option<Resources> }
impl Worker {
    fn joined(&mut self)->Result<bool> {
        // Consuming a JoinHandle does not erase its failed terminal result.
        // Session error recovery can call this again before Lifecycle::reap.
        need(!self.failed,"admin_policy_worker_failed")?;
        let Some(thread)=self.thread.as_ref() else{return Ok(true);};
        if !thread.is_finished(){return Ok(false);}
        let acknowledged=self.exited.try_recv().is_ok();
        let joined=self.thread.take().ok_or("admin_worker_missing")?.join().is_ok();
        self.failed=!(acknowledged && joined);
        need(!self.failed,"admin_policy_worker_failed")?;Ok(true)
    }
}
impl Resources {
    /// Non-cancelling cleanup: do not close the policy/control lane of a live
    /// helper. Only an already exited exact child permits worker shutdown.
    fn closed(&mut self)->Result<bool> {
        if self.child.try_wait().map_err(err)?.is_none(){return Ok(false);}
        let _=self.policy_interrupt.shutdown(std::net::Shutdown::Both);
        self.worker.as_mut().map_or(Ok(true),Worker::joined)
    }
}
impl Lifecycle {
    fn reap(state:&mut LifecycleState)->Result<()> {
        let mut index=0;
        while index<state.retained.len() {
            match state.retained[index].closed() {
                Ok(true)=>{state.retained.remove(index);},
                Ok(false)=>index+=1,
                Err(error)=>{state.failed=true;return Err(error);},
            }
        }
        need(!state.failed,"admin_policy_worker_failed")
    }
    fn register(&self)->Result<Custody> {
        let mut state=self.0.lock().map_err(|_|"admin_lifecycle_poisoned")?;
        Self::reap(&mut state)?;
        need(!state.fenced && state.retained.is_empty(),"admin_lifecycle_unavailable")?;
        state.live+=1;Ok(Custody{lifecycle:self.clone(),resources:None})
    }
    fn policy(&self,source:&PolicySource)->Result<Value> {
        let admitted=||->Result<()> {
            let state=self.0.lock().map_err(|_|"admin_lifecycle_poisoned")?;
            need(!state.fenced && !state.failed,"admin_policy_fenced")
        };
        admitted()?;let value=source()?;admitted()?;Ok(value)
    }
    pub(crate) fn fence(&self)->Result<()> {
        self.0.lock().map_err(|_|"admin_lifecycle_poisoned")?.fenced=true;Ok(())
    }
    pub(crate) fn release(&self)->Result<()> {
        let mut state=self.0.lock().map_err(|_|"admin_lifecycle_poisoned")?;
        Self::reap(&mut state)?;state.fenced=false;Ok(())
    }
    pub(crate) fn quiescent(&self)->Result<bool> {
        let mut state=self.0.lock().map_err(|_|"admin_lifecycle_poisoned")?;
        Self::reap(&mut state)?;Ok(state.live==0 && state.retained.is_empty())
    }
    pub(crate) fn stop_after_fence(&self)->Result<()> {
        let mut state=self.0.lock().map_err(|_|"admin_lifecycle_poisoned")?;
        need(state.fenced,"admin_policy_not_fenced")?;
        Self::reap(&mut state)?;
        need(state.live==0 && state.retained.is_empty(),"admin_policy_worker_busy")
    }
}
impl Drop for Custody {
    fn drop(&mut self) {
        // Preserve all handles across setup/receive/reap errors. No detached
        // worker can disappear from the safe-stop predicate through Drop.
        let mut state=self.lifecycle.0.lock().unwrap_or_else(|p|p.into_inner());
        state.live=state.live.saturating_sub(1);
        if let Some(resources)=self.resources.take(){state.retained.push(resources);}
    }
}

#[derive(Clone)]
pub struct Deployment { policy: Value, digest: String }
impl Deployment {
    /// Absence is the only default. An explicit malformed/changed selection does
    /// not fall back to ordinary execution under the requested root identity.
    pub fn configured(selection: Option<&Value>, enrollment: &Value, runtime: &Value) -> Result<Option<Self>> {
        let result=Self::selected_metadata(selection,enrollment,runtime)?;
        if let Some(selected)=&result {selected.check()?;}
        Ok(result)
    }
    /// Metadata admission for the already authenticated HostLocalAdmin entrance.
    /// This can register a maximum; it cannot create an execution client, permit,
    /// grant or helper start. Runtime selection still checks the exact broker image.
    pub(crate) fn configured_for_registration(selection: Option<&Value>, enrollment: &Value, runtime: &Value) -> Result<Option<Self>> {
        let result=Self::selected_metadata(selection,enrollment,runtime)?;
        if let Some(selected)=&result {selected.check_metadata()?;}
        Ok(result)
    }
    fn selected_metadata(selection: Option<&Value>, enrollment: &Value, runtime: &Value) -> Result<Option<Self>> {
        let Some(selection) = selection else { return Ok(None); };
        keys(selection, &["schema", "policy_sha256"])?;
        need(selection["schema"] == "climax.administrative-selection/1", "admin_selection")?;
        let expected = selection["policy_sha256"].as_str().ok_or("admin_selection")?;
        climax_contracts::schema::validate(&selection["policy_sha256"], "digest")?;
        let value = Self::read_policy(expected)?;
        let installation = Installation::decode(&canonical(&value["installation"])?) .map_err(err)?;
        let i = installation.value();
        need(i["broker"] == enrollment["components"]["broker"]
            && i["identity"]["host_ref"] == enrollment["identity"]["host_ref"]
            && i["identity"]["host_generation"] == enrollment["identity"]["host_generation"]
            && value["release"]["sha256"] == runtime["release"], "admin_deployment_binding")?;
        Ok(Some(Self { policy:value, digest:expected.into() }))
    }
    fn read_policy(expected: &str) -> Result<Value> {
        let mut file = climax_helper::workload::protected_path(Path::new(launcher::POLICY), 0, false, false).map_err(err)?;
        let m = file.metadata().map_err(err)?;
        need(m.mode() & 0o7777 == 0o640, "admin_policy_custody")?;
        let mut raw = Vec::new(); file.by_ref().take(1_048_577).read_to_end(&mut raw).map_err(err)?;
        need(raw.len() <= 1_048_576 && raw_digest(&raw) == expected, "admin_policy_changed")?;
        let value = committed(&raw)?;
        launcher::validate_policy(&value).map_err(err)?;
        need(value["broker_peer"]["gid"] == m.gid(), "admin_policy_custody")?;
        Ok(value)
    }
    pub fn check(&self) -> Result<()> {
        self.check_metadata()?;
        let peer = &self.policy["broker_peer"];
        need(peer["uid"] == rustix::process::geteuid().as_raw()
            && peer["gid"] == rustix::process::getegid().as_raw(), "admin_broker_peer")?;
        let image = std::fs::read("/proc/self/exe").map_err(err)?;
        need(raw_digest(&image) == peer["image_sha256"], "admin_broker_image")?;
        Ok(())
    }
    fn check_metadata(&self)->Result<()> {
        need(Self::read_policy(&self.digest)? == self.policy, "admin_policy_changed")?;
        let mut launcher_file = climax_helper::workload::protected_path(Path::new(launcher::LAUNCHER),0,false,false).map_err(err)?;
        need(launcher_file.metadata().map_err(err)?.mode() & 0o7777 == 0o4755, "admin_launcher_custody")?;
        let mut bytes = Vec::new(); launcher_file.by_ref().take(134_217_729).read_to_end(&mut bytes).map_err(err)?;
        need(bytes.len() <= 134_217_728 && raw_digest(&bytes) == self.policy["launcher_sha256"], "admin_launcher_image")?;
        Ok(())
    }
    pub(crate) fn admit_profile(&self,profile:&Value)->Result<()> {
        self.check_metadata()?;
        self.profile_bounds(profile)
    }
    fn profile_bounds(&self,profile:&Value)->Result<()> {
        keys(profile,&["identity","ceiling","workspace_ceiling","run_as_ceiling"])?;
        need(self.matches(&profile["identity"]),"admin_profile_identity")?;
        for field in ["ceiling","workspace_ceiling","run_as_ceiling"] {
            climax_contracts::authorization::within(&profile[field],&self.policy["installation"]["ceiling"])?;
        }
        Ok(())
    }
    pub fn policy(&self) -> &Value { &self.policy }
    pub fn enabled(&self) -> bool { self.policy["enabled"] == true && self.policy["installation"]["enabled"] == true }
    pub fn matches(&self, identity: &Value) -> bool {
        let i=&self.policy["installation"];
        identity["workspace"].is_null()
            && ["host_ref","host_generation","run_as","profile"].iter().all(|k| identity[*k] == i["identity"][*k])
            && identity["broker"]["ref"] == i["broker"]["ref"]
            && identity["broker"]["generation"] == i["broker"]["generation"]
    }
    pub(crate) fn owns_physical_plan(&self, plan: &Value) -> bool {
        plan["bounds"]["native_privilege"] == "host_root" && self.matches(&plan["identity"])
            && crate::admin::same_physical_owner(&plan["components"]["helper"], &self.policy["installation"]["helper"])
    }
    pub fn enrollment(&self, ordinary: &Value, identity: &Value) -> Result<Value> {
        self.check()?; need(self.enabled() && self.matches(identity), "admin_disabled")?;
        let mut e=ordinary.clone();
        e["identity"]=identity.clone();
        e["components"]["helper"]=self.policy["installation"]["helper"].clone();
        e["executables"]=self.policy["executables"].clone();
        e["execution_store"]=self.policy["execution_store"].clone();
        e["administrative_cwd"]=self.policy["installation"]["target"]["cwd"].clone();
        e.as_object_mut().ok_or("admin_enrollment")?.remove("workload");
        Ok(e)
    }
    fn materials(&self, plan: &Value) -> Result<Vec<Pinned>> {
        need(self.enabled() && self.matches(&plan["identity"]), "admin_disabled")?;
        let mut output=Vec::new();
        for (index, command) in plan["invocation"]["commands"].as_array().ok_or("schema_invalid")?.iter().enumerate() {
            let row=self.policy["executables"].as_array().ok_or("admin_catalog")?.iter()
                .find(|r|r["path"] == command["executable"] && r["sha256"] == command["executable_digest"])
                .ok_or("admin_material_not_installed")?;
            let path=Path::new(row["path"].as_str().ok_or("admin_catalog")?);
            let file=climax_helper::workload::protected_path(path,rustix::process::geteuid().as_raw(),false,false).map_err(err)?;
            let mut bytes=Vec::new(); file.take(67_108_865).read_to_end(&mut bytes).map_err(err)?;
            need(bytes.len()<=67_108_864 && raw_digest(&bytes) == row["sha256"], "admin_material_changed")?;
            output.push(execution_store::resolve(&self.policy["execution_store"],command,
                &plan["material_inputs"][index],index,&bytes).map_err(err)?);
        }
        Ok(output)
    }
}

pub struct Session {
    stream: UnixStream,
    custody: Custody,
    _materials: Vec<Pinned>,
    replies: Replies,
}
/// Bounded authenticated reply framing is independent of process lifetime. A
/// partial final frame is never promoted to completion or reused as evidence.
struct Replies {
    expected: Value,
    bytes: Vec<u8>,
    latest: Option<Value>,
    complete: bool,
}
fn own_peer() -> Result<ipc::Peer> {
    let pid=std::process::id();
    let stat=std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(err)?;
    let ticks=stat.rsplit_once(')').ok_or("admin_peer")?.1.split_whitespace().nth(19)
        .ok_or("admin_peer")?.parse::<u64>().map_err(err)?;
    ipc::Peer::pin(&json!({"pid":pid,"uid":rustix::process::geteuid().as_raw(),
        "gid":rustix::process::getegid().as_raw(),"start_ticks":ticks}))
}
impl Session {
    pub(crate) async fn spawn(deployment: &Deployment, mut envelope: Value, plan: &Value, policy: PolicySource,
        lifecycle:Lifecycle) -> Result<Self> {
        deployment.check()?;
        let execute=["prepare","reserve","start"].contains(&envelope["action"].as_str().unwrap_or(""));
        let materials=if execute {deployment.materials(plan)?} else {vec![]};
        let mut handles=Vec::new(); let mut roles=Vec::new();
        {
            // Controls retain the exact sealed script handles too: a fresh
            // durable fence verifies the same authorization even without images.
            for command in plan["invocation"]["commands"].as_array().ok_or("schema_invalid")? {
                if command["kind"] == "script" {
                    roles.push(command["script_handle_role"].clone());
                    handles.push(climax_helper::protected::sealed(&climax_contracts::canonical::unhex(
                        command["content_hex"].as_str().ok_or("schema_invalid")?)?).map_err(err)?);
                }
            }
            need(plan["invocation"]["stdin"]["kind"] == "none", "admin_stdin_not_supported")?;
        }
        envelope["observations"]=json!(materials.iter().map(|p|&p.evidence).collect::<Vec<_>>());
        envelope["handle_roles"]=json!(roles);
        let request=climax_helper::protected::sealed(&canonical(&envelope)?).map_err(err)?;
        let (stream, child_stream)=StdStream::pair().map_err(err)?;
        let (mut policy_stream, child_policy)=StdStream::pair().map_err(err)?;
        let policy_interrupt=policy_stream.try_clone().map_err(err)?;
        let peer=own_peer()?;
        let mut fds=vec![child_stream.as_raw_fd(),request.as_raw_fd(),child_policy.as_raw_fd()];
        fds.extend(materials.iter().map(|p|p.executable.as_raw_fd()));
        fds.extend(handles.iter().map(AsRawFd::as_raw_fd));
        need(fds.iter().all(|fd|*fd>=3) && fds.iter().copied().collect::<BTreeSet<_>>().len()==fds.len(), "admin_fd_alias")?;
        let mut command=tokio::process::Command::new(launcher::LAUNCHER);
        command.args(fds.iter().map(ToString::to_string)).env_clear()
            // The helper emits one closed diagnostic, never workload output. Keep
            // it in the host's existing private child-error stream.
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::inherit()).kill_on_drop(false);
        launcher::inherit_broker_fds(command.as_std_mut(),fds).map_err(err)?;
        // Finish every fallible transport preparation before a child exists.
        stream.set_nonblocking(true).map_err(err)?;
        let stream=UnixStream::from_std(stream).map_err(err)?;
        let expected=json!({"action":envelope["action"],"request_id":envelope["request_id"],
            "owner":plan["owner"],"plan_digest":climax_contracts::native::digest_v2("plan",plan)?});
        let mut custody=lifecycle.register()?;
        let child=command.spawn().map_err(err)?;
        custody.resources=Some(Resources{child,policy_interrupt,worker:None});
        // From this point every failure retains exact child custody in the
        // ledger. Closing inherited peers may cancel a failed start, but never
        // occurs from the non-cancelling safe-stop methods.
        drop(child_stream);drop(child_policy);drop(request);drop(handles);
        let (acknowledge,exited)=mpsc::sync_channel(1);
        let worker=std::thread::Builder::new().name("admin-policy-reader".into()).spawn(move || {
            while ipc::online::serve_policy_once_classified(&mut policy_stream,&peer,
                &||lifecycle.policy(&policy)).is_ok() {}
            // The last worker action acknowledges that no further policy reply
            // can be served. Joining additionally proves normal thread exit.
            let _=acknowledge.send(());
        }).map_err(err)?;
        custody.resources.as_mut().ok_or("admin_child_missing")?.worker=Some(Worker{thread:Some(worker),exited,failed:false});
        let mut session=Self {stream,custody,_materials:materials,
            replies:Replies {expected,bytes:vec![],latest:None,complete:false}};
        if let Err(error)=session.next(Duration::from_secs(10)).await {
            // The helper may already have consumed before its first reply was
            // lost. Close/reap this exact session; callers may only reconcile
            // its durable original owner, never retry the start.
            return Err(session.retire().await.err().unwrap_or(error));
        }
        if session.complete() && let Err(error)=session.reap().await {
            return Err(session.retire().await.err().unwrap_or(error));
        }
        Ok(session)
    }
    async fn next(&mut self,wait:Duration)->Result<()> {
        receive(&self.stream,&mut self.replies,wait).await
    }
    pub fn latest(&self)->Result<&Value>{self.replies.latest.as_ref().ok_or("admin_response_missing".into())}
    pub fn complete(&self)->bool{self.replies.complete}
    async fn reap(&mut self)->Result<()> {
        let Some(resources)=self.custody.resources.as_mut() else{return Ok(());};
        // A complete frame is observation, not exit. First positively reap the
        // exact child, then close/acknowledge/join its policy worker.
        let status=tokio::time::timeout(Duration::from_secs(3),resources.child.wait()).await
            .map_err(|_|"admin_owner_exit_timeout")?.map_err(err)?;
        need(status.success(),"admin_owner_exit")?;
        self.close_exited_worker().await
    }
    async fn close_exited_worker(&mut self)->Result<()> {
        tokio::time::timeout(Duration::from_secs(3),async {
            loop {
                let Some(resources)=self.custody.resources.as_mut() else{return Ok(());};
                if resources.closed()? {self.custody.resources=None;return Ok(());}
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }).await.map_err(|_|"admin_policy_worker_timeout")?
    }
    /// Error recovery may explicitly retire a broken owned channel. Safe update
    /// never calls this: it would request cancellation of a live helper.
    pub async fn retire(mut self)->Result<()> {
        let _=self.stream.shutdown().await;
        if let Some(resources)=self.custody.resources.as_mut() {
            let _=resources.policy_interrupt.shutdown(std::net::Shutdown::Both);
            tokio::time::timeout(Duration::from_secs(10),resources.child.wait()).await
                .map_err(|_|"admin_owner_exit_timeout")?.map_err(err)?;
        }
        self.close_exited_worker().await
    }
    fn drain_available(&mut self)->Result<()> {
        drain_available(&self.stream,&mut self.replies)
    }
    /// No command or outstanding reply is created. Keep complete and partial
    /// unsolicited frames in this exact session until normal owner processing.
    pub(crate) fn retention_ready(&mut self)->Result<bool> {
        self.drain_available()?;
        Ok(self.complete())
    }
    pub async fn control(&mut self,action:&str)->Result<Value>{
        self.drain_available()?;
        if !self.complete() {
            let command=match action {"status"=>b'S',"collect"=>b'C',"cancel"=>b'T',_=>return Err("unsupported_action".into())};
            tokio::time::timeout(Duration::from_secs(3),self.stream.writable()).await
                .map_err(|_|"admin_response_timeout")?.map_err(err)?;
            need(self.stream.try_write(&[command]).map_err(err)?==1,"admin_owner_channel_lost")?;
            loop {
                self.next(Duration::from_secs(3)).await?;
                if self.complete() || self.latest()?["stage"]=="snapshot" {break;}
            }
        }
        if self.complete() {self.reap().await?;}
        Ok(self.latest()?.clone())
    }
}
impl Replies {
    fn accept(&mut self,value: Value) -> Result<()> {
        need(!self.complete,"admin_reply_after_complete")?;
        keys(&value,&["schema","stage","action","request_id","evidence"])?;
        need(value["schema"]=="climax.admin-result/1"
            && ["admitted","running","snapshot","complete","prepared","absent"].contains(&value["stage"].as_str().unwrap_or(""))
            && ["action","request_id"].iter().all(|k|value[*k]==self.expected[*k]), "admin_reply_binding")?;
        let action=self.expected["action"].as_str().ok_or("admin_reply_binding")?;
        need(match action {
            "prepare"=>value["stage"]=="prepared",
            "reserve"=>value["stage"]=="snapshot",
            "status_prestart"=>["snapshot","absent"].contains(&value["stage"].as_str().unwrap_or("")),
            "start"=>["admitted","running","snapshot","complete"].contains(&value["stage"].as_str().unwrap_or("")),
            "status"|"collect"|"cancel"|"fence_prestart"|"retire_result"|"inspect_result"|"read_result"=>value["stage"]=="snapshot",
            _=>false,
        },"admin_reply_binding")?;
        if !value["evidence"].is_null() {
            need(["owner","plan_digest"].iter().all(|k|value["evidence"][*k]==self.expected[*k]), "admin_reply_binding")?;
        } else {need(value["stage"]=="prepared" || (action=="status_prestart" && value["stage"]=="absent"), "admin_reply_missing_evidence")?;}
        need(value["stage"]!="absent" || value["evidence"].is_null(),"admin_reply_binding")?;
        if let Some(prior)=&self.latest {
            let before=prior["evidence"]["floor"]["sequence"].as_u64().ok_or("admin_floor")?;
            let after=value["evidence"]["floor"]["sequence"].as_u64().ok_or("admin_floor")?;
            need(after>=before && (after!=before || value["evidence"]["floor"]==prior["evidence"]["floor"]), "stale_receipt_store")?;
        }
        self.complete=value["stage"]=="complete" || value["stage"]=="prepared" || self.expected["action"]!="start";
        self.latest=Some(value);Ok(())
    }
    fn decode_pending(&mut self) -> Result<bool> {
        if self.bytes.len()<4 {return Ok(false);}
        let size=u32::from_be_bytes(self.bytes[..4].try_into().map_err(err)?) as usize;
        need(size>0&&size<=1_048_576,"admin_frame")?;
        if self.bytes.len()<size+4{return Ok(false);}
        let value=committed(&self.bytes[4..size+4])?;
        self.bytes.drain(..size+4);self.accept(value)?;Ok(true)
    }
    fn extend(&mut self,bytes:&[u8])->Result<()> {
        self.bytes.extend_from_slice(bytes);
        need(self.bytes.len()<=1_048_580,"admin_frame")
    }
    fn eof(&self)->Result<()> {
        need(self.bytes.is_empty(),"admin_owner_partial_frame")?;
        need(self.complete,"admin_owner_channel_lost")
    }
}
async fn receive(stream:&UnixStream,replies:&mut Replies,wait:Duration)->Result<()> {
    tokio::time::timeout(wait,async {
        loop {
            if replies.decode_pending()? {return Ok(());}
            stream.readable().await.map_err(err)?;
            let mut data=[0u8;8192];
            match stream.try_read(&mut data) {
                Ok(0)=>return replies.eof(),
                Ok(n)=>replies.extend(&data[..n])?,
                Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>{},
                Err(e)=>return Err(err(e)),
            }
        }
    }).await.map_err(|_|"admin_response_timeout")?
}
fn drain_available(stream:&UnixStream,replies:&mut Replies)->Result<()> {
    loop {
        while replies.decode_pending()? {}
        let mut data=[0u8;8192];
        match stream.try_read(&mut data) {
            Ok(0)=>return replies.eof(),
            Ok(n)=>replies.extend(&data[..n])?,
            Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>return Ok(()),
            Err(e)=>return Err(err(e)),
        }
    }
}

// Session has no best-effort Drop that could detach a worker. Custody transfers
// any unacknowledged child/worker handles into its broker-owned lifecycle ledger.

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn administrative_policy_fence_rechecks_after_a_blocked_snapshot_read() {
        let lifecycle=Lifecycle::default();
        let (entered,received)=mpsc::sync_channel(1);
        let (resume,blocked)=mpsc::sync_channel(1);
        let blocked=Mutex::new(blocked);
        let source:PolicySource=Arc::new(move || {
            entered.send(()).map_err(err)?;
            blocked.lock().map_err(|_|"test_source_poisoned")?.recv().map_err(err)?;
            Ok(json!({"selected":"must-not-escape-after-fence"}))
        });
        let running=lifecycle.clone();let worker=std::thread::spawn(move ||running.policy(&source));
        received.recv_timeout(Duration::from_secs(2)).unwrap();
        lifecycle.fence().unwrap();resume.send(()).unwrap();
        assert_eq!(worker.join().unwrap().unwrap_err(),"admin_policy_fenced");
        assert!(lifecycle.register().is_err());
        lifecycle.release().unwrap();drop(lifecycle.register().unwrap());
        assert!(lifecycle.quiescent().unwrap());
    }
    #[test]
    fn administrative_worker_exit_requires_acknowledgement_and_join() {
        for acknowledged in [false,true] {
            let (sender,exited)=mpsc::sync_channel(1);
            let thread=std::thread::spawn(move || {if acknowledged {sender.send(()).unwrap();}});
            while !thread.is_finished(){std::thread::yield_now();}
            let mut worker=Worker{thread:Some(thread),exited,failed:false};
            assert_eq!(worker.joined().is_ok(),acknowledged);
            assert!(worker.thread.is_none());
            assert_eq!(worker.joined().is_ok(),acknowledged); // Failure is sticky.
        }
    }
    #[test]
    fn administrative_inflight_setup_is_counted_without_a_child() {
        let lifecycle=Lifecycle::default();let custody=lifecycle.register().unwrap();
        lifecycle.fence().unwrap();assert!(!lifecycle.quiescent().unwrap());
        assert_eq!(lifecycle.stop_after_fence().unwrap_err(),"admin_policy_worker_busy");
        drop(custody);assert!(lifecycle.quiescent().unwrap());lifecycle.stop_after_fence().unwrap();
    }
    #[tokio::test(flavor="current_thread")]
    async fn administrative_safe_stop_preserves_live_child_and_joins_retained_worker() {
        use std::io::Write;
        let lifecycle=Lifecycle::default();let mut custody=lifecycle.register().unwrap();
        // Only an unprivileged test-owned process, not the installed launcher.
        // Its open stdin makes the live-child assertion deterministic.
        let mut child=tokio::process::Command::new("/bin/cat").stdin(Stdio::piped())
            .stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
        let input=child.stdin.take().unwrap();
        let (mut stream,mut peer)=StdStream::pair().unwrap();
        let policy_interrupt=stream.try_clone().unwrap();
        let (acknowledge,exited)=mpsc::sync_channel(1);
        let worker=std::thread::spawn(move || {
            let mut byte=[0];while stream.read(&mut byte).unwrap()>0 {}
            acknowledge.send(()).unwrap();
        });
        custody.resources=Some(Resources{child,policy_interrupt,worker:Some(Worker{thread:Some(worker),exited,failed:false})});
        drop(custody);lifecycle.fence().unwrap();
        assert!(!lifecycle.quiescent().unwrap());
        assert_eq!(lifecycle.stop_after_fence().unwrap_err(),"admin_policy_worker_busy");
        // A safe-stop probe did not shut down the live helper's policy socket.
        peer.write_all(b"x").unwrap();assert!(lifecycle.register().is_err());
        drop(input); // Test explicitly releases its own child's stdin; not cancellation.
        tokio::time::timeout(Duration::from_secs(2),async {
            while !lifecycle.quiescent().unwrap(){tokio::time::sleep(Duration::from_millis(1)).await;}
        }).await.unwrap();
        lifecycle.stop_after_fence().unwrap();
        let state=lifecycle.0.lock().unwrap();assert_eq!(state.live,0);assert!(state.retained.is_empty());
    }
    #[test]
    fn administrative_fence_busy_thaw_and_committed_stop_preserve_admission_rules() {
        let lifecycle=Lifecycle::default();let mut fence=ipc::safe_update::Fence::default();
        let source:PolicySource=Arc::new(||Ok(json!({"policy":"selected"})));
        let request=|action:&str|canonical(&json!({"schema":ipc::safe_update::CONTROL,
            "action":action,"token":"a".repeat(64)})).unwrap();
        let custody=lifecycle.register().unwrap();
        assert_eq!(fence.request("broker",&request("fence"),lifecycle.quiescent().unwrap()).unwrap()["status"],"busy");
        assert!(fence.require_admission().is_ok());assert!(lifecycle.policy(&source).is_ok());
        drop(custody);
        assert_eq!(fence.request("broker",&request("fence"),lifecycle.quiescent().unwrap()).unwrap()["status"],"fenced");
        lifecycle.fence().unwrap();assert!(lifecycle.policy(&source).is_err());
        // A lost acknowledgement before stop uses the existing safe thaw.
        fence.abandon_uncommitted();assert!(fence.require_admission().is_ok());
        lifecycle.release().unwrap();assert!(lifecycle.policy(&source).is_ok());
        fence.request("broker",&request("fence"),true).unwrap();lifecycle.fence().unwrap();
        assert_eq!(fence.request("broker",&request("stop"),true).unwrap()["status"],"stopping");
        fence.abandon_uncommitted();assert!(fence.require_admission().is_err());
        assert!(lifecycle.policy(&source).is_err());lifecycle.stop_after_fence().unwrap();
    }
    #[tokio::test(flavor="current_thread")]
    async fn administrative_failed_worker_remains_unavailable_after_child_reap() {
        let lifecycle=Lifecycle::default();let mut custody=lifecycle.register().unwrap();
        let child=tokio::process::Command::new("/bin/cat").stdin(Stdio::null())
            .stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
        let (policy_interrupt,_peer)=StdStream::pair().unwrap();
        let (acknowledge,exited)=mpsc::sync_channel(1);
        let thread=std::thread::spawn(move ||drop(acknowledge)); // No positive acknowledgement.
        custody.resources=Some(Resources{child,policy_interrupt,worker:Some(Worker{thread:Some(thread),exited,failed:false})});
        drop(custody);lifecycle.fence().unwrap();
        let error=tokio::time::timeout(Duration::from_secs(2),async {
            loop {
                match lifecycle.quiescent(){Err(error)=>break error,Ok(false)=>{},Ok(true)=>panic!("unacknowledged worker accepted")}
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }).await.unwrap();
        assert_eq!(error,"admin_policy_worker_failed");
        assert!(lifecycle.release().is_err());assert!(lifecycle.register().is_err());
        assert!(lifecycle.stop_after_fence().is_err());
    }
    #[tokio::test(flavor="current_thread")]
    async fn administrative_session_cleanup_failure_survives_retire_and_safe_stop() {
        for panicked in [false,true] {
            let lifecycle=Lifecycle::default();let mut custody=lifecycle.register().unwrap();
            let child=tokio::process::Command::new("/bin/cat").stdin(Stdio::null())
                .stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
            let (policy_interrupt,_policy_peer)=StdStream::pair().unwrap();
            let (acknowledge,exited)=mpsc::sync_channel(1);
            let thread=std::thread::spawn(move || {
                if panicked {acknowledge.send(()).unwrap();panic!("test worker failed after ack");}
                drop(acknowledge);
            });
            custody.resources=Some(Resources{child,policy_interrupt,
                worker:Some(Worker{thread:Some(thread),exited,failed:false})});
            let (stream,_peer)=socket();
            let mut session=Session{stream,custody,_materials:vec![],replies:replies("status")};
            // First failure is deliberately outside Lifecycle::reap. Retire
            // must not turn a consumed failed JoinHandle into success.
            assert_eq!(session.reap().await.unwrap_err(),"admin_policy_worker_failed");
            assert_eq!(session.retire().await.unwrap_err(),"admin_policy_worker_failed");
            lifecycle.fence().unwrap();
            for _ in 0..2 {
                assert_eq!(lifecycle.quiescent().unwrap_err(),"admin_policy_worker_failed");
                assert!(lifecycle.stop_after_fence().is_err());assert!(lifecycle.release().is_err());
            }
        }
    }
    fn replies(action:&str)->Replies {
        Replies {expected:json!({"action":action,"request_id":"original-request",
            "owner":{"ref":"original-owner"},"plan_digest":"original-plan"}),
            bytes:vec![],latest:None,complete:false}
    }
    #[test]
    fn reservation_reply_is_one_complete_exact_request_snapshot() {
        // Transport binding only; the client separately validates the closed
        // reservation capability, status, plan/T0, attempt and nonce evidence.
        let mut value=reply("snapshot",1,0);value["action"]=json!("reserve");
        let mut received=replies("reserve");received.accept(value.clone()).unwrap();
        assert!(received.complete);assert!(received.accept(value.clone()).is_err());
        for (field,wrong) in [("action",json!("prepare")),("request_id",json!("foreign")),
            ("stage",json!("prepared")),("evidence",Value::Null)] {
            let mut changed=value.clone();changed[field]=wrong;
            assert!(replies("reserve").accept(changed).is_err(),"{field}");
        }
        let mut changed=value;changed["evidence"]["owner"]=json!({"ref":"foreign"});
        assert!(replies("reserve").accept(changed).is_err());
    }
    fn reply(stage:&str,sequence:u64,output:usize)->Value {
        // Framing/transport fixture only: physical evidence authentication is
        // independently enforced by the client before any broker settlement.
        json!({"schema":"climax.admin-result/1","action":"start","request_id":"original-request",
            "stage":stage,"evidence":{"owner":{"ref":"original-owner"},"plan_digest":"original-plan",
                "floor":{"sequence":sequence,"digest":format!("floor-{sequence}")},
                "stdout_hex":"61".repeat(output),"stderr_hex":"62".repeat(output),"terminal":false}})
    }
    fn framed(value:&Value)->Vec<u8> {
        let bytes=canonical(value).unwrap();
        let mut frame=u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
        frame.extend(bytes);frame
    }
    fn socket()->(UnixStream,StdStream) {
        let (stream,writer)=StdStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        (UnixStream::from_std(stream).unwrap(),writer)
    }
    #[tokio::test(flavor="current_thread")]
    async fn delayed_maximum_output_collection_preserves_final_frame_and_eof() {
        use std::io::Write;
        let (stream,mut writer)=socket();let mut replies=replies("start");
        let final_reply=reply("complete",3,climax_helper::admin::MAX_OUTPUT);
        let expected=final_reply.clone();
        let writer=std::thread::spawn(move || {
            writer.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            writer.write_all(&framed(&reply("admitted",1,0))).unwrap();
            writer.write_all(&framed(&reply("running",2,0))).unwrap();
            writer.write_all(&framed(&final_reply)).unwrap();
        });
        receive(&stream,&mut replies,Duration::from_secs(2)).await.unwrap();
        assert_eq!(replies.latest.as_ref().unwrap()["stage"],"admitted");
        tokio::time::sleep(Duration::from_millis(30)).await;
        while !replies.complete {receive(&stream,&mut replies,Duration::from_secs(2)).await.unwrap();}
        writer.join().unwrap();
        stream.readable().await.unwrap();drain_available(&stream,&mut replies).unwrap();
        assert_eq!(replies.latest,Some(expected));assert!(replies.bytes.is_empty());
    }
    #[tokio::test(flavor="current_thread")]
    async fn delayed_maximum_output_timeout_recovers_only_on_fresh_status_channel() {
        use std::io::Write;
        let (stream,mut writer)=socket();let mut replies=replies("start");
        // Constrain only this private fixture socket, not any installed helper.
        rustix::net::sockopt::set_socket_send_buffer_size(&writer,4096).unwrap();
        writer.set_write_timeout(Some(Duration::from_millis(20))).unwrap();
        writer.write_all(&framed(&reply("admitted",1,0))).unwrap();
        let final_reply=reply("complete",2,climax_helper::admin::MAX_OUTPUT);
        let bytes=framed(&final_reply);
        let (begun,waiting)=tokio::sync::oneshot::channel();
        let writer=std::thread::spawn(move || {
            begun.send(()).unwrap();writer.write_all(&bytes)
        });
        waiting.await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let error=writer.join().unwrap().unwrap_err();
        assert!(matches!(error.kind(),std::io::ErrorKind::WouldBlock|std::io::ErrorKind::TimedOut));
        receive(&stream,&mut replies,Duration::from_secs(2)).await.unwrap();
        assert_eq!(receive(&stream,&mut replies,Duration::from_secs(2)).await.unwrap_err(),"admin_owner_partial_frame");
        assert!(!replies.complete);assert_eq!(replies.latest.unwrap()["stage"],"admitted");
        drop(stream);
        // The new read-only response carries the exact same durable owner's
        // output. No bytes from the interrupted stream enter this decoder.
        let (stream,mut writer)=socket();let mut recovered=replies_for_status();
        let mut snapshot=final_reply;snapshot["action"]=json!("status");snapshot["stage"]=json!("snapshot");
        let expected=snapshot.clone();
        let writer=std::thread::spawn(move || {
            writer.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            writer.write_all(&framed(&snapshot)).unwrap();
        });
        receive(&stream,&mut recovered,Duration::from_secs(2)).await.unwrap();writer.join().unwrap();
        assert_eq!(recovered.latest,Some(expected));assert!(recovered.complete);
    }
    #[tokio::test(flavor="current_thread")]
    async fn interruptible_retention_keeps_active_monitor_and_partial_reply() {
        use std::io::{Read,Write};
        let (stream,mut writer)=socket();
        let lifecycle=Lifecycle::default();
        let mut session=Session{stream,custody:lifecycle.register().unwrap(),
            _materials:vec![],replies:replies("start")};
        writer.write_all(&framed(&reply("running",1,0))).unwrap();
        let complete=reply("complete",2,64);
        let raw=framed(&complete);
        writer.write_all(&raw[..9]).unwrap();
        session.stream.readable().await.unwrap();
        for _ in 0..3 {
            assert!(!session.retention_ready().unwrap());
            assert_eq!(session.latest().unwrap()["stage"],"running");
            assert_eq!(session.replies.bytes,raw[..9]);
            assert!(!lifecycle.quiescent().unwrap());
        }
        // A timeout or unrelated control must send neither a command nor EOF.
        writer.set_nonblocking(true).unwrap();
        assert_eq!(writer.read(&mut [0]).unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
        writer.write_all(&raw[9..]).unwrap();
        session.stream.readable().await.unwrap();
        assert!(session.retention_ready().unwrap());
        assert_eq!(session.latest().unwrap(),&complete);
        drop(session);
        assert!(lifecycle.quiescent().unwrap());
    }
    #[tokio::test(flavor="current_thread")]
    async fn partial_final_frame_is_unknown_not_completed_or_reusable() {
        use std::io::Write;
        let (stream,mut writer)=socket();let mut replies=replies("start");
        writer.write_all(&framed(&reply("admitted",1,0))).unwrap();
        let frame=framed(&reply("complete",2,64));
        writer.write_all(&frame[..frame.len()/2]).unwrap();drop(writer);
        receive(&stream,&mut replies,Duration::from_secs(2)).await.unwrap();
        let failure=receive(&stream,&mut replies,Duration::from_secs(2)).await.unwrap_err();
        assert_eq!(failure,"admin_owner_partial_frame");assert!(!replies.complete);
        assert_eq!(replies.latest.as_ref().unwrap()["stage"],"admitted");
        // Retiring this transport discards the partial bytes. Only a fresh
        // authenticated original-owner status response may replace this state.
        let mut recovered=replies_for_status();
        let mut snapshot=reply("snapshot",2,64);snapshot["action"]=json!("status");
        recovered.extend(&framed(&snapshot)).unwrap();assert!(recovered.decode_pending().unwrap());
        assert_eq!(recovered.latest,Some(snapshot));assert!(recovered.complete);
    }
    fn replies_for_status()->Replies {replies("status")}
    #[tokio::test(flavor="current_thread")]
    async fn lost_first_ack_and_lost_final_ack_never_invent_completion() {
        for admitted in [false,true] {
            use std::io::Write;
            let (stream,mut writer)=socket();let mut replies=replies("start");
            if admitted {writer.write_all(&framed(&reply("admitted",1,0))).unwrap();}
            drop(writer);
            if admitted {receive(&stream,&mut replies,Duration::from_secs(2)).await.unwrap();}
            assert_eq!(receive(&stream,&mut replies,Duration::from_secs(2)).await.unwrap_err(),"admin_owner_channel_lost");
            assert!(!replies.complete);assert_eq!(replies.latest.is_some(),admitted);
        }
    }
    #[test]
    fn recovery_reply_keeps_original_owner_plan_and_request_pins() {
        for field in ["owner","plan_digest"] {
            let mut replies=replies_for_status();let mut snapshot=reply("snapshot",2,0);
            snapshot["action"]=json!("status");snapshot["evidence"][field]=json!("other");
            assert!(replies.accept(snapshot).is_err());assert!(replies.latest.is_none());
        }
        for field in ["action","request_id"] {
            let mut replies=replies_for_status();let mut snapshot=reply("snapshot",2,0);
            snapshot["action"]=json!("status");snapshot[field]=json!("other");
            assert!(replies.accept(snapshot).is_err());assert!(replies.latest.is_none());
        }
        let mut replies=replies("start");replies.accept(reply("complete",2,0)).unwrap();
        assert!(replies.accept(reply("complete",3,0)).is_err());
        assert_eq!(replies.latest.unwrap()["evidence"]["floor"]["sequence"],2);
    }
    #[test]
    fn missing_prestart_fence_is_not_success_or_absence_evidence() {
        let missing=json!({"schema":"climax.admin-result/1","action":"status_prestart",
            "request_id":"original-request","stage":"absent","evidence":null});
        let mut status=replies("status_prestart");status.accept(missing.clone()).unwrap();
        assert!(status.complete);assert!(status.latest.unwrap()["evidence"].is_null());
        for action in ["start","status","fence_prestart"] {
            let mut unexpected=missing.clone();unexpected["action"]=json!(action);
            assert!(replies(action).accept(unexpected).is_err());
        }
        let mut fabricated=missing;fabricated["evidence"]=json!({"owner":{"ref":"original-owner"},
            "plan_digest":"original-plan"});
        assert!(replies("status_prestart").accept(fabricated).is_err());
    }
    #[test]
    fn missing_selection_never_loads_or_enables_admin(){
        assert!(Deployment::configured(None,&Value::Null,&Value::Null).unwrap().is_none());
        assert!(Deployment::configured(Some(&Value::Null),&Value::Null,&Value::Null).is_err());
        for bad in [json!({}),json!({"schema":"climax.administrative-selection/1","enabled":true}),
            json!({"schema":"climax.administrative-selection/1","policy_sha256":"bad"})]{
            assert!(Deployment::configured(Some(&bad),&Value::Null,&Value::Null).is_err());
        }
    }
    #[test]
    fn administrative_target_is_exact_and_never_connection_identity(){
        let i=json!({"host_ref":"host","host_generation":"h1","run_as":{"ref":"uid-0","generation":"r1"},
            "profile":{"ref":crate::admin::PROFILE_REF,"generation":"p1","policy_digest":"digest"}});
        let d=Deployment{policy:json!({"enabled":false,"installation":{"enabled":false,"identity":i,
            "broker":{"ref":"broker","generation":"b1"}}}),digest:String::new()};
        let mut target=i;target["broker"]=json!({"ref":"broker","generation":"b1"});target["workspace"]=Value::Null;
        assert!(d.matches(&target));assert!(!d.enabled());
        let helper = json!({"ref":"helper","generation":"1","protocol":"climax.local/1","store_uuid":"store",
            "store_generation":"1","build_digest":"a".repeat(64)});
        let mut d = d;
        d.policy["installation"]["helper"] = helper.clone();
        let mut plan = json!({"bounds":{"native_privilege":"host_root"},"components":{"helper":helper},"identity":target});
        assert!(d.owns_physical_plan(&plan));
        plan["components"]["helper"]["build_digest"] = json!("b".repeat(64));
        assert!(d.owns_physical_plan(&plan));
        plan["components"]["helper"]["store_uuid"] = json!("other");
        assert!(!d.owns_physical_plan(&plan));
        plan["components"]["helper"] = helper;
        plan["identity"]["host_generation"] = json!("other");
        assert!(!d.owns_physical_plan(&plan));
        for (field,value) in [("host_generation",json!("h2")),("workspace",json!({"ref":"workspace"})),
            ("run_as",json!({"ref":"uid-1000","generation":"r1"})),("profile",json!({"ref":"host-user"}))]{
            let mut changed=target.clone();changed[field]=value;assert!(!d.matches(&changed));
        }
    }
    #[test]
    fn maximum_registration_cannot_substitute_identity_or_expand_installed_ceiling(){
        let corpus:Value=serde_json::from_slice(include_bytes!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let mut ceiling=corpus["fixtures"]["plan"]["bounds"].clone();
        ceiling["scope"]=json!({"kind":"host","host_ref":"host"});
        ceiling["native_privilege"]=json!("host_root");ceiling["run_as"]=json!("uid-0");
        ceiling["trust"]=json!("trusted_host");
        let identity=json!({"host_ref":"host","host_generation":"1","workspace":null,
            "broker":{"ref":"broker","generation":"1"},"run_as":{"ref":"uid-0","generation":"1"},
            "profile":{"ref":crate::admin::PROFILE_REF,"generation":"1","policy_digest":ceiling["profile_digest"]}});
        let d=Deployment{policy:json!({"enabled":false,"installation":{"enabled":false,"identity":identity,
            "broker":{"ref":"broker","generation":"1"},"ceiling":ceiling}}),digest:String::new()};
        let row=json!({"identity":identity,"ceiling":ceiling,"workspace_ceiling":ceiling,"run_as_ceiling":ceiling});
        assert!(d.profile_bounds(&row).is_ok());assert!(!d.enabled());
        for field in ["host_ref","host_generation","profile","run_as","broker","workspace"]{
            let mut changed=row.clone();changed["identity"][field]=json!("substitution");
            assert!(d.profile_bounds(&changed).is_err());
        }
        for field in ["ceiling","workspace_ceiling","run_as_ceiling"] {
            let mut changed=row.clone();let old=changed[field]["limits"]["pids"].as_u64().unwrap();
            changed[field]["limits"]["pids"]=json!(old+1);assert!(d.profile_bounds(&changed).is_err());
        }
        let mut extra=row;extra["capabilities"]=json!([21]);assert!(d.profile_bounds(&extra).is_err());
    }

}
