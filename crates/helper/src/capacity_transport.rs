//! Private one-request protocol. Only a pinned native image can reach Engine;
//! all physical bounds and locators come from the immutable root policy.
use super::*;
use std::{io::{Read,Write},os::{fd::{AsRawFd,FromRawFd},unix::{net::UnixStream,process::CommandExt}},
    process::{Child,Command,Stdio},time::Duration};
#[cfg(feature="test-observation")]
#[path="capacity_diagnostic.rs"]
mod diagnostic;
const MAX:usize=131_072;
const SCHEMA:&str="climax.completion-request/1";
const RESPONSE:&str="climax.completion-response/1";

/// Wait only for the shared admission gate, before any effect is attempted.
/// Never replay prepare, transfer, or a native write after uncertainty.
fn acquire_before_effect<T>(mut check:impl FnMut()->Result<()>,
    mut acquire:impl FnMut()->Result<T>,wait:Duration)->Result<T> {
    let deadline=std::time::Instant::now()+wait;
    loop {
        check()?;
        match acquire() {
            Ok(value)=>{check()?;return Ok(value)},
            Err(error) if error.to_string()=="capacity_admission_busy"
                && std::time::Instant::now()<deadline=>{
                std::thread::sleep(Duration::from_millis(2)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())));
            },
            Err(error)=>return Err(error),
        }
    }
}

const READ_BUDGET: Duration=Duration::from_secs(60);
const WRITE_BUDGET: Duration=Duration::from_secs(10);
fn remaining(deadline:std::time::Instant)->std::io::Result<Duration> {
    deadline.checked_duration_since(std::time::Instant::now()).filter(|left|!left.is_zero())
        .ok_or_else(||std::io::ErrorKind::TimedOut.into())
}
pub(super) fn send(stream:&mut UnixStream,value:&Value)->Result<()> {
    let raw=canonical(value)?;need(raw.len()<=MAX,"capacity_frame")?;
    let header=(raw.len() as u32).to_be_bytes();
    let deadline=std::time::Instant::now()+WRITE_BUDGET;
    for mut bytes in [header.as_slice(),raw.as_slice()] {
        while !bytes.is_empty() {
            stream.set_write_timeout(Some(remaining(deadline)?))?;
            match stream.write(bytes) {
                Ok(0)=>return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                Ok(n)=>bytes=&bytes[n..],
                Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                Err(e)=>return Err(e.into()),
            }
        }
    }
    Ok(())
}
fn receive_by(stream:&mut UnixStream,deadline:std::time::Instant)->Result<Value> {
    let mut fill=|mut bytes:&mut [u8]| -> std::io::Result<()> {
        while !bytes.is_empty() {
            stream.set_read_timeout(Some(remaining(deadline)?))?;
            match stream.read(bytes) {
                Ok(0)=>return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(n)=>bytes=&mut bytes[n..],
                Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                Err(e)=>return Err(e),
            }
        }
        Ok(())
    };
    let mut length=[0;4];fill(&mut length)?;
    let length=u32::from_be_bytes(length) as usize;
    need(length>0 && length<=MAX,"capacity_frame")?;
    let mut bytes=vec![0;length];fill(&mut bytes)?;
    Ok(climax_ipc::decode(&bytes)?)
}
pub(super) fn receive(stream:&mut UnixStream)->Result<Value> {
    receive_by(stream,std::time::Instant::now()+READ_BUDGET)
}
pub(super) fn timeout(stream:&UnixStream)->Result<()> {
    stream.set_read_timeout(Some(READ_BUDGET))?;
    stream.set_write_timeout(Some(WRITE_BUDGET))?;Ok(())
}
pub(super) fn response(request:&Value,stage:&str,detail:Value)->Result<Value> {
    Ok(json!({"schema":RESPONSE,"request_sha256":raw_digest(&canonical(request)?),
        "stage":stage,"detail":detail}))
}
pub(super) fn check_response(request:&Value,value:&Value,stage:&str)->Result<()> {
    keys(value,&["schema","request_sha256","stage","detail"])?;
    need(value["schema"]==RESPONSE && value["request_sha256"]==raw_digest(&canonical(request)?)
        && value["stage"]==stage,"capacity_response_binding")
}
fn refused(request:&Value,reply:&Value)->bool {
    check_response(request,reply,"refused").is_ok() && reply["detail"].is_null()
}
fn domain(request:&Value)->Result<&str> {
    need(request["schema"]==SCHEMA,"capacity_request")?;
    let domain=text(&request["domain"])?;
    need(["broker","supervisor","admin"].contains(&domain),"capacity_runtime_store")?;Ok(domain)
}
fn original(runtime:&Runtime,request:&Value)->Result<Value> {
    let name=domain(request)?;let store=runtime.store(name)?;
    let charge=text(&request["charge"])?;
    if charge=="maintenance" {
        need(request["original"].is_null(),"capacity_maintenance_original")?;
        return Ok(store["maintenance"]["original"].clone());
    }
    need(["operation","grant","admit","storage"].contains(&charge),"capacity_charge")?;
    need(charge!="admit" || name=="broker","capacity_broker_admission_required")?;
    let original=&request["original"];
    keys(original,&["host","broker","operation_id","request_digest","retry_digest","route","generation","native_owner"])?;
    need(original["host"]==runtime.value()["host"] && original["broker"]==runtime.value()["broker"],
        "capacity_original_owner")?;
    let route=text(&original["route"])?;
    let native=match route {"ordinary"=>"supervisor","admin"=>"admin",_=>return Err("capacity_route".into())};
    need(original["native_owner"]==runtime.store(native)?["owner"]
        && (name=="broker" || name==native),"capacity_original_owner")?;
    Ok(original.clone())
}
fn write_shape(request:&Value)->Result<()> {
    keys(request,&["schema","domain","action","charge","original","write_sha256","before","after"])?;
    domain(request)?;need(request["action"]=="write","capacity_action")?;
    digest(&request["write_sha256"])?;
    if request["charge"]=="storage" {return need(request["before"]==request["after"],"capacity_storage_transition");}
    need(request["before"]!=request["after"] || request["charge"]=="maintenance","capacity_native_transition_required")
}
fn write_binding(request:&Value,owner:&Value)->Result<String> {
    Ok(raw_digest(&canonical(&json!({"domain":request["domain"],"original":owner,
        "write_sha256":request["write_sha256"],"before":request["before"],"after":request["after"]}))?))
}

/// Owns the existing Book gate. This API does not open an effect or grant and
/// is also reused by the root administrative owner inside its pinned launcher.
pub(crate) struct Engine<'a> {runtime:&'a Runtime,book:Book}
impl<'a> Engine<'a> {
    fn open(runtime:&'a Runtime,check:impl Fn()->Result<()>)->Result<Self> {
        let book=acquire_before_effect(||{runtime.check()?;check()},||runtime.book(),Duration::from_secs(10))?;
        Ok(Self{runtime,book})
    }
    /// Any error here precedes release of completion credit for a native write.
    /// A partial new admission is deliberately retained, never rolled back.
    fn prepare(&self,request:&Value)->Result<(Value,String,Value)> {
        // Reject malformed/cross-owner requests before they can restrict a
        // store. All later reservation failures are preserved for restart.
        write_shape(request)?;let owner=original(self.runtime,request)?;
        let result=self.prepare_inner(request,&owner);
        if let Err(error)=&result {
            // A write against a proven retired original is a semantic refusal,
            // not evidence that another owner's storage became unsafe.
            let retired=error.to_string()=="capacity_write_recovery_required"
                && self.book.lookup(&owner).is_ok_and(|v|v["state"]=="retired");
            if !retired {
                self.book.native_usage()?.legacy_refusal(&self.book,&error.to_string(),
                    ["admit","grant","maintenance"].contains(&text(&request["charge"])?))?;
            }
        }
        result.map(|(binding,receipt)|(owner,binding,receipt))
    }
    fn prepare_inner(&self,request:&Value,owner:&Value)->Result<(String,Value)> {
        let name=domain(request)?;let charge=text(&request["charge"])?;
        let mut native=self.book.native_usage()?;
        native.check_legacy_write(&self.book,charge,
            &request["before"],&request["after"])?;
        native.finish_inode_settlements(&self.book)?;
        let usage=native.snapshot(&self.book)?;
        need(usage[name]==request["before"],"capacity_native_usage_changed")?;
        if charge=="admit" {
            let profile=text(&self.runtime.value()["profiles"][text(&owner["route"]) ?])?;
            let store=self.runtime.store(name)?;
            self.book.check_new_grant(profile,name,uint(&store["write_bytes"])?,uint(&store["write_inodes"])?,
                &request["before"],&request["after"])?;
            let record=self.book.begin(owner,profile,&usage)?;
            if ["intent","allocated"].contains(&text(&record["state"])?) {
                for part in self.book.qualified_profile(profile)?["parts"].as_array().ok_or("capacity_parts")? {
                    self.book.allocate_part(owner,text(&part["store"])?)?;
                }
                self.book.admit(owner,&usage)?;
            } else {need(record["state"]=="admitted","capacity_write_recovery_required")?;}
        }
        let record=self.book.lookup(owner)?;
        need(record["state"]=="admitted","capacity_write_recovery_required")?;
        if charge=="maintenance" {
            need(record["profile"]==self.runtime.store(name)?["maintenance"]["profile"],"capacity_profile_conflict")?;
            let part=record["parts"].as_array().ok_or("capacity_parts")?.iter()
                .find(|p|p["store"]==name).ok_or("capacity_part")?;
            if part["inode_consumed"]==part["inodes"] {
                self.book.rearm_maintenance(owner,name,&usage[name])?;
            }
        }
        let store=self.runtime.store(name)?;
        let binding=write_binding(request,owner)?;
        if charge=="storage" {
            self.book.check_accounted_storage(owner,name,uint(&store["write_bytes"])?,uint(&store["write_inodes"])?,
                &binding,&request["before"])?;
        } else {
            self.book.check_accounted_write(owner,name,uint(&store["write_bytes"])?,uint(&store["write_inodes"])?,
                &binding,&request["before"],&request["after"])?;
        }
        if ["admit","grant"].contains(&charge) {
            self.book.check_grant_remaining(owner,name,uint(&store["write_bytes"])?,uint(&store["write_inodes"])?,
                &request["before"],&request["after"])?;
        }
        let receipt=self.book.admission_receipt(owner)?;
        Ok((binding,receipt))
    }
    fn write(self,request:&Value,stream:&mut UnixStream,check:impl Fn()->Result<()>)->Result<()> {
        let prepared=self.prepare(request);
        let (owner,binding,receipt)=match prepared {
            Ok(value)=>value,
            Err(_)=>{
                check()?;
                send(stream,&response(request,"refused",Value::Null)?)?;
                return Ok(());
            }
        };
        check()?;
        let name=domain(request)?;let store=self.runtime.store(name)?;
        // From this point every error is uncertain, including the ready send.
        let guard=if request["charge"]=="storage" {
            self.book.start_accounted_storage(&owner,name,uint(&store["write_bytes"])?,
                uint(&store["write_inodes"])?,&binding,&request["before"])?
        } else {self.book.start_accounted_write(&owner,name,uint(&store["write_bytes"])?,
            uint(&store["write_inodes"])?,&binding,&request["before"],&request["after"])?};
        send(stream,&response(request,"ready",json!({"original":owner,"admission":receipt,"write_binding":binding,"database_limit":guard.database_limit()?}))?)?;
        let commit=receive(stream)?;
        keys(&commit,&["schema","request_sha256","actual"])?;
        need(commit["schema"]=="climax.completion-commit/1"
            && commit["request_sha256"]==raw_digest(&canonical(request)?)
            && commit["actual"]==request["after"],"capacity_commit_binding")?;
        check()?;
        guard.book().native_usage()?.reconcile_transfer(guard.book(),&owner,&commit["actual"])?;
        let _book=guard.finish_accounted(&commit["actual"])?;
        check()?;
        send(stream,&response(request,"complete",json!({"original":owner,"write_binding":binding}))?)
    }
    fn recover(&self,request:&Value,stream:&mut UnixStream,check:impl Fn()->Result<()>)->Result<()> {
        keys(request,&["schema","domain","action","charge","original","write_binding"])?;
        need(request["action"]=="recover","capacity_action")?;
        let name=domain(request)?;let owner=original(self.runtime,request)?;
        need(["operation","maintenance"].contains(&text(&request["charge"])?),"capacity_recovery_original_only")?;
        digest(&request["write_binding"])?;
        let record=self.book.lookup(&owner)?;
        let retained=self.book.native_usage()?.retained_for_recovery(&self.book)?;
        self.book.native_usage()?.check_legacy_write(&self.book,"storage",&retained[name],&retained[name])?;
        need(record["transfer"]["store"]==name
            && record["transfer"]["write_digest"]==request["write_binding"],"capacity_original_write_required")?;
        let binding=text(&request["write_binding"])?;
        self.book.recover_storage_write_bound(&owner,name,Some(binding),|pending| {
            check().map_err(|e|e.to_string())?;
            send(stream,&response(request,"ready",json!({"original":owner,
                "admission":self.book.admission_receipt(&owner)?,"transfer":pending["transfer"]}))
                .map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
            let commit=receive(stream).map_err(|e|e.to_string())?;
            keys(&commit,&["schema","request_sha256","actual","proof"])?;
            need(commit["schema"]=="climax.completion-recovery/1"
                && commit["request_sha256"]==raw_digest(&canonical(request)?),"capacity_commit_binding")
                .map_err(|e|e.to_string())?;
            let proof=&commit["proof"];
            need(proof["original"]==owner && proof["floor_sha256"]==commit["actual"]["floor_sha256"],
                "capacity_recovery_binding").map_err(|e|e.to_string())?;
            check().map_err(|e|e.to_string())?;
            self.book.native_usage()?.reconcile_transfer(&self.book,&owner,&commit["actual"])?;
            Ok(((),proof.clone()))
        })?;
        check()?;send(stream,&response(request,"complete",json!({"original":owner,"write_binding":binding}))?)
    }

    fn startup(&self,request:&Value,stream:&mut UnixStream,check:impl Fn()->Result<()>)->Result<()> {
        keys(request,&["schema","domain","action"])?;
        need(request["action"]=="startup","capacity_action")?;
        let name=domain(request)?;
        let native=self.book.native_usage()?;
        native.finish_inode_settlements(&self.book)?;
        let store=self.runtime.store(name)?;
        let inventory=self.book.startup_inventory(name,uint(&store["write_bytes"])?,uint(&store["write_inodes"])?)?;
        let candidate=&inventory["completion_original"];
        if !candidate.is_null() {
            original(self.runtime,&json!({"schema":SCHEMA,"domain":name,"charge":"operation","original":candidate}))?;
        }
        let retained=native.retained_for_recovery(&self.book)?;
        check()?;
        send(stream,&response(request,"complete",json!({"domain":name,
            "usage_kind":"last_acknowledged","usage":retained[name],"pending":inventory["pending"],"completion_original":candidate,
            "legacy":native.legacy_status(&self.book)?}))?)
    }
    fn query(&self,request:&Value,stream:&mut UnixStream,check:impl Fn()->Result<()>)->Result<()> {
        keys(request,&["schema","domain","action","charge","original"])?;
        need(request["action"]=="lookup" && request["charge"]!="admit","capacity_action")?;
        let owner=original(self.runtime,request)?;
        let record=self.book.lookup(&owner)?;
        check()?;send(stream,&response(request,"complete",record)?)
    }
    fn retire(&self,request:&Value,stream:&mut UnixStream,check:impl Fn()->Result<()>)->Result<()> {
        let owner=retirement_owner(self.runtime,request)?;
        let usage=self.book.native_usage()?.snapshot(&self.book)?;
        if request["proof"]["schema"]=="climax.execution-retention/1" {
            let physical=match text(&owner["route"])? {
                "ordinary"=>"supervisor",
                "admin"=>"admin",
                _=>return Err("capacity_retirement_binding".into()),
            };
            need(request["proof"]["broker_floor_sha256"]==usage["broker"]["floor_sha256"]
                && request["proof"]["physical_floor_sha256"]==usage[physical]["floor_sha256"],
                "capacity_retirement_binding")?;
        }
        check()?;
        self.book.reclaim_completed(&owner,&request["proof"])?;
        check()?;send(stream,&response(request,"complete",json!({"state":"reclaimed"}))?)
    }
}

fn retirement_owner(runtime:&Runtime,request:&Value)->Result<Value> {
    keys(request,&["schema","domain","action","charge","original","proof"])?;
    need(domain(request)?=="broker" && request["action"]=="retire" && request["charge"]=="operation",
        "capacity_broker_settlement_required")?;
    let owner=original(runtime,request)?;
    need(request["proof"]["original"]==owner,"capacity_retirement_binding")?;
    Ok(owner)
}

// Only failure to acquire the gate proves we never reached preparation or
// reclamation. A closed socket cannot convey that fact to the native writer.
fn refuse_busy(pins:&Pins,request:&Value,control:&mut UnixStream)->Result<()> {
    match text(&request["action"])? {
        "write"=>{write_shape(request)?;original(&pins.runtime,request)?;},
        "retire"=>{retirement_owner(&pins.runtime,request)?;},
        _=>return Err("capacity_admission_busy".into()),
    }
    pins.check()?;
    send(control,&response(request,"refused",Value::Null)?)
}

/// Finite bookkeeping entrance of the required existing workload helper.
#[allow(unsafe_code)]
pub fn entry()->Result<()> {
    need(climax_ipc::platform::current().is_ok(),"capacity_platform_not_qualified")?;
    need(rustix::process::geteuid().is_root() && !rustix::process::getuid().is_root(),
        "capacity_setuid_installation_required")?;
    let args=std::env::args().skip(1).collect::<Vec<_>>();
    need(args.len()==2 && args[0]=="--completion-capacity","capacity_arguments")?;
    let fd=args[1].parse::<i32>()?;need(fd>=3,"capacity_descriptor")?;
    // SAFETY: the only inherited descriptor is consumed once, after verifying it
    // is a live private Unix socket. No caller-selected file or executable opens.
    let mut control=unsafe {
        rustix::fs::fcntl_getfl(rustix::fd::BorrowedFd::borrow_raw(fd))?;
        let socket=UnixStream::from_raw_fd(fd);
        need(socket.local_addr()?.is_unnamed() && socket.peer_addr()?.is_unnamed(),"capacity_private_socket")?;
        need(libc::close_range(3,u32::MAX,libc::CLOSE_RANGE_CLOEXEC as i32)==0
            && libc::prctl(libc::PR_SET_DUMPABLE,0,0,0,0)==0,"capacity_monitor_protection")?;
        socket
    };
    rustix::process::setrlimit(rustix::process::Resource::Core,
        rustix::process::Rlimit{current:Some(0),maximum:Some(0)})?;
    timeout(&control)?;
    let request=receive(&mut control)?;
    let pins=Pins::load(&control,domain(&request)?)?;
    let engine=match Engine::open(&pins.runtime,||pins.check()) {
        Ok(engine)=>engine,
        Err(error) if error.to_string()=="capacity_admission_busy"=>
            return refuse_busy(&pins,&request,&mut control),
        Err(error)=>return Err(error),
    };
    match text(&request["action"])? {
        "write"=>engine.write(&request,&mut control,||pins.check()),
        "recover"=>engine.recover(&request,&mut control,||pins.check()),
        "lookup"=>engine.query(&request,&mut control,||pins.check()),
        "startup"=>engine.startup(&request,&mut control,||pins.check()),
        "retire"=>engine.retire(&request,&mut control,||pins.check()),
        _=>Err("capacity_action".into()),
    }
}

/// A refusal means no native write was authorized. Every missing/malformed
/// response is uncertain and must quarantine native mutation until reconciliation.
#[derive(Debug)]
pub enum PrepareError {NotSent,Refused,Uncertain}
impl std::fmt::Display for PrepareError {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for PrepareError {}
impl PrepareError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotSent => "capacity_request_not_sent",
            Self::Refused => "capacity_refused",
            Self::Uncertain => "capacity_prepare_uncertain",
        }
    }
    pub fn uncertain(&self)->bool {matches!(self,Self::Uncertain)}
}

/// Held by the native producer through SQL, independent floor and checkpoint.
/// Drop only abandons the private transport; it never reports completion.
pub struct Client {stream:UnixStream,child:Option<Child>,request:Value,ready:Value,
    #[cfg(feature="test-observation")] phase: &'static str,
}
// An uninterruptible helper can outlive its caller's budget. Keep the child
// handle until the kernel reports exit. A subsequent helper in this process
// must pass this gate before opening another Book session.
static UNREAPED: std::sync::Mutex<Vec<Child>> = std::sync::Mutex::new(Vec::new());
pub(super) fn check_reapers() -> Result<()> {
    let mut pending = UNREAPED.lock().unwrap_or_else(|e|e.into_inner());
    pending.retain_mut(|child| !matches!(child.try_wait(), Ok(Some(_))));
    need(pending.is_empty(), "capacity_helper_exit_pending")
}
fn bounded_exit(child: &mut Child, budget: Duration) -> std::io::Result<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        if let Some(status) = child.try_wait()? { return Ok(status); }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() { return Err(std::io::ErrorKind::TimedOut.into()); }
        std::thread::sleep(left.min(Duration::from_millis(2)));
    }
}
pub(super) fn finish_child(mut child: Child) {
    if matches!(child.try_wait(), Ok(Some(_))) { return; }
    let _ = child.kill();
    if bounded_exit(&mut child, Duration::from_millis(50)).is_err() {
        UNREAPED.lock().unwrap_or_else(|e|e.into_inner()).push(child);
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        let _=self.stream.shutdown(std::net::Shutdown::Both);
        let Some(mut child)=self.child.take() else {return;};
        #[cfg(feature="test-observation")]
        let (capture,killed,exit,signal)=diagnostic::finish(&mut child);
        finish_child(child);
        #[cfg(feature="test-observation")]
        if self.phase!="complete" {
            let action=match self.request["action"].as_str() {
                Some("startup")=>"startup",Some("recover")=>"recover",Some("write")=>"write",
                Some("lookup")=>"lookup",Some("retire")=>"retire",_=>"other",
            };
            eprintln!("CLIMAX_TEST_HELPER_REFUSAL action={action} phase={} code={} capture={} errno={} own_kill={} exit={} signal={}",self.phase,capture.code,capture.category,capture.errno,killed,exit,signal);
        }
    }
}
impl Client {
    #[allow(unsafe_code)]
    fn open_peer(request:Value)->Result<Self> {
        check_reapers()?;
        let runtime=Runtime::open()?;
        need(!rustix::process::geteuid().is_root(),"capacity_native_nonroot_required")?;
        let store=runtime.store(domain(&request)?)?;
        need(store["peer"]["uid"]==rustix::process::geteuid().as_raw()
            && store["peer"]["gid"]==rustix::process::getegid().as_raw(),"capacity_native_owner")?;
        let helper=crate::workload::protected_path(Path::new(LAUNCHER),0,false,false)?;
        need(helper.metadata()?.mode()&0o7777==0o4755
            && actual(&helper)?==runtime.value()["launcher_sha256"],"capacity_runtime_helper")?;
        let (stream,child_stream)=UnixStream::pair()?;timeout(&stream)?;
        let fd=child_stream.as_raw_fd();
        let mut command=Command::new(LAUNCHER);
        command.args(["--completion-capacity",&fd.to_string()]).env_clear()
            .stdin(Stdio::null()).stdout(Stdio::null());
        #[cfg(not(feature="test-observation"))]
        command.stderr(Stdio::null());
        #[cfg(feature="test-observation")]
        command.stderr(Stdio::piped());
        // SAFETY: fixed syscalls only between fork and exec; all descriptors
        // except the explicit private channel remain close-on-exec.
        unsafe {command.pre_exec(move || {
            if libc::close_range(3,u32::MAX,libc::CLOSE_RANGE_CLOEXEC as i32)!=0
                || libc::fcntl(fd,libc::F_SETFD,0)<0 {return Err(std::io::Error::last_os_error());}
            Ok(())
        });}
        let child=command.spawn()?;drop(child_stream);
        Ok(Self{stream,child:Some(child),request,ready:Value::Null,
            #[cfg(feature="test-observation")] phase:"request_send",
        })
    }
    fn send_request(&mut self)->Result<()> {
        send(&mut self.stream,&self.request)?;
        #[cfg(feature="test-observation")] {self.phase="response";}
        Ok(())
    }
    fn connect(request:Value)->Result<Self> {
        let mut client=Self::open_peer(request)?;
        client.send_request()?;
        Ok(client)
    }
    pub fn write(domain:&str,charge:&str,original:Value,write_sha256:&str,before:Value,after:Value)
        ->std::result::Result<Self,PrepareError> {
        let request=json!({"schema":SCHEMA,"domain":domain,"action":"write","charge":charge,
            "original":original,"write_sha256":write_sha256,"before":before,"after":after});
        Self::prepare_write(Self::open_peer(request))
    }
    fn prepare_write(peer: Result<Self>) -> std::result::Result<Self,PrepareError> {
        let mut client=peer.map_err(|_|PrepareError::NotSent)?;
        // A failed frame write can be partial. Only creation of the private
        // peer precedes all transmission and proves that nothing was sent.
        client.send_request().map_err(|_|PrepareError::Uncertain)?;
        #[cfg(feature="test-observation")] {client.phase="write_ready";}
        let reply=receive(&mut client.stream).map_err(|_|PrepareError::Uncertain)?;
        if refused(&client.request,&reply) {
            #[cfg(feature="test-observation")] {client.phase="expected_refusal";}
            return Err(PrepareError::Refused);
        }
        check_response(&client.request,&reply,"ready").map_err(|_|PrepareError::Uncertain)?;
        keys(&reply["detail"],&["original","admission","write_binding","database_limit"]).map_err(|_|PrepareError::Uncertain)?;
        let owner=&reply["detail"]["original"];
        if client.request["charge"]!="maintenance" && *owner!=client.request["original"] {return Err(PrepareError::Uncertain);}
        need(reply["detail"]["write_binding"]==write_binding(&client.request,owner).map_err(|_|PrepareError::Uncertain)?
            && reply["detail"]["admission"]["original"]==*owner,"capacity_response_binding")
            .map_err(|_|PrepareError::Uncertain)?;
        client.ready=reply["detail"].clone();
        #[cfg(feature="test-observation")] {client.phase="ready";}
        Ok(client)
    }
    pub fn recovery(domain:&str,charge:&str,original:Value,write_binding:&str)->Result<Self> {
        let mut client=Self::connect(json!({"schema":SCHEMA,"domain":domain,"action":"recover",
            "charge":charge,"original":original,"write_binding":write_binding}))?;
        #[cfg(feature="test-observation")] {client.phase="recover_ready";}
        let reply=receive(&mut client.stream)?;
        check_response(&client.request,&reply,"ready")?;client.ready=reply["detail"].clone();
        #[cfg(feature="test-observation")] {client.phase="ready";}
        Ok(client)
    }
    pub fn ready(&self)->&Value {&self.ready}
    pub fn database_limit(&self)->Result<Option<u64>> {
        let value=if self.request["action"]=="recover" {&self.ready["transfer"]["database"]["max_bytes"]}
            else{&self.ready["database_limit"]};
        if value.is_null(){Ok(None)}else{Ok(Some(uint(value)?))}
    }
    pub fn finish(mut self,actual:Value)->Result<()> {
        need(self.request["action"]=="write" && actual==self.request["after"],"capacity_commit_binding")?;
        #[cfg(feature="test-observation")] {self.phase="commit_send";}
        send(&mut self.stream,&json!({"schema":"climax.completion-commit/1",
            "request_sha256":raw_digest(&canonical(&self.request)?),"actual":actual}))?;
        self.ack()
    }
    pub fn finish_recovery(mut self,actual:Value,proof:Value)->Result<()> {
        need(self.request["action"]=="recover","capacity_action")?;
        #[cfg(feature="test-observation")] {self.phase="recovery_send";}
        send(&mut self.stream,&json!({"schema":"climax.completion-recovery/1",
            "request_sha256":raw_digest(&canonical(&self.request)?),"actual":actual,"proof":proof}))?;
        self.ack()
    }
    fn ack(&mut self)->Result<()> {
        #[cfg(feature="test-observation")] {self.phase="completion_ack";}
        let reply=receive(&mut self.stream)?;
        #[cfg(feature="test-observation")] {self.phase="frame_received";}
        check_response(&self.request,&reply,"complete")?;
        #[cfg(feature="test-observation")] {self.phase="validated_complete";}
        let status=bounded_exit(self.child.as_mut().ok_or("capacity_helper_exit")?,Duration::from_millis(250))?;
        #[cfg(feature="test-observation")] {self.phase="child_exit";}
        need(status.success(),"capacity_helper_exit")?;
        #[cfg(feature="test-observation")] {self.phase="complete";}
        Ok(())
    }
    /// Last acknowledged cache and exact outstanding transfers only. The native
    /// producer must independently inspect/replay its own current files.
    pub fn startup(domain:&str)->Result<Value> {
        let value=Self::one(json!({"schema":SCHEMA,"domain":domain,"action":"startup"}))?;
        keys(&value,&["domain","usage_kind","usage","pending","completion_original","legacy"])?;
        need(value["domain"]==domain && value["usage_kind"]=="last_acknowledged"
            && value["pending"].as_array().is_some_and(|p|p.len()<=1),"capacity_startup_binding")?;
        Ok(value)
    }
    pub fn lookup(domain:&str,charge:&str,original:Value)->Result<Value> {
        Self::one(json!({"schema":SCHEMA,"domain":domain,"action":"lookup","charge":charge,"original":original}))
    }
    pub fn retire(original:Value,proof:Value)->Result<Value> {
        let value=Self::one(json!({"schema":SCHEMA,"domain":"broker","action":"retire","charge":"operation","original":original,"proof":proof}))?;
        keys(&value,&["state"])?;
        need(value["state"]=="reclaimed","capacity_retirement_incomplete")?;
        Ok(value)
    }
    fn one(request:Value)->Result<Value> {
        let mut client=Self::connect(request)?;
        let reply=receive(&mut client.stream)?;
        if client.request["action"]=="retire" && refused(&client.request,&reply) {
            return Err(PrepareError::Refused.into());
        }
        #[cfg(feature="test-observation")] {client.phase="frame_received";}
        check_response(&client.request,&reply,"complete")?;
        #[cfg(feature="test-observation")] {client.phase="validated_complete";}
        let status=bounded_exit(client.child.as_mut().ok_or("capacity_helper_exit")?,Duration::from_millis(250))?;
        #[cfg(feature="test-observation")] {client.phase="child_exit";}
        need(status.success(),"capacity_helper_exit")?;
        #[cfg(feature="test-observation")] {client.phase="complete";}
        Ok(reply["detail"].clone())
    }
}

#[cfg(test)]
#[path="capacity_transport_tests.rs"]
mod tests;

// The installed administrative launcher already owns root custody and its
// authenticated native process. Reuse this exact Engine in-process: no second
// socket principal, subprocess, reservation ledger or caller-chosen locator.
pub(crate) fn admin_write<T>(runtime:&Runtime,charge:&str,owner:Value,write_sha256:&str,
    before:Value,after:Value,check:impl Fn()->Result<()>,write:impl FnOnce(Option<u64>)->Result<T>)->Result<T> {
    need(rustix::process::geteuid().is_root(),"capacity_admin_root_required")?;
    check()?;let engine=Engine::open(runtime,&check)?;
    let request=json!({"schema":SCHEMA,"domain":"admin","action":"write","charge":charge,
        "original":owner,"write_sha256":write_sha256,"before":before,"after":after});
    let (owner,binding,_)=engine.prepare(&request).map_err(|_|"capacity_refused")?;
    check()?;
    let store=runtime.store("admin")?;
    let prepared=if charge=="storage" {
        engine.book.start_accounted_storage(&owner,"admin",uint(&store["write_bytes"])?,
            uint(&store["write_inodes"])?,&binding,&request["before"])
    }else{engine.book.start_accounted_write(&owner,"admin",uint(&store["write_bytes"])?,
        uint(&store["write_inodes"])?,&binding,&request["before"],&request["after"])};
    let guard=prepared.map_err(|_|"capacity_prepare_uncertain")?;
    let result=write(guard.database_limit()?)?;
    check()?;
    guard.book().native_usage()?.reconcile_transfer(guard.book(),&owner,&request["after"])?;
    let _book=guard.finish_accounted(&request["after"])?;
    check()?;Ok(result)
}

pub(crate) fn admin_startup<T>(runtime:&Runtime,check:impl Fn()->Result<()>,
    open:impl FnOnce(Option<u64>)->Result<(T,Value)>)->Result<T> {
    need(rustix::process::geteuid().is_root(),"capacity_admin_root_required")?;
    check()?;let engine=Engine::open(runtime,&check)?;let store=runtime.store("admin")?;
    engine.book.native_usage()?.finish_inode_settlements(&engine.book)?;
    let inventory=engine.book.startup_inventory("admin",uint(&store["write_bytes"])?,uint(&store["write_inodes"])?)?;
    let pending=inventory["pending"].as_array().ok_or("capacity_startup_binding")?;
    need(pending.len()<=1,"capacity_startup_binding")?;
    if let Some(pending)=pending.first() {
        let retained=engine.book.native_usage()?.retained_for_recovery(&engine.book)?;
        engine.book.native_usage()?.check_legacy_write(&engine.book,"storage",&retained["admin"],&retained["admin"])?;
        let expected=pending["original"].clone();
        let (charge,value)=if expected["route"]=="maintenance" {("maintenance",Value::Null)}else{("operation",expected.clone())};
        let owner=original(runtime,&json!({"schema":SCHEMA,"domain":"admin","charge":charge,"original":value}))?;
        need(owner==expected,"capacity_original_write_required")?;
        let binding=text(&pending["transfer"]["write_digest"])?;
        return Ok(engine.book.recover_storage_write_bound(&owner,"admin",Some(binding),|retained| {
            need(retained["transfer"]==pending["transfer"],"capacity_original_write_required").map_err(|e|e.to_string())?;
            check().map_err(|e|e.to_string())?;
            let maximum=uint(&retained["transfer"]["database"]["max_bytes"])?;
            let (result,actual)=open(Some(maximum)).map_err(|e|e.to_string())?;
            check().map_err(|e|e.to_string())?;
            let receipt=raw_digest(&canonical(&json!({"schema":"climax.admin-storage-recovery/1",
                "original":owner,"usage":actual}))?);
            let proof=json!({"original":owner,"floor_sha256":actual["floor_sha256"],
                "receipt_sha256":receipt,"outcome":"pending"});
            engine.book.native_usage()?.reconcile_transfer(&engine.book,&owner,&actual)?;
            Ok((result,proof))
        })?);
    }
    let retained=engine.book.native_usage()?.retained_for_recovery(&engine.book)?;
    let before=retained["admin"].clone();
    let digest=raw_digest(&canonical(&json!({"schema":"climax.admin-startup-capacity/1",
        "owner":store["owner"],"usage":before}))?);
    let mut request=json!({"schema":SCHEMA,"domain":"admin","action":"write","charge":"maintenance",
        "original":null,"write_sha256":digest,"before":before,"after":before});
    let prepared=engine.prepare(&request);
    let (owner,binding,_)=match prepared {
        Ok(value)=>value,
        Err(_) if !inventory["completion_original"].is_null()=>{
            request["charge"]=json!("storage");request["original"]=inventory["completion_original"].clone();
            engine.prepare(&request).map_err(|_|"capacity_refused")?
        },
        Err(_)=>return Err("capacity_refused".into()),
    };
    check()?;
    let guard=if request["charge"]=="storage" {
        engine.book.start_accounted_storage(&owner,"admin",uint(&store["write_bytes"])?,
            uint(&store["write_inodes"])?,&binding,&request["before"])
    }else{engine.book.start_accounted_write(&owner,"admin",uint(&store["write_bytes"])?,
        uint(&store["write_inodes"])?,&binding,&request["before"],&request["after"])}
        .map_err(|_|"capacity_prepare_uncertain")?;
    let (result,actual)=open(guard.database_limit()?)?;
    need(actual==request["after"],"capacity_native_usage_changed")?;
    check()?;
    guard.book().native_usage()?.reconcile_transfer(guard.book(),&owner,&actual)?;
    let _book=guard.finish_accounted(&actual)?;
    check()?;Ok(result)
}
