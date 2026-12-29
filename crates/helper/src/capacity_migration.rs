//! Stopped-cohort completion accounting through the existing workload helper.
//! One private session holds the SAME Book gate through each native storage
//! closure. The root intent chooses the owner, stores, code and bounds.
use super::*;
use super::transport::{send,receive,timeout,response,check_response};
use climax_ipc::migration::{MigrationAdmission,MigrationMediation,ProtectedBridge};
use std::{io,os::{fd::{AsRawFd,FromRawFd},unix::{net::UnixStream,process::CommandExt}},
    process::{Command,Child,Stdio},cell::RefCell};
fn mediation_helper_path(transaction:&str)->Result<PathBuf> {
    need(!transaction.is_empty() && transaction.len()<=64
        && transaction.as_bytes()[0].is_ascii_alphanumeric()
        && transaction.bytes().all(|c|c.is_ascii_alphanumeric() || c==b'_' || c==b'-'),
        "migration_transaction")?;
    Ok(Path::new("/usr/libexec/climax/migration").join(transaction).join("climax-workload-launcher"))
}

const SCHEMA:&str="climax.migration-capacity-request/1";

// This is an authenticated package file, not an IPC message. Production
// manifests exceed the protocol parser's array/node limits. Preserve the
// existing file bound and authenticate these exact bytes before parsing.
fn authenticated_manifest(raw:&[u8],expected:&Value)->Result<Value> {
    need(raw.len()<=16_777_216,"migration_capacity_manifest_bounds")?;
    need(raw_digest(raw)==*expected,"migration_capacity_code_changed")?;
    Ok(serde_json::from_slice(raw)?)
}


/// No threads may exist across a temporary credential change. The saved UID
/// remains root; restoration is mandatory even on unwinding. A failed restore
/// terminates the helper without acknowledging any storage transfer.
#[allow(unsafe_code)]
fn native<T>(call:impl FnOnce()->Result<T>)->Result<T> {
    need(rustix::process::geteuid().is_root() && !rustix::process::getuid().is_root()
        && fs::read_dir("/proc/self/task")?.count()==1,"migration_mediator_credentials")?;
    struct Restore;
    impl Drop for Restore {fn drop(&mut self) {unsafe {
        if libc::seteuid(0)!=0 || libc::prctl(libc::PR_SET_DUMPABLE,0,0,0,0)!=0 {libc::_exit(126);}
    }}}
    need(unsafe{libc::seteuid(rustix::process::getuid().as_raw())}==0,"migration_mediator_credentials")?;
    let restore=Restore;
    need(unsafe{libc::prctl(libc::PR_SET_DUMPABLE,0,0,0,0)}==0,"migration_mediator_credentials")?;
    let result=call();drop(restore);result
}
struct Pins {
    admission:MigrationAdmission,mediation:MigrationMediation,
    parent:climax_ipc::Peer,pid:u32,reader:PathBuf,launcher:File,manifest:File,
}
impl Pins {
    fn load(control:&UnixStream,request:&Value)->Result<Self> {
        keys(request,&["schema","intent","owner","stage"])?;
        need(request["schema"]==SCHEMA,"migration_capacity_request")?;
        let cred=rustix::net::sockopt::socket_peercred(control)?;
        let pid=rustix::process::getppid().ok_or("migration_capacity_parent")?.as_raw_nonzero().get() as u32;
        let raw=fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let ticks=raw.rsplit_once(')').ok_or("migration_capacity_parent")?.1.split_whitespace()
            .nth(19).ok_or("migration_capacity_parent")?.parse::<u64>()?;
        let parent=climax_ipc::Peer::pin_root_owner_parent(&json!({"pid":pid,"uid":cred.uid.as_raw(),
            "gid":cred.gid.as_raw(),"start_ticks":ticks}),control)?;
        let reader=fs::read_link(format!("/proc/{pid}/exe"))?;
        // The native verifier pins the same root guard, code image, source
        // digests, independent floor and all five original inherited OFDs.
        let (admission,mediation)=native(||{
            let a=MigrationAdmission::open_mediated(path(&request["intent"])?,&request["owner"],
                text(&request["stage"])?,&reader)?;
            need(a.value()["source"]["root"]["uid"]==cred.uid.as_raw()
                && a.value()["source"]["root"]["gid"]==cred.gid.as_raw(),"migration_capacity_parent")?;
            let m=MigrationMediation::open(&a)?;Ok((a,m))
        })?;
        let v=mediation.value();
        let launcher=crate::workload::protected_path(path(&v["launcher"]["path"])?,0,false,false)?;
        let manifest=crate::workload::protected_path(path(&v["release_manifest"]["path"])?,0,false,false)?;
        let out=Self{admission,mediation,parent,pid,reader,launcher,manifest};out.check()?;Ok(out)
    }
    fn check(&self)->Result<()> {
        self.mediation.check()?;self.parent.alive()?;
        let v=self.mediation.value();
        need(rustix::process::getppid().is_some_and(|p|p.as_raw_nonzero().get() as u32==self.pid)
            && fs::read_link(format!("/proc/{}/exe",self.pid))?==self.reader
            && fs::read_link("/proc/self/exe")?==path(&v["launcher"]["path"])?
            && self.launcher.metadata()?.mode()&0o7777==0o4755,"migration_capacity_parent")?;
        same(&self.launcher,&File::open("/proc/self/exe")?)?;
        same(&self.launcher,&crate::workload::protected_path(path(&v["launcher"]["path"])?,0,false,false)?)?;
        same(&self.manifest,&crate::workload::protected_path(path(&v["release_manifest"]["path"])?,0,false,false)?)?;
        need(actual(&self.launcher)?==v["launcher"]["sha256"]
            && actual(&File::open(format!("/proc/{}/exe",self.pid))?)?==v["reader"]["broker_image_sha256"],
            "migration_capacity_code_changed")?;
        let manifest=authenticated_manifest(&read(&self.manifest,16_777_216)?,&v["reader"]["release_sha256"])?;
        let activation=json!({"runtime_host":v.get("runtime_receipt").cloned().unwrap_or(Value::Null)});
        need(runtime_dependencies(&activation,&manifest,&v["reader"]["release_sha256"])?==v["host_runtime"],
            "migration_capacity_dependencies")?;
        let assets=manifest["files"].as_array().ok_or("migration_capacity_assets")?;
        for (asset,digest) in [("bin/climax-workload-launcher",&v["launcher"]["sha256"]),
            ("bin/climax-broker-service",&v["reader"]["broker_image_sha256"])] {
            let rows=assets.iter().filter(|r|r["path"]==asset).collect::<Vec<_>>();
            need(rows.len()==1 && rows[0]["sha256"]==*digest,"migration_capacity_image")?;
        }
        let release=path(&v["release_manifest"]["path"])?.parent().ok_or("migration_capacity_release")?;
        need(self.reader==release.join("bin/climax-broker-service")
            && path(&v["launcher"]["path"])?==mediation_helper_path(text(&v["transaction_id"])?)?,"migration_capacity_release")?;
        crate::workload::committed_runtime_files(&v["host_runtime"])?;
        climax_ipc::runtime_host::NativeLibraries::running()?;
        native(||Ok(self.admission.check()?))
    }
    fn original(&self)->&Value {&self.admission.value()["capacity"]["original"]}
    fn allowed_read(&self,owner:&Value)->Result<()> {
        let v=self.admission.value();
        need(*owner==*self.original() || v["eligibility"]["owners"].as_object()
            .is_some_and(|rows|rows.values().any(|r|r["original"]==*owner)),"migration_capacity_original")
    }
    fn allocation(&self)->Result<()> {
        need(self.admission.stage()=="allocation","migration_allocation_only")?;
        native(||Ok(self.admission.check_legacy_source()?))
    }
    fn write(&self,book:&Book,store:&str,digest:&str)->Result<u64> {
        need(self.admission.stage()=="write","migration_read_only_admission")?;
        let v=self.admission.value();
        let stage=match store {"archive"=>"M2","candidate"=>"M3","inspection"|"broker"=>"",_=>return Err("migration_capacity_store".into())};
        if !stage.is_empty() && raw_digest(&canonical(&json!({"stage":stage,"intent":v}))?)==digest {
            native(||{
                self.admission.check_materialization()?;
                if store=="archive" {let _lease=self.admission.archive_lease()?;}
                Ok(())
            })?;
            return Ok(if store=="candidate"{3}else{0});
        }
        let bridge_path=self.admission.intent_path().with_extension("bridge.json");
        let raw=climax_ipc::read_regular(&bridge_path,1_048_576)?;
        let bridge=ProtectedBridge::open(&bridge_path,&raw_digest(&raw))?;
        let b=bridge.value();
        need(b["transaction_id"]==v["transaction_id"] && b["owner"]==v["owner"]
            && b["source"]==v["source"] && b["reader"]==v["reader"],"migration_capacity_bridge")?;
        let reference=bridge.reference();
        if store=="inspection" && raw_digest(&canonical(&json!({"stage":"M4","intent":v,"bridge":reference}))?)==digest {
            native(||Ok(self.admission.check_original_floor()?))?;return Ok(0);
        }
        // A real existing-store contract already owns the external floor in
        // its broker domain. This entrance permits ONLY that same M5 digest;
        // broker SQL, M2/M3 work and M4 renames gain no write capability here.
        let kind=match store {"candidate"=>"marker","inspection"|"broker"=>"floor",_=>return Err("migration_capacity_store".into())};
        if kind=="floor" {book.verify_migration_floor_domain(self.original(),self.admission.state(),store)?;}
        need(raw_digest(&canonical(&json!({"stage":"M5","kind":kind,"intent":v,"bridge":reference}))?)==digest,
            "migration_original_write_required")?;
        native(||{
            need(self.admission.candidate_location()?==self.admission.source(),"migration_path_switch_required")?;
            Ok(self.admission.check_for_write()?)
        })?;
        Ok(1)
    }
    fn data(&self,store:&str)->Result<PathBuf> {
        native(||Ok(match store {
            "archive"=>self.admission.archive().to_path_buf(),
            "candidate"=>self.admission.candidate_location()?,
            "inspection"=>self.admission.state().to_path_buf(),
            "broker"=>self.admission.source_location()?,
            _=>return Err("migration_capacity_store".into()),
        }))
    }
}
fn command(q:&Value,seq:u64)->Result<(&str,&Value)> {
    keys(q,&["schema","sequence","action","arguments"])?;
    need(q["schema"]=="climax.migration-capacity-command/1" && q["sequence"]==seq,"migration_capacity_sequence")?;
    Ok((text(&q["action"])?,&q["arguments"]))
}
fn serve(pins:&Pins,book:&Book,stream:&mut UnixStream)->Result<()> {
    for seq in 0..4096u64 {
        let q=receive(stream)?;let (action,a)=command(&q,seq)?;pins.check()?;
        let value=match action {
            "close"=>{keys(a,&[])?;send(stream,&response(&q,"complete",Value::Null)?)?;return Ok(());},
            "qualification"=>{keys(a,&[])?;book.qualification()?},
            "policy_reference"=>{keys(a,&[])?;book.policy_reference()?},
            "lookup"|"profile"|"admission_receipt"=>{
                keys(a,&["original"])?;pins.allowed_read(&a["original"])?;
                match action {"lookup"=>book.lookup(&a["original"])?,"profile"=>book.profile(&a["original"])?,
                    _=>book.admission_receipt(&a["original"])?}
            },
            "qualified_profile"=>{keys(a,&["name"])?;pins.allocation()?;
                need(a["name"]==pins.admission.value()["capacity"]["profile"],"migration_capacity_profile")?;
                book.qualified_profile(text(&a["name"])?)?},
            "qualified_limits"=>{keys(a,&["store"])?;pins.allocation()?;
                need(["candidate","archive","inspection","broker"].contains(&text(&a["store"])?),"migration_capacity_store")?;
                book.qualified_limits(text(&a["store"])?)?},
            "verify_native_store"=>{
                keys(a,&["original","store","data","owner"])?;pins.allowed_read(&a["original"])?;
                let domain=text(&a["store"])?;let data=pins.data(domain)?;
                need(a["data"]==json!(data) && a["owner"]==pins.admission.value()["owner"],"migration_capacity_store")?;
                book.verify_native_store(&a["original"],domain,&data,&a["owner"])?;Value::Null
            },
            "begin"|"allocate_part"|"admit"=>{
                pins.allocation()?;
                match action {
                    "begin"=>{keys(a,&["usage"])?;book.begin(pins.original(),
                        text(&pins.admission.value()["capacity"]["profile"])?,&a["usage"])?},
                    "allocate_part"=>{keys(a,&["store"])?;
                        need(["candidate","archive","inspection","broker"].contains(&text(&a["store"])?),"migration_capacity_store")?;
                        book.allocate_part(pins.original(),text(&a["store"])?)?},
                    _=>{keys(a,&["usage"])?;book.admit(pins.original(),&a["usage"])?},
                }
            },
            "write"|"recover"=>{
                keys(a,&["store","write_digest","peak","inodes"])?;
                let domain=text(&a["store"])?;let digest=text(&a["write_digest"])?;
                let inodes=pins.write(book,domain,digest)?;
                let row=book.lookup(pins.original())?;
                let part=row["parts"].as_array().ok_or("capacity_parts")?.iter().find(|p|p["store"]==domain).ok_or("capacity_part")?;
                if action=="write" {
                    need(a["peak"]==part["remaining"] && a["inodes"]==inodes,"migration_capacity_bounds")?;
                    book.write_bound(pins.original(),domain,uint(&part["remaining"])?,inodes,Some(digest),||{
                        pins.check().map_err(|e|e.to_string())?;
                        send(stream,&response(&q,"ready",Value::Null).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
                        let done=receive(stream).map_err(|e|e.to_string())?;
                        check_response(&q,&done,"written").map_err(|e|e.to_string())?;
                        climax_ipc::need(done["detail"].is_null(),"migration_capacity_completion")?;
                        pins.check().map_err(|e|e.to_string())?;Ok(())
                    })?;
                } else {
                    need(a["peak"].is_null() && a["inodes"].is_null(),"migration_capacity_bounds")?;
                    book.recover_storage_write_bound(pins.original(),domain,Some(digest),|pending|{
                        pins.check().map_err(|e|e.to_string())?;
                        send(stream,&response(&q,"ready",pending.clone()).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
                        let done=receive(stream).map_err(|e|e.to_string())?;
                        check_response(&q,&done,"recovered").map_err(|e|e.to_string())?;
                        pins.check().map_err(|e|e.to_string())?;Ok(((),done["detail"].clone()))
                    })?;
                }
                Value::Null
            },
            _=>return Err("migration_capacity_action".into()),
        };
        pins.check()?;send(stream,&response(&q,"complete",value)?)?;
    }
    Err("migration_capacity_session_bound".into())
}
#[allow(unsafe_code)]
pub fn entry()->Result<()> {
    need(climax_ipc::platform::current().is_ok()
        && rustix::process::geteuid().is_root() && !rustix::process::getuid().is_root(),"migration_mediator_required")?;
    let args=std::env::args().skip(1).collect::<Vec<_>>();
    need(args.len()==2 && args[0]=="--migration-capacity","migration_capacity_arguments")?;
    let fd=args[1].parse::<i32>()?;need(fd>=3,"migration_capacity_descriptor")?;
    let mut stream=unsafe {
        rustix::fs::fcntl_getfl(rustix::fd::BorrowedFd::borrow_raw(fd))?;
        let stream=UnixStream::from_raw_fd(fd);
        need(stream.local_addr()?.is_unnamed() && stream.peer_addr()?.is_unnamed(),"migration_capacity_socket")?;
        need(libc::close_range(3,u32::MAX,libc::CLOSE_RANGE_CLOEXEC as i32)==0
            && libc::prctl(libc::PR_SET_DUMPABLE,0,0,0,0)==0,"migration_capacity_protection")?;
        stream
    };
    rustix::process::setrlimit(rustix::process::Resource::Core,rustix::process::Rlimit{current:Some(0),maximum:Some(0)})?;
    timeout(&stream)?;
    let request=receive(&mut stream)?;let pins=Pins::load(&stream,&request)?;
    let book=pins.admission.capacity_mediated()?;pins.check()?;
    send(&mut stream,&response(&request,"ready",Value::Null)?)?;
    serve(&pins,&book,&mut stream)
}

struct Session {stream:UnixStream,child:Option<Child>,sequence:u64,failed:bool}
impl Drop for Session {
    fn drop(&mut self) {
        let _=self.stream.shutdown(std::net::Shutdown::Both);
        if let Some(child)=self.child.take(){super::transport::finish_child(child);}
    }
}
impl Session {
    #[allow(unsafe_code)]
    fn open(admission:&MigrationAdmission)->Result<Self> {
        admission.check()?;
        need(!rustix::process::geteuid().is_root(),"migration_native_owner_required")?;
        super::transport::check_reapers()?;
        let mediation=MigrationMediation::open(admission)?;
        let helper=path(&mediation.value()["launcher"]["path"])?;
        let image=crate::workload::protected_path(helper,0,false,false)?;
        need(image.metadata()?.mode()&0o7777==0o4755 && actual(&image)?==mediation.value()["launcher"]["sha256"],
            "migration_capacity_helper")?;
        let mut leases=Vec::new();
        for name in [climax_ipc::migration::INSTALLER_DESCRIPTOR_ENV,
            climax_ipc::host_custody::DESCRIPTOR_ENV,climax_ipc::migration::WRITER_DESCRIPTOR_ENV,
            climax_ipc::migration::SOURCE_DESCRIPTOR_ENV,climax_ipc::migration::CANDIDATE_DESCRIPTOR_ENV,
            climax_ipc::migration::ARCHIVE_DESCRIPTOR_ENV] {
            let raw=match std::env::var(name) {
                Ok(raw)=>raw,Err(std::env::VarError::NotPresent) if name==climax_ipc::migration::ARCHIVE_DESCRIPTOR_ENV=>continue,
                _=>return Err("migration_inherited_lease_required".into()),
            };
            need(!raw.is_empty() && raw.bytes().all(|b|b.is_ascii_digit()),"migration_inherited_lease_required")?;
            let fd=raw.parse::<i32>()?;need(fd>=3,"migration_inherited_lease_required")?;
            let duplicate=unsafe{libc::fcntl(fd,libc::F_DUPFD_CLOEXEC,3)};
            need(duplicate>=3,"migration_inherited_lease_required")?;
            // The successful duplicate is owned once. The server independently
            // verifies each held description against the original root intent.
            leases.push((name,unsafe{File::from_raw_fd(duplicate)}));
        }
        let (stream,child_stream)=UnixStream::pair()?;timeout(&stream)?;
        let fd=child_stream.as_raw_fd();let mut command=Command::new(helper);
        command.args(["--migration-capacity",&fd.to_string()]).env_clear()
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        for (name,file) in &leases {command.env(name,file.as_raw_fd().to_string());}
        let mut keep=leases.iter().map(|(_,f)|f.as_raw_fd()).collect::<Vec<_>>();keep.push(fd);
        unsafe{command.pre_exec(move||{
            if libc::close_range(3,u32::MAX,libc::CLOSE_RANGE_CLOEXEC as i32)!=0 {return Err(io::Error::last_os_error());}
            for fd in &keep {if libc::fcntl(*fd,libc::F_SETFD,0)<0{return Err(io::Error::last_os_error());}}
            Ok(())
        });}
        let child=command.spawn()?;drop(child_stream);
        let mut out=Self{stream,child:Some(child),sequence:0,failed:false};
        let request=json!({"schema":SCHEMA,"intent":admission.intent_path(),"owner":admission.value()["owner"],"stage":admission.stage()});
        send(&mut out.stream,&request)?;
        let reply=receive(&mut out.stream)?;check_response(&request,&reply,"ready")?;
        need(reply["detail"].is_null(),"migration_capacity_response")?;
        mediation.check()?;admission.check()?;Ok(out)
    }
    fn request(&mut self,action:&str,args:Value)->Result<Value> {
        need(!self.failed && self.sequence<4096,"migration_capacity_session_uncertain")?;
        let request=json!({"schema":"climax.migration-capacity-command/1","sequence":self.sequence,"action":action,"arguments":args});
        // A send or acknowledgement failure permanently closes this session.
        self.failed=true;send(&mut self.stream,&request)?;Ok(request)
    }
    fn response(&mut self,request:&Value,stage:&str)->Result<Value> {
        let reply=receive(&mut self.stream)?;check_response(request,&reply,stage)?;
        Ok(reply["detail"].clone())
    }
    fn complete(&mut self,request:&Value)->Result<Value> {
        let value=self.response(request,"complete")?;
        self.sequence+=1;self.failed=false;Ok(value)
    }
    fn query(&mut self,action:&str,args:Value)->Result<Value> {
        let q=self.request(action,args)?;self.complete(&q)
    }
}
/// Native facade, retaining the helper and its exclusive Book gate. A missing
/// acknowledgement is an error; dropping this value never settles or retires.
pub struct MigrationBook<'a> {admission:&'a MigrationAdmission,session:RefCell<Session>}
impl<'a> MigrationBook<'a> {
    pub fn open(admission:&'a MigrationAdmission)->climax_ipc::Result<Self> {
        let session=Session::open(admission).map_err(|e|e.to_string())?;
        Ok(Self{admission,session:RefCell::new(session)})
    }
    fn query(&self,action:&str,args:Value)->climax_ipc::Result<Value> {
        self.admission.check()?;
        let result=self.session.borrow_mut().query(action,args).map_err(|e|e.to_string())?;
        self.admission.check()?;Ok(result)
    }
    pub fn qualification(&self)->climax_ipc::Result<Value> {self.query("qualification",json!({}))}
    pub fn policy_reference(&self)->climax_ipc::Result<Value> {self.query("policy_reference",json!({}))}
    pub fn lookup(&self,original:&Value)->climax_ipc::Result<Value> {self.query("lookup",json!({"original":original}))}
    pub fn profile(&self,original:&Value)->climax_ipc::Result<Value> {self.query("profile",json!({"original":original}))}
    pub fn admission_receipt(&self,original:&Value)->climax_ipc::Result<Value> {self.query("admission_receipt",json!({"original":original}))}
    pub fn qualified_profile(&self,name:&str)->climax_ipc::Result<Value> {self.query("qualified_profile",json!({"name":name}))}
    pub fn qualified_limits(&self,store:&str)->climax_ipc::Result<Value> {self.query("qualified_limits",json!({"store":store}))}
    fn original(&self,original:&Value)->climax_ipc::Result<()> {
        climax_ipc::need(*original==self.admission.value()["capacity"]["original"],"migration_capacity_original")
    }
    pub fn begin(&self,original:&Value,profile:&str,usage:&Value)->climax_ipc::Result<Value> {
        self.original(original)?;
        climax_ipc::need(self.admission.value()["capacity"]["profile"]==profile,"migration_capacity_profile")?;
        self.query("begin",json!({"usage":usage}))
    }
    pub fn allocate_part(&self,original:&Value,store:&str)->climax_ipc::Result<Value> {
        self.original(original)?;self.query("allocate_part",json!({"store":store}))
    }
    pub fn admit(&self,original:&Value,usage:&Value)->climax_ipc::Result<Value> {
        self.original(original)?;self.query("admit",json!({"usage":usage}))
    }
    pub fn verify_native_store(&self,original:&Value,store:&str,data:&Path,owner:&Value)->climax_ipc::Result<()> {
        let value=self.query("verify_native_store",json!({"original":original,"store":store,"data":data,"owner":owner}))?;
        climax_ipc::need(value.is_null(),"migration_capacity_response")
    }
    pub fn write_bound<T>(&self,original:&Value,store:&str,peak:u64,inodes:u64,digest:Option<&str>,
        write:impl FnOnce()->climax_ipc::Result<T>)->climax_ipc::Result<T> {
        self.original(original)?;self.admission.check_for_write()?;
        let digest=digest.ok_or("migration_original_write_required")?;
        let mut session=self.session.borrow_mut();
        let q=session.request("write",json!({"store":store,"write_digest":digest,"peak":peak,"inodes":inodes})).map_err(|e|e.to_string())?;
        let ready=session.response(&q,"ready").map_err(|e|e.to_string())?;
        climax_ipc::need(ready.is_null(),"migration_capacity_response")?;
        self.admission.check()?;let result=write()?;self.admission.check()?;
        send(&mut session.stream,&response(&q,"written",Value::Null).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        let ack=session.complete(&q).map_err(|e|e.to_string())?;
        climax_ipc::need(ack.is_null(),"migration_capacity_response")?;Ok(result)
    }
    pub fn recover_storage_write_bound<T>(&self,original:&Value,store:&str,digest:Option<&str>,
        recover:impl FnOnce(&Value)->climax_ipc::Result<(T,Value)>)->climax_ipc::Result<T> {
        self.original(original)?;self.admission.check_for_write()?;
        let digest=digest.ok_or("migration_original_write_required")?;
        let mut session=self.session.borrow_mut();
        let q=session.request("recover",json!({"store":store,"write_digest":digest,"peak":null,"inodes":null})).map_err(|e|e.to_string())?;
        let pending=session.response(&q,"ready").map_err(|e|e.to_string())?;
        climax_ipc::need(pending["original"]==*original && pending["transfer"]["store"]==store
            && pending["transfer"]["write_digest"]==digest,"migration_original_write_required")?;
        self.admission.check()?;let (result,proof)=recover(&pending)?;self.admission.check()?;
        send(&mut session.stream,&response(&q,"recovered",proof).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        let ack=session.complete(&q).map_err(|e|e.to_string())?;
        climax_ipc::need(ack.is_null(),"migration_capacity_response")?;Ok(result)
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;
    #[test]
    fn migration_helper_is_transaction_scoped() {
        assert_eq!(mediation_helper_path("update-a_1").unwrap(),Path::new("/usr/libexec/climax/migration/update-a_1/climax-workload-launcher"));
        for bad in ["", ".", "..", "a/b", "/tmp/helper", "-a", "a.b"] {
            assert!(mediation_helper_path(bad).is_err());
        }
        assert!(mediation_helper_path(&"a".repeat(65)).is_err());
    }
}

#[cfg(test)]
mod manifest_tests {
    use super::*;
    #[test]
    fn authenticated_production_manifest_exceeds_ipc_array_limit() {
        let files=(0..5471).map(|n|json!({"path":format!("runtime/lib/asset-{n}"),
            "sha256":"a".repeat(64),"mode":0o555})).collect::<Vec<_>>();
        let value=json!({"schema":"climax.production-package/1","files":files});
        let raw=serde_json::to_vec(&value).unwrap();
        assert!(raw.len()<16_777_216);
        // Negative proof: the old production call rejects this valid shape.
        assert_eq!(climax_ipc::decode(&raw).unwrap_err().to_string(),"bounds_exceeded");
        assert_eq!(authenticated_manifest(&raw,&json!(raw_digest(&raw))).unwrap(),value);
    }
    #[test]
    fn manifest_requires_digest_and_valid_json() {
        let raw=br#"{"files":[]}"#;
        assert!(authenticated_manifest(raw,&json!("0".repeat(64))).is_err());
        let bad=b"{invalid";
        assert!(authenticated_manifest(bad,&json!(raw_digest(bad))).is_err());
    }
    #[test]
    fn manifest_retains_sixteen_mib_file_bound() {
        let raw=vec![b' ';16_777_217];
        assert_eq!(authenticated_manifest(&raw,&json!(raw_digest(&raw))).unwrap_err().to_string(),
            "migration_capacity_manifest_bounds");
    }
}
