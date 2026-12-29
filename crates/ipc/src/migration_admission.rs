//! A stopped-cohort migration uses the existing installer and host leases.
//! This capability cannot initialize a fresh owner or admit a command. Root
//! publishes one immutable intent; its original transaction is required on
//! every recovery invocation, including after either selected-path rename.
use super::*;
use crate::{keys,text,production,host_custody::HostCustody};
use std::path::Component;
use std::os::fd::AsFd;

pub const WRITER_DESCRIPTOR_ENV:&str="CLIMAX_MIGRATION_WRITER_FD";
pub const SOURCE_DESCRIPTOR_ENV:&str="CLIMAX_MIGRATION_SOURCE_FD";
pub const CANDIDATE_DESCRIPTOR_ENV:&str="CLIMAX_MIGRATION_CANDIDATE_FD";
pub const ARCHIVE_DESCRIPTOR_ENV:&str="CLIMAX_MIGRATION_ARCHIVE_FD";
fn inherited(name:&str)->Result<File> {
    let raw=std::env::var(name).map_err(|_|"migration_inherited_lease_required")?;
    need(!raw.is_empty() && raw.bytes().all(|b|b.is_ascii_digit()),"migration_inherited_lease_required")?;
    crate::host_custody::duplicate_fd(raw.parse().map_err(|_|"migration_inherited_lease_required")?)
}
const FENCE:&str="climax.broker-migration-fence/1";

fn read_root(path:&Path,schema:&str)->Result<ProtectedRootRecord> {
    let raw=crate::read_regular(path,MAX_BRIDGE as usize)?;
    ProtectedRootRecord::open_owned(path,&raw_digest(&raw),0,schema)
}
pub(super) fn lease_identity(m:&fs::Metadata)->Value {
    json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode(),"links":m.nlink(),"bytes":m.len()})
}
fn absolute(value:&Value)->Result<PathBuf> {
    let path=PathBuf::from(text(value)?);
    need(path.is_absolute() && path.components().skip(1).all(|part|matches!(part,Component::Normal(_))),"migration_path")?;
    Ok(path)
}

// Measured qualification bounds are checked before hashing/replaying a source.
// A nominal 16 MiB head limit alone does not bound complete /1 history work.
fn source_envelope(e:&Value,source:&Value)->Result<()> {
    keys(e,&["schema","measurement_sha256","max_source_bytes","max_history_rows","max_history_payload_bytes",
        "max_current_image_bytes","max_completed_image_bytes","owners"])?;
    need(e["schema"]=="climax.broker-migration-qualification/1","migration_qualification_required")?;
    climax_contracts::schema::validate(&e["measurement_sha256"],"digest")?;
    for name in ["max_source_bytes","max_history_rows","max_history_payload_bytes",
        "max_current_image_bytes","max_completed_image_bytes"] {
        need(crate::uint(&e[name])? > 0,"migration_measured_bounds")?;
    }
    let rows=source["files"].as_object().ok_or("migration_source_files")?;
    let total=rows.values().try_fold(0u64,|sum,row|sum.checked_add(crate::uint(&row["identity"]["bytes"])?)
        .ok_or_else(||"migration_measured_bounds".to_owned()))?;
    let count=crate::uint(&source["floor"]["revision"])?.checked_add(1).ok_or("migration_measured_bounds")?;
    need(total<=crate::uint(&e["max_source_bytes"])? && count<=crate::uint(&e["max_history_rows"])?,
        "migration_measured_bounds")?;
    need(crate::uint(&e["max_current_image_bytes"])?<=crate::uint(&e["max_completed_image_bytes"])?
        && crate::uint(&e["max_completed_image_bytes"])?<=16*1024*1024,"migration_image_headroom")
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Stage { Write, Inspection, Allocation }

#[derive(Debug)]
pub struct MigrationAdmission {
    intent:ProtectedRootRecord, guard:ProtectedRootRecord, custody:HostCustody,
    state:PathBuf, source:PathBuf, candidate:PathBuf, archive:PathBuf, retained:PathBuf,
    // Close only. Never unlock a description shared with the root controller.
    installer:File,
    lifecycle:LifecycleLease, source_writer:StoreLease, candidate_writer:StoreLease, image:ReaderImage,
    source_files:SourceFiles, candidate_files:CandidateFiles, stage:Stage,
}
impl MigrationAdmission {
    pub fn open(intent_path:&Path,owner:&Value)->Result<Self> {
        Self::open_native(intent_path,owner,Stage::Write,None)
    }
    /// Read-only selected-state inspection may follow the root-bound existing
    /// activation journal. It never receives materialization/publication authority.
    pub fn open_inspection(intent_path:&Path,owner:&Value)->Result<Self> {
        Self::open_native(intent_path,owner,Stage::Inspection,None)
    }
    /// Allocation-only M1 capability. The root guard already fences dispatch;
    /// the final immutable intent is sealed only after actual durable receipts.
    /// This cannot import, publish paths/floors or inspect an activated candidate.
    pub fn open_allocation(intent_path:&Path,owner:&Value)->Result<Self> {
        Self::open_native(intent_path,owner,Stage::Allocation,None)
    }
    /// Only the single-threaded setuid bookkeeping helper may validate its
    /// already root-pinned direct parent's image while using native credentials.
    /// An ordinary native process has no saved root UID and cannot select an
    /// alternate executable through this entrance.
    #[allow(unsafe_code)]
    pub fn open_mediated(intent_path:&Path,owner:&Value,stage:&str,reader:&Path)->Result<Self> {
        let (mut real,mut effective,mut saved)=(0,0,1);
        need(unsafe{libc::getresuid(&mut real,&mut effective,&mut saved)}==0
            && real!=0 && real==effective && saved==0,"migration_mediator_required")?;
        let stage=match stage {"allocation"=>Stage::Allocation,"write"=>Stage::Write,
            "inspection"=>Stage::Inspection,_=>return Err("migration_stage".into())};
        Self::open_native(intent_path,owner,stage,Some(reader))
    }
    pub fn stage(&self)->&'static str {match self.stage {
        Stage::Allocation=>"allocation",Stage::Write=>"write",Stage::Inspection=>"inspection"}}
    pub fn intent_path(&self)->PathBuf {PathBuf::from(self.guard.value()["intent"].as_str().unwrap())}
    fn open_native(intent_path:&Path,owner:&Value,stage:Stage,reader:Option<&Path>)->Result<Self> {
        need(!rustix::process::geteuid().is_root() && rustix::process::getuid()==rustix::process::geteuid(),
            "migration_native_owner_required")?;
        let installer=inherited(INSTALLER_DESCRIPTOR_ENV)?;let writer=inherited(WRITER_DESCRIPTOR_ENV)?;
        let source=inherited(SOURCE_DESCRIPTOR_ENV)?;let candidate=inherited(CANDIDATE_DESCRIPTOR_ENV)?;
        // Root retains this same host-controller description through child
        // failure. Migration may not implicitly create a fresh launcher lock.
        need(crate::host_custody::inherited_descriptor()?.is_some(),"migration_host_lease_required")?;
        Self::open_with(intent_path,owner,Path::new(ROOT_GUARD),installer,writer,source,candidate,stage,reader)
    }
    fn open_with(intent_path:&Path,owner:&Value,guard_path:&Path,installer:File,writer:File,source_lease:File,candidate_lease:File,stage:Stage,reader:Option<&Path>)->Result<Self> {
        let guard=read_root(guard_path,GUARD_SCHEMA)?;
        let g=guard.value();keys(g,&["schema","transaction_id","state","intent","installer_lease"])?;
        need(absolute(&g["intent"])?==intent_path,"migration_original_intent_required")?;
        let record_path=if stage==Stage::Allocation {intent_path.with_extension("preflight.json")} else {intent_path.to_path_buf()};
        let intent=read_root(&record_path,if stage==Stage::Allocation {PREFLIGHT} else {INTENT})?;
        if stage==Stage::Allocation {
            // Lost allocation acknowledgement resumes the preflight only until
            // root seals the final intent. Afterwards use that original intent.
            match fs::symlink_metadata(intent_path) {
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
                _=>return Err("migration_final_intent_already_published".into()),
            }
        }
        let v=intent.value();
        keys(v,&["schema","transaction_id","hostname","state","owner","source","archive","candidate",
            "retained_source","reader","eligibility","capacity","guard_sha256","installer_lease","lifecycle","conversion"])?;
        climax_contracts::schema::validate(&v["transaction_id"],"id")?;
        climax_contracts::schema::validate(&v["owner"],"component")?;
        need(v["transaction_id"]==g["transaction_id"] && v["state"]==g["state"] && v["owner"]==*owner
            && v["guard_sha256"]==guard.digest && v["installer_lease"]==g["installer_lease"] && v["conversion"]==1,
            "migration_original_intent_required")?;
        production::hostname(&v["hostname"])?;
        let state=absolute(&v["state"])?;crate::private_root(&state)?;
        need(fs::canonicalize(&state).map_err(err)?==state && state.file_name().is_some_and(|s|s=="state"),"migration_path")?;
        let custody=HostCustody::open(state.parent().ok_or("migration_path")?)?;
        let source=absolute(&v["source"]["path"])?;
        let candidate=absolute(&v["candidate"]["path"])?;
        let archive=absolute(&v["archive"]["path"])?;
        let retained=absolute(&v["retained_source"])?;
        let candidate_name=format!(".broker-migration-{}",text(&v["transaction_id"])?);
        need(source==state.join("broker") && candidate==state.join(candidate_name),"migration_path")?;
        let paths=[&source,&candidate,&archive,&retained];
        for (i,path) in paths.iter().enumerate() {
            for other in paths.iter().skip(i+1) {need(!path.starts_with(other) && !other.starts_with(path),"migration_path_overlap")?;}
        }
        keys(&v["source"],&["path","root","files","floor","floor_file"])?;
        keys(&v["candidate"],&["path","root","files"])?;
        keys(&v["archive"],&["path","root","manifest_path","preparation_root","original_root","original_preparation_root","prepared_files"])?;
        absolute(&v["archive"]["manifest_path"])?;
        for (before,after) in [("preparation_root","root"),("original_preparation_root","original_root")] {
            let old=&v["archive"][before];let new=&v["archive"][after];
            keys(old,&["dev","ino","uid","gid","mode"])?;keys(new,&["dev","ino","uid","gid","mode"])?;
            need(old["dev"]==new["dev"] && old["ino"]==new["ino"] && old["uid"]==v["source"]["root"]["uid"]
                && old["mode"]==0o40700 && new["uid"]==0 && new["gid"]==0 && new["mode"]==0o40755,
                "migration_archive_custody_transition")?;
        }
        keys(&v["reader"],&["release_sha256","broker_image_sha256","capabilities"])?;
        for key in ["release_sha256","broker_image_sha256"] {climax_contracts::schema::validate(&v["reader"][key],"digest")?;}
        need(v["reader"]["capabilities"]==json!(["broker.checkpoint/1","broker.migrated-history/1"]),"migration_reader")?;
        source_envelope(&v["eligibility"],&v["source"])?;
        let current=std::env::current_exe().map_err(err)?;
        let image=ReaderImage::open(reader.unwrap_or(&current),&v["reader"]["broker_image_sha256"])?;
        let source_writer=StoreLease::open_locations(&[&source,&retained],source_lease,&v["source"]["root"],&v["source"]["files"]["writer.lock"]["identity"])?;
        let candidate_writer=StoreLease::open_locations(&[&candidate,&source],candidate_lease,&v["candidate"]["root"],&v["candidate"]["files"]["writer.lock"])?;
        let source_files=SourceFiles::open(&source_writer.check_any(&[&source,&retained])?,&v["source"]["files"])?;
        let candidate_files=CandidateFiles::open(&candidate_writer.check_any(&[&candidate,&source])?,&v["candidate"]["files"])?;
        // Capacity is separately revalidated against the durable reservation
        // book by the native importer. An intent is not an allocation receipt.
        keys(&v["capacity"],if stage==Stage::Allocation {&["policy","original","profile"]} else {&["policy","original","admission_sha256"]})?;
        keys(&v["capacity"]["policy"],&["custody","path","sha256","identity"])?;
        absolute(&v["capacity"]["policy"]["path"])?;
        climax_contracts::schema::validate(&v["capacity"]["policy"]["sha256"],"digest")?;
        if stage==Stage::Allocation {climax_contracts::schema::validate(&v["capacity"]["profile"],"id")?;}
        else {climax_contracts::schema::validate(&v["capacity"]["admission_sha256"],"digest")?;}
        let native_root=state.parent().ok_or("migration_path")?;
        let fence=json!({"schema":FENCE,"transaction_id":v["transaction_id"],
            "intent":intent_path,"guard_sha256":guard.digest});
        let activation=if stage==Stage::Inspection {super::activation::ActivationInspection::open(&intent,native_root,&fence)?} else {None};
        let lifecycle=LifecycleLease::open(native_root,writer,&v["lifecycle"],&fence,activation)?;
        installer.try_lock().map_err(|_|"migration_installer_busy")?;
        let out=Self{intent,guard,custody,state,source,candidate,archive,retained,installer,lifecycle,source_writer,candidate_writer,image,source_files,candidate_files,stage};out.check()?;Ok(out)
    }
    pub fn check(&self)->Result<()> {
        self.guard.check()?;self.intent.check()?;self.custody.check()?;self.lifecycle.check()?;self.image.check()?;
        if self.stage==Stage::Allocation {
            match fs::symlink_metadata(Path::new(text(&self.guard.value()["intent"])?)) {
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
                _=>return Err("migration_final_intent_already_published".into()),
            }
        }
        let source=self.source_writer.check_any(&[&self.source,&self.retained])?;
        let candidate=self.candidate_writer.check_any(&[&self.candidate,&self.source])?;
        self.source_files.check(&source)?;self.candidate_files.check(&candidate)?;
        let archive=fs::symlink_metadata(&self.archive).map_err(err)?;
        need(archive.is_dir() && !archive.file_type().is_symlink() && archive.mode()&0o022==0
            && (same_identity(&archive,&self.value()["archive"]["root"])
                || same_identity(&archive,&self.value()["archive"]["preparation_root"])),"migration_archive_intent_changed")?;
        for parent in self.archive.parent().ok_or("migration_path")?.ancestors() {
            let m=fs::symlink_metadata(parent).map_err(err)?;
            need(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0
                && (m.mode()&0o022==0 || m.mode()&0o1000!=0),"migration_archive_parent_custody")?;
        }
        let m=self.installer.metadata().map_err(err)?;
        need(m.is_file() && m.uid()==0 && m.nlink()==1 && m.mode()&0o7777==0o600 && m.len()==0
            && lease_identity(&m)==self.intent.value()["installer_lease"]
            && lease_identity(&fs::symlink_metadata(INSTALLER_LEASE_PATH).map_err(err)?)==lease_identity(&m),
            "migration_installer_lease_changed")
    }
    pub fn check_for_write(&self)->Result<()> {
        need(self.stage==Stage::Write,"migration_read_only_admission")?;self.check()
    }
    pub fn check_inspection_bridge(&self,bridge:&Value)->Result<()> {
        self.check()?;
        if let Some(activation)=&self.lifecycle.activation {
            need(activation.bridge()==bridge,"migration_activation_bridge")?;
        }
        Ok(())
    }
    /// M2/M3 may only materialize while the original /1 is still selected and
    /// the candidate remains staged. The independently retained old floor is
    /// checked through an exact held inode, not inferred from the source DB.
    pub fn check_materialization(&self)->Result<()> {
        self.check_for_write()?;self.check_legacy_source()
    }
    /// Exact selected /1 plus independently pinned floor, usable only by the
    /// original allocation or materialization capability before M4.
    pub fn check_legacy_source(&self)->Result<()> {
        need(self.stage!=Stage::Inspection,"migration_read_only_admission")?;self.check()?;
        self.source_writer.check_any(&[&self.source])?;self.candidate_writer.check_any(&[&self.candidate])?;
        self.check_pinned_original_floor()?;
        for name in ["broker-floor.pending","broker-floor.json.pending"] {
            match fs::symlink_metadata(self.state.join(name)) {Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
                _=>return Err("migration_source_floor_pending".into())}
        }
        self.check()
    }
    /// Valid both before and after M4. This checks the independently pinned
    /// original floor; a same-value inode substitution is not an old floor.
    pub fn check_original_floor(&self)->Result<()> {
        self.check_for_write()?;self.check_pinned_original_floor()
    }
    fn check_pinned_original_floor(&self)->Result<()> {
        self.check()?;
        let expected=&self.value()["source"]["floor_file"];
        let floor=SourceFile::open(&self.state.join("broker-floor.json"),expected)?;
        need(production::load(&self.state.join("broker-floor.json"))?==self.value()["source"]["floor"],"migration_independent_floor_changed")?;
        floor.check(&self.state.join("broker-floor.json"))?;self.check()
    }
    /// Open the actual shared reservation gate and verify the immutable
    /// acknowledgement made before the stopped-cohort intent was published.
    pub fn capacity(&self)->Result<crate::completion_capacity::Book> {
        need(self.stage!=Stage::Allocation,"migration_allocation_only")?;
        let book=self.open_capacity()?;let c=&self.value()["capacity"];
        need(raw_digest(&canonical(&book.admission_receipt(&c["original"])?)?)==c["admission_sha256"],"migration_capacity_admission_changed")?;
        self.check()?;Ok(book)
    }
    pub fn allocation_capacity(&self)->Result<crate::completion_capacity::Book> {
        need(self.stage==Stage::Allocation,"migration_allocation_capability_required")?;
        self.check_legacy_source()?;self.open_capacity()
    }
    fn open_capacity(&self)->Result<crate::completion_capacity::Book> {
        self.check()?;let book=self.open_capacity_record()?;self.check()?;Ok(book)
    }
    /// The root helper surrounds this call with the same native lease check.
    /// No path, owner, bound or policy is accepted from a socket request.
    pub fn capacity_mediated(&self)->Result<crate::completion_capacity::Book> {
        need(rustix::process::geteuid().is_root() && !rustix::process::getuid().is_root(),
            "migration_mediator_required")?;
        let book=self.open_capacity_record()?;
        if self.stage!=Stage::Allocation {
            let c=&self.value()["capacity"];
            need(raw_digest(&canonical(&book.admission_receipt(&c["original"])?)?)==c["admission_sha256"],
                "migration_capacity_admission_changed")?;
        }
        Ok(book)
    }
    fn open_capacity_record(&self)->Result<crate::completion_capacity::Book> {
        let v=self.value();let c=&v["capacity"];let p=&c["policy"];
        let book=crate::completion_capacity::Book::open(Path::new(text(&p["path"])?),text(&p["sha256"])?)?;
        need(book.policy_reference()?==*p && book.qualification()?["release_sha256"]==v["reader"]["release_sha256"],"migration_capacity_policy_changed")?;
        let original=&c["original"];
        need(original["operation_id"]==v["transaction_id"] && original["broker"]==v["owner"]
            && original["native_owner"]==v["owner"] && original["route"]=="migration"
            && original["request_digest"]==raw_digest(&canonical(&json!({"transaction_id":v["transaction_id"],
                "source":v["source"],"reader":v["reader"],"conversion":v["conversion"]}))?),"migration_capacity_original")?;
        Ok(book)
    }
    /// Only the original retained OFD is duplicated. There is no fresh writer
    /// acquisition or LOCK_UN that could release the root controller's fence.
    pub fn candidate_lease(&self)->Result<File> {
        self.check_for_write()?;use std::os::fd::AsRawFd;
        crate::host_custody::duplicate_fd(self.candidate_writer.file.as_raw_fd())
    }
    /// M2 only: root retains the precreated archive writer description. The
    /// child may not create or acquire a replacement writer inode.
    pub fn archive_lease(&self)->Result<File> {
        self.check_materialization()?;let file=inherited(ARCHIVE_DESCRIPTOR_ENV)?;
        let held=file.metadata().map_err(err)?;let named=fs::symlink_metadata(self.archive.join("writer.lock")).map_err(err)?;
        let expected=&self.value()["archive"]["prepared_files"]["writer.lock"];
        need(held.is_file() && held.nlink()==1 && held.len()==0 && held.uid()==rustix::process::geteuid().as_raw()
            && held.mode()&0o7777==0o600 && same_identity(&held,expected) && same_identity(&named,expected)
            && (rustix::fs::fcntl_getfl(file.as_fd()).map_err(err)? & rustix::fs::OFlags::ACCMODE)==rustix::fs::OFlags::RDONLY,
            "migration_archive_writer_changed")?;
        file.try_lock().map_err(|_|"migration_archive_writer_busy")?;self.check()?;Ok(file)
    }
    pub fn source_lease(&self)->Result<File> {
        self.check_for_write()?;use std::os::fd::AsRawFd;
        crate::host_custody::duplicate_fd(self.source_writer.file.as_raw_fd())
    }
    pub fn value(&self)->&Value {self.intent.value()}
    pub fn state(&self)->&Path {&self.state}
    pub fn source(&self)->&Path {&self.source}
    pub fn source_location(&self)->Result<PathBuf> {
        self.check()?;self.source_writer.check_any(&[&self.source,&self.retained])
    }
    pub fn candidate(&self)->&Path {&self.candidate}
    pub fn candidate_location(&self)->Result<PathBuf> {
        self.check()?;self.candidate_writer.check_any(&[&self.candidate,&self.source])
    }
    pub fn archive(&self)->&Path {&self.archive}
    pub fn retained_source(&self)->&Path {&self.retained}
}

fn same_identity(m:&fs::Metadata,expected:&Value)->bool {
    expected["dev"]==m.dev() && expected["ino"]==m.ino() && expected["uid"]==m.uid()
        && expected["gid"]==m.gid() && expected["mode"]==m.mode()
}
#[derive(Debug)]
struct StoreLease {file:File,root:Value,lock:Value}
impl StoreLease {
    #[cfg(test)]
    fn open(path:&Path,file:File,root:&Value,lock:&Value)->Result<Self> {Self::open_locations(&[path],file,root,lock)}
    fn open_locations(paths:&[&Path],file:File,root:&Value,lock:&Value)->Result<Self> {
        need((rustix::fs::fcntl_getfl(file.as_fd()).map_err(err)? & rustix::fs::OFlags::ACCMODE)==rustix::fs::OFlags::RDONLY,
            "migration_writer_changed")?;
        let out=Self{file,root:root.clone(),lock:lock.clone()};out.check_any(paths)?;
        out.file.try_lock().map_err(|_|"migration_writer_busy")?;out.check_any(paths)?;Ok(out)
    }
    fn check_any(&self,paths:&[&Path])->Result<PathBuf> {
        let held=self.file.metadata().map_err(err)?;
        need(held.is_file() && held.nlink()==1 && held.len()==0 && held.mode()&0o7777==0o600
            && held.uid()==rustix::process::geteuid().as_raw()
            && same_identity(&held,&self.lock),"migration_writer_changed")?;
        let mut matches=Vec::new();
        for path in paths {
            let m=match fs::symlink_metadata(path) {Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>continue,Err(e)=>return Err(err(e))};
            if !same_identity(&m,&self.root) {continue;}
            crate::private_root(path)?;need(fs::canonicalize(path).map_err(err)?==*path,"migration_path")?;
            let named=fs::symlink_metadata(path.join("writer.lock")).map_err(err)?;
            need(named.is_file() && !named.file_type().is_symlink() && named.nlink()==1 && named.len()==0
                && same_identity(&named,&self.lock),"migration_writer_changed")?;matches.push(path.to_path_buf());
        }
        need(matches.len()==1,"migration_store_location_changed")?;Ok(matches.remove(0))
    }
}
#[derive(Debug)]
struct SourceFile {file:File,stamp:Stamp}
impl SourceFile {
    fn open(path:&Path,expected:&Value)->Result<Self> {
        keys(expected,&["identity","sha256"])?;
        let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(err)?;
        let m=file.metadata().map_err(err)?;
        need(m.is_file() && m.nlink()==1 && m.uid()==rustix::process::geteuid().as_raw() && m.mode()&0o022==0
            && same_identity(&m,&expected["identity"]) && expected["identity"]["bytes"]==m.len()
            && expected["identity"]["links"]==m.nlink(),"migration_source_changed")?;
        need(production::snapshot_stream(&mut file,None,m.len())?==expected["sha256"],"migration_source_digest")?;
        let out=Self{file,stamp:Stamp::of(&m)};out.check(path)?;Ok(out)
    }
    fn check(&self,path:&Path)->Result<()> {
        need(Stamp::of(&self.file.metadata().map_err(err)?)==self.stamp
            && Stamp::of(&fs::symlink_metadata(path).map_err(err)?)==self.stamp,"migration_source_changed")
    }
}
#[derive(Debug)]
struct SourceFiles {files:std::collections::BTreeMap<String,SourceFile>}
impl SourceFiles {
    fn open(path:&Path,expected:&Value)->Result<Self> {
        let rows=expected.as_object().ok_or("migration_source_files")?;
        need((3..=8).contains(&rows.len()) && ["FORMAT","writer.lock","broker.sqlite3"].iter().all(|n|rows.contains_key(*n)),"migration_source_files")?;
        let mut files=std::collections::BTreeMap::new();
        for (name,value) in rows {
            need(["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm",
                "broker.sqlite3-journal","offline-lease.json","offline-lease.pending"].contains(&name.as_str()),"migration_source_files")?;
            files.insert(name.clone(),SourceFile::open(&path.join(name),value)?);
        }
        need(fs::read(path.join("FORMAT")).map_err(err)?==b"climax.broker-store/1\n","migration_legacy_required")?;
        let out=Self{files};out.check(path)?;Ok(out)
    }
    fn check(&self,path:&Path)->Result<()> {
        let names=fs::read_dir(path).map_err(err)?.map(|e|e.map_err(err)?.file_name().into_string().map_err(|_|"migration_source_files".to_owned()))
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        need(names==self.files.keys().cloned().collect(),"migration_source_files")?;
        for (name,file) in &self.files {file.check(&path.join(name))?;}Ok(())
    }
}
#[derive(Debug)]
struct CandidateFiles {files:Vec<(String,File,Stamp)>}
impl CandidateFiles {
    fn open(path:&Path,expected:&Value)->Result<Self> {
        keys(expected,&["FORMAT","writer.lock","broker.sqlite3"])?;
        let mut files=Vec::new();
        for name in ["FORMAT","writer.lock","broker.sqlite3"] {
            let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path.join(name)).map_err(err)?;
            let m=file.metadata().map_err(err)?;
            need(m.is_file() && m.nlink()==1 && m.uid()==rustix::process::geteuid().as_raw() && m.mode()&0o7777==0o600
                && same_identity(&m,&expected[name]),"migration_candidate_changed")?;
            files.push((name.into(),file,Stamp::of(&m)));
        }
        let out=Self{files};out.check(path)?;Ok(out)
    }
    fn check(&self,path:&Path)->Result<()> {
        need(fs::read(path.join("FORMAT")).map_err(err)?==b"climax.broker-store/2\n","migration_candidate_format")?;
        for (name,file,stamp) in &self.files {
            let held=file.metadata().map_err(err)?;let named=fs::symlink_metadata(path.join(name)).map_err(err)?;
            if name=="broker.sqlite3" {
                need(held.is_file() && named.is_file() && held.nlink()==1 && named.nlink()==1
                    && held.len()<=64*1024*1024 && named.len()==held.len()
                    && (held.dev(),held.ino(),held.uid(),held.gid(),held.mode())==(stamp.dev,stamp.ino,stamp.uid,stamp.gid,stamp.mode)
                    && (named.dev(),named.ino(),named.uid(),named.gid(),named.mode())==(stamp.dev,stamp.ino,stamp.uid,stamp.gid,stamp.mode),"migration_candidate_changed")?;
            } else {need(Stamp::of(&held)==*stamp && Stamp::of(&named)==*stamp,"migration_candidate_changed")?;}
        }
        for entry in fs::read_dir(path).map_err(err)? {
            let entry=entry.map_err(err)?;let name=entry.file_name();let name=name.to_str().ok_or("migration_candidate_files")?;
            need(["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","broker.sqlite3-journal","MIGRATION","MIGRATION.pending"].contains(&name),"migration_candidate_files")?;
            let m=entry.metadata().map_err(err)?;
            need(m.is_file() && !entry.file_type().map_err(err)?.is_symlink() && m.nlink()==1
                && m.uid()==rustix::process::geteuid().as_raw() && m.mode()&0o022==0,"migration_candidate_changed")?;
            let limit=match name {"broker.sqlite3-wal"|"broker.sqlite3-journal"=>72*1024*1024,"broker.sqlite3-shm"=>1024*1024,"MIGRATION"|"MIGRATION.pending"=>16384,_=>64*1024*1024};
            need(m.len()<=limit,"migration_candidate_bounds")?;
        }
        Ok(())
    }
}
#[derive(Debug)]
struct ReaderImage {path:PathBuf,file:File,stamp:Stamp,parents:Vec<(PathBuf,Value)>}
impl ReaderImage {
    fn open(path:&Path,digest:&Value)->Result<Self> {
        need(path.is_absolute() && fs::canonicalize(path).map_err(err)?==path,"migration_reader_path")?;
        let mut parents=Vec::new();
        for p in path.parent().ok_or("migration_reader_path")?.ancestors() {
            let m=fs::symlink_metadata(p).map_err(err)?;
            need(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0
                && (m.mode()&0o022==0 || m.mode()&0o1000!=0),"migration_reader_custody")?;
            parents.push((p.into(),directory_identity(&m)));
        }
        let mut file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(err)?;
        let m=file.metadata().map_err(err)?;
        need(m.is_file() && m.nlink()==1 && m.uid()==0 && m.mode()&0o022==0 && m.mode()&0o111!=0
            && m.len()>0 && m.len()<=256*1024*1024,"migration_reader_custody")?;
        let actual=production::snapshot_stream(&mut file,None,m.len())?;
        need(*digest==actual,"migration_reader_image")?;
        let out=Self{path:path.into(),file,stamp:Stamp::of(&m),parents};out.check()?;Ok(out)
    }
    fn check(&self)->Result<()> {
        for (path,expected) in &self.parents {need(directory_identity(&fs::symlink_metadata(path).map_err(err)?)==*expected,"migration_reader_changed")?;}
        need(Stamp::of(&self.file.metadata().map_err(err)?)==self.stamp
            && Stamp::of(&fs::symlink_metadata(&self.path).map_err(err)?)==self.stamp,"migration_reader_changed")
    }
}

/// Retains the root controller's original native lifecycle open description.
/// Older readers already take this lock and refuse transition.json; the global
/// guard alone cannot fence an installed reader that predates migration support.
#[derive(Debug)]
struct LifecycleLease {
    root:PathBuf, writer:File, identity:Value, parents:Vec<(PathBuf,Value)>,
    fence:Option<File>, fence_stamp:Option<Stamp>, fence_bytes:Vec<u8>,
    activation:Option<super::activation::ActivationInspection>,
}
fn directory_identity(m:&fs::Metadata)->Value {
    json!([m.dev(),m.ino(),m.uid(),m.gid(),m.mode()])
}
impl LifecycleLease {
    fn open(root:&Path,writer:File,expected:&Value,fence_value:&Value,activation:Option<super::activation::ActivationInspection>)->Result<Self> {
        keys(expected,&["writer","parents","fence_sha256"])?;
        let directory=root.join("lifecycle");
        let mut parents=Vec::new();
        for path in [root.to_path_buf(),directory.clone()] {
            crate::private_root(&path)?;
            parents.push((path.clone(),directory_identity(&fs::symlink_metadata(&path).map_err(err)?)));
        }
        need(json!(parents.iter().map(|(_,pin)|pin).collect::<Vec<_>>())==expected["parents"],"migration_lifecycle_changed")?;
        let identity=lease_identity(&writer.metadata().map_err(err)?);
        need(identity==expected["writer"] && (rustix::fs::fcntl_getfl(writer.as_fd()).map_err(err)? & rustix::fs::OFlags::ACCMODE)==rustix::fs::OFlags::RDONLY,
            "migration_writer_changed")?;
        let (fence,fence_stamp,fence_bytes)=if activation.is_some() {(None,None,Vec::new())} else {
        let path=directory.join("transition.json");
        let mut fence=OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(&path).map_err(err)?;
        let meta=fence.metadata().map_err(err)?;
        need(meta.is_file() && meta.nlink()==1 && meta.uid()==rustix::process::geteuid().as_raw()
            && meta.mode()&0o7777==0o600 && meta.len()<=16384,"migration_fence_custody")?;
        let mut fence_bytes=Vec::new();(&mut fence).take(16385).read_to_end(&mut fence_bytes).map_err(err)?;
        need(fence_bytes==canonical(fence_value)? && expected["fence_sha256"]==raw_digest(&fence_bytes),"migration_fence_changed")?;
        (Some(fence),Some(Stamp::of(&meta)),fence_bytes)
        };
        let out=Self{root:root.into(),writer,identity,parents,fence,fence_stamp,fence_bytes,activation};
        out.check()?;out.writer.try_lock().map_err(|_|"migration_writer_busy")?;out.check()?;Ok(out)
    }
    fn check(&self)->Result<()> {
        for (path,identity) in &self.parents {
            crate::private_root(path)?;
            need(directory_identity(&fs::symlink_metadata(path).map_err(err)?)==*identity,"migration_lifecycle_changed")?;
        }
        let m=self.writer.metadata().map_err(err)?;
        need(m.is_file() && m.uid()==rustix::process::geteuid().as_raw()
            && m.nlink()==1 && m.len()==0 && m.mode()&0o7777==0o600
            && lease_identity(&m)==self.identity
            && lease_identity(&fs::symlink_metadata(self.root.join("lifecycle/writer.lock")).map_err(err)?)==self.identity,
            "migration_writer_changed")?;
        if let Some(activation)=&self.activation {return activation.check();}
        let fence=self.fence.as_ref().ok_or("migration_fence_changed")?;
        let stamp=self.fence_stamp.as_ref().ok_or("migration_fence_changed")?;
        need(Stamp::of(&fence.metadata().map_err(err)?)==*stamp
            && Stamp::of(&fs::symlink_metadata(self.root.join("lifecycle/transition.json")).map_err(err)?)==*stamp
            && self.fence_bytes.len() as u64==stamp.bytes,"migration_fence_changed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt,PermissionsExt};
    #[test]
    fn original_lifecycle_description_excludes_readers_and_survives_child_close() {
        use std::os::fd::AsRawFd;
        let root=std::env::temp_dir().join(format!("migration-lease-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let directory=root.join("lifecycle");fs::DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let path=directory.join("writer.lock");
        drop(OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path).unwrap());
        let parent=File::open(&path).unwrap();parent.try_lock().unwrap();
        let fence_value=json!({"schema":FENCE,"transaction_id":"original","intent":"/intent","guard_sha256":"a".repeat(64)});
        let raw=canonical(&fence_value).unwrap();
        let fence_path=directory.join("transition.json");
        use std::io::Write;
        let mut fence=OpenOptions::new().create_new(true).write(true).mode(0o600).open(&fence_path).unwrap();
        fence.write_all(&raw).unwrap();fence.sync_all().unwrap();File::open(&directory).unwrap().sync_all().unwrap();drop(fence);
        let expected=json!({"writer":lease_identity(&parent.metadata().unwrap()),
            "parents":[directory_identity(&fs::symlink_metadata(&root).unwrap()),directory_identity(&fs::symlink_metadata(&directory).unwrap())],
            "fence_sha256":raw_digest(&raw)});
        let child=LifecycleLease::open(&root,crate::host_custody::duplicate_fd(parent.as_raw_fd()).unwrap(),&expected,&fence_value,None).unwrap();
        assert!(File::open(&path).unwrap().try_lock_shared().is_err());
        drop(child);assert!(File::open(&path).unwrap().try_lock_shared().is_err());
        let child=LifecycleLease::open(&root,crate::host_custody::duplicate_fd(parent.as_raw_fd()).unwrap(),&expected,&fence_value,None).unwrap();
        fs::rename(&path,directory.join("retained.lock")).unwrap();
        drop(OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path).unwrap());
        assert_eq!(child.check().unwrap_err(),"migration_writer_changed");
        fs::remove_file(&path).unwrap();fs::rename(directory.join("retained.lock"),&path).unwrap();
        child.check().unwrap();fs::write(&fence_path,b"partial").unwrap();
        assert_eq!(child.check().unwrap_err(),"migration_fence_changed");drop(child);drop(parent);
        File::open(&path).unwrap().try_lock().unwrap();fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn migration_measured_envelope_precedes_expensive_source_io() {
        let source=json!({"files":{"broker.sqlite3":{"identity":{"bytes":65536}}},"floor":{"revision":3}});
        let e=json!({"schema":"climax.broker-migration-qualification/1","measurement_sha256":"a".repeat(64),
            "max_source_bytes":65536,"max_history_rows":4,"max_history_payload_bytes":32768,
            "max_current_image_bytes":4096,"max_completed_image_bytes":8192,"owners":{}});
        source_envelope(&e,&source).unwrap();
        for (field,value) in [("max_source_bytes",65535),("max_history_rows",3),("max_history_payload_bytes",0),
            ("max_current_image_bytes",8193),("max_completed_image_bytes",16*1024*1024+1)] {
            let mut invalid=e.clone();invalid[field]=json!(value);
            assert!(source_envelope(&invalid,&source).is_err(),"{field}");
        }
        let mut invalid=source;invalid["floor"]["revision"]=json!(u64::MAX);
        assert!(source_envelope(&e,&invalid).is_err());
    }
    #[test]
    fn migration_store_pins_allow_only_original_rename_and_preserve_parent_lease() {
        use std::os::fd::AsRawFd;
        let root=std::env::temp_dir().join(format!("migration-pins-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let source=root.join("broker");let retained=root.join("retained");
        fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
        for (name,bytes) in [("FORMAT",b"climax.broker-store/1\n".as_slice()),("writer.lock",b"".as_slice()),("broker.sqlite3",b"original-sqlite-bytes".as_slice())] {
            use std::io::Write;
            let mut file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(source.join(name)).unwrap();
            file.write_all(bytes).unwrap();file.sync_all().unwrap();
        }
        let mut files=json!({});
        for name in ["FORMAT","writer.lock","broker.sqlite3"] {files[name]=json!({"identity":lease_identity(&source.join(name).metadata().unwrap()),"sha256":raw_digest(&fs::read(source.join(name)).unwrap())});}
        let parent=File::open(source.join("writer.lock")).unwrap();parent.try_lock().unwrap();
        let writer=StoreLease::open(&source,crate::host_custody::duplicate_fd(parent.as_raw_fd()).unwrap(),
            &lease_identity(&source.metadata().unwrap()),&files["writer.lock"]["identity"]).unwrap();
        let pins=SourceFiles::open(&source,&files).unwrap();
        assert!(File::open(source.join("writer.lock")).unwrap().try_lock_shared().is_err());
        fs::rename(&source,&retained).unwrap();
        assert_eq!(writer.check_any(&[&source,&retained]).unwrap(),retained);pins.check(&retained).unwrap();
        assert!(writer.check_any(&[&source]).is_err());drop(writer);
        assert!(File::open(retained.join("writer.lock")).unwrap().try_lock_shared().is_err());
        fs::write(retained.join("broker.sqlite3"),b"changed-sqlite-bytes").unwrap();assert!(pins.check(&retained).is_err());
        drop(pins);drop(parent);fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn migration_candidate_database_growth_never_accepts_inode_or_format_substitution() {
        let root=std::env::temp_dir().join(format!("migration-candidate-pins-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut files=json!({});
        for (name,bytes) in [("FORMAT",b"climax.broker-store/2\n".as_slice()),("writer.lock",b"".as_slice()),("broker.sqlite3",b"".as_slice())] {
            use std::io::Write;
            let mut file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(root.join(name)).unwrap();
            file.write_all(bytes).unwrap();file.sync_all().unwrap();files[name]=lease_identity(&file.metadata().unwrap());
        }
        let pins=CandidateFiles::open(&root,&files).unwrap();
        fs::write(root.join("broker.sqlite3"),b"new candidate database pages").unwrap();pins.check(&root).unwrap();
        fs::rename(root.join("broker.sqlite3"),root.join("held-original-db")).unwrap();
        fs::write(root.join("broker.sqlite3"),b"new candidate database pages").unwrap();assert!(pins.check(&root).is_err());
        fs::remove_file(root.join("broker.sqlite3")).unwrap();fs::rename(root.join("held-original-db"),root.join("broker.sqlite3")).unwrap();pins.check(&root).unwrap();
        fs::write(root.join("FORMAT"),b"climax.broker-store/1\n").unwrap();assert!(pins.check(&root).is_err());
        drop(pins);fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn migration_reader_requires_actual_root_owned_image_and_retained_identity() {
        let path=fs::canonicalize("/usr/bin/true").unwrap();let digest=json!(raw_digest(&fs::read(&path).unwrap()));
        let image=ReaderImage::open(&path,&digest).unwrap();image.check().unwrap();
        assert!(ReaderImage::open(&path,&json!("a".repeat(64))).is_err());
        let root=std::env::temp_dir().join(format!("migration-reader-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();let copy=root.join("reader");
        fs::copy(&path,&copy).unwrap();fs::set_permissions(&copy,fs::Permissions::from_mode(0o755)).unwrap();
        if !rustix::process::geteuid().is_root() {assert!(ReaderImage::open(&copy,&digest).is_err());}
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn caller_owned_intent_and_installer_lock_do_not_grant_root_migration() {
        if rustix::process::geteuid().is_root() {return;}
        let root=std::env::temp_dir().join(format!("migration-admission-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let guard=root.join("guard.json");let intent=root.join("intent.json");
        let value=json!({"schema":GUARD_SCHEMA,"transaction_id":"untrusted","state":root.join("state"),
            "intent":intent,"installer_lease":{}});
        fs::write(&guard,canonical(&value).unwrap()).unwrap();
        fs::set_permissions(&guard,fs::Permissions::from_mode(0o444)).unwrap();
        fs::write(&intent,canonical(&json!({"schema":INTENT})).unwrap()).unwrap();
        fs::set_permissions(&intent,fs::Permissions::from_mode(0o444)).unwrap();
        let lease=OpenOptions::new().create_new(true).read(true).write(true).mode(0o600).open(root.join("lock")).unwrap();
        lease.try_lock().unwrap();
        let before=fs::read(&guard).unwrap();
        assert_eq!(MigrationAdmission::open_with(&intent,&json!({}),&guard,lease.try_clone().unwrap(),lease.try_clone().unwrap(),lease.try_clone().unwrap(),lease,Stage::Write,None).unwrap_err(),"migration_bridge_custody");
        assert_eq!(fs::read(&guard).unwrap(),before);
        assert!(!root.join("state").exists());fs::remove_dir_all(root).unwrap();
    }
}
