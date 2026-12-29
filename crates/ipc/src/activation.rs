//! Custody-verified installation admission. It cannot grant native authority,
//! settle an operation, restore data, or substitute a different durable owner.
use crate::{Result, err, keys, need, text, uint};
use climax_contracts::canonical::{canonical, raw_digest};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, BTreeSet}, fs::{self, File, OpenOptions},
    io::Read, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}};

#[derive(Debug)]
struct Pin { path: PathBuf, metadata: [u64; 11] }
#[derive(Debug)]
struct AncestorPin { path: PathBuf, metadata: [u64; 5] }
#[cfg(test)]
std::thread_local! { static CHECKED_PATHS: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) }; }
#[cfg(test)]
#[derive(Debug,Default,Clone,Copy)]
struct MetadataWork { absolute_pins:u64,relative_pins:u64,ancestor_checks:u64,root_opens:u64,root_fstats:u64,lookup_bytes:u64 }
#[cfg(test)]
std::thread_local! { static METADATA_WORK: std::cell::RefCell<MetadataWork> = const { std::cell::RefCell::new(MetadataWork {
    absolute_pins:0,relative_pins:0,ancestor_checks:0,root_opens:0,root_fstats:0,lookup_bytes:0 }) }; }
fn stamp(m: &fs::Metadata) -> [u64; 11] {
    [m.dev(),m.ino(),m.uid() as u64,m.gid() as u64,m.mode() as u64,m.nlink(),m.len(),
        m.mtime() as u64,m.mtime_nsec() as u64,m.ctime() as u64,m.ctime_nsec() as u64]
}
fn trusted(path: &Path) -> Result<()> {
    need(path.is_absolute() && fs::canonicalize(path).map_err(err)? == path,"activation_custody")?;
    for ancestor in path.parent().ok_or("activation_custody")?.ancestors() {
        let m=fs::symlink_metadata(ancestor).map_err(err)?;
        need(m.is_dir() && !m.file_type().is_symlink()
            && [0,rustix::process::geteuid().as_raw()].contains(&m.uid())
            && (m.mode()&0o022==0 || (m.uid()==0 && m.mode()&0o1000!=0)),"activation_custody")?;
    }
    Ok(())
}
fn file(path: &Path) -> Result<(File,Pin)> {
    trusted(path)?;let m=fs::symlink_metadata(path).map_err(err)?;
    need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1
        && [0,rustix::process::geteuid().as_raw()].contains(&m.uid()) && m.mode()&0o022==0,"activation_custody")?;
    let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(err)?;
    need(stamp(&f.metadata().map_err(err)?)==stamp(&m),"activation_changed")?;
    Ok((f,Pin{path:path.into(),metadata:stamp(&m)}))
}
fn unchanged(pin: &Pin) -> Result<()> {
    #[cfg(test)]
    CHECKED_PATHS.with(|paths| paths.borrow_mut().push(pin.path.clone()));
    #[cfg(test)]
    METADATA_WORK.with(|w| {let mut w=w.borrow_mut();w.absolute_pins+=1;
        w.lookup_bytes+=pin.path.as_os_str().len() as u64;});
    need(stamp(&fs::symlink_metadata(&pin.path).map_err(err)?)==pin.metadata,"activation_changed")
}
fn read_document(path: &Path) -> Result<(Vec<u8>,Pin)> {
    let (mut f,pin)=file(path)?;need(pin.metadata[6]<=16*1_048_576,"activation_limit")?;
    let mut bytes=Vec::new();(&mut f).take(16*1_048_576+1).read_to_end(&mut bytes).map_err(err)?;
    need(bytes.len() as u64==pin.metadata[6],"activation_changed")?;unchanged(&pin)?;
    Ok((bytes,pin))
}
fn read_json(path: &Path,pins: &mut Vec<Pin>) -> Result<(Value,String)> {
    let (bytes,pin)=read_document(path)?;
    let value=super::release_manifest(&bytes)?;pins.push(pin);Ok((value,raw_digest(&bytes)))
}
pub(super) fn manifest_document(path: &Path) -> Result<Value> {
    let mut pins=Vec::new();let (value,_)=read_json(path,&mut pins)?;Ok(value)
}
fn digest(value: &Value) -> Result<&str> {
    let s=text(value)?;need(s.len()==64 && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"activation_digest")?;Ok(s)
}
fn names(value: &Value) -> Result<BTreeSet<String>> {
    let list=value.as_array().ok_or("activation_capabilities")?;need(list.len()<=256,"activation_capabilities")?;
    let mut out=BTreeSet::new();for v in list {let s=text(v)?;
        need(!s.is_empty() && s.len()<=128 && s.contains('/')
            && s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"/._-".contains(&b))
            && out.insert(s.into()),"activation_capabilities")?;}Ok(out)
}
fn safe_relative(s: &str) -> Result<&Path> {
    let p=Path::new(s);need(!s.is_empty() && !s.contains('\0') && p.components().all(|c|matches!(c,std::path::Component::Normal(_))),"activation_manifest")?;Ok(p)
}
fn hashed(path: &Path,expected: &Value,pins: &mut Vec<Pin>) -> Result<()> {
    let (mut f,pin)=file(path)?;
    let hash=super::snapshot_stream(&mut f,None,pin.metadata[6])?;
    need(hash==digest(expected)?,"activation_artifact")?;unchanged(&pin)?;pins.push(pin);Ok(())
}
fn release(root: &Path,id: &str,pins: &mut Vec<Pin>,selected:bool) -> Result<(Value,Option<Value>)> {
    let directory=root.join(id);
    let (manifest,hash)=read_json(&directory.join("manifest.json"),pins)?;
    need(hash==id && manifest["schema"]=="climax.linux-release/1","activation_manifest")?;
    let shared=manifest["code_layout"]=="root-owned-readable/1";
    need(shared || manifest.get("code_layout").is_none(),"activation_code_layout")?;
    if shared {
        for ancestor in directory.ancestors() {
            let m=fs::symlink_metadata(ancestor).map_err(err)?;
            need(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0 && m.mode()&0o022==0,"activation_code_custody")?;
        }
        need(fs::symlink_metadata(directory.join("manifest.json")).map_err(err)?.uid()==0,"activation_code_custody")?;
    }
    let rows=manifest["files"].as_array().ok_or("activation_manifest")?;need(rows.len()<=65_536,"activation_limit")?;
    let mut seen=BTreeSet::new();for row in rows {
        keys(row,&["path","bytes","mode","sha256"])?;let name=text(&row["path"])?;
        need(name!="manifest.json" && seen.insert(name.to_owned()),"activation_manifest")?;
        let path=directory.join(safe_relative(name)?);hashed(&path,&row["sha256"],pins)?;
        let meta=&pins.last().ok_or("activation_manifest")?.metadata;
        need(meta[6]==uint(&row["bytes"])? && meta[4]&0o777==uint(&row["mode"])?
            && (if shared {&[0o444,0o555]} else {&[0o400,0o500]}).contains(&uint(&row["mode"])?),"activation_artifact")?;
        if shared { need(meta[2]==0,"activation_code_custody")?; }
    }
    if selected && manifest.get("runtime_host_contract").is_none() {
    for dep in manifest["host_dependencies"].as_array().ok_or("activation_manifest")? {
        keys(dep,&["path","sha256"])?;hashed(Path::new(text(&dep["path"])?),&dep["sha256"],pins)?;
    }
    }
    let policy=if seen.contains("compatibility.json") {Some(read_json(&directory.join("compatibility.json"),pins)?.0)}else{None};
    Ok((manifest,policy))
}
fn closed(root: &Path,id: &str,manifest: &Value,pins: &mut Vec<Pin>) -> Result<()> {
    let rows=manifest["files"].as_array().ok_or("activation_manifest")?;
    need(rows.iter().any(|r|r["path"]=="runtime-closure.json"),"activation_closure")?;
    let closure=read_json(&root.join(id).join("runtime-closure.json"),pins)?.0;
    need(closure["schema"]=="climax.runtime-closure/2" && closure["layout"]=="climax.private-runtime/1" && closure["unresolved"]==json!([])
        && closure["platform"]==manifest["platform"] && closure["host_dependencies"]==manifest["host_dependencies"],"activation_closure")?;
    for name in closure["required_files"].as_array().ok_or("activation_closure")? {
        need(rows.iter().any(|r|&r["path"]==name),"activation_closure")?;
    }
    Ok(())
}
fn validate_deployment(value:&Value) -> Result<()> {
    let Some(deployment)=value.get("deployment") else {return need(value.get("runtime_host").is_none(),"deployment_required");};
    keys(deployment,&["schema","stage","units","features","cohort_sha256"])?;
    need(deployment["schema"]=="climax.deployment-cohort/1","deployment_contract")?;digest(&deployment["cohort_sha256"])?;
    let features=crate::runtime_host::feature_set(&deployment["features"])?;
    let stage=text(&deployment["stage"])?;
    let expected=match stage {
        "initializing"=>{need(["initializing","recovery_only"].contains(&text(&value["mode"])?),"deployment_mode")?;Vec::<&str>::new()},
        "management"=>vec!["climax-authority.service"],
        "execution"=>{let mut units=vec!["climax-authority.service","climax-host.service"];if features.len()>1{units.push("climax-connections.service");}units.sort();units},
        _=>return Err("deployment_stage".into()),
    };
    if stage!="initializing" {need(["active","recovery_only"].contains(&text(&value["mode"])?),"deployment_mode")?;}
    need(deployment["units"]==json!(expected),"deployment_units")?;
    if stage!="execution" {need(features==BTreeSet::from(["core".to_owned()]),"deployment_features")?;}
    if stage=="management" {
        // Match the installer stage matrix. The funded management cohort
        // can preserve storage and originals before execution is enabled.
        for (domain,allowed) in [
            ("authority",&["control-authority/2","configuration/3","permission-group/1",
                "authority.access-projection/2","authority.management-archive/1","authority.funded-revocation/1"][..]),
            ("broker",&["broker.native-policy/1","broker.checkpoint/1","broker.migrated-history/1",
                "broker.completion-capacity/1","broker.output-collection/1"][..]),
            ("supervisor",&["supervisor.completion-capacity/1"][..]),
        ] {
            let enabled=names(&value["requirements"]["domains"][domain]["enabled_writes"])?;
            need(enabled.iter().all(|v|allowed.contains(&v.as_str())),"management_execution_capability")?;
        }
    }
    Ok(())
}
// Release-relative paths are immutable routing facts, not cached metadata.
// Only Linux uses the *at fast path; other targets retain absolute checks.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct RelativePin { root: usize, path: std::ffi::CString, parent: usize }
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ReleaseInventory {
    roots: Vec<usize>,
    parents: Vec<Option<usize>>,
    pins: Vec<Option<RelativePin>>,
}
#[cfg(target_os = "linux")]
impl ReleaseInventory {
    fn new(pins: &[Pin], ancestors: &[AncestorPin], releases: &Path, retained: &[Value]) -> Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let index=ancestors.iter().enumerate().map(|(i,p)|(p.path.as_path(),i)).collect::<BTreeMap<_,_>>();
        let roots=retained.iter().map(|id| {
            index.get(releases.join(text(id)?).as_path()).copied().ok_or_else(||"activation_custody".to_owned())
        }).collect::<Result<Vec<_>>>()?;
        need(roots.len()<=256,"activation_limit")?;
        let parents=ancestors.iter().map(|p| p.path.parent().map(|parent|
            index.get(parent).copied().ok_or_else(||"activation_custody".to_owned())).transpose())
            .collect::<Result<Vec<_>>>()?;
        let pins=pins.iter().map(|pin| {
            for (root,ancestor) in roots.iter().enumerate() {
                if let Ok(relative)=pin.path.strip_prefix(&ancestors[*ancestor].path) {
                    need(!relative.as_os_str().is_empty() && relative.components().all(|c|
                        matches!(c,std::path::Component::Normal(_))),"activation_manifest")?;
                    let parent=*index.get(pin.path.parent().ok_or("activation_custody")?)
                        .ok_or("activation_custody")?;
                    return Ok(Some(RelativePin {root,parent,
                        path:std::ffi::CString::new(relative.as_os_str().as_bytes()).map_err(err)?}));
                }
            }
            Ok(None)
        }).collect::<Result<Vec<_>>>()?;
        Ok(Self{roots,parents,pins})
    }
}

#[cfg(target_os = "linux")]
fn relative_stamp(m: &rustix::fs::Stat) -> [u64;11] {
    [m.st_dev as u64,m.st_ino as u64,m.st_uid as u64,m.st_gid as u64,m.st_mode as u64,
        m.st_nlink as u64,m.st_size as u64,m.st_mtime as u64,m.st_mtime_nsec as u64,
        m.st_ctime as u64,m.st_ctime_nsec as u64]
}

/// One synchronous inventory batch. Every file gets a fresh full stamp. FDs
/// are opened here, never retained by WriterAdmission, and close on every exit.
/// Named ancestry (including intermediate directories) brackets all relative
/// lookups: an opened old release cannot validate a replaced current name.
#[cfg(target_os = "linux")]
struct MetadataBatch<'a> {
    admission: &'a WriterAdmission,
    roots: Vec<Option<File>>,
    ancestors: Vec<usize>,
}
#[cfg(target_os = "linux")]
impl<'a> MetadataBatch<'a> {
    fn open(admission: &'a WriterAdmission, range: std::ops::Range<usize>, full: bool) -> Result<Self> {
        let inventory=&admission.inventory;
        let mut wanted=vec![full;inventory.roots.len()];
        let ancestors=if full { (0..admission.ancestors.len()).collect::<Vec<_>>() } else {
            let mut marked=vec![false;admission.ancestors.len()];
            for index in range {
                if let Some(Some(pin))=inventory.pins.get(index) {
                    wanted[pin.root]=true;
                    let mut parent=Some(pin.parent);
                    while let Some(index)=parent {
                        if std::mem::replace(&mut marked[index],true) { break; }
                        parent=inventory.parents[index];
                    }
                }
            }
            marked.into_iter().enumerate().filter_map(|(i,yes)|yes.then_some(i)).collect()
        };
        for index in &ancestors { WriterAdmission::check_ancestor(&admission.ancestors[*index])?; }
        let mut roots=Vec::with_capacity(wanted.len());
        for (index,wanted) in wanted.into_iter().enumerate() {
            roots.push(if wanted {
                let pin=&admission.ancestors[inventory.roots[index]];
                let fd=rustix::fs::open(&pin.path,
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty()).map_err(err)?;
                #[cfg(test)]
                METADATA_WORK.with(|w| {let mut w=w.borrow_mut();w.root_opens+=1;
                    w.lookup_bytes+=pin.path.as_os_str().len() as u64;});
                let file=File::from(fd);
                need(stamp(&file.metadata().map_err(err)?)[..5]==pin.metadata,"activation_custody_changed")?;
                #[cfg(test)]
                METADATA_WORK.with(|w|w.borrow_mut().root_fstats+=1);
                Some(file)
            } else { None });
        }
        Ok(Self{admission,roots,ancestors})
    }
    fn check(&self, index: usize) -> Result<()> {
        let pin=&self.admission.pins[index];
        let Some(Some(relative))=self.admission.inventory.pins.get(index) else { return unchanged(pin); };
        let root=self.roots[relative.root].as_ref().ok_or("activation_custody")?;
        #[cfg(test)]
        {
            CHECKED_PATHS.with(|paths|paths.borrow_mut().push(pin.path.clone()));
            METADATA_WORK.with(|w| {let mut w=w.borrow_mut();w.relative_pins+=1;
                w.lookup_bytes+=relative.path.as_bytes().len() as u64;});
        }
        let actual=rustix::fs::statat(root,relative.path.as_c_str(),rustix::fs::AtFlags::SYMLINK_NOFOLLOW).map_err(err)?;
        need(relative_stamp(&actual)==pin.metadata,"activation_changed")
    }
    fn finish(self) -> Result<()> {
        for (index,file) in self.roots.iter().enumerate() {
            if let Some(file)=file {
                let pin=&self.admission.ancestors[self.admission.inventory.roots[index]];
                need(stamp(&file.metadata().map_err(err)?)[..5]==pin.metadata,"activation_custody_changed")?;
                #[cfg(test)]
                METADATA_WORK.with(|w|w.borrow_mut().root_fstats+=1);
            }
        }
        for index in &self.ancestors { WriterAdmission::check_ancestor(&self.admission.ancestors[*index])?; }
        Ok(())
    }
}

#[derive(Debug)]
pub struct WriterAdmission {
    path: PathBuf,
    value: Value,
    floor: Value,
    domain: String,
    image_digest: String,
    selected: Value,
    runtime_host: Option<crate::runtime_host::HostAdmission>,
    held_image: File,
    image_metadata: [u64; 11],
    pins: Vec<Pin>,
    ancestors: Vec<AncestorPin>,
    #[cfg(target_os = "linux")]
    inventory: ReleaseInventory,
    selection_pins: usize,
    lease: File,
    lock: Pin,
}
impl WriterAdmission {
    /// Explicit protected locator. No inferred authority root or static writer
    /// allowlist. Old/candidate/fallback readers share this lease; publication
    /// requires exclusive ownership after all domain writers have stopped.
    pub fn open(path: &Path,domain: &str,owner: &Value) -> Result<Self> {
        Self::open_mode(path, domain, owner, false)
    }
    pub(crate) fn open_initializing(path: &Path,domain: &str,owner: &Value) -> Result<Self> {
        Self::open_mode(path, domain, owner, true)
    }
    fn open_mode(path: &Path,domain: &str,owner: &Value,initializing: bool) -> Result<Self> {
        crate::migration::require_root_unfenced()?;
        let mut pins=Vec::new();let (value,hash)=read_json(path,&mut pins)?;
        let mut fields=vec!["schema","root","release_store","transaction_id","epoch","previous","mode","current",
            "candidate","fallback","retained","requirements","domains","qualification","initialization"];
        for name in ["purpose","deployment","runtime_host"] {if value.get(name).is_some() { fields.push(name); }}
        keys(&value,&fields)?;
        validate_deployment(&value)?;
        let purpose=value.get("purpose").map(text).transpose()?.unwrap_or("production");
        need(["production","qualification"].contains(&purpose),"installation_purpose")?;
        need(value["schema"]=="climax.production-activation/1" && uint(&value["epoch"])? > 0
            && ["active","recovery_only","initializing"].contains(&text(&value["mode"])?),"activation_record")?;
        need((value["mode"]=="initializing")==initializing,"initialization_admission_required")?;
        need(if initializing {value["initialization"].is_object()} else {value["initialization"].is_null()},"activation_initialization")?;
        let root=Path::new(text(&value["root"])?);
        need(path==root.join("lifecycle/activation.json"),"activation_locator")?;
        let (lease,lock)=file(&root.join("lifecycle/writer.lock"))?;
        need(lock.metadata[6]==0,"activation_lock")?;
        lease.try_lock_shared().map_err(|_|"activation_transition_busy")?;
        // Only the completely published intent fences admission. A truncated
        // unreferenced staging file cannot authorize a pointer or block a new
        // explicitly bound transaction forever; pointer/floor checks follow.
        need(!root.join("lifecycle/transition.json").try_exists().map_err(err)?, "activation_resume_required")?;
        let (floor,_)=read_json(&root.join("lifecycle/floor.json"),&mut pins)?;
        keys(&floor,&["schema","epoch","activation_digest"])?;
        need(floor["schema"]=="climax.activation-floor/1" && floor["epoch"]==value["epoch"]
            && floor["activation_digest"]==hash,"activation_floor")?;
        let (installation,_)=read_json(&root.join("installation.json"),&mut pins)?;
        need(installation["schema"]=="climax.installation/3" && installation["activation_digest"]==hash
            && installation["activation_epoch"]==value["epoch"] && installation["release"]==value["current"],"activation_selection")?;
        need(installation["release_store"]==value["release_store"],"activation_release_store")?;
        need(installation.get("purpose").map(text).transpose()?.unwrap_or("production")==purpose,
            "activation_purpose")?;
        let releases=Path::new(text(&value["release_store"])?);
        need(releases.is_absolute() && fs::canonicalize(releases).map_err(err)?==releases,"activation_release_store")?;
        if initializing {
            need(value["epoch"]==1 && value["previous"].is_null() && installation["revision"]==1
                && installation["release"]==installation["durable_release"] && installation["bootstrap_sha256"].is_null()
                && !root.join("state/bootstrap.json").try_exists().map_err(err)?, "initialization_source")?;
            hashed(&root.join("config/enrollment.json"),&value["initialization"]["enrollment_sha256"],&mut pins)?;
        }
        let selection_pins=pins.len();
        let candidate=digest(&value["candidate"])?;
        let fallback=if value["fallback"].is_null() { None } else { Some(digest(&value["fallback"])?) };
        let current=digest(&value["current"])?;
        need(fallback.map_or(current==candidate, |fallback| candidate!=fallback && [candidate,fallback].contains(&current)),
            "activation_pair")?;
        let retained=value["retained"].as_array().ok_or("activation_closure")?;
        need(retained.len()<=256 && retained.contains(&value["candidate"]) && (fallback.is_none() || retained.contains(&value["fallback"])),"activation_closure")?;
        let mut artifacts=BTreeMap::new();for id in retained {
            let id=digest(id)?;need(!artifacts.contains_key(id),"activation_closure")?;
            let artifact=release(releases,id,&mut pins,id==candidate||Some(id)==fallback)?;
            if id==candidate || Some(id)==fallback {
                crate::platform::require_runtime_manifest_with_qualification(&artifact.0,id,purpose,Some(&value["qualification"]["record"]))?;
            } else {crate::platform::require_retained_manifest(&artifact.0,id)?;}
            if artifact.0.get("target_build").is_some() {
                if id==candidate||Some(id)==fallback {crate::platform::require_target_provenance(&releases.join(id),&artifact.0)?;}
                else {crate::platform::require_retained_provenance(&releases.join(id),&artifact.0)?;}
            }
            artifacts.insert(id.to_owned(),artifact);
        }
        let (cm,cp)=&artifacts[candidate];let (fm,fp)=&artifacts[fallback.unwrap_or(candidate)];
        let cp=cp.as_ref().ok_or("semantic_compatibility_required")?;let fp=fp.as_ref().ok_or("semantic_compatibility_required")?;
        for policy in [cp,fp] { keys(policy,&["schema","runtime_abi","version","durable_contract","reads","writes","domains"])?; }
        need(cp["schema"]=="climax.runtime-compatibility/3" && fp["schema"]==cp["schema"]
            && cm["platform"]==fm["platform"] && cm["profile"]==fm["profile"],"activation_pair")?;
        closed(releases,candidate,cm,&mut pins)?;
        if let Some(fallback)=fallback {closed(releases,fallback,fm,&mut pins)?;}
        let requirements=&value["requirements"];keys(requirements,&["schema","domains"])?;
        need(requirements["schema"]=="climax.recovery-requirements/1","activation_requirements")?;
        let reqs=requirements["domains"].as_object().ok_or("activation_requirements")?;
        let owners=value["domains"].as_object().ok_or("activation_owners")?;
        let cds=cp["domains"].as_object().ok_or("activation_requirements")?;
        let fds=fp["domains"].as_object().ok_or("activation_requirements")?;
        need(!reqs.is_empty() && reqs.keys().eq(cds.keys()) && reqs.keys().eq(fds.keys()) && reqs.keys().eq(owners.keys()),"activation_domains")?;
        for (name,r) in reqs {
            keys(r,&["store_format","history","enabled_writes","recovery"])?;keys(&owners[name],&["owner","floor"])?;
            let c=&cds[name];let f=&fds[name];
            if owners[name]["owner"].is_null() {
                need(owners[name]["floor"].is_null() && names(&r["history"])?.is_empty()
                    && names(&r["enabled_writes"])?.is_empty() && names(&r["recovery"])?.is_empty(), "activation_absent_domain")?;
            }
            need(c["store_format"]==r["store_format"] && f["store_format"]==r["store_format"],"activation_store_format")?;
            let cr=names(&c["reads"])?;let fr=names(&f["reads"])?;let common=cr.intersection(&fr).cloned().collect::<BTreeSet<_>>();
            need(names(&r["history"])?.is_subset(&common) && names(&c["writes"])?.is_subset(&common)
                && names(&f["writes"])?.is_subset(&common) && names(&r["enabled_writes"])?.is_subset(&common),"incompatible_reader")?;
            need(names(&r["enabled_writes"])?.is_subset(&names(&c["writes"])?) && names(&r["enabled_writes"])?.is_subset(&names(&f["writes"])?)
                && names(&r["recovery"])?.is_subset(&names(&c["recovery"])?) && names(&r["recovery"])?.is_subset(&names(&f["recovery"])?),"activation_capability")?;
        }
        need(!owner.is_null() && owners.get(domain).is_some_and(|d|d["owner"]==*owner),"activation_owner")?;
        let executable=match domain {"broker"=>"bin/climax-broker-service","supervisor"=>"bin/climax-supervisor-service",
            "authority"=>"bin/climax-authority",_=>return Err("activation_domain".into())};
        let selected=&artifacts[digest(&value["current"])?].0;
        let images=selected["files"].as_array().ok_or("activation_manifest")?.iter().filter(|r|r["path"]==executable).collect::<Vec<_>>();
        need(images.len()==1,"activation_image")?;hashed(&std::env::current_exe().map_err(err)?,&images[0]["sha256"],&mut pins)?;
        let held_image=File::open("/proc/self/exe").map_err(err)?;
        let image_metadata=stamp(&held_image.metadata().map_err(err)?);
        need(image_metadata==pins.last().ok_or("activation_image")?.metadata,"activation_running_image")?;
        let runtime_host=if selected.get("runtime_host_contract").is_some() {
            Some(crate::runtime_host::HostAdmission::open(&releases.join(current),selected,&value["runtime_host"],&value["deployment"]["features"])?)
        } else {need(value.get("runtime_host").is_none(),"runtime_host_unexpected")?;None};
        let qualification=&value["qualification"];keys(qualification,&["sha256","record"])?;
        let record=&qualification["record"];
        need(raw_digest(&canonical(record)?)==digest(&qualification["sha256"])?,"activation_qualification")?;
        if let Some(expected)=installation.get("qualification_sha256") {
            need(expected.is_null()||expected==&qualification["sha256"],"activation_qualification")?;
        }
        if record.as_object().is_some_and(|fields| fields.is_empty()) {
            // The installation/floor above pins this activation, its native
            // executable, its target build, and both selected manifests.
            need(purpose == "production" && installation.get("qualification_sha256").is_none()
                && selected["qualification"] == crate::platform::CANDIDATE, "activation_qualification")?;
        } else if record["schema"]=="climax.native-release-qualification/1" {
            if purpose == "production" {
                need(installation.get("qualification_sha256") == Some(&qualification["sha256"]),
                    "activation_qualification")?;
            }
            let identities=crate::platform::qualification_shape(record)?;
            need(record["current"]==value["current"]&&record["candidate"]==value["candidate"]&&record["fallback"]==value["fallback"],"qualification_selection")?;
            for id in identities {crate::platform::require_qualification_artifact(record,&artifacts.get(&id).ok_or("qualification_artifacts")?.0,&id)?;}
        } else if record["schema"]=="climax.disposable-target-test/1" {
            crate::platform::require_test_qualification(record,&value,selected)?;
        } else {
        need(record["interrupted_transition"]=="passed"
            && if fallback.is_some() {
                record["schema"]=="climax.release-pair-qualification/1"
                    && record["candidate"]==value["candidate"] && record["fallback"]==value["fallback"]
                    && record["post_expansion"]=="passed"
            } else {
                record["schema"]=="climax.single-release-qualification/1" && record["current"]==value["current"]
            },"activation_qualification")?;
        }
        let image_digest=digest(&images[0]["sha256"])?.to_owned();
        let selected=selected.clone();
        // Keep selection_pins and its order intact. Repeated immutable paths
        // need one full stamp, never conflicting expectations or one pin per
        // read of the same manifest/compatibility/current executable.
        let mut seen=BTreeMap::new();
        for pin in &pins[..selection_pins] { seen.insert(pin.path.clone(),pin.metadata); }
        let tail=pins.drain(selection_pins..).collect::<Vec<_>>();
        for pin in tail {
            if let Some(prior)=seen.get(&pin.path) { need(*prior==pin.metadata,"activation_changed")?; }
            else { seen.insert(pin.path.clone(),pin.metadata);pins.push(pin); }
        }
        let ancestor_paths = pins.iter().chain(std::iter::once(&lock))
            .flat_map(|pin| pin.path.parent().into_iter().flat_map(Path::ancestors))
            .map(Path::to_path_buf).collect::<BTreeSet<_>>();
        let ancestors = ancestor_paths.into_iter().map(|path| {
            let m = fs::symlink_metadata(&path).map_err(err)?;
            need(m.is_dir() && !m.file_type().is_symlink()
                && [0, rustix::process::geteuid().as_raw()].contains(&m.uid())
                && (m.mode() & 0o022 == 0 || (m.uid() == 0 && m.mode() & 0o1000 != 0)),
                "activation_custody")?;
            Ok(AncestorPin { path, metadata: [m.dev(),m.ino(),m.uid() as u64,m.gid() as u64,m.mode() as u64] })
        }).collect::<Result<Vec<_>>>()?;
        #[cfg(target_os = "linux")]
        let inventory=ReleaseInventory::new(&pins,&ancestors,releases,retained)?;
        let out=Self{path:path.into(),value,floor,domain:domain.into(),image_digest,selected,runtime_host,held_image,image_metadata,pins,ancestors,selection_pins,lease,lock,
            #[cfg(target_os = "linux")] inventory};
        out.check_admission()?;Ok(out)
    }
    /// Current measured package, under the same held activation lease. Neither
    /// candidate presence nor original owner provenance selects executable bytes.
    pub fn current_release(&self) -> Result<&Value> {
        self.check()?;
        Ok(&self.value["current"])
    }
    pub fn current_host_dependencies(&self) -> Result<&Value> {
        self.check()?;
        Ok(self.runtime_host.as_ref().map_or(&self.selected["host_dependencies"],|r|r.projection()))
    }
    pub fn current_asset(&self, name: &str) -> Result<&Value> {
        self.check()?;
        let rows = self.selected["files"].as_array().ok_or("activation_manifest")?;
        let mut found = rows.iter().filter(|row| row["path"] == name);
        let row = found.next().ok_or("activation_image")?;
        need(found.next().is_none(), "activation_image")?;
        Ok(&row["sha256"])
    }
    pub(crate) fn store_format(&self) -> Result<&str> {
        self.check()?;
        text(&self.value["requirements"]["domains"][&self.domain]["store_format"])
    }
    pub(crate) fn require_compiled_compatibility(&self, value: &Value) -> Result<()> {
        let raw = super::compiled_compatibility(value)?;
        need(self.current_asset("compatibility.json")?.as_str()
            == Some(raw_digest(raw).as_str()), "runtime_contract")
    }
    pub(crate) fn require_initialization_capability(&self, capability: &str) -> Result<()> {
        self.check()?;need(self.value["mode"]=="initializing","initialization_admission_required")?;
        need(names(&self.value["requirements"]["domains"][&self.domain]["enabled_writes"])?.contains(capability),"activation_capability")
    }
    pub(crate) fn initialization_binding(&self) -> Result<&Value> {
        self.check()?;
        need(self.value["mode"]=="initializing","initialization_admission_required")?;
        Ok(&self.value["initialization"])
    }
    pub(crate) fn transaction_id(&self) -> Result<&str> { text(&self.value["transaction_id"]) }
    pub(crate) fn current_image_digest(&self) -> &str { &self.image_digest }
    pub(crate) fn owner(&self) -> &Value { &self.value["domains"][&self.domain]["owner"] }
    pub(crate) fn domain(&self) -> &str { &self.domain }
    pub(crate) fn activation_path(&self) -> &Path { &self.path }
    pub fn check_selection(&self) -> Result<()> {
        crate::migration::require_root_unfenced()?;
        need(!self.path.parent().ok_or("activation_locator")?.join("transition.json").try_exists().map_err(err)?,
            "activation_resume_required")?;
        for pin in &self.pins[..self.selection_pins] {unchanged(pin)?;}unchanged(&self.lock)?;
        need(stamp(&self.lease.metadata().map_err(err)?)==self.lock.metadata,"activation_changed")?;
        // Admission already strictly parsed these exact bytes and bound their
        // raw digest to the floor. Repeat the protected read and digest, not
        // JSON decoding/canonicalization; no metadata-only content cache.
        let (bytes,_)=read_document(&self.path)?;
        need(raw_digest(&bytes)==text(&self.floor["activation_digest"])? ,"activation_changed")
    }
    /// Exact owner/application continuity. OS receipt drift is intentionally not
    /// a cancellation or recovery failure under the supported trusted-host model.
    pub fn check_running_image(&self) -> Result<()> {
        self.check_selection()?;
        need(stamp(&self.held_image.metadata().map_err(err)?)==self.image_metadata,"activation_running_image")
    }
    /// Readonly process continuity only. The canonical owner must maintain full
    /// custody coverage through watch invalidation and an absolute <=5s sweep.
    /// Never use this method for a write, execution or recovery admission.
    pub fn check_observation(&self) -> Result<()> { self.check_running_image() }
    pub fn observation_watch_paths(&self) -> Vec<PathBuf> { self.watch_paths() }
    fn check_ancestor(pin: &AncestorPin) -> Result<()> {
        #[cfg(test)]
        CHECKED_PATHS.with(|paths| paths.borrow_mut().push(pin.path.clone()));
        #[cfg(test)]
        METADATA_WORK.with(|w| {let mut w=w.borrow_mut();w.ancestor_checks+=1;
            w.lookup_bytes+=pin.path.as_os_str().len() as u64;});
        need(stamp(&fs::symlink_metadata(&pin.path).map_err(err)?)[..5] == pin.metadata,
            "activation_custody_changed")
    }
    pub fn check(&self) -> Result<()> {
        self.check_running_image()?;
        #[cfg(target_os = "linux")]
        {
            let batch=MetadataBatch::open(self,0..self.pins.len(),true)?;
            for index in 0..self.pins.len() { batch.check(index)?; }
            batch.finish()?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            for pin in &self.ancestors { Self::check_ancestor(pin)?; }
            for pin in &self.pins { unchanged(pin)?; }
        }
        Ok(())
    }
    /// Bounded background detection only. Every admission still calls check().
    /// Caller supplies a fixed cadence and slices for a five-second sweep;
    /// notification loss never changes the full synchronous admission contract.
    pub fn check_background(&self, cursor: &mut usize, slices: usize) -> Result<()> {
        self.check_running_image()?;
        let count = self.ancestors.len() + self.pins.len();
        need(slices > 0 && *cursor < count, "activation_sweep")?;
        let end = (*cursor + count.div_ceil(slices)).min(count);
        // The original cursor still covers every ancestor and file. A file
        // slice additionally brackets its touched relative-path ancestry; no
        // scope/FD or positive result survives this synchronous call.
        for index in *cursor..end.min(self.ancestors.len()) { Self::check_ancestor(&self.ancestors[index])?; }
        if end > self.ancestors.len() {
            let start=(*cursor).saturating_sub(self.ancestors.len());
            let stop=end-self.ancestors.len();
            #[cfg(target_os = "linux")]
            {
                let batch=MetadataBatch::open(self,start..stop,false)?;
                for index in start..stop { batch.check(index)?; }
                batch.finish()?;
            }
            #[cfg(not(target_os = "linux"))]
            for pin in &self.pins[start..stop] { unchanged(pin)?; }
        }
        *cursor = if end == count { 0 } else { end };
        Ok(())
    }
    pub(crate) fn watch_paths(&self) -> Vec<PathBuf> {
        self.pins.iter().chain(std::iter::once(&self.lock)).map(|p| p.path.clone()).collect()
    }
    /// One synchronous admission scope, without rewalking the same immutable
    /// inventory for each capability predicate. No result escapes this call.
    pub fn require_dispatch(&self, capability: &str) -> Result<()> {
        self.require_dispatches(&[capability])
    }
    pub fn require_dispatches(&self, capabilities: &[&str]) -> Result<()> {
        self.check_admission()?;
        for capability in capabilities { self.write_capability(capability)?; }
        Ok(())
    }
    /// Diagnostic readiness only: current owner/selection, ABI facts and selected
    /// capabilities. Package custody remains under watches and the bounded full
    /// sweep. This result MUST NOT replace check_admission/require_dispatches
    /// for any execution, authorization, effect or durable-write boundary.
    pub fn check_readiness(&self, capabilities: &[&str]) -> Result<()> {
        self.check_running_image()?;
        if let Some(runtime) = &self.runtime_host { runtime.check()?; }
        for capability in capabilities { self.write_capability(capability)?; }
        Ok(())
    }
    /// Fresh execution admission only, never post-start evidence persistence.
    pub fn check_admission(&self) -> Result<()> {
        self.check()?;if let Some(runtime)=&self.runtime_host {runtime.check()?;}Ok(())
    }
    pub fn qualification_record(&self) -> &Value {&self.value["qualification"]["record"]}
    pub fn require_read(&self,capability: &str) -> Result<()> {
        self.check()?;
        let domain=&self.value["requirements"]["domains"][&self.domain];
        need(names(&domain["history"])?.contains(capability) || names(&domain["enabled_writes"])?.contains(capability),"activation_read_capability")
    }
    pub fn require_write(&self,capability: &str) -> Result<()> {
        self.check()?;self.write_capability(capability)
    }
    fn write_capability(&self,capability: &str) -> Result<()> {
        need(self.value["mode"]=="active","recovery_only")?;
        let domain = &self.value["requirements"]["domains"][&self.domain];
        let writes = names(&domain["enabled_writes"])?;
        if self.domain == "broker" && domain["store_format"] == "climax.broker-store/2" {
            need(writes.contains("broker.checkpoint/1"), "activation_capability")?;
        }
        need(writes.contains(capability),"activation_capability")
    }
    pub fn require_recovery(&self,verb: &str) -> Result<()> {
        self.check()?;need(self.value["mode"]!="initializing","initialization_admission_required")?;
        need(names(&self.value["requirements"]["domains"][&self.domain]["recovery"])?.contains(verb),"activation_recovery")
    }
    pub fn require_recovery_capability(&self, verb: &str, capability: &str) -> Result<()> {
        self.require_recovery(verb)?;
        need(names(&self.value["requirements"]["domains"][&self.domain]["enabled_writes"])?.contains(capability),"activation_capability")
    }
    pub fn recovery_only(&self) -> bool {self.value["mode"]=="recovery_only"}
    pub fn floor(&self) -> &Value {&self.value["domains"][&self.domain]["floor"]}
    pub fn epoch(&self) -> u64 {self.value["epoch"].as_u64().expect("validated epoch")}
}

#[cfg(all(test,target_os = "linux"))]
#[path = "activation_metadata_tests.rs"]
mod metadata_tests;

#[cfg(test)]
#[path = "../tests/support/activation_fixture.rs"]
pub(super) mod fixture;
#[cfg(test)]
mod tests {
    use super::*;
    fn take_checks() -> Vec<PathBuf> { CHECKED_PATHS.with(|paths| std::mem::take(&mut *paths.borrow_mut())) }
    fn f() -> fixture::ActivationFixture {
        fixture::ActivationFixture::new("authority",json!({"owner":"test"}),json!({"sequence":0,"digest":"0".repeat(64)}),
            &["control-authority/2","configuration/2"],&["control-authority/2","configuration/2"],&["authority-recovery/1"])
    }
    // Exact pre-correction selection path, retained only for equivalence and
    // the opt-in local benchmark; it is never linked into production.
    fn parsed_selection(gate: &WriterAdmission) -> Result<()> {
        need(!gate.path.parent().ok_or("activation_locator")?.join("transition.json").try_exists().map_err(err)?,
            "activation_resume_required")?;
        for pin in &gate.pins[..gate.selection_pins] {unchanged(pin)?;}unchanged(&gate.lock)?;
        need(stamp(&gate.lease.metadata().map_err(err)?)==gate.lock.metadata,"activation_changed")?;
        let mut pins=Vec::new();let (_,hash)=read_json(&gate.path,&mut pins)?;
        need(hash==text(&gate.floor["activation_digest"])? ,"activation_changed")
    }
    #[test]
    fn selection_digest_reuses_exact_initial_bytes() {
        let f=f();let gate=WriterAdmission::open(&f.path,"authority",&json!({"owner":"test"})).unwrap();
        let mut pins=Vec::new();let (_,admitted)=read_json(&f.path,&mut pins).unwrap();
        let (bytes,_)=read_document(&f.path).unwrap();
        assert_eq!(raw_digest(&bytes),admitted);
        assert_eq!(gate.floor["activation_digest"],admitted);
        for _ in 0..10 {assert_eq!(gate.check_selection(),parsed_selection(&gate));}
        // Raw-byte equality, not equivalence of parsed JSON, is the contract.
        let path=f.root.join("raw-digest.json");
        fs::write(&path,b"{\"a\":1}").unwrap();
        fs::set_permissions(&path,std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let (_,canonical_digest)=read_json(&path,&mut Vec::new()).unwrap();
        for raw in [b"{ \"a\":1}".as_slice(),b"{\"a\":1,\"a\":1}".as_slice()] {
            fs::write(&path,raw).unwrap();
            assert!(read_json(&path,&mut Vec::new()).is_err(),"initial admission remains strict");
            let (actual,_)=read_document(&path).unwrap();
            assert_ne!(raw_digest(&actual),canonical_digest,"canonical-equivalent replacements must not match");
        }
    }
    #[test]
    fn selection_digest_preserves_live_tamper_fences() {
        for case in 0..9 {
            let f=f();let gate=WriterAdmission::open(&f.path,"authority",&json!({"owner":"test"})).unwrap();
            let original=fs::read(&f.path).unwrap();
            match case {
                0=>{let mut changed=original.clone();changed.push(b' ');fs::write(&f.path,changed).unwrap();},
                1=>{let replacement=f.root.join("replacement");fs::write(&replacement,&original).unwrap();
                    fs::set_permissions(&replacement,std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
                    fs::rename(replacement,&f.path).unwrap();},
                2=>fs::set_permissions(&f.path,std::os::unix::fs::PermissionsExt::from_mode(0o620)).unwrap(),
                3=>{let moved=f.root.join("moved");fs::rename(&f.path,&moved).unwrap();
                    std::os::unix::fs::symlink(moved,&f.path).unwrap();},
                4=>fs::set_permissions(f.path.parent().unwrap(),std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap(),
                5=>{fs::write(f.root.join("lifecycle/floor.json"),b"{}").unwrap();},
                6=>{fs::write(f.root.join("installation.json"),b"{}").unwrap();},
                7=>{let replacement=f.root.join("replacement-lock");fs::write(&replacement,b"").unwrap();
                    fs::set_permissions(&replacement,std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
                    fs::rename(replacement,f.root.join("lifecycle/writer.lock")).unwrap();},
                _=>{fs::write(f.root.join("lifecycle/transition.json"),b"published intent").unwrap();},
            }
            let expected=parsed_selection(&gate);assert!(expected.is_err(),"case {case}");
            assert_eq!(gate.check_selection(),expected,"case {case}");
        }
    }
    #[test]
    fn selection_raw_reader_keeps_document_bound() {
        let f=f();let path=f.root.join("oversized.json");
        fs::write(&path,vec![b' ';16*1_048_576+1]).unwrap();
        fs::set_permissions(&path,std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        assert_eq!(read_document(&path).unwrap_err(),"activation_limit");
        assert_eq!(read_json(&path,&mut Vec::new()).unwrap_err(),"activation_limit");
    }
    #[test]
    #[ignore = "opt-in local timing; no installed state or service is accessed"]
    fn selection_digest_local_benchmark() {
        let f=f();let gate=WriterAdmission::open(&f.path,"authority",&json!({"owner":"test"})).unwrap();
        const CALLS: usize=500;
        fn measure(gate:&WriterAdmission,parsed:bool)->u128 {
            let start=std::time::Instant::now();
            for _ in 0..CALLS {
                if parsed {parsed_selection(gate).unwrap();} else {gate.check_selection().unwrap();}
                // Both paths retain the existing cfg(test) filesystem hooks.
                // Clear equally so accumulated path storage cannot skew rounds.
                std::hint::black_box(take_checks());
            }
            start.elapsed().as_nanos()
        }
        for _ in 0..20 {parsed_selection(&gate).unwrap();gate.check_selection().unwrap();take_checks();}
        let mut parsed=Vec::new();let mut raw=Vec::new();
        for round in 0..5 {
            if round%2==0 {parsed.push(measure(&gate,true));raw.push(measure(&gate,false));}
            else {raw.push(measure(&gate,false));parsed.push(measure(&gate,true));}
        }
        eprintln!("{}",json!({"scope":"disposable activation fixture; test instrumentation; wall time only",
            "document_bytes":fs::metadata(&f.path).unwrap().len(),"calls_per_round":CALLS,
            "parsed_ns":parsed,"raw_digest_ns":raw}));
    }
    #[test]
    fn capability_batch_performs_one_real_inventory_walk() {
        let f=f();let owner=json!({"owner":"test"});
        let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        take_checks();gate.require_dispatch("configuration/2").unwrap();let single=take_checks();
        assert!(single.len()>=gate.pins.len()+gate.ancestors.len());
        gate.require_dispatches(&["configuration/2","control-authority/2"]).unwrap();
        assert_eq!(take_checks(),single,"additional predicates must not repeat filesystem traversal");
        assert_eq!(gate.require_dispatches(&["configuration/2","unknown/1"]).unwrap_err(),"activation_capability");
        assert_eq!(take_checks(),single,"denied predicates still get a full fresh check");
        gate.check_running_image().unwrap();let continuity=take_checks().len();
        let mut cursor=0;gate.check_background(&mut cursor,50).unwrap();
        assert_eq!(take_checks().len(),continuity+(gate.ancestors.len()+gate.pins.len()).div_ceil(50));
    }
    #[test]
    fn diagnostic_readiness_never_walks_or_authorizes_the_retained_inventory() {
        let f=f();let owner=json!({"owner":"test"});
        let mut gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        let path=f.root.join("readiness-retained-pin");fs::write(&path,b"unchanged").unwrap();
        fs::set_permissions(&path,std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        gate.pins.push(Pin{metadata:stamp(&fs::symlink_metadata(&path).unwrap()),path:path.clone()});
        take_checks();gate.check_running_image().unwrap();let continuity=take_checks();
        for _ in 0..10 {
            gate.check_readiness(&["configuration/2","control-authority/2"]).unwrap();
            assert_eq!(take_checks(),continuity,"readiness must not traverse the package per poll");
        }
        assert!(!continuity.contains(&path));
        fs::write(&path,b"changed").unwrap();
        gate.check_readiness(&["configuration/2"]).unwrap();
        take_checks();
        // Readiness is deliberately only a diagnostic. Every actual admission
        // still traverses the real inventory and rejects an unswept mutation.
        assert_eq!(gate.require_dispatch("configuration/2").unwrap_err(),"activation_changed");
        assert!(take_checks().contains(&path));
        assert_eq!(gate.check_readiness(&["unknown/1"]).unwrap_err(),"activation_capability");
        fs::write(f.root.join("lifecycle/transition.json"),b"published intent").unwrap();
        assert_eq!(gate.check_readiness(&["configuration/2"]).unwrap_err(),"activation_resume_required");
    }
    #[test]
    fn readonly_observation_never_walks_retained_inventory_but_full_admission_still_does() {
        let f=f();let mut gate=WriterAdmission::open(&f.path,"authority",&json!({"owner":"test"})).unwrap();
        let path=f.root.join("observation-retained-pin");fs::write(&path,b"unchanged").unwrap();
        fs::set_permissions(&path,std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        gate.pins.push(Pin{metadata:stamp(&fs::symlink_metadata(&path).unwrap()),path:path.clone()});
        take_checks();gate.check_running_image().unwrap();let continuity=take_checks();
        for _ in 0..100 { gate.check_observation().unwrap();assert_eq!(take_checks(),continuity); }
        assert!(!continuity.contains(&path));
        assert!(gate.observation_watch_paths().contains(&path));
        fs::write(&path,b"changed").unwrap();gate.check_observation().unwrap();take_checks();
        assert_eq!(gate.require_dispatch("configuration/2").unwrap_err(),"activation_changed");
        assert!(take_checks().contains(&path));
        fs::write(f.root.join("lifecycle/transition.json"),b"intent").unwrap();
        assert_eq!(gate.check_observation().unwrap_err(),"activation_resume_required");
    }
    #[test]
    fn bounded_sweep_visits_every_pin_and_never_authorizes_cached_admission() {
        let f=f();let owner=json!({"owner":"test"});
        let mut gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        for index in 0..100 {
            let path=f.root.join(format!("idle-pin-{index}"));fs::write(&path,b"unchanged").unwrap();
            fs::set_permissions(&path,std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
            gate.pins.push(Pin{metadata:stamp(&fs::symlink_metadata(&path).unwrap()),path});
        }
        let count=gate.ancestors.len()+gate.pins.len();let mut cursor=0;
        gate.check_background(&mut cursor,10).unwrap();
        assert_eq!(cursor,count.div_ceil(10));
        let victim=gate.pins.last().unwrap().path.clone();fs::write(&victim,b"changed").unwrap();
        // Full admission sees an as-yet-unswept pin immediately, without any
        // timestamp cache, watcher notification, or elapsed grace interval.
        assert_eq!(gate.require_dispatch("configuration/2").unwrap_err(),"activation_changed");
        let mut detected=false;
        for _ in 0..9 {
            if gate.check_background(&mut cursor,10).is_err(){detected=true;break;}
        }
        assert!(detected,"one complete sweep must include the final retained pin");
    }
    #[test]
    fn sweep_checks_live_selection_every_slice_and_ignores_unrelated_siblings() {
        let f=f();let owner=json!({"owner":"test"});
        let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        fs::write(f.root.join("unrelated"),b"ordinary sibling").unwrap();
        let mut cursor=0;gate.check_background(&mut cursor,50).unwrap();
        fs::write(f.root.join("lifecycle/transition.json"),b"published intent").unwrap();
        assert_eq!(gate.check_background(&mut cursor,50).unwrap_err(),"activation_resume_required");
    }
    #[test]
    fn ancestor_replacement_is_checked_independently_of_final_file_identity() {
        let f=f();let owner=json!({"owner":"test"});
        let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        let index=gate.ancestors.iter().position(|p|p.path==f.root.join("releases")).unwrap();
        let parent=&gate.ancestors[index];
        let original=parent.path.with_extension("old");fs::rename(&parent.path,&original).unwrap();
        fs::create_dir(&parent.path).unwrap();
        assert_eq!(WriterAdmission::check_ancestor(parent).unwrap_err(),"activation_custody_changed");
    }
    #[test]
    fn actual_files_owner_and_current_image_bind_admission_and_modes() {
        let mut f=f();let owner=json!({"owner":"test"});
        let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        gate.require_write("configuration/2").unwrap();gate.require_recovery("authority-recovery/1").unwrap();
        assert!(gate.require_write("unknown/1").is_err());
        assert!(WriterAdmission::open(&f.path,"authority",&json!({"owner":"other"})).is_err());
        drop(gate);f.value["mode"]=json!("recovery_only");f.publish();
        let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        assert_eq!(gate.require_write("configuration/2").unwrap_err(),"recovery_only");
        gate.require_recovery("authority-recovery/1").unwrap();
    }
    #[test]
    fn identical_fallback_unsupported_capability_and_artifact_tamper_reject() {
        let mut f=f();let owner=json!({"owner":"test"});let original=f.value.clone();
        f.value["fallback"]=f.value["candidate"].clone();f.publish();
        assert_eq!(WriterAdmission::open(&f.path,"authority",&owner).unwrap_err(),"activation_pair");
        f.value=original.clone();f.value["requirements"]["domains"]["authority"]["enabled_writes"]=json!(["unknown/1"]);f.publish();
        assert!(WriterAdmission::open(&f.path,"authority",&owner).is_err());
        f.value=original;f.publish();let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        let victim=f.root.join("releases").join(f.value["fallback"].as_str().unwrap()).join("fixture.txt");
        fs::set_permissions(&victim,std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();fs::write(victim,b"tampered").unwrap();
        assert_eq!(gate.check().unwrap_err(),"activation_changed");
        assert!(WriterAdmission::open(&f.path,"authority",&owner).is_err());
    }
    #[test]
    fn orphan_first_intent_cannot_authorize_or_fence_a_changed_selection() {
        let mut f=f();let owner=json!({"owner":"test"});
        let orphan=f.root.join("lifecycle/transition.json.pending");fs::write(&orphan,b"opaque truncated first intent").unwrap();
        let bytes=fs::read(&orphan).unwrap();
        drop(WriterAdmission::open(&f.path,"authority",&owner).unwrap());
        assert_eq!(fs::read(&orphan).unwrap(),bytes);
        let intent_path=f.root.join("lifecycle/transition.json");fs::write(&intent_path,b"published intent").unwrap();
        assert_eq!(WriterAdmission::open(&f.path,"authority",&owner).unwrap_err(),"activation_resume_required");
        fs::remove_file(intent_path).unwrap();
        fs::write(f.root.join("lifecycle/floor.json"),b"{}").unwrap();assert!(WriterAdmission::open(&f.path,"authority",&owner).is_err());
        f.publish();f.installation["release"]=f.value["fallback"].clone();
        fs::write(f.root.join("installation.json"),canonical(&f.installation).unwrap()).unwrap();
        assert_eq!(WriterAdmission::open(&f.path,"authority",&owner).unwrap_err(),"activation_selection");
        assert_eq!(fs::read(orphan).unwrap(),bytes);
    }
    #[test]
    fn exclusive_transition_lock_pointer_and_floor_races_fail_closed() {
        let mut f=f();let owner=json!({"owner":"test"});
        let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        let lease=File::open(f.root.join("lifecycle/writer.lock")).unwrap();assert!(lease.try_lock().is_err());
        f.value["epoch"]=json!(2);f.publish();assert_eq!(gate.check().unwrap_err(),"activation_changed");drop(gate);
        lease.try_lock().unwrap();assert_eq!(WriterAdmission::open(&f.path,"authority",&owner).unwrap_err(),"activation_transition_busy");drop(lease);
        fs::write(f.root.join("lifecycle/floor.json"),b"{}").unwrap();assert!(WriterAdmission::open(&f.path,"authority",&owner).is_err());
    }
    #[test]
    fn one_selected_release_needs_no_fabricated_fallback_or_original_helpers() {
        let mut f=f();let owner=json!({"owner":"test"});
        let obsolete=f.value["fallback"].as_str().unwrap().to_owned();
        f.value["fallback"]=Value::Null;
        f.value["retained"]=json!([f.value["current"]]);
        let manifest=manifest_document(&f.root.join("releases").join(f.value["current"].as_str().unwrap()).join("manifest.json")).unwrap();
        let q=json!({"schema":"climax.disposable-target-test/1","current":f.value["current"],"candidate":f.value["candidate"],
            "fallback":null,"platform":manifest["platform"],"purpose":"qualification_in_progress","result":"not_qualified"});
        f.value["qualification"]=json!({"sha256":raw_digest(&canonical(&q).unwrap()),"record":q});
        f.installation["durable_release"]=json!(obsolete);
        fs::remove_dir_all(f.root.join("releases").join(&obsolete)).unwrap();
        f.publish();
        let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        assert_eq!(gate.current_release().unwrap(),&f.value["current"]);
        assert_eq!(gate.current_asset("bin/climax-authority").unwrap().as_str(),
            Some(raw_digest(&fs::read(std::env::current_exe().unwrap()).unwrap()).as_str()));
        assert!(gate.current_asset("bin/unmanifested").is_err());
        gate.require_write("configuration/2").unwrap();
        drop(gate);
        f.value["current"]=json!(obsolete);f.publish();
        assert!(WriterAdmission::open(&f.path,"authority",&owner).is_err());
    }
    #[test]
    fn held_selection_rejects_a_new_transition_fence_before_admission() {
        let f=f();let owner=json!({"owner":"test"});
        let gate=WriterAdmission::open(&f.path,"authority",&owner).unwrap();
        fs::write(f.root.join("lifecycle/transition.json"),b"published transition").unwrap();
        assert_eq!(gate.require_write("configuration/2").unwrap_err(),"activation_resume_required");
        assert_eq!(gate.current_asset("bin/climax-authority").unwrap_err(),"activation_resume_required");
    }

    #[test]
    fn sidecar_qualifies_exact_unchanged_candidate_pair_and_rejects_false_fallback_contract() {
        let mut f=f();let owner=json!({"owner":"test"});
        let current=f.value["current"].as_str().unwrap().to_owned();
        let fallback=f.value["fallback"].as_str().unwrap().to_owned();
        let manifest_path=f.root.join("releases").join(&current).join("manifest.json");
        let original=fs::read(&manifest_path).unwrap();
        let mut artifacts=serde_json::Map::new();
        for id in [&current,&fallback] {
            let m=manifest_document(&f.root.join("releases").join(id).join("manifest.json")).unwrap();
            artifacts.insert(id.clone(),json!({"platform":m["platform"],"build_lock_sha256":m["target_build"]["build_lock_sha256"],
                "profile_sha256":crate::platform::target(m["platform"].as_str().unwrap()).unwrap()["separated_profile"]["sha256"]}));
        }
        let checks=crate::platform::registry().unwrap()["qualification_checks"].as_array().unwrap().iter()
            .map(|v|(v.as_str().unwrap().to_owned(),json!("passed"))).collect::<serde_json::Map<_,_>>();
        let record=json!({"schema":"climax.native-release-qualification/1","current":current,"candidate":current,"fallback":fallback,
            "artifacts":artifacts,"checks":checks,"interrupted_transition":"passed","post_expansion":"passed","evidence_sha256":"e".repeat(64)});
        f.value["purpose"]=json!("production");f.installation["purpose"]=json!("production");
        f.value["qualification"]=json!({"sha256":raw_digest(&canonical(&record).unwrap()),"record":record});
        f.publish();
        assert_eq!(WriterAdmission::open(&f.path,"authority",&owner).unwrap_err(),"activation_qualification");
        f.installation["qualification_sha256"]=f.value["qualification"]["sha256"].clone();f.publish();
        // This unrelated history-only artifact has obsolete host-library pins
        // and is deliberately absent from the selected pair's exact sidecar.
        // Retention authenticates bytes, never admits its code for execution.
        let historical=json!({"schema":"climax.linux-release/1","platform":"linux-aarch64-glibc",
            "profile":"climax-host-user-verity-v1","files":[],
            "host_dependencies":[{"path":"/obsolete/not-present/libc.so","sha256":"a".repeat(64)}]});
        let raw=canonical(&historical).unwrap();let historical_id=raw_digest(&raw);
        let directory=f.root.join("releases").join(&historical_id);fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory,std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        fs::write(directory.join("manifest.json"),&raw).unwrap();
        fs::set_permissions(directory.join("manifest.json"),std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        f.value["retained"].as_array_mut().unwrap().push(json!(historical_id));f.publish();
        drop(WriterAdmission::open(&f.path,"authority",&owner).unwrap());
        assert_eq!(fs::read(&manifest_path).unwrap(),original);
        assert_eq!(manifest_document(&manifest_path).unwrap()["qualification"],crate::platform::CANDIDATE);
        f.value["qualification"]["record"]["artifacts"][&fallback]["build_lock_sha256"]=json!("0".repeat(64));
        f.value["qualification"]["sha256"]=json!(raw_digest(&canonical(&f.value["qualification"]["record"]).unwrap()));
        f.installation["qualification_sha256"]=f.value["qualification"]["sha256"].clone();f.publish();
        assert_eq!(WriterAdmission::open(&f.path,"authority",&owner).unwrap_err(),"qualification_artifact_contract");
    }
    #[test]
    fn in_progress_truth_cannot_admit_production_or_drifted_selection() {
        let mut f=f();let owner=json!({"owner":"test"});
        let original=f.value.clone();
        for (field,replacement) in [("result",json!("passed")),("current",json!("0".repeat(64))),("purpose",json!("production"))] {
            f.value=original.clone();f.value["qualification"]["record"][field]=replacement;
            f.value["qualification"]["sha256"]=json!(raw_digest(&canonical(&f.value["qualification"]["record"]).unwrap()));f.publish();
            assert!(WriterAdmission::open(&f.path,"authority",&owner).is_err());
        }
        f.value=original;f.value["purpose"]=json!("production");f.installation["purpose"]=json!("production");f.publish();
        assert!(WriterAdmission::open(&f.path,"authority",&owner).is_err());
    }
    #[test]
    fn execution_provider_selection_zero_one_zero_one_keeps_retained_units_out_of_admission() {
        // The installer may retain these owned unit bytes for later re-add.
        // Native deployment.units is only the currently selected owner set;
        // retained filesystem resources are not an extra execution feature.
        let retained_unit_files=json!([
            "climax-authority.service","climax-connections.service","climax-host.service"]);
        let core_units=json!(["climax-authority.service","climax-host.service"]);
        for provider in ["cloudflare","openai","tailscale"] {
            for enabled in [false,true,false,true] {
                let mut features=vec!["core"];
                if enabled {features.push(provider);}
                features.sort();
                let selected_units=if enabled {retained_unit_files.clone()} else {core_units.clone()};
                let value=json!({"mode":"active","deployment":{
                    "schema":"climax.deployment-cohort/1","stage":"execution",
                    "units":selected_units,"features":features,"cohort_sha256":"a".repeat(64)}});
                validate_deployment(&value).unwrap();

                let mut inconsistent=value.clone();
                if enabled {
                    // Selecting a provider also selects its connection owner.
                    inconsistent["deployment"]["units"]=core_units.clone();
                } else {
                    // Last-provider removal must not select a merely retained
                    // connections unit or fabricate a feature to justify it.
                    inconsistent["deployment"]["units"]=retained_unit_files.clone();
                    assert_eq!(value["deployment"]["features"],json!(["core"]));
                }
                assert_eq!(validate_deployment(&inconsistent).unwrap_err(),"deployment_units");
            }
        }
    }
    #[test]
    fn management_deployment_cannot_enable_execution_capabilities() {
        let value=json!({"mode":"active","deployment":{"schema":"climax.deployment-cohort/1","stage":"management",
            "units":["climax-authority.service"],"features":["core"],"cohort_sha256":"a".repeat(64)},
            "requirements":{"domains":{"authority":{"enabled_writes":["control-authority/2","configuration/3","permission-group/1"]},
                "broker":{"enabled_writes":["broker.native-policy/1"]},"supervisor":{"enabled_writes":[]}}}});
        validate_deployment(&value).unwrap();
        let mut legacy=value.clone();legacy["requirements"]["domains"]["authority"]["enabled_writes"]=json!(["control-authority/2","configuration/3"]);
        validate_deployment(&legacy).unwrap();
        let mut checkpoint=value.clone();checkpoint["requirements"]["domains"]["broker"]["enabled_writes"]=json!(["broker.native-policy/1","broker.checkpoint/1"]);
        validate_deployment(&checkpoint).unwrap();
        let mut funded=value.clone();
        funded["requirements"]["domains"]["authority"]["enabled_writes"]=json!([
            "control-authority/2","configuration/3","permission-group/1","authority.access-projection/2",
            "authority.management-archive/1","authority.funded-revocation/1"]);
        funded["requirements"]["domains"]["broker"]["enabled_writes"]=
            json!(["broker.native-policy/1","broker.completion-capacity/1","broker.output-collection/1"]);
        funded["requirements"]["domains"]["supervisor"]["enabled_writes"]=
            json!(["supervisor.completion-capacity/1"]);
        validate_deployment(&funded).unwrap();
        for (domain,capability) in [("authority","owner-connection/4"),("authority","provider-verified-local-session/1"),
            ("authority","permission-group/2"),("broker","permission-group/1"),
            ("broker","broker.history/1"),("broker","broker.policy-selection/1"),("supervisor","supervisor.physical-journal/1"),
            ("supervisor","permission-group/1")] {
            let capabilities=json!([capability]);
            // Reach the management allowlist only with a structurally valid capability set.
            names(&capabilities).unwrap();
            let mut bad=value.clone();bad["requirements"]["domains"][domain]["enabled_writes"]=capabilities;
            assert_eq!(validate_deployment(&bad).unwrap_err(),"management_execution_capability","{domain}: {capability}");
        }
        // Native action names are not versioned reader/writer capabilities.
        // Malformed or duplicate capability names must fail structural parsing first.
        for capabilities in [json!(["execution.submit"]),json!([""]),json!(["Permission-group/1"]),
            json!(["permission-group/1","permission-group/1"])] {
            assert_eq!(names(&capabilities).unwrap_err(),"activation_capabilities");
            for domain in ["authority","broker","supervisor"] {
                let mut bad=value.clone();bad["requirements"]["domains"][domain]["enabled_writes"]=capabilities.clone();
                assert_eq!(validate_deployment(&bad).unwrap_err(),"activation_capabilities","{domain}: {capabilities}");
            }
        }
        let mut bad=value.clone();bad["deployment"]["features"]=json!(["core","openai"]);
        assert_eq!(validate_deployment(&bad).unwrap_err(),"deployment_features");
    }

}
