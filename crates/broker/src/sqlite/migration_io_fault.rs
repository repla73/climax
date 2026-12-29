//! Test-only simulated failure at a named call boundary, BEFORE the syscall.
//! Not kernel fault injection or physical quota/power-loss evidence. No preload,
//! helper credential override or production environment input is involved. Only
//! first-hit ordinal 1 is supported; a second hit cannot replace its receipt.
//! Receipt fsync is instrumentation, not an unchanged total sync schedule.
use super::*;
use serde_json::{Value,json};
use climax_ipc::{Result as NativeResult,need,err};
use std::os::unix::fs::MetadataExt;

pub(super) const SITES:&[&str]=&[
    "paths_retention_rename","paths_retention_sync","paths_retention_resync",
    "paths_candidate_rename","paths_candidate_sync",
    "selection_marker_prefix_write","selection_marker_remainder_write",
    "selection_marker_file_sync","selection_marker_rename","selection_marker_directory_sync",
    "selection_marker_selected_file_sync","selection_marker_selected_directory_sync",
    "selection_floor_prefix_write","selection_floor_remainder_write",
    "selection_floor_file_sync","selection_floor_rename","selection_floor_directory_sync",
    "selection_floor_selected_file_sync","selection_floor_selected_directory_sync",
];
fn operation(site:&str)->NativeResult<&'static str> {
    need(SITES.contains(&site),"migration_io_fault_site")?;
    if site.ends_with("rename") {Ok("rename")}
    else if site.ends_with("write") {Ok("write")}
    else {Ok("fsync")}
}
fn identity(path:&Path)->NativeResult<Value> {
    let m=fs::symlink_metadata(path).map_err(err)?;
    need(!m.file_type().is_symlink(),"migration_io_fault_identity")?;
    Ok(json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),
        "mode":m.mode(),"bytes":m.len()}))
}
fn errno(site:&str,name:&str)->NativeResult<i32> {
    operation(site)?;
    match name {
        "EIO"=>Ok(rustix::io::Errno::IO.raw_os_error()),
        "ENOSPC" if site=="selection_marker_prefix_write"=>Ok(rustix::io::Errno::NOSPC.raw_os_error()),
        "EDQUOT" if site=="selection_floor_remainder_write"=>Ok(rustix::io::Errno::DQUOT.raw_os_error()),
        _=>Err("migration_io_fault_errno".into()),
    }
}
fn request(root:&Path,site:&str,path:&Path,code:&str)->NativeResult<Value> {
    errno(site,code)?;
    need(path.starts_with(root.join("host/state")),"migration_io_fault_scope")?;
    let mut parent_identity=identity(path.parent().ok_or("migration_io_fault_scope")?)?;
    parent_identity.as_object_mut().unwrap().remove("bytes");
    Ok(json!({"schema":"climax.migration-call-failure/1","site":site,"operation":operation(site)?,
        "path":path,"parent_identity":parent_identity,"ordinal":1,"errno":code}))
}
fn inject(root:&Path,spec:&Value,site:&str,path:&Path,ordinal:u64)->NativeResult<()> {
    need(spec["schema"]=="climax.migration-call-failure/1","migration_io_fault_schema")?;
    let selected=spec["site"].as_str().ok_or("migration_io_fault_site")?;
    let code=spec["errno"].as_str().ok_or("migration_io_fault_errno")?;
    let number=errno(selected,code)?;
    need(spec["ordinal"]==1,"migration_io_fault_ordinal")?;
    if selected!=site {return Ok(());}
    need(ordinal==1,"migration_io_fault_ordinal")?;
    need(*spec==request(root,site,path,code)?,"migration_io_fault_identity")?;
    let host=root.join("host");
    need(fs::canonicalize(&host).map_err(err)?==host,"migration_io_fault_custody")?;
    let m=fs::symlink_metadata(&host).map_err(err)?;
    need(m.is_dir() && !m.file_type().is_symlink() && m.uid()==rustix::process::geteuid().as_raw()
        && m.mode()&0o077==0,"migration_io_fault_custody")?;
    let mut hit=spec.clone();hit["target_identity"]=identity(path)?;
    let raw=climax_contracts::canonical::canonical(&hit)?;
    need(raw.len()<=4096,"migration_io_fault_bounds")?;
    // A failed receipt write is NOT a successful injected failure. create_new
    // prevents a second hit/rearm from replacing evidence of this original.
    let mut out=OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(host.join("call-failure-hit.json")).map_err(err)?;
    out.write_all(&raw).map_err(err)?;out.sync_all().map_err(err)?;
    File::open(&host).map_err(err)?.sync_all().map_err(err)?;
    Err(err(std::io::Error::from_raw_os_error(number)))
}
/// The caller places this immediately before exactly one named syscall. The
/// immutable request is made by this child immediately before its stage begins.
fn read_owned(root:&Path,name:&str,limit:u64)->NativeResult<Vec<u8>> {
    let mut file=File::from(rustix::fs::open(root.join("host").join(name),
        rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty()).map_err(err)?);
    let m=file.metadata().map_err(err)?;let owner=fs::symlink_metadata(root.join("host")).map_err(err)?.uid();
    need(m.is_file() && m.nlink()==1 && m.uid()==owner && m.mode()&0o7777==0o600
        && m.len()<=limit,"migration_io_fault_record")?;
    let mut raw=Vec::new();std::io::Read::read_to_end(&mut std::io::Read::take(&mut file,limit+1),&mut raw).map_err(err)?;
    need(raw.len() as u64<=limit,"migration_io_fault_bounds")?;Ok(raw)
}
fn armed(root:&Path)->NativeResult<()> {
    need(read_owned(root,"call-failure-arm",5)?==b"armed","migration_io_fault_unarmed")
}
pub(super) fn before(site:&str,path:&Path)->NativeResult<()> {
    let Some(root)=std::env::var_os("CLIMAX_MIGRATION_TEST_ROOT") else{return Ok(());};
    let root=PathBuf::from(root);
    let Some(selected)=std::env::var_os("CLIMAX_MIGRATION_CALL_FAILURE") else{return Ok(());};
    let selected=selected.to_str().ok_or("migration_io_fault_site")?;
    operation(selected)?;
    if selected!=site {return Ok(());}
    armed(&root)?;
    let raw=read_owned(&root,"call-failure-request.json",4096)?;
    let spec:Value=serde_json::from_slice(&raw).map_err(err)?;
    inject(&root,&spec,site,path,1)
}
pub(super) fn target(root:&Path,site:&str)->NativeResult<PathBuf> {
    operation(site)?;let state=root.join("host/state");
    if site=="paths_retention_rename" {return Ok(state.join("broker"));}
    if site=="paths_candidate_rename" {return Ok(state.join(".broker-migration-migration-original"));}
    if site.starts_with("paths_") {return Ok(state);}
    let marker=site.starts_with("selection_marker_");
    let selected=if marker {state.join("broker/MIGRATION")}else{state.join("broker-floor.json")};
    if site.ends_with("directory_sync") {Ok(selected.parent().unwrap().to_owned())}
    else if site.ends_with("selected_file_sync") {Ok(selected)}
    else {Ok(selected.with_extension("pending"))}
}
pub(super) fn verify_hit(root:&Path,site:&str,code:&str)->NativeResult<Value> {
    let path=target(root,site)?;let expected=request(root,site,&path,code)?;
    let read=|name:&str|->NativeResult<Value>{serde_json::from_slice(&read_owned(root,name,4096)?).map_err(err)};
    need(read("call-failure-request.json")?==expected,"migration_io_fault_request")?;
    let mut hit=expected;hit["target_identity"]=identity(&path)?;
    need(read("call-failure-hit.json")?==hit,"migration_io_fault_hit")?;Ok(hit)
}
pub(super) fn arm(root:&Path,site:&str,path:&Path,code:&str)->NativeResult<Value> {
    let spec=request(root,site,path,code)?;
    let raw=climax_contracts::canonical::canonical(&spec)?;
    for (name,bytes) in [("call-failure-request.json",raw.as_slice()),("call-failure-arm",b"armed".as_slice())] {
        let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32).open(root.join("host").join(name)).map_err(err)?;
        f.write_all(bytes).map_err(err)?;f.sync_all().map_err(err)?;
    }
    Ok(spec)
}
// Compact evidence survives the synthetic fixture's Drop. Production never
// compiles this module. The runner separately attests source/package provenance.
pub(super) struct Evidence { directory:File }
impl Evidence {
    pub(super) fn open(path:&Path,fixture:&Path)->NativeResult<Self> {
        need(rustix::process::geteuid().is_root(),"migration_evidence_root")?;
        need(path.is_absolute() && !path.starts_with(fixture)
            && !fixture.starts_with(path),"migration_evidence_scope")?;
        let directory=climax_helper::workload::protected_path(path,0,true,true).map_err(err)?;
        Self::held(directory)
    }
    fn held(directory:File)->NativeResult<Self> {
        let m=directory.metadata().map_err(err)?;
        need(m.is_dir() && m.uid()==rustix::process::geteuid().as_raw()
            && m.mode()&0o7777==0o700,"migration_evidence_custody")?;
        Ok(Self{directory})
    }
    pub(super) fn save(&self,stage:&str,value:&Value)->NativeResult<String> {
        need(matches!(stage,"hit"|"recovery"),"migration_evidence_stage")?;
        let raw=climax_contracts::canonical::canonical(value)?;
        need(raw.len()<=65536,"migration_evidence_bound")?;
        let fd=rustix::fs::openat(&self.directory,format!("{stage}.json"),
            rustix::fs::OFlags::WRONLY|rustix::fs::OFlags::CREATE|rustix::fs::OFlags::EXCL
            |rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600)).map_err(err)?;
        let mut f=File::from(fd);f.write_all(&raw).map_err(err)?;
        f.sync_all().map_err(err)?;self.directory.sync_all().map_err(err)?;
        Ok(hash(&raw))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture()->PathBuf {
        static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let root=std::env::temp_dir().join(format!("migration-call-fault-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir(&root).unwrap();fs::create_dir(root.join("host")).unwrap();
        fs::set_permissions(root.join("host"),fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root.join("host/state")).unwrap();fs::write(root.join("host/state/file"),b"original").unwrap();root
    }
    #[test] fn call_failure_skips_call_and_preserves_exclusive_receipt() {
        for site in SITES {
            let root=fixture();let p=root.join("host/state/file");let spec=request(&root,site,&p,"EIO").unwrap();
            let call=||->NativeResult<()>{inject(&root,&spec,site,&p,1)?;fs::write(&p,b"changed").map_err(err)};
            assert!(call().unwrap_err().contains("os error 5"));assert_eq!(fs::read(&p).unwrap(),b"original");
            let hit=root.join("host/call-failure-hit.json");let before=fs::read(&hit).unwrap();
            let mut expected=spec.clone();expected["target_identity"]=identity(&p).unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&before).unwrap(),expected);
            assert!(!call().unwrap_err().contains("os error 5"));assert_eq!(fs::read(hit).unwrap(),before);
            fs::remove_dir_all(root).unwrap();
        }
    }
    #[test] fn unmatched_executes_but_identity_and_ordinal_mismatch_refuse() {
        let root=fixture();let p=root.join("host/state/file");let mut spec=request(&root,SITES[0],&p,"EIO").unwrap();
        inject(&root,&spec,SITES[1],&p,1).unwrap();fs::write(&p,b"unmatched executed").unwrap();
        spec["parent_identity"]["ino"]=json!(0);
        assert!(inject(&root,&spec,SITES[0],&p,1).unwrap_err().contains("identity"));
        spec=request(&root,SITES[0],&p,"EIO").unwrap();
        assert!(inject(&root,&spec,SITES[0],&p,2).unwrap_err().contains("ordinal"));
        assert!(!root.join("host/call-failure-hit.json").exists());fs::remove_dir_all(root).unwrap();
    }
    #[test] fn unconfigured_calls_execute_and_unarmed_selector_refuses() {
        assert!(std::env::var_os("CLIMAX_MIGRATION_CALL_FAILURE").is_none());
        let root=fixture();let p=root.join("host/state/file");
        before(SITES[0],&p).unwrap();fs::write(&p,b"executed").unwrap();
        assert_eq!(fs::read(&p).unwrap(),b"executed");assert!(armed(&root).is_err());
        assert!(!root.join("host/call-failure-hit.json").exists());fs::remove_dir_all(root).unwrap();
    }
    #[test] fn compact_evidence_is_exclusive_bounded_and_outside_original() {
        let root=fixture();let dir=root.join("evidence");fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir,fs::Permissions::from_mode(0o700)).unwrap();
        let e=Evidence::held(File::open(&dir).unwrap()).unwrap();
        let v=json!({"schema":"climax.migration-call-evidence/1","outcome":"hit_observed/recovery_pending"});
        let digest=e.save("hit",&v).unwrap();let raw=fs::read(dir.join("hit.json")).unwrap();
        assert_eq!(digest,hash(&raw));assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap(),v);
        assert!(e.save("hit",&v).is_err());assert!(e.save("../escape",&v).is_err());
        assert!(e.save("recovery",&json!({"large":"x".repeat(65536)})).is_err());
        assert!(!dir.join("recovery.json").exists());
        std::os::unix::fs::symlink(root.join("host/state/file"),dir.join("recovery.json")).unwrap();
        assert!(e.save("recovery",&v).is_err());
        assert_eq!(fs::read(root.join("host/state/file")).unwrap(),b"original");
        assert!(Evidence::held(File::open(root.join("host/state/file")).unwrap()).is_err());
        fs::set_permissions(&dir,fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Evidence::held(File::open(&dir).unwrap()).is_err());fs::remove_dir_all(root).unwrap();
    }
    #[test] fn unsupported_combinations_refuse_without_receipt() {
        assert!(errno("unknown","EIO").is_err());assert!(errno(SITES[0],"ENOSPC").is_err());
        assert_eq!(errno("selection_marker_prefix_write","ENOSPC").unwrap(),rustix::io::Errno::NOSPC.raw_os_error());
        assert_eq!(errno("selection_floor_remainder_write","EDQUOT").unwrap(),rustix::io::Errno::DQUOT.raw_os_error());
    }
}
