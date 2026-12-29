//! Broker migration custody primitives within the existing installer lifecycle.
//! No constructor grants installation, stops services or changes a native store.
use crate::{Result, err, need};
use climax_contracts::canonical::{canonical, parse, raw_digest};
use serde_json::{Value, json};
use std::{fs::{self, File, OpenOptions}, io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}};

#[path = "migration_admission.rs"]
mod admission;
#[path = "migration_activation.rs"]
mod activation;
#[path="migration_mediation.rs"]
mod mediation;
pub use mediation::{MigrationMediation,MEDIATION_SCHEMA};
pub use admission::{MigrationAdmission, WRITER_DESCRIPTOR_ENV, SOURCE_DESCRIPTOR_ENV, CANDIDATE_DESCRIPTOR_ENV, ARCHIVE_DESCRIPTOR_ENV};

// This projection of the existing installer transaction has a root-controlled,
// traversable parent. A native-owned state directory alone cannot protect the
// admission fence against removal of its local guard entry.
pub const ROOT_GUARD: &str = "/etc/climax-broker-migration-in-progress.json";
pub const GUARD_SCHEMA: &str = "climax.broker-migration-guard/1";
pub const INTENT: &str = "climax.broker-migration-intent/1";
pub const PREFLIGHT: &str = "climax.broker-migration-preflight/1";
pub const INSTALLER_DESCRIPTOR_ENV:&str="CLIMAX_INSTALLER_LEASE_FD";
pub const INSTALLER_LEASE_PATH:&str="/etc/climax/broker-migration-writer.lock";
pub const GUARD: &str = "broker-migration-in-progress.json";
pub const BRIDGE: &str = "climax.broker-store-migration-bridge/1";
pub const ARCHIVE_MANIFEST: &str = "climax.broker-store-history-manifest/1";
const MAX_BRIDGE: u64 = 1_048_576;

/// Any entry, including a truncated intent or dangling symlink, fences normal
/// readers. Only the stopped-cohort installer may remove the guard after M6.
pub fn require_unfenced(state: &Path) -> Result<()> {
    require_root_unfenced()?;
    require_absent_guard(&state.join(GUARD))
}
pub fn require_root_unfenced()->Result<()> {require_absent_guard(Path::new(ROOT_GUARD))}
fn require_absent_guard(path:&Path)->Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Ok(_)=>Err("broker_migration_recovery_required".into()),
        Err(_)=>Err("broker_migration_custody_inconclusive".into()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp { dev:u64, ino:u64, uid:u32, gid:u32, mode:u32, links:u64,
    bytes:u64, mtime:(i64,i64), ctime:(i64,i64) }
impl Stamp {
    fn of(m:&fs::Metadata)->Self {
        Self{dev:m.dev(),ino:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode(),links:m.nlink(),
            bytes:m.len(),mtime:(m.mtime(),m.mtime_nsec()),ctime:(m.ctime(),m.ctime_nsec())}
    }
}

/// Immutable root-custody proof, anchored in a root-owned path all the way to
/// the filesystem root. The digest is an integrity binding, not authentication:
/// a matching document in a broker-writable directory is always refused.
/// Production has no alternate custodian or fixture switch.
#[derive(Debug)]
pub struct ProtectedRootRecord {
    path:PathBuf, file:File, stamp:Stamp, parents:Vec<(PathBuf,(u64,u64,u32,u32,u32))>,
    digest:String, value:Value,
}
impl ProtectedRootRecord {
    pub fn open_owned(path:&Path, expected_digest:&str, custodian:u32, schema:&str)->Result<Self> {
        need(path.is_absolute() && fs::canonicalize(path).map_err(err)?==path,"migration_bridge_path")?;
        need(expected_digest.len()==64 && expected_digest.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
            "migration_bridge_digest")?;
        let mut parents=Vec::new();
        for parent in path.parent().ok_or("migration_bridge_path")?.ancestors() {
            let m=fs::symlink_metadata(parent).map_err(err)?;
            need(m.is_dir() && !m.file_type().is_symlink() && [0,custodian].contains(&m.uid())
                && (m.mode()&0o022==0 || (m.uid()==0 && m.mode()&0o1000!=0)),"migration_bridge_custody")?;
            parents.push((parent.into(),(m.dev(),m.ino(),m.uid(),m.gid(),m.mode())));
        }
        let before=fs::symlink_metadata(path).map_err(err)?;
        need(before.is_file() && !before.file_type().is_symlink() && before.uid()==custodian
            && before.nlink()==1 && [0o400,0o444].contains(&(before.mode()&0o7777))
            && before.len()>0 && before.len()<=MAX_BRIDGE,"migration_bridge_custody")?;
        let mut file=OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(path).map_err(err)?;
        let stamp=Stamp::of(&before);need(Stamp::of(&file.metadata().map_err(err)?)==stamp,"migration_bridge_changed")?;
        let mut raw=Vec::new();(&mut file).take(MAX_BRIDGE+1).read_to_end(&mut raw).map_err(err)?;
        need(raw.len() as u64==stamp.bytes && raw_digest(&raw)==expected_digest,"migration_bridge_digest")?;
        let value=parse(&raw)?;
        need(value["schema"]==schema && canonical(&value)?==raw,"migration_bridge_schema")?;
        let bridge=Self{path:path.into(),file,stamp,parents,digest:expected_digest.into(),value};
        bridge.check()?;Ok(bridge)
    }
    pub fn check(&self)->Result<()> {
        for (path,expected) in &self.parents {
            let m=fs::symlink_metadata(path).map_err(err)?;
            need((m.dev(),m.ino(),m.uid(),m.gid(),m.mode())==*expected,"migration_bridge_changed")?;
        }
        need(Stamp::of(&self.file.metadata().map_err(err)?)==self.stamp
            && Stamp::of(&fs::symlink_metadata(&self.path).map_err(err)?)==self.stamp,"migration_bridge_changed")
    }
    pub fn value(&self)->&Value {&self.value}
    pub fn reference(&self)->Value {
        json!({"custody":"climax.root-custody-record/1","path":self.path,"sha256":self.digest,
            "identity":{"dev":self.stamp.dev,"ino":self.stamp.ino,"uid":self.stamp.uid,
                "gid":self.stamp.gid,"mode":self.stamp.mode,"links":self.stamp.links}})
    }
}

/// Read-only root-custody intent. Opening this record does not provide the
/// stopped-cohort leases or write authority of a MigrationAdmission.
#[derive(Debug)]
pub struct ProtectedMigrationIntent(ProtectedRootRecord);
impl ProtectedMigrationIntent {
    pub fn open(path:&Path,digest:&str)->Result<Self> {
        ProtectedRootRecord::open_owned(path,digest,0,INTENT).map(Self)
    }
    pub fn check(&self)->Result<()> {self.0.check()}
    pub fn value(&self)->&Value {self.0.value()}
    pub fn reference(&self)->Value {self.0.reference()}
}

/// Read-only root-sealed completion. The consumer must still bind the original
/// intent, bridge, reservation and native receipt before accepting M6.
#[derive(Debug)]
pub struct ProtectedMigrationCompletion(ProtectedRootRecord);
impl ProtectedMigrationCompletion {
    pub fn open(path:&Path,digest:&str)->Result<Self> {
        ProtectedRootRecord::open_owned(path,digest,0,"climax.broker-storage-migration-result/1").map(Self)
    }
    pub fn check(&self)->Result<()> {self.0.check()}
    pub fn value(&self)->&Value {self.0.value()}
    pub fn reference(&self)->Value {self.0.reference()}
}

/// A semantic migration bridge is a distinct type from a root intent, guard,
/// archive manifest or capacity policy; a matching unkeyed digest is insufficient.
#[derive(Debug)]
pub struct ProtectedBridge(ProtectedRootRecord);
impl ProtectedBridge {
    pub fn open(path:&Path,digest:&str)->Result<Self> {ProtectedRootRecord::open_owned(path,digest,0,BRIDGE).map(Self)}
    pub fn check(&self)->Result<()> {self.0.check()}
    pub fn value(&self)->&Value {self.0.value()}
    pub fn reference(&self)->Value {self.0.reference()}
    pub fn reopen(&self)->Result<Self> {
        self.check()?;let opened=Self::open(&self.0.path,&self.0.digest)?;
        need(opened.reference()==self.reference(),"migration_bridge_changed")?;Ok(opened)
    }
    #[cfg(test)]
    fn fixture(path:&Path,digest:&str)->Result<Self> {
        ProtectedRootRecord::open_owned(path,digest,rustix::process::geteuid().as_raw(),BRIDGE).map(Self)
    }
}

/// The archive manifest is a distinct authenticated product. Its type cannot be
/// used as a migration bridge; both share the existing root-custody verifier.
#[derive(Debug)]
pub struct ProtectedArchiveManifest(ProtectedRootRecord);
impl ProtectedArchiveManifest {
    pub fn open(path:&Path, digest:&str)->Result<Self> {
        ProtectedRootRecord::open_owned(path,digest,0,ARCHIVE_MANIFEST).map(Self)
    }
    pub fn check(&self)->Result<()> {self.0.check()}
    pub fn value(&self)->&Value {self.0.value()}
    pub fn reference(&self)->Value {self.0.reference()}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt,PermissionsExt,symlink};
    struct Fixture(PathBuf);
    impl Fixture {
        fn new()->Self {
            static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
            let root=std::env::temp_dir().join(format!("migration-custody-{}-{}",std::process::id(),
                NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();Self(root)
        }
    }
    impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
    #[test]
    fn every_guard_entry_fences_startup_including_lost_publication_prefix() {
        let f=Fixture::new();require_unfenced(&f.0).unwrap();
        for raw in [b"".as_slice(),b"{",br#"{"phase":"M5"}"#] {
            fs::write(f.0.join(GUARD),raw).unwrap();
            assert_eq!(require_unfenced(&f.0).unwrap_err(),"broker_migration_recovery_required");
            fs::remove_file(f.0.join(GUARD)).unwrap();
        }
        symlink(f.0.join("missing"),f.0.join(GUARD)).unwrap();
        assert_eq!(require_unfenced(&f.0).unwrap_err(),"broker_migration_recovery_required");
    }
    #[test]
    fn self_declared_hash_is_not_root_custody_and_replacement_invalidates_proof() {
        let f=Fixture::new();let path=f.0.join("bridge.json");
        let raw=canonical(&json!({"schema":BRIDGE,"transaction_id":"original"})).unwrap();
        fs::write(&path,&raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
        let digest=raw_digest(&raw);
        if !rustix::process::geteuid().is_root() {assert!(ProtectedBridge::open(&path,&digest).is_err());}
        let proof=ProtectedBridge::fixture(&path,&digest).unwrap();proof.check().unwrap();
        fs::rename(&path,f.0.join("retained-original")).unwrap();
        fs::write(&path,&raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(proof.check().unwrap_err(),"migration_bridge_changed");
        assert!(ProtectedBridge::fixture(&path,&"f".repeat(64)).is_err());
    }
}
