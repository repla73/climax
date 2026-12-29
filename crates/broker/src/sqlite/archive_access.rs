//! Authenticated, read-only retrieval from the separately retained /1 archive.
//! No active writer, migration, rollback or request admission is exposed.
use super::*;
use climax_ipc::migration::{ProtectedArchiveManifest,ProtectedBridge,ARCHIVE_MANIFEST,BRIDGE};
use serde_json::{Value,json};
use std::{io::Read, os::unix::ffi::OsStrExt};
pub(super) const FORMAT: &[u8]=b"climax.broker-history-archive/1\n";

fn pin(m:&fs::Metadata)->Value {
    json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode(),
        "links":m.nlink(),"bytes":m.len()})
}
fn stamp(m:&fs::Metadata)->Value {
    json!({"identity":pin(m),"mtime":[m.mtime(),m.mtime_nsec()],"ctime":[m.ctime(),m.ctime_nsec()]})
}
fn root_custody(path:&Path)->climax_ipc::Result<Vec<(PathBuf,Value)>> {
    climax_ipc::need(path.is_absolute() && fs::canonicalize(path).map_err(climax_ipc::err)?==path,"migration_archive_path")?;
    let mut out=Vec::new();
    for directory in path.ancestors() {
        let m=fs::symlink_metadata(directory).map_err(climax_ipc::err)?;
        climax_ipc::need(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0
            && (m.mode()&0o022==0 || m.mode()&0o1000!=0),"migration_archive_custody")?;
        // Directory timestamps/link count change during unrelated root activity.
        out.push((directory.into(),json!([m.dev(),m.ino(),m.uid(),m.gid(),m.mode()])));
    }
    Ok(out)
}
struct ArchiveFile {path:PathBuf,file:File,stamp:Value}
impl ArchiveFile {
    fn open(path:&Path, expected:&Value)->climax_ipc::Result<Self> {
        climax_ipc::keys(expected,&["identity","sha256"])?;
        let m=fs::symlink_metadata(path).map_err(climax_ipc::err)?;
        climax_ipc::need(m.is_file() && !m.file_type().is_symlink() && m.uid()==0
            && m.nlink()==1 && m.mode()&0o7777==0o444 && pin(&m)==expected["identity"],"migration_archive_custody")?;
        let mut file=File::from(rustix::fs::open(path,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW
            |rustix::fs::OFlags::CLOEXEC|rustix::fs::OFlags::NONBLOCK,rustix::fs::Mode::empty()).map_err(climax_ipc::err)?);
        climax_ipc::need(stamp(&file.metadata().map_err(climax_ipc::err)?)==stamp(&m),"migration_archive_changed")?;
        let mut hasher=Sha256::new();let mut buffer=[0u8;65536];let mut total=0u64;
        loop {
            let n=file.read(&mut buffer).map_err(climax_ipc::err)?;if n==0 {break;}
            total=total.checked_add(n as u64).ok_or("migration_archive_bounds")?;
            climax_ipc::need(total<=m.len(),"migration_archive_changed")?;hasher.update(&buffer[..n]);
        }
        climax_ipc::need(total==m.len() && expected["sha256"]==climax_contracts::canonical::hex(&hasher.finalize()),
            "migration_archive_digest")?;
        let out=Self{path:path.into(),file,stamp:stamp(&m)};out.check()?;Ok(out)
    }
    fn check(&self)->climax_ipc::Result<()> {
        climax_ipc::need(stamp(&self.file.metadata().map_err(climax_ipc::err)?)==self.stamp
            && stamp(&fs::symlink_metadata(&self.path).map_err(climax_ipc::err)?)==self.stamp,"migration_archive_changed")
    }
}
pub(super) fn floor(v:&Value)->climax_ipc::Result<RecoveryFloor> {
    climax_ipc::keys(v,&["revision","sequence","claims","attempts","digest"])?;
    climax_contracts::schema::validate(&v["digest"],"digest")?;
    let sequence=v["sequence"].as_i64().ok_or("migration_archive_floor")?;
    climax_ipc::need(sequence>=0,"migration_archive_floor")?;
    Ok(RecoveryFloor{revision:climax_ipc::uint(&v["revision"])?,sequence,
        claims:climax_ipc::uint(&v["claims"])?,attempts:climax_ipc::uint(&v["attempts"])?,
        digest:climax_ipc::text(&v["digest"])?.into()})
}

/// The caller still authenticates the original operation's requester. Root
/// custody authenticates retained history; it does not authorize a public read.
pub struct AuthenticatedHistory {bridge:ProtectedBridge,archive:VerifiedArchive}
impl AuthenticatedHistory {
    pub fn open(bridge:&ProtectedBridge, broker:&Record)->climax_ipc::Result<Self> {
        let bridge=bridge.reopen()?;let b=bridge.value();
        climax_ipc::need(b["schema"]==BRIDGE && b["owner"]==*broker.value(),"migration_bridge_owner")?;
        let reference=&b["archive_manifest"];climax_ipc::keys(reference,&["path","sha256"])?;
        let manifest=ProtectedArchiveManifest::open(Path::new(climax_ipc::text(&reference["path"])?),
            climax_ipc::text(&reference["sha256"])?)?;
        let archive=VerifiedArchive::open(manifest,broker,&b["transaction_id"],&b["source"],&b["old_floor"])?;
        let out=Self{bridge,archive};out.check()?;Ok(out)
    }
    pub(crate) fn bridge(&self)->&ProtectedBridge {&self.bridge}
    pub(crate) fn proof(&self)->&Value {&self.archive.proof}
    pub fn check(&self)->climax_ipc::Result<()> {self.bridge.check()?;self.archive.check()}
    pub fn revision(&mut self,requested:u64)->climax_ipc::Result<DomainState> {
        self.check()?;let state=self.archive.revision(requested)?;self.check()?;Ok(state)
    }
    pub fn operation(&mut self, requested:u64, owner:&Value)->climax_ipc::Result<crate::store::Operation> {
        Ok(self.revision(requested)?.operation(owner)?.clone())
    }
    pub fn retry_claim(&mut self, requested:u64, slot:&str)->climax_ipc::Result<Record> {
        self.revision(requested)?.claims.get(slot).cloned().ok_or_else(||"history_retry_absent".into())
    }
}

/// M2 is independently authenticated before a target checkpoint or M3 bridge
/// exists. This private reader grants no selected-store identity or writer. The
/// importer additionally requires the original stopped-cohort admission and its
/// exact source/floor binding; ordinary history retrieval requires both proofs.
pub(super) struct VerifiedArchive {
    manifest:ProtectedArchiveManifest, conn:Connection,
    parents:Vec<(PathBuf,Value)>, files:Vec<ArchiveFile>, broker:Record,
    floor:RecoveryFloor, proof:Value,
}
impl VerifiedArchive {
    pub(super) fn open(manifest:ProtectedArchiveManifest,broker:&Record,transaction:&Value,
        source:&Value,old_floor:&Value)->climax_ipc::Result<Self> {
        manifest.check()?;let reference=manifest.reference();
        let m=manifest.value();
        climax_ipc::keys(m,&["schema","transaction_id","owner","source","history","root","files"])?;
        climax_ipc::need(m["schema"]==ARCHIVE_MANIFEST && m["transaction_id"]==*transaction
            && m["transaction_id"].as_str().is_some_and(|s|!s.is_empty())
            && m["owner"]==*broker.value() && m["source"].is_object() && m["source"]==*source
            && m["history"]["owner"]==*broker.value()
            && m["history"]["old_independent_floor"]==*old_floor
            && m["source"]["floor"]==*old_floor,"migration_archive_binding")?;
        climax_ipc::keys(&m["root"],&["path","dev","ino"])?;
        let root=Path::new(climax_ipc::text(&m["root"]["path"])?);
        let mut parents=root_custody(root)?;
        let rm=fs::symlink_metadata(root).map_err(climax_ipc::err)?;
        climax_ipc::need(m["root"]["dev"]==rm.dev() && m["root"]["ino"]==rm.ino(),"migration_archive_changed")?;
        let rows=m["files"].as_object().ok_or("migration_archive_files")?;
        let mut expected_names=std::collections::BTreeSet::from(["FORMAT".to_owned(),"writer.lock".into(),"broker.sqlite3".into(),"original".into()]);
        if rows.contains_key("broker.sqlite3-journal") {expected_names.insert("broker.sqlite3-journal".into());}
        if Path::new(climax_ipc::text(&reference["path"])?)==root.join("manifest.json") {expected_names.insert("manifest.json".into());}
        let actual_names=fs::read_dir(root).map_err(climax_ipc::err)?.map(|e| {
            e.map_err(climax_ipc::err)?.file_name().into_string().map_err(|_|"migration_archive_files".to_owned())
        }).collect::<climax_ipc::Result<std::collections::BTreeSet<_>>>()?;
        climax_ipc::need(actual_names==expected_names,"migration_archive_files")?;
        let originals=m["source"]["files"].as_object().ok_or("migration_archive_source")?;
        let mut required=std::collections::BTreeSet::from(["FORMAT".to_owned(),"writer.lock".into(),"broker.sqlite3".into()]);
        if rows.contains_key("broker.sqlite3-journal") {required.insert("broker.sqlite3-journal".into());}
        climax_ipc::need(originals.contains_key("FORMAT") && originals.contains_key("writer.lock")
            && originals.contains_key("broker.sqlite3") && originals.len()<=8,"migration_archive_source")?;
        for (name,source) in originals {
            climax_ipc::need(["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm",
                "broker.sqlite3-journal","offline-lease.json","offline-lease.pending"].contains(&name.as_str()),
                "migration_archive_source")?;
            let copy=format!("original/{name}");required.insert(copy.clone());
            climax_ipc::need(rows.get(&copy).is_some_and(|r|r["sha256"]==source["sha256"]
                && r["identity"]["bytes"]==source["identity"]["bytes"]),"migration_original_bytes")?;
        }
        climax_ipc::need(rows.keys().cloned().collect::<std::collections::BTreeSet<_>>()==required,"migration_archive_files")?;
        parents.extend(root_custody(&root.join("original"))?);
        let original_names=fs::read_dir(root.join("original")).map_err(climax_ipc::err)?.map(|e| {
            e.map_err(climax_ipc::err)?.file_name().into_string().map_err(|_|"migration_archive_files".to_owned())
        }).collect::<climax_ipc::Result<std::collections::BTreeSet<_>>>()?;
        climax_ipc::need(original_names==originals.keys().cloned().collect(),"migration_archive_files")?;
        let mut files=Vec::new();
        for (name,expected) in rows {files.push(ArchiveFile::open(&root.join(name),expected)?);}
        // SQLite can retain a cold rollback journal when its backup destination
        // switches to WAL. Preserve and authenticate those bytes as well. A hot
        // journal is never ignored by opening immutable SQLite.
        if rows.contains_key("broker.sqlite3-journal") {
            let mut header=[0u8;8];
            let n=File::open(root.join("broker.sqlite3-journal")).map_err(climax_ipc::err)?
                .read(&mut header).map_err(climax_ipc::err)?;
            climax_ipc::need(header[..n].iter().all(|b|*b==0),"migration_archive_hot_journal")?;
        }
        climax_ipc::need(fs::read(root.join("original/FORMAT")).map_err(climax_ipc::err)?==PRODUCTION,
            "migration_archive_original_format")?;
        let lock=files.iter().find(|f|f.path==root.join("writer.lock")).ok_or("migration_archive_files")?;
        climax_ipc::need(lock.file.metadata().map_err(climax_ipc::err)?.len()==0,"migration_archive_lease")?;
        lock.file.try_lock_shared().map_err(|_|"migration_archive_busy")?;
        climax_ipc::need(fs::read(root.join("FORMAT")).map_err(climax_ipc::err)?==FORMAT,"migration_archive_format")?;
        // Immutable mode is safe only after root custody + exact bytes have
        // been verified; it avoids creating WAL/SHM in the sealed archive.
        // Reuse the admin installation inspector's byte-quoting rule. No path
        // byte can become a SQLite URI parameter (including %, ? and #).
        let quoted=root.join("broker.sqlite3").as_os_str().as_bytes().iter()
            .map(|b|format!("%{b:02X}")).collect::<String>();
        let uri=format!("file:{quoted}?immutable=1");
        let conn=Connection::open_with_flags(uri.as_str(),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI
            |OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(climax_ipc::err)?;
        conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;").map_err(climax_ipc::err)?;
        let (binding_value,container,mode):(String,String,String)=conn.query_row(
            "SELECT binding,container_id,mode FROM identity WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(climax_ipc::err)?;
        climax_ipc::need(binding_value==binding(root)? && container=="backup" && mode=="backup","migration_archive_identity")?;
        let independent=floor(old_floor)?;let proof=m["history"].clone();
        let mut out=Self{manifest,conn,parents,files,broker:broker.clone(),floor:independent,proof};
        out.check()?;out.verify()?;Ok(out)
    }
    pub(super) fn proof(&self)->&Value {&self.proof}
    pub(super) fn floor(&self)->&RecoveryFloor {&self.floor}
    pub(super) fn manifest_reference(&self)->Value {self.manifest.reference()}
    pub(super) fn check(&self)->climax_ipc::Result<()> {
        self.manifest.check()?;
        for (path,expected) in &self.parents {
            let m=fs::symlink_metadata(path).map_err(climax_ipc::err)?;
            climax_ipc::need(json!([m.dev(),m.ino(),m.uid(),m.gid(),m.mode()])==*expected,"migration_archive_changed")?;
        }
        for file in &self.files {file.check()?;}Ok(())
    }
    fn verify(&mut self)->climax_ipc::Result<()> {
        let actual=history_archive::prove(&mut self.conn,&self.broker,&self.floor)?;
        climax_ipc::need(actual==self.proof,"migration_archive_changed")?;self.check()
    }
    pub(super) fn revision(&mut self, requested:u64)->climax_ipc::Result<DomainState> {
        self.check()?;
        let state=history_archive::revision(&mut self.conn,&self.broker,&self.floor,&self.proof,requested)?;
        self.check()?;Ok(state)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt,PermissionsExt};
    use std::io::Write;
    struct Fixture(PathBuf);
    impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
    fn sealed(path:&Path,raw:&[u8]) {
        let mut f=OpenOptions::new().create_new(true).write(true).open(path).unwrap();
        f.write_all(raw).unwrap();f.sync_all().unwrap();drop(f);
        fs::set_permissions(path,fs::Permissions::from_mode(0o444)).unwrap();
        File::open(path.parent().unwrap()).unwrap().sync_all().unwrap();
    }
    fn native_file(path:&Path,raw:&[u8],uid:u32,gid:u32) {
        sealed(path,raw);fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::chown(path,Some(uid),Some(gid)).unwrap();
    }
    fn file_record(path:&Path)->Value {
        json!({"identity":pin(&fs::symlink_metadata(path).unwrap()),"sha256":hash(&fs::read(path).unwrap())})
    }
    // Explicit root-owned disposable test only. The normal source test run
    // cannot relax root-custody checks to make this case pass.
    #[test]
    #[ignore = "requires an explicitly owned disposable root-custody fixture"]
    fn root_custody_archive_preserves_revisions_and_refuses_substitution() {
        assert!(rustix::process::geteuid().is_root());
        let parent=PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").expect("explicit fixture root"));
        assert_eq!(parent.parent(),Some(Path::new("/tmp")));
        assert!(parent.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
        assert_eq!(fs::metadata(&parent).unwrap().uid(),0);
        let uid:u32=std::env::var("CLIMAX_ROOT_TEST_UID").unwrap().parse().unwrap();
        let gid:u32=std::env::var("CLIMAX_ROOT_TEST_GID").unwrap().parse().unwrap();
        assert!(uid>=1000 && gid>=1000);
        let fixture=Fixture(parent.join("history"));
        fs::DirBuilder::new().mode(0o700).create(&fixture.0).unwrap();
        let corpus:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        let broker=Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
        let claim=checkpoint::tests::profile_claim(0);
        let slot=claim.value()["slot_digest"].as_str().unwrap().to_owned();
        let source=fixture.0.join("source");let archive=fixture.0.join("archive");
        let mut store=SqliteStore::create_format(&source,broker.clone(),vec![claim.clone()],true,PRODUCTION).unwrap();
        let mut expected=vec![store.snapshot().unwrap()];
        for (revision,change) in [checkpoint::tests::reserve as fn(&mut DomainState)->Result<()>,
            checkpoint::tests::issue,|s|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())},
            |s|{s.sequence()?;Ok(())}].into_iter().enumerate() {
            store.transaction(revision as u64,change).unwrap();expected.push(store.snapshot().unwrap());
        }
        let floor=store.floor().unwrap();let proof=store.legacy_history_proof(&floor).unwrap();
        drop(store.backup(&archive).unwrap());drop(store);
        for entry in fs::read_dir(&source).unwrap() {
            std::os::unix::fs::chown(entry.unwrap().path(),Some(uid),Some(gid)).unwrap();
        }
        std::os::unix::fs::chown(&source,Some(uid),Some(gid)).unwrap();
        fs::DirBuilder::new().mode(0o700).create(archive.join("original")).unwrap();
        let mut original=serde_json::Map::new();
        for entry in fs::read_dir(&source).unwrap() {
            let path=entry.unwrap().path();let name=path.file_name().unwrap().to_str().unwrap().to_owned();
            original.insert(name.clone(),file_record(&path));
            sealed(&archive.join("original").join(name),&fs::read(path).unwrap());
        }
        fs::write(archive.join("FORMAT"),FORMAT).unwrap();
        let archive_names=["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-journal"].into_iter()
            .filter(|name|archive.join(name).exists()).collect::<Vec<_>>();
        for name in &archive_names {
            fs::set_permissions(archive.join(name),fs::Permissions::from_mode(0o444)).unwrap();
        }
        let mut files=serde_json::Map::new();
        for name in &archive_names {files.insert((*name).into(),file_record(&archive.join(name)));}
        for name in original.keys() {files.insert(format!("original/{name}"),file_record(&archive.join("original").join(name)));}
        let original_floor=proof["old_independent_floor"].clone();
        let source_binding=json!({"path":source,"root":pin(&fs::metadata(&source).unwrap()),
            "files":original,"floor":original_floor});
        let root=fs::metadata(&archive).unwrap();
        let manifest=json!({"schema":ARCHIVE_MANIFEST,"transaction_id":"root-fixture-original",
            "owner":broker.value(),"source":source_binding,"history":proof,
            "root":{"path":archive,"dev":root.dev(),"ino":root.ino()},"files":files});
        let manifest_path=fixture.0.join("manifest.json");let manifest_raw=climax_contracts::canonical::canonical(&manifest).unwrap();
        sealed(&manifest_path,&manifest_raw);
        let root_manifest=ProtectedArchiveManifest::open(&manifest_path,&hash(&manifest_raw)).unwrap();
        let mut verified_m2=VerifiedArchive::open(root_manifest,&broker,&json!("root-fixture-original"),&source_binding,&original_floor).unwrap();
        assert_eq!(verified_m2.floor(),&floor);
        assert_eq!(verified_m2.proof(),&proof);
        assert_eq!(verified_m2.revision(floor.revision).unwrap(),expected[4]);
        assert_eq!(verified_m2.manifest_reference()["sha256"],hash(&manifest_raw));
        // Materialize a full logical import at the original revision. This is
        // test-only selection; production requires the stopped installer intent.
        let state=fixture.0.join("state");fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let selected=state.join("broker");
        let mut imported=checkpoint::create(&selected,expected[4].clone(),true).unwrap();
        imported.checkpoint().unwrap();let imported_floor=imported.floor().unwrap();drop(imported);
        assert_ne!(imported_floor.digest,floor.digest);
        let new_floor=json!({"revision":imported_floor.revision,"sequence":imported_floor.sequence,
            "claims":imported_floor.claims,"attempts":imported_floor.attempts,"digest":imported_floor.digest});
        for entry in fs::read_dir(&selected).unwrap() {
            let path=entry.unwrap().path();
            fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
            std::os::unix::fs::chown(&path,Some(uid),Some(gid)).unwrap();
        }
        std::os::unix::fs::chown(&selected,Some(uid),Some(gid)).unwrap();
        std::os::unix::fs::chown(&state,Some(uid),Some(gid)).unwrap();
        for path in [&parent,&fixture.0,&archive,&archive.join("original")] {
            fs::set_permissions(path,fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut selected_files=serde_json::Map::new();
        for name in ["FORMAT","writer.lock","broker.sqlite3"] {
            selected_files.insert(name.into(),migration_binding::identity(&fs::symlink_metadata(selected.join(name)).unwrap()));
        }
        let bridge=json!({"schema":BRIDGE,"transaction_id":"root-fixture-original","owner":broker.value(),
            "source":source_binding,"old_floor":original_floor,
            "archive_manifest":{"path":manifest_path,"sha256":hash(&manifest_raw)},
            "target":{"path":selected,"root":migration_binding::identity(&fs::metadata(&selected).unwrap()),
                "files":selected_files,"format":"climax.broker-store/2",
                "sqlite":{"application_id":1129073972,"user_version":3,"source_id":SOURCE_ID,
                    "schema_sha256":hash(checkpoint::SQL.as_bytes())},"floor":new_floor,"logical_head":proof["logical_head"]},
            "reader":{"release_sha256":"a".repeat(64),"broker_image_sha256":"b".repeat(64),
                "capabilities":[checkpoint::CAPABILITY,migration_binding::CAPABILITY]},"conversion":1,"phase":"M3"});
        let bridge_path=fixture.0.join("bridge.json");let bridge_raw=climax_contracts::canonical::canonical(&bridge).unwrap();
        sealed(&bridge_path,&bridge_raw);
        let bridge=ProtectedBridge::open(&bridge_path,&hash(&bridge_raw)).unwrap();
        let mut reader=AuthenticatedHistory::open(&bridge,&broker).unwrap();
        for (index,state) in expected.iter().enumerate() {assert_eq!(reader.revision(index as u64).unwrap(),*state);}
        assert_eq!(reader.retry_claim(4,&slot).unwrap(),claim);
        let original=expected[4].operations["operation-a"].clone();
        assert_eq!(reader.operation(4,&original.plan.value()["owner"]).unwrap(),original);
        assert!(original.cancel_requested && original.attempts[0].receipt.is_none() && original.settlement.is_none());
        assert!(reader.revision(5).is_err());
        assert_eq!(fs::read_dir(&archive).unwrap().count(),archive_names.len()+1,"reader creates no WAL or SHM");
        let reference=bridge.reference();
        let mut protected=new_floor.clone();protected["schema"]=json!("climax.broker-floor/2");
        protected["format"]=json!("climax.broker-store/2");protected["migration"]=reference.clone();
        let anchor=state.join("broker-floor.json");
        native_file(&anchor,&climax_contracts::canonical::canonical(&protected).unwrap(),uid,gid);
        let marker=selected.join(migration_binding::MARKER);
        native_file(&marker,&climax_contracts::canonical::canonical(&json!({"schema":migration_binding::SELECTION,"bridge":reference})).unwrap(),uid,gid);
        let scratch=state.join("scratch");fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
        std::os::unix::fs::chown(&scratch,Some(uid),Some(gid)).unwrap();
        let output=std::process::Command::new("/usr/bin/setpriv")
            .args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),"--clear-groups","--"])
            .arg(std::env::current_exe().unwrap())
            .args(["sqlite::archive_access::tests::native_migrated_owner_child","--exact","--ignored","--nocapture","--test-threads=1"])
            .env_clear().env("PATH","/usr/bin:/bin").env("LANG","C").env("TMPDIR",&scratch)
            .env("CLIMAX_MIGRATED_TEST_STATE",&state).current_dir(&state).output().unwrap();
        assert!(output.status.success(),"native child: {} {}",String::from_utf8_lossy(&output.stdout),String::from_utf8_lossy(&output.stderr));
        assert_eq!(reader.revision(4).unwrap(),expected[4],"new-format writes do not replace old history");
        // An identical byte copy with a different database inode is not the
        // authenticated archive, even though its self-declared digest matches.
        let db=archive.join("broker.sqlite3");let moved=fixture.0.join("retained-database");
        fs::rename(&db,&moved).unwrap();sealed(&db,&fs::read(&moved).unwrap());
        assert!(reader.revision(4).is_err());drop(reader);
        assert!(AuthenticatedHistory::open(&bridge,&broker).is_err());
        fs::remove_file(&db).unwrap();fs::rename(&moved,&db).unwrap();
        // Raw source bytes are a separate retained product. Missing original
        // evidence fails even though the logical SQLite archive still replays.
        fs::rename(archive.join("original/FORMAT"),fixture.0.join("retained-format")).unwrap();
        assert!(AuthenticatedHistory::open(&bridge,&broker).is_err());
        assert_eq!(floor.revision,4);
    }
    #[test]
    #[ignore = "child of the explicit disposable root-custody fixture only"]
    fn native_migrated_owner_child() {
        assert!(!rustix::process::geteuid().is_root());
        let state=PathBuf::from(std::env::var_os("CLIMAX_MIGRATED_TEST_STATE").expect("explicit fixture state"));
        assert_eq!(state.file_name().unwrap(),"state");
        let parent=state.parent().unwrap().parent().unwrap();
        assert_eq!(parent.parent(),Some(Path::new("/tmp")));
        assert!(parent.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
        assert_eq!(fs::metadata(parent).unwrap().uid(),0);
        let corpus:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        let broker=Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
        let claim=checkpoint::tests::profile_claim(0);
        let slot=claim.value()["slot_digest"].as_str().unwrap();
        let anchor=state.join("broker-floor.json");let marker=state.join("broker/MIGRATION");
        let protected=climax_ipc::production::load(&anchor).unwrap();let reference=protected["migration"].clone();
        let mut new=crate::production::Durable::open(&state,&broker,false).unwrap();
        assert_eq!(new.snapshot().unwrap().revision(),4);
        assert_eq!(new.snapshot().unwrap().claims[slot],claim);
        let original=new.snapshot().unwrap().operations["operation-a"].clone();
        assert!(original.cancel_requested && original.attempts.len()==1 && original.attempts[0].receipt.is_none()
            && original.attempts[0].consumption.is_some() && original.settlement.is_none());
        new.transaction(4,|s|{s.sequence()?;Ok(())}).unwrap();drop(new);
        let after=climax_ipc::production::load(&anchor).unwrap();
        assert_eq!(after["migration"],reference);assert_eq!(after["revision"],5);
        let new=crate::production::Durable::open(&state,&broker,false).unwrap();
        assert_eq!(new.snapshot().unwrap().claims[slot],claim);
        assert_eq!(new.snapshot().unwrap().operations["operation-a"],original);drop(new);
        let saved_marker=state.join("retained-marker");fs::rename(&marker,&saved_marker).unwrap();
        assert!(crate::production::Durable::open(&state,&broker,false).is_err());
        fs::rename(&saved_marker,&marker).unwrap();
        let mut stripped=after.clone();stripped.as_object_mut().unwrap().remove("migration");
        climax_ipc::production::save(&anchor,&stripped,false).unwrap();
        assert!(crate::production::Durable::open(&state,&broker,false).is_err());
        climax_ipc::production::save(&anchor,&after,false).unwrap();
        fs::write(state.join(climax_ipc::migration::GUARD),b"{").unwrap();
        assert!(crate::production::Durable::open(&state,&broker,false).is_err());
        fs::remove_file(state.join(climax_ipc::migration::GUARD)).unwrap();
        drop(crate::production::Durable::open(&state,&broker,false).unwrap());
    }

}
