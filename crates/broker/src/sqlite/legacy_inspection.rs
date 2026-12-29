//! Complete immutable /1 inspection while retaining the ORIGINAL writer lease.
//! No snapshot allocation, journal-mode change, checkpoint, floor repair or
//! creation-on-open. A nonempty WAL requires the ordinary reserved owner first.
use super::*;
use climax_ipc::{Result as NativeResult,need,err};
use serde_json::{Value,json};

fn stamp(m:&fs::Metadata)->Value {
    json!([m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),
        m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()])
}
fn inventory(path:&Path,maximum:u64)->NativeResult<Value> {
    climax_ipc::private_root(path)?;binding(path)?;
    let root=fs::symlink_metadata(path).map_err(err)?;
    let mut files=serde_json::Map::new();let mut total=0u64;
    for entry in fs::read_dir(path).map_err(err)? {
        let entry=entry.map_err(err)?;let name=entry.file_name();let name=name.to_str().ok_or("legacy_inspection_custody")?;
        need(["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm",
            "offline-lease.json","offline-lease.pending"].contains(&name),"legacy_inspection_files")?;
        let m=fs::symlink_metadata(entry.path()).map_err(err)?;
        need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1 && m.uid()==root.uid()
            && m.mode()&0o022==0,"legacy_inspection_custody")?;
        if name=="broker.sqlite3-wal" {need(m.len()==0,"legacy_checkpoint_required")?;}
        total=total.checked_add(m.len()).ok_or("bounds_exceeded")?;
        need(total<=maximum,"legacy_inspection_bound")?;files.insert(name.to_owned(),stamp(&m));
    }
    need(["FORMAT","writer.lock","broker.sqlite3"].iter().all(|name|files.contains_key(*name)),"legacy_inspection_files")?;
    need(marker_bytes(path)?==PRODUCTION,"legacy_format_required")?;
    Ok(json!({"root":stamp(&root),"files":files,"bytes":total}))
}
pub(crate) struct LegacyInspection {path:PathBuf,maximum:u64,lease:File,inventory:Value,pub report:Value}
impl LegacyInspection {
    pub fn check(&self)->NativeResult<()> {
        need(inventory(&self.path,self.maximum)?==self.inventory
            && stamp(&self.lease.metadata().map_err(err)?)==self.inventory["files"]["writer.lock"],
            "legacy_inspection_changed")
    }
}
impl SqliteStore {
    pub(crate) fn inspect_legacy_stopped(path:&Path,broker:&Record,floor:&RecoveryFloor,maximum:u64)
        ->NativeResult<LegacyInspection> {
        need(maximum>0 && maximum<=climax_ipc::completion_capacity::SQLITE_MAX_DATABASE_BYTES,
            "legacy_inspection_bound")?;
        let lease=File::from(rustix::fs::open(&path.join("writer.lock"),
            rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::NONBLOCK
                |rustix::fs::OFlags::CLOEXEC,rustix::fs::Mode::empty()).map_err(err)?);
        lease.try_lock().map_err(|_|"legacy_writer_busy")?;
        let before=inventory(path,maximum)?;
        need(stamp(&lease.metadata().map_err(err)?)==before["files"]["writer.lock"],"legacy_writer_changed")?;
        let mut uri=String::from("file:");
        for b in path.join("broker.sqlite3").to_str().ok_or("legacy_inspection_custody")?.bytes() {
            if b.is_ascii_alphanumeric() || b"/._-".contains(&b) {uri.push(b as char);}
            else {uri.push_str(&format!("%{b:02X}"));}
        }
        uri.push_str("?immutable=1");
        let mut conn=Connection::open_with_flags(uri,OpenFlags::SQLITE_OPEN_READ_ONLY
            |OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_URI|OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(err)?;
        need(rusqlite::version()=="3.53.4" && conn.query_row("SELECT sqlite_source_id()",[],
            |r|r.get::<_,String>(0)).map_err(err)?==SOURCE_ID,"unqualified_sqlite")?;
        conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA mmap_size=0;").map_err(err)?;
        check_identity(&conn,path,"active")?;
        let proof=history_archive::prove(&mut conn,broker,floor)?;drop(conn);
        let report=json!({"schema":"climax.legacy-readonly-inspection/1","owner":broker.value(),
            "floor":proof["old_independent_floor"],"history":proof,"wal_bytes":0,"source":before});
        let out=LegacyInspection{path:path.into(),maximum,lease,inventory:before,report};out.check()?;Ok(out)
    }
}
