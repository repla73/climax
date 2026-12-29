//! Root-custody administrative journal and protected current-state checkpoints.
use super::{State, retention};
use crate::{
    Result, need,
    protected::{authentic, mac},
};
use climax_contracts::canonical::{canonical, committed, hex, raw_digest};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
pub(super) const SQL: &str = "PRAGMA application_id=1129138490; PRAGMA user_version=1; CREATE TABLE identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),bytes BLOB NOT NULL); CREATE TABLE journal(sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,payload BLOB NOT NULL,tag BLOB NOT NULL); CREATE TABLE high_water(singleton INTEGER PRIMARY KEY CHECK(singleton=1),sequence INTEGER NOT NULL,digest TEXT NOT NULL);";
pub const MAX_EVENTS: u64 = 65_536;
const MAX_SEQUENCE: u64 = 2_251_799_813_685_247;
pub const MAX_STORE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_WAL_BYTES:u64=32+(MAX_STORE_BYTES/4096)*(4096+24);
pub(super) const MAX_EVENT_BYTES: usize = 4 * 1024 * 1024;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Floor {
    pub sequence: u64,
    pub digest: String,
}
pub(super) struct PreparedAppend {
    pub event:Value,pub before:Floor,pub after:Floor,pub raw:Vec<u8>,tag:[u8;32],
}
pub(crate) struct Store {
    db: Connection,
    _lease: File,
    root: PathBuf,
    identity: Value,
    key: [u8; 32],
    pub floor: Floor,
    pub events: retention::Journal,
    checkpoint_sequence: u64,
    poisoned: bool,
}
fn pin(path: &Path, dir: bool) -> Result<Value> {
    let m = fs::symlink_metadata(path)?;
    need(
        !m.file_type().is_symlink()
            && (if dir {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1 && m.len() <=
                    if path.file_name().is_some_and(|n|n=="helper.sqlite3-wal") {MAX_WAL_BYTES}else{MAX_STORE_BYTES}
            })
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0,
        "admin_store_custody",
    )?;
    Ok(json!({"dev":m.dev(),"ino":m.ino()}))
}
fn root_check(p: &Path) -> Result<()> {
    need(p.is_absolute() && fs::canonicalize(p)? == p, "admin_store_custody")?;
    // Test builds exercise storage under an owned temporary directory only.
    // Production requires effective root and protected root-owned ancestors.
    if !cfg!(test) {
        need(rustix::process::geteuid().is_root(), "admin_store_root_required")?;
        for ancestor in p.ancestors() {
            let m = fs::symlink_metadata(ancestor)?;
            need(m.is_dir() && !m.file_type().is_symlink()
                && m.uid() == 0 && m.mode() & 0o022 == 0, "admin_store_custody")?;
        }
    }
    pin(p, true)?;
    Ok(())
}

pub(super) fn identity(root: &Path, install: &Value) -> Result<Value> {
    Ok(
        json!({"schema":"climax.admin-store/1","installation":install,"root":pin(root,true)?,"db":pin(&root.join("helper.sqlite3"),false)?,"lock":pin(&root.join("writer.lock"),false)?,"sql":raw_digest(SQL.as_bytes())}),
    )
}
fn connection_limited(root:&Path,maximum:Option<u64>,fresh:bool)->Result<Connection> {
    for e in fs::read_dir(root)? {
        let e = e?;
        need(
            [
                "helper.sqlite3",
                "helper.sqlite3-wal",
                "helper.sqlite3-shm",
                "writer.lock",
            ]
            .iter()
            .any(|n| e.file_name() == *n),
            "quarantined_files",
        )?;
        pin(&e.path(), false)?;
    }
    need(rusqlite::version() == "3.53.4", "unqualified_sqlite")?;
    let db = Connection::open_with_flags(
        root.join("helper.sqlite3"),
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let selected: Value =
        serde_json::from_slice(include_bytes!("../../../../tools/climax/sqlite.json"))?;
    need(
        db.query_row("SELECT sqlite_source_id()", [], |r| r.get::<_, String>(0))?
            == selected["source_id"],
        "unqualified_sqlite",
    )?;
    if fresh { db.pragma_update(None, "auto_vacuum", "INCREMENTAL")?; }
    db.pragma_update(None,"max_page_count",65536)?;
    crate::capacity::limit_database(&db,maximum)?;
    db.busy_timeout(Duration::from_millis(100))?;
    db.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA wal_autocheckpoint=0; PRAGMA journal_size_limit=1048576; PRAGMA cache_spill=OFF; PRAGMA mmap_size=0; PRAGMA secure_delete=ON;")?;
    need(
        db.query_row("PRAGMA synchronous", [], |r| r.get::<_, u32>(0))? == 2
            && db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))? == "wal"
            && db.query_row("PRAGMA page_size",[],|r|r.get::<_,u32>(0))?==4096
            && db.query_row("PRAGMA cache_spill",[],|r|r.get::<_,u32>(0))?==0
            && db.query_row("PRAGMA wal_autocheckpoint",[],|r|r.get::<_,u32>(0))?==0,
        "unqualified_sqlite",
    )?;
    Ok(db)
}
fn lease(root: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join("writer.lock"))?;
    f.try_lock().map_err(|_| "writer_busy")?;
    Ok(f)
}
pub(super) fn schema(db: &Connection) -> Result<Value> {
    let mut q =
        db.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name")?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!(rows))
}
fn tag(key: &[u8; 32], seq: u64, prev: &str, payload: &[u8]) -> [u8; 32] {
    let mut raw = seq.to_be_bytes().to_vec();
    raw.extend(prev.as_bytes());
    raw.extend(payload);
    mac(key, b"climax.admin.helper-journal/1\0", &raw)
}
impl Store {
    /// Stopped-installer observation. Only an already checkpointed original
    /// can use immutable SQLite; a WAL or pending floor must be recovered by
    /// its existing owner first. This path has no writer connection or grant.
    pub(super) fn inspect_completion(root:&Path,installation:&super::Installation,
        key:&[u8;32],minimum:&Floor)->Result<CompletionInspection> {
        root_check(root)?;let lock=lease(root)?;
        let before=completion_pins(root)?;
        let mut uri=String::from("file:");
        for b in root.join("helper.sqlite3").to_str().ok_or("admin_store_custody")?.bytes() {
            if b.is_ascii_alphanumeric() || b"/._-".contains(&b) {uri.push(b as char);}
            else {uri.push_str(&format!("%{b:02X}"));}
        }
        uri.push_str("?immutable=1");
        let db=Connection::open_with_flags(uri,OpenFlags::SQLITE_OPEN_READ_ONLY
            |OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_URI)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
        let qualified:Value=serde_json::from_slice(include_bytes!("../../../../tools/climax/sqlite.json"))?;
        need(rusqlite::version()=="3.53.4" && db.query_row("SELECT sqlite_source_id()",[],
            |r|r.get::<_,String>(0))?==qualified["source_id"],"unqualified_sqlite")?;
        let (_,floor,state,events,_)=Self::replay(&db,root,&installation.fingerprint(),key,minimum)?;
        need(&floor==minimum,"admin_completion_floor_pending")?;
        let mut originals=std::collections::BTreeMap::new();
        for (_,event) in &events {
            let event = event.as_ref();
            let pair=match event["kind"].as_str() {
                Some("reserve"|"prestart_fence")=>Some((super::rec_hex(event,"plan_hex","plan")?,
                    super::rec_hex(event,"t0_hex","t0")?)),
                Some("consume"|"fence")=>{
                    let auth=super::rec_hex(event,"authorization_hex","helper-authorization")?;
                    Some((super::rec_hex(auth.value(),"plan_hex","plan")?,super::rec_hex(event,"t0_hex","t0")?))
                },
                _=>None,
            };
            if let Some((plan,t0))=pair {
                let original=super::capacity::original(&plan,&t0);
                let locator=canonical(&json!([original["host"],original["broker"],original["operation_id"]]))?;
                if let Some(old)=originals.insert(locator,original.clone()) {
                    need(old==original,"capacity_original_owner_changed")?;
                }
            }
        }
        drop(db);
        let report=json!({"schema":"climax.admin-completion-inspection/1","owner":installation.value()["helper"],
            "floor":floor.value(),"used":{"events":state.event_count,"attempts":state.row_count(),"exchanges":0},
            "originals":originals.into_values().collect::<Vec<_>>()});
        let out=CompletionInspection{root:root.into(),_lease:lock,before,report};out.check()?;Ok(out)
    }
    pub(super) fn limit_database(&self,maximum:Option<u64>)->Result<()> {
        crate::capacity::limit_database(&self.db,maximum)
    }
    pub fn create(root: &Path, install: &Value, key: [u8; 32]) -> Result<Self> {
        let parent = root.parent().ok_or("admin_store_custody")?;
        root_check(parent)?;
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(root)?;
        for n in ["helper.sqlite3", "writer.lock"] {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join(n))?
                .sync_all()?;
        }
        let lock = lease(root)?;
        let db = connection_limited(root,None,true)?;
        let id = identity(root, install)?;
        let bytes = canonical(&id)?;
        db.execute_batch("BEGIN IMMEDIATE")?;
        db.execute_batch(SQL)?;
        db.execute("INSERT INTO identity VALUES(1,?1)", [&bytes])?;
        let initial = hex(&mac(
            &key,
            b"climax.admin.helper-identity/1\0",
            &bytes,
        ));
        db.execute("INSERT INTO high_water VALUES(1,0,?1)", [&initial])?;
        db.execute_batch("COMMIT")?;
        File::open(root)?.sync_all()?;
        File::open(parent)?.sync_all()?;
        let floor = Floor {
            sequence: 0,
            digest: hex(&mac(
                &key,
                b"climax.admin.helper-identity/1\0",
                &bytes,
            )),
        };
        Ok(Self {
            db,
            _lease: lock,
            root: root.into(),
            identity: id,
            key,
            floor,
            events: vec![],
            checkpoint_sequence: 0,
            poisoned: false,
        })
    }
    pub fn open(root: &Path, install: &Value, key: [u8; 32], minimum: &Floor) -> Result<(Self,State)> {
        root_check(root)?;
        let lock=lease(root)?;
        let db=connection_limited(root,None,false)?;
        let (identity,floor,state,events,checkpoint_sequence)=Self::replay(&db,root,install,&key,minimum)?;
        Ok((Self{db,_lease:lock,root:root.into(),identity,key,floor,events,checkpoint_sequence,poisoned:false},state))
    }
    pub(super) fn open_reserved(root:&Path,install:&Value,key:[u8;32],minimum:&Floor,
        check:impl Fn()->Result<()>,maximum:Option<u64>)->Result<(Self,State)> {
        root_check(root)?;check()?;
        let source=climax_ipc::production::ReadSnapshot::open_reserved("admin")?;
        need(source.source_path()==root,"capacity_snapshot_source")?;
        let scratch=Connection::open_with_flags(source.database(),
            OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        scratch.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
        Self::replay(&scratch,root,install,&key,minimum)?;
        drop(scratch);source.check()?;
        let lock=source.into_writer()?;check()?;
        let db=connection_limited(root,maximum,false)?;
        let (identity,floor,state,events,checkpoint_sequence)=Self::replay(&db,root,install,&key,minimum)?;
        Ok((Self{db,_lease:lock,root:root.into(),identity,key,floor,events,checkpoint_sequence,poisoned:false},state))
    }
    fn replay(db:&Connection,root:&Path,install:&Value,key:&[u8;32],minimum:&Floor)
        ->Result<(Value,Floor,State,retention::Journal,u64)> {
        let reference = Connection::open_in_memory()?;
        reference.execute_batch(SQL)?;
        need(
            schema(&db)? == schema(&reference)?
                && db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? == 1129138490
                && db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 1
                && db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok",
            "quarantined_schema",
        )?;
        let id = identity(root, install)?;
        let bytes = canonical(&id)?;
        need(
            db.query_row("SELECT count(*) FROM identity", [], |r| r.get::<_, u32>(0))? == 1,
            "quarantined_identity",
        )?;
        let saved: Vec<u8> =
            db.query_row("SELECT bytes FROM identity WHERE singleton=1", [], |r| {
                r.get(0)
            })?;
        need(saved == bytes, "quarantined_identity")?;
        let mut floor = Floor {
            sequence: 0,
            digest: hex(&mac(
                &key,
                b"climax.admin.helper-identity/1\0",
                &bytes,
            )),
        };
        let start: Option<i64> = db.query_row(
            "SELECT max(sequence) FROM journal WHERE sequence<=?1 AND substr(payload,1,?2)=?3",
            params![i64::try_from(minimum.sequence)?,retention::PREFIX.len() as i64,retention::PREFIX],
            |row| row.get(0))?;
        let mut seen = start.is_none() && minimum == &floor;
        let mut state = State::default();
        let mut events = retention::Journal::new();
        let mut checkpoint_sequence = 0;
        let malformed:i64=db.query_row(
            "SELECT count(*) FROM journal WHERE length(payload)>?1 OR length(tag)!=32 OR length(previous)!=64",
            [retention::MAX_IMAGE as i64], |row|row.get(0))?;
        need(malformed==0,"bounds_exceeded")?;
        let mut query=db.prepare("SELECT sequence,previous,payload,tag FROM journal WHERE sequence>=?1 ORDER BY sequence")?;
        let mut rows=query.query([start.unwrap_or(0)])?;
        let mut visited = 0;
        while let Some(row) = rows.next()? {
            visited += 1;
            need(visited <= MAX_EVENTS+2, "bounds_exceeded")?;
            let sequence = u64::try_from(row.get::<_, i64>(0)?)?;
            let previous: String = row.get(1)?;
            let raw: Vec<u8> = row.get(2)?;
            let saved_tag: Vec<u8> = row.get(3)?;
            let anchor = visited==1 && start==Some(sequence as i64);
            need(sequence<=MAX_SEQUENCE
                && (anchor || (sequence==floor.sequence+1 && previous==floor.digest))
                && authentic(&saved_tag,&tag(key,sequence,&previous,&raw)), "quarantined_history")?;
            if raw.starts_with(retention::PREFIX) {
                (state,events)=retention::restore(&raw,sequence,(!anchor).then_some((&state,&events)))?;
                checkpoint_sequence=sequence;
            } else {
                need(raw.len()<=MAX_EVENT_BYTES,"bounds_exceeded")?;
                let event=committed(&raw)?;
                state.apply(&event,sequence)?;
                events.push((sequence,Arc::new(event)));
            }
            floor=Floor{sequence,digest:hex(&saved_tag)};
            seen |= minimum==&floor;
        }
        let high: (i64, String) = db.query_row(
            "SELECT sequence,digest FROM high_water WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        need(
            db.query_row("SELECT count(*) FROM high_water", [], |r| {
                r.get::<_, u32>(0)
            })? == 1
                && high == (floor.sequence as i64, floor.digest.clone())
                && seen,
            "quarantined_stale_history",
        )?;
        Ok((id,floor,state,events,checkpoint_sequence))
    }
    #[cfg(test)]
    pub(super) fn reject_test_writes(&self) {
        self.db.execute_batch("PRAGMA query_only=ON").expect("owned SQLite failure fixture");
    }
    pub(super) fn is_poisoned(&self) -> bool { self.poisoned }
    pub fn root(&self) -> &Path { &self.root }
    pub fn contains_floor(&self, floor: &Floor) -> Result<bool> {
        if floor.sequence == 0 {
            return Ok(floor.digest == hex(&mac(&self.key,
                b"climax.admin.helper-identity/1\0", &canonical(&self.identity)?)));
        }
        if floor.sequence > self.floor.sequence { return Ok(false); }
        use rusqlite::OptionalExtension;
        let tag: Option<Vec<u8>> = self.db.query_row("SELECT tag FROM journal WHERE sequence=?1",
            [i64::try_from(floor.sequence)?], |r| r.get(0)).optional()?;
        Ok(tag.is_some_and(|tag| floor.digest == hex(&tag)))
    }
    pub(super) fn checkpoint(&mut self)->Result<()> {
        need(!self.poisoned,"quarantined_or_full")?;self.poisoned=true;
        self.checkpoint_unchecked()?;self.poisoned=false;Ok(())
    }
    fn checkpoint_unchecked(&self)->Result<()> {
        root_check(&self.root)?;
        need(identity(&self.root,&self.identity["installation"])?==self.identity,"quarantined_identity")?;
        let counts:(i64,i64,i64)=self.db.query_row("PRAGMA wal_checkpoint(TRUNCATE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        need(counts.0==0 && counts.1==counts.2,"admin_checkpoint_busy")?;
        pin(&self.root.join("helper.sqlite3"),false)?;
        let wal=self.root.join("helper.sqlite3-wal");pin(&wal,false)?;
        need(fs::metadata(wal)?.len()==0,"admin_checkpoint_incomplete")
    }
    pub(super) fn prepare(&self,event:Value)->Result<PreparedAppend> {
        let raw = canonical(&event)?;
        need(raw.len() <= MAX_EVENT_BYTES, "bounds_exceeded")?;
        self.prepare_write(event,raw)
    }
    pub(super) fn prepare_image(&self,raw:Vec<u8>)->Result<PreparedAppend> {
        need(raw.starts_with(retention::PREFIX) && raw.len()<=retention::MAX_IMAGE,"bounds_exceeded")?;
        self.prepare_write(json!({"kind":"retention_checkpoint","image_sha256":raw_digest(&raw)}),raw)
    }
    fn prepare_write(&self,event:Value,raw:Vec<u8>)->Result<PreparedAppend> {
        root_check(&self.root)?;
        need(!self.poisoned && self.floor.sequence<MAX_SEQUENCE,"quarantined_or_full")?;
        need(identity(&self.root,&self.identity["installation"])?==self.identity,"quarantined_identity")?;
        let seq=self.floor.sequence+1;
        let tag=tag(&self.key,seq,&self.floor.digest,&raw);
        Ok(PreparedAppend{event,before:self.floor.clone(),after:Floor{sequence:seq,digest:hex(&tag)},raw,tag})
    }
    pub(super) fn acknowledge_checkpoint(&mut self) -> Result<()> {
        if self.checkpoint_sequence==0 {return Ok(());}
        self.checkpoint_unchecked()?;
        self.db.execute("DELETE FROM journal WHERE sequence<?1", [self.checkpoint_sequence as i64])?;
        let mut statement=self.db.prepare("PRAGMA incremental_vacuum(256)")?;
        let mut rows=statement.query([])?;
        while rows.next()?.is_some() {}
        drop(rows);
        drop(statement);
        self.checkpoint_unchecked()
    }
    pub(super) fn reclaim_checkpoint(&mut self,events:retention::Journal) -> Result<()> {
        self.acknowledge_checkpoint()?;
        self.events=events;
        Ok(())
    }
    pub(super) fn append_prepared(&mut self,pending:PreparedAppend)->Result<()> {
        need(!self.poisoned && self.floor==pending.before,"admin_pending_transition")?;
        root_check(&self.root)?;
        need(identity(&self.root,&self.identity["installation"])?==self.identity,"quarantined_identity")?;
        let PreparedAppend{event,raw,tag,after,..}=pending;let seq=after.sequence;
        // Any error after entering the durable transaction poisons this instance.
        self.poisoned = true;
        self.checkpoint_unchecked()?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO journal VALUES(?1,?2,?3,?4)",
            params![seq as i64, self.floor.digest, raw, tag.as_slice()],
        )?;
        need(tx.execute("UPDATE high_water SET sequence=?1,digest=?2 WHERE singleton=1 AND sequence=?3 AND digest=?4",params![seq as i64,hex(&tag),self.floor.sequence as i64,self.floor.digest])?==1,"quarantined_history")?;
        tx.commit()?;
        self.floor = after;
        if event["kind"]=="retention_checkpoint" {
            self.checkpoint_sequence=seq;
        } else {
            self.events.push((seq,Arc::new(event)));
        }
        self.poisoned = false;
        Ok(())
    }
}

pub(super) struct CompletionInspection {root:PathBuf,_lease:File,before:Value,pub report:Value}
fn completion_pins(root:&Path)->Result<Value> {
    root_check(root)?;let mut files=serde_json::Map::new();
    for entry in fs::read_dir(root)? {
        let entry=entry?;let name=entry.file_name();let name=name.to_str().ok_or("admin_store_custody")?;
        need(["helper.sqlite3","helper.sqlite3-wal","helper.sqlite3-shm","writer.lock"].contains(&name),"quarantined_files")?;
        pin(&entry.path(),false)?;let m=fs::symlink_metadata(entry.path())?;
        if name=="helper.sqlite3-wal" {need(m.len()==0,"admin_completion_checkpoint_required")?;}
        files.insert(name.to_owned(),json!([m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),
            m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()]));
    }
    need(files.contains_key("helper.sqlite3") && files.contains_key("writer.lock"),"admin_store_custody")?;
    Ok(json!({"root":pin(root,true)?,"files":files}))
}
impl CompletionInspection {
    pub fn check(&self)->Result<()> {
        need(completion_pins(&self.root)?==self.before,"admin_completion_source_changed")?;
        let held=self._lease.metadata()?;
        need(json!([held.dev(),held.ino(),held.uid(),held.gid(),held.mode(),held.nlink(),held.len(),
            held.mtime(),held.mtime_nsec(),held.ctime(),held.ctime_nsec()])==self.before["files"]["writer.lock"],
            "admin_completion_lease_changed")
    }
}


impl Floor {
    pub fn decode(value: &Value) -> Result<Self> {
        super::keys(value, &["sequence", "digest"])?;
        let sequence = value["sequence"].as_u64().ok_or("admin_floor")?;
        climax_contracts::schema::validate(&value["digest"], "digest")?;
        Ok(Self { sequence, digest: value["digest"].as_str().ok_or("admin_floor")?.into() })
    }
    pub fn value(&self) -> Value { json!({"sequence":self.sequence,"digest":self.digest}) }
}
impl Drop for Store {
    fn drop(&mut self) { self.key.fill(0); }
}
