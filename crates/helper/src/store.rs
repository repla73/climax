//! Task-owned, single-writer SQLite journal. One exact installation/attempt per
//! store; authenticated history, pinned inodes, explicit restart floor, no delete.
use crate::{
    FixtureInstallation, Result, need,
    protected::{authentic, mac},
};
use climax_contracts::canonical::{canonical, committed, hex, raw_digest};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
const SQL: &str = "PRAGMA application_id=1129138489; PRAGMA user_version=1; CREATE TABLE identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),bytes BLOB NOT NULL); CREATE TABLE journal(sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,payload BLOB NOT NULL,tag BLOB NOT NULL); CREATE TABLE high_water(singleton INTEGER PRIMARY KEY CHECK(singleton=1),sequence INTEGER NOT NULL,digest TEXT NOT NULL);";
pub const MAX_EVENTS: u64 = 16;
pub const MAX_STORE_BYTES: u64 = 16 * 1024 * 1024;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Floor {
    pub sequence: u64,
    pub digest: String,
}
pub(crate) struct Store {
    db: Connection,
    _lease: File,
    root: PathBuf,
    identity: Value,
    key: [u8; 32],
    pub floor: Floor,
    pub events: Vec<Value>,
    poisoned: bool,
}
fn pin(path: &Path, dir: bool) -> Result<Value> {
    let m = fs::symlink_metadata(path)?;
    need(
        !m.file_type().is_symlink()
            && (if dir {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1 && m.len() <= MAX_STORE_BYTES
            })
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0,
        "unsafe_fixture_path",
    )?;
    Ok(json!({"dev":m.dev(),"ino":m.ino()}))
}
fn root_check(p: &Path) -> Result<()> {
    need(
        !rustix::process::geteuid().is_root()
            && rustix::process::getuid() == rustix::process::geteuid()
            && rustix::process::getgid() == rustix::process::getegid(),
        "nonprivileged_only",
    )?;
    need(
        p.is_absolute() && fs::canonicalize(p)? == p,
        "unsafe_fixture_path",
    )?;
    pin(p, true)?;
    Ok(())
}
fn identity(root: &Path, install: &Value) -> Result<Value> {
    Ok(
        json!({"schema":"climax.m09-store/1","installation":install,"root":pin(root,true)?,"db":pin(&root.join("helper.sqlite3"),false)?,"lock":pin(&root.join("writer.lock"),false)?,"sql":raw_digest(SQL.as_bytes())}),
    )
}
fn connection(root: &Path) -> Result<Connection> {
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
        serde_json::from_slice(include_bytes!("../../../tools/climax/sqlite.json"))?;
    need(
        db.query_row("SELECT sqlite_source_id()", [], |r| r.get::<_, String>(0))?
            == selected["source_id"],
        "unqualified_sqlite",
    )?;
    db.busy_timeout(Duration::from_millis(100))?;
    db.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA max_page_count=4096; PRAGMA wal_autocheckpoint=32; PRAGMA journal_size_limit=1048576;")?;
    need(
        db.query_row("PRAGMA synchronous", [], |r| r.get::<_, u32>(0))? == 2
            && db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))? == "wal",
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
fn schema(db: &Connection) -> Result<Value> {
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
    mac(key, b"Climax/M09/helper-journal/1\0", &raw)
}
impl Store {
    pub fn create(root: &Path, i: &FixtureInstallation) -> Result<Self> {
        let parent = root.parent().ok_or("unsafe_fixture_path")?;
        root_check(parent)?;
        fs::DirBuilder::new().create(root)?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        for n in ["helper.sqlite3", "writer.lock"] {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join(n))?
                .sync_all()?;
        }
        let lock = lease(root)?;
        let db = connection(root)?;
        let id = identity(root, &i.fingerprint()?)?;
        let bytes = canonical(&id)?;
        db.execute_batch("BEGIN IMMEDIATE")?;
        db.execute_batch(SQL)?;
        db.execute("INSERT INTO identity VALUES(1,?1)", [&bytes])?;
        let initial = hex(&mac(
            &i.helper_key,
            b"Climax/M09/helper-identity/1\0",
            &bytes,
        ));
        db.execute("INSERT INTO high_water VALUES(1,0,?1)", [&initial])?;
        db.execute_batch("COMMIT")?;
        File::open(root)?.sync_all()?;
        File::open(parent)?.sync_all()?;
        let floor = Floor {
            sequence: 0,
            digest: hex(&mac(
                &i.helper_key,
                b"Climax/M09/helper-identity/1\0",
                &bytes,
            )),
        };
        Ok(Self {
            db,
            _lease: lock,
            root: root.into(),
            identity: id,
            key: i.helper_key,
            floor,
            events: vec![],
            poisoned: false,
        })
    }
    pub fn open(root: &Path, i: &FixtureInstallation, minimum: &Floor) -> Result<Self> {
        root_check(root)?;
        let lock = lease(root)?;
        let db = connection(root)?;
        let reference = Connection::open_in_memory()?;
        reference.execute_batch(SQL)?;
        need(
            schema(&db)? == schema(&reference)?
                && db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? == 1129138489
                && db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 1
                && db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok",
            "quarantined_schema",
        )?;
        let id = identity(root, &i.fingerprint()?)?;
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
                &i.helper_key,
                b"Climax/M09/helper-identity/1\0",
                &bytes,
            )),
        };
        let mut seen = minimum == &floor;
        let mut events = vec![];
        need(db.query_row("SELECT count(*) FROM journal",[],|r|r.get::<_,u32>(0))?<=MAX_EVENTS as u32 && db.query_row("SELECT count(*) FROM journal WHERE length(payload)>1048576 OR length(tag)!=32 OR length(previous)!=64",[],|r|r.get::<_,u32>(0))?==0,"bounds_exceeded")?;
        {
            let mut q =
                db.prepare("SELECT sequence,previous,payload,tag FROM journal ORDER BY sequence")?;
            let mut rows = q.query([])?;
            while let Some(r) = rows.next()? {
                let seq = u64::try_from(r.get::<_, i64>(0)?)?;
                let prev: String = r.get(1)?;
                let raw: Vec<u8> = r.get(2)?;
                let saved_tag: Vec<u8> = r.get(3)?;
                need(
                    seq == floor.sequence + 1
                        && prev == floor.digest
                        && authentic(&saved_tag, &tag(&i.helper_key, seq, &prev, &raw)),
                    "quarantined_history",
                )?;
                events.push(committed(&raw)?);
                floor = Floor {
                    sequence: seq,
                    digest: hex(&saved_tag),
                };
                seen |= minimum == &floor;
            }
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
        Ok(Self {
            db,
            _lease: lock,
            root: root.into(),
            identity: id,
            key: i.helper_key,
            floor,
            events,
            poisoned: false,
        })
    }
    pub fn append(&mut self, event: Value) -> Result<()> {
        need(
            !self.poisoned && self.floor.sequence < MAX_EVENTS,
            "quarantined_or_full",
        )?;
        need(
            identity(&self.root, &self.identity["installation"])? == self.identity,
            "quarantined_identity",
        )?;
        let raw = canonical(&event)?;
        need(raw.len() <= 1_048_576, "bounds_exceeded")?;
        let seq = self.floor.sequence + 1;
        let tag = tag(&self.key, seq, &self.floor.digest, &raw);
        // Any error after entering the durable transaction poisons this instance.
        self.poisoned = true;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO journal VALUES(?1,?2,?3,?4)",
            params![seq as i64, self.floor.digest, raw, tag.as_slice()],
        )?;
        need(tx.execute("UPDATE high_water SET sequence=?1,digest=?2 WHERE singleton=1 AND sequence=?3 AND digest=?4",params![seq as i64,hex(&tag),self.floor.sequence as i64,self.floor.digest])?==1,"quarantined_history")?;
        tx.commit()?;
        self.floor = Floor {
            sequence: seq,
            digest: hex(&tag),
        };
        self.events.push(event);
        self.poisoned = false;
        Ok(())
    }
}
