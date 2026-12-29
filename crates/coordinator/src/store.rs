//! Coordinator-only synthetic SQLite domain. No arbitrary DB filename or host-store API.
pub(crate) mod control;
use crate::Snapshot;
use climax_contracts::canonical::{canonical, committed};
use climax_host_channel::{Identity, Result, Signed, SigningKey, encode, hash, require};
use rusqlite::{Connection, OpenFlags, params};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
const MARKER: &[u8] = b"climax.m12.coordinator.synthetic/2\n";
const SQL: &str = "CREATE TABLE identity(binding TEXT NOT NULL, owner TEXT NOT NULL) STRICT; CREATE TABLE history(revision INTEGER PRIMARY KEY, previous TEXT NOT NULL, digest TEXT NOT NULL, image BLOB NOT NULL, signature BLOB NOT NULL) STRICT;";
const HISTORY_AUTH: &str = "climax.m12.coordinator-history-auth/1";
const APPLICATION: i64 = 0x434d3132;
const SOURCE: &str =
    "2026-07-24 19:02:57 bf7c7f30031888f4e796e429ab3978879485813aaca6f641c7b33e4e09459bcc";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Floor {
    pub revision: u64,
    pub digest: String,
}
pub struct Store {
    conn: Connection,
    _lease: File,
    _path: PathBuf,
    pub(crate) state: Snapshot,
    floor: Floor,
    public_key: Vec<u8>,
    poisoned: bool,
}
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| "quarantined")
}
fn sql<T>(r: rusqlite::Result<T>) -> Result<T> {
    r.map_err(|_| "quarantined")
}
fn regular(path: &Path) -> Result<()> {
    let m = io(fs::symlink_metadata(path))?;
    require(
        m.is_file() && !m.file_type().is_symlink() && m.nlink() == 1,
        "quarantined",
    )
}
fn binding(path: &Path) -> Result<String> {
    let m = io(fs::symlink_metadata(path))?;
    require(
        m.is_dir()
            && !m.file_type().is_symlink()
            && path.is_absolute()
            && io(fs::canonicalize(path))? == path
            && m.mode() & 0o077 == 0,
        "quarantined",
    )?;
    Ok(format!("{}:{}:{}", path.display(), m.dev(), m.ino()))
}
fn chain(previous: &str, bytes: &[u8]) -> String {
    let mut b = b"climax.m12.coordinator-history/1\0".to_vec();
    b.extend(previous.as_bytes());
    b.extend(bytes);
    hash(&b)
}
// The trusted key comes from the caller, never from an untrusted successor.
// Sign a compact commitment so the snapshot's existing size bound is unchanged.
fn commitment(
    binding: &str,
    owner: &Identity,
    revision: u64,
    previous: &str,
    digest: &str,
) -> serde_json::Value {
    serde_json::json!({"binding":binding,"owner":owner,"revision":revision,"previous":previous,"digest":digest})
}
fn connect(path: &Path, create: bool) -> Result<Connection> {
    // Callers validate FORMAT, directory and regular files BEFORE SQLite opens anything.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | if create {
            OpenFlags::SQLITE_OPEN_CREATE
        } else {
            OpenFlags::empty()
        };
    let c = sql(Connection::open_with_flags(
        path.join("coordinator.sqlite3"),
        flags,
    ))?;
    sql(c.busy_timeout(Duration::from_millis(100)))?;
    let source: String = sql(c.query_row("SELECT sqlite_source_id()", [], |r| r.get(0)))?;
    require(source == SOURCE, "unsupported_sqlite")?;
    sql(c.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA wal_autocheckpoint=0; PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON;"))?;
    Ok(c)
}
fn lease(path: &Path, create: bool) -> Result<File> {
    if !create {
        regular(&path.join("writer.lock"))?;
    }
    let file = io(OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(create)
        .mode(0o600)
        .open(path.join("writer.lock")))?;
    file.try_lock().map_err(|_| "writer_busy")?;
    Ok(file)
}
fn schema(c: &Connection) -> Result<()> {
    require(
        sql(c.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0)))? == APPLICATION,
        "quarantined",
    )?;
    require(
        sql(c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)))? == 2,
        "unsupported_schema",
    )?;
    type SchemaObject = (String, String, String, Option<String>);
    fn objects(c: &Connection) -> Result<Vec<SchemaObject>> {
        let mut s =
            sql(c.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name"))?;
        let rows = sql(s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))))?;
        sql(rows.collect())
    }
    let expected = sql(Connection::open_in_memory())?;
    sql(expected.execute_batch(SQL))?;
    require(objects(c)? == objects(&expected)?, "quarantined")
}
impl Store {
    pub fn create_synthetic(path: &Path, state: Snapshot, signing: &SigningKey) -> Result<Self> {
        require(
            state.signing_public_key == signing.public_key(),
            "authentication",
        )?;
        state.validate()?;
        require(path.is_absolute(), "quarantined")?;
        io(fs::create_dir(path))?;
        io(fs::set_permissions(path, fs::Permissions::from_mode(0o700)))?;
        let b = binding(path)?;
        let lease = lease(path, true)?;
        let mut marker = io(OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join("FORMAT")))?;
        io(marker.write_all(MARKER))?;
        io(marker.sync_all())?;
        let mut conn = connect(path, true)?;
        let t = sql(conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate))?;
        sql(t.execute_batch(SQL))?;
        sql(t.pragma_update(None, "application_id", APPLICATION))?;
        sql(t.pragma_update(None, "user_version", 2))?;
        let owner = String::from_utf8(canonical(
            &serde_json::to_value(&state.identity).map_err(|_| "schema_invalid")?,
        )?)
        .map_err(|_| "schema_invalid")?;
        sql(t.execute("INSERT INTO identity VALUES(?1,?2)", params![b, owner]))?;
        let bytes = canonical(&serde_json::to_value(&state).map_err(|_| "schema_invalid")?)?;
        let digest = chain("", &bytes);
        let signature = signing
            .sign(
                HISTORY_AUTH,
                &commitment(&b, &state.identity, 0, "", &digest),
            )?
            .signature;
        sql(t.execute(
            "INSERT INTO history VALUES(0,'',?1,?2,?3)",
            params![digest, bytes, signature],
        ))?;
        sql(t.commit())?;
        io(File::open(path))?
            .sync_all()
            .map_err(|_| "quarantined")?;
        Ok(Self {
            conn,
            _lease: lease,
            _path: path.into(),
            public_key: signing.public_key(),
            state,
            floor: Floor {
                revision: 0,
                digest,
            },
            poisoned: false,
        })
    }
    pub fn open(path: &Path, owner: &Identity, floor: &Floor, public_key: &[u8]) -> Result<Self> {
        require(public_key.len() == 32, "authentication")?;
        let b = binding(path)?;
        regular(&path.join("FORMAT"))?;
        require(io(fs::read(path.join("FORMAT")))? == MARKER, "quarantined")?;
        regular(&path.join("coordinator.sqlite3"))?;
        let lease = lease(path, false)?;
        for name in ["coordinator.sqlite3-wal", "coordinator.sqlite3-shm"] {
            if path.join(name).exists() {
                regular(&path.join(name))?;
            }
        }
        let conn = connect(path, false)?;
        schema(&conn)?;
        let expected_owner = String::from_utf8(canonical(
            &serde_json::to_value(owner).map_err(|_| "schema_invalid")?,
        )?)
        .map_err(|_| "schema_invalid")?;
        let mut identities = sql(conn.prepare("SELECT binding,owner FROM identity"))?;
        let ids: Vec<(String, String)> =
            sql(sql(identities.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?.collect())?;
        require(ids == vec![(b.clone(), expected_owner)], "quarantined")?;
        drop(identities);
        let mut query = sql(conn.prepare(
            "SELECT revision,previous,digest,image,signature FROM history ORDER BY revision",
        ))?;
        let rows = sql(query.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        }))?;
        let mut previous = String::new();
        let mut latest = None;
        let mut found = false;
        let mut revision = 0;
        for (index, row) in rows.enumerate() {
            let (rev, prior, digest, bytes, signature) = sql(row)?;
            let rev = u64::try_from(rev).map_err(|_| "quarantined")?;
            require(
                rev == index as u64 && prior == previous && digest == chain(&prior, &bytes),
                "quarantined",
            )?;
            let signed = Signed {
                payload: encode(&commitment(&b, owner, rev, &prior, &digest))?,
                signature,
            };
            signed.verify::<serde_json::Value>(HISTORY_AUTH, public_key)?;
            let state: Snapshot =
                serde_json::from_value(committed(&bytes)?).map_err(|_| "quarantined")?;
            require(state.signing_public_key == public_key, "authentication")?;
            state.validate()?;
            require(state.identity == *owner, "quarantined")?;
            if let Some(old) = &latest {
                state.successor(old)?;
            }
            if rev == floor.revision {
                require(digest == floor.digest, "stale_restore")?;
                found = true;
            }
            previous = digest;
            revision = rev;
            latest = Some(state);
        }
        require(found, "stale_restore")?;
        drop(query);
        Ok(Self {
            conn,
            _lease: lease,
            _path: path.into(),
            state: latest.ok_or("quarantined")?,
            public_key: public_key.to_vec(),
            floor: Floor {
                revision,
                digest: previous,
            },
            poisoned: false,
        })
    }
    pub fn floor(&self) -> Floor {
        self.floor.clone()
    }
    pub(crate) fn update<T>(
        &mut self,
        signing: &SigningKey,
        action: impl FnOnce(&mut Snapshot) -> Result<T>,
    ) -> Result<T> {
        require(!self.poisoned, "quarantined")?;
        require(signing.public_key() == self.public_key, "authentication")?;
        require(self.floor.revision < 10000, "backpressure")?;
        let mut candidate = self.state.clone();
        let result = action(&mut candidate)?;
        candidate.validate()?;
        candidate.successor(&self.state)?;
        let bytes = canonical(&serde_json::to_value(&candidate).map_err(|_| "schema_invalid")?)?;
        let digest = chain(&self.floor.digest, &bytes);
        let revision = self.floor.revision + 1;
        let signature = signing
            .sign(
                HISTORY_AUTH,
                &commitment(
                    &binding(&self._path)?,
                    &candidate.identity,
                    revision,
                    &self.floor.digest,
                    &digest,
                ),
            )?
            .signature;
        self.poisoned = true;
        let t = sql(self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate))?;
        sql(t.execute(
            "INSERT INTO history VALUES(?1,?2,?3,?4,?5)",
            params![revision as i64, self.floor.digest, digest, bytes, signature],
        ))?;
        #[cfg(test)]
        fault("before_commit");
        sql(t.commit())?;
        #[cfg(test)]
        fault("after_commit");
        self.state = candidate;
        self.floor = Floor { revision, digest };
        self.poisoned = false;
        Ok(result)
    }
}
#[cfg(test)]
fn fault(stage: &str) {
    if std::env::var("CLIMAX_M12_CRASH").as_deref() == Ok(stage) {
        std::process::exit(86);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use climax_host_channel::SigningKey;
    use std::{
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
    };
    fn path() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let root = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit scratch"));
        fs::create_dir_all(&root).unwrap();
        root.join(format!(
            "m12-storage-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ))
    }
    fn identity() -> Identity {
        Identity {
            id: "coordinator-storage-test".into(),
            generation: "1".into(),
        }
    }
    fn create(p: &Path) -> (Store, SigningKey) {
        let key = SigningKey::ephemeral().unwrap();
        let store = Store::create_synthetic(
            p,
            Snapshot::new(identity(), "test-key".into(), key.public_key(), 10000, 10),
            &key,
        )
        .unwrap();
        (store, key)
    }
    #[test]
    fn crash_child() {
        let Some(root) = std::env::var_os("CLIMAX_M12_CRASH_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let (mut store, key) = create(&root);
        let floor = store.floor();
        fs::write(
            root.join("observed-floor"),
            format!(
                "{}\n{}\n{}",
                floor.revision,
                floor.digest,
                climax_contracts::canonical::hex(&key.public_key())
            ),
        )
        .unwrap();
        store
            .update(&key, |s| {
                s.challenges.insert("crash-challenge".into(), 1000);
                Ok(())
            })
            .unwrap();
        panic!("crash injection did not fire");
    }
    #[test]
    fn process_crash_before_after_commit_preserves_atomicity_and_releases_writer() {
        for stage in ["before_commit", "after_commit"] {
            let root = path();
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "store::tests::crash_child", "--nocapture"])
                .env("CLIMAX_M12_CRASH_ROOT", &root)
                .env("CLIMAX_M12_CRASH", stage)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(86));
            let text = fs::read_to_string(root.join("observed-floor")).unwrap();
            let lines: Vec<_> = text.lines().collect();
            let floor = Floor {
                revision: lines[0].parse().unwrap(),
                digest: lines[1].into(),
            };
            // This independent fixture receipt carries only the public key.
            let public_key = climax_contracts::canonical::unhex(lines[2]).unwrap();
            let recovered = Store::open(&root, &identity(), &floor, &public_key).unwrap();
            assert_eq!(
                recovered.state.challenges.contains_key("crash-challenge"),
                stage == "after_commit"
            );
            assert_eq!(
                recovered.floor().revision,
                if stage == "after_commit" { 1 } else { 0 }
            );
        }
    }
    #[test]
    fn durable_floor_detects_actual_same_path_database_rewind() {
        let root = path();
        let (store, key) = create(&root);
        let first = store.floor();
        drop(store);
        let old = fs::read(root.join("coordinator.sqlite3")).unwrap();
        let mut store = Store::open(&root, &identity(), &first, &key.public_key()).unwrap();
        store
            .update(&key, |s| {
                s.challenges.insert("later".into(), 1000);
                Ok(())
            })
            .unwrap();
        let newer = store.floor();
        drop(store);
        fs::write(root.join("coordinator.sqlite3"), old).unwrap();
        assert!(Store::open(&root, &identity(), &newer, &key.public_key()).is_err());
    }
    #[test]
    fn raw_second_writer_and_hardlink_alias_are_rejected() {
        let root = path();
        let (mut store, key) = create(&root);
        store
            .update(&key, |s| {
                s.challenges.insert("hold".into(), 1000);
                Ok(())
            })
            .unwrap();
        let raw = Connection::open(root.join("coordinator.sqlite3")).unwrap();
        raw.busy_timeout(Duration::from_millis(10)).unwrap();
        assert!(
            raw.execute("INSERT INTO history VALUES(999,'','',x'00',x'00')", [])
                .is_err()
        );
        drop(raw);
        let floor = store.floor();
        drop(store);
        let alias = path();
        fs::hard_link(root.join("coordinator.sqlite3"), &alias).unwrap();
        assert!(Store::open(&root, &identity(), &floor, &key.public_key()).is_err());
    }
    #[test]
    fn rejected_mutation_does_not_commit_and_corrupted_history_fails_closed() {
        let root = path();
        let (mut store, key) = create(&root);
        let floor = store.floor();
        let rejected: Result<()> = store.update(&key, |s| {
            s.challenges.insert("absent".into(), 1000);
            Err("denied")
        });
        assert!(rejected.is_err());
        assert_eq!(store.floor(), floor);
        drop(store);
        let mut raw = Connection::open(root.join("coordinator.sqlite3")).unwrap();
        let t = raw.transaction().unwrap();
        t.execute("UPDATE history SET image=x'00'", []).unwrap();
        t.commit().unwrap();
        drop(raw);
        assert!(Store::open(&root, &identity(), &floor, &key.public_key()).is_err());
    }
}
