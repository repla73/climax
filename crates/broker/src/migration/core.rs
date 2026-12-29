use crate::{
    decisions::{require, retry_slot},
    sqlite::{QuarantinedStore, RecoveryFloor, SqliteStore},
};
use climax_contracts::{
    Result,
    canonical::{canonical, digest, raw_digest},
    schema::{Record, validate},
};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

pub const LEGACY_SCHEMA_VERSION: &str = "arch-gpt.execution-v2.sqlite/1";
pub const SNAPSHOT_SCHEMA: &str = "climax.m14-legacy-snapshot/1";
pub const BUNDLE_SCHEMA: &str = "climax.m14-bundle/1";
pub const REPORT_SCHEMA: &str = "climax.m14-dry-run/1";
pub const VERIFY_SCHEMA: &str = "climax.m14-verification/1";
pub const FLOOR_SCHEMA: &str = "climax.m14-recovery-floor/1";
pub const IMPORT_MARKER_SCHEMA: &str = "climax.m14-import-marker/1";
/// Canonical, transportable witness for a completed M14 import and its
/// quarantined restore check. This is evidence, not a new durable store.
pub const UPDATE_DURABLE_ATTESTATION_SCHEMA: &str = "climax.m15-m14-durable-attestation/1";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationFloor {
    pub store: RecoveryFloor,
    pub owner_claim_high_water: u64,
    pub source_export_digest: String,
}
const LEGACY_DIGEST_DOMAIN: &str = "arch-gpt:ResolvedExecutionPlanV2:canonical-json-v1";
const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

const LEGACY_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS v2_state_metadata(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS v2_writer_slot(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    writer_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS v2_t0_records(
    operation_id TEXT PRIMARY KEY,
    record_json BLOB NOT NULL,
    reservation_sequence INTEGER NOT NULL,
    principal_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    replay_policy TEXT NOT NULL,
    idempotency_key TEXT
);
CREATE TABLE IF NOT EXISTS v2_idempotency_bindings(
    principal_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    plan_digest TEXT NOT NULL,
    invocation_commitment TEXT NOT NULL,
    replay_policy TEXT NOT NULL,
    PRIMARY KEY(principal_id,tenant_id,project_id,idempotency_key),
    FOREIGN KEY(operation_id) REFERENCES v2_t0_records(operation_id)
);
CREATE TABLE IF NOT EXISTS v2_t1_records(
    permit_id TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL,
    start_sequence INTEGER NOT NULL,
    record_json BLOB NOT NULL,
    consumed_at_ns INTEGER,
    UNIQUE(operation_id,start_sequence),
    FOREIGN KEY(operation_id) REFERENCES v2_t0_records(operation_id)
);
CREATE TABLE IF NOT EXISTS v2_t2_records(
    operation_id TEXT PRIMARY KEY,
    settlement_sequence INTEGER NOT NULL,
    record_json BLOB NOT NULL,
    FOREIGN KEY(operation_id) REFERENCES v2_t0_records(operation_id)
);
CREATE TABLE IF NOT EXISTS v2_sink_domains(
    lock_domain TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL UNIQUE,
    sink_id TEXT NOT NULL,
    fence_generation TEXT NOT NULL,
    expected_canonical_generation TEXT NOT NULL,
    expected_tree_digest TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('occupied','quarantined')),
    FOREIGN KEY(operation_id) REFERENCES v2_t0_records(operation_id)
);
"#;

fn db<T>(r: rusqlite::Result<T>) -> Result<T> {
    r.map_err(|_| "quarantined")
}
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| "quarantined")
}
fn object<'a>(v: &'a Value, label: &'static str) -> Result<&'a Map<String, Value>> {
    v.as_object().ok_or(label)
}
fn array<'a>(v: &'a Value, label: &'static str) -> Result<&'a Vec<Value>> {
    v.as_array().ok_or(label)
}
fn text<'a>(v: &'a Value, label: &'static str) -> Result<&'a str> {
    v.as_str().ok_or(label)
}
fn uint(v: &Value, label: &'static str) -> Result<u64> {
    v.as_u64().ok_or(label)
}
fn exact(v: &Value, keys: &[&str]) -> Result<()> {
    let m = object(v, "schema_invalid")?;
    let expected: BTreeSet<_> = keys.iter().copied().collect();
    require(
        m.keys().map(String::as_str).collect::<BTreeSet<_>>() == expected,
        "schema_invalid",
    )
}
fn is_id(value: &Value) -> Result<()> {
    validate(value, "id")
}
fn is_generation(value: &Value) -> Result<()> {
    validate(value, "generation")
}
fn is_digest(value: &Value) -> Result<()> {
    validate(value, "digest")
}
fn generation_gt(newer: &Value, older: &Value) -> Result<bool> {
    is_generation(newer)?;
    is_generation(older)?;
    let a = text(newer, "schema_invalid")?;
    let b = text(older, "schema_invalid")?;
    Ok(a.len() > b.len() || (a.len() == b.len() && a.as_bytes() > b.as_bytes()))
}
fn m14_digest(domain: &str, value: &Value) -> Result<String> {
    require(
        [
            "snapshot",
            "claims",
            "operations",
            "bundle",
            "report",
            "routes",
        ]
        .contains(&domain),
        "unsupported_version",
    )?;
    let mut h = Sha256::new();
    h.update(format!("Climax\0m14-{domain}\0v1\0").as_bytes());
    h.update(canonical(value)?);
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}
fn regular_file(path: &Path) -> Result<()> {
    require(path.is_absolute(), "quarantined")?;
    let meta = io(fs::symlink_metadata(path))?;
    require(
        meta.is_file() && !meta.file_type().is_symlink(),
        "quarantined",
    )?;
    require(meta.len() <= MAX_SOURCE_BYTES, "bounds_exceeded")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        require(meta.nlink() == 1, "quarantined")?;
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = PathBuf::from(format!("{}{}", path.display(), suffix));
        require(
            !sidecar.try_exists().map_err(|_| "quarantined")?,
            "quarantined",
        )?;
    }
    Ok(())
}
fn file_digest(path: &Path) -> Result<String> {
    regular_file(path)?;
    Ok(raw_digest(&io(fs::read(path))?))
}

#[derive(PartialEq, Eq, Debug)]
struct SchemaObject {
    kind: String,
    name: String,
    table_name: String,
    statement: Option<String>,
}
fn schema(conn: &Connection) -> Result<Vec<SchemaObject>> {
    let mut stmt =
        db(conn.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name"))?;
    let rows = db(stmt.query_map([], |r| {
        Ok(SchemaObject {
            kind: r.get(0)?,
            name: r.get(1)?,
            table_name: r.get(2)?,
            statement: r
                .get::<_, Option<String>>(3)?
                .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" ")),
        })
    }))?;
    db(rows.collect::<rusqlite::Result<Vec<_>>>())
}
fn recognize_schema(conn: &Connection) -> Result<()> {
    let expected = db(Connection::open_in_memory())?;
    db(expected.execute_batch(LEGACY_SCHEMA))?;
    require(schema(conn)? == schema(&expected)?, "unsupported_version")?;
    let rows: BTreeMap<String, String> = {
        let mut stmt = db(conn.prepare("SELECT key,value FROM v2_state_metadata ORDER BY key"))?;
        let mapped = db(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?;
        db(mapped.collect::<rusqlite::Result<BTreeMap<_, _>>>())?
    };
    require(
        rows == BTreeMap::from([
            ("authoritative_control_plane_writers".into(), "1".into()),
            ("distributed".into(), "false".into()),
            ("engine".into(), "sqlite".into()),
        ]),
        "unsupported_version",
    )
}
fn open_source(path: &Path) -> Result<Connection> {
    regular_file(path)?;
    let conn = db(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    ))?;
    db(conn.execute_batch(
        "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; BEGIN;",
    ))?;
    let integrity: String = db(conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)))?;
    require(integrity == "ok", "quarantined")?;
    recognize_schema(&conn)?;
    Ok(conn)
}
