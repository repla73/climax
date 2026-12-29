//! Explicit checkpoint representation. No request fact is retired here.
//! The independently published floor authenticates a retained checkpoint plus
//! its bounded successor tail. Old representation rows are reclaimable only
//! after Durable has directory-synced that exact new floor.
use super::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(super) const FORMAT: &[u8] = b"climax.broker-store/2\n";
pub(super) const SYNTHETIC: &[u8] = b"climax.broker-checkpoint.synthetic/1\n";
pub(super) const SQL: &str = include_str!("003.sql");
#[cfg(test)]
fn crash(stage: &str) {
    if std::env::var_os("CLIMAX_CHECKPOINT_ARM").is_some_and(|p| Path::new(&p).is_file()) { super::fault(stage); }
}
pub(super) const CAPABILITY: &str = "broker.checkpoint/1";
// Kept separate from public legacy metadata: activation/migration must select a
// compatible new-format release explicitly before these semantics are enabled.
pub(super) const CAPABILITIES: &[&str] = &[
    "broker.history/1", "broker.policy-selection/1", "broker.native-policy/1", "managed-files/1",
    "broker.issued-cancel/1", climax_helper::admin::RESERVATION_CAPABILITY, crate::output_collection::CAPABILITY, climax_helper::capacity::BROKER_CAPABILITY, "session-continuity/1", "session-continuity/2", "session-continuity/3", CAPABILITY, migration_binding::CAPABILITY,
];
impl SqliteStore {
    /// Read-only compiled metadata; no path, store or activation is opened.
    pub fn checkpoint_reader_capabilities() -> &'static [&'static str] { CAPABILITIES }
}
pub(super) const DB_BYTES: u64 = 64 * 1_048_576;
// One transaction can dirty every bounded DB page, including WAL frame headers.
// The owner truncates before the next write; these are ceilings, not RSS claims.
pub(super) const WAL_BYTES: u64 = 72 * 1_048_576;
pub(super) const TAIL_BYTES: usize = 4 * 1_048_576;
pub(super) const TAIL_ROWS: usize = 64;
const STEADY_WORK: usize = codec::MAX_IMAGE;
const RECOVERY_WORK: usize = STEADY_WORK + codec::MAX_IMAGE;
#[cfg(test)]
std::thread_local! { static FILE_PEAK: Cell<(u64,u64)> = const { Cell::new((0,0)) }; }
#[cfg(test)]
std::thread_local! {
    static FILE_ALLOCATION_PEAK: Cell<[(u64,u64);3]> = const {Cell::new([(0,0);3])};
}
#[cfg(test)]
std::thread_local! {
    pub(super) static INSPECTION_PEAK: Cell<(u64,u64,u64,u64)> = const {Cell::new((0,0,0,0))};
}
/// Phase samples of actual private copies, including SQLite side files while
/// the inspector connection is still alive. Not an absolute filesystem peak.
#[cfg(test)]
pub(super) fn sample_inspection(source:&climax_ipc::production::ReadSnapshot) {
    let db=source.database();let directory=db.parent().unwrap();
    let mut logical=0u64;let mut allocated=0u64;
    for entry in fs::read_dir(directory).unwrap() {
        let m=fs::symlink_metadata(entry.unwrap().path()).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink());
        logical=logical.checked_add(m.len()).unwrap();
        allocated=allocated.checked_add(m.blocks()*512).unwrap();
    }
    let dir_bytes=fs::metadata(directory).unwrap().blocks()*512;
    INSPECTION_PEAK.with(|v|{let (n,l,a,d)=v.get();v.set((n+1,l.max(logical),a.max(allocated),d.max(dir_bytes)));});
}

fn physical_limits(path: &Path) -> Result<()> {
    let database=io(fs::metadata(path.join("broker.sqlite3")))?.len();
    let wal=match fs::metadata(path.join("broker.sqlite3-wal")) {
        Ok(meta)=>meta.len(), Err(e) if e.kind()==std::io::ErrorKind::NotFound=>0,
        Err(_)=>return Err("unready"),
    };
    #[cfg(test)] FILE_PEAK.with(|peak| {let (db,w)=peak.get();peak.set((db.max(database),w.max(wal)));});
    #[cfg(test)] FILE_ALLOCATION_PEAK.with(|peak| {
        let mut observed=peak.get();
        for (index,name) in ["broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm"].iter().enumerate() {
            match fs::symlink_metadata(path.join(name)) {
                Ok(m)=>{
                    assert!(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1);
                    observed[index].0=observed[index].0.max(m.len());
                    observed[index].1=observed[index].1.max(m.blocks().checked_mul(512).unwrap());
                },
                Err(e) if e.kind()==std::io::ErrorKind::NotFound && index>0=>(),
                Err(e)=>panic!("checkpoint allocation sample: {e}"),
            }
        }
        peak.set(observed);
    });
    require(database<=DB_BYTES && wal<=WAL_BYTES,"bounds_exceeded")
}

pub(super) struct Head {
    pub state: DomainState,
    pub digest: String,
    pub image_bytes:usize,
    checkpoint: u64,
    rows: usize,
    tail_bytes: usize,
    work: usize,
    pub(super) acknowledged: u64,
}

pub(super) fn selected(path: &Path) -> Result<bool> {
    Ok(matches!(marker_bytes(path)?.as_slice(), FORMAT | SYNTHETIC))
}

pub(super) fn capture(path: &Path) -> Result<climax_ipc::production::ReadSnapshot> {
    climax_ipc::production::ReadSnapshot::open_bounded(path, "broker.sqlite3", &[
        ("FORMAT", 64), ("writer.lock", 0), ("broker.sqlite3", DB_BYTES),
        ("broker.sqlite3-wal", WAL_BYTES), ("broker.sqlite3-shm", 1_048_576),
        ("broker.sqlite3-journal", WAL_BYTES),
        ("offline-lease.json", 1_048_576), ("offline-lease.pending", 1_048_576),
        (migration_binding::MARKER, 16_384),
    ], DB_BYTES + WAL_BYTES + 3 * 1_048_576)
    .map_err(|e| if e == "snapshot_resource_exhausted" { "snapshot_resource_exhausted" }
        else if e == "snapshot_limit" { "snapshot_limit" } else { "snapshot_inconclusive" })
}

fn bytes(v: &Value) -> Result<Vec<u8>> {
    let out = serde_json::to_vec(v).map_err(|_| "quarantined")?;
    require(out.len() <= codec::MAX_IMAGE, "bounds_exceeded")?;
    Ok(out)
}
fn value(raw: &[u8]) -> Result<Value> {
    require(raw.len() <= codec::MAX_IMAGE, "bounds_exceeded")?;
    serde_json::from_slice(raw).map_err(|_| "quarantined")
}
// Closed, typed edits over the existing codec, never a caller-supplied JSON
// patch. Exact re-encoding and the existing successor validator remain mandatory.
fn delta(parent: &DomainState, next_image: &[u8]) -> Result<Vec<u8>> {
    let old = value(&codec::encode(parent)?)?;
    let new = value(next_image)?;
    let mut scalar = serde_json::Map::new();
    for key in ["codec", "revision", "sequence", "policy_selection"] {
        if old.get(key) != new.get(key) {
            scalar.insert(key.into(), new.get(key).ok_or("invalid_transition")?.clone());
        }
    }
    let mut maps = serde_json::Map::new();
    for key in ["claims", "operations", "retry_aliases", "native_policy", "output_collections"] {
        let mut changed = serde_json::Map::new();
        if let Some(entries) = new.get(key).and_then(Value::as_object) {
            // A legitimate policy version removing a field uses a checkpoint;
            // deltas have no deletion opcode and cannot retire request facts.
            if old.get(key).and_then(Value::as_object).is_some_and(|before|
                before.keys().any(|id| !entries.contains_key(id))) { return Err("bounds_exceeded"); }
            for (id, entry) in entries {
                if old.get(key).and_then(|v| v.get(id)) != Some(entry) {
                    changed.insert(id.clone(), entry.clone());
                }
            }
        }
        if !changed.is_empty() || old.get(key).is_none() && new.get(key).is_some() {
            maps.insert(key.into(), Value::Object(changed));
        }
    }
    let mut sets = serde_json::Map::new();
    for key in ["nonces", "attempt_ids"] {
        let before: BTreeSet<_> = old[key].as_array().ok_or("quarantined")?.iter()
            .map(|v| v.as_str().ok_or("quarantined")).collect::<Result<_>>()?;
        let added: Vec<_> = new[key].as_array().ok_or("quarantined")?.iter()
            .filter(|v| !before.contains(v.as_str().unwrap_or(""))).cloned().collect();
        if !added.is_empty() { sets.insert(key.into(), json!(added)); }
    }
    let before = old.get("legacy_links").and_then(Value::as_array).map_or(0, Vec::len);
    let links = new.get("legacy_links").and_then(Value::as_array)
        .map(|v| v.get(before..).ok_or("invalid_transition").map(|v| v.to_vec()))
        .transpose()?;
    bytes(&json!({"codec":1,"scalars":scalar,"maps":maps,"sets":sets,"links":links}))
}
fn apply(parent: &DomainState, raw: &[u8], expected_bytes: usize) -> Result<DomainState> {
    let edits = value(raw)?;
    require(edits["codec"] == 1, "incompatible_reader")?;
    let mut result = value(&codec::encode(parent)?)?;
    for (key, v) in edits["scalars"].as_object().ok_or("quarantined")? {
        require(["codec", "revision", "sequence", "policy_selection"].contains(&key.as_str()), "quarantined")?;
        result[key] = v.clone();
    }
    for (key, changes) in edits["maps"].as_object().ok_or("quarantined")? {
        require(["claims", "operations", "retry_aliases", "native_policy", "output_collections"].contains(&key.as_str()), "quarantined")?;
        if result.get(key).is_none() { result[key] = json!({}); }
        for (id, v) in changes.as_object().ok_or("quarantined")? { result[key][id] = v.clone(); }
    }
    for (key, added) in edits["sets"].as_object().ok_or("quarantined")? {
        require(["nonces", "attempt_ids"].contains(&key.as_str()), "quarantined")?;
        let mut strings = BTreeSet::new();
        for v in result[key].as_array().ok_or("quarantined")?.iter()
            .chain(added.as_array().ok_or("quarantined")?.iter()) {
            require(strings.insert(v.as_str().ok_or("quarantined")?.to_owned()), "quarantined")?;
        }
        result[key] = json!(strings);
    }
    if !edits["links"].is_null() {
        if result.get("legacy_links").is_none() { result["legacy_links"] = json!([]); }
        result["legacy_links"].as_array_mut().ok_or("quarantined")?
            .extend(edits["links"].as_array().ok_or("quarantined")?.iter().cloned());
    }
    let encoded = bytes(&result)?;
    require(encoded.len() == expected_bytes, "quarantined")?;
    let next = codec::decode(&encoded)?;
    // Recompute the edit from the decoded state, including the canonical codec choice.
    require(delta(parent, &codec::encode(&next)?)? == raw, "quarantined")?;
    Ok(next)
}
fn digest(revision: u64, kind: &str, previous: &str, result_bytes: usize, payload: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"climax.broker-checkpoint/1\0");
    h.update(revision.to_be_bytes()); h.update(kind.as_bytes()); h.update([0]);
    h.update(previous.as_bytes()); h.update([0]);
    h.update((result_bytes as u64).to_be_bytes()); h.update(payload);
    climax_contracts::canonical::hex(&h.finalize())
}
fn water(conn: &Connection, state: &DomainState, digest: &str) -> Result<()> {
    sql(conn.execute("INSERT INTO high_water VALUES(1,?1,?2,?3,?4,?5) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,sequence=excluded.sequence,claims=excluded.claims,attempts=excluded.attempts,digest=excluded.digest",
        params![state.revision as i64,state.sequence,state.claims.len() as i64,state.attempt_ids.len() as i64,digest]))?;
    Ok(())
}
pub(super) fn point(conn: &Connection, head: &Head) -> Result<()> {
    let actual = sql(conn.query_row("SELECT revision,sequence,claims,attempts,digest FROM high_water WHERE singleton=1", [], |r|
        Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?,r.get::<_,String>(4)?))))?;
    require(actual == (head.state.revision as i64,head.state.sequence,head.state.claims.len() as i64,
        head.state.attempt_ids.len() as i64,head.digest.clone()), "quarantined")
}
pub(super) fn limits(conn: &Connection) -> Result<()> {
    let page: i64 = sql(conn.query_row("PRAGMA page_size", [], |r| r.get(0)))?;
    let count: i64 = sql(conn.query_row("PRAGMA page_count", [], |r| r.get(0)))?;
    require(page == 4096 && count >= 0 && count <= (DB_BYTES / 4096) as i64, "bounds_exceeded")?;
    // Read count/length metadata before fetching any application payload.
    let (rows,total,work,checkpoints): (i64,i64,i64,i64) = sql(conn.query_row(
        "SELECT count(*),coalesce(sum(length(payload)),0),coalesce(sum(result_bytes),0),coalesce(sum(kind='checkpoint'),0) FROM journal", [],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))))?;
    require(rows > 0 && rows <= (TAIL_ROWS+2) as i64 && total >= 0
        && total <= (2*codec::MAX_IMAGE+TAIL_BYTES) as i64
        && work > 0 && work <= RECOVERY_WORK as i64 && (1..=2).contains(&checkpoints), "bounds_exceeded")
}

pub(super) fn replay(conn: &Connection, broker: &Record, floor: &RecoveryFloor) -> Result<Head> {
    limits(conn)?;
    let start: Option<i64> = sql(conn.query_row("SELECT max(revision) FROM journal WHERE kind='checkpoint' AND revision<=?1",
        [i64::try_from(floor.revision).map_err(|_| "bounds_exceeded")?], |r| r.get(0)))?;
    let start = start.ok_or("quarantined")?;
    let mut statement = sql(conn.prepare("SELECT revision,kind,predecessor,digest,result_bytes,payload FROM journal WHERE revision>=?1 ORDER BY revision"))?;
    let mut rows = sql(statement.query([start]))?;
    let mut head: Option<Head> = None;
    let mut observed_floor = false;
    let mut work = 0usize;
    #[cfg(test)]
    REPLAY_COUNTERS.with(|v| { let (starts,rows)=v.get(); v.set((starts+1,rows)); });
    while let Some(row) = sql(rows.next())? {
        #[cfg(test)]
        REPLAY_COUNTERS.with(|v| { let (starts,rows)=v.get(); v.set((starts,rows+1)); });
        let revision: i64 = sql(row.get(0))?;
        let kind: String = sql(row.get(1))?;
        let previous: String = sql(row.get(2))?;
        let actual: String = sql(row.get(3))?;
        let size: i64 = sql(row.get(4))?;
        require(revision >= 0 && revision <= MAX_REVISIONS as i64 && size > 0 && size <= codec::MAX_IMAGE as i64, "bounds_exceeded")?;
        work = work.checked_add(size as usize).ok_or("bounds_exceeded")?;
        require(work <= RECOVERY_WORK, "bounds_exceeded")?;
        let raw = row_image(row, 5)?;
        require(actual == digest(revision as u64,&kind,&previous,size as usize,raw), "quarantined")?;
        let mut state = match kind.as_str() {
            "checkpoint" => { require(raw.len() == size as usize, "quarantined")?; codec::decode(raw)? },
            "delta" => apply(&head.as_ref().ok_or("quarantined")?.state, raw, size as usize)?,
            _ => return Err("incompatible_reader"),
        };
        require(state.revision == revision as u64 && state.broker == *broker, "quarantined")?;
        if let Some(parent) = &head {
            require(revision as u64 == parent.state.revision+1 && previous == parent.digest, "quarantined")?;
            // Validate at the parent's revision, as the original writer did before commit.
            state.revision = parent.state.revision;
            if kind == "checkpoint" && (state.operations.len() < parent.state.operations.len()
                || state.diagnostics != parent.state.diagnostics) {
                parent.state.validate_retained_successor(&state)?;
            } else {
                parent.state.validate_successor(&state)?;
            }
            state.revision = revision as u64;
        }
        if state.revision == floor.revision {
            require(RecoveryFloor::of(&state,actual.clone()) == *floor, "quarantined")?;
            observed_floor = true;
        }
        let (checkpoint, count, tail_bytes, live_work) = if kind == "checkpoint" {
            (state.revision,0,0,size as usize)
        } else {
            let parent=head.as_ref().ok_or("quarantined")?;
            (parent.checkpoint,parent.rows+1,parent.tail_bytes+raw.len(),parent.work+size as usize)
        };
        require(count <= TAIL_ROWS && tail_bytes <= TAIL_BYTES && live_work <= STEADY_WORK, "bounds_exceeded")?;
        head=Some(Head {state,digest:actual,image_bytes:size as usize,checkpoint,rows:count,tail_bytes,work:live_work,acknowledged:floor.revision});
    }
    require(observed_floor,"quarantined")?;
    let head=head.ok_or("quarantined")?;
    point(conn,&head)?;
    Ok(head)
}

pub(super) fn checked_head(store: &SqliteStore) -> Result<&Head> {
    let head=store.bounded.as_ref().ok_or("incompatible_reader")?;
    point(&store.conn,head)?;
    Ok(head)
}
pub(super) fn head_from_replay(conn: &Connection, replay: VerifiedReplay,
    floor: &RecoveryFloor) -> Result<Head> {
    require(check_schema(conn)? == 3,"incompatible_reader")?;
    check_migrations(conn,3)?;
    let head=replay.bounded.ok_or("quarantined")?;
    require(head.acknowledged == floor.revision,"quarantined")?;
    point(conn,&head)?;
    let (revision,hash): (i64,String)=sql(conn.query_row("SELECT revision,digest FROM journal ORDER BY revision DESC LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?))))?;
    require(revision == head.state.revision as i64 && hash == head.digest,"quarantined")?;
    Ok(head)
}
pub(super) fn activate(conn:&Connection)->Result<()> {activate_limited(conn,None)}
pub(super) fn activate_limited(conn:&Connection,maximum:Option<u64>)->Result<()> {
    limits(conn)?;
    // Do not spill/rewrite dirty pages repeatedly inside a bounded transaction.
    // This trades at most the bounded DB's dirty-page set for bounded WAL work;
    // cache_size is a target, not a process-memory guarantee.
    sql(conn.execute_batch("PRAGMA cache_spill=OFF; PRAGMA mmap_size=0; PRAGMA cache_size=-8192; PRAGMA secure_delete=ON;"))?;
    if let Some(maximum)=maximum {
        require(maximum<=DB_BYTES,"capacity_database_limit")?;
        climax_helper::capacity::limit_database(conn,Some(maximum)).map_err(|_|"capacity_database_limit")?;
    }else{sql(conn.pragma_update(None,"max_page_count",i64::try_from(DB_BYTES / 4096).map_err(|_| "bounds_exceeded")?))?;}
    activate_connection(conn)
}
pub(super) fn transaction<T>(store: &mut SqliteStore, expected: u64,
    change: impl FnOnce(&mut DomainState)->Result<T>,
    before_persist:impl FnOnce(&PendingWrite<'_>)->Result<()>, retirement:bool) -> Result<(T, bool)> {
    let head = store.bounded.as_ref().ok_or("incompatible_reader")?;
    require(head.acknowledged == head.state.revision,"floor_publication_required")?;
    point(&store.conn,head)?;
    require(expected == head.state.revision,"invalid_transition")?;
    let mut next=head.state.clone(); let output=change(&mut next)?;
    if retirement {
        head.state.validate_retained_successor(&next)?;
    } else {
        head.state.validate_successor(&next)?;
    }
    if store.suppress_time_observation(&head.state, &mut next)? || next == head.state {
        store.observe(observations::Work::unchanged); return Ok((output, false));
    }
    require(expected < MAX_REVISIONS,"bounds_exceeded")?;
    next.revision=expected+1;
    climax_contracts::schema::validate(&json!(next.sequence),"uint")?;
    let image=codec::encode(&next)?;
    let edit=if retirement { Vec::new() } else {
        match delta(&head.state,&image) { Ok(bytes)=>bytes, Err("bounds_exceeded")=>Vec::new(), Err(error)=>return Err(error) }
    };
    let rotation=[edit.is_empty(),head.rows>=TAIL_ROWS,
        head.tail_bytes.checked_add(edit.len()).ok_or("bounds_exceeded")?>TAIL_BYTES,
        head.work.checked_add(image.len()).ok_or("bounds_exceeded")?>STEADY_WORK,edit.len()>=image.len()];
    let rotate=rotation.iter().any(|hit|*hit);
    let (kind,payload)=if rotate {("checkpoint",image.as_slice())} else {("delta",edit.as_slice())};
    let hash=digest(next.revision,kind,&head.digest,image.len(),payload);
    before_persist(&PendingWrite{connection:&store.conn,parent:&head.state,next:&next,previous_digest:&head.digest,digest:&hash,
        previous_image_bytes:head.image_bytes,image_bytes:image.len(),
        #[cfg(test)] payload_bytes:payload.len(),
        #[cfg(test)] checkpoint:rotate,
        format:"climax.broker-store/2"})?;
    // No error after the first persistent write can leave this owner usable.
    store.poisoned.set(true);
    store.checkpoint_unchecked()?;
    let tx=sql(store.conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
    point(&tx,head)?;
    #[cfg(test)] crash("checkpoint_after_begin");
    sql(tx.execute("INSERT INTO journal VALUES(?1,?2,?3,?4,?5,?6)",params![next.revision as i64,kind,head.digest,hash,image.len() as i64,payload]))?;
    #[cfg(test)] crash("checkpoint_after_journal");
    water(&tx,&next,&hash)?;
    #[cfg(test)] crash("checkpoint_after_water");
    sql(tx.commit())?;
    store.observe(|w|{w.committed(&head.state,&next,image.len(),payload.len(),rotate);w.rotation(rotation);});
    #[cfg(test)] crash("checkpoint_after_commit");
    physical_limits(&store.path)?;
    store.bounded=Some(Head {state:next,digest:hash,image_bytes:image.len(),checkpoint:if rotate {expected+1}else{head.checkpoint},
        rows:if rotate {0}else{head.rows+1},tail_bytes:if rotate {0}else{head.tail_bytes+edit.len()},
        work:if rotate {image.len()}else{head.work+image.len()},acknowledged:head.acknowledged});
    store.poisoned.set(false);
    Ok((output, true))
}

/// Called only by Durable after publishing the exact independently held floor.
pub(super) fn acknowledge(store: &mut SqliteStore, floor: &RecoveryFloor) -> Result<()> {
    let head = store.bounded.as_ref().ok_or("incompatible_reader")?;
    require(RecoveryFloor::of(&head.state,head.digest.clone()) == *floor,"stale_identity")?;
    point(&store.conn,head)?;
    store.poisoned.set(true);
    #[cfg(test)] crash("checkpoint_before_reclaim");
    store.checkpoint_unchecked()?;
    // Child-only IO probes arm after the previous commit is checkpointed, so
    // they hit the actual reclaim transaction rather than the prior WAL drain.
    #[cfg(test)]
    if std::env::var_os("CLIMAX_CHECKPOINT_ARM").is_some_and(|p| Path::new(&p).is_file()) {
        if let Some(arm)=std::env::var_os("CLIMAX_RECLAIM_ARM") { io(fs::write(arm,b"armed"))?; }
    }
    let tx=sql(store.conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
    sql(tx.execute("DELETE FROM journal WHERE revision<?1",[head.checkpoint as i64]))?;
    #[cfg(test)] crash("checkpoint_during_reclaim");
    sql(tx.commit())?;
    #[cfg(test)] crash("checkpoint_after_reclaim");
    physical_limits(&store.path)?;
    // This separate child-only arm identifies the final WAL-to-DB/truncate
    // boundary, after both the new floor and reclaim transaction committed.
    #[cfg(test)]
    if std::env::var_os("CLIMAX_CHECKPOINT_ARM").is_some_and(|p| Path::new(&p).is_file()) {
        if let Some(arm)=std::env::var_os("CLIMAX_FINAL_CHECKPOINT_ARM") { io(fs::write(arm,b"armed"))?; }
    }
    store.checkpoint_unchecked()?;
    physical_limits(&store.path)?;
    limits(&store.conn)?;
    store.bounded.as_mut().ok_or("incompatible_reader")?.acknowledged=floor.revision;
    store.poisoned.set(false);
    Ok(())
}

/// Protected fresh creation uses the same reserved files and completion journal
/// as legacy genesis. No CREATE flag, migration, owner generation or source copy.
pub(super) fn genesis(
    admission: &climax_ipc::production::InitializationAdmission,
    broker: Record,
    hook: &mut dyn FnMut(&str) -> climax_ipc::Result<()>,
) -> climax_ipc::Result<SqliteStore> {
    use climax_ipc::production::{GenesisJournal, load};
    require(admission.domain() == "broker"
        && admission.owner() == broker.value()
        && admission.store_format()? == "climax.broker-store/2", "genesis_binding")?;
    admission.require_capability(CAPABILITY)?;
    let state = MemoryStore::new(broker.clone(), vec![], true)?.snapshot()?;
    let image = codec::encode(&state)?;
    let image_digest = digest(0, "checkpoint", "", image.len(), &image);
    let floor = RecoveryFloor::of(&state, image_digest.clone());
    let protected = json!({"schema":"climax.broker-floor/2","format":"climax.broker-store/2",
        "revision":floor.revision,"sequence":floor.sequence,"claims":floor.claims,
        "attempts":floor.attempts,"digest":floor.digest});
    let mut journal = GenesisJournal::open(admission)?;
    hook("native_prepared")?;
    let complete = journal.complete(&protected)?;
    if complete { require(load(admission.floor_path())? == protected, "genesis_unexpected_history")?; }
    journal.check()?;
    let mut conn = connect(admission.root(), false)?;
    hook("database_opened")?;
    if schema(&conn)?.is_empty() {
        require(!complete, "genesis_missing_database")?;
        require(sql(conn.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0)))? == 0
            && sql(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)))? == 0,
            "genesis_unknown_database")?;
        journal.check()?;
        sql(conn.execute_batch("PRAGMA page_size=4096; PRAGMA cache_spill=OFF; PRAGMA mmap_size=0; PRAGMA cache_size=-8192;"))?;
        sql(conn.pragma_update(None, "max_page_count", i64::try_from(DB_BYTES / 4096).map_err(|_| "bounds_exceeded")?))?;
        activate_connection(&conn)?;
        hook("database_activated")?;
        journal.check()?;
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        hook("transaction_started")?;
        sql(tx.execute_batch(SQL))?;
        hook("schema_three")?;
        sql(tx.execute("INSERT INTO migrations VALUES(3,?1)", [hash(SQL.as_bytes())]))?;
        sql(tx.execute("INSERT INTO identity VALUES(1,?1,?2,'active')",
            params![binding(admission.root())?, state.broker.value()["store_uuid"].as_str().ok_or("quarantined")?]))?;
        sql(tx.execute("INSERT INTO journal VALUES(0,'checkpoint','',?1,?2,?3)",
            params![image_digest, image.len() as i64, image]))?;
        hook("genesis_inserted")?;
        water(&tx, &state, &floor.digest)?;
        hook("water_inserted")?;
        journal.check()?;
        sql(tx.commit())?;
        hook("genesis_committed")?;
        sync_dir(admission.root())?;
        hook("database_directory_synced")?;
    }
    journal.check()?;
    require(check_schema(&conn)? == 3, "genesis_unknown_database")?;
    check_identity(&conn, admission.root(), "active")?;
    // Resume uses the same physical integrity, migration and logical replay
    // predicates as the ordinary opener before publishing an independent floor.
    let head = recover_replay(&mut conn, Some((&broker, &floor)), true)?
        .bounded.ok_or("genesis_unknown_database")?;
    require(head.state == state && head.digest == floor.digest, "genesis_unexpected_history")?;
    journal.check()?;
    activate(&conn)?;
    physical_limits(admission.root())?;
    if complete { require(load(admission.floor_path())? == protected, "genesis_floor_changed")?; }
    else {
        hook("before_floor")?;
        journal.publish_floor(&protected)?;
        hook("floor_published")?;
    }
    journal.check()?;
    let lease = journal.into_lease()?;
    let mut store = SqliteStore {
        conn, path: admission.root().into(), _lease: lease,
        poisoned: Cell::new(false), statistics: Cell::default(), observation_clock: None,
        bounded: Some(head),
    };
    // No execution is admitted while genesis owns the writer. Fund the actual
    // database before returning success to the initializing activation. A
    // failed allocation resumes on this same verified zero-history floor.
    admission.check()?;
    hook("before_checkpoint_pool")?;
    store.prepare_checkpoint_capacity()?;
    hook("checkpoint_pool_funded")?;
    admission.check()?;
    require(store.floor()? == floor && load(admission.floor_path())? == protected,
        "genesis_floor_changed")?;
    Ok(store)
}
/// The imported revision is unchanged. A new domain-separated checkpoint hash
/// is computed from the complete canonical state; no /1 chain digest is copied.
pub(super) fn import_floor(state:&DomainState)->Result<RecoveryFloor> {
    state.validate()?;require(state.revision<=MAX_REVISIONS,"bounds_exceeded")?;
    let image=codec::encode(state)?;
    Ok(RecoveryFloor::of(state,digest(state.revision,"checkpoint","",image.len(),&image)))
}
fn import_binding(candidate:&Path,selected:&Path)->Result<String> {
    require(candidate.is_absolute() && selected.is_absolute(),"migration_target_path")?;
    let root=io(fs::symlink_metadata(candidate))?;
    require(root.is_dir() && !root.file_type().is_symlink() && io(fs::canonicalize(candidate))?==candidate,"migration_target_path")?;
    // Explicit final-path binding to the reserved candidate inode. It is NOT a
    // valid ordinary writer at the staging path, even before M4 publication.
    Ok(format!("{}:{}:{}",selected.display(),root.dev(),root.ino()))
}
fn verify_import_connection(conn:&mut Connection,candidate:&Path,selected:&Path,state:&DomainState,
    floor:&RecoveryFloor)->Result<()> {
    let identity:(String,String,String)=sql(conn.query_row("SELECT binding,container_id,mode FROM identity WHERE singleton=1",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
    require(identity==(import_binding(candidate,selected)?,state.broker.value()["store_uuid"].as_str().ok_or("stale_identity")?.into(),"active".into()),"migration_target_identity")?;
    let replay=recover_replay(conn,Some((&state.broker,floor)),true)?;
    require(replay.state==*state && replay.digest==floor.digest,"migration_logical_mapping")?;
    let count:i64=sql(conn.query_row("SELECT count(*) FROM journal",[],|r|r.get(0)))?;
    require(count==1,"migration_candidate_unexpected_write")?;
    let initial:(i64,String,String)=sql(conn.query_row("SELECT revision,kind,predecessor FROM journal",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
    require(initial==(state.revision as i64,"checkpoint".into(),String::new()),"migration_candidate_unexpected_write")
}
/// Only empty pre-reserved files return false. Unknown or interrupted SQLite
/// bytes are recovery-required, never permission to initialize a fresh owner.
pub(super) fn verify_import_readonly(candidate:&Path,selected:&Path,state:&DomainState,floor:&RecoveryFloor,
    check:&mut impl FnMut()->climax_ipc::Result<()>)->climax_ipc::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    check()?;physical_limits(candidate)?;
    for name in ["broker.sqlite3-wal","broker.sqlite3-journal"] {
        match fs::symlink_metadata(candidate.join(name)) {
            Ok(m)=>climax_ipc::need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1 && m.len()==0,"migration_candidate_reconciliation_required")?,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),Err(e)=>return Err(climax_ipc::err(e)),
        }
    }
    if fs::symlink_metadata(candidate.join("broker.sqlite3")).map_err(climax_ipc::err)?.len()==0 {check()?;return Ok(false);}
    let quoted=candidate.join("broker.sqlite3").as_os_str().as_bytes().iter().map(|b|format!("%{b:02X}")).collect::<String>();
    let mut conn=Connection::open_with_flags(format!("file:{quoted}?immutable=1"),OpenFlags::SQLITE_OPEN_READ_ONLY
        |OpenFlags::SQLITE_OPEN_URI|OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(climax_ipc::err)?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;").map_err(climax_ipc::err)?;
    let source:String=conn.query_row("SELECT sqlite_source_id()",[],|r|r.get(0)).map_err(climax_ipc::err)?;
    climax_ipc::need(source==SOURCE_ID,"migration_sqlite_source")?;
    verify_import_connection(&mut conn,candidate,selected,state,floor)?;
    // A valid logical import without its physical page pool is still M3 work.
    // Only the original reserved materializer may complete that allocation.
    let funded=super::checkpoint_capacity::funded_readonly(&conn,candidate)?;check()?;Ok(funded)
}
/// Existing root admission and shared completion accounting surround this
/// private primitive. It opens only pre-reserved files (no SQLite CREATE) and
/// never writes the source, selected FORMAT, protected floor, or root bridge.
pub(super) fn import_reserved(candidate:&Path,selected:&Path,state:&DomainState,floor:&RecoveryFloor,lease:&File,
    check:&mut impl FnMut()->climax_ipc::Result<()>)->climax_ipc::Result<()> {
    check()?;climax_ipc::need(candidate!=selected,"migration_target_already_selected")?;
    climax_ipc::need(import_floor(state)?==*floor,"migration_floor_mapping")?;
    let held=lease.metadata().map_err(climax_ipc::err)?;let named=fs::symlink_metadata(candidate.join("writer.lock")).map_err(climax_ipc::err)?;
    climax_ipc::need(held.dev()==named.dev() && held.ino()==named.ino() && held.len()==0 && held.nlink()==1,"migration_writer_changed")?;
    lease.try_lock().map_err(|_|"migration_writer_busy")?;
    let mut conn=connect(candidate,false)?;
    #[cfg(test)] crash("import_opened");
    let empty=schema(&conn)?.is_empty();
    if empty {
        climax_ipc::need(sql(conn.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0)))?==0
            && sql(conn.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)))?==0,"migration_candidate_unknown_schema")?;
        sql(conn.execute_batch("PRAGMA page_size=4096; PRAGMA cache_spill=OFF; PRAGMA mmap_size=0; PRAGMA cache_size=-8192;"))?;
        sql(conn.pragma_update(None,"max_page_count",(DB_BYTES/4096) as i64))?;
        check()?;activate_connection(&conn)?;
        #[cfg(test)] crash("import_activated");
        let tx=sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sql(tx.execute_batch(SQL))?;
        sql(tx.execute("INSERT INTO migrations VALUES(3,?1)",[hash(SQL.as_bytes())]))?;
        sql(tx.execute("INSERT INTO identity VALUES(1,?1,?2,'active')",params![import_binding(candidate,selected)?,state.broker.value()["store_uuid"].as_str().ok_or("stale_identity")?]))?;
        #[cfg(test)] crash("import_identity");
        let image=codec::encode(state)?;
        sql(tx.execute("INSERT INTO journal VALUES(?1,'checkpoint','',?2,?3,?4)",params![state.revision as i64,floor.digest,image.len() as i64,image]))?;
        water(&tx,state,&floor.digest)?;
        #[cfg(test)] crash("import_head");
        check()?;sql(tx.commit())?;
        #[cfg(test)] crash("import_committed");
    }
    check()?;verify_import_connection(&mut conn,candidate,selected,state,floor)?;
    let counts:(i64,i64,i64)=sql(conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
    climax_ipc::need(counts.0==0 && counts.1==counts.2,"migration_checkpoint_busy")?;
    #[cfg(test)] crash("import_checkpointed");
    check()?;verify_import_connection(&mut conn,candidate,selected,state,floor)?;
    // Reuse the same checkpoint preparer under the original M3 reservation and
    // inherited writer OFD. The database remains bound to its final path; this
    // temporary handle never grants ordinary staging-path writer authority.
    activate(&conn)?;
    let head=replay(&conn,&state.broker,floor)?;
    let mut owner=SqliteStore{conn,path:candidate.into(),_lease:lease.try_clone().map_err(climax_ipc::err)?,
        poisoned:Cell::new(false),statistics:Cell::default(), observation_clock:None,bounded:Some(head)};
    #[cfg(test)] crash("import_before_pool");
    owner.prepare_checkpoint_capacity()?;
    #[cfg(test)] crash("import_after_pool");
    check()?;verify_import_connection(&mut owner.conn,candidate,selected,state,floor)?;
    climax_ipc::need(super::checkpoint_capacity::funded_readonly(&owner.conn,candidate)?,"migration_candidate_capacity_required")?;
    physical_limits(candidate)?;
    owner.conn.close().map_err(|(_,error)|climax_ipc::err(error))?;
    sync_dir(candidate)?;
    #[cfg(test)] crash("import_closed");
    check()?;climax_ipc::need(verify_import_readonly(candidate,selected,state,floor,check)?,"migration_candidate_incomplete")
}

// Synthetic fixtures bypass enrollment. Production uses the admitted creation path.
#[cfg(test)]
pub(super) fn create(path: &Path, state: DomainState, production: bool) -> Result<SqliteStore> {
    create_bound(path, path, state, production)
}

fn create_bound(path: &Path, selected: &Path, state: DomainState, production: bool) -> Result<SqliteStore> {
    state.validate()?;
    require(state.revision <= MAX_REVISIONS,"bounds_exceeded")?;
    climax_contracts::schema::validate(&json!(state.sequence),"uint")?;
    let image=codec::encode(&state)?;
    let lock=new_directory_format(path,if production {FORMAT}else{SYNTHETIC})?;
    let mut conn=connect(path,true)?;
    sql(conn.execute_batch("PRAGMA page_size=4096; PRAGMA cache_spill=OFF; PRAGMA mmap_size=0; PRAGMA cache_size=-8192;"))?;
    sql(conn.pragma_update(None,"max_page_count",i64::try_from(DB_BYTES / 4096).map_err(|_| "bounds_exceeded")?))?;
    activate_connection(&conn)?;
    let tx=sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
    sql(tx.execute_batch(SQL))?;
    sql(tx.execute("INSERT INTO migrations VALUES(3,?1)",[hash(SQL.as_bytes())]))?;
    sql(tx.execute("INSERT INTO identity VALUES(1,?1,?2,'active')",params![import_binding(path,selected)?,state.broker.value()["store_uuid"].as_str().ok_or("quarantined")?]))?;
    let hash=digest(state.revision,"checkpoint","",image.len(),&image);
    sql(tx.execute("INSERT INTO journal VALUES(?1,'checkpoint','',?2,?3,?4)",params![state.revision as i64,hash,image.len() as i64,image]))?;
    water(&tx,&state,&hash)?; sql(tx.commit())?; sync_dir(path)?;
    physical_limits(path)?;
    let revision=state.revision;
    Ok(SqliteStore {conn,path:path.into(),_lease:lock,poisoned:Cell::new(false), statistics:Cell::default(), observation_clock:None,
        bounded:Some(Head {state,digest:hash,image_bytes:image.len(),checkpoint:revision,rows:0,tail_bytes:0,work:image.len(),acknowledged:revision})})
}

/// Bind the inode to the final path before selection. An ordinary writer
/// cannot be opened against the private stage, even with its new floor.
pub(super) fn stage_replacement(path: &Path, selected: &Path, state: DomainState) -> Result<RecoveryFloor> {
    let parent = path.parent().ok_or("control_custody")?;
    require(path != selected && selected.parent() == Some(parent) && path.is_absolute()
        && selected.file_name().is_some(), "control_replacement_path")?;
    let floor = import_floor(&state)?;
    match fs::symlink_metadata(path) {
        Ok(_) => (),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let building = path.with_extension("building");
            if building.exists() {
                climax_ipc::private_root(&building).map_err(|_| "control_custody")?;
                io(fs::remove_dir_all(&building))?;
                sync_dir(parent)?;
            }
            let mut store = create_bound(&building, selected, state.clone(), true)?;
            store.prepare_checkpoint_capacity()?;
            drop(store);
            io(fs::rename(&building, path))?;
            sync_dir(parent)?;
        },
        Err(_) => return Err("control_custody"),
    }
    require(marker_bytes(path)? == FORMAT, "control_replacement_conflict")?;
    let held = capture(path)?;
    let mut conn = sql(Connection::open_with_flags(held.database(), OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW))?;
    sql(conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;"))?;
    verify_import_connection(&mut conn, path, selected, &state, &floor)?;
    held.check().map_err(|_| "snapshot_inconclusive")?;
    sync_dir(path)?;
    sync_dir(parent)?;
    Ok(floor)
}

#[cfg(test)]
#[path = "checkpoint_tests.rs"]
pub(super) mod tests;
