//! Complete /1 history proof. A compact /2 checkpoint is never history export.
//! These primitives convey no migration/admission authority. The installer must
//! independently protect their manifest through the root-custody bridge.
use super::*;
use serde_json::{Value,json};

pub(super) const MANIFEST: &str="climax.broker-history-archive/1";

fn floor_value(f:&RecoveryFloor)->Value {
    json!({"revision":f.revision,"sequence":f.sequence,"claims":f.claims,
        "attempts":f.attempts,"digest":f.digest})
}

/// Stream every original encoded row, with length framing and a separate hash
/// domain. No decode/re-encode substitutes for the original historical bytes.
fn ordered_digest(conn:&Connection)->Result<(String,u64,u64)> {
    let mut hash=Sha256::new();hash.update(b"climax.broker-history-rows/1\0");
    let mut count=0u64;let mut bytes=0u64;
    let mut query=sql(conn.prepare("SELECT revision,predecessor,digest,image FROM history ORDER BY revision"))?;
    let mut rows=sql(query.query([]))?;
    while let Some(row)=sql(rows.next())? {
        let revision:i64=sql(row.get(0))?;
        require(revision>=0 && revision as u64==count,"quarantined_history")?;
        hash.update((revision as u64).to_be_bytes());
        for column in [1,2] {
            let value:String=sql(row.get(column))?;
            hash.update((value.len() as u64).to_be_bytes());hash.update(value.as_bytes());
        }
        let image=row_image(row,3)?;
        hash.update((image.len() as u64).to_be_bytes());hash.update(image);
        count=count.checked_add(1).ok_or("bounds_exceeded")?;
        bytes=bytes.checked_add(image.len() as u64).ok_or("bounds_exceeded")?;
    }
    Ok((climax_contracts::canonical::hex(&hash.finalize()),count,bytes))
}

/// Reuse the exact native replay implementation before computing an archive
/// proof. The independent floor must match the fenced source head: a pending
/// native floor publication is recovered as its original transaction first.
pub(super) fn prove(conn:&mut Connection, broker:&Record, independent:&RecoveryFloor)->Result<Value> {
    require(check_schema_for_format(conn,Some(false))?==2,"migration_legacy_schema")?;
    // A quarantined archive intentionally has a distinct container identity.
    // Preserve the native active-writer check; verify archive ownership against
    // the original records and independent floor without granting active identity.
    let (container,mode):(String,String)=sql(conn.query_row(
        "SELECT container_id,mode FROM identity WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?))))?;
    require((mode=="active" && broker.value()["store_uuid"]==container)
        || (mode=="backup" && container=="backup"),"migration_archive_identity")?;
    // Refuse an omitted/extra history row before decoding every retained image.
    let count:i64=sql(conn.query_row("SELECT count(*) FROM history",[],|r|r.get(0)))?;
    require(count>=0 && count as u64==independent.revision.checked_add(1).ok_or("bounds_exceeded")?,"quarantined_history")?;
    let replay=recover_replay(conn,None,true)?;
    require(replay.state.broker==*broker,"stale_identity")?;
    independent.matches_history(conn,&replay.state)?;
    require(RecoveryFloor::of(&replay.state,replay.digest)==*independent,"migration_source_floor_pending")?;
    let (rows_digest,row_count,payload_bytes)=ordered_digest(conn)?;
    require(row_count==independent.revision.checked_add(1).ok_or("bounds_exceeded")?,"quarantined_history")?;
    let image=codec::encode(&replay.state)?;
    let sqlite_source:String=sql(conn.query_row("SELECT sqlite_source_id()",[],|r|r.get(0)))?;
    Ok(json!({"schema":MANIFEST,"owner":broker.value(),"old_independent_floor":floor_value(independent),
        "history":{"row_count":row_count,"payload_bytes":payload_bytes,"ordered_rows_sha256":rows_digest},
        "logical_head":{"encoded_bytes":image.len(),"sha256":hash(&image)},
        "sqlite":{"application_id":1129073972,"user_version":2,"source_id":sqlite_source,
            "migrations":[{"version":1,"source_sha256":hash(M1.as_bytes())},{"version":2,"source_sha256":hash(M2.as_bytes())}]},
        "retrieval":"climax.broker-history-query/1"}))
}

/// The caller must retain the archive's protected manifest, custody pins and
/// read lease. An invocation checks the complete chain, including rows earlier
/// than the requested revision; latest-head-only checking is never sufficient.
pub(super) fn revision(conn:&mut Connection, broker:&Record, independent:&RecoveryFloor,
    expected_proof:&Value, requested:u64)->Result<DomainState> {
    require(prove(conn,broker,independent)?==*expected_proof,"migration_archive_changed")?;
    require(requested<=independent.revision,"history_revision_absent")?;
    let raw:Vec<u8>=sql(conn.query_row("SELECT image FROM history WHERE revision=?1",
        [i64::try_from(requested).map_err(|_|"bounds_exceeded")?],|r|r.get(0)))?;
    codec::decode(&raw)
}

impl SqliteStore {
    pub(crate) fn legacy_history_proof(&mut self, independent:&RecoveryFloor)->Result<Value> {
        require(!self.poisoned.get() && !self.is_checkpoint(),"migration_legacy_required")?;
        check_identity(&self.conn,&self.path,"active")?;
        let broker=self.snapshot()?.broker;
        prove(&mut self.conn,&broker,independent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    struct Fixture {root:PathBuf,broker:Record}
    impl Fixture {
        fn new()->Self {
            static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
            let root=std::env::temp_dir().join(format!("archive-{}-{}",std::process::id(),
                NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let corpus:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
            let broker=Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
            Self{root,broker}
        }
        fn store(&self)->SqliteStore {SqliteStore::create_synthetic(&self.root.join("source"),self.broker.clone(),vec![],true).unwrap()}
    }
    impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.root).unwrap();}}
    #[test]
    fn every_original_revision_is_retrievable_and_earlier_tampering_is_rejected() {
        let f=Fixture::new();let mut store=f.store();let mut expected=vec![store.snapshot().unwrap()];
        for i in 0..6 {
            store.transaction(i,|s|{s.sequence()?;Ok(())}).unwrap();
            expected.push(store.snapshot().unwrap());
        }
        let floor=store.floor().unwrap();let proof=store.legacy_history_proof(&floor).unwrap();
        assert_eq!(proof["history"]["row_count"],7);
        let mut archive=store.backup(&f.root.join("archive")).unwrap();
        for (i,expected) in expected.iter().enumerate() {
            assert_eq!(revision(&mut archive.inner.conn,&f.broker,&floor,&proof,i as u64).unwrap(),*expected);
        }
        // Subsequent live writes cannot change the retained archive or floor.
        store.transaction(6,|s|{s.sequence()?;Ok(())}).unwrap();
        assert_eq!(prove(&mut archive.inner.conn,&f.broker,&floor).unwrap(),proof);
        archive.inner.conn.execute("UPDATE history SET digest=?1 WHERE revision=2",["f".repeat(64)]).unwrap();
        assert!(revision(&mut archive.inner.conn,&f.broker,&floor,&proof,6).is_err());
        assert_eq!(store.floor().unwrap().revision,7);
    }
    #[test]
    fn wrong_floor_missing_row_and_incomplete_source_floor_are_refused() {
        for damage in ["old_floor","digest","omitted_row","duplicate_schema"] {
            let f=Fixture::new();let mut store=f.store();
            store.transaction(0,|s|{s.sequence()?;Ok(())}).unwrap();
            let mut floor=store.floor().unwrap();
            match damage {
                "old_floor"=>{floor.revision=0;},
                "digest"=>{floor.digest="a".repeat(64);},
                "omitted_row"=>{store.conn.execute("DELETE FROM history WHERE revision=0",[]).unwrap();},
                "duplicate_schema"=>{store.conn.execute_batch("CREATE TABLE extra_history AS SELECT * FROM history;").unwrap();},
                _=>unreachable!(),
            }
            assert!(store.legacy_history_proof(&floor).is_err(),"{damage}");
        }
    }
}
