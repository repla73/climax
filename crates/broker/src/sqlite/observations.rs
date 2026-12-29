//! Bounded process-local diagnostics. Counters saturate, reset on reopen, and
//! are never read by admission, authorization, floor publication or recovery.
use super::*;
use serde_json::{Value, json};

#[derive(Clone, Copy, Default)]
pub(super) struct Work {
    commits:u64, unchanged:u64, causes:[u64;11], floors:u64,
    time_only:u64, revision_only:u64, time_observations:u64,
    images:u64, image_bytes:u64, payload_bytes:u64,
    checkpoints:u64, checkpoint_ns:u64, checkpoint_failures:u64, rotations:[u64;5],
}
impl Work {
    pub(super) fn time_observation(&mut self) {self.time_observations=self.time_observations.saturating_add(1);}
    pub(super) fn unchanged(&mut self) {self.unchanged=self.unchanged.saturating_add(1);}
    pub(super) fn published_floor(&mut self) {self.floors=self.floors.saturating_add(1);}
    pub(super) fn committed(&mut self, old:&DomainState, next:&DomainState,
        image_bytes:usize, payload_bytes:usize, image:bool) {
        self.commits=self.commits.saturating_add(1);
        self.images=self.images.saturating_add(u64::from(image));
        self.image_bytes=self.image_bytes.saturating_add(if image {image_bytes as u64}else{0});
        self.payload_bytes=self.payload_bytes.saturating_add(payload_bytes as u64);
        // A genuine transition can have several causes, e.g. policy revocation
        // and cancellation. These counters intentionally overlap.
        let mut causes=[false;11];
        causes[0]=old.policy_selection!=next.policy_selection || old.native_policy!=next.native_policy;
        causes[1]=old.claims!=next.claims || old.operations.len()!=next.operations.len();
        for (id,op) in &old.operations {
            if let Some(new)=next.operations.get(id) {
                causes[2]|=op.attempts.len()!=new.attempts.len();
                causes[3]|=op.cancel_requested!=new.cancel_requested;
                causes[5]|=op.settlement!=new.settlement || op.prestart!=new.prestart;
                for (a,b) in op.attempts.iter().zip(&new.attempts) {
                    causes[4]|=a.consumption!=b.consumption || a.receipt!=b.receipt;
                    causes[5]|=a.settlement!=b.settlement;
                    causes[6]|=a.recoveries!=b.recoveries;
                }
            }
        }
        causes[7]=old.output_collections!=next.output_collections;
        causes[8]=old.nonces!=next.nonces || old.attempt_ids!=next.attempt_ids;
        causes[9]=old.legacy_links!=next.legacy_links || old.retry_aliases!=next.retry_aliases;
        causes[10]=old.fence_complete!=next.fence_complete || old.broker!=next.broker;
        // Classify time/revision-only writes without cloning an entire retained
        // image for telemetry. This does not suppress either kind of write.
        let other_equal=old.sequence==next.sequence && old.broker==next.broker
            && old.fence_complete==next.fence_complete && old.policy_selection==next.policy_selection
            && old.legacy_links==next.legacy_links && old.retry_aliases==next.retry_aliases
            && old.claims==next.claims && old.operations==next.operations
            && old.nonces==next.nonces && old.attempt_ids==next.attempt_ids
            && old.output_collections==next.output_collections;
        let time_only=other_equal && match (&old.native_policy,&next.native_policy) {
            (Some(Value::Object(a)),Some(Value::Object(b)))=>a.len()==b.len()
                && a.get("last_now_ms").and_then(Value::as_u64).is_some()
                && b.get("last_now_ms").and_then(Value::as_u64).is_some()
                && a.get("last_now_ms")!=b.get("last_now_ms")
                && a.iter().filter(|(key,_)|key.as_str()!="last_now_ms").all(|(key,value)|b.get(key)==Some(value)),
            _=>false,
        };
        self.time_only=self.time_only.saturating_add(u64::from(time_only));
        self.revision_only=self.revision_only.saturating_add(u64::from(old.revision!=next.revision
            && other_equal && old.native_policy==next.native_policy));
        for (count,changed) in self.causes.iter_mut().zip(causes) {*count=count.saturating_add(u64::from(changed));}
    }
    pub(super) fn rotation(&mut self,predicates:[bool;5]) {
        for (count,hit) in self.rotations.iter_mut().zip(predicates) {
            *count=count.saturating_add(u64::from(hit));
        }
    }
    pub(super) fn checkpoint(&mut self, elapsed:std::time::Duration, failed:bool) {
        self.checkpoints=self.checkpoints.saturating_add(1);
        self.checkpoint_ns=self.checkpoint_ns.saturating_add(elapsed.as_nanos().min(u64::MAX as u128) as u64);
        self.checkpoint_failures=self.checkpoint_failures.saturating_add(u64::from(failed));
    }
    fn value(self)->Value {
        json!({"committed_revisions":self.commits,"unchanged_transactions":self.unchanged,
            "committed_floor_publications":self.floors,"time_only_commits":self.time_only,
            "revision_only_commits":self.revision_only,"time_only_observations":self.time_observations,
            "commit_causes":{"policy_or_security_state":self.causes[0],"admission":self.causes[1],
                "permit":self.causes[2],"cancellation":self.causes[3],"physical_evidence":self.causes[4],
                "settlement_or_prestart":self.causes[5],"recovery_evidence":self.causes[6],
                "output_collection":self.causes[7],"replay_or_attempt_identity":self.causes[8],
                "retained_owner_mapping":self.causes[9],"broker_or_fence":self.causes[10]},
            "cause_counts_overlap":true,"persisted_images":self.images,
            "persisted_image_bytes":self.image_bytes,"journal_payload_bytes_written":self.payload_bytes,
            "checkpoint_calls":self.checkpoints,"checkpoint_wall_ns":self.checkpoint_ns,
            "checkpoint_failures":self.checkpoint_failures,
            "checkpoint_rotation_predicates":{"empty_delta":self.rotations[0],"tail_rows":self.rotations[1],
                "tail_bytes":self.rotations[2],"reconstruction_work":self.rotations[3],"delta_at_least_image":self.rotations[4]},
            "rotation_predicate_counts_overlap":true})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_distinguish_clock_only_from_security_state_without_retaining_payloads() {
        let corpus:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        let broker=Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
        let mut old=MemoryStore::new(broker,vec![],true).unwrap().snapshot().unwrap();
        // Classification-only inputs, not a native policy acceptance fixture.
        old.native_policy=Some(json!({"last_now_ms":1,"retained":"DO_NOT_EMIT"}));
        let mut next=old.clone();next.revision+=1;next.native_policy.as_mut().unwrap()["last_now_ms"]=json!(2);
        let mut work=Work::default();work.committed(&old,&next,10,10,true);work.published_floor();
        assert_eq!(work.value()["time_only_commits"],1);
        next.native_policy.as_mut().unwrap()["retained"]=json!("security_transition");
        work.committed(&old,&next,10,10,true);
        assert_eq!(work.value()["time_only_commits"],1);
        next=old.clone();next.revision+=1;work.committed(&old,&next,10,10,true);
        assert_eq!(work.value()["revision_only_commits"],1);
        assert_eq!(work.value()["committed_floor_publications"],1);
        assert!(!work.value().to_string().contains("DO_NOT_EMIT"));
        work.commits=u64::MAX;work.floors=u64::MAX;work.unchanged=u64::MAX;
        work.committed(&old,&next,10,10,true);work.published_floor();work.unchanged();
        assert_eq!((work.commits,work.floors,work.unchanged),(u64::MAX,u64::MAX,u64::MAX));
    }
}
impl SqliteStore {
    /// Only the durable wrapper calls this, after the new floor publication
    /// succeeds. Observation never acknowledges a commit or releases credit.
    pub(crate) fn observe_published_floor(&self) {self.observe(Work::published_floor);}
    pub(super) fn observe(&self, f:impl FnOnce(&mut Work)) {
        let mut value=self.statistics.get();f(&mut value);self.statistics.set(value);
    }
    /// Caller already owns this native store. This samples SQLite/metadata only:
    /// no transaction, checkpoint, time-floor advance or retained telemetry.
    pub fn storage_observation(&self)->Result<Value> {
        require(!self.poisoned.get(),"quarantined")?;
        check_identity(&self.conn,&self.path,"active")?;
        let floor=self.floor()?;
        let (rows,bytes)=self.history_totals()?;
        let page_size:i64=sql(self.conn.query_row("PRAGMA page_size",[],|r|r.get(0)))?;
        let pages:i64=sql(self.conn.query_row("PRAGMA page_count",[],|r|r.get(0)))?;
        let maximum:i64=sql(self.conn.query_row("PRAGMA max_page_count",[],|r|r.get(0)))?;
        let mut files=serde_json::Map::new();
        for name in ["broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm"] {
            let value=match fs::symlink_metadata(self.path.join(name)) {
                Ok(m)=>{
                    require(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1,"quarantined")?;
                    json!({"present":true,"bytes":m.len(),"allocated_bytes":m.blocks().saturating_mul(512)})
                },
                Err(e) if e.kind()==std::io::ErrorKind::NotFound && name!="broker.sqlite3"=>
                    json!({"present":false,"bytes":0,"allocated_bytes":0}),
                Err(_)=>return Err("snapshot_inconclusive"),
            };
            files.insert(name.into(),value);
        }
        Ok(json!({"schema":"climax.storage-observation/1","authorization_evidence":false,
            "scope":"current_writer_process","format":if self.is_checkpoint() {"climax.broker-store/2"}else{"climax.broker-store/1"},
            "high_water":{"revision":floor.revision,"sequence":floor.sequence,"claims":floor.claims,"attempts":floor.attempts},
            "history_rows":rows,"history_payload_bytes":bytes,"page_size":page_size,"database_pages":pages,"database_max_pages":maximum,
            "files":files,"work":self.statistics.get().value()}))
    }
}
