//! Executes the shared accepted M03 scenarios at the exact transaction seam.
//! The closure runs once against the model; its complete candidate/error is then
//! checked by SQLite. Domain images are compared and SQLite is restarted after
//! every transaction, including rejection. Separate independent automaton scenarios
//! in scenarios.rs also check the broker-visible outcomes of 3,072 commands.
use climax_broker::{
    sqlite::SqliteStore,
    store::{DomainState, DomainStore, MemoryStore},
};
use climax_contracts::{Result, schema::Record};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
pub struct MirrorStore {
    model: MemoryStore,
    sqlite: Option<SqliteStore>,
    path: PathBuf,
    genesis: (Record, Vec<Record>, bool),
    history: Vec<(u64, DomainState)>,
    fail: bool,
}
impl MirrorStore {
    pub fn new(broker: Record, foreign: Vec<Record>, fence: bool) -> Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = PathBuf::from(
            std::env::var_os("CLIMAX_TEST_ROOT")
                .expect("explicit task-owned CLIMAX_TEST_ROOT required"),
        );
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(format!(
            "differential-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let genesis = (broker.clone(), foreign.clone(), fence);
        let model = MemoryStore::new(broker.clone(), foreign.clone(), fence)?;
        let sqlite = SqliteStore::create_synthetic(&path, broker, foreign, fence)?;
        Ok(Self {
            model,
            sqlite: Some(sqlite),
            path,
            genesis,
            history: vec![],
            fail: false,
        })
    }
    pub fn fail_next_commit(&mut self) {
        self.model.fail_next_commit();
        self.fail = true;
    }
}
impl DomainStore for MirrorStore {
    fn snapshot(&self) -> Result<DomainState> {
        let model = self.model.snapshot();
        let durable = self.sqlite.as_ref().unwrap().snapshot();
        assert_eq!(model, durable);
        durable
    }
    fn transaction<T>(
        &mut self,
        revision: u64,
        change: impl FnOnce(&mut DomainState) -> Result<T>,
    ) -> Result<T> {
        let mut candidate = None;
        let mut callback_verdict = Ok(());
        let result = self.model.transaction(revision, |s| {
            let result = change(s);
            candidate = Some(s.clone());
            callback_verdict = result.as_ref().map(|_| ()).map_err(|e| *e);
            result
        });
        let verdict = result.as_ref().map(|_| ()).map_err(|e| *e);
        if verdict.is_ok() {
            self.history.push((revision, candidate.clone().unwrap()));
        }
        let durable = self.sqlite.as_mut().unwrap().transaction(revision, |s| {
            if let Some(candidate) = candidate {
                *s = candidate;
            }
            if self.fail && callback_verdict.is_ok() {
                Err("quarantined")
            } else {
                callback_verdict
            }
        });
        if self.fail && verdict == Err("quarantined") {
            self.fail = false;
        }
        assert_eq!(verdict, durable);
        let store = self.sqlite.take().unwrap();
        let floor = store.floor().unwrap();
        let broker = store.snapshot().unwrap().broker().clone();
        drop(store);
        self.sqlite = Some(SqliteStore::open(&self.path, &broker, &floor).unwrap());
        self.snapshot().unwrap();
        result
    }
}
impl Drop for MirrorStore {
    fn drop(&mut self) {
        drop(self.sqlite.take());
        std::fs::remove_dir_all(&self.path).unwrap();
    }
}

impl Clone for MirrorStore {
    fn clone(&self) -> Self {
        // Independent synthetic branch for the M03 matching-revision regression;
        // never clone or share the mutable SQLite file/lease.
        let (broker, foreign, fence) = self.genesis.clone();
        let mut other = Self::new(broker, foreign, fence).unwrap();
        for (rev, state) in &self.history {
            other
                .sqlite
                .as_mut()
                .unwrap()
                .transaction(*rev, |s| {
                    *s = state.clone();
                    Ok(())
                })
                .unwrap();
        }
        other.model = self.model.clone();
        other.history = self.history.clone();
        other
    }
}
