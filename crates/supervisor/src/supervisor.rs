//! Serialized physical control. A control event and its exact response commit together.
use crate::{
    Result, err,
    model::{MAX_WIRE, SyntheticContext, key},
    native::{self, Prepared, Running},
    need, number,
    storage::ReceiptStore,
    text,
};
use climax_contracts::{
    canonical::{hex, unhex},
    wire::digest,
};
use serde_json::{Value, json};
use crate::launch_failure::{LaunchFailure, LaunchResult};
use std::time::{Duration, Instant};
struct Active {
    key: String,
    prepared: Prepared,
    running: Running,
    index: usize,
    deadline: Instant,
    eof: [bool; 2],
    output_failed: bool,
    cleanup_started: Option<Instant>,
    residue_reported: bool,
}
#[cfg(target_os = "linux")]
#[derive(Default, Clone)]
pub(crate) struct ActiveStop(std::sync::Arc<std::sync::Mutex<StopSlot>>);
#[cfg(target_os = "linux")]
#[derive(Default)]
struct StopSlot {
    issued: Option<IssuedStop>,
    // A separate broker connection can reach us before the writer publishes
    // the pidfd. Only the exact, subsequently consumed T1 can bind a notice.
    early: std::collections::BTreeMap<String, bool>,
    binding: Option<String>,
}
#[cfg(target_os = "linux")]
struct IssuedStop {
    permit: String,
    target: native::StopHandle,
    requested: bool,
    closed: bool,
}
#[cfg(target_os = "linux")]
impl IssuedStop {
    fn signal(&self, force: bool) -> Result<()> {
        if let Some(target) = self.target.upgrade() {
            let mut target = target.lock().map_err(|_| "stop_fenced")?;
            if let Some(target) = target.as_mut() { target.signal(force)?; }
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
impl ActiveStop {
    // Select the writer's one possible T1 before waiting on durable
    // consumption. Unrelated notices cannot crowd out this permit.
    fn arm(&self, permit: String) -> Result<()> {
        let mut slot = self.0.lock().map_err(|_| "stop_fenced")?;
        slot.early.retain(|key, _| key == &permit);
        slot.binding = Some(permit);
        Ok(())
    }
    fn bind(&self, permit: &str, running: &mut Running) -> Result<()> {
        let mut slot = self.0.lock().map_err(|_| "stop_fenced")?;
        need(slot.binding.as_deref() == Some(permit), "stop_fenced")?;
        slot.binding = None;
        let target = running.independent_stop()?;
        let pending = slot.early.remove(permit);
        // One physical slot. No other in-flight initial launch can survive this bind.
        slot.early.clear();
        let requested = pending.is_some() || slot.issued.as_ref().is_some_and(|old| old.permit == permit && old.requested);
        slot.issued = Some(IssuedStop { permit: permit.to_owned(), target, requested, closed: false });
        if requested {
            running.stop()?;
            if pending == Some(true) {
                let issued = slot.issued.as_ref().ok_or("stop_fenced")?;
                issued.signal(true)?;
            }
        }
        Ok(())
    }
    pub(crate) fn notify(&self, permit: &str, force: bool) -> Result<bool> {
        let mut slot = self.0.lock().map_err(|_| "stop_fenced")?;
        if let Some(issued) = slot.issued.as_mut().filter(|s| s.permit == permit) {
            if issued.closed || (force && !issued.requested) { return Ok(false); }
            issued.requested = true;
            issued.signal(force)?;
            return Ok(true);
        }
        if slot.binding.as_deref().is_some_and(|bound| bound != permit) {
            return Ok(false);
        }
        if let Some(escalated) = slot.early.get_mut(permit) {
            *escalated |= force;
            return Ok(true);
        }
        if force || slot.issued.as_ref().is_some_and(|s| s.target.upgrade().is_some()) {
            return Ok(false);
        }
        need(slot.early.len() < climax_ipc::QUEUE, "queue_full")?;
        slot.early.insert(permit.to_owned(), false);
        Ok(true)
    }
    fn continue_with(&self, spawn: impl FnOnce() -> LaunchResult<Running>) -> LaunchResult<Option<Running>> {
        let mut slot = self.0.lock().map_err(|_| LaunchFailure::fixed("continuation_admission","stop_fenced"))?;
        let issued = slot.issued.as_mut().ok_or_else(|| LaunchFailure::fixed("continuation_admission","stop_fenced"))?;
        if issued.requested { return Ok(None); }
        let mut running = spawn()?;
        issued.target = running.independent_stop().map_err(LaunchFailure::at("native_post_spawn"))?;
        Ok(Some(running))
    }
    fn close_command(&self, more: bool) -> Result<()> {
        // At final exit the permit no longer has a physical target. Between
        // commands the same permit still fences the next launch.
        let mut slot = self.0.lock().map_err(|_| "stop_fenced")?;
        let issued = slot.issued.as_mut().ok_or("stop_fenced")?;
        issued.closed = !more;
        Ok(())
    }
    fn requested(&self) -> Result<bool> {
        Ok(self.0.lock().map_err(|_| "stop_fenced")?.issued.as_ref().is_some_and(|s| s.requested))
    }
}
pub struct Supervisor {
    store: ReceiptStore,
    active: Option<Active>,
    #[cfg(target_os = "linux")]
    pub(crate) active_stop: ActiveStop,
    fenced: bool,
    crash: Option<String>,
    linux_admissions_enabled: bool,
    pub(crate) birth_exclusion_enabled: bool,
    pub(crate) principal_exclusion_enabled: bool,
}
// The funded event already has two stream fields. Pair immediately available
// chunks without increasing either per-stream bound or delaying an idle flush.
// Larger historical backend chunks keep their own existing event.
fn drain_capture(rx:&mut tokio::sync::mpsc::Receiver<native::StreamEvent>,eof:&mut [bool;2],
    failed:&mut bool,mut persist:impl FnMut(&[Vec<u8>;2])->Result<()>)->Result<()> {
    let mut batch=[Vec::new(),Vec::new()];
    let mut closed=false;
    let mut ends=*eof;
    for _ in 0..16 {
        let message=match rx.try_recv() {
            Ok(m)=>m,
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)=>break,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)=>{closed=true;break;},
        };
        let stream=message.stream;
        need(stream<2 && !ends[stream] && message.bytes.len()<=8192,"native_output_lost")?;
        ends[stream]=message.eof;
        *failed |= message.failed;
        if message.bytes.is_empty() {continue;}
        if !batch[stream].is_empty() || batch[1-stream].len()+message.bytes.len()>8192 {
            persist(&batch)?;
            batch=[Vec::new(),Vec::new()];
        }
        batch[stream]=message.bytes;
    }
    if batch.iter().any(|bytes|!bytes.is_empty()) {persist(&batch)?;}
    need(!closed || ends==[true,true],"native_output_lost")?;
    *eof=ends;
    Ok(())
}

#[cfg(test)]
mod capture_batch_tests {
    use super::*;
    fn event(stream:usize,byte:u8,len:usize,eof:bool)->native::StreamEvent{
        native::StreamEvent{stream,bytes:vec![byte;len],eof,failed:false}
    }
    #[test]
    fn available_chunks_share_the_funded_event_and_preserve_each_stream() {
        let (tx,mut rx)=tokio::sync::mpsc::channel(8);
        for pair in [0,1] {
            tx.try_send(event(0,pair,4096,pair==1)).unwrap();
            tx.try_send(event(1,pair+2,4096,pair==1)).unwrap();
        }
        drop(tx);
        let mut rows=Vec::new();let mut eof=[false;2];let mut failed=false;
        drain_capture(&mut rx,&mut eof,&mut failed,|b|{rows.push(b.clone());Ok(())}).unwrap();
        assert_eq!(rows.len(),2);
        for (i,row) in rows.iter().enumerate() {
            assert_eq!(row[0],vec![i as u8;4096]);assert_eq!(row[1],vec![i as u8+2;4096]);
        }
        assert_eq!(eof,[true,true]);assert!(!failed);
    }
    #[test]
    fn short_batch_flushes_without_waiting_and_failed_commit_cannot_publish_eof() {
        let (tx,mut rx)=tokio::sync::mpsc::channel(4);
        tx.try_send(event(0,7,19,false)).unwrap();
        let mut eof=[false;2];let mut failed=false;
        drain_capture(&mut rx,&mut eof,&mut failed,|b|{
            assert_eq!(b[0],vec![7;19]);assert!(b[1].is_empty());Ok(())
        }).unwrap();
        tx.try_send(event(0,4,3,true)).unwrap();
        tx.try_send(event(1,5,3,true)).unwrap();
        drop(tx);
        assert_eq!(drain_capture(&mut rx,&mut eof,&mut failed,|_|Err("capacity_refused".into())),
            Err("capacity_refused".into()));
        assert_eq!(eof,[false,false]);
        assert_eq!(drain_capture(&mut rx,&mut eof,&mut failed,|_|Ok(())),Err("native_output_lost".into()));
    }
}
impl Supervisor {
    pub fn new(mut store: ReceiptStore, crash: Option<String>) -> Result<Self> {
        native::initialize()?;
        #[cfg(target_os = "linux")]
        store.check_workload_binding()?;
        let fenced = store
            .state()
            .attempts
            .values()
            .any(|a| a.permit.is_some() && !a.physical_cleanup_proven());
        if fenced {
            let originals=store.state().attempts.iter()
                .filter(|(_,a)|a.permit.is_some() && !a.physical_cleanup_proven() && !a.recovery_unknown)
                .map(|(key,_)|key.clone()).collect::<Vec<_>>();
            for key in originals {store.append(json!({"kind":"reconcile","key":key}))?;}
        }
        Ok(Self {
            store,
            active: None,
            #[cfg(target_os = "linux")]
            active_stop: ActiveStop::default(),
            fenced,
            crash,
            linux_admissions_enabled: true,
            birth_exclusion_enabled: false,
            principal_exclusion_enabled: false,
        })
    }
    /// Trusted local provisioning control; only prevents future fresh starts.
    /// Retained receipt/status/replay and current physical cleanup stay owned.
    pub fn disable_linux_admissions(&mut self) {
        self.linux_admissions_enabled = false;
    }
    pub fn store(&self) -> &ReceiptStore {
        &self.store
    }
    pub fn context(&self) -> &SyntheticContext {
        self.store.context()
    }
    pub fn active(&self) -> bool {
        self.active.is_some()
    }
    // Reading the live tail is different from an unproven historical EOF.
    // Only the exact running attempt can have more output at this cursor.
    fn online_observation(&self, k: &str, q: &Value) -> Result<Value> {
        let attempt = self.store.state().attempts.get(k).ok_or("history_unavailable")?;
        if q["action"] == "collect" && number(&q["cursor"]) == attempt.batches.len() as u64
            && !self.fenced && self.active.as_ref().is_some_and(|a| a.key == k)
            && !attempt.recovery_unknown && matches!(attempt.state.as_str(), "possible_start" | "running")
            && attempt.receipt.as_ref().is_some_and(|r| r.value()["facts"]["output"] == "unknown")
        {
            return Err("output_pending".into());
        }
        attempt.response(q, self.store.floor().sequence * 4 + 2, self.context(), false)
    }
    pub(crate) fn retained_output(&self, owner:&Value, attempt:&str) -> Result<Vec<Value>> {
        let key=key(owner,attempt)?;
        let original=self.store.state().attempt(&key)?;
        need(original.physical_cleanup_proven()
            && original.plan.value()["owner"]==*owner, "retention_active")?;
        let mut batches=original.batches.clone();
        if original.receipt.as_ref().is_some_and(|receipt| receipt.value()["facts"]["output"]=="proven")
            && batches.last().is_none_or(|last|last["eof"]!=true)
        {
            batches.push(original.batch(batches.len() as u64)?);
        }
        Ok(batches)
    }
    pub(crate) fn retire_completed(&mut self, owner: &Value, now: i64, fenced: bool) -> Result<()> {
        let original = crate::recovery::owner_key(owner)?;
        let state = self.store.state();
        if let Some(active) = &self.active {
            need(state.attempt(&active.key)?.plan.value()["owner"] != *owner, "retention_active")?;
        }
        if state.fenced_checkpoint && state.prestarts.get(&original).is_some_and(|p| p["request"]["permit_hex"].is_null())
            && !state.attempts.values().any(|a| a.plan.value()["owner"] == *owner) {
            return Ok(());
        }
        if state.prestarts.contains_key(&original)
            || state.attempts.values().any(|a| a.plan.value()["owner"] == *owner)
        {
            self.store.compact_history(std::slice::from_ref(owner), now, fenced)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn maintain_retention(
        &mut self, now: i64, admit: impl FnOnce() -> Result<Option<bool>>,
    ) -> Result<()> {
        // The serialized owner can rule out work without a write admission.
        // Never retain a positive admission across ticks or across an await.
        let compact = self.store.retention_due(now);
        if !compact && !self.store.reclaim_due()? { return Ok(()); }
        let Some(fenced) = admit()? else { return Ok(()); };
        let result = if compact {
            self.store.compact_history(&[], now, fenced)
        } else {
            self.store.reclaim_free_pages()
        };
        match result {
            Err(error) if error == "capacity_refused" => Ok(()),
            result => result,
        }
    }
    pub fn update_quiescent(&self) -> bool {
        self.active.is_none() && self.store.state().attempts.values().all(|a| a.update_quiescent())
    }
    /// Deliberate update has no cancellation or cleanup side effect. A failure
    /// leaves the live owner fenced for forward recovery by its launcher.
    pub fn checkpoint_quiescent(&self) -> Result<()> {
        need(self.update_quiescent(), "update_busy")?;
        self.store.checkpoint()
    }
    fn fault(&self, point: &str) {
        if self.crash.as_deref() == Some(point) {
            std::process::abort();
        }
    }
    pub fn handle(
        &mut self,
        peer: &Value,
        t0_hex: &str,
        raw: &[u8],
        stdin: &[u8],
    ) -> Result<Value> {
        self.handle_with_current(peer, t0_hex, raw, stdin, None)
    }
    pub fn handle_online(
        &mut self,
        peer: &Value,
        t0_hex: &str,
        raw: &[u8],
        stdin: &[u8],
        reader: &impl climax_host_channel::online::CurrentPolicyReader,
        time: climax_contracts::authorization::Time,
    ) -> Result<Value> {
        let request = climax_contracts::native::Record::decode(raw, "supervisor-request", false)?;
        let action = request.value()["action"].as_str().ok_or("schema_invalid")?;
        let fresh = if ["prepare", "start"].contains(&action) {
            Some(climax_host_channel::online::verify_execution(
                reader, &request, time,
            )?)
        } else {
            None
        };
        need(self.context().online(), "unsupported_version")?;
        self.handle_with_current(
            peer,
            t0_hex,
            raw,
            stdin,
            fresh.as_ref().map(|f| f.identity()),
        )
    }
    pub(crate) fn handle_with_current(
        &mut self,
        peer: &Value,
        t0_hex: &str,
        raw: &[u8],
        stdin: &[u8],
        current_identity: Option<&Value>,
    ) -> Result<Value> {
        need(*peer == *self.context().peer(), "authority_denied")?;
        need(
            raw.len() <= MAX_WIRE && stdin.len() <= 131072,
            "bounds_exceeded",
        )?;
        let request = climax_contracts::wire::decode(raw, "supervisor-request", false)?;
        let q = request.value();
        if q["schema"] == "climax.supervisor-request/2"
            && (q["action"] == "prepare" || q["action"] == "start")
        {
            need(
                self.context().online() && current_identity.is_some(),
                "current_policy_required",
            )?;
        }
        let plan = climax_contracts::wire::decode(&unhex(text(&q["plan_hex"]))?, "plan", true)?;
        let t0 = climax_contracts::wire::decode(&unhex(t0_hex)?, "t0", true)?;
        self.context().bind(&plan, &t0)?;
        need(
            q["owner"] == plan.value()["owner"]
                && q["plan_digest"] == digest("plan", plan.value())?,
            "binding_mismatch",
        )?;
        need(
            (q["action"] == "start") == q["permit_hex"].is_string()
                && (q["action"] == "collect" || q["cursor"] == 0),
            "schema_invalid",
        )?;
        let k = key(&q["owner"], text(&q["attempt_id"]))?;
        let id = format!("{}:{}", k, text(&q["request_id"]));
        if let Some(old) = self.store.state().exchanges.get(&id) {
            need(old.request == raw, "retry_conflict")?;
            return Ok(old.response.clone());
        }
        let old = self.store.state().attempts.get(&k);
        if let Some(a) = old {
            need(a.plan == plan && a.t0 == t0, "binding_mismatch")?;
        }
        if self.context().production() && self.context().online()
            && matches!(text(&q["action"]), "status" | "collect") {
            need(stdin.is_empty(), "binding_mismatch")?;
            // The authenticated reply carries this same durable floor.
            // Polling or retrieving an output cursor makes no durable change.
            return self.online_observation(&k, q);
        }
        let fresh_start = q["action"] == "start" && old.is_some_and(|a| a.permit.is_none());
        let mut prepared = None;
        let preflight = (|| {
            if q["action"] == "prepare" || fresh_start {
                need(!self.fenced && self.active.is_none(), "unready")?;
                need(
                    self.context().linux.is_none() || self.linux_admissions_enabled,
                    "linux_admissions_disabled",
                )?;
                crate::decisions::check_plan(
                    plan.value(),
                    current_identity.unwrap_or(&self.context().value()["identity"]),
                    native::now_ms()? as i64,
                    true,
                    true,
                )?;
                #[cfg(target_os = "linux")]
                { prepared = Some(Prepared::new_bound(&plan, self.context(), stdin, self.store.workload_binding().cloned())?); }
                #[cfg(not(target_os = "linux"))]
                { prepared = Some(Prepared::new(&plan, self.context(), stdin)?); }
            } else {
                need(stdin.is_empty(), "binding_mismatch")?;
            }
            if q["action"] == "start" {
                need(
                    !self.fenced
                        && self.store.state().attempt(&k)?.state != "unknown"
                        && self.store.state().attempt(&k)?.state != "destroyed",
                    "unready",
                )?;
            }
            Ok(())
        })();
        let mut rejected = preflight.is_err();
        #[cfg(target_os = "linux")]
        if fresh_start && !rejected {
            let bytes = unhex(text(&q["permit_hex"]))?;
            self.active_stop.arm(climax_contracts::canonical::raw_digest(&bytes))?;
        }
        if rejected && !self.store.state().attempts.contains_key(&k) {
            return Err(preflight.err().unwrap());
        }
        if fresh_start && self.crash.as_deref() == Some("sqlite-full") {
            self.store.synthetic_full()?;
        }
        let mut event = json!({"kind":"control","request":std::str::from_utf8(raw).map_err(err)?,
            "t0_hex":t0_hex,"now_ms":native::now_ms()?,"rejected":rejected});
        if let Some(identity) = current_identity {
            event["current_identity"] = identity.clone();
        }
        let active = &mut self.active;
        let delayed = self.crash.as_deref() == Some("delay-cleanup");
        if let Err(e) = self.store.append_after_floor(event.clone(), |committed| {
            if !rejected && q["action"] == "cancel" && let Some(active) = active
                && active.key == k && committed.attempt(&k)?.cancelled {
                active.cleanup_started.get_or_insert(Instant::now());
                if !delayed { active.running.stop()?; }
            }
            Ok(())
        }) {
            // A domain rejection has not mutated the journal. Storage errors poison it.
            if q["action"] == "status" || !self.store.state().attempts.contains_key(&k) {
                return Err(e);
            }
            rejected = true;
            event["rejected"] = json!(true);
            self.store.append(event)?;
        }
        self.fault("after-control");
        let response = self
            .store
            .state()
            .exchanges
            .get(&id)
            .ok_or("missing_committed_response")?
            .response
            .clone();
        if !rejected && fresh_start {
            self.fault("after-consume");
            let mut launch = prepared.ok_or("missing_preparation")?;
            #[cfg(target_os = "linux")]
            { let a = self.store.state().attempt(&k)?;
              launch.authorize(a.permit.as_ref().ok_or("workload_permit")?, a.consumption.as_ref().ok_or("workload_consumption")?)?; }
            match launch.spawn(0, self.crash.as_deref() == Some("pidfd-failure")) {
                Ok(running) => {
                    let deadline = launch.execution_deadline();
                    self.active = Some(Active {
                        key: k.clone(),
                        prepared: launch,
                        running,
                        index: 0,
                        deadline,
                        eof: [false; 2],
                        output_failed: false,
                        cleanup_started: None,
                        residue_reported: false,
                    });
                    #[cfg(target_os = "linux")]
                    {
                        let permit = self.store.state().attempt(&k)?.permit.as_ref().ok_or("workload_permit")?;
                        #[cfg(test)] crate::storage::test_write_boundary("before_stop_bind");
                        self.active_stop.bind(&climax_contracts::canonical::raw_digest(permit.original_bytes()),
                            &mut self.active.as_mut().unwrap().running)?;
                    }
                    self.fault("after-spawn");
                    let identity = self.active.as_ref().unwrap().running.identity.clone();
                    if let Err(e) = self.store.append(
                        json!({"kind":"native","key":k,"identity":identity,"command_index":0}),
                    ) {
                        self.fenced = true;
                        let _ = self.active.as_mut().unwrap().running.stop();
                        return Err(e);
                    }
                    self.fault("after-native");
                }
                Err(failure) => {
                    // Consumption remains spent. Release only after the exact
                    // no-birth observation is durable. A lost proof stays fenced.
                    self.fenced = true;
                    let a = self.store.state().attempt(&k)?;
                    let receipt = a.receipt.as_ref().ok_or("invalid_transition")?.value();
                    let excluded = self.birth_exclusion_enabled && failure.excluded();
                    let event = if excluded {
                        json!({"kind":"birth_excluded","key":k,"consumption_digest":receipt["consumption_digest"]})
                    } else {
                        json!({"kind":"observe","key":k,"facts":receipt["facts"],"state":"unknown"})
                    };
                    let observed = self.store.append(event);
                    failure.report(&k, 0);
                    observed?;
                    if excluded && self.store.state().attempt(&k)?.physical_cleanup_proven() {
                        self.fenced = false;
                    }
                }
            }
        }
        Ok(response)
    }
    /// Authenticated M06 entrance only; immutable proof is committed by this writer.
    pub(crate) fn fence(&mut self, q: &Value) -> Result<Value> {
        need(!self.fenced && self.active.is_none(), "outcome_unknown")?;
        // Authenticate and validate the request before inspecting immutable cached proof.
        crate::model::keys(
            q,
            &[
                "schema",
                "sender",
                "recipient",
                "kind",
                "plan_hex",
                "t0_hex",
                "permit_hex",
                "attempt_id",
                "disposition",
                "reason_digest",
                "query_contract",
                "absent_predicate",
            ],
        )?;
        need(
            (q["schema"] == "climax.local-fence-request/1"
                || (self.context().online() && q["schema"] == "climax.local-fence-request/2"))
                && q["sender"] == *self.context().peer()
                && q["recipient"] == *self.context().writer()
                && matches!(q["kind"].as_str(), Some("retry" | "prestart" | "inspect_prestart")),
            "binding_mismatch",
        )?;
        climax_contracts::schema::validate(&q["attempt_id"], "id")?;
        climax_contracts::schema::validate(&q["reason_digest"], "digest")?;
        let plan = climax_contracts::wire::decode(
            &unhex(q["plan_hex"].as_str().ok_or("schema_invalid")?)?,
            "plan",
            true,
        )?;
        need((q["schema"] == "climax.local-fence-request/2")
            == (plan.value()["schema"] == "climax.plan/2"), "binding_mismatch")?;
        let t0 = climax_contracts::wire::decode(
            &unhex(q["t0_hex"].as_str().ok_or("schema_invalid")?)?,
            "t0",
            true,
        )?;
        let excluded = self.context().bind_fence(&plan, &t0, q)?;
        let k = key(
            &plan.value()["owner"],
            q["attempt_id"].as_str().ok_or("schema_invalid")?,
        )?;
        let owner = crate::recovery::owner_key(&plan.value()["owner"])?;
        let prior = if q["kind"] == "retry" {
            self.store.state().fences.get(&k)
        } else {
            self.store.state().prestarts.get(&owner)
        };
        if q["kind"] == "inspect_prestart" {
            need(q["permit_hex"].is_null() && q["disposition"] == "cancelled_before_start",
                "binding_mismatch")?;
            let proof = prior.ok_or("history_unavailable")?;
            let mut expected = q.clone();
            expected["kind"] = json!("prestart");
            need(climax_ipc::matches_original_fence(&proof["request"], &expected), "binding_mismatch")?;
            return Ok((**proof).clone());
        }
        if let Some(proof) = prior {
            need(climax_ipc::matches_original_fence(&proof["request"], q), "binding_mismatch")?;
            return Ok((**proof).clone());
        }
        let mut event = json!({"kind":"m06_fence","fence_request":q,"now_ms":native::now_ms()?});
        if excluded {
            need(self.principal_exclusion_enabled, "activation_capability")?;
            event["kind"] = json!("principal_exclusion");
        }
        self.store.append(event)?;
        self.fault("after-fence");
        let proof = if q["kind"] == "retry" {
            self.store.state().fences.get(&k)
        } else {
            self.store.state().prestarts.get(&owner)
        };
        Ok((**proof.ok_or("missing_fence")?).clone())
    }
    pub async fn tick(&mut self) -> Result<()> {
        self.tick_checked(|| Ok(())).await
    }
    /// Production supplies fresh custody admission at the actual continuation
    /// launch boundary, not on every output/deadline poll. Shutdown and local
    /// synthetic harnesses retain tick(); cancelled work cannot continue.
    pub async fn tick_checked(&mut self, mut admission: impl FnMut() -> Result<()>) -> Result<()> {
        let Some(mut active) = self.active.take() else {
            return Ok(());
        };
        let result = self.advance(&mut active, &mut admission).await;
        match result {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.active = Some(active);
                Ok(())
            }
            Err(e) => {
                self.fenced = true;
                let _ = active.running.stop();
                self.active = Some(active);
                Err(e)
            }
        }
    }
    async fn advance(&mut self, active: &mut Active, admission: &mut impl FnMut() -> Result<()>) -> Result<bool> {
        let capture=drain_capture(&mut active.running.rx,&mut active.eof,&mut active.output_failed,|batch|{
            let a=self.store.state().attempt(&active.key)?;
            let limits=&a.plan.value()["bounds"]["limits"];
            let room=|name:&str,retained:usize| (number(&limits[name]) as usize)
                .checked_sub(retained).ok_or("bounds_exceeded");
            let out=batch[0].len().min(room("stdout_bytes",a.stdout.len())?);
            let err=batch[1].len().min(room("stderr_bytes",a.stderr.len())?);
            let truncated=out<batch[0].len() || err<batch[1].len();
            if out>0 || err>0 || (truncated && !a.truncated) {
                self.store.append(json!({"kind":"output","key":active.key,
                    "stdout_hex":hex(&batch[0][..out]),"stderr_hex":hex(&batch[1][..err]),
                    "truncated":truncated}))?;
            }
            Ok(())
        });
        if let Err(error)=capture {active.output_failed=true;return Err(error);}
        let exit = active.running.exit()?;
        let now = Instant::now();
        let cancelled = self.store.state().attempt(&active.key)?.cancelled;
        #[cfg(target_os = "linux")]
        let stopping = self.active_stop.requested()?;
        #[cfg(not(target_os = "linux"))]
        let stopping = false;
        if (stopping || now >= active.deadline) && !cancelled {
            self.store
                .append(json!({"kind":"cancel","key":active.key}))?;
        }
        if exit.is_some() || cancelled || now >= active.deadline {
            let since = active.cleanup_started.get_or_insert(now);
            if self.crash.as_deref() != Some("delay-cleanup")
                || since.elapsed() >= Duration::from_millis(1500)
            {
                active.running.stop()?;
            }
        }
        let clean = active.running.cleanup()?;
        if let Some(exit) = exit
            && clean
            && active.eof == [true, true]
        {
            let exit_code=active.running.exit_code()?;
            let next = active.index + 1;
            let more = next < active.prepared.len() && (exit == "zero"
                || self.store.state().attempt(&active.key)?.plan.value()["invocation"]["sequence"] == "continue");
            #[cfg(target_os = "linux")]
            self.active_stop.close_command(more)?;
            #[cfg(target_os = "linux")]
            let interrupted = exit == "signal" && active.running.interrupted()?;
            #[cfg(not(target_os = "linux"))]
            let interrupted = exit == "signal";
            active.running.finish().await?;
            let mut event = json!({"kind":"command_exit","key":active.key,"command_index":active.index,"exit":exit,"exit_code":exit_code});
            #[cfg(target_os = "linux")]
            if let Some(completion) = active.running.completion_evidence()? { event["workload"] = completion; }
            self.store.append(event)?;
            #[cfg(target_os = "linux")]
            if self.active_stop.requested()? && !self.store.state().attempt(&active.key)?.cancelled {
                self.store.append(json!({"kind":"cancel","key":active.key}))?;
            }
            let a = self.store.state().attempt(&active.key)?;
            let continuation_allowed = more && !self.fenced
                && !active.residue_reported && Instant::now() < active.deadline;
            let continue_sequence = continuation_allowed && !a.cancelled;
            let mut continuation_failure = None;
            if continue_sequence {
                #[cfg(target_os = "linux")]
                let launch = admitted_continuation(admission, || self.active_stop.continue_with(|| active.prepared.spawn(next, false)));
                #[cfg(not(target_os = "linux"))]
                let launch = admitted_continuation(admission, || active.prepared.spawn(next, false).map(Some));
                match launch {
                    Ok(None) => { self.store.append(json!({"kind":"cancel","key":active.key}))?; }
                    Ok(Some(running)) => {
                        active.running = running;
                        active.deadline = active.deadline.min(active.prepared.execution_deadline());
                        active.index = next;
                        active.eof = [false; 2];
                        active.cleanup_started = None;
                        self.store.append(json!({"kind":"native","key":active.key,"identity":active.running.identity,"command_index":next}))?;
                        return Ok(false);
                    }
                    Err(failure) => {
                        // A rejected admission still fences custody. An authenticated
                        // no-birth reply only ends this sequence. tick_checked fences
                        // any subsequent failure to commit the physical observation.
                        if !failure.excluded() { self.fenced = true; }
                        continuation_failure = Some(failure);
                    }
                }
            }
            #[cfg(target_os = "linux")]
            if more { self.active_stop.close_command(false)?; }
            let a = self.store.state().attempt(&active.key)?;
            let all = next == active.prepared.len();
            let stop_on_failure =
                a.plan.value()["invocation"]["sequence"] == "stop_on_failure" && exit != "zero";
            let aggregate = if all || stop_on_failure {
                a.command_exits
                    .iter()
                    .find(|s| s.as_str() != "zero")
                    .map_or("zero", String::as_str)
            } else {
                "unknown"
            };
            let mut facts = a.receipt.as_ref().unwrap().value()["facts"].clone();
            facts["exit"] = json!(aggregate);
            facts["command_exit_codes"] = json!(a.command_exit_codes);
            facts["truncated"] = json!(a.truncated);
            facts["output"] = json!(if active.output_failed {
                "unknown"
            } else {
                "proven"
            });
            facts["cleanup"] = json!("proven");
            facts["residue"] = json!("none");
            // Intent remains durable even if the last command exited normally
            // before the stop took effect. Confirm only an interrupted command
            // or a cancellation that actually fenced an eligible next command.
            let confirmed = a.cancelled && (continuation_allowed || interrupted);
            facts["cancel"] = json!(if confirmed { "confirmed" } else { "none" });
            let state = if aggregate == "unknown" {
                "unknown"
            } else {
                "exited"
            };
            // The previous child's cleanup is not proof about a failed next
            // launch. A refused admission never invoked spawn.
            if continuation_failure.as_ref().is_some_and(|f| f.stage != "continuation_admission" && !f.excluded()) {
                facts["output"] = json!("unknown");
                facts["cleanup"] = json!("unknown");
                facts["residue"] = json!("unknown");
            }
            let observed = self.store
                .append(json!({"kind":"observe","key":active.key,"facts":facts,"state":state}));
            if let Some(failure) = continuation_failure {
                failure.report(&active.key, next);
            }
            observed?;
            self.fault("after-finish");
            if !self.store.state().attempt(&active.key)?.physical_cleanup_proven() {
                self.fenced = true;
            }
            return Ok(true);
        }
        if !active.residue_reported
            && active
                .cleanup_started
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(1))
        {
            let a = self.store.state().attempt(&active.key)?;
            let mut facts = a.receipt.as_ref().unwrap().value()["facts"].clone();
            facts["truncated"] = json!(a.truncated);
            facts["residue"] = json!(if active.running.residue_present()? {
                "present"
            } else {
                "unknown"
            });
            self.store.append(
                json!({"kind":"observe","key":active.key,"facts":facts,"state":"unknown"}),
            )?;
            // The active handle still excludes other admissions. The
            // observation stops this command sequence; a later proven
            // cleanup permits independent work without reviving the sequence.
            active.residue_reported = true;
        }
        Ok(false)
    }
    pub async fn shutdown(&mut self) -> Result<()> {
        let result = self.normal_shutdown().await;
        if result.is_err()
            && let Some(active) = &mut self.active
        {
            active.running.emergency_cleanup().await?;
        }
        result
    }
    async fn normal_shutdown(&mut self) -> Result<()> {
        if let Some(a) = &self.active
            && !self.store.state().attempt(&a.key)?.cancelled
        {
            self.store.append(json!({"kind":"cancel","key":a.key}))?;
        }
        let limit = Instant::now() + Duration::from_secs(3);
        while self.active.is_some() && Instant::now() < limit {
            self.tick().await?;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        need(self.active.is_none(), "outcome_unknown")?;
        self.store.checkpoint()
    }
}

fn admitted_continuation<T>(admission: &mut impl FnMut() -> Result<()>, spawn: impl FnOnce() -> LaunchResult<T>) -> LaunchResult<T> {
    admission().map_err(LaunchFailure::at("continuation_admission"))?;
    spawn()
}

#[cfg(all(test, target_os = "linux"))]
#[path = "continuation_tests.rs"]
mod native_continuation_tests;

#[cfg(test)]
mod continuation_tests {
    use super::*;
    #[test]
    fn every_continuation_has_fresh_admission_before_spawn() {
        let mut checks = 0;
        let mut spawns = 0;
        for allowed in [true, true, false] {
            let result = admitted_continuation(&mut || { checks += 1; need(allowed, "custody_changed") },
                || { spawns += 1; Ok(()) });
            assert_eq!(result.is_ok(), allowed);
        }
        assert_eq!(checks, 3);
        assert_eq!(spawns, 2, "failed custody must prevent the next command");
    }
}
