//! Historical M09 fixture verifier plus an independent separated-workload
//! one-shot launcher module. M09 simulation never produces production evidence.
#![cfg(target_os = "linux")]
pub mod protected;
pub mod admin;
pub mod execution_store;
pub mod workload;
pub mod capacity;
mod store;
mod verify;
use climax_contracts::{
    canonical::{canonical, hex, raw_digest, unhex},
    schema::Record,
    wire::digest,
};
use protected::{ProtectedHandle, SealedAuthorization, authentic, mac};
use serde_json::{Value, json};
use std::path::Path;
pub use store::Floor;
pub use verify::{FixtureInstallation, InstalledComponents};
pub const COMPONENT: &str = "climax-helper";
pub const CONTRACT_SCHEMA_ID: &str = climax_contracts::SCHEMA_ID;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub(crate) fn need(ok: bool, e: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(e.into()) }
}
/// Trusted fixture controls. These never describe OS operations or commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Simulation {
    Success,
    Failure,
    CancelDuringLaunch,
    CrashBeforeConsume,
    CrashAfterConsume,
    CrashDuringLaunch,
    LostAcknowledgement,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub authorization_digest: String,
    pub consumption: Option<Record>,
    pub receipt: Option<Record>,
    pub simulated_request: Option<Value>,
    pub cancelled_before_consume: bool,
    pub receipt_tag: Option<Vec<u8>>,
}
#[derive(Default, Clone)]
struct State {
    raw: Option<Vec<u8>>,
    consumption: Option<Record>,
    receipt: Option<Record>,
    request: Option<Value>,
    cancelled: bool,
}
impl State {
    fn apply(&mut self, e: &Value, seq: u64, i: &FixtureInstallation) -> Result<()> {
        let kind = e["kind"].as_str().ok_or("invalid_history")?;
        match kind {
            "consume" | "cancel_before" => {
                need(self.raw.is_none() && seq == 1, "invalid_history")?;
                let raw = unhex(e["authorization_hex"].as_str().ok_or("invalid_history")?)?;
                climax_contracts::wire::decode(&raw, "helper-authorization", true)?;
                self.raw = Some(raw);
                if kind == "cancel_before" {
                    self.cancelled = true;
                    return Ok(());
                }
                let t = i.permit.value();
                self.consumption = Some(climax_contracts::wire::record(
                    json!({"schema":if t["schema"]=="climax.t1/2"{"climax.consumption/2"}else{"climax.consumption/1"},"owner":t["owner"],"attempt_id":t["attempt_id"],"permit_digest":digest("permit",t)?,"endpoint":t["endpoint"],"sequence":seq*4,"possible_start":true}),
                    "consumption",
                )?);
                self.make_receipt(seq, i, "possible_start", "unknown", false, false)?;
            }
            "possible_launch" => {
                need(
                    self.consumption.is_some()
                        && self.request.is_none()
                        && !self.cancelled
                        && seq == 2,
                    "invalid_history",
                )?;
                self.request = Some(i.launch_request());
                self.make_receipt(seq, i, "possible_start", "unknown", false, false)?;
            }
            "success" | "failure" | "cancel_during" => {
                need(
                    self.request.is_some()
                        && seq == 3
                        && self.receipt.as_ref().unwrap().value()["facts"]["exit"] == "unknown",
                    "invalid_history",
                )?;
                self.cancelled = kind == "cancel_during";
                self.make_receipt(
                    seq,
                    i,
                    "started",
                    if kind == "success" {
                        "zero"
                    } else if kind == "failure" {
                        "nonzero"
                    } else {
                        "signal"
                    },
                    true,
                    self.cancelled,
                )?;
            }
            "cancel" => {
                need(
                    self.consumption.is_some() && !self.cancelled,
                    "invalid_history",
                )?;
                self.cancelled = true;
                let prior = self.receipt.as_ref().unwrap().value();
                let start = prior["facts"]["start"].as_str().unwrap().to_owned();
                let exit = prior["facts"]["exit"].as_str().unwrap().to_owned();
                let complete = exit != "unknown";
                self.make_receipt(seq, i, &start, &exit, complete, true)?;
            }
            _ => return Err("invalid_history".into()),
        }
        Ok(())
    }
    fn make_receipt(
        &mut self,
        seq: u64,
        i: &FixtureInstallation,
        start: &str,
        exit: &str,
        complete: bool,
        cancel: bool,
    ) -> Result<()> {
        let p = i.plan.value();
        let t = i.permit.value();
        // Simulations produce empty output. Required semantic proof stays unknown.
        let semantic = p["bounds"]["required_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "semantic");
        self.receipt = Some(climax_contracts::wire::record(
            json!({"schema":if p["schema"]=="climax.plan/2"{"climax.receipt/2"}else{"climax.receipt/1"},"writer_role":"helper","writer":t["endpoint"],"owner":p["owner"],"attempt_id":t["attempt_id"],"plan_digest":t["plan_digest"],"invocation_digest":p["invocation_digest"],"consumption_digest":digest("consumption",self.consumption.as_ref().unwrap().value())?,"sequence":seq*4+1,
        "facts":{"start":start,"exit":exit,"output":if complete{"proven"}else{"unknown"},"truncated":false,"cleanup":if complete{"proven"}else{"unknown"},"residue":if complete{"none"}else{"unknown"},"publication":"not_applicable","semantic":if semantic{"unknown"}else{"not_required"},"cancel":if cancel {if complete && exit=="signal"{"confirmed"}else{"requested"}}else{"none"},"absence_proof":null,"transfer_receipt":null},"stdout":{"retained_bytes":0,"digest":raw_digest(b"")},"stderr":{"retained_bytes":0,"digest":raw_digest(b"")}}),
            "receipt",
        )?);
        Ok(())
    }
}
pub struct Helper {
    installation: FixtureInstallation,
    store: store::Store,
    state: State,
}
impl Helper {
    pub fn create(root: &Path, installation: FixtureInstallation) -> Result<Self> {
        let store = store::Store::create(root, &installation)?;
        Ok(Self {
            installation,
            store,
            state: State::default(),
        })
    }
    pub fn open(root: &Path, installation: FixtureInstallation, minimum: &Floor) -> Result<Self> {
        let store = store::Store::open(root, &installation, minimum)?;
        let mut state = State::default();
        for (n, e) in store.events.iter().enumerate() {
            state.apply(e, n as u64 + 1, &installation)?;
        }
        Ok(Self {
            installation,
            store,
            state,
        })
    }
    pub fn floor(&self) -> Floor {
        self.store.floor.clone()
    }
    fn append(&mut self, e: Value) -> Result<()> {
        let mut next = self.state.clone();
        next.apply(&e, self.store.floor.sequence + 1, &self.installation)?;
        self.store.append(e)?;
        self.state = next;
        Ok(())
    }
    fn check(&self, a: &SealedAuthorization, h: &[ProtectedHandle]) -> Result<Vec<u8>> {
        let raw = a.verify(&self.installation.broker_key)?;
        if let Some(old) = &self.state.raw {
            need(*old == raw, "retry_conflict")?;
        }
        self.installation.authorization(&raw, h)?;
        Ok(raw)
    }
    /// One-use entrance. After any durable consume, every replay is observation.
    /// Simulation selection belongs to the fixture harness, never authorization data.
    pub fn submit(
        &mut self,
        a: &SealedAuthorization,
        h: &[ProtectedHandle],
        now_ms: i64,
        simulation: Simulation,
    ) -> Result<Evidence> {
        need(
            self.installation.plan.value()["schema"] != "climax.plan/2",
            "current_policy_required",
        )?;
        self.submit_inner(a, h, now_ms, simulation)
    }
    /// Protected local peer entrance. Descriptor transfer/provisioning belongs
    /// to the trusted launcher; both the pinned OS peer and sealed MAC are checked.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_online_from_peer(
        &mut self,
        peer: &climax_ipc::Peer,
        stream: &std::os::unix::net::UnixStream,
        a: &SealedAuthorization,
        h: &[ProtectedHandle],
        time: climax_contracts::authorization::Time,
        simulation: Simulation,
        reader: &impl climax_host_channel::online::CurrentPolicyReader,
    ) -> Result<Evidence> {
        peer.verify_std(stream)?;
        self.submit_online(a, h, time, simulation, reader)
    }
    pub fn submit_online(
        &mut self,
        a: &SealedAuthorization,
        h: &[ProtectedHandle],
        time: climax_contracts::authorization::Time,
        simulation: Simulation,
        reader: &impl climax_host_channel::online::CurrentPolicyReader,
    ) -> Result<Evidence> {
        let raw = self.check(a, h)?;
        let request = climax_contracts::native::Record::decode(&raw, "helper-authorization", true)?;
        if self.state.raw.is_none() {
            climax_host_channel::online::verify_execution(reader, &request, time)?;
        }
        self.submit_inner(a, h, i64::try_from(time.now_ms)?, simulation)
    }
    fn submit_inner(
        &mut self,
        a: &SealedAuthorization,
        h: &[ProtectedHandle],
        now_ms: i64,
        simulation: Simulation,
    ) -> Result<Evidence> {
        let raw = self.check(a, h)?;
        if self.state.raw.is_some() {
            return self.evidence();
        }
        self.installation.fresh(now_ms)?;
        if simulation == Simulation::CrashBeforeConsume {
            return Err("fixture_crash_before_consume".into());
        }
        self.append(json!({"kind":"consume","authorization_hex":hex(&raw)}))?;
        if simulation == Simulation::CrashAfterConsume {
            return Err("fixture_crash_after_consume".into());
        }
        self.append(json!({"kind":"possible_launch"}))?;
        if simulation == Simulation::CrashDuringLaunch {
            return Err("fixture_crash_during_launch".into());
        }
        self.append(json!({"kind":match simulation{Simulation::Failure=>"failure",Simulation::CancelDuringLaunch=>"cancel_during",_=>"success"}}))?;
        if simulation == Simulation::LostAcknowledgement {
            return Err("fixture_lost_acknowledgement".into());
        }
        self.evidence()
    }
    /// Exact broker-authenticated cancellation. A pre-consume fence has no physical
    /// receipt; post-consume cancellation never claims broker no-T1 absence.
    pub fn cancel_from_peer(
        &mut self,
        peer: &climax_ipc::Peer,
        stream: &std::os::unix::net::UnixStream,
        a: &SealedAuthorization,
        h: &[ProtectedHandle],
    ) -> Result<Evidence> {
        peer.verify_std(stream)?;
        self.cancel(a, h)
    }
    pub fn cancel(&mut self, a: &SealedAuthorization, h: &[ProtectedHandle]) -> Result<Evidence> {
        let raw = self.check(a, h)?;
        if self.state.raw.is_none() {
            self.append(json!({"kind":"cancel_before","authorization_hex":hex(&raw)}))?;
        } else if !self.state.cancelled {
            self.append(json!({"kind":"cancel"}))?;
        }
        self.evidence()
    }
    fn evidence(&self) -> Result<Evidence> {
        let raw = self.state.raw.as_ref().ok_or("absent_not_proof")?;
        let tag = self.state.receipt.as_ref().map(|r| {
            mac(
                &self.installation.helper_key,
                if r.value()["schema"] == "climax.receipt/2" {
                    b"climax.native.helper-receipt/2\0"
                } else {
                    b"Climax/M09/helper-receipt/1\0"
                },
                r.original_bytes(),
            )
            .to_vec()
        });
        Ok(Evidence {
            authorization_digest: raw_digest(raw),
            consumption: self.state.consumption.clone(),
            receipt: self.state.receipt.clone(),
            simulated_request: self.state.request.clone(),
            cancelled_before_consume: self.state.cancelled && self.state.consumption.is_none(),
            receipt_tag: tag,
        })
    }
    /// Authenticate caller-carried receipt bytes against retained helper-owned truth.
    /// No insertion/update API exists for caller receipts. Clones cannot mutate state.
    pub fn verify_receipt(&self, original: &[u8], tag: &[u8]) -> Result<()> {
        climax_contracts::wire::decode(original, "receipt", true)?;
        need(
            self.store
                .events
                .iter()
                .enumerate()
                .try_fold(State::default(), |mut s, (n, e)| -> Result<_> {
                    s.apply(e, n as u64 + 1, &self.installation)?;
                    Ok(s)
                })?
                .receipt
                .as_ref()
                .is_some_and(|r| r.original_bytes() == original),
            "receipt_mismatch",
        )?;
        need(
            authentic(
                tag,
                &mac(
                    &self.installation.helper_key,
                    if self.installation.plan.value()["schema"] == "climax.plan/2" {
                        b"climax.native.helper-receipt/2\0"
                    } else {
                        b"Climax/M09/helper-receipt/1\0"
                    },
                    original,
                ),
            ),
            "receipt_authentication",
        )
    }
    /// Secret-free fixture evidence serialization; terminal settlement is absent.
    pub fn evidence_bytes(e: &Evidence) -> Result<Vec<u8>> {
        canonical(&json!({"schema":"climax.m09-fixture-evidence/1","authorization_digest":e.authorization_digest,"consumption_hex":e.consumption.as_ref().map(|r|hex(r.original_bytes())),"receipt_hex":e.receipt.as_ref().map(|r|hex(r.original_bytes())),"simulated_request":e.simulated_request,"cancelled_before_consume":e.cancelled_before_consume,"receipt_tag":e.receipt_tag.as_ref().map(|x|hex(x)),"terminal":false})).map_err(Into::into)
    }
}
