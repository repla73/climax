//! Explicit production host-root physical owner. This is not the M09 simulator.
//!
//! The installed entry authenticates the fixed root policy, current executable
//! pins, OS peer and protected policy-reader channel before constructing these
//! values. No wire field can create an Installation, a consumed launch token or
//! an OS process. Ordinary host-user/separated-workload admission is unchanged.
//! Root can compromise same-host controls; custody and receipts do not promise
//! protection from a deliberately authorized root child.
use crate::{Result, need, protected::{ProtectedHandle, authentic, mac, read_sealed}};
use climax_contracts::{
    authorization::{self as az, Time},
    canonical::{canonical, committed, hex, raw_digest, unhex},
    native::{self as n, Record},
    schema,
};
use climax_host_channel::online::{CurrentPolicyReader, verify_execution};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, BTreeSet}, path::Path};
mod store;
mod capacity;
mod checkpoint;
mod prestart;
mod reservation;
mod retention;
pub use reservation::CAPABILITY as RESERVATION_CAPABILITY;
mod installation;
pub(crate) use installation::prepare_successor_store;
pub mod policy_update;
pub mod launcher;
pub use store::Floor;
pub const PROFILE_REF: &str = "climax-linux-host-root-verity-v1";
pub const PROFILE: &[u8] = include_bytes!("../../../schemas/climax/v1/linux-host-root-profile.json");
pub const MAX_ATTEMPTS: usize = 256;
pub const MAX_OUTPUT: usize = 65_536;
pub const MAX_OUTPUT_EVENT: usize = 16_384;

pub(crate) fn keys(value: &Value, expected: &[&str]) -> Result<()> {
    need(value.as_object().is_some_and(|m| m.len() == expected.len()
        && expected.iter().all(|k| m.contains_key(*k))), "admin_schema")
}
fn string(value: &Value) -> Result<&str> { value.as_str().ok_or_else(|| "admin_schema".into()) }
fn rec_hex(value: &Value, field: &str, definition: &str) -> Result<Record> {
    Ok(Record::decode(&unhex(string(&value[field])?)?, definition, true)?)
}
fn stable_component(component: &Value) -> Value {
    json!({"ref":component["ref"],"generation":component["generation"],
        "store_uuid":component["store_uuid"],"store_generation":component["store_generation"]})
}
/// Trusted installed input only. The production entry loads this from its fixed
/// root-owned policy; it must never decode this from an execution request.
#[derive(Clone)]
pub struct Installation { value: Value }
impl Installation {
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let value = committed(raw)?;
        keys(&value, &["schema","enabled","broker","helper","identity","ceiling","target"])?;
        need(value["schema"] == "climax.admin-installation/1"
            && value["enabled"].is_boolean(), "admin_installation")?;
        for role in ["broker", "helper"] { schema::validate(&value[role], "component")?; }
        need(value["broker"]["ref"] != value["helper"]["ref"]
            && value["broker"]["store_uuid"] != value["helper"]["store_uuid"], "admin_identity_collision")?;
        let identity = &value["identity"];
        keys(identity, &["host_ref","host_generation","run_as","profile"])?;
        schema::validate(&identity["host_ref"], "id")?;
        schema::validate(&identity["host_generation"], "generation")?;
        keys(&identity["run_as"], &["ref","generation"])?;
        keys(&identity["profile"], &["ref","generation","policy_digest"])?;
        for item in [&identity["run_as"], &identity["profile"]] {
            schema::validate(&item["ref"], "id")?;
            schema::validate(&item["generation"], "generation")?;
        }
        need(identity["run_as"]["ref"] == "uid-0"
            && identity["profile"]["ref"] == PROFILE_REF
            && identity["profile"]["policy_digest"] == raw_digest(PROFILE), "admin_profile")?;
        let target = &value["target"];
        keys(target, &["uid","gid","groups","capabilities","cwd"])?;
        need(target["uid"] == 0 && target["gid"] == 0 && target["groups"] == json!([]), "admin_run_as")?;
        let caps = target["capabilities"].as_array().ok_or("admin_capabilities")?;
        need(caps.len() <= 64 && caps.iter().all(|v| v.as_u64().is_some_and(|n| n < 64))
            && caps.windows(2).all(|w| w[0].as_u64() < w[1].as_u64()), "admin_capabilities")?;
        keys(&target["cwd"], &["path","root_identity"])?;
        schema::validate(&target["cwd"]["path"], "os_text")?;
        schema::validate(&target["cwd"]["root_identity"], "digest")?;
        need(Path::new(string(&target["cwd"]["path"])?).is_absolute(), "admin_cwd")?;
        let b = &value["ceiling"];
        az::check_bounds(b)?;
        need(b["capability"] == "general.execute"
            && b["scope"] == json!({"kind":"host","host_ref":identity["host_ref"]})
            && b["run_as"] == identity["run_as"]["ref"]
            && b["profile_digest"] == identity["profile"]["policy_digest"]
            && b["native_privilege"] == "host_root" && b["trust"] == "trusted_host"
            && b["network"] == json!([]) && b["secrets"] == json!([])
            && b["acquisition"] == "denied" && b["publication"].is_null()
            && b["recovery"]["classification"] == "one_shot"
            && ["bounded","until_revoked"].contains(&b["lifetime"]["kind"].as_str().unwrap_or("")), "admin_ceiling")?;
        for stream in ["stdout_bytes","stderr_bytes"] {
            need(b["limits"][stream].as_u64().is_some_and(|n| n > 0 && n <= MAX_OUTPUT as u64), "admin_output_limit")?;
        }
        need(b["limits"]["wall_ms"].as_u64().is_some_and(|n| n > 0 && n <= 60_000), "admin_wall_limit")?;
        Ok(Self { value })
    }
    pub fn value(&self) -> &Value { &self.value }
    pub fn enabled(&self) -> bool { self.value["enabled"] == true }
    pub fn target(&self) -> &Value { &self.value["target"] }
    /// Code images/protocol are current-start pins, not historical store identity.
    /// Disabling/narrowing the start ceiling must not hide retained receipts.
    /// Resolved target capabilities/cwd are immutable owner identity, not a hot
    /// ceiling edit. Changing them requires an explicit migration preserving the
    /// old lifecycle route; this initial implementation has no migration API.
    fn fingerprint(&self) -> Value {
        json!({"schema":"climax.admin-owner/1","identity":self.value["identity"],
            "broker":stable_component(&self.value["broker"]),
            "helper":stable_component(&self.value["helper"]),"target":self.value["target"]})
    }
    /// Non-effecting pre-T1 shape/profile preflight. This never grants a start.
    pub fn validate_plan(&self, p: &Value) -> Result<()> {
        n::validate(p, "plan")?;
        need(self.enabled(), "admin_disabled")?;
        let identity = &self.value["identity"];
        for field in ["host_ref", "host_generation", "run_as", "profile"] {
            need(p["identity"][field] == identity[field], "admin_identity_pin")?;
        }
        need(p["components"]["broker"] == self.value["broker"]
            && p["components"]["helper"] == self.value["helper"]
            && p["identity"]["workspace"].is_null()
            && p["bounds"]["native_privilege"] == "host_root"
            && p["bounds"]["trust"] == "trusted_host"
            && p["bounds"]["scope"] == json!({"kind":"host","host_ref":identity["host_ref"]})
            && p["invocation"]["cwd"] == self.value["target"]["cwd"]
            && p["bounds"]["lifetime"]["kind"] == "bounded"
            && p["authority"]["evidence_kind"] == "online"
            && p["invocation"]["commands"].as_array().is_some_and(|v| !v.is_empty() && v.len() <= 16)
            && p["invocation"]["ambient_environment"] == false, "admin_bounds")?;
        az::within(&p["bounds"], &self.value["ceiling"])?;
        az::check_invocation(&p["invocation"])?;
        Ok(())
    }
    fn bind(&self, request: &Record, t0: &Record, handles: &[ProtectedHandle]) -> Result<Attempt> {
        let attempt = self.bind_lifecycle(request, t0, handles)?;
        let p = attempt.plan.value(); let q = request.value();
        need(q["issuer"] == self.value["broker"] && q["audience"] == self.value["helper"]
            && p["components"]["broker"] == self.value["broker"]
            && p["components"]["helper"] == self.value["helper"]
            && attempt.permit.value()["endpoint"] == self.value["helper"], "admin_component_pin")?;
        az::within(&p["bounds"], &self.value["ceiling"])?;
        Ok(attempt)
    }
    /// A cancellation fence grants no execution. Historical build/protocol pins,
    /// grant expiry and a narrowed start ceiling do not transfer or erase the
    /// original owner. Stable host/run-as/profile/store generations still match.
    fn bind_lifecycle(&self, request: &Record, t0: &Record, handles: &[ProtectedHandle]) -> Result<Attempt> {
        let attempt = Attempt::decode(request, t0)?;
        let q = request.value(); let p = attempt.plan.value(); let t = attempt.permit.value();
        let identity = &self.value["identity"];
        need(stable_component(&q["issuer"]) == stable_component(&self.value["broker"])
            && stable_component(&q["audience"]) == stable_component(&self.value["helper"])
            && stable_component(&p["components"]["broker"]) == stable_component(&self.value["broker"])
            && stable_component(&p["components"]["helper"]) == stable_component(&self.value["helper"])
            && stable_component(&t["endpoint"]) == stable_component(&self.value["helper"]), "admin_component_pin")?;
        for field in ["host_ref","host_generation","run_as","profile"] {
            need(p["identity"][field] == identity[field], "admin_identity_pin")?;
        }
        need(p["identity"]["workspace"].is_null()
            && p["bounds"]["native_privilege"] == "host_root"
            && p["bounds"]["trust"] == "trusted_host"
            && p["bounds"]["scope"] == json!({"kind":"host","host_ref":identity["host_ref"]})
            && p["invocation"]["cwd"] == self.value["target"]["cwd"]
            && p["bounds"]["lifetime"]["kind"] == "bounded"
            && p["authority"]["evidence_kind"] == "online"
            && q["lease_derivation_hex"].is_null() && q["delegation_hex"].is_null(), "admin_bounds")?;
        need(p["invocation"]["commands"].as_array().is_some_and(|v| !v.is_empty() && v.len() <= 16)
            && p["invocation"]["ambient_environment"] == false, "admin_invocation")?;
        // Required semantic/publication proof is not manufactured by a process exit.
        az::check_invocation(&p["invocation"])?;
        verify_handles(q, &p["invocation"], handles)?;
        Ok(attempt)
    }
}
fn verify_handles(q: &Value, invocation: &Value, handles: &[ProtectedHandle]) -> Result<()> {
    let expected = crate::verify::expected_handles(invocation)?;
    let mut declared = q["sealed_handles"].as_array().ok_or("admin_handles")?.clone();
    declared.sort_by_key(|v| v["role"].as_str().unwrap_or("").to_owned());
    need(declared == expected && handles.len() == expected.len(), "admin_handles")?;
    let mut observed = Vec::new(); let mut inodes = BTreeSet::new();
    for handle in handles {
        let bytes = read_sealed(&handle.file)?;
        let stat = rustix::fs::fstat(&handle.file)?;
        need(inodes.insert((stat.st_dev,stat.st_ino)), "admin_handle_alias")?;
        observed.push(json!({"role":handle.role,"digest":raw_digest(&bytes),"size":bytes.len()}));
    }
    observed.sort_by_key(|v| v["role"].as_str().unwrap_or("").to_owned());
    need(observed == expected, "admin_handles")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream { Stdout, Stderr }
impl Stream { fn name(self) -> &'static str { match self { Self::Stdout => "stdout", Self::Stderr => "stderr" } } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit { Zero, Nonzero, Signal, Unknown }
impl Exit {
    fn name(self) -> &'static str { match self { Self::Zero=>"zero",Self::Nonzero=>"nonzero",Self::Signal=>"signal",Self::Unknown=>"unknown" } }
}
#[derive(Clone, Debug)]
pub struct Completion {
    pub exit: Exit, pub exit_code: Option<i32>, pub cleanup: bool, pub residue: bool,
    pub stdout_eof: bool, pub stderr_eof: bool, pub cancelled: bool,
}
/// One-use capability created only by the physical owner *after* its durable
/// consumption transaction. No Clone, deserializer or public field constructor.
pub struct AdmittedLaunch { key: String, consumption: String, plan: Record, request: Record, target: Value }
impl AdmittedLaunch {
    pub fn key(&self) -> &str { &self.key }
    pub fn plan(&self) -> &Value { self.plan.value() }
    pub fn request(&self) -> &Record { &self.request }
    pub fn target(&self) -> &Value { &self.target }
}
pub enum StartDecision { Replay(Evidence), Start(AdmittedLaunch) }
#[derive(Clone)]
struct Attempt {
    request: Record, t0: Record, plan: Record, permit: Record,
    consumption: Option<Record>, receipt: Option<Record>,
    stdout: Vec<u8>, stderr: Vec<u8>, stdout_eof: bool, stderr_eof: bool,
    // completed ends monitor observation only; it is not physical resolution.
    started: bool, completed: bool, fenced: bool, cancelled: bool, truncated: bool, recovered: bool,
    exit_code: Option<i32>, command_exits: Vec<String>, command_exit_codes: Vec<Option<i32>>,
}
impl Attempt {
    fn decode(request: &Record, t0: &Record) -> Result<Self> {
        need(request.definition() == "helper-authorization" && t0.definition() == "t0", "admin_request")?;
        let q = request.value(); let plan = rec_hex(q,"plan_hex","plan")?;
        let permit = rec_hex(q,"permit_hex","t1")?;
        let p = plan.value(); let t = permit.value(); let z = t0.value();
        let pd = n::digest_v2("plan",p)?;
        need(q["plan_digest"] == pd && q["owner"] == p["owner"] && q["attempt_id"] == t["attempt_id"]
            && q["issuer"] == p["components"]["broker"] && q["audience"] == p["components"]["helper"]
            && q["audience"] == t["endpoint"] && q["nonce"] == t["nonce"] && q["expires_ms"] == t["expires_ms"]
            && q["approval_evidence_ref"] == p["authority"]["approval_evidence_ref"]
            && z["plan_digest"] == pd && t["plan_digest"] == pd && t["t0_sequence"] == z["sequence"]
            && t["sequence"].as_u64() > z["sequence"].as_u64()
            && z["retry_slot"] == climax_contracts::migration::slot(&p["retry"])?
            && z["request_fingerprint"] == p["request_fingerprint"]
            && z["authority_evidence_digest"] == t["authority_evidence_digest"]
            && z["lease_derivation_digest"] == t["lease_derivation_digest"], "admin_binding")?;
        for field in ["owner","identity","invocation_digest"] {
            need(z[field] == p[field] && t[field] == p[field], "admin_binding")?;
        }
        Ok(Self {request:request.clone(),t0:t0.clone(),plan,permit,consumption:None,receipt:None,
            stdout:vec![],stderr:vec![],stdout_eof:false,stderr_eof:false,started:false,
            completed:false,fenced:false,cancelled:false,truncated:false,recovered:false,exit_code:None,command_exits:vec![],command_exit_codes:vec![]})
    }
    fn key(&self) -> Result<String> { operation_key(&self.plan.value()["owner"], string(&self.permit.value()["attempt_id"])?) }
    /// A monitor finishing observation does not prove its physical owner absent.
    /// In particular, a bounded cleanup timeout must continue to block admission
    /// after this process exits and after every reopen. Output/semantic unknowns
    /// remain receipt facts, but do not by themselves imply a surviving process.
    fn physically_resolved(&self) -> bool {
        self.fenced || (self.completed && self.receipt.as_ref().is_some_and(|r| {
            let facts=&r.value()["facts"];
            facts["cleanup"]=="proven" && facts["residue"]=="none"
        }))
    }
    fn fence_receipt(&mut self, sequence:u64)->Result<()> {
        need(self.fenced && self.consumption.is_none(),"admin_fence_receipt")?;
        let p=self.plan.value();let t=self.permit.value();
        let proof=raw_digest(&canonical(&json!({"schema":"climax.admin-unconsumed-fence/1",
            "authorization_digest":raw_digest(self.request.original_bytes()),"t0_digest":raw_digest(self.t0.original_bytes()),
            "permit_digest":n::digest_v2("permit",t)?,"owner":p["owner"],"attempt_id":t["attempt_id"],
            "endpoint":t["endpoint"],"nonce":t["nonce"],"sequence":sequence}))?);
        self.stdout_eof=true;self.stderr_eof=true;
        self.receipt=Some(Record::from_value(json!({"schema":"climax.receipt/2","writer_role":"helper",
            "writer":t["endpoint"],"owner":p["owner"],"attempt_id":t["attempt_id"],"plan_digest":t["plan_digest"],
            "invocation_digest":p["invocation_digest"],"consumption_digest":null,"sequence":sequence,
            "facts":{"start":"not_started","exit":"not_applicable","output":"proven","truncated":false,
                "cleanup":"proven","residue":"none","publication":"not_applicable","semantic":"not_required",
                "cancel":"confirmed","absence_proof":proof,"transfer_receipt":null,"command_exit_codes":[]},
            "stdout":{"retained_bytes":0,"digest":raw_digest(b"")},"stderr":{"retained_bytes":0,"digest":raw_digest(b"")}}),"receipt")?);
        Ok(())
    }
    fn refresh_receipt(&mut self, sequence: u64, exit: &str, cleanup: bool, residue: bool, confirmed_cancel: bool) -> Result<()> {
        if self.consumption.is_none() { return Ok(()); }
        let p = self.plan.value(); let t = self.permit.value();
        let semantic = p["bounds"]["required_evidence"].as_array().ok_or("admin_bounds")?.contains(&json!("semantic"));
        self.receipt = Some(Record::from_value(json!({"schema":"climax.receipt/2","writer_role":"helper",
            "writer":t["endpoint"],"owner":p["owner"],"attempt_id":t["attempt_id"],
            "plan_digest":t["plan_digest"],"invocation_digest":p["invocation_digest"],
            "consumption_digest":n::digest_v2("consumption",self.consumption.as_ref().unwrap().value())?,
            "sequence":sequence,"facts":{"start":if self.started {"started"} else {"possible_start"},
                "exit":exit,"output":if self.stdout_eof && self.stderr_eof {"proven"}else{"unknown"},
                "truncated":self.truncated,"cleanup":if cleanup {"proven"}else{"unknown"},
                "residue":if residue {"present"}else if cleanup {"none"}else{"unknown"},
                "publication":"not_applicable","semantic":if semantic {"unknown"}else{"not_required"},
                "cancel":if confirmed_cancel {"confirmed"}else if self.cancelled {"requested"}else{"none"},
                "absence_proof":null,"transfer_receipt":null,"command_exit_codes":self.command_exit_codes},
            "stdout":{"retained_bytes":self.stdout.len(),"digest":raw_digest(&self.stdout)},
            "stderr":{"retained_bytes":self.stderr.len(),"digest":raw_digest(&self.stderr)}}),"receipt")?);
        Ok(())
    }
}
fn operation_key(owner: &Value, attempt: &str) -> Result<String> {
    schema::validate(owner,"owner")?; schema::validate(&json!(attempt),"id")?;
    Ok(raw_digest(&canonical(&json!({"owner":owner,"attempt":attempt}))?))
}
#[derive(Clone, Default)]
struct State { attempts: BTreeMap<String,Attempt>, prestarts:BTreeMap<String,prestart::Fence>,
    reservations:BTreeMap<String,reservation::Reservation>, reservation_semantics:bool,
    nonces:BTreeSet<String>, last_now_ms:u64, event_count:u64, retired:BTreeMap<String,u64> }
impl State {
    fn row_count(&self) -> usize { self.attempts.len()+self.prestarts.len()+self.reservations.len() }
    fn apply(&mut self,event:&Value,seq:u64) -> Result<()> {
        self.apply_event(event,seq)?;
        self.event_count += 1;
        need(self.event_count + self.reservations.len() as u64 <= store::MAX_EVENTS,
            "admin_event_capacity")
    }
    fn apply_event(&mut self,event:&Value,seq:u64) -> Result<()> {
        let kind = string(&event["kind"])?;
        if kind == "reserve" { return reservation::apply(self,event); }
        if kind == "prestart_fence" { return prestart::apply(self,event,seq); }
        if kind == "consume" || kind == "fence" {
            keys(event,&["kind","authorization_hex","t0_hex","now_ms"])?;
            let request = rec_hex(event,"authorization_hex","helper-authorization")?;
            let t0 = rec_hex(event,"t0_hex","t0")?;
            let mut a = Attempt::decode(&request,&t0)?; let key=a.key()?;
            need(!self.prestarts.contains_key(&prestart::owner_key(&a.plan.value()["owner"])?), "admin_prestart_fenced")?;
            let nonce = string(&a.permit.value()["nonce"])?;
            let owner_key=prestart::owner_key(&a.plan.value()["owner"])?;
            if let Some(reserved)=self.reservations.get(&owner_key) {
                reserved.binds(&a)?;
                need(canonical(event)?.len()<=reserved.transition_bytes,"admin_reservation_bounds")?;
                self.reservations.remove(&owner_key);
            } else {
                // Historical consumes replay before activation. An unreserved
                // issued legacy T1 may still be genuinely cancelled afterwards.
                need(kind=="fence" || !self.reservation_semantics,"admin_reservation_required")?;
                need(self.row_count()<MAX_ATTEMPTS,"admin_replay_conflict")?;
            }
            need(!self.attempts.contains_key(&key) && self.nonces.insert(nonce.to_owned()),"admin_replay_conflict")?;
            let now=event["now_ms"].as_u64().ok_or("admin_clock")?;
            need(now>=self.last_now_ms,"untrusted_time")?;
            need(!self.retired.get(&owner_key).is_some_and(|until| *until>now), "history_unavailable")?;
            self.last_now_ms=now;
            a.fenced=kind=="fence"; a.cancelled=a.fenced;
            if kind=="consume" {
                let t=a.permit.value();
                a.consumption=Some(Record::from_value(json!({"schema":"climax.consumption/2",
                    "owner":t["owner"],"attempt_id":t["attempt_id"],"permit_digest":n::digest_v2("permit",t)?,
                    "endpoint":t["endpoint"],"sequence":seq*4,"possible_start":true}),"consumption")?);
                a.refresh_receipt(seq*4+1,"unknown",false,false,false)?;
            } else { a.fence_receipt(seq*4+1)?; }
            self.attempts.insert(key,a); return Ok(());
        }
        let key=string(&event["key"])?;
        let a=self.attempts.get_mut(key).ok_or("admin_absent_not_proof")?;
        need(!a.fenced && a.consumption.is_some(),"admin_fenced")?;
        match kind {
            "recovered" => {
                keys(event, &["kind", "key"])?;
                need(!a.completed && !a.recovered, "admin_transition")?;
                a.recovered = true;
                a.refresh_receipt(seq*4+1,"unknown",false,false,false)?;
            }
            "started" => {
                keys(event,&["kind","key"])?;
                need(!a.started && !a.completed && !a.recovered,"admin_transition")?; a.started=true;
                a.refresh_receipt(seq*4+1,"unknown",false,false,false)?;
            }
            "output" => {
                keys(event,&["kind","key","stream","bytes_hex","truncated"])?;
                need(!a.completed && a.started && !a.recovered,"admin_transition")?;
                let bytes=unhex(string(&event["bytes_hex"])?)?;
                need(bytes.len()<=MAX_OUTPUT_EVENT && event["truncated"].is_boolean(),"admin_output_limit")?;
                let (target,limit)=match string(&event["stream"])? {
                    "stdout"=>(&mut a.stdout,a.plan.value()["bounds"]["limits"]["stdout_bytes"].as_u64()),
                    "stderr"=>(&mut a.stderr,a.plan.value()["bounds"]["limits"]["stderr_bytes"].as_u64()),
                    _=>return Err("admin_stream".into()),
                };
                need(limit.is_some_and(|n|n<=MAX_OUTPUT as u64 && (target.len()+bytes.len())as u64<=n),"admin_output_limit")?;
                target.extend(bytes); a.truncated|=event["truncated"]==true;
                a.refresh_receipt(seq*4+1,"unknown",false,false,false)?;
            }
            "command_exit" => {
                keys(event, &["kind", "key", "index", "exit", "exit_code"])?;
                need(a.started && !a.completed && !a.recovered, "admin_transition")?;
                let index = event["index"].as_u64().ok_or("admin_command_index")?;
                let total = a.plan.value()["invocation"]["commands"].as_array().ok_or("admin_invocation")?.len();
                need(index == a.command_exits.len() as u64 && a.command_exits.len() < total, "admin_command_index")?;
                let exit = string(&event["exit"])?;
                let code = if event["exit_code"].is_null() {None} else {Some(i32::try_from(event["exit_code"].as_i64().ok_or("admin_exit")?)?)};
                need(match exit {"zero"=>code==Some(0),"nonzero"=>code.is_some_and(|n|(1..=255).contains(&n)),"signal"=>code.is_none(),_=>false},"admin_exit")?;
                need(a.plan.value()["invocation"]["sequence"] != "stop_on_failure"
                    || a.command_exits.iter().all(|v|v=="zero"), "admin_command_sequence")?;
                a.command_exits.push(exit.into());a.command_exit_codes.push(code);
                a.refresh_receipt(seq*4+1,"unknown",false,false,false)?;
            }
            "cancel"=>{
                keys(event,&["kind","key"])?; need(!a.cancelled,"admin_transition")?;a.cancelled=true;
                if let Some(old)=&a.receipt {
                    let old=old.value().clone();
                    a.refresh_receipt(seq*4+1,string(&old["facts"]["exit"])?,
                        old["facts"]["cleanup"]=="proven",old["facts"]["residue"]=="present",
                        old["facts"]["cancel"]=="confirmed")?;
                }
            }
            "complete"=>{
                keys(event,&["kind","key","exit","exit_code","cleanup","residue","stdout_eof","stderr_eof","cancelled"])?;
                need(!a.completed && !a.recovered,"admin_transition")?;
                let exit=string(&event["exit"])?;
                need(["zero","nonzero","signal","unknown"].contains(&exit),"admin_exit")?;
                for field in ["cleanup","residue","stdout_eof","stderr_eof","cancelled"] {need(event[field].is_boolean(),"admin_completion")?;}
                let code=if event["exit_code"].is_null(){None}else{Some(i32::try_from(event["exit_code"].as_i64().ok_or("admin_exit")?)?)};
                need(match exit {"zero"=>code==Some(0),"nonzero"=>code.is_some_and(|n|(1..=255).contains(&n)),_=>code.is_none()},"admin_exit")?;
                need(a.started || exit=="unknown","admin_start_unknown")?;
                if exit != "unknown" {
                    let total=a.plan.value()["invocation"]["commands"].as_array().ok_or("admin_invocation")?.len();
                    let stopped=a.plan.value()["invocation"]["sequence"]=="stop_on_failure"
                        && a.command_exits.last().is_some_and(|v|v!="zero");
                    need(!a.command_exits.is_empty()
                        && (a.command_exits.len()==total || stopped || event["cancelled"]==true), "admin_incomplete_commands")?;
                    let failure=a.command_exits.iter().position(|v|v!="zero");
                    let aggregate=failure.map_or("zero",|i|a.command_exits[i].as_str());
                    let expected_code=failure.map_or(Some(0),|i|a.command_exit_codes[i]);
                    need(exit==aggregate && code==expected_code,"admin_aggregate_exit")?;
                }
                need(!(event["cleanup"]==true && event["residue"]==true),"admin_completion")?;
                a.completed=true;a.exit_code=code;a.stdout_eof=event["stdout_eof"]==true;a.stderr_eof=event["stderr_eof"]==true;
                a.cancelled|=event["cancelled"]==true;
                a.refresh_receipt(seq*4+1,exit,event["cleanup"]==true,event["residue"]==true,
                    event["cancelled"]==true && exit!="unknown" && event["cleanup"]==true)?;
            }
            _=>return Err("admin_history".into()),
        }
        Ok(())
    }
}
/// A single protected acquisition, never constructed from execution input.
struct PolicySnapshot(Value);
impl CurrentPolicyReader for PolicySnapshot {
    fn selected(&self)->climax_host_channel::Result<Value>{Ok(self.0.clone())}
}
/// Authenticated helper evidence, not broker settlement. `terminal` stays false.
pub struct Evidence { value: Value }
impl Evidence { pub fn value(&self)->Value {self.value.clone()} }
/// The physical owner is separate from the broker owner and survives reconnect.
/// An open never creates missing state and never grants a fresh attempt.
struct PendingAppend<'a> {
    before:&'a State,after:&'a State,event:&'a Value,before_floor:&'a Floor,after_floor:&'a Floor,
}
pub struct Owner { installation:Installation, store:store::Store,state:State, key:[u8;32], checkpoint:Option<checkpoint::Checkpoint>, checkpoint_poisoned:bool, capacity:Option<std::sync::Arc<capacity::Capacity>> }
impl Owner {
    /// Explicit installer operation. Runtime launch/status must call `open` only.
    pub fn create(root:&Path,installation:&Installation,journal_key:[u8;32])->Result<Self>{
        let store=store::Store::create(root,&installation.fingerprint(),journal_key)?;
        Ok(Self{installation:installation.clone(),store,state:State::default(),key:journal_key,checkpoint:None,checkpoint_poisoned:false,capacity:None})
    }
    pub fn open(root:&Path,installation:&Installation,journal_key:[u8;32],minimum:&Floor)->Result<Self>{
        let (store,state)=store::Store::open(root,&installation.fingerprint(),journal_key,minimum)?;
        let mut owner=Self::from_store(store,state,installation,journal_key);
        owner.recover_incomplete()?;
        Ok(owner)
    }
    fn from_store(store:store::Store,state:State,installation:&Installation,journal_key:[u8;32])->Self {
        Self{installation:installation.clone(),store,state,key:journal_key,checkpoint:None,checkpoint_poisoned:false,capacity:None}
    }
    fn recover_incomplete(&mut self)->Result<()> {
        let owner=self;
        // A new process has no live ownership of an old OS child. Preserve all
        // observed facts, fence relaunch and report unknown; never infer absence.
        // Completed-but-unresolved observations keep their exact receipt. Their
        // physical admission barrier is derived again from retained facts below;
        // reopening is neither cleanup nor authority to erase that barrier.
        let incomplete: Vec<String> = owner.state.attempts.iter()
            .filter(|(_, a)| !a.completed && !a.fenced && !a.recovered)
            .map(|(key, _)| key.clone()).collect();
        for key in incomplete {
            if owner.state.event_count + (owner.state.reservations.len() as u64) < store::MAX_EVENTS {
                owner.append(json!({"kind":"recovered","key":key}))?;
            } else {
                // Derive only process ownership loss. Keep the last durable
                // receipt/floor unchanged and make relaunch impossible. An
                // unrelated recovery write cannot block a credited close.
                owner.state.attempts.get_mut(&key).ok_or("admin_history")?.recovered=true;
            }
        }
        Ok(())
    }
    pub fn floor(&self)->Floor {self.store.floor.clone()}
    /// Attach only the fixed root-policy checkpoint. Runtime never creates it;
    /// the explicit installer publishes the initial floor outside the state root.
    pub fn attach_checkpoint(&mut self, path:&Path)->Result<()> {
        need(self.checkpoint.is_none() && !self.checkpoint_poisoned,"admin_checkpoint_state")?;
        let mut cp=checkpoint::Checkpoint::open(path,self.store.root(),|floor|self.store.contains_floor(floor))?;
        self.checkpoint_poisoned=true;
        cp.advance(&self.store.floor)?;
        self.store.acknowledge_checkpoint()?;
        self.store.checkpoint()?;
        self.checkpoint=Some(cp);self.checkpoint_poisoned=false;Ok(())
    }
    fn append(&mut self,event:Value)->Result<()> {
        self.append_guarded(event,|_|Ok(()),|()|Ok(()))
    }
    fn append_guarded<G>(&mut self,event:Value,prepare:impl FnOnce(&PendingAppend<'_>)->Result<G>,
        complete:impl FnOnce(G)->Result<()>)->Result<()> {
        need(!self.checkpoint_poisoned,"admin_checkpoint_pending")?;
        need(cfg!(test) || self.checkpoint.is_some() || event["kind"]=="recovered","admin_checkpoint_required")?;
        let mut next=self.state.clone();next.apply(&event,self.store.floor.sequence+1)?;
        let pending=self.store.prepare(event)?;
        let view=PendingAppend{before:&self.state,after:&next,event:&pending.event,
            before_floor:&pending.before,after_floor:&pending.after};
        let guard=match prepare(&view) {
            Ok(value)=>value,Err(error)=>{
                if error.to_string()=="capacity_prepare_uncertain" {self.checkpoint_poisoned=true;}
                return Err(error);
            }
        };
        self.publish(pending,next,|_| Ok(()),|()| complete(guard))
    }
    fn publish(&mut self,pending:store::PreparedAppend,next:State,
        reclaim:impl FnOnce(&mut store::Store)->Result<()>,
        complete:impl FnOnce(())->Result<()>)->Result<()> {
        need(!self.checkpoint_poisoned,"admin_checkpoint_pending")?;
        need(pending.event["kind"]!="retention_checkpoint" || self.checkpoint.is_some(),
            "admin_checkpoint_required")?;
        let capacity=self.capacity.clone();
        let view=PendingAppend{before:&self.state,after:&next,event:&pending.event,
            before_floor:&pending.before,after_floor:&pending.after};
        let description=capacity.as_ref().map(|capacity|capacity::describe(&view,
            &capacity.runtime_limits()?)).transpose()?;
        let write=|database_limit| {
            self.checkpoint_poisoned=true;
            self.store.limit_database(database_limit)?;
            self.store.append_prepared(pending)?;self.state=next;
            if let Some(cp)=&mut self.checkpoint {cp.advance(&self.store.floor)?;}
            reclaim(&mut self.store)?;
            self.store.checkpoint()?;complete(())?;
            Ok(())
        };
        let result=if let (Some(capacity),Some(description))=(capacity,description) {
            capacity.write_description(description,write)
        }else{write(None)};
        if let Err(error)=result {
            if error.to_string()!="capacity_refused" {self.checkpoint_poisoned=true;}
            return Err(error);
        }
        self.checkpoint_poisoned=false;Ok(())
    }
    /// Exact retained replay is observation even when its start grant has expired
    /// or the current administrative profile is disabled. The authenticated entry
    /// still enforces original-owner lifecycle authority. None is not absence proof.
    pub fn replay(&self, request:&Record, t0:&Record, handles:&[ProtectedHandle])->Result<Option<Evidence>> {
        let candidate=Attempt::decode(request,t0)?;let key=candidate.key()?;
        if let Some(old)=self.state.attempts.get(&key) {
            need(old.request.original_bytes()==request.original_bytes()
                && old.t0.original_bytes()==t0.original_bytes(),"admin_replay_conflict")?;
            verify_handles(request.value(),&old.plan.value()["invocation"],handles)?;
            return self.evidence_for(&key).map(Some);
        }
        Ok(None)
    }
    /// Caller holds the installed activation/admission serialization through this
    /// final current-policy check and durable consume. The OS backend must fully
    /// prepare/measure immutable executable/cwd handles *before* this call.
    /// `clock` must sample protected host time on every invocation, never return
    /// a wire-supplied or previously captured timestamp. Only tests inject time.
    pub fn consume(&mut self,request:&Record,t0:&Record,handles:&[ProtectedHandle],
        mut clock:impl FnMut()->Result<Time>,reader:&impl CurrentPolicyReader)->Result<StartDecision>{
        let candidate=Attempt::decode(request,t0)?;let key=candidate.key()?;
        if let Some(evidence)=self.replay(request,t0,handles)? { return Ok(StartDecision::Replay(evidence)); }
        need(!self.checkpoint_poisoned && (cfg!(test) || self.checkpoint.is_some()),"admin_checkpoint_required")?;
        need(self.installation.enabled(),"admin_disabled")?;
        need(self.state.attempts.values().all(Attempt::physically_resolved), "admin_outcome_unknown")?;
        self.installation.bind(request,t0,handles)?;
        let time=clock()?;
        need(time.now_ms>=self.state.last_now_ms,"untrusted_time")?;
        // The protected reader may block. Read exactly once and retain its signed
        // snapshot so the final check cannot perform another blocking IPC read.
        let selected=PolicySnapshot(reader.selected()?);
        let verified=verify_execution(&selected,request,time)?;
        need(verified.identity()==&candidate.plan.value()["identity"]
            && verified.plan_digest()==string(&request.value()["plan_digest"])? ,"admin_current_policy")?;
        // Resample protected time after policy acquisition AND validation. The
        // existing verifier rechecks all time-dependent authority, credential,
        // plan and T1 bounds at this final time using only the authenticated
        // snapshot; there is no new external wait between this check and consume.
        let final_time=clock()?;
        need(final_time.now_ms>=time.now_ms && final_time.now_ms>=self.state.last_now_ms,"untrusted_time")?;
        verify_execution(&selected,request,final_time)?;
        let reserved=self.state.reservations.get(&prestart::owner_key(&candidate.plan.value()["owner"])?)
            .ok_or("admin_reservation_required")?;
        reserved.binds(&candidate)?;
        self.append(json!({"kind":"consume","authorization_hex":hex(request.original_bytes()),
            "t0_hex":hex(t0.original_bytes()),"now_ms":final_time.now_ms}))?;
        let a=&self.state.attempts[&key];
        Ok(StartDecision::Start(AdmittedLaunch{key,consumption:n::digest_v2("consumption",a.consumption.as_ref().unwrap().value())?,
            plan:a.plan.clone(),request:a.request.clone(),target:self.installation.target().clone()}))
    }
    fn token(&self,token:&AdmittedLaunch)->Result<&Attempt>{
        let a=self.state.attempts.get(&token.key).ok_or("admin_absent_not_proof")?;
        need(a.request.original_bytes()==token.request.original_bytes()
            && a.consumption.as_ref().is_some_and(|c|n::digest_v2("consumption",c.value()).ok().as_deref()==Some(token.consumption.as_str())),"admin_launch_token")?;
        Ok(a)
    }
    pub fn started(&mut self,token:&AdmittedLaunch)->Result<()> {
        self.token(token)?;self.append(json!({"kind":"started","key":token.key}))
    }
    pub fn output(&mut self,token:&AdmittedLaunch,stream:Stream,bytes:&[u8])->Result<()> {
        need(bytes.len()<=MAX_OUTPUT_EVENT,"admin_output_chunk")?;
        let a=self.token(token)?;
        let (retained,limit)=match stream {Stream::Stdout=>(a.stdout.len(),a.plan.value()["bounds"]["limits"]["stdout_bytes"].as_u64()),
            Stream::Stderr=>(a.stderr.len(),a.plan.value()["bounds"]["limits"]["stderr_bytes"].as_u64())};
        let limit=usize::try_from(limit.ok_or("admin_output_limit")?)?;
        let take=bytes.len().min(limit.saturating_sub(retained));
        // Once truncation is recorded, discarded bytes do not consume unbounded
        // durable events; the monitor still drains pipes within its deadline.
        if take==0 && a.truncated {return Ok(());}
        self.append(json!({"kind":"output","key":token.key,"stream":stream.name(),
            "bytes_hex":hex(&bytes[..take]),"truncated":take<bytes.len()}))
    }
    pub fn command_exit(&mut self,token:&AdmittedLaunch,index:usize,exit:Exit,code:Option<i32>)->Result<()> {
        self.token(token)?;
        self.append(json!({"kind":"command_exit","key":token.key,"index":index,"exit":exit.name(),"exit_code":code}))
    }
    pub fn complete(&mut self,token:&AdmittedLaunch,result:Completion)->Result<Evidence>{
        self.token(token)?;
        self.append(json!({"kind":"complete","key":token.key,"exit":result.exit.name(),"exit_code":result.exit_code,
            "cleanup":result.cleanup,"residue":result.residue,"stdout_eof":result.stdout_eof,"stderr_eof":result.stderr_eof,"cancelled":result.cancelled}))?;
        self.evidence_for(&token.key)
    }
    pub fn evidence(&self,owner:&Value,attempt:&str,plan_digest:&str)->Result<Evidence>{
        let key=operation_key(owner,attempt)?;let a=self.state.attempts.get(&key).ok_or("admin_absent_not_proof")?;
        need(a.permit.value()["plan_digest"]==plan_digest,"admin_owner_mismatch")?;self.evidence_for(&key)
    }
    pub fn cancel(&mut self,owner:&Value,attempt:&str,plan_digest:&str)->Result<Evidence>{
        let key=operation_key(owner,attempt)?;let a=self.state.attempts.get(&key).ok_or("admin_absent_not_proof")?;
        need(a.permit.value()["plan_digest"]==plan_digest,"admin_owner_mismatch")?;
        if !a.cancelled && !a.fenced && !a.completed {self.append(json!({"kind":"cancel","key":key}))?;}
        self.evidence_for(&key)
    }
    /// Original authenticated broker cancellation can fence an issued but not yet
    /// consumed T1. It cannot claim absence for a different/missing owner.
    pub fn fence(&mut self,request:&Record,t0:&Record,handles:&[ProtectedHandle],now_ms:u64)->Result<Evidence>{
        let candidate=Attempt::decode(request,t0)?;let key=candidate.key()?;
        if let Some(old)=self.state.attempts.get(&key){
            need(old.request.original_bytes()==request.original_bytes() && old.t0.original_bytes()==t0.original_bytes(),"admin_replay_conflict")?;
            let owner=old.plan.value()["owner"].clone();let attempt=string(&old.permit.value()["attempt_id"])?.to_owned();
            let digest=string(&old.permit.value()["plan_digest"])?.to_owned();return self.cancel(&owner,&attempt,&digest);
        }
        self.installation.bind_lifecycle(request,t0,handles)?;
        self.append(json!({"kind":"fence","authorization_hex":hex(request.original_bytes()),"t0_hex":hex(t0.original_bytes()),"now_ms":now_ms}))?;
        self.evidence_for(&key)
    }
    fn evidence_for(&self,key:&str)->Result<Evidence>{
        let a=self.state.attempts.get(key).ok_or("admin_absent_not_proof")?;let p=a.plan.value();let t=a.permit.value();
        let receipt_tag=a.receipt.as_ref().map(|r|hex(&mac(&self.key,b"climax.admin.helper-receipt/2\0",r.original_bytes())));
        Ok(Evidence{value:json!({"schema":"climax.admin-evidence/1","owner":p["owner"],"attempt_id":t["attempt_id"],
            "plan_digest":t["plan_digest"],"request_digest":raw_digest(a.request.original_bytes()),
            "state":if a.fenced {"fenced"}else if a.recovered {"unknown"}else if a.completed {if a.receipt.as_ref().unwrap().value()["facts"]["exit"]=="unknown" {"unknown"}else{"exited"}}else if a.started {"running"}else{"possible_start"},
            "consumption":a.consumption.as_ref().map(|r|r.value()),"receipt":a.receipt.as_ref().map(|r|r.value()),
            "consumption_hex":a.consumption.as_ref().map(|r|hex(r.original_bytes())),"receipt_hex":a.receipt.as_ref().map(|r|hex(r.original_bytes())),
            "receipt_tag_hex":receipt_tag,"stdout_hex":hex(&a.stdout),"stderr_hex":hex(&a.stderr),
            "stdout_eof":a.stdout_eof,"stderr_eof":a.stderr_eof,"exit_code":a.exit_code,"cancelled_before_consume":a.fenced,
            "floor":self.floor().value(),"terminal":false})})
    }
    /// The original broker already durably records exact native receipt bytes.
    /// Use that existing record as a lower-bound checkpoint across reconnect,
    /// without adding a second broker database or trusting a caller's floor.
    /// The receipt need not be current; it must occur exactly in this authenticated
    /// immutable helper history. Missing/rolled-back observations fail closed.
    pub fn verify_checkpoint(&self, minimum: &Record) -> Result<()> {
        need(minimum.definition() == "receipt" && minimum.value()["writer_role"] == "helper", "admin_checkpoint")?;
        let key = operation_key(&minimum.value()["owner"], string(&minimum.value()["attempt_id"])?)?;
        let mut state = State::default();
        for (sequence, event) in &self.store.events {
            state.apply(event, *sequence)?;
            if state.attempts.get(&key).and_then(|a| a.receipt.as_ref())
                .is_some_and(|r| r.original_bytes() == minimum.original_bytes()) { return Ok(()); }
        }
        Err("admin_checkpoint_missing".into())
    }
    pub fn verify_receipt(&self,owner:&Value,attempt:&str,original:&[u8],tag:&[u8])->Result<()> {
        let key=operation_key(owner,attempt)?;let a=self.state.attempts.get(&key).ok_or("admin_absent_not_proof")?;
        need(a.receipt.as_ref().is_some_and(|r|r.original_bytes()==original)
            && authentic(tag,&mac(&self.key,b"climax.admin.helper-receipt/2\0",original)),"admin_receipt_authentication")
    }
}
impl Drop for Owner {fn drop(&mut self){self.key.fill(0);}}

#[cfg(test)]
mod tests;
