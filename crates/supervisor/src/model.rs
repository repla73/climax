//! Physical evidence state. No authority issuance or broker SQLite access.
use crate::{Result, decisions as d, need, number, text};
use climax_contracts::{
    canonical::{canonical, hex, parse, raw_digest, unhex},
    schema::Record,
    wire::{digest, validate},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
/// Semantic reader capabilities are independent of the unchanged disk schema.
/// In particular the issued-T1 cancellation fence changed meaning in p137.
pub(crate) const PRINCIPAL_EXCLUSION: &str = "supervisor.principal-exclusion/1";
pub const READER_CAPABILITIES: &[&str] = &[
    PRINCIPAL_EXCLUSION,
    "supervisor.physical-journal/1",
    "supervisor.retained-checkpoint/1",
    "supervisor.fenced-retirement/2",
    "supervisor.native-execution/2",
    "supervisor.issued-cancel/1",
    "supervisor.separated-workload/2",
    "supervisor.material-identity/2",
    "supervisor.original-reconcile/1",
    "supervisor.birth-exclusion/1",
    climax_helper::capacity::SUPERVISOR_CAPABILITY,
];
pub(crate) fn event_capabilities(e: &Value) -> Result<Vec<String>> {
    let kind = e["kind"].as_str().ok_or("schema_invalid")?;
    let mut out = vec!["supervisor.physical-journal/1".into()];
    if !["principal_exclusion", "m06_fence", "prepare", "consume", "native", "command_exit", "output",
        "birth_excluded", "observe", "cancel", "reconcile", "destroy", "control"].contains(&kind) {
        out.push(format!("supervisor.event:{kind}"));
    }
    if kind == "birth_excluded" { out.push("supervisor.birth-exclusion/1".into()); }
    if kind=="reconcile" && e.get("key").is_some() {out.push("supervisor.original-reconcile/1".into());}
    // Presence itself is a semantic expansion. Malformed or future workload
    // values must never be downgraded to a historical reader capability.
    if (kind == "native" && e["identity"].get("workload").is_some())
        || (kind == "command_exit" && e.get("workload").is_some()) {
        out.push("supervisor.separated-workload/2".into());
    }
    if kind == "native" && e["identity"].get("execution").is_some_and(|v|
        v["schema"] != "climax.execution-observation/1") {
        // Unknown/new shapes cannot masquerade as a legacy reader capability.
        out.push("supervisor.material-identity/2".into());
    }
    if matches!(kind, "m06_fence" | "principal_exclusion") {
        if kind == "principal_exclusion" { out.push(PRINCIPAL_EXCLUSION.into()); }
        let q = &e["fence_request"];
        if q["schema"] == "climax.local-fence-request/2" {
            out.push("supervisor.native-execution/2".into());
        }
        if q["kind"] == "prestart" && !q["permit_hex"].is_null() {
            out.push("supervisor.issued-cancel/1".into());
        }
    }
    Ok(out)
}
pub const MAX_ATTEMPTS: usize = 2048;
pub const MAX_EXCHANGES: usize = 16384;
pub const MAX_RETAINED: u64 = 65536;
pub const MAX_WIRE: usize = 131072;
pub(crate) fn keys(v: &Value, expected: &[&str]) -> Result<()> {
    let map = v.as_object().ok_or("schema_invalid")?;
    need(
        map.len() == expected.len() && expected.iter().all(|k| map.contains_key(*k)),
        "schema_invalid",
    )
}
pub(crate) fn record(v: &Value, def: &str) -> Result<Record> {
    Ok(climax_contracts::wire::record(v.clone(), def)?)
}
pub fn key(owner: &Value, attempt: &str) -> Result<String> {
    Ok(raw_digest(&canonical(
        &json!({"owner":owner,"attempt":attempt}),
    )?))
}
/// Shared physical context. Synthetic decode retains historical fixture formats;
/// production decode requires explicit enrolled identity and the compiled profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticContext {
    pub(crate) value: Value,
    pub(crate) linux: Option<climax_linux::Installation>,
    pub(crate) macos: Option<climax_macos::Installation>,
    // Runtime entrance selection only; never part of physical store identity.
    production_online: bool,
    durable_context: Option<Value>,
}
impl SyntheticContext {
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_kind(raw, false, false)
    }
    /// Explicit production enrollment, still bound by the same physical checks.
    pub fn decode_online(raw: &[u8]) -> Result<Self> {
        Self::decode_kind(raw, false, true)
    }
    pub fn online(&self) -> bool {
        self.production_online || self.value["schema"] == "climax.supervisor-online-context/1"
    }
    pub fn decode_production(raw: &[u8]) -> Result<Self> {
        Self::decode_kind(raw, true, false)
    }
    /// Select the accepted native verifier with the original production context.
    /// durable_value(), FORMAT, writer and all historical replay inputs stay exact.
    pub fn decode_production_online(raw: &[u8]) -> Result<Self> {
        // Fresh native installations use the already accepted native context;
        // historical installations retain their exact original context bytes.
        let mut input = parse(raw)?;
        let overlay = input.as_object_mut().ok_or("schema_invalid")?.remove("execution_overlay");
        let native = input["schema"] == "climax.supervisor-online-context/1";
        let mut context = Self::decode_kind(&canonical(&input)?, true, native)?;
        if let Some(authority) = overlay {
            #[cfg(target_os = "linux")]
            crate::execution_store::validate_authority(&authority).map_err(crate::err)?;
            #[cfg(not(target_os = "linux"))]
            return Err("verity_linux_only".into());
            let historical = context.durable_value();
            context.value["execution_store"] = authority;
            // Existing enrolled stores cannot be replaced by this attachment.
            // A previously absent store is runtime material, not a new identity.
            if historical.get("execution_store").is_some() {
                need(context.durable_value() == historical, "execution_store_changed")?;
            }
            context.durable_context = Some(historical);
        }
        context.production_online = true;
        Ok(context)
    }
    pub fn production(&self) -> bool {
        self.production_online || self.value["schema"] == "climax.supervisor-context/1"
    }
    fn decode_kind(raw: &[u8], production: bool, online: bool) -> Result<Self> {
        let v = parse(raw)?;
        let linux = v
            .get("linux")
            .map(climax_linux::Installation::decode)
            .transpose()
            .map_err(crate::err)?;
        let macos = v
            .get("macos")
            .map(climax_macos::Installation::decode)
            .transpose()
            .map_err(crate::err)?;
        need(!(linux.is_some() && macos.is_some()), "schema_invalid")?;
        let mut fields = vec![
            "schema",
            "writer",
            "peer",
            "identity",
            "root",
            "run_as",
            "profile_digest",
        ];
        if linux.is_some() {
            fields.push("linux");
        }
        if macos.is_some() {
            fields.push("macos");
        }
        need(
            v.get("policy_enrollment").is_some() == v.get("policy_digest").is_some(),
            "schema_invalid",
        )?;
        if let Some(policy) = v.get("policy_enrollment") {
            need(production, "unsupported_profile")?;
            validate(policy, "os_text")?;
            validate(&v["policy_digest"], "digest")?;
            fields.push("policy_enrollment");
            fields.push("policy_digest");
        }
        if let Some(authority) = v.get("execution_store") {
            #[cfg(target_os = "linux")]
            crate::execution_store::validate_authority(authority).map_err(crate::err)?;
            #[cfg(not(target_os = "linux"))]
            return Err("verity_linux_only".into());
            fields.push("execution_store");
        }
        if let Some(workload) = v.get("workload") {
            need(production, "workload_production_required")?;
            #[cfg(target_os = "linux")]
            climax_helper::workload::validate_context(workload).map_err(crate::err)?;
            #[cfg(not(target_os = "linux"))]
            return Err("workload_linux_only".into());
            let target = &workload["target"];
            need(v["run_as"] == target["run_as"]["ref"] && v["identity"]["run_as"] == target["run_as"]
                && v["identity"]["principal"] == target["principal"]
                && target["uid"].as_u64() != Some(rustix::process::geteuid().as_raw() as u64)
                && target["gid"].as_u64() != Some(rustix::process::getegid().as_raw() as u64)
                && v["identity"]["workspace"]["root_identity"] == raw_digest(format!("{}:{}",target["workspace"]["device"],target["workspace"]["inode"]).as_bytes())
                && (["climax.execution-store/2", "climax.execution-store/3"].contains(&v["execution_store"]["policy"]["schema"].as_str().unwrap_or(""))), "workload_context_binding")?;
            fields.push("workload");
        }
        keys(&v, &fields)?;
        if production {
            need(linux.is_none() && macos.is_none(), "unsupported_profile")?;
            need(
                v["identity"]["profile"]["ref"] == if v.get("workload").is_some() { "climax-separated-workload-verity-v1" } else { "climax-host-user-verity-v1" },
                "unsupported_profile",
            )?;
            #[cfg(target_os = "linux")]
            need(
                v["profile_digest"] == raw_digest(if v.get("workload").is_some() { climax_helper::workload::PROFILE } else { climax_ipc::production::PROFILE })
                    && v["identity"]["profile"]["policy_digest"] == v["profile_digest"],
                "unqualified_policy",
            )?;
        }
        let schema = if online {
            "climax.supervisor-online-context/1"
        } else if production {
            "climax.supervisor-context/1"
        } else if macos.is_some() {
            "climax.m11-synthetic/1"
        } else if linux.is_some() {
            "climax.m10-synthetic/1"
        } else {
            "climax.m05-synthetic/1"
        };
        need(v["schema"] == schema, "unsupported_version")?;
        for (k, def) in [
            ("writer", "component"),
            ("peer", "component"),
            ("identity", "identity"),
            ("root", "os_text"),
            ("run_as", "id"),
            ("profile_digest", "digest"),
        ] {
            if k == "identity" && !online {
                climax_contracts::schema::validate(&v[k], def)?;
            } else {
                validate(&v[k], def)?;
            }
        }
        need(
            v["peer"]["ref"] == v["identity"]["broker"]["ref"]
                && v["peer"]["generation"] == v["identity"]["broker"]["generation"]
                && v["writer"] != v["peer"],
            "binding_mismatch",
        )?;
        need((v["identity"]["profile"]["ref"] == "climax-separated-workload-verity-v1") == v.get("workload").is_some(), "workload_context_required")?;
        let profile_ref = v["identity"]["profile"]["ref"]
            .as_str()
            .ok_or("schema_invalid")?;
        need(
            linux.is_some() || !climax_linux::reserved(profile_ref),
            "linux_installation_required",
        )?;
        need(
            macos.is_some() || !climax_macos::reserved(profile_ref),
            "macos_installation_required",
        )?;
        if let Some(i) = &linux {
            need(
                v["identity"]["profile"] == i.profile().map_err(crate::err)?
                    && v["identity"]["run_as"] == i.value()["run_as"],
                "linux_profile_binding_mismatch",
            )?;
        }
        if let Some(i) = &macos {
            need(
                v["identity"]["profile"] == i.profile().map_err(crate::err)?
                    && v["identity"]["run_as"] == i.value()["run_as"],
                "macos_profile_binding_mismatch",
            )?;
        }
        Ok(Self {
            value: v,
            linux,
            macos,
            production_online: false,
            durable_context: None,
        })
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    /// Execution activation is independently authorized per plan and may advance.
    /// The fixed store instance remains part of durable identity. Historical
    /// contexts without this new extension retain their exact original identity.
    pub(crate) fn durable_value(&self) -> Value {
        if let Some(value) = &self.durable_context { return value.clone(); }
        let mut value = self.value.clone();
        if let Some(authority) = self.value.get("execution_store") {
            value["execution_store"] = json!({"schema":"climax.execution-context/1",
                "root":authority["root"],"control":authority["control"],"policy":authority["policy"]});
        }
        if let Some(object) = value.as_object_mut() {
            object.remove("policy_enrollment");
            object.remove("policy_digest");
        }
        value
    }
    pub fn writer(&self) -> &Value {
        &self.value["writer"]
    }
    pub fn peer(&self) -> &Value {
        &self.value["peer"]
    }
    pub fn root(&self) -> &str {
        text(&self.value["root"])
    }
    pub(crate) fn policy_enrollment(&self) -> Option<&str> {
        self.value.get("policy_enrollment").and_then(Value::as_str)
    }
    pub(crate) fn policy_digest(&self) -> Option<&str> {
        self.value.get("policy_digest").and_then(Value::as_str)
    }
    pub(crate) fn bind(&self, plan: &Record, t0: &Record) -> Result<()> {
        self.bind_physical(plan, t0, false)
    }

    /// A pre-existing T0 may name a caller that was never eligible to run
    /// on this workload. Only a no-permit, owner-wide fence can retire it.
    /// Launch, issued cancellation and retry still require the enrolled subject.
    pub(crate) fn bind_fence(&self, plan: &Record, t0: &Record, q: &Value) -> Result<bool> {
        let p = plan.value();
        let subject = &p["identity"]["principal"];
        let mismatch = self.value.get("workload").is_some_and(|w| w["target"]["principal"] != *subject);
        if mismatch {
            need(self.online() && p["schema"] == "climax.plan/2"
                && q["schema"] == "climax.local-fence-request/2"
                && matches!(q["kind"].as_str(), Some("prestart" | "inspect_prestart"))
                && q["permit_hex"].is_null()
                && p["authority"]["actor"]["subject"] == *subject && p["retry"]["principal"] == *subject
                && self.value["identity"]["principal"] == self.value["workload"]["target"]["principal"],
                "workload_context_binding")?;
        }
        self.bind_physical(plan, t0, mismatch)?;
        Ok(mismatch)
    }

    fn bind_physical(&self, plan: &Record, t0: &Record, exclusion: bool) -> Result<()> {
        d::bind_t0(t0.value(), plan.value())?;
        if let Some(i) = &self.linux {
            i.bind(plan).map_err(crate::err)?;
        }
        if let Some(i) = &self.macos {
            i.bind(plan).map_err(crate::err)?;
        }
        let p = plan.value();
        let b = &p["bounds"];
        let l = &b["limits"];
        let identity_matches =
            if (self.online() && p["schema"] == "climax.plan/2")
                || (self.production() && self.policy_enrollment().is_some())
            {
                [
                    "host_ref",
                    "host_generation",
                    "workspace",
                    "run_as",
                    "profile",
                    "broker",
                ]
                .iter()
                .all(|field| p["identity"][*field] == self.value["identity"][*field])
            } else {
                p["identity"] == self.value["identity"]
            };
        need(
            identity_matches
                && p["components"]["broker"] == *self.peer()
                && p["components"]["supervisor"] == *self.writer()
                && p["components"]["helper"].is_null(),
            "stale_identity",
        )?;
        need(
            b["native_privilege"] == "host_user"
                && b["trust"] == "trusted_host"
                && b["run_as"] == self.value["run_as"]
                && b["profile_digest"] == self.value["profile_digest"],
            "unready",
        )?;
        need(
            b["lifetime"]["kind"] == "bounded"
                && b["publication"].is_null()
                && b["network"] == json!([])
                && b["secrets"] == json!([])
                && b["acquisition"] == "denied"
                && b["effects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|x| x == "observe" || x == "workspace_mutate")
                && !b["required_evidence"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|x| x == "publication" || x == "semantic"),
            "unready",
        )?;
        need(
            ((self.online() && p["schema"] == "climax.plan/2")
                || (p["authority"]["membership_mode"] == "standalone"
                    && p["authority"]["approval"] == "standing"))
                && (p["material_inputs"] == json!([])
                    || self.value.get("execution_store").is_some()),
            "unready",
        )?;
        if p["material_inputs"] != json!([]) {
            let commands = p["invocation"]["commands"]
                .as_array()
                .ok_or("schema_invalid")?;
            need(
                p["material_inputs"]
                    .as_array()
                    .ok_or("schema_invalid")?
                    .len()
                    == commands.len(),
                "verity_binding_count",
            )?;
            for index in 0..commands.len() {
                #[cfg(target_os = "linux")]
                crate::execution_store::validate_material(&p["material_inputs"][index], index).map_err(crate::err)?;
                #[cfg(not(target_os = "linux"))]
                return Err("verity_linux_only".into());
            }
        }
        if let Some(workload) = self.value.get("workload") {
            need((exclusion || p["identity"]["principal"] == workload["target"]["principal"])
                && p["identity"]["run_as"] == workload["target"]["run_as"]
                && workload["target"]["control_roots"].as_array().is_some_and(|roots| roots.contains(&self.value["root"]))
                && (["climax.execution-store/2", "climax.execution-store/3"].contains(&self.value["execution_store"]["policy"]["schema"].as_str().unwrap_or(""))), "workload_context_binding")?;
        }
        need(
            p["invocation"]["cwd"]["path"] == *self.value.get("workload").map_or(&self.value["root"], |w| &w["target"]["workspace"]["path"]),
            "binding_mismatch",
        )?;
        need(
            number(&l["wall_ms"]) <= 10000
                && number(&l["stdout_bytes"]) <= MAX_RETAINED
                && number(&l["stderr_bytes"]) <= MAX_RETAINED
                && (16..=256).contains(&number(&l["open_files"]))
                && (16777216..=536870912).contains(&number(&l["memory_bytes"]))
                && number(&l["cpu_ms"]) <= 10000
                && number(&l["disk_bytes"]) <= 16777216
                && number(&l["pids"]) <= 4096,
            "unready",
        )?;
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub struct Attempt {
    pub plan: Record,
    pub t0: Record,
    pub attempt_id: String,
    pub permit: Option<Record>,
    pub consumption: Option<Record>,
    pub receipt: Option<Record>,
    pub state: String,
    pub cancelled: bool,
    pub batches: Vec<Value>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub native: Option<Value>,
    pub command_exits: Vec<String>,
    pub command_exit_codes: Vec<Option<i32>>,
    pub recovery_unknown: bool,
}
impl Attempt {
    /// Same physical proof for live admission fencing and held offline inspect.
    pub fn update_quiescent(&self) -> bool {
        (self.state == "prepared" && !self.recovery_unknown && self.permit.is_none()
            && self.native.is_none() && self.consumption.is_none())
            // Original-store prestart/retry retirement can destroy a pristine
            // attempt without this supervisor consuming T1, hence without a receipt.
            // Destruction is durable admission exclusion, not execution proof.
            || (self.state == "destroyed" && self.cancelled && !self.recovery_unknown
                && self.permit.is_none() && self.native.is_none() && self.consumption.is_none()
                && self.receipt.is_none() && self.command_exits.is_empty()
                && self.command_exit_codes.is_empty() && self.stdout.is_empty()
                && self.stderr.is_empty() && self.batches.is_empty() && !self.truncated)
            || self.physical_cleanup_proven()
    }
    pub(crate) fn physical_cleanup_proven(&self) -> bool {
        (self.finished() || self.state == "unknown")
            && self.receipt.as_ref().is_some_and(|r| {
                r.value()["facts"]["cleanup"] == "proven"
                    && r.value()["facts"]["residue"] == "none"
            })
    }
    pub fn finished(&self) -> bool {
        self.state == "exited" || self.state == "destroyed"
    }
    fn observed_facts(&self) -> Result<Value> {
        let mut facts = self.receipt.as_ref().ok_or("invalid_transition")?.value()["facts"].clone();
        facts["truncated"] = json!(self.truncated);
        Ok(facts)
    }
    pub fn make_receipt(&self, seq: u64, facts: Value, writer: &Value) -> Result<Record> {
        need(facts["truncated"] == self.truncated, "invalid_transition")?;
        let p = self.plan.value();
        record(
            &json!({"schema":if p["schema"]=="climax.plan/2"{"climax.receipt/2"}else{"climax.receipt/1"},"writer_role":"supervisor","writer":writer,"owner":p["owner"],
            "attempt_id":self.attempt_id,"plan_digest":digest("plan",p)?,"invocation_digest":p["invocation_digest"],
            "consumption_digest":self.consumption.as_ref().map(|c|digest("consumption",c.value())).transpose()?,
            "sequence":seq,"facts":facts,"stdout":{"retained_bytes":self.stdout.len(),"digest":raw_digest(&self.stdout)},
            "stderr":{"retained_bytes":self.stderr.len(),"digest":raw_digest(&self.stderr)}}),
            "receipt",
        )
    }
    pub fn batch(&self, cursor: u64) -> Result<Value> {
        if let Some(b) = self.batches.get(cursor as usize) {
            return Ok(b.clone());
        }
        need(
            cursor == self.batches.len() as u64
                && self
                    .receipt
                    .as_ref()
                    .is_some_and(|r| r.value()["facts"]["output"] == "proven"),
            "outcome_unknown",
        )?;
        Ok(json!({"cursor":cursor,"next_cursor":cursor,"stdout_hex":"","stderr_hex":"","eof":true}))
    }
    pub fn response(
        &self,
        q: &Value,
        seq: u64,
        ctx: &SyntheticContext,
        rejected: bool,
    ) -> Result<Value> {
        if let Some(receipt) = &self.receipt {
            need(
                receipt.value()["facts"]["truncated"] == self.truncated,
                "invalid_transition",
            )?;
        }
        let action = text(&q["action"]);
        let output = if action == "collect" && !rejected {
            self.batch(number(&q["cursor"]))?
        } else {
            Value::Null
        };
        let disposition = if rejected {
            "rejected"
        } else {
            match action {
                "prepare" => "prepared",
                "start" => "start_observed",
                "status" => "status",
                "cancel" => "cancel_requested",
                "collect" => "collected",
                "destroy" => "destroyed",
                _ => return Err("schema_invalid".into()),
            }
        };
        let receipt = self
            .receipt
            .as_ref()
            .map_or(Value::Null, |r| r.value().clone());
        let consumption = self
            .consumption
            .as_ref()
            .map_or(Value::Null, |r| r.value().clone());
        let evidence = raw_digest(&canonical(
            &json!({"schema":"climax.m05-observation/1","state":self.state,"cancelled":self.cancelled,
            "native":self.native,"command_exits":self.command_exits,"recovery_unknown":self.recovery_unknown,"receipt":receipt,"consumption":consumption,
            "owner":q["owner"],"attempt_id":q["attempt_id"],"plan_digest":q["plan_digest"]}),
        )?);
        let response = json!({"schema":if q["schema"]=="climax.supervisor-request/2"{"climax.supervisor-response/2"}else{"climax.supervisor-response/1"},"action":q["action"],"request_id":q["request_id"],
            "owner":q["owner"],"attempt_id":q["attempt_id"],"plan_digest":q["plan_digest"],"cursor":q["cursor"],
            "sequence":seq,"writer":ctx.writer(),"state":self.state,"disposition":disposition,"evidence_digest":evidence,
            "receipt_digest":self.receipt.as_ref().map(|r|digest("receipt",r.value())).transpose()?,
            "output_digest":if output.is_null(){None}else{Some(digest("output",&output)?)},
            "output":output,"terminal":false});
        validate(&response, "supervisor-response")?;
        Ok(json!({"response":response,"receipt":receipt,"consumption":consumption}))
    }
}
#[derive(Clone, Debug)]
pub struct Exchange {
    pub request: Vec<u8>,
    pub response: Value,
}
#[derive(Clone, Debug, Default)]
pub struct State {
    pub sequence: u64,
    pub(crate) retired_expiry_ms: i64,
    pub(crate) retired_nonces: BTreeMap<String, i64>,
    pub(crate) checkpoint_sequence: u64,
    pub(crate) fenced_checkpoint: bool,
    pub(crate) journal: Vec<(u64, Arc<Value>)>,
    pub attempts: BTreeMap<String, Arc<Attempt>>,
    pub exchanges: BTreeMap<String, Arc<Exchange>>,
    pub nonces: BTreeSet<String>,
    pub permits: BTreeSet<String>,
    pub(crate) fenced_nonces: BTreeSet<String>,
    pub(crate) fences: BTreeMap<String, Arc<Value>>,
    pub(crate) prestarts: BTreeMap<String, Arc<Value>>,
}
impl State {
    pub fn attempt(&self, k: &str) -> Result<&Attempt> {
        self.attempts
            .get(k)
            .map(Arc::as_ref)
            .ok_or("invalid_transition".into())
    }
    pub(crate) fn apply(&mut self, seq: u64, e: &Value, ctx: &SyntheticContext) -> Result<()> {
        for field in [
            "key",
            "plan_hex",
            "t0_hex",
            "permit_hex",
            "attempt_id",
            "request",
            "stdout_hex",
            "stderr_hex",
            "exit",
            "state",
        ] {
            if let Some(value) = e.get(field) {
                need(value.is_string(), "schema_invalid")?;
            }
        }
        need(
            seq == self.sequence.checked_add(1).ok_or("bounds_exceeded")?
                && seq <= 2251799813685247,
            "quarantined",
        )?;
        match e["kind"].as_str().ok_or("schema_invalid")? {
            "m06_fence" | "principal_exclusion" => crate::recovery::apply(self, seq, e, ctx)?,
            "prepare" => {
                keys(e, &["kind", "plan_hex", "t0_hex", "attempt_id"])?;
                let plan =
                    climax_contracts::wire::decode(&unhex(text(&e["plan_hex"]))?, "plan", true)?;
                let t0 = climax_contracts::wire::decode(&unhex(text(&e["t0_hex"]))?, "t0", true)?;
                validate(&e["attempt_id"], "id")?;
                ctx.bind(&plan, &t0)?;
                let k = key(&plan.value()["owner"], text(&e["attempt_id"]))?;
                need(
                    !self.attempts.contains_key(&k) && self.attempts.len() < MAX_ATTEMPTS,
                    "invalid_transition",
                )?;
                crate::recovery::allow_prepare(self, &plan, &t0)?;
                self.attempts.insert(
                    k,
                    Arc::new(Attempt {
                        plan,
                        t0,
                        attempt_id: text(&e["attempt_id"]).into(),
                        permit: None,
                        consumption: None,
                        receipt: None,
                        state: "prepared".into(),
                        cancelled: false,
                        batches: vec![],
                        stdout: vec![],
                        stderr: vec![],
                        truncated: false,
                        native: None,
                        command_exits: vec![],
                        command_exit_codes: vec![],
                        recovery_unknown: false,
                    }),
                );
            }
            "consume" => {
                if e.get("current_identity").is_some() {
                    keys(
                        e,
                        &["kind", "key", "permit_hex", "now_ms", "current_identity"],
                    )?;
                    validate(&e["current_identity"], "identity")?;
                } else {
                    keys(e, &["kind", "key", "permit_hex", "now_ms"])?;
                }
                validate(&e["now_ms"], "uint")?;
                let p =
                    climax_contracts::wire::decode(&unhex(text(&e["permit_hex"]))?, "t1", true)?;
                let a = self.attempt(text(&e["key"]))?;
                need(
                    a.state == "prepared" && !a.cancelled && a.permit.is_none(),
                    "invalid_transition",
                )?;
                need(p.value()["attempt_id"] == a.attempt_id, "binding_mismatch")?;
                let hash = digest("permit", p.value())?;
                need(
                    !self.permits.contains(&hash)
                        && !self.nonces.contains(text(&p.value()["nonce"]))
                        && !self.retired_nonces.contains_key(&raw_digest(text(&p.value()["nonce"]).as_bytes()))
                        && !self.fenced_nonces.contains(text(&p.value()["nonce"])),
                    "invalid_transition",
                )?;
                let now = e["now_ms"].as_i64().ok_or("schema_invalid")?;
                need(d::num(&p.value()["expires_ms"]) > self.retired_expiry_ms,
                    "authority_denied")?;
                d::start_decision(
                    a.t0.value(),
                    p.value(),
                    a.plan.value(),
                    None,
                    now,
                    true,
                    e.get("current_identity").unwrap_or(&ctx.value["identity"]),
                    true,
                    true,
                    false,
                    false,
                )?;
                let skew = d::num(&a.plan.value()["authority"]["max_clock_skew_ms"]);
                need(
                    d::num(&p.value()["not_before_ms"]) <= now - skew
                        && now + skew < d::num(&p.value()["expires_ms"]),
                    "authority_denied",
                )?;
                let a = Arc::make_mut(self.attempts.get_mut(text(&e["key"])).unwrap());
                a.consumption = Some(record(
                    &json!({"schema":if p.value()["schema"]=="climax.t1/2"{"climax.consumption/2"}else{"climax.consumption/1"},"owner":p.value()["owner"],"attempt_id":a.attempt_id,
                    "permit_digest":hash,"endpoint":ctx.writer(),"sequence":seq*4,"possible_start":true}),
                    "consumption",
                )?);
                a.permit = Some(p.clone());
                a.state = "possible_start".into();
                a.receipt =
                    Some(a.make_receipt(seq * 4 + 1, unknown_facts(a.cancelled), ctx.writer())?);
                self.permits.insert(hash);
                self.nonces.insert(text(&p.value()["nonce"]).into());
            }
            "native" => {
                keys(e, &["kind", "key", "identity", "command_index"])?;
                validate(&e["command_index"], "uint")?;
                let identity = &e["identity"];
                if identity.get("platform").is_none() {
                    let mut fields = vec!["pid", "start_ticks", "boot_id", "supervisor_pid"];
                    if identity.get("execution").is_some() {
                        fields.push("execution");
                    }
                    if identity.get("workload").is_some() { fields.push("workload"); }
                    keys(identity, &fields)?;
                    for k in ["pid", "start_ticks", "supervisor_pid"] {
                        validate(&identity[k], "positive")?;
                    }
                    validate(&identity["boot_id"], "id")?;
                } else {
                    keys(
                        identity,
                        &[
                            "platform",
                            "pid",
                            "supervisor_pid",
                            "process_group",
                            "launch_ms",
                            "executable_digest",
                            "executable_device",
                            "executable_inode",
                            "cwd_identity",
                            "uid",
                            "gid",
                            "groups",
                        ],
                    )?;
                    need(identity["platform"] == "darwin", "schema_invalid")?;
                    for k in [
                        "pid",
                        "supervisor_pid",
                        "process_group",
                        "launch_ms",
                        "executable_inode",
                    ] {
                        validate(&identity[k], "positive")?;
                    }
                    for k in ["executable_device", "uid", "gid"] {
                        validate(&identity[k], "uint")?;
                    }
                    validate(&identity["executable_digest"], "digest")?;
                    validate(&identity["cwd_identity"], "digest")?;
                    need(
                        identity["uid"].as_u64().is_some_and(|uid| uid != 0),
                        "schema_invalid",
                    )?;
                    let groups = identity["groups"].as_array().ok_or("schema_invalid")?;
                    need(
                        !groups.is_empty()
                            && groups.len() <= 128
                            && groups.iter().all(|group| {
                                group.as_u64().is_some_and(|value| value <= u32::MAX as u64)
                            })
                            && groups
                                .windows(2)
                                .all(|pair| pair[0].as_u64() < pair[1].as_u64())
                            && groups.iter().any(|group| group == &identity["gid"]),
                        "schema_invalid",
                    )?;
                }
                let a = Arc::make_mut(
                    self.attempts
                        .get_mut(text(&e["key"]))
                        .ok_or("invalid_transition")?,
                );
                let index = number(&e["command_index"]) as usize;
                need(
                    (a.state == "possible_start" || a.state == "running")
                        && !a.recovery_unknown
                        && !a.cancelled
                        && index == a.command_exits.len()
                        && index
                            < a.plan.value()["invocation"]["commands"]
                                .as_array()
                                .unwrap()
                                .len()
                        && a.native.as_ref().map_or(0, |n| n.as_array().unwrap().len()) == index,
                    "invalid_transition",
                )?;
                if let Some(observation) = identity.get("execution") {
                    #[cfg(target_os = "linux")]
                    crate::execution_store::validate_observation(
                        observation,
                        &a.plan.value()["invocation"]["commands"][index],
                        &a.plan.value()["material_inputs"][index],
                        index,
                        ctx.value()
                            .get("execution_store")
                            .ok_or("verity_authority_required")?,
                    ).map_err(crate::err)?;
                    #[cfg(not(target_os = "linux"))]
                    return Err("verity_linux_only".into());
                } else {
                    need(
                        a.plan.value()["material_inputs"] == json!([]),
                        "verity_observation_required",
                    )?;
                }
                if let Some(workload) = ctx.value().get("workload") {
                    #[cfg(target_os = "linux")]
                    climax_helper::workload::validate_evidence(&identity["workload"], workload, a.plan.value(), a.permit.as_ref().ok_or("workload_permit")?.value(), a.consumption.as_ref().ok_or("workload_consumption")?.value(), index).map_err(crate::err)?;
                    need(identity["workload"]["deployment"]["supervisor_uid"] == ctx.value()["execution_store"]["policy"]["root_identity"]["uid"]
                        && identity["workload"]["deployment"]["supervisor_gid"] == ctx.value()["execution_store"]["policy"]["root_identity"]["gid"],
                        "workload_control_identity")?;
                } else { need(identity.get("workload").is_none(), "unexpected_workload_evidence")?; }
                let identities = a.native.get_or_insert(json!([])).as_array_mut().unwrap();
                identities.push(e["identity"].clone());
                a.state = "running".into();
                let mut facts = a.observed_facts()?;
                facts["start"] = json!("started");
                a.receipt = Some(a.make_receipt(seq * 4, facts, ctx.writer())?);
            }
            "command_exit" => {
                if e.get("exit_code").is_some() {
                    let mut fields = vec!["kind","key","command_index","exit","exit_code"];
                    if e.get("workload").is_some() { fields.push("workload"); }
                    keys(e,&fields)?;
                    need(e["exit_code"].is_null() || e["exit_code"].as_u64().is_some_and(|v|v<=255),"schema_invalid")?;
                    if let Some(code)=e["exit_code"].as_u64() { need(e["exit"]==if code==0{"zero"}else{"nonzero"},"invalid_transition")?; }
                } else { keys(e, &["kind", "key", "command_index", "exit"])?; }
                validate(&e["command_index"], "uint")?;
                need(
                    ["zero", "nonzero", "signal"]
                        .iter()
                        .any(|x| e["exit"] == *x),
                    "schema_invalid",
                )?;
                let a = Arc::make_mut(
                    self.attempts
                        .get_mut(text(&e["key"]))
                        .ok_or("invalid_transition")?,
                );
                let index = number(&e["command_index"]) as usize;
                need(
                    (a.state == "running" || a.state == "unknown")
                        && !a.recovery_unknown
                        && index == a.command_exits.len()
                        && a.native
                            .as_ref()
                            .is_some_and(|n| n.as_array().unwrap().len() == index + 1),
                    "invalid_transition",
                )?;
                if ctx.value().get("workload").is_some() {
                    #[cfg(target_os = "linux")]
                    climax_helper::workload::validate_completion(&e["workload"], &a.native.as_ref().unwrap()[index]["workload"]).map_err(crate::err)?;
                    need(e["workload"]["exit"] == e["exit"] && e["workload"]["exit_code"] == e["exit_code"], "workload_exit_binding")?;
                    a.native.as_mut().unwrap()[index]["workload_completion"] = e["workload"].clone();
                } else { need(e.get("workload").is_none(), "unexpected_workload_evidence")?; }
                a.command_exits.push(text(&e["exit"]).into());
                a.command_exit_codes.push(e["exit_code"].as_i64().map(|n|n as i32));
            }
            "output" => {
                keys(e, &["kind", "key", "stdout_hex", "stderr_hex", "truncated"])?;
                let out = unhex(text(&e["stdout_hex"]))?;
                let stderr = unhex(text(&e["stderr_hex"]))?;
                need(
                    out.len() <= 8192 && stderr.len() <= 8192 && e["truncated"].is_boolean(),
                    "bounds_exceeded",
                )?;
                let a = Arc::make_mut(
                    self.attempts
                        .get_mut(text(&e["key"]))
                        .ok_or("invalid_transition")?,
                );
                need(
                    (a.state == "running" || a.state == "unknown")
                        && !a.recovery_unknown
                        && a.receipt.as_ref().unwrap().value()["facts"]["output"] == "unknown",
                    "invalid_transition",
                )?;
                need(
                    a.stdout.len() + out.len()
                        <= number(&a.plan.value()["bounds"]["limits"]["stdout_bytes"]) as usize
                        && a.stderr.len() + stderr.len()
                            <= number(&a.plan.value()["bounds"]["limits"]["stderr_bytes"]) as usize,
                    "bounds_exceeded",
                )?;
                if !out.is_empty() || !stderr.is_empty() {
                    let cursor = a.batches.len();
                    a.batches.push(json!({"cursor":cursor,"next_cursor":cursor+1,"stdout_hex":hex(&out),"stderr_hex":hex(&stderr),"eof":false}));
                    a.stdout.extend(out);
                    a.stderr.extend(stderr);
                }
                a.truncated |= e["truncated"] == true;
                a.receipt = Some(a.make_receipt(seq * 4, a.observed_facts()?, ctx.writer())?);
            }
            // Only the consuming writer, in the immediately following event,
            // can record that its launch gate refused the first birth. Neither
            // restart reconciliation nor an arbitrary observation can do so.
            "birth_excluded" => {
                keys(e, &["kind", "key", "consumption_digest"])?;
                let a = Arc::make_mut(self.attempts.get_mut(text(&e["key"])).ok_or("invalid_transition")?);
                let consumed = a.consumption.as_ref().ok_or("invalid_transition")?.value();
                let prior = a.receipt.as_ref().ok_or("invalid_transition")?;
                need(a.state == "possible_start" && !a.recovery_unknown && a.permit.is_some()
                    && a.native.is_none() && a.command_exits.is_empty() && a.command_exit_codes.is_empty()
                    && !a.truncated && a.stdout.is_empty() && a.stderr.is_empty() && a.batches.is_empty()
                    && consumed["sequence"] == (seq - 1) * 4
                    && prior.value()["sequence"] == (seq - 1) * 4 + 1
                    && e["consumption_digest"] == digest("consumption", consumed)?,
                    "invalid_transition")?;
                let mut facts = unknown_facts(a.cancelled);
                facts["cleanup"] = json!("proven");
                facts["residue"] = json!("none");
                facts["output"] = json!("proven");
                let next = a.make_receipt(seq * 4, facts, ctx.writer())?;
                d::receipt_successor(prior, &next)?;
                a.receipt = Some(next);
                a.state = "unknown".into();
            }
            "observe" => {
                keys(e, &["kind", "key", "facts", "state"])?;
                let a = Arc::make_mut(
                    self.attempts
                        .get_mut(text(&e["key"]))
                        .ok_or("invalid_transition")?,
                );
                need(a.permit.is_some() && !a.finished(), "invalid_transition")?;
                let next = a.make_receipt(seq * 4, e["facts"].clone(), ctx.writer())?;
                let old = a.receipt.as_ref().unwrap();
                d::receipt_successor(old, &next)?;
                need(
                    next.value()["facts"]["start"] != "not_started"
                        && next.value()["facts"]["truncated"] == a.truncated,
                    "invalid_transition",
                )?;
                for field in [
                    "output",
                    "cleanup",
                    "residue",
                    "publication",
                    "semantic",
                    "cancel",
                ] {
                    let prior = &old.value()["facts"][field];
                    if ["proven", "confirmed"].iter().any(|s| prior == *s) {
                        need(prior == &next.value()["facts"][field], "invalid_transition")?;
                    }
                }
                need(
                    next.value()["facts"]["publication"] == "not_applicable"
                        && next.value()["facts"]["semantic"] == "not_required"
                        && next.value()["facts"]["absence_proof"].is_null()
                        && next.value()["facts"]["transfer_receipt"].is_null(),
                    "invalid_transition",
                )?;
                need(
                    ["possible_start", "running", "exited", "unknown"]
                        .iter()
                        .any(|s| e["state"] == *s),
                    "invalid_transition",
                )?;
                let facts = &next.value()["facts"];
                need(
                    facts["start"]
                        == if a.native.is_some() {
                            "started"
                        } else {
                            "possible_start"
                        },
                    "invalid_transition",
                )?;
                let completed = a.command_exits.len();
                let total = a.plan.value()["invocation"]["commands"]
                    .as_array()
                    .unwrap()
                    .len();
                let stopped = a.plan.value()["invocation"]["sequence"] == "stop_on_failure"
                    && a.command_exits.last().is_some_and(|x| x != "zero");
                let aggregate = if completed == total || stopped {
                    a.command_exits
                        .iter()
                        .find(|x| x.as_str() != "zero")
                        .map_or("zero", String::as_str)
                } else {
                    "unknown"
                };
                need(facts["exit"] == aggregate, "invalid_transition")?;
                if facts.get("command_exit_codes").is_some() {
                    need(facts["command_exit_codes"] == json!(a.command_exit_codes),"invalid_transition")?;
                }
                if facts["cleanup"] == "proven" || facts["output"] == "proven" {
                    need(
                        completed > 0
                            && a.native
                                .as_ref()
                                .is_some_and(|n| n.as_array().unwrap().len() == completed),
                        "invalid_transition",
                    )?;
                }
                need(
                    facts["residue"] != "none" || facts["cleanup"] == "proven",
                    "invalid_transition",
                )?;
                need(
                    facts["cancel"] != "confirmed" || (a.cancelled && facts["cleanup"] == "proven"),
                    "invalid_transition",
                )?;
                if e["state"] == "exited" {
                    need(
                        next.value()["facts"]["start"] == "started"
                            && ["zero", "nonzero", "signal"]
                                .iter()
                                .any(|s| next.value()["facts"]["exit"] == *s),
                        "invalid_transition",
                    )?;
                }
                a.state = text(&e["state"]).into();
                a.receipt = Some(next);
            }
            "cancel" => {
                keys(e, &["kind", "key"])?;
                let a = Arc::make_mut(
                    self.attempts
                        .get_mut(text(&e["key"]))
                        .ok_or("invalid_transition")?,
                );
                need(!a.finished(), "invalid_transition")?;
                a.cancelled = true;
                if a.receipt.is_some() {
                    let mut facts = a.observed_facts()?;
                    if facts["cancel"] == "none" {
                        facts["cancel"] = json!("requested");
                    }
                    facts["truncated"] = json!(a.truncated);
                    a.receipt = Some(a.make_receipt(seq * 4, facts, ctx.writer())?);
                }
            }
            "reconcile" => {
                let selected=e.get("key").map(|v|v.as_str().ok_or("schema_invalid")).transpose()?;
                if let Some(selected)=selected {
                    keys(e,&["kind","key"])?;
                    need(self.attempts.contains_key(selected),"invalid_transition")?;
                }else{keys(e, &["kind"])?;}
                for (key,a) in &mut self.attempts {
                    if selected.is_none_or(|selected|selected==key) && a.permit.is_some() && !a.finished() {
                        let a = Arc::make_mut(a);
                        need(
                            a.receipt.as_ref().ok_or("invalid_transition")?.value()["facts"]["truncated"]
                                == a.truncated,
                            "invalid_transition",
                        )?;
                        a.recovery_unknown = true;
                        a.state = "unknown".into();
                    }
                }
            }
            "destroy" => {
                keys(e, &["kind", "key"])?;
                let a = Arc::make_mut(
                    self.attempts
                        .get_mut(text(&e["key"]))
                        .ok_or("invalid_transition")?,
                );
                need(
                    (a.permit.is_none() && a.state == "prepared")
                        || (a.finished()
                            && a.receipt.as_ref().is_some_and(|r| {
                                r.value()["facts"]["cleanup"] == "proven"
                                    && r.value()["facts"]["residue"] == "none"
                            })),
                    "outcome_unknown",
                )?;
                a.state = "destroyed".into();
                a.cancelled = true;
            }
            "control" => {
                if e.get("current_identity").is_some() {
                    keys(
                        e,
                        &[
                            "kind",
                            "request",
                            "t0_hex",
                            "now_ms",
                            "rejected",
                            "current_identity",
                        ],
                    )?;
                    validate(&e["current_identity"], "identity")?;
                } else {
                    keys(e, &["kind", "request", "t0_hex", "now_ms", "rejected"])?;
                }
                need(e["rejected"].is_boolean(), "schema_invalid")?;
                validate(&e["now_ms"], "uint")?;
                let raw = text(&e["request"]).as_bytes();
                need(raw.len() <= MAX_WIRE, "bounds_exceeded")?;
                let request = climax_contracts::wire::decode(raw, "supervisor-request", false)?;
                let q = request.value();
                let plan =
                    climax_contracts::wire::decode(&unhex(text(&q["plan_hex"]))?, "plan", true)?;
                let t0 = climax_contracts::wire::decode(&unhex(text(&e["t0_hex"]))?, "t0", true)?;
                ctx.bind(&plan, &t0)?;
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
                need(
                    !self.exchanges.contains_key(&id) && self.exchanges.len() < MAX_EXCHANGES,
                    "retry_conflict",
                )?;
                let rejected = e["rejected"] == true;
                if let Some(a) = self.attempts.get(&k) {
                    need(a.plan == plan && a.t0 == t0, "binding_mismatch")?;
                }
                if !rejected
                    && q["action"] == "prepare"
                    && let Some(identity) = e.get("current_identity")
                {
                    d::check_plan(
                        plan.value(),
                        identity,
                        e["now_ms"].as_i64().ok_or("schema_invalid")?,
                        true,
                        true,
                    )?;
                }
                if !rejected {
                    let action = match text(&q["action"]) {
                        "prepare" => {
                            if self.attempts.contains_key(&k) {
                                need(self.attempt(&k)?.state == "prepared", "invalid_transition")?;
                                None
                            } else {
                                Some(
                                    json!({"kind":"prepare","plan_hex":q["plan_hex"],"t0_hex":e["t0_hex"],"attempt_id":q["attempt_id"]}),
                                )
                            }
                        }
                        "start" => {
                            if let Some(p) = &self.attempt(&k)?.permit {
                                need(
                                    unhex(text(&q["permit_hex"]))? == p.original_bytes(),
                                    "binding_mismatch",
                                )?;
                                None
                            } else {
                                let mut consume = json!({"kind":"consume","key":k,"permit_hex":q["permit_hex"],"now_ms":e["now_ms"]});
                                if let Some(identity) = e.get("current_identity") {
                                    consume["current_identity"] = identity.clone();
                                }
                                Some(consume)
                            }
                        }
                        "cancel" => {
                            if self.attempt(&k)?.finished() || self.attempt(&k)?.cancelled {
                                None
                            } else {
                                Some(json!({"kind":"cancel","key":k}))
                            }
                        }
                        "destroy" => {
                            if self.attempt(&k)?.state == "destroyed" {
                                None
                            } else {
                                Some(json!({"kind":"destroy","key":k}))
                            }
                        }
                        "status" | "collect" => None,
                        _ => return Err("schema_invalid".into()),
                    };
                    if let Some(action) = action {
                        self.apply(seq, &action, ctx)?;
                    }
                }
                let a = self.attempt(&k)?;
                let response = a.response(q, seq * 4 + 2, ctx, rejected)?;
                self.exchanges.insert(
                    id,
                    Arc::new(Exchange {
                        request: raw.to_vec(),
                        response,
                    }),
                );
            }
            _ => return Err("unsupported_version".into()),
        }
        self.sequence = seq;
        Ok(())
    }
}
pub fn unknown_facts(cancel: bool) -> Value {
    json!({"start":"possible_start","exit":"unknown","output":"unknown","truncated":false,"cleanup":"unknown","residue":"unknown",
        "publication":"not_applicable","semantic":"not_required","cancel":if cancel{"requested"}else{"none"},"absence_proof":null,"transfer_receipt":null})
}

#[cfg(all(test, target_os = "linux"))]
mod packaged_context_tests {
    use super::*;

    #[test]
    fn separated_label_requires_a_distinct_matching_production_context() {
        let fixtures: Value = serde_json::from_slice(include_bytes!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        let p = &fixtures["fixtures"]["plan"];
        let mut identity = p["identity"].clone();
        let digest = raw_digest(climax_helper::workload::PROFILE);
        identity["profile"] = json!({"ref":climax_helper::workload::PROFILE_REF,"generation":"1","policy_digest":digest});
        let value = json!({"schema":"climax.supervisor-context/1","writer":p["components"]["supervisor"],"peer":p["components"]["broker"],"identity":identity,"root":"/var/lib/climax/host/workspace","run_as":identity["run_as"]["ref"],"profile_digest":digest});
        assert!(SyntheticContext::decode_production(&canonical(&value).unwrap()).is_err());
        let mut synthetic = value.clone(); synthetic["schema"] = json!("climax.m05-synthetic/1");
        assert!(SyntheticContext::decode(&canonical(&synthetic).unwrap()).is_err());
        let target = json!({"principal":identity["principal"],"run_as":{"ref":format!("uid-{}",rustix::process::geteuid().as_raw()),"generation":"1"},"uid":rustix::process::geteuid().as_raw(),"gid":rustix::process::getegid().as_raw(),"groups":[],"workspace":{"path":"/var/lib/climax/workloads/owner","device":7,"inode":77},"control_roots":["/var/lib/climax/host"]});
        let mut same = value; same["identity"]["run_as"] = target["run_as"].clone(); same["run_as"] = target["run_as"]["ref"].clone(); same["identity"]["workspace"]["root_identity"] = json!(raw_digest(b"7:77")); same["workload"] = json!({"schema":"climax.workload-context/2","profile_sha256":digest,"target":target});
        assert!(SyntheticContext::decode_production(&canonical(&same).unwrap()).is_err());
    }

    #[test]
    fn native_runtime_selection_preserves_original_durable_context_bytes() {
        let fixtures: Value = serde_json::from_slice(include_bytes!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        let plan = &fixtures["fixtures"]["plan"];
        let mut identity = plan["identity"].clone();
        let profile = raw_digest(climax_ipc::production::PROFILE);
        identity["profile"] = json!({"ref":"climax-host-user-verity-v1","generation":"1","policy_digest":profile});
        let value = json!({"schema":"climax.supervisor-context/1","writer":plan["components"]["supervisor"],"peer":plan["components"]["broker"],
            "identity":identity,"root":std::env::var("CLIMAX_TEST_ROOT").unwrap(),"run_as":identity["run_as"]["ref"],"profile_digest":profile});
        let raw = canonical(&value).unwrap();
        let old = SyntheticContext::decode_production(&raw).unwrap();
        let selected = SyntheticContext::decode_production_online(&raw).unwrap();
        assert!(!old.online());
        assert!(selected.online() && selected.production());
        assert_eq!(canonical(&old.durable_value()).unwrap(), canonical(&selected.durable_value()).unwrap());
        assert_eq!(selected.value(), &value);

        let physical = json!({"device":1,"inode":2,"uid":rustix::process::geteuid().as_raw(),"gid":rustix::process::getegid().as_raw(),"mode":448});
        let object = json!({"source_sha256":"a".repeat(64),"source_size":1,"role":"executable",
            "verity":{"version":1,"algorithm":"sha256","block_size":4096,"salt_hex":""},"verity_digest":"b".repeat(64)});
        let authority = json!({"schema":"climax.execution-authority/1","root":"/private/material","control":"/private/control",
            "head_sha256":"c".repeat(64),"sequence":1,
            "policy":{"schema":"climax.execution-store/1","store_id":"test","filesystem_profile":"ext4-verity-v1",
                "filesystem_uuid":"d".repeat(32),"root_identity":physical,"control_identity":physical,"lease_identity":physical},
            "generation":{"schema":"climax.execution-generation/1","store_id":"test","generation_id":"g1","candidate_sha256":"e".repeat(64),"compatibility":"test","objects":{"tool":object}},
            "physical":{"generation":physical,"manifest":physical,"objects":{"tool":physical}}});
        let mut attached = value.clone(); attached["execution_overlay"] = authority.clone();
        let raw = canonical(&attached).unwrap();
        assert!(SyntheticContext::decode_production(&raw).is_err());
        let runtime = SyntheticContext::decode_production_online(&raw).unwrap();
        assert_eq!(runtime.durable_value(), old.durable_value());
        assert_eq!(runtime.value()["execution_store"], authority);
        // The real physical owner reopens its original database/floor unchanged.
        let path = std::path::PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap())
            .join(format!("material-context-{}",std::process::id()));
        let store = crate::storage::ReceiptStore::create_historical_fixture(&path,old.clone()).unwrap();
        let floor = store.floor(); drop(store);
        let store = crate::storage::ReceiptStore::open(&path,runtime,&floor).unwrap();
        assert_eq!(store.floor().value(),floor.value()); drop(store);
        let mut foreign = attached.clone(); foreign["root"] = json!("/foreign/root");
        assert!(crate::storage::ReceiptStore::open(&path,SyntheticContext::decode_production_online(&canonical(&foreign).unwrap()).unwrap(),&floor).is_err());
        std::fs::remove_dir_all(path).unwrap();
        attached["execution_overlay"]["head_sha256"] = json!("invalid");
        assert!(SyntheticContext::decode_production_online(&canonical(&attached).unwrap()).is_err());
        attached["execution_overlay"] = authority.clone(); attached["execution_store"] = authority;
        attached["execution_overlay"]["policy"]["filesystem_uuid"] = json!("f".repeat(32));
        assert!(SyntheticContext::decode_production_online(&canonical(&attached).unwrap()).is_err());

        let native: Value = serde_json::from_slice(include_bytes!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let mut fresh = value;
        fresh["schema"] = json!("climax.supervisor-online-context/1");
        fresh["identity"] = native["fixtures"]["public-request"]["target_identity"].clone();
        fresh["identity"]["profile"] = identity["profile"].clone();
        fresh["identity"]["broker"] = identity["broker"].clone();
        fresh["run_as"] = fresh["identity"]["run_as"]["ref"].clone();
        let raw = canonical(&fresh).unwrap();
        let accepted = SyntheticContext::decode_online(&raw).unwrap();
        let packaged = SyntheticContext::decode_production_online(&raw).unwrap();
        assert!(!accepted.production()); // Existing synthetic stores keep their marker.
        assert!(packaged.production() && packaged.online());
        assert_eq!(accepted.durable_value(), packaged.durable_value());
        assert!(SyntheticContext::decode_production(&raw).is_err());
        fresh["profile_digest"] = json!("0".repeat(64));
        assert!(SyntheticContext::decode_production_online(&canonical(&fresh).unwrap()).is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "deployment_tests.rs"]
pub(crate) mod deployment_tests;

#[cfg(test)]
mod safe_update_tests {
    use super::*;
    #[test]
    fn safe_update_unknown_consumed_or_cleanup_uncertain_is_never_quiescent() {
        let corpus: Value = serde_json::from_str(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let f = &corpus["fixtures"];
        let mut a = Attempt { plan: record(&f["plan"].clone(), "plan").unwrap(), t0: record(&f["t0"].clone(), "t0").unwrap(),
            attempt_id: "attempt-a".into(), permit: None, consumption: None, receipt: None, state: "prepared".into(),
            cancelled: false, batches: vec![], stdout: vec![], stderr: vec![], truncated: false, native: None,
            command_exits: vec![], command_exit_codes: vec![], recovery_unknown: false };
        assert!(a.update_quiescent());
        let pristine = a.clone();
        a.state = "destroyed".into(); a.cancelled = true;
        assert!(a.update_quiescent());
        for variant in ["not_retired", "recovery_unknown", "permit", "native", "consumption",
                        "stdout", "stderr", "batches", "truncated", "command_exit", "command_code"] {
            let mut bad = a.clone();
            match variant {
                "not_retired" => bad.cancelled = false,
                "recovery_unknown" => bad.recovery_unknown = true,
                "permit" => bad.permit = Some(record(&f["t1"].clone(), "t1").unwrap()),
                "native" => bad.native = Some(json!([])),
                "consumption" => bad.consumption = Some(record(&f["consumption"].clone(), "consumption").unwrap()),
                "stdout" => bad.stdout.push(1),
                "stderr" => bad.stderr.push(1),
                "batches" => bad.batches.push(json!({})),
                "truncated" => bad.truncated = true,
                "command_exit" => bad.command_exits.push("unknown".into()),
                "command_code" => bad.command_exit_codes.push(None),
                _ => unreachable!(),
            }
            assert!(!bad.update_quiescent(), "receiptless retirement: {variant}");
        }
        a = pristine;
        a.state = "unknown".into(); assert!(!a.update_quiescent());
        a.state = "prepared".into(); a.recovery_unknown = true; assert!(!a.update_quiescent());
        a.recovery_unknown = false; a.permit = Some(record(&f["t1"].clone(), "t1").unwrap());
        assert!(!a.update_quiescent());
        a.consumption = Some(record(&f["consumption"].clone(), "consumption").unwrap());
        a.state = "running".into(); assert!(!a.update_quiescent());
        a.state = "exited".into(); assert!(!a.update_quiescent());
        a.receipt = Some(record(&f["receipt"].clone(), "receipt").unwrap()); assert!(a.update_quiescent());
        let mut receipt = f["receipt"].clone();
        receipt["facts"]["exit"] = json!("unknown");
        receipt["facts"]["output"] = json!("unknown");
        a.state = "unknown".into();
        a.receipt = Some(record(&receipt, "receipt").unwrap());
        assert!(a.update_quiescent(), "physical proof survives an unknown command result");
        for (field,value) in [("cleanup", "unknown"), ("residue", "present"), ("residue", "unknown")] {
            let mut receipt = f["receipt"].clone(); receipt["facts"][field] = json!(value);
            a.receipt = Some(record(&receipt, "receipt").unwrap());
            assert!(!a.update_quiescent(), "{field}={value}");
        }
    }
}
