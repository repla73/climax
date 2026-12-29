//! Explicit M06 synthetic launcher. Authority fixtures enter only over inherited pipes.
//! No production configuration, public ingress, credential or default state lookup.
use crate::{
    broker::{Admission, Broker},
    local::{Command, LocalSupervisor, projection},
    plan::{
        CheckStage, Control, CurrentFacts, HostAuthority, RecoveryProof, Resolution, ResolvedPlan,
    },
    sqlite::{RecoveryFloor, SqliteStore},
    store::DomainStore,
};
use climax_contracts::{canonical::unhex, schema::Record};
use climax_ipc::{self as ipc, Peer, Pipe, Result, err, keys, need, text, uint};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path, time::Duration};
struct Host {
    p: Record,
    retry_actors: Vec<String>,
    recovery_ready: bool,
    linux: Option<climax_linux::Installation>,
    macos: Option<climax_macos::Installation>,
    linux_admissions_enabled: bool,
    macos_admissions_enabled: bool,
}
impl HostAuthority for Host {
    fn authenticate_retry(&self, r: &Record, _: &[u8]) -> climax_contracts::Result<()> {
        crate::decisions::require(
            r.value()["principal"] == self.p.value()["identity"]["principal"],
            "authority_denied",
        )
    }
    fn resolve(&self, _: &Record) -> climax_contracts::Result<Resolution> {
        if let Some(i) = &self.linux {
            crate::decisions::require(self.linux_admissions_enabled, "unready")?;
            i.bind(&self.p)
                .and_then(|()| i.preflight())
                .map_err(|_| "unready")?;
        }
        if let Some(i) = &self.macos {
            crate::decisions::require(self.macos_admissions_enabled, "unready")?;
            i.bind(&self.p)
                .and_then(|()| i.preflight())
                .map_err(|_| "unready")?;
        }
        let p = self.p.value();
        Ok(Resolution {
            operation_id: crate::decisions::text(&p["operation_id"]).into(),
            identity: p["identity"].clone(),
            authority: p["authority"].clone(),
            components: p["components"].clone(),
            material_inputs: p["material_inputs"].clone(),
            executable_digests: crate::decisions::arr(&p["invocation"]["commands"])
                .iter()
                .map(|c| crate::decisions::text(&c["executable_digest"]).into())
                .collect(),
            locks: json!([]),
            now_ms: p["created_ms"].as_i64().ok_or("schema_invalid")?,
        })
    }
    fn current(
        &self,
        _: &ResolvedPlan,
        l: &Value,
        stage: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        let p = self.p.value();
        Ok(CurrentFacts {
            identity: p["identity"].clone(),
            authority: p["authority"].clone(),
            components: p["components"].clone(),
            material_inputs: p["material_inputs"].clone(),
            locks: l.clone(),
            now_ms: ipc::now_ms().map_err(|_| "unready")?,
            trusted_time: true,
            ready: self.linux_admissions_enabled
                && self.macos_admissions_enabled
                && (stage != CheckStage::Recovery || self.recovery_ready)
                && self
                    .linux
                    .as_ref()
                    .is_none_or(|i| i.bind(&self.p).and_then(|()| i.preflight()).is_ok())
                && self
                    .macos
                    .as_ref()
                    .is_none_or(|i| i.bind(&self.p).and_then(|()| i.preflight()).is_ok()),
            approval_plan_digest: None,
            delegation: None,
            max_permit_lifetime_ms: 3000,
        })
    }
    fn authorize_control(&self, p: &ResolvedPlan, _: Control) -> climax_contracts::Result<()> {
        crate::decisions::require(
            p.value()["owner"] == self.p.value()["owner"]
                && p.value()["identity"] == self.p.value()["identity"],
            "authority_denied",
        )
    }
    fn verify_evidence(&self, _: &ResolvedPlan, _: &Record) -> climax_contracts::Result<()> {
        Err("authority_denied")
    }
    fn compare_legacy(&self, _: &Record, _: &[u8]) -> climax_contracts::Result<bool> {
        Err("authority_denied")
    }
    fn verify_absence(&self, _: &ResolvedPlan, _: &RecoveryProof) -> climax_contracts::Result<()> {
        Err("outcome_unknown")
    }
    fn authorize_retry_actor(&self, p: &ResolvedPlan, actor: &str) -> climax_contracts::Result<()> {
        self.authorize_control(p, Control::Reconcile)?;
        crate::decisions::require(
            self.retry_actors.iter().any(|a| a == actor),
            "authority_denied",
        )
    }
}
pub fn entry() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    need(
        args.len() == 3 && matches!(args[1].as_str(), "--synthetic-ipc" | "--synthetic-pi"),
        "usage: climax-broker-ipc --synthetic-ipc ROOT",
    )?;
    let root = Path::new(&args[2]);
    ipc::private_root(root)?;
    need(
        ipc::read_regular(&root.join("TASK-OWNED-M06"), 1024)?
            == b"Climax M06 disposable local IPC only\n",
        "not_m06_synthetic",
    )?;
    let with_pi = args[1] == "--synthetic-pi";
    if with_pi {
        need(
            ipc::read_regular(&root.join("TASK-OWNED-M07"), 1024)?
                == b"Climax M07 disposable deterministic Pi only\n",
            "not_m07_synthetic",
        )?;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(err)?
        .block_on(run(root, with_pi))
}
fn floor(b: &Broker<SqliteStore>) -> Result<Value> {
    let f = b.store().floor()?;
    Ok(
        json!({"revision":f.revision,"sequence":f.sequence,"claims":f.claims,"attempts":f.attempts,"digest":f.digest}),
    )
}
async fn run(root: &Path, with_pi: bool) -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let raw = tokio::time::timeout(Duration::from_secs(10), input.read())
        .await
        .map_err(|_| "bootstrap_timeout")??;
    let cfg = ipc::decode(&raw)?;
    let mut fields = vec![
        "broker",
        "supervisor",
        "peer",
        "socket",
        "floor",
        "plans_hex",
        "retry_actors",
        "recovery_ready",
        "fault",
    ];
    if with_pi {
        fields.push("pi");
    }
    if cfg.get("linux").is_some() {
        fields.push("linux");
    }
    if cfg.get("macos").is_some() {
        fields.push("macos");
    }
    if cfg.get("linux_admissions_enabled").is_some() {
        fields.push("linux_admissions_enabled");
        need(
            cfg["linux_admissions_enabled"].is_boolean() && cfg.get("linux").is_some(),
            "schema_invalid",
        )?;
    }
    if cfg.get("macos_admissions_enabled").is_some() {
        fields.push("macos_admissions_enabled");
        need(
            cfg["macos_admissions_enabled"].is_boolean() && cfg.get("macos").is_some(),
            "schema_invalid",
        )?;
    }
    need(
        !(cfg.get("linux").is_some() && cfg.get("macos").is_some()),
        "schema_invalid",
    )?;
    keys(&cfg, &fields)?;
    if let Some(v) = cfg.get("linux") {
        climax_linux::Installation::decode(v).map_err(err)?;
    }
    if let Some(v) = cfg.get("macos") {
        climax_macos::Installation::decode(v).map_err(err)?;
    }
    need(cfg["recovery_ready"].is_boolean(), "schema_invalid")?;
    let actors = cfg["retry_actors"].as_array().ok_or("schema_invalid")?;
    need(actors.len() <= 8, "bounds_exceeded")?;
    for a in actors {
        climax_contracts::schema::validate(a, "id")?;
    }
    let identity = Record::from_value(cfg["broker"].clone(), "component")?;
    need(
        identity.value()["build_digest"]
            == climax_contracts::canonical::raw_digest(&ipc::read_regular(
                &std::env::current_exe().map_err(err)?,
                67_108_864,
            )?),
        "stale_identity",
    )?;
    let store = if cfg["floor"].is_null() {
        SqliteStore::create_synthetic(&root.join("broker"), identity.clone(), vec![], true)?
    } else {
        let f = &cfg["floor"];
        keys(f, &["revision", "sequence", "claims", "attempts", "digest"])?;
        SqliteStore::open(
            &root.join("broker"),
            &identity,
            &RecoveryFloor {
                revision: uint(&f["revision"])?,
                sequence: f["sequence"].as_i64().ok_or("schema_invalid")?,
                claims: uint(&f["claims"])?,
                attempts: uint(&f["attempts"])?,
                digest: text(&f["digest"])?.into(),
            },
        )?
    };
    let mut b = Broker::new(store);
    let mut local = LocalSupervisor::new(
        text(&cfg["socket"])?.into(),
        Peer::pin(&cfg["peer"])?,
        cfg["broker"].clone(),
        cfg["supervisor"].clone(),
    )?;
    need(
        cfg["fault"].is_null() || cfg["fault"].is_string(),
        "schema_invalid",
    )?;
    local.synthetic_fault(cfg["fault"].as_str().map(String::from))?;
    need(
        cfg["plans_hex"].as_array().ok_or("schema_invalid")?.len() <= 128,
        "bounds_exceeded",
    )?;
    let mut hosts = BTreeMap::new();
    for p in cfg["plans_hex"].as_array().ok_or("schema_invalid")? {
        let plan = Record::decode(&unhex(text(p)?)?, "plan", true)?;
        add_host(&mut hosts, plan.value(), &cfg)?;
    }
    if with_pi {
        local.attach_pi(root, &cfg["pi"]).await?;
    }
    let mut ready = json!({"ready":true,"floor":floor(&b)?});
    if with_pi {
        ready["pi_floor"] = json!(local.pi_floor());
    }
    output.write(&ready).await?;
    // Explicit total fixture lifetime. Idle time alone must not kill a broker
    // that still owns retained synthetic work; EOF remains the normal shutdown.
    let lifetime = tokio::time::Instant::now() + Duration::from_secs(900);
    loop {
        let raw = match tokio::time::timeout_at(lifetime, input.read()).await {
            Ok(Ok(raw)) => raw,
            Ok(Err(e)) if e == "ipc_eof" => break,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err("synthetic_lifetime_expired".into()),
        };
        let result: Result<Value> = async {
            let v = ipc::decode(&raw)?;
            let action = text(&v["action"])?;
            match action {
                "admit" => {
                    keys(&v, &["action", "plan", "request_hex"])?;
                    need(hosts.len() < 128, "bounds_exceeded")?;
                    add_host(&mut hosts, &v["plan"], &cfg)?;
                    let host = hosts
                        .get(text(&v["plan"]["operation_id"])?)
                        .ok_or("unknown_operation")?;
                    let raw = unhex(text(&v["request_hex"])?)?;
                    let q = Record::decode(&raw, "public-request", false)?;
                    let admission = b.admit(
                        b.store().snapshot()?.revision(),
                        &Record::from_value(q.value()["retry"].clone(), "retry_identity")?,
                        &raw,
                        host,
                    )?;
                    let owner = match admission {
                        Admission::Reserved { owner, .. } => owner,
                        Admission::Existing { claim, .. } => claim.value()["owner"].clone(),
                    };
                    Ok(projection(&b.status(&owner, host)?))
                }
                "snapshot" => {
                    keys(&v, &["action", "owner"])?;
                    let host = hosts
                        .get(text(&v["owner"]["operation_id"])?)
                        .ok_or("unknown_operation")?;
                    Ok(projection(&b.status(&v["owner"], host)?))
                }
                "recover" => {
                    keys(&v, &["action", "owner", "actor"])?;
                    let host = hosts
                        .get(text(&v["owner"]["operation_id"])?)
                        .ok_or("unknown_operation")?;
                    local
                        .authorize_retry(&mut b, &v["owner"], text(&v["actor"])?, host)
                        .await
                }
                "pi_replay" if with_pi => {
                    keys(&v, &["action", "request_hex"])?;
                    let request =
                        Record::decode(&unhex(text(&v["request_hex"])?)?, "pi-request", true)?;
                    let host = hosts
                        .get(text(&request.value()["owner"]["operation_id"])?)
                        .ok_or("unknown_operation")?;
                    local.pi_replay(&b, &request, host).await
                }
                "inspect" => {
                    keys(&v, &["action", "request"])?;
                    let request = &v["request"];
                    let host = hosts
                        .get(text(&request["owner"]["operation_id"])?)
                        .ok_or("unknown_operation")?;
                    crate::inspection::dispatch(&mut local, &mut b, request, host).await
                }
                "control" => {
                    keys(
                        &v,
                        &[
                            "action",
                            "owner",
                            "command",
                            "attempt",
                            "request_id",
                            "nonce",
                            "actor",
                            "cursor",
                            "stdin_hex",
                            "pretty",
                        ],
                    )?;
                    need(
                        v["pretty"].is_boolean()
                            && (v["actor"].is_null() || v["actor"].is_string()),
                        "schema_invalid",
                    )?;
                    let host = hosts
                        .get(text(&v["owner"]["operation_id"])?)
                        .ok_or("unknown_operation")?;
                    local
                        .control(
                            &mut b,
                            &v["owner"],
                            Command {
                                action: text(&v["command"])?,
                                attempt: text(&v["attempt"])?,
                                request_id: text(&v["request_id"])?,
                                nonce: v["nonce"].as_str(),
                                actor: v["actor"].as_str(),
                                cursor: uint(&v["cursor"])?,
                                stdin: &unhex(text(&v["stdin_hex"])?)?,
                                pretty: v["pretty"] == true,
                            },
                            host,
                        )
                        .await
                }
                _ => Err("schema_invalid".into()),
            }
        }
        .await;
        let mut reply =
            json!({"result":null,"error":null,"floor":floor(&b)?,"supervisor_floor":local.floor()});
        match result {
            Ok(r) => reply["result"] = r,
            Err(e) => reply["error"] = json!(e),
        };
        if with_pi {
            reply["pi_floor"] = json!(local.pi_floor());
        }
        output.write(&reply).await?;
    }
    b.into_store().checkpoint()?;
    Ok(())
}
fn add_host(hosts: &mut BTreeMap<String, Host>, p: &Value, cfg: &Value) -> Result<()> {
    let record = Record::from_value(p.clone(), "plan")?;
    need(
        p["components"]["broker"] == cfg["broker"]
            && p["components"]["supervisor"] == cfg["supervisor"],
        "stale_identity",
    )?;
    if !cfg["pi"].is_null() {
        need(
            p["components"]["pi"] == cfg["pi"]["worker"],
            "stale_identity",
        )?;
    }
    let linux = cfg
        .get("linux")
        .map(climax_linux::Installation::decode)
        .transpose()
        .map_err(err)?;
    let macos = cfg
        .get("macos")
        .map(climax_macos::Installation::decode)
        .transpose()
        .map_err(err)?;
    need(!(linux.is_some() && macos.is_some()), "schema_invalid")?;
    if let Some(i) = &linux {
        i.bind(&record).map_err(err)?;
    } else {
        need(
            !climax_linux::reserved(text(&p["identity"]["profile"]["ref"])?),
            "linux_installation_required",
        )?;
    }
    if let Some(i) = &macos {
        i.bind(&record).map_err(err)?;
    } else {
        need(
            !climax_macos::reserved(text(&p["identity"]["profile"]["ref"])?),
            "macos_installation_required",
        )?;
    }
    let id = text(&p["operation_id"])?;
    if let Some(old) = hosts.get(id) {
        need(old.p == record, "retry_conflict")?;
    } else {
        hosts.insert(
            id.into(),
            Host {
                p: record,
                linux,
                macos,
                linux_admissions_enabled: cfg["linux_admissions_enabled"] != false,
                macos_admissions_enabled: cfg["macos_admissions_enabled"] != false,
                retry_actors: cfg["retry_actors"]
                    .as_array()
                    .ok_or("schema_invalid")?
                    .iter()
                    .map(|a| a.as_str().unwrap().into())
                    .collect(),
                recovery_ready: cfg["recovery_ready"] == true,
            },
        );
    }
    Ok(())
}
