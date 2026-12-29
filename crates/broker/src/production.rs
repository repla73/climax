//! Production composition of existing broker authority and protected ingress.
//! Enrollment is host-owned input, never a client plan or a second truth store.
use crate::{
    broker::{Admission, Broker},
    decisions::require,
    external_identity, inspection,
    local::{Command, LocalSupervisor},
    plan::{
        CheckStage, Control, CurrentFacts, HostAuthority, RecoveryProof, Resolution, ResolvedPlan,
    },
    sqlite::{RecoveryFloor, SqliteStore},
    store::{DomainState, DomainStore},
};
use climax_contracts::{
    canonical::{canonical, digest, raw_digest, unhex},
    schema::{Record, validate},
};
use climax_ipc::{
    self as ipc, Endpoint, Peer, Pipe, Result, err, keys, need, production as disk, text, uint,
};
use serde_json::{Value, json};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command as Process, Stdio},
    time::Duration,
};

#[path = "capability_projection.rs"]
mod capability_projection;
#[path = "control_read.rs"]
mod control_read;
#[path = "production_capacity.rs"]
pub(crate) mod capacity;
#[path = "production_generation.rs"]
mod generation;
#[path = "production_retention.rs"]
mod retention;
#[cfg(test)]
pub(crate) use retention::expired as expired_results;
#[path = "production_model1.rs"]
mod model1;

/// Test-feature-only entry to the exact startup exchange, with its real clock,
/// credential custody, verification and native writer path unchanged. No CLI.
#[cfg(feature = "test-native-integration")]
pub async fn integration_startup_refresh(broker: &mut Broker<Durable>, cfg: &Value)
    -> Result<climax_host_channel::online::Publication> {
    model1::integration_startup_refresh(broker, cfg).await
}

/// Expose the ordinary service startup selection only to native integration tests.
#[cfg(feature = "test-native-integration")]
pub fn integration_start_generation(store: &mut Durable, identity: &Record) -> Result<String> {
    store.start_admission_generation(identity)?;
    Ok(store.execution_generation()?.ok_or("admission_generation_missing")?.to_owned())
}

fn floor(store: &SqliteStore) -> climax_contracts::Result<Value> {
    let f = store.floor()?;
    let mut value = json!({"revision":f.revision,"sequence":f.sequence,"claims":f.claims,"attempts":f.attempts,"digest":f.digest});
    if store.is_checkpoint() { value["schema"] = json!("climax.broker-floor/2"); value["format"] = json!("climax.broker-store/2"); }
    Ok(value)
}
pub(crate) fn minimum(v: &Value) -> Result<RecoveryFloor> {
    if checkpoint_floor(v)? {
        let mut fields=vec!["schema", "format", "revision", "sequence", "claims", "attempts", "digest"];
        if v.get("migration").is_some() {fields.push("migration");}
        keys(v,&fields)?;
    } else { keys(v, &["revision", "sequence", "claims", "attempts", "digest"])?; }
    validate(&v["digest"], "digest")?;
    Ok(RecoveryFloor {
        revision: uint(&v["revision"])?,
        sequence: v["sequence"].as_i64().ok_or("schema_invalid")?,
        claims: uint(&v["claims"])?,
        attempts: uint(&v["attempts"])?,
        digest: text(&v["digest"])?.into(),
    })
}
fn checkpoint_floor(v: &Value) -> Result<bool> {
    match (v.get("schema"), v.get("format")) {
        (None, None) => Ok(false),
        (Some(schema), Some(format)) if schema == "climax.broker-floor/2" && format == "climax.broker-store/2" => Ok(true),
        _ => Err("incompatible_reader".into()),
    }
}
// An interrupted exact publication can resume only after the independent old
// floor and complete bounded successor have been verified under the sole lease.
fn publish_floor(path: &Path, value: &Value, bounded: bool) -> Result<()> {
    let pending = path.with_extension("pending");
    if !bounded || !pending.try_exists().map_err(err)? { return disk::save(path, value, false); }
    disk::load(path)?;
    use std::io::Read;
    let expected = canonical(value)?;
    let mut file = std::fs::File::from(rustix::fs::open(&pending,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty()).map_err(err)?);
    let held = file.metadata().map_err(err)?;
    let actual = std::fs::symlink_metadata(&pending).map_err(err)?;
    need(held.is_file() && held.nlink() == 1 && held.uid() == rustix::process::geteuid().as_raw()
        && held.mode() & 0o077 == 0 && held.dev() == actual.dev() && held.ino() == actual.ino()
        && held.len() <= expected.len() as u64, "floor_publication_conflict")?;
    let mut raw = Vec::new();
    (&mut file).take(expected.len() as u64 + 1).read_to_end(&mut raw).map_err(err)?;
    need(raw.len() as u64 == held.len() && expected.starts_with(&raw), "floor_publication_conflict")?;
    let after = std::fs::symlink_metadata(&pending).map_err(err)?;
    need(after.dev() == held.dev() && after.ino() == held.ino() && after.len() == held.len()
        && after.mtime_nsec() == held.mtime_nsec() && after.mtime() == held.mtime(), "snapshot_inconclusive")?;
    if raw != expected {
        // A strict prefix is an interrupted write of this exact authenticated
        // head, never a selected floor. Keep the old floor until replacement.
        drop(file);
        std::fs::remove_file(&pending).map_err(err)?;
        std::fs::File::open(path.parent().ok_or("unsafe_root")?).map_err(err)?.sync_all().map_err(err)?;
        return disk::save(path, value, false);
    }
    file.sync_all().map_err(err)?;
    std::fs::rename(&pending, path).map_err(err)?;
    std::fs::File::open(path.parent().ok_or("unsafe_root")?).map_err(err)?.sync_all().map_err(err)
}
/// A checkpoint failure prevents issuance from escaping the broker transaction.
/// The durable domain history is unchanged; this is its caller-held recovery floor.
pub struct Durable {
    inner: SqliteStore,
    anchor: PathBuf,
    migration: Option<crate::sqlite::migration_binding::Selection>,
    capacity: Option<std::sync::Arc<climax_helper::capacity::Runtime>>,
    poisoned: bool,
    generation: Option<generation::Generation>,
    #[cfg(feature = "test-observation")]
    observations: (u64, u64, u64),
}
impl Durable {
    pub(crate) fn create_admission_generation(state: &Path, identity: &Record) -> Result<()> {
        generation::Generation::initialize(state, identity.value())
    }

    pub(crate) fn start_admission_generation(&mut self, identity: &Record) -> Result<()> {
        let state = self.anchor.parent().ok_or("unsafe_root")?;
        self.generation = Some(generation::Generation::start(state, identity.value())?);
        Ok(())
    }

    /// Private installed-owner selection; never enabled by a wire request.
    pub(crate) fn observe_time_with(&mut self, check: fn(u64) -> climax_contracts::Result<()>) {
        self.inner.observe_time_with(check);
    }
    fn check_selection(&self)->climax_contracts::Result<()> {
        climax_ipc::migration::require_unfenced(self.anchor.parent().ok_or("migration_recovery_required")?)
            .map_err(|_|"migration_recovery_required")?;
        if let Some(migration)=&self.migration {
            migration.check().map_err(|_|"migration_recovery_required")?;
        }
        Ok(())
    }
    fn protected_floor(&self)->climax_contracts::Result<Value> {
        self.check_selection()?;
        let mut value=floor(&self.inner)?;
        if let Some(migration)=&self.migration {value["migration"]=migration.reference();}
        Ok(value)
    }

    /// Read-only owner diagnostics, never authorization or recovery evidence.
    pub fn storage_observation(&self) -> climax_contracts::Result<Value> {
        require(!self.poisoned, "quarantined")?;
        self.check_selection()?;
        self.inner.storage_observation()
    }
    pub fn floor(&self) -> climax_contracts::Result<RecoveryFloor> {
        require(!self.poisoned, "quarantined")?;
        self.check_selection()?;
        self.inner.floor()
    }

    /// Test-build observation only; no counter participates in authorization.
    #[cfg(feature = "test-observation")]
    pub fn observations(&self) -> (u64, u64, u64) {
        self.observations
    }
    #[cfg(feature = "test-observation")]
    pub fn history_totals(&self) -> climax_contracts::Result<(u64, u64)> {
        self.inner.history_totals()
    }

    /// Explicit caller-provisioned root; shared by native and historical domain
    /// paths. The independent floor advances before any transaction result escapes.
    pub fn create_or_resume(admission: &disk::InitializationAdmission, identity: &Record) -> Result<Self> {
        let inner = SqliteStore::create_or_resume_production(admission, identity.clone())?;
        Self::create_admission_generation(admission.floor_path().parent().ok_or("unsafe_root")?, identity)?;
        Ok(Self { inner, anchor:admission.floor_path().into(), migration:None, capacity:None, poisoned:false, generation:None,
            #[cfg(feature = "test-observation")]
            observations: (0, 0, 0),
        })
    }
    pub fn open(state: &Path, identity: &Record, first: bool) -> Result<Self> {
        Self::open_checked(state, identity, first, || Ok(()))
    }
    pub fn open_checked(state: &Path, identity: &Record, first: bool,
        before_writer: impl FnOnce() -> Result<()>) -> Result<Self> {
        Self::open_with_snapshot(state,identity,first,before_writer,None,None)
    }
    fn open_with_snapshot(state:&Path,identity:&Record,first:bool,before_writer:impl FnOnce()->Result<()>,
        source:Option<disk::ReadSnapshot>,database_limit:Option<u64>)->Result<Self> {
        climax_ipc::migration::require_unfenced(state)?;
        let anchor = state.join("broker-floor.json");
        let path = state.join("broker");
        need(!first, "initialization_admission_required")?;
        let observed_floor = disk::load(&anchor)?;
        let migration=crate::sqlite::migration_binding::Selection::open(state,identity,&observed_floor)?;
        let before = || {
            if let Some(migration)=&migration {migration.check().map_err(|_|"migration_recovery_required")?;}
            climax_ipc::migration::require_unfenced(state).map_err(|_| "broker_migration_recovery_required")?;
            before_writer().map_err(|_| "runtime_binding_changed")?;
            require(disk::load(&anchor).map_err(|_| "unready")? == observed_floor,
                "snapshot_inconclusive")
        };
        let bounded = checkpoint_floor(&observed_floor)?;
        let mut inner = if let Some(source)=source {
            SqliteStore::open_reserved_production_checked(&path,identity,&minimum(&observed_floor)?,source,before,database_limit)?
        } else if bounded {
            SqliteStore::open_checkpoint_production_checked(&path, identity, &minimum(&observed_floor)?, before)?
        } else { SqliteStore::open_production_checked(&path, identity, &minimum(&observed_floor)?, before)? };
        let mut value=floor(&inner)?;
        if let Some(migration)=&migration {
            migration.verify_head(&inner.snapshot()?,&inner.floor()?)?;
            value["migration"]=migration.reference();
        }
        if bounded { inner.publish_live_control(state)?; }
        publish_floor(&anchor, &value, bounded)?;
        let current = inner.floor()?;
        inner.acknowledge_floor(&current)?;
        Ok(Self {
            inner,
            anchor,
            migration,
            capacity:None,
            poisoned: false,
            generation: None,
            #[cfg(feature = "test-observation")]
            observations: (0, 1, 0),
        })
    }
}
#[cfg(test)]
pub(crate) fn checkpoint_test_owner(inner: SqliteStore, anchor: PathBuf) -> Result<Durable> {
    need(inner.is_checkpoint(), "incompatible_reader")?;
    disk::save(&anchor, &floor(&inner)?, true)?;
    Ok(Durable { inner, anchor, migration:None, capacity:None, poisoned: false, generation:None,
        #[cfg(feature = "test-observation")]
        observations: (0, 0, 0),
    })
}
impl DomainStore for Durable {
    fn execution_generation(&mut self) -> climax_contracts::Result<Option<&str>> {
        require(!self.poisoned, "quarantined")?;
        self.check_selection()?;
        if let Some(owner) = &mut self.generation {
            return owner.current().map(Some).map_err(|_| {
                self.poisoned = true;
                "admission_generation_integrity"
            });
        }
        Ok(None)
    }

    fn retire_completion(&mut self,owner:&Value)->climax_contracts::Result<()> {
        require(!self.poisoned,"quarantined")?;self.check_selection()?;
        let Some(runtime)=&self.capacity else{return Ok(());};
        runtime.check().map_err(|_|"capacity_runtime_changed")?;
        let state=self.inner.snapshot()?;
        let Some(records)=crate::output_collection::retirement(&state,owner)? else{return Ok(());};
        let original=capacity::original(state.operation(owner)?);
        let proof=json!({"original":original,"terminal":true,"stdout_eof":true,"stderr_eof":true,
            "cleanup_complete":true,"floor_published":true,"uncertain":false,
            "receipts_sha256":raw_digest(&canonical(&json!({"native":records,"broker_floor":self.protected_floor()?}))?)});
        let result=retirement_result(climax_helper::capacity::Client::retire(original,proof));
        if matches!(result, Err("capacity_retirement_uncertain")) { self.poisoned=true; }
        result?;
        self.check_selection()
    }

    fn require_unspent_request(&self, retry: &Value, raw: &[u8]) -> climax_contracts::Result<()> {
        require(!self.poisoned, "quarantined")?;
        self.check_selection()?;
        if let Some(owner) = &self.generation {
            owner.require_unspent(retry, raw).map_err(|error| match error.as_str() {
                "retry_conflict" => "retry_conflict",
                "history_unavailable" => "history_unavailable",
                _ => "admission_generation_integrity",
            })?;
        }
        Ok(())
    }

    fn retain_offline_lease(&mut self, revision:u64, lease:&climax_contracts::native::Record) -> climax_contracts::Result<()> {
        require(!self.poisoned,"quarantined")?;
        self.check_selection()?;
        let Some(publication)=self.inner.prepare_offline_lease(revision,lease)? else{return Ok(());};
        let guard=if let Some(runtime)=&self.capacity {
            match capacity::Write::maintenance(runtime,&self.inner.snapshot()?,&self.protected_floor()?,
                self.inner.head_image_bytes()?,"offline-lease",&raw_digest(&canonical(lease.value())?)) {
                Ok(write)=>Some(write),Err(error)=>{
                    if error=="capacity_prepare_uncertain" {self.poisoned=true;}
                    return Err(error);
                }
            }
        }else{None};
        self.poisoned=true;
        publication.publish()?;
        if let Some(guard)=guard {guard.complete()?;}
        self.poisoned=false;Ok(())
    }
    fn snapshot(&self) -> climax_contracts::Result<DomainState> {
        require(!self.poisoned, "quarantined")?;
        self.check_selection()?;
        self.inner.snapshot()
    }
    fn transaction<T>(
        &mut self,
        revision: u64,
        change: impl FnOnce(&mut DomainState) -> climax_contracts::Result<T>,
    ) -> climax_contracts::Result<T> {
        if let Some(runtime)=self.capacity.clone() {
            let migration=self.migration.as_ref().map(|m|m.reference());
            self.transaction_guarded(revision,change,|p|capacity::Write::prepare(&runtime,p,migration.as_ref()),
                capacity::Write::complete)
        } else {
            self.transaction_guarded(revision,change,|_|Ok(()),|()|Ok(()))
        }
    }
}
impl Durable {
    /// The prepared guard remains owned across SQL commit, independent floor and
    /// checkpoint/reclaim. Only then can its native completion acknowledgment run.
    /// An error drops the guard without manufacturing a successful completion.
    pub(crate) fn transaction_guarded<T,G>(&mut self,revision:u64,
        change:impl FnOnce(&mut DomainState)->climax_contracts::Result<T>,
        prepare:impl FnOnce(&crate::sqlite::PendingWrite<'_>)->climax_contracts::Result<G>,
        complete:impl FnOnce(G)->climax_contracts::Result<()>)->climax_contracts::Result<T> {
        self.transaction_with_retention(revision,change,prepare,complete,false)
    }
    fn transaction_with_retention<T,G>(&mut self,revision:u64,
        change:impl FnOnce(&mut DomainState)->climax_contracts::Result<T>,
        prepare:impl FnOnce(&crate::sqlite::PendingWrite<'_>)->climax_contracts::Result<G>,
        complete:impl FnOnce(G)->climax_contracts::Result<()>,retirement:bool)->climax_contracts::Result<T> {
        require(!self.poisoned, "quarantined")?;
        self.check_selection()?;
        let mut guard=None;
        let generation = &mut self.generation;
        let mut failed_closed = false;
        let prepared = self.inner.transaction_with_retention(revision, change, |pending| {
            let mut generation_error = |error: String| match error.as_str() {
                "retry_conflict" => "retry_conflict",
                "history_unavailable" => "history_unavailable",
                _ => { failed_closed = true; "admission_generation_integrity" }
            };
            let marker = generation.as_mut().map(|owner| owner.prepare_claim(pending))
                .transpose().map_err(&mut generation_error)?.flatten();
            guard=Some(prepare(pending)?);
            if let Some(marker) = marker {
                generation.as_mut().ok_or("admission_generation_missing")?
                    .reserve(marker).map_err(|_| {
                        // Capacity preparation can already own a durable
                        // write intent. Do not take another write on this owner.
                        failed_closed = true;
                        "admission_generation_integrity"
                    })?;
            }
            Ok(())
        }, retirement);
        if failed_closed { self.poisoned = true; }
        if matches!(prepared,Err("capacity_prepare_uncertain")) {self.poisoned=true;}
        let (result,changed)=prepared?;
        // A validated no-change callback has no new floor to publish. Genuine
        // writes still poison the wrapper until independent publication succeeds.
        if !changed { return Ok(result); }
        self.poisoned = true;
        #[cfg(feature = "test-observation")]
        {
            // The inner transaction has actually committed; observe its retained
            // image before the separate protected floor is published.
            self.observations.0 = self.observations.0.saturating_add(1);
            self.observations.2 = self.observations.2.saturating_add(self.inner.latest_image_bytes());
        }
        let publication = (|| -> Result<()> {
            let value = self.protected_floor()?;
            let checkpoint_format = self.inner.is_checkpoint();
            if checkpoint_format {
                self.inner.publish_live_control(self.anchor.parent().ok_or("unsafe_root")?)?;
            }
            publish_floor(&self.anchor, &value, checkpoint_format)?;
            self.inner.observe_published_floor();
            let current = self.inner.floor()?;
            self.inner.acknowledge_floor(&current)?;
            // The capacity owner settles against the main database. A /1
            // transaction must drain its WAL while it still holds the transfer.
            if self.capacity.is_some() && !checkpoint_format {
                self.inner.checkpoint()?;
            }
            Ok(())
        })();
        if publication.is_err() { return Err("quarantined"); }
        complete(guard.ok_or("capacity_commit_guard_missing")?)?;
        self.poisoned = false;
        #[cfg(feature = "test-observation")]
        { self.observations.1 = self.observations.1.saturating_add(1); }
        Ok(result)
    }

    pub(crate) fn update_retained_results(
        &mut self, update:impl FnOnce(&mut DomainState)->climax_contracts::Result<()>,
    )->climax_contracts::Result<()> {
        require(self.generation.is_some(),"admission_generation_missing")?;
        let revision=self.snapshot()?.revision();
        let migration=self.migration.as_ref().map(|binding|binding.reference());
        if let Some(runtime)=self.capacity.clone() {
            self.transaction_with_retention(revision,update,
                |pending|capacity::Write::prepare(&runtime,pending,migration.as_ref()),
                capacity::Write::complete,true)
        } else {
            self.transaction_with_retention(revision,update,|_|Ok(()),|()|Ok(()),true)
        }
    }

    pub(crate) fn discard_closed_result(&mut self, owner: &Value, physical_floor:&Value) -> climax_contracts::Result<()> {
        require(self.generation.is_some(),"admission_generation_missing")?;
        let snapshot=self.snapshot()?;
        let op=snapshot.operation(owner)?;
        require(op.result_disposable(),"retention_active")?;
        self.release_result_reservation(owner,physical_floor)?;
        self.update_retained_results(|state|state.discard_result(owner))
    }

    pub(crate) fn release_result_reservation(&self,owner:&Value,physical_floor:&Value)->climax_contracts::Result<()>{
        if self.capacity.is_none(){return Ok(());}
        let snapshot=self.snapshot()?;
        let op=snapshot.operation(owner)?;
        require(op.result_disposable(),"retention_active")?;
        let original=capacity::original(op);
        let proof=json!({"schema":"climax.execution-retention/1","original":original,
            "broker_floor_sha256":raw_digest(&canonical(&self.protected_floor()?)?),
            "physical_floor_sha256":raw_digest(&canonical(physical_floor)?)});
        retirement_result(climax_helper::capacity::Client::retire(original,proof))
    }
}

fn retirement_result(reply:climax_helper::Result<Value>)->climax_contracts::Result<()> {
    reply.map(|_|()).map_err(|error|{
        if matches!(error.downcast_ref(),Some(climax_helper::capacity::PrepareError::Refused)) {
            "capacity_refused"
        } else {
            "capacity_retirement_uncertain"
        }
    })
}

#[test]
fn retirement_only_trusts_explicit_pre_effect_refusal() {
    use climax_helper::capacity::PrepareError;
    assert_eq!(retirement_result(Err(PrepareError::Refused.into())),Err("capacity_refused"));
    for error in [PrepareError::Uncertain.into(), "capacity_refused".into(), "closed".into()] {
        assert_eq!(retirement_result(Err(error)),Err("capacity_retirement_uncertain"));
    }
}

fn ensure_policy_selection(
    store: &mut Durable,
    enrollment: &Value,
) -> Result<Option<(u64, String)>> {
    if enrollment["schema"] != "climax.host-enrollment/2" {
        // A legacy file is not permission to ignore an already committed
        // adoption. After selection but before file replacement, restart must
        // remain closed until the exact selected policy is recovered.
        let snapshot = store.snapshot()?;
        if let Some(selected) = snapshot.policy_selection() {
            let (epoch, digest) = external_identity::legacy_policy_binding(enrollment)?;
            need(
                selected["epoch"].as_u64() == Some(epoch) && selected["digest"] == digest,
                "stale_policy",
            )?;
        }
        return Ok(None);
    }
    let (epoch, digest) = external_identity::policy_binding(enrollment)?;
    let snapshot = store.snapshot()?;
    match snapshot.policy_selection() {
        None => {
            let revision = snapshot.revision();
            store.transaction(revision, |state| state.select_policy(epoch, &digest))?;
        }
        Some(selected) => {
            need(
                selected["epoch"].as_u64() == Some(epoch) && selected["digest"] == digest,
                "stale_policy",
            )?;
        }
    }
    let current = store.snapshot()?;
    let selected = current.policy_selection().ok_or("stale_policy")?;
    need(
        selected["epoch"].as_u64() == Some(epoch) && selected["digest"] == digest,
        "stale_policy",
    )?;
    Ok(Some((epoch, digest)))
}
fn enrollment(path: &Path) -> Result<Value> {
    let outer = disk::load(path)?;
    if ["climax.packaged-native-host/1", "climax.packaged-native-host/2"].contains(&outer["schema"].as_str().unwrap_or("")) {
        model1::validate_fresh(&outer)?;
        return Ok(outer);
    }
    let e = if outer["schema"] == "climax.packaged-host-config/1" {
        let mut fields = vec!["schema", "historical_enrollment_hex", "hostname", "identity", "components", "workspace"];
        if outer.get("execution").is_some() { fields.push("execution"); }
        keys(&outer, &fields)?;
        let raw = unhex(text(&outer["historical_enrollment_hex"])?)?;
        let mut original = climax_contracts::canonical::parse(&raw)?;
        need(canonical(&original)? == raw, "historical_enrollment_bytes")?;
        for k in ["hostname", "identity", "components", "workspace"] {
            need(outer[k] == original[k], "physical_identity_changed")?;
        }
        if let Some(execution) = outer.get("execution") {
            keys(execution, &["executables", "execution_store"])?;
            need(execution["execution_store"].is_null() || execution["execution_store"].is_object(), "schema_invalid")?;
            original["executables"] = execution["executables"].clone();
            original["execution_store"] = execution["execution_store"].clone();
        }
        original
    } else { outer };
    let version = text(&e["schema"])?;
    let fields_v1 = [
        "schema",
        "hostname",
        "identity",
        "components",
        "authority",
        "workspace",
        "executables",
        "execution_store",
        "admissions",
        "new_retry_domain",
    ];
    let fields_v2 = [
        "schema",
        "hostname",
        "identity",
        "components",
        "authority",
        "native_authorities",
        "external_identity",
        "workspace",
        "executables",
        "execution_store",
        "admissions",
        "new_retry_domain",
    ];
    let fields: &[&str] = if version == "climax.host-enrollment/2" {
        &fields_v2
    } else {
        &fields_v1
    };
    keys(&e, fields)?;
    need(
        ["climax.host-enrollment/1", "climax.host-enrollment/2"].contains(&version)
            && e["new_retry_domain"] == true,
        "unsupported_enrollment",
    )?;
    if version == "climax.host-enrollment/2" {
        external_identity::validate_enrollment(&e)?;
    }
    disk::hostname(&e["hostname"])?;
    keys(&e["components"], &["broker", "supervisor", "pi", "helper"])?;
    validate(&e["identity"], "identity")?;
    validate(&e["authority"], "authority_snapshot")?;
    for role in ["broker", "supervisor", "pi"] {
        validate(&e["components"][role], "component")?;
    }
    need(e["components"]["helper"].is_null(), "unsupported_profile")?;
    need(
        e["identity"]["profile"]["ref"] == "climax-host-user-verity-v1"
            && e["authority"]["membership_mode"] == "standalone"
            && e["authority"]["approval"] == "standing",
        "unsupported_profile",
    )?;
    need(
        e["admissions"].is_boolean()
            && e["executables"].is_array()
            && e["executables"].as_array().unwrap().len() <= 32,
        "schema_invalid",
    )?;
    need(
        e["identity"]["broker"]["ref"] == e["components"]["broker"]["ref"]
            && e["identity"]["broker"]["generation"] == e["components"]["broker"]["generation"]
            && e["components"]["broker"] != e["components"]["supervisor"]
            && e["components"]["broker"]["store_uuid"]
                != e["components"]["supervisor"]["store_uuid"],
        "binding_mismatch",
    )?;
    need(
        e["identity"]["profile"]["policy_digest"] == raw_digest(disk::PROFILE),
        "unqualified_policy",
    )?;
    let workspace = Path::new(text(&e["workspace"])?);
    ipc::private_root(workspace)?;
    let m = std::fs::metadata(workspace).map_err(err)?;
    need(
        e["identity"]["workspace"]["root_identity"]
            == raw_digest(format!("{}:{}", m.dev(), m.ino()).as_bytes()),
        "stale_workspace",
    )?;
    for ceiling in [
        &e["authority"]["grant"]["ceiling"],
        &e["authority"]["local_ceiling"],
        &e["authority"]["workspace_ceiling"],
        &e["authority"]["run_as_ceiling"],
    ] {
        need(
            ceiling["native_privilege"] == "host_user"
                && ceiling["trust"] == "trusted_host"
                && ceiling["run_as"] == format!("uid-{}", rustix::process::geteuid().as_raw()),
            "unsupported_profile",
        )?;
    }
    for x in e["executables"].as_array().unwrap() {
        keys(x, &["path", "sha256", "material"])?;
        validate(&x["sha256"], "digest")?;
        need(
            Path::new(text(&x["path"])?).starts_with(workspace),
            "binding_mismatch",
        )?;
    }
    Ok(e)
}
#[derive(Clone)]
struct ExternalContext {
    verified: external_identity::VerifiedExternal,
    target: Value,
    peer_scopes: Vec<String>,
    policy_epoch: u64,
    policy_digest: String,
}
struct Host {
    path: PathBuf,
    e: Value,
    peer_scopes: Vec<String>,
    external: Option<ExternalContext>,
}
impl Host {
    /// Read the same current mapping as an invocation, without accepting work.
    fn capabilities(&self) -> Result<Value> {
        let external = self.external.as_ref().ok_or("authority_denied")?;
        let (current, scopes) = self.fresh_state()?;
        let target = observed_target(&current);
        need(target == external.target, "stale_identity")?;
        capability_projection::project(&target, &scopes)
    }

    fn fresh_state(&self) -> climax_contracts::Result<(Value, Vec<String>)> {
        let raw = enrollment(&self.path).map_err(|_| "unready")?;
        require(raw["components"] == self.e["components"], "stale_identity")?;
        if let Some(external) = &self.external {
            let (epoch, digest) =
                external_identity::policy_binding(&raw).map_err(|_| "stale_policy")?;
            require(
                epoch == external.policy_epoch && digest == external.policy_digest,
                "stale_policy",
            )?;
            let key = external_identity::fingerprint_key(&self.path, &raw)
                .map_err(|_| "configuration_unavailable")?;
            let mapped = external_identity::map(
                &raw,
                external.verified.clone(),
                &key,
                &external.target,
                &external.peer_scopes,
                u64::try_from(ipc::now_ms().map_err(|_| "unready")?).map_err(|_| "unready")?,
            )
            .map_err(|_| "authority_denied")?;
            require(
                mapped.principal == self.e["identity"]["principal"],
                "stale_identity",
            )?;
            return Ok((
                external_identity::effective_enrollment(&raw, &mapped),
                mapped.capabilities,
            ));
        }
        require(raw["identity"] == self.e["identity"] && raw.get("workload") == self.e.get("workload"), "stale_identity")?;
        Ok((raw, self.peer_scopes.clone()))
    }
    fn fresh(&self) -> climax_contracts::Result<Value> {
        self.fresh_state().map(|(e, _)| e)
    }
    fn scope(&self, wanted: &str) -> climax_contracts::Result<bool> {
        Ok(self.fresh_state()?.1.iter().any(|scope| scope == wanted))
    }
    fn materials(&self, q: &Value, e: &Value) -> climax_contracts::Result<(Vec<String>, Value)> {
        let cwd_matches = if let Some(cwd) = e.get("administrative_cwd") {
            !e["components"]["helper"].is_null() && e["identity"]["workspace"].is_null()
                && q["invocation"]["cwd"] == *cwd
        } else {
            q["invocation"]["cwd"]["path"] == *e.get("workload").map_or(&e["workspace"], |w| &w["target"]["workspace"]["path"])
                && q["invocation"]["cwd"]["root_identity"] == e["identity"]["workspace"]["root_identity"]
        };
        require(cwd_matches, "binding_mismatch")?;
        require(
            q["invocation"]["stdin"]["kind"] == "none",
            "unsupported_stdin",
        )?;
        let mut hashes = vec![];
        let mut materials = vec![];
        for (index, command) in q["invocation"]["commands"]
            .as_array()
            .ok_or("schema_invalid")?
            .iter().enumerate()
        {
            let x = e["executables"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["path"] == command["executable"])
                .ok_or("authority_denied")?;
            disk::image(
                Path::new(x["path"].as_str().ok_or("schema_invalid")?),
                &x["sha256"],
            )
            .map_err(|_| "unready")?;
            hashes.push(x["sha256"].as_str().ok_or("schema_invalid")?.into());
            let mut material = x["material"].clone();
            keys(&material, &["ref", "digest"]).map_err(|_| "schema_invalid")?;
            validate(&material["digest"], "digest")?;
            let reference = material["ref"].as_str().ok_or("schema_invalid")?;
            let prefix = ["climax.execution-binding/1/", "climax.execution-binding/2/"]
                .into_iter().find(|prefix| reference.starts_with(prefix)).ok_or("verity_binding_required")?;
            let enrolled_index = &reference[prefix.len()..];
            let position = enrolled_index.parse::<usize>().map_err(|_| "verity_binding_required")?;
            require(position.to_string() == enrolled_index, "verity_binding_required")?;
            // The digest commits the enrolled object; the reference addresses its
            // position in this plan. Reusing an executable must not reuse index 0.
            material["ref"] = json!(format!("{prefix}{index}"));
            materials.push(material);
        }
        Ok((hashes, json!(materials)))
    }
}
impl HostAuthority for Host {
    fn authenticate_retry(&self, r: &Record, _: &[u8]) -> climax_contracts::Result<()> {
        require(
            self.scope("climax:execute")?
                && r.value()["principal"] == self.fresh()?["identity"]["principal"],
            "authority_denied",
        )
    }
    fn resolve(&self, q: &Record) -> climax_contracts::Result<Resolution> {
        let e = self.fresh()?;
        require(
            self.scope("climax:execute")?
                && e["admissions"] == true
                && !e["execution_store"].is_null(),
            "unready",
        )?;
        let (hashes, materials) = self.materials(q.value(), &e)?;
        Ok(Resolution {
            operation_id: format!("op-{}", digest("request", q.value())?),
            identity: e["identity"].clone(),
            authority: e["authority"].clone(),
            components: e["components"].clone(),
            material_inputs: materials,
            executable_digests: hashes,
            locks: json!([]),
            now_ms: ipc::now_ms().map_err(|_| "unready")?,
        })
    }
    fn current(
        &self,
        p: &ResolvedPlan,
        l: &Value,
        _: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        let e = self.fresh()?;
        require(self.scope("climax:execute")?, "authority_denied")?;
        let (_, materials) = self.materials(p.value(), &e)?;
        Ok(CurrentFacts {
            identity: e["identity"].clone(),
            authority: e["authority"].clone(),
            components: e["components"].clone(),
            material_inputs: materials,
            locks: l.clone(),
            now_ms: ipc::now_ms().map_err(|_| "unready")?,
            trusted_time: true,
            ready: e["admissions"] == true && !e["execution_store"].is_null(),
            approval_plan_digest: None,
            delegation: None,
            max_permit_lifetime_ms: 3000,
        })
    }
    fn authorize_control(&self, p: &ResolvedPlan, a: Control) -> climax_contracts::Result<()> {
        let e = self.fresh()?;
        require(
            p.value()["identity"]["principal"] == e["identity"]["principal"]
                && p.value()["identity"]["host_ref"] == e["identity"]["host_ref"]
                && p.value()["identity"]["host_generation"] == e["identity"]["host_generation"],
            "authority_denied",
        )?;
        let scope = if matches!(a, Control::Cancel) {
            "climax:control"
        } else {
            "climax:read"
        };
        require(self.scope(scope)?, "authority_denied")
    }
    fn verify_evidence(&self, _: &ResolvedPlan, _: &Record) -> climax_contracts::Result<()> {
        Err("owner_evidence_required")
    }
    fn compare_legacy(&self, _: &Record, _: &[u8]) -> climax_contracts::Result<bool> {
        Err("authority_denied")
    }
    fn verify_absence(&self, _: &ResolvedPlan, _: &RecoveryProof) -> climax_contracts::Result<()> {
        Err("outcome_unknown")
    }
    fn authorize_retry_actor(&self, _: &ResolvedPlan, _: &str) -> climax_contracts::Result<()> {
        Err("authority_denied")
    }
}
pub(crate) fn attempt(owner: &Value) -> String {
    format!("a-{}", owner["operation_id"].as_str().unwrap())
}
async fn operation(
    method: &str,
    v: &Value,
    evidence: &str,
    b: &mut Broker<Durable>,
    local: &mut LocalSupervisor,
    h: &Host,
) -> Result<Value> {
    need(v["auth_evidence_ref"] == evidence, "authority_denied")?;
    match method {
        "submit" => {
            let envelope = Record::from_value(v.clone(), "ingress-request")?;
            let v = envelope.value();
            need(
                v["route"]["host_ref"] == h.e["identity"]["host_ref"],
                "stale_identity",
            )?;
            let raw = unhex(text(&v["request_hex"])?)?;
            let q = Record::decode(&raw, "public-request", false)?;
            let admitted = b.admit(
                b.store().snapshot()?.revision(),
                &Record::from_value(q.value()["retry"].clone(), "retry_identity")?,
                &raw,
                h,
            )?;
            let (owner, fresh) = match admitted {
                Admission::Reserved { owner, .. } => (owner, true),
                Admission::Existing { claim, .. } => (claim.value()["owner"].clone(), false),
            };
            if fresh {
                let a = attempt(&owner);
                let prepare_id = format!("prepare-{}", raw_digest(&raw));
                local
                    .control(
                        b,
                        &owner,
                        Command {
                            action: "prepare",
                            attempt: &a,
                            request_id: &prepare_id,
                            nonce: None,
                            actor: None,
                            cursor: 0,
                            stdin: &[],
                            pretty: false,
                        },
                        h,
                    )
                    .await?;
                if !b.status(&owner, h)?.terminal() {
                    let start_id = format!("start-{}", raw_digest(&raw));
                    local
                        .control(
                            b,
                            &owner,
                            Command {
                                action: "start",
                                attempt: &a,
                                request_id: &start_id,
                                nonce: Some(&start_id),
                                actor: None,
                                cursor: 0,
                                stdin: &[],
                                pretty: false,
                            },
                            h,
                        )
                        .await?;
                }
            }
            Ok(inspection::public_projection(&b.status(&owner, h)?)?)
        }
        "inspect" => {
            need(h.scope("climax:read")?, "authority_denied")?;
            inspection::dispatch(local, b, v, h).await
        }
        "control" => {
            let v = Record::from_value(v.clone(), "ingress-control")?;
            let v = v.value();
            need(v["action"] == "cancel", "schema_invalid")?;
            let owner = &v["owner"];
            let op = b.status(owner, h)?;
            let a = op
                .attempts()
                .last()
                .map(|a| {
                    a.permit().value()["attempt_id"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .unwrap_or_else(|| attempt(owner));
            local
                .control(
                    b,
                    owner,
                    Command {
                        action: "cancel",
                        attempt: &a,
                        request_id: text(&v["request_id"])?,
                        nonce: None,
                        actor: None,
                        cursor: 0,
                        stdin: &[],
                        pretty: false,
                    },
                    h,
                )
                .await?;
            Ok(inspection::public_projection(&b.status(owner, h)?)?)
        }
        _ => Err("schema_invalid".into()),
    }
}
struct Ingress {
    child: Child,
    input: Pipe,
    output: Pipe,
}
impl Drop for Ingress {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Ingress {
    fn start(cfg: &Value) -> Result<Self> {
        disk::image(Path::new(text(&cfg["node"])?), &cfg["node_sha256"])?;
        disk::image(Path::new(text(&cfg["script"])?), &cfg["script_sha256"])?;
        let mut child = Process::new(text(&cfg["node"])?)
            .arg("--disable-proto=throw")
            .arg(text(&cfg["script"])?)
            .env_clear()
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(err)?;
        let input = Pipe::new(child.stdin.take().ok_or("pipe_missing")?)?;
        let output = Pipe::new(child.stdout.take().ok_or("pipe_missing")?)?;
        Ok(Self {
            child,
            input,
            output,
        })
    }
    async fn verify_external(
        &mut self,
        profile: &Value,
        jwks: &Value,
        authorization: &str,
    ) -> Result<Value> {
        need(
            authorization.len() <= 16_384 && authorization.starts_with("Bearer "),
            "invalid_token",
        )?;
        self.input
            .write(&json!({"kind":"verify","profile":profile,"jwks":jwks,"authorization":authorization}))
            .await?;
        let v = ipc::decode(
            &tokio::time::timeout(Duration::from_secs(5), self.output.read())
                .await
                .map_err(|_| "ingress_timeout")??,
        )?;
        keys(&v, &["kind", "result", "error"])?;
        need(v["kind"] == "verified", "ingress_protocol")?;
        if v["error"].is_null() {
            Ok(v["result"].clone())
        } else {
            Err("invalid_token".into())
        }
    }
    async fn call(
        &mut self,
        q: &Value,
        h: &Host,
        b: &mut Broker<Durable>,
        local: &mut LocalSupervisor,
        reference: &str,
    ) -> Result<Value> {
        let current = h.fresh_state()?;
        let id = &current.0["identity"];
        let target = json!({"project_id":id["principal"]["project"],"host_ref":id["host_ref"],"host_generation":id["host_generation"]});
        self.input.write(&json!({"request":q,"target":target,"caller":{"principal":id["principal"],"scopes":current.1,"evidence":{"ref":reference}}})).await?;
        let expected = match q["action"].as_str() {
            Some("health" | "inventory" | "state") => "read",
            Some("submit") => "submit",
            Some("cancel") => "control",
            _ => "inspect",
        };
        let mut called = false;
        loop {
            let v = ipc::decode(
                &tokio::time::timeout(Duration::from_secs(5), self.output.read())
                    .await
                    .map_err(|_| "ingress_timeout")??,
            )?;
            if v["kind"] == "result" {
                keys(&v, &["kind", "result", "error"])?;
                return if v["error"].is_null() {
                    Ok(v["result"].clone())
                } else {
                    Err("ingress_rejected".into())
                };
            }
            keys(&v, &["kind", "method", "value"])?;
            need(
                v["kind"] == "call" && v["method"] == expected && !called,
                "ingress_protocol",
            )?;
            called = true;
            let result = if expected == "read" {
                need(h.scope("climax:read")?, "authority_denied")?;
                control_read::read(text(&v["value"]["view"])?)
            } else {
                operation(expected, &v["value"], reference, b, local, h).await
            };
            let reply = match result {
                Ok(value) => json!({"result":value,"error":null}),
                Err(_) => json!({"result":null,"error":"broker_rejected"}),
            };
            self.input.write(&reply).await?;
        }
    }
}
fn reader_capabilities(arguments: &[String]) -> Result<Option<Value>> {
    if arguments.first().map(String::as_str) != Some("--reader-capabilities") { return Ok(None); }
    let format = match arguments {
        [_] => "climax.broker-store/1",
        [_, option, format] if option == "--store-format" => format.as_str(),
        _ => return Err("arguments".into()),
    };
    let capabilities = match format {
        "climax.broker-store/1" => crate::sqlite::READER_CAPABILITIES,
        "climax.broker-store/2" => SqliteStore::checkpoint_reader_capabilities(),
        _ => return Err("unsupported_version".into()),
    };
    Ok(Some(json!({"schema":"climax.reader-capabilities/1","domain":"broker",
        "store_format":format,"reads":capabilities,"writes":capabilities,
        "recovery":["original-owner-status/1","original-owner-collect/1","original-owner-issued-cancel/1"]})))
}
pub fn entry() -> Result<()> {
    // Reject malformed metadata queries before platform probes or state access.
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let metadata = if args.as_slice() == ["--host-custody-capabilities"] {
        Some(json!({"schema":ipc::host_custody::CONTRACT,"domain":"broker"}))
    } else if args.as_slice() == ["--execution-replacement-capabilities"] {
        Some(json!({"schema":"climax.execution-replacement/1","domain":"broker"}))
    } else { reader_capabilities(&args)? };
    let writer = args.is_empty() || args.len()==1 && matches!(args[0].as_str(), "--online"|"--native-admin"|"--initialize-native"|"--select-policy"|"--import-migration-candidate"|"--verify-migration-candidate"|"--prepare-migration-archive"|"--reserve-migration-capacity"|"--inspect-migration-source"|"--select-migration-candidate"|"--publish-migration-paths"|"--inspect-migration-selected"|"--maintain-legacy-store"|"--verify-legacy-store"|"--stage-execution-replacement");
    let _birth_custody = if writer { ipc::host_custody::inherited_descriptor()? } else { None };
    need(
        metadata.is_some() || climax_ipc::platform::current().is_ok(),
        "unsupported_platform",
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(err)?
        .block_on(async {
            if let Some(report) = metadata {
                return Pipe::new(std::io::stdout())?.write(&report).await;
            }
            match args.as_slice() {
                [] => run().await,
                [arg] if arg == "--online" => model1::run().await,
                [arg] if arg == "--native-admin" => model1::admin(false).await,
                [arg] if arg == "--initialize-native" => model1::admin(true).await,
                [arg] if arg == "--verify-store" => verify_store(false).await,
                [arg] if arg == "--inspect-store" => verify_store(true).await,
                [arg] if arg == "--stage-execution-replacement" => stage_execution_replacement().await,
                [arg] if arg == "--read-migrated-history" => read_migrated_history().await,
                [arg] if arg == "--select-policy" => select_policy().await,
                [arg] if arg == "--maintain-legacy-store" => maintain_legacy_store().await,
                [arg] if arg == "--verify-legacy-store" => verify_legacy_store().await,
                [arg] if arg == "--prepare-migration-archive" => migration_archive().await,
                [arg] if arg == "--reserve-migration-capacity" => migration_capacity().await,
                [arg] if arg == "--inspect-migration-source" => migration_source().await,
                [arg] if arg == "--select-migration-candidate" => migration_selection(false).await,
                [arg] if arg == "--publish-migration-paths" => migration_selection(true).await,
                [arg] if arg == "--inspect-migration-selected" => inspect_migration_selected().await,
                [arg] if arg == "--import-migration-candidate" => migration_candidate(true).await,
                [arg] if arg == "--verify-migration-candidate" => migration_candidate(false).await,
                _ => Err("arguments".into()),
            }
        })
}

/// Closed offline owner entrance. No arbitrary broker transaction, execution,
/// policy adoption, reset, or history deletion is accepted on this channel.
async fn verify_legacy_store()->Result<()> {
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let cfg=ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read()).await.map_err(|_|"bootstrap_timeout")??)?;
    keys(&cfg,&["state","enrollment","activation","image","compatibility","maximum_bytes"])?;
    disk::image(&std::env::current_exe().map_err(err)?,&cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    let state=Path::new(text(&cfg["state"])?);ipc::migration::require_unfenced(state)?;
    let e=enrollment(Path::new(text(&cfg["enrollment"])?))?;
    let owner=Record::from_value(e["components"]["broker"].clone(),"component")?;
    let runtime=disk::RuntimePin::open_with_activation(state,"broker",owner.value(),false,disk::activation_path(&cfg)?)?;
    runtime.require_compatibility(&cfg["compatibility"])?;runtime.check()?;
    let observed=disk::load(&state.join("broker-floor.json"))?;
    runtime.check_floor(&observed)?;
    let inspected=SqliteStore::inspect_legacy_stopped(&state.join("broker"),&owner,&minimum(&observed)?,uint(&cfg["maximum_bytes"])?)?;
    let check=||->Result<()> {
        runtime.check()?;inspected.check()?;ipc::migration::require_unfenced(state)?;
        need(enrollment(Path::new(text(&cfg["enrollment"])?))?==e
            && disk::load(&state.join("broker-floor.json"))?==observed,"legacy_independent_floor_changed")
    };
    check()?;output.write(&inspected.report).await?;
    while let Ok(raw)=input.read().await {
        need(ipc::decode(&raw)?==json!({"action":"recheck"}),"legacy_maintenance_action")?;
        check()?;output.write(&inspected.report).await?;
    }
    check()
}

async fn maintain_legacy_store()->Result<()> {
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let cfg=ipc::decode(&input.read().await?)?;
    disk::writer_config_keys(&cfg,&["state","enrollment","image","compatibility"])?;
    disk::image(&std::env::current_exe().map_err(err)?,&cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    let e=enrollment(Path::new(text(&cfg["enrollment"])?))?;
    let owner=Record::from_value(e["components"]["broker"].clone(),"component")?;
    let state=Path::new(text(&cfg["state"])?);
    need(ipc::read_regular(&state.join("broker/FORMAT"),64)?==b"climax.broker-store/1\n","legacy_store_required")?;
    let runtime=disk::RuntimePin::open_with_activation(state,"broker",owner.value(),false,disk::activation_path(&cfg)?)?;
    runtime.require_compatibility(&cfg["compatibility"])?;
    runtime.check_floor(&disk::load(&state.join("broker-floor.json"))?)?;
    let mut store=Durable::open_capacity_checked(state,&owner,false,||runtime.check())?;
    let report=store.maintain_legacy(||runtime.check())?;
    output.write(&report).await?;
    while let Ok(raw)=input.read().await {
        need(ipc::decode(&raw)?==json!({"action":"recheck"}),"legacy_maintenance_action")?;
        runtime.check()?;
        need(store.protected_floor()?==report["floor"] && store.inner.legacy_history_proof(&minimum(&report["floor"])?)?
            ==report["checkpoint"]["history"],"legacy_history_changed")?;
        output.write(&report).await?;
    }
    runtime.check()
}


#[cfg(test)]
mod storage_profile_metadata_tests {
    use super::*;
    fn query(arguments: &[&str]) -> Result<Option<Value>> {
        reader_capabilities(&arguments.iter().map(|v| (*v).into()).collect::<Vec<_>>())
    }
    #[test]
    fn default_and_explicit_storage_metadata_have_closed_state_free_arguments() {
        let legacy = query(&["--reader-capabilities"]).unwrap().unwrap();
        assert_eq!(legacy, json!({"schema":"climax.reader-capabilities/1","domain":"broker",
            "store_format":"climax.broker-store/1","reads":crate::sqlite::READER_CAPABILITIES,
            "writes":crate::sqlite::READER_CAPABILITIES,
            "recovery":["original-owner-status/1","original-owner-collect/1","original-owner-issued-cancel/1"]}));
        assert_eq!(query(&["--reader-capabilities","--store-format","climax.broker-store/1"]).unwrap(), Some(legacy));
        let bounded = query(&["--reader-capabilities","--store-format","climax.broker-store/2"]).unwrap().unwrap();
        assert_eq!(bounded["store_format"], "climax.broker-store/2");
        assert_eq!(bounded["reads"], json!(SqliteStore::checkpoint_reader_capabilities()));
        assert_eq!(bounded["writes"], bounded["reads"]);
        assert!(query(&["--reader-capabilities","--store-format","climax.broker-store/999"]).is_err());
        for args in [vec!["--reader-capabilities","--store-format"],
            vec!["--reader-capabilities","--store-format","climax.broker-store/2","--initialize-native"],
            vec!["--reader-capabilities","--unexpected","climax.broker-store/2"]] {
            assert_eq!(query(&args), Err("arguments".into()));
        }
        assert_eq!(query(&["--initialize-native"]).unwrap(), None);
    }
}

// The dedicated stopped-cohort capability accepts no workload, enrollment
// bootstrap or path-only writer authority. All five original leases, immutable
// root intent, exact executable image and physical admission are mandatory.
async fn migration_selection(paths:bool)->Result<()> {
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let request=ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read())
        .await.map_err(|_|"bootstrap_timeout")??)?;
    keys(&request,&["intent","owner","bridge"])?;
    keys(&request["bridge"],&["path","sha256"])?;
    let admission=ipc::migration::MigrationAdmission::open(Path::new(text(&request["intent"])?),&request["owner"])?;
    let bridge=ipc::migration::ProtectedBridge::open(Path::new(text(&request["bridge"]["path"])?),
        text(&request["bridge"]["sha256"])?)?;
    let report=if paths {SqliteStore::publish_migration_paths(&admission,bridge)?}
        else {SqliteStore::select_migration_candidate(&admission,bridge)?};
    admission.check()?;output.write(&report).await
}
async fn inspect_migration_selected()->Result<()> {
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let request=ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read())
        .await.map_err(|_|"bootstrap_timeout")??)?;
    keys(&request,&["intent","owner","bridge","enrollment","compatibility"])?;
    keys(&request["bridge"],&["path","sha256"])?;
    let admission=ipc::migration::MigrationAdmission::open_inspection(Path::new(text(&request["intent"])?),&request["owner"])?;
    disk::compiled_compatibility(&request["compatibility"])?;
    need(request["compatibility"]["domains"]["broker"]["store_format"]=="climax.broker-store/2","runtime_contract")?;
    let enrollment_path=Path::new(text(&request["enrollment"])?);
    need(enrollment_path==admission.state().parent().ok_or("migration_path")?.join("config/enrollment.json"),
        "migration_enrollment_path")?;
    let e=enrollment(enrollment_path)?;
    need(["climax.packaged-native-host/1","climax.packaged-native-host/2"].contains(&e["schema"].as_str().unwrap_or(""))
        && e["components"]["broker"]==request["owner"],"migration_native_enrollment_required")?;
    need(inspection_pi_floor(&e,admission.state())?.is_none(),"unexpected_pi_owner")?;
    let bridge=ipc::migration::ProtectedBridge::open(Path::new(text(&request["bridge"]["path"])?),
        text(&request["bridge"]["sha256"])?)?;
    let inspection=SqliteStore::inspect_migration_selected(&admission,bridge)?;
    let check=||->Result<()> {
        inspection.check()?;
        need(enrollment(enrollment_path)?==e && inspection_pi_floor(&e,admission.state())?.is_none(),
            "migration_enrollment_changed")
    };
    check()?;output.write(inspection.report()).await?;
    while let Ok(raw)=input.read().await {
        need(ipc::decode(&raw)?==json!({"action":"check"}),"arguments")?;
        check()?;output.write(&json!({"unchanged":true})).await?;
    }
    check()
}


async fn migration_source()->Result<()> {
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let request=ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read())
        .await.map_err(|_|"bootstrap_timeout")??)?;
    keys(&request,&["intent","owner"])?;
    let admission=ipc::migration::MigrationAdmission::open_allocation(Path::new(text(&request["intent"])?),&request["owner"])?;
    let report=SqliteStore::inspect_migration_source(&admission)?;
    admission.check()?;output.write(&report).await
}
async fn migration_capacity()->Result<()> {
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let request=ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read())
        .await.map_err(|_|"bootstrap_timeout")??)?;
    keys(&request,&["intent","owner"])?;
    let admission=ipc::migration::MigrationAdmission::open_allocation(Path::new(text(&request["intent"])?),&request["owner"])?;
    let report=SqliteStore::reserve_migration_capacity(&admission)?;
    admission.check()?;output.write(&report).await
}

async fn migration_archive()->Result<()> {
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let request=ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read())
        .await.map_err(|_|"bootstrap_timeout")??)?;
    keys(&request,&["intent","owner"])?;
    let admission=ipc::migration::MigrationAdmission::open(Path::new(text(&request["intent"])?),&request["owner"])?;
    let report=SqliteStore::prepare_migration_archive(&admission)?;
    admission.check()?;output.write(&report).await
}
async fn migration_candidate(materialize:bool)->Result<()> {
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let request=ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read())
        .await.map_err(|_|"bootstrap_timeout")??)?;
    keys(&request,&["intent","owner","archive_manifest"])?;
    keys(&request["archive_manifest"],&["path","sha256"])?;
    let admission=ipc::migration::MigrationAdmission::open(Path::new(text(&request["intent"])?),&request["owner"])?;
    let manifest=ipc::migration::ProtectedArchiveManifest::open(Path::new(text(&request["archive_manifest"]["path"])?),
        text(&request["archive_manifest"]["sha256"])?)?;
    let report=if materialize {SqliteStore::import_migration_candidate(&admission,manifest)?}
        else {SqliteStore::verify_migration_candidate(&admission,manifest)?};
    admission.check()?;output.write(&report).await
}

async fn select_policy() -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(
        &tokio::time::timeout(Duration::from_secs(20), input.read())
            .await
            .map_err(|_| "bootstrap_timeout")??,
    )?;
    disk::writer_config_keys(
        &cfg,
        &["enrollment", "candidate", "state", "image", "compatibility"],
    )?;
    disk::image(&std::env::current_exe().map_err(err)?, &cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    let enrollment_path = Path::new(text(&cfg["enrollment"])?);
    let candidate_path = Path::new(text(&cfg["candidate"])?);
    let current = enrollment(enrollment_path)?;
    let candidate = enrollment(candidate_path)?;
    need(
        ["climax.host-enrollment/1", "climax.host-enrollment/2"]
            .contains(&text(&current["schema"])?)
            && candidate["schema"] == "climax.host-enrollment/2",
        "unsupported_enrollment",
    )?;
    for field in [
        "hostname",
        "identity",
        "components",
        "authority",
        "workspace",
        "executables",
        "execution_store",
        "admissions",
        "new_retry_domain",
    ] {
        need(current[field] == candidate[field], "policy_scope_expanded")?;
    }
    let now = u64::try_from(ipc::now_ms()?).map_err(err)?;
    let current_v1 = current["schema"] == "climax.host-enrollment/1";
    let current_binding = if current_v1 {
        external_identity::legacy_policy_binding(&current)?
    } else {
        external_identity::policy_binding(&current)?
    };
    let candidate_binding = external_identity::policy_binding(&candidate)?;
    let next = if !current_v1 && current_binding == candidate_binding {
        current_binding.clone()
    } else if current_v1 {
        external_identity::initial_policy_successor(&current, &candidate, now)?
    } else {
        external_identity::policy_successor(&current, &candidate, now)?
    };
    let state = Path::new(text(&cfg["state"])?);
    let owner = Record::from_value(current["components"]["broker"].clone(), "component")?;
    let runtime = disk::RuntimePin::open_with_activation(state, "broker", owner.value(), false, disk::activation_path(&cfg)?)?;
    runtime.require_compatibility(&cfg["compatibility"])?;
    runtime.require_dispatch("broker.policy-selection/1")?;
    runtime.check_floor(&disk::load(&state.join("broker-floor.json"))?)?;
    let mut store = Durable::open_capacity_checked(state, &owner, false, || runtime.check())?;
    let mut snapshot = store.snapshot()?;
    if current_v1 && snapshot.policy_selection().is_none() {
        let revision = snapshot.revision();
        store.transaction(revision, |state| {
            state.select_policy(current_binding.0, &current_binding.1)
        })?;
        snapshot = store.snapshot()?;
    }
    let selected = snapshot.policy_selection().ok_or("stale_policy")?;
    let already_selected =
        selected["epoch"].as_u64() == Some(next.0) && selected["digest"] == next.1;
    if !already_selected {
        need(
            selected["epoch"].as_u64() == Some(current_binding.0)
                && selected["digest"] == current_binding.1,
            "stale_policy",
        )?;
        let revision = snapshot.revision();
        store.transaction(revision, |state| state.select_policy(next.0, &next.1))?;
    }
    output
        .write(
            &json!({"prepared":true,"epoch":next.0,"digest":next.1,"floor":store.protected_floor()?}),
        )
        .await?;
    let adoption = ipc::decode(
        &tokio::time::timeout(Duration::from_secs(60), input.read())
            .await
            .map_err(|_| "adoption_timeout")??,
    )?;
    keys(&adoption, &["adopted_digest"])?;
    need(
        adoption["adopted_digest"] == next.1,
        "policy_adoption_mismatch",
    )?;
    let active = enrollment(enrollment_path)?;
    need(
        external_identity::policy_binding(&active)? == next,
        "policy_adoption_mismatch",
    )?;
    output
        .write(
            &json!({"selected":true,"epoch":next.0,"digest":next.1,"floor":store.protected_floor()?}),
        )
        .await?;
    store.inner.checkpoint()?;
    Ok(())
}

// Only the exact native owner declarations omit the Pi journal. Optional files
// elsewhere in a release do not create a Pi owner for this execution store.
fn inspection_pi_floor(e: &Value, state: &Path) -> Result<Option<Value>> {
    if ["climax.packaged-native-host/1", "climax.packaged-native-host/2"]
        .contains(&e["schema"].as_str().unwrap_or(""))
    {
        for name in ["pi-floor.json", "pi-projection.jsonl"] {
            match std::fs::symlink_metadata(state.join(name)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(err(error)),
                Ok(_) => return Err("unexpected_pi_owner".into()),
            }
        }
        Ok(None)
    } else {
        disk::load(&state.join("pi-floor.json")).map(Some)
    }
}

// Private installed-owner read entrance. This never opens a mutable store,
// publishes a floor, selects an archive as live state, or creates an identity.
async fn read_migrated_history()->Result<()> {
    need(!rustix::process::getuid().is_root() && rustix::process::getuid()==rustix::process::geteuid(),
        "history_native_owner_required")?;
    let input=Pipe::new(std::io::stdin())?;let output=Pipe::new(std::io::stdout())?;
    let cfg=ipc::decode(&tokio::time::timeout(Duration::from_secs(20),input.read()).await
        .map_err(|_|"bootstrap_timeout")??)?;
    keys(&cfg,&["enrollment","state","image","compatibility","revision"])?;
    disk::image(&std::env::current_exe().map_err(err)?,&cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    let e=enrollment(Path::new(text(&cfg["enrollment"])?))?;
    let owner=Record::from_value(e["components"]["broker"].clone(),"component")?;
    let state=Path::new(text(&cfg["state"])?);ipc::private_root(state)?;
    climax_ipc::migration::require_unfenced(state)?;
    let floor_path=state.join("broker-floor.json");let floor=disk::load(&floor_path)?;
    let mut selected=crate::sqlite::migration_binding::Selection::open(state,&owner,&floor)?
        .ok_or("history_archive_not_selected")?;
    let (proof,image)=selected.revision_image(uint(&cfg["revision"])?)?;
    output.write(&proof).await?;
    for (index,bytes) in image.chunks(16*1024).enumerate() {
        selected.check()?;
        output.write(&json!({"index":index,"hex":climax_contracts::canonical::hex(bytes)})).await?;
    }
    selected.check()?;climax_ipc::migration::require_unfenced(state)?;
    need(disk::load(&floor_path)?==floor,"history_selection_changed")?;
    output.write(&json!({"complete":true,"image_sha256":raw_digest(&image),"bridge":selected.reference()})).await
}

async fn stage_execution_replacement() -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(&tokio::time::timeout(Duration::from_secs(20), input.read())
        .await.map_err(|_| "bootstrap_timeout")??)?;
    keys(&cfg, &["root", "fence", "image", "compatibility"])?;
    disk::image(&std::env::current_exe().map_err(err)?, &cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    need(cfg["compatibility"]["domains"]["broker"]["store_format"] == "climax.broker-store/2",
        "runtime_contract")?;
    let root = Path::new(text(&cfg["root"])?);
    let state = root.join("state");
    let admission = disk::ExecutionReplacement::open(root, &cfg["fence"])?;
    let e = enrollment(&root.join("config/enrollment.json"))?;
    need(inspection_pi_floor(&e, &state)?.is_none(), "replacement_legacy_owner")?;
    climax_ipc::migration::require_unfenced(&state)?;
    let owner = Record::from_value(e["components"]["broker"].clone(), "component")?;
    let old_floor = disk::load(&state.join("broker-floor.json"))?;
    let active = disk::load(&root.join("lifecycle/activation.json"))?;
    let selected = &active["domains"]["broker"];
    need(selected["owner"] == *owner.value(), "replacement_owner_changed")?;
    let selected_floor = minimum(&selected["floor"])?;
    let protected = minimum(&old_floor)?;
    need(protected.revision > selected_floor.revision || protected == selected_floor, "replacement_source_changed")?;
    need(checkpoint_floor(&old_floor)? && old_floor.get("migration").is_none(), "replacement_source_format")?;
    let source = state.join("broker");
    let transaction = text(&cfg["fence"]["transaction_id"])?;
    let control = root.join("lifecycle").join(format!(".execution-{transaction}"));
    ipc::private_root(&control)?;
    // Only the already-qualified old format requires one combined-DB read.
    // A present but invalid independently selected record fails closed.
    let (control_sha256, independent) = match crate::sqlite::control::copy_selected(&state, &control, &owner, &protected)? {
        Some(digest) => (digest, true),
        None => {
            let held = SqliteStore::inspect_checkpoint_production(&source, &owner, &protected)?;
            (held.preserve_control(&control, &protected)?, false)
        }
    };
    let stage = state.join(format!(".broker-{transaction}.staged"));
    let next = SqliteStore::stage_replacement(&stage, &source, &control, &control_sha256, &owner, &protected)?;
    admission.check()?;
    if !independent { Durable::create_admission_generation(&state, &owner)?; }
    generation::Generation::start(&state, owner.value())?;
    need(disk::load(&state.join("broker-floor.json"))? == old_floor, "replacement_source_changed")?;
    output.write(&json!({"before":old_floor,"control_sha256":control_sha256,"after":{
        "schema":"climax.broker-floor/2","format":"climax.broker-store/2",
        "revision":next.revision,"sequence":next.sequence,
        "claims":next.claims,"attempts":next.attempts,"digest":next.digest
    }})).await
}

async fn verify_store(detailed: bool) -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(
        &tokio::time::timeout(Duration::from_secs(20), input.read())
            .await
            .map_err(|_| "bootstrap_timeout")??,
    )?;
    keys(&cfg, &["enrollment", "state", "image", "compatibility"])?;
    disk::image(&std::env::current_exe().map_err(err)?, &cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    let e = enrollment(Path::new(text(&cfg["enrollment"])?))?;
    let state = Path::new(text(&cfg["state"])?);
    let owner = Record::from_value(e["components"]["broker"].clone(), "component")?;
    climax_ipc::migration::require_unfenced(state)?;
    let floor_path = state.join("broker-floor.json");
    let observed_floor = disk::load(&floor_path)?;
    let migration=crate::sqlite::migration_binding::Selection::open(state,&owner,&observed_floor)?;
    need((cfg["compatibility"]["domains"]["broker"]["store_format"] == "climax.broker-store/2")
        == checkpoint_floor(&observed_floor)?, "runtime_contract")?;
    let result = if checkpoint_floor(&observed_floor)? {
        SqliteStore::inspect_checkpoint_production(&state.join("broker"), &owner, &minimum(&observed_floor)?)
    } else { SqliteStore::inspect_production(&state.join("broker"), &owner, &minimum(&observed_floor)?) };
    let store = match result {
        Ok(value) => value,
        Err(error) if detailed => {
            output.write(&disk::inspection_failure("broker", owner.value(), error)).await?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    need(disk::load(&floor_path)? == observed_floor, "snapshot_inconclusive")?;
    let snapshot = store.snapshot();
    if let Some(migration)=&migration {migration.verify_head(&snapshot,store.floor())?;}
    let pi_floor = inspection_pi_floor(&e, state)?;
    let pi_result = if let Some(floor) = &pi_floor {
        crate::pi::UpgradeJournal::inspect(state, &e["components"]["pi"],
            &e["components"]["supervisor"], floor).map(Some)
    } else {
        Ok(None)
    };
    let pi = match pi_result {
        Ok(pi) => pi,
        Err(error) if detailed => {
            output.write(&disk::inspection_failure("pi", &e["components"]["pi"], &error)).await?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let quiescent = pi.as_ref().is_none_or(|p| p.quiescent()) && snapshot.physically_quiescent();
    let mut report = store.report();
    if let Some(migration)=&migration {
        report["floor"]["migration"]=migration.reference();
        require_migrated_history(&mut report)?;
    }
    let proof = json!({"floor":report["floor"],"quiescent":quiescent,
        "operations":snapshot.operations().len(),"claims":snapshot.claims().len(),
        "pi_floor":pi.as_ref().map(|p| p.floor())});
    report["proof"] = proof.clone();
    output.write(if detailed { &report } else { &proof }).await?;
    while let Ok(raw) = input.read().await {
        need(detailed && ipc::decode(&raw)? == json!({"action":"check"}), "arguments")?;
        store.check()?;
        if let Some(migration)=&migration {migration.check()?;}
        climax_ipc::migration::require_unfenced(state)?;
        need(disk::load(&floor_path)? == observed_floor, "snapshot_inconclusive")?;
        if let Some(pi) = &pi { pi.check()?; }
        need(inspection_pi_floor(&e, state)? == pi_floor, "snapshot_inconclusive")?;
        output.write(&json!({"unchanged":true})).await?;
    }
    store.check()?;
    if let Some(migration)=&migration {migration.check()?;}
    climax_ipc::migration::require_unfenced(state)?;
    need(disk::load(&floor_path)? == observed_floor, "snapshot_inconclusive")?;
    if let Some(pi) = &pi { pi.check()?; }
    need(inspection_pi_floor(&e, state)? == pi_floor, "snapshot_inconclusive")?;
    Ok(())
}

fn selected_policy(b: &Broker<Durable>, e: &Value) -> Result<(u64, String)> {
    let expected = external_identity::policy_binding(e)?;
    let snapshot = b.store().snapshot()?;
    let selected = snapshot.policy_selection().ok_or("stale_policy")?;
    need(
        selected["epoch"].as_u64() == Some(expected.0) && selected["digest"] == expected.1,
        "stale_policy",
    )?;
    Ok(expected)
}
fn target_for_request(b: &Broker<Durable>, q: &Value) -> Result<Value> {
    keys(
        q,
        &[
            "schema",
            "action",
            "request_id",
            "target",
            "request_hex",
            "owner",
            "attempt_id",
            "cursor",
        ],
    )?;
    need(
        q["schema"] == "climax.host-control-request/1",
        "unsupported_version",
    )?;
    if !q["target"].is_null() {
        return Ok(q["target"].clone());
    }
    need(!q["owner"].is_null(), "target_required")?;
    let snapshot = b.store().snapshot()?;
    let op = snapshot.operation(&q["owner"])?;
    let identity = &op.plan().value()["identity"];
    Ok(json!({
        "project_id":identity["principal"]["project"],
        "host_ref":identity["host_ref"],
        "host_generation":identity["host_generation"]
    }))
}
fn observed_target(e: &Value) -> Value {
    json!({
        "project_id":e["identity"]["principal"]["project"],
        "host_ref":e["identity"]["host_ref"],
        "host_generation":e["identity"]["host_generation"]
    })
}
async fn verify_external(
    ingress: &mut Ingress,
    enrollment_path: &Path,
    e: &Value,
    authorization: &str,
) -> Result<(external_identity::VerifiedExternal, Value)> {
    let mut matches = Vec::new();
    for (provider, jwks) in external_identity::verifier_inputs(enrollment_path, e)? {
        let profile = json!({
            "id":provider["id"],
            "issuer":provider["issuer"],
            "resource":provider["resource"],
            "clientClaim":provider["client_claim"],
            "workspaceClaim":provider["workspace_claim"],
            "discoveryScopes":provider["discovery_scopes"]
        });
        if let Ok(value) = ingress
            .verify_external(&profile, &jwks, authorization)
            .await
            && let Ok(verified) = external_identity::VerifiedExternal::decode(&value)
        {
            matches.push((verified, value));
        }
    }
    need(matches.len() == 1, "invalid_token")?;
    Ok(matches.remove(0))
}
async fn external_host(
    ingress: &mut Ingress,
    b: &Broker<Durable>,
    enrollment_path: &Path,
    e: &Value,
    peer_scopes: &[String],
    authorization: &str,
    target: Value,
) -> Result<(Host, String)> {
    let selection = selected_policy(b, e)?;
    let (verified, verified_value) =
        verify_external(ingress, enrollment_path, e, authorization).await?;
    let key = external_identity::fingerprint_key(enrollment_path, e)?;
    let now = u64::try_from(ipc::now_ms()?).map_err(err)?;
    let mapped = external_identity::map(e, verified.clone(), &key, &target, peer_scopes, now)?;
    let reference = format!(
        "external-{}-{}",
        now,
        &raw_digest(&canonical(&verified_value)?)[..16]
    );
    let effective = external_identity::effective_enrollment(e, &mapped);
    Ok((
        Host {
            path: enrollment_path.into(),
            e: effective,
            peer_scopes: peer_scopes.to_vec(),
            external: Some(ExternalContext {
                verified,
                target,
                peer_scopes: peer_scopes.to_vec(),
                policy_epoch: selection.0,
                policy_digest: selection.1,
            }),
        },
        reference,
    ))
}

fn admit_request(runtime: &disk::RuntimePin, request: &Value) -> Result<()> {
    if request["schema"] == "climax.packaged-native-inspection/1" {
        return match request["request"]["action"].as_str() {
            Some("status") => runtime.require_recovery("original-owner-status/1", false),
            Some("collect") => runtime.require_recovery("original-owner-collect/1", false),
            _ => Err("recovery_action_denied".into()),
        };
    }
    match request["action"].as_str().unwrap_or("") {
        "files" => runtime.require_dispatch("managed-files/1"),
        "submit" | "prepare" | "start" | "retry" => runtime.require_dispatch("broker.history/1"),
        "cancel" => runtime.require_recovery("original-owner-issued-cancel/1", false),
        "collect" => runtime.require_recovery("original-owner-collect/1", false),
        "control" => match request["request"]["action"].as_str().unwrap_or("") {
            "cancel" => runtime.require_recovery("original-owner-issued-cancel/1", false),
            "collect" => runtime.require_recovery("original-owner-collect/1", false),
            "status" => runtime.require_recovery("original-owner-status/1", false),
            _ => Err("recovery_action_denied".into()),
        },
        _ => runtime.require_recovery("original-owner-status/1", false),
    }
}

async fn run() -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(
        &tokio::time::timeout(Duration::from_secs(20), input.read())
            .await
            .map_err(|_| "bootstrap_timeout")??,
    )?;
    disk::writer_config_keys(
        &cfg,
        &[
            "enrollment",
            "state",
            "socket",
            "supervisor_socket",
            "supervisor_peer",
            "clients",
            "ingress",
            "pi",
            "initialize",
        ],
    )?;
    let path = Path::new(text(&cfg["enrollment"])?);
    need(!["climax.packaged-host-config/1", "climax.packaged-native-host/1", "climax.packaged-native-host/2"].contains(&disk::load(path)?["schema"].as_str().unwrap_or("")), "native_policy_selected")?;
    let e = enrollment(path)?;
    let state = Path::new(text(&cfg["state"])?);
    let runtime = disk::RuntimePin::open_with_activation(
        state,
        "broker",
        &e["components"]["broker"],
        cfg["initialize"] == true,
        disk::activation_path(&cfg)?,
    )?;
    ipc::private_root(state)?;
    let identity = Record::from_value(e["components"]["broker"].clone(), "component")?;
    need(cfg["initialize"].is_boolean(), "schema_invalid")?;
    if cfg["initialize"] != true { runtime.check_floor(&disk::load(&state.join("broker-floor.json"))?)?; }
    let mut durable = Durable::open_capacity_checked(state, &identity, cfg["initialize"] == true,
        || runtime.check())?;
    if e["schema"]=="climax.host-enrollment/2" && durable.snapshot()?.policy_selection().is_none() {
        runtime.require_dispatch("broker.policy-selection/1")?;
    }
    ensure_policy_selection(&mut durable, &e)?;
    durable.start_admission_generation(&identity)?;
    let mut b = Broker::new(durable);
    let peer = Peer::pin(&cfg["supervisor_peer"])?;
    let supervisor_path = Path::new(text(&cfg["supervisor_socket"])?);
    let mut local = LocalSupervisor::new(
        supervisor_path.into(),
        peer,
        e["components"]["broker"].clone(),
        e["components"]["supervisor"].clone(),
    )?;
    let mut pi = cfg["pi"].clone();
    need(
        pi["worker"] == e["components"]["pi"] && pi["fault"].is_null(),
        "stale_identity",
    )?;
    let pi_anchor = state.join("pi-floor.json");
    pi["floor"] = if cfg["initialize"] == true {
        Value::Null
    } else {
        disk::load(&pi_anchor)?
    };
    local.attach_pi(state, &pi).await?;
    disk::save(
        &pi_anchor,
        &local.pi_floor().ok_or("pi_missing")?,
        cfg["initialize"] == true,
    )?;
    let mut clients = vec![];
    let rows = cfg["clients"].as_array().ok_or("schema_invalid")?;
    need(rows.len() <= 16, "bounds_exceeded")?;
    for row in rows {
        let external = if row.as_object().is_some_and(|m| m.len() == 3) {
            keys(row, &["peer", "scopes", "mode"])?;
            need(row["mode"] == "external_identity", "schema_invalid")?;
            true
        } else {
            keys(row, &["peer", "scopes"])?;
            false
        };
        let scopes: Vec<String> = serde_json::from_value(row["scopes"].clone()).map_err(err)?;
        need(
            scopes.len() <= 3
                && scopes.iter().all(|s| {
                    ["climax:read", "climax:execute", "climax:control"].contains(&s.as_str())
                }),
            "schema_invalid",
        )?;
        need(
            !scopes
                .iter()
                .any(|s| s == "climax:execute" || s == "climax:control")
                || scopes.iter().any(|s| s == "climax:read"),
            "read_scope_required",
        )?;
        clients.push((
            Peer::pin(&row["peer"])?,
            scopes,
            format!(
                "local-{}-{}",
                uint(&row["peer"]["pid"])?,
                uint(&row["peer"]["start_ticks"])?
            ),
            external,
        ));
    }
    let endpoint = Endpoint::bind(Path::new(text(&cfg["socket"])?))?;
    let mut ingress = Ingress::start(&cfg["ingress"])?;
    output.write(&json!({"ready":true,"identity":identity.value(),"floor":b.store().protected_floor()?,"ingress_pid":ingress.child.id(),"runtime":runtime.value()})).await?;
    let mut stop = tokio::spawn(async move { input.read().await });
    let result:Result<()>=async {
        loop {tokio::select! {
            _=&mut stop=>break,
            accept=endpoint.listener.accept()=>{
                runtime.check()?;endpoint.check()?;let (stream,_)=accept.map_err(err)?;
                let Some((peer,scopes,reference,external))=clients.iter().find(|(p,_,_,_)|p.verify(&stream).is_ok()) else {continue;};
                let raw=match ipc::read_frame(&stream).await {Ok(v)=>v,Err(_)=>continue};peer.verify(&stream)?;
                let wire=match ipc::decode(&raw){Ok(v)=>v,Err(_)=>{ipc::write_frame(&stream,&canonical(&json!({"result":null,"error":"schema_invalid"}))?).await?;continue}};
                let discovery = *external && wire["schema"] == capability_projection::REQUEST_SCHEMA;
                let answer = if *external {
                    let result: Result<Value> = async {
                        let current = enrollment(path)?;
                        if discovery {
                            let request = capability_projection::request(&wire)?;
                            let (h, _) = external_host(
                                &mut ingress, &b, path, &current, scopes,
                                request.authorization, request.target.clone()
                            ).await?;
                            h.capabilities()
                        } else if wire["schema"] == "climax.external-whoami/1" {
                            keys(&wire,&["schema","authorization"])?;
                            selected_policy(&b,&current)?;
                            let authorization=text(&wire["authorization"])?;
                            let (verified,_)=verify_external(&mut ingress,path,&current,authorization).await?;
                            let key=external_identity::fingerprint_key(path,&current)?;
                            let target=observed_target(&current);
                            external_identity::whoami(
                                &current,&verified,&key,&target,
                                u64::try_from(ipc::now_ms()?).map_err(err)?
                            )
                        } else {
                            keys(&wire,&["schema","authorization","request"])?;
                            need(wire["schema"]=="climax.external-request/1","unsupported_version")?;
                            let q=wire["request"].clone();
                            let target=target_for_request(&b,&q)?;
                            let (h,auth_ref)=external_host(
                                &mut ingress,&b,path,&current,scopes,text(&wire["authorization"])?,target
                            ).await?;
                            // The adapter supplies only original evidence and request bytes.
                            // Principal/scopes below are broker-derived from verified policy.
                            admit_request(&runtime, &q)?;
                            ingress.call(&q,&h,&mut b,&mut local,&auth_ref).await
                        }
                    }.await;
                    match result {
                        Err(error) if [
                            "invalid_token","stale_policy","configuration_unavailable","not_admitted",
                            "authority_denied","native_authority_denied","missing_context",
                            "provider_mismatch","discovery_scope","privacy_key","schema_invalid",
                            "unsupported_version","target_required","foreign_owner","binding_mismatch",
                            "stale_identity","ambiguous_policy","scope_promotion","bounds_exceeded",
                            "unsafe_configuration","unsafe_root"
                        ].contains(&error.as_str()) => Err("ingress_rejected".into()),
                        other => other,
                    }
                } else {
                    let h=Host{path:path.into(),e:e.clone(),peer_scopes:scopes.clone(),external:None};
                    match admit_request(&runtime, &wire) {
                        Ok(()) => ingress.call(&wire,&h,&mut b,&mut local,reference).await,
                        Err(error) => Err(error),
                    }
                };
                // An ingress/protocol timeout poisons this cohort. Never reuse a stream
                // after uncertain forwarding or attempt an automatic resubmission.
                // Discovery has no operation/supervisor callback and must not
                // rewrite even an unchanged durable recovery floor.
                if !discovery {disk::save(&pi_anchor,&local.pi_floor().ok_or("pi_missing")?,false)?;}
                let reply=match answer {Ok(v)=>json!({"result":v,"error":null}),Err(ref e) if e=="ingress_rejected"=>json!({"result":null,"error":"request_rejected"}),Err(e)=>return Err(e)};
                peer.verify(&stream)?;let _=ipc::write_frame(&stream,&canonical(&reply)?).await;
            }
        }}Ok(())
    }.await;
    stop.abort();
    b.into_store().inner.checkpoint()?;
    result
}

fn require_migrated_history(report: &mut Value) -> Result<()> {
    let capabilities = report["required_capabilities"].as_array_mut().ok_or("migration_reader")?;
    let capability = json!(crate::sqlite::migration_binding::CAPABILITY);
    if !capabilities.contains(&capability) { capabilities.push(capability); }
    Ok(())
}

#[cfg(test)]
#[path = "production_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "native_only_tests.rs"]
mod native_only_tests;
