//! Package-only composition of accepted native owners. Original enrollment and
//! Durable store remain the sole physical/domain roots; no shadow authorization.
use super::*;
use crate::host_admin::{LocalAdminPeer, LocalChange, RecoverySecret};
use climax_contracts::{authorization as az, native as n};
use climax_host_channel::{
    SigningKey,
    online::Message,
    transport::{AuthorityServerName, CertificateDer, Channel, Credentials, PrivateKeyDer},
};
#[cfg(test)]
use std::os::unix::{fs::PermissionsExt, net::UnixListener};
use std::{
    cell::Cell,
    fs,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex},
};

pub(super) fn validate_fresh(e: &Value) -> Result<()> {
    let separated = e["schema"] == "climax.packaged-native-host/2";
    let mut fields = vec!["schema", "hostname", "identity", "components", "workspace", "executables", "execution_store"];
    if separated { fields.push("workload"); }
    keys(e, &fields)?;
    need(separated || e["schema"] == "climax.packaged-native-host/1", "unsupported_enrollment")?;
    disk::hostname(&e["hostname"])?;
    n::validate(&e["identity"], "identity")?;
    keys(&e["components"], &["broker", "supervisor", "pi", "helper"])?;
    for role in ["broker", "supervisor"] { validate(&e["components"][role], "component")?; }
    // Native execution never attaches the Pi transport or owns its journal.
    need(e["components"]["pi"].is_null(), "native_pi_not_selected")?;
    need(e["components"]["helper"].is_null(), "unsupported_profile")?;
    if separated {
        climax_helper::workload::validate_context(&e["workload"]).map_err(err)?;
        let t = &e["workload"]["target"];
        need(e["identity"]["profile"]["ref"] == climax_helper::workload::PROFILE_REF
            && e["identity"]["profile"]["policy_digest"] == raw_digest(climax_helper::workload::PROFILE)
            && e["identity"]["run_as"] == t["run_as"] && e["identity"]["principal"] == t["principal"]
            && t["uid"].as_u64() != Some(rustix::process::geteuid().as_raw() as u64)
            && t["gid"].as_u64() != Some(rustix::process::getegid().as_raw() as u64)
            && (["climax.execution-store/2", "climax.execution-store/3"].contains(&e["execution_store"]["policy"]["schema"].as_str().unwrap_or("")))
            && e["execution_store"]["policy"]["object_mode"] == 0o555, "workload_enrollment")?;
        let roots = t["control_roots"].as_array().ok_or("workload_roots")?;
        need([&e["workspace"], &e["execution_store"]["root"], &e["execution_store"]["control"]].iter().all(|p| roots.contains(p))
            && roots.contains(&json!(Path::new(text(&e["workspace"])?).parent().ok_or("workload_control_root")?)), "workload_protected_roots")?;
    } else {
        need(e["identity"]["profile"]["ref"] == "climax-host-user-verity-v1"
            && e["identity"]["profile"]["policy_digest"] == raw_digest(disk::PROFILE)
            && e["identity"]["run_as"]["ref"] == format!("uid-{}",rustix::process::geteuid().as_raw()), "unqualified_policy")?;
    }
    need(e["identity"]["broker"]["ref"] == e["components"]["broker"]["ref"]
        && e["identity"]["broker"]["generation"] == e["components"]["broker"]["generation"]
        && e["components"]["broker"]["store_uuid"] != e["components"]["supervisor"]["store_uuid"], "binding_mismatch")?;
    let workspace=Path::new(text(&e["workspace"])?);
    ipc::private_root(workspace)?;
    let m=fs::symlink_metadata(if separated { Path::new(text(&e["workload"]["target"]["workspace"]["path"])?) } else { workspace }).map_err(err)?;
    need(m.is_dir() && !m.file_type().is_symlink(), "stale_workspace")?;
    need(e["identity"]["workspace"]["root_identity"] == raw_digest(format!("{}:{}",m.dev(),m.ino()).as_bytes()), "stale_workspace")?;
    let executables=e["executables"].as_array().ok_or("schema_invalid")?;
    need(executables.len() <= 32, "bounds_exceeded")?;
    for x in executables {
        keys(x, &["path","sha256","material"])?;
        validate(&x["sha256"], "digest")?;
        let material_root = if separated { Path::new(text(&e["execution_store"]["root"])?) } else { workspace };
        need(Path::new(text(&x["path"])?).starts_with(material_root), "binding_mismatch")?;
    }
    Ok(())
}
#[path = "production_model1_v2.rs"]
mod idle_v2;
#[path = "production_readiness.rs"]
mod readiness;
use readiness::SelectedPolicy;
#[path = "production_readiness_diagnostic.rs"]
mod readiness_diagnostic;

fn raw_time(skew: u64) -> Result<az::Time> {
    need(skew <= 60_000, "untrusted_time")?;
    Ok(az::Time {
        now_ms: ipc::now_ms()?.try_into().map_err(err)?,
        // This adapter reaches only a co-located Unix Authority and supervisor.
        // Retain validation of the legacy config field, not its obsolete
        // independent-clock assumption. Core remote/offline APIs keep Time.
        skew_ms: 0,
    })
}
fn time(skew: u64) -> Result<az::Time> {
    let now = raw_time(skew)?;
    idle_v2::CLOCK.observe(now.now_ms)?;
    Ok(now)
}
fn private_bytes(value: &Value) -> Result<Vec<u8>> {
    let path = Path::new(text(value)?);
    ipc::private_root(path.parent().ok_or("unsafe_root")?)?;
    let m = fs::symlink_metadata(path).map_err(err)?;
    need(
        m.is_file()
            && !m.file_type().is_symlink()
            && m.nlink() == 1
            && m.uid() == rustix::process::getuid().as_raw()
            && m.mode() & 0o077 == 0,
        "unsafe_configuration",
    )?;
    ipc::read_regular(path, 65536)
}
fn signing(v: &Value) -> Result<SigningKey> {
    let mut bytes = private_bytes(v)?;
    let result = SigningKey::from_pkcs8(&bytes).map_err(err);
    bytes.fill(0);
    result
}
fn configured_authority_server_name(cfg: &Value) -> Result<AuthorityServerName> {
    let object = cfg.as_object().ok_or_else(|| "schema_invalid".to_string())?;
    let Some(value) = object.get("authority_server_name") else {
        return Err("native_server_name_migration_required".into());
    };
    AuthorityServerName::try_from(text(value)?).map_err(|error| error.to_string())
}
fn required_continuity(cfg: &Value) -> Result<Option<u8>> {
    match cfg.get("required_continuity_version") {
        None => Ok(None),
        Some(value) if value.as_u64() == Some(3)
            && cfg["continuity_protocol"] == climax_host_channel::continuity::PROTOCOL => Ok(Some(3)),
        _ => Err("unsupported_continuity_requirement".into()),
    }
}
fn required_continuity_ready(cfg: &Value, publication: &climax_host_channel::online::Publication) -> Result<()> {
    if required_continuity(cfg)?.is_some() {
        need(publication.policy.as_ref().is_some_and(|p|
            p["installation"]["mode"] == "online" && p["installation"]["maintenance"] == false), "indexed_continuity_required")?;
    }
    Ok(())
}
async fn connect(cfg: &Value, v2: bool) -> Result<Channel<tokio::net::UnixStream>> {
    let server_name = configured_authority_server_name(cfg)?;
    idle_v2::selected(cfg)?;
    let mut fields = vec!["channel", "signing_key", "clock_uncertainty_ms", "authority_server_name"];
    if cfg.get("idle_protocol").is_some() { fields.push("idle_protocol"); }
    if cfg.get("continuity_protocol").is_some() { fields.push("continuity_protocol"); }
    if cfg.get("required_continuity_version").is_some() { fields.push("required_continuity_version"); }
    required_continuity(cfg)?;
    let continuity = match cfg.get("continuity_protocol") {
        None => false,
        Some(value) if value == climax_host_channel::continuity::PROTOCOL => true,
        _ => return Err("unsupported_continuity_protocol".into()),
    };
    keys(cfg, &fields)?;
    let c = &cfg["channel"];
    keys(
        c,
        &[
            "socket",
            "certificate_chain",
            "private_key",
            "roots",
            "fingerprint",
        ],
    )?;
    let certs = |v: &Value| -> Result<Vec<CertificateDer<'static>>> {
        let paths = v.as_array().ok_or("schema_invalid")?;
        need(!paths.is_empty() && paths.len() <= 8, "authentication")?;
        paths
            .iter()
            .map(|p| private_bytes(p).map(CertificateDer::from))
            .collect()
    };
    let credentials = Credentials {
        chain: certs(&c["certificate_chain"])?,
        key: PrivateKeyDer::try_from(private_bytes(&c["private_key"])?).map_err(err)?,
        roots: certs(&c["roots"])?,
    };
    let socket = Path::new(text(&c["socket"])?);
    ipc::private_root(socket.parent().ok_or("unsafe_root")?)?;
    let stream = tokio::net::UnixStream::connect(socket).await.map_err(err)?;
    if continuity {
        Channel::connect_host_v3(stream, credentials, &server_name, text(&c["fingerprint"])?).await.map_err(err)
    } else if v2 {
        Channel::connect_host_v2(stream, credentials, &server_name, text(&c["fingerprint"])?).await.map_err(err)
    } else {
        Channel::connect_host(stream, credentials, &server_name, text(&c["fingerprint"])?).await.map_err(err)
    }
}
async fn publication(
    cfg: &Value,
) -> Result<(
    Channel<tokio::net::UnixStream>,
    climax_host_channel::online::Publication,
    Option<n::Record>,
    SigningKey,
    az::Time,
)> {
    let mut channel = connect(cfg, false).await?;
    let (publication,lease)=match receive_application(&mut channel).await? {
        Message::Policy(p)=>(p,None),
        Message::BoundedPolicy{publication,lease}=>(publication,Some(n::Record::from_value(lease,"signed-evidence")?)),
        _=>return Err("protocol".into()),
    };
    let key = signing(&cfg["signing_key"])?;
    Ok((
        channel,
        publication,
        lease,
        key,
        time(uint(&cfg["clock_uncertainty_ms"])?)?,
    ))
}
async fn refresh(b: &mut Broker<Durable>, cfg: &Value) -> Result<()> {
    refresh_applied(b, cfg, None).await.map(|_| ())
}
// Keep private SelectedPolicy entirely inside this module. The non-default
// integration entry exposes only the existing broker/configuration inputs.
#[cfg(feature = "test-native-integration")]
pub(super) async fn integration_startup_refresh(
    b: &mut Broker<Durable>, cfg: &Value,
) -> Result<climax_host_channel::online::Publication> {
    refresh_applied(b, cfg, None).await
}
async fn refresh_applied(
    b: &mut Broker<Durable>,
    cfg: &Value,
    background_runtime: Option<(&disk::RuntimePin, &Mutex<SelectedPolicy>)>,
) -> Result<climax_host_channel::online::Publication> {
    let (mut channel, publication, lease, key, _) = publication(cfg).await?;
    // Every observation completes the existing signature/time/application and
    // acknowledgement exchange, including an identical online publication.
    // The Authority requires Applied on every authenticated connection.
    // Background writes cross the same complete, fresh gate as requests.
    if let Some((runtime, selected)) = background_runtime {
        runtime.require_dispatch("broker.native-policy/1")?;
        if channel.protocol_version() == 3 { runtime.require_dispatch("session-continuity/3")?; }
        selected.lock().map_err(|_| "unready")?.begin_application();
    }
    let resolution = prepare_retained_resolution(b, cfg, &mut channel, &publication).await?;
    let now = time(uint(&cfg["clock_uncertainty_ms"])?)?;
    let ack = b.apply_native_policy_with_required_continuity(
        b.store().snapshot()?.revision(),
        &publication,
        lease.as_ref(),
        channel.peer(),
        &key,
        now,
        resolution.as_ref().map(|(query,answer)| (query,answer)), required_continuity(cfg)?,
    )?;
    send_application(&mut channel, Message::Applied(ack.clone())).await?;
    applied_echo(&ack, receive_application(&mut channel).await?)?;
    required_continuity_ready(cfg, &publication)?;
    Ok(publication)
}
fn applied_echo(expected: &climax_host_channel::Signed, received: Message) -> Result<()> {
    need(received == Message::Applied(expected.clone()), "acknowledgement_mismatch")
}
async fn send_application(channel: &mut Channel<tokio::net::UnixStream>, message: Message) -> Result<()> {
    if channel.protocol_version() == 3 {
        channel.send_continuity(&climax_host_channel::continuity::Message::Application(message)).await.map_err(err)
    } else { channel.send_online(&message).await.map_err(err) }
}
async fn receive_application(channel: &mut Channel<tokio::net::UnixStream>) -> Result<Message> {
    if channel.protocol_version() == 3 {
        let climax_host_channel::continuity::Message::Application(message) = channel.receive_continuity().await? else {
            return Err("protocol".into());
        };
        Ok(message)
    } else { channel.receive_online().await.map_err(err) }
}
async fn prepare_retained_resolution<S: crate::store::DomainStore>(broker: &Broker<S>, cfg: &Value,
    channel: &mut Channel<tokio::net::UnixStream>, publication: &climax_host_channel::online::Publication)
    -> Result<Option<(climax_host_channel::continuity::Query, climax_host_channel::Signed)>> {
    if channel.protocol_version() != 3 { return Ok(None); }
    if publication.policy.as_ref().is_none_or(|p|
        p["installation"]["mode"] != "online" || p["installation"]["maintenance"] == true) { return Ok(None); }
    use climax_host_channel::continuity::Message as V3;
    let now = time(uint(&cfg["clock_uncertainty_ms"])?)?;
    let deadline = now.now_ms.checked_add(5_000).ok_or("untrusted_time")?.min(channel.session_expiry_ms()?);
    let Some(query) = broker.retained_session_query(publication, channel.peer(), now, deadline)? else { return Ok(None); };
    let remaining = deadline.saturating_sub(now.now_ms.saturating_add(now.skew_ms));
    let answer = tokio::time::timeout(std::time::Duration::from_millis(remaining), async {
        channel.send_continuity(&V3::Resolve(query.clone())).await?;
        let V3::Resolved(answer) = channel.receive_continuity().await? else { return Err("protocol"); };
        Ok::<_, &'static str>(answer)
    }).await.map_err(|_| "timeout")??;
    Ok(Some((query,answer)))
}
// Only abandon a read before any owner decision or control commit. A
// priority hint buys scheduling, never policy, absence or a cancellation.
async fn foreground_read<T>(priority: &tokio::sync::Notify,
    read: impl std::future::Future<Output=Result<T>>) -> Result<T> {
    tokio::select! {
        biased;
        result = read => result,
        _ = priority.notified() => Err("busy".into()),
    }
}

async fn recovery_preview<S: crate::store::DomainStore>(
    broker: &Broker<S>, cfg: &Value, priority: &tokio::sync::Notify,
) -> Result<(
    Channel<tokio::net::UnixStream>, climax_host_channel::online::Publication,
    Option<n::Record>, SigningKey,
    Option<(climax_host_channel::continuity::Query, climax_host_channel::Signed)>,
)> {
    foreground_read(priority, async {
        let (mut channel, policy, lease, key, _) = publication(cfg).await?;
        let resolution = prepare_retained_resolution(broker, cfg, &mut channel, &policy).await?;
        Ok((channel, policy, lease, key, resolution))
    }).await
}

// A silent control proxy must not occupy the direct host lane for the
// channel's multiple handshake deadlines. Timeout never extends evidence;
// an already committed signed selection remains governed by its finite gate.
async fn refresh_available(
    runtime:&disk::RuntimePin,b:&mut Broker<Durable>,cfg:&Value,selected:&Mutex<SelectedPolicy>,
)->Result<climax_host_channel::online::Publication>{
    runtime.require_dispatch("broker.native-policy/1")?;
    if cfg.get("continuity_protocol").is_some() { runtime.require_dispatch("session-continuity/3")?; }
    // A timeout/stale continuation cannot leave old dispatch readiness exposed.
    // Only the existing complete application + Applied/echo can publish ready.
    selected.lock().map_err(|_| "unready")?.begin_application();
    let offline=b.store().snapshot()?.native_policy().is_some_and(|p|p["selected"]["update"]["mode"]=="bounded_offline");
    if offline {
        tokio::time::timeout(std::time::Duration::from_secs(1),refresh_applied(b,cfg,None))
            .await.map_err(|_|"authority_unreachable")?
    }else{refresh_applied(b,cfg,None).await}
}
// The Authority adapter sends one publication per authenticated connection.
// Keep its existing 500 ms delivery cadence and revocation observation window.
// Each observation retains complete signature/time/commit/echo verification;
// reducing protocol or repeated-commit cost requires separate qualification.
async fn refresh_background(
    runtime: &disk::RuntimePin, b: &mut Broker<Durable>, cfg: &Value,
    offline: bool, selected: &Mutex<SelectedPolicy>,
) -> Result<climax_host_channel::online::Publication> {
    let refresh = refresh_applied(b, cfg, Some((runtime, selected)));
    if offline {
        tokio::time::timeout(std::time::Duration::from_secs(1), refresh)
            .await.map_err(|_| "authority_unreachable")?
    } else { refresh.await }
}
fn pending_revocations(snapshot: &DomainState, supervisor: &Value,
    administrative: Option<&crate::admin_transport::Deployment>, allow_prestart: bool) -> bool {
    snapshot.operations().values().any(|operation| (operation.cancel_requested() ||
        (allow_prestart && (operation.attempts().is_empty() || crate::local::unobserved_issuance(operation))))
        && !operation.terminal()
        && ((operation.plan().value()["components"]["helper"].is_null()
            && operation.plan().value()["components"]["supervisor"] == *supervisor)
            || administrative.is_some_and(|admin| admin.owns_physical_plan(operation.plan().value()))))
}
// Durable policy history is not an M01 message: its evidence-owner/result maps
// may legitimately exceed the wire's 128-member object bound. Preserve complete
// policy bytes in a bounded administrator-only read envelope; never widen the
// shared parser, change the durable codec or omit retained ownership evidence.
fn admin_policy_wire(policy: Option<&Value>) -> Result<Value> {
    let Some(policy) = policy else { return Ok(Value::Null) };
    match canonical(policy) {
        Ok(_) => return Ok(policy.clone()),
        Err("bounds_exceeded") => {},
        Err(error) => return Err(error.into()),
    }
    let text = serde_json::to_string(policy).map_err(err)?;
    need(text.len() <= 384 * 1024, "native_admin_snapshot_bounds")?;
    let mut chunks = Vec::new();
    let mut chunk = String::new();
    for character in text.chars() {
        if chunk.len() + character.len_utf8() > 16 * 1024 {
            chunks.push(std::mem::take(&mut chunk));
        }
        chunk.push(character);
    }
    if !chunk.is_empty() { chunks.push(chunk); }
    Ok(json!({"schema":"climax.native-admin-policy/1","json_chunks":chunks}))
}

/// Descriptive inventory from the already authenticated enrollment. A source hash
/// alone cannot distinguish an interpreter from an executable with identical bytes.
/// Reproduce the existing execution-binding commitment, not a new authorization.
/// Preserve the exact enrolled path: legacy enrollments may use a separately
/// measured alias, while final native custody/role checks remain authoritative.
fn inventory_materials(e: &Value) -> Result<Value> {
    let entries = e["executables"].as_array().ok_or("inventory_material_binding")?;
    need(entries.len() <= 32, "inventory_material_binding")?;
    // Local execution may be unselected. An authenticated empty inventory is
    // still a valid read; it advertises no material and grants no execution.
    if entries.is_empty() { return Ok(json!([])); }
    let a = &e["execution_store"];
    let version = match (a["schema"].as_str(), a["policy"]["schema"].as_str()) {
        (Some("climax.execution-authority/1"), Some("climax.execution-store/1" | "climax.execution-store/2")) => "climax.execution-binding/1",
        (Some("climax.execution-authority/2"), Some("climax.execution-store/3")) => "climax.execution-binding/2",
        _ => return Err("inventory_material_binding".into()),
    };
    let g = &a["generation"];
    let objects = g["objects"].as_object().ok_or("inventory_material_binding")?;
    let safe_name = |s: &str| !s.is_empty() && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    need(!objects.is_empty() && objects.len() <= 64, "inventory_material_binding")?;
    let mut paths = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for x in entries {
        let path = text(&x["path"])?;
        need(Path::new(path).is_absolute() && !path.contains('\0'), "inventory_material_binding")?;
        need(paths.insert(path), "inventory_material_ambiguous")?;
        validate(&x["sha256"], "digest")?;
        keys(&x["material"], &["ref", "digest"])?;
        validate(&x["material"]["digest"], "digest")?;
        let prefix = format!("{version}/");
        let position = text(&x["material"]["ref"])?.strip_prefix(&prefix).ok_or("inventory_material_binding")?;
        need(position.parse::<usize>().is_ok_and(|i| i.to_string() == position), "inventory_material_binding")?;
        let mut matched = None;
        for (id, d) in objects {
            need(safe_name(id), "inventory_material_binding")?;
            if d["source_sha256"] != x["sha256"] { continue; }
            keys(d, &["source_sha256", "source_size", "role", "verity", "verity_digest"])?;
            need((d["role"] == "executable" || d["role"] == "interpreter")
                && a["physical"]["objects"].get(id).is_some_and(Value::is_object), "inventory_material_binding")?;
            let binding = json!({"schema":version, "store_id":g["store_id"],
                "generation_id":g["generation_id"], "generation_sha256":raw_digest(&canonical(g)?),
                "candidate_sha256":g["candidate_sha256"], "activation_sha256":a["head_sha256"], "object_id":id,
                "policy_sha256":raw_digest(&canonical(&a["policy"])?), "filesystem_uuid":a["policy"]["filesystem_uuid"],
                "physical_generation":a["physical"]["generation"], "physical_object":a["physical"]["objects"][id],
                "source_sha256":d["source_sha256"], "source_size":d["source_size"], "role":d["role"],
                "verity":d["verity"], "verity_digest":d["verity_digest"]});
            if x["material"]["digest"] != raw_digest(&canonical(&binding)?) { continue; }
            need(matched.is_none(), "inventory_material_ambiguous")?;
            matched = Some(json!({"path":path, "sha256":x["sha256"], "role":d["role"]}));
        }
        result.push(matched.ok_or("inventory_material_binding")?);
    }
    Ok(Value::Array(result))
}

#[cfg(test)]
#[path = "production_material_role_tests.rs"]
mod material_role_tests;

fn inventory(b: &Broker<Durable>) -> Result<Value> {
    let s = b.store().snapshot()?;
    Ok(
        json!({"revision":s.revision(),"native_policy":admin_policy_wire(s.native_policy())?,"floor":b.store().protected_floor()?,
        "operations":s.operations().len(),"claims":b.store().floor()?.claims,"fence_complete":s.fence_complete(),"legacy_links":s.legacy_links()}),
    )
}

#[cfg(test)]
mod admin_snapshot_tests {
    use super::*;

    #[test]
    fn complete_retained_history_exceeds_object_bound_but_fits_admin_read_envelope() {
        let mut owners = serde_json::Map::new();
        for i in 0..152 { owners.insert(format!("evidence-{i}"), json!({"original_owner":i})); }
        let policy = json!({"schema":"climax.host-policy/1","revision":55,"admin":{"uid":1001},
                            "maximum":[{"deadline_ms":1791176789658u64}],"evidence_owners":owners});
        assert_eq!(canonical(&policy).unwrap_err(), "bounds_exceeded");
        let wire = admin_policy_wire(Some(&policy)).unwrap();
        assert!(canonical(&wire).is_ok());
        let raw = wire["json_chunks"].as_array().unwrap().iter()
            .map(|v| v.as_str().unwrap()).collect::<String>();
        assert_eq!(serde_json::from_str::<Value>(&raw).unwrap(), policy);
    }

    #[test]
    fn unicode_chunking_is_lossless_and_oversized_admin_reads_remain_bounded() {
        let policy = json!({"retained":"界".repeat(90000)});
        let wire = admin_policy_wire(Some(&policy)).unwrap();
        assert!(canonical(&wire).is_ok());
        for chunk in wire["json_chunks"].as_array().unwrap() {
            assert!(chunk.as_str().unwrap().len() <= 16 * 1024);
        }
        let oversized = json!({"retained":"x".repeat(384*1024)});
        assert_eq!(admin_policy_wire(Some(&oversized)).unwrap_err(), "native_admin_snapshot_bounds");
        assert_eq!(admin_policy_wire(None).unwrap(), Value::Null);
        let small = json!({"revision":55});
        assert_eq!(admin_policy_wire(Some(&small)).unwrap(), small);
    }

    #[test]
    #[ignore = "p116-owned newly generated durable fixture only; never production state"]
    fn seed_native_admin_history_fixture() {
        assert_eq!(std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap().trim(), "climax-fixture");
        let root = PathBuf::from(std::env::var("CLIMAX_ADMIN_FIXTURE_ROOT").unwrap());
        let namespace_fixture = root.parent().is_some_and(|p| p.ends_with("operator"))
            && root.ends_with("host")
            && root.components().nth(2).is_some_and(|p| p.as_os_str().to_string_lossy().starts_with("climax-full-"))
            && root.starts_with("/run");
        if namespace_fixture {
            // Linux restricts UID1001's readlink of root's proc namespace
            // handles. Query their non-secret identity through authorized
            // read-only sudo; never grant the fixture process another UID.
            let host = std::process::Command::new("/usr/bin/sudo").args([
                "-n", "/usr/bin/python3.12", "-I", "-B", "-c",
                "import socket;assert socket.gethostname()=='climax-fixture';import os,json;print(json.dumps({n:os.readlink('/proc/1/ns/'+n) for n in ['mnt','net']}))"
            ]).output().unwrap();
            assert!(host.status.success());
            let host: Value = serde_json::from_slice(&host.stdout).unwrap();
            for namespace in ["mnt", "net"] {
                assert_ne!(std::fs::read_link(format!("/proc/self/ns/{namespace}")).unwrap(),
                           PathBuf::from(host[namespace].as_str().unwrap()));
            }
        } else {
            assert!(root.starts_with("/var/lib/climax-test/authority"));
        }
        assert_eq!(std::fs::canonicalize(&root).unwrap(), root);
        ipc::private_root(&root).unwrap();
        let e = enrollment(&root.join("config/enrollment.json")).unwrap();
        let owner = Record::from_value(e["components"]["broker"].clone(), "component").unwrap();
        if namespace_fixture {
            assert_eq!(owner.value()["ref"], "climax-broker-personal");
            assert_eq!(owner.value()["store_uuid"], "s5-personal-broker-store");
        }
        let mut durable = Durable::open(&root.join("state"), &owner, false).unwrap();
        let revision = durable.snapshot().unwrap().revision();
        durable.transaction(revision, |state| {
            let policy = state.native_policy.as_mut().unwrap();
            assert_eq!(policy["revision"], 55);
            for i in 0..152 {
                policy["evidence_owners"][format!("fixture-evidence-{i}")] = json!({
                    "runtime":"climax-target", "broker_ref":owner.value()["ref"],
                    "broker_generation":owner.value()["generation"],
                    "store_uuid":owner.value()["store_uuid"],
                    "store_generation":owner.value()["store_generation"],
                    "operation_id":format!("fixture-operation-{i}")});
            }
            Ok(())
        }).unwrap();
        durable.inner.checkpoint().unwrap();
    }
}
/// Public routing metadata from the already selected local relationship. This
/// grants no principal or inventory authority; callers still need the existing
/// signed native authorization for every protected host action.
fn host_binding(e: &Value, policy: &Value, request: &Value) -> Result<Value> {
    keys(request, &["schema", "target", "workspace"])?;
    need(request["schema"] == "climax.packaged-host-binding/1", "unsupported_version")?;
    keys(&request["target"], &["host_ref", "host_generation"])?;
    need(policy["quarantine"] == false && !policy["selected"].is_null()
        && !policy["trust"].is_null(), "unready")?;
    let trust = &policy["trust"];
    let target = &trust["target"];
    n::validate(target, "target")?;
    need(request["target"]["host_ref"] == target["host_ref"]
        && request["target"]["host_generation"] == target["host_generation"]
        && target["host_ref"] == e["identity"]["host_ref"]
        && target["host_generation"] == e["identity"]["host_generation"]
        && target["broker_ref"] == e["identity"]["broker"]["ref"]
        && target["broker_generation"] == e["identity"]["broker"]["generation"], "stale_identity")?;
    let workspace = &request["workspace"];
    if !workspace.is_null() {
        keys(workspace, &["ref", "generation"])?;
        validate(&workspace["ref"], "id")?;
        validate(&workspace["generation"], "generation")?;
        need(policy["profiles"].as_array().ok_or("schema_invalid")?.iter().any(|p|
            p["identity"]["workspace"]["ref"] == workspace["ref"]
                && p["identity"]["workspace"]["generation"] == workspace["generation"]), "not_admitted")?;
    }
    let mut result = json!({"schema":"climax.packaged-host-binding/1", "target":target,
        "hostname":e["hostname"], "workspace":workspace,
        "authority":{"id":trust["authority_id"],"generation":trust["authority_generation"]}});
    match policy.get("session_continuity_version").and_then(Value::as_u64) {
        Some(3) => result["session_continuity"] = json!("session-continuity/3"),
        Some(2) => result["session_continuity"] = json!("session-continuity/2"),
        _ => {},
    }
    Ok(result)
}
fn read_request(q:&Value)->Result<()> {
    if q["schema"]=="climax.packaged-host-binding/1" {
        return keys(q,&["schema","target","workspace"]);
    }
    keys(q,&["schema","action","request","evidence"])?;
    need(q["schema"]=="climax.packaged-online-request/1"&&q["action"]=="inventory"
        &&q["request"]["action"]=="inventory.read","read_action_denied")
}
fn execution_request(q:&Value)->Result<()> {
    if q["schema"] == "climax.packaged-host-binding/1" { return keys(q,&["schema","target","workspace"]); }
    keys(q,&["schema","action","request","evidence"])?;
    need(q["schema"] == "climax.packaged-online-request/1"
        && ["inventory","files","submit","history","control"].contains(&q["action"].as_str().unwrap_or("")), "execution_action_denied")
}
/// Ordinary selected operator transport: OS identity is necessary, never a grant.
/// Keep application ReadEndpoint's distinct-UID rule unchanged. Retain the shared
/// inode guard until this broker has actually left its safe-stop loop.
struct OperatorEndpoint {
    custody: ipc::owned_socket::OwnedSocket,
    listener: tokio::net::UnixListener,
    parent: PathBuf,
    submit_enabled: bool,
}
impl OperatorEndpoint {
    fn bind(path:&Path,submit_enabled:bool)->Result<Self> {
        let parent=path.parent().ok_or("unsafe_endpoint")?.to_path_buf();
        ipc::private_root(&parent)?;
        let custody=ipc::owned_socket::OwnedSocket::bind(path,0o600)?;
        let listener=tokio::net::UnixListener::from_std(custody.listener.try_clone().map_err(err)?).map_err(err)?;
        let endpoint=Self{custody,listener,parent,submit_enabled};endpoint.check()?;Ok(endpoint)
    }
    fn check(&self)->Result<()> {
        ipc::private_root(&self.parent)?;
        self.custody.check()
    }
}
fn operator_identity(uid:u32,euid:u32,peer_uid:u32)->Result<()> {
    need(uid>0 && uid==euid && peer_uid==euid,"operator_peer_denied")
}
fn operator_peer(endpoint:&OperatorEndpoint,stream:&tokio::net::UnixStream)->Result<()> {
    endpoint.check()?;
    operator_identity(rustix::process::getuid().as_raw(),rustix::process::geteuid().as_raw(),
        stream.peer_cred().map_err(err)?.uid())
}
// A single framed observation on the authenticated operator socket. Never
// append a second response after a partial send. Older clients treat the
// unrecognized error shape as uncertain, never as an acknowledgement.
fn pending_cancel_reply(endpoint:&OperatorEndpoint, stream:&tokio::net::UnixStream,
                        request:&Value, attempted:&std::sync::atomic::AtomicBool) {
    use std::{io::Write,os::fd::AsFd};
    let Ok(raw)=canonical(&json!({"error":"cancel_commit_pending","result":null,
        "pending":{"owner":request["owner"],"request_id":request["request_id"]}})) else {return};
    if raw.len()>ipc::MAX_FRAME || operator_peer(endpoint,stream).is_err() {return}
    let Ok(fd)=stream.as_fd().try_clone_to_owned() else {return};
    let mut peer=UnixStream::from(fd);
    let frame=[&(raw.len() as u32).to_be_bytes()[..],&raw].concat();
    // The original Tokio socket is nonblocking. Never wait on a stalled reader.
    attempted.store(true,std::sync::atomic::Ordering::Release);
    let _=peer.write_all(&frame);
}

fn operator_endpoint_path(config:&Value,owner_socket:&Path,uid:u32)->Result<PathBuf> {
    operator_submit_enabled(config)?;
    need(uid>0
        && uint(&config["uid"])?==u64::from(uid),"operator_endpoint_identity")?;
    let socket=PathBuf::from(text(&config["socket"])?);
    need(socket.is_absolute() && socket==owner_socket.parent().ok_or("unsafe_endpoint")?.join("operator.sock"),"operator_endpoint_path")?;
    Ok(socket)
}
/// This fixed transport switch restricts only new requests on the local lane.
/// It never grants authority and does not revoke principal-scoped shared grants.
fn operator_submit_enabled(config:&Value)->Result<bool> {
    match config["schema"].as_str() {
        Some("climax.operator-execution-endpoint/1") => {
            keys(config,&["schema","socket","uid"])?; Ok(true)
        },
        Some("climax.operator-execution-endpoint/2") => {
            keys(config,&["schema","socket","uid","submit_enabled"])?;
            config["submit_enabled"].as_bool().ok_or_else(||"operator_endpoint_identity".into())
        },
        _ => Err("operator_endpoint_identity".into()),
    }
}
fn operator_request_enabled(q:&Value,submit_enabled:bool)->Result<()> {
    operator_request(q)?;
    need(submit_enabled || q["action"]!="submit","local_execution_disabled")
}
fn operator_request(q:&Value)->Result<()> {
    if q["schema"]=="climax.packaged-retry-reference/1" {
        return keys(q,&["schema","retry","request_sha256"]);
    }
    if q["schema"]=="climax.packaged-retry-lookup/1" {
        return keys(q,&["schema","retry","request_hex"]);
    }
    execution_request(q)
}
fn diagnostic_reference(result: &Value) -> Value {
    json!({"result":"existing", "owner":result["owner"],
        "disposition":"reference_original_owner", "runnable":false})
}

fn retry_lookup<S:DomainStore>(b:&Broker<S>,q:&Value)->Result<Value> {
    keys(q,&["schema","retry","request_hex"])?;
    need(q["schema"]=="climax.packaged-retry-lookup/1","unsupported_version")?;
    n::validate(&q["retry"],"retry_identity")?;
    let raw=unhex(text(&q["request_hex"])?)?;
    // This client stores canonical original octets. Reject a noncanonical
    // representation without introducing a new request-version decoder.
    ipc::decode(&raw)?;
    // Existing exact-byte/union oracle only. Never reserve, authorize or start.
    let snapshot=b.store().snapshot()?;
    let answer=crate::online::lookup(&snapshot,&q["retry"],&raw)?;
    if answer["result"]=="vacant" {
        let slot = climax_contracts::migration::slot(&q["retry"])?;
        if let Some(result) = snapshot.diagnostic_retry(&slot, &raw_digest(&raw))? {
            return Ok(diagnostic_reference(result));
        }
        b.store().require_unspent_request(&q["retry"], &raw)?;
    }
    Ok(answer)
}
fn retry_reference<S:DomainStore>(b:&Broker<S>,q:&Value)->Result<Value> {
    keys(q,&["schema","retry","request_sha256"])?;
    need(q["schema"]=="climax.packaged-retry-reference/1","unsupported_version")?;
    n::validate(&q["retry"],"retry_identity")?;
    climax_contracts::schema::validate(&q["request_sha256"],"digest")?;
    let snapshot=b.store().snapshot()?;
    need(snapshot.fence_complete,"retry_unverifiable")?;
    let slot=climax_contracts::migration::slot(&q["retry"])?;
    if let Some(claim)=snapshot.claims.get(&slot) {
        let claim=claim.value();
        need(claim["kind"]=="local_owner" && claim["comparison"]=="exact_bytes"
            && claim["retry"]==q["retry"],"history_unavailable")?;
        let original=unhex(text(&claim["original_request_hex"])?)?;
        need(raw_digest(&original)==q["request_sha256"],"retry_conflict")?;
        let answer=crate::online::lookup(&snapshot,&q["retry"],&original)?;
        need(answer["result"]=="existing" && answer["owner"]==claim["owner"]
            && answer["disposition"]=="reference_original_owner","retry_unverifiable")?;
        return Ok(answer);
    }
    snapshot.diagnostic_retry(&slot, text(&q["request_sha256"])?)?
        .map(diagnostic_reference)
        .ok_or_else(|| "history_unavailable".into())
}
/// Existing signed history projection used before current authority control
/// authorization. It remains read-only in recovery: exact original owner only,
/// with no reservation, dispatch policy refresh, or new execution evidence.
fn operation_history<S:DomainStore>(b:&Broker<S>,q:&Value,key:&SigningKey,clock:az::Time)->Result<Value> {
    keys(q,&["schema","action","request","evidence"])?;
    need(q["schema"]=="climax.packaged-online-request/1" && q["action"]=="history"
        && q["evidence"].is_null(),"recovery_action_required")?;
    serde_json::to_value(b.operation_context(&q["request"],key,clock)?).map_err(err)
}
// One bounded observation on the existing inherited host-control pipe. This
// does not refresh, grant, reserve, cancel, or turn a selected policy into proof
// that the authority acknowledged it. Actual requests retain all native checks.
const READINESS_REQUEST:&str="climax.host-readiness-request/1";
const POLICY_DELIVERY_INTERVAL: Duration = Duration::from_millis(500);

fn recent_signed_inventory<S: DomainStore>(
    broker: &Broker<S>, q: &Value, selected: &SelectedPolicy, ack: Option<&climax_host_channel::online::Publication>,
    age: Option<Duration>, now: az::Time,
) -> Result<bool> {
    if q["action"] != "inventory" || !age.is_some_and(|v| v < POLICY_DELIVERY_INTERVAL) {
        return Ok(false);
    }
    read_request(q)?;
    let Some(ack) = ack else { return Ok(false); };
    let snapshot = broker.store().snapshot()?;
    if !selected.matches_applied(&snapshot, ack) { return Ok(false); }
    let action = serde_json::from_value(q["request"].clone()).map_err(err)?;
    let signed = serde_json::from_value(q["evidence"].clone()).map_err(err)?;
    Ok(crate::online::host_action_authorization(snapshot.native_policy().ok_or("unready")?,
        &action, &signed, now).is_ok())
}

fn direct_read_request<S:DomainStore>(b:&mut Broker<S>,e:&Value,q:&Value,clock:az::Time)->Result<Value>{
    read_request(q)?;
    if q["schema"]=="climax.packaged-host-binding/1" {
        return host_binding(e,b.store().snapshot()?.native_policy().ok_or("unready")?,q);
    }
    let request:climax_host_channel::online::ActionRequest=serde_json::from_value(q["request"].clone()).map_err(err)?;
    let signed:climax_host_channel::Signed=serde_json::from_value(q["evidence"].clone()).map_err(err)?;
    let mut result=b.host_action_online(b.store().snapshot()?.revision(),&request,&signed,None,clock)?;
    if let Some(generation)=b.store_mut().execution_generation()? {
        result["execution_generation"]=json!(generation);
    }
    Ok(result)
}

#[cfg(test)]
mod host_binding_tests {
    use super::*;
    #[test]
    fn separated_workload_requires_the_enrolled_subject_at_resolution() {
        let corpus: Value = serde_json::from_slice(include_bytes!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let principal = &corpus["fixtures"]["plan"]["retry"]["principal"];
        let enrollment = json!({"schema":"climax.packaged-native-host/2",
            "workload":{"target":{"principal":principal}}});
        check_workload_principal(&enrollment, principal).unwrap();
        for field in ["authority_id", "principal_id"] {
            let mut other = principal.clone();
            other[field] = json!("cccccccccccccccccccccccccccccccc");
            assert_eq!(check_workload_principal(&enrollment, &other), Err("authority_denied"));
        }
        assert!(check_workload_principal(&enrollment, &Value::Null).is_err());
        assert!(check_workload_principal(&json!({"schema":"climax.packaged-native-host/2"}), principal).is_err());
        check_workload_principal(&json!({"schema":"climax.packaged-native-host/1"}), principal).unwrap();
        // The administrative projection has a separate physical enforcer.
        check_workload_principal(&json!({"schema":"climax.packaged-native-host/2",
            "components":{"helper":{"ref":"administrative"}}}), principal).unwrap();
    }

    #[test]
    fn direct_execution_lane_reuses_online_protocol_without_admin_or_offline() {
        for action in ["inventory","submit","history","control"] {
            assert!(execution_request(&json!({"schema":"climax.packaged-online-request/1","action":action,"request":{},"evidence":null})).is_ok());
        }
        for schema in ["climax.packaged-offline-request/1","climax.packaged-host-admin/1"] {
            assert!(execution_request(&json!({"schema":schema,"action":"submit","request":{},"evidence":null})).is_err());
        }
        for action in ["update","quarantine","capabilities"] {
            assert!(execution_request(&json!({"schema":"climax.packaged-online-request/1","action":action,"request":{},"evidence":null})).is_err());
        }
    }
    #[test]
    fn operator_lane_adds_only_readonly_original_retry_lookup() {
        let lookup=json!({"schema":"climax.packaged-retry-lookup/1","retry":{},"request_hex":"00"});
        assert!(operator_request(&lookup).is_ok());
        assert!(execution_request(&lookup).is_err());
        let mut injected=lookup.clone();injected["uid"]=json!(0);
        assert!(operator_request(&injected).is_err());
        for action in ["inventory","submit","history","control"] {
            assert!(operator_request(&json!({"schema":"climax.packaged-online-request/1","action":action,"request":{},"evidence":null})).is_ok());
        }
        for action in ["retry","prepare","start","host-admin"] {
            assert!(operator_request(&json!({"schema":"climax.packaged-online-request/1","action":action,"request":{},"evidence":null})).is_err());
        }
        assert!(operator_request(&json!({"schema":"climax.packaged-offline-request/1","action":"submit","request":{},"evidence":null})).is_err());
    }
    #[tokio::test]
    async fn pending_observation_rechecks_custody_and_names_only_the_original() {
        use std::{os::unix::fs::DirBuilderExt, sync::atomic::{AtomicBool, Ordering}};
        let dir=std::env::temp_dir().join(format!("cancel-progress-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path=dir.join("operator.sock");
        let endpoint=OperatorEndpoint::bind(&path,true).unwrap();
        let client=tokio::net::UnixStream::connect(&path).await.unwrap();
        let (server,_)=endpoint.listener.accept().await.unwrap();
        let q=json!({"action":"cancel","owner":{"operation_id":"original"},"request_id":"cancel-test","actor":"private"});
        let sent=AtomicBool::new(false);
        pending_cancel_reply(&endpoint,&server,&q,&sent);
        assert!(sent.load(Ordering::Acquire));
        assert_eq!(ipc::decode(&ipc::read_frame(&client).await.unwrap()).unwrap(),json!({
            "error":"cancel_commit_pending","result":null,
            "pending":{"owner":q["owner"],"request_id":"cancel-test"}
        }));
        fs::rename(&path,dir.join("moved")).unwrap();
        sent.store(false,Ordering::Release);
        pending_cancel_reply(&endpoint,&server,&q,&sent);
        assert!(!sent.load(Ordering::Acquire));
        drop(endpoint);
        // The custody record deliberately survives a displaced socket.
        // This process created and exclusively owns this private test root.
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn operator_peer_identity_and_fixed_endpoint_configuration_fail_closed() {
        assert!(operator_identity(1000,1000,1000).is_ok());
        for (uid,euid,peer) in [(0,0,0),(1000,0,1000),(1000,1001,1001),(1000,1000,1001)] {
            assert!(operator_identity(uid,euid,peer).is_err());
        }
        let root=Path::new("/private/host/run/broker.sock");
        let config=json!({"schema":"climax.operator-execution-endpoint/1","socket":"/private/host/run/operator.sock","uid":1000});
        assert_eq!(operator_endpoint_path(&config,root,1000).unwrap(),Path::new("/private/host/run/operator.sock"));
        for changed in [json!({"uid":0}),json!({"uid":1001}),json!({"schema":"other"}),
            json!({"socket":"/private/other.sock"}),json!({"socket":"../run/operator.sock"}),json!({"peers":[1001]})] {
            let mut bad=config.clone();for (key,value) in changed.as_object().unwrap(){bad[key]=value.clone();}
            assert!(operator_endpoint_path(&bad,root,1000).is_err());
        }
    }
    #[test]
    fn disabled_operator_lane_blocks_submit_but_preserves_original_controls() {
        let config=json!({"schema":"climax.operator-execution-endpoint/2","socket":"/private/host/run/operator.sock","uid":1000,"submit_enabled":false});
        assert!(!operator_submit_enabled(&config).unwrap());
        assert!(operator_endpoint_path(&config,Path::new("/private/host/run/broker.sock"),1000).is_ok());
        for action in ["inventory","history","control"] {
            let q=json!({"schema":"climax.packaged-online-request/1","action":action,"request":{},"evidence":null});
            assert!(operator_request_enabled(&q,false).is_ok());
        }
        let submit=json!({"schema":"climax.packaged-online-request/1","action":"submit","request":{},"evidence":null});
        assert_eq!(operator_request_enabled(&submit,false).unwrap_err(),"local_execution_disabled");
        assert!(operator_request_enabled(&submit,true).is_ok());
        assert!(execution_request(&submit).is_ok(),"provider lane unaffected by local setting");
        let lookup=json!({"schema":"climax.packaged-retry-lookup/1","retry":{},"request_hex":"00"});
        assert!(operator_request_enabled(&lookup,false).is_ok());
        let binding=json!({"schema":"climax.packaged-host-binding/1","target":{},"workspace":null});
        assert!(operator_request_enabled(&binding,false).is_ok());
        for bad in [Value::Null,json!("false"),json!(0)] {
            let mut changed=config.clone();changed["submit_enabled"]=bad;
            assert!(operator_submit_enabled(&changed).is_err());
        }
        let mut legacy=config.clone();legacy["schema"]=json!("climax.operator-execution-endpoint/1");
        assert!(operator_submit_enabled(&legacy).is_err(),"v1 cannot silently discard a disabled gate");
        legacy.as_object_mut().unwrap().remove("submit_enabled");
        assert!(operator_submit_enabled(&legacy).unwrap());
    }
    pub(super) struct LookupSnapshot(DomainState);
    impl DomainStore for LookupSnapshot {
        fn snapshot(&self)->climax_contracts::Result<DomainState>{Ok(self.0.clone())}
        fn transaction<T>(&mut self,_revision:u64,_change:impl FnOnce(&mut DomainState)->climax_contracts::Result<T>)->climax_contracts::Result<T>{
            panic!("read-only recovery oracle/history must never enter a native transaction")
        }
    }
    fn lookup_fixture(claim:bool,fence:bool)->(Broker<LookupSnapshot>,Value) {
        let corpus:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let f=&corpus["fixtures"];
        let mut state=crate::store::MemoryStore::new(Record::from_value(f["plan"]["components"]["broker"].clone(),"component").unwrap(),vec![],fence).unwrap().snapshot().unwrap();
        if claim {
            let record=climax_contracts::wire::record(f["retry-claim"].clone(),"retry-claim").unwrap();
            state.claims.insert(f["retry-claim"]["slot_digest"].as_str().unwrap().into(),record);
        }
        let request=json!({"schema":"climax.packaged-retry-lookup/1","retry":f["retry_identity"],
            "request_hex":climax_contracts::canonical::hex(&canonical(&f["public-request"]).unwrap())});
        (Broker::new(LookupSnapshot(state)),request)
    }
    #[test]
    fn operator_retry_lookup_finds_original_or_vacancy_without_mutating_store() {
        for claim in [false,true] {
            let (broker,request)=lookup_fixture(claim,true);let before=broker.store().snapshot().unwrap();
            for _ in 0..2 {
                let result=retry_lookup(&broker,&request).unwrap();
                assert_eq!(result["result"],if claim{"existing"}else{"vacant"});
                assert_eq!(result["runnable"],false);
                if claim {assert_eq!(result["owner"]["operation_id"],"operation-a");assert_eq!(result["disposition"],"reference_original_owner");}
                else {assert_eq!(result["required_reservations"].as_array().unwrap().len(),1);}
                assert_eq!(before,broker.store().snapshot().unwrap());
            }
        }
    }
    #[test]
    fn operator_retry_reference_binds_scoped_request_hash_and_never_admits() {
        let (broker,request)=lookup_fixture(true,true);
        let before=broker.store().snapshot().unwrap();
        let raw=unhex(text(&request["request_hex"]).unwrap()).unwrap();
        let reference=json!({"schema":"climax.packaged-retry-reference/1",
            "retry":request["retry"],"request_sha256":raw_digest(&raw)});
        assert!(operator_request_enabled(&reference,false).is_ok());
        assert_eq!(retry_reference(&broker,&reference).unwrap(),retry_lookup(&broker,&request).unwrap());
        let mut wrong=reference.clone();wrong["request_sha256"]=json!("0".repeat(64));
        assert_eq!(retry_reference(&broker,&wrong).unwrap_err(),"retry_conflict");
        assert_eq!(broker.store().snapshot().unwrap(),before);
        let (empty,_)=lookup_fixture(false,true);
        assert_eq!(retry_reference(&empty,&reference).unwrap_err(),"history_unavailable");
    }
    #[test]
    fn retired_retry_is_read_only_and_ambiguous_owners_are_never_selected() {
        let (empty, request) = lookup_fixture(false, true);
        let mut state = empty.store().snapshot().unwrap();
        let slot = climax_contracts::migration::slot(&request["retry"]).unwrap();
        let digest = raw_digest(&unhex(text(&request["request_hex"]).unwrap()).unwrap());
        let reference = json!({"schema":"climax.packaged-retry-reference/1",
            "retry":request["retry"],"request_sha256":digest});
        let owner = json!({"operation_id":"original"});
        let diagnostic = json!({"retry_slot":slot,"request_digest":digest,"owner":owner});
        state.diagnostics.insert("original".into(), diagnostic.clone());
        let broker = Broker::new(LookupSnapshot(state.clone()));
        let answer = retry_lookup(&broker, &request).unwrap();
        assert_eq!(answer, json!({"result":"existing","owner":owner,
            "disposition":"reference_original_owner","runnable":false}));
        assert_eq!(retry_reference(&broker, &reference).unwrap(), answer);
        let mut wrong = reference.clone();
        wrong["request_sha256"] = json!("0".repeat(64));
        assert_eq!(retry_reference(&broker, &wrong).unwrap_err(), "retry_conflict");
        assert_eq!(broker.store().snapshot().unwrap(), state);

        let mut other = diagnostic;
        other["owner"]["operation_id"] = json!("other");
        state.diagnostics.insert("other".into(), other);
        let ambiguous = Broker::new(LookupSnapshot(state));
        assert_eq!(retry_lookup(&ambiguous, &request).unwrap_err(), "retry_unverifiable");
        assert_eq!(retry_reference(&ambiguous, &reference).unwrap_err(), "retry_unverifiable");
    }
    #[test]
    fn operator_retry_lookup_denies_changed_bytes_principal_contract_and_incomplete_fence() {
        for claim in [false,true] {
            let (broker,request)=lookup_fixture(claim,true);let before=broker.store().snapshot().unwrap();
            let mut wrong=request.clone();wrong["retry"]["principal"]["principal_id"]=json!("cccccccccccccccccccccccccccccccc");
            assert!(retry_lookup(&broker,&wrong).is_err());
            let mut wrong=request.clone();wrong["retry"]["request_contract"]=json!("climax.public-request/1");
            assert!(retry_lookup(&broker,&wrong).is_err());
            let mut noncanonical=unhex(text(&request["request_hex"]).unwrap()).unwrap();noncanonical.push(b' ');
            let mut wrong=request.clone();wrong["request_hex"]=json!(climax_contracts::canonical::hex(&noncanonical));
            assert_eq!(retry_lookup(&broker,&wrong).unwrap_err(),"canonical_mismatch");
            let mut wrong=request.clone();wrong["request_hex"]=json!("00");assert!(retry_lookup(&broker,&wrong).is_err());
            assert_eq!(before,broker.store().snapshot().unwrap());
        }
        let (broker,request)=lookup_fixture(true,true);
        let mut original=ipc::decode(&unhex(text(&request["request_hex"]).unwrap()).unwrap()).unwrap();
        original["invocation"]["commands"][0]["argv"][1]=json!("changed");
        let mut wrong=request.clone();wrong["request_hex"]=json!(climax_contracts::canonical::hex(&canonical(&original).unwrap()));
        assert_eq!(retry_lookup(&broker,&wrong).unwrap_err(),"retry_conflict");
        let (broker,request)=lookup_fixture(false,false);
        assert_eq!(retry_lookup(&broker,&request).unwrap_err(),"retry_unverifiable");
    }
    #[test]
    fn operator_retry_lookup_preserves_foreign_original_owner_without_routing_or_starting() {
        let (mut broker,request)=lookup_fixture(true,true);
        let state=&mut broker.store_mut().0;
        let (slot,record)=state.claims.iter().next().unwrap();let slot=slot.clone();let mut value=record.value().clone();
        value["kind"]=json!("foreign_tombstone");value["owner"]["store_uuid"]=json!("original-store");
        let old:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        value["source"]=old["fixtures"]["retry-claim"]["source"].clone();
        value["source"]["store_uuid"]=json!("original-store");
        state.claims.insert(slot,climax_contracts::wire::record(value,"retry-claim").unwrap());
        let before=broker.store().snapshot().unwrap();let result=retry_lookup(&broker,&request).unwrap();
        assert_eq!(result["result"],"existing");assert_eq!(result["runnable"],false);
        assert_eq!(result["disposition"],"route_foreign_owner");assert_eq!(result["owner"]["store_uuid"],"original-store");
        assert_eq!(before,broker.store().snapshot().unwrap());
    }
    #[test]
    fn native_inspection_is_not_admitted_on_operator_or_inventory_only_lanes() {
        let corpus:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        for action in ["status","collect"] {
            let mut q=json!({"schema":"climax.packaged-native-inspection/1","request":corpus["fixtures"]["ingress-control"],"evidence":corpus["fixtures"]["signed-evidence"]});
            q["request"]["action"]=json!(action);
            assert!(operator_request(&q).is_err());assert!(read_request(&q).is_err());
        }
    }
    pub(super) fn history_fixture()->(Broker<LookupSnapshot>,Value) {
        let (mut broker,_)=lookup_fixture(true,true);
        let corpus:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let mut f=corpus["fixtures"].clone();
        // Like the existing local recovery fixture, the tiny synthetic timestamp
        // requires zero skew; production time validation remains unchanged.
        f["plan"]["authority"]["max_clock_skew_ms"]=json!(0);
        f["t0"]["plan_digest"]=json!(climax_contracts::wire::digest("plan",&f["plan"]).unwrap());
        let plan=ResolvedPlan::restore_online(
            climax_contracts::wire::record(f["plan"].clone(),"plan").unwrap(),
            climax_contracts::wire::record(f["public-request"].clone(),"public-request").unwrap(),
            n::Record::from_value(f["signed-evidence"].clone(),"signed-evidence").unwrap()).unwrap();
        let owner=plan.value()["owner"].clone();
        broker.store_mut().0.operations.insert(text(&owner["operation_id"]).unwrap().into(),crate::store::Operation{
            plan,t0:climax_contracts::wire::record(f["t0"].clone(),"t0").unwrap(),attempts:vec![],
            prestart:None,settlement:None,cancel_requested:false,retry_actor:None});
        (broker,json!({"schema":"climax.packaged-online-request/1","action":"history","request":owner,"evidence":null}))
    }
    #[test]
    fn recovery_history_signs_exact_original_owner_without_mutating_reserving_or_starting() {
        let (broker,q)=history_fixture();let before=broker.store().snapshot().unwrap();
        let key=SigningKey::ephemeral().unwrap();let clock=az::Time{now_ms:1000,skew_ms:0};
        for _ in 0..2 {
            let result:climax_host_channel::Signed=serde_json::from_value(operation_history(&broker,&q,&key,clock).unwrap()).unwrap();
            let context:Value=result.verify(climax_host_channel::online::HISTORY_DOMAIN,&key.public_key()).unwrap();
            let op=before.operation(&q["request"]).unwrap();
            assert_eq!(context["schema"],"climax.operation-context/1");assert_eq!(context["owner"],q["request"]);
            assert_eq!(context["initiator"],op.plan().value()["identity"]["principal"]);
            assert_eq!(context["plan_digest"],op.plan().digest());
            assert_eq!(context["expires_ms"],31000);
            assert!(["invocation","commands","output","authorization","entitlement"].iter().all(|field|context.get(field).is_none()));
            assert_eq!(before,broker.store().snapshot().unwrap());
            assert_eq!(before.operations().len(),1);assert!(op.attempts().is_empty());
        }
    }
    #[test]
    fn recovery_history_rejects_foreign_owner_malformed_schema_and_caller_evidence_without_writes() {
        let (broker,q)=history_fixture();let before=broker.store().snapshot().unwrap();
        let key=SigningKey::ephemeral().unwrap();let clock=az::Time{now_ms:1000,skew_ms:0};
        // A missing ID in the selected store could have expired. It is neither
        // a foreign store nor evidence of a vacant slot or permission to replay.
        let mut absent=q.clone();
        absent["request"]["operation_id"]=json!("missing");
        assert_eq!(operation_history(&broker,&absent,&key,clock).unwrap_err(),"history_unavailable");
        for field in ["broker_ref","broker_generation","store_uuid","store_generation"] {
            let mut bad=q.clone();bad["request"][field]=json!(if field.ends_with("generation"){ "2" }else{ "foreign" });
            assert_eq!(operation_history(&broker,&bad,&key,clock).unwrap_err(),"foreign_owner");
        }
        for change in [json!({"schema":"climax.packaged-offline-request/1"}),json!({"action":"submit"}),
            json!({"evidence":{}}),json!({"actor":{"principal_id":"foreign"}})] {
            let mut bad=q.clone();for (name,value) in change.as_object().unwrap(){bad[name]=value.clone();}
            assert!(operation_history(&broker,&bad,&key,clock).is_err());
        }
        let mut bad=q.clone();bad["request"]["principal"]=json!({"principal_id":"foreign"});
        assert!(operation_history(&broker,&bad,&key,clock).is_err());
        assert_eq!(before,broker.store().snapshot().unwrap());
    }
    pub(super) fn readiness_fixture(revision:u64)->(Value,Value,climax_host_channel::online::Publication) {
        let vector:Value=serde_json::from_str(include_str!("../../../packages/workspace/tests/direct-production-native-vector.json")).unwrap();
        let key=SigningKey::ephemeral().unwrap();let public=key.public_key();
        let mut policy=vector["policy"].clone();policy["installation"]["signing_key"]=json!(public);
        policy["installation"]["control_revision"]=json!(revision);
        let policy=az::Policy::new(policy).unwrap();let identity=policy.identity();
        let target=vector["request"]["target"].clone();let ceiling="a".repeat(64);
        let trust=json!({"authority_id":identity["authority_id"],"authority_generation":identity["authority_generation"],
            "public_key_hex":climax_contracts::canonical::hex(&public),"target":target,"enrollment_ceiling_digest":ceiling});
        let update=json!({"schema":"climax.control-policy-update/1","authority_id":identity["authority_id"],"authority_generation":1,"control_revision":revision,
            "semantics":"climax.authorization/1","policy_digest":identity["policy_digest"],"host":target,"observed_ceiling_digest":ceiling,
            "mode":"online","offline_window_ms":1000,"maintenance":false,"affected":[]});
        let signed=key.sign("climax.control-policy-update/1",&update).unwrap();
        let native=json!({"revision":revision,"quarantine":false,"trust":trust,"selected":{"signed":signed,"update":update,"policy":policy.value()}});
        let acknowledgement=climax_host_channel::online::Publication{schema:"climax.online-policy-publication/1".into(),
            channel_binding:"test-only".into(),update:signed,policy:Some(policy.value().clone())};
        (json!({"schema":READINESS_REQUEST,"token":"b".repeat(64)}),native,acknowledgement)
    }
    pub(super) fn readiness_snapshot(policy: &Value) -> DomainState {
        let corpus: Value = serde_json::from_str(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
        let owner = Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(), "component").unwrap();
        let mut snapshot = crate::store::MemoryStore::new(owner, vec![], true).unwrap().snapshot().unwrap();
        snapshot.native_policy = Some(policy.clone());
        snapshot
    }
    fn policy_readiness(q: &Value, binding: &Value, policy: Option<&Value>,
        acknowledged: Option<&climax_host_channel::online::Publication>, observation_current: bool,
        admission: Result<()>) -> Result<Value>
    {
        SelectedPolicy::new(&readiness_snapshot(policy.ok_or("unready")?), acknowledged)?
            .observation(q, binding, observation_current, admission)
    }
    #[test]
    fn readiness_grant_after_startup_requires_exact_echoed_revision_and_converges_without_restart() {
        let (q,policy,ack)=readiness_fixture(1);let binding=json!({"release":"c".repeat(64),"activation_digest":"d".repeat(64)});
        assert_eq!(policy_readiness(&q,&binding,Some(&policy),Some(&ack),true,Ok(())).unwrap()["policy_ready"],true);
        let (q2,policy2,ack2)=readiness_fixture(2);
        let before=policy.clone();let next=policy2.clone();
        let pending=policy_readiness(&q2,&binding,Some(&policy),Some(&ack),true,Ok(())).unwrap();
        // The observer reports the actual acknowledged revision. Setup reads
        // the real authority's newer revision and must compare it separately.
        assert_eq!(pending["policy_ready"],true);assert_eq!(pending["control_revision"],1);
        assert_ne!(pending["control_revision"],2);
        let lost_echo=policy_readiness(&q2,&binding,Some(&policy2),Some(&ack),false,Ok(())).unwrap();
        assert_eq!(lost_echo["policy_ready"],false);assert_eq!(lost_echo["reason"],"policy_acknowledgement_pending");
        let ready=policy_readiness(&q2,&binding,Some(&policy2),Some(&ack2),true,Ok(())).unwrap();
        assert_eq!(ready["policy_ready"],true);assert_eq!(ready["control_revision"],2);assert_eq!(ready["reason"],Value::Null);
        assert_eq!(ready["release_sha256"],binding["release"]);assert_eq!(ready["activation_digest"],binding["activation_digest"]);
        assert_eq!(before,policy);assert_eq!(next,policy2);
    }
    #[test]
    fn readiness_readonly_failure_is_not_process_failure_or_permission_to_refresh() {
        let (q,policy,ack)=readiness_fixture(1);let binding=json!({"release":"c".repeat(64),"activation_digest":"d".repeat(64)});
        for failure in ["runtime_host_refresh_required","update_admission_fenced","activation_capability"] {
            let result=policy_readiness(&q,&binding,Some(&policy),Some(&ack),true,Err(failure.into())).unwrap();
            assert_eq!(result["policy_ready"],false);assert_eq!(result["reason"],failure);
        }
        let stale=policy_readiness(&q,&binding,Some(&policy),Some(&ack),false,Ok(())).unwrap();
        assert_eq!(stale["policy_ready"],false);assert_eq!(stale["reason"],"policy_observation_stale");
        let no_echo=policy_readiness(&q,&binding,Some(&policy),None,true,Ok(())).unwrap();
        assert_eq!(no_echo["policy_ready"],false);assert_eq!(no_echo["control_revision"],Value::Null);
        let mut quarantine=policy.clone();quarantine["quarantine"]=json!(true);
        assert_eq!(policy_readiness(&q,&binding,Some(&quarantine),Some(&ack),true,Ok(())).unwrap()["policy_ready"],false);
        let mut tampered=policy.clone();tampered["selected"]["signed"]["signature"]=json!("00".repeat(64));
        assert_eq!(policy_readiness(&q,&binding,Some(&tampered),Some(&ack),true,Ok(())).unwrap()["policy_ready"],false);
        let mut bad=q.clone();bad["refresh"]=json!(true);assert!(policy_readiness(&bad,&binding,Some(&policy),Some(&ack),true,Ok(())).is_err());
        let mut bad=q.clone();bad["token"]=json!("short");assert!(policy_readiness(&bad,&binding,Some(&policy),Some(&ack),true,Ok(())).is_err());
    }
    #[test]
    fn authority_server_name_configuration_fails_closed_before_transport() {
        assert_eq!(
            configured_authority_server_name(&json!({})).unwrap_err(),
            "native_server_name_migration_required"
        );
        for value in [
            "https://authority.example",
            "authority.example/path",
            "authority.example:443",
            "user@authority.example",
            "authority.example\r\nHost:evil",
        ] {
            assert_eq!(
                configured_authority_server_name(&json!({"authority_server_name":value}))
                    .unwrap_err(),
                "authority_server_name"
            );
        }
        let name = configured_authority_server_name(
            &json!({"authority_server_name":"climax-fixture"}),
        )
        .unwrap();
        assert_eq!(name.as_str(), "climax-fixture");
    }
    fn fixture() -> (Value, Value, Value) {
        let e = json!({"hostname":"installed-host","identity":{"host_ref":"host-a","host_generation":"2","broker":{"ref":"broker-a","generation":"3"}}});
        let p = json!({"quarantine":false,"selected":{"policy":{}},"trust":{"authority_id":"abababababababababababababababab","authority_generation":"1",
            "target":{"host_ref":"host-a","host_generation":"2","broker_ref":"broker-a","broker_generation":"3"}},
            "profiles":[{"identity":{"workspace":{"ref":"workspace-a","generation":"4"}}}]});
        let q = json!({"schema":"climax.packaged-host-binding/1","target":{"host_ref":"host-a","host_generation":"2"},"workspace":{"ref":"workspace-a","generation":"4"}});
        (e,p,q)
    }
    fn signed_read_fixture() -> (Broker<crate::store::MemoryStore>,Value,Value) {
        let vector:Value=serde_json::from_str(include_str!("../../../packages/workspace/tests/direct-production-native-vector.json")).unwrap();
        let key=SigningKey::ephemeral().unwrap();let public=key.public_key();let key_ref=raw_digest(&public);
        let mut policy=vector["policy"].clone();policy["installation"]["signing_key"]=json!(public);
        let policy=az::Policy::new(policy).unwrap();let identity=policy.identity().clone();
        let target=vector["request"]["target"].clone();let profiles=vector["profiles"].clone();
        let mut owner:Value=serde_json::from_str::<Value>(include_str!("../../../tests/conformance/climax/v1/corpus.json")).unwrap()["fixtures"]["plan"]["components"]["broker"].clone();
        owner["ref"]=target["broker_ref"].clone();owner["generation"]=target["broker_generation"].clone();
        let mut broker=Broker::new(crate::store::MemoryStore::new(Record::from_value(owner,"component").unwrap(),vec![],true).unwrap());
        let (stream,_other)=UnixStream::pair().unwrap();let peer=LocalAdminPeer::from_stream(&stream).unwrap();
        broker.bootstrap_host(0,&peer,profiles.clone(),&RecoverySecret::from_bytes([77;32])).unwrap();
        let ceiling=raw_digest(&canonical(&profiles).unwrap());
        let trust=json!({"authority_id":identity["authority_id"],"authority_generation":identity["authority_generation"],"key_ref":key_ref,
            "public_key_hex":climax_contracts::canonical::hex(&public),"channel_fingerprint":"11".repeat(32),"target":target,"enrollment_ceiling_digest":ceiling});
        broker.local_host_change(broker.store().snapshot().unwrap().revision(),1,&peer,1,LocalChange::Trust(trust)).unwrap();
        let update=json!({"schema":"climax.control-policy-update/1","authority_id":identity["authority_id"],"authority_generation":1,"control_revision":1,
            "semantics":"climax.authorization/1","policy_digest":identity["policy_digest"],"host":target,"observed_ceiling_digest":ceiling,
            "mode":"online","offline_window_ms":1000,"maintenance":false,"affected":[]});
        let signed=key.sign("climax.control-policy-update/1",&update).unwrap();
        broker.store_mut().transaction(2,|state|{let p=state.native_policy.as_mut().unwrap();p["selected"]=json!({"signed":signed,"update":update,"policy":policy.value()});p["quarantine"]=json!(false);crate::host_admin::bump(p)}).unwrap();
        let envelope:climax_host_channel::Signed=serde_json::from_value(vector["evidence"].clone()).unwrap();
        let mut authorization:Value=serde_json::from_slice(&envelope.payload).unwrap();authorization["key_ref"]=json!(key_ref);authorization["policy"]=identity;
        let evidence=key.sign(climax_host_channel::online::ACTION_DOMAIN,&authorization).unwrap();
        let q=json!({"schema":"climax.packaged-online-request/1","action":"inventory","request":vector["request"],"evidence":evidence});
        let enrollment=json!({"hostname":"installed-host","identity":profiles[0]["identity"]});
        (broker,enrollment,q)
    }
    #[test]
    fn recent_inventory_reuses_only_the_exact_applied_online_policy() {
        let (broker, _enrollment, q) = signed_read_fixture();
        let state = broker.store().snapshot().unwrap();
        let p = &state.native_policy().unwrap()["selected"];
        let ack = climax_host_channel::online::Publication {schema:"climax.host-policy-publication/1".into(),
            channel_binding:"fixture".into(), update:serde_json::from_value(p["signed"].clone()).unwrap(),
            policy:Some(p["policy"].clone())};
        let mut view = SelectedPolicy::new(&state, Some(&ack)).unwrap();
        let clock = az::Time {now_ms:10000, skew_ms:0};
        let check = |v: &SelectedPolicy, req: &Value, ack: Option<&climax_host_channel::online::Publication>, age| recent_signed_inventory(&broker, req, v, ack, age, clock).unwrap();
        let fresh = Some(Duration::ZERO);
        assert!(check(&view, &q, Some(&ack), fresh));
        assert!(!check(&view, &q, Some(&ack), Some(POLICY_DELIVERY_INTERVAL)));
        assert!(!check(&view, &q, None, fresh));
        let mut changed = ack.clone();
        changed.policy = None;
        assert!(!check(&view, &q, Some(&changed), fresh));
        let mut foreign = q.clone(); foreign["request"]["target"]["host_generation"] = json!("99");
        assert!(!check(&view, &foreign, Some(&ack), fresh));
        foreign = q.clone(); foreign["evidence"]["signature"] = json!("00".repeat(64));
        assert!(!check(&view, &foreign, Some(&ack), fresh));
        foreign["action"] = json!("submit");
        assert!(!check(&view, &foreign, Some(&ack), fresh));
        view.begin_application();
        assert!(!check(&view, &q, Some(&ack), fresh));
    }
    #[test]
    fn direct_read_signed_inventory_uses_existing_native_evaluator() {
        let (mut broker,enrollment,q)=signed_read_fixture();
        let clock=az::Time{now_ms:10000,skew_ms:0};
        let result=direct_read_request(&mut broker,&enrollment,&q,clock).unwrap();
        assert_eq!(result["target"],q["request"]["target"]);assert_eq!(result["mode"],"online");
        let mut bad=q.clone();bad["request"]["target"]["host_generation"]=json!("99");assert!(direct_read_request(&mut broker,&enrollment,&bad,clock).is_err());
        let mut bad=q.clone();bad["evidence"]["signature"]=json!("00".repeat(64));assert!(direct_read_request(&mut broker,&enrollment,&bad,clock).is_err());
        assert!(direct_read_request(&mut broker,&enrollment,&q,az::Time{now_ms:1000000,skew_ms:0}).is_err());
    }
    /// Disposable native read-lane transport server. Run explicitly in the
    /// qualification guest as UID1001; no installed native state is changed.
    #[test]
    #[ignore = "requires disposable Linux guest with separate UIDs and protected shared socket parent"]
    fn direct_read_transport_server() {
        use std::io::Write;
        let socket=std::env::var("CLIMAX_DIRECT_READ_SOCKET").expect("socket path");
        let gid:u32=std::env::var("CLIMAX_DIRECT_READ_GID").expect("shared gid").parse().unwrap();
        let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let lifecycle=std::path::PathBuf::from(format!("{socket}.lifecycle"));
            let live=ipc::read_endpoint::ReadEndpoint::bind(&lifecycle,65534,gid).unwrap();
            let began=std::time::Instant::now();assert!(ipc::read_endpoint::ReadEndpoint::bind(&lifecycle,65534,gid).is_err());assert!(began.elapsed()<std::time::Duration::from_secs(1));
            drop(live);assert!(!lifecycle.exists());
            let stale=UnixListener::bind(&lifecycle).unwrap();
            rustix::fs::chown(&lifecycle,None,Some(rustix::process::Gid::from_raw(gid))).unwrap();
            fs::set_permissions(&lifecycle,fs::Permissions::from_mode(0o600)).unwrap();drop(stale);
            assert!(ipc::read_endpoint::ReadEndpoint::bind(&lifecycle,65534,gid).is_err());assert!(lifecycle.exists());
            fs::set_permissions(&lifecycle,fs::Permissions::from_mode(0o660)).unwrap();
            let recovered=ipc::read_endpoint::ReadEndpoint::bind(&lifecycle,65534,gid).unwrap();drop(recovered);assert!(!lifecycle.exists());
            let old=ipc::read_endpoint::ReadEndpoint::bind(&lifecycle,65534,gid).unwrap();fs::remove_file(&lifecycle).unwrap();
            let replacement=UnixListener::bind(&lifecycle).unwrap();rustix::fs::chown(&lifecycle,None,Some(rustix::process::Gid::from_raw(gid))).unwrap();fs::set_permissions(&lifecycle,fs::Permissions::from_mode(0o660)).unwrap();
            drop(old);assert!(lifecycle.exists());drop(replacement);fs::remove_file(&lifecycle).unwrap();
            println!("DIRECT_READ_LIFECYCLE_PASS");
            let endpoint=ipc::read_endpoint::ReadEndpoint::bind(Path::new(&socket),65534,gid).unwrap();
            let (mut broker,e,q)=signed_read_fixture();
            let vector_path=std::env::var("CLIMAX_DIRECT_READ_VECTOR").expect("public vector path");
            fs::write(&vector_path,canonical(&q).unwrap()).unwrap();fs::set_permissions(&vector_path,fs::Permissions::from_mode(0o640)).unwrap();
            println!("DIRECT_READ_READY");std::io::stdout().flush().unwrap();
            for _ in 0..12 {
                let (stream,_)=tokio::time::timeout(std::time::Duration::from_secs(20),endpoint.listener.accept()).await.unwrap().unwrap();
                if endpoint.verify(&stream).is_err(){continue;}
                let raw=match ipc::read_frame(&stream).await {Ok(raw)=>raw,Err(_)=>continue};
                let answer:Result<Value>=(||{
                    let q=ipc::decode(&raw)?;
                    direct_read_request(&mut broker,&e,&q,az::Time{now_ms:10000,skew_ms:0})
                })();
                let reply=match answer {Ok(result)=>json!({"result":result,"error":null}),Err(error)=>json!({"result":null,"error":error})};
                endpoint.verify(&stream).unwrap();let _=ipc::write_frame(&stream,&canonical(&reply).unwrap()).await;
            }
        });
    }
    #[test]
    fn direct_read_lane_rejects_every_noninventory_operation_before_dispatch() {
        for schema in ["climax.packaged-online-request/1","climax.packaged-offline-request/1","climax.packaged-host-admin/1"] {
            for action in ["submit","control","capabilities","history","update","quarantine"] {
                assert!(read_request(&json!({"schema":schema,"action":action,"request":{"action":"inventory.read"},"evidence":null})).is_err());
            }
        }
        assert!(read_request(&json!({"schema":"climax.packaged-online-request/1","action":"inventory","request":{"action":"execution.submit"},"evidence":null})).is_err());
        assert!(read_request(&json!({"schema":"climax.packaged-online-request/1","action":"inventory","request":{"action":"inventory.read"},"evidence":null})).is_ok());
    }
    #[test]
    fn public_selected_binding_is_exact_and_repeatable() {
        let (e,p,q)=fixture();let first=host_binding(&e,&p,&q).unwrap();
        assert_eq!(first,host_binding(&e,&p,&q).unwrap());
        assert_eq!(first["target"],p["trust"]["target"]);
        assert_eq!(first.as_object().unwrap().len(),5);
        assert!(first.get("profiles").is_none());assert!(first.get("trust").is_none());
    }
    #[test]
    fn missing_stale_quarantined_or_unrelated_binding_is_denied() {
        let (e,p,q)=fixture();
        for field in ["trust","selected"] {let mut bad=p.clone();bad[field]=Value::Null;assert!(host_binding(&e,&bad,&q).is_err());}
        let mut bad=p.clone();bad["quarantine"]=json!(true);assert!(host_binding(&e,&bad,&q).is_err());
        for field in ["host_ref","host_generation"] {let mut bad=q.clone();bad["target"][field]=json!("wrong");assert!(host_binding(&e,&p,&bad).is_err());}
        let mut bad=q.clone();bad["workspace"]["ref"]=json!("another");assert!(host_binding(&e,&p,&bad).is_err());
        let mut changed=e.clone();changed["identity"]["broker"]["generation"]=json!("4");assert!(host_binding(&changed,&p,&q).is_err());
        let mut bad=q.clone();bad["handle"]=json!("secret");assert!(host_binding(&e,&p,&bad).is_err());
    }
}
/// Offline, explicit HostLocalAdmin entrance. The original writer lease is held
/// throughout; the authenticated OS identity is never taken from stdin JSON.
pub(super) async fn admin(first: bool) -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(&input.read().await?)?;
    let mut fields=vec!["enrollment", "state", "image", "compatibility"];
    if cfg.get("administrative").is_some(){fields.push("administrative");}
    disk::writer_config_keys(&cfg, &fields)?;
    disk::image(&std::env::current_exe().map_err(err)?, &cfg["image"])?;
    disk::compiled_compatibility(&cfg["compatibility"])?;
    let e = enrollment(Path::new(text(&cfg["enrollment"])?))?;
    let owner = Record::from_value(e["components"]["broker"].clone(), "component")?;
    let state = Path::new(text(&cfg["state"])?);
    if first { need(["climax.packaged-native-host/1", "climax.packaged-native-host/2"].contains(&e["schema"].as_str().unwrap_or("")), "native_context_required")?; }
    let initialization = if first {
        Some(disk::InitializationAdmission::open(disk::activation_path(&cfg)?.ok_or("activation_required")?,
            "broker", owner.value(), &state.join("broker"), &state.join("broker-floor.json"), None)?)
    } else { None };
    let runtime = if first { None } else {
        Some(disk::RuntimePin::open_with_activation(state, "broker", owner.value(), false, disk::activation_path(&cfg)?)?)
    };
    let administrative = if let Some(runtime)=&runtime {
        crate::admin_transport::Deployment::configured_for_registration(cfg.get("administrative"), &e, runtime.value())?
    } else {need(cfg.get("administrative").is_none(),"admin_initialization_not_supported")?;None};
    let durable = if let Some(admission) = &initialization {
        admission.require_compatibility(&cfg["compatibility"])?;
        Durable::create_or_resume(admission, &owner)?
    } else {
        let runtime = runtime.as_ref().ok_or("runtime_binding")?;
        runtime.require_compatibility(&cfg["compatibility"])?;
        runtime.check_floor(&disk::load(&state.join("broker-floor.json"))?)?;
        Durable::open_capacity_checked(state, &owner, false, || runtime.check())?
    };
    let mut b = Broker::new(durable);
    let (stream, _other) = UnixStream::pair().map_err(err)?;
    let peer = LocalAdminPeer::from_stream(&stream)?;
    output.write(&inventory(&b)?).await?;
    while let Ok(raw) = input.read().await {
        if let Some(admission) = &initialization { admission.check()?; }
        if let Some(runtime) = &runtime { runtime.check()?; }
        let q = ipc::decode(&raw)?;
        let answer: Result<Value> = async {
            if initialization.is_some() { need(q["action"] == "snapshot", "initialization_snapshot_only")?; }
            if q["action"] != "snapshot" {
                runtime.as_ref().ok_or("runtime_binding")?.require_dispatch("broker.native-policy/1")?;
            }
            match text(&q["action"])? {
                "preview" => {
                    keys(&q, &["action", "candidate", "recovery"])?;
                    let c = &q["candidate"];
                    keys(c, &["schema", "profiles", "trust", "links", "online"])?;
                    need(
                        c["schema"] == "climax.native-cutover-input/1",
                        "unsupported_version",
                    )?;
                    let snapshot = b.store().snapshot()?;
                    let unselected = snapshot.native_policy().is_none_or(|p| p["quarantine"] == true && p["trust"].is_null() && p["selected"].is_null() && p["maximum"] == c["profiles"]);
                    need(unselected, "already_initialized")?;
                    let mut staged = Broker::new(crate::store::MemoryStore::preview(snapshot)?);
                    let secret = RecoverySecret::from_bytes(
                        unhex(text(&q["recovery"])?)?
                            .try_into()
                            .map_err(|_| "authentication")?,
                    );
                    for p in c["profiles"].as_array().ok_or("schema_invalid")? {
                        for k in [
                            "host_ref",
                            "host_generation",
                            "workspace",
                            "run_as",
                            "profile",
                            "broker",
                        ] {
                            need(
                                p["identity"][k] == e["identity"][k],
                                "physical_identity_changed",
                            )?;
                        }
                    }
                    if staged.store().snapshot()?.native_policy().is_none() {
                        staged.bootstrap_host(staged.store().snapshot()?.revision(), &peer, c["profiles"].clone(), &secret)?;
                    }
                    let snap = staged.store().snapshot()?;
                    staged.local_host_change(
                        snap.revision(),
                        uint(&snap.native_policy().unwrap()["revision"])?,
                        &peer,
                        1,
                        LocalChange::Trust(c["trust"].clone()),
                    )?;
                    let (channel, publication, lease, key, now) = publication(&c["online"]).await?;
                    need(lease.is_none(),"online_cutover_required")?;
                    // Validate the real signed/channel-bound image, but DO NOT
                    // acknowledge a preview as durable host application.
                    staged.apply_online_policy(
                        staged.store().snapshot()?.revision(),
                        &publication,
                        channel.peer(),
                        &key,
                        now,
                    )?;
                    for link in c["links"].as_array().ok_or("schema_invalid")? {
                        let snap = staged.store().snapshot()?;
                        staged.local_host_change(
                            snap.revision(),
                            uint(&snap.native_policy().unwrap()["revision"])?,
                            &peer,
                            1,
                            LocalChange::LegacyLink(link.clone()),
                        )?;
                    }
                    drop(channel);
                }
                "bootstrap" => {
                    keys(&q, &["action", "revision", "profiles", "recovery"])?;
                    let secret = RecoverySecret::from_bytes(
                        unhex(text(&q["recovery"])?)?
                            .try_into()
                            .map_err(|_| "authentication")?,
                    );
                    // Every selected local dimension must still name this original
                    // enrolled physical endpoint. Principal/grants are not imported.
                    for p in q["profiles"].as_array().ok_or("schema_invalid")? {
                        for k in [
                            "host_ref",
                            "host_generation",
                            "workspace",
                            "run_as",
                            "profile",
                            "broker",
                        ] {
                            need(
                                p["identity"][k] == e["identity"][k],
                                "physical_identity_changed",
                            )?;
                        }
                    }
                    b.bootstrap_host(uint(&q["revision"])?, &peer, q["profiles"].clone(), &secret)?;
                }
                "change" => {
                    keys(
                        &q,
                        &[
                            "action",
                            "revision",
                            "expected_policy",
                            "admin_generation",
                            "kind",
                            "value",
                        ],
                    )?;
                    let change = match text(&q["kind"])? {
                        "maximum" => {
                            for profile in q["value"].as_array().ok_or("schema_invalid")? {
                                let ordinary=["host_ref", "host_generation", "workspace", "run_as", "profile", "broker"]
                                    .iter().all(|key|profile["identity"][*key] == e["identity"][*key]);
                                if !ordinary {
                                    administrative.as_ref().ok_or("physical_identity_changed")?.admit_profile(profile)?;
                                }
                            }
                            LocalChange::Maximum(q["value"].clone())
                        }
                        "trust" => LocalChange::Trust(q["value"].clone()),
                        "offline_maximum" => LocalChange::OfflineMaximum(uint(&q["value"])?),
                        "legacy_link" => LocalChange::LegacyLink(q["value"].clone()),
                        "quarantine" => {
                            LocalChange::Quarantine(q["value"].as_bool().ok_or("schema_invalid")?)
                        }
                        _ => return Err("unsupported_change".into()),
                    };
                    b.local_host_change(
                        uint(&q["revision"])?,
                        uint(&q["expected_policy"])?,
                        &peer,
                        uint(&q["admin_generation"])?,
                        change,
                    )?;
                }
                "refresh" => {
                    keys(&q, &["action", "online"])?;
                    refresh(&mut b, &q["online"]).await?;
                }
                "snapshot" => keys(&q, &["action"])?,
                _ => return Err("unsupported_action".into()),
            }
            inventory(&b)
        }
        .await;
        output
            .write(&match answer {
                Ok(v) => json!({"result":v,"error":null}),
                Err(e) => json!({"result":null,"error":e}),
            })
            .await?;
    }
    if let Some(admission) = &initialization { admission.check()?; }
    if let Some(runtime) = &runtime { runtime.check()?; }
    b.into_store().inner.checkpoint()?;
    Ok(())
}
struct Resources {
    host: Host,
    now: Cell<az::Time>,
    administrative: Option<crate::admin_transport::Deployment>,
}
impl Resources {
    fn physical(&self, p: &Value) -> climax_contracts::Result<Value> {
        let e = self.host.fresh()?;
        if let Some(admin) = &self.administrative
            && admin.matches(&p["identity"]) {
            return admin.enrollment(&e, &p["identity"]).map_err(|_| "admin_unready");
        }
        for k in [
            "host_ref",
            "host_generation",
            "workspace",
            "run_as",
            "profile",
            "broker",
        ] {
            require(p["identity"][k] == e["identity"][k], "stale_identity")?;
        }
        Ok(e)
    }
}
// The online and bounded-offline paths both authenticate the retry principal
// and look up originals before resolving a fresh request. A derived Authority
// profile alone cannot select a different principal for a separated workload.
fn check_workload_principal(enrollment: &Value, principal: &Value) -> climax_contracts::Result<()> {
    if enrollment["schema"] == "climax.packaged-native-host/2" && enrollment["components"]["helper"].is_null() {
        require(!principal.is_null() && enrollment["workload"]["target"]["principal"] == *principal,
            "authority_denied")?;
    }
    Ok(())
}
impl crate::online::Resources for Resources {
    fn resolve(&self, q: &n::Record) -> climax_contracts::Result<Resolution> {
        let e = self.physical(&json!({"identity":q.value()["target_identity"]}))?;
        check_workload_principal(&e, &q.value()["retry"]["principal"])?;
        require(!e["execution_store"].is_null(), "unready")?;
        let (hashes, materials) = self.host.materials(q.value(), &e)?;
        Ok(Resolution {
            operation_id: format!("native-{}", n::digest_v2("request", q.value())?),
            identity: q.value()["target_identity"].clone(),
            authority: Value::Null,
            components: e["components"].clone(),
            material_inputs: materials,
            executable_digests: hashes,
            locks: json!([]),
            now_ms: self.now.get().now_ms as i64,
        })
    }
    fn current(
        &self,
        p: &ResolvedPlan,
        locks: &Value,
        _: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        let e = self.physical(p.value())?;
        let (_, materials) = self.host.materials(p.value(), &e)?;
        Ok(CurrentFacts {
            identity: p.value()["identity"].clone(),
            authority: p.value()["authority"].clone(),
            components: e["components"].clone(),
            material_inputs: materials,
            locks: locks.clone(),
            now_ms: self.now.get().now_ms as i64,
            trusted_time: true,
            ready: !e["execution_store"].is_null(),
            approval_plan_digest: None,
            delegation: None,
            // Match the accepted native LocalSupervisor permit window.
            max_permit_lifetime_ms: 20_000,
        })
    }
}
impl HostAuthority for Resources {
    fn online_clock(&self) -> climax_contracts::Result<az::Time> {
        let t = time(self.now.get().skew_ms).map_err(|_| "untrusted_time")?;
        self.now.set(t);
        Ok(t)
    }
    fn current(
        &self,
        p: &ResolvedPlan,
        l: &Value,
        s: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        crate::online::Resources::current(self, p, l, s)
    }
    fn authenticate_retry(&self, _: &Record, _: &[u8]) -> climax_contracts::Result<()> {
        Err("authority_denied")
    }
    fn resolve(&self, _: &Record) -> climax_contracts::Result<Resolution> {
        Err("current_policy_required")
    }
    fn authorize_control(&self, p: &ResolvedPlan, _: Control) -> climax_contracts::Result<()> {
        let ordinary = p.value()["components"] == self.host.e["components"];
        let administrative = self.administrative.as_ref().is_some_and(|admin|
            admin.matches(&p.value()["identity"])
                && crate::admin::same_physical_owner(&p.value()["components"]["broker"], &self.host.e["components"]["broker"])
                && crate::admin::same_physical_owner(&p.value()["components"]["helper"], &admin.policy()["installation"]["helper"]));
        // Lifecycle uses the original owner even after its fresh-start grant or
        // installed enable switch is revoked; the current broker authorizes it.
        require(ordinary || administrative, "foreign_owner")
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
// Cancellation and publication of the active descriptor share one short lock.
// The selected-policy lock and socket parent lease are never held here or joined.
#[derive(Default)]
struct PolicyCancellation {
    requested: bool,
    active: Option<UnixStream>,
}
const POLICY_STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const POLICY_JOIN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);
#[derive(Debug)]
enum PolicyExit {
    Cancelled,
    PeerExited,
    BoundaryClosed(String),
    Failed(String),
}
impl From<String> for PolicyExit {
    fn from(error: String) -> Self { Self::Failed(error) }
}
impl From<&str> for PolicyExit {
    fn from(error: &str) -> Self { Self::Failed(error.into()) }
}
struct PolicyServer {
    cancellation: Arc<Mutex<PolicyCancellation>>,
    wake: UnixStream,
    worker: Option<std::thread::JoinHandle<(ipc::owned_socket::OwnedSocket, Peer, PolicyExit)>>,
    completion: Option<tokio::sync::oneshot::Receiver<()>>,
    completed: Option<PolicyExit>,
    peer: Option<Peer>,
    stop_timed_out: bool,
    ordered_retirement: bool,
}
impl PolicyServer {
    fn start(
        path: &Path,
        expected_peer: &Value,
        selected: impl Fn() -> Result<Value> + Send + 'static,
    ) -> Result<Self> {
        // Pin synchronously: malformed/dead peers must fail before publication,
        // rather than disappear as an error in a detached startup thread.
        let peer = Peer::pin(expected_peer)?;
        let socket = ipc::owned_socket::OwnedSocket::bind(path, 0o600)?;
        let (wake, cancelled) = UnixStream::pair().map_err(err)?;
        let cancellation = Arc::new(Mutex::new(PolicyCancellation::default()));
        let shared = cancellation.clone();
        let (finished, completion) = tokio::sync::oneshot::channel();
        let worker = std::thread::Builder::new()
            .name("native-policy-reader".into())
            .spawn(move || {
                // Dropping the sender also wakes the owner on worker panic.
                // This notification is not proof of termination or custody.
                let _finished = finished;
                // Custody lives in the worker, including on a bounded-stop
                // timeout. Never release an endpoint while it is still served.
                let result = match serve_policy(&socket, &peer, &cancelled, &shared, selected) {
                    Ok(()) => PolicyExit::Cancelled,
                    Err(error) => error,
                };
                // Return custody only after serving ends. The owner drops it
                // after confirmed termination/join, serializing ordinary socket
                // cleanup with its other same-parent endpoints.
                (socket, peer, result)
            })
            .map_err(err)?;
        Ok(Self { cancellation, wake, worker: Some(worker), completion: Some(completion), completed: None, peer: None,
            stop_timed_out: false, ordered_retirement: false })
    }
    fn cancel(&self) {
        let active = {
            // No fallible/panicking work or external call runs under this lock.
            let mut state = self.cancellation.lock().unwrap_or_else(|e| e.into_inner());
            state.requested = true;
            state.active.take()
        };
        // Wake both the idle listener/stream poll and a blocking partial-frame
        // read or write. Per-read timeouts alone do not bound progressing I/O.
        let _ = self.wake.shutdown(std::net::Shutdown::Both);
        if let Some(active) = active { let _ = active.shutdown(std::net::Shutdown::Both); }
    }
    fn reap(&mut self) {
        // A result message sent just before thread exit would not suffice:
        // observe actual termination before calling the otherwise unbounded join.
        if self.worker.as_ref().is_some_and(|worker| worker.is_finished()) {
            self.completed = Some(match self.worker.take().unwrap().join() {
                Ok((socket, peer, result)) => { self.peer = Some(peer); drop(socket); result },
                Err(_) => PolicyExit::Failed("policy_server_panicked".into()),
            });
        }
    }
    fn check(&mut self) -> Result<()> {
        self.reap();
        if self.stop_timed_out { return Err("policy_server_stop_timeout".into()); }
        match &self.completed {
            None => Ok(()),
            Some(PolicyExit::Cancelled) => Err("policy_server_stopped".into()),
            Some(PolicyExit::PeerExited) => Err("peer_exited".into()),
            Some(PolicyExit::BoundaryClosed(error) | PolicyExit::Failed(error)) => Err(error.clone()),
        }
    }
    async fn failure(&mut self) -> String {
        if let Err(error) = self.check() { return error; }
        if let Some(completion) = self.completion.as_mut() {
            // Await by reference: losing a select! race must not drop the only
            // receiver. An idle worker causes no timer wakeups in this task.
            let _ = completion.await;
            self.completion = None;
        }
        loop {
            if let Err(error) = self.check() { return error; }
            // Notification can precede the final thread-return bookkeeping.
            // Poll only this retiring tail; join remains guarded by is_finished.
            tokio::time::sleep(POLICY_JOIN_INTERVAL).await;
        }
    }
    fn stop_with_timeout(&mut self, timeout: std::time::Duration) -> Result<()> {
        self.cancel();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            self.reap();
            if self.stop_timed_out { return Err("policy_server_stop_timeout".into()); }
            if let Some(result) = &self.completed {
                return match result {
                    PolicyExit::Cancelled => Ok(()),
                    PolicyExit::PeerExited | PolicyExit::BoundaryClosed(_) if self.ordered_retirement => Ok(()),
                    PolicyExit::PeerExited => Err("peer_exited".into()),
                    PolicyExit::BoundaryClosed(error) | PolicyExit::Failed(error) => Err(error.clone()),
                };
            }
            let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else {
                self.stop_timed_out = true;
                return Err("policy_server_stop_timeout".into());
            };
            std::thread::sleep(left.min(POLICY_JOIN_INTERVAL));
        }
    }
    fn stop(&mut self) -> Result<()> { self.stop_with_timeout(POLICY_STOP_TIMEOUT) }
    fn stop_after_fence(&mut self) -> Result<()> {
        // The launcher stops the supervisor before requesting broker stop.
        // A supervisor may close its reader before process exit. Only a clean
        // request-boundary close or typed peer exit may retire, after this fresh
        // check of the retained pidfd and confirmed worker termination/join.
        // Truncation, timeout, policy failure and panic are never waived.
        match self.stop() {
            Err(_) if !self.stop_timed_out
                && matches!(self.completed.as_ref(), Some(PolicyExit::PeerExited | PolicyExit::BoundaryClosed(_)))
                && self.peer.as_ref().is_some_and(|peer| peer.alive().is_err_and(|error| error == "peer_exited")) => {
                self.ordered_retirement = true;
                Ok(())
            }
            result => result,
        }
    }
}
impl Drop for PolicyServer {
    fn drop(&mut self) {
        // run() reports stop failures explicitly; this also covers future
        // cancellation of run() itself. A timed-out worker retains its guard.
        if self.stop_timed_out { self.cancel(); self.reap(); }
        else { let _ = self.stop(); }
    }
}
fn policy_cancelled(cancellation: &Mutex<PolicyCancellation>) -> Result<bool> {
    Ok(cancellation.lock().map_err(|_| "unready")?.requested)
}
fn policy_poll(fd: &impl std::os::fd::AsFd, cancelled: &UnixStream, peer: &Peer) -> Result<()> {
    let death = peer.death_fd();
    let mut fds = [
        rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN),
        rustix::event::PollFd::new(cancelled, rustix::event::PollFlags::IN),
        rustix::event::PollFd::new(&death, rustix::event::PollFlags::IN),
    ];
    // The held pidfd wakes even before the supervisor's first connection.
    // Retain the existing bounded socket/receipt custody check while idle:
    // runtime package watches do not cover this worker-owned endpoint.
    let timeout = rustix::event::Timespec { tv_sec: 0, tv_nsec: 100_000_000 };
    match rustix::event::poll(&mut fds, Some(&timeout)) {
        Ok(_) => Ok(()),
        Err(error) if error == rustix::io::Errno::INTR => Ok(()),
        Err(error) => Err(err(error)),
    }
}
fn policy_peer_error(error: String) -> PolicyExit {
    // Used only with actual Peer methods or the adapter's typed Peer variant.
    if error == "peer_exited" { PolicyExit::PeerExited } else { PolicyExit::Failed(error) }
}
fn classify_policy_result(
    result: std::result::Result<(), ipc::online::PolicyServeError>,
    cancelled: bool,
) -> std::result::Result<(), PolicyExit> {
    use ipc::online::PolicyServeError;
    use std::io::ErrorKind;
    match result {
        Ok(()) => Ok(()),
        Err(PolicyServeError::BoundaryEof(_)) if cancelled => Ok(()),
        Err(PolicyServeError::Transport(error)) if cancelled && matches!(error.kind(),
            ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) => Ok(()),
        Err(PolicyServeError::BoundaryEof(error)) => Err(PolicyExit::BoundaryClosed(err(error))),
        Err(PolicyServeError::Transport(error)) => Err(PolicyExit::Failed(err(error))),
        Err(PolicyServeError::Peer(error)) => Err(policy_peer_error(error)),
        Err(PolicyServeError::Rejected(error)) => Err(PolicyExit::Failed(error)),
    }
}
fn serve_policy(
    socket: &ipc::owned_socket::OwnedSocket,
    peer: &Peer,
    cancelled: &UnixStream,
    cancellation: &Mutex<PolicyCancellation>,
    selected: impl Fn() -> Result<Value>,
) -> std::result::Result<(), PolicyExit> {
    let mut stream = loop {
        if policy_cancelled(cancellation)? { return Ok(()); }
        peer.alive().map_err(policy_peer_error)?;
        socket.check()?;
        // OwnedSocket is nonblocking. Supervisor configuration follows broker
        // readiness, so WouldBlock is ordinary startup, never worker failure.
        match socket.listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                policy_poll(&socket.listener, cancelled, peer)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {},
            Err(error) => return Err(PolicyExit::Failed(err(error))),
        }
    };
    stream.set_nonblocking(false).map_err(err)?;
    let interrupt = stream.try_clone().map_err(err)?;
    {
        let mut state = cancellation.lock().map_err(|_| "unready")?;
        if state.requested { return Ok(()); }
        state.active = Some(interrupt);
    }
    peer.verify_std(&stream).map_err(policy_peer_error)?;
    loop {
        if policy_cancelled(cancellation)? { return Ok(()); }
        peer.alive().map_err(policy_peer_error)?;
        socket.check()?;
        policy_poll(&stream, cancelled, peer)?;
        if policy_cancelled(cancellation)? { return Ok(()); }
        peer.alive().map_err(policy_peer_error)?;
        socket.check()?;
        // A timeout/interrupted/peer wake is not a frame: enter read_exact and
        // its per-read deadline only when the authenticated reader has activity.
        let mut fds = [rustix::event::PollFd::new(&stream, rustix::event::PollFlags::IN)];
        if rustix::event::poll(&mut fds, Some(&rustix::event::Timespec::default())).map_err(err)? == 0 {
            continue;
        }
        let result = ipc::online::serve_policy_once_classified(&mut stream, peer, &selected);
        socket.check()?;
        classify_policy_result(result, policy_cancelled(cancellation)?)?;
    }
}
/// Read-only selected policy is copied only after the broker's protected commit.
/// The existing verifier authenticates each physical reader and each nonce.
fn policy_server(path: &Path, peer: Value, selected: Arc<Mutex<SelectedPolicy>>, offline:crate::offline::Runtime, skew:u64) -> Result<PolicyServer> {
    PolicyServer::start(path, &peer, move || {
        let mut retained=selected.lock().map_err(|_| "unready")?.value().clone();
        // Keep the protected reader connection available for recovery,
        // but explicitly quarantine every failed offline gate response.
        // This flag is checked before any evidence authorization.
        let now = raw_time(skew).map_err(|_| "untrusted_time")?;
        retained = idle_v2::CLOCK.physical_view(retained, now.now_ms)?;
        match crate::offline::execution_view(retained.clone(),&offline,now) {
            Ok(current)=>Ok(current),
            Err(_)=>{
                retained["quarantine"]=json!(true);
                retained["offline_runtime_digest"]=Value::Null;
                Ok(retained)
            }
        }
    })
}
fn readiness_observation(q: &Value, runtime: &disk::RuntimePin,
    fence: &ipc::safe_update::Fence, policy_server: &mut PolicyServer,
    selected: &Mutex<SelectedPolicy>, observed: Option<std::time::Instant>,
) -> Result<Value> {
    let admission = (|| -> Result<()> {
        policy_server.check()?;
        fence.require_admission()?;
        runtime.check_readiness(&["broker.history/1", "broker.native-policy/1"])
    })();
    let retained = selected.lock().map_err(|_| "unready")?;
    let current = observed.is_some_and(|at| at.elapsed() <= std::time::Duration::from_secs(5));
    retained.observation(q, runtime.value(), current, admission)
}
async fn accept_native(endpoint: &Endpoint,
    direct_read: Option<&ipc::read_endpoint::ReadEndpoint>,
    direct_execution: Option<&ipc::read_endpoint::ReadEndpoint>,
    operator: Option<&OperatorEndpoint>,
) -> std::io::Result<(tokio::net::UnixStream, tokio::net::unix::SocketAddr, u8)> {
    tokio::select! {
        v=endpoint.listener.accept()=>v.map(|(s,a)|(s,a,0)),
        v=async { match direct_read {Some(p)=>p.listener.accept().await,None=>std::future::pending().await} }=>v.map(|(s,a)|(s,a,1)),
        v=async { match direct_execution {Some(p)=>p.listener.accept().await,None=>std::future::pending().await} }=>v.map(|(s,a)|(s,a,2)),
        v=async { match operator {Some(p)=>p.listener.accept().await,None=>std::future::pending().await} }=>v.map(|(s,a)|(s,a,3)),
    }
}
type Incoming = std::io::Result<(tokio::net::UnixStream, tokio::net::unix::SocketAddr, u8)>;

// Never consume even the prefix. A partial frame must remain eligible for
// another look, and another client must still be able to request a stop.
// The transport hint changes scheduling only. The signed history projection
// and the subsequent separately authorized control retain their exact schemas.
fn is_cancel_history(q: &Value) -> bool {
    q["cancel_history"] == true && match q["schema"].as_str() {
        Some("climax.packaged-online-request/1") => q["action"] == "history"
            && q["request"].is_object() && q.get("evidence").is_some_and(Value::is_null),
        Some("climax.packaged-retry-lookup/1" | "climax.packaged-retry-reference/1") => true,
        _ => false,
    }
}
// A lost submit reply forces Pi to recover the owner before cancelling.
// These two bounded reads already carry the original Authority admission.
// The wire discriminator changes scheduling only, never authorization.
fn original_owner_read(q: &Value) -> bool {
    match q["schema"].as_str() {
        Some("climax.packaged-retry-owner-query/1") => q["query"].is_object() && q["admission"].is_object(),
        Some("climax.packaged-native-inspection/1") => q["request"]["action"] == "status"
            && q["request"]["auth_evidence_ref"] == "retry-owner-query"
            && q["evidence"].is_object(),
        _ => false,
    }
}
fn queued_cancel(stream: &tokio::net::UnixStream, preparing: Option<&str>) -> Option<bool> {
    use rustix::net::{recv, RecvFlags};
    let peek = |buffer: &mut [u8]| {
        let expected = buffer.len();
        match recv(stream, buffer, RecvFlags::PEEK | RecvFlags::DONTWAIT) {
            Ok((0, _)) => Some(false),
            Ok((n, _)) if n == expected => Some(true),
            Err(e) if e != rustix::io::Errno::AGAIN && e != rustix::io::Errno::INTR => Some(false),
            _ => None,
        }
    };
    let mut prefix = [0u8; 4];
    if !peek(&mut prefix)? { return Some(false); }
    let length = u32::from_be_bytes(prefix) as usize;
    if !(1..=ipc::MAX_FRAME).contains(&length) { return Some(false); }
    let mut frame = vec![0u8; length + 4];
    if !peek(&mut frame)? { return Some(false); }
    Some(ipc::decode(&frame[4..]).is_ok_and(|q| is_cancel_history(&q) || original_owner_read(&q) ||
        // The operator must verify its saved T0 reference before returning
        // admission to the caller. Only that read may join this prepare wait.
        (q["schema"] == "climax.packaged-retry-reference/1"
            && preparing.is_some_and(|digest| q["request_sha256"] == digest)) ||
        (matches!(q["schema"].as_str(), Some("climax.packaged-online-request/1" | "climax.packaged-offline-request/1"))
        && q["action"] == "control"
        && q["request"]["action"] == "cancel" && q["evidence"].is_object())))
}

// One bounded look-ahead using the existing native IPC queue bound. Retain
// non-cancels in FIFO order. This is a scheduling hint only: dispatch still
// checks custody, signature, generation, owner and current permission.
async fn next_cancel<F: std::future::Future<Output = Incoming>>(
    waiting: &mut std::collections::VecDeque<(Incoming, bool)>,
    preparing: Option<&std::cell::RefCell<Option<String>>>,
    accept: impl Fn() -> F,
    permitted: impl Fn(&tokio::net::UnixStream, u8) -> bool,
) -> Incoming {
    let mut lookahead_deadline = None;
    loop {
        let mut partial = false;
        for (index, (entry, classified)) in waiting.iter_mut().enumerate() {
            if *classified { continue; }
            *classified = true;
            if let Ok((stream, _, lane)) = entry && permitted(stream, *lane) {
                let digest = preparing.filter(|_| *lane == 3).map(|p| p.borrow());
                match queued_cancel(stream, digest.as_ref().and_then(|d| d.as_deref())) {
                    Some(true) => return waiting.remove(index).unwrap().0,
                    Some(false) => {}
                    None => { *classified = false; partial = true; }
                }
            }
        }
        if waiting.len() > ipc::QUEUE {
            // Keep the last descriptor in the caller's queue across every
            // yield. If foreground wins select!, it becomes an ordinary queued
            // stream when the next waiter is taken, with all bytes intact.
            let deadline = *lookahead_deadline.get_or_insert_with(||
                tokio::time::Instant::now() + ipc::IO_TIMEOUT);
            if !waiting.back().unwrap().1 && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            }
            if let Some((Ok((stream,_,lane)),_)) = waiting.pop_back()
                && permitted(&stream,lane) {
                let busy = br#"{"error":"busy","result":null}"#;
                let _ = tokio::time::timeout(Duration::from_millis(10),ipc::write_frame(&stream,busy)).await;
            }
            lookahead_deadline = None;
            continue;
        }
        tokio::select! {
            next = accept() => waiting.push_back((next,false)),
            _ = tokio::time::sleep(Duration::from_millis(10)), if partial => {},
        }
    }
}

async fn retention_until_control<T>(
    work: impl std::future::Future<Output=T>,
    queued: &mut Option<Incoming>,
    priority: impl std::future::Future<Output=Incoming>,
) -> Option<T> {
    // This batch already tolerates interruption at any await (250 ms
    // timeout). Give ready work, including errors, precedence. When blocked,
    // move a vetted priority stream intact to the normal admission path.
    // Never interrupt an authorization, custody sweep or revocation here.
    tokio::select! { biased;
        result=idle_v2::maintenance_slice(work)=>result,
        stream=priority, if queued.is_none()=>{*queued=Some(stream);None}
    }
}

#[cfg(test)]
#[tokio::test]
async fn queued_cancel_preempts_background_collection_before_its_slice_expires() {
    use tokio::net::UnixStream;
    for frame in [
        json!({"schema":"climax.packaged-retry-reference/1","cancel_history":true}),
        json!({"schema":"climax.packaged-online-request/1","cancel_history":true,
               "action":"history","request":{},"evidence":null}),
        json!({"schema":"climax.packaged-online-request/1","action":"control",
               "request":{"action":"cancel"},"evidence":{}}),
    ] {
        let raw=canonical(&frame).unwrap();
        let (sender,receiver)=UnixStream::pair().unwrap();
        let addr=receiver.peer_addr().unwrap();
        let mut waiting=std::collections::VecDeque::from([(Ok((receiver,addr,3)),false)]);
        let priority=next_cancel(&mut waiting,None,std::future::pending,|_,lane|lane==3);
        let mut queued=None;
        let (poll,started)=tokio::sync::oneshot::channel();
        let observation=async {
            poll.send(()).unwrap();
            std::future::pending::<()>().await
        };
        let send=async { started.await.unwrap(); ipc::write_frame(&sender,&raw).await.unwrap(); };
        let before=std::time::Instant::now();
        let ((),result)=tokio::join!(send,retention_until_control(observation,&mut queued,priority));
        eprintln!("{} {} collection wait: {:?}",frame["schema"],frame["action"],before.elapsed());
        assert!(result.is_none());
        let (stream,_,lane)=queued.expect("priority frame still waiting after collection timeout").unwrap();
        assert_eq!(lane,3);
        assert_eq!(ipc::read_frame(&stream).await.unwrap(),raw);
        assert!(waiting.is_empty());
    }
    // Once the burst is over the next batch runs to completion.
    let mut queued=None;
    assert_eq!(retention_until_control(async { tokio::task::yield_now().await; 1 },
        &mut queued,std::future::pending()).await,Some(1));
    assert!(queued.is_none());
    // Never discard a completed maintenance failure to service a ready client.
    let mut queued=None;
    let failed=retention_until_control(async { Err::<(),_>("quarantined") },&mut queued,
        async { Err(std::io::Error::other("ready")) }).await;
    assert_eq!(failed,Some(Err("quarantined")));
    assert!(queued.is_none());
}

#[cfg(test)]
#[tokio::test]
async fn queued_cancel_interrupts_stalled_publication_and_session_reads_before_control() {
    use tokio::net::UnixStream;
    for published in [false, true] {
        let priority = tokio::sync::Notify::new();
        let (authority, broker) = UnixStream::pair().unwrap();
        let (sender, receiver) = UnixStream::pair().unwrap();
        let addr = receiver.peer_addr().unwrap();
        let mut waiting = std::collections::VecDeque::from([(Ok((receiver, addr, 2)), false)]);
        let raw = canonical(&json!({"schema":"climax.packaged-online-request/1",
            "action":"control","request":{"action":"cancel"},"evidence":{}})).unwrap();
        let read = foreground_read(&priority, async {
            if published {
                assert_eq!(ipc::read_frame(&broker).await?, b"publication");
                ipc::write_frame(&broker, b"resolve").await?;
            }
            ipc::read_frame(&broker).await
        });
        let enqueue = async {
            if published {
                ipc::write_frame(&authority, b"publication").await.unwrap();
                assert_eq!(ipc::read_frame(&authority).await.unwrap(), b"resolve");
            }
            ipc::write_frame(&sender, &raw).await.unwrap();
            let (cancel, _, _) = next_cancel(&mut waiting, None, std::future::pending, |_, lane| lane==2).await.unwrap();
            priority.notify_one();
            cancel
        };
        let (result, cancel) = tokio::time::timeout(Duration::from_millis(700), async {
            tokio::join!(biased; read, enqueue)
        }).await.unwrap();
        assert_eq!(result.unwrap_err(), "busy");
        assert_eq!(ipc::read_frame(&cancel).await.unwrap(), raw);
        assert!(waiting.is_empty());
        // A new read uses another channel and normal protocol errors survive.
        assert_eq!(foreground_read(&priority, async { Err::<(),_>("protocol".into()) }).await.unwrap_err(), "protocol");
    }
}

#[cfg(test)]
#[tokio::test]
async fn queued_cancel_last_frame_survives_foreground_completion() {
    let mut waiting = std::collections::VecDeque::new();
    let mut writers = Vec::new();
    for _ in 0..ipc::QUEUE {
        let (sender,reader)=tokio::net::UnixStream::pair().unwrap();
        ipc::write_frame(&sender,b"{}").await.unwrap();
        writers.push(sender);
        let addr=reader.peer_addr().unwrap();
        waiting.push_back((Ok((reader,addr,2)),false));
    }
    let (sender,reader)=tokio::net::UnixStream::pair().unwrap();
    let raw=canonical(&json!({"schema":"climax.packaged-online-request/1",
        "action":"control","request":{"action":"cancel"},"evidence":{}})).unwrap();
    let prefix=(raw.len() as u32).to_be_bytes();
    sender.writable().await.unwrap();
    assert_eq!(sender.try_write(&prefix[..2]).unwrap(),2);
    let addr=reader.peer_addr().unwrap();
    let incoming=std::cell::RefCell::new(Some((reader,addr,0)));
    let pending=next_cancel(&mut waiting, None,||async {
        if let Some(next)=incoming.borrow_mut().take(){return Ok(next);}
        std::future::pending().await
    },|_,lane|lane==0);
    // The observer can be dropped after accept but before the frame completes.
    assert!(tokio::time::timeout(Duration::from_millis(90),pending).await.is_err());
    assert_eq!(waiting.len(),ipc::QUEUE+1);
    let first=waiting.pop_front().unwrap().0.unwrap().0;
    assert_eq!(ipc::read_frame(&first).await.unwrap(),b"{}");
    assert_eq!(sender.try_write(&prefix[2..]).unwrap(),2);
    assert_eq!(sender.try_write(&raw).unwrap(),raw.len());
    let (cancel,_,_)=tokio::time::timeout(ipc::IO_TIMEOUT,
        next_cancel(&mut waiting, None,std::future::pending,|_,lane|lane==0)).await.unwrap().unwrap();
    assert_eq!(ipc::read_frame(&cancel).await.unwrap(),raw);
}

#[cfg(test)]
#[tokio::test]
async fn queued_cancel_prioritizes_its_history_only_and_does_not_consume_the_frame() {
    let mut waiting = std::collections::VecDeque::new();
    let mut writers = Vec::new();
    for hint in [false,true] {
        let (sender,reader)=tokio::net::UnixStream::pair().unwrap();
        let mut request=json!({"schema":"climax.packaged-online-request/1","action":"history",
            "request":{"operation_id":"original"},"evidence":null});
        if hint {request["cancel_history"]=json!(true);}
        ipc::write_frame(&sender,&canonical(&request).unwrap()).await.unwrap();
        writers.push(sender);
        let addr=reader.peer_addr().unwrap();
        waiting.push_back((Ok((reader,addr,0)),false));
    }
    let (stream,_,_)=tokio::time::timeout(std::time::Duration::from_millis(900),
        next_cancel(&mut waiting, None,std::future::pending,|_,lane|lane==0)).await.unwrap().unwrap();
    let mut q=ipc::decode(&ipc::read_frame(&stream).await.unwrap()).unwrap();
    assert!(is_cancel_history(&q));
    q["action"]=json!("submit");
    assert!(!is_cancel_history(&q));
    let (normal,_,_)=waiting.pop_front().unwrap().0.unwrap();
    assert_eq!(queued_cancel(&normal, None),Some(false));
}
#[cfg(test)]
#[tokio::test]
async fn lost_submit_owner_and_signed_inspection_precede_a_queued_admission() {
    let mut waiting = std::collections::VecDeque::new();
    let mut writers = Vec::new();
    let recovery = json!({"schema":"climax.packaged-retry-owner-query/1","query":{},"admission":{}});
    let status = json!({"schema":"climax.packaged-native-inspection/1","request":{
        "action":"status","auth_evidence_ref":"retry-owner-query"},"evidence":{}});
    let mut collect=status.clone();
    collect["request"]["action"]=json!("collect");
    for q in [&json!({"action":"submit"}), &collect, &recovery, &status] {
        let (tx,rx)=tokio::net::UnixStream::pair().unwrap();
        ipc::write_frame(&tx,&canonical(q).unwrap()).await.unwrap();
        writers.push(tx);
        let addr=rx.peer_addr().unwrap();
        waiting.push_back((Ok((rx,addr,0)),false));
    }
    for q in [recovery,status] {
        let (stream,_,_)=tokio::time::timeout(std::time::Duration::from_millis(900),
            next_cancel(&mut waiting, None,std::future::pending,|_,lane|lane==0)).await.unwrap().unwrap();
        assert_eq!(ipc::read_frame(&stream).await.unwrap(),canonical(&q).unwrap());
    }
    assert_eq!(waiting.len(),2);
    assert!(!original_owner_read(&collect));
}
#[cfg(test)]
#[tokio::test]
async fn queued_cancel_at_capacity_keeps_ordinary_frames_in_order() {
    let mut waiting = std::collections::VecDeque::new();
    let mut writers = Vec::new();
    for index in 0..ipc::QUEUE {
        let (sender, reader) = tokio::net::UnixStream::pair().unwrap();
        let request = json!({"action":"read","index":index});
        ipc::write_frame(&sender, &canonical(&request).unwrap()).await.unwrap();
        writers.push(sender);
        let addr = reader.peer_addr().unwrap();
        waiting.push_back((Ok((reader,addr,2)),false));
    }
    for schema in ["climax.packaged-online-request/1","climax.packaged-offline-request/1"] {
        let (sender,reader)=tokio::net::UnixStream::pair().unwrap();
        let request=json!({"schema":schema,"action":"control","request":{"action":"cancel"},"evidence":{}});
        ipc::write_frame(&sender,&canonical(&request).unwrap()).await.unwrap();
        let addr=reader.peer_addr().unwrap();
        let stream=std::cell::RefCell::new(Some((reader,addr,0)));
        let (cancel, _, _) = tokio::time::timeout(Duration::from_millis(900),
            next_cancel(&mut waiting, None,||std::future::ready(Ok(stream.borrow_mut().take().unwrap())),|_,lane|lane==0))
            .await.unwrap().unwrap();
        assert_eq!(ipc::decode(&ipc::read_frame(&cancel).await.unwrap()).unwrap(),request);
        assert_eq!(waiting.len(),ipc::QUEUE);
    }
    for (index, (entry, _)) in waiting.into_iter().enumerate() {
        let (reader, _, _) = entry.unwrap();
        assert_eq!(ipc::decode(&ipc::read_frame(&reader).await.unwrap()).unwrap()["index"],index);
    }
}

#[cfg(test)]
#[tokio::test]
async fn queued_cancel_preserves_the_frame_for_authenticated_dispatch() {
    let incoming = |s: tokio::net::UnixStream, lane| {
        let addr = s.peer_addr().unwrap();
        Ok((s, addr, lane))
    };
    let (read_tx, read_rx) = tokio::net::UnixStream::pair().unwrap();
    let (sender, reader) = tokio::net::UnixStream::pair().unwrap();
    let raw = canonical(&json!({"schema":"climax.packaged-online-request/1",
        "action":"control","request":{"action":"cancel"},"evidence":{}})).unwrap();
    ipc::write_frame(&read_tx, b"{}").await.unwrap();
    let mut waiting = std::collections::VecDeque::from([
        (incoming(read_rx, 1), false), (incoming(reader, 2), false)]);
    let prefix = (raw.len() as u32).to_be_bytes();
    sender.writable().await.unwrap();
    assert_eq!(sender.try_write(&prefix[..2]).unwrap(), 2);
    let writing = async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert_eq!(sender.try_write(&prefix[2..]).unwrap(), 2);
        assert_eq!(sender.try_write(&raw).unwrap(), raw.len());
    };
    let inspect = next_cancel(&mut waiting, None, std::future::pending, |_, lane| lane == 2);
    let ((), result) = tokio::time::timeout(std::time::Duration::from_millis(900), async {
        tokio::join!(writing, inspect)
    }).await.unwrap();
    let (cancel, _, lane) = result.unwrap();
    assert_eq!(lane, 2);
    assert_eq!(ipc::read_frame(&cancel).await.unwrap(), raw);
    let (read, _, _) = waiting.pop_front().unwrap().0.unwrap();
    assert_eq!(ipc::read_frame(&read).await.unwrap(), b"{}");
    let (sender, reader) = tokio::net::UnixStream::pair().unwrap();
    sender.writable().await.unwrap();
    assert_eq!(sender.try_write(&u32::MAX.to_be_bytes()).unwrap(), 4);
    assert_eq!(queued_cancel(&reader, None), Some(false));
}

#[tokio::test]
async fn queued_cancel_allows_only_the_preparing_operators_reference_read() {
    // The local caller follows the T0 reply with this read before it exposes
    // the acknowledgement. No native request or priority field is altered.
    let mut waiting = std::collections::VecDeque::new();
    let mut writers = Vec::new();
    let mut frames = Vec::new();
    let digest = "b".repeat(64);
    for (lane, hash) in [(3, "a".repeat(64)), (0, digest.clone()), (3, digest.clone())] {
        let (sender, reader) = tokio::net::UnixStream::pair().unwrap();
        let raw = canonical(&json!({"schema":"climax.packaged-retry-reference/1",
            "retry":{"key":"held"},"request_sha256":hash})).unwrap();
        ipc::write_frame(&sender, &raw).await.unwrap();
        writers.push(sender);
        frames.push(raw);
        let addr = reader.peer_addr().unwrap();
        waiting.push_back((Ok((reader, addr, lane)), false));
    }
    let preparing = std::cell::RefCell::new(Some(digest));
    let selected = tokio::time::timeout(Duration::from_millis(900),
        next_cancel(&mut waiting, Some(&preparing), std::future::pending, |_, _| true)).await;
    let (reference, _, lane) = selected.expect("admission cannot await Supervisor prepare").unwrap();
    assert_eq!(lane, 3);
    assert_eq!(ipc::read_frame(&reference).await.unwrap(), frames[2]);
    assert_eq!(waiting.len(), 2);
    for (i,(entry, _)) in waiting.into_iter().enumerate() {
        let (ordinary, _, _) = entry.unwrap();
        assert_eq!(ipc::read_frame(&ordinary).await.unwrap(), frames[i]);
    }
}

// Only a fresh admission reaches this driver. A yield retains the original
// prepare reply, never a permit or a request to submit or start again.
async fn drive_admission(
    local: &mut crate::physical_client::PhysicalClient,
    b: &mut Broker<Durable>, resources: &Resources, owner: &Value, digest: &str,
    stage: &mut &'static str,
    preparing: &std::cell::RefCell<Option<String>>,
) -> Result<()> {
    let attempt = attempt(owner);
    for action in ["prepare", "start"] {
        *stage = action;
        let id = format!("{action}-{digest}");
        // Never preempt start for a reference read. Only prepare retains
        // the in-flight exchange and its deadline across a queue yield.
        if action == "prepare" { *preparing.borrow_mut() = Some(digest.to_owned()); }
        let result = local.control(b, owner, Command {
            action, attempt: &attempt, request_id: &id,
            nonce: (action == "start").then_some(id.as_str()),
            actor: None, cursor: 0, stdin: &[], pretty: false,
        }, resources).await;
        if action == "prepare" { preparing.borrow_mut().take(); }
        result?;
    }
    Ok(())
}

pub(super) async fn run() -> Result<()> {
    let input = Pipe::new(std::io::stdin())?;
    let output = Pipe::new(std::io::stdout())?;
    let cfg = ipc::decode(&input.read().await?)?;
    #[cfg(feature="migration-fault-observation")]
    crate::sqlite::startup_observation_config(&cfg)?;
    let mut fields=vec![
            "enrollment", "state", "socket", "supervisor_socket", "supervisor_peer", "clients", "policy_socket", "online"
    ];
    if cfg.get("direct_read").is_some(){fields.push("direct_read");}
    if cfg.get("direct_execution").is_some(){fields.push("direct_execution");}
    if cfg.get("operator_execution").is_some(){fields.push("operator_execution");}
    if cfg.get("administrative").is_some(){fields.push("administrative");}
    disk::writer_config_keys(&cfg,&fields)?;
    // Validate the persisted deployment-owned TLS identity before opening any
    // native runtime state or connecting any transport socket. Pre-field
    // native.json therefore fails with an explicit migration condition.
    configured_authority_server_name(&cfg["online"])?;
    required_continuity(&cfg["online"])?;
    let use_idle_v2 = idle_v2::selected(&cfg["online"])?;
    let path = Path::new(text(&cfg["enrollment"])?);
    need(
        ["climax.packaged-host-config/1", "climax.packaged-native-host/1", "climax.packaged-native-host/2"].contains(&disk::load(path)?["schema"].as_str().unwrap_or("")),
        "native_selection_required",
    )?;
    let e = enrollment(path)?;
    let state = Path::new(text(&cfg["state"])?);
    #[cfg(feature="migration-fault-observation")]
    crate::sqlite::startup_observation_stage("runtime")?;
    let runtime = disk::RuntimePin::open_with_activation(state, "broker", &e["components"]["broker"], false, disk::activation_path(&cfg)?)?;
    let owner = Record::from_value(e["components"]["broker"].clone(), "component")?;
    #[cfg(feature="migration-fault-observation")]
    crate::sqlite::startup_observation_stage("administrative")?;
    let administrative = crate::admin_transport::Deployment::configured(
        cfg.get("administrative"), &e, runtime.value())?;
    #[cfg(feature="migration-fault-observation")]
    crate::sqlite::startup_observation_floor_baseline(&runtime)?;
    #[cfg(feature="migration-fault-observation")]
    crate::sqlite::startup_observation_stage("floor")?;
    runtime.check_floor(&disk::load(&state.join("broker-floor.json"))?)?;
    // Authenticated observation always terminates before any writer/recovery open.
    #[cfg(feature="migration-fault-observation")]
    if crate::sqlite::startup_observation_terminal()? { return Ok(()); }
    let mut durable = Durable::open_capacity_checked(state, &owner, false, || runtime.check())?;
    durable.start_admission_generation(&owner)?;
    let mut b = Broker::new(durable);
    need(
        b.store().snapshot()?.native_policy().is_some(),
        "native_selection_required",
    )?;
    let initial = b.store().snapshot()?;
    let initial_policy = initial.native_policy().ok_or("unready")?;
    if initial_policy.get("session_continuity_revision").is_some() {
        need(cfg["online"]["continuity_protocol"] == climax_host_channel::continuity::PROTOCOL,
            "session_continuity_required")?;
    }
    if use_idle_v2 {
        idle_v2::CLOCK.enable(uint(&initial_policy["last_now_ms"])?);
        b.store_mut().observe_time_with(idle_v2::observed_time);
    }
    let selected_offline = initial_policy["selected"]["update"]["mode"] == "bounded_offline";
    let selected = Arc::new(Mutex::new(SelectedPolicy::new(&initial, None)?));
    let mut acknowledged = match refresh_available(&runtime, &mut b, &cfg["online"], &selected).await {
        Ok(p)=>Some(p),
        Err(_) if selected_offline || runtime.recovery_only()=>None, // retained history reopens, volatile admission remains closed
        Err(e)=>return Err(e),
    };
    // Freshness comes only from successful real policy exchange, never a timer
    // or a readiness query. Failed exchanges invalidate the observation.
    let mut policy_observed=acknowledged.as_ref().map(|_|std::time::Instant::now());
    selected.lock().map_err(|_| "unready")?.publish(
        &b.store().snapshot()?, acknowledged.as_ref(),
    )?;
    let mut policy_server = policy_server(
        Path::new(text(&cfg["policy_socket"])?),
        cfg["supervisor_peer"].clone(),
        selected.clone(),
        b.offline_runtime.clone(),
        uint(&cfg["online"]["clock_uncertainty_ms"])?,
    )?;
    let result: Result<()> = async {
    let policy_source: crate::admin_transport::PolicySource = {
        let selected = selected.clone();
        let offline = b.offline_runtime.clone();
        let skew = uint(&cfg["online"]["clock_uncertainty_ms"])?;
        Arc::new(move || {
            let retained = selected.lock().map_err(|_| "unready")?.value().clone();
            let now = raw_time(skew)?;
            let retained = idle_v2::CLOCK.physical_view(retained, now.now_ms)?;
            crate::offline::execution_view(retained, &offline, now).map_err(err)
        })
    };
    let mut local = crate::physical_client::PhysicalClient::new(LocalSupervisor::new(
        Path::new(text(&cfg["supervisor_socket"])?).into(),
        Peer::pin(&cfg["supervisor_peer"])?,
        e["components"]["broker"].clone(),
        e["components"]["supervisor"].clone(),
    )?, administrative.clone(), policy_source);
    let clients = cfg["clients"]
        .as_array()
        .ok_or("schema_invalid")?
        .iter()
        .map(Peer::pin)
        .collect::<Result<Vec<_>>>()?;
    need(clients.len() <= 16, "bounds_exceeded")?;
    let endpoint = Endpoint::bind_owned(Path::new(text(&cfg["socket"])?))?;
    let direct_read=if cfg.get("direct_read").is_some_and(|v|!v.is_null()){
        let c=&cfg["direct_read"];keys(c,&["socket","peer_uid","gid"])?;
        Some(ipc::read_endpoint::ReadEndpoint::bind(Path::new(text(&c["socket"])?),
            u32::try_from(uint(&c["peer_uid"])?).map_err(err)?,u32::try_from(uint(&c["gid"])?).map_err(err)?)?)
    }else{None};
    let direct_execution=if cfg.get("direct_execution").is_some_and(|v|!v.is_null()){
        let c=&cfg["direct_execution"];
        let peers=if c.get("peer_uids").is_some(){
            keys(c,&["socket","peer_uids","gid"])?;
            c["peer_uids"].as_array().ok_or("schema_invalid")?.iter()
                .map(|v|u32::try_from(uint(v)?).map_err(err)).collect::<Result<Vec<_>>>()?
        }else{keys(c,&["socket","peer_uid","gid"])?;vec![u32::try_from(uint(&c["peer_uid"])?).map_err(err)?]};
        need(cfg["direct_read"]["socket"] != c["socket"] && cfg["socket"] != c["socket"], "endpoint_conflict")?;
        Some(ipc::read_endpoint::ReadEndpoint::bind_many(Path::new(text(&c["socket"])?),
            &peers,u32::try_from(uint(&c["gid"])?).map_err(err)?)?)
    }else{None};
    let operator_execution=if cfg.get("operator_execution").is_some_and(|v|!v.is_null()) {
        let socket=operator_endpoint_path(&cfg["operator_execution"],Path::new(text(&cfg["socket"])?),rustix::process::geteuid().as_raw())?;
        Some(OperatorEndpoint::bind(&socket,operator_submit_enabled(&cfg["operator_execution"])?)?)
    }else{None};
    // The current native composition has no Pi physical owner. Retained legacy
    // Pi requires its separate proof and cannot opt into this live seam.
    let safe_update_supported = e["components"]["pi"].is_null();
    let mut watch = runtime.watch().ok();
    // Watch availability is optional; an actual authoritative pin failure is
    // not. Check even if watch construction/recheck returned an error.
    runtime.check()?;
    policy_server.check()?;
    output.write(&json!({"ready":true,"identity":owner.value(),"floor":b.store().protected_floor()?,"runtime":runtime.value(),
        "safe_update":if safe_update_supported { Some(ipc::safe_update::CONTROL) } else { None }})).await?;
    let mut control = ipc::safe_update::Reader::new(input);
    let mut fence = ipc::safe_update::Fence::default();
    let mut control_live = true;
    let mut delivery = tokio::time::interval(POLICY_DELIVERY_INTERVAL);
    delivery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut maintenance = tokio::time::interval(std::time::Duration::from_millis(500));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut maintenance_cursor = 0;
    let mut retained_result_cursor=0;
    let mut retirement_cursor=0usize;
    let mut observation_due=true;
    let mut retained_result_bytes=std::collections::BTreeMap::new();
    let mut background = idle_v2::Background::default();
    let idle_host = Host { path: path.into(), e: e.clone(), peer_scopes: vec![], external: None };
    let mut revocations_pending = pending_revocations(&b.store().snapshot()?, &e["components"]["supervisor"], administrative.as_ref(), !runtime.recovery_only());
    let mut pending_control = None;
    let mut pending_accepted = None;
    let mut waiting = std::collections::VecDeque::<(Incoming, bool)>::new();
    // Ordinary launcher diagnostics arrive at 1 Hz. Even a faulty producer
    // may consume only two consecutive idle turns before a 500 ms work tick.
    let mut diagnostic_budget = idle_v2::DiagnosticBudget::new();
    let mut paused: Option<(Value,String,Resources)> = None;
    let preparing = std::cell::RefCell::new(None);
    macro_rules! priority_stream {
        () => {
            next_cancel(&mut waiting, Some(&preparing),
                || accept_native(&endpoint, direct_read.as_ref(), direct_execution.as_ref(),
                    operator_execution.as_ref()),
                |next, lane| match lane {
                    0 => clients.iter().any(|p| p.verify(next).is_ok()),
                    2 => direct_execution.as_ref().is_some_and(|p| p.verify(next).is_ok()),
                    3 => operator_execution.as_ref().is_some_and(|p| operator_peer(p,next).is_ok()),
                    _ => false,
                })
        };
    }
    macro_rules! observe_cancel {
        ($priority:ident) => {
                async {
                    let next = priority_stream!().await;
                    pending_accepted = Some(next);
                    $priority.notify_one();
                    std::future::pending::<()>().await
                }
        };
    }
    loop {
        if pending_accepted.is_none() && let Some((owner,digest,resources))=paused.take() {
            // Only the observer can suspend a fully sent prepare. Consume the
            // control first, then verify the current owner before waiting again.
            let state=b.store().snapshot()?;
            let eligible=state.operation(&owner).is_ok_and(|op|
                !op.terminal() && op.attempts().is_empty() && !op.cancel_requested());
            if !eligible || fence.require_admission().is_err() || runtime.recovery_only() {
                local.discard_waiting_prepare();
            } else {
                runtime.check()?;
                endpoint.check()?;
                policy_server.check()?;
                runtime.require_dispatch("broker.native-policy/1")?;
                resources.now.set(time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?);
                let priority=Arc::new(tokio::sync::Notify::new());
                local.observe_queued_cancel(Some(priority.clone()));
                let mut stage="prepare";
                let result=tokio::select! {
                    biased;
                    r=drive_admission(&mut local,&mut b,&resources,&owner,&digest,&mut stage,&preparing)=>r,
                    _=observe_cancel!(priority)=>unreachable!(),
                };
                local.observe_queued_cancel(None);
                if let Err(error)=result {
                    if error=="prepare_reply_pending" {
                        paused=Some((owner,digest,resources));
                    } else {
                        local.discard_waiting_prepare();
                        eprintln!("admitted operation {}: {stage} failed: {error}",owner["operation_id"]);
                    }
                }
                let snapshot=b.store().snapshot()?;
                selected.lock().map_err(|_| "unready")?.publish(&snapshot,acknowledged.as_ref())?;
                revocations_pending=pending_revocations(&snapshot,&e["components"]["supervisor"],administrative.as_ref(),!runtime.recovery_only());
            }
        }
        tokio::select! { biased;
            // Expected supervisor-first retirement stays observable while
            // fenced, but must not preempt the launcher's ordered broker stop.
            failure=policy_server.failure(),if fence.require_admission().is_ok()=>return Err(failure),
            message=async { match pending_control.take() {
                Some(message) => message,
                None => control.receive().await,
            } },if control_live && (pending_control.is_some() || diagnostic_budget.available())=>{
                let raw = match message { Some(Ok(raw)) => raw, _ => break };
                if let Ok(q)=ipc::decode(&raw) && q["schema"]==READINESS_REQUEST {
                    diagnostic_budget.consume();
                    if let Ok(reply) = readiness_observation(&q, &runtime, &fence, &mut policy_server,
                        &selected, policy_observed) {
                        if output.write(&reply).await.is_err() {
                            fence.abandon_uncommitted();
                            if fence.require_admission().is_ok() {policy_server.check()?;local.release_administrative()?;}
                            control_live=false;
                        }
                    }
                    continue;
                }
                diagnostic_budget.renew();
                // In addition to this broker's T0/permit proof, the launcher
                // obtains the independent physical writer's fence before stop.
                let quiescent = safe_update_supported && b.store().snapshot().is_ok_and(|s|
                    local.physically_quiescent(&s).unwrap_or(false));
                // A safe-update transition cannot leave a competing idle stream
                // holding the Authority lane after the broker is fenced.
                background.close();
                selected.lock().map_err(|_| "unready")?.invalidate();
                policy_observed = None;
                if let Ok(mut reply) = fence.request("broker", &raw, quiescent) {
                    // A thaw cannot acknowledge success or resume admission
                    // after a terminal policy-reader failure retained in fence.
                    if fence.require_admission().is_err() {local.fence_administrative()?;}
                    if reply["status"] == "released" {
                        policy_server.check()?;
                        local.release_administrative()?;
                    }
                    let stopping = reply["action"] == "stop" && reply["status"] == "stopping";
                    // Do not acknowledge a successful safe stop while the
                    // policy worker still owns or serves the public endpoint.
                    let checkpointed = stopping && b.store_mut().inner.checkpoint().is_ok();
                    let stop_result = if checkpointed {
                        local.stop_administrative_after_fence().and_then(|()|policy_server.stop_after_fence())
                    } else { Ok(()) };
                    let stopped = checkpointed && stop_result.is_ok();
                    if stopping && !stopped { reply["status"] = json!("unavailable"); }
                    if output.write(&reply).await.is_err() {
                        fence.abandon_uncommitted();
                        // Only the existing healthy pre-stop abandonment may
                        // reopen the private administrative admission lane.
                        if fence.require_admission().is_ok() {policy_server.check()?;local.release_administrative()?;}
                        control_live = false;
                    }
                    stop_result?;
                    if stopped { break; }
                }
            },
            changed=async { match &watch { Some(w) => w.changed().await, None => std::future::pending().await } }=>{
                // Notifications are only invalidation hints. Revalidate exact
                // state before retiring an overflowed/unavailable watcher.
                runtime.check()?;
                if changed.unwrap_or(true) { watch = None; }
            },
            _=maintenance.tick(),if fence.require_admission().is_ok()=>{
                diagnostic_budget.renew();
                // Exact live selection/image/bootstrap on every pass, all
                // retained package pins in ten bounded 500 ms slices.
                runtime.check_background(&mut maintenance_cursor, 10)?;
                endpoint.check()?;
                b.store_mut().execution_generation()?;
                if !runtime.recovery_only() && pending_control.is_none() && pending_accepted.is_none() {
                    let resources=Resources{host:Host{path:idle_host.path.clone(),e:idle_host.e.clone(),
                        peer_scopes:vec![],external:None},administrative:administrative.clone(),
                        now:Cell::new(time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?)};
                    // Bound the whole batch, including completion observation,
                    // every physical retirement and diagnostic compaction.
                    if let Some(result)=retention_until_control(async {
                        // Keep a running administrative session in its owner slot.
                        // Dropping a borrowed helper channel requests physical stop.
                        let helper_ready=local.helper_retention_ready().await?;
                        // If observation alone consumed a full slice, let the
                        // next pass reach previously measured results first.
                        if observation_due {
                            observation_due=false;
                            super::retention::observe_completion(&mut b,&mut local,&resources,&mut retained_result_bytes,
                                &mut retained_result_cursor,helper_ready).await?;
                        }
                        observation_due=true;
                        let now=ipc::now_ms()?;
                        let state=b.store().snapshot()?;
                        let expired=super::retention::expired(&state,now,&retained_result_bytes)?;
                        let diagnostics=expired.iter().filter(|owner|state.diagnostic(owner).is_some())
                            .map(|owner|owner["operation_id"].as_str().ok_or("retention_binding"))
                            .collect::<climax_contracts::Result<std::collections::BTreeSet<_>>>()?;
                        if !diagnostics.is_empty() {
                            match b.store_mut().update_retained_results(|state| {
                                state.diagnostics.retain(|id,_|!diagnostics.contains(id.as_str()));
                                Ok(())
                            }) {
                                Ok(()) | Err("capacity_refused")=>(),
                                Err(error)=>return Err(error.into()),
                            }
                        }
                        // A stalled owner must not monopolize the next slice.
                        let physical:Vec<_>=expired.iter().filter(|o|state.operation(o).is_ok_and(|op|
                            super::retention::route_ready(op.plan().value(),helper_ready))).collect();
                        let count=physical.len();
                        let start=retirement_cursor.checked_rem(count).unwrap_or(0);
                        for owner in physical.into_iter().cycle().skip(start).take(count) {
                            tokio::task::yield_now().await;
                            retirement_cursor=retirement_cursor.wrapping_add(1);
                            let op=state.operation(owner)?;
                            if let Ok(physical)=local.retire_completed(op).await {
                                if state.home_pending(op) {
                                    // The physical owner has durably retired its bulk
                                    // payload. On restart result_bytes remeasures it.
                                    retained_result_bytes.remove(text(&owner["operation_id"])?);
                                    continue;
                                }
                                match b.store_mut().discard_closed_result(owner,&physical) {
                                    Ok(())=>(),
                                    Err("capacity_retirement_uncertain" | "capacity_refused")=>continue,
                                    Err(error)=>return Err(error.into()),
                                }
                            }
                        }
                        retirement_cursor=0;
                        tokio::task::yield_now().await;
                        super::retention::compact_diagnostic(&mut b,&mut local,&retained_result_bytes,now,&expired,helper_ready).await?;
                        Ok::<(),String>(())
                    },&mut pending_accepted,priority_stream!()).await { result?; }
                }
            },
            _=delivery.tick(),if pending_control.is_none() && pending_accepted.is_none()=>{
                diagnostic_budget.renew();
                // Both owners are idle while fenced. Avoid talking to the
                // supervisor after its ordered safe exit; thaw resumes normal
                // policy refresh, with fresh authorization on every request.
                if fence.require_admission().is_err() { delivery.reset(); continue; }
                policy_server.check()?;
                endpoint.check()?;
                let offline = selected.lock().map_err(|_| "unready")?.value()["selected"]["update"]["mode"] == "bounded_offline";
                // Continue custody observation while an Authority handshake is
                // pending. Network deadlines must not stretch the sweep window.
                // Deferred reads must not suppress a due revocation slice.
                let update = if !waiting.is_empty() {
                    Err("idle_preempted".into())
                } else {
                    let refresh = background.poll(&runtime, &mut b, &cfg["online"], offline, &idle_host, &selected);
                    tokio::pin!(refresh);
                    loop {
                        tokio::select! { biased;
                            failure=policy_server.failure()=>return Err(failure),
                            changed=async { match &watch { Some(w) => w.changed().await, None => std::future::pending().await } }=>{
                                runtime.check()?;
                                if changed.unwrap_or(true) { watch = None; }
                            },
                            _=maintenance.tick()=>{
                                runtime.check_background(&mut maintenance_cursor, 10)?;
                                endpoint.check()?;
                            },
                            accepted=accept_native(&endpoint, direct_read.as_ref(), direct_execution.as_ref(), operator_execution.as_ref())=>{
                                pending_accepted = Some(accepted);
                                break Err("idle_preempted".into());
                            },
                            // Poll progress before diagnostic traffic so even
                            // a continuously ready readiness pipe cannot starve it.
                            event=idle_v2::progress_before_diagnostic(&mut refresh,async {
                                if control_live {control.receive().await} else {std::future::pending().await}
                            })=>{
                                let message=match event {
                                    idle_v2::Progress::Completed(next)=>break next,
                                    idle_v2::Progress::Diagnostic(message)=>message,
                                };
                                if let Some(Ok(raw)) = message.as_ref()
                                    && let Ok(q) = ipc::decode(raw) && q["schema"] == READINESS_REQUEST {
                                    if let Ok(reply) = readiness_observation(&q, &runtime, &fence, &mut policy_server,
                                        &selected, policy_observed) {
                                        if output.write(&reply).await.is_err() {fence.abandon_uncommitted();control_live=false;}
                                    }
                                    tokio::task::yield_now().await;
                                    continue;
                                }
                                pending_control = Some(message);
                                break Err("idle_preempted".into());
                            },
                        }
                    }
                };
                // Transport failures leave delivery pending; request admission
                // continues to require its own successful fresh exchange.
                match update {
                    Ok(idle_v2::Delivery::Applied(next)) => {
                        acknowledged=Some(next); policy_observed=Some(std::time::Instant::now());
                    },
                    Ok(idle_v2::Delivery::Observed) => {
                        selected.lock().map_err(|_| "unready")?.observed(acknowledged.as_ref());
                        policy_observed=Some(std::time::Instant::now());
                    },
                    // Local preemption is not evidence that the last completed
                    // observation failed. Preserve its original age, never renew it.
                    Err(error) if error == "idle_preempted" => { background.close(); },
                    Err(_) => { background.close(); policy_observed=None; },
                }
                // A full application can commit before an echo is lost. Only
                // possible writes need a durable snapshot; eligible Observed
                // takes no history decode/serialization or application commit.
                if background.may_have_written {
                    let snapshot = b.store().snapshot()?;
                    selected.lock().map_err(|_| "unready")?.publish(&snapshot, acknowledged.as_ref())?;
                    revocations_pending = pending_revocations(&snapshot, &e["components"]["supervisor"], administrative.as_ref(), !runtime.recovery_only());
                }
                if revocations_pending && pending_control.is_none() {
                    let resources=Resources {administrative:administrative.clone(),host:Host{path:path.into(),e:e.clone(),peer_scopes:vec![],external:None},now:Cell::new(time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?)};
                    runtime.require_recovery("original-owner-issued-cancel/1",false)?;
                    let allow_prestart = !runtime.recovery_only();
                    if allow_prestart { runtime.require_dispatch("broker.history/1")?; }
                    {
                        // Keep the accepted descriptor and retain unfinished
                        // revocations in the original snapshot across yield.
                        let drain = idle_v2::cancellation_slice(
                            local.dispatch_idle_slice(&mut b,&resources,allow_prestart),
                            &mut pending_accepted,
                            accept_native(&endpoint,direct_read.as_ref(),direct_execution.as_ref(),operator_execution.as_ref()));
                        tokio::pin!(drain);
                        loop {
                            tokio::select! { biased;
                                failure=policy_server.failure()=>return Err(failure),
                                changed=async { match &watch { Some(w)=>w.changed().await, None=>std::future::pending().await } }=>{
                                    runtime.check()?;
                                    if changed.unwrap_or(true) { watch=None; }
                                },
                                _=maintenance.tick()=>{
                                    runtime.check_background(&mut maintenance_cursor, 10)?;
                                    endpoint.check()?;
                                },
                                event=idle_v2::progress_before_diagnostic(&mut drain,async {
                                    if control_live {control.receive().await} else {std::future::pending().await}
                                })=>{
                                    let message=match event {
                                        idle_v2::Progress::Completed(result)=>{if let Some(done)=result {done?;} break;},
                                        idle_v2::Progress::Diagnostic(message)=>message,
                                    };
                                    if let Some(Ok(raw)) = message.as_ref()
                                        && let Ok(q)=ipc::decode(raw) && q["schema"] == READINESS_REQUEST {
                                        if let Ok(reply)=readiness_observation(&q,&runtime,&fence,&mut policy_server,
                                            &selected,policy_observed) {
                                            if output.write(&reply).await.is_err() {fence.abandon_uncommitted();control_live=false;}
                                        }
                                        tokio::task::yield_now().await;
                                        continue;
                                    }
                                    pending_control=Some(message); break;
                                },
                            }
                        }
                    }
                    let snapshot=b.store().snapshot()?;
                    selected.lock().map_err(|_| "unready")?.publish(&snapshot, acknowledged.as_ref())?;
                    revocations_pending=pending_revocations(&snapshot,&e["components"]["supervisor"],administrative.as_ref(), !runtime.recovery_only());
                }
                // A timed-out probe can exceed the polling period. Start the
                // next interval after completion so failed background probes
                // cannot stay continuously ready and starve the direct lane.
                delivery.reset();
            }
            accepted=async { match pending_accepted.take().or_else(|| waiting.pop_front().map(|v| v.0)) {
                Some(accepted) => accepted,
                None => accept_native(&endpoint, direct_read.as_ref(), direct_execution.as_ref(), operator_execution.as_ref()).await,
            } }=>{
                diagnostic_budget.renew();
                // Protected requests retain their fresh full v1 barrier. Closing
                // this transport never resets the process-owned live clock.
                background.close();
                if fence.require_admission().is_ok() { policy_server.check()?; }
                runtime.check()?; endpoint.check()?;
                let (stream,_,lane)=accepted.map_err(err)?;
                let read_lane=lane==1;
                let shared=if lane==1 {direct_read.as_ref()} else if lane==2 {direct_execution.as_ref()} else {None};
                let peer=if lane==3 {
                    if operator_peer(operator_execution.as_ref().ok_or("unready")?,&stream).is_err(){continue;} None
                }else if let Some(shared)=shared {
                    if shared.verify(&stream).is_err(){continue;} None
                }else{
                    let Some(peer)=clients.iter().find(|p|p.verify(&stream).is_ok()) else {continue;};Some(peer)
                };
                let raw=match ipc::read_frame(&stream).await {Ok(raw)=>raw,Err(_) if shared.is_some() || lane==3=>continue,Err(e)=>return Err(e)};
                if let Some(peer)=peer {peer.verify(&stream)?;}else if lane==3 {operator_peer(operator_execution.as_ref().ok_or("unready")?,&stream)?;}else{shared.ok_or("unready")?.verify(&stream)?;}
                // Correlation is authenticated transport metadata only. Strip it
                // before every existing signed/request contract check.
                let correlated=(||->Result<(Vec<u8>,Option<Value>,bool)>{
                    let mut envelope=ipc::decode(&raw)?;
                    let correlation=envelope.as_object_mut().ok_or("schema_invalid")?.remove("correlation_id");
                    if let Some(id)=&correlation { climax_contracts::schema::validate(id,"id")?; }
                    let cancel_history=is_cancel_history(&envelope);
                    if cancel_history {
                        need(lane==3 || envelope["schema"]=="climax.packaged-online-request/1","execution_action_denied")?;
                        envelope.as_object_mut().unwrap().remove("cancel_history");
                    }
                    Ok((canonical(&envelope)?,correlation,cancel_history))
                })();
                let (raw,correlation,cancel_history)=match correlated {Ok(v)=>v,Err(_)=>{
                    let _=ipc::write_frame(&stream,&canonical(&json!({"result":null,"error":"schema_invalid"}))?).await;
                    continue;
                }};
                let priority = Arc::new(tokio::sync::Notify::new());
                let observe = observe_cancel!(priority);
                local.observe_queued_cancel(Some(priority.clone()));
                macro_rules! foreground_refresh {
                    () => {
                        tokio::select! {
                            biased;
                            result=refresh_available(&runtime, &mut b,&cfg["online"],&selected)=>result,
                            _=priority.notified()=>{
                                acknowledged=None;
                                policy_observed=None;
                                return Err("busy".into());
                            }
                        }
                    };
                }
                let foreground = async {
                let mut online_start = None;
                let mut reserved = None;
                let mut supplementary = false;
                let pending_reply = std::sync::atomic::AtomicBool::new(false);
                let answer:Result<Value>=async {
                    let request = ipc::decode(&raw)?;
                    if ["files", "submit", "prepare", "start", "retry"].contains(&request["action"].as_str().unwrap_or("")) {
                        fence.require_admission()?;
                    }
                    if lane==3 {
                        operator_request_enabled(&request,operator_execution.as_ref().ok_or("unready")?.submit_enabled)?;
                        if request["schema"]=="climax.packaged-retry-lookup/1" {
                            runtime.require_recovery("original-owner-status/1",false)?;
                            return retry_lookup(&b,&request);
                        }
                        if request["schema"]=="climax.packaged-retry-reference/1" {
                            runtime.require_recovery("original-owner-status/1",false)?;
                            return retry_reference(&b,&request);
                        }
                    }
                    if request["schema"] == readiness_diagnostic::SCHEMA {
                        supplementary = true;
                        need(lane != 3, "read_action_denied")?;
                        // Supplementary query only: no normal request is retried,
                        // widened, refreshed or dispatched through this branch.
                        return foreground_read(&priority, async {
                            tokio::time::timeout(std::time::Duration::from_secs(1),
                                readiness_diagnostic::query(&b, &e, &runtime, &cfg["online"], &request, read_lane))
                                .await.map_err(|_| "readiness_expired")?
                        }).await;
                    }
                    super::admit_request(&runtime, &request)?;
                    if request["schema"]=="climax.packaged-retry-owner-query/1" {
                        // Separate read-only recovery family. In particular this
                        // never reaches the operator lane, policy refresh/commit,
                        // revocation dispatch, execution admission or supervisor.
                        need(!read_lane && lane!=3,"recovery_action_required")?;
                        keys(&request,&["schema","query","admission"])?;
                        let query=serde_json::from_value(request["query"].clone()).map_err(err)?;
                        let admission=serde_json::from_value(request["admission"].clone()).map_err(err)?;
                        let (channel,publication,lease,key,resolution)=recovery_preview(&b,&cfg["online"],&priority).await?;
                        let clock=time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?;
                        let answer=b.retry_owner_recovery_with_resolution(&query,&admission,&publication,lease.as_ref(),channel.peer(),&key,clock,
                            resolution.as_ref().map(|(q,a)|(q,a)));
                        drop(channel);
                        return match answer {
                            Err("retry_unverifiable")=>Ok(json!({"state":"unconfirmed","owner":null})),
                            other=>other.map_err(err),
                        };
                    }
                    if request["schema"]=="climax.packaged-native-inspection/1" {
                        // Authenticated application path only. Neither the operator
                        // socket nor the inventory-only endpoint admits this family.
                        need(!read_lane && lane!=3,"recovery_action_required")?;
                        keys(&request,&["schema","request","evidence"])?;
                        let q=n::Record::from_value(request["request"].clone(),"ingress-control")?;
                        need(["status","collect"].contains(&text(&q.value()["action"])?),"unsupported_action")?;
                        let evidence=n::Record::from_value(request["evidence"].clone(),"signed-evidence")?;
                        let result=if runtime.recovery_only() || original_owner_read(&request) {
                            let (channel,publication,lease,key,resolution)=recovery_preview(&b,&cfg["online"],&priority).await?;
                            let clock=time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?;
                            let resources=Resources {administrative:administrative.clone(),host:Host{path:path.into(),e:e.clone(),peer_scopes:vec![],external:None},now:Cell::new(clock)};
                            let answer=local.control_authorized_recovery_with_resolution(&mut b,&q,&evidence,&publication,
                                lease.as_ref(),channel.peer(),&key,clock,&resources,resolution.as_ref().map(|(q,a)|(q,a))).await;
                            drop(channel); answer?
                        } else {
                            let update=foreground_refresh!();
                            policy_observed=update.as_ref().ok().map(|_|std::time::Instant::now());
                            acknowledged=Some(update?);
                            selected.lock().map_err(|_| "unready")?.publish(&b.store().snapshot()?, acknowledged.as_ref())?;
                            let resources=Resources {administrative:administrative.clone(),host:Host{path:path.into(),e:e.clone(),peer_scopes:vec![],external:None},now:Cell::new(time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?)};
                            local.control_authorized_online(&mut b,&q,&evidence,resources.now.get(),&resources).await?
                        };
                        // Collection may have observed a new receipt and T2. Read
                        // once afterwards; never combine the pre-read authorization
                        // projection with the freshly collected physical output.
                        // A compact diagnostic is not a full signed inspection,
                        // even while its broker original awaits final discard.
                        need(result["schema"] != "climax.command-diagnostic/1", "history_unavailable")?;
                        // Inspection of an issued attempt needs a real supervisor
                        // page. Leave the cursor pending until one is available.
                        need(result["output_pending"] != true, "output_pending")?;
                        let snapshot=b.store().snapshot()?;
                        let op=snapshot.operation(&q.value()["owner"])?;
                        let physical=result.get("physical").and_then(|r|r.get("physical"));
                        return crate::native_inspection::observation(op,q.value(),physical).map_err(err);
                    }
                    // Cancellation needs current permission, not fresh dispatch
                    // admission. Use the same authenticated online recovery
                    // preview and exact owner checks as the fenced runtime.
                    let cancellation = request["schema"]=="climax.packaged-online-request/1"
                        && request["action"]=="control" && request["request"]["action"]=="cancel";
                    if runtime.recovery_only() || cancellation || cancel_history {
                        let q=ipc::decode(&raw)?;
                        if (cancellation || cancel_history) && (lane==2 || lane==3) { execution_request(&q)?; }
                        if q["schema"]=="climax.packaged-host-binding/1" {
                            return host_binding(&e,b.store().snapshot()?.native_policy().ok_or("unready")?,&q);
                        }
                        if !read_lane && q["schema"]=="climax.packaged-online-request/1" && q["action"]=="history" {
                            // admit_request already required original-owner-status/1.
                            // Authorizing the later control still needs fresh issuer
                            // evidence and the unchanged original-owner recovery gate.
                            let key=signing(&cfg["online"]["signing_key"])?;
                            return operation_history(&b,&q,&key,time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?);
                        }
                        keys(&q,&["schema","action","request","evidence"])?;
                        need(!read_lane && ["climax.packaged-online-request/1","climax.packaged-offline-request/1"].contains(&text(&q["schema"])?)
                            && q["action"]=="control","recovery_action_required")?;
                        let request=n::Record::from_value(q["request"].clone(),"ingress-control")?;
                        let evidence=n::Record::from_value(q["evidence"].clone(),"signed-evidence")?;
                        let (channel,publication,lease,key,resolution)=recovery_preview(&b,&cfg["online"],&priority).await?;
                        let clock=time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?;
                        let resources=Resources {administrative:administrative.clone(),host:Host{path:path.into(),e:e.clone(),peer_scopes:vec![],external:None},now:Cell::new(clock)};
                        let progress=(lane==3 && cancellation && correlation.is_none()).then_some(|| {
                            if let Some(endpoint)=operator_execution.as_ref() {
                                pending_cancel_reply(endpoint,&stream,request.value(),&pending_reply);
                            }
                        });
                        let result=local.control_recovery_observed(&mut b,&request,&evidence,&publication,
                            lease.as_ref(),channel.peer(),&key,clock,&resources,resolution.as_ref().map(|(q,a)|(q,a)),progress).await;
                        drop(channel);
                        return result;
                    }
                    let reuse_inventory = if request["schema"] == "climax.packaged-online-request/1" && request["action"] == "inventory" {
                        runtime.require_dispatch("broker.native-policy/1")?;
                        if cfg["online"].get("continuity_protocol").is_some() { runtime.require_dispatch("session-continuity/3")?; }
                        let view = selected.lock().map_err(|_| "unready")?;
                        recent_signed_inventory(&b, &request, &view, acknowledged.as_ref(),
                            policy_observed.map(|seen| seen.elapsed()), time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?)?
                    } else { false };
                    if read_lane {
                        let q=ipc::decode(&raw)?;read_request(&q)?;
                        if q["schema"]=="climax.packaged-online-request/1" && !reuse_inventory {
                            let update=foreground_refresh!();
                            policy_observed=update.as_ref().ok().map(|_|std::time::Instant::now());
                            acknowledged=Some(update?);selected.lock().map_err(|_| "unready")?.publish(&b.store().snapshot()?, acknowledged.as_ref())?;
                        }
                        return direct_read_request(&mut b,&e,&q,time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?);
                    }
                    if lane==2 || lane==3 {execution_request(&ipc::decode(&raw)?)?;}
                    // A bounded-offline cancellation already carries a signed
                    // attestation. Authorize it against the unexpired native
                    // lease below, without waiting for unrelated remote work.
                    let offline_cancel = request["schema"]=="climax.packaged-offline-request/1"
                        && request["action"]=="control" && request["request"]["action"]=="cancel";
                    let authority_reachable = if offline_cancel {
                        false
                    } else if reuse_inventory {
                        true
                    } else {
                        let update = foreground_refresh!();
                        let reachable=update.is_ok();
                        policy_observed=update.as_ref().ok().map(|_|std::time::Instant::now());
                        if request["schema"]=="climax.packaged-online-request/1" {acknowledged=Some(update?);} else if let Ok(p)=update{acknowledged=Some(p);}
                        selected.lock().map_err(|_| "unready")?.publish(&b.store().snapshot()?, acknowledged.as_ref())?;
                        reachable
                    };
                    let resources=Resources {administrative:administrative.clone(),host:Host{path:path.into(),e:e.clone(),peer_scopes:vec![],external:None},now:Cell::new(time(uint(&cfg["online"]["clock_uncertainty_ms"])?)?)};
                    runtime.require_recovery("original-owner-issued-cancel/1",false)?;
                    // Policy application already fenced every revoked owner.
                    // Never drain the backlog on a client's clock. Advance the
                    // existing cursor without fencing a live prestart here.
                    if !offline_cancel {
                        tokio::select! { biased;
                            _=priority.notified()=>return Err("busy".into()),
                            progress=idle_v2::maintenance_slice(local.dispatch_idle_slice(&mut b,&resources,false))=>{
                                if let Some(done)=progress { done?; }
                            }
                        }
                    }
                    let q=ipc::decode(&raw)?;
                    if q["schema"]=="climax.packaged-host-binding/1" {
                        return host_binding(&e, b.store().snapshot()?.native_policy().ok_or("unready")?, &q);
                    }
                    keys(&q,&["schema","action","request","evidence"])?;
                    if q["schema"]=="climax.packaged-offline-request/1" {
                        let proof=n::Record::from_value(q["evidence"].clone(),"signed-evidence")?;
                        let clock=resources.now.get();
                        match text(&q["action"])? {
                            "capabilities"=>{
                                let mut c=b.offline_capabilities(&proof,&q["request"],clock)?;
                                c["authority_reachable"]=json!(authority_reachable);return Ok(c);
                            }
                            "inventory"=>{
                                let request=serde_json::from_value(q["request"].clone()).map_err(err)?;
                                let mut result=b.inventory_offline(&proof,&request,clock)?;
                                result["execution_generation"]=json!(b.store_mut().execution_generation()?.ok_or("admission_generation_missing")?);
                                return Ok(result);
                            }
                            "submit"=>{
                                let actor=b.offline_actor(&proof,clock)?;
                                let mut request=q["request"].clone();
                                let (retry, raw) = if request.get("request_hex").is_some() {
                                    keys(&request, &["retry", "request_hex"])?;
                                    let retry=n::Record::from_value(request["retry"].clone(),"retry_identity")?;
                                    need(retry.value()["principal"]==actor["subject"],"authentication")?;
                                    (retry, unhex(text(&request["request_hex"])?)?)
                                } else {
                                let identity=request["target_identity"].as_object_mut().ok_or("schema_invalid")?;
                                need(["principal","principal_generation","membership_revision","authority_generation"].iter().all(|k|!identity.contains_key(*k)),"actor_assertion_forbidden")?;
                                identity.insert("principal".into(),actor["subject"].clone());identity.insert("principal_generation".into(),actor["principal_generation"].clone());
                                identity.insert("membership_revision".into(),actor["membership_revision"].clone());
                                identity.insert("authority_generation".into(),b.store().snapshot()?.native_policy().ok_or("unready")?["trust"]["authority_generation"].clone());
                                let retry=request["retry"].as_object_mut().ok_or("schema_invalid")?;need(!retry.contains_key("principal"),"actor_assertion_forbidden")?;
                                retry.insert("principal".into(),actor["subject"].clone());
                                let retry=n::Record::from_value(request["retry"].clone(),"retry_identity")?;
                                let raw=canonical(&request)?;
                                (retry,raw)
                                };
                                let admission=b.admit_offline(b.store().snapshot()?.revision(),&retry,&raw,&proof,&resources,clock)?;
                                let (owner,fresh)=match admission{Admission::Reserved{owner,..}=>(owner,true),Admission::Existing{claim,..}=>(claim.value()["owner"].clone(),false)};
                                if fresh {
                                    let digest=raw_digest(&raw);
                                    let mut stage="prepare";
                                    if let Err(error)=drive_admission(&mut local,&mut b,&resources,&owner,&digest,&mut stage,&preparing).await {
                                        if error=="prepare_reply_pending" {
                                            paused=Some((owner.clone(),digest,resources));
                                        } else {
                                            reserved=Some((owner.clone(),stage));
                                            return Err(error);
                                        }
                                    }
                                }
                                return Ok(json!({"owner":owner,"existing":!fresh}));
                            }
                            "control"=>{
                                let actor=b.offline_actor(&proof,clock)?;let mut request=q["request"].clone();
                                need(request.get("actor").is_none(),"actor_assertion_forbidden")?;request["actor"]=actor["subject"].clone();
                                let workspace=request.as_object_mut().ok_or("schema_invalid")?.remove("route_workspace").ok_or("schema_invalid")?;
                                let snapshot=b.store().snapshot()?;
                                let op=snapshot.operation(&request["owner"])?;
                                let original=&op.plan().value()["identity"]["workspace"];
                                let expected=if original.is_null(){Value::Null}else{json!({"ref":original["ref"],"generation":original["generation"]})};
                                need(workspace==expected,"scope_changed")?;
                                let request=n::Record::from_value(request,"ingress-control")?;
                                return local.control_authorized_online(&mut b,&request,&proof,clock,&resources).await;
                            }
                            _=>return Err("unsupported_action".into()),
                        }
                    }
                    need(q["schema"]=="climax.packaged-online-request/1","unsupported_version")?;
                    match text(&q["action"])? {
                        "submit"=>{
                            // The explicit retry key is authenticated independently.
                            // Preserve exact historical bytes and let the accepted
                            // union oracle run before any new request decoding.
                            keys(&q["request"], &["retry", "request_hex"])?;
                            let retry=n::Record::from_value(q["request"]["retry"].clone(),"retry_identity")?;
                            let evidence=n::Record::from_value(q["evidence"].clone(),"signed-evidence")?;
                            let raw=unhex(text(&q["request"]["request_hex"])?)?;
                            let admission=b.admit_online(b.store().snapshot()?.revision(),&retry,&raw,&evidence,&resources,resources.now.get())?;
                            let (owner,fresh)=match admission {Admission::Reserved{owner,..}=>(owner,true),Admission::Existing{claim,..}=>(claim.value()["owner"].clone(),false)};
                            if fresh {
                                // admit_online has committed the retry claim and T0. Only the
                                // original admission drives this attempt, even if its reply is lost.
                                online_start = Some((owner.clone(), raw_digest(&raw), resources));
                            }
                            Ok(json!({"owner":owner,"existing":!fresh}))
                        }
                        #[cfg(target_os = "linux")]
                        "files"=>{
                            let r=&q["request"];
                            keys(r,&["request","content_hex"])?;
                            let request=serde_json::from_value(r["request"].clone()).map_err(err)?;
                            let signed=serde_json::from_value(q["evidence"].clone()).map_err(err)?;
                            b.file_online(b.store().snapshot()?.revision(),&request,&signed,&r["content_hex"],&e,resources.now.get()).map_err(Into::into)
                        }
                        "inventory"=>{
                            let request:climax_host_channel::online::ActionRequest=serde_json::from_value(q["request"].clone()).map_err(err)?;
                            need(request.action=="inventory.read", "unsupported_action")?;
                            let signed:climax_host_channel::Signed=serde_json::from_value(q["evidence"].clone()).map_err(err)?;
                            let mut result=b.host_action_online(b.store().snapshot()?.revision(), &request, &signed, None, resources.now.get())?;
                            // Authenticated inventory exposes existing enrolled execution
                            // materials, never action presets or new execution authority.
                            result["executables"]=inventory_materials(&e)?;
                            result["execution_generation"]=json!(b.store_mut().execution_generation()?.ok_or("admission_generation_missing")?);
                            Ok(result)
                        }
                        "history"=>{
                            let key=signing(&cfg["online"]["signing_key"])?;
                            operation_history(&b,&q,&key,resources.now.get())
                        }
                        "control"=>{
                            let request=n::Record::from_value(q["request"].clone(),"ingress-control")?;
                            let evidence=n::Record::from_value(q["evidence"].clone(),"signed-evidence")?;
                            local.control_authorized_online(&mut b,&request,&evidence,resources.now.get(),&resources).await
                        }
                        _=>Err("unsupported_action".into()),
                    }
                }.await;
                let mut reply=match answer {Ok(v)=>json!({"result":v,"error":null}),Err(e)=>{
                    let mut reply=json!({"result":null,"error":e});
                    if let Some((owner,stage))=reserved {
                        reply["recovery"]=json!({"owner":owner,"authoritative":false,"action":"query_original_owner","stage":stage});
                    }
                    reply
                }};
                if let Some(id)=correlation {reply["correlation_id"]=id;}
                let send_reply = async || -> Result<()> {
                    if pending_reply.load(std::sync::atomic::Ordering::Acquire) { return Ok(()); }
                    if let Some(peer)=peer {peer.verify(&stream)?;}
                    else if lane==3 {operator_peer(operator_execution.as_ref().ok_or("unready")?,&stream)?;}
                    else {shared.ok_or("unready")?.verify(&stream)?;}
                    let _=ipc::write_frame(&stream,&canonical(&reply)?).await;
                    if lane==3 {operator_peer(operator_execution.as_ref().ok_or("unready")?,&stream)?;}
                    Ok(())
                };
                let admission_delivery = if let Some((owner, digest, resources)) = online_start {
                    // Reply custody controls disclosure. Losing the admitted caller
                    // must not cancel or replay its independently authorized work.
                    let delivery = send_reply().await;
                    let mut stage="prepare";
                    if let Err(error)=drive_admission(&mut local,&mut b,&resources,&owner,&digest,&mut stage,&preparing).await {
                        if error=="prepare_reply_pending" {
                            paused=Some((owner,digest,resources));
                        } else {
                            eprintln!("admitted operation {}: {stage} failed: {error}",owner["operation_id"]);
                        }
                    }
                    Some(delivery)
                } else { None };
                // Request effects can change pending revocations or the selected
                // projection even if a later response failed. Refresh once after
                // actual foreground work, never on a write-silent idle probe.
                if !supplementary {
                    let snapshot = b.store().snapshot()?;
                    selected.lock().map_err(|_| "unready")?.publish(&snapshot, acknowledged.as_ref())?;
                    revocations_pending = pending_revocations(&snapshot, &e["components"]["supervisor"], administrative.as_ref(), !runtime.recovery_only());
                }
                match admission_delivery { Some(result) => result?, None => send_reply().await? }
                Ok::<(), String>(())
                };
                tokio::select! {
                    biased;
                    result=foreground => result?,
                    _=observe => unreachable!(),
                }
                local.observe_queued_cancel(None);
            }
        }
    }
    drop(control);
    b.into_store().inner.checkpoint()?;
    Ok(())
    }.await;
    // Every post-start return, including setup/readiness/dispatch errors, takes
    // the same bounded cleanup path. No lock is held across cancellation/join.
    let stopped = policy_server.stop();
    policy_shutdown_result(result, stopped)
}
fn policy_shutdown_result(result: Result<()>, stopped: Result<()>) -> Result<()> {
    match (result, stopped) {
        (Err(error), Err(stop)) => {
            // Keep fixed startup/dispatch diagnostics byte-for-byte intact.
            // Cleanup failure is a separate diagnostic, never successful exit.
            eprintln!("{}", policy_cleanup_diagnostic(&stop));
            Err(error)
        }
        (Err(error), _) => Err(error),
        (Ok(()), stopped) => stopped,
    }
}

fn policy_cleanup_diagnostic(error: &str) -> String {
    // Never emit arbitrary transport/path text or multiline data as a secondary
    // diagnostic. The primary failure retains its original exact classification.
    let code = match error {
        "policy_server_stop_timeout" => "policy_server_stop_timeout",
        "policy_server_panicked" => "policy_server_panicked",
        "policy_server_stopped" => "policy_server_stopped",
        "peer_exited" => "peer_exited",
        "unready" => "unready",
        _ => "policy_server_failure",
    };
    format!("policy_server_cleanup_failed: {code}")
}

#[cfg(test)]
mod policy_server_tests {
    use super::*;
    use std::{
        io::{Read, Write},
        sync::{atomic::{AtomicU64, Ordering}, mpsc},
        time::{Duration, Instant},
    };

    // These fixtures use only local AF_UNIX sockets and the existing process
    // identity. Run explicitly under a non-root UID in a protected test root;
    // do not relax OwnedSocket's ancestor rules to make /tmp work.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let base = std::env::var_os("CLIMAX_TEST_ROOT").map(PathBuf::from)
                .unwrap_or_else(|| std::env::current_dir().unwrap());
            let root = base.join(format!("policy-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            Self(root)
        }
        fn socket(&self) -> PathBuf { self.0.join("p.sock") }
        fn receipt(&self) -> PathBuf { self.0.join(".p.sock.climax-owned") }
        fn cleaned(&self) {
            assert!(!self.socket().exists(), "public policy socket remained");
            assert!(!self.receipt().exists(), "policy ownership receipt remained");
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    fn peer(pid: u32) -> Value {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let ticks: u64 = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap().parse().unwrap();
        json!({"pid":pid,"uid":rustix::process::geteuid().as_raw(),
            "gid":rustix::process::getegid().as_raw(),"start_ticks":ticks})
    }
    fn start(root: &Scratch) -> PolicyServer {
        PolicyServer::start(&root.socket(), &peer(std::process::id()), || Err("unexpected_policy_read".into())).unwrap()
    }
    fn wait_for(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(4);
        while !condition() {
            assert!(Instant::now() < deadline, "policy fixture deadline");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn accepted(server: &mut PolicyServer) {
        wait_for(|| {
            server.check().unwrap();
            server.cancellation.lock().unwrap().active.is_some()
        });
    }
    fn failure(server: &mut PolicyServer) -> String {
        let mut error = None;
        wait_for(|| { error = server.check().err(); error.is_some() });
        error.unwrap()
    }
    fn request(stream: &mut UnixStream) {
        let q = json!({"schema":"climax.current-policy-read/1","nonce":raw_digest(b"policy fixture")});
        let raw = canonical(&q).unwrap();
        stream.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        stream.write_all(&raw).unwrap();
        stream.write_all(&0u32.to_be_bytes()).unwrap();
    }

    #[test]
    fn malformed_peer_fails_before_endpoint_publication() {
        let root = Scratch::new();
        assert!(PolicyServer::start(&root.socket(), &Value::Null, || Ok(Value::Null)).is_err());
        root.cleaned();
        let mut stale = peer(std::process::id());
        stale["start_ticks"] = json!(stale["start_ticks"].as_u64().unwrap().checked_add(1).unwrap());
        let error = PolicyServer::start(&root.socket(), &stale, || Ok(Value::Null)).err().expect("reused PID identity rejected");
        if !rustix::process::geteuid().is_root() { assert_eq!(error, "stale_peer"); }
        else { assert_eq!(error, "nonprivileged_only"); }
        root.cleaned();
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn delayed_supervisor_connection_survives_nonblocking_accept() {
        let root = Scratch::new();
        let mut server = start(&root);
        // Supervisor starts configuring only after broker readiness.
        std::thread::sleep(Duration::from_millis(250));
        server.check().unwrap();
        assert!(root.socket().exists() && root.receipt().exists());
        let _stream = UnixStream::connect(root.socket()).unwrap();
        accepted(&mut server);
        std::thread::sleep(Duration::from_millis(150));
        server.check().unwrap();
        server.stop().unwrap();
        root.cleaned();
        // No stale public endpoint or durable receipt blocks an ordinary restart.
        let mut next = start(&root);
        next.stop().unwrap();
        root.cleaned();
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn cancellation_interrupts_idle_accept_and_cleans_receipt() {
        let root = Scratch::new();
        let mut server = start(&root);
        let began = Instant::now();
        server.stop().unwrap();
        assert!(began.elapsed() < POLICY_STOP_TIMEOUT + Duration::from_millis(500));
        assert_eq!(server.check().unwrap_err(), "policy_server_stopped");
        root.cleaned();
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn peer_death_before_connection_is_reported_and_cleaned() {
        let root = Scratch::new();
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let expected = peer(child.id());
        let server = PolicyServer::start(&root.socket(), &expected, || Err("unexpected_read".into()));
        child.kill().unwrap();
        child.wait().unwrap();
        let mut server = server.unwrap();
        assert_eq!(failure(&mut server), "peer_exited");
        assert_eq!(server.stop().unwrap_err(), "peer_exited");
        root.cleaned();
        assert!(PolicyServer::start(&root.socket(), &expected, || Ok(Value::Null)).is_err());
        root.cleaned();
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn disconnect_and_truncated_frame_fail_without_leaked_public_names() {
        for partial in [false, true] {
            let root = Scratch::new();
            let mut server = start(&root);
            let mut stream = UnixStream::connect(root.socket()).unwrap();
            accepted(&mut server);
            if partial { stream.write_all(&[0, 0]).unwrap(); }
            drop(stream);
            let error = failure(&mut server);
            assert!(!error.is_empty() && error != "policy_server_stopped");
            assert_eq!(server.stop().unwrap_err(), error);
            root.cleaned();
        }
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn silent_partial_frame_reports_ordinary_io_failure() {
        let root = Scratch::new();
        let mut server = start(&root);
        let mut stream = UnixStream::connect(root.socket()).unwrap();
        accepted(&mut server);
        stream.write_all(&[0, 0]).unwrap();
        let error = failure(&mut server);
        assert!(!error.is_empty() && error != "policy_server_stopped");
        assert_eq!(server.stop().unwrap_err(), error);
        root.cleaned();
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn cancellation_interrupts_a_progressing_partial_frame() {
        let root = Scratch::new();
        let mut server = start(&root);
        let mut stream = UnixStream::connect(root.socket()).unwrap();
        accepted(&mut server);
        stream.write_all(&262_144u32.to_be_bytes()).unwrap();
        // Each small read can reset read_exact's underlying per-read timeout.
        // Explicit shutdown must interrupt this independently of that timeout.
        for _ in 0..4 {
            stream.write_all(&[b'x']).unwrap();
            std::thread::sleep(Duration::from_millis(25));
        }
        let began = Instant::now();
        server.stop().unwrap();
        assert!(began.elapsed() < POLICY_STOP_TIMEOUT + Duration::from_millis(500));
        root.cleaned();
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn selected_policy_failure_and_worker_panic_reach_the_owner() {
        for panic in [false, true] {
            let root = Scratch::new();
            let mut server = PolicyServer::start(&root.socket(), &peer(std::process::id()), move || {
                if panic { panic!("policy fixture panic"); }
                Err("policy_fixture_failure".into())
            }).unwrap();
            let mut stream = UnixStream::connect(root.socket()).unwrap();
            request(&mut stream);
            let expected = if panic { "policy_server_panicked" } else { "policy_fixture_failure" };
            assert_eq!(failure(&mut server), expected);
            assert_eq!(server.stop().unwrap_err(), expected);
            root.cleaned();
        }
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn stop_timeout_never_joins_live_worker_or_releases_its_custody() {
        let root = Scratch::new();
        let (entered, seen) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let mut server = PolicyServer::start(&root.socket(), &peer(std::process::id()), move || {
            entered.send(()).unwrap();
            // Finite even if a fixture assertion panics. No public endpoint is
            // released by the parent while this callback is still running.
            let _ = held.recv_timeout(Duration::from_secs(3));
            Err("blocked_policy_fixture".into())
        }).unwrap();
        let mut stream = UnixStream::connect(root.socket()).unwrap();
        request(&mut stream);
        seen.recv_timeout(Duration::from_secs(1)).unwrap();
        let began = Instant::now();
        assert_eq!(server.stop_with_timeout(Duration::from_millis(50)).unwrap_err(), "policy_server_stop_timeout");
        assert!(began.elapsed() < Duration::from_millis(500));
        assert!(server.worker.as_ref().is_some_and(|worker| !worker.is_finished()));
        assert!(root.socket().exists() && root.receipt().exists());
        assert_eq!(server.check().unwrap_err(), "policy_server_stop_timeout");
        release.send(()).unwrap();
        wait_for(|| { server.reap(); server.worker.is_none() });
        root.cleaned();
        assert_eq!(server.stop().unwrap_err(), "policy_server_stop_timeout");
        assert_eq!(server.stop_after_fence().unwrap_err(), "policy_server_stop_timeout");
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn later_startup_failure_drops_the_worker_without_leaking_names() {
        let root = Scratch::new();
        let result = (|| -> Result<()> {
            let _server = start(&root);
            Err("later_setup_failure".into())
        })();
        assert_eq!(result.unwrap_err(), "later_setup_failure");
        root.cleaned();
    }

    fn control(action: &str) -> Vec<u8> {
        canonical(&json!({"schema":ipc::safe_update::CONTROL,"action":action,"token":"a".repeat(64)})).unwrap()
    }

    #[test]
    fn cleanup_failure_preserves_original_diagnostic_and_success_fails_closed() {
        assert_eq!(policy_shutdown_result(Err("fixed_startup_diagnostic".into()),
            Err("policy_server_stop_timeout".into())).unwrap_err(), "fixed_startup_diagnostic");
        assert_eq!(policy_shutdown_result(Ok(()), Err("policy_server_stop_timeout".into())).unwrap_err(),
            "policy_server_stop_timeout");
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn fenced_supervisor_first_retirement_allows_ordered_broker_stop_only() {
        let root = Scratch::new();
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let server = PolicyServer::start(&root.socket(), &peer(child.id()), || Err("unexpected_read".into()));
        let mut fence = ipc::safe_update::Fence::default();
        assert_eq!(fence.request("broker", &control("fence"), true).unwrap()["status"], "fenced");
        child.kill().unwrap();
        child.wait().unwrap();
        let mut server = server.unwrap();
        assert_eq!(failure(&mut server), "peer_exited");
        // run() defers its fatal worker arm only under this actual fence.
        assert!(fence.require_admission().is_err());
        assert_eq!(fence.request("broker", &control("stop"), true).unwrap()["status"], "stopping");
        server.stop_after_fence().unwrap();
        assert!(matches!(server.completed.as_ref(), Some(PolicyExit::PeerExited)));
        assert_eq!(server.check().unwrap_err(), "peer_exited");
        server.stop().unwrap();
        root.cleaned();
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn thaw_surfaces_retained_peer_failure_before_release_success() {
        let root = Scratch::new();
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let server = PolicyServer::start(&root.socket(), &peer(child.id()), || Err("unexpected_read".into()));
        let mut fence = ipc::safe_update::Fence::default();
        fence.request("broker", &control("fence"), true).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        let mut server = server.unwrap();
        assert_eq!(failure(&mut server), "peer_exited");
        let reply = fence.request("broker", &control("release"), true).unwrap();
        assert_eq!(reply["status"], "released");
        // This check precedes writing the released reply or any request dispatch.
        assert_eq!(server.check().unwrap_err(), "peer_exited");
        assert_eq!(server.stop().unwrap_err(), "peer_exited");
        root.cleaned();
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn live_fence_release_keeps_the_original_reader_and_error_strings_cannot_retire_it() {
        let root = Scratch::new();
        let mut server = PolicyServer::start(&root.socket(), &peer(std::process::id()),
            || Err("peer_exited".into())).unwrap();
        let mut stream = UnixStream::connect(root.socket()).unwrap();
        accepted(&mut server);
        let mut fence = ipc::safe_update::Fence::default();
        fence.request("broker", &control("fence"), true).unwrap();
        server.check().unwrap();
        assert_eq!(fence.request("broker", &control("release"), true).unwrap()["status"], "released");
        server.check().unwrap();
        fence.require_admission().unwrap();
        request(&mut stream);
        assert_eq!(failure(&mut server), "peer_exited");
        assert!(matches!(server.completed.as_ref(), Some(PolicyExit::Failed(_))));
        assert_eq!(server.stop_after_fence().unwrap_err(), "peer_exited");
        root.cleaned();
    }


    #[test]
    fn secondary_cleanup_diagnostics_are_bounded_single_line_codes() {
        let secondary = format!("{}\nforged log line\r\t", "x".repeat(100_000));
        let diagnostic = policy_cleanup_diagnostic(&secondary);
        assert_eq!(diagnostic, "policy_server_cleanup_failed: policy_server_failure");
        assert!(diagnostic.len() <= 64);
        assert!(diagnostic.chars().all(|c| c.is_ascii_graphic() || c == ' '));
        assert_eq!(policy_shutdown_result(Err("original_failure".into()), Err(secondary)).unwrap_err(), "original_failure");
        for error in ["policy_server_stop_timeout", "policy_server_panicked", "policy_server_stopped", "peer_exited", "unready"] {
            let diagnostic = policy_cleanup_diagnostic(error);
            assert!(diagnostic.len() <= 64 && diagnostic.ends_with(error));
        }
    }


    #[test]
    fn cancellation_never_hides_rejected_peer_or_timeout_failures() {
        use ipc::online::PolicyServeError;
        for error in ["callback_failure", "schema_invalid", "peer_exited"] {
            assert!(matches!(classify_policy_result(Err(PolicyServeError::Rejected(error.into())), true),
                Err(PolicyExit::Failed(actual)) if actual == error));
        }
        assert!(matches!(classify_policy_result(Err(PolicyServeError::Peer("peer_exited".into())), true),
            Err(PolicyExit::PeerExited)));
        for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock, std::io::ErrorKind::PermissionDenied] {
            assert!(matches!(classify_policy_result(Err(PolicyServeError::Transport(kind.into())), true),
                Err(PolicyExit::Failed(_))));
        }
        for kind in [std::io::ErrorKind::UnexpectedEof, std::io::ErrorKind::BrokenPipe, std::io::ErrorKind::ConnectionReset] {
            assert!(classify_policy_result(Err(PolicyServeError::Transport(kind.into())), true).is_ok());
            assert!(matches!(classify_policy_result(Err(PolicyServeError::Transport(kind.into())), false),
                Err(PolicyExit::Failed(_))));
        }
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn cancellation_racing_callback_failure_preserves_the_failure() {
        let root = Scratch::new();
        let (entered, seen) = mpsc::channel();
        let (release, held) = mpsc::channel();
        let mut server = PolicyServer::start(&root.socket(), &peer(std::process::id()), move || {
            entered.send(()).unwrap();
            let _ = held.recv_timeout(Duration::from_secs(3));
            Err("callback_raced_cancellation".into())
        }).unwrap();
        let mut stream = UnixStream::connect(root.socket()).unwrap();
        request(&mut stream);
        seen.recv_timeout(Duration::from_secs(1)).unwrap();
        server.cancel();
        release.send(()).unwrap();
        assert_eq!(failure(&mut server), "callback_raced_cancellation");
        assert_eq!(server.stop().unwrap_err(), "callback_raced_cancellation");
        root.cleaned();
    }

    struct ChildPeer {
        child: std::process::Child,
        input: std::process::ChildStdin,
        output: std::process::ChildStdout,
    }
    impl ChildPeer {
        fn start(path: &Path) -> Self {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["policy_lifetime_fixture_child", "--nocapture"])
                .env("CLIMAX_POLICY_CHILD_SOCKET", path)
                .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
                .spawn().unwrap();
            Self { input: child.stdin.take().unwrap(), output: child.stdout.take().unwrap(), child }
        }
        fn command(&mut self, byte: u8) { self.input.write_all(&[byte]).unwrap(); self.input.flush().unwrap(); }
        fn acknowledge_close(&mut self) {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut output = Vec::new();
            while !output.windows(b"POLICY_CHILD_CLOSED".len()).any(|v| v == b"POLICY_CHILD_CLOSED") {
                assert!(Instant::now() < deadline, "child close acknowledgement deadline");
                let mut fds = [rustix::event::PollFd::new(&self.output, rustix::event::PollFlags::IN)];
                let timeout = rustix::event::Timespec { tv_sec: 0, tv_nsec: 100_000_000 };
                if rustix::event::poll(&mut fds, Some(&timeout)).unwrap() == 0 { continue; }
                let mut bytes = [0; 1024];
                let n = self.output.read(&mut bytes).unwrap();
                assert!(n > 0, "child exited before close acknowledgement");
                output.extend_from_slice(&bytes[..n]);
                assert!(output.len() <= 16 * 1024, "child output bound");
            }
        }
        fn exit(&mut self) {
            self.command(b'x');
            wait_for(|| self.child.try_wait().unwrap().is_some());
            assert!(self.child.wait().unwrap().success());
        }
    }
    impl Drop for ChildPeer {
        fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); }
    }

    #[test]
    fn policy_lifetime_fixture_child() {
        let Some(path) = std::env::var_os("CLIMAX_POLICY_CHILD_SOCKET") else { return; };
        let mut input = std::io::stdin();
        let mut command = [0];
        input.read_exact(&mut command).unwrap();
        assert_eq!(command[0], b'c');
        let mut stream = UnixStream::connect(path).unwrap();
        input.read_exact(&mut command).unwrap();
        match command[0] {
            b'c' => {},
            b't' => stream.write_all(&[0, 0]).unwrap(),
            b'p' => {
                let raw = canonical(&json!({"schema":"unsupported-policy-fixture","nonce":raw_digest(b"fixture")})).unwrap();
                stream.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
                stream.write_all(&raw).unwrap();
                stream.write_all(&0u32.to_be_bytes()).unwrap();
            }
            b'v' => request(&mut stream),
            _ => panic!("invalid policy child command"),
        }
        drop(stream);
        std::io::stdout().write_all(b"POLICY_CHILD_CLOSED\n").unwrap();
        std::io::stdout().flush().unwrap();
        // A separate pipe keeps this exact pinned process alive after EOF.
        input.read_exact(&mut command).unwrap();
        assert_eq!(command[0], b'x');
    }

    #[test]
    #[ignore = "requires non-root Linux and a socket-capable protected test root"]
    fn clean_close_before_process_exit_retires_but_truncation_protocol_and_callback_do_not() {
        for mode in [b'c', b't', b'p', b'v'] {
            let root = Scratch::new();
            let mut child = ChildPeer::start(&root.socket());
            let mut server = PolicyServer::start(&root.socket(), &peer(child.child.id()),
                || Err("child_callback_failure".into())).unwrap();
            child.command(b'c');
            accepted(&mut server);
            let mut fence = ipc::safe_update::Fence::default();
            assert_eq!(fence.request("broker", &control("fence"), true).unwrap()["status"], "fenced");
            child.command(mode);
            child.acknowledge_close();
            let original = failure(&mut server);
            server.peer.as_ref().unwrap().alive().unwrap();
            assert!(fence.require_admission().is_err());
            assert!(server.stop_after_fence().is_err(), "a live peer cannot retire a failed worker");
            if mode == b'c' {
                assert!(matches!(server.completed.as_ref(), Some(PolicyExit::BoundaryClosed(_))));
            } else {
                assert!(matches!(server.completed.as_ref(), Some(PolicyExit::Failed(_))));
            }
            child.exit();
            assert_eq!(fence.request("broker", &control("stop"), true).unwrap()["status"], "stopping");
            if mode == b'c' {
                server.stop_after_fence().unwrap();
                assert!(matches!(server.completed.as_ref(), Some(PolicyExit::BoundaryClosed(_))));
            } else {
                assert_eq!(server.stop_after_fence().unwrap_err(), original);
            }
            root.cleaned();
        }
    }

}

#[cfg(test)]
#[path = "production_model1_idle_tests.rs"]
mod idle_maintenance_tests;
