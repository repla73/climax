//! Explicit installation/control service. No default paths or network listener.
use climax_contracts::canonical::{hex, parse, unhex};
use climax_coordinator::control::{
    ControlAuthority, LocalPeer, Secret, Time,
    providers::ReleasedProviders,
    service::{Lane, MAX_FRAME},
};
use climax_host_channel::{Result, SigningKey, require};
use climax_ipc::owned_socket::OwnedSocket;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixStream,
    },
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
mod authority_model1;
use authority_model1::{private, endpoint_peer};
mod authority_bootstrap;
mod authority_shutdown;
mod authority_owner;

/// Listener routing only. Principals, ceilings and admission remain in the one
/// existing authority store; a listener never creates native authorization.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationListeners {
    schema: String,
    applications: Vec<ApplicationListener>,
}
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationListener {
    socket: String,
    uid: u32,
    application: String,
}
impl ApplicationListeners {
    fn validate(&self, local: &str, primary: Option<&ApplicationListener>, operator: u32) -> Result<()> {
        require(self.schema == "climax.application-listeners/1"
            && !self.applications.is_empty() && self.applications.len() <= 31, "schema_invalid")?;
        let mut sockets = std::collections::BTreeSet::from([local]);
        let mut uids = std::collections::BTreeSet::from([operator]);
        let mut names = std::collections::BTreeSet::new();
        if let Some(primary) = primary {
            sockets.insert(primary.socket.as_str());
            uids.insert(primary.uid);
            names.insert(primary.application.as_str());
        }
        for row in &self.applications {
            require(Path::new(&row.socket).is_absolute()
                && !row.application.is_empty() && row.application.len() <= 128
                && row.application.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                && sockets.insert(row.socket.as_str()) && uids.insert(row.uid)
                && names.insert(row.application.as_str()), "application_listener_conflict")?;
        }
        Ok(())
    }
}

/// The management-only form starts no application lane. Configured lanes are
/// still discovered by the same live reconciliation loop after a native CAS.
struct ServeOptions {
    primary: Option<ApplicationListener>,
    uncertainty: u64,
}
fn serve_options(args: &[String], operator: u32) -> Result<ServeOptions> {
    require(args.get(1).is_some_and(|v| v == "serve") && [5, 8].contains(&args.len()), "arguments")?;
    let primary = if args.len() == 8 {
        let uid = args[5].parse().map_err(|_| "arguments")?;
        require(uid != operator, "separate_backend_uid_required")?;
        require(Path::new(&args[4]).is_absolute() && args[4] != args[3]
            && !args[6].is_empty() && args[6].len() <= 128
            && args[6].bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)), "application_listener_conflict")?;
        Some(ApplicationListener { socket: args[4].clone(), uid, application: args[6].clone() })
    } else { None };
    let uncertainty = args.last().unwrap().parse().map_err(|_| "arguments")?;
    require(uncertainty <= 60000, "untrusted_time")?;
    Ok(ServeOptions { primary, uncertainty })
}
fn primary_verifier(application: &str, primary: Option<&ApplicationListener>) -> Result<()> {
    require(primary.is_some_and(|p| application == p.application), "authentication")
}
fn check_tailscale_verifiers(value: serde_json::Value) -> Result<serde_json::Value> {
    let configuration: climax_coordinator::control::tailscale::Configurations =
        serde_json::from_value(value).map_err(|_| "schema_invalid")?;
    configuration.validate()?;
    let value = serde_json::to_value(configuration).map_err(|_| "schema_invalid")?;
    Ok(serde_json::json!({"valid":true,"configuration_sha256":climax_host_channel::hash(
        &climax_contracts::canonical::canonical(&value)?)}))
}


/// A held read-only inspection has the same request/EOF lifetime as the other
/// native inspectors. The owning cohort bounds its whole transaction; an idle
/// interval between valid checks must not drop the original snapshot/lease.
/// Every response remains independently bounded, including the initial report.
async fn inspection_protocol(
    report:&serde_json::Value,
    check:impl Fn()->Result<()>,
    input:Option<&climax_ipc::Pipe>,
    output:&climax_ipc::Pipe,
    response_timeout:Duration,
)->Result<()> {
    async fn reply(output:&climax_ipc::Pipe,value:&serde_json::Value,timeout:Duration)->Result<()> {
        tokio::time::timeout(timeout,output.write(value)).await
            .map_err(|_|"inspection_timeout")?.map_err(|_|"transport")
    }
    reply(output,report,response_timeout).await?;
    let Some(input)=input else{return Ok(())};
    loop {
        let bytes=match input.read().await {
            Ok(bytes)=>bytes,
            Err(error) if error=="ipc_eof"=>return Ok(()),
            Err(_)=>return Err("transport"),
        };
        let request=parse(&bytes)?;
        if request==serde_json::json!({"action":"release"}) {
            reply(output,&serde_json::json!({"released":true}),response_timeout).await?;
            return Ok(());
        }
        require(request==serde_json::json!({"action":"check"}),"arguments")?;
        check()?;
        reply(output,&serde_json::json!({"checked":true,"owner":report["owner"],"floor":report["floor"]}),response_timeout).await?;
    }
}

fn key(root: &Path) -> Result<SigningKey> {
    let p = root.join("signing.pk8");
    private(&p)?;
    let mut b = fs::read(p).map_err(|_| "key_unavailable")?;
    let k = SigningKey::from_pkcs8(&b);
    b.fill(0);
    k
}
fn input() -> Result<serde_json::Value> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "input")?;
    require(bytes.len() <= MAX_FRAME, "backpressure")?;
    let result = parse(&bytes);
    bytes.fill(0);
    result
}
fn secret(v: &serde_json::Value) -> Result<Secret> {
    Ok(Secret::from_bytes(
        unhex(v.as_str().ok_or("authentication")?)?
            .try_into()
            .map_err(|_| "authentication")?,
    ))
}
fn now(uncertainty_ms: u64) -> Result<Time> {
    require(uncertainty_ms <= 60000, "untrusted_time")?;
    Ok(Time {
        now_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "untrusted_time")?
            .as_millis()
            .try_into()
            .map_err(|_| "untrusted_time")?,
        uncertainty_ms,
    })
}
fn run() -> Result<()> {
    let mut args: Vec<_> = std::env::args().collect();
    if args.iter().skip(1).map(String::as_str).eq(["--reader-capabilities"]) {
        let report=serde_json::json!({"schema":"climax.reader-capabilities/1","domain":"authority",
            "store_format":"climax.authority-image-control/2",
            "reads":climax_coordinator::control::AUTHORITY_IMAGE_CAPABILITIES,
            "writes":climax_coordinator::control::AUTHORITY_IMAGE_CAPABILITIES,
            "recovery":["authority-recovery/1","configuration-adoption/1"]});
        let bytes=climax_contracts::canonical::canonical(&report)?;
        let mut stdout=std::io::stdout().lock();
        stdout.write_all(&(bytes.len() as u32).to_be_bytes()).and_then(|_|stdout.write_all(&bytes)).map_err(|_|"transport")?;
        return Ok(());
    }
    if args.len() == 2 && args[1] == "--help" {
        println!(
            "climax-authority init NEW_ABSOLUTE_ROOT\nclimax-authority prepare-init ROOT PRIVATE_CUSTODY # installer: reviewed plan commitment, private custody before genesis\nclimax-authority init-prepared ROOT PRIVATE_CUSTODY # installer: exact custody commitment, no secret output\nclimax-authority prepared-control ROOT PRIVATE_CUSTODY # installer: bounded native host enrollment only\nclimax-authority check-maximum # pure native ceiling validation on stdin\nclimax-authority check-tailscale-verifiers # pure existing verifier validation on stdin; no store or LocalAPI access\nclimax-authority serve ROOT LOCAL_SOCKET CLOCK_UNCERTAINTY_MS # management/local-native only, no initial application listener\nclimax-authority serve ROOT LOCAL_SOCKET APPLICATION_SOCKET BACKEND_UID APPLICATION CLOCK_UNCERTAINTY_MS\nclimax-authority inspect ROOT [--data ABSOLUTE_DATA_ROOT] [--hold] # framed read-only native evidence; optional action:check handshake\nclimax-authority recovery-status ROOT [--data ABSOLUTE_DATA_ROOT]\nclimax-authority recover ROOT --floor-only CLOCK_UNCERTAINTY_MS [--data ABSOLUTE_DATA_ROOT] --activation ABSOLUTE_ACTIVATION_JSON # stdin: recovery,previous,selected\nclimax-authority recover ROOT REQUEST_ID REVISION CLOCK_UNCERTAINTY_MS [--data ABSOLUTE_DATA_ROOT] # stdin: old,replacement,reason,fence_digest\nclimax-authority backup ROOT NEW_BACKUP_DIRECTORY [--data ABSOLUTE_DATA_ROOT] # stdin: backup_key\nclimax-authority restore ROOT BACKUP_DIRECTORY NEW_DATA_ROOT # stdin: recovery,backup_key; stop/fence writer first\nserve also accepts trailing --host-config ABSOLUTE_JSON for one co-located enrolled Model-1 host over protected Unix mTLS, after optional --data ABSOLUTE_DATA_ROOT. Model 2 is unavailable.\nserve accepts final --application-listeners ABSOLUTE_JSON for additional isolated UID/application sockets sharing this authority. It creates no admission, principal or grant.\nserve accepts final --tailscale-config ABSOLUTE_JSON for a legacy verifier or named climax.tailscale-verifiers/1 instances, using peer-pinned LocalAPI; no provider/login/grant is created.\nserve/recover/backup/restore accept final --activation ABSOLUTE_ACTIVATION_JSON. Current configuration/provider formats require manifest-bound activation admission; absence permits configuration-free baseline authority writes only.\nserve also accepts trailing --data ABSOLUTE_DATA_ROOT for the S2 restored root.\nAn interrupted admitted restore can retry the same exact source/backup/target only when its signed RESTORE-INTENT is intact. For restore_intent_required choose a different fresh destination; do not delete or adopt the unproved root. A completed restore still needs explicit lifecycle owner rebind.\ninit returns the one-use recovery secret to the local custodian. Keep it separately.\nSockets must have pre-created, operator-owned parent directories; never use a public directory.\nThe backend must run under a distinct OS UID. No TCP, provider administration or deployment is performed."
        );
        return Ok(());
    }
    if args.len()==2 && args[1]=="check-maximum" {
        println!("{}",authority_bootstrap::check_maximum(&input()?)?);return Ok(());
    }
    if args.get(1).is_some_and(|v|v=="check-tailscale-verifiers") {
        require(args.len()==2,"arguments")?;
        println!("{}",check_tailscale_verifiers(input()?)?);return Ok(());
    }
    if args.get(1).is_some_and(|v|["prepare-init","init-prepared","prepared-control"].contains(&v.as_str())) {
        require(args.len()==4,"arguments")?;
        let value=input()?;
        let result=if args[1]=="prepare-init" {authority_bootstrap::prepare(Path::new(&args[2]),Path::new(&args[3]),&value)?}
            else if args[1]=="init-prepared" {authority_bootstrap::initialize(Path::new(&args[2]),Path::new(&args[3]),&value)?}
            else {authority_bootstrap::control(Path::new(&args[2]),Path::new(&args[3]),&value)?};
        println!("{}",serde_json::to_string(&result).map_err(|_|"schema_invalid")?);return Ok(());
    }
    require(args.len() >= 3, "arguments")?;
    let hold_inspection = args.last().is_some_and(|arg| arg == "--hold");
    if hold_inspection { args.pop(); }
    require(!hold_inspection || args[1] == "inspect", "arguments")?;
    let activation = if args.len() >= 5 && args[args.len()-2] == "--activation" {
        let path = args.pop().unwrap(); args.pop(); Some(path)
    } else { None };
    require(activation.is_none() || ["serve", "recover", "backup", "restore"].contains(&args[1].as_str()), "arguments")?;
    let application_listeners = if args.len() >= 5 && args[args.len()-2] == "--application-listeners" {
        let path = args.pop().unwrap(); args.pop(); Some(path)
    } else { None };
    require(application_listeners.is_none() || args[1] == "serve", "arguments")?;
    let tailscale_config = if args.len() >= 5 && args[args.len()-2] == "--tailscale-config" {
        let path = args.pop().unwrap(); args.pop(); Some(path)
    } else { None };
    require(tailscale_config.is_none() || args[1] == "serve", "arguments")?;
    let host_config = if args.len() >= 5 && args[args.len()-2] == "--host-config" {
        let path = args.pop().unwrap(); args.pop(); Some(path)
    } else { None };
    require(host_config.is_none() || args[1] == "serve", "arguments")?;
    let data_override = if args.len() >= 5 && args[args.len() - 2] == "--data" {
        let path = std::path::PathBuf::from(args.pop().unwrap());
        args.pop();
        Some(path)
    } else {
        None
    };
    let root = Path::new(&args[2]);
    let data = data_override.clone().unwrap_or_else(|| root.join("data"));
    if data_override.is_some() {
        private(data.parent().ok_or("protected_path")?)?;
        require(data.is_absolute(), "protected_path")?;
    }
    if args[1] == "init" {
        require(
            args.len() == 3 && root.is_absolute() && data_override.is_none(),
            "arguments",
        )?;
        let parent = root.parent().ok_or("protected_path")?;
        private(parent)?;
        fs::create_dir(root).map_err(|_| "fresh_root_required")?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))
            .map_err(|_| "protected_path")?;
        let document = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .map_err(|_| "crypto")?;
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.join("signing.pk8"))
            .map_err(|_| "key_unavailable")?;
        f.write_all(document.as_ref())
            .and_then(|_| f.sync_all())
            .map_err(|_| "key_unavailable")?;
        let (stream, _) = UnixStream::pair().map_err(|_| "authentication")?;
        let peer = LocalPeer::from_stream(&stream)?;
        let (core, recovery) = ControlAuthority::create(
            &root.join("data"),
            &root.join("protection"),
            &peer,
            key(root)?,
            Box::new(ReleasedProviders),
        )?;
        println!(
            "{}",
            serde_json::json!({"recovery":hex(recovery.expose()),"sequence":core.floor().sequence})
        );
        return Ok(());
    }
    private(root)?;
    let (stream, _) = UnixStream::pair().map_err(|_| "authentication")?;
    let peer = LocalPeer::from_stream(&stream)?;
    match args[1].as_str() {
        "inspect" => {
            require(args.len() == 3, "arguments")?;
            let inspection = ControlAuthority::inspect(&data, &root.join("protection"), &key(root)?)?;
            tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build().map_err(|_| "transport")?
                .block_on(async {
                    let output = climax_ipc::Pipe::new(std::io::stdout()).map_err(|_| "transport")?;
                    let input=if hold_inspection {Some(climax_ipc::Pipe::new(std::io::stdin()).map_err(|_|"transport")?)}else{None};
                    inspection_protocol(inspection.report(),||inspection.check(),input.as_ref(),&output,Duration::from_secs(20)).await
                })?;
            return Ok(());
        }
        "recovery-status" => {
            require(args.len() == 3, "arguments")?;
            println!(
                "{}",
                serde_json::to_string(&ControlAuthority::recovery_status(
                    &data,
                    &root.join("protection"),
                    &peer,
                    &key(root)?
                )?)
                .map_err(|_| "schema_invalid")?
            );
            return Ok(());
        }
        "backup" => {
            require(args.len() == 4, "arguments")?;
            let destination = Path::new(&args[3]);
            private(destination.parent().ok_or("protected_path")?)?;
            let v = input()?;
            require(
                v.as_object().is_some_and(|o| o.len() == 1),
                "schema_invalid",
            )?;
            let core = if let Some(path) = activation.as_deref() {
                ControlAuthority::open_admitted(&data, &root.join("protection"), key(root)?, Box::new(ReleasedProviders), Path::new(path))?
            } else {
                ControlAuthority::open(&data, &root.join("protection"), key(root)?, Box::new(ReleasedProviders))?
            };
            core.backup(&peer, destination, &secret(&v["backup_key"])?)?;
            println!("{{\"completed\":true}}");
            return Ok(());
        }
        "recover" if args.get(3).is_some_and(|v| v == "--floor-only") => {
            require(args.len() == 5, "arguments")?;
            let v = input()?;
            require(v.as_object().is_some_and(|o| o.len() == 3), "schema_invalid")?;
            let previous = serde_json::from_value(v["previous"].clone()).map_err(|_| "schema_invalid")?;
            let selected = serde_json::from_value(v["selected"].clone()).map_err(|_| "schema_invalid")?;
            let recovery = secret(&v["recovery"])?;
            let uncertainty = args[4].parse().map_err(|_| "arguments")?;
            let activation = activation.as_deref().ok_or("activation_required")?;
            let mut core = ControlAuthority::open_admitted_recovery(&data, &root.join("protection"),
                key(root)?, Box::new(ReleasedProviders), Path::new(activation))?;
            let floor = core.finish_committed_floor(&peer, &recovery, &previous, &selected, now(uncertainty)?)?;
            println!("{}", serde_json::to_string(&floor).map_err(|_| "schema_invalid")?);
            return Ok(());
        }
        "recover" => {
            require(args.len() == 6, "arguments")?;
            let v = input()?;
            require(
                v.as_object().is_some_and(|o| o.len() == 4),
                "schema_invalid",
            )?;
            let result = if let Some(path) = activation.as_deref() {
                let mut core = ControlAuthority::open_admitted_recovery(&data, &root.join("protection"), key(root)?, Box::new(ReleasedProviders), Path::new(path))?;
                core.begin_recovery(&peer, &secret(&v["old"])?, &secret(&v["replacement"])?, &args[3],
                    args[4].parse().map_err(|_| "arguments")?, v["reason"].as_str().ok_or("schema_invalid")?,
                    v["fence_digest"].as_str().ok_or("schema_invalid")?, now(args[5].parse().map_err(|_| "arguments")?)?)?
            } else {
                let (_, result) = ControlAuthority::recover(
                &data,
                &root.join("protection"),
                &peer,
                &secret(&v["old"])?,
                &secret(&v["replacement"])?,
                key(root)?,
                Box::new(ReleasedProviders),
                &args[3],
                args[4].parse().map_err(|_| "arguments")?,
                v["reason"].as_str().ok_or("schema_invalid")?,
                v["fence_digest"].as_str().ok_or("schema_invalid")?,
                now(args[5].parse().map_err(|_| "arguments")?)?,
            )?;
                result
            };
            println!(
                "{}",
                serde_json::to_string(&result).map_err(|_| "schema_invalid")?
            );
            return Ok(());
        }
        "restore" => {
            require(args.len() == 5 && (data_override.is_none() || activation.is_some()), "arguments")?;
            let destination = Path::new(&args[4]);
            private(destination.parent().ok_or("protected_path")?)?;
            let v = input()?;
            require(
                v.as_object().is_some_and(|o| o.len() == 2),
                "schema_invalid",
            )?;
            let core = if let Some(activation) = activation.as_deref() {
                ControlAuthority::restore_planned_admitted(Path::new(&args[3]), destination, &data, &root.join("protection"),
                    &peer, &secret(&v["recovery"])?, &secret(&v["backup_key"])?, key(root)?, Box::new(ReleasedProviders), Path::new(activation))?
            } else {
                ControlAuthority::restore_planned(
                Path::new(&args[3]),
                destination,
                &root.join("protection"),
                &peer,
                &secret(&v["recovery"])?,
                &secret(&v["backup_key"])?,
                key(root)?,
                Box::new(ReleasedProviders),
            )?
            };
            println!(
                "{}",
                serde_json::json!({"sequence":core.floor().sequence,"maintenance":true})
            );
            return Ok(());
        }
        _ => {}
    }
    let serving = serve_options(&args, rustix::process::getuid().as_raw())?;
    let primary = serving.primary;
    let mut applications = Vec::new();
    if let Some(path) = application_listeners {
        let path = Path::new(&path); private(path)?;
        let bytes = fs::read(path).map_err(|_| "protected_path")?;
        require(bytes.len() <= 16384, "backpressure")?;
        let additional: ApplicationListeners = serde_json::from_value(parse(&bytes)?).map_err(|_| "schema_invalid")?;
        additional.validate(&args[3], primary.as_ref(), rustix::process::getuid().as_raw())?;
        applications.extend(additional.applications);
    }
    if let Some(primary) = &primary { applications.insert(0, primary.clone()); }
    let uncertainty = serving.uncertainty;
    let bind = |path: &str, mode| -> Result<OwnedSocket> {
        OwnedSocket::bind(Path::new(path),mode).map_err(|_|"protected_socket")
    };
    let verifier: Box<dyn climax_coordinator::control::ProviderVerifier> = if let Some(path) = tailscale_config {
        let path = Path::new(&path); private(path)?;
        let bytes = fs::read(path).map_err(|_| "protected_path")?;
        require(bytes.len() <= 65536, "backpressure")?;
        let value = parse(&bytes)?;
        if value.get("schema").is_some() {
            let configurations: climax_coordinator::control::tailscale::Configurations =
                serde_json::from_value(value).map_err(|_| "schema_invalid")?;
            configurations.validate()?;
            Box::new(configurations)
        } else {
            // Retain the exact legacy one-primary-application startup contract.
            require(bytes.len() <= 4096, "backpressure")?;
            let configuration: climax_coordinator::control::tailscale::Configuration =
                serde_json::from_value(value).map_err(|_| "schema_invalid")?;
            primary_verifier(&configuration.application, primary.as_ref())?;
            configuration.validate()?;
            Box::new(climax_coordinator::control::tailscale::Providers(configuration))
        }
    } else { Box::new(ReleasedProviders) };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| "transport")?;
    runtime.block_on(async {
        let shutdown = authority_shutdown::Shutdown::install()?;
        let mut core = if let Some(path) = activation.as_deref() {
            ControlAuthority::open_admitted(&data, &root.join("protection"), key(root)?, verifier, Path::new(path))?
        } else { ControlAuthority::open(&data, &root.join("protection"), key(root)?, verifier)? };
        let mut sockets = vec![(bind(&args[3], 0o600)?, None)];
        for config in applications {
            sockets.push((bind(&config.socket, 0o660)?, Some(config)));
        }
        let host = host_config.as_deref().map(authority_model1::Endpoint::open).transpose()?;
        authority_owner::serve(&mut core, sockets, host, shutdown, uncertainty).await
    })
}

fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(2)
    }
}

#[cfg(test)]
mod tailscale_verifier_check_tests {
    use super::*;
    use serde_json::{Value, json};
    fn config() -> Value {
        json!({"schema":"climax.tailscale-verifiers/1","instances":{"tail-a":{
            "socket_path":"/run/tailscale/tailscaled.sock","owner_uid":0,"issuer":"tailnet-a",
            "client":"tailnet-a","application":"tail-app","max_session_ms":60000}}})
    }
    #[test]
    fn pure_check_uses_existing_verifier_without_store_or_localapi() {
        let value=config();let original=value.clone();
        let result=check_tailscale_verifiers(value.clone()).unwrap();
        assert_eq!(result,json!({"valid":true,"configuration_sha256":climax_host_channel::hash(
            &climax_contracts::canonical::canonical(&original).unwrap())}));
        assert_eq!(value,original);
        assert!(check_tailscale_verifiers(json!({"schema":"climax.tailscale-verifiers/1","instances":{}})).is_ok());
    }
    #[test]
    fn pure_check_rejects_unsupported_shape_context_collision_and_bounds() {
        for (field,bad) in [("socket_path",json!("relative")),("owner_uid",json!(-1)),
            ("max_session_ms",json!(999)),("max_session_ms",json!(300001)),("issuer",json!("")),
            ("application",json!("*")),("principal",json!("cannot-inject"))] {
            let mut value=config();value["instances"]["tail-a"][field]=bad;
            assert!(check_tailscale_verifiers(value).is_err(),"{field}");
        }
        let mut value=config();value["instances"]["other"]=value["instances"]["tail-a"].clone();
        assert!(check_tailscale_verifiers(value).is_err());
        let mut value=config();value["schema"]=json!("climax.tailscale-verifiers/999");
        assert!(check_tailscale_verifiers(value).is_err());
        let mut value=config();value["target"]=json!("/arbitrary");
        assert!(check_tailscale_verifiers(value).is_err());
    }
}

#[cfg(test)]
mod application_listener_tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<String> { values.iter().map(|s| (*s).into()).collect() }
    #[test]
    fn management_only_form_has_no_fabricated_application() {
        let options = serve_options(&args(&["authority", "serve", "/authority", "/ipc/local", "0"]), 1000).unwrap();
        assert!(options.primary.is_none());
        assert_eq!(options.uncertainty, 0);
        assert_eq!(primary_verifier("app", options.primary.as_ref()), Err("authentication"));
        for malformed in [
            args(&["authority", "serve", "/authority", "/ipc/local"]),
            args(&["authority", "serve", "/authority", "/ipc/local", "0", "app"]),
            args(&["authority", "serve", "/authority", "/ipc/local", "60001"]),
            args(&["authority", "other", "/authority", "/ipc/local", "0"]),
        ] { assert!(serve_options(&malformed, 1000).is_err()); }
    }
    #[test]
    fn explicit_application_form_keeps_peer_and_verifier_binding() {
        let valid = args(&["authority", "serve", "/authority", "/ipc/local", "/ipc/app", "1001", "app", "10"]);
        let options = serve_options(&valid, 1000).unwrap();
        let primary = options.primary.as_ref().unwrap();
        assert_eq!((primary.uid, primary.application.as_str(), options.uncertainty), (1001, "app", 10));
        assert!(primary_verifier("app", Some(primary)).is_ok());
        assert_eq!(primary_verifier("other", Some(primary)), Err("authentication"));
        for (index, value) in [(5, "1000"), (5, "not-a-uid"), (4, "/ipc/local"), (4, "relative"), (6, ""), (6, "app:foreign")] {
            let mut bad = valid.clone(); bad[index] = value.into();
            assert!(serve_options(&bad, 1000).is_err());
        }
    }
    #[test]
    fn optional_primary_accepts_all_eight_isolated_provider_lane_subsets() {
        let providers = ["openai", "cloudflare", "tailscale"];
        for mask in 0..8 {
            let rows: Vec<_> = providers.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(i, name)| ApplicationListener { socket: format!("/ipc/{name}"), uid: 1100+i as u32, application: (*name).into() }).collect();
            let primary = rows.first();
            if rows.len() > 1 {
                let others = ApplicationListeners { schema:"climax.application-listeners/1".into(), applications:rows[1..].to_vec() };
                assert!(others.validate("/ipc/local", primary, 1000).is_ok());
            }
            if mask == 0 { assert!(primary.is_none()); }
            if !rows.is_empty() {
                let named = ApplicationListeners { schema:"climax.application-listeners/1".into(), applications:rows };
                assert!(named.validate("/ipc/local", None, 1000).is_ok());
                assert!(named.validate("/ipc/local", None, named.applications[0].uid).is_err());
            }
        }
    }
    #[test]
    fn additional_listeners_preserve_distinct_os_and_application_boundaries() {
        let primary = ApplicationListener { socket:"/ipc/a".into(), uid:1001, application:"a".into() };
        let good = serde_json::json!({"schema":"climax.application-listeners/1","applications":[
            {"socket":"/ipc/b","uid":1002,"application":"b"},
            {"socket":"/ipc/c","uid":1003,"application":"c"}]});
        let parse_config = |v| serde_json::from_value::<ApplicationListeners>(v).unwrap();
        assert!(parse_config(good.clone()).validate("/ipc/local", Some(&primary), 0).is_ok());
        for (field, value) in [("uid",serde_json::json!(0)),("uid",serde_json::json!(1001)),
            ("application",serde_json::json!("a")),("socket",serde_json::json!("/ipc/a")),
            ("socket",serde_json::json!("/ipc/local")),("socket",serde_json::json!("relative"))] {
            let mut bad=good.clone(); bad["applications"][0][field]=value;
            assert!(parse_config(bad).validate("/ipc/local", Some(&primary), 0).is_err());
        }
        let mut bad=good.clone();bad["applications"][1]=bad["applications"][0].clone();
        assert!(parse_config(bad).validate("/ipc/local", Some(&primary), 0).is_err());
        let mut bad=good;bad["applications"][0]["principal"]=serde_json::json!("owner");
        assert!(serde_json::from_value::<ApplicationListeners>(bad).is_err());
    }
}

#[cfg(test)]
mod inspection_protocol_tests {
    use super::*;
    use serde_json::{Value,json};
    use std::{fs::File,path::PathBuf,process::{Child,Command,Stdio},time::Instant};
    struct ChildInspection {root:PathBuf,child:Child,reader:std::process::ChildStderr,report:Value}
    fn write_frame(writer:&mut impl Write,value:&Value) {
        let raw=climax_contracts::canonical::canonical(value).unwrap();
        writer.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();writer.write_all(&raw).unwrap();writer.flush().unwrap();
    }
    fn read_frame(reader:&mut impl Read)->Value {
        let mut prefix=[0;4];reader.read_exact(&mut prefix).unwrap();let length=u32::from_be_bytes(prefix) as usize;
        assert!((1..=climax_ipc::MAX_FRAME).contains(&length));let mut raw=vec![0;length];reader.read_exact(&mut raw).unwrap();parse(&raw).unwrap()
    }
    impl ChildInspection {
        fn new(native:bool)->Self {
            let parent=if native{PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("qualified disposable filesystem"))}else{std::env::temp_dir()};
            static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
            let root=parent.join(format!("authority-inspection-protocol-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
            Self::at(root,native)
        }
        fn at(root:PathBuf,native:bool)->Self {
            fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
            if native {
                let document=aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
                let key=SigningKey::from_pkcs8(document.as_ref()).unwrap();
                fs::write(root.join("signing.pk8"),document.as_ref()).unwrap();fs::set_permissions(root.join("signing.pk8"),fs::Permissions::from_mode(0o600)).unwrap();
                let (peer_socket,_)=UnixStream::pair().unwrap();let peer=LocalPeer::from_stream(&peer_socket).unwrap();
                drop(ControlAuthority::create(&root.join("data"),&root.join("protection"),&peer,key,Box::new(ReleasedProviders)).unwrap());
            } else {
                fs::create_dir(root.join("data")).unwrap();fs::set_permissions(root.join("data"),fs::Permissions::from_mode(0o700)).unwrap();
                for (name,bytes) in [("writer.lock",b"".as_slice()),("coordinator.sqlite3",b"private snapshot protocol fixture".as_slice())] {
                    fs::write(root.join("data").join(name),bytes).unwrap();fs::set_permissions(root.join("data").join(name),fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
            let mut child=Command::new(std::env::current_exe().unwrap()).args(["--exact","inspection_protocol_tests::process_child","--nocapture"])
                .env("CLIMAX_INSPECT_PROTOCOL_CHILD",&root).env("CLIMAX_INSPECT_PROTOCOL_NATIVE",if native{"1"}else{"0"})
                .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
            let mut reader=child.stderr.take().unwrap();let report=read_frame(&mut reader);
            Self{root,child,reader,report}
        }
        fn check(&mut self) {
            write_frame(self.child.stdin.as_mut().unwrap(),&json!({"action":"check"}));
            assert_eq!(read_frame(&mut self.reader),json!({"checked":true,"owner":self.report["owner"],"floor":self.report["floor"]}));
        }
        fn held(&self) {assert!(File::open(self.root.join("data/writer.lock")).unwrap().try_lock().is_err());}
        fn finish(&mut self,expected:&str) {
            let deadline=Instant::now()+Duration::from_secs(5);
            while self.child.try_wait().unwrap().is_none() {assert!(Instant::now()<deadline,"inspection child must terminate boundedly");std::thread::sleep(Duration::from_millis(5));}
            assert!(self.child.wait().unwrap().success());
            assert_eq!(fs::read_to_string(self.root.join("result")).unwrap(),expected);
            File::open(self.root.join("data/writer.lock")).unwrap().try_lock().unwrap();
            if self.root.join("protection/writer.lock").exists(){File::open(self.root.join("protection/writer.lock")).unwrap().try_lock().unwrap();}
        }
    }
    impl Drop for ChildInspection {fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();let _=fs::remove_dir_all(&self.root);}}
    #[test]
    fn process_child() {
        let Some(root)=std::env::var_os("CLIMAX_INSPECT_PROTOCOL_CHILD") else{return};let root=PathBuf::from(root);
        let native=std::env::var("CLIMAX_INSPECT_PROTOCOL_NATIVE").unwrap()=="1";
        let runtime=tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build().unwrap();
        let result=runtime.block_on(async {
            let input=climax_ipc::Pipe::new(std::io::stdin()).unwrap();
            // A separate inherited pipe avoids Rust test-harness stdout text;
            // production uses exactly this protocol function on stdout.
            let output=climax_ipc::Pipe::new(std::io::stderr()).unwrap();
            if native {
                let inspection=ControlAuthority::inspect(&root.join("data"),&root.join("protection"),&key(&root).unwrap()).unwrap();
                inspection_protocol(inspection.report(),||inspection.check(),Some(&input),&output,Duration::from_millis(500)).await
            } else {
                let inspection=climax_ipc::production::ReadSnapshot::open(&root.join("data"),"coordinator.sqlite3").unwrap();
                let report=json!({"schema":"climax.authority-inspection/1","owner":{"fixture":"actual-read-snapshot"},"floor":{"sequence":0,"digest":"0".repeat(64)},"snapshot":inspection.binding()});
                inspection_protocol(&report,||inspection.check().map_err(|_|"snapshot_inconclusive"),Some(&input),&output,Duration::from_millis(500)).await
            }
        });
        fs::write(root.join("result"),result.err().unwrap_or("ok")).unwrap();
    }
    #[test]
    fn held_protocol_multiple_checks_release_and_eof_keep_one_original_snapshot() {
        for release in [true,false] {
            let mut child=ChildInspection::new(false);child.held();child.check();child.held();child.check();child.held();child.check();
            if release {write_frame(child.child.stdin.as_mut().unwrap(),&json!({"action":"release"}));assert_eq!(read_frame(&mut child.reader),json!({"released":true}));}
            else {drop(child.child.stdin.take());}
            child.finish("ok");
        }
    }
    #[test]
    fn held_protocol_bad_request_and_changed_snapshot_release_original_lease() {
        let mut child=ChildInspection::new(false);child.check();
        write_frame(child.child.stdin.as_mut().unwrap(),&json!({"action":"unknown"}));child.finish("arguments");
        let mut child=ChildInspection::new(false);child.check();
        fs::write(child.root.join("data/coordinator.sqlite3"),b"changed by adversarial test").unwrap();
        write_frame(child.child.stdin.as_mut().unwrap(),&json!({"action":"check"}));child.finish("snapshot_inconclusive");
    }
    #[test]
    fn held_protocol_idle_and_partial_frames_keep_lease_until_parent_eof() {
        for partial in [false,true] {
            let mut child=ChildInspection::new(false);child.held();child.check();
            // The child's response budget is 500ms. An idle session, including
            // a partial frame, must survive beyond it without renewing custody.
            if partial {child.child.stdin.as_mut().unwrap().write_all(&[0,0,0,20,b'{']).unwrap();}
            std::thread::sleep(Duration::from_millis(750));
            assert!(child.child.try_wait().unwrap().is_none());child.held();
            if !partial {child.check();child.held();}
            drop(child.child.stdin.take());child.finish("ok");
        }
    }
    #[test]
    fn held_protocol_blocked_report_write_remains_bounded() {
        let runtime=tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build().unwrap();
        runtime.block_on(async {
            let (_reader,writer)=std::io::pipe().unwrap();
            let flags=rustix::fs::fcntl_getfl(&writer).unwrap();
            rustix::fs::fcntl_setfl(&writer,flags|rustix::fs::OFlags::NONBLOCK).unwrap();
            // Fill the actual kernel pipe; do not assume its configured capacity.
            loop {match rustix::io::write(&writer,&[0_u8;4096]) {
                Ok(n)=>assert!(n>0),
                Err(rustix::io::Errno::AGAIN)=>break,
                Err(error)=>panic!("pipe fill: {error}"),
            }}
            // A final short write also fills any remainder below PIPE_BUF.
            loop {match rustix::io::write(&writer,&[0_u8;1]) {
                Ok(n)=>assert_eq!(n,1),
                Err(rustix::io::Errno::AGAIN)=>break,
                Err(error)=>panic!("pipe remainder: {error}"),
            }}
            let output=climax_ipc::Pipe::new(writer).unwrap();
            let report=json!({"blocked":true});
            assert_eq!(inspection_protocol(&report,||Ok(()),None,&output,Duration::from_millis(25)).await,
                Err("inspection_timeout"));
        });
    }
    #[test]
    #[ignore="requires native qualified disposable ext4/xfs/btrfs scratch"]
    fn native_authority_held_protocol_checks_release_and_eof() {
        for release in [true,false] {
            let mut child=ChildInspection::new(true);child.held();child.check();child.check();child.check();
            if release {write_frame(child.child.stdin.as_mut().unwrap(),&json!({"action":"release"}));assert_eq!(read_frame(&mut child.reader),json!({"released":true}));}
            else {drop(child.child.stdin.take());}
            child.finish("ok");
        }
    }
}
