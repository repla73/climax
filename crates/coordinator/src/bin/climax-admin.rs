//! Headless client: typed operations over the local protected service, never DB edits.
use climax_contracts::canonical::{canonical, parse};
use climax_coordinator::control::service::{MAX_FRAME, Request};
use climax_host_channel::{Result, require};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::Path,
    time::Duration,
};
fn input() -> Result<Value> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "input")?;
    require(bytes.len() <= MAX_FRAME, "backpressure")?;
    let value = parse(&bytes);
    bytes.fill(0);
    value
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--help" {
        println!(
            "climax-admin SOCKET status\nclimax-admin SOCKET derive-profile PRINCIPAL # stdin: installer-produced installed-profile-source/1\nclimax-admin SOCKET config-show\nclimax-admin SOCKET config-validate # stdin: configuration/3\nclimax-admin SOCKET config-import REQUEST_ID REVISION # stdin: configuration\nclimax-admin SOCKET config-apply REQUEST_ID REVISION INSTANCE DESIRED_REVISION\nclimax-admin SOCKET inspect VIEW [PRINCIPAL_OR_HOST|-] [AFTER_ID]\nclimax-admin SOCKET begin-setup REQUEST_ID REVISION\nclimax-admin SOCKET finish-setup REQUEST_ID REVISION NAME   # stdin: transaction,claim\nclimax-admin SOCKET create-user REQUEST_ID REVISION NAME [human|service]\nclimax-admin SOCKET OPERATION REQUEST_ID REVISION          # stdin: typed operation fields\nOperations: configure, authorize_connection, configuration_applied, admit_local_application, revoke_local_application, principal_lifecycle, membership_lifecycle, link_login, revoke_login, add_provider, rotate_provider, replace_provider, retire_provider, application_generation, assign_access, revoke_access, create_entitlement, revoke_entitlement, begin_host_enrollment, register_host, revoke_host, set_mode, revoke_session, enter_maintenance, exit-maintenance (stdin: entered_by and entry_request_id), prepare_relocation, begin-recovery, finish-recovery.\nViews: configuration, local_admissions, self, installation, enrollment, principals, links, providers, access, entitlements, sessions, hosts, application.\nUse the same request ID, revision and exact body to reconcile lost replies. Secret inputs use stdin, never arguments. No automatic effect retries."
        );
        return Ok(());
    }
    require(args.len() >= 3, "arguments")?;
    let arg = |i| args.get(i).map(String::as_str).ok_or("arguments");
    let rev = || -> Result<u64> { arg(4)?.parse().map_err(|_| "arguments") };
    let body = match args[2].as_str() {
        "status" => json!({"command":"status"}),
        "derive-profile" => json!({"command":"derive_installed_profile","source":input()?,"principal":arg(3)?}),
        "config-show" => json!({"command":"inspect","view":"configuration","principal":null,"after":null}),
        "config-validate" => json!({"command":"validate_configuration","configuration":input()?}),
        "config-import" => json!({"command":"manage","request_id":arg(3)?,"expected_revision":rev()?,
            "mutation":{"operation":"configure","configuration":input()?}}),
        "config-apply" => json!({"command":"manage","request_id":arg(3)?,"expected_revision":rev()?,
            "mutation":{"operation":"configuration_applied","component":arg(5)?,
                "desired_revision":arg(6)?.parse::<u64>().map_err(|_|"arguments")?,"error":null}}),
        "inspect" => {
            json!({"command":"inspect","view":arg(3)?,"principal":args.get(4).filter(|s|s.as_str()!="-"),"after":args.get(5)})
        }
        "begin-setup" => {
            json!({"command":"begin_setup","request_id":arg(3)?,"expected_revision":rev()?})
        }
        "finish-setup" => {
            let mut v = input()?;
            let o = v.as_object_mut().ok_or("schema_invalid")?;
            o.insert("command".into(), json!("finish_setup"));
            o.insert("request_id".into(), json!(arg(3)?));
            o.insert("expected_revision".into(), json!(rev()?));
            o.insert("display_name".into(), json!(arg(5)?));
            v
        }
        "create-user" => {
            json!({"command":"manage","request_id":arg(3)?,"expected_revision":rev()?,"mutation":{"operation":"create_principal","kind":args.get(6).map(String::as_str).unwrap_or("human"),"display_name":arg(5)?}})
        }
        "begin-recovery" | "finish-recovery" | "exit-maintenance" => {
            let mut v = input()?;
            let o = v.as_object_mut().ok_or("schema_invalid")?;
            o.insert("command".into(), json!(args[2].replace('-', "_")));
            o.insert("request_id".into(), json!(arg(3)?));
            o.insert("expected_revision".into(), json!(rev()?));
            v
        }
        op => {
            let mut mutation = input()?;
            require(mutation.get("operation").is_none(), "schema_invalid")?;
            mutation
                .as_object_mut()
                .ok_or("schema_invalid")?
                .insert("operation".into(), json!(op));
            json!({"command":"manage","request_id":arg(3)?,"expected_revision":rev()?,"mutation":mutation})
        }
    };
    let request = json!({"schema":"climax.control-service/1","session":null,"body":body});
    let _: Request = serde_json::from_value(request.clone()).map_err(|_| "schema_invalid")?;
    let p = Path::new(&args[1]);
    require(p.is_absolute(), "protected_path")?;
    let parent = p.parent().ok_or("protected_path")?;
    let m = std::fs::symlink_metadata(parent).map_err(|_| "protected_path")?;
    require(
        m.is_dir()
            && !m.file_type().is_symlink()
            && m.mode() & 0o022 == 0
            && std::fs::canonicalize(parent).map_err(|_| "protected_path")? == parent,
        "protected_path",
    )?;
    let mut stream = UnixStream::connect(p).map_err(|_| "transport")?;
    let peer = rustix::net::sockopt::socket_peercred(&stream).map_err(|_| "authentication")?;
    require(peer.uid.as_raw() == m.uid(), "authentication")?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "transport")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "transport")?;
    let mut bytes = canonical(&request)?;
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(&bytes))
        .map_err(|_| "delivery_unconfirmed")?;
    bytes.fill(0);
    let mut size = [0; 4];
    stream
        .read_exact(&mut size)
        .map_err(|_| "delivery_unconfirmed")?;
    let n = u32::from_be_bytes(size) as usize;
    require(n <= MAX_FRAME, "backpressure")?;
    let mut response = vec![0; n];
    stream
        .read_exact(&mut response)
        .map_err(|_| "delivery_unconfirmed")?;
    let v = parse(&response)?;
    response.fill(0);
    if v.get("error").is_some() {
        eprintln!("{}", v["error"].as_str().unwrap_or("request_failed"));
        return Err("request_failed");
    }
    println!("{}", v["ok"]);
    Ok(())
}
fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(2)
    }
}
