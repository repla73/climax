use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn cli(socket: &str, args: &[&str], input: Option<Value>) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_climax-admin"));
    cmd.arg(socket)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(v) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(v.to_string().as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
#[test]
fn authority_probe_advertises_recovery_and_compact_management_images() {
    let probe = Command::new(env!("CARGO_BIN_EXE_climax-authority"))
        .arg("--reader-capabilities").output().unwrap();
    assert!(probe.status.success());
    let (prefix, body) = probe.stdout.split_at(4);
    assert_eq!(u32::from_be_bytes(prefix.try_into().unwrap()) as usize, body.len());
    let report: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(report["domain"], "authority");
    for field in ["reads", "writes"] {
        let capabilities = report[field].as_array().unwrap();
        assert!(capabilities.contains(&json!("control-authority/2")));
        assert!(capabilities.contains(&json!("authority.management-archive/1")));
    }
    assert!(report["recovery"].as_array().unwrap().contains(&json!("authority-recovery/1")));
}

#[test]
fn released_cli_install_owner_user_revoke_and_recovery() {
    run_management(false);
}
#[test]
fn released_cli_management_only_install_owner_user_revoke_and_recovery() {
    run_management(true);
}
fn run_management(local_only: bool) {
    let root = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap())
        .join(format!("cli-{}-{local_only}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let data = root.join("installation");
    let initial = Command::new(env!("CARGO_BIN_EXE_climax-authority"))
        .args(["init", data.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(initial.status.success());
    let initial: Value = serde_json::from_slice(&initial.stdout).unwrap();
    let sockets = match std::env::var_os("CLIMAX_TEST_TMPDIR") {
        Some(dir) => PathBuf::from(dir).join(root.file_name().unwrap()),
        None => root.clone(),
    };
    if sockets != root {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&sockets).unwrap();
    }
    let socket = sockets.join("l.sock");
    let app = sockets.join("a.sock");
    let uid = (rustix::process::getuid().as_raw() + 1).to_string();
    let mut command = Command::new(env!("CARGO_BIN_EXE_climax-authority"));
    command.args(["serve", data.to_str().unwrap(), socket.to_str().unwrap()]);
    if !local_only { command.args([app.to_str().unwrap(), &uid, "direct-a"]); }
    let daemon = command.arg("0")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let daemon = Daemon(daemon);
    for _ in 0..100 {
        if socket.exists() && (local_only || app.exists()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(socket.exists());
    assert_eq!(app.exists(), !local_only);
    let socket = socket.to_str().unwrap();
    assert_eq!(
        cli(socket, &["status"], None)["installation"]["initialized"],
        false
    );
    let setup = cli(socket, &["begin-setup", "setup", "0"], None);
    let proof = json!({"transaction":"setup","claim":setup["claim"]});
    let owner = cli(
        socket,
        &["finish-setup", "finish", "1", "Owner"],
        Some(proof.clone()),
    );
    assert_eq!(cli(socket, &["inspect", "local_admissions"], None)["items"], json!([]));
    assert_eq!(
        cli(
            socket,
            &["finish-setup", "finish", "1", "Owner"],
            Some(proof)
        ),
        owner
    );
    let user = cli(socket, &["create-user", "user", "2", "New user"], None);
    assert_eq!(
        cli(socket, &["create-user", "user", "2", "New user"], None),
        user
    );
    let id = user["object_ids"][0].as_str().unwrap();
    assert_eq!(
        cli(socket, &["inspect", "access", id], None)["items"],
        json!([])
    );
    let installation = cli(socket, &["status"], None)["installation"].clone();
    let binding = json!({"schema":"climax.access-binding/1","id":"read-only","subject":{"schema":"climax.native-subject/1","authority_id":installation["authority_id"],"principal_id":id},"revision":"4","resource":{"kind":"installation","authority_id":installation["authority_id"]},"actions":["identity.self","inventory.read"],"initiator":"any","entitlement_ids":[],"assignable_actions":[]});
    let assign = cli(
        socket,
        &["assign_access", "assign", "3"],
        Some(json!({"binding":binding})),
    );
    assert_eq!(
        cli(
            socket,
            &["assign_access", "assign", "3"],
            Some(json!({"binding":binding}))
        ),
        assign
    );
    assert_eq!(
        cli(socket, &["inspect", "access", id], None)["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    cli(
        socket,
        &["revoke_access", "revoke", "4"],
        Some(json!({"binding":"read-only"})),
    );
    assert_eq!(
        cli(socket, &["inspect", "access", id], None)["items"][0]["value"]["revoked"],
        true
    );
    cli(
        socket,
        &["principal_lifecycle", "suspend", "5"],
        Some(json!({"principal":id,"status":"suspended"})),
    );
    let replacement = "37".repeat(32);
    cli(
        socket,
        &["begin-recovery", "recover", "6"],
        Some(
            json!({"old":initial["recovery"],"replacement":replacement,"reason":"isolated deterministic recovery","fence_digest":"42".repeat(32)}),
        ),
    );
    assert_eq!(
        cli(socket, &["status"], None)["installation"]["maintenance"],
        true
    );
    cli(
        socket,
        &["finish-recovery", "finish-recovery", "7"],
        Some(json!({"recovery":replacement,"revalidate":[]})),
    );
    assert_eq!(
        cli(socket, &["status"], None)["installation"]["maintenance"],
        false
    );
    drop(daemon);
    if sockets != root {
        fs::remove_dir_all(sockets).unwrap();
    }
    let status = Command::new(env!("CARGO_BIN_EXE_climax-authority"))
        .args(["recovery-status", data.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(status.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&status.stdout).unwrap()["reconciliation_required"],
        false
    );
    let backup = root.join("backup");
    let mut child = Command::new(env!("CARGO_BIN_EXE_climax-authority"))
        .args(["backup", data.to_str().unwrap(), backup.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(json!({"backup_key":"19".repeat(32)}).to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(backup.join("snapshot.aead").is_file());
    fs::remove_dir_all(root).unwrap();
}
