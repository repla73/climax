//! Real process/credential integration using only task-owned disposable state.
#[test]
fn authenticated_broker_supervisor_integration() {
    let task_root = std::path::PathBuf::from(
        std::env::var_os("CLIMAX_TEST_ROOT").expect("task-owned CLIMAX_TEST_ROOT required"),
    );
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = task_root.join(format!("i-{unique:x}"));
    let supervisor = std::path::Path::new(env!("CARGO_BIN_EXE_climax-supervisor-ipc"));
    let broker = supervisor.with_file_name("climax-broker-ipc");
    assert!(broker.is_file(), "build all workspace binaries first");
    let status = std::process::Command::new("python3")
        .arg(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tools/climax/m06-qualify.py"),
        )
        .arg("--broker")
        .arg(broker)
        .arg("--supervisor")
        .arg(supervisor)
        .args([
            "--fixture",
            env!("CARGO_BIN_EXE_climax-supervisor-fixture"),
            "--root",
        ])
        .arg(root)
        .status()
        .unwrap();
    assert!(status.success());
}
