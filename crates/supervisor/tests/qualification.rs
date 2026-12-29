//! Runs only explicitly marked disposable processes, never product runtime state.
#[test]
fn direct_native_storage_recovery_and_endurance() {
    let task_root = std::path::PathBuf::from(
        std::env::var_os("CLIMAX_TEST_ROOT")
            .expect("explicit task-owned CLIMAX_TEST_ROOT required"),
    );
    assert!(task_root.is_absolute());
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = task_root.join(format!("m05-{}-{unique}", std::process::id()));
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let status = std::process::Command::new("python3")
        .arg(source.join("tools/climax/m05-qualify.py"))
        .args([
            "--supervisor",
            env!("CARGO_BIN_EXE_climax-supervisor"),
            "--fixture",
            env!("CARGO_BIN_EXE_climax-supervisor-fixture"),
            "--root",
        ])
        .arg(root)
        .status()
        .unwrap();
    assert!(status.success());
}
