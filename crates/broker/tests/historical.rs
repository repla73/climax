use climax_broker::decisions::settlement;
use serde_json::Value;
#[test]
fn historical_and_current_python_settlement_differential() {
    // Development test process only; no product runtime calls Python or launches work.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = std::process::Command::new("python3")
        .arg(root.join("tools/climax/m03-differential.py"))
        .output()
        .expect("Python 3.12 development oracle");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 384);
    for row in rows.as_array().unwrap() {
        assert_eq!(
            settlement(&row["facts"], &row["required"], None).unwrap(),
            row["expected"],
            "{row}"
        );
    }
    println!(
        "PASS: 384 equivalent decisions agree between original P1 Python, M01 Python and M03 Rust"
    );
}
