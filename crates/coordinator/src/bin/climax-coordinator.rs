//! Explicit development process entrance; no default state path or listener.
use climax_coordinator::{Coordinator, Snapshot};
use climax_host_channel::{Identity, SigningKey};
use std::{
    io::{self, BufRead},
    path::Path,
};
fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--help" {
        println!(
            "climax-coordinator --synthetic-create NEW_ABSOLUTE_DIRECTORY\nDevelopment-only coordinator process. Ephemeral identity; bounded stdin accepts status or stop. No listener, enrollment, host access, key loading or activation."
        );
        return Ok(());
    }
    if args.len() != 3 || args[1] != "--synthetic-create" {
        return Err("explicit synthetic task directory required; see --help".into());
    }
    let signing = SigningKey::ephemeral()?;
    let state = Snapshot::new(
        Identity {
            id: "synthetic-coordinator".into(),
            generation: "1".into(),
        },
        "synthetic-key".into(),
        signing.public_key(),
        30_000,
        100,
    );
    let coordinator = Coordinator::create_synthetic(Path::new(&args[2]), state, signing)?;
    println!(
        "{}",
        serde_json::json!({"component":"climax-coordinator","mode":"synthetic","revision":coordinator.floor().revision,"digest":coordinator.floor().digest})
    );
    let mut input = io::stdin().lock();
    loop {
        let mut bytes = Vec::new();
        let read = io::Read::take(&mut input, 65)
            .read_until(b'\n', &mut bytes)
            .map_err(|e| e.to_string())?;
        if read == 0 || bytes == b"stop\n" {
            break;
        }
        if bytes.len() > 64 || bytes != b"status\n" {
            return Err("bounded status/stop protocol required".into());
        }
        println!(
            "{}",
            serde_json::json!({"hosts":coordinator.snapshot().hosts.len(),"children":coordinator.snapshot().children.len(),"authority":"coordinator-only"})
        );
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(2);
    }
}
