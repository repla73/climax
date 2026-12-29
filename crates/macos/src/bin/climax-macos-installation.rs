use climax_contracts::canonical::{canonical, parse};
use climax_macos::{HOST_USER, Installation};
use serde_json::json;
use std::{fs, io::Write, path::Path};

fn read(path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err("absolute_path_required".into());
    }
    let bytes = fs::read(path)?;
    if bytes.len() > 1_048_576 {
        return Err("bounds_exceeded".into());
    }
    Ok(bytes)
}

fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 || args[1] != "--capture-host-user" {
        return Err(
            "usage: climax-macos-installation --capture-host-user COMPONENTS_JSON SERVICE_JSON"
                .into(),
        );
    }
    let components = parse(&read(&args[2])?)?;
    let service = parse(&read(&args[3])?)?;
    let measured = climax_macos::measure()?;
    let uid = measured["identity"]["uid"]
        .as_u64()
        .ok_or("macos_identity_unavailable")?;
    if uid == 0 {
        return Err("nonprivileged_only".into());
    }
    let installation = Installation::capture(
        HOST_USER,
        json!({"ref":format!("uid-{uid}"),"generation":"1"}),
        components,
        service,
    )?;
    let output = json!({"installation":installation.value(),"profile":installation.profile()?});
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&canonical(&output)?)?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("climax-macos-installation: {error}");
        std::process::exit(2);
    }
}
