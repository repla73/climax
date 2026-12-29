#[cfg(target_os = "macos")]
fn main() {
    if let Err(error) = climax_supervisor::macos_bridge::entry() {
        eprintln!("climax-supervisor-macos-bridge: {error}");
        std::process::exit(2);
    }
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("macos_unsupported_target");
    std::process::exit(2);
}
