fn main() {
    if let Err(error) = climax_helper::workload::launcher::entry() {
        // Capacity entrypoints retain their existing diagnostic contract.
        // Ordinary workload stderr is inherited by the workload itself and
        // may be collected as command output. Never put raw launcher errors
        // into that stream; authenticated pre-start refusal uses the socket.
        let capacity = std::env::args_os().nth(1).is_some_and(|arg|
            ["--completion-installer", "--migration-capacity", "--completion-capacity"]
                .iter().any(|mode| arg == std::ffi::OsStr::new(mode)));
        if capacity {
            eprintln!("climax workload launcher refused: {error}");
        } else {
            use std::io::Write;
            let _ = writeln!(std::io::stderr().lock(), "climax workload launcher refused");
        }
        std::process::exit(125);
    }
}
