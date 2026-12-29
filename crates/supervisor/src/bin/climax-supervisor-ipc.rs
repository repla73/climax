fn main() {
    if let Err(e) = climax_supervisor::ipc::entry() {
        eprintln!("M06 supervisor: {e}");
        std::process::exit(1);
    }
}
