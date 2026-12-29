fn main() {
    if let Err(e) = climax_broker::synthetic_ipc::entry() {
        eprintln!("M06 broker: {e}");
        std::process::exit(1);
    }
}
