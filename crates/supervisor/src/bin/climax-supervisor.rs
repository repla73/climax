fn main() {
    if let Err(error) = climax_supervisor::harness::entry() {
        eprintln!("M05 synthetic supervisor: {error}");
        std::process::exit(2);
    }
}
