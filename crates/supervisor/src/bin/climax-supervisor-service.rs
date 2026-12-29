fn main() {
    if let Err(error) = climax_supervisor::production::entry() {
        eprintln!("climax supervisor unavailable: {error}");
        std::process::exit(1);
    }
}
