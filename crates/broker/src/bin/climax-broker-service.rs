fn main() {
    #[cfg(feature="migration-fault-observation")]
    if let Err(_error)=climax_broker::sqlite::startup_observation_entry() {
        eprintln!("climax broker startup observation request refused");std::process::exit(1);
    }
    #[cfg(feature="migration-fault-observation")]
    if let Err(_error)=climax_broker::sqlite::controller_observation_entry() {
        eprintln!("climax broker observation request refused");std::process::exit(1);
    }
    if let Err(error) = climax_broker::production::entry() {
        #[cfg(feature="migration-fault-observation")]
        match climax_broker::sqlite::startup_observation_refusal(&error) {
            Ok(true) => std::process::exit(1),
            Err(_) => {eprintln!("climax broker startup observation report refused");std::process::exit(1);},
            Ok(false) => (),
        }
        eprintln!("climax broker unavailable: {error}");
        std::process::exit(1);
    }
}
