//! Closed, process-local failure observation. Never authorization or recovery input.
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Stage { Handshake, Publication, Application, Resolve, Applied, AppliedEcho, Probe }
pub(super) struct Progress(AtomicU8);
impl Progress {
    pub(super) fn new() -> Self { Self(AtomicU8::new(Stage::Handshake as u8)) }
    pub(super) fn enter(&self, stage: Stage) { self.0.store(stage as u8, Ordering::Release); }
    // Called only immediately before canonical dispatch, after owner guards.
    pub(super) fn dispatched(&self) { self.0.fetch_or(128, Ordering::AcqRel); }
    fn snapshot(&self, error: &'static str) -> Diagnostic {
        let state = self.0.load(Ordering::Acquire);
        let stage = match state & 127 {
            0 => "handshake", 1 => "publication", 2 => "application", 3 => "resolve",
            4 => "applied", 5 => "applied_echo", 6 => "probe", _ => "unknown_stage",
        };
        Diagnostic { stage, error, owner_dispatch_reached: state & 128 != 0 }
    }
    pub(super) fn terminal(&self, result: &std::result::Result<climax_host_channel::Result<()>, tokio::task::JoinError>) -> Option<Diagnostic> {
        match result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(self.snapshot(closed_error(error))),
            Err(_) => Some(self.snapshot("task_failed")),
        }
    }
}
fn closed_error(error: &str) -> &'static str {
    match error {
        "stale_policy" => "stale_policy", "authentication" => "authentication",
        "authority_denied" => "authority_denied", "expired" => "expired",
        "credential_changed" => "credential_changed", "protected_path" => "protected_path",
        "protected_socket" => "protected_socket", "untrusted_time" => "untrusted_time",
        "unknown_host" => "unknown_host", "unready" => "unready", "backpressure" => "backpressure",
        "timeout" => "timeout", "disconnected" => "disconnected", "transport" => "transport",
        "protocol" => "protocol", "schema_invalid" => "schema_invalid",
        "unsupported_version" => "unsupported_version", "binding_mismatch" => "binding_mismatch",
        _ => "unclassified",
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Diagnostic {
    pub(super) stage: &'static str,
    pub(super) error: &'static str,
    pub(super) owner_dispatch_reached: bool,
}
impl Diagnostic {
    fn write(&self, target: &mut impl std::io::Write) {
        // Finite strings only; no Display/Debug from errors, tasks, peers or payloads.
        // A closed/broken diagnostic destination never changes session behavior.
        let _ = writeln!(target, "{{\"schema\":\"climax.authority-session-diagnostic/1\",\"stage\":\"{}\",\"error\":\"{}\",\"owner_dispatch_reached\":{}}}",
            self.stage, self.error, self.owner_dispatch_reached);
    }
    pub(super) fn emit(&self) { self.write(&mut std::io::stderr().lock()); }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_failure_observation_never_emits_unknown_error_or_payload() {
        let progress = Progress::new();
        progress.enter(Stage::Resolve); progress.dispatched();
        let observed = progress.terminal(&Ok(Err("secret/path\nprivate payload"))).unwrap();
        let mut bytes = Vec::new(); observed.write(&mut bytes);
        assert_eq!(observed.error, "unclassified");
        assert!(bytes.len() < 256); assert_eq!(bytes.iter().filter(|c| **c == b'\n').count(), 1);
        assert!(!String::from_utf8(bytes).unwrap().contains("secret"));
        assert!(progress.terminal(&Ok(Ok(()))).is_none());
        progress.enter(Stage::Applied);
        assert!(!progress.terminal(&Ok(Err("expired"))).unwrap().owner_dispatch_reached);
    }
    #[test]
    fn broken_diagnostic_destination_is_nonfatal() {
        struct Closed;
        impl std::io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> { Err(std::io::ErrorKind::BrokenPipe.into()) }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        Progress::new().terminal(&Ok(Err("protocol"))).unwrap().write(&mut Closed);
    }
}
