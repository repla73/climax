//! Failure-only observation, never authorization, retry or recovery input.
//! Same stderr sink as authority_model1/diagnostic.rs; no arbitrary error text.
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::control) enum Phase {
    QueryValidation, TimeAndCustody, OwnerValidation, InitialCustody, ActorBudget, ActorLookup,
    WindowAndFloor, AnswerValidity, QueryDigest,
    AnswerEncodingAndSigning, PostsignBudget, FinalCustody, LegacyResolve,
}
impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::QueryValidation => "query_validation", Self::TimeAndCustody => "time_and_custody", Self::OwnerValidation => "owner_validation",
            Self::InitialCustody => "initial_custody", Self::ActorBudget => "actor_budget",
            Self::ActorLookup => "actor_lookup", Self::WindowAndFloor => "window_and_floor",
            Self::AnswerValidity => "answer_validity",
            Self::QueryDigest => "query_digest", Self::AnswerEncodingAndSigning => "answer_encoding_and_signing",
            Self::PostsignBudget => "postsign_budget", Self::FinalCustody => "final_custody",
            Self::LegacyResolve => "legacy_resolve",
        }
    }
}
fn closed_error(error: &str) -> &'static str {
    match error {
        "writer_fenced" => "writer_fenced", "recovery_required" => "recovery_required",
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
pub(in crate::control) struct Observation {
    began: Instant, entered: Instant, phase: Phase, actors: usize,
    window: Option<(Instant, u64)>, payload_bytes: Option<usize>,
}
impl Observation {
    pub(in crate::control) fn new(actors: usize) -> Self {
        let now = Instant::now();
        Self { began: now, entered: now, phase: Phase::QueryValidation, actors,
            window: None, payload_bytes: None }
    }
    pub(in crate::control) fn enter(&mut self, phase: Phase) { self.phase = phase; self.entered = Instant::now(); }
    pub(in crate::control) fn window(&mut self, began: Instant, milliseconds: u64) { self.window = Some((began, milliseconds)); }
    pub(in crate::control) fn signed_payload(&mut self, bytes: usize) { self.payload_bytes = Some(bytes); }
    pub(in crate::control) fn failure(&self, error: &str) -> Diagnostic {
        let now = Instant::now();
        Diagnostic { phase: self.phase, error: closed_error(error), actors: self.actors,
            elapsed_us: now.duration_since(self.began).as_micros(),
            phase_elapsed_us: now.duration_since(self.entered).as_micros(),
            budget_ms: self.window.map(|(_, ms)| ms),
            budget_elapsed_us: self.window.map(|(start, _)| now.duration_since(start).as_micros()),
            signed_payload_bytes: self.payload_bytes }
    }
}
#[derive(Debug)]
pub(in crate::control) struct Diagnostic {
    pub(in crate::control) phase: Phase, pub(in crate::control) error: &'static str, pub(in crate::control) actors: usize,
    elapsed_us: u128, phase_elapsed_us: u128, budget_ms: Option<u64>,
    budget_elapsed_us: Option<u128>, pub(in crate::control) signed_payload_bytes: Option<usize>,
}
impl Diagnostic {
    fn write(&self, target: &mut impl std::io::Write) {
        // Fixed keys, closed labels and scalar measurements only. Unknown sizes stay
        // null: do not repeat encoding/validation/signing merely to observe failure.
        let _ = writeln!(target,
            "{{\"schema\":\"climax.authority-resolve-diagnostic/1\",\"phase\":\"{}\",\"error\":\"{}\",\"actors\":{},\"elapsed_us\":{},\"phase_elapsed_us\":{},\"budget_ms\":{},\"budget_elapsed_us\":{},\"signed_payload_bytes\":{}}}",
            self.phase.label(), self.error, self.actors, self.elapsed_us, self.phase_elapsed_us,
            optional(self.budget_ms), optional(self.budget_elapsed_us), optional(self.signed_payload_bytes));
    }
    pub(in crate::control) fn emit(&self) { self.write(&mut std::io::stderr().lock()); }
}
fn optional(value: Option<impl std::fmt::Display>) -> String {
    value.map(|v| v.to_string()).unwrap_or_else(|| "null".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolve_diagnostic_closed_fields_and_unknown_sizes() {
        let observed = Observation::new(32).failure("/private/key\nsecret actor payload");
        let mut bytes = Vec::new(); observed.write(&mut bytes);
        assert!(bytes.len() < 1024); assert_eq!(bytes.iter().filter(|c| **c == b'\n').count(), 1);
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["error"], "unclassified");
        assert_eq!(value["phase"], "query_validation");
        assert!(value["signed_payload_bytes"].is_null());
        assert!(value["budget_ms"].is_null());
        assert_eq!(value.as_object().unwrap().len(), 9);
        assert!(!String::from_utf8(bytes).unwrap().contains("secret"));
    }
    #[test]
    fn resolve_diagnostic_broken_sink_does_not_change_error() {
        struct Closed;
        impl std::io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> { Err(std::io::ErrorKind::BrokenPipe.into()) }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let diagnostic = Observation::new(1).failure("backpressure");
        diagnostic.write(&mut Closed);
        assert_eq!(diagnostic.error, "backpressure");
    }
}
