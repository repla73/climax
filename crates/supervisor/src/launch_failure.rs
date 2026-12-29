//! Fixed diagnostic projection; not an authority, receipt or cleanup proof.
use serde_json::{Value, json};
use std::{fmt::Display, io::{self, Write}};

pub(crate) type LaunchResult<T> = std::result::Result<T, LaunchFailure>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LaunchFailure {
    pub(crate) stage: &'static str,
    category: &'static str,
    errno: Option<i32>,
    // Process-local evidence only. Never inferred from a diagnostic label.
    excluded: bool,
}

impl LaunchFailure {
    pub(crate) fn fixed(stage: &'static str, category: &'static str) -> Self {
        Self { stage, category, errno: None, excluded: false }
    }

    // A domain error may contain arbitrary strings. Only literal matches cross
    // this boundary. Never parse display strings for an errno or echo them.
    pub(crate) fn at<E: Display>(stage: &'static str) -> impl FnOnce(E) -> Self {
        move |error| {
            let category = match error.to_string().as_str() {
                "authority_denied" => "authority_denied",
                "invalid_transition" => "invalid_transition",
                "workload_deployment_required" | "workload_deployment_changed"
                | "workload_current_release_binding" | "workload_launcher_changed"
                | "workload_host_runtime_changed" | "runtime_host_refresh_required"
                | "custody_changed" => "deployment_changed",
                "workload_authorization_required" => "authorization_required",
                "native_pid_missing" => "native_pid_missing",
                "native_parent_mismatch" => "native_parent_mismatch",
                "native_pipe_missing" => "native_pipe_missing",
                "synthetic_pidfd_failure" | "synthetic_native_identity_failure" => "injected_setup_failure",
                "binding_mismatch" | "workload_start_authentication" => "binding_mismatch",
                _ => "other",
            };
            Self::fixed(stage, category)
        }
    }

    pub(crate) fn io_at(stage: &'static str) -> impl FnOnce(io::Error) -> Self {
        move |error| {
            let category = match error.kind() {
                io::ErrorKind::UnexpectedEof => "unexpected_eof",
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timeout",
                io::ErrorKind::PermissionDenied => "permission_denied",
                io::ErrorKind::NotFound => "not_found",
                _ => "os_error",
            };
            Self { stage, category, excluded: false,
                errno: error.raw_os_error().filter(|n| (1..=4095).contains(n)) }
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn launcher(stage: &'static str, category: &'static str, errno: Option<i32>) -> Self {
        // Only call with the strict private-frame decoder's static labels.
        Self { stage, category, errno, excluded: false }
    }

    pub(crate) fn before_birth(mut self) -> Self {
        self.excluded = true;
        self
    }

    pub(crate) fn excluded(&self) -> bool { self.excluded }

    fn diagnostic(&self, key: &str, index: usize) -> Value {
        json!({"schema":"climax.native-launch-failure/1",
            "attempt_sha256":climax_contracts::canonical::raw_digest(key.as_bytes()),
            "command_index":index,"stage":self.stage,"category":self.category,"errno":self.errno})
    }

    pub(crate) fn report(&self, key: &str, index: usize) {
        let value = self.diagnostic(key, index);
        #[cfg(test)]
        REPORTS.with(|reports| reports.borrow_mut().push(value.clone()));
        // stderr is the existing service diagnostic sink. No panic on I/O
        // failure, and callers fence and commit original uncertainty first.
        let _ = writeln!(io::stderr().lock(), "{value}");
    }
}

#[cfg(test)]
thread_local! {
    static REPORTS: std::cell::RefCell<Vec<Value>> = const { std::cell::RefCell::new(Vec::new()) };
}
#[cfg(test)]
pub(crate) fn take_reports() -> Vec<Value> {
    REPORTS.with(|reports| std::mem::take(&mut *reports.borrow_mut()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn launch_failure_projection_is_bounded_and_omits_sensitive_inputs() {
        let detail = format!("secret/token\n{}", "x".repeat(8192));
        let failure = LaunchFailure::at("native_prepare")(detail);
        let record = failure.diagnostic("/private/request-token", 0);
        assert_eq!(record["stage"], "native_prepare");
        assert_eq!(record["category"], "other");
        assert_eq!(record["errno"], Value::Null);
        assert_eq!(record["attempt_sha256"], climax_contracts::canonical::raw_digest(b"/private/request-token"));
        let raw = record.to_string();
        assert!(raw.len() <= 320);
        assert!(!raw.contains("private") && !raw.contains("secret") && !raw.contains("token"));
        let pre = LaunchFailure::at("native_deadline")("authority_denied");
        assert_eq!(pre.diagnostic("key", 0)["category"], "authority_denied");
    }

    #[test]
    fn launch_failure_exec_errno_and_post_spawn_setup_are_distinct() {
        let error = std::process::Command::new("/dev/null/not-an-executable").spawn().unwrap_err();
        let failure = LaunchFailure::io_at("native_spawn")(error);
        let record = failure.diagnostic("key", 1);
        assert_eq!(record["stage"], "native_spawn");
        assert_eq!(record["errno"], libc::ENOTDIR);
        let setup = LaunchFailure::at("native_post_spawn")("synthetic_pidfd_failure");
        assert_eq!(setup.diagnostic("key", 1)["category"], "injected_setup_failure");
        assert_eq!(setup.diagnostic("key", 1)["stage"], "native_post_spawn");
    }
}
