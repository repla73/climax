//! M05/M10/M11 native supervisor. Platform selection is compile-time only.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("M05/M10/M11 native supervisor supports only Linux and native macOS targets");
// Reuse accepted pure decisions verbatim without linking any broker writer.
#[allow(dead_code)]
#[path = "../../broker/src/decisions.rs"]
mod decisions;
#[cfg(target_os = "linux")]
pub mod execution_store;
pub mod harness;
pub mod model;
mod launch_deadline;
mod launch_failure;
#[cfg(target_os = "linux")]
pub(crate) mod native;
#[cfg(target_os = "linux")]
mod workload_client;
#[cfg(target_os = "macos")]
#[path = "macos_native/mod.rs"]
pub(crate) mod native;
pub mod storage;
pub mod supervisor;
pub const COMPONENT: &str = "climax-supervisor";
pub const CONTRACT_SCHEMA_ID: &str = climax_contracts::SCHEMA_ID;
pub type Result<T> = std::result::Result<T, String>;
pub(crate) fn need(ok: bool, error: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(error.into()) }
}
pub(crate) fn number(v: &serde_json::Value) -> u64 {
    v.as_u64().expect("validated integer")
}
pub(crate) fn text(v: &serde_json::Value) -> &str {
    v.as_str().expect("validated string")
}
pub(crate) fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
#[cfg(target_os = "linux")]
pub mod ipc;
#[cfg(target_os = "macos")]
pub mod macos_bridge;

pub(crate) mod recovery;

// Shared journal code retains the accepted Linux installation field. On Darwin
// this local alias is fail-closed: no Linux pidfd/procfs backend is linked and a
// Linux-labelled installation can neither decode nor authorize execution.
#[cfg(target_os = "macos")]
extern crate self as climax_linux;
#[cfg(target_os = "macos")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installation {
    value: serde_json::Value,
}
#[cfg(target_os = "macos")]
impl Installation {
    pub fn decode(_: &serde_json::Value) -> Result<Self> {
        Err("linux_installation_unavailable_on_macos".into())
    }
    pub fn value(&self) -> &serde_json::Value {
        &self.value
    }
    pub fn profile(&self) -> Result<serde_json::Value> {
        Err("linux_installation_unavailable_on_macos".into())
    }
    pub fn bind(&self, _: &climax_contracts::schema::Record) -> Result<()> {
        Err("linux_installation_unavailable_on_macos".into())
    }
    pub fn preflight(&self) -> Result<()> {
        Err("linux_installation_unavailable_on_macos".into())
    }
}
#[cfg(target_os = "macos")]
pub fn reserved(profile: &str) -> bool {
    profile.starts_with("climax-linux-")
}

#[cfg(target_os = "linux")]
pub mod production;

#[cfg(all(test, target_os = "linux"))]
mod recovery_tests;
