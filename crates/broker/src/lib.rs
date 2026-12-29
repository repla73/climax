//! Climax host-broker domain core and inactive M04 SQLite storage library.
//! Proof adapters are trusted host-local inputs, not caller-controlled wire flags.
pub mod decisions;
#[cfg(target_os = "linux")]
pub mod directory;
pub mod external_identity;
pub const COMPONENT: &str = "climax-broker";
pub const CONTRACT_SCHEMA_ID: &str = climax_contracts::SCHEMA_ID;
pub mod broker;
pub mod fake;
pub mod inspection;
pub mod native_inspection;
pub mod local;
pub mod migration;
pub mod plan;
pub mod sqlite;
pub mod store;
pub mod synthetic_ipc;

pub mod pi;

pub mod coordinated;

pub mod production;

pub mod host_admin;
pub mod online;
pub mod retry_owner;

pub mod offline;


pub mod admin;

mod admin_transport;

mod physical_client;

mod output_collection;
mod execution_diagnostic;

mod retry_collection;
