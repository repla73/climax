//! M14 offline legacy migration. The source is opened read-only and the only
//! writable database this module can create is a new M04 target container.
//! No function enables admission or mutates a legacy store.
include!("migration/core.rs");
include!("migration/correction.rs");
include!("migration/manifest.rs");
include!("migration/legacy.rs");
include!("migration/mapping.rs");
include!("migration/export.rs");
include!("migration/import.rs");
#[cfg(test)]
mod tests;
