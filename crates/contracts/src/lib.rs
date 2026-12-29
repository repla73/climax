//! Pure Climax M01 contract validation. Schema-valid records convey no authority.
pub mod canonical;
pub mod schema;
pub use canonical::Result;
pub const SCHEMA_ID: &str = "urn:climax:contracts:1";
pub const CANONICAL_VERSION: &str = "climax-canonical-json/1";
pub const SCHEMA_BYTES: &[u8] = include_bytes!("../../../schemas/climax/v1/contracts.schema.json");
pub const TARGET_DOMAINS: &[&str] = &[
    "plan",
    "invocation",
    "request",
    "retry-slot",
    "permit",
    "consumption",
    "receipt",
    "settlement",
    "export",
    "prestart",
    "dependencies",
    "output",
];

pub mod migration;
/// Additive native contracts only; existing runtime admission remains historical.
pub mod native;
pub const NATIVE_SCHEMA_BYTES: &[u8] =
    include_bytes!("../../../schemas/climax/v2/contracts.schema.json");

pub mod authorization;
pub mod wire;

pub mod validity;
