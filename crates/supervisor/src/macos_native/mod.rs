//! Native macOS backend selected only on Darwin.
mod prepare;
mod running;

pub use prepare::Prepared;
pub(crate) use prepare::{initialize, now_ms, open_regular};
pub use running::Running;
pub(crate) use running::StreamEvent;
