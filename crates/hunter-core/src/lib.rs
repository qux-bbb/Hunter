//! Hunter's read-only startup inspection engine.
//!
//! Collectors only describe what is registered. Analysis adds observations
//! about the referenced files and turns those observations into leads for a
//! human to verify. Nothing in this crate launches or changes a startup item.

pub mod analyze;
pub mod collectors;
pub mod model;
pub mod pe;
pub mod probe;
pub mod rules;
pub mod util;
pub mod watchlist;

#[cfg(windows)]
mod winverify;

pub use analyze::{scan, scan_with};
pub use collectors::collect_current;
pub use model::*;
pub use probe::{EnvironmentInfo, Probe, SystemProbe};

pub const TOOL_NAME: &str = "Hunter";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPORT_SCHEMA_VERSION: u32 = 1;
