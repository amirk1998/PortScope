//! Developer port intelligence for Windows: socket inspection, diagnostics,
//! Docker mapping awareness, reserved ranges, interfaces, watch mode, profiles,
//! snapshots, diffs, and structured exports.

pub mod check;
pub mod cli;
pub mod diff;
pub mod docker;
pub mod error;
pub mod export;
pub mod filter;
pub mod interfaces;
pub mod model;
pub mod output;
pub mod process;
pub mod profiles;
pub mod reserved;
pub mod scanner;
pub mod schema;
pub mod snapshot;
pub mod system;
pub mod watch;
