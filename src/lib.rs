//! Windows port inspection with Docker mapping awareness.
//!
//! The crate is split into small modules: Win32 socket/process/system access,
//! Docker snapshot collection, correlation and free-port calculation, terminal
//! rendering, and file export.

pub mod cli;
pub mod docker;
pub mod error;
pub mod export;
pub mod model;
pub mod output;
pub mod process;
pub mod scanner;
pub mod system;
