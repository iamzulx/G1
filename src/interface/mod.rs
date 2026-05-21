//! Modernized Interface Module
//! Focus: Minimal CLI, hex output.

pub mod cli;
pub mod output;

pub use cli::run_cli;
pub use output::display_root;
