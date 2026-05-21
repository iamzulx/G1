//! Modernized Execution Module
//! Focus: Isolated MicroVM, WASM validation.

pub mod vm;
pub mod wasm;

pub use vm::MicroVM;
pub use wasm::validate_wasm_header;
