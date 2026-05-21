#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

// Zero-log macro: compiles to no-op (no output, no trace).
#[macro_export]
macro_rules! clean_log {
    ($($arg:tt)*) => {{}};
}

pub mod consensus;
pub mod crypto;
// Core library for the privacy-first, PQ-ready hash-domain architecture.
//
// The default build stays minimal and stateless. Optional feature-gated formal
// backends provide ML-DSA/FIPS 204 and SLH-DSA/FIPS 205 wrappers without changing
// the default no_std posture.
pub mod entropy;
pub mod execution;
pub mod interface;
pub mod storage;
pub mod verification;

/// Re-export core types for convenience.
pub type StateRoot = [u8; 64];
pub type EntropySeed = [u8; 64];
pub const GENESIS: StateRoot = [0u8; 64];
