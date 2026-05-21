//! Modernized Entropy Module
//! Focus: Constant-time, high-entropy, no heap allocation.

pub mod hardware;
pub mod harvest;

pub use harvest::harvest_entropy;

pub type EntropySeed = [u8; 64];
