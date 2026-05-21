//! Modernized Crypto Module
//! Focus: SHAKE256-derived byte-domain primitives and scalar derivation.

pub mod curve;
pub mod hash;

pub use curve::{generator, mul_generator, G1Point, HashPoint, HashScalar, Scalar};
pub use hash::hash;

/// Canonical 64-byte state root type.
pub type StateRoot = [u8; 64];
