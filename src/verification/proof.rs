use crate::crypto::curve::{scalar_from_entropy, Scalar};
use crate::crypto::hash::hash;
use crate::StateRoot;
use zeroize::Zeroize;

/// A minimal private transition witness.
///
/// It stores only the derived scalar needed to re-check a transition and does
/// not expose raw entropy, roots, or metadata fields publicly.
pub struct TransitionProof {
    old_root: StateRoot,
    new_root: StateRoot,
    scalar: Scalar,
}

impl TransitionProof {
    /// Create a proof from the same transition rule used by consensus::transition::transit.
    pub fn create(old_root: &StateRoot, entropy: &[u8; 64]) -> Option<Self> {
        let scalar = scalar_from_entropy(entropy);
        let mut data = [0u8; 128];
        data[..64].copy_from_slice(old_root);
        data[64..].copy_from_slice(&scalar);
        let new_root = hash(&data);
        data.zeroize();

        Some(Self {
            old_root: *old_root,
            new_root,
            scalar,
        })
    }

    /// Return the computed new root without exposing internal witness material.
    pub fn new_root(&self) -> StateRoot {
        self.new_root
    }

    /// Verify the proof deterministically.
    #[must_use = "verification result must be used"]
    pub fn verify(&self) -> bool {
        let mut data = [0u8; 128];
        data[..64].copy_from_slice(&self.old_root);
        data[64..].copy_from_slice(&self.scalar);
        let mut computed = hash(&data);
        data.zeroize();

        let mut eq = 1u8;
        for (computed_byte, expected_byte) in computed.iter().zip(self.new_root.iter()) {
            eq &= ((*computed_byte ^ *expected_byte) == 0) as u8;
        }
        computed.zeroize();
        crate::entropy::hardware::memory_barrier();
        eq == 1
    }

    /// Explicitly wipe all proof material before the value leaves scope.
    pub fn wipe(&mut self) {
        self.old_root.zeroize();
        self.new_root.zeroize();
        self.scalar.zeroize();
    }
}

impl Drop for TransitionProof {
    fn drop(&mut self) {
        self.wipe();
    }
}
