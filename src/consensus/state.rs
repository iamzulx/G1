use crate::crypto::curve::{self, G1Point};
use zeroize::Zeroize;

/// State holds only the current 64-byte root.
/// No height, no counter, no metadata.
pub struct State {
    root: G1Point,
}

impl State {
    /// Create new state (genesis = generator).
    pub fn genesis() -> Self {
        Self {
            root: curve::generator(),
        }
    }

    /// Return compressed 64-byte representation of current root.
    pub fn current_root(&self) -> [u8; 64] {
        curve::point_to_bytes(self.root)
    }

    /// Pure math: new = hash(old_root || scalar).
    pub fn apply_transition(&mut self, scalar: &crate::crypto::curve::Scalar) {
        let mut data = [0u8; 128];
        data[..64].copy_from_slice(&self.root);
        data[64..].copy_from_slice(scalar);
        self.root = crate::crypto::hash::hash(&data);
        data.zeroize();
    }

    /// Wipe the current root immediately.
    pub fn wipe(&mut self) {
        self.root.zeroize();
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.wipe();
    }
}
