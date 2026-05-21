use crate::crypto::curve::scalar_from_entropy;
use crate::crypto::hash::hash;
use zeroize::Zeroize;

/// A proof tuple: (old_root, new_root, entropy)
pub type ProofTuple = ([u8; 64], [u8; 64], [u8; 64]);

/// Batch verification — deterministic post-quantum hash-based transition check.
/// Verifies that new_root == hash(old_root || scalar_from_entropy(entropy)).
#[must_use = "verification result must be used"]
pub fn verify_pairing(proofs: &[ProofTuple]) -> bool {
    let mut all_ok = 1u8;

    for (old, new, ent) in proofs.iter() {
        let mut scalar = scalar_from_entropy(ent);
        let mut data = [0u8; 128];
        data[..64].copy_from_slice(old);
        data[64..].copy_from_slice(&scalar);
        let computed = hash(&data);
        data.zeroize();
        scalar.zeroize();

        let mut eq = 1u8;
        for i in 0..64 {
            eq &= ((computed[i] ^ new[i]) == 0) as u8;
        }
        all_ok &= eq;
    }

    crate::entropy::hardware::memory_barrier();
    all_ok == 1
}
