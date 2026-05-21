use crate::StateRoot;
use alloc::vec::Vec;
use core::cmp;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::Zeroize;

/// Fractal hash for Merkle tree operations: stochastic windowing + micro-whitening + sponge mixing.
fn fractal_hash(input: &[u8]) -> [u8; 64] {
    let mut whitened = [0u8; 64];

    // Deterministic windowing derived from the input.
    let mut pivot_seed = [0u8; 64];
    let mut pivot_hasher = Shake256::default();
    pivot_hasher.update(input);
    pivot_hasher.finalize_xof().read(&mut pivot_seed);
    let pivot = (pivot_seed[0] as usize) % 3;
    pivot_seed.zeroize();
    let slice_len = 32;
    let start = match pivot {
        0 => 0,
        1 => 16,
        _ => 32,
    };
    let slice_len = cmp::min(slice_len, input.len() - start);
    let slice = &input[start..start + slice_len];

    // Micro-Whitening
    let mut hasher = Shake256::default();
    hasher.update(slice);
    let mut reader = hasher.finalize_xof();
    reader.read(&mut whitened);

    // Deep Sponge Mixing
    let mut sponge_hasher = Shake256::default();
    sponge_hasher.update(&whitened);
    sponge_hasher.update(input);
    let mut sponge_state = [0u8; 256];
    sponge_hasher.finalize_xof().read(&mut sponge_state);

    // Final Squeeze
    let mut temp_128 = [0u8; 128];
    let mut final_hasher = Shake256::default();
    final_hasher.update(&sponge_state);
    final_hasher.finalize_xof().read(&mut temp_128);
    let mut output = [0u8; 64];
    output.copy_from_slice(&temp_128[0..64]);

    // Zeroize
    temp_128.zeroize();
    sponge_state.zeroize();
    whitened.zeroize();

    output
}

/// Compute a Merkle root from a list of 64-byte leaves using fractal hashing.
#[must_use = "root must be used"]
pub fn merkle_root(leaves: &[[u8; 64]]) -> StateRoot {
    if leaves.is_empty() {
        return [0u8; 64];
    }

    let mut current: Vec<[u8; 64]> = leaves.to_vec();
    while current.len() > 1 {
        let mut next = Vec::new();
        for chunk in current.chunks(2) {
            let mut data = [0u8; 128];
            data[..64].copy_from_slice(&chunk[0]);
            if chunk.len() > 1 {
                data[64..].copy_from_slice(&chunk[1]);
            } else {
                data[64..].copy_from_slice(&chunk[0]);
            }
            next.push(fractal_hash(&data));
        }
        current = next;
    }

    current[0]
}

/// Verify a Merkle proof: leaf -> siblings -> root.
/// Returns true if the leaf is consistent with root given the proof path.
#[must_use = "verification result must be used"]
pub fn verify_merkle_proof(leaf: &[u8; 64], proof: &[[u8; 64]], computed_root: &StateRoot) -> bool {
    let mut current = *leaf;

    for sibling in proof.iter() {
        let mut data = [0u8; 128];
        if current <= *sibling {
            data[..64].copy_from_slice(&current);
            data[64..].copy_from_slice(sibling);
        } else {
            data[..64].copy_from_slice(sibling);
            data[64..].copy_from_slice(&current);
        }
        current = fractal_hash(&data);
    }

    let mut eq = 1u8;
    for i in 0..64 {
        eq &= ((current[i] ^ computed_root[i]) == 0) as u8;
    }
    crate::entropy::hardware::memory_barrier();
    eq == 1
}
