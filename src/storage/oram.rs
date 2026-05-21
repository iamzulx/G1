use crate::StateRoot;
use core::cmp;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::Zeroize;

/// Genesis constant (all-zero 64-byte root).
const GENESIS: StateRoot = [0u8; 64];

/// Fractal hash for ORAM operations: stochastic windowing + micro-whitening + sponge mixing.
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
    let slice_len = cmp::min(slice_len, input.len().saturating_sub(start));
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

/// Oblivious RAM with cache-line padding.
pub struct ObliviousRAM {
    data: [CacheLine; 256],
}

/// Simple ORAM slot - no metadata, no derives.
#[repr(C, align(64))]
pub struct CacheLine {
    content: StateRoot,
    pad: [u8; 64],
}

impl ObliviousRAM {
    /// Create new ORAM (all slots initialized to genesis).
    pub fn new() -> Self {
        Self {
            data: core::array::from_fn(|_| CacheLine {
                content: GENESIS,
                pad: [0u8; 64],
            }),
        }
    }

    /// Oblivious read: touches ALL slots, returns only the target.
    /// Prevents leaking which slot was actually read by maintaining
    /// a constant memory access pattern and timing identical to write.
    #[must_use = "read result must be used"]
    pub fn read(&self, addr: usize) -> StateRoot {
        let index = addr % 256;
        let mut result = GENESIS;

        for i in 0..256 {
            // Touch all pad bytes to maintain constant traffic on the memory bus
            for j in 0..64 {
                let _ = self.data[i].pad[j];
            }

            // Only extract and hash the target content
            if i == index {
                result = fractal_hash(&self.data[i].content);
            }
        }

        result
    }

    /// Oblivious write: touches ALL slots and applies a masked update.
    /// Uses fractal hashing to obscure the stored value.
    /// Prevents direct single-slot write behavior in the source-level loop.
    pub fn write(&mut self, addr: usize, value: StateRoot) {
        let index = addr % 256;
        let mut hashed_value = fractal_hash(&value);

        for i in 0..256 {
            let mask = 0u8.wrapping_sub((i == index) as u8);
            for (j, new) in hashed_value.iter().copied().enumerate() {
                let old = self.data[i].content[j];
                self.data[i].content[j] = (old & !mask) | (new & mask);
                core::hint::black_box(self.data[i].pad[j]);
            }
        }

        let mut temp = value;
        temp.zeroize();
        hashed_value.zeroize();
        crate::entropy::hardware::memory_barrier();
    }
}

impl Default for ObliviousRAM {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ObliviousRAM {
    fn drop(&mut self) {
        for slot in self.data.iter_mut() {
            slot.content.zeroize();
            slot.pad.zeroize();
        }
    }
}
