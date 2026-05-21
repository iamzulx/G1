use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

/// Post-quantum hash (SHAKE256) producing a 64-byte root.
/// Constant-time execution.
#[must_use = "hash output must be used"]
pub fn hash(input: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut hasher = Shake256::default();
    hasher.update(input);
    let mut reader = hasher.finalize_xof();
    reader.read(&mut out);
    out
}
