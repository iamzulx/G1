use crate::StateRoot;

/// Encode a root as 128 hex characters + null terminator.
/// Returns the number of bytes written (always 128).
pub fn display_root(root: &StateRoot, out: &mut [u8; 129]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for i in 0..64 {
        out[i * 2] = HEX[(root[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(root[i] & 0x0F) as usize];
    }
    out[128] = 0;
    128
}
