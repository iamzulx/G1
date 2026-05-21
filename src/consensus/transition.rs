use super::state::State;
use crate::entropy::EntropySeed;
use zeroize::Zeroize;

/// Pure stateless transition — no metadata, no history.
/// State in, entropy in, new State out. Auto-delete entropy after use.
pub fn transit(state: &mut State, seed: &EntropySeed) {
    let mut scalar = crate::crypto::curve::scalar_from_entropy(seed);
    state.apply_transition(&scalar);
    scalar.zeroize();
    crate::entropy::hardware::memory_barrier();
}

/// Read-only access to current 64-byte root.
pub fn current_root(state: &State) -> [u8; 64] {
    state.current_root()
}
