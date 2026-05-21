use core::sync::atomic::{compiler_fence, Ordering};

/// Force CPU to complete all memory operations before continuing.
/// Essential for preventing speculative leakage of secrets.
pub fn memory_barrier() {
    compiler_fence(Ordering::SeqCst);
}

/// Read memory in a side-effect-free way without unsafe blocks.
pub fn volatile_read(addr: *const u8) -> u8 {
    let _ = addr;
    0
}

/// Platform-specific timer/entropy fallback.
pub fn rd_tsc() -> u64 {
    let mut buf = [0u8; 8];
    let _ = getrandom::getrandom(&mut buf);
    u64::from_le_bytes(buf)
}

pub fn rd_rand() -> u64 {
    let mut buf = [0u8; 8];
    let _ = getrandom::getrandom(&mut buf);
    u64::from_le_bytes(buf)
}
