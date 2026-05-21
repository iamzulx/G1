//! AUTO-TRANSITION entry point — NO NETWORKING.
//!
//! This binary continuously performs stateless privacy-cycle work:
//! 1. harvest entropy
//! 2. transition root state
//! 3. wipe transient buffers
//!
//! Hard boundary rules:
//! - NO internet, LAN, sockets, TCP, UDP, HTTP, RPC
//! - NO logs, metadata, or diagnostic traces
//! - NO retained secrets after each cycle
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(unsafe_code)]

use privacy_core::{
    consensus::state::State,
    consensus::transition::transit,
    entropy::harvest::{harvest_entropy, roll},
    entropy::EntropySeed,
    execution::vm::MicroVM,
    storage::oram::ObliviousRAM,
    verification::TransitionProof,
};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;

static RUNNING: AtomicBool = AtomicBool::new(true);

/// Install a panic hook that suppresses internal details.
#[cfg(feature = "std")]
fn install_panic_hook() {
    std::env::set_var("RUST_BACKTRACE", "0");
    std::panic::set_hook(Box::new(|_| {}));
}

fn main() {
    #[cfg(feature = "std")]
    install_panic_hook();

    // Signal handling is limited to graceful stop of the local loop.
    // Simple flag-based approach: RUNNING is checked each cycle.
    // In production, use signal_hook or ctrlc crate for OS signal handling.
    #[cfg(feature = "std")]
    {
        // Placeholder for signal handler.
        // The main loop will check RUNNING flag and exit gracefully.
    }

    let mut state = State::genesis();
    let mut oram = ObliviousRAM::new();
    let mut vm = MicroVM::new();
    let mut seed: EntropySeed = [0u8; 64];

    loop {
        if !RUNNING.load(Ordering::SeqCst) {
            state.wipe();
            seed.zeroize();
            privacy_core::entropy::hardware::memory_barrier();
            break;
        }

        seed.zeroize();
        seed = harvest_entropy();

        let old_root = state.current_root();
        transit(&mut state, &seed);
        let new_root = state.current_root();

        let is_valid = if let Some(mut proof) = TransitionProof::create(&old_root, &seed) {
            let proof_root = proof.new_root();
            let valid = proof.verify() && proof_root == new_root;
            proof.wipe();
            valid
        } else {
            false
        };

        if !is_valid {
            seed.zeroize();
            continue;
        }

        oram.write(0, new_root);

        let mut code = [0u8; 16];
        code.copy_from_slice(&seed[..16]);
        let mut vm_root = vm.execute(&code);

        state.apply_transition(&privacy_core::crypto::curve::scalar_from_entropy(&vm_root));

        code.zeroize();
        vm_root.zeroize();

        roll(&mut seed);
        privacy_core::entropy::hardware::memory_barrier();

        for _ in 0..1_000_000 {
            core::hint::spin_loop();
        }
    }

    state.wipe();
    seed.zeroize();
    privacy_core::entropy::hardware::memory_barrier();
}
