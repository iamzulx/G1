use crate::consensus::state::State;
use crate::consensus::transition::transit;
use crate::entropy::hardware::memory_barrier;
use crate::entropy::harvest::harvest_entropy;
use crate::entropy::EntropySeed;

/// Continuous stateless loop: harvest entropy -> transition -> repeat.
pub fn run_cli() -> ! {
    let mut state = State::genesis();

    loop {
        let seed: EntropySeed = harvest_entropy();
        transit(&mut state, &seed);
        memory_barrier();
        for _ in 0..1_000_000 {
            core::hint::spin_loop();
        }
    }
}
