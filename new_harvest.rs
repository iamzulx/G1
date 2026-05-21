pub fn harvest_entropy() -> EntropySeed {
    const SOURCE_COUNT: usize = 14;
    let mut buffers: [[u8; 64]; SOURCE_COUNT] = [[0u8; 64]; SOURCE_COUNT];
    let mut buf_idx: usize = 0;

    macro_rules! collect {
        ($src:expr) => {{
            if let Ok(buf) = $src() {
                if buf_idx < SOURCE_COUNT {
                    buffers[buf_idx] = buf;
                    buf_idx += 1;
                }
            }
        }};
    }

    collect!(source_rdtsc);
    collect!(source_rdrand);
    collect!(source_sensor_noise);
    collect!(source_ring_osc);
    collect!(source_thermal);
    collect!(source_sram_decay);
    collect!(source_power_supply);
    collect!(source_user_timing);
    collect!(source_photodiode);
    collect!(source_magnetometer);
    collect!(source_ring_osc_supply);
    collect!(source_rf_noise);
    collect!(source_cap_touch);
    collect!(source_stack_jitter);

    if buf_idx == 0 {
        if let Ok(buf) = source_xchacha20_fallback() {
            buffers[0] = buf;
            buf_idx = 1;
        }
    }

    // --- FRACTAL ENTROPY CRUSHER IMPLEMENTATION ---

    // 1. Stochastic Windowing & Micro-Whitening
    let mut whitened_blocks: Vec<Vec<u8>> = Vec::with_capacity(buf_idx);
    for i in 0..buf_idx {
        let mut src_slice = buffers[i].to_vec();

        // Stochastic Windowing: Pick random part (Front, Middle, or Back)
        let mut rng_state = [0u8; 8];
        let _ = getrandom::getrandom(&mut rng_state);
        let pivot = (rng_state[0] as usize) % 3;

        let slice_len = 32; // 50% of 64
        let start = match pivot {
            0 => 0,                       // Front
            1 => 16,                      // Middle
            _ => 32,                      // Back
        };

        let slice = &src_slice[start..start + slice_len];

        // Micro-Whitening: Hash the slice
        let mut hasher = Shake256::default();
        hasher.update(slice);
        let mut whitened = hasher.finalize_xof().squeeze_bytes(64);

        whitened.zeroize();
        src_slice.zeroize();
        whitened_blocks.push(whitened.to_vec());
        buffers[i].zeroize();
    }

    // 2. Deep Sponge Mixing
    let mut super_buffer = Vec::new();
    for block in &whitened_blocks {
        super_buffer.extend_from_slice(block);
    }

    let mut sponge_hasher = Shake256::default();
    sponge_hasher.update(&super_buffer);
    let mut sponge_state = sponge_hasher.finalize_xof().squeeze_bytes(256);

    super_buffer.zeroize();
    for b in &mut whitened_blocks {
        b.zeroize();
    }
    whitened_blocks.clear();

    // 3. Final Squeeze (Extraction)
    let mut temp_128 = [0u8; 128];
    let mut final_hasher = Shake256::default();
    final_hasher.update(&sponge_state);
    final_hasher.finalize_xof().read(&mut temp_128);

    let mut output = [0u8; 64];
    output.copy_from_slice(&temp_128[0..64]);

    temp_128.zeroize();
    sponge_state.zeroize();

    for i in 0..buf_idx {
        buffers[i].zeroize();
    }

    memory_barrier();

    output
}
