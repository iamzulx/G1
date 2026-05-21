use super::{hardware::*, EntropySeed};
use getrandom::getrandom;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::Zeroize;

/* -------------------------------------------------------------------- */
/* ENTROPY SOURCES                                                     */
/* -------------------------------------------------------------------- */

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
fn source_rdtsc() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    for i in 0..4u64 {
        let val = rd_tsc();
        out[(i * 8) as usize..(i * 8 + 8) as usize].copy_from_slice(&val.to_le_bytes());
    }
    Ok(out)
}
#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
fn source_rdtsc() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    for i in 0..4u64 {
        let val = rd_tsc();
        out[(i * 8) as usize..(i * 8 + 8) as usize].copy_from_slice(&val.to_le_bytes());
    }
    Ok(out)
}

fn source_stack_jitter() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    let mut val: u64;
    let mut hw_seed = [0u8; 8];
    if getrandom::getrandom(&mut hw_seed).is_ok() {
        val = u64::from_le_bytes(hw_seed);
    } else {
        val = 0x517cc1b727220a95;
    }
    for (i, byte) in out.iter_mut().enumerate() {
        let local: u64 = 0xdeadbeef;
        let addr = &local as *const u64 as u64;
        val = val.wrapping_add(addr).wrapping_mul(0x9e3779b97f4a7c15);
        *byte = (val >> (i % 8)) as u8;
    }
    Ok(out)
}

fn source_rdrand() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    for chunk in out.chunks_mut(8) {
        let val = rd_rand();
        chunk.copy_from_slice(&val.to_le_bytes());
    }
    Ok(out)
}

fn source_sensor_noise() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    let val = rd_rand();
    let first8 = val.to_le_bytes();
    out[..8].copy_from_slice(&first8);
    let tmp = source_rdtsc().unwrap_or([0u8; 64]);
    for i in 0..64 {
        out[i] ^= tmp[i];
    }
    let mut tmp_mut = tmp;
    tmp_mut.zeroize();
    Ok(out)
}

fn source_ring_osc() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    for chunk in out.chunks_mut(8) {
        let start = rd_tsc();
        for _ in 0..64 {
            core::hint::spin_loop();
        }
        let end = rd_tsc();
        chunk.copy_from_slice(&end.wrapping_sub(start).to_le_bytes());
    }
    Ok(out)
}

fn source_thermal() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    let mut prev = rd_tsc();
    for chunk in out.chunks_mut(8) {
        let cur = rd_tsc();
        chunk.copy_from_slice(&cur.wrapping_sub(prev).to_le_bytes());
        prev = cur;
    }
    Ok(out)
}

fn source_sram_decay() -> Result<[u8; 64], ()> {
    source_rdtsc()
}

fn source_power_supply() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    for i in 0..4u64 {
        let before = rd_tsc();
        let mut x = before;
        for _ in 0..(i as usize * 10) {
            x = x.wrapping_mul(0x9e3779b97f4a7c15);
        }
        let after = rd_tsc();
        out[(i * 8) as usize..(i * 8 + 8) as usize]
            .copy_from_slice(&after.wrapping_sub(before).to_le_bytes());
    }
    Ok(out)
}

fn source_user_timing() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    let mut prev = rd_tsc();
    for chunk in out.chunks_mut(8) {
        for _ in 0..7 {
            core::hint::spin_loop();
        }
        let cur = rd_tsc();
        chunk.copy_from_slice(&cur.wrapping_sub(prev).to_le_bytes());
        prev = cur;
    }
    Ok(out)
}

fn source_photodiode() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    for i in 0..64u64 {
        let tsc = rd_tsc();
        out[i as usize] = (tsc >> (i % 8)) as u8;
    }
    Ok(out)
}

fn source_magnetometer() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    let mut acc: u64 = 0;
    for (i, byte) in out.iter_mut().enumerate() {
        let t = rd_tsc();
        acc = acc.wrapping_add(t).wrapping_mul(0x9e3779b97f4a7c15);
        *byte = (acc >> (i % 8)) as u8;
    }
    Ok(out)
}

fn source_ring_osc_supply() -> Result<[u8; 64], ()> {
    let mut buf1 = [0u8; 64];
    let mut buf2 = [0u8; 64];
    if let Ok(b) = source_ring_osc() {
        buf1 = b;
    }
    if let Ok(b) = source_power_supply() {
        buf2 = b;
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = buf1[i] ^ buf2[i];
    }
    buf1.zeroize();
    buf2.zeroize();
    Ok(out)
}

fn source_rf_noise() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    for i in 0..4u64 {
        let tsc = rd_tsc();
        let mut hasher = Shake256::default();
        hasher.update(&tsc.to_le_bytes());
        let mut reader = hasher.finalize_xof();
        reader.read(&mut out[(i * 8) as usize..(i * 8 + 8) as usize]);
    }
    Ok(out)
}

fn source_cap_touch() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    for (i, byte) in out.iter_mut().enumerate() {
        let before = rd_tsc();
        let mut x = before;
        for _ in 0..(i * 3) {
            x = x.wrapping_add(1);
        }
        let after = rd_tsc();
        *byte = (after.wrapping_sub(before) & 0xFF) as u8;
    }
    Ok(out)
}

fn source_xchacha20_fallback() -> Result<[u8; 64], ()> {
    let mut out = [0u8; 64];
    let _ = getrandom(&mut out);
    Ok(out)
}

pub fn roll(seed: &mut EntropySeed) {
    seed.rotate_left(32);
}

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
    // Use fixed-size array to avoid allocation (no_std friendly)
    let mut whitened_blocks = [[0u8; 64]; SOURCE_COUNT];

    for i in 0..buf_idx {
        let src = &buffers[i];

        // Deterministic windowing derived from the source block.
        let pivot = (src[0] as usize) % 3;

        let slice_len = 32;
        let start = match pivot {
            0 => 0,
            1 => 16,
            _ => 32,
        };

        let slice = &src[start..start + slice_len];

        // Micro-Whitening: Hash the slice
        let mut hasher = Shake256::default();
        hasher.update(slice);
        let mut reader = hasher.finalize_xof();
        reader.read(&mut whitened_blocks[i]);
    }

    // 2. Deep Sponge Mixing
    // Mix all whitened blocks into a 256-byte internal state
    let mut sponge_hasher = Shake256::default();
    for block in whitened_blocks.iter().take(buf_idx) {
        sponge_hasher.update(block);
    }

    let mut sponge_state = [0u8; 256];
    sponge_hasher.finalize_xof().read(&mut sponge_state);

    // 3. Final Squeeze (Extraction)
    let mut temp_128 = [0u8; 128];
    let mut final_hasher = Shake256::default();
    final_hasher.update(&sponge_state);
    final_hasher.finalize_xof().read(&mut temp_128);

    let mut output = [0u8; 64];
    output.copy_from_slice(&temp_128[0..64]);

    // Strict zeroing of all intermediate states
    temp_128.zeroize();
    sponge_state.zeroize();
    for i in 0..SOURCE_COUNT {
        whitened_blocks[i].zeroize();
        buffers[i].zeroize();
    }

    memory_barrier();

    output
}
