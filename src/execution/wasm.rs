/// Minimal WASM binary validator — magic number + version.
pub fn validate_wasm_header(code: &[u8]) -> bool {
    const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6D];
    const WASM_VERSION_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

    code.len() >= 8 && code[0..4] == WASM_MAGIC && code[4..8] == WASM_VERSION_1
}
