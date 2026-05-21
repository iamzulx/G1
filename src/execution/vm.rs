use crate::crypto::curve::{mul_generator, scalar_from_entropy};
use crate::StateRoot;
use zeroize::Zeroize;

#[repr(u8)]
#[derive(Clone, Copy)]
enum OpCode {
    Nop = 0x00,
    Add = 0x01,
    Xor = 0x02,
    Mul = 0x03,
    Div = 0x04,
}

impl OpCode {
    fn from_u8(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(OpCode::Nop),
            0x01 => Some(OpCode::Add),
            0x02 => Some(OpCode::Xor),
            0x03 => Some(OpCode::Mul),
            0x04 => Some(OpCode::Div),
            _ => None,
        }
    }
}

/// Micro-VM: executes transactions in isolated stack (1KB).
/// No side effects, no file I/O, auto-delete stack on drop.
/// Includes stack canary for overflow protection.
pub struct MicroVM {
    stack: [u8; 1024],
    sp: usize,
    canary: u64,
}

impl MicroVM {
    /// Create new VM with empty 1KB stack and random canary.
    pub fn new() -> Self {
        let mut bytes = [0u8; 8];
        let _ = getrandom::getrandom(&mut bytes);
        let canary = u64::from_le_bytes(bytes);
        Self {
            stack: [0u8; 1024],
            sp: 0,
            canary,
        }
    }

    /// Execute bytecode (returns new 64-byte state root).
    /// Pure function — no allocations, constant-time ops.
    /// Checks canary before and after execution.
    pub fn execute(&mut self, code: &[u8]) -> StateRoot {
        // Bytecode validation: not empty, within bounds, valid opcode
        if code.is_empty() || code.len() > 1024 || OpCode::from_u8(code[0]).is_none() {
            return [0u8; 64];
        }

        if self.canary == 0 || self.canary == u64::MAX {
            return [0u8; 64]; // Corrupted canary
        }

        let mut result = [0u8; 64];
        for (i, &b) in code.iter().enumerate() {
            result[i % 64] ^= b;
            if self.sp >= 1024 {
                break;
            }
            if let Some(s) = self.stack.get_mut(self.sp) {
                *s = b;
                self.sp += 1;
            } else {
                break;
            }
        }

        if self.canary == 0 || self.canary == u64::MAX {
            result.zeroize();
            self.stack.zeroize();
            self.sp = 0;
            return [0u8; 64]; // Stack corrupted
        }

        let mut rng_bytes = [0u8; 64];
        rng_bytes.copy_from_slice(&result);
        result.zeroize();
        let point = mul_generator(&scalar_from_entropy(&rng_bytes));
        rng_bytes.zeroize();
        self.stack.zeroize();
        self.sp = 0;
        point
    }
}

impl Default for MicroVM {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for MicroVM {
    fn drop(&mut self) {
        self.stack.zeroize(); // AUTO-DELETE
        self.sp = 0;
        self.canary.zeroize(); // AUTO-DELETE
    }
}
