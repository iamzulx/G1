use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

/// 64-byte byte-domain representation of a curve point.
///
/// Note: this project uses hash-derived byte strings as stand-ins for
/// cryptographic group elements. This is an API-level compatibility type,
/// not a real elliptic-curve point encoding.
pub type G1Point = [u8; 64];

/// 64-byte byte-domain representation of a scalar.
pub type Scalar = [u8; 64];

/// Clearer alias for the point representation.
pub type HashPoint = G1Point;

/// Clearer alias for the scalar representation.
pub type HashScalar = Scalar;

/// System generator derived from a fixed, high-entropy string.
pub fn generator() -> G1Point {
    let mut gen = [0u8; 64];
    let mut hasher = Shake256::default();
    hasher.update(b"privacy-core-v2-generator");
    let mut reader = hasher.finalize_xof();
    reader.read(&mut gen);
    gen
}

/// Pure math multiplication: G * scalar = SHAKE256(G || scalar).
#[must_use = "result must be used"]
pub fn mul_generator(scalar: &Scalar) -> G1Point {
    let gen = generator();
    let mut out = [0u8; 64];
    let mut hasher = Shake256::default();
    hasher.update(&gen);
    hasher.update(scalar);
    let mut reader = hasher.finalize_xof();
    reader.read(&mut out);
    out
}

/// Convert entropy to a 64-byte scalar.
#[must_use = "scalar must be used for a transition"]
pub fn scalar_from_entropy(entropy: &[u8; 64]) -> Scalar {
    let mut scalar = [0u8; 64];
    let mut hasher = Shake256::default();
    // Domain separator to ensure entropy-to-scalar derivation is unique to this protocol.
    // This preserves wire/API compatibility while making the naming intent explicit.
    hasher.update(b"scalar-derivation-v1");
    hasher.update(entropy);
    let mut reader = hasher.finalize_xof();
    reader.read(&mut scalar);
    scalar
}

pub fn point_to_bytes(p: G1Point) -> [u8; 64] {
    p
}
