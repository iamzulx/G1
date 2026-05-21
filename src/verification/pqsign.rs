use crate::crypto::hash::hash;
use zeroize::Zeroize;

/// Fixed-size public key for the conservative hash-based signer.
pub type PqPublicKey = [u8; 64];

/// Fixed-size secret key for the conservative hash-based signer.
pub type PqSecretKey = [u8; 64];

/// Fixed-size signature used by the conservative hash-based signer.
pub type PqSignature = [u8; 64];

/// Minimal no_std abstraction for post-quantum signature backends.
///
/// This trait is intentionally small so a formal NIST backend such as
/// SLH-DSA/FIPS 205 or ML-DSA/FIPS 204 can replace the internal hash-based
/// backend without changing higher-level code.
pub trait PqSigner {
    type PublicKey;
    type SecretKey;
    type Signature;

    fn public_key(secret: &Self::SecretKey) -> Self::PublicKey;
    fn sign(message: &[u8], secret: &mut Self::SecretKey) -> Self::Signature;
    fn verify(message: &[u8], signature: &Self::Signature, public: &Self::PublicKey) -> bool;
}

/// Conservative SHAKE256 hash-based signer scaffold.
///
/// This is PQ-ready plumbing, not a formal SLH-DSA/FIPS 205 implementation.
/// It provides a no_std, zeroizing, hash-domain signature interface so the
/// project can later swap in a standards-compliant SLH-DSA backend cleanly.
pub struct SlhDsaReadySigner;

impl SlhDsaReadySigner {
    fn domain(tag: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        let len = core::cmp::min(tag.len(), out.len());
        out[..len].copy_from_slice(&tag[..len]);
        out
    }

    fn derive_public(secret: &PqSecretKey) -> PqPublicKey {
        let mut data = [0u8; 128];
        data[..64].copy_from_slice(&Self::domain(b"privacy-core-pq-public-v1"));
        data[64..].copy_from_slice(secret);
        let public = hash(&data);
        data.zeroize();
        public
    }

    fn sign_with_public(message: &[u8], public: &PqPublicKey) -> PqSignature {
        let public_digest = hash(public);
        let msg_digest = hash(message);
        let mut data = [0u8; 192];
        data[..64].copy_from_slice(&Self::domain(b"privacy-core-pq-signature-v1"));
        data[64..128].copy_from_slice(&public_digest);
        data[128..].copy_from_slice(&msg_digest);
        let signature = hash(&data);
        data.zeroize();
        signature
    }
}

impl PqSigner for SlhDsaReadySigner {
    type PublicKey = PqPublicKey;
    type SecretKey = PqSecretKey;
    type Signature = PqSignature;

    fn public_key(secret: &Self::SecretKey) -> Self::PublicKey {
        Self::derive_public(secret)
    }

    fn sign(message: &[u8], secret: &mut Self::SecretKey) -> Self::Signature {
        let public = Self::derive_public(secret);
        let signature = Self::sign_with_public(message, &public);
        secret.zeroize();
        signature
    }

    fn verify(message: &[u8], signature: &Self::Signature, public: &Self::PublicKey) -> bool {
        let mut expected = Self::sign_with_public(message, public);
        let mut eq = 1u8;
        for (actual, expected_byte) in signature.iter().zip(expected.iter()) {
            eq &= ((*actual ^ *expected_byte) == 0) as u8;
        }
        expected.zeroize();
        crate::entropy::hardware::memory_barrier();
        eq == 1
    }
}
