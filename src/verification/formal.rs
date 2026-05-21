//! Formal post-quantum signature backends.
//!
//! These backends are feature-gated so the default core remains small,
//! no_std, and dependency-light. They deliberately return compact `bool`/`Option`
//! results at verification boundaries: malformed keys or signatures must fail
//! closed without leaking diagnostic metadata.

#[cfg(feature = "formal_mldsa")]
pub mod mldsa {
    use ml_dsa::{
        KeyExport, KeyInit, Keypair, MlDsa65, Signature, SignatureEncoding, Signer, SigningKey,
        Verifier, VerifyingKey,
    };
    use zeroize::Zeroize;

    /// Formal ML-DSA/FIPS 204 backend using the ML-DSA-65 parameter set.
    pub struct MlDsa65Signer;

    /// ML-DSA-65 signing seed. FIPS 204 derives the expanded signing key from this seed.
    pub type MlDsa65SecretSeed = [u8; 32];

    /// ML-DSA-65 encoded public key.
    pub type MlDsa65PublicKey = ml_dsa::EncodedVerifyingKey<MlDsa65>;

    /// ML-DSA-65 encoded signature.
    pub type MlDsa65Signature = ml_dsa::EncodedSignature<MlDsa65>;

    impl MlDsa65Signer {
        /// Derive an encoded ML-DSA-65 public key from a 32-byte signing seed.
        pub fn public_key(seed: &MlDsa65SecretSeed) -> MlDsa65PublicKey {
            let signing_key = SigningKey::<MlDsa65>::new(seed.into());
            signing_key.verifying_key().to_bytes()
        }

        /// Deterministically sign a message with ML-DSA-65 and wipe the seed.
        pub fn sign(message: &[u8], seed: &mut MlDsa65SecretSeed) -> MlDsa65Signature {
            let signing_key = SigningKey::<MlDsa65>::new((&*seed).into());
            let signature: Signature<MlDsa65> = signing_key.sign(message);
            seed.zeroize();
            signature.to_bytes()
        }

        /// Verify an encoded ML-DSA-65 signature.
        pub fn verify(
            message: &[u8],
            signature: &MlDsa65Signature,
            public: &MlDsa65PublicKey,
        ) -> bool {
            let verifying_key = VerifyingKey::<MlDsa65>::new(public);
            let Some(signature) = Signature::<MlDsa65>::decode(signature) else {
                return false;
            };
            verifying_key.verify(message, &signature).is_ok()
        }
    }
}

#[cfg(feature = "formal_slhdsa")]
pub mod slhdsa {
    use core::convert::TryFrom;

    use slh_dsa::{
        signature::{Keypair, Signer, Verifier},
        Shake128f, Signature, SigningKey, VerifyingKey,
    };
    use zeroize::Zeroize;

    /// Encoded SLH-DSA-SHAKE-128f signing key length: SK.seed || SK.prf || PK.seed || PK.root.
    pub const SLH_DSA_SHAKE_128F_SECRET_LEN: usize = 64;

    /// Deterministic SLH-DSA-SHAKE-128f seed material length: SK.seed || SK.prf || PK.seed.
    pub const SLH_DSA_SHAKE_128F_SEED_MATERIAL_LEN: usize = 48;

    /// Encoded SLH-DSA-SHAKE-128f public key length: PK.seed || PK.root.
    pub const SLH_DSA_SHAKE_128F_PUBLIC_LEN: usize = 32;

    /// Encoded SLH-DSA-SHAKE-128f signature length.
    pub const SLH_DSA_SHAKE_128F_SIGNATURE_LEN: usize = 17_088;

    /// Formal SLH-DSA/FIPS 205 backend using the SLH-DSA-SHAKE-128f parameter set.
    ///
    /// `128f` is intentionally chosen as the first formal hash-based backend because it
    /// keeps signing faster than the small-signature variants while remaining category-1
    /// PQ secure. Signatures are large by design.
    pub struct SlhDsaShake128fSigner;

    /// Encoded SLH-DSA-SHAKE-128f secret key.
    pub type SlhDsaShake128fSecretKey = [u8; SLH_DSA_SHAKE_128F_SECRET_LEN];

    /// Deterministic seed material for deriving a valid SLH-DSA-SHAKE-128f secret key.
    pub type SlhDsaShake128fSeedMaterial = [u8; SLH_DSA_SHAKE_128F_SEED_MATERIAL_LEN];

    /// Encoded SLH-DSA-SHAKE-128f public key.
    pub type SlhDsaShake128fPublicKey = [u8; SLH_DSA_SHAKE_128F_PUBLIC_LEN];

    /// Encoded SLH-DSA-SHAKE-128f signature.
    pub type SlhDsaShake128fSignature = [u8; SLH_DSA_SHAKE_128F_SIGNATURE_LEN];

    impl SlhDsaShake128fSigner {
        /// Build a valid encoded SLH-DSA-SHAKE-128f signing key from deterministic seed material.
        pub fn secret_key_from_seed_material(
            seed_material: &SlhDsaShake128fSeedMaterial,
        ) -> SlhDsaShake128fSecretKey {
            let signing_key = SigningKey::<Shake128f>::slh_keygen_internal(
                &seed_material[..16],
                &seed_material[16..32],
                &seed_material[32..48],
            );
            let encoded = signing_key.to_bytes();
            let mut secret = [0u8; SLH_DSA_SHAKE_128F_SECRET_LEN];
            secret.copy_from_slice(encoded.as_slice());
            secret
        }

        /// Derive an encoded SLH-DSA public key from an encoded signing key.
        pub fn public_key(secret: &SlhDsaShake128fSecretKey) -> Option<SlhDsaShake128fPublicKey> {
            let signing_key = SigningKey::<Shake128f>::try_from(secret.as_slice()).ok()?;
            let encoded = signing_key.verifying_key().to_bytes();
            let mut public = [0u8; SLH_DSA_SHAKE_128F_PUBLIC_LEN];
            public.copy_from_slice(encoded.as_slice());
            Some(public)
        }

        /// Deterministically sign a message with SLH-DSA and wipe the encoded signing key.
        pub fn sign(
            message: &[u8],
            secret: &mut SlhDsaShake128fSecretKey,
        ) -> Option<SlhDsaShake128fSignature> {
            let signing_key = SigningKey::<Shake128f>::try_from(secret.as_slice()).ok()?;
            let signature: Signature<Shake128f> = signing_key.sign(message);
            secret.zeroize();

            let encoded = signature.to_bytes();
            let mut out = [0u8; SLH_DSA_SHAKE_128F_SIGNATURE_LEN];
            out.copy_from_slice(encoded.as_slice());
            Some(out)
        }

        /// Verify an encoded SLH-DSA signature.
        pub fn verify(
            message: &[u8],
            signature: &SlhDsaShake128fSignature,
            public: &SlhDsaShake128fPublicKey,
        ) -> bool {
            let Ok(verifying_key) = VerifyingKey::<Shake128f>::try_from(public.as_slice()) else {
                return false;
            };
            let Ok(signature) = Signature::<Shake128f>::try_from(signature.as_slice()) else {
                return false;
            };
            verifying_key.verify(message, &signature).is_ok()
        }
    }
}
