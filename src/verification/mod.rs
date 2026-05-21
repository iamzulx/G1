//! Modernized Verification Module
//! Focus: private transition witnesses and PQ-ready signature abstraction.

pub mod formal;
pub mod pqsign;
pub mod proof;
pub mod verify;

pub use pqsign::{PqPublicKey, PqSecretKey, PqSignature, PqSigner, SlhDsaReadySigner};
pub use proof::TransitionProof;
pub use verify::verify_pairing;

#[cfg(feature = "formal_mldsa")]
pub use formal::mldsa::{MlDsa65PublicKey, MlDsa65SecretSeed, MlDsa65Signature, MlDsa65Signer};

#[cfg(feature = "formal_slhdsa")]
pub use formal::slhdsa::{
    SlhDsaShake128fPublicKey, SlhDsaShake128fSecretKey, SlhDsaShake128fSeedMaterial,
    SlhDsaShake128fSignature, SlhDsaShake128fSigner, SLH_DSA_SHAKE_128F_PUBLIC_LEN,
    SLH_DSA_SHAKE_128F_SECRET_LEN, SLH_DSA_SHAKE_128F_SEED_MATERIAL_LEN,
    SLH_DSA_SHAKE_128F_SIGNATURE_LEN,
};
