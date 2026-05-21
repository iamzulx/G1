use privacy_core::consensus::state::State;
use privacy_core::consensus::transition::transit;
use privacy_core::storage::merkle::{merkle_root, verify_merkle_proof};
use privacy_core::storage::oram::ObliviousRAM;
use privacy_core::verification::{verify_pairing, PqSigner, SlhDsaReadySigner, TransitionProof};
use zeroize::Zeroize;

#[test]
fn transition_proof_matches_actual_transition() {
    let seed = [7u8; 64];
    let mut state = State::genesis();
    let old_root = state.current_root();

    transit(&mut state, &seed);
    let new_root = state.current_root();

    let mut proof = TransitionProof::create(&old_root, &seed).unwrap();
    assert!(proof.verify());
    assert_eq!(proof.new_root(), new_root);
    proof.wipe();
    assert!(verify_pairing(&[(old_root, new_root, seed)]));
}

#[test]
fn merkle_root_is_deterministic() {
    let leaves = [[1u8; 64], [2u8; 64], [3u8; 64]];
    let first = merkle_root(&leaves);
    let second = merkle_root(&leaves);
    assert_eq!(first, second);
}

#[test]
fn merkle_single_leaf_proof_is_deterministic() {
    let leaf = [9u8; 64];
    let root = merkle_root(&[leaf]);
    assert!(verify_merkle_proof(&leaf, &[], &root));
}

#[test]
fn oram_read_is_deterministic_after_write() {
    let value = [5u8; 64];
    let mut oram = ObliviousRAM::new();
    oram.write(3, value);
    let first = oram.read(3);
    let second = oram.read(3);
    assert_eq!(first, second);
}

#[test]
fn pq_ready_hash_signer_round_trip() {
    let mut secret = [11u8; 64];
    let public = SlhDsaReadySigner::public_key(&secret);
    let signature = SlhDsaReadySigner::sign(b"privacy-core", &mut secret);

    assert!(SlhDsaReadySigner::verify(
        b"privacy-core",
        &signature,
        &public
    ));
    assert!(!SlhDsaReadySigner::verify(b"tampered", &signature, &public));
    assert_eq!(secret, [0u8; 64]);

    let mut sig = signature;
    sig.zeroize();
}

#[cfg(feature = "formal_mldsa")]
#[test]
fn formal_mldsa65_signer_round_trip() {
    use privacy_core::verification::MlDsa65Signer;

    let mut seed = [23u8; 32];
    let public = MlDsa65Signer::public_key(&seed);
    let signature = MlDsa65Signer::sign(b"privacy-core-formal", &mut seed);

    assert!(MlDsa65Signer::verify(
        b"privacy-core-formal",
        &signature,
        &public
    ));
    assert!(!MlDsa65Signer::verify(b"tampered", &signature, &public));
    assert_eq!(seed, [0u8; 32]);
}

#[cfg(feature = "formal_slhdsa")]
#[test]
fn formal_slhdsa_shake128f_signer_round_trip() {
    use privacy_core::verification::{SlhDsaShake128fSigner, SLH_DSA_SHAKE_128F_SECRET_LEN};

    let seed_material = [41u8; 48];
    let mut secret = SlhDsaShake128fSigner::secret_key_from_seed_material(&seed_material);
    let public = SlhDsaShake128fSigner::public_key(&secret).unwrap();
    let signature = SlhDsaShake128fSigner::sign(b"privacy-core-formal-slh", &mut secret).unwrap();

    assert!(SlhDsaShake128fSigner::verify(
        b"privacy-core-formal-slh",
        &signature,
        &public
    ));
    assert!(!SlhDsaShake128fSigner::verify(
        b"tampered",
        &signature,
        &public
    ));
    assert_eq!(secret, [0u8; SLH_DSA_SHAKE_128F_SECRET_LEN]);
}
