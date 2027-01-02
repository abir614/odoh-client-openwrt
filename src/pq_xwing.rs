//! Isolated X-Wing HPKE prototype tests.
//!
//! This module is deliberately test-only. It does not select a production ODoH
//! profile, alter the default classical path, or claim interoperability with a
//! target/Worker. The KEM implementation currently follows the X-Wing profile
//! exposed by hpke 0.15.3; its exact draft/registry mapping remains a release gate.

use hpke::{
    aead::AesGcm128,
    kdf::HkdfSha256,
    kem::{Kem as KemTrait, XWingRejectNonContrib},
    setup_receiver, setup_sender_with_rng, Deserializable, OpModeR, OpModeS, Serializable,
};

type Kem = XWingRejectNonContrib;

const INFO: &[u8] = b"odoh-client experimental X-Wing HPKE test";
const AAD: &[u8] = b"ODoH experimental profile test AAD";
const EXPORTER_CONTEXT: &[u8] = b"odoh-client ODoH response exporter test";

#[test]
fn xwing_hpke_round_trip_serialization_and_exporter_agreement() {
    let mut rng = rand::rng();
    let (recipient_sk, recipient_pk) = Kem::gen_keypair_with_rng(&mut rng);

    let recipient_pk_bytes = recipient_pk.to_bytes();
    assert_eq!(recipient_pk_bytes.len(), 1216);

    let recipient_pk = <Kem as KemTrait>::PublicKey::from_bytes(&recipient_pk_bytes).unwrap();

    let (encapped_key, mut sender_ctx) = setup_sender_with_rng::<AesGcm128, HkdfSha256, Kem>(
        &OpModeS::Base,
        &recipient_pk,
        INFO,
        &mut rng,
    )
    .unwrap();

    let encapped_bytes = encapped_key.to_bytes();
    assert_eq!(encapped_bytes.len(), 1120);
    let encapped_key = <Kem as KemTrait>::EncappedKey::from_bytes(&encapped_bytes).unwrap();

    let mut receiver_ctx = setup_receiver::<AesGcm128, HkdfSha256, Kem>(
        &OpModeR::Base,
        &recipient_sk,
        &encapped_key,
        INFO,
    )
    .unwrap();

    let plaintext = b"post-quantum ODoH HPKE prototype";
    let ciphertext = sender_ctx.seal(plaintext, AAD).unwrap();
    let opened = receiver_ctx.open(&ciphertext, AAD).unwrap();
    assert_eq!(opened, plaintext);

    let mut sender_export = [0u8; 32];
    let mut receiver_export = [0u8; 32];
    sender_ctx
        .export(EXPORTER_CONTEXT, &mut sender_export)
        .unwrap();
    receiver_ctx
        .export(EXPORTER_CONTEXT, &mut receiver_export)
        .unwrap();
    assert_eq!(sender_export, receiver_export);
}

#[test]
fn xwing_hpke_rejects_non_contributory_x25519_component() {
    let mut rng = rand::rng();
    let (recipient_sk, recipient_pk) = Kem::gen_keypair_with_rng(&mut rng);
    let (encapped_key, _) = setup_sender_with_rng::<AesGcm128, HkdfSha256, Kem>(
        &OpModeS::Base,
        &recipient_pk,
        INFO,
        &mut rng,
    )
    .unwrap();

    // X-Wing serializes the ML-KEM ciphertext followed by the 32-byte
    // X25519 ephemeral public key. An all-zero u-coordinate yields an
    // all-zero X25519 shared secret, which this strict variant must reject.
    let mut encapped_bytes = encapped_key.to_bytes();
    let x25519_offset = encapped_bytes.len() - 32;
    encapped_bytes[x25519_offset..].fill(0);
    let malformed_encapped_key =
        <Kem as KemTrait>::EncappedKey::from_bytes(&encapped_bytes).unwrap();

    assert!(
        setup_receiver::<AesGcm128, HkdfSha256, Kem>(
            &OpModeR::Base,
            &recipient_sk,
            &malformed_encapped_key,
            INFO,
        )
        .is_err(),
        "strict X-Wing decapsulation accepted an all-zero X25519 shared secret"
    );
}
