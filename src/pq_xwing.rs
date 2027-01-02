//! Isolated X-Wing HPKE prototype tests.
//!
//! This module is deliberately test-only. It does not select a production ODoH
//! profile, alter the default classical path, or claim interoperability with a
//! target/Worker. The implementation is checked against the HPKE-PQ-05 A.5
//! published vector as well as local round-trip and negative tests.

use std::{
    convert::Infallible,
    io::Write,
    process::{Command, Stdio},
};

use hpke::{
    aead::{AesGcm128, ChaCha20Poly1305},
    kdf::HkdfSha256,
    kem::{Kem as KemTrait, XWingRejectNonContrib},
    setup_receiver, setup_sender_with_rng, Deserializable, OpModeR, OpModeS, Serializable,
};
use rand::{TryCryptoRng, TryRng};

type Kem = XWingRejectNonContrib;

const INFO: &[u8] = b"odoh-client experimental X-Wing HPKE test";
const AAD: &[u8] = b"ODoH experimental profile test AAD";
const EXPORTER_CONTEXT: &[u8] = b"odoh-client ODoH response exporter test";

/// A one-shot deterministic RNG for published HPKE test vectors.
/// X-Wing consumes exactly 64 bytes for its deterministic encapsulation input.
struct VectorRng {
    bytes: [u8; 64],
    offset: usize,
}

impl VectorRng {
    fn new(bytes: [u8; 64]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn fill(&mut self, dst: &mut [u8]) {
        let end = self
            .offset
            .checked_add(dst.len())
            .expect("test RNG offset overflow");
        assert!(end <= self.bytes.len(), "test RNG exhausted");
        dst.copy_from_slice(&self.bytes[self.offset..end]);
        self.offset = end;
    }

    fn finish(self) {
        assert_eq!(self.offset, self.bytes.len(), "test RNG input not consumed");
    }
}

impl TryRng for VectorRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

// This deterministic fixture exists only to replay a published test vector.
// It must never be used as a production entropy source.
impl TryCryptoRng for VectorRng {}

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0, "hex input must have even length");
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).expect("valid hex");
            let low = (pair[1] as char).to_digit(16).expect("valid hex");
            ((high << 4) | low) as u8
        })
        .collect()
}

#[test]
fn hpke_pq_05_xwing_hkdf_sha256_chacha20poly1305_vector() {
    // draft-ietf-hpke-pq-05, Appendix A.5 (MLKEM768-X25519).
    let ikm_r: [u8; 32] =
        decode_hex("c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0")
            .try_into()
            .unwrap();
    let ikm_e: [u8; 64] = decode_hex(concat!(
        "c82228383c9fb887f7d8b332c28262024eda5b6b0ecd2325fe662daffc0594fa",
        "d4990e7c8d13812137d06ba7017453de675ab0388d418853617f3ca58cc5daf3"
    ))
    .try_into()
    .unwrap();
    let info = decode_hex(concat!(
        "3466363436353230366636653230363132303437373236353633363936313665",
        "3230353537323665"
    ));
    let (recipient_sk, recipient_pk) = Kem::derive_keypair(&ikm_r);
    assert_eq!(recipient_pk.to_bytes().len(), 1216);

    let mut vector_rng = VectorRng::new(ikm_e);
    let (encapped_key, mut sender_ctx) =
        setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeS::Base,
            &recipient_pk,
            &info,
            &mut vector_rng,
        )
        .unwrap();
    vector_rng.finish();
    assert_eq!(encapped_key.to_bytes().len(), 1120);

    let plaintext = decode_hex(concat!(
        "343236353631373537343739323036393733323037343732373537343638326332",
        "30373437323735373436383230363236353631373537343739"
    ));
    let aad = decode_hex("436f756e742d30");
    let expected_ciphertext = decode_hex(concat!(
        "a4ab74475a498ed725f685421f67c09a4783fe76f67bd251e1e73db8eb1452dfad",
        "4df3c6453f7edecc7bb055dde561e2efd54d73a3d4f1f2f02eac90ba1e9b84ded6",
        "6d43aee6393524db"
    ));
    let ciphertext = sender_ctx.seal(&plaintext, &aad).unwrap();
    assert_eq!(ciphertext, expected_ciphertext);

    let export_context = decode_hex("70736575646f72616e646f6d30");
    let expected_export =
        decode_hex("14b64c194571a8e6fc16cb4d22754c79391081174b6001cd8050142f928defbb");
    let mut exported = vec![0u8; 32];
    sender_ctx.export(&export_context, &mut exported).unwrap();
    assert_eq!(exported, expected_export);

    let encapped_key =
        <Kem as KemTrait>::EncappedKey::from_bytes(&encapped_key.to_bytes()).unwrap();
    let mut receiver_ctx = setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &recipient_sk,
        &encapped_key,
        &info,
    )
    .unwrap();
    assert_eq!(receiver_ctx.open(&ciphertext, &aad).unwrap(), plaintext);
    let mut receiver_export = vec![0u8; 32];
    receiver_ctx
        .export(&export_context, &mut receiver_export)
        .unwrap();
    assert_eq!(receiver_export, expected_export);
}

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

fn run_go_hpke_peer(mode: &str, input: &str) -> String {
    let mut child = Command::new("go")
        .args(["run", ".", mode])
        .current_dir("tests/xwing-go")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Go 1.26+ must be installed for independent HPKE interop tests");

    child
        .stdin
        .take()
        .expect("Go peer stdin")
        .write_all(input.as_bytes())
        .expect("write Go peer input");

    let output = child.wait_with_output().expect("wait for Go HPKE peer");
    assert!(
        output.status.success(),
        "Go HPKE peer failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("Go peer output must be UTF-8")
}

fn parse_go_hex(output: &str, key: &str) -> Vec<u8> {
    let value = output
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("Go peer omitted {key}"));
    decode_hex(value)
}

#[test]
fn xwing_hpke_interoperates_both_directions_with_go_stdlib() {
    // Same HPKE-PQ-05 A.5 profile tuple and context values, but randomized
    // encapsulations are exchanged live between two independent HPKE stacks.
    let ikm_r: [u8; 32] =
        decode_hex("c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0")
            .try_into()
            .unwrap();
    let info = decode_hex(concat!(
        "3466363436353230366636653230363132303437373236353633363936313665",
        "3230353537323665"
    ));
    let plaintext = decode_hex(concat!(
        "343236353631373537343739323036393733323037343732373537343638326332",
        "30373437323735373436383230363236353631373537343739"
    ));
    let aad = decode_hex("436f756e742d30");
    let exporter_context = b"pseudorandom0";

    // Go sender -> Rust receiver.
    let go_sender_output = run_go_hpke_peer("sender", "");
    let go_sk_bytes = parse_go_hex(&go_sender_output, "sk");
    let go_pk_bytes = parse_go_hex(&go_sender_output, "pk");
    let go_enc = parse_go_hex(&go_sender_output, "enc");
    let go_ciphertext = parse_go_hex(&go_sender_output, "ciphertext");
    let go_exporter = parse_go_hex(&go_sender_output, "exporter");

    let (recipient_sk, recipient_pk) = Kem::derive_keypair(&ikm_r);
    assert_eq!(
        hex_encode(&recipient_sk.to_bytes()),
        hex_encode(&go_sk_bytes)
    );
    assert_eq!(
        hex_encode(&recipient_pk.to_bytes()),
        hex_encode(&go_pk_bytes)
    );
    assert_eq!(go_pk_bytes.len(), 1216);

    let go_enc = <Kem as KemTrait>::EncappedKey::from_bytes(&go_enc).unwrap();
    let mut rust_receiver = setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &recipient_sk,
        &go_enc,
        &info,
    )
    .unwrap();
    assert_eq!(rust_receiver.open(&go_ciphertext, &aad).unwrap(), plaintext);
    let mut rust_exporter = vec![0u8; 32];
    rust_receiver
        .export(exporter_context, &mut rust_exporter)
        .unwrap();
    assert_eq!(rust_exporter, go_exporter);

    // Rust sender -> Go receiver.
    let mut rng = rand::rng();
    let (rust_sk, rust_pk) = Kem::gen_keypair_with_rng(&mut rng);
    let (rust_enc, mut rust_sender) = setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        &rust_pk,
        &info,
        &mut rng,
    )
    .unwrap();
    let rust_ciphertext = rust_sender.seal(&plaintext, &aad).unwrap();
    let mut rust_exporter = vec![0u8; 32];
    rust_sender
        .export(exporter_context, &mut rust_exporter)
        .unwrap();

    let go_input = format!(
        "sk={}\nenc={}\nciphertext={}\n",
        hex_encode(&rust_sk.to_bytes()),
        hex_encode(&rust_enc.to_bytes()),
        hex_encode(&rust_ciphertext),
    );
    let go_receiver_output = run_go_hpke_peer("receiver", &go_input);
    assert_eq!(parse_go_hex(&go_receiver_output, "plaintext"), plaintext);
    assert_eq!(parse_go_hex(&go_receiver_output, "exporter"), rust_exporter);
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
