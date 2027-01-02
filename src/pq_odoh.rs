//! Test-only RFC 9230 ODoH construction over the experimental X-Wing HPKE suite.
//!
//! This deliberately does not enter the production request path. It exercises
//! the ODoH-specific key ID, query framing/AAD, exporter-based response keys,
//! response nonce/AAD, and strict zero-padding checks independently of odoh-rs.

use std::{
    convert::Infallible,
    io::{self, Write},
    process::{Command, Stdio},
};

use aws_lc_rs::{aead, hkdf};
use hpke::{
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::{Kem as KemTrait, XWingRejectNonContrib},
    setup_sender_with_rng, OpModeS, Serializable,
};
use rand::{TryCryptoRng, TryRng};

type Kem = XWingRejectNonContrib;
const HPKE_INFO: &[u8] = b"odoh query";
const EXPORTER_LABEL: &[u8] = b"odoh response";
const KEY_ID_LABEL: &[u8] = b"odoh key id";
const RESPONSE_KEY_LABEL: &[u8] = b"odoh key";
const RESPONSE_NONCE_LABEL: &[u8] = b"odoh nonce";
const RESPONSE_NONCE_LEN: usize = 16;
const AEAD_KEY_LEN: usize = 32;
const AEAD_NONCE_LEN: usize = 12;

struct FixedRng {
    bytes: [u8; 64],
    offset: usize,
}

impl FixedRng {
    fn new(bytes: [u8; 64]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn fill(&mut self, out: &mut [u8]) {
        let end = self
            .offset
            .checked_add(out.len())
            .expect("rng offset overflow");
        assert!(end <= self.bytes.len(), "fixed vector RNG exhausted");
        out.copy_from_slice(&self.bytes[self.offset..end]);
        self.offset = end;
    }
    fn finish(self) {
        assert_eq!(self.offset, 64, "not all vector entropy consumed");
    }
}

impl TryRng for FixedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(out);
        Ok(())
    }
}
impl TryCryptoRng for FixedRng {}

struct OutputLen(usize);
impl hkdf::KeyType for OutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(prk: &hkdf::Prk, label: &[u8], len: usize) -> io::Result<Vec<u8>> {
    let info = [label];
    let okm = prk
        .expand(&info, OutputLen(len))
        .map_err(|_| invalid("HKDF-Expand failed"))?;
    let mut out = vec![0; len];
    okm.fill(&mut out)
        .map_err(|_| invalid("HKDF output failed"))?;
    Ok(out)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn key_id(config_contents: &[u8]) -> io::Result<[u8; 32]> {
    let prk = hkdf::Salt::none(hkdf::HKDF_SHA256).extract(config_contents);
    expand(&prk, KEY_ID_LABEL, 32)?
        .try_into()
        .map_err(|_| invalid("invalid ODoH key ID length"))
}

fn encode_vec16(value: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    let len = u16::try_from(value.len()).map_err(|_| invalid("ODoH vector exceeds uint16"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn decode_vec16(input: &[u8], offset: &mut usize) -> io::Result<Vec<u8>> {
    let header_end = offset
        .checked_add(2)
        .ok_or_else(|| invalid("offset overflow"))?;
    let header = input
        .get(*offset..header_end)
        .ok_or_else(|| invalid("truncated uint16 length"))?;
    let len = u16::from_be_bytes([header[0], header[1]]) as usize;
    let end = header_end
        .checked_add(len)
        .ok_or_else(|| invalid("vector length overflow"))?;
    let value = input
        .get(header_end..end)
        .ok_or_else(|| invalid("truncated ODoH vector"))?
        .to_vec();
    *offset = end;
    Ok(value)
}

fn encode_plaintext(dns: &[u8], padding_len: usize) -> io::Result<Vec<u8>> {
    if dns.is_empty() {
        return Err(invalid("empty DNS message"));
    }
    let mut out = Vec::with_capacity(4 + dns.len() + padding_len);
    encode_vec16(dns, &mut out)?;
    let padding = vec![0; padding_len];
    encode_vec16(&padding, &mut out)?;
    Ok(out)
}

fn decode_plaintext(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut offset = 0;
    let dns = decode_vec16(input, &mut offset)?;
    if dns.is_empty() {
        return Err(invalid("empty DNS message in ODoH plaintext"));
    }
    let padding = decode_vec16(input, &mut offset)?;
    if offset != input.len() {
        return Err(invalid("trailing bytes in ODoH plaintext"));
    }
    if padding.iter().any(|byte| *byte != 0) {
        return Err(invalid("ODoH plaintext padding is not all zero"));
    }
    Ok(dns)
}

fn query_aad(key_id: &[u8]) -> io::Result<Vec<u8>> {
    let mut aad = vec![0x01];
    encode_vec16(key_id, &mut aad)?;
    Ok(aad)
}

fn response_aad(resp_nonce: &[u8]) -> io::Result<Vec<u8>> {
    let mut aad = vec![0x02];
    encode_vec16(resp_nonce, &mut aad)?;
    Ok(aad)
}

fn derive_response_material(
    exporter_secret: &[u8; AEAD_KEY_LEN],
    query_plaintext: &[u8],
    resp_nonce: &[u8],
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut salt_input = Vec::with_capacity(query_plaintext.len() + 2 + resp_nonce.len());
    salt_input.extend_from_slice(query_plaintext);
    encode_vec16(resp_nonce, &mut salt_input)?;
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_input).extract(exporter_secret);
    Ok((
        expand(&prk, RESPONSE_KEY_LABEL, AEAD_KEY_LEN)?,
        expand(&prk, RESPONSE_NONCE_LABEL, AEAD_NONCE_LEN)?,
    ))
}

fn response_seal(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    let unbound = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key)
        .map_err(|_| invalid("invalid response AEAD key"))?;
    let key = aead::LessSafeKey::new(unbound);
    let nonce: [u8; AEAD_NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| invalid("invalid response nonce"))?;
    let mut ciphertext = plaintext.to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad),
        &mut ciphertext,
    )
    .map_err(|_| invalid("ODoH response encryption failed"))?;
    Ok(ciphertext)
}

fn response_open(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    let unbound = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key)
        .map_err(|_| invalid("invalid response AEAD key"))?;
    let key = aead::LessSafeKey::new(unbound);
    let nonce: [u8; AEAD_NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| invalid("invalid response nonce"))?;
    let mut in_out = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| invalid("ODoH response authentication failed"))?;
    Ok(plaintext.to_vec())
}

#[test]
fn pq_odoh_query_and_response_follow_rfc9230_construction() {
    // Deterministic HPKE sender inputs from HPKE-PQ-05 Appendix A.5.
    let ikm_r: [u8; 32] = hex("c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0")
        .try_into()
        .unwrap();
    let ikm_e: [u8; 64] = hex(concat!(
        "c82228383c9fb887f7d8b332c28262024eda5b6b0ecd2325fe662daffc0594fa",
        "d4990e7c8d13812137d06ba7017453de675ab0388d418853617f3ca58cc5daf3"
    ))
    .try_into()
    .unwrap();
    let (_target_sk, target_pk) = Kem::derive_keypair(&ikm_r);

    // ODoHConfigContents = KEM(0x647a), KDF(0x0001), AEAD(0x0003), uint16(pk len), pk.
    let mut config = Vec::new();
    config.extend_from_slice(&0x647au16.to_be_bytes());
    config.extend_from_slice(&0x0001u16.to_be_bytes());
    config.extend_from_slice(&0x0003u16.to_be_bytes());
    encode_vec16(&target_pk.to_bytes(), &mut config).unwrap();
    let key_id = key_id(&config).unwrap();
    assert_eq!(key_id.len(), 32);

    let dns_query = hex("123401000001000000000000076578616d706c6503636f6d0000010001");
    let query_plaintext = encode_plaintext(&dns_query, 11).unwrap();
    let aad = query_aad(&key_id).unwrap();
    let mut vector_rng = FixedRng::new(ikm_e);
    let (enc, mut client_ctx) = setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        &target_pk,
        HPKE_INFO,
        &mut vector_rng,
    )
    .unwrap();
    vector_rng.finish();
    let ciphertext = client_ctx.seal(&query_plaintext, &aad).unwrap();

    // RFC 9230 query message: type=0x01, key_id<0..2^16-1>, encrypted_message<...>.
    let mut query_wire = vec![0x01];
    encode_vec16(&key_id, &mut query_wire).unwrap();
    let mut encrypted_message = enc.to_bytes().to_vec();
    encrypted_message.extend_from_slice(&ciphertext);
    encode_vec16(&encrypted_message, &mut query_wire).unwrap();

    // The independent Go target parses the RFC 9230 query and creates its response.
    let mut resp_nonce = [0u8; RESPONSE_NONCE_LEN];
    rand::rng()
        .try_fill_bytes(&mut resp_nonce)
        .expect("generate fresh ODoH response nonce");
    let dns_response = hex("123481800001000000000000076578616d706c6503636f6d0000010001");
    let peer_input = format!(
        "config={}\nkey_id={}\nrequest_wire={}\nresp_nonce={}\ndns_response={}\n",
        hex_encode(&config),
        hex_encode(&key_id),
        hex_encode(&query_wire),
        hex_encode(&resp_nonce),
        hex_encode(&dns_response),
    );
    let peer_output = run_go_odoh_target(&peer_input);
    assert_eq!(parse_peer_hex(&peer_output, "query_dns"), dns_query);

    let mut client_exporter = [0u8; AEAD_KEY_LEN];
    client_ctx
        .export(EXPORTER_LABEL, &mut client_exporter)
        .unwrap();
    let response_wire = parse_peer_hex(&peer_output, "response_wire");
    let mut offset = 1;
    assert_eq!(response_wire[0], 0x02);
    let parsed_nonce = decode_vec16(&response_wire, &mut offset).unwrap();
    let parsed_ct = decode_vec16(&response_wire, &mut offset).unwrap();
    assert_eq!(offset, response_wire.len());
    let (client_key, client_nonce) =
        derive_response_material(&client_exporter, &query_plaintext, &parsed_nonce).unwrap();
    let response_plaintext = response_open(
        &client_key,
        &client_nonce,
        &response_aad(&parsed_nonce).unwrap(),
        &parsed_ct,
    )
    .unwrap();
    assert_eq!(decode_plaintext(&response_plaintext).unwrap(), dns_response);
}

#[test]
fn pq_odoh_rejects_bad_padding_and_authenticated_response_tampering() {
    let valid = encode_plaintext(b"valid DNS", 4).unwrap();
    assert_eq!(decode_plaintext(&valid).unwrap(), b"valid DNS");
    let mut bad_padding = valid.clone();
    *bad_padding.last_mut().unwrap() = 0x01;
    assert!(decode_plaintext(&bad_padding).is_err());
    let mut trailing = valid;
    trailing.push(0);
    assert!(decode_plaintext(&trailing).is_err());

    let key = [0x11u8; AEAD_KEY_LEN];
    let mut rng = rand::rng();
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    rng.try_fill_bytes(&mut nonce)
        .expect("generate fresh test AEAD nonce");
    let mut response_nonce = [0u8; RESPONSE_NONCE_LEN];
    rng.try_fill_bytes(&mut response_nonce)
        .expect("generate fresh test ODoH response nonce");
    let aad = response_aad(&response_nonce).unwrap();
    let ciphertext = response_seal(&key, &nonce, &aad, b"response").unwrap();
    let mut changed_aad = aad.clone();
    changed_aad[0] ^= 1;
    assert!(response_open(&key, &nonce, &changed_aad, &ciphertext).is_err());
    let mut changed_ct = ciphertext;
    changed_ct[0] ^= 1;
    assert!(response_open(&key, &nonce, &aad, &changed_ct).is_err());
}

fn run_go_odoh_target(input: &str) -> String {
    let mut child = Command::new("go")
        .args(["run", ".", "odoh-target"])
        .current_dir("tests/xwing-go")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Go 1.26+ must be installed for the independent ODoH target");
    child
        .stdin
        .take()
        .expect("Go target stdin")
        .write_all(input.as_bytes())
        .expect("write ODoH request to Go target");
    let output = child.wait_with_output().expect("wait for Go ODoH target");
    assert!(
        output.status.success(),
        "Go ODoH target failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("Go target output must be UTF-8")
}

fn parse_peer_hex(output: &str, key: &str) -> Vec<u8> {
    let value = output
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("Go ODoH target omitted {key}"));
    hex(value)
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

fn hex(input: &str) -> Vec<u8> {
    assert_eq!(input.len() % 2, 0);
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let n = |b: u8| (b as char).to_digit(16).expect("hex") as u8;
            (n(p[0]) << 4) | n(p[1])
        })
        .collect()
}
