//! Strict ODoH target-configuration parsing and client-side profile selection.
//!
//! This module deliberately recognizes only the RFC 9230 classical suite for now.
//! PQ/T profiles will be added only after their exact wire profile and vectors are pinned.
//! Unknown suites are skipped; malformed length framing is rejected.

use std::io;

const ODOH_VERSION: u16 = 0x0001;
const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
const KDF_HKDF_SHA256: u16 = 0x0001;
const AEAD_AES_128_GCM: u16 = 0x0001;
const X25519_PUBLIC_KEY_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CryptoProfile {
    X25519HkdfSha256Aes128Gcm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectedConfig {
    pub(crate) profile: CryptoProfile,
    /// The serialized RFC 9230 ObliviousDoHConfigContents, excluding the
    /// enclosing version and length fields.
    pub(crate) contents: Vec<u8>,
}

/// Select the first profile this client currently implements, preserving the
/// target's advertised preference order. Unknown versions and suites are
/// skipped, but malformed outer or version-1 framing is rejected.
pub(crate) fn select_config(input: &[u8]) -> io::Result<SelectedConfig> {
    if input.len() < 2 {
        return Err(invalid_config("truncated ObliviousDoHConfigs length"));
    }

    let list_len = u16::from_be_bytes([input[0], input[1]]) as usize;
    if list_len != input.len() - 2 {
        return Err(invalid_config(
            "ObliviousDoHConfigs length does not match the supplied bytes",
        ));
    }

    let mut offset = 2usize;
    let mut selected = None;

    while offset < input.len() {
        if input.len() - offset < 4 {
            return Err(invalid_config("truncated ObliviousDoHConfig header"));
        }

        let version = read_u16(input, offset)?;
        let contents_len = read_u16(input, offset + 2)? as usize;
        offset += 4;

        let end = offset
            .checked_add(contents_len)
            .ok_or_else(|| invalid_config("ODoH config length overflow"))?;
        if end > input.len() {
            return Err(invalid_config("truncated ObliviousDoHConfig contents"));
        }

        let contents = &input[offset..end];
        offset = end;

        if version != ODOH_VERSION {
            continue;
        }

        let (kem_id, kdf_id, aead_id, public_key) = parse_v1_contents(contents)?;
        if kem_id == KEM_X25519_HKDF_SHA256
            && kdf_id == KDF_HKDF_SHA256
            && aead_id == AEAD_AES_128_GCM
        {
            if public_key.len() != X25519_PUBLIC_KEY_LEN {
                return Err(invalid_config(
                    "RFC 9230 X25519 config has an invalid public-key length",
                ));
            }

            if selected.is_none() {
                selected = Some(SelectedConfig {
                    profile: CryptoProfile::X25519HkdfSha256Aes128Gcm,
                    contents: contents.to_vec(),
                });
            }
        }
    }

    selected.ok_or_else(|| {
        invalid_config("ObliviousDoHConfigs contains no supported ODoH crypto profile")
    })
}

fn parse_v1_contents(contents: &[u8]) -> io::Result<(u16, u16, u16, &[u8])> {
    if contents.len() < 8 {
        return Err(invalid_config(
            "version-1 ODoH config contents are shorter than the suite and key-length fields",
        ));
    }

    let kem_id = read_u16(contents, 0)?;
    let kdf_id = read_u16(contents, 2)?;
    let aead_id = read_u16(contents, 4)?;
    let key_len = read_u16(contents, 6)? as usize;
    let key_end = 8usize
        .checked_add(key_len)
        .ok_or_else(|| invalid_config("ODoH public-key length overflow"))?;

    if key_end != contents.len() {
        return Err(invalid_config(
            "ODoH public-key length does not match config contents",
        ));
    }

    Ok((kem_id, kdf_id, aead_id, &contents[8..key_end]))
}

fn read_u16(input: &[u8], offset: usize) -> io::Result<u16> {
    let bytes = input
        .get(offset..offset + 2)
        .ok_or_else(|| invalid_config("truncated 16-bit ODoH field"))?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn invalid_config(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9230 X25519 / HKDF-SHA256 / AES-128-GCM config fixture.
    const CLASSICAL_CONFIG: &str =
        "002c000100280020000100010020bbd80565312cff62c44020a60c511711a6754425d5f42be1de3bca6b9bb3c50f";

    fn decode_hex(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0, "hex fixture must have an even length");
        input
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                let digit = |b: u8| match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    b'A'..=b'F' => b - b'A' + 10,
                    _ => panic!("invalid hex fixture"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn selects_classical_rfc9230_config_and_preserves_contents() {
        let bytes = decode_hex(CLASSICAL_CONFIG);
        let selected = select_config(&bytes).unwrap();
        assert_eq!(selected.profile, CryptoProfile::X25519HkdfSha256Aes128Gcm);
        assert_eq!(selected.contents.len(), 40);
        assert_eq!(&selected.contents[..8], &[0, 32, 0, 1, 0, 1, 0, 32]);
    }

    #[test]
    fn skips_unknown_suite_and_selects_later_classical_config() {
        let classical = decode_hex(CLASSICAL_CONFIG);
        let mut list = vec![0, 0];
        let mut unsupported_contents = classical[6..].to_vec();
        unsupported_contents[0..2].copy_from_slice(&0x647au16.to_be_bytes());
        list.extend_from_slice(&[0, 1]);
        list.extend_from_slice(&(unsupported_contents.len() as u16).to_be_bytes());
        list.extend_from_slice(&unsupported_contents);
        list.extend_from_slice(&classical[2..]);
        let payload_len = (list.len() - 2) as u16;
        list[0..2].copy_from_slice(&payload_len.to_be_bytes());

        let selected = select_config(&list).unwrap();
        assert_eq!(selected.profile, CryptoProfile::X25519HkdfSha256Aes128Gcm);
        assert_eq!(selected.contents, classical[6..]);
    }

    #[test]
    fn skips_unknown_config_version_and_selects_later_classical_config() {
        let classical = decode_hex(CLASSICAL_CONFIG);
        let mut list = vec![0, 0];

        // Unknown config versions are opaque to this implementation. Their
        // contents must be skipped using the enclosing length, not parsed as
        // RFC 9230 version-1 suite fields.
        list.extend_from_slice(&[0, 2, 0, 1, 0xff]);
        list.extend_from_slice(&classical[2..]);

        let payload_len = (list.len() - 2) as u16;
        list[0..2].copy_from_slice(&payload_len.to_be_bytes());

        let selected = select_config(&list).unwrap();
        assert_eq!(selected.profile, CryptoProfile::X25519HkdfSha256Aes128Gcm);
        assert_eq!(selected.contents, classical[6..]);
    }

    #[test]
    fn rejects_outer_length_mismatch_and_truncation() {
        assert!(select_config(&[0, 1]).is_err());

        let mut truncated = decode_hex(CLASSICAL_CONFIG);
        truncated.pop();
        assert!(select_config(&truncated).is_err());
    }

    #[test]
    fn rejects_malformed_version_one_key_length() {
        let mut bytes = decode_hex(CLASSICAL_CONFIG);
        // The inner public-key length claims 31 bytes while 32 bytes are present.
        bytes[13] = 31;
        assert!(select_config(&bytes).is_err());
    }

    #[test]
    fn rejects_config_list_without_a_supported_profile() {
        let mut bytes = decode_hex(CLASSICAL_CONFIG);
        bytes[4..6].copy_from_slice(&0x647au16.to_be_bytes());
        assert!(select_config(&bytes).is_err());
    }
}
