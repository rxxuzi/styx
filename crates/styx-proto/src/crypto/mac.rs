//! MAC primitives (SPEC §5 MAC row).
//!
//! - Poly1305 is consumed only via the AEAD construction in [`super::aead`].
//!   It is intentionally not exposed standalone here.
//! - BLAKE3 keyed mode is exposed for transcript / out-of-band MACs.
//! - HMAC-SHA256 is exposed for the Double Ratchet chain step (SPEC §7,
//!   Signal construction `MK = HMAC(CK, 0x01)`, `CK' = HMAC(CK, 0x02)`).

use hmac::{KeyInit, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const BLAKE3_KEY_LEN: usize = 32;
pub const BLAKE3_MAC_LEN: usize = 32;
pub const HMAC_SHA256_LEN: usize = 32;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Blake3MacKey([u8; BLAKE3_KEY_LEN]);

impl Blake3MacKey {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; BLAKE3_KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; BLAKE3_KEY_LEN] {
        &self.0
    }
}

/// One-shot BLAKE3 keyed-hash MAC. Returns the 32-byte default-length tag.
#[must_use]
pub fn blake3_mac(key: &Blake3MacKey, msg: &[u8]) -> [u8; BLAKE3_MAC_LEN] {
    *blake3::keyed_hash(&key.0, msg).as_bytes()
}

/// One-shot HMAC-SHA256. Variable-length key (RFC 2104). Returns the
/// 32-byte tag.
///
/// # Panics
/// Cannot panic: HMAC accepts any key length, including empty.
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; HMAC_SHA256_LEN] {
    let mut mac =
        hmac::Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod kat {
    use super::*;

    // SOURCE: BLAKE3 reference `test_vectors/test_vectors.json`.
    // <https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json>
    // The top-level `key` field is `"whats the Elvish word for friend"`; the
    // per-entry `keyed_hash` field gives the keyed-mode output for each
    // `input_len`, where input bytes are the pattern 0,1,2,...,250 cycled.
    //
    // We assert the first 32 bytes (default digest length) for input_len = 0
    // and input_len = 1.
    const REF_KEY: &[u8; 32] = b"whats the Elvish word for friend";

    #[test]
    fn blake3_keyed_mac_kat_empty_input() {
        let key = Blake3MacKey::from_bytes(*REF_KEY);
        let got = blake3_mac(&key, b"");
        let expected: [u8; 32] = [
            0x92, 0xb2, 0xb7, 0x56, 0x04, 0xed, 0x3c, 0x76, 0x1f, 0x9d, 0x6f, 0x62, 0x39, 0x2c,
            0x8a, 0x92, 0x27, 0xad, 0x0e, 0xa3, 0xf0, 0x95, 0x73, 0xe7, 0x83, 0xf1, 0x49, 0x8a,
            0x4e, 0xd6, 0x0d, 0x26,
        ];
        assert_eq!(got, expected);
    }

    #[test]
    fn blake3_keyed_mac_kat_one_zero_byte() {
        let key = Blake3MacKey::from_bytes(*REF_KEY);
        let got = blake3_mac(&key, &[0u8]);
        let expected: [u8; 32] = [
            0x6d, 0x78, 0x78, 0xdf, 0xff, 0x2f, 0x48, 0x56, 0x35, 0xd3, 0x90, 0x13, 0x27, 0x8a,
            0xe1, 0x4f, 0x14, 0x54, 0xb8, 0xc0, 0xa3, 0xa2, 0xd3, 0x4b, 0xc1, 0xab, 0x38, 0x22,
            0x8a, 0x80, 0xc9, 0x5b,
        ];
        assert_eq!(got, expected);
    }

    // SOURCE: RFC 4231 §4.2, Test Case 1 ("Test with a typical key for HMAC-SHA256").
    // <https://www.rfc-editor.org/rfc/rfc4231#section-4.2>
    #[test]
    fn hmac_sha256_rfc4231_tc1() {
        let key: [u8; 20] = [0x0b; 20];
        let data: &[u8] = b"Hi There";
        let expected: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(hmac_sha256(&key, data), expected);
    }
}
