//! ChaCha20-Poly1305 AEAD (SPEC §5 AEAD row, RFC 8439).
//!
//! XChaCha20-Poly1305 variant exposed for paths where 12-byte counter
//! discipline is impractical and a 24-byte random nonce is safer.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::CryptoError;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const XNONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// Symmetric AEAD key for ChaCha20-Poly1305 and XChaCha20-Poly1305.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AeadKey([u8; KEY_LEN]);

impl AeadKey {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// ChaCha20-Poly1305 seal. Output is ciphertext concatenated with the
/// 16-byte tag (RFC 8439 §2.8 combined form).
///
/// # Errors
/// `CryptoError::AeadSeal` on any underlying AEAD failure.
pub fn seal(
    key: &AeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.0.as_ref().into());
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadSeal)
}

/// ChaCha20-Poly1305 open. Verifies the tag; rejects on any mismatch.
///
/// # Errors
/// `CryptoError::AeadOpen` if tag verification fails or the input is malformed.
pub fn open(
    key: &AeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.0.as_ref().into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadOpen)
}

/// XChaCha20-Poly1305 seal. 24-byte nonce.
///
/// # Errors
/// `CryptoError::AeadSeal` on any underlying AEAD failure.
pub fn xseal(
    key: &AeadKey,
    nonce: &[u8; XNONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.0.as_ref().into());
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadSeal)
}

/// XChaCha20-Poly1305 open. Verifies the tag.
///
/// # Errors
/// `CryptoError::AeadOpen` if tag verification fails or the input is malformed.
pub fn xopen(
    key: &AeadKey,
    nonce: &[u8; XNONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.0.as_ref().into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadOpen)
}

#[cfg(test)]
mod kat {
    use super::*;

    // SOURCE: RFC 8439 §2.8.2, "Example and Test Vector for AEAD_CHACHA20_POLY1305".
    // <https://www.rfc-editor.org/rfc/rfc8439#section-2.8.2>
    #[test]
    fn chacha20poly1305_rfc8439_2_8_2() {
        let key = AeadKey::from_bytes([
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ]);
        let nonce: [u8; NONCE_LEN] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        // ciphertext || tag, concatenated per RFC 8439 §2.8.
        let expected: [u8; 130] = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16, // ciphertext ends here, tag follows:
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        let got = seal(&key, &nonce, &aad, plaintext).unwrap();
        assert_eq!(&got[..], &expected[..]);

        // Round-trip: open returns the original plaintext.
        let recovered = open(&key, &nonce, &aad, &got).unwrap();
        assert_eq!(recovered, plaintext);
    }

    // SOURCE: same vector, modified AAD must cause AeadOpen.
    #[test]
    fn chacha20poly1305_rejects_tampered_aad() {
        let key = AeadKey::from_bytes([0x42; KEY_LEN]);
        let nonce = [0u8; NONCE_LEN];
        let aad = b"original-aad";
        let plaintext = b"hello world";
        let sealed = seal(&key, &nonce, aad, plaintext).unwrap();
        assert!(matches!(
            open(&key, &nonce, b"tampered-aad", &sealed),
            Err(CryptoError::AeadOpen),
        ));
    }
}
