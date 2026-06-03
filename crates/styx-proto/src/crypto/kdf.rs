//! HKDF-SHA256 (SPEC §5 KDF row — pinned).
//!
//! This is the project's handshake / transcript KDF. Do NOT substitute
//! BLAKE3 here.

use hkdf::Hkdf;
use sha2::Sha256;

use super::CryptoError;

/// HKDF-SHA256 in one shot: derive `out.len()` bytes from `ikm` with
/// `salt` and `info`.
///
/// # Errors
/// Returns `CryptoError::KdfExpand` if `out.len() > 255 * 32` (the
/// HKDF-SHA256 output cap of `255 * HashLen`).
pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    hk.expand(info, out).map_err(|_| CryptoError::KdfExpand)
}

#[cfg(test)]
mod kat {
    use super::*;

    // SOURCE: RFC 5869 Appendix A.1, Test Case 1 ("Basic test case with SHA-256").
    // <https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1>
    #[test]
    fn hkdf_sha256_rfc5869_a1() {
        let ikm: [u8; 22] = [0x0b; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let expected_okm: [u8; 42] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];

        let mut okm = [0u8; 42];
        hkdf_sha256(Some(&salt), &ikm, &info, &mut okm).unwrap();
        assert_eq!(okm, expected_okm);
    }
}
