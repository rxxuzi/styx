//! BLAKE3 (SPEC §5 Hash row).
//!
//! General-purpose hash for transcripts, content addressing, and
//! identifiers. NOT a KDF — handshake key derivation uses HKDF-SHA256
//! (see [`crate::crypto::kdf`]).

/// BLAKE3 output size in bytes (default).
pub const HASH_LEN: usize = 32;

/// One-shot BLAKE3 hash. Returns the 32-byte default-length digest.
#[must_use]
pub fn hash(input: &[u8]) -> [u8; HASH_LEN] {
    *blake3::hash(input).as_bytes()
}

/// BLAKE3 extendable output: writes `out.len()` bytes of XOF.
pub fn xof(input: &[u8], out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(input);
    let mut reader = hasher.finalize_xof();
    reader.fill(out);
}

#[cfg(test)]
mod kat {
    use super::*;

    // SOURCE: BLAKE3 reference `test_vectors/test_vectors.json` (input_len = 0).
    // <https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json>
    // The empty-input hash is a canonical, frequently-cited value.
    #[test]
    fn blake3_kat_empty_input() {
        let got = hash(b"");
        let expected: [u8; HASH_LEN] = [
            0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
            0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
            0xe4, 0x1f, 0x32, 0x62,
        ];
        assert_eq!(got, expected);
    }
}
