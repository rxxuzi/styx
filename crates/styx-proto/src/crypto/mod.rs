//! Styx cryptographic suite (SPEC §5).
//!
//! Thin wrappers around audited primitives. Each primitive ships with at least
//! one known-answer test pulled from a published vector (RFC, FIPS, or the
//! primitive author's reference vectors). No primitive is exposed without a
//! KAT; no KAT is self-generated.
//!
//! Hard rules:
//! - Hybrid PQ (X25519 + ML-KEM-768) is mandatory for any session-secret
//!   derivation (§4.3). The combiner in [`hybrid`] is the only function
//!   here that produces a "session secret"; it requires BOTH halves and
//!   cannot be invoked with just one.
//! - The handshake KDF is HKDF-SHA256 (SPEC §5, pinned). BLAKE3 is the
//!   project's general-purpose hash but is not used as a KDF.

pub mod aead;
pub mod dh;
pub mod hash;
pub mod hybrid;
pub mod kdf;
pub mod kem;
pub mod mac;
pub mod sig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// AEAD decryption failed (tag mismatch, truncated input, etc).
    AeadOpen,
    /// AEAD encryption refused due to a precondition (e.g. nonce length).
    AeadSeal,
    /// HKDF expand refused (output length out of range).
    KdfExpand,
    /// Signature verification failed.
    SignatureInvalid,
    /// ML-KEM operation failed (malformed ciphertext or key).
    KemFailure,
    /// Input bytes were not the required fixed length for this primitive.
    BadLength { expected: usize, actual: usize },
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AeadOpen => f.write_str("AEAD open failed"),
            Self::AeadSeal => f.write_str("AEAD seal refused"),
            Self::KdfExpand => f.write_str("HKDF expand refused"),
            Self::SignatureInvalid => f.write_str("signature verification failed"),
            Self::KemFailure => f.write_str("ML-KEM operation failed"),
            Self::BadLength { expected, actual } => {
                write!(f, "bad length: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for CryptoError {}
