//! Per-conversation Double Ratchet (SPEC §7).
//!
//! Built across slices 5a–5d: the symmetric ratchet (root + chain KDF,
//! message keys), the DH ratchet (5b), skipped-message keys with `MAX_SKIP`
//! caps (5c), and header encryption (5d).

pub mod message;
pub mod session;
pub mod symmetric;

pub use message::{
    open_ratchet_frame, seal_ratchet_frame, RatchetFrameError, BODY_CIPHERTEXT_LEN, LEN_MARKER_LEN,
    MAX_PLAINTEXT_LEN, PADDED_PLAINTEXT_LEN,
};
pub use session::{EncryptedHeader, Header, Session, SessionError, ENC_HEADER_LEN, HEADER_LEN};
pub use symmetric::{
    kdf_ck, kdf_rk_he, mk_to_aead, ChainKey, HeaderKey, MessageKey, RootKey, SymmetricRatchet,
};
