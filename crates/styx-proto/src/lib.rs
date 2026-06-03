#![forbid(unsafe_code)]
//! Styx protocol core.
//!
//! Pure: no I/O, no networking, no filesystem, no wall clock. Audited crate
//! per `CLAUDE.md`. See `SPEC.md` for the authoritative design.

pub mod crypto;
pub mod handshake;
pub mod keys;
pub mod ratchet;
pub mod wire;

pub use crypto::CryptoError;

pub use ratchet::{
    open_ratchet_frame, seal_ratchet_frame, EncryptedHeader, RatchetFrameError, Session,
    SessionError, ENC_HEADER_LEN, MAX_PLAINTEXT_LEN,
};

pub use wire::{
    Frame, FrameError, FrameKind, WireError, FRAME_PAYLOAD_SIZE, FRAME_SIZE, HEADER_LEN,
    IDENTITY_PUBLIC_WIRE_LEN, INITIATOR_MESSAGE_WIRE_LEN, MAGIC, MAX_FRAME_SIZE,
    PREKEY_BUNDLE_WIRE_LEN, PROTOCOL_VERSION,
};
