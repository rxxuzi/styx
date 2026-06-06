//! Styx handshake protocols (SPEC §6, §9).
//!
//! Hybrid X3DH bootstraps a session; the [`sealed`] box hides the initiator's
//! identity from the relay on first contact (sealed sender). MLS group joins
//! (§8) and the ratchet bootstrap (§7) compose on top.

pub mod sealed;
pub mod x3dh;

pub use sealed::{open_sealed, seal_to_prekey, SealedEnvelope, SEALED_OVERHEAD};
pub use x3dh::{HandshakeError, InitiatorMessage, InitiatorOutput};
