//! Role-typed Styx keys (SPEC §4 and §6.1).
//!
//! These types wrap §5 primitive keys with their protocol role (identity,
//! signed prekey, one-time prekey, PQ prekey, ratchet key) so that
//! confusing one role for another is a type error, not a runtime check.
//!
//! Per SPEC §4.2 the identity key is two INDEPENDENT keys — Ed25519 for
//! signatures, X25519 for DH — not derived from one another. The two
//! halves are bound together via the [`prekey::PrekeyBundle`] signature
//! chain (§6.1).

pub mod identity;
pub mod prekey;
pub mod ratchet;

pub use identity::{IdentityKey, IdentityPublicKey};
pub use prekey::{
    OneTimePrekey, OneTimePrekeyPublic, PqPrekey, PqPrekeyPublic, PrekeyBundle, SignedPrekey,
    SignedPrekeyPublic,
};
pub use ratchet::{RatchetKey, RatchetPublicKey};
