//! Validated wire (de)serialization for the public handshake types
//! (SPEC §6, §15). These are the bytes that cross a transport to bootstrap
//! a session: the out-of-band [`IdentityPublicKey`], the relay-served
//! [`PrekeyBundle`], and the initiator's first [`InitiatorMessage`].
//!
//! # Validation is the only door
//!
//! Key material never derives `serde::Deserialize`. Reconstruction goes
//! exclusively through the hand-written `from_wire` constructors here (and
//! [`PrekeyBundle::from_wire`] in its own module), each of which runs the
//! same validation as the primitive `from_bytes` paths — Ed25519 point
//! validation, ML-KEM FIPS-203 key/ciphertext validation, exact-length
//! framing with no trailing bytes. There is no parsing path that bypasses
//! these checks, so a malformed or hostile byte string is rejected at the
//! boundary rather than turning into an invalid key deeper in the stack.
//!
//! Fixed-layout, big-endian, byte-exact. Lengths are constants (the §6
//! key sizes are all fixed), so every message has one canonical encoding.

use crate::crypto::dh::{X25519PublicKey, X25519_KEY_LEN};
use crate::crypto::kem::{
    MlKem768Ciphertext, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_ENCAPSULATION_KEY_LEN,
};
use crate::crypto::sig::{Ed25519VerifyingKey, ED25519_PUBLIC_LEN, ED25519_SIGNATURE_LEN};
use crate::crypto::CryptoError;
use crate::handshake::x3dh::InitiatorMessage;
use crate::keys::identity::IdentityPublicKey;

/// On-wire size of an [`IdentityPublicKey`]: Ed25519 verifying key + X25519
/// public key.
pub const IDENTITY_PUBLIC_WIRE_LEN: usize = ED25519_PUBLIC_LEN + X25519_KEY_LEN;

/// On-wire size of an [`InitiatorMessage`]: ephemeral X25519 public +
/// 1-byte OPK-used flag + ML-KEM-768 ciphertext.
pub const INITIATOR_MESSAGE_WIRE_LEN: usize = X25519_KEY_LEN + 1 + ML_KEM_768_CIPHERTEXT_LEN;

/// On-wire size of a [`PrekeyBundle`](crate::keys::PrekeyBundle): two
/// identity halves, the signed prekey, two Ed25519 signatures, a 1-byte
/// OPK-present flag, a fixed 32-byte OPK slot (zero when absent), and the
/// ML-KEM-768 encapsulation key. All fields are fixed length, so the whole
/// bundle is fixed length.
pub const PREKEY_BUNDLE_WIRE_LEN: usize = ED25519_PUBLIC_LEN      // identity_ed
    + X25519_KEY_LEN                                              // identity_x
    + X25519_KEY_LEN                                              // signed_prekey
    + ED25519_SIGNATURE_LEN                                       // spk_signature
    + ED25519_SIGNATURE_LEN                                       // pq_prekey_sig
    + 1                                                           // opk_present flag
    + X25519_KEY_LEN                                              // opk slot
    + ML_KEM_768_ENCAPSULATION_KEY_LEN; // pq_prekey

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Ran out of input mid-field: `needed` more bytes than the `got`
    /// remaining.
    UnexpectedEof { needed: usize, got: usize },
    /// Bytes left over after a complete message; the input is not a single
    /// canonical message. Fail closed.
    TrailingBytes { extra: usize },
    /// A boolean flag byte was neither 0 nor 1.
    BadFlag(u8),
    /// A field failed primitive validation (bad Ed25519 point, bad ML-KEM
    /// key/ciphertext, wrong length).
    Crypto(CryptoError),
}

impl From<CryptoError> for WireError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnexpectedEof { needed, got } => {
                write!(f, "unexpected end of input: needed {needed}, had {got}")
            }
            Self::TrailingBytes { extra } => write!(f, "{extra} trailing bytes after message"),
            Self::BadFlag(b) => write!(f, "flag byte {b} is not 0 or 1"),
            Self::Crypto(e) => write!(f, "field validation failed: {e}"),
        }
    }
}

impl std::error::Error for WireError {}

/// Bounds-checked, advance-only cursor over a byte slice. Every read is
/// length-checked before it touches the data, so a short or truncated
/// input yields [`WireError::UnexpectedEof`] rather than a panic. Shared by
/// the codecs in this module and [`PrekeyBundle::from_wire`].
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let remaining = self.bytes.len() - self.pos;
        if n > remaining {
            return Err(WireError::UnexpectedEof {
                needed: n,
                got: remaining,
            });
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    pub(crate) fn take_array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn take_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    /// Read a 0/1 flag byte, rejecting any other value.
    pub(crate) fn take_flag(&mut self) -> Result<bool, WireError> {
        match self.take_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(WireError::BadFlag(b)),
        }
    }

    /// Assert the input is fully consumed; reject trailing bytes.
    pub(crate) fn finish(self) -> Result<(), WireError> {
        let extra = self.bytes.len() - self.pos;
        if extra != 0 {
            return Err(WireError::TrailingBytes { extra });
        }
        Ok(())
    }
}

impl IdentityPublicKey {
    /// Encode to the fixed [`IDENTITY_PUBLIC_WIRE_LEN`] layout: `ed ‖ x`.
    #[must_use]
    pub fn to_wire(&self) -> [u8; IDENTITY_PUBLIC_WIRE_LEN] {
        let mut buf = [0u8; IDENTITY_PUBLIC_WIRE_LEN];
        buf[..ED25519_PUBLIC_LEN].copy_from_slice(&self.ed.to_bytes());
        buf[ED25519_PUBLIC_LEN..].copy_from_slice(self.x.as_bytes());
        buf
    }

    /// Parse and validate an identity public key. The Ed25519 half is
    /// point-validated; the X25519 half accepts any 32 bytes (every string
    /// is a valid Montgomery u-coordinate).
    ///
    /// # Errors
    /// [`WireError::UnexpectedEof`] / [`WireError::TrailingBytes`] on bad
    /// framing, [`WireError::Crypto`] on an invalid Ed25519 point.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let ed = Ed25519VerifyingKey::from_bytes(r.take_array::<ED25519_PUBLIC_LEN>()?)?;
        let x = X25519PublicKey::from_bytes(r.take_array::<X25519_KEY_LEN>()?);
        r.finish()?;
        Ok(Self { ed, x })
    }
}

impl InitiatorMessage {
    /// Encode to the fixed [`INITIATOR_MESSAGE_WIRE_LEN`] layout:
    /// `ek_a_pub ‖ opk_used ‖ kem_ct`.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(INITIATOR_MESSAGE_WIRE_LEN);
        buf.extend_from_slice(self.ek_a_pub.as_bytes());
        buf.push(u8::from(self.opk_used));
        buf.extend_from_slice(&self.kem_ct.to_bytes());
        debug_assert_eq!(buf.len(), INITIATOR_MESSAGE_WIRE_LEN);
        buf
    }

    /// Parse and validate the initiator's first message. The ML-KEM
    /// ciphertext is FIPS-203 length/shape validated.
    ///
    /// # Errors
    /// [`WireError::UnexpectedEof`] / [`WireError::TrailingBytes`] on bad
    /// framing, [`WireError::BadFlag`] on a non-boolean OPK flag,
    /// [`WireError::Crypto`] on an invalid ML-KEM ciphertext.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let ek_a_pub = X25519PublicKey::from_bytes(r.take_array::<X25519_KEY_LEN>()?);
        let opk_used = r.take_flag()?;
        let kem_ct = MlKem768Ciphertext::from_bytes(r.take(ML_KEM_768_CIPHERTEXT_LEN)?)?;
        r.finish()?;
        Ok(Self {
            ek_a_pub,
            kem_ct,
            opk_used,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::identity::IdentityKey;
    use crate::keys::prekey::{PqPrekey, PrekeyBundle, SignedPrekey};
    use rand_core::SeedableRng;

    fn rng(seed: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([seed; 32])
    }

    #[test]
    fn wire_len_constants() {
        assert_eq!(IDENTITY_PUBLIC_WIRE_LEN, 64);
        assert_eq!(INITIATOR_MESSAGE_WIRE_LEN, 32 + 1 + 1088);
        assert_eq!(
            PREKEY_BUNDLE_WIRE_LEN,
            32 + 32 + 32 + 64 + 64 + 1 + 32 + 1184
        );
    }

    #[test]
    fn identity_public_round_trip() {
        let id = IdentityKey::generate(&mut rng(0x01));
        let pk = id.public();
        let wire = pk.to_wire();
        assert_eq!(wire.len(), IDENTITY_PUBLIC_WIRE_LEN);
        let back = IdentityPublicKey::from_wire(&wire).unwrap();
        assert_eq!(back.ed.to_bytes(), pk.ed.to_bytes());
        assert_eq!(back.x.as_bytes(), pk.x.as_bytes());
    }

    #[test]
    fn identity_public_rejects_bad_ed_point() {
        // `from_bytes` rejects encodings that don't decompress to a curve
        // point (~half of all 32-byte strings), so a short deterministic
        // scan finds one. This proves from_wire runs Ed25519 validation
        // rather than blindly accepting the bytes.
        let mut wire = [0u8; IDENTITY_PUBLIC_WIRE_LEN];
        let mut rejected = None;
        for i in 0u16..=255 {
            wire[0] = u8::try_from(i).unwrap();
            if matches!(
                IdentityPublicKey::from_wire(&wire),
                Err(WireError::Crypto(_))
            ) {
                rejected = Some(i);
                break;
            }
        }
        assert!(
            rejected.is_some(),
            "expected some invalid Ed25519 encoding to be rejected by from_wire"
        );
    }

    #[test]
    fn identity_public_rejects_short_and_long() {
        let id = IdentityKey::generate(&mut rng(0x02));
        let wire = id.public().to_wire();
        assert!(matches!(
            IdentityPublicKey::from_wire(&wire[..IDENTITY_PUBLIC_WIRE_LEN - 1]),
            Err(WireError::UnexpectedEof { .. })
        ));
        let mut long = wire.to_vec();
        long.push(0);
        assert!(matches!(
            IdentityPublicKey::from_wire(&long),
            Err(WireError::TrailingBytes { extra: 1 })
        ));
    }

    #[test]
    fn initiator_message_round_trip() {
        let mut r = rng(0x03);
        let alice = IdentityKey::generate(&mut r);
        let bob = IdentityKey::generate(&mut r);
        let spk = SignedPrekey::generate(&mut r);
        let pqpk = PqPrekey::generate(&mut r);
        let bundle = PrekeyBundle::issue(&bob, &spk.public(), &pqpk.public(), None);
        let out = crate::handshake::x3dh::initiate(&alice, &bob.public(), &bundle, &mut r).unwrap();

        let wire = out.message.to_wire();
        assert_eq!(wire.len(), INITIATOR_MESSAGE_WIRE_LEN);
        let back = InitiatorMessage::from_wire(&wire).unwrap();
        assert_eq!(back.ek_a_pub.as_bytes(), out.message.ek_a_pub.as_bytes());
        assert_eq!(back.opk_used, out.message.opk_used);
        assert_eq!(back.kem_ct.to_bytes(), out.message.kem_ct.to_bytes());
    }

    #[test]
    fn initiator_message_rejects_bad_flag() {
        let mut bytes = vec![0u8; INITIATOR_MESSAGE_WIRE_LEN];
        bytes[X25519_KEY_LEN] = 2; // OPK flag neither 0 nor 1
        assert!(matches!(
            InitiatorMessage::from_wire(&bytes),
            Err(WireError::BadFlag(2))
        ));
    }
}
