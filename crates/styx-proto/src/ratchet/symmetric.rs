//! Symmetric ratchet (SPEC §7, Signal Double Ratchet header-encryption
//! construction).
//!
//! The KDFs follow Signal verbatim; the domain-separator info strings are
//! Styx-specific so derivations cannot collide with other Styx HKDF uses.
//!
//! ```text
//! KDF_RK_HE(RK, dh_out):
//!     (RK', CK, NHK) <- HKDF-SHA256(salt = RK, ikm = dh_out,
//!                                   info = STYX-RATCHET-ROOT-v0, L = 96)
//!
//! KDF_CK(CK):
//!     MK  <- HMAC-SHA256(CK, 0x01)
//!     CK' <- HMAC-SHA256(CK, 0x02)
//!
//! mk_to_aead(MK):
//!     (key, nonce) <- HKDF-SHA256(salt = None, ikm = MK,
//!                                 info = STYX-RATCHET-MSG-v0, L = 44)
//! ```
//!
//! `KDF_RK_HE` outputs three 32-byte chunks (Signal §5.2 HE variant):
//! the next root key, the new chain key, and the next header key (`NHK`).
//! Sub-slice 5b plumbs `NHK` into the per-direction header-key state so
//! that 5d (actual header encryption) can read `HKs` / `HKr` straight
//! from the session.
//!
//! All key types here are secret material: `Zeroize + ZeroizeOnDrop`, no
//! `Debug`. Once a message key has been used to derive AEAD material it
//! has been consumed by move and is gone (Drop zeroizes the bytes).
//!
//! Sub-slices still owed: skipped-message keys + `MAX_SKIP` cap (5c),
//! actual header encryption (5d).

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::aead::{AeadKey, NONCE_LEN};
use crate::crypto::dh::X25519SharedSecret;
use crate::crypto::kdf::hkdf_sha256;
use crate::crypto::mac::hmac_sha256;
use crate::crypto::CryptoError;

pub const KEY_LEN: usize = 32;

const ROOT_KDF_INFO: &[u8] = b"STYX-RATCHET-ROOT-v0";
const MSG_KDF_INFO: &[u8] = b"STYX-RATCHET-MSG-v0";

/// Double Ratchet root key. Output of `KDF_RK`. Carried across DH ratchet
/// steps as the chain-of-trust between sessions.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RootKey([u8; KEY_LEN]);

/// Symmetric chain key. Advances once per message via `KDF_CK`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ChainKey([u8; KEY_LEN]);

/// Per-message key. By convention consumed by [`mk_to_aead`] which moves
/// the value and lets `Drop` zeroize the bytes.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MessageKey([u8; KEY_LEN]);

/// Header key (Signal HE variant). Used by the header-encryption layer
/// (5d) to seal / unseal message headers.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HeaderKey([u8; KEY_LEN]);

impl RootKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl HeaderKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl ChainKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl MessageKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// Root KDF, header-encryption variant (Signal `KDF_RK_HE`).
///
/// Combines the previous root key with a fresh X25519 DH output to
/// produce three 32-byte values: the next root key, the new chain key,
/// and the next header key (`NHK`). The HE Double Ratchet uses `NHK` to
/// rotate the per-direction header keys at each DH ratchet step.
///
/// # Errors
/// HKDF-SHA256 cannot fail for a 96-byte output (well under `255 * 32`),
/// but the result type keeps the door open and lets the caller bubble
/// unexpected primitive errors without changing the function signature
/// later.
pub fn kdf_rk_he(
    rk: &RootKey,
    dh_out: &X25519SharedSecret,
) -> Result<(RootKey, ChainKey, HeaderKey), CryptoError> {
    let mut out = [0u8; KEY_LEN * 3];
    let res = hkdf_sha256(
        Some(rk.as_bytes()),
        dh_out.as_bytes(),
        ROOT_KDF_INFO,
        &mut out,
    );
    if let Err(e) = res {
        out.zeroize();
        return Err(e);
    }
    let mut rk_next_bytes = [0u8; KEY_LEN];
    let mut ck_bytes = [0u8; KEY_LEN];
    let mut nhk_bytes = [0u8; KEY_LEN];
    rk_next_bytes.copy_from_slice(&out[..KEY_LEN]);
    ck_bytes.copy_from_slice(&out[KEY_LEN..KEY_LEN * 2]);
    nhk_bytes.copy_from_slice(&out[KEY_LEN * 2..]);
    out.zeroize();
    Ok((
        RootKey(rk_next_bytes),
        ChainKey(ck_bytes),
        HeaderKey(nhk_bytes),
    ))
}

/// Chain KDF (Signal `KDF_CK`):
/// `MK = HMAC-SHA256(CK, 0x01)`, `CK' = HMAC-SHA256(CK, 0x02)`.
/// Returns the advanced chain and the per-message key in that order.
#[must_use]
pub fn kdf_ck(ck: &ChainKey) -> (ChainKey, MessageKey) {
    let mk = hmac_sha256(ck.as_bytes(), &[0x01]);
    let ck_next = hmac_sha256(ck.as_bytes(), &[0x02]);
    (ChainKey(ck_next), MessageKey(mk))
}

/// Derive the AEAD key and nonce for one message from a message key.
/// `mk` is consumed by move; once this returns the message key bytes are
/// gone (Drop zeroizes). This is the "use exactly once" invariant for
/// per-message keys from SPEC §7.
///
/// The pass-by-value signature is deliberate (clippy's
/// `needless_pass_by_value` would suggest a reference, but the whole
/// point is to drop `mk` here so its bytes get zeroized).
///
/// # Panics
/// Cannot panic in practice: HKDF-SHA256 only fails when the output
/// length exceeds `255 * 32` bytes, and the output here is fixed at 44.
#[must_use]
#[allow(clippy::needless_pass_by_value)]
pub fn mk_to_aead(mk: MessageKey) -> (AeadKey, [u8; NONCE_LEN]) {
    let mut out = [0u8; KEY_LEN + NONCE_LEN];
    hkdf_sha256(None, mk.as_bytes(), MSG_KDF_INFO, &mut out)
        .expect("HKDF-SHA256 cannot fail at 44 bytes");
    let mut key_bytes = [0u8; KEY_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    key_bytes.copy_from_slice(&out[..KEY_LEN]);
    nonce.copy_from_slice(&out[KEY_LEN..]);
    out.zeroize();
    let ak = AeadKey::from_bytes(key_bytes);
    key_bytes.zeroize();
    (ak, nonce)
    // mk dropped here (zeroized).
}

/// Symmetric ratchet: holds one chain key, advances on each call to
/// `next_message_key`. The replaced chain key is dropped (zeroized).
pub struct SymmetricRatchet {
    chain: ChainKey,
}

impl SymmetricRatchet {
    #[must_use]
    pub fn new(initial: ChainKey) -> Self {
        Self { chain: initial }
    }

    /// Advance the chain by one step and return the resulting per-message
    /// key. The previous chain key is dropped before returning.
    pub fn next_message_key(&mut self) -> MessageKey {
        let (next_chain, mk) = kdf_ck(&self.chain);
        self.chain = next_chain;
        mk
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::{open, seal};
    use crate::crypto::dh::X25519SecretKey;

    fn ck(seed: u8) -> ChainKey {
        ChainKey::from_bytes([seed; KEY_LEN])
    }

    fn rk(seed: u8) -> RootKey {
        RootKey::from_bytes([seed; KEY_LEN])
    }

    // Determinism: same input → same outputs.
    #[test]
    fn kdf_ck_is_deterministic() {
        let (ck1, mk1) = kdf_ck(&ck(0x10));
        let (ck2, mk2) = kdf_ck(&ck(0x10));
        assert_eq!(ck1.as_bytes(), ck2.as_bytes());
        assert_eq!(mk1.as_bytes(), mk2.as_bytes());
    }

    // The MK and the next CK derived from a single CK are NOT the same.
    // (Sanity: KDF_CK must not collapse to identity.)
    #[test]
    fn kdf_ck_mk_and_next_ck_differ() {
        let (ck_next, mk) = kdf_ck(&ck(0x11));
        assert_ne!(ck_next.as_bytes(), mk.as_bytes());
        assert_ne!(ck_next.as_bytes(), ck(0x11).as_bytes());
    }

    // Advancing the chain a few steps produces distinct keys at every step.
    #[test]
    fn symmetric_ratchet_advances_and_does_not_repeat() {
        let mut sr = SymmetricRatchet::new(ck(0x20));
        let mk1 = sr.next_message_key();
        let mk2 = sr.next_message_key();
        let mk3 = sr.next_message_key();
        assert_ne!(mk1.as_bytes(), mk2.as_bytes());
        assert_ne!(mk2.as_bytes(), mk3.as_bytes());
        assert_ne!(mk1.as_bytes(), mk3.as_bytes());
    }

    // KDF_RK_HE: same RK + same DH output → same (RK', CK, NHK).
    #[test]
    fn kdf_rk_he_is_deterministic() {
        let alice = X25519SecretKey::from_bytes([0x01; 32]);
        let bob = X25519SecretKey::from_bytes([0x02; 32]);
        let dh_out = alice.diffie_hellman(&bob.public());

        let (rk_a, ck_a, nhk_a) = kdf_rk_he(&rk(0x30), &dh_out).unwrap();
        let (rk_b, ck_b, nhk_b) = kdf_rk_he(&rk(0x30), &dh_out).unwrap();
        assert_eq!(rk_a.as_bytes(), rk_b.as_bytes());
        assert_eq!(ck_a.as_bytes(), ck_b.as_bytes());
        assert_eq!(nhk_a.as_bytes(), nhk_b.as_bytes());
    }

    // KDF_RK_HE: distinct DH outputs → distinct (RK', CK, NHK).
    #[test]
    #[allow(clippy::similar_names)]
    fn kdf_rk_he_distinguishes_dh_inputs() {
        let alice = X25519SecretKey::from_bytes([0x03; 32]);
        let bob = X25519SecretKey::from_bytes([0x04; 32]);
        let carol = X25519SecretKey::from_bytes([0x05; 32]);
        let dh_ab = alice.diffie_hellman(&bob.public());
        let dh_ac = alice.diffie_hellman(&carol.public());

        let (rk_ab, _ck_ab, _nhk_ab) = kdf_rk_he(&rk(0x31), &dh_ab).unwrap();
        let (rk_ac, _ck_ac, _nhk_ac) = kdf_rk_he(&rk(0x31), &dh_ac).unwrap();
        assert_ne!(rk_ab.as_bytes(), rk_ac.as_bytes());
    }

    // KDF_RK_HE: the three outputs from one call are pairwise distinct.
    // Cheap sanity check that the 96-byte HKDF output didn't collapse to
    // a smaller distinct prefix.
    #[test]
    fn kdf_rk_he_outputs_are_pairwise_distinct() {
        let alice = X25519SecretKey::from_bytes([0x06; 32]);
        let bob = X25519SecretKey::from_bytes([0x07; 32]);
        let dh_out = alice.diffie_hellman(&bob.public());
        let (rk_next, ck, nhk) = kdf_rk_he(&rk(0x32), &dh_out).unwrap();
        assert_ne!(rk_next.as_bytes(), ck.as_bytes());
        assert_ne!(rk_next.as_bytes(), nhk.as_bytes());
        assert_ne!(ck.as_bytes(), nhk.as_bytes());
    }

    // mk_to_aead: encrypting and decrypting with the derived (key, nonce)
    // recovers the plaintext. End-to-end exercise of the per-message
    // material pipeline.
    #[test]
    fn mk_to_aead_round_trip() {
        let (_ck_next, mk_send) = kdf_ck(&ck(0x40));
        // Two independent derivations of the same MK from the same CK
        // (`kdf_ck` is deterministic) — represent sender and recipient
        // each computing the AEAD material from their own copy.
        let (_ck_next2, mk_recv) = kdf_ck(&ck(0x40));

        let (key_s, nonce_s) = mk_to_aead(mk_send);
        let (key_r, nonce_r) = mk_to_aead(mk_recv);
        assert_eq!(key_s.as_bytes(), key_r.as_bytes());
        assert_eq!(nonce_s, nonce_r);

        let plaintext = b"styx ratchet 5a smoke";
        let aad = b"frame-aad";
        let ciphertext = seal(&key_s, &nonce_s, aad, plaintext).unwrap();
        let recovered = open(&key_r, &nonce_r, aad, &ciphertext).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);
    }

    // Regression pin: with the all-zero chain key, the first message key
    // has a fixed value. NOT a conformance KAT — Signal's Double Ratchet
    // has no published vectors; this catches unintentional protocol
    // drift inside Styx between commits. Move this pin INTENTIONALLY
    // if `kdf_ck` ever changes (the byte string is the panic output
    // from a temporary `assert_eq!(mk.as_bytes(), &[0; 32])` test run).
    #[test]
    fn regression_first_message_key_from_zero_chain() {
        const PINNED_MK: [u8; KEY_LEN] = [
            0x3d, 0x7a, 0xfb, 0x66, 0x31, 0x24, 0xec, 0xbf, 0x2c, 0x95, 0x3f, 0x86, 0x3d, 0x4f,
            0xc8, 0x79, 0x6e, 0xeb, 0x2d, 0x37, 0x2b, 0x64, 0xaa, 0xd5, 0x86, 0x97, 0xec, 0x52,
            0x64, 0x64, 0x9c, 0xdb,
        ];
        let initial = ChainKey::from_bytes([0u8; KEY_LEN]);
        let (_next, mk) = kdf_ck(&initial);
        assert_eq!(mk.as_bytes(), &PINNED_MK);
    }
}
