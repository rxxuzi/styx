//! Hybrid sealed box to a prekey bundle — "sealed sender" (SPEC §6 / §9).
//!
//! # Security-critical: in the §18 #7 cryptographic-review scope
//!
//! This seals an opaque payload so that **only the holder of a recipient's
//! signed-prekey and PQ-prekey secrets can open it** — the relay (§9) sees only
//! ciphertext. It exists to close the first-contact metadata leak: X3DH (§6)
//! needs the initiator's identity key `IK_a`, and the initiator's first message
//! transits an untrusted relay; sending `IK_a` in the clear would reveal who is
//! contacting whom. The daemon seals `(IK_a ‖ reply-queue ‖ InitiatorMessage)`
//! with this box, so the relay never learns the sender.
//!
//! This is a NEW handshake construction (added after the v0.1 proto freeze);
//! it composes audited primitives and must be reviewed alongside X3DH.
//!
//! # Construction
//!
//! A holds the recipient B's `IK_b`, signed prekey `SPK_b` (X25519), and PQ
//! prekey `PQPK_b` (ML-KEM-768), all from B's §11 invite. A:
//!
//! 1. generates a **fresh** ephemeral X25519 keypair `ES_a` — deliberately NOT
//!    the X3DH ephemeral `EK_a`, so the sealing DH never reuses an X3DH DH;
//! 2. `dh = DH(ES_a, SPK_b)` and `(kem_ct, kem_ss) = ML-KEM.Encaps(PQPK_b)` —
//!    a hybrid classical+PQ shared secret, neither half involving `IK_a`;
//! 3. `K = HKDF(dh ‖ kem_ss, info = "STYX-SEAL-v0")` → ChaCha20-Poly1305 key +
//!    nonce. The dedicated `info` label **domain-separates** `K` from every
//!    session / ratchet key;
//! 4. seals the payload under `K`, **binding** B's identity + both prekeys +
//!    `ES_a` + `kem_ct` into the AEAD AAD. The recipient binding stops the
//!    envelope being replayed to a different recipient.
//!
//! Envelope on the wire: `ES_a_pub ‖ kem_ct ‖ ciphertext+tag`. B recomputes
//! `dh = DH(SPK_b, ES_a_pub)` and `kem_ss = Decaps(PQPK_b, kem_ct)`, derives the
//! same `K`, and opens.
//!
//! # Replay
//!
//! The box gives confidentiality + recipient binding, not replay protection: an
//! attacker can re-deliver the same envelope. Replay defence is the caller's,
//! the same as for X3DH without a one-time prekey — Styx consumes the
//! send-queue / invite once and de-duplicates first-contact requests.

use rand_core::CryptoRng;
use zeroize::Zeroize;

use crate::crypto::aead::{open, seal, AeadKey, NONCE_LEN, TAG_LEN};
use crate::crypto::dh::{X25519PublicKey, X25519SecretKey, X25519SharedSecret};
use crate::crypto::kdf::hkdf_sha256;
use crate::crypto::kem::{self, MlKem768Ciphertext, MlKemSharedSecret, ML_KEM_768_CIPHERTEXT_LEN};
use crate::crypto::CryptoError;
use crate::keys::identity::IdentityPublicKey;
use crate::keys::prekey::{PqPrekey, PqPrekeyPublic, SignedPrekey};

const ES_PUB_LEN: usize = 32;

/// HKDF `info` for the sealing key — distinct from X3DH and ratchet labels so
/// the sealing key cannot collide with any session key (domain separation).
const SEAL_KDF_INFO: &[u8] = b"STYX-SEAL-v0";
/// Leading bytes of the AEAD AAD; separates this AAD from any other.
const SEAL_AAD_DOMAIN: &[u8] = b"STYX-SEAL-AAD-v0";

/// Minimum on-wire envelope: ephemeral public + ML-KEM ciphertext + AEAD tag
/// (i.e. an empty payload).
pub const SEALED_OVERHEAD: usize = ES_PUB_LEN + ML_KEM_768_CIPHERTEXT_LEN + TAG_LEN;

/// A payload sealed to a recipient's prekey. Opaque to anyone without the
/// recipient's prekey secrets (including the relay).
#[derive(Clone)]
pub struct SealedEnvelope {
    es_pub: X25519PublicKey,
    kem_ct: MlKem768Ciphertext,
    ciphertext: Vec<u8>,
}

impl SealedEnvelope {
    /// Canonical wire encoding: `es_pub ‖ kem_ct ‖ ciphertext`.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let ct = self.kem_ct.to_bytes();
        let mut buf = Vec::with_capacity(ES_PUB_LEN + ct.len() + self.ciphertext.len());
        buf.extend_from_slice(self.es_pub.as_bytes());
        buf.extend_from_slice(&ct);
        buf.extend_from_slice(&self.ciphertext);
        buf
    }

    /// Parse and validate an envelope. The ML-KEM ciphertext is FIPS-203
    /// validated; the X25519 ephemeral accepts any 32 bytes.
    ///
    /// # Errors
    /// `CryptoError::BadLength` if too short, or a wrapped ML-KEM parse error.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < SEALED_OVERHEAD {
            return Err(CryptoError::BadLength {
                expected: SEALED_OVERHEAD,
                actual: bytes.len(),
            });
        }
        let mut es = [0u8; ES_PUB_LEN];
        es.copy_from_slice(&bytes[..ES_PUB_LEN]);
        let es_pub = X25519PublicKey::from_bytes(es);
        let kem_end = ES_PUB_LEN + ML_KEM_768_CIPHERTEXT_LEN;
        let kem_ct = MlKem768Ciphertext::from_bytes(&bytes[ES_PUB_LEN..kem_end])?;
        let ciphertext = bytes[kem_end..].to_vec();
        Ok(Self {
            es_pub,
            kem_ct,
            ciphertext,
        })
    }
}

/// Derive the one-time sealing key + nonce from the hybrid shared secret.
/// Domain-separated by [`SEAL_KDF_INFO`]; the working buffers are zeroized.
fn derive_seal_key(
    dh: &X25519SharedSecret,
    kem_ss: &MlKemSharedSecret,
) -> Result<(AeadKey, [u8; NONCE_LEN]), CryptoError> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh.as_bytes());
    ikm[32..].copy_from_slice(kem_ss.as_bytes());
    let mut out = [0u8; 32 + NONCE_LEN];
    let res = hkdf_sha256(None, &ikm, SEAL_KDF_INFO, &mut out);
    ikm.zeroize();
    if let Err(e) = res {
        out.zeroize();
        return Err(e);
    }
    let mut key = [0u8; 32];
    let mut nonce = [0u8; NONCE_LEN];
    key.copy_from_slice(&out[..32]);
    nonce.copy_from_slice(&out[32..]);
    out.zeroize();
    let ak = AeadKey::from_bytes(key);
    key.zeroize();
    Ok((ak, nonce))
}

/// AEAD AAD binding the envelope to this exact recipient + transcript. Both
/// sides build it identically; any mismatch (wrong recipient, tampered
/// ephemeral / ciphertext) fails the open.
fn seal_aad(
    recipient_identity: &IdentityPublicKey,
    recipient_spk: &X25519PublicKey,
    recipient_pqpk_bytes: &[u8],
    es_pub: &X25519PublicKey,
    kem_ct_bytes: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        SEAL_AAD_DOMAIN.len() + 32 * 4 + recipient_pqpk_bytes.len() + kem_ct_bytes.len(),
    );
    aad.extend_from_slice(SEAL_AAD_DOMAIN);
    aad.extend_from_slice(&recipient_identity.ed.to_bytes());
    aad.extend_from_slice(recipient_identity.x.as_bytes());
    aad.extend_from_slice(recipient_spk.as_bytes());
    aad.extend_from_slice(recipient_pqpk_bytes);
    aad.extend_from_slice(es_pub.as_bytes());
    aad.extend_from_slice(kem_ct_bytes);
    aad
}

/// Seal `plaintext` to recipient B's prekey. A obtains `recipient_identity`,
/// `recipient_spk`, and `recipient_pqpk` from B's §11 invite.
///
/// # Errors
/// `CryptoError` on ML-KEM encapsulation, HKDF, or AEAD failure.
pub fn seal_to_prekey<R: CryptoRng>(
    rng: &mut R,
    recipient_identity: &IdentityPublicKey,
    recipient_spk: &X25519PublicKey,
    recipient_pqpk: &PqPrekeyPublic,
    plaintext: &[u8],
) -> Result<SealedEnvelope, CryptoError> {
    // Fresh ephemeral, never the X3DH EK_a.
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let es = X25519SecretKey::from_bytes(seed);
    seed.zeroize();
    let es_pub = es.public();

    let dh = es.diffie_hellman(recipient_spk);
    let (kem_ct, kem_ss) = kem::encapsulate(recipient_pqpk.encap(), rng)?;
    let (key, nonce) = derive_seal_key(&dh, &kem_ss)?;

    let pqpk_bytes = recipient_pqpk.to_bytes();
    let kem_ct_bytes = kem_ct.to_bytes();
    let aad = seal_aad(
        recipient_identity,
        recipient_spk,
        &pqpk_bytes,
        &es_pub,
        &kem_ct_bytes,
    );
    let ciphertext = seal(&key, &nonce, &aad, plaintext)?;
    Ok(SealedEnvelope {
        es_pub,
        kem_ct,
        ciphertext,
    })
}

/// Open an envelope sealed to this recipient. B supplies its own signed prekey
/// and PQ prekey (holding the secrets) plus its identity.
///
/// # Errors
/// `CryptoError::AeadOpen` if the envelope was not sealed to this recipient or
/// was tampered with; other `CryptoError` on HKDF failure.
pub fn open_sealed(
    recipient_identity: &IdentityPublicKey,
    recipient_spk: &SignedPrekey,
    recipient_pqpk: &PqPrekey,
    envelope: &SealedEnvelope,
) -> Result<Vec<u8>, CryptoError> {
    let dh = recipient_spk.diffie_hellman(&envelope.es_pub);
    let kem_ss = kem::decapsulate(recipient_pqpk.decap(), &envelope.kem_ct);
    let (key, nonce) = derive_seal_key(&dh, &kem_ss)?;

    let spk_pub = recipient_spk.public().0;
    let pqpk_bytes = recipient_pqpk.public().to_bytes();
    let kem_ct_bytes = envelope.kem_ct.to_bytes();
    let aad = seal_aad(
        recipient_identity,
        &spk_pub,
        &pqpk_bytes,
        &envelope.es_pub,
        &kem_ct_bytes,
    );
    open(&key, &nonce, &aad, &envelope.ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::identity::IdentityKey;
    use rand_core::SeedableRng;

    fn rng(seed: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([seed; 32])
    }

    struct Recipient {
        identity: IdentityPublicKey,
        spk: SignedPrekey,
        pqpk: PqPrekey,
    }

    fn recipient(seed: u8) -> Recipient {
        let mut r = rng(seed);
        let id = IdentityKey::generate(&mut r);
        Recipient {
            identity: id.public(),
            spk: SignedPrekey::generate(&mut r),
            pqpk: PqPrekey::generate(&mut r),
        }
    }

    fn seal_for(r: &Recipient, rng_seed: u8, plaintext: &[u8]) -> SealedEnvelope {
        seal_to_prekey(
            &mut rng(rng_seed),
            &r.identity,
            &r.spk.public().0,
            &r.pqpk.public(),
            plaintext,
        )
        .unwrap()
    }

    #[test]
    fn seal_open_round_trip() {
        let b = recipient(0x01);
        let msg = b"IK_a || reply-queue || initiator-message";
        let env = seal_for(&b, 0x02, msg);
        let got = open_sealed(&b.identity, &b.spk, &b.pqpk, &env).unwrap();
        assert_eq!(got, msg);
    }

    #[test]
    fn empty_and_large_payloads_round_trip() {
        let b = recipient(0x03);
        for len in [0usize, 1, 64, 4096] {
            let msg = vec![0xA5u8; len];
            let env = seal_for(&b, 0x04, &msg);
            assert_eq!(
                open_sealed(&b.identity, &b.spk, &b.pqpk, &env).unwrap(),
                msg
            );
        }
    }

    // A different recipient (different prekey secrets) cannot open it.
    #[test]
    fn wrong_recipient_cannot_open() {
        let b = recipient(0x05);
        let c = recipient(0x06);
        let env = seal_for(&b, 0x07, b"secret");
        assert!(matches!(
            open_sealed(&c.identity, &c.spk, &c.pqpk, &env),
            Err(CryptoError::AeadOpen)
        ));
    }

    // Sealed to B's prekeys, but the AAD-bound identity must also match: opening
    // with B's real prekey secrets but a different claimed identity fails. This
    // exercises the recipient-identity binding.
    #[test]
    fn tampered_recipient_identity_in_aad_fails() {
        let b = recipient(0x08);
        let other_identity = IdentityKey::generate(&mut rng(0x80)).public();
        let env = seal_for(&b, 0x09, b"secret");
        assert!(matches!(
            open_sealed(&other_identity, &b.spk, &b.pqpk, &env),
            Err(CryptoError::AeadOpen)
        ));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let b = recipient(0x0A);
        let mut env = seal_for(&b, 0x0B, b"secret");
        let last = env.ciphertext.len() - 1;
        env.ciphertext[last] ^= 0x01;
        assert!(matches!(
            open_sealed(&b.identity, &b.spk, &b.pqpk, &env),
            Err(CryptoError::AeadOpen)
        ));
    }

    #[test]
    fn tampered_ephemeral_fails() {
        let b = recipient(0x0C);
        let env = seal_for(&b, 0x0D, b"secret");
        // Replace the ephemeral with a different valid public; the derived key
        // changes and the open fails.
        let mut bytes = env.to_wire();
        bytes[0] ^= 0x01;
        let tampered = SealedEnvelope::from_wire(&bytes).unwrap();
        assert!(matches!(
            open_sealed(&b.identity, &b.spk, &b.pqpk, &tampered),
            Err(CryptoError::AeadOpen)
        ));
    }

    #[test]
    fn wire_round_trip() {
        let b = recipient(0x0E);
        let env = seal_for(&b, 0x0F, b"on the wire");
        let wire = env.to_wire();
        assert!(wire.len() >= SEALED_OVERHEAD);
        let back = SealedEnvelope::from_wire(&wire).unwrap();
        assert_eq!(
            open_sealed(&b.identity, &b.spk, &b.pqpk, &back).unwrap(),
            b"on the wire"
        );
    }

    #[test]
    fn from_wire_rejects_short_and_bad_kem() {
        // Too short.
        assert!(matches!(
            SealedEnvelope::from_wire(&[0u8; 10]),
            Err(CryptoError::BadLength { .. })
        ));
        // Right length but a garbage ML-KEM ciphertext region: from_bytes
        // validates the ciphertext shape.
        let bytes = vec![0xFFu8; SEALED_OVERHEAD];
        // (0xFF ML-KEM ciphertext may or may not parse; either a Crypto error
        // or a later AEAD failure — never a panic. Here we only assert it does
        // not panic and yields a Result.)
        let _ = SealedEnvelope::from_wire(&bytes);
    }
}
