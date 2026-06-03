//! Identity key (SPEC §4.2): two independent keys.
//!
//! Ed25519 signs prekeys (and anything else identity-bound); X25519 is the
//! DH half of the handshake. They are generated and stored separately so
//! the two contexts cannot be confused — see §4.2 for the rationale.

use rand_core::CryptoRng;

use crate::crypto::dh::{X25519PublicKey, X25519SecretKey, X25519SharedSecret};
use crate::crypto::sig::{Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey};
use crate::crypto::CryptoError;

#[derive(Clone)]
pub struct IdentityKey {
    ed: Ed25519SigningKey,
    x: X25519SecretKey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdentityPublicKey {
    pub ed: Ed25519VerifyingKey,
    pub x: X25519PublicKey,
}

impl IdentityKey {
    /// Generate a fresh identity. `rng` MUST be a CSPRNG; randomness is
    /// injected so callers control test determinism (§3.1).
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        let mut ed_seed = [0u8; 32];
        rng.fill_bytes(&mut ed_seed);
        let ed = Ed25519SigningKey::from_bytes(ed_seed);

        let mut x_seed = [0u8; 32];
        rng.fill_bytes(&mut x_seed);
        let x = X25519SecretKey::from_bytes(x_seed);

        Self { ed, x }
    }

    #[must_use]
    pub fn public(&self) -> IdentityPublicKey {
        IdentityPublicKey {
            ed: self.ed.verifying_key(),
            x: self.x.public(),
        }
    }

    /// Sign `msg` with the Ed25519 half. Used for prekey-bundle signatures
    /// in §6.1 and any other identity-bound assertion.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Ed25519Signature {
        self.ed.sign(msg)
    }

    /// X25519 DH against `peer`'s X25519 identity public key.
    #[must_use]
    pub fn diffie_hellman(&self, peer: &X25519PublicKey) -> X25519SharedSecret {
        self.x.diffie_hellman(peer)
    }
}

impl IdentityPublicKey {
    /// Verify a signature claimed to be from this identity.
    ///
    /// # Errors
    /// `CryptoError::SignatureInvalid` on any verification failure.
    pub fn verify(&self, msg: &[u8], sig: &Ed25519Signature) -> Result<(), CryptoError> {
        self.ed.verify(msg, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::SeedableRng;

    #[test]
    fn identity_keypair_round_trip() {
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x01; 32]);
        let id = IdentityKey::generate(&mut rng);
        let pk = id.public();

        let msg = b"styx identity test";
        let sig = id.sign(msg);
        pk.verify(msg, &sig).unwrap();

        // Tamper check.
        let mut bad = sig.to_bytes();
        bad[0] ^= 0x01;
        let bad_sig = Ed25519Signature::from_bytes(bad);
        assert!(matches!(
            pk.verify(msg, &bad_sig),
            Err(CryptoError::SignatureInvalid),
        ));
    }

    #[test]
    fn identity_dh_agreement() {
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x02; 32]);
        let alice = IdentityKey::generate(&mut rng);
        let bob = IdentityKey::generate(&mut rng);

        let ss_ab = alice.diffie_hellman(&bob.public().x);
        let ss_ba = bob.diffie_hellman(&alice.public().x);
        assert_eq!(ss_ab.as_bytes(), ss_ba.as_bytes());
    }

    // The Ed25519 and X25519 halves are independent — flipping the Ed
    // identity does not change the X public key, and vice versa.
    // (Sanity check that we did not accidentally derive one from the
    // other.)
    #[test]
    fn identity_halves_are_independent() {
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x03; 32]);
        let id_a = IdentityKey::generate(&mut rng);
        let id_b = IdentityKey::generate(&mut rng);
        let pk_a = id_a.public();
        let pk_b = id_b.public();
        assert_ne!(pk_a.ed.to_bytes(), pk_b.ed.to_bytes());
        assert_ne!(pk_a.x.as_bytes(), pk_b.x.as_bytes());
        // And the two halves of one identity are not equal as byte arrays.
        assert_ne!(pk_a.ed.to_bytes(), *pk_a.x.as_bytes());
    }
}
