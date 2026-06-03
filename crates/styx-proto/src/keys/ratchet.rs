//! Ratchet key (SPEC §4.2): per-step X25519 keypair for the Double Ratchet.
//!
//! Each ratchet step rotates a fresh X25519 keypair. The wrapper is
//! a thin role marker; the §7 ratchet state machine (slice 5) is what
//! decides when to rotate.

use rand_core::CryptoRng;

use crate::crypto::dh::{X25519PublicKey, X25519SecretKey, X25519SharedSecret};

#[derive(Clone)]
pub struct RatchetKey {
    secret: X25519SecretKey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RatchetPublicKey(pub X25519PublicKey);

impl RatchetKey {
    /// Generate a fresh ratchet keypair.
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self {
            secret: X25519SecretKey::from_bytes(seed),
        }
    }

    #[must_use]
    pub fn public(&self) -> RatchetPublicKey {
        RatchetPublicKey(self.secret.public())
    }

    /// X25519 DH against the peer's current ratchet public key.
    #[must_use]
    pub fn agree(&self, peer: &RatchetPublicKey) -> X25519SharedSecret {
        self.secret.diffie_hellman(&peer.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::SeedableRng;

    #[test]
    fn ratchet_step_agreement() {
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x10; 32]);
        let alice = RatchetKey::generate(&mut rng);
        let bob = RatchetKey::generate(&mut rng);

        let ss_ab = alice.agree(&bob.public());
        let ss_ba = bob.agree(&alice.public());
        assert_eq!(ss_ab.as_bytes(), ss_ba.as_bytes());
    }
}
