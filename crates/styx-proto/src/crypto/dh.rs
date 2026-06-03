//! X25519 Diffie-Hellman (SPEC §5 Classical DH row, RFC 7748).
//!
//! Constructs the classical half of every hybrid session secret (§4.3).
//! Standalone X25519 shared secrets are deliberately wrapped in a marker
//! type that the public hybrid combiner consumes; this prevents the
//! classical secret from being mistaken for a session key.

use zeroize::{Zeroize, ZeroizeOnDrop};

pub const X25519_KEY_LEN: usize = 32;

/// X25519 private key. Stored clamped per RFC 7748 §5 by the underlying
/// implementation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct X25519SecretKey(x25519_dalek::StaticSecret);

/// X25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct X25519PublicKey(x25519_dalek::PublicKey);

/// Output of an X25519 DH operation. Marker type: hybrid combiner (§4.3)
/// is the only public consumer.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct X25519SharedSecret([u8; X25519_KEY_LEN]);

impl X25519SecretKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(x25519_dalek::StaticSecret::from(bytes))
    }

    #[must_use]
    pub fn public(&self) -> X25519PublicKey {
        X25519PublicKey(x25519_dalek::PublicKey::from(&self.0))
    }

    #[must_use]
    pub fn diffie_hellman(&self, peer: &X25519PublicKey) -> X25519SharedSecret {
        X25519SharedSecret(self.0.diffie_hellman(&peer.0).to_bytes())
    }
}

impl X25519PublicKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(x25519_dalek::PublicKey::from(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        self.0.as_bytes()
    }
}

impl X25519SharedSecret {
    /// Exposes raw bytes for the hybrid combiner only. Treat as a DH
    /// secret, not a session key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod kat {
    use super::*;

    // SOURCE: RFC 7748 §6.1 ("Curve25519").
    // <https://www.rfc-editor.org/rfc/rfc7748#section-6.1>
    #[test]
    fn x25519_rfc7748_6_1() {
        let alice_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let alice_pub_expected: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let bob_priv: [u8; 32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80,
            0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27,
            0xff, 0x88, 0xe0, 0xeb,
        ];
        let bob_pub_expected: [u8; 32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        let shared_expected: [u8; 32] = [
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35,
            0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c,
            0x1e, 0x16, 0x17, 0x42,
        ];

        let alice = X25519SecretKey::from_bytes(alice_priv);
        let bob = X25519SecretKey::from_bytes(bob_priv);
        assert_eq!(alice.public().as_bytes(), &alice_pub_expected);
        assert_eq!(bob.public().as_bytes(), &bob_pub_expected);

        let ss_ab = alice.diffie_hellman(&bob.public());
        let ss_ba = bob.diffie_hellman(&alice.public());
        assert_eq!(ss_ab.as_bytes(), &shared_expected);
        assert_eq!(ss_ba.as_bytes(), &shared_expected);
    }
}
