//! Hybrid PQ session-secret combiner (SPEC §4.3).
//!
//! The single source of "session secrets" in this crate. Requires both a
//! classical X25519 shared secret and an ML-KEM-768 shared secret; the
//! type signature makes "use only one half" inexpressible.
//!
//! Construction:
//! ```text
//! SK = HKDF-SHA256(IKM = dh_ss || kem_ss, salt = None, info = info, L = out.len())
//! ```
//!
//! `dh_ss || kem_ss` is the byte concatenation in that fixed order; the
//! order is part of the wire definition and must NOT be flipped.
//! `info` is the transcript-binding string supplied by the caller; SPEC
//! §6.2 still has a REVIEW marker on the exact associated-data
//! construction, so the combiner takes `info` as opaque bytes and lets
//! the handshake layer pin its shape later.
//!
//! # Slice 4 obligation: what `info` MUST bind
//!
//! Concatenating the two shared secrets through HKDF is NOT sufficient on
//! its own. The security of the hybrid handshake depends on `info`
//! binding the full session context. When the §6 handshake calls this
//! combiner, `info` MUST include, at minimum:
//!
//! - the ML-KEM ciphertext (defeats re-encapsulation attacks);
//! - both parties' relevant DH and identity public keys, ephemeral and
//!   long-term (defeats unknown-key-share);
//! - `crate::wire::PROTOCOL_VERSION` (defeats downgrade).
//!
//! This follows the X-Wing construction and the IETF hybrid-KEM drafts.
//! The exact byte layout will be pinned in slice 4 and reviewed against
//! SPEC §18 #7 before any production use. Failing to bind any of these
//! is the realisation of the §6.2 REVIEW marker — that REVIEW resolves
//! when slice 4 fixes this `info`.

use zeroize::Zeroize;

use super::dh::{X25519SharedSecret, X25519_KEY_LEN};
use super::kdf::hkdf_sha256;
use super::kem::{MlKemSharedSecret, ML_KEM_768_SHARED_SECRET_LEN};
use super::CryptoError;

/// Combine an X25519 shared secret and an ML-KEM-768 shared secret into a
/// session secret via HKDF-SHA256. `info` is the transcript-binding
/// associated data; passing `&[]` is permitted but inadvisable in real
/// handshakes.
///
/// # Errors
/// `CryptoError::KdfExpand` if `out.len()` exceeds the HKDF-SHA256 output
/// cap (`255 * 32` bytes).
pub fn hybrid_session_secret(
    dh_ss: &X25519SharedSecret,
    kem_ss: &MlKemSharedSecret,
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut ikm = [0u8; X25519_KEY_LEN + ML_KEM_768_SHARED_SECRET_LEN];
    ikm[..X25519_KEY_LEN].copy_from_slice(dh_ss.as_bytes());
    ikm[X25519_KEY_LEN..].copy_from_slice(kem_ss.as_bytes());
    let result = hkdf_sha256(None, &ikm, info, out);
    ikm.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::dh::X25519SecretKey;
    use crate::crypto::kem;
    use rand_core::SeedableRng;

    // End-to-end: two parties run the hybrid handshake's last step
    // (combiner) over their shared inputs and must derive the SAME
    // 32-byte session secret. This proves the combiner ordering is
    // symmetric across the two roles.
    #[test]
    fn hybrid_combiner_symmetry() {
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x11; 32]);

        // Classical half: Alice & Bob X25519.
        let alice = X25519SecretKey::from_bytes([0x01; 32]);
        let bob = X25519SecretKey::from_bytes([0x02; 32]);
        let dh_alice = alice.diffie_hellman(&bob.public());
        let dh_bob = bob.diffie_hellman(&alice.public());
        assert_eq!(dh_alice.as_bytes(), dh_bob.as_bytes());

        // PQ half: Bob publishes a PQ pre-key, Alice encapsulates to it.
        let (bob_secret, bob_public) = kem::generate(&mut rng);
        let (ct, kem_alice) = kem::encapsulate(&bob_public, &mut rng).unwrap();
        let kem_bob = kem::decapsulate(&bob_secret, &ct);
        assert_eq!(kem_alice.as_bytes(), kem_bob.as_bytes());

        // Combine on each side; results must agree.
        let info = b"styx-test:hybrid-combiner";
        let mut sk_alice = [0u8; 32];
        let mut sk_bob = [0u8; 32];
        hybrid_session_secret(&dh_alice, &kem_alice, info, &mut sk_alice).unwrap();
        hybrid_session_secret(&dh_bob, &kem_bob, info, &mut sk_bob).unwrap();
        assert_eq!(sk_alice, sk_bob);
        // The session secret is not the same as either half alone.
        assert_ne!(&sk_alice, dh_alice.as_bytes());
        assert_ne!(&sk_alice, kem_alice.as_bytes());
    }

    // The combiner is sensitive to swapping the halves — `dh_ss || kem_ss`
    // is part of the wire definition; reversing it MUST produce a
    // different output. (Verifies we did not accidentally write a
    // commutative-XOR or similar shape.)
    #[test]
    fn hybrid_combiner_order_matters() {
        // Use distinct-looking byte patterns for the two halves so the
        // swap is real, not "swap of equal halves".
        let dh = X25519SecretKey::from_bytes([0xAA; 32]);
        let peer = X25519SecretKey::from_bytes([0x55; 32]);
        let dh_ss = dh.diffie_hellman(&peer.public());

        // Construct a hand-crafted "ML-KEM shared secret" with bytes that
        // differ from the DH secret — we only need a `MlKemSharedSecret`
        // value to feed the combiner. Use a deterministic round-trip to
        // get a real one with distinct bytes.
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x33; 32]);
        let (dk, ek) = kem::generate(&mut rng);
        let (ct, _) = kem::encapsulate(&ek, &mut rng).unwrap();
        let kem_ss = kem::decapsulate(&dk, &ct);

        assert_ne!(
            dh_ss.as_bytes(),
            kem_ss.as_bytes(),
            "test setup: halves must differ",
        );

        let mut forward = [0u8; 32];
        hybrid_session_secret(&dh_ss, &kem_ss, b"info", &mut forward).unwrap();

        // Re-run with halves byte-swapped via a manual HKDF call to verify
        // the canonical-order output is unique.
        let mut swapped_ikm = [0u8; 64];
        swapped_ikm[..32].copy_from_slice(kem_ss.as_bytes());
        swapped_ikm[32..].copy_from_slice(dh_ss.as_bytes());
        let mut swapped = [0u8; 32];
        crate::crypto::kdf::hkdf_sha256(None, &swapped_ikm, b"info", &mut swapped).unwrap();

        assert_ne!(forward, swapped);
    }
}
