//! Prekeys and `PrekeyBundle` (SPEC §4.2, §6.1).
//!
//! Wire shape of the published bundle (§6.1):
//! ```text
//! PrekeyBundle {
//!     identity_key_ed:  [u8; 32],
//!     identity_key_x:   [u8; 32],
//!     signed_prekey:    [u8; 32],
//!     spk_signature:    [u8; 64],         // Ed25519 over signed_prekey bytes
//!     pq_prekey:        MlKemPublicKey,   // 1184 bytes for ML-KEM-768
//!     pq_prekey_sig:    [u8; 64],         // Ed25519 over pq_prekey bytes
//!     one_time_prekey:  Option<[u8; 32]>,
//! }
//! ```
//!
//! Verification chain: the Ed25519 half of the identity signs each prekey.
//! That transitively authenticates the X25519 identity half too, because
//! the bundle ties both halves to one identity (§4.2).

use rand_core::CryptoRng;

use super::identity::IdentityKey;
use crate::crypto::dh::{X25519PublicKey, X25519SecretKey, X25519SharedSecret};
use crate::crypto::kem::{
    self, MlKem768DecapsulationKey, MlKem768EncapsulationKey, ML_KEM_768_ENCAPSULATION_KEY_LEN,
};
use crate::crypto::sig::{Ed25519Signature, Ed25519VerifyingKey};
use crate::crypto::CryptoError;
use crate::wire::codec::{Reader, WireError};
use crate::wire::PREKEY_BUNDLE_WIRE_LEN;

#[derive(Clone)]
pub struct SignedPrekey {
    secret: X25519SecretKey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignedPrekeyPublic(pub X25519PublicKey);

#[derive(Clone)]
pub struct OneTimePrekey {
    secret: X25519SecretKey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OneTimePrekeyPublic(pub X25519PublicKey);

pub struct PqPrekey {
    decap: MlKem768DecapsulationKey,
    encap: MlKem768EncapsulationKey,
}

pub struct PqPrekeyPublic {
    encap: MlKem768EncapsulationKey,
}

impl SignedPrekey {
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self {
            secret: X25519SecretKey::from_bytes(seed),
        }
    }

    #[must_use]
    pub fn public(&self) -> SignedPrekeyPublic {
        SignedPrekeyPublic(self.secret.public())
    }

    #[must_use]
    pub fn diffie_hellman(&self, peer: &X25519PublicKey) -> X25519SharedSecret {
        self.secret.diffie_hellman(peer)
    }

    /// Clone the inner DH secret for use as the responder's initial Double
    /// Ratchet `DHs` (SPEC §7). The clone is short-lived: it lives only as
    /// long as the resulting session before the first DH ratchet step
    /// replaces it.
    #[must_use]
    pub fn dh_secret_clone(&self) -> X25519SecretKey {
        self.secret.clone()
    }
}

impl OneTimePrekey {
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self {
            secret: X25519SecretKey::from_bytes(seed),
        }
    }

    #[must_use]
    pub fn public(&self) -> OneTimePrekeyPublic {
        OneTimePrekeyPublic(self.secret.public())
    }

    #[must_use]
    pub fn diffie_hellman(&self, peer: &X25519PublicKey) -> X25519SharedSecret {
        self.secret.diffie_hellman(peer)
    }
}

impl PqPrekey {
    pub fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        let (decap, encap) = kem::generate(rng);
        Self { decap, encap }
    }

    /// # Panics
    /// Never in practice: the bytes are produced by an in-memory valid
    /// encapsulation key and re-parsed by the same crate. A panic here
    /// would indicate a corrupted dependency.
    #[must_use]
    pub fn public(&self) -> PqPrekeyPublic {
        // ML-KEM-768 wire encoding is canonical; round-trip through bytes
        // is the cleanest way to clone the encapsulation key without
        // requiring `Clone` on the underlying type.
        let bytes = self.encap.to_bytes();
        let encap = MlKem768EncapsulationKey::from_bytes(&bytes).unwrap();
        PqPrekeyPublic { encap }
    }

    /// Access the decapsulation key. The handshake initiator decapsulates
    /// against this in §6.2.
    #[must_use]
    pub fn decap(&self) -> &MlKem768DecapsulationKey {
        &self.decap
    }
}

impl PqPrekeyPublic {
    #[must_use]
    pub fn encap(&self) -> &MlKem768EncapsulationKey {
        &self.encap
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encap.to_bytes()
    }

    /// # Errors
    /// `CryptoError::BadLength` / `CryptoError::KemFailure` if `bytes` is
    /// not a valid ML-KEM-768 encapsulation key encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            encap: MlKem768EncapsulationKey::from_bytes(bytes)?,
        })
    }
}

/// Published prekey bundle (SPEC §6.1).
#[derive(Clone)]
pub struct PrekeyBundle {
    identity_ed: Ed25519VerifyingKey,
    identity_x: X25519PublicKey,
    signed_prekey: X25519PublicKey,
    spk_signature: Ed25519Signature,
    pq_prekey_bytes: Vec<u8>,
    pq_prekey_sig: Ed25519Signature,
    one_time_prekey: Option<X25519PublicKey>,
}

impl PrekeyBundle {
    /// Build and sign a bundle. The identity Ed25519 key signs each prekey;
    /// `verify` reverses the chain.
    #[must_use]
    pub fn issue(
        identity: &IdentityKey,
        spk: &SignedPrekeyPublic,
        pq: &PqPrekeyPublic,
        otp: Option<&OneTimePrekeyPublic>,
    ) -> Self {
        let id_pub = identity.public();
        let pq_bytes = pq.to_bytes();
        let spk_signature = identity.sign(spk.0.as_bytes());
        let pq_prekey_sig = identity.sign(&pq_bytes);
        Self {
            identity_ed: id_pub.ed,
            identity_x: id_pub.x,
            signed_prekey: spk.0,
            spk_signature,
            pq_prekey_bytes: pq_bytes,
            pq_prekey_sig,
            one_time_prekey: otp.map(|o| o.0),
        }
    }

    /// Verify both prekey signatures using the bundle's own `identity_ed`.
    ///
    /// **Warning**: This is a self-consistency check only. An attacker who
    /// forges an entire bundle (substituting their own `identity_ed` and
    /// re-signing all prekeys) will pass this check. For authenticated
    /// verification anchored on a trusted identity, use
    /// [`PrekeyBundle::verify_against_identity`]. The X3DH handshake (§6)
    /// MUST use that anchored variant.
    ///
    /// # Errors
    /// `CryptoError::SignatureInvalid` if either prekey signature fails to
    /// verify. `CryptoError::BadLength` if the pq prekey field is the wrong
    /// length.
    pub fn verify(&self) -> Result<(), CryptoError> {
        if self.pq_prekey_bytes.len() != ML_KEM_768_ENCAPSULATION_KEY_LEN {
            return Err(CryptoError::BadLength {
                expected: ML_KEM_768_ENCAPSULATION_KEY_LEN,
                actual: self.pq_prekey_bytes.len(),
            });
        }
        self.identity_ed
            .verify(self.signed_prekey.as_bytes(), &self.spk_signature)?;
        self.identity_ed
            .verify(&self.pq_prekey_bytes, &self.pq_prekey_sig)?;
        Ok(())
    }

    /// Verify the bundle against a trusted identity. Per the SPEC §4.2
    /// dual-key authentication scheme: the trusted `IdentityPublicKey` is
    /// delivered out-of-band (§11 invite + safety number) and covers
    /// BOTH the Ed25519 and X25519 halves. This method anchors the
    /// untrusted bundle on that trusted identity by checking:
    ///
    /// 1. `bundle.identity_ed == trusted.ed` — the bundle is signed by
    ///    the right Ed25519 identity.
    /// 2. `bundle.identity_x == trusted.x` — the X25519 identity in the
    ///    bundle matches what was authenticated out-of-band.
    /// 3. SPK and PQ prekey signatures verify under `trusted.ed`.
    ///
    /// Without step 2 an attacker could swap `identity_x` and the
    /// signature check would still pass (the spec §6.2 DH operations
    /// would then use an unauthenticated DH public key). This is the
    /// realisation of slice 4 requirement B.
    ///
    /// # Errors
    /// `CryptoError::SignatureInvalid` on identity-mismatch or signature
    /// failure. `CryptoError::BadLength` on bad PQ prekey length.
    pub fn verify_against_identity(
        &self,
        trusted: &super::identity::IdentityPublicKey,
    ) -> Result<(), CryptoError> {
        if self.identity_ed != trusted.ed || self.identity_x != trusted.x {
            return Err(CryptoError::SignatureInvalid);
        }
        self.verify()
    }

    #[must_use]
    pub const fn identity_ed(&self) -> &Ed25519VerifyingKey {
        &self.identity_ed
    }

    #[must_use]
    pub const fn identity_x(&self) -> &X25519PublicKey {
        &self.identity_x
    }

    #[must_use]
    pub const fn signed_prekey(&self) -> &X25519PublicKey {
        &self.signed_prekey
    }

    #[must_use]
    pub const fn one_time_prekey(&self) -> Option<&X25519PublicKey> {
        self.one_time_prekey.as_ref()
    }

    /// # Errors
    /// `CryptoError::BadLength` / `CryptoError::KemFailure` if the bundle's
    /// pq prekey bytes do not parse.
    pub fn pq_prekey(&self) -> Result<PqPrekeyPublic, CryptoError> {
        PqPrekeyPublic::from_bytes(&self.pq_prekey_bytes)
    }

    /// Encode to the fixed [`PREKEY_BUNDLE_WIRE_LEN`] layout (§6.1). All
    /// fields are fixed length; the OPK is a 1-byte present flag plus a
    /// 32-byte slot (zero-filled when absent).
    ///
    /// [`PREKEY_BUNDLE_WIRE_LEN`]: crate::wire::PREKEY_BUNDLE_WIRE_LEN
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(PREKEY_BUNDLE_WIRE_LEN);
        buf.extend_from_slice(&self.identity_ed.to_bytes());
        buf.extend_from_slice(self.identity_x.as_bytes());
        buf.extend_from_slice(self.signed_prekey.as_bytes());
        buf.extend_from_slice(&self.spk_signature.to_bytes());
        buf.extend_from_slice(&self.pq_prekey_sig.to_bytes());
        buf.push(u8::from(self.one_time_prekey.is_some()));
        let opk_slot = self.one_time_prekey.map_or([0u8; 32], |o| *o.as_bytes());
        buf.extend_from_slice(&opk_slot);
        buf.extend_from_slice(&self.pq_prekey_bytes);
        debug_assert_eq!(buf.len(), PREKEY_BUNDLE_WIRE_LEN);
        buf
    }

    /// Parse and validate a bundle off the wire. Validates the Ed25519
    /// identity point and the ML-KEM-768 prekey (FIPS-203), framing, and
    /// the OPK flag.
    ///
    /// This is *structural* validation only — it does NOT verify the prekey
    /// signatures, because those are meaningful only when anchored on a
    /// trusted out-of-band identity. The caller MUST still run
    /// [`PrekeyBundle::verify_against_identity`] before any DH; the X3DH
    /// initiator ([`crate::handshake::x3dh::initiate`]) does exactly that.
    ///
    /// # Errors
    /// [`WireError::UnexpectedEof`] / [`WireError::TrailingBytes`] on bad
    /// framing, [`WireError::BadFlag`] on a non-boolean OPK flag, and
    /// [`WireError::Crypto`] on an invalid Ed25519 identity point or an
    /// invalid ML-KEM prekey.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let identity_ed = Ed25519VerifyingKey::from_bytes(r.take_array::<32>()?)?;
        let identity_x = X25519PublicKey::from_bytes(r.take_array::<32>()?);
        let signed_prekey = X25519PublicKey::from_bytes(r.take_array::<32>()?);
        let spk_signature = Ed25519Signature::from_bytes(r.take_array::<64>()?);
        let pq_prekey_sig = Ed25519Signature::from_bytes(r.take_array::<64>()?);
        let opk_present = r.take_flag()?;
        let opk_bytes = r.take_array::<32>()?;
        let one_time_prekey = opk_present.then(|| X25519PublicKey::from_bytes(opk_bytes));
        let pq_slice = r.take(ML_KEM_768_ENCAPSULATION_KEY_LEN)?;
        // Reject a bad ML-KEM prekey at the boundary (FIPS-203 validation).
        let _validated = PqPrekeyPublic::from_bytes(pq_slice)?;
        let pq_prekey_bytes = pq_slice.to_vec();
        r.finish()?;
        Ok(Self {
            identity_ed,
            identity_x,
            signed_prekey,
            spk_signature,
            pq_prekey_bytes,
            pq_prekey_sig,
            one_time_prekey,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::SeedableRng;

    fn fresh_rng(seed: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([seed; 32])
    }

    #[test]
    fn prekey_bundle_issue_then_verify() {
        let mut rng = fresh_rng(0x20);
        let identity = IdentityKey::generate(&mut rng);
        let spk = SignedPrekey::generate(&mut rng);
        let pq = PqPrekey::generate(&mut rng);
        let otp = OneTimePrekey::generate(&mut rng);

        let bundle =
            PrekeyBundle::issue(&identity, &spk.public(), &pq.public(), Some(&otp.public()));
        bundle.verify().unwrap();
        assert_eq!(bundle.signed_prekey(), &spk.public().0);
        assert_eq!(bundle.one_time_prekey(), Some(&otp.public().0));
    }

    // Wire round-trip: a reconstructed bundle still anchors on the trusted
    // identity (signatures survive), with and without a one-time prekey.
    #[test]
    fn prekey_bundle_wire_round_trip() {
        for with_otp in [false, true] {
            let mut rng = fresh_rng(0x2A);
            let identity = IdentityKey::generate(&mut rng);
            let spk = SignedPrekey::generate(&mut rng);
            let pq = PqPrekey::generate(&mut rng);
            let otp = OneTimePrekey::generate(&mut rng);
            let bundle = PrekeyBundle::issue(
                &identity,
                &spk.public(),
                &pq.public(),
                with_otp.then(|| otp.public()).as_ref(),
            );

            let wire = bundle.to_wire();
            assert_eq!(wire.len(), PREKEY_BUNDLE_WIRE_LEN);
            let back = PrekeyBundle::from_wire(&wire).unwrap();
            // Reconstructed bundle verifies against the same trusted identity.
            back.verify_against_identity(&identity.public()).unwrap();
            assert_eq!(back.signed_prekey(), bundle.signed_prekey());
            assert_eq!(back.one_time_prekey(), bundle.one_time_prekey());
            assert_eq!(back.pq_prekey().unwrap().to_bytes(), pq.public().to_bytes());
            assert_eq!(back.to_wire(), wire);
        }
    }

    // A tampered identity_x must not survive: from_wire accepts it
    // structurally (any 32 bytes is a valid X25519 public), but the
    // anchored verify rejects the mismatch — the §4.2 dual-key bind holds
    // across the wire.
    #[test]
    fn prekey_bundle_wire_tampered_identity_x_fails_anchor() {
        let mut rng = fresh_rng(0x2B);
        let identity = IdentityKey::generate(&mut rng);
        let spk = SignedPrekey::generate(&mut rng);
        let pq = PqPrekey::generate(&mut rng);
        let bundle = PrekeyBundle::issue(&identity, &spk.public(), &pq.public(), None);

        let mut wire = bundle.to_wire();
        wire[32] ^= 0x01; // flip a byte of identity_x (offset 32..64)
        let back = PrekeyBundle::from_wire(&wire).unwrap();
        assert!(matches!(
            back.verify_against_identity(&identity.public()),
            Err(CryptoError::SignatureInvalid)
        ));
    }

    // A bundle carrying a malformed ML-KEM prekey is rejected at parse,
    // before it can reach any handshake DH.
    #[test]
    fn prekey_bundle_wire_rejects_bad_pq_prekey() {
        let mut rng = fresh_rng(0x2C);
        let identity = IdentityKey::generate(&mut rng);
        let spk = SignedPrekey::generate(&mut rng);
        let pq = PqPrekey::generate(&mut rng);
        let bundle = PrekeyBundle::issue(&identity, &spk.public(), &pq.public(), None);

        let mut wire = bundle.to_wire();
        // Corrupt the ML-KEM key region (the final 1184 bytes).
        let pq_start = wire.len() - ML_KEM_768_ENCAPSULATION_KEY_LEN;
        for b in &mut wire[pq_start..] {
            *b = 0xFF;
        }
        assert!(matches!(
            PrekeyBundle::from_wire(&wire),
            Err(WireError::Crypto(_))
        ));
    }

    #[test]
    fn prekey_bundle_without_one_time_prekey() {
        let mut rng = fresh_rng(0x21);
        let identity = IdentityKey::generate(&mut rng);
        let spk = SignedPrekey::generate(&mut rng);
        let pq = PqPrekey::generate(&mut rng);

        let bundle = PrekeyBundle::issue(&identity, &spk.public(), &pq.public(), None);
        bundle.verify().unwrap();
        assert!(bundle.one_time_prekey().is_none());
    }

    #[test]
    fn prekey_bundle_rejects_tampered_spk() {
        let mut rng = fresh_rng(0x22);
        let identity = IdentityKey::generate(&mut rng);
        let spk = SignedPrekey::generate(&mut rng);
        let other_spk = SignedPrekey::generate(&mut rng);
        let pq = PqPrekey::generate(&mut rng);

        let mut bundle = PrekeyBundle::issue(&identity, &spk.public(), &pq.public(), None);
        // Swap in a different SPK pubkey without re-signing.
        bundle.signed_prekey = other_spk.public().0;
        assert!(matches!(
            bundle.verify(),
            Err(CryptoError::SignatureInvalid),
        ));
    }

    #[test]
    fn prekey_bundle_rejects_tampered_pq() {
        let mut rng = fresh_rng(0x23);
        let identity = IdentityKey::generate(&mut rng);
        let spk = SignedPrekey::generate(&mut rng);
        let pq = PqPrekey::generate(&mut rng);

        let mut bundle = PrekeyBundle::issue(&identity, &spk.public(), &pq.public(), None);
        bundle.pq_prekey_bytes[0] ^= 0x01;
        assert!(matches!(
            bundle.verify(),
            Err(CryptoError::SignatureInvalid),
        ));
    }

    #[test]
    fn prekey_bundle_rejects_wrong_pq_length() {
        let mut rng = fresh_rng(0x24);
        let identity = IdentityKey::generate(&mut rng);
        let spk = SignedPrekey::generate(&mut rng);
        let pq = PqPrekey::generate(&mut rng);

        let mut bundle = PrekeyBundle::issue(&identity, &spk.public(), &pq.public(), None);
        bundle.pq_prekey_bytes.truncate(100);
        assert!(matches!(
            bundle.verify(),
            Err(CryptoError::BadLength { .. }),
        ));
    }

    #[test]
    fn pq_prekey_public_round_trip() {
        let mut rng = fresh_rng(0x25);
        let pq = PqPrekey::generate(&mut rng);
        let pub_a = pq.public();
        let bytes = pub_a.to_bytes();
        let pub_b = PqPrekeyPublic::from_bytes(&bytes).unwrap();
        assert_eq!(pub_a.to_bytes(), pub_b.to_bytes());
    }
}
