//! Out-of-band contact invites (SPEC §11) — the trust root.
//!
//! # Security-critical: in the §18 #7 cryptographic-review scope
//!
//! An invite is how two people bootstrap trust without a server vouching for
//! anyone (§11). The recipient anchors everything else — the prekey bundle,
//! and therefore the whole X3DH handshake (§6) — on the identity carried here,
//! confirmed out of band via the safety number. So although this module lives
//! in `styx-daemon` (because `styx-proto` is frozen), it is **not** ordinary
//! application code: a flaw here is a flaw in the trust root. It is part of the
//! review scope alongside `styx-proto`.
//!
//! # Reuse, don't reinvent
//!
//! Verification leans on the frozen, audited proto logic as far as possible:
//! the identity↔prekey anchoring is [`PrekeyBundle::verify_against_identity`]
//! verbatim, and the signature primitive is proto's Ed25519. The *only* new
//! cryptographic surface is one signature over the whole invite — binding the
//! relay address and send-queue secret (which the bundle's own prekey
//! signatures do not cover) to the identity. That surface is kept deliberately
//! thin.
//!
//! # Wire shape
//!
//! ```text
//! content = relay_onion_len[2 BE] ‖ relay_onion[len]
//!         ‖ send_queue_secret[32] ‖ prekey_bundle[1441]
//! invite  = content ‖ sig[64]          // sig = Ed25519(IK_ed, content)
//! ```
//!
//! The prekey bundle already carries `IK_ed ‖ IK_x ‖ SPK ‖ PQPK` plus its own
//! prekey signatures, so signing over the bundle bytes covers the identity and
//! prekeys; the leading fields add the relay/queue binding.
//!
//! Like the proto wire codecs, reconstruction is only ever through the
//! validating [`Invite::from_wire`]; there is no `serde`-derived path that
//! could rebuild an invite without the length/format checks.

use styx_proto::crypto::sig::{Ed25519Signature, ED25519_SIGNATURE_LEN};
use styx_proto::keys::{IdentityKey, IdentityPublicKey, PrekeyBundle};
use styx_proto::{CryptoError, WireError, PREKEY_BUNDLE_WIRE_LEN};

/// Length of the opaque send-queue secret: the one-time "send address" the
/// invitee uses to deliver into the inviter's receive queue (§9.1).
pub const SEND_QUEUE_SECRET_LEN: usize = 32;

/// Upper bound on the relay onion address string (a v3 `.onion` host is 62
/// chars; allow room for a `:port` and future forms). Bounds parsing.
pub const MAX_RELAY_ONION_LEN: usize = 256;

#[derive(Debug)]
pub enum InviteError {
    /// Ran out of bytes mid-field while parsing.
    UnexpectedEof { needed: usize, got: usize },
    /// Trailing bytes after a complete invite; not canonical. Fail closed.
    TrailingBytes { extra: usize },
    /// The relay onion field exceeds [`MAX_RELAY_ONION_LEN`].
    RelayOnionTooLong { len: usize, max: usize },
    /// The relay onion field is not valid UTF-8.
    RelayOnionNotUtf8,
    /// The embedded prekey bundle failed validated parsing.
    Bundle(WireError),
    /// A signature / identity-anchor check failed (forged invite, tampered
    /// field, or anchoring against the wrong identity).
    Identity(CryptoError),
}

impl core::fmt::Display for InviteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnexpectedEof { needed, got } => {
                write!(f, "invite truncated: needed {needed}, had {got}")
            }
            Self::TrailingBytes { extra } => write!(f, "{extra} trailing bytes after invite"),
            Self::RelayOnionTooLong { len, max } => {
                write!(f, "relay onion {len} bytes exceeds max {max}")
            }
            Self::RelayOnionNotUtf8 => f.write_str("relay onion is not valid UTF-8"),
            Self::Bundle(e) => write!(f, "invite prekey bundle invalid: {e}"),
            Self::Identity(e) => write!(f, "invite verification failed: {e}"),
        }
    }
}

impl std::error::Error for InviteError {}

/// Bounds-checked, advance-only byte cursor. Mirrors proto's `codec::Reader`
/// (which is crate-private); every read is length-checked, so a truncated or
/// hostile invite yields an error rather than a panic.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], InviteError> {
        let remaining = self.bytes.len() - self.pos;
        if n > remaining {
            return Err(InviteError::UnexpectedEof {
                needed: n,
                got: remaining,
            });
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], InviteError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn finish(self) -> Result<(), InviteError> {
        let extra = self.bytes.len() - self.pos;
        if extra != 0 {
            return Err(InviteError::TrailingBytes { extra });
        }
        Ok(())
    }
}

/// An out-of-band contact invite. Construct with [`Invite::create`]; parse
/// untrusted bytes with [`Invite::from_wire`] and then verify with
/// [`Invite::verify_against_identity`] before trusting any field.
#[derive(Clone)]
pub struct Invite {
    relay_onion: String,
    send_queue_secret: [u8; SEND_QUEUE_SECRET_LEN],
    bundle: PrekeyBundle,
    sig: Ed25519Signature,
}

/// Serialize the signed portion of an invite (everything but the trailing
/// signature). This exact byte string is what `sig` covers.
fn signed_content(
    relay_onion: &str,
    send_queue_secret: &[u8; SEND_QUEUE_SECRET_LEN],
    bundle: &PrekeyBundle,
) -> Vec<u8> {
    let bundle_wire = bundle.to_wire();
    // `len <= MAX_RELAY_ONION_LEN` is enforced by callers; the cast is safe.
    let onion_len = u16::try_from(relay_onion.len()).unwrap_or(u16::MAX);
    let mut buf =
        Vec::with_capacity(2 + relay_onion.len() + SEND_QUEUE_SECRET_LEN + bundle_wire.len());
    buf.extend_from_slice(&onion_len.to_be_bytes());
    buf.extend_from_slice(relay_onion.as_bytes());
    buf.extend_from_slice(send_queue_secret);
    buf.extend_from_slice(&bundle_wire);
    buf
}

impl Invite {
    /// Build and sign an invite. `identity` MUST be the issuer of `bundle`
    /// (checked: the bundle is anchored on `identity` before signing, so a
    /// mismatched bundle is rejected rather than producing an unverifiable
    /// invite).
    ///
    /// # Errors
    /// [`InviteError::RelayOnionTooLong`] if the address overflows the bound,
    /// [`InviteError::Identity`] if `bundle` is not anchored on `identity`.
    pub fn create(
        identity: &IdentityKey,
        bundle: PrekeyBundle,
        relay_onion: &str,
        send_queue_secret: [u8; SEND_QUEUE_SECRET_LEN],
    ) -> Result<Self, InviteError> {
        if relay_onion.len() > MAX_RELAY_ONION_LEN {
            return Err(InviteError::RelayOnionTooLong {
                len: relay_onion.len(),
                max: MAX_RELAY_ONION_LEN,
            });
        }
        // Refuse to mint an invite whose bundle is not the issuer's own.
        bundle
            .verify_against_identity(&identity.public())
            .map_err(InviteError::Identity)?;
        let content = signed_content(relay_onion, &send_queue_secret, &bundle);
        let sig = identity.sign(&content);
        Ok(Self {
            relay_onion: relay_onion.to_string(),
            send_queue_secret,
            bundle,
            sig,
        })
    }

    /// The identity public key claimed by this invite (from the embedded
    /// bundle). For a first contact this is the trust anchor: the user
    /// confirms its safety number out of band, then passes it to
    /// [`verify_against_identity`](Self::verify_against_identity).
    #[must_use]
    pub fn claimed_identity(&self) -> IdentityPublicKey {
        IdentityPublicKey {
            ed: *self.bundle.identity_ed(),
            x: *self.bundle.identity_x(),
        }
    }

    /// The inviter's prekey bundle — feed straight to
    /// [`x3dh::initiate`](styx_proto::handshake::x3dh::initiate) after
    /// verification.
    #[must_use]
    pub fn bundle(&self) -> &PrekeyBundle {
        &self.bundle
    }

    /// The relay onion address the invitee should connect to (§9).
    #[must_use]
    pub fn relay_onion(&self) -> &str {
        &self.relay_onion
    }

    /// The one-time send-queue secret for delivering to the inviter (§9.1).
    #[must_use]
    pub fn send_queue_secret(&self) -> &[u8; SEND_QUEUE_SECRET_LEN] {
        &self.send_queue_secret
    }

    /// Verify the invite against a trusted identity (§4.2 / §11). This is the
    /// security gate; do not use any field before it returns `Ok`.
    ///
    /// Two checks, both anchored on `trusted`:
    /// 1. [`PrekeyBundle::verify_against_identity`] — the frozen proto logic
    ///    binding `trusted`'s Ed25519 + X25519 halves to the prekeys.
    /// 2. The whole-invite Ed25519 signature over [`signed_content`], which
    ///    additionally binds `relay_onion` and `send_queue_secret`.
    ///
    /// For a first (TOFU) contact, pass [`claimed_identity`](Self::claimed_identity)
    /// as `trusted` *after* confirming its safety number out of band.
    ///
    /// # Errors
    /// [`InviteError::Identity`] on any mismatch — wrong identity, tampered
    /// field, or bad signature.
    pub fn verify_against_identity(&self, trusted: &IdentityPublicKey) -> Result<(), InviteError> {
        // (1) Reuse proto's frozen anchor: identity <-> prekeys, and that the
        // bundle's identity equals `trusted`.
        self.bundle
            .verify_against_identity(trusted)
            .map_err(InviteError::Identity)?;
        // (2) The one new check: the overall signature, which covers the relay
        // address and send-queue secret too.
        let content = signed_content(&self.relay_onion, &self.send_queue_secret, &self.bundle);
        trusted
            .verify(&content, &self.sig)
            .map_err(InviteError::Identity)?;
        Ok(())
    }

    /// Canonical wire encoding: `content ‖ sig`.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let mut buf = signed_content(&self.relay_onion, &self.send_queue_secret, &self.bundle);
        buf.extend_from_slice(&self.sig.to_bytes());
        buf
    }

    /// Parse and structurally validate an invite. Validates framing, the relay
    /// onion (length + UTF-8), and the embedded bundle (proto's validating
    /// [`PrekeyBundle::from_wire`], which rejects bad Ed25519 points / ML-KEM
    /// keys). It does **not** check signatures — that is
    /// [`verify_against_identity`](Self::verify_against_identity), which the
    /// caller MUST run before trusting the invite. Never panics on hostile
    /// input.
    ///
    /// # Errors
    /// [`InviteError::UnexpectedEof`] / [`InviteError::TrailingBytes`] on bad
    /// framing, [`InviteError::RelayOnionTooLong`] /
    /// [`InviteError::RelayOnionNotUtf8`] on a bad address,
    /// [`InviteError::Bundle`] on an invalid prekey bundle.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, InviteError> {
        let mut r = Reader::new(bytes);
        let onion_len = u16::from_be_bytes(r.take_array::<2>()?) as usize;
        if onion_len > MAX_RELAY_ONION_LEN {
            return Err(InviteError::RelayOnionTooLong {
                len: onion_len,
                max: MAX_RELAY_ONION_LEN,
            });
        }
        let onion_bytes = r.take(onion_len)?;
        let relay_onion = core::str::from_utf8(onion_bytes)
            .map_err(|_| InviteError::RelayOnionNotUtf8)?
            .to_string();
        let send_queue_secret = r.take_array::<SEND_QUEUE_SECRET_LEN>()?;
        let bundle_bytes = r.take(PREKEY_BUNDLE_WIRE_LEN)?;
        let bundle = PrekeyBundle::from_wire(bundle_bytes).map_err(InviteError::Bundle)?;
        let sig = Ed25519Signature::from_bytes(r.take_array::<ED25519_SIGNATURE_LEN>()?);
        r.finish()?;
        Ok(Self {
            relay_onion,
            send_queue_secret,
            bundle,
            sig,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use styx_proto::keys::{OneTimePrekey, PqPrekey, SignedPrekey};

    fn rng(seed: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([seed; 32])
    }

    struct Inviter {
        id: IdentityKey,
        invite: Invite,
    }

    const RELAY: &str = "examplerelayexamplerelayexamplerelayexamplerelay234567.onion:9150";
    const SECRET: [u8; SEND_QUEUE_SECRET_LEN] = [0x5a; SEND_QUEUE_SECRET_LEN];

    fn make_inviter(seed: u8) -> Inviter {
        let mut r = rng(seed);
        let id = IdentityKey::generate(&mut r);
        let spk = SignedPrekey::generate(&mut r);
        let pqpk = PqPrekey::generate(&mut r);
        let otp = OneTimePrekey::generate(&mut r);
        let bundle = PrekeyBundle::issue(&id, &spk.public(), &pqpk.public(), Some(&otp.public()));
        let invite = Invite::create(&id, bundle, RELAY, SECRET).unwrap();
        Inviter { id, invite }
    }

    #[test]
    fn round_trip_and_verify() {
        let inviter = make_inviter(0x01);
        let wire = inviter.invite.to_wire();
        let parsed = Invite::from_wire(&wire).unwrap();

        // Anchored verify against the genuine identity succeeds.
        parsed
            .verify_against_identity(&inviter.id.public())
            .unwrap();
        // And against the invite's own claimed identity (the TOFU path).
        parsed
            .verify_against_identity(&parsed.claimed_identity())
            .unwrap();

        assert_eq!(parsed.relay_onion(), RELAY);
        assert_eq!(parsed.send_queue_secret(), &SECRET);
        assert_eq!(parsed.to_wire(), wire);
    }

    // NEGATIVE: a tampered relay_onion must be rejected — the whole-invite
    // signature covers it (the bundle's own prekey sigs do not).
    #[test]
    fn tampered_relay_onion_rejected() {
        let inviter = make_inviter(0x02);
        let mut wire = inviter.invite.to_wire();
        // relay_onion starts at offset 2 (after the u16 length prefix).
        wire[2] ^= 0x01;
        let parsed = Invite::from_wire(&wire).unwrap(); // still structurally valid
        assert!(matches!(
            parsed.verify_against_identity(&inviter.id.public()),
            Err(InviteError::Identity(CryptoError::SignatureInvalid))
        ));
    }

    // NEGATIVE: a tampered send_queue_secret must be rejected (also covered
    // only by the whole-invite signature).
    #[test]
    fn tampered_send_queue_secret_rejected() {
        let inviter = make_inviter(0x03);
        let mut wire = inviter.invite.to_wire();
        // secret sits right after onion_len(2) + onion bytes.
        let secret_start = 2 + RELAY.len();
        wire[secret_start] ^= 0x01;
        let parsed = Invite::from_wire(&wire).unwrap();
        assert!(matches!(
            parsed.verify_against_identity(&inviter.id.public()),
            Err(InviteError::Identity(_))
        ));
    }

    // NEGATIVE: a tampered prekey is rejected — either at parse (proto's
    // ML-KEM validation) or by the anchored bundle verify. Never accepted,
    // never a panic.
    #[test]
    fn tampered_prekey_rejected() {
        let inviter = make_inviter(0x04);
        let wire = inviter.invite.to_wire();
        let bundle_start = 2 + RELAY.len() + SEND_QUEUE_SECRET_LEN;
        // Flip a byte well inside the ML-KEM prekey region of the bundle.
        let mut tampered = wire.clone();
        let i = bundle_start + PREKEY_BUNDLE_WIRE_LEN - 100;
        tampered[i] ^= 0x01;
        match Invite::from_wire(&tampered) {
            Err(_) => {} // rejected at parse — fine
            Ok(parsed) => {
                // Parsed, but must fail the anchored verify.
                assert!(parsed
                    .verify_against_identity(&inviter.id.public())
                    .is_err());
            }
        }
    }

    // NEGATIVE: a flipped signature byte is rejected.
    #[test]
    fn bad_signature_rejected() {
        let inviter = make_inviter(0x05);
        let mut wire = inviter.invite.to_wire();
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        let parsed = Invite::from_wire(&wire).unwrap();
        assert!(matches!(
            parsed.verify_against_identity(&inviter.id.public()),
            Err(InviteError::Identity(_))
        ));
    }

    // NEGATIVE: anchoring against a DIFFERENT identity fails — the §4.2
    // dual-key bind. An attacker cannot pass off their invite as someone
    // else's, and a recipient expecting contact A rejects an invite from B.
    #[test]
    fn anchor_to_wrong_identity_rejected() {
        let inviter = make_inviter(0x06);
        let other = IdentityKey::generate(&mut rng(0x60)).public();
        assert!(matches!(
            inviter.invite.verify_against_identity(&other),
            Err(InviteError::Identity(CryptoError::SignatureInvalid))
        ));
    }

    // NEGATIVE: from_wire never panics on hostile/garbage input across a range
    // of lengths; it returns a clean error.
    #[test]
    fn from_wire_rejects_garbage_without_panic() {
        for len in [0usize, 1, 2, 3, 64, 100, 1500, 2000] {
            let garbage = vec![0xABu8; len];
            assert!(
                Invite::from_wire(&garbage).is_err(),
                "len {len} should error"
            );
        }
    }

    // Framing: a trailing byte makes it non-canonical.
    #[test]
    fn trailing_byte_rejected() {
        let inviter = make_inviter(0x07);
        let mut wire = inviter.invite.to_wire();
        wire.push(0x00);
        assert!(matches!(
            Invite::from_wire(&wire),
            Err(InviteError::TrailingBytes { extra: 1 })
        ));
    }

    // create refuses a bundle not issued by the signing identity.
    #[test]
    fn create_rejects_foreign_bundle() {
        let mut r = rng(0x08);
        let signer = IdentityKey::generate(&mut r);
        let other = IdentityKey::generate(&mut r);
        let spk = SignedPrekey::generate(&mut r);
        let pqpk = PqPrekey::generate(&mut r);
        // Bundle issued by `other`, but we try to sign the invite with `signer`.
        let foreign_bundle = PrekeyBundle::issue(&other, &spk.public(), &pqpk.public(), None);
        assert!(matches!(
            Invite::create(&signer, foreign_bundle, RELAY, SECRET),
            Err(InviteError::Identity(_))
        ));
    }
}
