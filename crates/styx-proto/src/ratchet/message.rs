//! Ratchet message framing + length-hiding padding (SPEC §13.1, §15.1).
//!
//! This is the seam between the pure Double Ratchet ([`Session`]) and the
//! fixed-size wire [`Frame`]. A ratchet message is sealed, length-padded,
//! and packed into exactly one `kind = ratchet` frame so that — per the
//! §15.1.1 indistinguishability invariant — every ratchet frame on the
//! wire is the same `FRAME_SIZE` bytes regardless of content length.
//!
//! # Byte accounting (pins SPEC §13.1)
//!
//! ```text
//! FRAME_PAYLOAD_SIZE (4088) = EncryptedHeader (80) + body ciphertext (4008)
//! body ciphertext   (4008)  = padded plaintext (3992) + AEAD tag (16)
//! padded plaintext  (3992)  = length marker (2) + content (<= 3990) + random pad
//! ```
//!
//! So `MAX_PLAINTEXT_LEN = 3990`. The body AEAD nonce is derived from the
//! message key ([`mk_to_aead`](crate::ratchet::symmetric::mk_to_aead),
//! unique per message), so it is *not* carried in the frame.
//!
//! # Length hiding (SPEC §12.2, §15.1.1)
//!
//! The real content length lives only in the 2-byte big-endian marker at
//! the front of the padded plaintext — *inside* the body AEAD. The
//! cleartext frame `len` is always `FRAME_PAYLOAD_SIZE`. A 1-byte message
//! and a 3990-byte message are byte-for-byte the same size on the wire.
//! Content is padded out with random bytes (§15.1.1).
//!
//! Multi-frame content (a body larger than one frame) is the domain of
//! §13 file sharing (chunking) and is out of scope here: an over-capacity
//! plaintext is rejected, never silently split.

use rand_core::CryptoRng;
use zeroize::Zeroize;

use crate::crypto::aead::TAG_LEN;
use crate::ratchet::session::{EncryptedHeader, Session, SessionError, ENC_HEADER_LEN};
use crate::wire::{Frame, FrameKind, FRAME_PAYLOAD_SIZE, PROTOCOL_VERSION};

/// Big-endian `u16` length marker prefixed to the padded plaintext,
/// inside the body AEAD. Encodes the true content length so the receiver
/// can strip the random padding.
pub const LEN_MARKER_LEN: usize = 2;

/// Fixed plaintext length fed to the body AEAD on every ratchet message.
/// `FRAME_PAYLOAD_SIZE - ENC_HEADER_LEN - TAG_LEN`. Constant regardless of
/// real content length — this is what makes frames indistinguishable.
pub const PADDED_PLAINTEXT_LEN: usize = FRAME_PAYLOAD_SIZE - ENC_HEADER_LEN - TAG_LEN;

/// Largest real content one ratchet frame carries:
/// `PADDED_PLAINTEXT_LEN - LEN_MARKER_LEN`. Larger payloads belong to §13
/// file chunking and are rejected here.
pub const MAX_PLAINTEXT_LEN: usize = PADDED_PLAINTEXT_LEN - LEN_MARKER_LEN;

/// Length of the body ciphertext (padded plaintext + AEAD tag) inside the
/// frame payload, after the [`ENC_HEADER_LEN`]-byte encrypted header.
pub const BODY_CIPHERTEXT_LEN: usize = PADDED_PLAINTEXT_LEN + TAG_LEN;

// §13.1 byte-accounting pins, enforced at compile time.
const _: () = assert!(ENC_HEADER_LEN + BODY_CIPHERTEXT_LEN == FRAME_PAYLOAD_SIZE);
const _: () = assert!(PADDED_PLAINTEXT_LEN == 3992);
const _: () = assert!(MAX_PLAINTEXT_LEN == 3990);
const _: () = assert!(BODY_CIPHERTEXT_LEN == 4008);
// The marker is a u16; the max content length must be representable in it.
const _: () = assert!(MAX_PLAINTEXT_LEN <= u16::MAX as usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RatchetFrameError {
    /// Content exceeds one frame's capacity. Chunking is §13's job; this
    /// layer never silently splits a message across frames.
    PlaintextTooLarge { len: usize, max: usize },
    /// The Double Ratchet rejected the message (forged header, bad tag,
    /// skip cap, …). Carries the underlying [`SessionError`].
    Session(SessionError),
    /// Frame `version` byte is not [`PROTOCOL_VERSION`]; fail closed
    /// (SPEC §15.2, no negotiation).
    WrongVersion(u8),
    /// Frame `kind` is not `ratchet`.
    WrongKind(FrameKind),
    /// Frame payload is not the canonical `FRAME_PAYLOAD_SIZE`. The
    /// fixed-size invariant (§15.1.1) is violated; fail closed.
    BadPayloadSize { len: usize },
    /// The decrypted length marker is larger than the padded buffer can
    /// hold. Only reachable on an authenticated-but-corrupt plaintext,
    /// which the AEAD should already preclude; rejected defensively.
    MalformedPadding,
}

impl From<SessionError> for RatchetFrameError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

impl core::fmt::Display for RatchetFrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PlaintextTooLarge { len, max } => write!(
                f,
                "plaintext {len} bytes exceeds one-frame capacity {max}; use file chunking"
            ),
            Self::Session(e) => write!(f, "ratchet rejected message: {e}"),
            Self::WrongVersion(v) => write!(f, "frame version {v} != PROTOCOL_VERSION"),
            Self::WrongKind(k) => write!(f, "frame kind {k:?} is not ratchet"),
            Self::BadPayloadSize { len } => {
                write!(f, "frame payload {len} bytes != FRAME_PAYLOAD_SIZE")
            }
            Self::MalformedPadding => f.write_str("decrypted length marker overruns padded buffer"),
        }
    }
}

impl std::error::Error for RatchetFrameError {}

/// Seal `plaintext` for the peer and pack it into one fixed-size ratchet
/// [`Frame`]. `ad` is the additional data bound into the body AEAD; `rng`
/// supplies the header nonce and the random padding.
///
/// # Errors
/// - [`RatchetFrameError::PlaintextTooLarge`] if `plaintext` exceeds
///   [`MAX_PLAINTEXT_LEN`].
/// - [`RatchetFrameError::Session`] on a ratchet send failure (e.g. the
///   responder has no sending chain yet).
pub fn seal_ratchet_frame<R: CryptoRng>(
    session: &mut Session,
    rng: &mut R,
    ad: &[u8],
    plaintext: &[u8],
) -> Result<Frame, RatchetFrameError> {
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(RatchetFrameError::PlaintextTooLarge {
            len: plaintext.len(),
            max: MAX_PLAINTEXT_LEN,
        });
    }
    let mut padded = pad(rng, plaintext);
    let sealed = session.encrypt(rng, ad, &padded);
    padded.zeroize(); // the padded buffer held a plaintext copy
    let (enc_header, body) = sealed?;

    // enc_header is ENC_HEADER_LEN and body is BODY_CIPHERTEXT_LEN by
    // construction (fixed-length padded plaintext + tag), so the payload
    // is exactly FRAME_PAYLOAD_SIZE — the §15.1.1 invariant holds without
    // a runtime length check.
    let mut payload = Vec::with_capacity(FRAME_PAYLOAD_SIZE);
    payload.extend_from_slice(enc_header.as_bytes());
    payload.extend_from_slice(&body);
    debug_assert_eq!(payload.len(), FRAME_PAYLOAD_SIZE);
    Ok(Frame::new(PROTOCOL_VERSION, FrameKind::Ratchet, payload))
}

/// Parse one ratchet [`Frame`], decrypt it, and strip the padding back to
/// the original `plaintext`. Inverse of [`seal_ratchet_frame`].
///
/// # Errors
/// - [`RatchetFrameError::WrongVersion`] / [`RatchetFrameError::WrongKind`]
///   / [`RatchetFrameError::BadPayloadSize`] if the frame is not a
///   canonical ratchet frame (fail closed per §15.1.1, §15.2).
/// - [`RatchetFrameError::Session`] on a ratchet decrypt failure
///   (forged/tampered header, bad body tag, skip cap exceeded).
/// - [`RatchetFrameError::MalformedPadding`] if the authenticated
///   plaintext carries an out-of-range length marker.
pub fn open_ratchet_frame<R: CryptoRng>(
    session: &mut Session,
    rng: &mut R,
    ad: &[u8],
    frame: &Frame,
) -> Result<Vec<u8>, RatchetFrameError> {
    if frame.version() != PROTOCOL_VERSION {
        return Err(RatchetFrameError::WrongVersion(frame.version()));
    }
    if frame.kind() != FrameKind::Ratchet {
        return Err(RatchetFrameError::WrongKind(frame.kind()));
    }
    let payload = frame.payload();
    if payload.len() != FRAME_PAYLOAD_SIZE {
        return Err(RatchetFrameError::BadPayloadSize { len: payload.len() });
    }
    let (header_bytes, body) = payload.split_at(ENC_HEADER_LEN);
    let enc_header = EncryptedHeader::from_bytes(header_bytes.to_vec());

    let mut padded = session.decrypt(rng, ad, &enc_header, body)?;
    let unpadded = unpad(&padded).map(<[u8]>::to_vec);
    padded.zeroize(); // scrub the recovered plaintext copy
    unpadded
}

/// Pad `plaintext` to [`PADDED_PLAINTEXT_LEN`]: a 2-byte big-endian length
/// marker, the content, then random filler. The caller guarantees
/// `plaintext.len() <= MAX_PLAINTEXT_LEN`.
fn pad<R: CryptoRng>(rng: &mut R, plaintext: &[u8]) -> [u8; PADDED_PLAINTEXT_LEN] {
    debug_assert!(plaintext.len() <= MAX_PLAINTEXT_LEN);
    let mut buf = [0u8; PADDED_PLAINTEXT_LEN];
    // u16 fits: MAX_PLAINTEXT_LEN <= u16::MAX (asserted at compile time).
    let marker = u16::try_from(plaintext.len()).unwrap_or(u16::MAX);
    buf[..LEN_MARKER_LEN].copy_from_slice(&marker.to_be_bytes());
    let end = LEN_MARKER_LEN + plaintext.len();
    buf[LEN_MARKER_LEN..end].copy_from_slice(plaintext);
    rng.fill_bytes(&mut buf[end..]); // random filler (§15.1.1)
    buf
}

/// Strip the length marker and padding, returning the content slice.
fn unpad(padded: &[u8]) -> Result<&[u8], RatchetFrameError> {
    if padded.len() != PADDED_PLAINTEXT_LEN {
        return Err(RatchetFrameError::MalformedPadding);
    }
    let len = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    if len > MAX_PLAINTEXT_LEN {
        return Err(RatchetFrameError::MalformedPadding);
    }
    Ok(&padded[LEN_MARKER_LEN..LEN_MARKER_LEN + len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::x3dh;
    use crate::keys::identity::IdentityKey;
    use crate::keys::prekey::{OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey};
    use crate::wire::FRAME_SIZE;
    use rand_core::SeedableRng;

    fn rng(seed: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([seed; 32])
    }

    struct Pair {
        alice: Session,
        bob: Session,
    }

    // Same bring-up as the session tests: full X3DH, then two sessions.
    fn handshake(seed: u8) -> Pair {
        let mut r = rng(seed);
        let alice_id = IdentityKey::generate(&mut r);
        let bob_id = IdentityKey::generate(&mut r);
        let bob_pub = bob_id.public();
        let alice_pub = alice_id.public();
        let bob_spk = SignedPrekey::generate(&mut r);
        let bob_pqpk = PqPrekey::generate(&mut r);
        let bob_otp = OneTimePrekey::generate(&mut r);
        let bundle = PrekeyBundle::issue(
            &bob_id,
            &bob_spk.public(),
            &bob_pqpk.public(),
            Some(&bob_otp.public()),
        );
        let mut r_init = rng(seed.wrapping_add(0x10));
        let init_out = x3dh::initiate(&alice_id, &bob_pub, &bundle, &mut r_init).unwrap();
        let resp_keys = x3dh::respond(
            &bob_id,
            &bob_spk,
            &bob_pqpk,
            Some(&bob_otp),
            &alice_pub,
            &init_out.message,
        )
        .unwrap();
        let mut r_sess = rng(seed.wrapping_add(0x20));
        let alice =
            Session::init_as_initiator(init_out.keys, &bob_spk.public().0, &mut r_sess).unwrap();
        let bob = Session::init_as_responder(resp_keys, bob_spk.dh_secret_clone());
        Pair { alice, bob }
    }

    // §13.1 pin: the byte accounting is exactly what the spec records.
    #[test]
    fn byte_accounting_matches_spec() {
        assert_eq!(ENC_HEADER_LEN, 80);
        assert_eq!(TAG_LEN, 16);
        assert_eq!(LEN_MARKER_LEN, 2);
        assert_eq!(PADDED_PLAINTEXT_LEN, 3992);
        assert_eq!(MAX_PLAINTEXT_LEN, 3990);
        assert_eq!(BODY_CIPHERTEXT_LEN, 4008);
        assert_eq!(ENC_HEADER_LEN + BODY_CIPHERTEXT_LEN, FRAME_PAYLOAD_SIZE);
        assert_eq!(FRAME_PAYLOAD_SIZE, 4088);
    }

    // (1) End-to-end: seal → frame bytes → decode → open recovers the
    // original, and the encoded frame is exactly FRAME_SIZE on the wire.
    #[test]
    fn ratchet_frame_round_trip_through_wire() {
        let mut p = handshake(0x10);
        let mut r_a = rng(0x11);
        let mut r_b = rng(0x12);

        let msg = b"styx ratchet frame end-to-end";
        let frame = seal_ratchet_frame(&mut p.alice, &mut r_a, b"ad", msg).unwrap();
        assert!(frame.has_canonical_payload_size());

        let wire = frame.encode().unwrap();
        assert_eq!(wire.len(), FRAME_SIZE);

        let decoded = Frame::decode(&wire).unwrap();
        assert_eq!(decoded, frame);
        let recovered = open_ratchet_frame(&mut p.bob, &mut r_b, b"ad", &decoded).unwrap();
        assert_eq!(recovered.as_slice(), msg);
    }

    // (2) Length hiding: a 1-byte body and a MAX_PLAINTEXT_LEN body become
    // byte-identical-size frames on the wire. This is the §15.1.1 invariant.
    #[test]
    fn one_byte_and_max_byte_messages_are_same_wire_size() {
        let mut p = handshake(0x13);
        let mut r_a = rng(0x14);

        let tiny = seal_ratchet_frame(&mut p.alice, &mut r_a, b"", &[0x42])
            .unwrap()
            .encode()
            .unwrap();
        let huge = seal_ratchet_frame(&mut p.alice, &mut r_a, b"", &vec![0x42; MAX_PLAINTEXT_LEN])
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(tiny.len(), FRAME_SIZE);
        assert_eq!(huge.len(), FRAME_SIZE);
        assert_eq!(tiny.len(), huge.len());
        // The cleartext len field is the constant FRAME_PAYLOAD_SIZE in both.
        assert_eq!(&tiny[4..8], &huge[4..8]);
    }

    // (3) The padding marker restores the exact content length across a
    // spread of sizes, including the boundaries 0 and MAX.
    #[test]
    fn padding_marker_recovers_exact_length() {
        for &len in &[
            0usize,
            1,
            2,
            63,
            64,
            1000,
            MAX_PLAINTEXT_LEN - 1,
            MAX_PLAINTEXT_LEN,
        ] {
            let mut p = handshake(0x20);
            let mut r_a = rng(0x21);
            let mut r_b = rng(0x22);
            let content: Vec<u8> = (0..len).map(|i| u8::try_from(i & 0xff).unwrap()).collect();
            let frame = seal_ratchet_frame(&mut p.alice, &mut r_a, b"", &content).unwrap();
            let out = open_ratchet_frame(&mut p.bob, &mut r_b, b"", &frame).unwrap();
            assert_eq!(out.len(), len, "length {len} not recovered");
            assert_eq!(out, content, "content for length {len} corrupted");
        }
    }

    // (4) Over one frame's capacity is rejected — not silently chunked.
    #[test]
    fn over_capacity_plaintext_is_rejected() {
        let mut p = handshake(0x23);
        let mut r_a = rng(0x24);
        let big = vec![0u8; MAX_PLAINTEXT_LEN + 1];
        let err = seal_ratchet_frame(&mut p.alice, &mut r_a, b"", &big).unwrap_err();
        assert_eq!(
            err,
            RatchetFrameError::PlaintextTooLarge {
                len: MAX_PLAINTEXT_LEN + 1,
                max: MAX_PLAINTEXT_LEN,
            }
        );
    }

    // Non-ratchet kind, wrong version, and non-canonical payload size all
    // fail closed before touching the ratchet.
    #[test]
    fn open_rejects_non_canonical_frames() {
        let mut p = handshake(0x25);
        let mut r_b = rng(0x26);

        let wrong_kind = Frame::new(
            PROTOCOL_VERSION,
            FrameKind::Cover,
            vec![0u8; FRAME_PAYLOAD_SIZE],
        );
        assert_eq!(
            open_ratchet_frame(&mut p.bob, &mut r_b, b"", &wrong_kind).unwrap_err(),
            RatchetFrameError::WrongKind(FrameKind::Cover)
        );

        let wrong_ver = Frame::new(
            PROTOCOL_VERSION + 1,
            FrameKind::Ratchet,
            vec![0u8; FRAME_PAYLOAD_SIZE],
        );
        assert_eq!(
            open_ratchet_frame(&mut p.bob, &mut r_b, b"", &wrong_ver).unwrap_err(),
            RatchetFrameError::WrongVersion(PROTOCOL_VERSION + 1)
        );

        let short = Frame::new(PROTOCOL_VERSION, FrameKind::Ratchet, vec![0u8; 10]);
        assert_eq!(
            open_ratchet_frame(&mut p.bob, &mut r_b, b"", &short).unwrap_err(),
            RatchetFrameError::BadPayloadSize { len: 10 }
        );
    }

    // A flipped *header* byte fails the header AEAD: the atomic gate
    // (slice 5d) leaves Bob's state untouched, so the genuine frame still
    // decrypts afterward. Independent pair so the body-tamper case below
    // cannot interfere.
    #[test]
    fn forged_header_frame_leaves_state_untouched() {
        let mut p = handshake(0x27);
        let mut r_a = rng(0x28);
        let mut r_b = rng(0x29);
        let frame = seal_ratchet_frame(&mut p.alice, &mut r_a, b"", b"secret").unwrap();

        let mut hdr_payload = frame.payload().to_vec();
        hdr_payload[40] ^= 0x01; // byte inside the sealed header region
        let hdr_tampered = Frame::new(PROTOCOL_VERSION, FrameKind::Ratchet, hdr_payload);
        assert!(matches!(
            open_ratchet_frame(&mut p.bob, &mut r_b, b"", &hdr_tampered).unwrap_err(),
            RatchetFrameError::Session(SessionError::HeaderUndecryptable)
        ));

        // Gate held: the genuine frame at the same index still opens.
        assert_eq!(
            open_ratchet_frame(&mut p.bob, &mut r_b, b"", &frame).unwrap(),
            b"secret"
        );
    }

    // A flipped *body* byte (valid header) fails the body AEAD. Per the
    // Signal `RatchetDecryptHE` construction the chain advances before the
    // body tag check, so that message index is consumed — but the session
    // stays healthy: the next genuine message still decrypts. (A corrupted
    // body is no worse than a dropped frame; the sender retransmits as a
    // fresh message.)
    #[test]
    fn tampered_body_frame_is_rejected_but_session_recovers() {
        let mut p = handshake(0x2C);
        let mut r_a = rng(0x2D);
        let mut r_b = rng(0x2E);
        let frame = seal_ratchet_frame(&mut p.alice, &mut r_a, b"", b"first").unwrap();

        let mut body_payload = frame.payload().to_vec();
        body_payload[ENC_HEADER_LEN + 100] ^= 0x01;
        let body_tampered = Frame::new(PROTOCOL_VERSION, FrameKind::Ratchet, body_payload);
        assert!(matches!(
            open_ratchet_frame(&mut p.bob, &mut r_b, b"", &body_tampered).unwrap_err(),
            RatchetFrameError::Session(SessionError::Crypto(_))
        ));

        // The next genuine message still decrypts — the session recovered.
        let next = seal_ratchet_frame(&mut p.alice, &mut r_a, b"", b"second").unwrap();
        assert_eq!(
            open_ratchet_frame(&mut p.bob, &mut r_b, b"", &next).unwrap(),
            b"second"
        );
    }

    // A decode that hands back a non-canonical frame is the stream layer's
    // job to reject (slice 6); this just confirms our open() also fails
    // closed if such a frame ever reaches it.
    #[test]
    fn decode_then_open_rejects_short_payload_frame() {
        // Build a well-formed-but-short frame by hand and ensure decode
        // accepts it (decode is lax) while open rejects it.
        let f = Frame::new(PROTOCOL_VERSION, FrameKind::Ratchet, vec![0u8; 100]);
        let bytes = f.encode().unwrap();
        let decoded = Frame::decode(&bytes).unwrap();
        assert!(!decoded.has_canonical_payload_size());
        let mut p = handshake(0x2A);
        let mut r_b = rng(0x2B);
        assert_eq!(
            open_ratchet_frame(&mut p.bob, &mut r_b, b"", &decoded).unwrap_err(),
            RatchetFrameError::BadPayloadSize { len: 100 }
        );
    }
}
