//! Two-party connection over an untrusted relay (SPEC §9 / §6 / §7).
//!
//! This is where §11 invites, the §9.1 relay queues, the §6 hybrid X3DH
//! handshake, the sealed-sender box (§6/§9), and the §7 Double Ratchet finally
//! meet: two *separate* endpoints A (invitee) and B (inviter) bootstrap a
//! conversation and exchange messages, with the relay learning nothing but
//! opaque queue ids and fixed-size frames.
//!
//! # First-contact metadata (why the sealed box is here)
//!
//! X3DH (§6) needs the initiator's identity `IK_a`, and A's first message
//! transits an untrusted relay. Sending `IK_a` in the clear would tell the
//! relay who is contacting whom (breaks §9.1). So A's connection request —
//! `IK_a ‖ A's reply queue ‖ InitiatorMessage` — is wrapped in
//! [`styx_proto::handshake::seal_to_prekey`], sealed to B's published prekeys.
//! The relay only ever sees the resulting [`SealedEnvelope`] padded into one
//! [`FRAME_SIZE`] frame.
//!
//! # Trust on first use
//!
//! The invitee anchors B's identity on the invite's own claimed identity
//! ([`Invite::claimed_identity`]) — Trust On First Use, the SimpleX/Signal
//! model. The *caller* is responsible for confirming the safety number out of
//! band before treating the contact as verified; this module performs the
//! cryptographic anchor (the invite's self-signature + identity↔prekey bind)
//! but cannot, by itself, distinguish a genuine first contact from a
//! man-in-the-middle who substituted their own invite. The responder learns
//! `IK_a` only from the opened sealed box and likewise TOFU-accepts it.
//!
//! # Replay
//!
//! The sealed box gives confidentiality, not replay protection (see
//! [`styx_proto::handshake::sealed`]); the invite's send-queue secret is a
//! one-time bearer token, and a one-time prekey in the bundle removes the X3DH
//! no-OPK replay surface. Consuming the invite on first connection and
//! de-duplicating connection requests is owed as later hardening.

use rand_core::CryptoRng;

use styx_proto::handshake::x3dh::{self, InitiatorMessage};
use styx_proto::handshake::{open_sealed, seal_to_prekey, SealedEnvelope};
use styx_proto::keys::{IdentityKey, IdentityPublicKey, OneTimePrekey, PqPrekey, SignedPrekey};
use styx_proto::{
    open_ratchet_frame, seal_ratchet_frame, CryptoError, Frame, FrameError, FrameKind,
    RatchetFrameError, Session, SessionError, WireError, FRAME_PAYLOAD_SIZE,
    IDENTITY_PUBLIC_WIRE_LEN, INITIATOR_MESSAGE_WIRE_LEN, PROTOCOL_VERSION,
};

use crate::invite::{Invite, InviteError};
use crate::relay::{
    create_queue, post_frame, retrieve_frames, AuthSecret, QueueId, RelayWireError, AUTH_LEN,
    QUEUE_ID_LEN,
};
use crate::session::RATCHET_AD;
use crate::transport::ByteStream;

/// Fixed wire length of a [`ConnRequest`]: `IK_a ‖ reply send_id ‖ reply send
/// secret ‖ InitiatorMessage`.
pub const CONN_REQUEST_WIRE_LEN: usize =
    IDENTITY_PUBLIC_WIRE_LEN + QUEUE_ID_LEN + AUTH_LEN + INITIATOR_MESSAGE_WIRE_LEN;

/// Length prefix (big-endian `u16`) inside a connection frame's payload,
/// recording the sealed envelope's true length before zero padding.
const CONN_FRAME_LEN_PREFIX: usize = 2;

/// Max frames retrieved per relay poll. Bounded by [`crate::relay::MAX_RETRIEVE`].
const POLL_MAX: u32 = 64;

#[derive(Debug)]
pub enum ConnError {
    /// The invite failed structural parsing or anchored verification.
    Invite(InviteError),
    /// The X3DH handshake failed.
    Handshake(x3dh::HandshakeError),
    /// A crypto operation failed (sealing/opening the box, prekey parse).
    Crypto(CryptoError),
    /// A handshake wire type (identity / initiator message) failed validation.
    Wire(WireError),
    /// A frame failed to decode/encode.
    Frame(FrameError),
    /// A ratchet frame seal/open failed.
    Ratchet(RatchetFrameError),
    /// Session bootstrap failed.
    Session(SessionError),
    /// Relay I/O or a relay-side rejection.
    Relay(RelayWireError),
    /// A connection frame's internal framing was malformed (bad length prefix
    /// or non-canonical payload size).
    BadConnFrame,
    /// The sealed envelope is too large to fit one frame. Cannot happen for a
    /// well-formed [`ConnRequest`]; a fail-closed guard.
    EnvelopeTooLarge,
    /// `accept` found no frame to treat as the connection request.
    NoConnRequest,
    /// A frame arrived with a kind other than the one expected at this step.
    UnexpectedKind { expected: FrameKind, got: FrameKind },
}

impl core::fmt::Display for ConnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Invite(e) => write!(f, "invite: {e}"),
            Self::Handshake(e) => write!(f, "x3dh failed: {e}"),
            Self::Crypto(e) => write!(f, "crypto failure: {e}"),
            Self::Wire(e) => write!(f, "handshake parse failed: {e}"),
            Self::Frame(e) => write!(f, "frame: {e}"),
            Self::Ratchet(e) => write!(f, "{e}"),
            Self::Session(e) => write!(f, "session bootstrap failed: {e}"),
            Self::Relay(e) => write!(f, "{e}"),
            Self::BadConnFrame => f.write_str("malformed connection frame"),
            Self::EnvelopeTooLarge => f.write_str("sealed envelope exceeds one frame"),
            Self::NoConnRequest => f.write_str("no connection-request frame available"),
            Self::UnexpectedKind { expected, got } => {
                write!(f, "expected {expected:?} frame, got {got:?}")
            }
        }
    }
}

impl std::error::Error for ConnError {}

impl From<InviteError> for ConnError {
    fn from(e: InviteError) -> Self {
        Self::Invite(e)
    }
}
impl From<x3dh::HandshakeError> for ConnError {
    fn from(e: x3dh::HandshakeError) -> Self {
        Self::Handshake(e)
    }
}
impl From<CryptoError> for ConnError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}
impl From<WireError> for ConnError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}
impl From<FrameError> for ConnError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}
impl From<RatchetFrameError> for ConnError {
    fn from(e: RatchetFrameError) -> Self {
        Self::Ratchet(e)
    }
}
impl From<SessionError> for ConnError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}
impl From<RelayWireError> for ConnError {
    fn from(e: RelayWireError) -> Self {
        Self::Relay(e)
    }
}

/// The deterministic queue id a sender posts to, derived from the send-queue
/// secret. The recipient picks this same id when it creates the queue, so an
/// invite (or connection request) needs to carry only the 32-byte secret, not
/// a separate id. The derivation is one-way: the relay sees the id but cannot
/// recover the secret from it.
#[must_use]
pub fn queue_id_from_secret(secret: &AuthSecret) -> QueueId {
    let mut h = blake3::Hasher::new();
    h.update(b"STYX-QID-v0");
    h.update(secret);
    let digest = h.finalize();
    let mut id = [0u8; QUEUE_ID_LEN];
    id.copy_from_slice(&digest.as_bytes()[..QUEUE_ID_LEN]);
    QueueId(id)
}

/// A receive queue an endpoint owns on the relay. The `recv_*` half is kept
/// private and used to retrieve; the `send_*` half is handed to the peer so it
/// can post (B embeds `send_auth` in its invite; A places `(send_id,
/// send_auth)` in its connection request). `send_id` is derived from
/// `send_auth` via [`queue_id_from_secret`].
#[derive(Clone)]
pub struct Inbox {
    pub recv_id: QueueId,
    pub recv_auth: AuthSecret,
    pub send_id: QueueId,
    pub send_auth: AuthSecret,
}

fn random<const N: usize, R: CryptoRng>(rng: &mut R) -> [u8; N] {
    let mut b = [0u8; N];
    rng.fill_bytes(&mut b);
    b
}

/// Create a fresh receive queue on the relay and return its coordinates.
///
/// # Errors
/// [`ConnError::Relay`] on relay I/O or a duplicate-queue rejection.
pub async fn create_inbox<S, R>(relay: &mut S, rng: &mut R) -> Result<Inbox, ConnError>
where
    S: ByteStream,
    R: CryptoRng,
{
    let recv_id = QueueId(random::<QUEUE_ID_LEN, _>(rng));
    let recv_auth: AuthSecret = random::<AUTH_LEN, _>(rng);
    let send_auth: AuthSecret = random::<AUTH_LEN, _>(rng);
    let send_id = queue_id_from_secret(&send_auth);
    create_queue(relay, recv_id, send_id, &recv_auth, &send_auth).await?;
    Ok(Inbox {
        recv_id,
        recv_auth,
        send_id,
        send_auth,
    })
}

/// A's first-contact request, sealed to B's prekeys before it touches the
/// relay. Carries everything the responder needs to run X3DH and to reply:
/// the initiator's identity, the initiator's reply queue, and the X3DH
/// initiator message.
pub struct ConnRequest {
    /// Initiator's identity (`IK_a`). The responder TOFU-accepts it.
    pub initiator_identity: IdentityPublicKey,
    /// Send id of the initiator's reply queue (where the responder posts back).
    pub reply_send_id: QueueId,
    /// Send secret authorizing posts to the initiator's reply queue.
    pub reply_send_secret: AuthSecret,
    /// The X3DH initiator message.
    pub message: InitiatorMessage,
}

impl ConnRequest {
    /// Canonical wire encoding: `IK_a ‖ reply_send_id ‖ reply_send_secret ‖
    /// InitiatorMessage`. All fields are fixed length.
    #[must_use]
    pub fn to_wire(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(CONN_REQUEST_WIRE_LEN);
        buf.extend_from_slice(&self.initiator_identity.to_wire());
        buf.extend_from_slice(&self.reply_send_id.0);
        buf.extend_from_slice(&self.reply_send_secret);
        buf.extend_from_slice(&self.message.to_wire());
        debug_assert_eq!(buf.len(), CONN_REQUEST_WIRE_LEN);
        buf
    }

    /// Parse and validate a connection request. The identity (Ed25519 point)
    /// and the initiator message (ML-KEM ciphertext) are validated via proto's
    /// own validating codecs; there is no `serde`-derived path.
    ///
    /// # Errors
    /// [`ConnError::BadConnFrame`] on wrong length, [`ConnError::Wire`] on an
    /// invalid identity or initiator message.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, ConnError> {
        if bytes.len() != CONN_REQUEST_WIRE_LEN {
            return Err(ConnError::BadConnFrame);
        }
        let mut off = 0;
        let initiator_identity =
            IdentityPublicKey::from_wire(&bytes[off..off + IDENTITY_PUBLIC_WIRE_LEN])?;
        off += IDENTITY_PUBLIC_WIRE_LEN;
        let mut id = [0u8; QUEUE_ID_LEN];
        id.copy_from_slice(&bytes[off..off + QUEUE_ID_LEN]);
        let reply_send_id = QueueId(id);
        off += QUEUE_ID_LEN;
        let mut secret = [0u8; AUTH_LEN];
        secret.copy_from_slice(&bytes[off..off + AUTH_LEN]);
        let reply_send_secret = secret;
        off += AUTH_LEN;
        let message = InitiatorMessage::from_wire(&bytes[off..])?;
        Ok(Self {
            initiator_identity,
            reply_send_id,
            reply_send_secret,
            message,
        })
    }
}

/// Pad a sealed envelope into exactly one [`FRAME_SIZE`] frame: a 2-byte
/// big-endian length prefix, the envelope wire bytes, then zero padding to
/// [`FRAME_PAYLOAD_SIZE`]. Constant size on the wire (§15.1.1), so the relay
/// cannot tell a connection request from a ratchet message by length.
fn pack_conn_frame(envelope: &SealedEnvelope) -> Result<Frame, ConnError> {
    let wire = envelope.to_wire();
    let Ok(len) = u16::try_from(wire.len()) else {
        return Err(ConnError::EnvelopeTooLarge);
    };
    if CONN_FRAME_LEN_PREFIX + wire.len() > FRAME_PAYLOAD_SIZE {
        return Err(ConnError::EnvelopeTooLarge);
    }
    let mut payload = vec![0u8; FRAME_PAYLOAD_SIZE];
    payload[..CONN_FRAME_LEN_PREFIX].copy_from_slice(&len.to_be_bytes());
    payload[CONN_FRAME_LEN_PREFIX..CONN_FRAME_LEN_PREFIX + wire.len()].copy_from_slice(&wire);
    Ok(Frame::new(PROTOCOL_VERSION, FrameKind::Handshake, payload))
}

/// Recover the sealed envelope from a connection frame (inverse of
/// [`pack_conn_frame`]). Fails closed on a wrong kind, a non-canonical payload
/// size, or a length prefix that overruns the payload.
fn unpack_conn_frame(frame: &Frame) -> Result<SealedEnvelope, ConnError> {
    if frame.kind() != FrameKind::Handshake {
        return Err(ConnError::UnexpectedKind {
            expected: FrameKind::Handshake,
            got: frame.kind(),
        });
    }
    let payload = frame.payload();
    if payload.len() != FRAME_PAYLOAD_SIZE {
        return Err(ConnError::BadConnFrame);
    }
    let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let start = CONN_FRAME_LEN_PREFIX;
    let end = start.checked_add(len).ok_or(ConnError::BadConnFrame)?;
    if end > payload.len() {
        return Err(ConnError::BadConnFrame);
    }
    SealedEnvelope::from_wire(&payload[start..end]).map_err(ConnError::Crypto)
}

/// A live two-party conversation: a Double Ratchet session plus the relay
/// coordinates for posting outgoing and retrieving incoming messages. Build
/// one with [`initiate`] (A) or [`accept`] (B), then [`send`](Self::send) /
/// [`receive`](Self::receive).
pub struct Connection {
    session: Session,
    post_send_id: QueueId,
    post_send_auth: AuthSecret,
    recv_id: QueueId,
    recv_auth: AuthSecret,
    peer: IdentityPublicKey,
}

impl Connection {
    /// The peer's identity, TOFU-accepted during the handshake.
    #[must_use]
    pub fn peer_identity(&self) -> &IdentityPublicKey {
        &self.peer
    }

    /// Seal `text` into one ratchet frame and post it to the peer's queue.
    ///
    /// # Errors
    /// [`ConnError::Ratchet`] if sealing fails (e.g. over-length plaintext),
    /// [`ConnError::Frame`] on encode, [`ConnError::Relay`] on relay I/O.
    pub async fn send<S, R>(
        &mut self,
        relay: &mut S,
        rng: &mut R,
        text: &[u8],
    ) -> Result<(), ConnError>
    where
        S: ByteStream,
        R: CryptoRng,
    {
        let frame = seal_ratchet_frame(&mut self.session, rng, RATCHET_AD, text)?;
        let bytes = frame.encode()?;
        post_frame(relay, self.post_send_id, &self.post_send_auth, bytes).await?;
        Ok(())
    }

    /// Drain pending frames from my queue and open each. Returns the decrypted
    /// plaintexts in arrival order (possibly empty).
    ///
    /// # Errors
    /// [`ConnError::Relay`] on relay I/O, [`ConnError::Frame`] on a malformed
    /// frame, [`ConnError::UnexpectedKind`] on a non-ratchet frame, or
    /// [`ConnError::Ratchet`] if a frame fails to open.
    pub async fn receive<S, R>(
        &mut self,
        relay: &mut S,
        rng: &mut R,
    ) -> Result<Vec<Vec<u8>>, ConnError>
    where
        S: ByteStream,
        R: CryptoRng,
    {
        let frames = retrieve_frames(relay, self.recv_id, &self.recv_auth, POLL_MAX).await?;
        let mut out = Vec::with_capacity(frames.len());
        for bytes in frames {
            let frame = Frame::decode(&bytes)?;
            let plaintext = self.open_ratchet(rng, &frame)?;
            out.push(plaintext);
        }
        Ok(out)
    }

    fn open_ratchet<R: CryptoRng>(
        &mut self,
        rng: &mut R,
        frame: &Frame,
    ) -> Result<Vec<u8>, ConnError> {
        if frame.kind() != FrameKind::Ratchet {
            return Err(ConnError::UnexpectedKind {
                expected: FrameKind::Ratchet,
                got: frame.kind(),
            });
        }
        Ok(open_ratchet_frame(
            &mut self.session,
            rng,
            RATCHET_AD,
            frame,
        )?)
    }
}

/// Initiator ("A", the invitee): bootstrap a connection to B from a verified
/// invite. Anchors the invite on its own claimed identity (TOFU — the caller
/// must confirm the safety number out of band first), runs X3DH against B's
/// bundle, seals the connection request to B's prekeys, posts it plus the first
/// ratchet message to B's queue, and returns a live [`Connection`].
///
/// `my_inbox` is A's already-created reply queue (see [`create_inbox`]); its
/// send half is carried in the connection request so B can reply.
///
/// # Errors
/// [`ConnError`] on invite verification, handshake, sealing, framing, or relay
/// failure.
pub async fn initiate<S, R>(
    relay: &mut S,
    rng: &mut R,
    my_identity: &IdentityKey,
    invite: &Invite,
    my_inbox: &Inbox,
    first_text: &[u8],
) -> Result<Connection, ConnError>
where
    S: ByteStream,
    R: CryptoRng,
{
    // TOFU: anchor the invite on the identity it claims. The out-of-band
    // safety-number confirmation is the caller's responsibility.
    let peer = invite.claimed_identity();
    invite.verify_against_identity(&peer)?;

    let bundle = invite.bundle();
    let init_out = x3dh::initiate(my_identity, &peer, bundle, rng)?;

    // Seal `IK_a ‖ A's reply queue ‖ InitiatorMessage` to B's prekeys.
    let request = ConnRequest {
        initiator_identity: my_identity.public(),
        reply_send_id: my_inbox.send_id,
        reply_send_secret: my_inbox.send_auth,
        message: init_out.message,
    };
    let pqpk = bundle.pq_prekey()?;
    let envelope = seal_to_prekey(
        rng,
        &peer,
        bundle.signed_prekey(),
        &pqpk,
        &request.to_wire(),
    )?;
    let conn_frame = pack_conn_frame(&envelope)?;

    // Post to B's queue (id derived from the invite's send-queue secret).
    let b_send_secret = *invite.send_queue_secret();
    let b_send_id = queue_id_from_secret(&b_send_secret);
    post_frame(relay, b_send_id, &b_send_secret, conn_frame.encode()?).await?;

    // Bootstrap the initiator ratchet and post the first application message.
    let mut session = Session::init_as_initiator(init_out.keys, bundle.signed_prekey(), rng)?;
    let first = seal_ratchet_frame(&mut session, rng, RATCHET_AD, first_text)?;
    post_frame(relay, b_send_id, &b_send_secret, first.encode()?).await?;

    Ok(Connection {
        session,
        post_send_id: b_send_id,
        post_send_auth: b_send_secret,
        recv_id: my_inbox.recv_id,
        recv_auth: my_inbox.recv_auth,
        peer,
    })
}

/// Responder ("B", the inviter): accept an incoming connection on `my_inbox`.
/// Drains the inbox, opens the sealed connection request (first frame),
/// TOFU-accepts the initiator's identity, runs X3DH, and opens any application
/// messages that arrived with it. Returns the live [`Connection`] and the
/// plaintexts of those first messages.
///
/// `my_spk` / `my_pqpk` / `my_otp` MUST be the secrets behind the prekeys B
/// published in the invite. `my_otp` is consulted per the initiator's hint.
///
/// # Errors
/// [`ConnError::NoConnRequest`] if the inbox was empty, or [`ConnError`] on
/// opening the box, handshake, framing, or relay failure.
#[allow(clippy::too_many_arguments)]
pub async fn accept<S, R>(
    relay: &mut S,
    rng: &mut R,
    my_identity: &IdentityKey,
    my_spk: &SignedPrekey,
    my_pqpk: &PqPrekey,
    my_otp: Option<&OneTimePrekey>,
    my_inbox: &Inbox,
) -> Result<(Connection, Vec<Vec<u8>>), ConnError>
where
    S: ByteStream,
    R: CryptoRng,
{
    let frames = retrieve_frames(relay, my_inbox.recv_id, &my_inbox.recv_auth, POLL_MAX).await?;
    let mut frames = frames.into_iter();
    let conn_bytes = frames.next().ok_or(ConnError::NoConnRequest)?;

    // (1) Open the sealed connection request.
    let conn_frame = Frame::decode(&conn_bytes)?;
    let envelope = unpack_conn_frame(&conn_frame)?;
    let my_identity_pub = my_identity.public();
    let plaintext = open_sealed(&my_identity_pub, my_spk, my_pqpk, &envelope)?;
    let request = ConnRequest::from_wire(&plaintext)?;

    // (2) TOFU-accept IK_a and learn A's reply queue.
    let peer = request.initiator_identity;

    // (3) Run X3DH and bootstrap the responder ratchet.
    let otp = if request.message.opk_used {
        my_otp
    } else {
        None
    };
    let keys = x3dh::respond(my_identity, my_spk, my_pqpk, otp, &peer, &request.message)?;
    let session = Session::init_as_responder(keys, my_spk.dh_secret_clone());

    let mut connection = Connection {
        session,
        post_send_id: request.reply_send_id,
        post_send_auth: request.reply_send_secret,
        recv_id: my_inbox.recv_id,
        recv_auth: my_inbox.recv_auth,
        peer,
    };

    // (4) Open any application messages that arrived alongside the request.
    let mut messages = Vec::new();
    for bytes in frames {
        let frame = Frame::decode(&bytes)?;
        messages.push(connection.open_ratchet(rng, &frame)?);
    }
    Ok((connection, messages))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use styx_proto::keys::PrekeyBundle;

    fn rng(seed: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([seed; 32])
    }

    // A ConnRequest survives a wire round-trip and rejects a truncated buffer.
    #[test]
    fn conn_request_wire_round_trip() {
        let mut r = rng(0x11);
        let a = IdentityKey::generate(&mut r);
        let b_spk = SignedPrekey::generate(&mut r);
        let b_pqpk = PqPrekey::generate(&mut r);
        let b_id = IdentityKey::generate(&mut r);
        let bundle = PrekeyBundle::issue(&b_id, &b_spk.public(), &b_pqpk.public(), None);
        let out = x3dh::initiate(&a, &b_id.public(), &bundle, &mut r).unwrap();

        let req = ConnRequest {
            initiator_identity: a.public(),
            reply_send_id: QueueId([7u8; QUEUE_ID_LEN]),
            reply_send_secret: [9u8; AUTH_LEN],
            message: out.message,
        };
        let wire = req.to_wire();
        assert_eq!(wire.len(), CONN_REQUEST_WIRE_LEN);
        let back = ConnRequest::from_wire(&wire).unwrap();
        assert_eq!(back.initiator_identity.to_wire(), a.public().to_wire());
        assert_eq!(back.reply_send_id.0, [7u8; QUEUE_ID_LEN]);
        assert_eq!(back.reply_send_secret, [9u8; AUTH_LEN]);
        assert!(back.message.opk_used == req_opk(&wire));

        assert!(matches!(
            ConnRequest::from_wire(&wire[..wire.len() - 1]),
            Err(ConnError::BadConnFrame)
        ));
    }

    // Helper: read the opk flag back out of the encoded initiator message so
    // the round-trip assertion above does not depend on a fixed value.
    fn req_opk(wire: &[u8]) -> bool {
        // Layout: IK(64) ‖ send_id(16) ‖ secret(32) ‖ [ek(32) ‖ opk_flag(1) ‖ ..]
        let off = IDENTITY_PUBLIC_WIRE_LEN + QUEUE_ID_LEN + AUTH_LEN + 32;
        wire[off] != 0
    }

    // The deterministic queue id is stable and one-way (different secrets give
    // different ids).
    #[test]
    fn queue_id_is_deterministic_per_secret() {
        let s1: AuthSecret = [1u8; AUTH_LEN];
        let s2: AuthSecret = [2u8; AUTH_LEN];
        assert_eq!(queue_id_from_secret(&s1), queue_id_from_secret(&s1));
        assert_ne!(queue_id_from_secret(&s1), queue_id_from_secret(&s2));
    }

    // pack/unpack a sealed envelope through a fixed-size connection frame.
    #[test]
    fn conn_frame_pack_round_trip() {
        let mut r = rng(0x22);
        let b_id = IdentityKey::generate(&mut r);
        let b_spk = SignedPrekey::generate(&mut r);
        let b_pqpk = PqPrekey::generate(&mut r);
        let env = seal_to_prekey(
            &mut r,
            &b_id.public(),
            &b_spk.public().0,
            &b_pqpk.public(),
            b"connection request bytes",
        )
        .unwrap();

        let frame = pack_conn_frame(&env).unwrap();
        assert!(frame.has_canonical_payload_size());
        assert_eq!(frame.encode().unwrap().len(), styx_proto::FRAME_SIZE);

        let back = unpack_conn_frame(&frame).unwrap();
        let opened = open_sealed(&b_id.public(), &b_spk, &b_pqpk, &back).unwrap();
        assert_eq!(opened, b"connection request bytes");
    }

    // A ratchet-kind frame is not a valid connection frame.
    #[test]
    fn unpack_rejects_wrong_kind() {
        let frame = Frame::new(
            PROTOCOL_VERSION,
            FrameKind::Ratchet,
            vec![0u8; FRAME_PAYLOAD_SIZE],
        );
        assert!(matches!(
            unpack_conn_frame(&frame),
            Err(ConnError::UnexpectedKind { .. })
        ));
    }
}
