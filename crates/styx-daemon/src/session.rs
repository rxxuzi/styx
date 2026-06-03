//! Session bring-up over a stream (SPEC §6 + §7).
//!
//! Drives a full hybrid X3DH handshake and the first Double Ratchet message
//! across a [`ByteStream`], using the §15 frame codec. This is the seam that
//! turns the pure `styx-proto` stack into a live exchange between two
//! endpoints.
//!
//! Protocol over the stream (one direction, one message — the bring-up
//! milestone):
//!
//! ```text
//! responder -> initiator :  Frame{handshake, PrekeyBundle}
//! initiator -> responder :  Frame{handshake, InitiatorMessage}
//! initiator -> responder :  Frame{ratchet,   sealed message}
//! ```
//!
//! Both peers already hold each other's identity public key out of band
//! (the §11 invite / safety number); the bundle is anchored on that trusted
//! identity inside [`initiate`], so a tampered bundle from an untrusted
//! relay cannot steer the handshake.

use rand_core::CryptoRng;

use styx_proto::handshake::x3dh::{self, HandshakeError, InitiatorMessage};
use styx_proto::keys::{
    IdentityKey, IdentityPublicKey, OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey,
};
use styx_proto::{
    open_ratchet_frame, seal_ratchet_frame, Frame, FrameKind, RatchetFrameError, Session,
    SessionError, WireError, PROTOCOL_VERSION,
};

use crate::framed::{FramedError, FramedStream};
use crate::transport::ByteStream;

/// Additional data bound into every ratchet message's AEAD on this
/// transport. A fixed protocol label; the handshake transcript already
/// binds the identities into the root key (§6.2).
pub const RATCHET_AD: &[u8] = b"styx-ratchet-v0";

#[derive(Debug)]
pub enum BootstrapError {
    /// Frame stream I/O or codec failure.
    Framed(FramedError),
    /// A handshake message failed validated parsing.
    Wire(WireError),
    /// The X3DH handshake failed.
    Handshake(HandshakeError),
    /// The ratchet frame seal/open failed.
    Ratchet(RatchetFrameError),
    /// Session bootstrap (initiator DH ratchet) failed.
    Session(SessionError),
    /// A frame arrived with a kind other than the one the protocol expects
    /// at this step. Fail closed.
    UnexpectedKind { expected: FrameKind, got: FrameKind },
}

impl core::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Framed(e) => write!(f, "{e}"),
            Self::Wire(e) => write!(f, "handshake parse failed: {e}"),
            Self::Handshake(e) => write!(f, "x3dh failed: {e}"),
            Self::Ratchet(e) => write!(f, "{e}"),
            Self::Session(e) => write!(f, "session bootstrap failed: {e}"),
            Self::UnexpectedKind { expected, got } => {
                write!(f, "expected {expected:?} frame, got {got:?}")
            }
        }
    }
}

impl std::error::Error for BootstrapError {}

impl From<FramedError> for BootstrapError {
    fn from(e: FramedError) -> Self {
        Self::Framed(e)
    }
}
impl From<WireError> for BootstrapError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}
impl From<HandshakeError> for BootstrapError {
    fn from(e: HandshakeError) -> Self {
        Self::Handshake(e)
    }
}
impl From<RatchetFrameError> for BootstrapError {
    fn from(e: RatchetFrameError) -> Self {
        Self::Ratchet(e)
    }
}
impl From<SessionError> for BootstrapError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

fn expect_kind(frame: &Frame, expected: FrameKind) -> Result<(), BootstrapError> {
    if frame.kind() == expected {
        Ok(())
    } else {
        Err(BootstrapError::UnexpectedKind {
            expected,
            got: frame.kind(),
        })
    }
}

/// Initiator ("Alice"): receive the peer's bundle, run X3DH, send the first
/// message, and seal one ratchet message — all over `stream`.
///
/// `peer_identity` is the responder's identity, trusted out of band; it
/// anchors the bundle the responder sends.
///
/// # Errors
/// [`BootstrapError`] on any framing, parse, handshake, or seal failure.
pub async fn run_initiator<S, R>(
    stream: S,
    rng: &mut R,
    my_identity: &IdentityKey,
    peer_identity: &IdentityPublicKey,
    text: &[u8],
) -> Result<(), BootstrapError>
where
    S: ByteStream,
    R: CryptoRng,
{
    let mut framed = FramedStream::new(stream);

    // (1) Receive the responder's prekey bundle.
    let bundle_frame = framed.read_frame().await?;
    expect_kind(&bundle_frame, FrameKind::Handshake)?;
    let bundle = PrekeyBundle::from_wire(bundle_frame.payload())?;

    // (2) Run X3DH (anchors `bundle` on the trusted `peer_identity`).
    let init_out = x3dh::initiate(my_identity, peer_identity, &bundle, rng)?;

    // (3) Send the initiator message.
    let msg_frame = Frame::new(
        PROTOCOL_VERSION,
        FrameKind::Handshake,
        init_out.message.to_wire(),
    );
    framed.write_frame(&msg_frame).await?;

    // (4) Bootstrap the ratchet against the responder's signed prekey.
    let mut session = Session::init_as_initiator(init_out.keys, bundle.signed_prekey(), rng)?;

    // (5) Seal and send the first application message.
    let sealed = seal_ratchet_frame(&mut session, rng, RATCHET_AD, text)?;
    framed.write_frame(&sealed).await?;
    Ok(())
}

/// Responder ("Bob"): publish the bundle, run X3DH, and open the first
/// ratchet message. Returns the decrypted plaintext.
///
/// `peer_identity` is the initiator's identity, trusted out of band.
/// `my_bundle` MUST be the published form of the responder's own prekeys
/// (`spk` / `pqpk` / `otp`).
///
/// # Errors
/// [`BootstrapError`] on any framing, parse, handshake, or open failure.
#[allow(clippy::too_many_arguments)]
pub async fn run_responder<S, R>(
    stream: S,
    rng: &mut R,
    my_identity: &IdentityKey,
    my_spk: &SignedPrekey,
    my_pqpk: &PqPrekey,
    my_otp: Option<&OneTimePrekey>,
    peer_identity: &IdentityPublicKey,
    my_bundle: &PrekeyBundle,
) -> Result<Vec<u8>, BootstrapError>
where
    S: ByteStream,
    R: CryptoRng,
{
    let mut framed = FramedStream::new(stream);

    // (1) Publish the bundle.
    let bundle_frame = Frame::new(PROTOCOL_VERSION, FrameKind::Handshake, my_bundle.to_wire());
    framed.write_frame(&bundle_frame).await?;

    // (2) Receive the initiator message.
    let init_frame = framed.read_frame().await?;
    expect_kind(&init_frame, FrameKind::Handshake)?;
    let init_msg = InitiatorMessage::from_wire(init_frame.payload())?;

    // (3) Resolve the OTP per the initiator's hint and run X3DH.
    let otp = if init_msg.opk_used { my_otp } else { None };
    let keys = x3dh::respond(my_identity, my_spk, my_pqpk, otp, peer_identity, &init_msg)?;

    // (4) Bootstrap the responder ratchet from the signed prekey secret.
    let mut session = Session::init_as_responder(keys, my_spk.dh_secret_clone());

    // (5) Open the first application message.
    let app_frame = framed.read_frame().await?;
    expect_kind(&app_frame, FrameKind::Ratchet)?;
    let plaintext = open_ratchet_frame(&mut session, rng, RATCHET_AD, &app_frame)?;
    Ok(plaintext)
}
