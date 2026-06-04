//! Unidirectional message queues over an untrusted relay (SPEC §9.1).
//!
//! Slice 9a: the queue protocol and a minimal in-memory relay, proven over the
//! local transport (the same de-risk as the onion bring-up). §9b wires it to
//! §11 invites for a real two-party conversation; §9c runs the relay over a
//! real onion service (this layer is generic over [`crate::transport`], so that
//! swap touches nothing here).
//!
//! # What the relay is allowed to know
//!
//! A relay is **untrusted**. By construction it only ever sees opaque queue IDs
//! and fixed-size opaque frames — no identities, no content, no
//! sender/recipient relation:
//!
//! - Queues are unidirectional: A→B and B→A are different queues with different
//!   IDs. A sender posts to the recipient's queue; the recipient retrieves from
//!   its own queue.
//! - Each queue has two unlinkable IDs: a `send_id` (held by the sender, from
//!   the §11 invite's send-queue secret) and a `recv_id` (held by the
//!   recipient). The wire never carries an identity.
//! - Access is authorized by a per-direction **bearer secret**, not by
//!   identity: posting needs the send secret, retrieving the recv secret. The
//!   relay stores only BLAKE3 hashes of the secrets and compares in constant
//!   time.
//! - Frames are exactly [`FRAME_SIZE`] bytes (§15.1.1); the relay cannot tell
//!   content, size, or kind apart, and rejects anything else.
//!
//! Threat-model honesty: bearer secrets are presented to the relay on each
//! post/retrieve, so a malicious relay can drop or inject frames (a `DoS` — it
//! still cannot read the E2E-encrypted content). Signature-based queue auth
//! (the relay never sees a usable secret) is a later hardening. Per-queue
//! rotation and cover traffic (§12) are also later; 9a is about getting the
//! queue mechanism working.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use styx_ipc::{decode_body, decode_prefix, encode_framed, IpcCodecError};
use styx_proto::FRAME_SIZE;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::transport::{ByteStream, Listener};

/// Length of an opaque queue identifier.
pub const QUEUE_ID_LEN: usize = 16;
/// Length of a queue access secret and of its stored hash.
pub const AUTH_LEN: usize = 32;
/// Max frames a single queue holds before refusing new posts (relay memory
/// bound; real TTL-based expiry is §14).
pub const MAX_QUEUE_FRAMES: usize = 1024;
/// Max frames returned by one retrieve (bounds the reply size under the IPC
/// framing cap).
pub const MAX_RETRIEVE: u32 = 64;

/// A bearer secret authorizing access to one direction of a queue.
pub type AuthSecret = [u8; AUTH_LEN];

/// Opaque queue identifier. Random; reveals nothing to the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QueueId(pub [u8; QUEUE_ID_LEN]);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayRequest {
    /// Create a queue. The creator (recipient) sends *hashes* of both secrets,
    /// so the relay never learns a secret at creation time.
    Create {
        recv_id: QueueId,
        send_id: QueueId,
        recv_auth_hash: [u8; 32],
        send_auth_hash: [u8; 32],
    },
    /// Post one fixed-size frame to a queue (sender side).
    Post {
        send_id: QueueId,
        send_auth: AuthSecret,
        frame: Vec<u8>,
    },
    /// Drain up to `max` frames from a queue (recipient side).
    Retrieve {
        recv_id: QueueId,
        recv_auth: AuthSecret,
        max: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayResponse {
    Ok,
    Frames(Vec<Vec<u8>>),
    Error(RelayError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayError {
    /// Bad bearer secret for the queue/direction.
    Unauthorized,
    /// No queue for the given id.
    NoSuchQueue,
    /// A queue with one of these ids already exists.
    QueueExists,
    /// A posted frame was not exactly `FRAME_SIZE` bytes.
    BadFrameSize,
    /// The queue is at `MAX_QUEUE_FRAMES`; try again later.
    QueueFull,
}

fn hash(secret: &AuthSecret) -> [u8; 32] {
    *blake3::hash(secret).as_bytes()
}

/// Constant-time equality for 32-byte values.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

struct Queue {
    send_auth_hash: [u8; 32],
    recv_auth_hash: [u8; 32],
    frames: VecDeque<Vec<u8>>,
}

/// In-memory relay state: queues keyed by `recv_id`, plus a `send_id ->
/// recv_id` routing index. The two id spaces are disjoint on the wire.
#[derive(Default)]
pub struct Relay {
    queues: HashMap<QueueId, Queue>,
    send_index: HashMap<QueueId, QueueId>,
}

impl Relay {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one request, producing one reply. Pure in-memory.
    pub fn handle(&mut self, request: RelayRequest) -> RelayResponse {
        match request {
            RelayRequest::Create {
                recv_id,
                send_id,
                recv_auth_hash,
                send_auth_hash,
            } => {
                if self.queues.contains_key(&recv_id) || self.send_index.contains_key(&send_id) {
                    return RelayResponse::Error(RelayError::QueueExists);
                }
                self.queues.insert(
                    recv_id,
                    Queue {
                        send_auth_hash,
                        recv_auth_hash,
                        frames: VecDeque::new(),
                    },
                );
                self.send_index.insert(send_id, recv_id);
                RelayResponse::Ok
            }
            RelayRequest::Post {
                send_id,
                send_auth,
                frame,
            } => {
                if frame.len() != FRAME_SIZE {
                    return RelayResponse::Error(RelayError::BadFrameSize);
                }
                let Some(recv_id) = self.send_index.get(&send_id).copied() else {
                    return RelayResponse::Error(RelayError::NoSuchQueue);
                };
                let Some(queue) = self.queues.get_mut(&recv_id) else {
                    // Index/queue map out of sync should be impossible; treat
                    // it as no-such-queue rather than panicking on a request.
                    return RelayResponse::Error(RelayError::NoSuchQueue);
                };
                if !ct_eq(&hash(&send_auth), &queue.send_auth_hash) {
                    return RelayResponse::Error(RelayError::Unauthorized);
                }
                if queue.frames.len() >= MAX_QUEUE_FRAMES {
                    return RelayResponse::Error(RelayError::QueueFull);
                }
                queue.frames.push_back(frame);
                RelayResponse::Ok
            }
            RelayRequest::Retrieve {
                recv_id,
                recv_auth,
                max,
            } => {
                let Some(queue) = self.queues.get_mut(&recv_id) else {
                    return RelayResponse::Error(RelayError::NoSuchQueue);
                };
                if !ct_eq(&hash(&recv_auth), &queue.recv_auth_hash) {
                    return RelayResponse::Error(RelayError::Unauthorized);
                }
                let n = (max.min(MAX_RETRIEVE) as usize).min(queue.frames.len());
                let frames = queue.frames.drain(..n).collect();
                RelayResponse::Frames(frames)
            }
        }
    }
}

// ---- wire framing (length-prefixed postcard, reusing the IPC discipline) ----

#[derive(Debug)]
pub enum RelayWireError {
    Io(std::io::Error),
    Codec(IpcCodecError),
    /// The relay returned an error response.
    Relay(RelayError),
    /// The relay sent a response of the wrong shape for the request.
    Unexpected,
}

impl core::fmt::Display for RelayWireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "relay io error: {e}"),
            Self::Codec(e) => write!(f, "relay codec error: {e}"),
            Self::Relay(e) => write!(f, "relay rejected request: {e:?}"),
            Self::Unexpected => f.write_str("unexpected relay response"),
        }
    }
}

impl std::error::Error for RelayWireError {}

impl From<std::io::Error> for RelayWireError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<IpcCodecError> for RelayWireError {
    fn from(e: IpcCodecError) -> Self {
        Self::Codec(e)
    }
}

async fn read_prefixed<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, RelayWireError> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).await?;
    let len = decode_prefix(prefix)?;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<RelayRequest, RelayWireError> {
    let body = read_prefixed(stream).await?;
    Ok(decode_body(body.len(), &body)?)
}

async fn write_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    request: &RelayRequest,
) -> Result<(), RelayWireError> {
    let framed = encode_framed(request)?;
    stream.write_all(&framed).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<RelayResponse, RelayWireError> {
    let body = read_prefixed(stream).await?;
    Ok(decode_body(body.len(), &body)?)
}

async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    response: &RelayResponse,
) -> Result<(), RelayWireError> {
    let framed = encode_framed(response)?;
    stream.write_all(&framed).await?;
    stream.flush().await?;
    Ok(())
}

// ---- relay server ----

/// Serve relay clients on `listener` until a fatal accept error. Each
/// connection may carry many requests. Generic over the transport, so the same
/// code serves TCP (9a) and an onion service (9c).
///
/// # Errors
/// A fatal accept failure.
pub async fn serve_relay<L>(relay: Arc<Mutex<Relay>>, mut listener: L) -> std::io::Result<()>
where
    L: Listener,
    L::Stream: 'static,
{
    loop {
        let stream = listener.accept().await?;
        let relay = Arc::clone(&relay);
        tokio::spawn(handle_connection(relay, stream));
    }
}

/// Handle one relay connection: read requests, apply them, write replies, until
/// the client disconnects.
pub async fn handle_connection<S: ByteStream>(relay: Arc<Mutex<Relay>>, mut stream: S) {
    loop {
        // Disconnect or malformed frame: drop the connection.
        let Ok(request) = read_request(&mut stream).await else {
            return;
        };
        let response = {
            let mut relay = relay.lock().await;
            relay.handle(request)
        };
        if write_response(&mut stream, &response).await.is_err() {
            return;
        }
    }
}

// ---- relay client ----

/// Create a queue on the relay. `recv_auth` / `send_auth` are the bearer
/// secrets; only their hashes are sent here.
///
/// # Errors
/// I/O / codec failure, or [`RelayError::QueueExists`].
pub async fn create_queue<S: ByteStream>(
    stream: &mut S,
    recv_id: QueueId,
    send_id: QueueId,
    recv_auth: &AuthSecret,
    send_auth: &AuthSecret,
) -> Result<(), RelayWireError> {
    write_request(
        stream,
        &RelayRequest::Create {
            recv_id,
            send_id,
            recv_auth_hash: hash(recv_auth),
            send_auth_hash: hash(send_auth),
        },
    )
    .await?;
    expect_ok(read_response(stream).await?)
}

/// Post one frame (must be exactly [`FRAME_SIZE`] bytes) to a queue.
///
/// # Errors
/// I/O / codec failure, or a [`RelayError`] (auth, frame size, queue full).
pub async fn post_frame<S: ByteStream>(
    stream: &mut S,
    send_id: QueueId,
    send_auth: &AuthSecret,
    frame: Vec<u8>,
) -> Result<(), RelayWireError> {
    write_request(
        stream,
        &RelayRequest::Post {
            send_id,
            send_auth: *send_auth,
            frame,
        },
    )
    .await?;
    expect_ok(read_response(stream).await?)
}

/// Retrieve up to `max` frames from a queue (draining them).
///
/// # Errors
/// I/O / codec failure, or a [`RelayError`] (auth, no such queue).
pub async fn retrieve_frames<S: ByteStream>(
    stream: &mut S,
    recv_id: QueueId,
    recv_auth: &AuthSecret,
    max: u32,
) -> Result<Vec<Vec<u8>>, RelayWireError> {
    write_request(
        stream,
        &RelayRequest::Retrieve {
            recv_id,
            recv_auth: *recv_auth,
            max,
        },
    )
    .await?;
    match read_response(stream).await? {
        RelayResponse::Frames(frames) => Ok(frames),
        RelayResponse::Error(e) => Err(RelayWireError::Relay(e)),
        RelayResponse::Ok => Err(RelayWireError::Unexpected),
    }
}

#[allow(clippy::needless_pass_by_value)] // a tiny by-value matcher reads cleaner
fn expect_ok(response: RelayResponse) -> Result<(), RelayWireError> {
    match response {
        RelayResponse::Ok => Ok(()),
        RelayResponse::Error(e) => Err(RelayWireError::Relay(e)),
        RelayResponse::Frames(_) => Err(RelayWireError::Unexpected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{TcpListenerIncoming, TcpTransport, Transport};

    fn frame(byte: u8) -> Vec<u8> {
        vec![byte; FRAME_SIZE]
    }

    // ---- in-memory handler tests (no transport) ----

    fn ids() -> (QueueId, QueueId, AuthSecret, AuthSecret) {
        (QueueId([1u8; 16]), QueueId([2u8; 16]), [3u8; 32], [4u8; 32])
    }

    fn create(relay: &mut Relay, rid: QueueId, sid: QueueId, ra: &AuthSecret, sa: &AuthSecret) {
        assert_eq!(
            relay.handle(RelayRequest::Create {
                recv_id: rid,
                send_id: sid,
                recv_auth_hash: hash(ra),
                send_auth_hash: hash(sa),
            }),
            RelayResponse::Ok
        );
    }

    #[test]
    fn post_then_retrieve_round_trips() {
        let (rid, sid, ra, sa) = ids();
        let mut relay = Relay::new();
        create(&mut relay, rid, sid, &ra, &sa);

        assert_eq!(
            relay.handle(RelayRequest::Post {
                send_id: sid,
                send_auth: sa,
                frame: frame(0xAB),
            }),
            RelayResponse::Ok
        );
        match relay.handle(RelayRequest::Retrieve {
            recv_id: rid,
            recv_auth: ra,
            max: 10,
        }) {
            RelayResponse::Frames(fs) => {
                assert_eq!(fs.len(), 1);
                assert_eq!(fs[0], frame(0xAB));
            }
            other => panic!("expected frames, got {other:?}"),
        }
        // Drained: a second retrieve is empty.
        assert_eq!(
            relay.handle(RelayRequest::Retrieve {
                recv_id: rid,
                recv_auth: ra,
                max: 10,
            }),
            RelayResponse::Frames(vec![])
        );
    }

    #[test]
    fn wrong_send_auth_rejected() {
        let (rid, sid, ra, sa) = ids();
        let mut relay = Relay::new();
        create(&mut relay, rid, sid, &ra, &sa);
        assert_eq!(
            relay.handle(RelayRequest::Post {
                send_id: sid,
                send_auth: [0xFF; 32], // wrong
                frame: frame(1),
            }),
            RelayResponse::Error(RelayError::Unauthorized)
        );
    }

    #[test]
    fn wrong_recv_auth_rejected() {
        let (rid, sid, ra, sa) = ids();
        let mut relay = Relay::new();
        create(&mut relay, rid, sid, &ra, &sa);
        assert_eq!(
            relay.handle(RelayRequest::Retrieve {
                recv_id: rid,
                recv_auth: [0xFF; 32], // wrong
                max: 10,
            }),
            RelayResponse::Error(RelayError::Unauthorized)
        );
    }

    #[test]
    fn bad_frame_size_rejected() {
        let (rid, sid, ra, sa) = ids();
        let mut relay = Relay::new();
        create(&mut relay, rid, sid, &ra, &sa);
        assert_eq!(
            relay.handle(RelayRequest::Post {
                send_id: sid,
                send_auth: sa,
                frame: vec![0u8; FRAME_SIZE - 1], // wrong size
            }),
            RelayResponse::Error(RelayError::BadFrameSize)
        );
    }

    #[test]
    fn unknown_queue_rejected() {
        let mut relay = Relay::new();
        assert_eq!(
            relay.handle(RelayRequest::Retrieve {
                recv_id: QueueId([9u8; 16]),
                recv_auth: [0u8; 32],
                max: 1,
            }),
            RelayResponse::Error(RelayError::NoSuchQueue)
        );
    }

    #[test]
    fn duplicate_create_rejected() {
        let (rid, sid, ra, sa) = ids();
        let mut relay = Relay::new();
        create(&mut relay, rid, sid, &ra, &sa);
        assert_eq!(
            relay.handle(RelayRequest::Create {
                recv_id: rid,
                send_id: sid,
                recv_auth_hash: hash(&ra),
                send_auth_hash: hash(&sa),
            }),
            RelayResponse::Error(RelayError::QueueExists)
        );
    }

    // ---- end-to-end over the local TCP transport (9a milestone) ----

    #[tokio::test]
    async fn relay_round_trip_over_transport() {
        let (rid, sid, ra, sa) = ids();
        let relay = Arc::new(Mutex::new(Relay::new()));
        let listener = TcpListenerIncoming::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Serve in the background.
        let relay_bg = Arc::clone(&relay);
        let server = tokio::spawn(async move {
            let _ = serve_relay(relay_bg, listener).await;
        });

        // Recipient creates the queue.
        let mut c = TcpTransport.dial(&addr).await.unwrap();
        create_queue(&mut c, rid, sid, &ra, &sa).await.unwrap();

        // Sender posts a frame to the send id (never sees recv id).
        let mut s = TcpTransport.dial(&addr).await.unwrap();
        post_frame(&mut s, sid, &sa, frame(0x42)).await.unwrap();

        // Recipient retrieves from the recv id.
        let mut r = TcpTransport.dial(&addr).await.unwrap();
        let got = retrieve_frames(&mut r, rid, &ra, 10).await.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], frame(0x42));

        // A sender with the wrong secret is refused over the wire too.
        let mut bad = TcpTransport.dial(&addr).await.unwrap();
        let err = post_frame(&mut bad, sid, &[0u8; 32], frame(1)).await;
        assert!(matches!(
            err,
            Err(RelayWireError::Relay(RelayError::Unauthorized))
        ));

        server.abort();
    }
}
