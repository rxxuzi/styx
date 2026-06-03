//! Shared types for the Styx daemon <-> frontend IPC protocol (SPEC §16).
//!
//! Transport is a local Unix domain socket (named pipe / `AF_UNIX` on
//! Windows), owner-only (0600); the trust boundary is the OS user. Encoding
//! is `postcard` with the same explicit length-prefix discipline as the §15
//! network wire — no HTTP, no JSON-RPC.
//!
//! These types are the *control plane* between a UI and the node. They
//! carry no key material: per §16 the frontend can list conversations, send
//! text/files, and receive events, but never touches keys — the daemon
//! holds all key material and performs all crypto. So unlike the §6
//! handshake types (which forbid `Deserialize` derives and parse only
//! through validating constructors), these are ordinary serde types.
//!
//! The framing is deliberately the same shape as the network frame: a
//! 4-byte big-endian length prefix followed by that many `postcard` bytes,
//! with a hard cap so a hostile or buggy peer cannot make the reader
//! allocate without bound.

use serde::{Deserialize, Serialize};

/// Opaque local handle for a conversation. The daemon assigns these; the
/// frontend echoes them back. Not a network identifier and never leaves the
/// IPC boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConversationId(pub u64);

/// Frontend -> daemon. What a UI asks the node to do (§16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Command {
    /// Enumerate known conversations.
    ListConversations,
    /// Send a UTF-8 text message in a conversation.
    SendText {
        conversation: ConversationId,
        body: String,
    },
    /// Acknowledge events up to and including `seq` so the daemon can drop
    /// its replay buffer.
    AckEvents { seq: u64 },
    /// Request an orderly shutdown of this IPC connection.
    Disconnect,
}

/// Delivery state of a sent message, surfaced back to the frontend (§16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryState {
    /// Handed to the transport / queued at a relay.
    Queued,
    /// Confirmed delivered to the peer's queue.
    Delivered,
    /// Failed to deliver; the frontend may retry.
    Failed,
}

/// Daemon -> frontend. Asynchronous notifications and command results (§16).
/// Each event carries a monotonically increasing `seq` for replay/ack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    /// A new inbound message was decrypted in a conversation.
    MessageReceived {
        conversation: ConversationId,
        body: String,
    },
    /// Delivery status update for a previously sent message.
    DeliveryStatus {
        conversation: ConversationId,
        state: DeliveryState,
    },
    /// A new contact/conversation became available.
    ContactAdded { conversation: ConversationId },
    /// The result of [`Command::ListConversations`].
    Conversations { ids: Vec<ConversationId> },
    /// A command could not be carried out. `message` is human-readable and
    /// MUST NOT include key material or message content.
    Error { message: String },
}

/// Maximum encoded IPC message size. Bounds the reader's allocation against
/// a hostile length prefix. Generous for control-plane messages; bulk file
/// bytes ride the network path, not IPC.
pub const MAX_IPC_MESSAGE_LEN: usize = 1 << 20; // 1 MiB

/// Length-prefix framing for IPC messages: `u32` big-endian length followed
/// by `postcard` bytes. Mirrors the §15 network discipline so the same
/// "never size an allocation off an unchecked length" rule applies here.
#[derive(Debug)]
pub enum IpcCodecError {
    /// `postcard` failed to encode or decode the message body.
    Postcard(postcard::Error),
    /// Encoded body exceeds [`MAX_IPC_MESSAGE_LEN`].
    TooLarge { len: usize, max: usize },
    /// A length-prefixed buffer was shorter than its declared length.
    Truncated { declared: usize, got: usize },
}

impl core::fmt::Display for IpcCodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Postcard(e) => write!(f, "ipc postcard error: {e}"),
            Self::TooLarge { len, max } => {
                write!(f, "ipc message {len} bytes exceeds cap {max}")
            }
            Self::Truncated { declared, got } => {
                write!(f, "ipc frame declared {declared} bytes, got {got}")
            }
        }
    }
}

impl std::error::Error for IpcCodecError {}

impl From<postcard::Error> for IpcCodecError {
    fn from(e: postcard::Error) -> Self {
        Self::Postcard(e)
    }
}

/// Encode a serializable IPC message to a length-prefixed frame:
/// `len[4 BE] ‖ postcard(body)`.
///
/// # Errors
/// [`IpcCodecError::Postcard`] on encode failure, [`IpcCodecError::TooLarge`]
/// if the encoded body exceeds [`MAX_IPC_MESSAGE_LEN`].
pub fn encode_framed<T: Serialize>(msg: &T) -> Result<Vec<u8>, IpcCodecError> {
    let body = postcard::to_allocvec(msg)?;
    // One bound check covers both the cap and the u32 prefix width
    // (MAX_IPC_MESSAGE_LEN < u32::MAX, so the conversion cannot fail).
    let len = match u32::try_from(body.len()) {
        Ok(n) if (n as usize) <= MAX_IPC_MESSAGE_LEN => n,
        _ => {
            return Err(IpcCodecError::TooLarge {
                len: body.len(),
                max: MAX_IPC_MESSAGE_LEN,
            })
        }
    };
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Read the 4-byte length prefix and return the declared body length,
/// validated against [`MAX_IPC_MESSAGE_LEN`]. The caller then reads exactly
/// that many bytes (never allocating from an unchecked length) and passes
/// them to [`decode_body`].
///
/// # Errors
/// [`IpcCodecError::TooLarge`] if the prefix declares more than the cap.
pub fn decode_prefix(prefix: [u8; 4]) -> Result<usize, IpcCodecError> {
    let declared = u32::from_be_bytes(prefix) as usize;
    if declared > MAX_IPC_MESSAGE_LEN {
        return Err(IpcCodecError::TooLarge {
            len: declared,
            max: MAX_IPC_MESSAGE_LEN,
        });
    }
    Ok(declared)
}

/// Decode a message body of exactly `declared` bytes.
///
/// # Errors
/// [`IpcCodecError::Truncated`] if `body` is shorter than `declared`,
/// [`IpcCodecError::Postcard`] on decode failure.
pub fn decode_body<T: for<'de> Deserialize<'de>>(
    declared: usize,
    body: &[u8],
) -> Result<T, IpcCodecError> {
    if body.len() < declared {
        return Err(IpcCodecError::Truncated {
            declared,
            got: body.len(),
        });
    }
    Ok(postcard::from_bytes(&body[..declared])?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip_command(cmd: &Command) {
        let framed = encode_framed(cmd).unwrap();
        let prefix: [u8; 4] = framed[..4].try_into().unwrap();
        let declared = decode_prefix(prefix).unwrap();
        let back: Command = decode_body(declared, &framed[4..]).unwrap();
        assert_eq!(&back, cmd);
    }

    #[test]
    fn command_round_trips() {
        round_trip_command(&Command::ListConversations);
        round_trip_command(&Command::SendText {
            conversation: ConversationId(7),
            body: "hello".to_string(),
        });
        round_trip_command(&Command::AckEvents { seq: 42 });
        round_trip_command(&Command::Disconnect);
    }

    #[test]
    fn event_round_trips() {
        let ev = Event {
            seq: 9,
            kind: EventKind::MessageReceived {
                conversation: ConversationId(3),
                body: "received".to_string(),
            },
        };
        let framed = encode_framed(&ev).unwrap();
        let declared = decode_prefix(framed[..4].try_into().unwrap()).unwrap();
        let back: Event = decode_body(declared, &framed[4..]).unwrap();
        assert_eq!(back, ev);
    }

    #[test]
    fn prefix_over_cap_is_rejected() {
        let huge = u32::try_from(MAX_IPC_MESSAGE_LEN + 1).unwrap();
        assert!(matches!(
            decode_prefix(huge.to_be_bytes()),
            Err(IpcCodecError::TooLarge { .. })
        ));
    }

    #[test]
    fn truncated_body_is_rejected() {
        let framed = encode_framed(&Command::AckEvents { seq: 1 }).unwrap();
        let declared = decode_prefix(framed[..4].try_into().unwrap()).unwrap();
        // Hand decode_body a body one byte short.
        let short = &framed[4..framed.len() - 1];
        assert!(matches!(
            decode_body::<Command>(declared, short),
            Err(IpcCodecError::Truncated { .. })
        ));
    }
}
