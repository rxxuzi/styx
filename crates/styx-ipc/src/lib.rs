//! Shared types for the Styx daemon <-> frontend IPC protocol (SPEC §16).
//!
//! Transport is a local Unix domain socket (named pipe on Windows), owner-only;
//! the trust boundary is the OS user. Encoding is `postcard` with an explicit
//! length-prefix discipline matching the §15 network wire — no HTTP, no
//! JSON-RPC.
//!
//! The model is request/response: the frontend (`styx`) sends one [`Command`],
//! the daemon (`styxd`) replies with one [`Response`]. Streaming events (for
//! interactive `chat`) come later.
//!
//! These types are the *control plane*. They carry no key material — per §16
//! the frontend never touches keys; the daemon holds them and does all crypto.
//! So, unlike the §6 handshake types (which forbid `Deserialize` on key types),
//! these are ordinary serde types.
//!
//! Framing: a 4-byte big-endian length prefix followed by that many `postcard`
//! bytes, with a hard cap so a hostile or buggy peer cannot make the reader
//! allocate without bound.

use serde::{Deserialize, Serialize};

/// Frontend -> daemon request (§16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Command {
    /// `styx ps` — node status snapshot.
    Status,
    /// `styx init` — create the identity / local store if absent.
    Init,
    /// `styx id` — show the Styx ID and safety number.
    ShowId,
    /// `styx config` — all settings.
    ConfigList,
    /// `styx config get <key>`.
    ConfigGet { key: String },
    /// `styx config set <key> <value>`.
    ConfigSet { key: String, value: String },
    /// `styx config unset <key>`.
    ConfigUnset { key: String },
    /// `styx relay ls`.
    RelayList,
    /// `styx relay add <onion>`.
    RelayAdd { onion: String },
    /// `styx relay rm <onion>`.
    RelayRemove { onion: String },
    /// `styx invite` — mint a contact invite (returned as an opaque string to
    /// hand someone out of band).
    Invite,
    /// `styx add <invite>` — add a contact from their invite (TOFU).
    ContactAdd { invite: String },
    /// `styx ls` — list contacts.
    ContactList,
    /// `styx name <contact> <petname>` — set or change a local petname.
    ContactName { contact: String, petname: String },
    /// `styx verify <contact>` — show the contact's safety number (and yours)
    /// for an out-of-band comparison. Does not change state.
    ContactVerify { contact: String },
    /// `styx verify <contact> <number>` — confirm a contact by comparing the
    /// out-of-band safety number; marks the contact verified on an exact match.
    ContactConfirm {
        contact: String,
        safety_number: String,
    },
    /// `styx rm <contact>` — remove a contact.
    ContactRemove { contact: String },
    /// `styx msg <contact> <text>` — send one text message. Establishes the
    /// session (X3DH over the relay) on first use, then sends over the ratchet.
    Send { contact: String, text: String },
    /// `styx chat` polls this to drain newly-arrived messages. Returns the
    /// decrypted plaintexts buffered since the last poll, across all contacts.
    Poll,
    /// `styx send <contact> <file>` — send a file. `path` is read by the daemon
    /// (it shares the user's filesystem), chunked, and sent over the session.
    SendFile { contact: String, path: String },
    /// `styx files` — list received, fully-reassembled files.
    Files,
    /// `styx get <file-ref> [out]` — write a received file to `out` (an absolute
    /// path the daemon writes to).
    GetFile { file_ref: String, out: String },
    /// `styx persist` — enable encrypted-at-rest storage: seal the node's
    /// durable state to disk under `passphrase` (SPEC §14).
    Persist { passphrase: String },
    /// `styx unlock <passphrase>` — load and decrypt the on-disk store after a
    /// restart, re-deriving the identity. Required before other commands when a
    /// store exists.
    Unlock { passphrase: String },
    /// `styx duress` — set or clear the duress passphrase (an empty string
    /// clears it). Entering it at unlock wipes instead of unlocking.
    SetDuress { passphrase: String },
    /// `styx burn` — kill switch: irreversibly wipe all secrets and the store.
    Burn,
    /// `styx lock` — soft-lock: clear the in-RAM key.
    Lock,
    /// `styx stop` — orderly daemon shutdown.
    Stop,
}

/// Daemon -> frontend reply (§16). Exactly one per [`Command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    /// Generic success with no payload.
    Ok,
    /// Reply to [`Command::Status`].
    Status(NodeStatus),
    /// Reply to [`Command::ShowId`].
    Id(IdInfo),
    /// Reply to [`Command::ConfigList`]: sorted key/value pairs.
    ConfigEntries(Vec<(String, String)>),
    /// Reply to [`Command::ConfigGet`]: the value, if set.
    ConfigValue(Option<String>),
    /// Reply to [`Command::RelayList`].
    Relays(Vec<String>),
    /// Reply to [`Command::Invite`]: the minted invite, encoded as an opaque
    /// string for out-of-band sharing.
    Invite(String),
    /// Reply to [`Command::ContactList`] / [`Command::ContactAdd`] /
    /// [`Command::ContactConfirm`]: the relevant contacts (all, or the one just
    /// changed).
    Contacts(Vec<ContactInfo>),
    /// Reply to [`Command::ContactVerify`]: the safety numbers to compare.
    Verify(VerifyInfo),
    /// Reply to [`Command::Poll`]: messages decrypted since the last poll, in
    /// arrival order (possibly empty).
    Messages(Vec<Message>),
    /// Reply to [`Command::Files`]: received files available to fetch.
    Files(Vec<FileInfo>),
    /// The command failed; `message` is human-readable and carries no key
    /// material or message content.
    Error { message: String },
}

/// Node status snapshot for `styx ps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub initialized: bool,
    pub locked: bool,
    pub onion_address: Option<String>,
    pub relays: usize,
    pub contacts: usize,
    pub sessions: usize,
}

/// Identity info for `styx id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdInfo {
    pub styx_id: String,
    pub safety_number: String,
}

/// One contact, as shown by `styx ls` / `styx verify`. Carries no key material:
/// the `styx_id` and `safety_number` are public fingerprints derived from the
/// contact's identity (§4.2 / §11). `verified` is the TOFU state — `false`
/// until the user compares the safety number out of band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactInfo {
    pub styx_id: String,
    pub petname: Option<String>,
    pub verified: bool,
    pub safety_number: String,
}

/// The two safety numbers `styx verify <contact>` shows for an out-of-band
/// comparison: the contact's (as this node holds it) and your own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyInfo {
    pub contact: ContactInfo,
    pub your_safety_number: String,
}

/// One decrypted incoming message, as drained by [`Command::Poll`]. Identifies
/// the sender by the same public fingerprint shown in `styx ls` (no key
/// material). `text` is the message body decoded as UTF-8 (lossily); binary
/// payloads are a later concern (§13 file sharing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub from_styx_id: String,
    pub from_petname: Option<String>,
    pub text: String,
}

/// One received file, as listed by `styx files`. Carries no content — fetch the
/// bytes with `styx get <file_ref>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub file_ref: String,
    pub from_styx_id: String,
    pub from_petname: Option<String>,
    pub name: String,
    pub size: u64,
}

/// Maximum encoded IPC message size. Bounds the reader's allocation against a
/// hostile length prefix. Generous for control-plane messages.
pub const MAX_IPC_MESSAGE_LEN: usize = 1 << 20; // 1 MiB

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
            Self::TooLarge { len, max } => write!(f, "ipc message {len} bytes exceeds cap {max}"),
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
/// that many bytes (never allocating from an unchecked length) and passes them
/// to [`decode_body`].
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
        let declared = decode_prefix(framed[..4].try_into().unwrap()).unwrap();
        let back: Command = decode_body(declared, &framed[4..]).unwrap();
        assert_eq!(&back, cmd);
    }

    fn round_trip_response(resp: &Response) {
        let framed = encode_framed(resp).unwrap();
        let declared = decode_prefix(framed[..4].try_into().unwrap()).unwrap();
        let back: Response = decode_body(declared, &framed[4..]).unwrap();
        assert_eq!(&back, resp);
    }

    #[test]
    fn commands_round_trip() {
        round_trip_command(&Command::Status);
        round_trip_command(&Command::Init);
        round_trip_command(&Command::ShowId);
        round_trip_command(&Command::ConfigList);
        round_trip_command(&Command::ConfigGet { key: "k".into() });
        round_trip_command(&Command::ConfigSet {
            key: "k".into(),
            value: "v".into(),
        });
        round_trip_command(&Command::ConfigUnset { key: "k".into() });
        round_trip_command(&Command::RelayList);
        round_trip_command(&Command::RelayAdd {
            onion: "x.onion".into(),
        });
        round_trip_command(&Command::RelayRemove {
            onion: "x.onion".into(),
        });
        round_trip_command(&Command::Invite);
        round_trip_command(&Command::ContactAdd {
            invite: "BASE64INVITE".into(),
        });
        round_trip_command(&Command::ContactList);
        round_trip_command(&Command::ContactName {
            contact: "alice".into(),
            petname: "Alice".into(),
        });
        round_trip_command(&Command::ContactVerify {
            contact: "alice".into(),
        });
        round_trip_command(&Command::ContactConfirm {
            contact: "alice".into(),
            safety_number: "12345 67890".into(),
        });
        round_trip_command(&Command::ContactRemove {
            contact: "alice".into(),
        });
        round_trip_command(&Command::Send {
            contact: "alice".into(),
            text: "hello".into(),
        });
        round_trip_command(&Command::Poll);
        round_trip_command(&Command::SendFile {
            contact: "alice".into(),
            path: "/tmp/x".into(),
        });
        round_trip_command(&Command::Files);
        round_trip_command(&Command::GetFile {
            file_ref: "ab12".into(),
            out: "/tmp/out".into(),
        });
        round_trip_command(&Command::Persist {
            passphrase: "pw".into(),
        });
        round_trip_command(&Command::Unlock {
            passphrase: "pw".into(),
        });
        round_trip_command(&Command::SetDuress {
            passphrase: "panic".into(),
        });
        round_trip_command(&Command::Burn);
        round_trip_command(&Command::Lock);
        round_trip_command(&Command::Stop);
    }

    #[test]
    fn responses_round_trip() {
        round_trip_response(&Response::Ok);
        round_trip_response(&Response::Status(NodeStatus {
            initialized: true,
            locked: false,
            onion_address: Some("abc.onion".into()),
            relays: 2,
            contacts: 0,
            sessions: 1,
        }));
        round_trip_response(&Response::Id(IdInfo {
            styx_id: "STYX-ID".into(),
            safety_number: "12345".into(),
        }));
        round_trip_response(&Response::ConfigEntries(vec![("a".into(), "b".into())]));
        round_trip_response(&Response::ConfigValue(Some("v".into())));
        round_trip_response(&Response::ConfigValue(None));
        round_trip_response(&Response::Relays(vec!["x.onion".into()]));
        round_trip_response(&Response::Invite("BASE64INVITE".into()));
        let contact = ContactInfo {
            styx_id: "STYX-AABB".into(),
            petname: Some("Alice".into()),
            verified: false,
            safety_number: "12345 67890".into(),
        };
        round_trip_response(&Response::Contacts(vec![contact.clone()]));
        round_trip_response(&Response::Verify(VerifyInfo {
            contact,
            your_safety_number: "09876 54321".into(),
        }));
        round_trip_response(&Response::Messages(vec![Message {
            from_styx_id: "STYX-AABB".into(),
            from_petname: Some("Alice".into()),
            text: "hi there".into(),
        }]));
        round_trip_response(&Response::Files(vec![FileInfo {
            file_ref: "ab12".into(),
            from_styx_id: "STYX-AABB".into(),
            from_petname: None,
            name: "doc.txt".into(),
            size: 4096,
        }]));
        round_trip_response(&Response::Error {
            message: "nope".into(),
        });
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
        let framed = encode_framed(&Command::Stop).unwrap();
        let declared = decode_prefix(framed[..4].try_into().unwrap()).unwrap();
        let short = &framed[4..framed.len().saturating_sub(1).max(4)];
        // Stop encodes to a tiny body; force a truncation by declaring more.
        assert!(decode_body::<Command>(declared + 1, short).is_err());
    }
}
