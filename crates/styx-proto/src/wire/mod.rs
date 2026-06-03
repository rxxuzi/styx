//! Wire format per SPEC §15.
//!
//! Framing is explicit length-prefix; payloads are `postcard`-encoded by callers.
//!
//! # Fixed-frame-size invariant (SPEC §15.1.1)
//!
//! Every Styx frame on the wire is exactly `FRAME_SIZE` bytes — a single size,
//! not buckets. This is the rule that lets cover traffic (§12) actually hide
//! real messages; varying sizes would let an observer pick real frames out of
//! the cover stream by length alone.
//!
//! Concretely:
//!
//! - The daemon always emits full `FRAME_SIZE` frames. The cleartext `len`
//!   field is therefore always equal to `FRAME_PAYLOAD_SIZE`. A constant
//!   cleartext value leaks nothing.
//! - True content length lives INSIDE the encrypted payload (padding marker),
//!   never in the cleartext header (§12.2).
//! - The stream reader (slice 6) reads exactly `FRAME_SIZE` bytes per frame
//!   and never sizes an allocation from the untrusted `len` field. Cf. Tor's
//!   fixed 514-byte cells.
//! - A decoded frame whose `len != FRAME_PAYLOAD_SIZE` is a protocol error:
//!   fail closed. `Frame::decode` is the byte-level parser and does not
//!   enforce that on its own (so tests can build malformed frames); the
//!   stream-reader layer (slice 6) is where that check lives. The helper
//!   `Frame::has_canonical_payload_size` is provided for callers that want
//!   to assert the invariant explicitly.

use serde::{Deserialize, Serialize};

pub mod codec;

pub use codec::{
    WireError, IDENTITY_PUBLIC_WIRE_LEN, INITIATOR_MESSAGE_WIRE_LEN, PREKEY_BUNDLE_WIRE_LEN,
};

/// Frame magic bytes: ASCII "SX" (0x53, 0x58).
pub const MAGIC: [u8; 2] = [0x53, 0x58];

/// Fixed frame header length on the wire: magic(2) + version(1) + kind(1) + len(4).
pub const HEADER_LEN: usize = 8;

/// Total bytes every frame occupies on the wire (SPEC §15.1.1). Cover packets,
/// real frames, and file chunks are all exactly this size.
pub const FRAME_SIZE: usize = 4096;

/// Bytes of payload per frame (SPEC §15.1.1). Equals `FRAME_SIZE - HEADER_LEN`.
/// The cleartext `len` field of every emitted frame MUST equal this value.
pub const FRAME_PAYLOAD_SIZE: usize = FRAME_SIZE - HEADER_LEN;

/// Upper bound on a single frame's total size (SPEC §15.1.1). Equal to
/// `FRAME_SIZE` because frames are fixed-size; included as a distinct name so
/// stream-reader code at the transport layer can express the cap intent
/// explicitly. A larger value here would be a new protocol version.
pub const MAX_FRAME_SIZE: usize = FRAME_SIZE;

// Compile-time invariants for §15.1.1.
const _: () = assert!(HEADER_LEN + FRAME_PAYLOAD_SIZE == FRAME_SIZE);
const _: () = assert!(MAX_FRAME_SIZE == FRAME_SIZE);
const _: () = assert!(FRAME_PAYLOAD_SIZE == 4088);

/// Current Styx protocol + suite version (SPEC §15.2). Pinned to `0` for spec v0.1.
///
/// A new suite is a new number; there is no range and no "minimum supported version"
/// fallback. `decode` does NOT reject on this byte — the session/handshake layer
/// MUST fail closed if the parsed version is not `PROTOCOL_VERSION`.
pub const PROTOCOL_VERSION: u8 = 0;

/// Frame kinds per SPEC §15.1 (`handshake | ratchet | mls | file | cover | control`).
///
/// Discriminants are part of the wire format; do not renumber.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameKind {
    Handshake = 0,
    Ratchet = 1,
    Mls = 2,
    File = 3,
    Cover = 4,
    Control = 5,
}

impl FrameKind {
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Handshake,
            1 => Self::Ratchet,
            2 => Self::Mls,
            3 => Self::File,
            4 => Self::Cover,
            5 => Self::Control,
            _ => return None,
        })
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Wire frame per SPEC §15.1.
///
/// On-wire layout: `magic[2] | version[1] | kind[1] | len[4 BE] | payload[len]`.
/// Payload bytes are opaque here; higher layers postcard-encode their own types
/// and pass the resulting bytes through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    version: u8,
    kind: FrameKind,
    payload: Vec<u8>,
}

impl Frame {
    #[must_use]
    pub fn new(version: u8, kind: FrameKind, payload: Vec<u8>) -> Self {
        Self {
            version,
            kind,
            payload,
        }
    }

    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    #[must_use]
    pub const fn kind(&self) -> FrameKind {
        self.kind
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }

    /// Returns true if the payload length matches the §15.1.1 fixed-frame
    /// invariant. The stream reader (slice 6) fails closed when this is false.
    #[must_use]
    pub fn has_canonical_payload_size(&self) -> bool {
        self.payload.len() == FRAME_PAYLOAD_SIZE
    }

    /// Encode to the §15.1 wire layout.
    ///
    /// # Errors
    /// Returns `FrameError::PayloadTooLarge` if the payload exceeds `u32::MAX` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let len = u32::try_from(self.payload.len()).map_err(|_| FrameError::PayloadTooLarge)?;
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push(self.version);
        out.push(self.kind.as_u8());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode a single frame from the start of `bytes`. The slice must contain
    /// exactly one frame's worth of bytes — no trailing data.
    ///
    /// For streaming use, the caller is expected to length-prefix-parse first
    /// (read the 8-byte header, then `len` bytes) and hand the exact slice in.
    /// A stream reader MUST cap the declared `len` against an upper bound
    /// before reading from the network; that bound is tracked at the module
    /// level (see the note on `MAX_FRAME_SIZE`) and is not pinned yet.
    /// This function on its own is allocation-safe even without that cap.
    ///
    /// # Allocation safety
    /// The declared `len` from the header is NOT used to size any allocation.
    /// The only heap allocation is `payload.to_vec()`, which copies exactly
    /// `payload.len()` bytes — i.e. bounded by `bytes.len() - HEADER_LEN`.
    /// The length-mismatch check runs before that copy, so a header that
    /// declares a huge `len` against a small input returns `LengthMismatch`
    /// immediately without touching the allocator.
    ///
    /// # Errors
    /// - `TooShort` if `bytes` is shorter than the 8-byte header.
    /// - `BadMagic` if the magic bytes do not match.
    /// - `UnknownKind` if the kind byte is not a defined variant.
    /// - `LengthMismatch` if the declared `len` does not equal the remaining bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() < HEADER_LEN {
            return Err(FrameError::TooShort);
        }
        if bytes[0..2] != MAGIC {
            return Err(FrameError::BadMagic);
        }
        let version = bytes[2];
        let kind = FrameKind::from_u8(bytes[3]).ok_or(FrameError::UnknownKind(bytes[3]))?;
        let len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let payload = &bytes[HEADER_LEN..];
        // Validate length BEFORE touching the heap. `to_vec` below allocates
        // `payload.len()` bytes, not `declared` — but we still refuse declared
        // values that disagree with what we actually have.
        let declared = usize::try_from(len).map_err(|_| FrameError::LengthMismatch {
            declared: len,
            actual: payload.len(),
        })?;
        if payload.len() != declared {
            return Err(FrameError::LengthMismatch {
                declared: len,
                actual: payload.len(),
            });
        }
        Ok(Self {
            version,
            kind,
            payload: payload.to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    TooShort,
    BadMagic,
    UnknownKind(u8),
    LengthMismatch { declared: u32, actual: usize },
    PayloadTooLarge,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("frame shorter than 8-byte header"),
            Self::BadMagic => f.write_str("bad magic, expected 0x53 0x58 (\"SX\")"),
            Self::UnknownKind(b) => write!(f, "unknown frame kind byte: {b}"),
            Self::LengthMismatch { declared, actual } => write!(
                f,
                "length mismatch: header declared {declared}, payload was {actual}",
            ),
            Self::PayloadTooLarge => f.write_str("payload length exceeds u32::MAX"),
        }
    }
}

impl std::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[test]
    fn frame_round_trip_empty_payload() {
        let f = Frame::new(PROTOCOL_VERSION, FrameKind::Cover, Vec::new());
        let bytes = f.encode().unwrap();
        assert_eq!(bytes.len(), HEADER_LEN);
        let decoded = Frame::decode(&bytes).unwrap();
        assert_eq!(f, decoded);
        assert_eq!(decoded.version(), PROTOCOL_VERSION);
    }

    #[test]
    fn frame_round_trip_all_kinds() {
        for kind in [
            FrameKind::Handshake,
            FrameKind::Ratchet,
            FrameKind::Mls,
            FrameKind::File,
            FrameKind::Cover,
            FrameKind::Control,
        ] {
            let payload = vec![0xAA, 0xBB, 0xCC, kind.as_u8()];
            let f = Frame::new(PROTOCOL_VERSION, kind, payload);
            let bytes = f.encode().unwrap();
            let decoded = Frame::decode(&bytes).unwrap();
            assert_eq!(f, decoded);
        }
    }

    #[test]
    fn decode_surfaces_unknown_version_without_rejecting() {
        // SPEC §15.2: decode does NOT reject on the version byte; the session
        // layer is responsible for failing closed on unknown versions.
        let f = Frame::new(0xEE, FrameKind::Control, vec![1, 2, 3]);
        let bytes = f.encode().unwrap();
        let decoded = Frame::decode(&bytes).unwrap();
        assert_eq!(decoded.version(), 0xEE);
        assert_ne!(decoded.version(), PROTOCOL_VERSION);
    }

    #[test]
    fn frame_header_layout_matches_spec() {
        let f = Frame::new(7, FrameKind::Mls, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let bytes = f.encode().unwrap();
        assert_eq!(&bytes[0..2], &MAGIC);
        assert_eq!(bytes[2], 7);
        assert_eq!(bytes[3], FrameKind::Mls.as_u8());
        assert_eq!(&bytes[4..8], &4u32.to_be_bytes());
        assert_eq!(&bytes[8..], &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn decode_rejects_too_short() {
        assert_eq!(Frame::decode(&[]), Err(FrameError::TooShort));
        assert_eq!(
            Frame::decode(&[0x53, 0x58, 1, 0, 0, 0, 0]),
            Err(FrameError::TooShort)
        );
    }

    #[test]
    fn decode_rejects_bad_magic() {
        let bytes = [0x00, 0x00, 1, 0, 0, 0, 0, 0];
        assert_eq!(Frame::decode(&bytes), Err(FrameError::BadMagic));
    }

    #[test]
    fn decode_rejects_unknown_kind() {
        let bytes = [0x53, 0x58, 1, 0xFF, 0, 0, 0, 0];
        assert_eq!(Frame::decode(&bytes), Err(FrameError::UnknownKind(0xFF)));
    }

    #[test]
    fn decode_rejects_length_mismatch() {
        // declares 4 bytes, supplies 2
        let bytes = [0x53, 0x58, 1, 0, 0, 0, 0, 4, 0xAA, 0xBB];
        assert_eq!(
            Frame::decode(&bytes),
            Err(FrameError::LengthMismatch {
                declared: 4,
                actual: 2,
            }),
        );
    }

    // A header that declares u32::MAX payload bytes against a tiny input
    // buffer. If decode were sizing an allocation off the header field, this
    // would attempt to reserve 4 GiB and either OOM or panic. The contract
    // says it must fail-fast with LengthMismatch and not touch the heap.
    #[test]
    fn decode_huge_declared_len_does_not_allocate() {
        let mut bytes = vec![0x53, 0x58, PROTOCOL_VERSION, FrameKind::File.as_u8()];
        bytes.extend_from_slice(&u32::MAX.to_be_bytes());
        bytes.extend_from_slice(&[0xAA, 0xBB]); // 2 bytes of "payload"
        assert_eq!(
            Frame::decode(&bytes),
            Err(FrameError::LengthMismatch {
                declared: u32::MAX,
                actual: 2,
            }),
        );
    }

    // Same hostile shape, but the buffer is *just* the header — declared is
    // huge, actual is 0. Still must fail-fast without allocating.
    #[test]
    fn decode_huge_declared_len_with_empty_payload_does_not_allocate() {
        let mut bytes = vec![0x53, 0x58, PROTOCOL_VERSION, FrameKind::File.as_u8()];
        bytes.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            Frame::decode(&bytes),
            Err(FrameError::LengthMismatch {
                declared: u32::MAX,
                actual: 0,
            }),
        );
    }

    #[test]
    fn fixed_frame_size_constants_match_spec() {
        // §15.1.1: every wire frame is exactly 4096 bytes; 8-byte header
        // leaves 4088 for payload; MAX_FRAME_SIZE equals FRAME_SIZE.
        assert_eq!(FRAME_SIZE, 4096);
        assert_eq!(HEADER_LEN, 8);
        assert_eq!(FRAME_PAYLOAD_SIZE, 4088);
        assert_eq!(MAX_FRAME_SIZE, FRAME_SIZE);
        assert_eq!(HEADER_LEN + FRAME_PAYLOAD_SIZE, FRAME_SIZE);
    }

    #[test]
    fn canonical_payload_encodes_to_frame_size() {
        // A canonical frame (full payload) is exactly FRAME_SIZE bytes on the wire,
        // including the cleartext `len` field reading FRAME_PAYLOAD_SIZE.
        let payload = vec![0u8; FRAME_PAYLOAD_SIZE];
        let f = Frame::new(PROTOCOL_VERSION, FrameKind::Cover, payload);
        assert!(f.has_canonical_payload_size());
        let bytes = f.encode().unwrap();
        assert_eq!(bytes.len(), FRAME_SIZE);
        let declared_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        assert_eq!(declared_len as usize, FRAME_PAYLOAD_SIZE);

        let decoded = Frame::decode(&bytes).unwrap();
        assert!(decoded.has_canonical_payload_size());
    }

    #[test]
    fn has_canonical_payload_size_false_for_short_payload() {
        // Frame::decode is lax — it accepts any well-formed length-prefixed
        // frame. The fixed-size invariant is enforced one layer up. This test
        // documents that the helper correctly flags non-canonical frames so
        // the stream-reader code can fail closed on them (§15.1.1).
        let f = Frame::new(PROTOCOL_VERSION, FrameKind::Control, vec![1, 2, 3]);
        assert!(!f.has_canonical_payload_size());
    }

    #[test]
    fn frame_kind_postcard_round_trip() {
        for kind in [
            FrameKind::Handshake,
            FrameKind::Ratchet,
            FrameKind::Mls,
            FrameKind::File,
            FrameKind::Cover,
            FrameKind::Control,
        ] {
            let bytes = postcard::to_allocvec(&kind).unwrap();
            let decoded: FrameKind = postcard::from_bytes(&bytes).unwrap();
            assert_eq!(kind, decoded);
        }
    }

    // A representative inner payload type to exercise the
    // "postcard-encoded payload inside a Frame" path end-to-end.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DemoPayload {
        counter: u32,
        note: String,
        chunk: Vec<u8>,
    }

    #[test]
    fn postcard_payload_through_frame() {
        let inner = DemoPayload {
            counter: 42,
            note: "styx".to_string(),
            chunk: vec![1, 2, 3, 4, 5],
        };
        let payload = postcard::to_allocvec(&inner).unwrap();
        let frame = Frame::new(PROTOCOL_VERSION, FrameKind::Control, payload);

        let wire = frame.encode().unwrap();
        let decoded_frame = Frame::decode(&wire).unwrap();
        assert_eq!(frame, decoded_frame);

        let decoded_inner: DemoPayload = postcard::from_bytes(decoded_frame.payload()).unwrap();
        assert_eq!(inner, decoded_inner);
    }
}
