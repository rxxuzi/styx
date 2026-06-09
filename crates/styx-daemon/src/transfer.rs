//! File transfer over the end-to-end channel (SPEC §13).
//!
//! A file is split into fixed-size chunks and sent as a sequence of ordinary
//! ratchet frames — so on the wire a transfer is indistinguishable from a long
//! chat (same fixed-size frames, same `ratchet` kind). The "this is a file"
//! structure lives *inside* the encrypted payload, never in the cleartext frame
//! header, so a relay or observer cannot tell file traffic from chat.
//!
//! This module is pure: it defines the in-payload envelope (a 1-byte tag), the
//! chunking, and the reassembly + integrity check. No I/O, no networking.
//!
//! Integrity: the file's metadata frame carries the BLAKE3 hash of the whole
//! file, and the metadata frame is itself authenticated by the ratchet AEAD that
//! carries it. The recipient concatenates the chunks and verifies length + hash
//! before treating the file as complete, so a dropped, duplicated, reordered, or
//! tampered chunk is caught. (A Merkle tree for incremental verification of very
//! large files is later hardening.)

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use styx_proto::MAX_PLAINTEXT_LEN;

const TAG_TEXT: u8 = 0x00;
const TAG_FILE_META: u8 = 0x01;
const TAG_FILE_CHUNK: u8 = 0x02;

/// Length of a per-transfer file identifier.
pub const FILE_ID_LEN: usize = 16;

/// In-payload chunk header: tag(1) + file id(16) + index(4).
const CHUNK_HEADER_LEN: usize = 1 + FILE_ID_LEN + 4;

/// Max file-data bytes carried by one chunk (one ratchet frame). The encoded
/// chunk (header + data) is then exactly one ratchet plaintext at most.
pub const CHUNK_DATA_LEN: usize = MAX_PLAINTEXT_LEN - CHUNK_HEADER_LEN;

const _: () = assert!(CHUNK_HEADER_LEN + CHUNK_DATA_LEN == MAX_PLAINTEXT_LEN);

/// A file's metadata, sent in the first frame of a transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub file_id: [u8; FILE_ID_LEN],
    pub name: String,
    pub size: u64,
    pub chunks: u32,
    /// BLAKE3 of the whole file.
    pub hash: [u8; 32],
}

/// A decoded application message carried inside one ratchet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppMessage {
    Text(Vec<u8>),
    FileMeta(FileMeta),
    FileChunk {
        file_id: [u8; FILE_ID_LEN],
        index: u32,
        data: Vec<u8>,
    },
}

/// Envelope a chat message: `TAG_TEXT ‖ utf8`.
#[must_use]
pub fn encode_text(text: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + text.len());
    v.push(TAG_TEXT);
    v.extend_from_slice(text);
    v
}

/// Envelope a file's metadata frame.
///
/// # Panics
/// If the metadata fails to serialize (only on allocation failure for a
/// fixed-shape struct).
#[must_use]
pub fn encode_meta(meta: &FileMeta) -> Vec<u8> {
    let body = postcard::to_stdvec(meta).expect("FileMeta serializes");
    let mut v = Vec::with_capacity(1 + body.len());
    v.push(TAG_FILE_META);
    v.extend_from_slice(&body);
    v
}

/// Envelope one file chunk.
#[must_use]
pub fn encode_chunk(file_id: &[u8; FILE_ID_LEN], index: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(CHUNK_HEADER_LEN + data.len());
    v.push(TAG_FILE_CHUNK);
    v.extend_from_slice(file_id);
    v.extend_from_slice(&index.to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// Decode one ratchet-frame payload back into an [`AppMessage`]. Returns `None`
/// on an unknown tag or a malformed body (the caller skips it).
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<AppMessage> {
    let (tag, rest) = bytes.split_first()?;
    match *tag {
        TAG_TEXT => Some(AppMessage::Text(rest.to_vec())),
        TAG_FILE_META => postcard::from_bytes(rest).ok().map(AppMessage::FileMeta),
        TAG_FILE_CHUNK => {
            if rest.len() < FILE_ID_LEN + 4 {
                return None;
            }
            let mut file_id = [0u8; FILE_ID_LEN];
            file_id.copy_from_slice(&rest[..FILE_ID_LEN]);
            let index = u32::from_be_bytes(rest[FILE_ID_LEN..FILE_ID_LEN + 4].try_into().ok()?);
            Some(AppMessage::FileChunk {
                file_id,
                index,
                data: rest[FILE_ID_LEN + 4..].to_vec(),
            })
        }
        _ => None,
    }
}

/// Split `data` into a metadata frame + the encoded chunk frames, ready to send
/// one per ratchet frame. An empty file produces zero chunks.
///
/// # Panics
/// If the file needs more than `u32::MAX` chunks — far beyond the caller's size
/// cap, so unreachable in practice.
#[must_use]
pub fn prepare_file(
    file_id: [u8; FILE_ID_LEN],
    name: String,
    data: &[u8],
) -> (FileMeta, Vec<Vec<u8>>) {
    let hash = *blake3::hash(data).as_bytes();
    let frames: Vec<Vec<u8>> = data
        .chunks(CHUNK_DATA_LEN)
        .enumerate()
        .map(|(i, chunk)| {
            let index = u32::try_from(i).expect("chunk count within u32 (size is capped)");
            encode_chunk(&file_id, index, chunk)
        })
        .collect();
    let chunks = u32::try_from(frames.len()).expect("chunk count within u32 (size is capped)");
    let meta = FileMeta {
        file_id,
        name,
        size: data.len() as u64,
        chunks,
        hash,
    };
    (meta, frames)
}

/// Reassembles a file from its chunks and verifies integrity on completion.
pub struct Assembly {
    meta: FileMeta,
    parts: Vec<Option<Vec<u8>>>,
    have: u32,
}

impl Assembly {
    /// Start an assembly for `meta`. The caller must bound `meta.chunks` first
    /// (see the node's `MAX_CHUNKS` guard) so a hostile count cannot allocate.
    #[must_use]
    pub fn new(meta: FileMeta) -> Self {
        let n = meta.chunks as usize;
        Self {
            meta,
            parts: vec![None; n],
            have: 0,
        }
    }

    /// Store a chunk. Out-of-range indices and duplicates are ignored.
    pub fn add(&mut self, index: u32, data: Vec<u8>) {
        let i = index as usize;
        if i < self.parts.len() && self.parts[i].is_none() {
            self.parts[i] = Some(data);
            self.have += 1;
        }
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.have == self.meta.chunks
    }

    #[must_use]
    pub fn meta(&self) -> &FileMeta {
        &self.meta
    }

    /// Concatenate the chunks and verify length + BLAKE3 hash. `None` if
    /// incomplete or if integrity fails (tampered / wrong size).
    #[must_use]
    pub fn finish(&self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        let mut out = Vec::with_capacity(usize::try_from(self.meta.size).unwrap_or(0));
        for part in &self.parts {
            out.extend_from_slice(part.as_ref()?);
        }
        if out.len() as u64 != self.meta.size {
            return None;
        }
        if *blake3::hash(&out).as_bytes() != self.meta.hash {
            return None;
        }
        Some(out)
    }
}

/// Lowercase hex of a file id, used as the user-facing file reference.
#[must_use]
pub fn file_ref(file_id: &[u8; FILE_ID_LEN]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(FILE_ID_LEN * 2);
    for b in file_id {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// In-progress receive assemblies, keyed by (peer fingerprint, file id).
pub type Assemblies = HashMap<(Vec<u8>, [u8; FILE_ID_LEN]), Assembly>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip() {
        let m = decode(&encode_text(b"hello")).unwrap();
        assert_eq!(m, AppMessage::Text(b"hello".to_vec()));
    }

    #[test]
    fn meta_round_trip() {
        let meta = FileMeta {
            file_id: [7u8; FILE_ID_LEN],
            name: "doc.txt".into(),
            size: 1234,
            chunks: 2,
            hash: [9u8; 32],
        };
        let AppMessage::FileMeta(back) = decode(&encode_meta(&meta)).unwrap() else {
            panic!("not meta")
        };
        assert_eq!(back, meta);
    }

    #[test]
    fn chunk_round_trip() {
        let enc = encode_chunk(&[1u8; FILE_ID_LEN], 5, b"abc");
        let AppMessage::FileChunk {
            file_id,
            index,
            data,
        } = decode(&enc).unwrap()
        else {
            panic!("not chunk")
        };
        assert_eq!(file_id, [1u8; FILE_ID_LEN]);
        assert_eq!(index, 5);
        assert_eq!(data, b"abc");
    }

    #[test]
    fn unknown_tag_and_short_chunk_decode_to_none() {
        assert!(decode(&[0xFF, 1, 2, 3]).is_none());
        assert!(decode(&[]).is_none());
        assert!(decode(&[TAG_FILE_CHUNK, 0, 0]).is_none()); // too short for header
    }

    #[test]
    fn prepare_then_reassemble_multichunk() {
        // > 2 chunks worth of data.
        let data: Vec<u8> = (0..CHUNK_DATA_LEN * 2 + 100)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let (meta, frames) = prepare_file([3u8; FILE_ID_LEN], "big.bin".into(), &data);
        assert_eq!(meta.chunks, 3);
        assert_eq!(frames.len(), 3);

        let mut asm = Assembly::new(meta);
        // Add out of order; duplicates ignored.
        for enc in frames.iter().rev() {
            let AppMessage::FileChunk { index, data, .. } = decode(enc).unwrap() else {
                panic!()
            };
            asm.add(index, data);
        }
        let dup = decode(&frames[0]).unwrap();
        if let AppMessage::FileChunk { index, data, .. } = dup {
            asm.add(index, data);
        }
        assert!(asm.is_complete());
        assert_eq!(asm.finish().unwrap(), data);
    }

    #[test]
    fn empty_file_completes_immediately() {
        let (meta, frames) = prepare_file([0u8; FILE_ID_LEN], "empty".into(), b"");
        assert_eq!(meta.chunks, 0);
        assert!(frames.is_empty());
        let asm = Assembly::new(meta);
        assert!(asm.is_complete());
        assert_eq!(asm.finish().unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn tampered_chunk_fails_integrity() {
        let data = b"the quick brown fox".to_vec();
        let (meta, frames) = prepare_file([5u8; FILE_ID_LEN], "f".into(), &data);
        let mut asm = Assembly::new(meta);
        let AppMessage::FileChunk {
            index, mut data, ..
        } = decode(&frames[0]).unwrap()
        else {
            panic!()
        };
        data[0] ^= 0x01; // flip a byte
        asm.add(index, data);
        assert!(asm.is_complete());
        assert!(asm.finish().is_none(), "hash mismatch must fail closed");
    }

    #[test]
    fn wrong_size_fails_integrity() {
        // A meta claiming a size that the (correct-hash-less) chunks won't match.
        let (mut meta, frames) = prepare_file([6u8; FILE_ID_LEN], "f".into(), b"abcdef");
        meta.size = 999;
        let mut asm = Assembly::new(meta);
        let AppMessage::FileChunk { index, data, .. } = decode(&frames[0]).unwrap() else {
            panic!()
        };
        asm.add(index, data);
        assert!(asm.finish().is_none());
    }
}
