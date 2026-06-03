//! Frame I/O over a byte stream (SPEC §15.1).
//!
//! Reads and writes whole §15 [`Frame`]s on any [`ByteStream`]. The reader
//! is allocation-safe: it parses the 8-byte header, caps the declared
//! payload length at `FRAME_PAYLOAD_SIZE` *before* allocating, then reads
//! exactly that many bytes. A hostile length prefix can never make it
//! reserve more than one frame's worth of memory (cf. Tor's fixed cells,
//! §15.1.1).
//!
//! This is the length-prefix-with-cap form. The onion transport will later
//! switch to fixed-`FRAME_SIZE` reads plus cover traffic (§12) for
//! on-the-wire indistinguishability; that is a transport-layer concern and
//! does not change the frame bytes themselves.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use styx_proto::{Frame, FrameError, FRAME_PAYLOAD_SIZE, HEADER_LEN, MAGIC};

use crate::transport::ByteStream;

#[derive(Debug)]
pub enum FramedError {
    /// Underlying stream I/O error (includes clean EOF as `UnexpectedEof`).
    Io(std::io::Error),
    /// The frame failed to encode (payload too large for the `u32` length).
    Encode(FrameError),
    /// The received bytes did not parse as a frame.
    Decode(FrameError),
    /// Leading bytes were not the `SX` magic; the stream is desynchronized.
    BadMagic,
    /// The declared payload length exceeds one frame's capacity. Refused
    /// before allocating.
    Oversize { len: usize },
}

impl core::fmt::Display for FramedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "frame stream io error: {e}"),
            Self::Encode(e) => write!(f, "frame encode error: {e}"),
            Self::Decode(e) => write!(f, "frame decode error: {e}"),
            Self::BadMagic => f.write_str("bad frame magic; stream desynchronized"),
            Self::Oversize { len } => write!(
                f,
                "declared payload {len} exceeds FRAME_PAYLOAD_SIZE={FRAME_PAYLOAD_SIZE}"
            ),
        }
    }
}

impl std::error::Error for FramedError {}

impl From<std::io::Error> for FramedError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// A byte stream wrapped with §15 frame read/write. Generic over any
/// [`ByteStream`], so the same code drives both TCP (now) and onion (later).
#[derive(Debug)]
pub struct FramedStream<S> {
    inner: S,
}

impl<S: ByteStream> FramedStream<S> {
    #[must_use]
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    /// Recover the underlying stream.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Encode `frame` and write it, flushing the stream.
    ///
    /// # Errors
    /// [`FramedError::Encode`] if the frame will not encode,
    /// [`FramedError::Io`] on a write/flush failure.
    pub async fn write_frame(&mut self, frame: &Frame) -> Result<(), FramedError> {
        let bytes = frame.encode().map_err(FramedError::Encode)?;
        self.inner.write_all(&bytes).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Read exactly one frame.
    ///
    /// # Errors
    /// [`FramedError::Io`] on read failure or EOF mid-frame,
    /// [`FramedError::BadMagic`] on a desynchronized stream,
    /// [`FramedError::Oversize`] if the header declares more than one
    /// frame's payload, [`FramedError::Decode`] if the bytes do not parse.
    pub async fn read_frame(&mut self) -> Result<Frame, FramedError> {
        let mut header = [0u8; HEADER_LEN];
        self.inner.read_exact(&mut header).await?;
        if header[0..2] != MAGIC {
            return Err(FramedError::BadMagic);
        }
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if len > FRAME_PAYLOAD_SIZE {
            return Err(FramedError::Oversize { len });
        }
        // Allocate exactly header + len (len already capped above).
        let mut full = vec![0u8; HEADER_LEN + len];
        full[..HEADER_LEN].copy_from_slice(&header);
        self.inner.read_exact(&mut full[HEADER_LEN..]).await?;
        Frame::decode(&full).map_err(FramedError::Decode)
    }
}
