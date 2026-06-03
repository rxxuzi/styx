//! Transport abstraction (SPEC §9.3).
//!
//! Styx runs a raw binary frame protocol directly over a bidirectional,
//! ordered, reliable byte stream. On the real network that stream is a Tor
//! v3 onion-service connection (Arti); for bring-up and tests it is a
//! localhost TCP connection. Both look identical to the layers above —
//! `AsyncRead + AsyncWrite` — so the frame codec and session logic are
//! written once, generic over [`ByteStream`], and the Tor swap is a new
//! [`Transport`] / [`Listener`] impl with no churn upstream.
//!
//! The onion channel already provides an authenticated, encrypted,
//! location-hidden path; the far end is authenticated by its onion-service
//! key, not a CA. End-to-end content encryption (§7) is layered on top
//! regardless — the transport is transport, not the E2E boundary.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};

/// A bidirectional, ordered, reliable byte stream — what both a Tor onion
/// stream and a localhost TCP connection provide. The frame codec
/// ([`crate::framed::FramedStream`]) runs over any of these.
pub trait ByteStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> ByteStream for T {}

/// The dial side of a transport: establish an outbound connection to a peer
/// address. Arti's onion client and a TCP dialer both implement this.
///
/// `async fn` in trait is intentional: this trait is consumed generically
/// (never as `dyn Transport`), so no boxing is needed and callers pick the
/// concrete transport at compile time.
#[allow(async_fn_in_trait)]
pub trait Transport {
    /// The connected stream type this transport yields.
    type Stream: ByteStream;

    /// Dial `addr` and return a connected stream. For TCP, `addr` is a
    /// `host:port`; for an onion transport it is a `.onion` address.
    ///
    /// # Errors
    /// Propagates the underlying connect error.
    async fn dial(&self, addr: &str) -> io::Result<Self::Stream>;
}

/// The accept side of a transport: yield inbound connections. An onion
/// service and a `TcpListener` both implement this.
#[allow(async_fn_in_trait)]
pub trait Listener {
    /// The connected stream type this listener yields.
    type Stream: ByteStream;

    /// The address actually bound, e.g. the OS-chosen TCP port when binding
    /// to port 0.
    ///
    /// # Errors
    /// Propagates the underlying lookup error.
    fn local_addr(&self) -> io::Result<String>;

    /// Accept the next inbound connection.
    ///
    /// # Errors
    /// Propagates the underlying accept error.
    async fn accept(&mut self) -> io::Result<Self::Stream>;
}

/// localhost / TCP transport. Stands in for the onion transport during
/// bring-up: real OS sockets and real stream framing, no Tor dependency.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpTransport;

impl Transport for TcpTransport {
    type Stream = TcpStream;

    async fn dial(&self, addr: &str) -> io::Result<TcpStream> {
        TcpStream::connect(addr).await
    }
}

/// Accept side of [`TcpTransport`].
#[derive(Debug)]
pub struct TcpListenerIncoming {
    inner: TcpListener,
}

impl TcpListenerIncoming {
    /// Bind a listener. Use `127.0.0.1:0` to let the OS choose a free port,
    /// then read it back with [`Listener::local_addr`].
    ///
    /// # Errors
    /// Propagates the underlying bind error.
    pub async fn bind(addr: &str) -> io::Result<Self> {
        Ok(Self {
            inner: TcpListener::bind(addr).await?,
        })
    }
}

impl Listener for TcpListenerIncoming {
    type Stream = TcpStream;

    fn local_addr(&self) -> io::Result<String> {
        Ok(self.inner.local_addr()?.to_string())
    }

    async fn accept(&mut self) -> io::Result<TcpStream> {
        let (stream, _peer) = self.inner.accept().await?;
        Ok(stream)
    }
}
