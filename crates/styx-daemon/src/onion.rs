//! Tor onion-service transport via Arti (SPEC §9.3).
//!
//! This is the real transport the milestone was built toward: it implements
//! the exact same [`Transport`] / [`Listener`] traits as the localhost TCP
//! transport, over Tor v3 onion-service streams (`arti-client` +
//! `tor-hsservice`). Because the traits and the [`crate::framed`] /
//! [`crate::session`] layers are unchanged, swapping Tor in touches neither
//! `styx-proto` nor the session logic — exactly the payoff of the
//! abstraction.
//!
//! The onion channel already provides an authenticated, encrypted,
//! location-hidden path; the far end is authenticated by its onion-service
//! key, not a CA (§9.3). Styx's end-to-end content encryption (§7) rides on
//! top regardless.
//!
//! Gated behind the `tor` cargo feature: the Arti dependency tree is large
//! and onion bootstrap needs live network and is slow/flaky. Bootstrap and
//! rendezvous delays are expected; everything here fails closed (a clean
//! error, never a silent fallback to a non-anonymous path).
//!
//! The service answers only a `BEGIN` to its single Styx virtual port
//! ([`STYX_ONION_PORT`]); every other request is refused, so it can never be
//! used as an open proxy or general relay.
//!
//! Not yet wired: cover traffic and fixed-`FRAME_SIZE` reads (§12 / §15.1.1)
//! and queue/relay mode (§9).

use std::io;
use std::sync::Arc;

use arti_client::{DataStream, TorClient, TorClientConfig};
use futures::stream::{Stream, StreamExt};
use safelog::DisplayRedacted;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, HsNickname, RunningOnionService, StreamRequest};
use tor_proto::client::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

use crate::transport::{Listener, Transport};

/// Virtual port the Styx onion service listens on (the port carried in the
/// client's `BEGIN` cell). Single-purpose, so the value is arbitrary but
/// fixed; the dialer targets `<onion>:STYX_ONION_PORT`.
pub const STYX_ONION_PORT: u16 = 9150;

/// Errors from onion bootstrap / service launch. Dial and accept funnel
/// through `io::Error` to satisfy the transport traits; these cover the
/// setup steps that happen before a stream exists.
#[derive(Debug)]
pub enum OnionError {
    /// Tor client failed to bootstrap onto the network.
    Bootstrap(arti_client::Error),
    /// Onion service could not be launched (config, keystore, or startup).
    Launch(String),
    /// The service launched but reported no onion address.
    NoAddress,
    /// The service was disabled by configuration.
    Disabled,
}

impl core::fmt::Display for OnionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bootstrap(e) => write!(f, "tor bootstrap failed: {e}"),
            Self::Launch(m) => write!(f, "onion service launch failed: {m}"),
            Self::NoAddress => f.write_str("onion service reported no address"),
            Self::Disabled => f.write_str("onion service disabled by config"),
        }
    }
}

impl std::error::Error for OnionError {}

fn io_other<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::other(e.to_string())
}

/// Dial side: a bootstrapped Tor client that connects out to onion
/// addresses. Implements [`Transport`] exactly like `TcpTransport`.
///
/// Cheap to [`Clone`] (the `TorClient` is internally reference-counted), so the
/// daemon bootstraps once and clones the handle per dial.
#[derive(Clone)]
pub struct OnionTransport {
    client: TorClient<PreferredRuntime>,
}

impl OnionTransport {
    /// Bootstrap a Tor client onto the network. Slow (seconds to minutes)
    /// and network-dependent; fails closed on any error.
    ///
    /// # Errors
    /// [`OnionError::Bootstrap`] if the client cannot reach/parse the Tor
    /// directory or build circuits.
    pub async fn bootstrap() -> Result<Self, OnionError> {
        let config = TorClientConfig::default();
        let client = TorClient::create_bootstrapped(config)
            .await
            .map_err(OnionError::Bootstrap)?;
        Ok(Self { client })
    }

    /// Borrow the underlying client (e.g. to launch an onion service on the
    /// same bootstrapped client via [`OnionListener::launch`]).
    #[must_use]
    pub fn client(&self) -> &TorClient<PreferredRuntime> {
        &self.client
    }
}

impl Transport for OnionTransport {
    type Stream = DataStream;

    async fn dial(&self, addr: &str) -> io::Result<DataStream> {
        // `addr` is `<base32>.onion:<port>`. Onion addresses are allowed by
        // default config (`allow_onion_addrs`), so this routes over Tor.
        self.client.connect(addr).await.map_err(io_other)
    }
}

/// Accept side: a running onion service plus its flattened stream of
/// inbound rendezvous streams. Implements [`Listener`].
pub struct OnionListener {
    // Kept alive for as long as we serve: dropping it stops the service.
    _service: Arc<RunningOnionService>,
    onion_addr: String,
    incoming: std::pin::Pin<Box<dyn Stream<Item = StreamRequest>>>,
}

impl OnionListener {
    /// Launch a Styx onion service on `client` under `nickname` and start
    /// accepting rendezvous requests. Publishing the descriptor to the
    /// network takes time; the first [`accept`](Listener::accept) may block
    /// until a client finds the service.
    ///
    /// # Errors
    /// [`OnionError::Launch`] on a bad nickname / config / startup failure,
    /// [`OnionError::Disabled`] if config disables the service, and
    /// [`OnionError::NoAddress`] if no onion address is available.
    pub fn launch(
        client: &TorClient<PreferredRuntime>,
        nickname: &str,
    ) -> Result<Self, OnionError> {
        let nick =
            HsNickname::new(nickname.to_string()).map_err(|e| OnionError::Launch(e.to_string()))?;
        let svc_config = OnionServiceConfigBuilder::default()
            .nickname(nick)
            .build()
            .map_err(|e| OnionError::Launch(e.to_string()))?;

        let (service, rend_requests) = client
            .launch_onion_service(svc_config)
            .map_err(|e| OnionError::Launch(e.to_string()))?
            .ok_or(OnionError::Disabled)?;

        // `onion_address` returns an `HsId`, whose plaintext `.onion` form is
        // gated behind `safelog`'s unredacted display (the address is
        // privacy-sensitive; safelog redacts it from logs by default).
        let onion_addr = service
            .onion_address()
            .ok_or(OnionError::NoAddress)?
            .display_unredacted()
            .to_string();

        // Flatten rendezvous requests into a stream of per-client stream
        // requests (the helper accepts each rendezvous and yields its
        // streams).
        let incoming = Box::pin(handle_rend_requests(rend_requests));

        Ok(Self {
            _service: service,
            onion_addr,
            incoming,
        })
    }

    /// The bare `<base32>.onion` address (no port).
    #[must_use]
    pub fn onion_address(&self) -> &str {
        &self.onion_addr
    }
}

impl Listener for OnionListener {
    type Stream = DataStream;

    fn local_addr(&self) -> io::Result<String> {
        // Symmetric with `TcpListenerIncoming::local_addr`: hand back a
        // string a dialer can pass straight to `Transport::dial`.
        Ok(format!("{}:{}", self.onion_addr, STYX_ONION_PORT))
    }

    async fn accept(&mut self) -> io::Result<DataStream> {
        loop {
            let Some(request) = self.incoming.next().await else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "onion service stopped yielding streams",
                ));
            };
            // BEGIN-port filter: answer ONLY a BEGIN to the Styx port. Any
            // other request (a different port, BEGIN_DIR, RESOLVE) is refused
            // so the service can never be used as an open proxy or general
            // relay. Dropping the request closes the stream; a failed accept
            // must not tear down the listener, so keep serving either way.
            let to_styx_port = matches!(
                request.request(),
                IncomingStreamRequest::Begin(begin) if port_is_styx(begin.port())
            );
            if !to_styx_port {
                continue;
            }
            if let Ok(stream) = request.accept(Connected::new_empty()).await {
                return Ok(stream);
            }
        }
    }
}

/// Only the single Styx virtual port is served. Refusing every other port is
/// what keeps the onion service from becoming an open proxy.
const fn port_is_styx(port: u16) -> bool {
    port == STYX_ONION_PORT
}

#[cfg(test)]
mod tests {
    use super::port_is_styx;
    use super::STYX_ONION_PORT;
    use tor_cell::relaycell::msg::Begin;

    // The port we gate on is read straight from the client's BEGIN cell, and
    // only the Styx port passes. Common open-proxy targets are refused. (The
    // full request-routing + drop path needs a live onion service; this locks
    // the port decision the filter is built on.)
    #[test]
    fn only_styx_port_is_allowed() {
        let styx = Begin::new("styx", STYX_ONION_PORT, 0u32).unwrap();
        assert!(port_is_styx(styx.port()));

        let other = Begin::new("styx", STYX_ONION_PORT.wrapping_add(1), 0u32).unwrap();
        assert!(!port_is_styx(other.port()));

        // HTTP / HTTPS — the classic open-proxy abuse — are refused.
        for port in [80u16, 443, 22, 9050] {
            let begin = Begin::new("example.com", port, 0u32).unwrap();
            assert!(!port_is_styx(begin.port()), "port {port} must be refused");
        }
    }
}
