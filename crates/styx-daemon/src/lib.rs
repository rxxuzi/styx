//! Styx node library: transport abstraction, frame I/O, and session
//! bootstrap.
//!
//! This crate is where the pure `styx-proto` stack meets real byte streams.
//! The [`transport`] module defines the [`Transport`](transport::Transport)
//! abstraction that both a Tor onion stream (Arti, later) and a localhost
//! TCP connection (now) satisfy; [`framed`] runs the §15 frame codec over
//! any such stream; [`session`] drives a full X3DH + Double Ratchet bring-up
//! over a stream and exchanges one message.
//!
//! The deliberate ordering (SPEC build plan): prove the whole proto stack
//! connects and works over a trivial transport *before* taking on the heavy
//! Tor dependency. The Arti onion transport ([`onion`], behind the `tor`
//! feature) implements the same [`Transport`](transport::Transport) /
//! [`Listener`](transport::Listener) traits as the TCP transport, so it
//! drops into [`session`] with no change to it or to `styx-proto`.

pub mod conn;
pub mod framed;
pub mod invite;
pub mod ipc;
pub mod node;
#[cfg(feature = "tor")]
pub mod onion;
pub mod paths;
pub mod relay;
pub mod session;
pub mod store;
pub mod transfer;
pub mod transport;

pub use conn::{accept, create_inbox, initiate, ConnError, ConnRequest, Connection, Inbox};
pub use framed::{FramedError, FramedStream};
pub use invite::{Invite, InviteError};
pub use node::{run_delivery_loop, serve, Node};
pub use relay::{serve_relay, Relay};
pub use session::{run_initiator, run_responder, BootstrapError, RATCHET_AD};
pub use transport::{ByteStream, Listener, TcpListenerIncoming, TcpTransport, Transport};

#[cfg(feature = "tor")]
pub use onion::{OnionError, OnionListener, OnionTransport, STYX_ONION_PORT};
