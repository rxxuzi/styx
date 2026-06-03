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
//! Tor dependency. Swapping Arti in later means implementing
//! [`Transport`](transport::Transport) for an onion stream and changing
//! nothing in `styx-proto` or in [`session`].

pub mod framed;
pub mod session;
pub mod transport;

pub use framed::{FramedError, FramedStream};
pub use session::{run_initiator, run_responder, BootstrapError, RATCHET_AD};
pub use transport::{ByteStream, Listener, TcpListenerIncoming, TcpTransport, Transport};
