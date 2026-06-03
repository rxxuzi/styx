//! Styx daemon entry point.
//!
//! The node binary is a thin shell over [`styx_daemon`] for now: the
//! transport, frame I/O, and session bring-up live in the library so they
//! can be driven from tests and from `styx-cli`'s bring-up demo. A real
//! supervisor (onion service, IPC server, queues) lands in later slices.

fn main() {
    eprintln!(
        "styx-daemon {}: node supervisor not wired yet. \
         Use `styx-cli demo` to exercise the proto stack over a local transport.",
        env!("CARGO_PKG_VERSION")
    );
}
