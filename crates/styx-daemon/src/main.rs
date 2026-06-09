//! `styxd` — the Styx daemon (SPEC §16). Holds keys, serves the user-locked
//! IPC channel, and (later) runs the onion service, queues, and delivery.
//!
//! Usage: `styxd [--detach] [--socket <endpoint>]`. `--detach` backgrounds the
//! process (Unix double-fork + `setsid`; on Windows the launching frontend uses
//! detached process-creation flags instead, so this flag is a no-op there).

use std::sync::Arc;

use tokio::sync::Mutex;

use styx_daemon::ipc::{connect, Listener};
use styx_daemon::node::{run_delivery_loop, serve, Node};
use styx_daemon::paths::default_ipc_endpoint;
use styx_daemon::{serve_relay, Relay, TcpListenerIncoming};

const USAGE: &str = "usage: styxd [--detach] [--socket <endpoint>]\n   \
                     or: styxd --relay <bind-addr>   (run an untrusted TCP relay)\n   \
                     or: styxd --relay onion          (run a relay over a Tor onion service)";

struct Args {
    endpoint: String,
    detach: bool,
    /// Relay mode: serve queues on this bind address instead of running a node.
    relay: Option<String>,
}

fn parse_args() -> Args {
    let mut endpoint = None;
    let mut detach = false;
    let mut relay = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--detach" => detach = true,
            "--socket" => endpoint = args.next(),
            "--relay" => relay = args.next(),
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => {
                eprintln!("styxd: unknown argument: {other}");
                eprintln!("{USAGE}");
                std::process::exit(2);
            }
        }
    }
    Args {
        endpoint: endpoint.unwrap_or_else(default_ipc_endpoint),
        detach,
        relay,
    }
}

fn main() {
    let args = parse_args();

    // Daemonize BEFORE starting the tokio runtime: forking a multi-threaded
    // process is unsound, so this must run while still single-threaded.
    if args.detach {
        if let Err(e) = daemonize() {
            eprintln!("styxd: failed to detach: {e}");
            std::process::exit(1);
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    match args.relay {
        Some(arg) if arg == "onion" => runtime.block_on(run_relay_onion()),
        Some(addr) => runtime.block_on(run_relay(addr)),
        None => runtime.block_on(run(args.endpoint)),
    }
}

/// Relay over a Tor onion service (§9c): launch the service, print its `.onion`
/// address to share, and serve queues over it. The relay code is transport-
/// generic, so this is the TCP relay with the listener swapped for an onion one.
#[cfg(feature = "tor")]
async fn run_relay_onion() {
    use styx_daemon::Listener as _; // transport trait, for `local_addr`
    use styx_daemon::{serve_relay, OnionListener, OnionTransport, Relay};

    eprintln!("styxd: bootstrapping Arti onto the Tor network (can take tens of seconds)...");
    let transport = match OnionTransport::bootstrap().await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("styxd: tor bootstrap failed: {e}");
            std::process::exit(1);
        }
    };
    let listener = match OnionListener::launch(transport.client(), "styx-relay") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("styxd: onion service launch failed: {e}");
            std::process::exit(1);
        }
    };
    let addr = listener
        .local_addr()
        .unwrap_or_else(|_| "<unknown>".to_string());
    eprintln!("styxd: relay onion address: {addr}");
    eprintln!("styxd: peers run:  styx relay add {addr}");
    eprintln!("styxd: publishing the descriptor can take a minute before peers can reach it...");
    let relay = Arc::new(Mutex::new(Relay::new()));
    if let Err(e) = serve_relay(relay, listener).await {
        eprintln!("styxd: relay error: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "tor"))]
#[allow(clippy::unused_async)] // mirrors the tor signature for `block_on`
async fn run_relay_onion() {
    eprintln!(
        "styxd: this build has no Tor support; rebuild with --features tor for an onion relay"
    );
    std::process::exit(2);
}

/// Relay mode (SPEC §9.2): an untrusted relay is just a `styxd` serving message
/// queues. It holds no keys and no node state — only opaque queue ids and
/// fixed-size frames cross it. TCP for now (the de-risk transport, §9a); §9c
/// runs the relay over an onion service.
async fn run_relay(addr: String) {
    use styx_daemon::Listener as _; // transport trait, for `local_addr`

    let listener = match TcpListenerIncoming::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("styxd: cannot bind relay on {addr}: {e}");
            std::process::exit(1);
        }
    };
    let bound = listener.local_addr().unwrap_or_else(|_| addr.clone());
    eprintln!("styxd: relay serving on {bound}");
    let relay = Arc::new(Mutex::new(Relay::new()));
    if let Err(e) = serve_relay(relay, listener).await {
        eprintln!("styxd: relay error: {e}");
        std::process::exit(1);
    }
}

async fn run(endpoint: String) {
    // Already-running guard: if a daemon answers on the endpoint, exit cleanly
    // rather than fighting over the socket (handles the auto-start race).
    if connect(&endpoint).await.is_ok() {
        eprintln!("styxd: already running at {endpoint}");
        return;
    }
    let listener = match Listener::bind(&endpoint) {
        Ok(l) => l,
        Err(e) => {
            // Lost the race to another instance between the check and the bind.
            eprintln!("styxd: cannot bind {endpoint}: {e} (another instance?)");
            return;
        }
    };
    eprintln!("styxd: serving on {endpoint}");
    let mut node = Node::new();
    // Point the node at the encrypted-at-rest store. If one already exists, the
    // node starts awaiting `unlock`; otherwise it is RAM-only until `persist`.
    if let Some(path) = styx_daemon::paths::store_file() {
        node.prepare_store(path);
    }
    let node = Arc::new(Mutex::new(node));
    // Background delivery: poll the relay for inbound connections and messages.
    tokio::spawn(run_delivery_loop(Arc::clone(&node)));
    if let Err(e) = serve(node, listener).await {
        eprintln!("styxd: serve error: {e}");
        std::process::exit(1);
    }
}

/// Background the process. On Unix: double-fork + `setsid` (so the daemon has no
/// controlling terminal and is reparented to init), then redirect stdio to
/// `/dev/null`. On Windows: a no-op — the launching frontend creates `styxd`
/// with `DETACHED_PROCESS` / `CREATE_NO_WINDOW`.
#[cfg(unix)]
#[allow(unsafe_code)]
fn daemonize() -> std::io::Result<()> {
    use std::io::Error;

    // SAFETY: the textbook daemonize sequence. Each libc call's result is
    // checked; parents exit before the tokio runtime starts, so the process is
    // single-threaded throughout (forking a multi-threaded process is unsound).
    unsafe {
        // First fork: the parent exits, orphaning the child.
        match libc::fork() {
            -1 => return Err(Error::last_os_error()),
            0 => {}                     // child continues
            _ => std::process::exit(0), // parent
        }
        // New session: detach from the controlling terminal.
        if libc::setsid() == -1 {
            return Err(Error::last_os_error());
        }
        // Second fork: guarantee we can never reacquire a controlling terminal.
        match libc::fork() {
            -1 => return Err(Error::last_os_error()),
            0 => {}
            _ => std::process::exit(0),
        }
        // Redirect stdio to /dev/null so nothing — including any plaintext —
        // can leak to a console.
        let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if devnull >= 0 {
            libc::dup2(devnull, 0);
            libc::dup2(devnull, 1);
            libc::dup2(devnull, 2);
            if devnull > 2 {
                libc::close(devnull);
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // mirrors the fallible Unix signature
fn daemonize() -> std::io::Result<()> {
    // The frontend launches styxd detached (DETACHED_PROCESS / CREATE_NO_WINDOW).
    Ok(())
}
