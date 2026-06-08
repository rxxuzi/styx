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

struct Args {
    endpoint: String,
    detach: bool,
}

fn parse_args() -> Args {
    let mut endpoint = None;
    let mut detach = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--detach" => detach = true,
            "--socket" => endpoint = args.next(),
            "-h" | "--help" => {
                println!("usage: styxd [--detach] [--socket <endpoint>]");
                std::process::exit(0);
            }
            other => {
                eprintln!("styxd: unknown argument: {other}");
                eprintln!("usage: styxd [--detach] [--socket <endpoint>]");
                std::process::exit(2);
            }
        }
    }
    Args {
        endpoint: endpoint.unwrap_or_else(default_ipc_endpoint),
        detach,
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
    runtime.block_on(run(args.endpoint));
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
    let node = Arc::new(Mutex::new(Node::new()));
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
