//! `styx` — the Styx command-line frontend (SPEC §16, surface per docs/cli.md).
//!
//! `styx` holds no keys; it talks to the `styxd` daemon over the user-locked
//! IPC channel. Commands that need the daemon start it on request. Plaintext
//! message content is never written to disk or logs.

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use styx_daemon::ipc::{connect, read_response, write_command};
use styx_daemon::paths::{config_file, default_ipc_endpoint};
use styx_daemon::{
    run_initiator, run_responder, Listener, TcpListenerIncoming, TcpTransport, Transport,
};
use styx_ipc::{Command as IpcCommand, ContactInfo, Message, NodeStatus, Response, VerifyInfo};
use styx_proto::keys::{IdentityKey, OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey};

#[derive(Parser)]
#[command(name = "styx", version, about = "Anonymous, ephemeral chat over Tor")]
struct Cli {
    /// Machine-readable output.
    #[arg(long, global = true)]
    json: bool,
    /// Daemon socket / pipe endpoint (overrides the default).
    #[arg(long, global = true)]
    socket: Option<String>,
    /// Verbose output.
    #[arg(short, long, global = true)]
    verbose: bool,
    /// Quiet output.
    #[arg(short, long, global = true)]
    quiet: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Stop the daemon gracefully.
    Stop,
    /// Active sessions, contacts, onion address, relay state.
    Ps,
    /// First run — create your identity. With --persist, also enable
    /// encrypted-at-rest storage (prompts for a passphrase).
    Init {
        /// Enable encrypted-at-rest persistence (asks for a passphrase).
        #[arg(long)]
        persist: bool,
    },
    /// Unlock an encrypted-at-rest node after a restart (prompts if the
    /// passphrase is not given).
    Unlock { passphrase: Option<String> },
    /// Show your Styx ID and safety number.
    Id,
    /// Generate an invite to hand someone out of band.
    Invite,
    /// Add a contact from their invite.
    Add { invite: String },
    /// List contacts.
    Ls,
    /// Set or change a local petname.
    Name { contact: String, petname: String },
    /// Show the safety number, or confirm it by passing the contact's number
    /// (quote it if it contains spaces) to mark the contact verified.
    Verify {
        contact: String,
        number: Option<String>,
    },
    /// Remove a contact.
    Rm { contact: String },
    /// Interactive session (TTY only).
    Chat { contact: String },
    /// One-shot text (reads stdin if no text given).
    Msg {
        contact: String,
        text: Option<String>,
    },
    /// Send a file.
    Send { contact: String, file: PathBuf },
    /// List received files.
    Files,
    /// Download a received file.
    Get {
        file_ref: String,
        out: Option<PathBuf>,
    },
    /// Manage relays.
    Relay {
        #[command(subcommand)]
        cmd: RelayCmd,
    },
    /// Show or change settings.
    Config {
        #[command(subcommand)]
        cmd: Option<ConfigCmd>,
    },
    /// Soft lock — clear the in-RAM key.
    Lock,
    /// Set or clear the duress passphrase (entering it at unlock wipes instead
    /// of unlocking). Prompts if not given; an empty value clears it.
    Duress { passphrase: Option<String> },
    /// Kill switch — crypto-shred everything (irreversible).
    Burn {
        #[arg(short, long)]
        force: bool,
    },
    /// Print the version.
    Version,
    /// Shell completions.
    Completions { shell: String },
    /// Bring-up demo over localhost TCP (no Tor).
    Demo { text: Option<String> },
    /// Bring-up demo over a real Tor onion service.
    DemoTor { text: Option<String> },
}

#[derive(Subcommand)]
enum RelayCmd {
    /// List configured relays.
    Ls,
    /// Add a relay.
    Add { onion: String },
    /// Remove a relay.
    Rm { onion: String },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Get one setting.
    Get { key: String },
    /// Set one setting.
    Set { key: String, value: String },
    /// Open the config in $EDITOR.
    Edit,
    /// Clear one setting.
    Unset { key: String },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let endpoint = cli.socket.clone().unwrap_or_else(default_ipc_endpoint);
    if let Err(e) = run(cli, endpoint).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

#[allow(clippy::too_many_lines)]
async fn run(cli: Cli, endpoint: String) -> CliResult {
    match cli.command {
        // ---- wired to the daemon ----
        Cmd::Ps => daemon_call(&endpoint, IpcCommand::Status, cli.json).await,
        Cmd::Init { persist } => {
            if persist {
                init_and_persist(&endpoint, cli.json).await
            } else {
                daemon_call(&endpoint, IpcCommand::Init, cli.json).await
            }
        }
        Cmd::Unlock { passphrase } => {
            let passphrase = match passphrase {
                Some(p) => p,
                None => rpassword::prompt_password("Passphrase: ")?,
            };
            daemon_call(&endpoint, IpcCommand::Unlock { passphrase }, cli.json).await
        }
        Cmd::Id => daemon_call(&endpoint, IpcCommand::ShowId, cli.json).await,
        Cmd::Lock => daemon_call(&endpoint, IpcCommand::Lock, cli.json).await,
        Cmd::Stop => daemon_call(&endpoint, IpcCommand::Stop, cli.json).await,
        Cmd::Relay { cmd } => {
            let command = match cmd {
                RelayCmd::Ls => IpcCommand::RelayList,
                RelayCmd::Add { onion } => IpcCommand::RelayAdd { onion },
                RelayCmd::Rm { onion } => IpcCommand::RelayRemove { onion },
            };
            daemon_call(&endpoint, command, cli.json).await
        }
        Cmd::Config { cmd } => match cmd {
            None => daemon_call(&endpoint, IpcCommand::ConfigList, cli.json).await,
            Some(ConfigCmd::Get { key }) => {
                daemon_call(&endpoint, IpcCommand::ConfigGet { key }, cli.json).await
            }
            Some(ConfigCmd::Set { key, value }) => {
                daemon_call(&endpoint, IpcCommand::ConfigSet { key, value }, cli.json).await
            }
            Some(ConfigCmd::Unset { key }) => {
                daemon_call(&endpoint, IpcCommand::ConfigUnset { key }, cli.json).await
            }
            Some(ConfigCmd::Edit) => {
                let path = config_file()
                    .map_or_else(|| "<unknown>".to_string(), |p| p.display().to_string());
                not_yet(&format!(
                    "file-backed config (config is daemon-held for now; path would be {path})"
                ));
                Ok(())
            }
        },

        // ---- local handling ----
        Cmd::Version => {
            println!("styx {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Cmd::Chat { contact } => run_chat(&endpoint, &contact).await,
        Cmd::Msg { contact, text } => {
            let body = match text {
                Some(t) => t,
                None => read_stdin_text()?,
            };
            daemon_call(
                &endpoint,
                IpcCommand::Send {
                    contact,
                    text: body,
                },
                cli.json,
            )
            .await
        }

        // ---- contacts (wired to the daemon) ----
        Cmd::Invite => daemon_call(&endpoint, IpcCommand::Invite, cli.json).await,
        Cmd::Add { invite } => {
            daemon_call(&endpoint, IpcCommand::ContactAdd { invite }, cli.json).await
        }
        Cmd::Ls => daemon_call(&endpoint, IpcCommand::ContactList, cli.json).await,
        Cmd::Name { contact, petname } => {
            daemon_call(
                &endpoint,
                IpcCommand::ContactName { contact, petname },
                cli.json,
            )
            .await
        }
        Cmd::Verify { contact, number } => {
            let command = match number {
                Some(safety_number) => IpcCommand::ContactConfirm {
                    contact,
                    safety_number,
                },
                None => IpcCommand::ContactVerify { contact },
            };
            daemon_call(&endpoint, command, cli.json).await
        }
        Cmd::Rm { contact } => {
            daemon_call(&endpoint, IpcCommand::ContactRemove { contact }, cli.json).await
        }

        // ---- files (wired to the daemon) ----
        Cmd::Send { contact, file } => {
            let path = std::fs::canonicalize(&file)
                .map_err(|e| format!("cannot open {}: {e}", file.display()))?;
            daemon_call(
                &endpoint,
                IpcCommand::SendFile {
                    contact,
                    path: path.to_string_lossy().into_owned(),
                },
                cli.json,
            )
            .await
        }
        Cmd::Files => daemon_call(&endpoint, IpcCommand::Files, cli.json).await,
        Cmd::Get { file_ref, out } => get_file(&endpoint, file_ref, out, cli.json).await,

        // ---- safety (wired to the daemon) ----
        Cmd::Duress { passphrase } => {
            let passphrase = if let Some(p) = passphrase {
                p
            } else {
                let p1 = rpassword::prompt_password("Duress passphrase (empty to clear): ")?;
                if !p1.is_empty() && p1 != rpassword::prompt_password("Confirm: ")? {
                    return Err("passphrases do not match".into());
                }
                p1
            };
            daemon_call(&endpoint, IpcCommand::SetDuress { passphrase }, cli.json).await
        }
        Cmd::Burn { force } => {
            if !force {
                eprint!(
                    "This irreversibly destroys this device's identity and all local \
                     data. Type 'burn' to confirm: "
                );
                std::io::stderr().flush()?;
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                if line.trim() != "burn" {
                    eprintln!("aborted");
                    return Ok(());
                }
            }
            daemon_call(&endpoint, IpcCommand::Burn, cli.json).await
        }

        // ---- not yet implemented (clean message) ----
        Cmd::Completions { .. } => not_yet_ok("shell completions"),

        // ---- dev demos (real proto stack) ----
        Cmd::Demo { text } => run_demo(text.unwrap_or_else(|| "hello from styx".into()).as_bytes())
            .await
            .map_err(|e| e as Box<dyn std::error::Error>),
        Cmd::DemoTor { text } => {
            run_demo_tor(text.unwrap_or_else(|| "hello over tor".into()).as_bytes()).await
        }
    }
}

fn not_yet(what: &str) {
    println!("not yet: {what}");
}

#[allow(clippy::unnecessary_wraps)] // returns CliResult to slot into the dispatch
fn not_yet_ok(what: &str) -> CliResult {
    not_yet(what);
    Ok(())
}

fn read_stdin_text() -> Result<String, std::io::Error> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf.trim_end_matches(['\n', '\r']).to_string())
}

// ---- daemon IPC ----

/// Send one command to the daemon (starting it on request) and print the reply.
async fn daemon_call(endpoint: &str, command: IpcCommand, json: bool) -> CliResult {
    let mut stream = ensure_daemon(endpoint).await?;
    write_command(&mut stream, &command).await?;
    let response = read_response(&mut stream).await?;
    print_response(&response, json)?;
    if matches!(response, Response::Error { .. }) {
        std::process::exit(1);
    }
    Ok(())
}

/// `styx get <ref> [out]`: resolve the output path (default = the original name
/// in the current directory, looked up from `styx files`) and ask the daemon to
/// write the file there.
async fn get_file(endpoint: &str, file_ref: String, out: Option<PathBuf>, json: bool) -> CliResult {
    let cwd = std::env::current_dir()?;
    let target = match out {
        Some(p) if p.is_absolute() => p,
        Some(p) => cwd.join(p),
        None => {
            // Default to the original filename, learned from the file list.
            let name = match daemon_request(endpoint, IpcCommand::Files).await? {
                Response::Files(files) => files
                    .into_iter()
                    .find(|f| f.file_ref == file_ref)
                    .map(|f| f.name),
                _ => None,
            };
            let name = name.ok_or_else(|| format!("no such received file: {file_ref}"))?;
            cwd.join(name)
        }
    };
    daemon_call(
        endpoint,
        IpcCommand::GetFile {
            file_ref,
            out: target.to_string_lossy().into_owned(),
        },
        json,
    )
    .await
}

/// `styx init --persist`: create the identity, then enable encrypted-at-rest
/// storage under a freshly entered passphrase (confirmed, never echoed).
async fn init_and_persist(endpoint: &str, json: bool) -> CliResult {
    daemon_call(endpoint, IpcCommand::Init, json).await?;
    let p1 = rpassword::prompt_password("New passphrase: ")?;
    if p1.is_empty() {
        return Err("passphrase must not be empty".into());
    }
    let p2 = rpassword::prompt_password("Confirm passphrase: ")?;
    if p1 != p2 {
        return Err("passphrases do not match".into());
    }
    daemon_call(endpoint, IpcCommand::Persist { passphrase: p1 }, json).await
}

/// Send one command to the daemon and return the reply, without printing. Used
/// by the interactive chat loop. Assumes the daemon is already up.
async fn daemon_request(
    endpoint: &str,
    command: IpcCommand,
) -> Result<Response, Box<dyn std::error::Error>> {
    let mut stream = connect(endpoint).await?;
    write_command(&mut stream, &command).await?;
    Ok(read_response(&mut stream).await?)
}

/// Interactive chat: read lines from the terminal (each is a message), and poll
/// the daemon for incoming messages on a fixed cadence, printing them as they
/// arrive. Ctrl-D (EOF) ends the session. TTY only.
async fn run_chat(endpoint: &str, contact: &str) -> CliResult {
    use tokio::io::{AsyncBufReadExt, BufReader};

    if !std::io::stdin().is_terminal() {
        eprintln!("`styx chat` is interactive (TTY only); pipe input to `styx msg` instead");
        std::process::exit(2);
    }
    // Make sure the daemon (and its delivery loop) is running.
    let _ = ensure_daemon(endpoint).await?;
    println!("chat with {contact} — type a message, Enter to send, Ctrl-D to quit");

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut poll = tokio::time::interval(std::time::Duration::from_millis(500));
    loop {
        tokio::select! {
            line = lines.next_line() => match line? {
                None => break, // EOF
                Some(text) if text.trim().is_empty() => {}
                Some(text) => {
                    let resp = daemon_request(
                        endpoint,
                        IpcCommand::Send { contact: contact.to_string(), text },
                    )
                    .await?;
                    if let Response::Error { message } = resp {
                        eprintln!("error: {message}");
                    }
                }
            },
            _ = poll.tick() => {
                if let Response::Messages(msgs) = daemon_request(endpoint, IpcCommand::Poll).await? {
                    for m in &msgs {
                        print_incoming(m);
                    }
                }
            }
        }
    }
    Ok(())
}

fn print_incoming(m: &Message) {
    let who = m.from_petname.as_deref().unwrap_or(&m.from_styx_id);
    println!("{who}: {}", m.text);
}

/// Connect to the daemon, offering to start it if it is not running.
async fn ensure_daemon(
    endpoint: &str,
) -> Result<styx_daemon::ipc::ClientStream, Box<dyn std::error::Error>> {
    if let Ok(stream) = connect(endpoint).await {
        return Ok(stream);
    }
    if !prompt_start_daemon()? {
        return Err("styxd is not running".into());
    }
    spawn_daemon(endpoint)?;
    // Poll for the daemon to come up (bootstrap is local + fast).
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if let Ok(stream) = connect(endpoint).await {
            return Ok(stream);
        }
    }
    Err("styxd did not come up in time".into())
}

fn prompt_start_daemon() -> Result<bool, std::io::Error> {
    eprint!("styxd is not running. Start it? [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

/// Spawn `styxd --detach` next to this binary, as a detached background
/// process. On Windows the OS detaches it via creation flags; on Unix `styxd`
/// double-forks itself.
fn spawn_daemon(endpoint: &str) -> Result<(), Box<dyn std::error::Error>> {
    let styxd = styxd_path()?;
    let mut cmd = std::process::Command::new(styxd);
    cmd.arg("--detach").arg("--socket").arg(endpoint);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS (0x8) | CREATE_NO_WINDOW (0x0800_0000): no console,
        // survives the parent.
        cmd.creation_flags(0x0000_0008 | 0x0800_0000);
    }

    cmd.spawn()?;
    Ok(())
}

/// Locate the `styxd` binary sitting beside this `styx` binary.
fn styxd_path() -> Result<PathBuf, std::io::Error> {
    let mut path = std::env::current_exe()?;
    path.pop();
    let name = if cfg!(windows) { "styxd.exe" } else { "styxd" };
    path.push(name);
    Ok(path)
}

fn print_response(response: &Response, json: bool) -> CliResult {
    if json {
        println!("{}", serde_json::to_string(response)?);
        return Ok(());
    }
    match response {
        Response::Ok => {}
        Response::Status(s) => print_status(s),
        Response::Id(info) => {
            println!("Styx ID:       {}", info.styx_id);
            println!("Safety number: {}", info.safety_number);
        }
        Response::ConfigEntries(entries) => {
            if entries.is_empty() {
                println!("(no settings)");
            }
            for (k, v) in entries {
                println!("{k} = {v}");
            }
        }
        Response::ConfigValue(value) => match value {
            Some(v) => println!("{v}"),
            None => println!("(unset)"),
        },
        Response::Relays(relays) => {
            if relays.is_empty() {
                println!("(no relays)");
            }
            for r in relays {
                println!("{r}");
            }
        }
        Response::Invite(invite) => {
            println!("{invite}");
            eprintln!("(hand this to your contact out of band; they run `styx add <invite>`)");
        }
        Response::Contacts(contacts) => print_contacts(contacts),
        Response::Verify(v) => print_verify(v),
        Response::Messages(msgs) => {
            for m in msgs {
                print_incoming(m);
            }
        }
        Response::Files(files) => {
            if files.is_empty() {
                println!("(no received files)");
            } else {
                for f in files {
                    let who = f.from_petname.as_deref().unwrap_or(&f.from_styx_id);
                    println!("{}  {}  ({} bytes)  from {who}", f.file_ref, f.name, f.size);
                }
            }
        }
        Response::Error { message } => eprintln!("error: {message}"),
    }
    Ok(())
}

fn print_contacts(contacts: &[ContactInfo]) {
    if contacts.is_empty() {
        println!("(no contacts)");
        return;
    }
    for c in contacts {
        let name = c.petname.as_deref().unwrap_or("-");
        let mark = if c.verified { "verified" } else { "unverified" };
        println!("{}  {name}  [{mark}]", c.styx_id);
    }
}

fn print_verify(v: &VerifyInfo) {
    let who = v.contact.petname.as_deref().unwrap_or(&v.contact.styx_id);
    println!("Contact:       {who}");
    println!(
        "Status:        {}",
        if v.contact.verified {
            "verified"
        } else {
            "unverified"
        }
    );
    println!("Their number:  {}", v.contact.safety_number);
    println!("Your number:   {}", v.your_safety_number);
    println!();
    println!("Compare their number with what they read from their own `styx id`.");
    println!("If they match, confirm with:");
    println!("    styx verify {who} \"{}\"", v.contact.safety_number);
}

fn print_status(s: &NodeStatus) {
    println!("initialized: {}", s.initialized);
    println!("locked:      {}", s.locked);
    println!(
        "onion:       {}",
        s.onion_address.as_deref().unwrap_or("(none)")
    );
    println!("relays:      {}", s.relays);
    println!("contacts:    {}", s.contacts);
    println!("sessions:    {}", s.sessions);
}

// ---- dev demos (the real proto stack over a transport) ----

/// Seed a `ChaCha20` CSPRNG from the OS entropy source.
fn os_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("OS entropy source unavailable");
    ChaCha20Rng::from_seed(seed)
}

/// End-to-end bring-up over a localhost TCP transport.
async fn run_demo(message: &[u8]) -> CliResult {
    let mut setup = os_rng();
    let alice_id = IdentityKey::generate(&mut setup);
    let bob_id = IdentityKey::generate(&mut setup);
    let alice_pub = alice_id.public();
    let bob_pub = bob_id.public();
    let bob_spk = SignedPrekey::generate(&mut setup);
    let bob_pqpk = PqPrekey::generate(&mut setup);
    let bob_otp = OneTimePrekey::generate(&mut setup);
    let bob_bundle = PrekeyBundle::issue(
        &bob_id,
        &bob_spk.public(),
        &bob_pqpk.public(),
        Some(&bob_otp.public()),
    );

    let mut listener = TcpListenerIncoming::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    println!("[transport] localhost TCP listening on {addr} (Tor-less bring-up)");

    let responder = async {
        let mut r = os_rng();
        let stream = listener.accept().await?;
        run_responder(
            stream,
            &mut r,
            &bob_id,
            &bob_spk,
            &bob_pqpk,
            Some(&bob_otp),
            &alice_pub,
            &bob_bundle,
        )
        .await
        .map_err(Box::<dyn std::error::Error>::from)
    };
    let initiator = async {
        let mut r = os_rng();
        let stream = TcpTransport.dial(&addr).await?;
        println!("[alice] connected; running hybrid X3DH + Double Ratchet");
        run_initiator(stream, &mut r, &alice_id, &bob_pub, message)
            .await
            .map_err(Box::<dyn std::error::Error>::from)
    };

    let (received, sent) = tokio::join!(responder, initiator);
    sent?;
    let plaintext = received?;
    report_demo(message, &plaintext, "real transport")
}

fn report_demo(message: &[u8], plaintext: &[u8], label: &str) -> CliResult {
    match std::str::from_utf8(plaintext) {
        Ok(s) => println!("[bob]   decrypted: {s:?}"),
        Err(_) => println!("[bob]   decrypted {} bytes (non-UTF-8)", plaintext.len()),
    }
    if plaintext == message {
        println!("[ok] end-to-end: plaintext matches. Full proto stack works over {label}.");
        Ok(())
    } else {
        Err("plaintext mismatch".into())
    }
}

/// The same bring-up over a real Tor onion service (self-rendezvous). Slow and
/// network-dependent; fails closed.
#[cfg(feature = "tor")]
async fn run_demo_tor(message: &[u8]) -> CliResult {
    use styx_daemon::{OnionListener, OnionTransport};

    println!("[tor] bootstrapping Arti onto the Tor network (can take tens of seconds)...");
    let transport = OnionTransport::bootstrap().await?;
    println!("[tor] bootstrapped. launching onion service...");
    let mut listener = OnionListener::launch(transport.client(), "styx-demo")?;
    let addr = listener.local_addr()?;
    println!("[tor] onion service address: {addr}");
    println!("[tor] publishing descriptor + rendezvous — this can take a minute...");

    let mut setup = os_rng();
    let alice_id = IdentityKey::generate(&mut setup);
    let bob_id = IdentityKey::generate(&mut setup);
    let alice_pub = alice_id.public();
    let bob_pub = bob_id.public();
    let bob_spk = SignedPrekey::generate(&mut setup);
    let bob_pqpk = PqPrekey::generate(&mut setup);
    let bob_otp = OneTimePrekey::generate(&mut setup);
    let bob_bundle = PrekeyBundle::issue(
        &bob_id,
        &bob_spk.public(),
        &bob_pqpk.public(),
        Some(&bob_otp.public()),
    );

    let responder = async {
        let mut r = os_rng();
        let stream = listener.accept().await?;
        run_responder(
            stream,
            &mut r,
            &bob_id,
            &bob_spk,
            &bob_pqpk,
            Some(&bob_otp),
            &alice_pub,
            &bob_bundle,
        )
        .await
        .map_err(Box::<dyn std::error::Error>::from)
    };
    let initiator = async {
        let mut r = os_rng();
        let stream = transport.dial(&addr).await?;
        println!("[alice] onion stream established; running hybrid X3DH + Double Ratchet");
        run_initiator(stream, &mut r, &alice_id, &bob_pub, message)
            .await
            .map_err(Box::<dyn std::error::Error>::from)
    };

    let (received, sent) = tokio::join!(responder, initiator);
    sent?;
    let plaintext = received?;
    report_demo(message, &plaintext, "a Tor onion service")
}

#[cfg(not(feature = "tor"))]
#[allow(clippy::unused_async)]
async fn run_demo_tor(_message: &[u8]) -> CliResult {
    Err("demo-tor needs the Tor transport: rebuild with \
         `cargo run -p styx-cli --features tor -- demo-tor`"
        .into())
}
