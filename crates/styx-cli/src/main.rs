//! Styx CLI.
//!
//! `styx demo [TEXT]` runs the bring-up milestone end to end on the local
//! machine: it spins up two in-process endpoints — "Alice" (initiator) and
//! "Bob" (responder) — connected over a localhost TCP transport, runs a
//! full hybrid X3DH handshake and Double Ratchet, and ships one encrypted
//! message from Alice to Bob. It proves the whole `styx-proto` stack
//! connects and works over a real transport, with no Tor in the loop.
//!
//! Real randomness comes from the OS (seeding a `ChaCha20` CSPRNG); the
//! handshake and ratchet themselves are the audited `styx-proto` code.

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use styx_daemon::{
    run_initiator, run_responder, Listener, TcpListenerIncoming, TcpTransport, Transport,
};
use styx_proto::keys::{IdentityKey, OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey};

/// Seed a `ChaCha20` CSPRNG from the operating system's entropy source.
fn os_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("OS entropy source unavailable");
    ChaCha20Rng::from_seed(seed)
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("demo") => {
            let text = args.next().unwrap_or_else(|| "hello from styx".to_string());
            if let Err(e) = run_demo(text.as_bytes()).await {
                eprintln!("demo failed: {e}");
                std::process::exit(1);
            }
        }
        Some(other) => {
            eprintln!("unknown command: {other}");
            eprintln!("usage: styx demo [TEXT]");
            std::process::exit(2);
        }
        None => {
            eprintln!("usage: styx demo [TEXT]");
            std::process::exit(2);
        }
    }
}

/// Run the two-endpoint bring-up demo over a localhost TCP transport.
async fn run_demo(message: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    // Long-term identities. In the real product these are exchanged out of
    // band via the §11 invite; here we mint both locally.
    let mut setup = os_rng();
    let alice_id = IdentityKey::generate(&mut setup);
    let bob_id = IdentityKey::generate(&mut setup);
    let alice_pub = alice_id.public();
    let bob_pub = bob_id.public();

    // Bob's prekeys and his published bundle.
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

    println!(
        "[alice] sent ({} bytes, sealed in one 4096-byte frame)",
        message.len()
    );
    match std::str::from_utf8(&plaintext) {
        Ok(s) => println!("[bob]   decrypted: {s:?}"),
        Err(_) => println!("[bob]   decrypted {} bytes (non-UTF-8)", plaintext.len()),
    }
    if plaintext == message {
        println!(
            "[ok] end-to-end: plaintext matches. Full proto stack works over a real transport."
        );
        Ok(())
    } else {
        Err("plaintext mismatch".into())
    }
}
