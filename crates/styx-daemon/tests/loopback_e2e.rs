//! End-to-end bring-up over a localhost TCP transport (no Tor).
//!
//! This is the milestone the build plan calls for: prove the whole
//! `styx-proto` stack — hybrid X3DH + Double Ratchet + §15 framing —
//! actually connects and exchanges a message between two endpoints over a
//! real byte transport, before taking on the Arti/Tor dependency. Swapping
//! the onion transport in later changes nothing in this test's logic.

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use styx_daemon::Transport;
use styx_daemon::{run_initiator, run_responder, Listener, TcpListenerIncoming, TcpTransport};
use styx_proto::keys::{IdentityKey, OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey};

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

#[tokio::test]
async fn loopback_e2e_one_message() {
    // Long-term identities (exchanged out of band in reality).
    let mut setup = rng(0x01);
    let alice_id = IdentityKey::generate(&mut setup);
    let bob_id = IdentityKey::generate(&mut setup);
    let alice_pub = alice_id.public();
    let bob_pub = bob_id.public();

    // Bob's prekeys + published bundle.
    let bob_spk = SignedPrekey::generate(&mut setup);
    let bob_pqpk = PqPrekey::generate(&mut setup);
    let bob_otp = OneTimePrekey::generate(&mut setup);
    let bob_bundle = PrekeyBundle::issue(
        &bob_id,
        &bob_spk.public(),
        &bob_pqpk.public(),
        Some(&bob_otp.public()),
    );

    let message = b"hello over a tor-less transport";

    // Bind the listener before dialing so the port exists.
    let mut listener = TcpListenerIncoming::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let responder = async {
        let mut r = rng(0x02);
        let stream = listener.accept().await.unwrap();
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
    };

    let initiator = async {
        let mut r = rng(0x03);
        let stream = TcpTransport.dial(&addr).await.unwrap();
        run_initiator(stream, &mut r, &alice_id, &bob_pub, message).await
    };

    let (received, sent) = tokio::join!(responder, initiator);
    sent.expect("initiator bootstrap");
    let plaintext = received.expect("responder bootstrap");
    assert_eq!(plaintext.as_slice(), message);
}

#[tokio::test]
async fn loopback_e2e_empty_message() {
    // Boundary: a zero-length application message still round-trips (the
    // padding marker reports length 0).
    let mut setup = rng(0x11);
    let alice_id = IdentityKey::generate(&mut setup);
    let bob_id = IdentityKey::generate(&mut setup);
    let alice_pub = alice_id.public();
    let bob_pub = bob_id.public();
    let bob_spk = SignedPrekey::generate(&mut setup);
    let bob_pqpk = PqPrekey::generate(&mut setup);
    let bob_bundle = PrekeyBundle::issue(&bob_id, &bob_spk.public(), &bob_pqpk.public(), None);

    let mut listener = TcpListenerIncoming::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let responder = async {
        let mut r = rng(0x12);
        let stream = listener.accept().await.unwrap();
        run_responder(
            stream,
            &mut r,
            &bob_id,
            &bob_spk,
            &bob_pqpk,
            None,
            &alice_pub,
            &bob_bundle,
        )
        .await
    };
    let initiator = async {
        let mut r = rng(0x13);
        let stream = TcpTransport.dial(&addr).await.unwrap();
        run_initiator(stream, &mut r, &alice_id, &bob_pub, b"").await
    };

    let (received, sent) = tokio::join!(responder, initiator);
    sent.expect("initiator bootstrap");
    assert_eq!(received.expect("responder bootstrap"), Vec::<u8>::new());
}
