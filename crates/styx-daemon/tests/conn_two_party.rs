//! Two separate endpoints hold a real conversation over an untrusted relay.
//!
//! The §9b headline: A (invitee) and B (inviter) run the full
//! invite → relay queue → sealed-sender → X3DH → Double Ratchet path and
//! exchange several messages each way, with only opaque queue ids and
//! fixed-size frames ever crossing the relay. Proven over the local TCP relay
//! (the 9a de-risk pattern); §9c swaps that relay onto an onion service with no
//! change here.

use std::sync::Arc;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use tokio::sync::Mutex;

use styx_daemon::{
    accept, create_inbox, initiate, serve_relay, Invite, Listener, Relay, TcpListenerIncoming,
    TcpTransport, Transport,
};
use styx_proto::keys::{IdentityKey, OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey};

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

#[tokio::test]
async fn two_party_conversation_over_relay() {
    // ---- bring up an untrusted relay over localhost TCP ----
    let relay = Arc::new(Mutex::new(Relay::new()));
    let listener = TcpListenerIncoming::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_bg = Arc::clone(&relay);
    let server = tokio::spawn(async move {
        let _ = serve_relay(relay_bg, listener).await;
    });

    // ---- B (inviter): identity, prekeys, published bundle ----
    let mut setup = rng(0x01);
    let b_id = IdentityKey::generate(&mut setup);
    let b_spk = SignedPrekey::generate(&mut setup);
    let b_pqpk = PqPrekey::generate(&mut setup);
    // A one-time prekey in the invite removes the X3DH no-OPK replay surface.
    let b_otp = OneTimePrekey::generate(&mut setup);
    let b_bundle = PrekeyBundle::issue(
        &b_id,
        &b_spk.public(),
        &b_pqpk.public(),
        Some(&b_otp.public()),
    );

    // B creates its inbox on the relay and mints an invite carrying the send
    // half (the invitee derives the queue id from this secret).
    let mut b_relay = TcpTransport.dial(&addr).await.unwrap();
    let mut b_rng = rng(0x02);
    let b_inbox = create_inbox(&mut b_relay, &mut b_rng).await.unwrap();
    let invite = Invite::create(&b_id, b_bundle, &addr.to_string(), b_inbox.send_auth).unwrap();

    // ---- A (invitee): identity + its own reply inbox, then initiate ----
    let a_id = IdentityKey::generate(&mut setup);
    let mut a_relay = TcpTransport.dial(&addr).await.unwrap();
    let mut a_rng = rng(0x03);
    let a_inbox = create_inbox(&mut a_relay, &mut a_rng).await.unwrap();

    let mut conn_a = initiate(
        &mut a_relay,
        &mut a_rng,
        &a_id,
        &invite,
        &a_inbox,
        b"hello from A",
    )
    .await
    .unwrap();

    // ---- B accepts: opens the sealed request + A's first message ----
    let (mut conn_b, first) = accept(
        &mut b_relay,
        &mut b_rng,
        &b_id,
        &b_spk,
        &b_pqpk,
        Some(&b_otp),
        &b_inbox,
    )
    .await
    .unwrap();

    assert_eq!(first, vec![b"hello from A".to_vec()]);

    // TOFU went both ways: each side now holds the other's identity.
    assert_eq!(
        conn_b.peer_identity().to_wire(),
        a_id.public().to_wire(),
        "B learned A's identity from the sealed request"
    );
    assert_eq!(
        conn_a.peer_identity().to_wire(),
        b_id.public().to_wire(),
        "A anchored B's identity on the invite"
    );

    // ---- B replies; A reads it ----
    conn_b
        .send(&mut b_relay, &mut b_rng, b"hi A, B here")
        .await
        .unwrap();
    let got = conn_a.receive(&mut a_relay, &mut a_rng).await.unwrap();
    assert_eq!(got, vec![b"hi A, B here".to_vec()]);

    // ---- several messages each way, including a back-to-back batch ----
    conn_a
        .send(&mut a_relay, &mut a_rng, b"msg A2")
        .await
        .unwrap();
    conn_a
        .send(&mut a_relay, &mut a_rng, b"msg A3")
        .await
        .unwrap();
    let batch = conn_b.receive(&mut b_relay, &mut b_rng).await.unwrap();
    assert_eq!(batch, vec![b"msg A2".to_vec(), b"msg A3".to_vec()]);

    for i in 0u8..3 {
        let from_b = format!("B round {i}");
        conn_b
            .send(&mut b_relay, &mut b_rng, from_b.as_bytes())
            .await
            .unwrap();
        let recv = conn_a.receive(&mut a_relay, &mut a_rng).await.unwrap();
        assert_eq!(recv, vec![from_b.into_bytes()]);

        let from_a = format!("A round {i}");
        conn_a
            .send(&mut a_relay, &mut a_rng, from_a.as_bytes())
            .await
            .unwrap();
        let recv = conn_b.receive(&mut b_relay, &mut b_rng).await.unwrap();
        assert_eq!(recv, vec![from_a.into_bytes()]);
    }

    // An empty poll returns nothing (queue drained), not an error.
    let empty = conn_a.receive(&mut a_relay, &mut a_rng).await.unwrap();
    assert!(empty.is_empty());

    server.abort();
}

#[tokio::test]
async fn wrong_recipient_cannot_open_connection_request() {
    // A connection request sealed to B is opaque to an eavesdropping C who
    // holds the relay frame but not B's prekey secrets. This is the
    // sealed-sender guarantee at the daemon layer.
    let relay = Arc::new(Mutex::new(Relay::new()));
    let listener = TcpListenerIncoming::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_bg = Arc::clone(&relay);
    let server = tokio::spawn(async move {
        let _ = serve_relay(relay_bg, listener).await;
    });

    let mut setup = rng(0x21);
    let b_id = IdentityKey::generate(&mut setup);
    let b_spk = SignedPrekey::generate(&mut setup);
    let b_pqpk = PqPrekey::generate(&mut setup);
    let b_bundle = PrekeyBundle::issue(&b_id, &b_spk.public(), &b_pqpk.public(), None);

    let mut b_relay = TcpTransport.dial(&addr).await.unwrap();
    let mut b_rng = rng(0x22);
    let b_inbox = create_inbox(&mut b_relay, &mut b_rng).await.unwrap();
    let invite = Invite::create(&b_id, b_bundle, &addr.to_string(), b_inbox.send_auth).unwrap();

    let a_id = IdentityKey::generate(&mut setup);
    let mut a_relay = TcpTransport.dial(&addr).await.unwrap();
    let mut a_rng = rng(0x23);
    let a_inbox = create_inbox(&mut a_relay, &mut a_rng).await.unwrap();
    let _conn_a = initiate(
        &mut a_relay,
        &mut a_rng,
        &a_id,
        &invite,
        &a_inbox,
        b"secret",
    )
    .await
    .unwrap();

    // C stands in for an adversary (e.g. a malicious relay) that has obtained
    // the queued frame — modelled here by handing it B's queue coordinates so
    // it can drain the queue. C holds its own, different prekey secrets, so
    // `accept` cannot open the box: the sealed-sender guarantee holds even with
    // the raw frame in hand.
    let c_id = IdentityKey::generate(&mut setup);
    let c_spk = SignedPrekey::generate(&mut setup);
    let c_pqpk = PqPrekey::generate(&mut setup);
    let mut c_relay = TcpTransport.dial(&addr).await.unwrap();
    let mut c_rng = rng(0x24);
    let c_view = styx_daemon::Inbox {
        recv_id: b_inbox.recv_id,
        recv_auth: b_inbox.recv_auth,
        send_id: b_inbox.send_id,
        send_auth: b_inbox.send_auth,
    };
    let result = accept(
        &mut c_relay,
        &mut c_rng,
        &c_id,
        &c_spk,
        &c_pqpk,
        None,
        &c_view,
    )
    .await;
    assert!(result.is_err(), "C must not open a box sealed to B");

    server.abort();
}
