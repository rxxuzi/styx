//! Two `styxd` nodes hold a real conversation over an untrusted relay, driven
//! entirely through the daemon's own IPC command surface (§16) — the daemon
//! layer on top of the §9b two-party flow.
//!
//! This is the usability milestone: `styx add` then `styx msg` actually deliver
//! end to end. Each node is a [`Node`] behind a mutex (as in `styxd`); the test
//! drives it with [`Command`]s and ticks the delivery cycle ([`Node::poll_once`])
//! explicitly, so the round-trip is deterministic (no sleeping on the timed
//! background loop). The relay is the same in-memory TCP relay used in 9a/9b.

use std::sync::Arc;

use tokio::sync::Mutex;

use styx_daemon::{serve_relay, Listener, Node, Relay, TcpListenerIncoming};
use styx_ipc::{Command, NodeStatus, Response};

/// Drain a node's received messages via the IPC `Poll`, returning their text.
async fn drain(node: &Arc<Mutex<Node>>) -> Vec<String> {
    match node.lock().await.handle_live(Command::Poll).await {
        Response::Messages(ms) => ms.into_iter().map(|m| m.text).collect(),
        other => panic!("expected messages, got {other:?}"),
    }
}

/// Send `text` to the single contact a node holds (queried loosely by "STYX",
/// which every Styx ID starts with).
async fn send(node: &Arc<Mutex<Node>>, text: &str) -> Response {
    node.lock()
        .await
        .handle_live(Command::Send {
            contact: "STYX".into(),
            text: text.into(),
        })
        .await
}

async fn contact_count(node: &Arc<Mutex<Node>>) -> usize {
    match node.lock().await.handle(Command::Status) {
        Response::Status(NodeStatus { contacts, .. }) => contacts,
        other => panic!("expected status, got {other:?}"),
    }
}

#[tokio::test]
async fn two_daemons_chat_over_relay() {
    // ---- untrusted relay over localhost TCP ----
    let relay = Arc::new(Mutex::new(Relay::new()));
    let listener = TcpListenerIncoming::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_bg = Arc::clone(&relay);
    let server = tokio::spawn(async move {
        let _ = serve_relay(relay_bg, listener).await;
    });

    // ---- two nodes, each initialized and pointed at the relay ----
    let a = Arc::new(Mutex::new(Node::new()));
    let b = Arc::new(Mutex::new(Node::new()));
    for n in [&a, &b] {
        let mut g = n.lock().await;
        assert!(matches!(g.handle(Command::Init), Response::Id(_)));
        assert_eq!(
            g.handle(Command::RelayAdd {
                onion: addr.clone()
            }),
            Response::Ok
        );
    }

    // ---- B mints an invite; its delivery cycle creates the receive queue ----
    let invite = match b.lock().await.handle(Command::Invite) {
        Response::Invite(s) => s,
        other => panic!("invite: {other:?}"),
    };
    b.lock().await.poll_once().await; // create the invite queue on the relay

    // ---- A adds B and sends — this bootstraps the session (X3DH) and posts ----
    assert!(matches!(
        a.lock().await.handle(Command::ContactAdd {
            invite: invite.clone()
        }),
        Response::Contacts(_)
    ));
    assert_eq!(send(&a, "hello from A").await, Response::Ok);

    // ---- B's delivery cycle accepts the connection and surfaces the message --
    b.lock().await.poll_once().await;
    assert_eq!(drain(&b).await, vec!["hello from A".to_string()]);
    // B now holds A as a contact (learned by accepting), with a live session.
    assert_eq!(contact_count(&b).await, 1);

    // ---- B replies; A reads it ----
    assert_eq!(send(&b, "hi from B").await, Response::Ok);
    a.lock().await.poll_once().await;
    assert_eq!(drain(&a).await, vec!["hi from B".to_string()]);

    // ---- several rounds each way, all over the established ratchet ----
    for i in 0..3 {
        let ta = format!("A round {i}");
        assert_eq!(send(&a, &ta).await, Response::Ok);
        b.lock().await.poll_once().await;
        assert_eq!(drain(&b).await, vec![ta]);

        let tb = format!("B round {i}");
        assert_eq!(send(&b, &tb).await, Response::Ok);
        a.lock().await.poll_once().await;
        assert_eq!(drain(&a).await, vec![tb]);
    }

    // A drained empty poll is not an error.
    a.lock().await.poll_once().await;
    assert!(drain(&a).await.is_empty());

    server.abort();
}

#[tokio::test]
async fn invite_is_consumed_on_first_connection() {
    // A leaked invite, replayed by a second party after the first connection is
    // accepted, cannot open a second session: the pending invite was consumed,
    // so the queue is now the established session's and the replayed connection
    // request is ignored.
    let relay = Arc::new(Mutex::new(Relay::new()));
    let listener = TcpListenerIncoming::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_bg = Arc::clone(&relay);
    let server = tokio::spawn(async move {
        let _ = serve_relay(relay_bg, listener).await;
    });

    let setup = |node: &Arc<Mutex<Node>>| {
        let node = Arc::clone(node);
        let addr = addr.clone();
        async move {
            let mut g = node.lock().await;
            g.handle(Command::Init);
            g.handle(Command::RelayAdd { onion: addr });
        }
    };

    let b = Arc::new(Mutex::new(Node::new()));
    let a1 = Arc::new(Mutex::new(Node::new()));
    let a2 = Arc::new(Mutex::new(Node::new()));
    setup(&b).await;
    setup(&a1).await;
    setup(&a2).await;

    let invite = match b.lock().await.handle(Command::Invite) {
        Response::Invite(s) => s,
        other => panic!("invite: {other:?}"),
    };
    b.lock().await.poll_once().await;

    // First party connects and is accepted — the invite is consumed.
    a1.lock().await.handle(Command::ContactAdd {
        invite: invite.clone(),
    });
    assert_eq!(send(&a1, "first").await, Response::Ok);
    b.lock().await.poll_once().await;
    assert_eq!(drain(&b).await, vec!["first".to_string()]);
    assert_eq!(contact_count(&b).await, 1);

    // Second party replays the same invite. Its connection request lands on the
    // now-established queue and is ignored: B gains no second contact and reads
    // no message from it.
    a2.lock().await.handle(Command::ContactAdd { invite });
    assert_eq!(send(&a2, "intruder").await, Response::Ok);
    b.lock().await.poll_once().await;
    assert!(
        drain(&b).await.is_empty(),
        "replayed invite delivers nothing"
    );
    assert_eq!(
        contact_count(&b).await,
        1,
        "no second session from a replay"
    );

    server.abort();
}
