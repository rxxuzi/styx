//! File transfer end to end (SPEC §13): one node sends a file to another over an
//! untrusted relay, and it reassembles + verifies on the far side — driven
//! through the daemon's IPC command surface, like the chat test.

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;

use styx_daemon::transfer::CHUNK_DATA_LEN;
use styx_daemon::{serve_relay, Listener, Node, Relay, TcpListenerIncoming};
use styx_ipc::{Command, Response};

fn temp_path(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("styx-filetest-{}-{name}", std::process::id()));
    p
}

async fn poll(node: &Arc<Mutex<Node>>) {
    node.lock().await.poll_once().await;
}

async fn drain(node: &Arc<Mutex<Node>>) -> Vec<String> {
    match node.lock().await.handle_live(Command::Poll).await {
        Response::Messages(ms) => ms.into_iter().map(|m| m.text).collect(),
        other => panic!("expected messages, got {other:?}"),
    }
}

#[tokio::test]
async fn file_sent_and_reassembled_over_relay() {
    // relay
    let relay = Arc::new(Mutex::new(Relay::new()));
    let listener = TcpListenerIncoming::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_bg = Arc::clone(&relay);
    let server = tokio::spawn(async move {
        let _ = serve_relay(relay_bg, listener).await;
    });

    // two nodes
    let a = Arc::new(Mutex::new(Node::new()));
    let b = Arc::new(Mutex::new(Node::new()));
    for n in [&a, &b] {
        let mut g = n.lock().await;
        g.handle(Command::Init);
        g.handle(Command::RelayAdd {
            onion: addr.clone(),
        });
    }

    // B invites; A adds; A establishes the session with a chat message.
    let invite = match b.lock().await.handle(Command::Invite) {
        Response::Invite(s) => s,
        other => panic!("invite: {other:?}"),
    };
    poll(&b).await; // create the invite queue
    a.lock().await.handle(Command::ContactAdd { invite });
    assert_eq!(
        a.lock()
            .await
            .handle_live(Command::Send {
                contact: "STYX".into(),
                text: "hi".into()
            })
            .await,
        Response::Ok
    );
    poll(&b).await; // B accepts + reads "hi"
    assert_eq!(drain(&b).await, vec!["hi".to_string()]);

    // ---- A sends a multi-chunk file ----
    let payload: Vec<u8> = (0..CHUNK_DATA_LEN * 2 + 123)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let src = temp_path("src.bin");
    std::fs::write(&src, &payload).unwrap();
    assert_eq!(
        a.lock()
            .await
            .handle_live(Command::SendFile {
                contact: "STYX".into(),
                path: src.to_string_lossy().into_owned(),
            })
            .await,
        Response::Ok
    );

    // ---- B receives, reassembles, and surfaces it ----
    poll(&b).await;
    let notes = drain(&b).await;
    assert!(
        notes.iter().any(|n| n.contains("[file received]")),
        "expected a file-received note, got {notes:?}"
    );

    let files = match b.lock().await.handle(Command::Files) {
        Response::Files(f) => f,
        other => panic!("files: {other:?}"),
    };
    assert_eq!(files.len(), 1);
    let src_name = src.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(files[0].name, src_name);
    assert_eq!(usize::try_from(files[0].size).unwrap(), payload.len());

    // ---- B writes it out; bytes match exactly ----
    let dst = temp_path("dst.bin");
    assert_eq!(
        b.lock().await.handle(Command::GetFile {
            file_ref: files[0].file_ref.clone(),
            out: dst.to_string_lossy().into_owned(),
        }),
        Response::Ok
    );
    let got = std::fs::read(&dst).unwrap();
    assert_eq!(got, payload, "received file must match byte for byte");

    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
    server.abort();
}

#[tokio::test]
async fn send_file_without_session_is_rejected() {
    let mut node = Node::new();
    node.handle(Command::Init);
    node.handle(Command::RelayAdd {
        onion: "127.0.0.1:1".into(),
    });
    // No contact / no session.
    let resp = node
        .handle_live(Command::SendFile {
            contact: "ghost".into(),
            path: "whatever".into(),
        })
        .await;
    assert!(matches!(resp, Response::Error { .. }));
}
