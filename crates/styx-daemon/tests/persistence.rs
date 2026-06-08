//! Encrypted-at-rest persistence (SPEC §14): the identity and contacts survive a
//! daemon restart, sealed under a passphrase.
//!
//! Each test drives a [`Node`] through the IPC command surface, drops it (a
//! "shutdown"), then builds a fresh `Node` pointed at the same store file (a
//! "restart") and unlocks it — asserting the identity re-derives to the same
//! Styx ID and the durable state comes back. argon2 runs a few times here, so
//! these are a touch slower than the in-memory tests.

use std::path::PathBuf;

use styx_daemon::Node;
use styx_ipc::{Command, NodeStatus, Response};

fn temp_store(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("styx-test-{}-{name}.sxst", std::process::id()));
    p
}

/// Mint a valid invite from a throwaway node, to add as a contact.
fn an_invite() -> String {
    let mut inviter = Node::new();
    inviter.handle(Command::Init);
    inviter.handle(Command::RelayAdd {
        onion: "r.onion:9000".into(),
    });
    match inviter.handle(Command::Invite) {
        Response::Invite(s) => s,
        other => panic!("invite: {other:?}"),
    }
}

#[test]
fn identity_and_contacts_survive_restart() {
    let path = temp_store("restart");
    let _ = std::fs::remove_file(&path);
    let pp = "correct horse battery staple";
    let invite = an_invite();

    // ---- first run: init, persist, configure, add a contact ----
    let (styx_id, contact_id) = {
        let mut node = Node::new();
        node.prepare_store(path.clone());
        let Response::Id(id) = node.handle(Command::Init) else {
            panic!("init")
        };
        assert_eq!(
            node.handle(Command::Persist {
                passphrase: pp.into()
            }),
            Response::Ok
        );
        node.handle(Command::RelayAdd {
            onion: "myrelay:1".into(),
        });
        node.handle(Command::ConfigSet {
            key: "rate".into(),
            value: "7".into(),
        });
        let Response::Contacts(added) = node.handle(Command::ContactAdd { invite }) else {
            panic!("add")
        };
        assert_eq!(added.len(), 1);
        (id.styx_id, added[0].styx_id.clone())
    }; // node dropped — simulates shutdown

    assert!(path.exists(), "store was written to disk");

    // ---- restart: a fresh node sees the store and is locked until unlock ----
    let mut node = Node::new();
    node.prepare_store(path.clone());
    assert!(matches!(
        node.handle(Command::ShowId),
        Response::Error { .. }
    ));
    assert!(matches!(
        node.handle(Command::Status),
        Response::Status(NodeStatus {
            initialized: false,
            locked: true,
            ..
        })
    ));
    // Wrong passphrase fails closed.
    assert!(matches!(
        node.handle(Command::Unlock {
            passphrase: "wrong".into()
        }),
        Response::Error { .. }
    ));
    // Correct passphrase re-derives the same identity and restores state.
    let Response::Id(id) = node.handle(Command::Unlock {
        passphrase: pp.into(),
    }) else {
        panic!("unlock")
    };
    assert_eq!(id.styx_id, styx_id, "identity re-derived from the seed");
    assert_eq!(
        node.handle(Command::ConfigGet { key: "rate".into() }),
        Response::ConfigValue(Some("7".into()))
    );
    assert_eq!(
        node.handle(Command::RelayList),
        Response::Relays(vec!["myrelay:1".into()])
    );
    let Response::Contacts(list) = node.handle(Command::ContactList) else {
        panic!("list")
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].styx_id, contact_id);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn lock_clears_ram_then_unlock_restores() {
    let path = temp_store("lock");
    let _ = std::fs::remove_file(&path);
    let pp = "pw";

    let mut node = Node::new();
    node.prepare_store(path.clone());
    let Response::Id(id) = node.handle(Command::Init) else {
        panic!("init")
    };
    node.handle(Command::Persist {
        passphrase: pp.into(),
    });

    // Lock drops the identity from RAM (recoverable, since it is persisted).
    assert_eq!(node.handle(Command::Lock), Response::Ok);
    assert!(matches!(
        node.handle(Command::ShowId),
        Response::Error { .. }
    ));
    // Unlock brings the same identity back.
    let Response::Id(id2) = node.handle(Command::Unlock {
        passphrase: pp.into(),
    }) else {
        panic!("unlock")
    };
    assert_eq!(id.styx_id, id2.styx_id);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn ram_only_node_writes_no_file() {
    let path = temp_store("ramonly");
    let _ = std::fs::remove_file(&path);

    let mut node = Node::new();
    node.prepare_store(path.clone());
    node.handle(Command::Init);
    node.handle(Command::RelayAdd { onion: "x".into() });
    assert!(
        !path.exists(),
        "a node that never ran `persist` must not touch the disk"
    );

    let _ = std::fs::remove_file(&path);
}
