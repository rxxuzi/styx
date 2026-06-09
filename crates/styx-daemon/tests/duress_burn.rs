//! Panic wipe: `burn` (kill switch) and the duress passphrase (entering it at
//! unlock wipes instead of unlocking). Drives a [`Node`] through the IPC surface
//! against a temp store file. argon2 runs a few times, so these are a touch slow.

use std::path::PathBuf;

use styx_daemon::Node;
use styx_ipc::{Command, NodeStatus, Response};

fn temp_store(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("styx-duress-{}-{name}.sxst", std::process::id()));
    p
}

/// A valid invite from a throwaway node, to add as a contact.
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

fn contacts(node: &mut Node) -> usize {
    match node.handle(Command::Status) {
        Response::Status(NodeStatus { contacts, .. }) => contacts,
        other => panic!("status: {other:?}"),
    }
}

#[test]
fn burn_wipes_identity_and_store() {
    let path = temp_store("burn");
    let _ = std::fs::remove_file(&path);

    let mut node = Node::new();
    node.prepare_store(path.clone());
    node.handle(Command::Init);
    assert_eq!(
        node.handle(Command::Persist {
            passphrase: "pw".into()
        }),
        Response::Ok
    );
    node.handle(Command::ContactAdd {
        invite: an_invite(),
    });
    assert!(path.exists(), "store written");
    assert_eq!(contacts(&mut node), 1);

    assert_eq!(node.handle(Command::Burn), Response::Ok);
    assert!(!path.exists(), "store file is gone after burn");
    assert!(
        matches!(
            node.handle(Command::Status),
            Response::Status(NodeStatus {
                initialized: false,
                ..
            })
        ),
        "node is uninitialized after burn"
    );
}

#[test]
fn duress_passphrase_wipes_and_presents_fresh_account() {
    let path = temp_store("duress");
    let _ = std::fs::remove_file(&path);

    // First run: persist, set a duress passphrase, add a contact.
    let real_id = {
        let mut node = Node::new();
        node.prepare_store(path.clone());
        let Response::Id(id) = node.handle(Command::Init) else {
            panic!("init")
        };
        node.handle(Command::Persist {
            passphrase: "real".into(),
        });
        node.handle(Command::SetDuress {
            passphrase: "panic".into(),
        });
        node.handle(Command::ContactAdd {
            invite: an_invite(),
        });
        id.styx_id
    };

    // Restart and enter the *duress* passphrase: it must wipe, then come up as a
    // fresh empty account (a working but different identity, no contacts).
    let mut node = Node::new();
    node.prepare_store(path.clone());
    let Response::Id(fresh) = node.handle(Command::Unlock {
        passphrase: "panic".into(),
    }) else {
        panic!("duress unlock should present a fresh identity")
    };
    assert_ne!(fresh.styx_id, real_id, "duress yields a different identity");
    assert!(!path.exists(), "duress deleted the real store");
    assert_eq!(contacts(&mut node), 0, "the fresh account has no contacts");
}

#[test]
fn real_passphrase_still_works_with_duress_set() {
    let path = temp_store("coexist");
    let _ = std::fs::remove_file(&path);

    let real_id = {
        let mut node = Node::new();
        node.prepare_store(path.clone());
        let Response::Id(id) = node.handle(Command::Init) else {
            panic!("init")
        };
        node.handle(Command::Persist {
            passphrase: "real".into(),
        });
        node.handle(Command::SetDuress {
            passphrase: "panic".into(),
        });
        node.handle(Command::ContactAdd {
            invite: an_invite(),
        });
        id.styx_id
    };

    // A wrong, non-duress passphrase errors and leaves the store intact.
    let mut node = Node::new();
    node.prepare_store(path.clone());
    assert!(matches!(
        node.handle(Command::Unlock {
            passphrase: "nope".into()
        }),
        Response::Error { .. }
    ));
    assert!(path.exists(), "a wrong passphrase must not wipe");

    // The real passphrase unlocks normally and restores the contact.
    let Response::Id(id) = node.handle(Command::Unlock {
        passphrase: "real".into(),
    }) else {
        panic!("real unlock")
    };
    assert_eq!(id.styx_id, real_id);
    assert_eq!(contacts(&mut node), 1);

    let _ = std::fs::remove_file(&path);
}
