//! Daemon node state and the IPC serve loop (SPEC §16).
//!
//! `styxd` holds all key material and does all crypto; the frontend reaches it
//! only through the user-locked IPC channel ([`crate::ipc`]). This module is
//! the in-memory state ([`Node`]) plus the request/response dispatch.
//!
//! State is RAM-only for now (Styx is ephemeral by default, §14); persistence
//! (encrypted-at-rest, opt-in) is a later slice. Plaintext message content is
//! never written to disk or logs.

use std::collections::BTreeMap;
use std::sync::Arc;

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::Mutex;

use styx_ipc::{Command, IdInfo, NodeStatus, Response};
use styx_proto::keys::{IdentityKey, IdentityPublicKey};

use crate::ipc::{read_command, write_response, Listener};

/// Seed a `ChaCha20` CSPRNG from the OS entropy source.
fn os_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("OS entropy source unavailable");
    ChaCha20Rng::from_seed(seed)
}

/// In-memory daemon state. One per running `styxd`.
#[derive(Default)]
pub struct Node {
    identity: Option<IdentityKey>,
    config: BTreeMap<String, String>,
    relays: Vec<String>,
    locked: bool,
    onion_address: Option<String>,
}

impl Node {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Handle one request, producing one reply. Pure in-memory; no I/O.
    pub fn handle(&mut self, cmd: Command) -> Response {
        match cmd {
            Command::Status => Response::Status(self.status()),
            Command::Init => self.init(),
            Command::ShowId => self.show_id(),
            Command::ConfigList => Response::ConfigEntries(
                self.config
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
            Command::ConfigGet { key } => Response::ConfigValue(self.config.get(&key).cloned()),
            Command::ConfigSet { key, value } => {
                self.config.insert(key, value);
                Response::Ok
            }
            Command::ConfigUnset { key } => {
                self.config.remove(&key);
                Response::Ok
            }
            Command::RelayList => Response::Relays(self.relays.clone()),
            Command::RelayAdd { onion } => {
                if !self.relays.contains(&onion) {
                    self.relays.push(onion);
                }
                Response::Ok
            }
            Command::RelayRemove { onion } => {
                self.relays.retain(|r| r != &onion);
                Response::Ok
            }
            Command::Lock => {
                self.locked = true;
                Response::Ok
            }
            Command::Stop => Response::Ok,
        }
    }

    fn status(&self) -> NodeStatus {
        NodeStatus {
            initialized: self.identity.is_some(),
            locked: self.locked,
            onion_address: self.onion_address.clone(),
            relays: self.relays.len(),
            contacts: 0,
            sessions: 0,
        }
    }

    fn init(&mut self) -> Response {
        if self.identity.is_none() {
            let mut rng = os_rng();
            self.identity = Some(IdentityKey::generate(&mut rng));
        }
        self.show_id()
    }

    fn show_id(&self) -> Response {
        match &self.identity {
            Some(id) => Response::Id(derive_id(&id.public())),
            None => Response::Error {
                message: "not initialized — run `styx init` first".to_string(),
            },
        }
    }
}

/// Derive the human-facing Styx ID and safety number from an identity public
/// key. Both are a BLAKE3 hash of the canonical `ed ‖ x` encoding, so they bind
/// the whole identity (§4.2). The Styx ID is a short fingerprint; the safety
/// number is the longer out-of-band comparison value (§11).
fn derive_id(public: &IdentityPublicKey) -> IdInfo {
    let digest = blake3::hash(&public.to_wire());
    let bytes = digest.as_bytes();
    IdInfo {
        styx_id: format!("STYX-{}", grouped_hex(&bytes[..10])),
        safety_number: safety_number(bytes),
    }
}

/// Uppercase hex of `bytes`, grouped into 4-char blocks separated by `-`.
fn grouped_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(hex, "{b:02X}");
    }
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

/// 12 groups of 5 decimal digits, Signal-style, from the first 24 hash bytes.
fn safety_number(digest: &[u8; 32]) -> String {
    digest[..24]
        .chunks(2)
        .map(|pair| {
            // A u16 is 0..=65535, so this is always a 5-digit group.
            let n = u16::from_be_bytes([pair[0], pair[1]]);
            format!("{n:05}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Serve IPC requests until a [`Command::Stop`] is received (or a fatal accept
/// error). Each connection carries exactly one request/response, matching the
/// one-shot `styx` CLI.
///
/// # Errors
/// A fatal accept failure on the listener.
pub async fn serve(node: Arc<Mutex<Node>>, mut listener: Listener) -> std::io::Result<()> {
    loop {
        let mut stream = listener.accept().await?;
        // A short/garbage connection must not take the daemon down.
        let Ok(cmd) = read_command(&mut stream).await else {
            continue;
        };
        let stop = matches!(cmd, Command::Stop);
        let response = {
            let mut node = node.lock().await;
            node.handle(cmd)
        };
        let _ = write_response(&mut stream, &response).await;
        if stop {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_before_and_after_init() {
        let mut node = Node::new();
        assert!(matches!(
            node.handle(Command::Status),
            Response::Status(NodeStatus {
                initialized: false,
                ..
            })
        ));
        // ShowId before init is a clean error, not a panic.
        assert!(matches!(
            node.handle(Command::ShowId),
            Response::Error { .. }
        ));

        let init = node.handle(Command::Init);
        assert!(matches!(init, Response::Id(_)));
        assert!(matches!(
            node.handle(Command::Status),
            Response::Status(NodeStatus {
                initialized: true,
                ..
            })
        ));
    }

    #[test]
    fn init_is_idempotent_same_id() {
        let mut node = Node::new();
        let Response::Id(first) = node.handle(Command::Init) else {
            panic!("init")
        };
        let Response::Id(second) = node.handle(Command::Init) else {
            panic!("init")
        };
        assert_eq!(first.styx_id, second.styx_id);
        assert_eq!(first.safety_number, second.safety_number);
    }

    #[test]
    fn config_set_get_unset() {
        let mut node = Node::new();
        assert_eq!(
            node.handle(Command::ConfigGet { key: "rate".into() }),
            Response::ConfigValue(None)
        );
        assert_eq!(
            node.handle(Command::ConfigSet {
                key: "rate".into(),
                value: "10".into()
            }),
            Response::Ok
        );
        assert_eq!(
            node.handle(Command::ConfigGet { key: "rate".into() }),
            Response::ConfigValue(Some("10".into()))
        );
        assert_eq!(
            node.handle(Command::ConfigUnset { key: "rate".into() }),
            Response::Ok
        );
        assert_eq!(
            node.handle(Command::ConfigGet { key: "rate".into() }),
            Response::ConfigValue(None)
        );
    }

    #[test]
    fn relay_add_dedup_and_remove() {
        let mut node = Node::new();
        node.handle(Command::RelayAdd {
            onion: "a.onion".into(),
        });
        node.handle(Command::RelayAdd {
            onion: "a.onion".into(),
        }); // dup ignored
        node.handle(Command::RelayAdd {
            onion: "b.onion".into(),
        });
        assert_eq!(
            node.handle(Command::RelayList),
            Response::Relays(vec!["a.onion".into(), "b.onion".into()])
        );
        node.handle(Command::RelayRemove {
            onion: "a.onion".into(),
        });
        assert_eq!(
            node.handle(Command::RelayList),
            Response::Relays(vec!["b.onion".into()])
        );
    }

    #[test]
    fn lock_sets_flag() {
        let mut node = Node::new();
        node.handle(Command::Init);
        node.handle(Command::Lock);
        assert!(matches!(
            node.handle(Command::Status),
            Response::Status(NodeStatus { locked: true, .. })
        ));
    }

    #[test]
    fn safety_number_shape() {
        let mut node = Node::new();
        let Response::Id(info) = node.handle(Command::Init) else {
            panic!("init")
        };
        // 12 groups of 5 digits.
        let groups: Vec<&str> = info.safety_number.split(' ').collect();
        assert_eq!(groups.len(), 12);
        assert!(groups
            .iter()
            .all(|g| g.len() == 5 && g.chars().all(|c| c.is_ascii_digit())));
        assert!(info.styx_id.starts_with("STYX-"));
    }
}
