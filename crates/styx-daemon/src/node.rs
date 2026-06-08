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

use base64::Engine;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::sync::Mutex;

use styx_ipc::{Command, ContactInfo, IdInfo, NodeStatus, Response, VerifyInfo};
use styx_proto::keys::{
    IdentityKey, IdentityPublicKey, OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey,
};

use crate::invite::Invite;
use crate::ipc::{read_command, write_response, Listener};

/// Base64 (standard alphabet) for the opaque invite string. A pragmatic
/// encoding until the `styx://invite/v1/...` form lands; the bytes are
/// [`Invite::to_wire`].
const INVITE_B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

/// Seed a `ChaCha20` CSPRNG from the OS entropy source.
fn os_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("OS entropy source unavailable");
    ChaCha20Rng::from_seed(seed)
}

/// The node's own published prekey material (§6.1). Generated once at
/// [`Node::init`] alongside the identity and reused when minting invites, so
/// every invite carries the same prekeys the node will later answer with.
struct Prekeys {
    spk: SignedPrekey,
    pqpk: PqPrekey,
    otp: OneTimePrekey,
}

/// A TOFU contact. Holds only the peer's public identity; the Styx ID and
/// safety number are derived on demand. `verified` flips once the user compares
/// the safety number out of band (`styx verify`).
struct Contact {
    identity: IdentityPublicKey,
    petname: Option<String>,
    verified: bool,
}

impl Contact {
    fn info(&self) -> ContactInfo {
        let id = derive_id(&self.identity);
        ContactInfo {
            styx_id: id.styx_id,
            petname: self.petname.clone(),
            verified: self.verified,
            safety_number: id.safety_number,
        }
    }
}

/// In-memory daemon state. One per running `styxd`.
#[derive(Default)]
pub struct Node {
    identity: Option<IdentityKey>,
    prekeys: Option<Prekeys>,
    contacts: Vec<Contact>,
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
            Command::Invite => self.mint_invite(),
            Command::ContactAdd { invite } => self.add_contact(&invite),
            Command::ContactList => {
                Response::Contacts(self.contacts.iter().map(Contact::info).collect())
            }
            Command::ContactName { contact, petname } => self.name_contact(&contact, petname),
            Command::ContactVerify { contact } => self.verify_show(&contact),
            Command::ContactConfirm {
                contact,
                safety_number,
            } => self.verify_confirm(&contact, &safety_number),
            Command::ContactRemove { contact } => self.remove_contact(&contact),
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
            contacts: self.contacts.len(),
            sessions: 0,
        }
    }

    fn init(&mut self) -> Response {
        if self.identity.is_none() {
            let mut rng = os_rng();
            self.identity = Some(IdentityKey::generate(&mut rng));
            self.prekeys = Some(Prekeys {
                spk: SignedPrekey::generate(&mut rng),
                pqpk: PqPrekey::generate(&mut rng),
                otp: OneTimePrekey::generate(&mut rng),
            });
        }
        self.show_id()
    }

    fn show_id(&self) -> Response {
        match &self.identity {
            Some(id) => Response::Id(derive_id(&id.public())),
            None => not_initialized(),
        }
    }

    /// Mint an invite from the node's identity + prekeys, a configured relay,
    /// and a fresh send-queue secret. Requires at least one relay (an invite
    /// with nowhere to deliver is useless).
    fn mint_invite(&mut self) -> Response {
        let (Some(id), Some(pk)) = (&self.identity, &self.prekeys) else {
            return not_initialized();
        };
        let Some(relay) = self.relays.first().cloned() else {
            return Response::Error {
                message: "configure a relay first: styx relay add <onion>".to_string(),
            };
        };
        // Fresh one-time send-queue secret, straight from the OS CSPRNG.
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret).expect("OS entropy source unavailable");
        let bundle = PrekeyBundle::issue(
            id,
            &pk.spk.public(),
            &pk.pqpk.public(),
            Some(&pk.otp.public()),
        );
        match Invite::create(id, bundle, &relay, secret) {
            Ok(invite) => Response::Invite(INVITE_B64.encode(invite.to_wire())),
            Err(e) => Response::Error {
                message: format!("could not mint invite: {e}"),
            },
        }
    }

    /// Add a contact from their invite (Trust On First Use). Decodes and
    /// anchors the invite on its own claimed identity — this proves integrity
    /// (the invite is self-consistent and untampered), not authenticity; the
    /// user must still compare the safety number out of band (`styx verify`),
    /// which flips `verified`.
    fn add_contact(&mut self, invite_str: &str) -> Response {
        let bytes = match INVITE_B64.decode(invite_str.trim()) {
            Ok(b) => b,
            Err(e) => {
                return Response::Error {
                    message: format!("invalid invite encoding: {e}"),
                }
            }
        };
        let invite = match Invite::from_wire(&bytes) {
            Ok(i) => i,
            Err(e) => {
                return Response::Error {
                    message: format!("invalid invite: {e}"),
                }
            }
        };
        let claimed = invite.claimed_identity();
        if let Err(e) = invite.verify_against_identity(&claimed) {
            return Response::Error {
                message: format!("invite failed verification: {e}"),
            };
        }
        if self
            .contacts
            .iter()
            .any(|c| c.identity.to_wire() == claimed.to_wire())
        {
            return Response::Error {
                message: "already a contact".to_string(),
            };
        }
        self.contacts.push(Contact {
            identity: claimed,
            petname: None,
            verified: false,
        });
        Response::Contacts(vec![self.contacts.last().expect("just pushed").info()])
    }

    fn name_contact(&mut self, query: &str, petname: String) -> Response {
        match self.find_contact(query) {
            Ok(i) => {
                self.contacts[i].petname = Some(petname);
                Response::Contacts(vec![self.contacts[i].info()])
            }
            Err(e) => e,
        }
    }

    /// Show the safety numbers to compare. Does not change state.
    fn verify_show(&self, query: &str) -> Response {
        let Some(id) = &self.identity else {
            return not_initialized();
        };
        match self.find_contact(query) {
            Ok(i) => Response::Verify(VerifyInfo {
                contact: self.contacts[i].info(),
                your_safety_number: derive_id(&id.public()).safety_number,
            }),
            Err(e) => e,
        }
    }

    /// Confirm a contact: compare the out-of-band safety number against the
    /// stored one (whitespace-insensitive) and, on an exact match, mark the
    /// contact verified.
    fn verify_confirm(&mut self, query: &str, number: &str) -> Response {
        let i = match self.find_contact(query) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let expected = derive_id(&self.contacts[i].identity).safety_number;
        if normalize(number) == normalize(&expected) {
            self.contacts[i].verified = true;
            Response::Contacts(vec![self.contacts[i].info()])
        } else {
            Response::Error {
                message: "safety number does not match — contact NOT verified".to_string(),
            }
        }
    }

    fn remove_contact(&mut self, query: &str) -> Response {
        match self.find_contact(query) {
            Ok(i) => {
                self.contacts.remove(i);
                Response::Ok
            }
            Err(e) => e,
        }
    }

    /// Resolve a contact by petname (exact) or Styx ID (case-insensitive,
    /// substring). Returns its index, or an [`Response::Error`] for no/ambiguous
    /// match (the caller returns it verbatim).
    fn find_contact(&self, query: &str) -> Result<usize, Response> {
        let q = query.trim();
        let matches: Vec<usize> = self
            .contacts
            .iter()
            .enumerate()
            .filter(|(_, c)| contact_matches(c, q))
            .map(|(i, _)| i)
            .collect();
        match matches.as_slice() {
            [] => Err(Response::Error {
                message: format!("no such contact: {q}"),
            }),
            [i] => Ok(*i),
            _ => Err(Response::Error {
                message: format!("ambiguous: {q} matches {} contacts", matches.len()),
            }),
        }
    }
}

/// The "not initialized" error, shared by every command that needs the identity.
fn not_initialized() -> Response {
    Response::Error {
        message: "not initialized — run `styx init` first".to_string(),
    }
}

/// Strip all whitespace, for whitespace-insensitive safety-number comparison.
fn normalize(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Does `contact` match a CLI query? Petname exact, or Styx ID
/// case-insensitive substring (so a short prefix or the grouped hex both work).
fn contact_matches(contact: &Contact, query: &str) -> bool {
    if contact.petname.as_deref() == Some(query) {
        return true;
    }
    let styx_id = derive_id(&contact.identity).styx_id;
    styx_id
        .to_ascii_uppercase()
        .contains(&query.to_ascii_uppercase())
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

    /// Stand up an initialized node with one relay and return (node, its minted
    /// invite string, its own `IdInfo`).
    fn inviter() -> (Node, String, IdInfo) {
        let mut node = Node::new();
        let Response::Id(id) = node.handle(Command::Init) else {
            panic!("init")
        };
        node.handle(Command::RelayAdd {
            onion: "relay.onion:9150".into(),
        });
        let Response::Invite(invite) = node.handle(Command::Invite) else {
            panic!("mint invite")
        };
        (node, invite, id)
    }

    #[test]
    fn mint_invite_needs_relay_and_init() {
        // No init.
        let mut node = Node::new();
        assert!(matches!(
            node.handle(Command::Invite),
            Response::Error { .. }
        ));
        // Init but no relay.
        node.handle(Command::Init);
        assert!(matches!(
            node.handle(Command::Invite),
            Response::Error { .. }
        ));
        // Init + relay → an invite.
        node.handle(Command::RelayAdd {
            onion: "r.onion".into(),
        });
        assert!(matches!(node.handle(Command::Invite), Response::Invite(_)));
    }

    #[test]
    fn add_contact_is_tofu_unverified() {
        let (_inv, invite, inviter_id) = inviter();
        let mut me = Node::new();
        me.handle(Command::Init);

        let Response::Contacts(added) = me.handle(Command::ContactAdd { invite }) else {
            panic!("add")
        };
        assert_eq!(added.len(), 1);
        assert!(!added[0].verified, "new contact starts unverified (TOFU)");
        // The contact's fingerprint is the inviter's identity.
        assert_eq!(added[0].styx_id, inviter_id.styx_id);
        assert_eq!(added[0].safety_number, inviter_id.safety_number);

        // It shows up in the list and bumps the status count.
        let Response::Contacts(list) = me.handle(Command::ContactList) else {
            panic!("list")
        };
        assert_eq!(list.len(), 1);
        assert!(matches!(
            me.handle(Command::Status),
            Response::Status(NodeStatus { contacts: 1, .. })
        ));
    }

    #[test]
    fn duplicate_add_is_rejected() {
        let (_inv, invite, _id) = inviter();
        let mut me = Node::new();
        me.handle(Command::Init);
        assert!(matches!(
            me.handle(Command::ContactAdd {
                invite: invite.clone()
            }),
            Response::Contacts(_)
        ));
        assert!(matches!(
            me.handle(Command::ContactAdd { invite }),
            Response::Error { .. }
        ));
    }

    #[test]
    fn garbage_invite_is_rejected_not_added() {
        let mut me = Node::new();
        me.handle(Command::Init);
        assert!(matches!(
            me.handle(Command::ContactAdd {
                invite: "not base64 !!!".into()
            }),
            Response::Error { .. }
        ));
        // Valid base64 but not an invite.
        assert!(matches!(
            me.handle(Command::ContactAdd {
                invite: INVITE_B64.encode([0u8; 64])
            }),
            Response::Error { .. }
        ));
    }

    #[test]
    fn verify_show_then_confirm_flips_verified() {
        let (_inv, invite, inviter_id) = inviter();
        let mut me = Node::new();
        me.handle(Command::Init);
        me.handle(Command::ContactAdd { invite });

        // Show exposes both safety numbers and does not change state.
        let Response::Verify(v) = me.handle(Command::ContactVerify {
            contact: inviter_id.styx_id.clone(),
        }) else {
            panic!("verify show")
        };
        assert_eq!(v.contact.safety_number, inviter_id.safety_number);
        assert!(!v.contact.verified);

        // A wrong number does NOT verify.
        assert!(matches!(
            me.handle(Command::ContactConfirm {
                contact: inviter_id.styx_id.clone(),
                safety_number: "00000 00000".into(),
            }),
            Response::Error { .. }
        ));
        let Response::Contacts(list) = me.handle(Command::ContactList) else {
            panic!("list")
        };
        assert!(!list[0].verified, "still unverified after a bad compare");

        // The correct number (even with odd spacing) flips it to verified.
        let spaced = format!("  {}  ", inviter_id.safety_number);
        let Response::Contacts(now) = me.handle(Command::ContactConfirm {
            contact: inviter_id.styx_id.clone(),
            safety_number: spaced,
        }) else {
            panic!("confirm")
        };
        assert!(now[0].verified, "matching number verifies the contact");
    }

    #[test]
    fn name_then_find_by_petname_and_remove() {
        let (_inv, invite, inviter_id) = inviter();
        let mut me = Node::new();
        me.handle(Command::Init);
        me.handle(Command::ContactAdd { invite });

        // Name by Styx ID, then look the contact up by petname.
        assert!(matches!(
            me.handle(Command::ContactName {
                contact: inviter_id.styx_id.clone(),
                petname: "alice".into(),
            }),
            Response::Contacts(_)
        ));
        let Response::Verify(v) = me.handle(Command::ContactVerify {
            contact: "alice".into(),
        }) else {
            panic!("find by petname")
        };
        assert_eq!(v.contact.petname.as_deref(), Some("alice"));

        // Remove, then it is gone.
        assert_eq!(
            me.handle(Command::ContactRemove {
                contact: "alice".into()
            }),
            Response::Ok
        );
        let Response::Contacts(list) = me.handle(Command::ContactList) else {
            panic!("list")
        };
        assert!(list.is_empty());
    }

    #[test]
    fn unknown_contact_is_a_clean_error() {
        let mut me = Node::new();
        me.handle(Command::Init);
        assert!(matches!(
            me.handle(Command::ContactVerify {
                contact: "ghost".into()
            }),
            Response::Error { .. }
        ));
        assert!(matches!(
            me.handle(Command::ContactRemove {
                contact: "ghost".into()
            }),
            Response::Error { .. }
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
