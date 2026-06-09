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

use std::path::PathBuf;

use base64::Engine;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rand_core::CryptoRng;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use styx_ipc::{Command, ContactInfo, FileInfo, IdInfo, Message, NodeStatus, Response, VerifyInfo};
use styx_proto::keys::{IdentityKey, IdentityPublicKey, PqPrekey, PrekeyBundle, SignedPrekey};

use crate::conn::{accept, create_inbox, initiate, queue_id_from_secret, Connection, Inbox};
use crate::invite::Invite;
use crate::ipc::{read_command, write_response, Listener};
use crate::relay::{
    create_queue, AuthSecret, QueueId, RelayError, RelayWireError, AUTH_LEN, QUEUE_ID_LEN,
};
use crate::store::{self, PersistedContact, PersistedInbox, StoreData, StoreKey, GENERATE_VERSION};
use crate::transfer::{self, AppMessage, Assemblies, Assembly};
use crate::transport::{TcpTransport, Transport};

/// Reject a file whose metadata claims more than this (256 MiB default, SPEC
/// §13), so a hostile `chunks` count cannot make us allocate unboundedly.
const MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;
const MAX_CHUNKS: u64 = MAX_FILE_SIZE / transfer::CHUNK_DATA_LEN as u64 + 1;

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

/// The node's own published long-term prekey material (§6.1). Re-derived
/// deterministically from the master seed (see [`derive_keys_from_seed`]) so it
/// survives a restart of an encrypted-at-rest node, and reused across invites.
///
/// No one-time prekey (OPK): regenerating one from the seed would *reuse* it,
/// defeating its purpose, so bootstrap runs without an OPK. The X3DH no-OPK
/// replay surface is covered instead by one-time invite consumption (see
/// [`PendingInvite`]).
struct Prekeys {
    spk: SignedPrekey,
    pqpk: PqPrekey,
}

/// Derive the identity and long-term prekeys from a 32-byte master seed, by
/// seeding a CSPRNG and running proto's `generate()` in a fixed order. This is
/// the contract recorded by [`GENERATE_VERSION`]: if proto ever changes how
/// `generate()` draws from the RNG, the derived identity changes, so the version
/// must bump and a stored node migrate. Pinned by `seed_derivation_is_stable`.
fn derive_keys_from_seed(seed: &[u8; 32]) -> (IdentityKey, Prekeys) {
    let mut rng = ChaCha20Rng::from_seed(*seed);
    let identity = IdentityKey::generate(&mut rng);
    let spk = SignedPrekey::generate(&mut rng);
    let pqpk = PqPrekey::generate(&mut rng);
    (identity, Prekeys { spk, pqpk })
}

/// A TOFU contact. Holds the peer's public identity (the Styx ID and safety
/// number are derived on demand) and, once established, the live conversation.
/// `verified` flips once the user compares the safety number out of band
/// (`styx verify`).
struct Contact {
    identity: IdentityPublicKey,
    petname: Option<String>,
    verified: bool,
    /// Present for contacts added via `styx add` (we are the initiator): the
    /// invite used to bootstrap the session on first send. `None` for contacts
    /// learned by accepting an inbound connection — there the session is
    /// established before the contact exists, so no invite is needed.
    invite: Option<Invite>,
    /// The live Double Ratchet conversation over the relay, once established.
    session: Option<Connection>,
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

/// A fully reassembled, integrity-checked incoming file held in RAM until the
/// user fetches it with `styx get`. Ephemeral — not persisted.
struct ReceivedFile {
    file_ref: String,
    from: IdentityPublicKey,
    name: String,
    data: Vec<u8>,
}

/// A receive queue this node created for an invite it minted, waiting for the
/// invitee's first connection. [`Node::poll_once`] creates it on the relay
/// lazily and accepts inbound connections on it; once a connection is accepted
/// the pending invite is dropped, so a leaked invite cannot be replayed into a
/// second session (one-time invite consumption).
struct PendingInvite {
    inbox: Inbox,
    /// Whether the queue exists on the relay yet. Minting is a pure state op
    /// (no relay I/O), so the poll loop does the create.
    created: bool,
}

/// In-memory daemon state. One per running `styxd`.
#[derive(Default)]
pub struct Node {
    identity: Option<IdentityKey>,
    prekeys: Option<Prekeys>,
    /// The root secret behind the identity + prekeys; persisted (encrypted) when
    /// the node opts into storage, so the keys can be re-derived after a restart.
    master_seed: Option<Zeroizing<[u8; 32]>>,
    contacts: Vec<Contact>,
    /// Invites minted by this node, awaiting (or having consumed) a first
    /// connection. See [`PendingInvite`].
    pending_invites: Vec<PendingInvite>,
    /// Decrypted messages received since the last [`Command::Poll`], with the
    /// sender's identity. Drained by polling; never written to disk.
    incoming: Vec<(IdentityPublicKey, Vec<u8>)>,
    /// In-progress file receptions, keyed by (peer, file id). RAM-only.
    assemblies: Assemblies,
    /// Fully received files, awaiting `styx get`. RAM-only and ephemeral.
    received_files: Vec<ReceivedFile>,
    config: BTreeMap<String, String>,
    relays: Vec<String>,
    locked: bool,
    onion_address: Option<String>,
    /// Where the encrypted-at-rest store lives. Set by the daemon at startup.
    store_path: Option<PathBuf>,
    /// The passphrase-derived key, held while the store is unlocked so re-saves
    /// skip argon2. `Some` ⟺ persistence is enabled and active.
    store_key: Option<StoreKey>,
    /// The duress guard written into the store header (a marker sealed under the
    /// duress passphrase, or random if none). `Some` whenever persistence is
    /// active; updated by `styx duress`.
    duress: Option<store::Duress>,
    /// A store file exists on disk but has not been unlocked yet (post-restart).
    /// While true the identity is absent and commands point the user at
    /// `styx unlock`.
    awaiting_unlock: bool,
    /// Bootstrapped Tor client for dialling `.onion` relays, created lazily on
    /// first onion use and reused. `tor` builds only.
    #[cfg(feature = "tor")]
    onion: Option<crate::onion::OnionTransport>,
}

impl Node {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Handle one request, producing one reply. In-memory except that a command
    /// which changes durable state re-seals the encrypted store when persistence
    /// is active (and `persist` / `unlock`, which do their own argon2 + file I/O).
    pub fn handle(&mut self, cmd: Command) -> Response {
        let persist_after = self.store_key.is_some() && is_persistent_mutator(&cmd);
        let response = self.dispatch(cmd);
        if persist_after && !matches!(response, Response::Error { .. }) {
            if let Err(e) = self.save() {
                return Response::Error {
                    message: format!("state changed but could not be saved: {e}"),
                };
            }
        }
        response
    }

    fn dispatch(&mut self, cmd: Command) -> Response {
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
            Command::Files => Response::Files(self.list_files()),
            Command::GetFile { file_ref, out } => self.get_file(&file_ref, &out),
            Command::Persist { passphrase } => self.persist(&passphrase),
            Command::Unlock { passphrase } => self.unlock(&passphrase),
            Command::SetDuress { passphrase } => self.set_duress(&passphrase),
            Command::Burn => self.burn(),
            Command::Lock => self.lock(),
            Command::Stop => Response::Ok,
            // Live commands touch the relay (async I/O) and are dispatched via
            // [`Node::handle_live`]; they never reach the pure handler.
            Command::Send { .. } | Command::Poll | Command::SendFile { .. } => Response::Error {
                message: "internal: relay command routed to the sync handler".to_string(),
            },
        }
    }

    /// Handle a command that needs relay I/O (`Send` / `SendFile` / `Poll`).
    /// Everything else goes through the pure [`Node::handle`].
    pub async fn handle_live(&mut self, cmd: Command) -> Response {
        match cmd {
            Command::Send { contact, text } => self.send_message(&contact, &text).await,
            Command::SendFile { contact, path } => self.send_file(&contact, &path).await,
            Command::Poll => Response::Messages(self.drain_incoming()),
            other => self.handle(other),
        }
    }

    fn status(&self) -> NodeStatus {
        NodeStatus {
            initialized: self.identity.is_some(),
            locked: self.locked || self.awaiting_unlock,
            onion_address: self.onion_address.clone(),
            relays: self.relays.len(),
            contacts: self.contacts.len(),
            sessions: self.contacts.iter().filter(|c| c.session.is_some()).count(),
        }
    }

    /// Tell the node where the encrypted store lives, and whether one already
    /// exists (so it starts in the awaiting-unlock state). Called once by the
    /// daemon at startup.
    pub fn prepare_store(&mut self, path: PathBuf) {
        self.awaiting_unlock = path.exists();
        self.store_path = Some(path);
    }

    /// Ensure a bootstrapped Tor client exists when `addr` selects the onion
    /// transport, returning a cheap clone for [`dial_relay`]. Bootstrapping is
    /// slow and done once; a failure returns `None` so the dial fails closed
    /// (never a clearnet fallback).
    #[cfg(feature = "tor")]
    async fn ensure_onion(&mut self, addr: &str) -> OnionHandle {
        if !is_onion_addr(addr) {
            return None;
        }
        if self.onion.is_none() {
            match crate::onion::OnionTransport::bootstrap().await {
                Ok(transport) => self.onion = Some(transport),
                Err(_) => return None,
            }
        }
        self.onion.clone()
    }

    #[cfg(not(feature = "tor"))]
    #[allow(clippy::unused_async, clippy::unused_self)]
    async fn ensure_onion(&mut self, _addr: &str) -> OnionHandle {}

    fn init(&mut self) -> Response {
        if self.awaiting_unlock {
            return self.no_identity();
        }
        if self.identity.is_none() {
            // Generate a master seed and derive the keys from it, so the identity
            // can later be persisted (we store the seed, not the secret keys) and
            // re-derived after a restart.
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(seed.as_mut()).expect("OS entropy source unavailable");
            let (identity, prekeys) = derive_keys_from_seed(&seed);
            self.identity = Some(identity);
            self.prekeys = Some(prekeys);
            self.master_seed = Some(seed);
        }
        self.show_id()
    }

    fn show_id(&self) -> Response {
        match &self.identity {
            Some(id) => Response::Id(derive_id(&id.public())),
            None => self.no_identity(),
        }
    }

    /// Enable encrypted-at-rest storage: seal the current durable state under
    /// `passphrase`. Requires an initialized, unlocked node and a known store
    /// path. The derived key is held so later saves skip argon2.
    fn persist(&mut self, passphrase: &str) -> Response {
        if self.identity.is_none() || self.master_seed.is_none() {
            return self.no_identity();
        }
        if self.store_path.is_none() {
            return Response::Error {
                message: "no store location available on this system".to_string(),
            };
        }
        let key = match StoreKey::new(passphrase.as_bytes()) {
            Ok(k) => k,
            Err(e) => {
                return Response::Error {
                    message: format!("could not derive store key: {e}"),
                }
            }
        };
        self.store_key = Some(key);
        self.duress = Some(store::Duress::none()); // no duress passphrase yet
        if let Err(e) = self.save() {
            self.store_key = None; // not actually persisted
            self.duress = None;
            return Response::Error {
                message: format!("could not write store: {e}"),
            };
        }
        Response::Ok
    }

    /// Set or clear the duress passphrase (`styx duress`). Entering it at unlock
    /// wipes the node instead of unlocking. An empty passphrase clears it.
    /// Requires an unlocked, persistent node.
    fn set_duress(&mut self, passphrase: &str) -> Response {
        if self.store_key.is_none() {
            return Response::Error {
                message: "enable persistence first: styx init --persist".to_string(),
            };
        }
        let duress = if passphrase.is_empty() {
            store::Duress::none()
        } else {
            match store::Duress::set(passphrase.as_bytes()) {
                Ok(d) => d,
                Err(e) => {
                    return Response::Error {
                        message: format!("could not set duress passphrase: {e}"),
                    }
                }
            }
        };
        self.duress = Some(duress);
        if let Err(e) = self.save() {
            return Response::Error {
                message: format!("could not write store: {e}"),
            };
        }
        Response::Ok
    }

    /// Load and decrypt the on-disk store after a restart, re-deriving the
    /// identity from the stored master seed and restoring contacts/config. If the
    /// *duress* passphrase is entered, wipe instead and present a fresh, empty
    /// node — so it looks like an unlocked account with nothing in it.
    fn unlock(&mut self, passphrase: &str) -> Response {
        let Some(path) = self.store_path.clone() else {
            return Response::Error {
                message: "no store location available on this system".to_string(),
            };
        };
        let bytes = match store::read_file(&path) {
            Ok(b) => b,
            Err(e) => {
                return Response::Error {
                    message: format!("no store to unlock: {e}"),
                }
            }
        };
        match store::open(passphrase.as_bytes(), &bytes) {
            Ok(store::Opened::Unlocked(u)) => {
                let store::UnlockedStore { data, key, duress } = *u;
                if data.generate_version != GENERATE_VERSION {
                    return Response::Error {
                        message: format!(
                            "store was written by an incompatible key-derivation version \
                             ({}, this build expects {GENERATE_VERSION}) — migration needed",
                            data.generate_version
                        ),
                    };
                }
                self.load_from(data, key, duress);
                self.awaiting_unlock = false;
                self.locked = false;
                self.show_id()
            }
            // Duress: silently wipe, then come up as a fresh empty (RAM-only)
            // identity, so a coercer sees a working but empty account.
            Ok(store::Opened::Duress) => {
                self.burn();
                self.init()
            }
            Ok(store::Opened::Wrong) => Response::Error {
                message: "wrong passphrase".to_string(),
            },
            Err(e) => Response::Error {
                message: format!("{e}"),
            },
        }
    }

    /// Kill switch (`styx burn`): irreversibly drop all secrets from RAM and
    /// delete the on-disk store. The node returns to an uninitialized state.
    fn burn(&mut self) -> Response {
        if let Some(path) = &self.store_path {
            store::delete_file(path);
        }
        // Drop every secret and all state; keep only the store path so the user
        // can `init` again. `Zeroizing`/`ZeroizeOnDrop` wipe key bytes on drop.
        self.identity = None;
        self.prekeys = None;
        self.master_seed = None;
        self.store_key = None;
        self.duress = None;
        self.contacts.clear();
        self.pending_invites.clear();
        self.incoming.clear();
        self.assemblies.clear();
        self.received_files.clear();
        self.config.clear();
        self.relays.clear();
        self.locked = false;
        self.awaiting_unlock = false;
        Response::Ok
    }

    /// Soft-lock. On a persistent node this drops the identity, seed, and store
    /// key from RAM (recoverable with `unlock`); on a RAM-only node it just sets
    /// the flag, since clearing an unpersisted identity would be irreversible.
    fn lock(&mut self) -> Response {
        if self.store_key.is_some() {
            self.identity = None;
            self.prekeys = None;
            self.master_seed = None;
            self.store_key = None;
            self.duress = None;
            self.contacts.clear();
            self.pending_invites.clear();
            self.incoming.clear();
            self.assemblies.clear();
            self.received_files.clear();
            self.awaiting_unlock = true;
        }
        self.locked = true;
        Response::Ok
    }

    /// Restore in-RAM state from a decrypted store, re-deriving keys from the
    /// seed. Malformed contact entries are skipped rather than aborting the load.
    fn load_from(&mut self, mut data: StoreData, key: StoreKey, duress: store::Duress) {
        // `StoreData` zeroizes its seed on drop, so take fields out by `mem::take`
        // rather than moving the whole value apart.
        let seed = Zeroizing::new(data.master_seed);
        let (identity, prekeys) = derive_keys_from_seed(&seed);
        self.identity = Some(identity);
        self.prekeys = Some(prekeys);
        self.master_seed = Some(seed);
        self.config = std::mem::take(&mut data.config).into_iter().collect();
        self.relays = std::mem::take(&mut data.relays);
        self.contacts = std::mem::take(&mut data.contacts)
            .into_iter()
            .filter_map(contact_from_persisted)
            .collect();
        self.pending_invites = std::mem::take(&mut data.pending_invites)
            .into_iter()
            .map(|p| PendingInvite {
                inbox: Inbox {
                    recv_id: QueueId(p.recv_id),
                    recv_auth: p.recv_auth,
                    send_id: QueueId(p.send_id),
                    send_auth: p.send_auth,
                },
                created: false,
            })
            .collect();
        self.store_key = Some(key);
        self.duress = Some(duress);
    }

    /// Re-seal the durable state to disk. No-op unless persistence is active.
    fn save(&self) -> Result<(), store::StoreError> {
        let (Some(key), Some(path), Some(seed), Some(duress)) = (
            &self.store_key,
            &self.store_path,
            &self.master_seed,
            &self.duress,
        ) else {
            return Ok(());
        };
        let data = StoreData {
            generate_version: GENERATE_VERSION,
            master_seed: **seed,
            config: self
                .config
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            relays: self.relays.clone(),
            contacts: self.contacts.iter().map(contact_to_persisted).collect(),
            pending_invites: self
                .pending_invites
                .iter()
                .map(|p| PersistedInbox {
                    recv_id: p.inbox.recv_id.0,
                    recv_auth: p.inbox.recv_auth,
                    send_id: p.inbox.send_id.0,
                    send_auth: p.inbox.send_auth,
                })
                .collect(),
        };
        let sealed = key.seal(duress, &data)?;
        store::write_file(path, &sealed)
    }

    /// The right "no identity" error: distinguishes a fresh node (run `init`)
    /// from a persistent one awaiting its passphrase (run `unlock`).
    fn no_identity(&self) -> Response {
        let message = if self.awaiting_unlock {
            "locked — run `styx unlock` with your passphrase"
        } else {
            "not initialized — run `styx init` first"
        };
        Response::Error {
            message: message.to_string(),
        }
    }

    /// Mint an invite from the node's identity + prekeys, a configured relay,
    /// and a fresh send-queue secret. Requires at least one relay (an invite
    /// with nowhere to deliver is useless).
    fn mint_invite(&mut self) -> Response {
        let (Some(id), Some(pk)) = (&self.identity, &self.prekeys) else {
            return self.no_identity();
        };
        let Some(relay) = self.relays.first().cloned() else {
            return Response::Error {
                message: "configure a relay first: styx relay add <onion>".to_string(),
            };
        };
        // Fresh one-time send-queue secret, straight from the OS CSPRNG. This
        // is the bearer secret the invitee uses to post into our receive queue.
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret).expect("OS entropy source unavailable");
        // No OPK: see `Prekeys`. Replay is bounded by one-time invite consumption.
        let bundle = PrekeyBundle::issue(id, &pk.spk.public(), &pk.pqpk.public(), None);
        let invite = match Invite::create(id, bundle, &relay, secret) {
            Ok(invite) => invite,
            Err(e) => {
                return Response::Error {
                    message: format!("could not mint invite: {e}"),
                }
            }
        };
        // Register the receive queue this invite points at. The send half is
        // the invite secret (so the invitee can post); the recv half is private
        // and used to poll. The relay-side create is done lazily by the poll
        // loop (minting itself does no I/O).
        let mut rng = os_rng();
        let inbox = invite_inbox(&secret, &mut rng);
        self.pending_invites.push(PendingInvite {
            inbox,
            created: false,
        });
        Response::Invite(INVITE_B64.encode(invite.to_wire()))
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
            invite: Some(invite),
            session: None,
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
            return self.no_identity();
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

    /// Send one text message to a contact (`styx msg`). On first use we are the
    /// initiator: create our reply queue, run X3DH over the relay, and post the
    /// message (the session is then cached on the contact). Afterwards we send
    /// over the established ratchet. A contact we only learned by *accepting* an
    /// inbound connection has a session already, so this just sends.
    async fn send_message(&mut self, query: &str, text: &str) -> Response {
        if self.locked {
            return Response::Error {
                message: "node is locked — unlock first".to_string(),
            };
        }
        let i = match self.find_contact(query) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let Some(addr) = self.relays.first().cloned() else {
            return Response::Error {
                message: "configure a relay first: styx relay add <onion>".to_string(),
            };
        };
        let onion = self.ensure_onion(&addr).await;
        let mut relay = match dial_relay(&addr, &onion).await {
            Ok(s) => s,
            Err(e) => {
                return Response::Error {
                    message: format!("relay unreachable: {e}"),
                }
            }
        };
        let mut rng = os_rng();
        // Application envelope: a chat message rides as a tagged ratchet frame,
        // so it is the same on the wire as a file chunk (§13 indistinguishability).
        let wrapped = transfer::encode_text(text.as_bytes());

        // Steady state: send over the live ratchet.
        if self.contacts[i].session.is_some() {
            let conn = self.contacts[i].session.as_mut().expect("checked is_some");
            return match conn.send(&mut relay, &mut rng, &wrapped).await {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: format!("send failed: {e}"),
                },
            };
        }

        // First contact: we must hold an invite (i.e. we added them).
        let Some(my_id) = self.identity.as_ref() else {
            return self.no_identity();
        };
        let Some(invite) = self.contacts[i].invite.as_ref() else {
            return Response::Error {
                message: "no session yet — this contact connected to us; \
                          wait for their first message before replying"
                    .to_string(),
            };
        };
        let my_inbox = match create_inbox(&mut relay, &mut rng).await {
            Ok(ib) => ib,
            Err(e) => {
                return Response::Error {
                    message: format!("could not create reply queue: {e}"),
                }
            }
        };
        let conn = match initiate(&mut relay, &mut rng, my_id, invite, &my_inbox, &wrapped).await {
            Ok(c) => c,
            Err(e) => {
                return Response::Error {
                    message: format!("could not start session: {e}"),
                }
            }
        };
        self.contacts[i].session = Some(conn);
        Response::Ok
    }

    /// One delivery cycle, driven by the daemon's background loop: create any
    /// not-yet-created invite queues on the relay, accept inbound connections on
    /// them, and drain established sessions. Decrypted plaintext is buffered for
    /// the next [`Command::Poll`]. Best-effort — a relay error on one queue is
    /// skipped, never fatal.
    pub async fn poll_once(&mut self) {
        if self.locked {
            return;
        }
        let Some(addr) = self.relays.first().cloned() else {
            return;
        };
        if self.identity.is_none() || self.prekeys.is_none() {
            return;
        }
        self.ensure_invite_queues(&addr).await;
        self.accept_pending(&addr).await;
        self.drain_sessions(&addr).await;
    }

    /// Create any pending-invite receive queues that do not yet exist on the
    /// relay (minting is a pure state op, so the queue create is deferred here).
    async fn ensure_invite_queues(&mut self, addr: &str) {
        let onion = self.ensure_onion(addr).await;
        for idx in 0..self.pending_invites.len() {
            if self.pending_invites[idx].created {
                continue;
            }
            let inbox = self.pending_invites[idx].inbox.clone();
            let Ok(mut relay) = dial_relay(addr, &onion).await else {
                continue;
            };
            let created = matches!(
                create_queue(
                    &mut relay,
                    inbox.recv_id,
                    inbox.send_id,
                    &inbox.recv_auth,
                    &inbox.send_auth,
                )
                .await,
                Ok(()) | Err(RelayWireError::Relay(RelayError::QueueExists))
            );
            if created {
                self.pending_invites[idx].created = true;
            }
        }
    }

    /// Accept inbound connections on pending invites. A successful accept
    /// consumes the invite (one-time): the pending invite is dropped and the
    /// resulting session takes over polling that same queue, so a replayed
    /// connection request afterwards has no pending invite to match and cannot
    /// open a second session.
    async fn accept_pending(&mut self, addr: &str) {
        let onion = self.ensure_onion(addr).await;
        let (Some(my_id), Some(pk)) = (self.identity.as_ref(), self.prekeys.as_ref()) else {
            return;
        };
        let mut consumed = Vec::new();
        let mut accepted: Vec<(Connection, Vec<Vec<u8>>)> = Vec::new();
        for idx in 0..self.pending_invites.len() {
            if !self.pending_invites[idx].created {
                continue;
            }
            let inbox = self.pending_invites[idx].inbox.clone();
            let Ok(mut relay) = dial_relay(addr, &onion).await else {
                continue;
            };
            let mut rng = os_rng();
            // No OPK (see `Prekeys`). Nothing waiting, or a malformed/replayed
            // frame: just skip.
            if let Ok((conn, msgs)) =
                accept(&mut relay, &mut rng, my_id, &pk.spk, &pk.pqpk, None, &inbox).await
            {
                accepted.push((conn, msgs));
                consumed.push(idx);
            }
        }
        // A new contact / consumed invite is durable state — persist it.
        let changed = !consumed.is_empty() || !accepted.is_empty();
        for idx in consumed.into_iter().rev() {
            self.pending_invites.remove(idx);
        }
        for (conn, msgs) in accepted {
            let peer = *conn.peer_identity();
            for m in msgs {
                self.ingest(peer, &m);
            }
            if let Some(c) = self
                .contacts
                .iter_mut()
                .find(|c| c.identity.to_wire() == peer.to_wire())
            {
                c.session = Some(conn);
            } else {
                self.contacts.push(Contact {
                    identity: peer,
                    petname: None,
                    verified: false,
                    invite: None,
                    session: Some(conn),
                });
            }
        }
        if changed && self.store_key.is_some() {
            let _ = self.save(); // best-effort in the background loop
        }
    }

    /// Drain established sessions, buffering decrypted plaintext. A stray or
    /// replayed frame must not kill a session, so a receive error is skipped.
    async fn drain_sessions(&mut self, addr: &str) {
        let onion = self.ensure_onion(addr).await;
        let with_session: Vec<usize> = self
            .contacts
            .iter()
            .enumerate()
            .filter(|(_, c)| c.session.is_some())
            .map(|(i, _)| i)
            .collect();
        let mut received: Vec<(IdentityPublicKey, Vec<u8>)> = Vec::new();
        for idx in with_session {
            let Ok(mut relay) = dial_relay(addr, &onion).await else {
                continue;
            };
            let mut rng = os_rng();
            let peer = self.contacts[idx].identity;
            let Some(conn) = self.contacts[idx].session.as_mut() else {
                continue;
            };
            if let Ok(msgs) = conn.receive(&mut relay, &mut rng).await {
                for m in msgs {
                    received.push((peer, m));
                }
            }
        }
        for (peer, m) in received {
            self.ingest(peer, &m);
        }
    }

    /// Route one decrypted application message: a chat text goes to the poll
    /// buffer; file frames feed reassembly, and a completed file is surfaced as
    /// a note plus an entry for `styx files` / `styx get`.
    fn ingest(&mut self, peer: IdentityPublicKey, raw: &[u8]) {
        match transfer::decode(raw) {
            Some(AppMessage::Text(text)) => self.incoming.push((peer, text)),
            Some(AppMessage::FileMeta(meta)) => {
                // Bound a hostile chunk count / size before allocating.
                if meta.size > MAX_FILE_SIZE || u64::from(meta.chunks) > MAX_CHUNKS {
                    return;
                }
                let key = (peer.to_wire().to_vec(), meta.file_id);
                let asm = Assembly::new(meta);
                if asm.is_complete() {
                    self.complete_file(peer, &key.1, &asm);
                } else {
                    self.assemblies.insert(key, asm);
                }
            }
            Some(AppMessage::FileChunk {
                file_id,
                index,
                data,
            }) => {
                let key = (peer.to_wire().to_vec(), file_id);
                let Some(asm) = self.assemblies.get_mut(&key) else {
                    return; // chunk for an unknown / already-finished file
                };
                asm.add(index, data);
                if asm.is_complete() {
                    let asm = self.assemblies.remove(&key).expect("just had it");
                    self.complete_file(peer, &file_id, &asm);
                }
            }
            None => {} // unknown tag / malformed — skip
        }
    }

    /// Finalize a received file: verify integrity, then either store it for
    /// fetching or, on a failed check, drop it. Either way leave a note in the
    /// poll buffer so the user sees what happened.
    fn complete_file(&mut self, peer: IdentityPublicKey, file_id: &[u8; 16], asm: &Assembly) {
        let name = asm.meta().name.clone();
        let reference = transfer::file_ref(file_id);
        if let Some(data) = asm.finish() {
            let note = format!(
                "[file received] {name} ({} bytes) — styx get {reference}",
                data.len()
            );
            self.received_files.push(ReceivedFile {
                file_ref: reference,
                from: peer,
                name,
                data,
            });
            self.incoming.push((peer, note.into_bytes()));
        } else {
            let note = format!("[file discarded] {name} failed its integrity check");
            self.incoming.push((peer, note.into_bytes()));
        }
    }

    /// Drain and return the messages received since the last poll.
    fn drain_incoming(&mut self) -> Vec<Message> {
        let pending = std::mem::take(&mut self.incoming);
        pending
            .into_iter()
            .map(|(peer, body)| {
                let petname = self
                    .contacts
                    .iter()
                    .find(|c| c.identity.to_wire() == peer.to_wire())
                    .and_then(|c| c.petname.clone());
                Message {
                    from_styx_id: derive_id(&peer).styx_id,
                    from_petname: petname,
                    text: String::from_utf8_lossy(&body).into_owned(),
                }
            })
            .collect()
    }

    /// Send a file to a contact over an already-established session (`styx send`).
    /// Chunks the file and posts the metadata frame plus each chunk as ordinary
    /// ratchet frames. Requires a live session — send a message first to start
    /// one.
    async fn send_file(&mut self, query: &str, path: &str) -> Response {
        if self.locked {
            return Response::Error {
                message: "node is locked — unlock first".to_string(),
            };
        }
        let i = match self.find_contact(query) {
            Ok(i) => i,
            Err(e) => return e,
        };
        if self.contacts[i].session.is_none() {
            return Response::Error {
                message: "no session yet — send a message to this contact first".to_string(),
            };
        }
        let Some(addr) = self.relays.first().cloned() else {
            return Response::Error {
                message: "configure a relay first: styx relay add <onion>".to_string(),
            };
        };

        // Read + chunk the file before any relay I/O.
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                return Response::Error {
                    message: format!("cannot read {path}: {e}"),
                }
            }
        };
        if data.len() as u64 > MAX_FILE_SIZE {
            return Response::Error {
                message: format!("file too large (max {MAX_FILE_SIZE} bytes)"),
            };
        }
        let name = std::path::Path::new(path)
            .file_name()
            .map_or_else(|| "file".to_string(), |n| n.to_string_lossy().into_owned());
        let mut file_id = [0u8; transfer::FILE_ID_LEN];
        getrandom::getrandom(&mut file_id).expect("OS entropy source unavailable");
        let (meta, chunk_frames) = transfer::prepare_file(file_id, name, &data);

        let onion = self.ensure_onion(&addr).await;
        let mut relay = match dial_relay(&addr, &onion).await {
            Ok(s) => s,
            Err(e) => {
                return Response::Error {
                    message: format!("relay unreachable: {e}"),
                }
            }
        };
        let mut rng = os_rng();
        let conn = self.contacts[i].session.as_mut().expect("checked is_some");

        if let Err(e) = conn
            .send(&mut relay, &mut rng, &transfer::encode_meta(&meta))
            .await
        {
            return Response::Error {
                message: format!("send failed (metadata): {e}"),
            };
        }
        for frame in &chunk_frames {
            if let Err(e) = conn.send(&mut relay, &mut rng, frame).await {
                return Response::Error {
                    message: format!("send failed (chunk): {e}"),
                };
            }
        }
        Response::Ok
    }

    /// Files fully received and awaiting `styx get`.
    fn list_files(&self) -> Vec<FileInfo> {
        self.received_files
            .iter()
            .map(|f| {
                let petname = self
                    .contacts
                    .iter()
                    .find(|c| c.identity.to_wire() == f.from.to_wire())
                    .and_then(|c| c.petname.clone());
                FileInfo {
                    file_ref: f.file_ref.clone(),
                    from_styx_id: derive_id(&f.from).styx_id,
                    from_petname: petname,
                    name: f.name.clone(),
                    size: f.data.len() as u64,
                }
            })
            .collect()
    }

    /// Write a received file to `out`. The file stays available for re-fetching.
    fn get_file(&self, file_ref: &str, out: &str) -> Response {
        let Some(file) = self.received_files.iter().find(|f| f.file_ref == file_ref) else {
            return Response::Error {
                message: format!("no such received file: {file_ref}"),
            };
        };
        match std::fs::write(out, &file.data) {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error {
                message: format!("cannot write {out}: {e}"),
            },
        }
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

/// Does this command change durable state (so the store must be re-sealed)?
/// `persist` / `unlock` manage the store themselves and are excluded.
fn is_persistent_mutator(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::ConfigSet { .. }
            | Command::ConfigUnset { .. }
            | Command::RelayAdd { .. }
            | Command::RelayRemove { .. }
            | Command::Invite
            | Command::ContactAdd { .. }
            | Command::ContactName { .. }
            | Command::ContactConfirm { .. }
            | Command::ContactRemove { .. }
    )
}

/// Project a contact to its persisted form (public material + local labels).
fn contact_to_persisted(c: &Contact) -> PersistedContact {
    PersistedContact {
        identity: c.identity.to_wire().to_vec(),
        petname: c.petname.clone(),
        verified: c.verified,
        invite: c.invite.as_ref().map(Invite::to_wire),
    }
}

/// Rebuild a contact from its persisted form. Returns `None` (skipping the
/// entry) if the stored public key or invite no longer parses — a corrupt entry
/// must not abort the whole load. Sessions are never persisted, so `session` is
/// always `None` here (the conversation re-handshakes on next contact).
fn contact_from_persisted(p: PersistedContact) -> Option<Contact> {
    let identity = IdentityPublicKey::from_wire(&p.identity).ok()?;
    let invite = match p.invite {
        Some(bytes) => Some(Invite::from_wire(&bytes).ok()?),
        None => None,
    };
    Some(Contact {
        identity,
        petname: p.petname,
        verified: p.verified,
        invite,
        session: None,
    })
}

/// A connection to a relay, over whichever transport the address selects: a
/// `host:port` dials TCP, a `<base32>.onion:port` dials over Tor (§9c). Both
/// satisfy [`ByteStream`](crate::transport::ByteStream), so the relay/conn code
/// is identical over either.
enum RelayStream {
    Tcp(tokio::net::TcpStream),
    // Boxed: a `DataStream` is much larger than a `TcpStream`.
    #[cfg(feature = "tor")]
    Onion(Box<arti_client::DataStream>),
}

impl tokio::io::AsyncRead for RelayStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            RelayStream::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tor")]
            RelayStream::Onion(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for RelayStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            RelayStream::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tor")]
            RelayStream::Onion(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            RelayStream::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tor")]
            RelayStream::Onion(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            RelayStream::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tor")]
            RelayStream::Onion(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A bootstrapped Tor client handle, or nothing on a non-`tor` build. The daemon
/// obtains one (cloning the cached client) before a dial loop, so a `.onion`
/// relay can be reached without re-bootstrapping or borrowing the node.
#[cfg(feature = "tor")]
type OnionHandle = Option<crate::onion::OnionTransport>;
#[cfg(not(feature = "tor"))]
type OnionHandle = ();

/// Does this relay address select the onion transport? True when the host's
/// last label is `onion` (case-insensitive); a `host:port` selects TCP.
fn is_onion_addr(addr: &str) -> bool {
    let host = addr.split(':').next().unwrap_or(addr);
    host.rsplit('.')
        .next()
        .is_some_and(|label| label.eq_ignore_ascii_case("onion"))
}

/// Dial the relay over the transport its address selects. Fails closed: a
/// `.onion` address never falls back to a clearnet path.
async fn dial_relay(addr: &str, onion: &OnionHandle) -> std::io::Result<RelayStream> {
    if is_onion_addr(addr) {
        dial_onion(addr, onion).await
    } else {
        Ok(RelayStream::Tcp(TcpTransport.dial(addr).await?))
    }
}

#[cfg(feature = "tor")]
async fn dial_onion(addr: &str, onion: &OnionHandle) -> std::io::Result<RelayStream> {
    match onion {
        Some(transport) => Ok(RelayStream::Onion(Box::new(transport.dial(addr).await?))),
        None => Err(std::io::Error::other(
            "onion relay unavailable (Tor did not bootstrap)",
        )),
    }
}

#[cfg(not(feature = "tor"))]
#[allow(clippy::unused_async)] // mirrors the tor signature
async fn dial_onion(_addr: &str, _onion: &OnionHandle) -> std::io::Result<RelayStream> {
    Err(std::io::Error::other(
        "this build has no Tor support; rebuild with --features tor for a .onion relay",
    ))
}

/// Build the receive queue an invite points at: the send half is the invite
/// secret (so the invitee can post, deriving the queue id from it), the recv
/// half is fresh and private to us.
fn invite_inbox<R: CryptoRng>(secret: &AuthSecret, rng: &mut R) -> Inbox {
    let mut recv_id = [0u8; QUEUE_ID_LEN];
    rng.fill_bytes(&mut recv_id);
    let mut recv_auth = [0u8; AUTH_LEN];
    rng.fill_bytes(&mut recv_auth);
    Inbox {
        recv_id: QueueId(recv_id),
        recv_auth,
        send_id: queue_id_from_secret(secret),
        send_auth: *secret,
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

/// How often the background delivery loop polls the relay (milliseconds).
const DELIVERY_POLL_MS: u64 = 250;

/// Background delivery: on a fixed cadence, accept inbound connections and drain
/// established sessions ([`Node::poll_once`]). Spawned by `styxd`; runs until the
/// process exits (a `Stop` command ends the serve loop and the process).
pub async fn run_delivery_loop(node: Arc<Mutex<Node>>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(DELIVERY_POLL_MS));
    loop {
        tick.tick().await;
        node.lock().await.poll_once().await;
    }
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
            match cmd {
                Command::Send { .. } | Command::Poll | Command::SendFile { .. } => {
                    node.handle_live(cmd).await
                }
                other => node.handle(other),
            }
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

    /// Drift guard for the master-seed → identity contract (the weak point of
    /// the persistence design): a fixed seed must always derive the same
    /// identity, or a stored node would re-derive a *different* identity after a
    /// proto change. If proto's `generate()` changes its RNG draw, this fails —
    /// bump [`GENERATE_VERSION`] and add a migration. Same discipline as the
    /// ML-KEM KAT drift-check.
    #[test]
    fn seed_derivation_is_stable() {
        let seed = [0x42u8; 32];
        let (id, _pk) = derive_keys_from_seed(&seed);
        let info = derive_id(&id.public());
        assert_eq!(info.styx_id, "STYX-8EA2-E56F-D1E9-B0BE-0970");
        assert_eq!(
            info.safety_number,
            "36514 58735 53737 45246 02416 33160 58442 60787 39353 20823 54736 30575"
        );
        // Re-derivation is identical.
        let (id2, _) = derive_keys_from_seed(&seed);
        assert_eq!(id.public().to_wire(), id2.public().to_wire());
    }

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
