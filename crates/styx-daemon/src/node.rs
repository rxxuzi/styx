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
use rand_core::CryptoRng;
use tokio::sync::Mutex;

use styx_ipc::{Command, ContactInfo, IdInfo, Message, NodeStatus, Response, VerifyInfo};
use styx_proto::keys::{
    IdentityKey, IdentityPublicKey, OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey,
};

use crate::conn::{accept, create_inbox, initiate, queue_id_from_secret, Connection, Inbox};
use crate::invite::Invite;
use crate::ipc::{read_command, write_response, Listener};
use crate::relay::{
    create_queue, AuthSecret, QueueId, RelayError, RelayWireError, AUTH_LEN, QUEUE_ID_LEN,
};
use crate::transport::{ByteStream, TcpTransport, Transport};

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
    contacts: Vec<Contact>,
    /// Invites minted by this node, awaiting (or having consumed) a first
    /// connection. See [`PendingInvite`].
    pending_invites: Vec<PendingInvite>,
    /// Decrypted messages received since the last [`Command::Poll`], with the
    /// sender's identity. Drained by polling; never written to disk.
    incoming: Vec<(IdentityPublicKey, Vec<u8>)>,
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
            // Live commands touch the relay (async I/O) and are dispatched via
            // [`Node::handle_live`]; they never reach the pure handler.
            Command::Send { .. } | Command::Poll => Response::Error {
                message: "internal: relay command routed to the sync handler".to_string(),
            },
        }
    }

    /// Handle a command that needs relay I/O (`Send` / `Poll`). Everything else
    /// goes through the pure [`Node::handle`].
    pub async fn handle_live(&mut self, cmd: Command) -> Response {
        match cmd {
            Command::Send { contact, text } => self.send_message(&contact, &text).await,
            Command::Poll => Response::Messages(self.drain_incoming()),
            other => self.handle(other),
        }
    }

    fn status(&self) -> NodeStatus {
        NodeStatus {
            initialized: self.identity.is_some(),
            locked: self.locked,
            onion_address: self.onion_address.clone(),
            relays: self.relays.len(),
            contacts: self.contacts.len(),
            sessions: self.contacts.iter().filter(|c| c.session.is_some()).count(),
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
        // Fresh one-time send-queue secret, straight from the OS CSPRNG. This
        // is the bearer secret the invitee uses to post into our receive queue.
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret).expect("OS entropy source unavailable");
        let bundle = PrekeyBundle::issue(
            id,
            &pk.spk.public(),
            &pk.pqpk.public(),
            Some(&pk.otp.public()),
        );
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
        let mut relay = match dial_relay(&addr).await {
            Ok(s) => s,
            Err(e) => {
                return Response::Error {
                    message: format!("relay unreachable: {e}"),
                }
            }
        };
        let mut rng = os_rng();

        // Steady state: send over the live ratchet.
        if self.contacts[i].session.is_some() {
            let conn = self.contacts[i].session.as_mut().expect("checked is_some");
            return match conn.send(&mut relay, &mut rng, text.as_bytes()).await {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: format!("send failed: {e}"),
                },
            };
        }

        // First contact: we must hold an invite (i.e. we added them).
        let Some(my_id) = self.identity.as_ref() else {
            return not_initialized();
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
        let conn = match initiate(
            &mut relay,
            &mut rng,
            my_id,
            invite,
            &my_inbox,
            text.as_bytes(),
        )
        .await
        {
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
        for idx in 0..self.pending_invites.len() {
            if self.pending_invites[idx].created {
                continue;
            }
            let inbox = self.pending_invites[idx].inbox.clone();
            let Ok(mut relay) = dial_relay(addr).await else {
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
            let Ok(mut relay) = dial_relay(addr).await else {
                continue;
            };
            let mut rng = os_rng();
            // Nothing waiting yet, or a malformed/replayed frame: just skip.
            if let Ok((conn, msgs)) = accept(
                &mut relay,
                &mut rng,
                my_id,
                &pk.spk,
                &pk.pqpk,
                Some(&pk.otp),
                &inbox,
            )
            .await
            {
                accepted.push((conn, msgs));
                consumed.push(idx);
            }
        }
        for idx in consumed.into_iter().rev() {
            self.pending_invites.remove(idx);
        }
        for (conn, msgs) in accepted {
            let peer = *conn.peer_identity();
            for m in msgs {
                self.incoming.push((peer, m));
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
    }

    /// Drain established sessions, buffering decrypted plaintext. A stray or
    /// replayed frame must not kill a session, so a receive error is skipped.
    async fn drain_sessions(&mut self, addr: &str) {
        let with_session: Vec<usize> = self
            .contacts
            .iter()
            .enumerate()
            .filter(|(_, c)| c.session.is_some())
            .map(|(i, _)| i)
            .collect();
        for idx in with_session {
            let Ok(mut relay) = dial_relay(addr).await else {
                continue;
            };
            let mut rng = os_rng();
            let peer = self.contacts[idx].identity;
            let Some(conn) = self.contacts[idx].session.as_mut() else {
                continue;
            };
            if let Ok(msgs) = conn.receive(&mut relay, &mut rng).await {
                for m in msgs {
                    self.incoming.push((peer, m));
                }
            }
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

/// Dial the relay. TCP for now (the de-risk transport, §9a); §9c swaps this for
/// the onion transport with no change to the callers, which are generic over
/// [`ByteStream`].
async fn dial_relay(addr: &str) -> std::io::Result<impl ByteStream> {
    TcpTransport.dial(addr).await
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
                Command::Send { .. } | Command::Poll => node.handle_live(cmd).await,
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
