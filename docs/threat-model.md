# Threat model

What Styx is trying to protect, against whom, and — just as important — what it
does **not** protect. This is an honest accounting of a work in progress, not a
guarantee.

> ⚠️ **EXPERIMENTAL — NOT AUDITED.** The cryptography has not had an independent
> review. Nothing here should be relied on to protect anything real until that
> review is done. Read the "Known gaps" section before trusting any claim above
> it.

## Goals

1. **Confidentiality + integrity of message content.** Only the two endpoints
   can read or alter a message.
2. **No identifiers.** No phone number, email, or account. An identity is a
   keypair; contacts are introduced out of band.
3. **Metadata resistance.** Servers should not learn who is talking to whom, or
   be able to build a social graph.
4. **Location hiding.** Neither peers nor relays learn each other's IP address.
5. **Post-quantum resistance now.** A "harvest now, decrypt later" adversary who
   records traffic today should not be able to decrypt it after building a
   quantum computer.
6. **Ephemerality.** By default nothing is written to disk; there is no history
   to seize.

## Adversaries considered

- **A malicious or compromised relay.** Styx relays are untrusted by design —
  anyone runs one, and you route through ones you did not choose.
- **A network observer** watching links (including the operator of a relay, or a
  passive observer of the Tor network around you).
- **Someone who seizes your device** (or a backup of it).
- **A man-in-the-middle on the out-of-band introduction** (the channel over
  which you exchange an invite).

Not in scope: an adversary who has already compromised an unlocked endpoint
(they can read what that endpoint can read), and a global passive adversary doing
traffic analysis (see Known gaps — the defense for that is not shipped yet).

## What protects what

### Message content — end-to-end encryption

Every message is encrypted end to end with a hybrid handshake (X25519 **and**
ML-KEM-768) feeding a Double Ratchet with encrypted headers. The hybrid means an
attacker must break **both** classical and post-quantum key exchange to recover a
session, so recording traffic today does not pay off later. The ratchet gives
**forward secrecy** (compromising current keys does not expose past messages) and
**post-compromise security** (the session heals after a key leak as it ratchets
forward). Relays and observers see only ciphertext.

The cryptography composes vetted primitives and follows published designs; Styx
introduces no novel algorithms. Known-answer tests pin every primitive.

### Who is talking to whom — the relay learns almost nothing

Delivery uses one-way message queues on a relay. A relay only ever sees:

- **Opaque queue IDs.** A queue has two unlinkable IDs — one to post to, one to
  retrieve from — derived so that holding one does not reveal the other. The
  relay cannot tell that a "send" queue and a "receive" queue are the same
  conversation, nor which direction pairs with which.
- **Fixed-size opaque frames.** Every frame is the same size, so the relay cannot
  infer message length or type.
- **Bearer-secret access**, not identity. Posting/retrieving presents a per-queue
  secret; the relay stores only hashes and compares them in constant time. It
  never learns an identity or a content byte.

A conversation can also route its two directions through **different relays run by
different operators**, so no single operator sees a whole exchange.

### First contact — sealed sender

The first message of a new conversation must carry the initiator's identity key
so the responder can run the handshake — and it transits an untrusted relay.
Sending that key in the clear would tell the relay who is initiating. Instead the
first-contact request is **sealed to the recipient's published keys** (a hybrid
box, also post-quantum): the relay sees only ciphertext, and only the intended
recipient can open it. An eavesdropper holding the queued frame cannot recover
the sender.

### Location — Tor onion services

All relay and peer connections run over Tor v3 onion services. The relay never
learns a client's IP; the far end is authenticated by its onion-service key, not
a certificate authority. There is **no TLS, no CA, no exit node**. Styx **fails
closed**: if Tor is unavailable, a connection to a `.onion` address errors rather
than falling back to a direct (de-anonymizing) path. (A localhost TCP transport
exists for development and is explicitly **not anonymous**; it is not the
production path.)

### Authenticity — trust on first use + safety numbers

Adding a contact from an invite is **Trust On First Use**. The invite is verified
for *integrity* (it is internally consistent and untampered), which proves the
keys travelled intact — but **not** *authenticity*: it cannot, by itself, rule
out a man-in-the-middle who substituted their own invite on the introduction
channel. Closing that gap is the **safety number**: a short fingerprint of the
identity that both parties compare **out of band** (in person, or over another
trusted channel). Until you run `styx verify` and confirm the numbers match, a
contact is shown as **unverified**. Comparing safety numbers is the only thing
that detects a first-contact MITM — do it for anyone who matters.

### Invites are one-time bearer tokens

An invite is a secret: anyone who holds it can open a conversation with you. To
limit the damage of a leaked or shared invite, an invite is **consumed on first
connection** — once one party connects, the invite can no longer open a second
conversation. Treat invites like single-use secrets and deliver them over a
channel you trust.

### Data at rest — opt-in, encrypted

By default Styx is **RAM-only**: identity, contacts, and messages never touch the
disk, and stopping the daemon forgets everything. You can opt into
**encrypted-at-rest** storage, which seals the durable state (identity and
contacts, not message history) under a passphrase: the passphrase is stretched
with Argon2id and the store is sealed with an authenticated cipher, so a stolen
disk or backup reveals nothing without the passphrase. A wrong passphrase fails
closed. **Live conversations are never persisted** — forward secrecy means old
message keys are already gone, and keeping ratchet state off disk preserves that;
a conversation simply re-handshakes after a restart.

### No phone-home

No telemetry, ever. No logging by default; the daemon writes no message content
or contact identities to disk or logs.

## Known gaps (read this)

Honesty matters more than a clean list. Today:

- **Not audited.** The composition has not had an independent cryptographic
  review. That review is the absolute precondition for any real use.
- **Traffic-analysis resistance is incomplete.** Frames are a uniform size, but
  **constant-rate cover traffic is not yet implemented**. A global passive
  adversary who can correlate timing and volume across the network may still
  infer *that* two parties are communicating and *when*, even though it cannot
  read content or see identities. Uniform size defeats length leakage; it does
  not defeat timing.
- **Long-term correlation at a single relay.** Queue rotation after first contact
  is **not yet implemented**: a conversation keeps using its bootstrap queue, so
  a relay sees one long-lived (still opaque, still unlinkable to identity) queue
  per direction. Periodic rotation to limit this is planned.
- **The introduction channel.** Authenticity depends entirely on the out-of-band
  invite exchange and the safety-number comparison. If the channel you use to
  send an invite is itself compromised and you skip the safety-number check, a
  MITM is possible. Styx cannot fix a bad introduction channel; it can only let
  you detect tampering after the fact.
- **A malicious relay can deny service.** Because access uses bearer secrets the
  relay sees on each operation, a hostile relay can drop or inject frames — a
  denial of service. It still cannot read content or identities. Signature-based
  queue authentication (so the relay never sees a usable secret) is later
  hardening.
- **First-message forward secrecy is reduced.** To make an identity restorable
  from a stored seed, bootstrap currently runs without a one-time prekey, so the
  very first message's forward secrecy rests on a medium-term key rather than a
  single-use one. Replay of a first-contact message is bounded by one-time invite
  consumption.
- **Endpoint compromise is out of scope.** If your unlocked device is
  compromised, Styx cannot protect what that device can read. For coercion there
  is a panic wipe (`styx burn`) and a duress passphrase (entering it at unlock
  wipes the store and presents a fresh empty account instead of unlocking) — but
  these do not help against a device that is already unlocked and observed.
- **Metadata you cannot hide from your own network.** That you are using Tor at
  all may be observable to your local network or ISP (use a bridge if that
  matters); Styx does not obscure it.
- **No group messaging or anonymous rate-limiting yet.** Only 1:1 conversations
  exist today.

## Trust profile, in one line

When two people compare safety numbers out of band, Styx aims for a
Signal-equivalent end-to-end guarantee, plus post-quantum hybrid key exchange,
plus onion-service location hiding and a relay that learns far less than a
conventional server — but **without**, today, the cover traffic and queue
rotation that would also defeat a global traffic-analysis adversary, and
**without** an independent audit. Use it accordingly.
