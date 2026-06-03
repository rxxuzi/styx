// `dhs` / `dhr`, `cks` / `ckr`, `hks` / `hkr`, `nhks` / `nhkr` are Signal
// §5.2 nomenclature; renaming for clippy would obscure the mapping back
// to the spec.
#![allow(clippy::similar_names)]

//! Double Ratchet session (SPEC §7, Signal header-encryption variant).
//!
//! Slices 5a–5d, in order, build:
//! 5a — symmetric KDFs and message-key derivation.
//! 5b — DH ratchet step + HE-variant key state plumbing.
//! 5c — out-of-order delivery via skipped message keys, with `MAX_SKIP`
//!      caps that bound memory under hostile traffic.
//! 5d — actual header encryption: the `(dh_pub, pn, n)` header is sealed
//!      under the sending header key `HKs`, so ratchet public keys and
//!      counters never appear on the wire (this file).
//!
//! State shape and ordering follow Signal's `RatchetInitAliceHE` /
//! `RatchetInitBobHE` / `DHRatchetHE` / `SkipMessageKeysHE` /
//! `RatchetEncryptHE` / `RatchetDecryptHE` pseudocode (see "The Double
//! Ratchet Algorithm" §5.2).
//!
//! # Header encryption + the atomic gate (slice 5d)
//!
//! [`Session::decrypt`] never mutates chain state on an unauthenticated
//! input. It first runs `DecryptHeader`: trial-HDECRYPT of the encrypted
//! header under the current receive header key `HKr` (no ratchet) and then
//! the next one `NHKr` (signals a DH ratchet step). Only once a header key
//! validly opens the header — which only a peer holding that key can
//! produce — do skipped-key search, DH ratchet, and chain advancement run.
//! A forged header fails both trial decryptions and the chain is left
//! untouched, closing the 5c desync-DoS where a tampered `dh_pub` could
//! steer the receiver into a bogus DH ratchet step.
//!
//! # Header nonce discipline (slice 5d)
//!
//! `HKs` is constant across every message of one sending chain (it only
//! rotates at a DH ratchet step), so a fixed header nonce would reuse a
//! `(key, nonce)` pair — catastrophic for the AEAD. Headers are sealed
//! with `XChaCha20-Poly1305` under a fresh random 24-byte nonce carried in
//! the [`EncryptedHeader`] envelope; the wide random nonce makes reuse
//! negligible without leaking the message counter.
//!
//! # Skipped-key indexing (slice 5d)
//!
//! The skipped-key map is keyed by `(HKr bytes, n)`. `TrySkippedMessageKeysHE`
//! trial-HDECRYPTs the encrypted header under each stored header key, so a
//! tampered `dh_pub` can no longer steer lookup.
//!
//! # `MAX_SKIP` caps (slice 5c)
//!
//! - Per-decrypt cap: `MAX_SKIP_PER_MESSAGE = 1000`. A single message
//!   that would force skipping more than this many keys is rejected
//!   (`SessionError::TooManySkipped`) before any chain advancement, so
//!   the heap cannot grow from a single huge `N` value. Same shape as
//!   Signal's `Nr + MAX_SKIP < until` check.
//! - Total cap: `MAX_SKIPPED_TOTAL = 2000`. Bounds memory across many
//!   borderline-legal decrypts so an attacker cannot slowly accumulate.
//!   When full, FIFO eviction drops the oldest stored `MessageKey`
//!   (its `ZeroizeOnDrop` zeroizes the bytes on the way out).

use std::collections::{HashMap, HashSet, VecDeque};

use rand_core::CryptoRng;
use zeroize::Zeroize;

use crate::crypto::aead::{open, seal, xopen, xseal, AeadKey, TAG_LEN, XNONCE_LEN};
use crate::crypto::dh::{X25519PublicKey, X25519SecretKey};
use crate::crypto::CryptoError;
use crate::handshake::x3dh::X3dhOutput;
use crate::ratchet::symmetric::{
    kdf_ck, kdf_rk_he, mk_to_aead, ChainKey, HeaderKey, MessageKey, RootKey,
};

/// Maximum number of message keys a single `decrypt` may skip past
/// before deriving the target key. Checked before any chain step or
/// allocation: a huge `N` value never causes a heap blow-up.
pub const MAX_SKIP_PER_MESSAGE: u32 = 1000;

/// Maximum total stored skipped message keys at any time. When full, the
/// oldest stored key is FIFO-evicted (and zeroized via `ZeroizeOnDrop`)
/// to make room for the new one. Bounds memory across borderline-legal
/// traffic.
pub const MAX_SKIPPED_TOTAL: usize = 2000;

/// Index for a stashed message key: `(receive header key bytes, n)`.
/// Lookup is by trial-HDECRYPT of the encrypted header under each stored
/// header key, so a tampered ratchet public can no longer steer it.
#[derive(Hash, Eq, PartialEq, Clone, Copy)]
struct SkipIndex {
    hk: [u8; 32],
    n: u32,
}

/// FIFO-bounded store of out-of-order message keys. Honors
/// `MAX_SKIPPED_TOTAL`: when full, the oldest entry is dropped
/// (its `MessageKey` zeroizes on Drop) to make room.
///
/// Order tracking is lazy: removes only touch the `HashMap`. The
/// `VecDeque` may briefly contain indexes that have already been
/// consumed; the eviction loop pops those stale slots without freeing
/// anything until it finds one that is still live.
///
/// The header-key bytes embedded in each [`SkipIndex`] are secret-ish
/// metadata material. They are scrubbed when an entry is removed
/// (`remove_entry` + `Zeroize`) and any residue is scrubbed on `Drop`,
/// matching the crate's zeroize discipline for the matching `HeaderKey`
/// in [`Session::hkr`].
#[derive(Default)]
struct SkippedKeys {
    map: HashMap<SkipIndex, MessageKey>,
    order: VecDeque<SkipIndex>,
}

impl SkippedKeys {
    fn insert(&mut self, idx: SkipIndex, mk: MessageKey) {
        while self.map.len() >= MAX_SKIPPED_TOTAL {
            // Walk past stale order entries (already removed via `take`).
            // The loop terminates because each pop_front shrinks `order`
            // by one and `map.len()` only decreases when we find a live
            // entry to evict.
            let Some(stale) = self.order.pop_front() else {
                break;
            };
            if let Some((mut evicted, _mk)) = self.map.remove_entry(&stale) {
                evicted.hk.zeroize(); // scrub the evicted header-key bytes
                break; // freed one slot, recheck the bound
            }
        }
        // Overwrite-or-insert. On overwrite the old MessageKey is dropped
        // (zeroized) by HashMap::insert returning the displaced value.
        if self.map.insert(idx, mk).is_none() {
            self.order.push_back(idx);
        }
    }

    fn take(&mut self, idx: &SkipIndex) -> Option<MessageKey> {
        let removed = self.map.remove_entry(idx).map(|(mut key, mk)| {
            key.hk.zeroize(); // scrub the header-key bytes we just removed
            mk
        });
        // `take` is the only operation that leaves stale entries in
        // `order` (insert pushes live entries, eviction pops them). Once
        // the stale slack exceeds the live set, compact in place — keeping
        // FIFO order so eviction still drops genuinely-oldest keys — so
        // `order` cannot grow without bound across a long-lived session.
        if removed.is_some() && self.order.len() > 2 * self.map.len() + 1 {
            let map = &self.map;
            self.order.retain(|i| map.contains_key(i));
        }
        removed
    }

    /// Signal `TrySkippedMessageKeysHE`. Trial-HDECRYPTs `enc_header`
    /// under each distinct stored header key; on the first that opens it
    /// and whose decrypted `n` matches a stored entry, removes and returns
    /// that message key.
    ///
    /// The distinct-key set bounds work: each header key is tried at most
    /// once (entries sharing a key yield the same plaintext header), so a
    /// forged header costs at most one trial-HDECRYPT per distinct stored
    /// header key — itself `<= MAX_SKIPPED_TOTAL`. There is no
    /// amplification beyond the stash cap.
    fn take_for_header(&mut self, enc_header: &EncryptedHeader) -> Option<MessageKey> {
        let mut tried: HashSet<[u8; 32]> = HashSet::new();
        let mut target: Option<SkipIndex> = None;
        for idx in self.map.keys() {
            if !tried.insert(idx.hk) {
                continue; // this header key was already trial-decrypted
            }
            let hk = HeaderKey::from_bytes(idx.hk);
            if let Some(header) = hdecrypt(&hk, enc_header) {
                let candidate = SkipIndex {
                    hk: idx.hk,
                    n: header.n,
                };
                if self.map.contains_key(&candidate) {
                    target = Some(candidate);
                    break;
                }
            }
        }
        self.take(&target?)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

impl Drop for SkippedKeys {
    fn drop(&mut self) {
        // Scrub residual header-key bytes. The `MessageKey` values zeroize
        // via their own `ZeroizeOnDrop` as the map drains.
        for (mut idx, _mk) in self.map.drain() {
            idx.hk.zeroize();
        }
        for idx in &mut self.order {
            idx.hk.zeroize();
        }
    }
}

/// Plaintext header size: 32-byte DH public key + two big-endian `u32`
/// counters. This is the HENCRYPT *input*; it never appears on the wire
/// in slice 5d — see [`ENC_HEADER_LEN`].
pub const HEADER_LEN: usize = 32 + 4 + 4;

/// On-wire size of a sealed header: random `XChaCha20` nonce + sealed
/// [`HEADER_LEN`] bytes + Poly1305 tag.
pub const ENC_HEADER_LEN: usize = XNONCE_LEN + HEADER_LEN + TAG_LEN;

/// Plaintext message header (SPEC §6 / Signal §3.4). It is the input to
/// header encryption; on the wire it travels sealed as an
/// [`EncryptedHeader`] and is never exposed in the clear.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub dh_pub: X25519PublicKey,
    /// Length of the sender's previous sending chain (Signal `PN`).
    pub pn: u32,
    /// Index of this message within the current sending chain (Signal `N`).
    pub n: u32,
}

impl Header {
    /// Canonical fixed-layout encoding sealed by HENCRYPT. Byte-exact on
    /// both sides so a round-trip reproduces the header exactly.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[..32].copy_from_slice(self.dh_pub.as_bytes());
        buf[32..36].copy_from_slice(&self.pn.to_be_bytes());
        buf[36..].copy_from_slice(&self.n.to_be_bytes());
        buf
    }

    /// Inverse of [`to_bytes`](Self::to_bytes). Total, every 40-byte input
    /// is a valid header (any 32 bytes is a valid X25519 public).
    #[must_use]
    pub fn from_bytes(buf: &[u8; HEADER_LEN]) -> Self {
        let mut dh = [0u8; 32];
        dh.copy_from_slice(&buf[..32]);
        let mut pn = [0u8; 4];
        pn.copy_from_slice(&buf[32..36]);
        let mut n = [0u8; 4];
        n.copy_from_slice(&buf[36..]);
        Self {
            dh_pub: X25519PublicKey::from_bytes(dh),
            pn: u32::from_be_bytes(pn),
            n: u32::from_be_bytes(n),
        }
    }
}

/// A header sealed under a header key (Signal HENCRYPT output). Opaque
/// wire bytes: `nonce || ciphertext || tag`, [`ENC_HEADER_LEN`] long. The
/// whole envelope is bound into the message body's AEAD AAD.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EncryptedHeader(Vec<u8>);

impl EncryptedHeader {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// Signal `HENCRYPT`. Seals the header under `hk` with a fresh random
/// 24-byte nonce — `hk` is reused across a whole sending chain, so a
/// unique nonce per header is mandatory (see module docs).
fn hencrypt<R: CryptoRng>(
    rng: &mut R,
    hk: &HeaderKey,
    header: &Header,
) -> Result<EncryptedHeader, CryptoError> {
    let mut nonce = [0u8; XNONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let key = AeadKey::from_bytes(*hk.as_bytes());
    let sealed = xseal(&key, &nonce, &[], &header.to_bytes())?;
    let mut buf = Vec::with_capacity(XNONCE_LEN + sealed.len());
    buf.extend_from_slice(&nonce);
    buf.extend_from_slice(&sealed);
    Ok(EncryptedHeader(buf))
}

/// Signal `HDECRYPT`. `None` on any failure — wrong key, wrong length,
/// or tag mismatch — so trial decryption under several keys is just a
/// chain of `?`. A forged header returns `None` under every key.
fn hdecrypt(hk: &HeaderKey, enc_header: &EncryptedHeader) -> Option<Header> {
    let bytes = enc_header.as_bytes();
    if bytes.len() != ENC_HEADER_LEN {
        return None;
    }
    let mut nonce = [0u8; XNONCE_LEN];
    nonce.copy_from_slice(&bytes[..XNONCE_LEN]);
    let key = AeadKey::from_bytes(*hk.as_bytes());
    let plaintext = xopen(&key, &nonce, &[], &bytes[XNONCE_LEN..]).ok()?;
    let buf: [u8; HEADER_LEN] = plaintext.as_slice().try_into().ok()?;
    Some(Header::from_bytes(&buf))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// Wrapped lower-level crypto failure.
    Crypto(CryptoError),
    /// Encrypt called before any sending chain has been established
    /// (responder before its first DH ratchet step).
    NoSendingChain,
    /// Decrypt called before any receiving chain has been established.
    NoReceivingChain,
    /// A single decrypt would skip more than `MAX_SKIP_PER_MESSAGE`
    /// message keys. Refused before any chain step or allocation so
    /// memory cannot blow up from a single hostile `N`. Signal's
    /// `Nr + MAX_SKIP < until` check.
    TooManySkipped { skip_count: u32, max: u32 },
    /// The encrypted header opened under neither `HKr` nor `NHKr` (and no
    /// stored skipped header key). The input is forged or for a chain we
    /// cannot reach; chain state is left completely untouched.
    HeaderUndecryptable,
}

impl From<CryptoError> for SessionError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Crypto(e) => write!(f, "session crypto failure: {e}"),
            Self::NoSendingChain => f.write_str("no sending chain established yet"),
            Self::NoReceivingChain => f.write_str("no receiving chain established yet"),
            Self::TooManySkipped { skip_count, max } => write!(
                f,
                "decrypt would skip {skip_count} message keys; refuses at MAX_SKIP_PER_MESSAGE={max}"
            ),
            Self::HeaderUndecryptable => {
                f.write_str("encrypted header opened under no known header key")
            }
        }
    }
}

impl std::error::Error for SessionError {}

/// One end of a Double Ratchet conversation.
///
/// No `Debug` derive — every field is secret material (or, in the case
/// of `dhr`, attaches to one) and printing the struct would leak.
pub struct Session {
    /// Current root key.
    rk: RootKey,
    /// Own current DH secret keypair (`DHs`).
    dhs: X25519SecretKey,
    /// Sending chain key (`CKs`).
    cks: Option<ChainKey>,
    /// Receiving chain key (`CKr`).
    ckr: Option<ChainKey>,
    /// Send counter.
    ns: u32,
    /// Receive counter.
    nr: u32,
    /// Previous sending chain length.
    pn: u32,
    /// Current send header key (`HKs`). Seals every outbound header.
    hks: Option<HeaderKey>,
    /// Current receive header key (`HKr`). Opens in-chain inbound headers.
    hkr: Option<HeaderKey>,
    /// Next send header key (becomes `HKs` after next DH ratchet step).
    nhks: Option<HeaderKey>,
    /// Next receive header key.
    nhkr: Option<HeaderKey>,
    /// Stashed message keys for out-of-order delivery (Signal `MKSKIPPED`).
    skipped: SkippedKeys,
}

impl Session {
    /// Bootstrap the initiator side ("Alice") after a successful X3DH.
    ///
    /// The initiator immediately performs the first DH ratchet step:
    /// she generates her own fresh DH keypair and combines it with the
    /// peer's published DH public key (Bob's signed prekey).
    ///
    /// # Errors
    /// `SessionError::Crypto(KdfExpand)` if HKDF refuses the 96-byte
    /// output. Cannot fail in practice.
    pub fn init_as_initiator<R: CryptoRng>(
        keys: X3dhOutput,
        peer_dh_pub: &X25519PublicKey,
        rng: &mut R,
    ) -> Result<Self, SessionError> {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let dhs = X25519SecretKey::from_bytes(seed);
        let dh_out = dhs.diffie_hellman(peer_dh_pub);
        let (rk, cks, nhks) = kdf_rk_he(&keys.root_key, &dh_out)?;
        Ok(Self {
            rk,
            dhs,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            hks: Some(keys.shared_hka),
            hkr: None,
            nhks: Some(nhks),
            nhkr: Some(keys.shared_nhkb),
            skipped: SkippedKeys::default(),
        })
    }

    /// Bootstrap the responder side ("Bob") after a successful X3DH.
    ///
    /// Bob does not perform a DH ratchet step at init; his initial `DHs`
    /// is the signed prekey's keypair (cloned out of his local
    /// [`crate::keys::prekey::SignedPrekey`]). The first DH ratchet
    /// fires on receive of the initiator's first message.
    #[must_use]
    pub fn init_as_responder(keys: X3dhOutput, own_dh_secret: X25519SecretKey) -> Self {
        Self {
            rk: keys.root_key,
            dhs: own_dh_secret,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            hks: None,
            hkr: None,
            // Per Signal §5.2: shared_nhkb becomes Bob's NHKs (next send
            // header key), shared_hka becomes Bob's NHKr (next recv).
            nhks: Some(keys.shared_nhkb),
            nhkr: Some(keys.shared_hka),
            skipped: SkippedKeys::default(),
        }
    }

    #[must_use]
    pub const fn ns(&self) -> u32 {
        self.ns
    }

    #[must_use]
    pub const fn nr(&self) -> u32 {
        self.nr
    }

    #[must_use]
    pub const fn pn(&self) -> u32 {
        self.pn
    }

    /// Encrypt `plaintext` for the peer. The header is sealed under `HKs`
    /// (Signal `RatchetEncryptHE`): the returned [`EncryptedHeader`] is
    /// opaque on the wire and is itself bound into the body's AEAD AAD.
    /// `rng` supplies the per-header nonce.
    ///
    /// # Errors
    /// - `SessionError::NoSendingChain` if called by the responder
    ///   before its first DH ratchet step has set up `CKs` / `HKs`.
    /// - `SessionError::Crypto(AeadSeal)` on AEAD failure.
    pub fn encrypt<R: CryptoRng>(
        &mut self,
        rng: &mut R,
        ad: &[u8],
        plaintext: &[u8],
    ) -> Result<(EncryptedHeader, Vec<u8>), SessionError> {
        // `CKs` and `HKs` are set together at each ratchet step, so either
        // both are present (ready to send) or neither is. Take `CKs`, then
        // restore it if `HKs` is somehow absent, so an error leaves the
        // sending chain exactly where it was.
        let Some(cks) = self.cks.take() else {
            return Err(SessionError::NoSendingChain);
        };
        let Some(hks) = self.hks.as_ref() else {
            self.cks = Some(cks);
            return Err(SessionError::NoSendingChain);
        };
        let header = Header {
            dh_pub: self.dhs.public(),
            pn: self.pn,
            n: self.ns,
        };
        // Seal the header before advancing the chain so a (practically
        // impossible) failure here leaves `CKs` untouched.
        let enc_header = hencrypt(rng, hks, &header)?;
        let (next_cks, mk) = kdf_ck(&cks);
        // Drop old CKs (zeroize) by letting `cks` fall out of scope.
        drop(cks);
        self.cks = Some(next_cks);
        self.ns = self.ns.saturating_add(1);
        let (key, nonce) = mk_to_aead(mk);
        let full_ad = build_full_ad(ad, &enc_header);
        let ciphertext = seal(&key, &nonce, &full_ad, plaintext)?;
        Ok((enc_header, ciphertext))
    }

    /// Decrypt a message (Signal `RatchetDecryptHE`).
    ///
    /// `enc_header` is opened *before* any state changes. A stashed
    /// skipped key is tried first (out-of-order delivery); otherwise the
    /// header is gated through `DecryptHeader` (trial-HDECRYPT under `HKr`
    /// then `NHKr`) and only then does the receive chain advance —
    /// possibly through a DH ratchet step, stashing intermediate message
    /// keys for later delayed deliveries. `rng` is used only inside the
    /// DH ratchet step.
    ///
    /// # Atomicity
    ///
    /// Chain mutation is gated on the header decrypting under a known
    /// header key. A forged header opens under none of them, returns
    /// `HeaderUndecryptable`, and leaves every counter and chain key
    /// untouched — closing the 5c desync `DoS`.
    ///
    /// # Errors
    /// - `SessionError::HeaderUndecryptable` if the encrypted header opens
    ///   under no skipped, current, or next header key. No state mutated.
    /// - `SessionError::TooManySkipped` when the gap between the header's
    ///   `n` (or `pn`) and the current receive counter exceeds
    ///   `MAX_SKIP_PER_MESSAGE`. Refused before any chain step or
    ///   allocation.
    /// - `SessionError::Crypto(AeadOpen)` on body AEAD tag failure.
    /// - `SessionError::NoReceivingChain` if no receive chain has been
    ///   established (would indicate an internal state bug — the DH
    ///   ratchet step always sets it).
    pub fn decrypt<R: CryptoRng>(
        &mut self,
        rng: &mut R,
        ad: &[u8],
        enc_header: &EncryptedHeader,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SessionError> {
        // (1) TrySkippedMessageKeysHE: a stashed key whose header key
        // opens this envelope recovers a delayed message without touching
        // current chain state.
        if let Some(mk) = self.skipped.take_for_header(enc_header) {
            let (key, nonce) = mk_to_aead(mk);
            let full_ad = build_full_ad(ad, enc_header);
            let plaintext = open(&key, &nonce, &full_ad, ciphertext)?;
            return Ok(plaintext);
        }

        // (2) DecryptHeader gate. Until the header opens under HKr (in
        // chain) or NHKr (DH ratchet step), the session does not move.
        let (header, dh_ratchet_needed) = self
            .decrypt_header(enc_header)
            .ok_or(SessionError::HeaderUndecryptable)?;

        // (3) On a DH ratchet step, drain the old receive chain up to
        // `header.pn` and stash those MKs so any late-arriving final
        // messages of the previous chain still decrypt.
        if dh_ratchet_needed {
            self.skip_message_keys(header.pn)?;
            self.dh_ratchet_step(rng, &header)?;
        }

        // (4) Skip forward in the current chain to `header.n`, stashing
        // intermediate keys.
        self.skip_message_keys(header.n)?;

        // (5) Derive the target MK at `self.nr == header.n`, advance the
        // chain, and AEAD-open.
        let ckr = self.ckr.take().ok_or(SessionError::NoReceivingChain)?;
        let (next_ckr, mk) = kdf_ck(&ckr);
        drop(ckr);
        self.ckr = Some(next_ckr);
        self.nr = self.nr.saturating_add(1);
        let (key, nonce) = mk_to_aead(mk);
        let full_ad = build_full_ad(ad, enc_header);
        let plaintext = open(&key, &nonce, &full_ad, ciphertext)?;
        Ok(plaintext)
    }

    /// Signal `DecryptHeader`. Trial-HDECRYPT the header under the current
    /// receive header key (`false` — same chain) then the next one
    /// (`true` — a DH ratchet step is due). `None` if neither opens it.
    /// Read-only: this is the gate, so it must not mutate state.
    fn decrypt_header(&self, enc_header: &EncryptedHeader) -> Option<(Header, bool)> {
        if let Some(hkr) = self.hkr.as_ref() {
            if let Some(header) = hdecrypt(hkr, enc_header) {
                return Some((header, false));
            }
        }
        if let Some(nhkr) = self.nhkr.as_ref() {
            if let Some(header) = hdecrypt(nhkr, enc_header) {
                return Some((header, true));
            }
        }
        None
    }

    /// Signal `SkipMessageKeysHE`. Advances the current receive chain
    /// from `self.nr` up to `until`, stashing each derived `MessageKey`
    /// indexed by `(self.hkr, self.nr)` — the header key under which those
    /// skipped messages were sealed. Capped by `MAX_SKIP_PER_MESSAGE` so a
    /// single decrypt cannot blow up the stash.
    fn skip_message_keys(&mut self, until: u32) -> Result<(), SessionError> {
        let skip_count = until.saturating_sub(self.nr);
        if skip_count > MAX_SKIP_PER_MESSAGE {
            return Err(SessionError::TooManySkipped {
                skip_count,
                max: MAX_SKIP_PER_MESSAGE,
            });
        }
        if skip_count == 0 {
            return Ok(());
        }
        // We need both a chain to advance from and a receive header key to
        // key the stash by. If either is absent we have nothing to skip
        // (Bob before his first DH ratchet step).
        let Some(hkr_bytes) = self.hkr.as_ref().map(|h| *h.as_bytes()) else {
            return Ok(());
        };
        let Some(mut ckr) = self.ckr.take() else {
            return Ok(());
        };
        while self.nr < until {
            let (next_ckr, mk) = kdf_ck(&ckr);
            // Drop the just-consumed CKr (zeroized) by replacing it.
            ckr = next_ckr;
            let idx = SkipIndex {
                hk: hkr_bytes,
                n: self.nr,
            };
            self.skipped.insert(idx, mk);
            self.nr = self.nr.saturating_add(1);
        }
        self.ckr = Some(ckr);
        Ok(())
    }

    /// Signal `DHRatchetHE` step. Rotates header keys, derives a fresh
    /// receive chain from the inbound `DHr`, generates a new own `DHs`,
    /// derives a fresh send chain. All superseded secrets (`RK`, old
    /// `CKr` / `CKs`, old `DHs`, rotated header keys) are zeroized on
    /// move.
    fn dh_ratchet_step<R: CryptoRng>(
        &mut self,
        rng: &mut R,
        header: &Header,
    ) -> Result<(), SessionError> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        // Rotate header keys: NHK -> HK. Old HK dropped (zeroized).
        self.hks = self.nhks.take();
        self.hkr = self.nhkr.take();

        // (RK', CKr, NHKr) = KDF_RK_HE(RK, DH(DHs, new DHr))
        let dh_recv = self.dhs.diffie_hellman(&header.dh_pub);
        let (rk1, ckr, nhkr) = kdf_rk_he(&self.rk, &dh_recv)?;
        self.rk = rk1;
        self.ckr = Some(ckr);
        self.nhkr = Some(nhkr);

        // New DHs. Old DHs falls out of scope on assignment, zeroized.
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        self.dhs = X25519SecretKey::from_bytes(seed);

        // (RK', CKs, NHKs) = KDF_RK_HE(RK, DH(new DHs, DHr))
        let dh_send = self.dhs.diffie_hellman(&header.dh_pub);
        let (rk2, cks, nhks) = kdf_rk_he(&self.rk, &dh_send)?;
        self.rk = rk2;
        self.cks = Some(cks);
        self.nhks = Some(nhks);
        Ok(())
    }
}

#[cfg(test)]
impl Session {
    /// Test-only snapshot of the current receive chain key. Used by the
    /// post-compromise test to confirm that an old `CKr` is unrelated to
    /// the new one after a DH ratchet step.
    pub(crate) fn snapshot_recv_chain(&self) -> Option<ChainKey> {
        self.ckr
            .as_ref()
            .map(|c| ChainKey::from_bytes(*c.as_bytes()))
    }

    /// Test-only: the session's own current ratchet DH public key.
    pub(crate) fn dhs_public(&self) -> X25519PublicKey {
        self.dhs.public()
    }

    /// Test-only: number of stashed skipped message keys.
    pub(crate) fn skipped_len(&self) -> usize {
        self.skipped.len()
    }
}

/// Bind the caller's AD and the full encrypted-header envelope into the
/// message body's AEAD AAD. Tampering with either the header or the AD
/// changes the AAD and the body open fails.
fn build_full_ad(ad: &[u8], enc_header: &EncryptedHeader) -> Vec<u8> {
    let header_bytes = enc_header.as_bytes();
    let mut buf = Vec::with_capacity(ad.len() + header_bytes.len());
    buf.extend_from_slice(ad);
    buf.extend_from_slice(header_bytes);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::x3dh;
    use crate::keys::identity::IdentityKey;
    use crate::keys::prekey::{OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey};
    use rand_core::SeedableRng;

    fn rng(seed: u8) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::from_seed([seed; 32])
    }

    struct Pair {
        alice: Session,
        bob: Session,
    }

    /// Run a full X3DH between Alice (initiator) and Bob (responder),
    /// then bootstrap two `Session`s. Returns both sides plus the
    /// auxiliary RNGs for later DH ratchet calls.
    fn handshake(seed: u8) -> Pair {
        let mut r = rng(seed);
        let alice_id = IdentityKey::generate(&mut r);
        let bob_id = IdentityKey::generate(&mut r);
        let bob_pub = bob_id.public();
        let alice_pub = alice_id.public();
        let bob_spk = SignedPrekey::generate(&mut r);
        let bob_pqpk = PqPrekey::generate(&mut r);
        let bob_otp = OneTimePrekey::generate(&mut r);
        let bundle = PrekeyBundle::issue(
            &bob_id,
            &bob_spk.public(),
            &bob_pqpk.public(),
            Some(&bob_otp.public()),
        );

        let mut r_init = rng(seed.wrapping_add(0x10));
        let init_out = x3dh::initiate(&alice_id, &bob_pub, &bundle, &mut r_init).unwrap();
        let resp_keys = x3dh::respond(
            &bob_id,
            &bob_spk,
            &bob_pqpk,
            Some(&bob_otp),
            &alice_pub,
            &init_out.message,
        )
        .unwrap();

        let mut r_alice_session = rng(seed.wrapping_add(0x20));
        let alice =
            Session::init_as_initiator(init_out.keys, &bob_spk.public().0, &mut r_alice_session)
                .unwrap();
        let bob = Session::init_as_responder(resp_keys, bob_spk.dh_secret_clone());
        Pair { alice, bob }
    }

    // (4.1) Sync: alternating A→B→A→B keeps both sides in agreement.
    // Every roundtrip causes one DH ratchet step on each side, so this
    // also exercises the DH-ratchet path repeatedly.
    #[test]
    fn agreement_across_alternating_roundtrips() {
        let mut p = handshake(0x60);
        let mut r_a = rng(0x61);
        let mut r_b = rng(0x62);

        for round in 0u8..4 {
            let pt_a = [round, b'A'];
            let (h_a, ct_a) = p.alice.encrypt(&mut r_a, b"ad", &pt_a).unwrap();
            let dec_a = p.bob.decrypt(&mut r_b, b"ad", &h_a, &ct_a).unwrap();
            assert_eq!(dec_a, pt_a);

            let pt_b = [round, b'B'];
            let (h_b, ct_b) = p.bob.encrypt(&mut r_b, b"ad", &pt_b).unwrap();
            let dec_b = p.alice.decrypt(&mut r_a, b"ad", &h_b, &ct_b).unwrap();
            assert_eq!(dec_b, pt_b);
        }
    }

    // (4.1 cont.) Multiple sends within one chain (no DH ratchet
    // between) still decrypt in order on the other side. The three sealed
    // headers also reuse the same HKs, so a fixed header nonce would be
    // catastrophic — assert the per-header nonces actually differ.
    #[test]
    fn agreement_multiple_messages_per_chain() {
        let mut p = handshake(0x63);
        let mut r_a = rng(0x52);
        let mut r_b = rng(0x64);

        let m1 = b"first";
        let m2 = b"second";
        let m3 = b"third";
        let (h1, c1) = p.alice.encrypt(&mut r_a, b"", m1).unwrap();
        let (h2, c2) = p.alice.encrypt(&mut r_a, b"", m2).unwrap();
        let (h3, c3) = p.alice.encrypt(&mut r_a, b"", m3).unwrap();
        // Distinct random nonces (first XNONCE_LEN bytes) under one HKs.
        assert_ne!(h1.as_bytes()[..XNONCE_LEN], h2.as_bytes()[..XNONCE_LEN]);
        assert_ne!(h2.as_bytes()[..XNONCE_LEN], h3.as_bytes()[..XNONCE_LEN]);
        assert_eq!(p.bob.decrypt(&mut r_b, b"", &h1, &c1).unwrap(), m1);
        assert_eq!(p.bob.decrypt(&mut r_b, b"", &h2, &c2).unwrap(), m2);
        assert_eq!(p.bob.decrypt(&mut r_b, b"", &h3, &c3).unwrap(), m3);
        assert_eq!(p.alice.ns(), 3);
        assert_eq!(p.bob.nr(), 3);
    }

    // (4.2) DH ratchet firing: when Bob sends his first reply (sealed
    // under a fresh header key derived from his new DHs), Alice's session
    // steps to a new chain. We verify Alice's recv chain key snapshot
    // before and after the ratchet differ. The HE variant detects the
    // step purely via the header key that opens the header — there is no
    // cleartext DH public to compare.
    #[test]
    fn dh_ratchet_fires_on_new_peer_dh() {
        let mut p = handshake(0x65);
        let mut r_a = rng(0x66);
        let mut r_b = rng(0x67);

        // First leg: A→B. Bob's first recv triggers his DH ratchet,
        // so afterward Bob has a CKr and a fresh DHs.
        let (h, c) = p.alice.encrypt(&mut r_a, b"", b"hello").unwrap();
        assert!(p.alice.snapshot_recv_chain().is_none());
        let _ = p.bob.decrypt(&mut r_b, b"", &h, &c).unwrap();

        // Second leg: B→A. Alice's first recv triggers her DH ratchet
        // (Bob's reply opens under Alice's NHKr, not her HKr).
        let (h2, c2) = p.bob.encrypt(&mut r_b, b"", b"hi back").unwrap();
        let _ = p.alice.decrypt(&mut r_a, b"", &h2, &c2).unwrap();

        // Now Alice has a CKr. Snapshot it.
        let alice_ckr_after_b = p
            .alice
            .snapshot_recv_chain()
            .expect("CKr set after first recv");

        // Third leg: A→B causes Bob to ratchet again (Alice's DHs
        // changed when she ratcheted). Then B→A causes Alice to
        // ratchet AGAIN.
        let (h3, c3) = p.alice.encrypt(&mut r_a, b"", b"a3").unwrap();
        let _ = p.bob.decrypt(&mut r_b, b"", &h3, &c3).unwrap();
        let (h4, c4) = p.bob.encrypt(&mut r_b, b"", b"b4").unwrap();
        let _ = p.alice.decrypt(&mut r_a, b"", &h4, &c4).unwrap();

        let alice_ckr_after_b2 = p.alice.snapshot_recv_chain().expect("CKr still set");

        // The receive chain key Alice held after Bob's first reply is
        // not the same chain key she holds after Bob's second reply —
        // the DH ratchet replaced it.
        assert_ne!(alice_ckr_after_b.as_bytes(), alice_ckr_after_b2.as_bytes());
    }

    // (4.3) Post-compromise / self-healing: a snapshot of Bob's
    // pre-ratchet CKr cannot derive the message key for a post-ratchet
    // message. (The cleanest framing of "self-healing" we can express
    // without slice 5c's skipped-key store.)
    #[test]
    fn post_compromise_old_ckr_does_not_decrypt_post_ratchet() {
        let mut p = handshake(0x68);
        let mut r_a = rng(0x69);
        let mut r_b = rng(0x6A);

        // A→B then B→A so both sides have ratcheted at least once.
        let (h1, c1) = p.alice.encrypt(&mut r_a, b"", b"a1").unwrap();
        let _ = p.bob.decrypt(&mut r_b, b"", &h1, &c1).unwrap();
        let (h2, c2) = p.bob.encrypt(&mut r_b, b"", b"b2").unwrap();
        let _ = p.alice.decrypt(&mut r_a, b"", &h2, &c2).unwrap();

        // Snapshot Alice's current CKr.
        let stolen_ckr = p.alice.snapshot_recv_chain().unwrap();

        // Now A→B→A again, which triggers another DH ratchet on Alice's
        // side when she receives B's reply.
        let (h3, c3) = p.alice.encrypt(&mut r_a, b"", b"a3").unwrap();
        let _ = p.bob.decrypt(&mut r_b, b"", &h3, &c3).unwrap();
        let (h4, c4) = p.bob.encrypt(&mut r_b, b"", b"b4").unwrap();
        let _ = p.alice.decrypt(&mut r_a, b"", &h4, &c4).unwrap();

        // The new MK Bob's message c4 would decrypt to is derived from
        // Alice's NEW CKr. Confirm the stolen old CKr yields a
        // different chain step, so an attacker holding only it cannot
        // recover the MK that opened c4.
        let (next_from_stolen, mk_from_stolen) = kdf_ck(&stolen_ckr);
        let current = p.alice.snapshot_recv_chain().unwrap();
        let (_, mk_from_current) = kdf_ck(&current);
        assert_ne!(next_from_stolen.as_bytes(), current.as_bytes());
        assert_ne!(mk_from_stolen.as_bytes(), mk_from_current.as_bytes());
    }

    // (4.4) Counters advance correctly through a sequence. Ns counts
    // sent messages in the current sending chain; PN records the
    // length of the previous sending chain when a ratchet step fires.
    #[test]
    fn counters_advance_through_send_recv_cycle() {
        let mut p = handshake(0x6B);
        let mut r_a = rng(0x6C);
        let mut r_b = rng(0x6D);

        // Alice sends 2 messages, Bob receives both. (Header counters are
        // sealed now, so we assert the session-level counters instead.)
        let (h1, c1) = p.alice.encrypt(&mut r_a, b"", b"a1").unwrap();
        let (h2, c2) = p.alice.encrypt(&mut r_a, b"", b"a2").unwrap();
        assert_eq!(p.alice.ns(), 2);
        let _ = p.bob.decrypt(&mut r_b, b"", &h1, &c1).unwrap();
        let _ = p.bob.decrypt(&mut r_b, b"", &h2, &c2).unwrap();
        assert_eq!(p.bob.nr(), 2);

        // Bob replies. His DH ratchet step recorded his Ns (0) as his PN.
        // His next send is index 0 in the new chain.
        let (h3, c3) = p.bob.encrypt(&mut r_b, b"", b"b3").unwrap();
        assert_eq!(p.bob.ns(), 1);
        // Alice's first recv triggers her DH ratchet; her PN becomes her
        // pre-ratchet Ns (2). Then she receives the message at n=0.
        let _ = p.alice.decrypt(&mut r_a, b"", &h3, &c3).unwrap();
        assert_eq!(p.alice.pn(), 2);
        assert_eq!(p.alice.nr(), 1);
    }

    // (4.5) Tamper rejection: a flipped ciphertext bit changes neither
    // the header nor the AAD-bound header, but breaks the body tag.
    #[test]
    fn rejects_tampered_ciphertext() {
        let mut p = handshake(0x6E);
        let mut r_a = rng(0x5E);
        let mut r_b = rng(0x6F);
        let (h, mut c) = p.alice.encrypt(&mut r_a, b"ad", b"plaintext").unwrap();
        c[0] ^= 0x01;
        let err = p.bob.decrypt(&mut r_b, b"ad", &h, &c).unwrap_err();
        assert!(matches!(err, SessionError::Crypto(CryptoError::AeadOpen)));
    }

    // (5d) Tampering the sealed header's ciphertext body now fails the
    // header AEAD outright: HDECRYPT returns None under both HKr and
    // NHKr, so Bob reports HeaderUndecryptable and never touches his
    // chain. (Flip a byte well past the nonce, inside the sealed region.)
    #[test]
    fn rejects_tampered_header() {
        let mut p = handshake(0x70);
        let mut r_a = rng(0x5F);
        let mut r_b = rng(0x71);
        let (h, c) = p.alice.encrypt(&mut r_a, b"", b"x").unwrap();
        let mut bytes = h.as_bytes().to_vec();
        bytes[XNONCE_LEN] ^= 0x01; // first byte of the sealed header
        let tampered = EncryptedHeader::from_bytes(bytes);
        let err = p.bob.decrypt(&mut r_b, b"", &tampered, &c).unwrap_err();
        assert!(matches!(err, SessionError::HeaderUndecryptable));
        // State untouched: Bob can still decrypt the genuine message.
        assert_eq!(p.bob.nr(), 0);
        assert_eq!(p.bob.skipped_len(), 0);
        assert_eq!(p.bob.decrypt(&mut r_b, b"", &h, &c).unwrap(), b"x");
    }

    // (5d, security) Desync-DoS closed: a fully forged header (right
    // length, random bytes) opens under no header key. Bob's counters,
    // chain keys, and stash are all left untouched, and the legitimate
    // message that follows still decrypts. This is the atomic gate the
    // 5c "Atomicity note" promised.
    #[test]
    fn forged_header_does_not_desync() {
        let mut p = handshake(0x72);
        let mut r_a = rng(0x73);
        let mut r_b = rng(0x74);

        let forged = EncryptedHeader::from_bytes(vec![0xAB; ENC_HEADER_LEN]);
        let err = p
            .bob
            .decrypt(&mut r_b, b"", &forged, b"garbage-ciphertext")
            .unwrap_err();
        assert!(matches!(err, SessionError::HeaderUndecryptable));
        assert_eq!(p.bob.nr(), 0);
        assert_eq!(p.bob.skipped_len(), 0);

        // The honest first message still arrives intact.
        let (h, c) = p.alice.encrypt(&mut r_a, b"", b"legit").unwrap();
        assert_eq!(p.bob.decrypt(&mut r_b, b"", &h, &c).unwrap(), b"legit");
        assert_eq!(p.bob.nr(), 1);
    }

    // (5d, metadata) The ratchet public key and counters are not on the
    // wire: the sealed header is exactly ENC_HEADER_LEN bytes and never
    // contains Alice's cleartext ratchet public.
    #[test]
    fn header_is_encrypted_on_wire() {
        let mut p = handshake(0x75);
        let mut r_a = rng(0x76);
        let (h, _c) = p.alice.encrypt(&mut r_a, b"", b"hi").unwrap();
        assert_eq!(h.as_bytes().len(), ENC_HEADER_LEN);
        let dh = p.alice.dhs_public();
        let needle = dh.as_bytes();
        let appears = h
            .as_bytes()
            .windows(needle.len())
            .any(|w| w == needle.as_slice());
        assert!(!appears, "cleartext ratchet public leaked into the header");
    }

    // ---- (5c) Skipped-message-key tests ----

    // (5c.1) Out-of-order delivery within the cap succeeds: Alice sends
    // m1, m2, m3; Bob receives m3, then m1, then m2. All three decrypt.
    #[test]
    fn out_of_order_within_cap_decrypts_via_stash() {
        let mut p = handshake(0x80);
        let mut r_a = rng(0x4F);
        let mut r_b = rng(0x81);
        let (h1, c1) = p.alice.encrypt(&mut r_a, b"", b"m1").unwrap();
        let (h2, c2) = p.alice.encrypt(&mut r_a, b"", b"m2").unwrap();
        let (h3, c3) = p.alice.encrypt(&mut r_a, b"", b"m3").unwrap();
        // m3 first → Bob skips and stashes MKs for n=0,1.
        assert_eq!(
            p.bob.decrypt(&mut r_b, b"", &h3, &c3).unwrap().as_slice(),
            b"m3"
        );
        assert_eq!(p.bob.skipped_len(), 2);
        // m1 next → consumes stashed MK for n=0.
        assert_eq!(
            p.bob.decrypt(&mut r_b, b"", &h1, &c1).unwrap().as_slice(),
            b"m1"
        );
        assert_eq!(p.bob.skipped_len(), 1);
        // m2 → consumes the remaining stashed MK for n=1.
        assert_eq!(
            p.bob.decrypt(&mut r_b, b"", &h2, &c2).unwrap().as_slice(),
            b"m2"
        );
        assert_eq!(p.bob.skipped_len(), 0);
    }

    // (5c.2) A header whose `n` is more than `MAX_SKIP_PER_MESSAGE` past
    // the receive counter is refused before any chain step. The header is
    // authentic (we can't forge the sealed counter), so we make Alice
    // genuinely send `MAX_SKIP + 2` messages and have Bob jump straight
    // to the last — skip = 1001 > 1000.
    #[test]
    fn rejects_huge_n_jump_beyond_max_skip() {
        let mut p = handshake(0x82);
        let mut r_a = rng(0x4E);
        let mut r_b = rng(0x83);
        let last = (MAX_SKIP_PER_MESSAGE + 1) as usize; // n of the last msg
        let mut msgs = Vec::with_capacity(last + 1);
        for _ in 0..=last {
            msgs.push(p.alice.encrypt(&mut r_a, b"", b"hi").unwrap());
        }
        let (h, c) = &msgs[last]; // header.n == MAX_SKIP_PER_MESSAGE + 1
        let err = p.bob.decrypt(&mut r_b, b"", h, c).unwrap_err();
        match err {
            SessionError::TooManySkipped { skip_count, max } => {
                assert_eq!(skip_count, MAX_SKIP_PER_MESSAGE + 1);
                assert_eq!(max, MAX_SKIP_PER_MESSAGE);
            }
            other => panic!("expected TooManySkipped, got {other:?}"),
        }
        // Critically: the cap fires before the skip loop, so no keys were
        // stashed — the memory blow-up the cap defends against never
        // happens. (Bob's one-time initial DH ratchet did run to set up
        // his receive chain, leaving nr at 0; a later in-range message
        // still decrypts, so this is a rejection, not a desync.)
        assert_eq!(p.bob.skipped_len(), 0);
        assert_eq!(p.bob.nr(), 0);
    }

    // (5c.3) DH-ratchet straddle: messages sent before Bob's ratchet
    // step still decrypt after Bob has moved on, via the
    // `header.pn`-keyed pre-ratchet skip.
    //
    // Sequence:
    //   Alice sends m1, m2 in chain A.
    //   Bob receives m1.
    //   Bob sends b1 (triggering Alice's first DH ratchet).
    //   Alice receives b1 (now on chain B from Bob's POV).
    //   Alice sends m3 (on her new chain).
    //   Bob receives m3 — this is a DH ratchet step for Bob; the
    //     skip-of-old-chain stashes the MK for Alice's m2 under
    //     (alice_dh_old, n=1).
    //   Bob now receives m2 (delayed) — looks up (alice_dh_old, 1)
    //     in his stash, decrypts.
    #[test]
    fn skipped_keys_recovered_across_dh_ratchet() {
        let mut p = handshake(0x84);
        let mut r_a = rng(0x85);
        let mut r_b = rng(0x86);
        let (h1, c1) = p.alice.encrypt(&mut r_a, b"", b"m1").unwrap();
        let (h2, c2) = p.alice.encrypt(&mut r_a, b"", b"m2").unwrap();
        assert_eq!(
            p.bob.decrypt(&mut r_b, b"", &h1, &c1).unwrap().as_slice(),
            b"m1"
        );
        let (hb, cb) = p.bob.encrypt(&mut r_b, b"", b"b1").unwrap();
        let _ = p.alice.decrypt(&mut r_a, b"", &hb, &cb).unwrap();
        let (h3, c3) = p.alice.encrypt(&mut r_a, b"", b"m3").unwrap();
        // Bob ratchets to chain B; stashes m2's MK under old DH.
        assert_eq!(
            p.bob.decrypt(&mut r_b, b"", &h3, &c3).unwrap().as_slice(),
            b"m3"
        );
        assert!(p.bob.skipped_len() >= 1);
        // m2 is now retrievable via stash.
        assert_eq!(
            p.bob.decrypt(&mut r_b, b"", &h2, &c2).unwrap().as_slice(),
            b"m2"
        );
    }

    // (5c.4) Total-cap eviction: once the stash hits
    // `MAX_SKIPPED_TOTAL`, FIFO eviction kicks in and the oldest
    // stashed keys are dropped (zeroized via `ZeroizeOnDrop`).
    //
    // Drive Alice to send `MAX_SKIPPED_TOTAL + MAX_SKIP_PER_MESSAGE`
    // messages and have Bob receive only the last one. Bob's stash
    // would grow past the total cap during the SkipMessageKeysHE
    // advance; we verify the stash stays bounded.
    //
    // We cap at `MAX_SKIPPED_TOTAL` because each `skip_message_keys`
    // call is itself capped by `MAX_SKIP_PER_MESSAGE`. To exceed the
    // TOTAL cap we need multiple receive operations. Build that by
    // delivering two intermediate messages spaced by ~`MAX_SKIP_PER_MESSAGE`.
    #[test]
    fn total_cap_evicts_oldest_when_full() {
        let mut p = handshake(0x88);
        let mut r_a = rng(0x4D);
        let mut r_b = rng(0x89);
        // Have Alice send MAX_SKIP_PER_MESSAGE * 3 messages in her
        // first chain so we can drive Bob's stash past MAX_SKIPPED_TOTAL
        // via a sequence of receives.
        let total_sends = (MAX_SKIP_PER_MESSAGE * 3) as usize;
        let mut messages = Vec::with_capacity(total_sends);
        for i in 0..total_sends {
            let pt = [u8::try_from(i & 0xff).unwrap()];
            let (h, c) = p.alice.encrypt(&mut r_a, b"", &pt).unwrap();
            messages.push((h, c, pt));
        }
        // Receive only the (MAX_SKIP - 1)-th message, then the
        // (2 * MAX_SKIP - 1)-th, then the (3 * MAX_SKIP - 1)-th.
        // The first receive stashes MAX_SKIP keys (well, MAX_SKIP - 1).
        // The second adds MAX_SKIP more, total ~ 2 * MAX_SKIP, which
        // hits MAX_SKIPPED_TOTAL=2*MAX_SKIP exactly. The third should
        // trigger eviction.
        let idxs = [
            (MAX_SKIP_PER_MESSAGE - 1) as usize,
            (2 * MAX_SKIP_PER_MESSAGE - 1) as usize,
            (3 * MAX_SKIP_PER_MESSAGE - 1) as usize,
        ];
        for &i in &idxs {
            let (h, c, pt) = &messages[i];
            let plaintext = p.bob.decrypt(&mut r_b, b"", h, c).unwrap();
            assert_eq!(plaintext.as_slice(), pt);
        }
        // Stash must not exceed the total cap.
        assert!(
            p.bob.skipped_len() <= MAX_SKIPPED_TOTAL,
            "stash {} exceeded cap {}",
            p.bob.skipped_len(),
            MAX_SKIPPED_TOTAL
        );
        // The very first stashed key (Alice's n=0) was inserted in the
        // first receive but should have been FIFO-evicted by the third.
        // Confirm Bob no longer has it: attempting to decrypt Alice's
        // m0 fails (chain has advanced past, key gone).
        let (h0, c0, _) = &messages[0];
        let err = p.bob.decrypt(&mut r_b, b"", h0, c0).unwrap_err();
        assert!(matches!(err, SessionError::Crypto(CryptoError::AeadOpen)));
    }

    // (5c.5) The previous slice's in-order tests must still pass with
    // the skipped-key machinery in place — exercised at the suite
    // level by `agreement_across_alternating_roundtrips`,
    // `agreement_multiple_messages_per_chain`, and friends. No
    // dedicated regression test needed here.
}
