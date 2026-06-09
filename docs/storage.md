# Storage

Styx is RAM-only by default: nothing about your identity, contacts, or messages
touches the disk. You can opt into **encrypted-at-rest** storage so your
identity and contact list survive a daemon restart, sealed under a passphrase.

## RAM-only (default)

With no store, `styxd` holds everything in memory. Stopping the daemon (or
`styx lock` on a RAM-only node) forgets the identity — there is nothing to
recover, and nothing on disk to seize. Message history is never written either
way.

## Encrypted-at-rest (opt-in)

    styx init --persist        create an identity and enable persistence
    styx unlock [passphrase]   after a restart, decrypt the store
    styx lock                  drop the in-RAM keys (recoverable with unlock)

`styx init --persist` asks for a passphrase (twice, never echoed) and writes an
encrypted store file. On a later start the daemon finds the store and waits:
commands report "locked" until you run `styx unlock`. `styx lock` clears the
identity and keys from RAM without deleting the file, so `styx unlock` brings
them back.

### What is stored

- A 32-byte **master seed**. Your identity and long-term prekeys are *derived*
  from it, not stored directly — the protocol core never exposes secret-key
  bytes, so we persist the seed they were generated from and re-derive the keys
  on unlock.
- Contacts: their public fingerprint (Styx ID / safety number), your petname for
  them, the verified flag, and the invite used to reach them.
- Your config and relay list, and any outstanding invites you have minted.

### What is NOT stored

- Live conversations (the Double Ratchet session state). These are ephemeral by
  design: forward secrecy means old message keys are already gone, and keeping
  them off disk preserves that. After a restart a conversation simply
  re-handshakes on the next message.
- Message content. It is never written to disk, in either storage mode.

### How it is sealed

The passphrase is stretched with **Argon2id** (64 MiB memory, 3 iterations) over
a random salt, producing a key that seals the whole store with
**XChaCha20-Poly1305** under a random nonce. Layout:

    magic ‖ format-version ‖ salt ‖ nonce ‖ ciphertext ‖ tag

The header is authenticated (it is the AEAD associated data), so it cannot be
downgraded or tampered with. A wrong passphrase derives the wrong key and fails
the authentication tag — there is no separate password check to probe. The salt
and nonce are fresh on every save.

### Caveats and roadmap

- The identity is re-derived from the seed by running the key generator in a
  fixed order. A pinned test guards this; if a future version changes how keys
  are generated, the store records a version so it can migrate rather than
  silently produce a different identity.
- A **duress passphrase** is supported (`styx duress`): the store header carries
  a marker sealed under a key derived from the duress passphrase. Entering it at
  `styx unlock` opens the marker, which the daemon treats as a signal to wipe the
  store and come up as a fresh empty account, rather than unlocking. When none is
  set the field is random, so its presence does not reveal whether duress is
  configured. The guard is offline-attackable like any passphrase hash, but
  recovering the duress passphrase only lets an attacker trigger destruction,
  never read content.
- Bootstrap runs without a one-time prekey, because re-deriving one from the
  seed would reuse it. Replay of a first-contact message is bounded instead by
  one-time invite consumption (an invite opens exactly one conversation).
