# Styx

Say anything. Leave nothing.

Anonymous, metadata-resistant, end-to-end encrypted chat over Tor onion services.

> ⚠️ **EXPERIMENTAL — NOT AUDITED — DO NOT RELY ON THIS FOR YOUR SAFETY.**
> Styx is a work-in-progress research project. Its cryptography has **not** been
> independently reviewed . Do not use it to protect anything
> real, and do not trust it with your life or anyone else's.

## What it is

- End-to-end encrypted 1:1 messaging and file sharing. No phone number, no email.
- Identity is a keypair; contacts are added out of band. No central server, no
  directory.
- Transport rides Tor v3 onion services (via Arti) — no TLS, no CA, no exit nodes.
- Post-quantum hybrid key exchange (X25519 + ML-KEM-768), Double Ratchet with
  header encryption, fixed-size frames for metadata resistance.
- Open, minimal, no telemetry, reproducible builds.

## Status

Pre-alpha. The crypto core (`styx-proto`) is feature-complete and **frozen for
review** ([docs/proto-freeze.md](docs/proto-freeze.md)). End-to-end encrypted
messages work over both a local transport and a real Tor onion service (Arti).
Out-of-band contact invites, relay queues, and the CLI ([docs/cli.md](docs/cli.md))
are in progress.

## Build

Requires the pinned Rust toolchain (`rust-toolchain.toml`).

```
cargo build --workspace
cargo test --workspace
```

Local end-to-end demo (no Tor):

```
cargo run -p styx-cli -- demo "hello"
```

Over a real Tor onion service (needs network; bootstrap is slow):

```
cargo run -p styx-cli --features tor -- demo-tor "hello"
```

## Workspace

- `styx-proto` — protocol core: keys, hybrid X3DH, Double Ratchet, wire framing
  (frozen for review)
- `styx-ipc` — daemon ↔ frontend types
- `styx-daemon` — node: transport, session, IPC server
- `styx-cli` — command-line frontend

## Security

Styx composes vetted primitives and follows published designs (Signal, PQXDH,
FIPS 203); it introduces no novel cryptography. It has **not** been
professionally audited. Until an independent cryptographic review is complete,
treat Styx as a research prototype only.

## License

GNU AGPL-3.0-or-later. Copyright (C) 2026 rxxuzi.