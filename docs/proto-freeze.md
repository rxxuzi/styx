# styx-proto freeze

Status: FROZEN for cryptographic review (as of 2026-06-03)
Frozen at: commit `54f69de277d3bca8127a99b80ff86d54536b5389`, tag `proto-freeze-0.1.0`

## What "frozen" means

styx-proto is feature-complete for the v0.1 protocol: wire frame, the §5
crypto suite (with conformance KATs), §4 keys, §6 hybrid X3DH, §7 Double
Ratchet with header encryption, and §13.1/§15.1 ratchet-frame framing with
length-hiding padding.

From this tag onward, the crypto-bearing code in styx-proto is locked. A
review can only be done against a fixed target; if the code keeps moving, the
review goes stale and has to start over.

## Review-ready, NOT review-passed

This freeze marks styx-proto as READY for independent cryptographic review.
It does NOT mean the crate is secure or audited. styx-proto
MUST NOT be trusted for production, and no real user should rely on it, until
that review is complete and its findings are addressed.

## What is locked (no change without re-review)

- the §5 primitive wrappers and their parameters
- §4 key types and prekey-bundle signing/verification
- §6 X3DH: the 4-DH + KEM combine, the info / transcript binding
- §7 Double Ratchet: KDF_RK_HE, KDF_CK, header encryption, skipped keys, caps
- §13.1/§15.1 framing, the byte-count constants, the padding scheme
- pinned constants (FRAME_SIZE, MAX_SKIP_*, MAX_PLAINTEXT_LEN, ...)
- the crypto-relevant dependency versions in Cargo.lock (ml-kem, the dalek
  crates, chacha20poly1305, hkdf, blake3, ...)

## What is still allowed during the freeze

Only changes that cannot alter crypto behavior:
- doc comments, README, this file (e.g. the cargo doc intra-link fix)
- adding tests that do not touch production code paths
- formatting / lint fixes that produce byte-identical behavior

Anything else goes on a branch, never onto the frozen tag.

## What development continues

While styx-proto is frozen, work continues in the OTHER crates:
styx-ipc, styx-daemon, styx-cli, styx-tui, styx-gui (slices 6–8: IPC,
transport, daemon, end-to-end CLI). These consume styx-proto's public API
but do not modify its internals.

Crypto features the spec defers (MLS §8, ZKP/VOPRF §10, cover traffic §12)
are NOT added to the frozen crate. They wait until after the review, or live
on a branch that will itself be re-reviewed.

## Lifting the freeze

After the review:
1. apply the reviewer's findings on a branch
2. re-run the full test suite + KATs
3. re-tag (e.g. `proto-0.1.0`)
4. resume normal development

The freeze lifts only by a new tag. The old tag stays as the historical
review target.