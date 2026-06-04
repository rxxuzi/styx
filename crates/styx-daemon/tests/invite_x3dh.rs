//! Integration: an out-of-band invite (§11) actually bootstraps a real
//! hybrid X3DH handshake (§6).
//!
//! This proves the trust root end to end: the inviter mints an invite, the
//! invitee receives it over an untrusted channel, *verifies* it against the
//! identity confirmed out of band, and then uses exactly the bundle + identity
//! it carries to run X3DH — deriving the same root key the inviter does. If the
//! invite verification and the handshake did not agree on the keys, the roots
//! would differ.

use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use styx_daemon::invite::{Invite, SEND_QUEUE_SECRET_LEN};
use styx_proto::handshake::x3dh;
use styx_proto::keys::{IdentityKey, OneTimePrekey, PqPrekey, PrekeyBundle, SignedPrekey};

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

#[test]
fn invite_drives_x3dh_to_a_shared_root() {
    let mut setup = rng(0x21);

    // Inviter ("Bob") holds his identity + prekey secrets, and publishes an
    // invite carrying his bundle, relay address, and send-queue secret.
    let bob_id = IdentityKey::generate(&mut setup);
    let bob_spk = SignedPrekey::generate(&mut setup);
    let bob_pqpk = PqPrekey::generate(&mut setup);
    let bob_otp = OneTimePrekey::generate(&mut setup);
    let bob_bundle = PrekeyBundle::issue(
        &bob_id,
        &bob_spk.public(),
        &bob_pqpk.public(),
        Some(&bob_otp.public()),
    );
    let relay = "bobrelaybobrelaybobrelaybobrelaybobrelaybob0123456789ab.onion:9150";
    let secret = [0x33u8; SEND_QUEUE_SECRET_LEN];
    let invite = Invite::create(&bob_id, bob_bundle, relay, secret).unwrap();

    // Invite crosses an untrusted channel as bytes.
    let on_the_wire = invite.to_wire();
    let received = Invite::from_wire(&on_the_wire).unwrap();

    // Invitee ("Alice") confirms Bob's safety number out of band, i.e. trusts
    // the claimed identity, and verifies the invite against it.
    let bob_trusted = received.claimed_identity();
    received.verify_against_identity(&bob_trusted).unwrap();
    // It also matches Bob's real identity (same key). (IdentityPublicKey has
    // no Debug — key material — so compare with `==`, not assert_eq!.)
    assert!(bob_trusted == bob_id.public());

    // Alice runs X3DH using ONLY what the verified invite gives her.
    let alice_id = IdentityKey::generate(&mut setup);
    let mut r_init = rng(0x22);
    let init_out = x3dh::initiate(&alice_id, &bob_trusted, received.bundle(), &mut r_init).unwrap();

    // Bob responds with his held secrets and the initiator message.
    let otp = if init_out.message.opk_used {
        Some(&bob_otp)
    } else {
        None
    };
    let resp_keys = x3dh::respond(
        &bob_id,
        &bob_spk,
        &bob_pqpk,
        otp,
        &alice_id.public(),
        &init_out.message,
    )
    .unwrap();

    // Both sides derived the same X3DH output — the invite carried a correct,
    // verifiable bundle.
    assert_eq!(
        init_out.keys.root_key.as_bytes(),
        resp_keys.root_key.as_bytes()
    );
    assert_eq!(
        init_out.keys.shared_hka.as_bytes(),
        resp_keys.shared_hka.as_bytes()
    );

    // And Alice learned where/how to deliver to Bob.
    assert_eq!(received.relay_onion(), relay);
    assert_eq!(received.send_queue_secret(), &secret);
}

#[test]
fn tampered_invite_on_the_wire_fails_before_any_handshake() {
    let mut setup = rng(0x23);
    let bob_id = IdentityKey::generate(&mut setup);
    let bob_spk = SignedPrekey::generate(&mut setup);
    let bob_pqpk = PqPrekey::generate(&mut setup);
    let bob_bundle = PrekeyBundle::issue(&bob_id, &bob_spk.public(), &bob_pqpk.public(), None);
    let relay = "relayrelayrelayrelayrelayrelayrelayrelayrelay0123456789.onion:9150";
    let invite = Invite::create(&bob_id, bob_bundle, relay, [0u8; SEND_QUEUE_SECRET_LEN]).unwrap();

    // A man-in-the-middle relay flips a byte of the relay address to redirect
    // Alice's first delivery. The signature over the whole invite catches it.
    let mut wire = invite.to_wire();
    wire[2] ^= 0x01;
    let received = Invite::from_wire(&wire).unwrap();
    assert!(received.verify_against_identity(&bob_id.public()).is_err());
}
