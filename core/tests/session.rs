use pqrkit::{Error, Handshake, Keyring, Session};

fn connect(alice: &Keyring, bob: &Keyring) -> (Session, Session) {
    let (handshake, hello) = Handshake::start(bob.public_key()).unwrap();
    let (bob_session, reply) = Session::accept(bob, alice.public_key(), &hello).unwrap();
    (handshake.finish(alice, &reply).unwrap(), bob_session)
}

fn session() -> (Session, Session) {
    connect(&Keyring::new(), &Keyring::new())
}

#[test]
fn both_sides_can_talk_first() {
    let (mut alice, mut bob) = session();
    for round in 0..100u8 {
        assert_eq!(
            bob.receive(&alice.send(&[round], b"a"), b"a").unwrap(),
            [round]
        );
        assert_eq!(
            alice.receive(&bob.send(&[round; 3], b"b"), b"b").unwrap(),
            [round; 3]
        );
    }
}

#[test]
fn survives_loss_and_reordering_but_not_replay() {
    let (mut alice, mut bob) = session();
    let messages: Vec<_> = (0..10u8).map(|i| alice.send(&[i], b"")).collect();
    for i in [3, 0, 9, 1, 8] {
        assert_eq!(bob.receive(&messages[i], b"").unwrap(), [i as u8]);
        assert_eq!(
            bob.receive(&messages[i], b""),
            Err(Error::Open),
            "replay of {i}"
        );
    }
    assert_eq!(
        bob.receive(&alice.send(b"next", b""), b"").unwrap(),
        b"next"
    );
    assert_eq!(bob.receive(&messages[7], b"").unwrap(), [7]);
}

#[test]
fn a_rejected_message_changes_nothing() {
    let (mut alice, mut bob) = session();
    let first = alice.send(b"first", b"ctx");
    let second = alice.send(b"second", b"ctx");
    for i in 0..second.len() {
        let mut damaged = second.clone();
        damaged[i] ^= 1;
        assert!(bob.receive(&damaged, b"ctx").is_err(), "byte {i}");
        assert!(bob.receive(&second[..i], b"ctx").is_err());
    }
    assert!(bob.receive(&second, b"other").is_err());
    assert_eq!(bob.receive(&second, b"ctx").unwrap(), b"second");
    assert_eq!(bob.receive(&first, b"ctx").unwrap(), b"first");
}

#[test]
fn limits_how_far_a_message_may_jump_ahead() {
    let (mut alice, mut bob) = session();
    let messages: Vec<_> = (0..1026).map(|_| alice.send(b"x", b"")).collect();
    assert!(bob.receive(&messages[1025], b"").is_err());
    assert!(bob.receive(&messages[1024], b"").is_ok());
    assert!(bob.receive(&messages[0], b"").is_ok());
}

#[test]
fn own_messages_are_not_accepted_back() {
    let (mut alice, _) = session();
    let message = alice.send(b"echo", b"");
    assert!(alice.receive(&message, b"").is_err());
}

#[test]
fn the_wrong_peer_is_detected() {
    let (alice, bob, mallory) = (Keyring::new(), Keyring::new(), Keyring::new());

    let (_, hello) = Handshake::start(bob.public_key()).unwrap();
    assert!(Session::accept(&mallory, alice.public_key(), &hello).is_err());

    let (handshake, _) = Handshake::start(bob.public_key()).unwrap();
    let (_, forged_hello) = Handshake::start(mallory.public_key()).unwrap();
    let (_, forged_reply) = Session::accept(&mallory, alice.public_key(), &forged_hello).unwrap();
    assert!(handshake.finish(&alice, &forged_reply).is_err());

    let (handshake, hello) = Handshake::start(bob.public_key()).unwrap();
    let (_, reply) = Session::accept(&bob, alice.public_key(), &hello).unwrap();
    assert!(handshake.finish(&mallory, &reply).is_err());
}

#[test]
fn any_change_to_the_handshake_is_detected() {
    let (alice, bob) = (Keyring::new(), Keyring::new());
    let (_, hello) = Handshake::start(bob.public_key()).unwrap();
    for i in (0..hello.len()).step_by(41) {
        let (handshake, mut hello) = Handshake::start(bob.public_key()).unwrap();
        hello[i] ^= 1;
        if let Ok((_, reply)) = Session::accept(&bob, alice.public_key(), &hello) {
            assert!(handshake.finish(&alice, &reply).is_err(), "hello byte {i}");
        }
    }
    let reply_len = Session::accept(&bob, alice.public_key(), &hello)
        .unwrap()
        .1
        .len();
    for i in (0..reply_len).step_by(41) {
        let (handshake, hello) = Handshake::start(bob.public_key()).unwrap();
        let (_, mut reply) = Session::accept(&bob, alice.public_key(), &hello).unwrap();
        reply[i] ^= 1;
        assert!(handshake.finish(&alice, &reply).is_err(), "reply byte {i}");
    }
}

#[test]
fn works_while_either_side_rotates() {
    let (mut alice, mut bob) = (Keyring::new(), Keyring::new());
    let (alice_public, bob_public) = (alice.public_key().to_vec(), bob.public_key().to_vec());
    alice.rotate();
    bob.rotate();
    let (handshake, hello) = Handshake::start(&bob_public).unwrap();
    let (mut bob_session, reply) = Session::accept(&bob, &alice_public, &hello).unwrap();
    let mut alice_session = handshake.finish(&alice, &reply).unwrap();
    assert_eq!(
        bob_session
            .receive(&alice_session.send(b"hi", b""), b"")
            .unwrap(),
        b"hi"
    );
}

#[test]
fn derives_the_same_psk_on_both_sides() {
    let (alice, bob) = session();
    assert_eq!(alice.derive_psk("wireguard"), bob.derive_psk("wireguard"));
    assert_ne!(alice.derive_psk("wireguard"), alice.derive_psk("other"));
    assert_ne!(
        alice.derive_psk("wireguard"),
        session().0.derive_psk("wireguard")
    );
    assert!(!alice.needs_rekey());
}
