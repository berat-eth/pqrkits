import os
import unittest

from pqrkit import Handshake, Keyring, OpenError, Session, seal_to, sealer_to


class PqrkitTest(unittest.TestCase):
    def test_seals_and_opens(self):
        ring = Keyring()
        data = os.urandom(200_000)
        self.assertEqual(ring.open(ring.seal(data, "ctx"), "ctx"), data)
        self.assertEqual(ring.open(seal_to(ring.public_key, data, "ctx"), "ctx"), data)
        with self.assertRaises(OpenError):
            ring.open(ring.seal(b"x", "a"), "b")
        with self.assertRaises(ValueError):
            seal_to(b"short", b"x")

    def test_rotates_forgets_exports_and_loads(self):
        ring = Keyring()
        sealed = ring.seal(b"old")
        [old] = ring.ids
        current = ring.rotate()
        self.assertEqual(ring.ids, [old, current])
        for secret in (os.urandom(32), "parola"):
            self.assertEqual(Keyring.load(ring.export(secret), secret).open(sealed), b"old")
        with self.assertRaises(OpenError):
            Keyring.load(ring.export("parola"), "yanlis")
        key = os.urandom(32)
        both = ring.export("parola", key)
        self.assertEqual(Keyring.load(both, "parola", key).open(sealed), b"old")
        with self.assertRaises(OpenError):
            Keyring.load(both, "parola")
        with self.assertRaises(ValueError):
            ring.export("")
        with self.assertRaises(ValueError):
            ring.export(key, key)
        ring.forget(old)
        with self.assertRaises(OpenError):
            ring.open(sealed)
        with self.assertRaises(ValueError):
            ring.forget(current)

    def test_streams(self):
        ring = Keyring()
        data = os.urandom(300_000)
        for sealer in (ring.sealer("file"), sealer_to(ring.public_key, "file")):
            sealed = sealer.update(data[:99_999]) + sealer.update(data[99_999:]) + sealer.finish()
            opener = ring.opener("file")
            self.assertEqual(opener.update(sealed) + opener.finish(), data)
            with self.assertRaises(ValueError):
                opener.finish()

    def test_holds_a_session(self):
        alice, bob = Keyring(), Keyring()
        handshake = Handshake(bob.public_key)
        bob_session = Session.accept(bob, alice.public_key, handshake.hello)
        alice_session = handshake.finish(alice, bob_session.reply)
        first, second = alice_session.send(b"1"), alice_session.send(b"2")
        self.assertEqual(bob_session.receive(second), b"2")
        self.assertEqual(bob_session.receive(first), b"1")
        with self.assertRaises(OpenError):
            bob_session.receive(first)
        self.assertEqual(alice_session.receive(bob_session.send(b"hi", "c"), "c"), b"hi")
        self.assertEqual(alice_session.derive_psk("wg"), bob_session.derive_psk("wg"))
        self.assertFalse(alice_session.needs_rekey)


if __name__ == "__main__":
    unittest.main()
