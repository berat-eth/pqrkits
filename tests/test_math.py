import os
import pathlib
import unittest

import pqrkit
import reference as math

SIZES = (0, 1, math.CHUNK, math.CHUNK + 1, 200_000)
VECTORS = pathlib.Path(__file__).parent.parent / "core/tests/xwing-vectors.txt"


class MathTest(unittest.TestCase):
    def setUp(self):
        self.ring = pqrkit.Keyring()
        self.ring.rotate()
        self.key = os.urandom(32)
        self.seeds = math.import_seeds(self.ring.export(self.key), self.key)

    def test_reference_matches_the_official_vectors(self):
        fields = [bytes.fromhex(line) for line in VECTORS.read_text().split()]
        for _, sk, pk, eseed, ct, ss in math.split(fields, 6):
            self.assertEqual(math.xwing_public(sk), pk)
            self.assertEqual(math.xwing_encaps(pk, eseed), (ct, ss))
            self.assertEqual(math.xwing_decaps(sk, ct), ss)

    def test_a_damaged_ciphertext_gives_another_secret(self):
        _, sk, _, _, ct, ss = [bytes.fromhex(line) for line in VECTORS.read_text().split()[:6]]
        self.assertNotEqual(math.xwing_decaps(sk, bytes([ct[0] ^ 1]) + ct[1:]), ss)

    def test_keys_and_ids(self):
        publics = [math.xwing_public(math.kem_seed(seed)) for seed in self.seeds]
        self.assertEqual(publics[-1], self.ring.public_key)
        self.assertEqual([math.key_id(public).hex() for public in publics], self.ring.ids)
        self.assertEqual(math.import_seeds(self.ring.export("parola"), "parola"), self.seeds)
        both = self.ring.export("parola", self.key)
        self.assertEqual(math.import_seeds(both, "parola", self.key), self.seeds)
        self.assertEqual(int.from_bytes(both[2:6], "big"), 256 * 1024)

    def test_opens_a_keyring_with_the_original_argon2_cost(self):
        salt = os.urandom(24)
        kdf = math.Argon2id(salt=salt, length=32, iterations=3, lanes=1, memory_cost=65536)
        old = math.seal(4, bytes(8), salt, kdf.derive(b"parola"), b"", b"".join(self.seeds))
        self.assertEqual(pqrkit.Keyring.load(old, "parola").ids, self.ring.ids)

    def test_reference_opens_library_messages(self):
        for data in map(os.urandom, SIZES):
            for message in (self.ring.seal(data, "ctx"), pqrkit.seal_to(self.ring.public_key, data, "ctx")):
                self.assertEqual(math.open_with_seeds(self.seeds, message, b"ctx"), data)

    def test_library_opens_reference_messages(self):
        ring = pqrkit.Keyring.load(math.export_seeds(self.seeds, self.key), self.key)
        for data in map(os.urandom, SIZES):
            self.assertEqual(ring.open(math.seal_with_seed(self.seeds[0], data, b"ctx"), "ctx"), data)
            self.assertEqual(ring.open(math.seal_to(ring.public_key, data, b"ctx"), "ctx"), data)

    def test_session_against_the_reference(self):
        me = pqrkit.Keyring()
        handshake = pqrkit.Handshake(self.ring.public_key)
        peer = math.Responder(self.seeds[-1], me.public_key, handshake.hello)
        session = handshake.finish(me, peer.reply)
        for data in map(os.urandom, SIZES):
            self.assertEqual(peer.receive(session.send(data, "ctx"), b"ctx"), data)
            self.assertEqual(session.receive(peer.send(data, b"ctx"), "ctx"), data)
        self.assertEqual(session.derive_psk("wg"), peer.derive_psk(b"wg"))


if __name__ == "__main__":
    unittest.main()
