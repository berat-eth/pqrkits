import base64
import json
import os
import pathlib
import re
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

from pqrkit import Handshake, Keyring, seal_to

ROOT = pathlib.Path(__file__).parent.parent
CLI = ROOT / "target/release" / ("pqrkit.exe" if os.name == "nt" else "pqrkit")
SIZES = (0, 1, 65536, 65537, 500_000)


class NodeTest(unittest.TestCase):
    def setUp(self):
        self.node = subprocess.Popen(
            ["node", ROOT / "tests/peer.mjs"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

    def tearDown(self):
        self.node.communicate()

    def call(self, command, *args):
        print(json.dumps([command, *(base64.b64encode(arg).decode() for arg in args)]), file=self.node.stdin, flush=True)
        return base64.b64decode(self.node.stdout.readline())

    def test_stored_data(self):
        ring, key = Keyring(), os.urandom(32)
        exported = ring.export(key)
        for data in map(os.urandom, SIZES):
            self.assertEqual(self.call("open", exported, key, ring.seal(data, "ctx")), data)
            self.assertEqual(self.call("open", exported, key, seal_to(ring.public_key, data, "ctx")), data)
            self.assertEqual(ring.open(self.call("seal", exported, key, data), "ctx"), data)
            self.assertEqual(ring.open(self.call("sealTo", ring.public_key, data), "ctx"), data)

    def test_live_session(self):
        me = Keyring()
        handshake = Handshake(self.call("publicKey"))
        session = handshake.finish(me, self.call("accept", me.public_key, handshake.hello))
        for data in [os.urandom(size) for size in SIZES] * 20:
            reply = self.call("echo", session.send(data, "to-node"))
            self.assertEqual(session.receive(reply, "to-python"), data)
        self.assertEqual(self.call("psk"), session.derive_psk("wireguard"))


class CliTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.key = os.urandom(32)
        self.path = os.path.join(folder.name, "ring")
        self.env = os.environ | {
            "PQRKIT_KEY": self.key.hex(),
            "PQRKIT_SEAL_TOKEN": "s" * 32,
            "PQRKIT_OPEN_TOKEN": "o" * 32,
            "PQRKIT_OPENS_PER_SECOND": "50",
        }
        self.run_cli("new", self.path)

    def run_cli(self, *args, data=b"", ok=True):
        result = subprocess.run([CLI, *args], input=data, capture_output=True, env=self.env)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result.stdout

    def load(self):
        return Keyring.load(pathlib.Path(self.path).read_bytes(), self.key)

    def test_files(self):
        ring = self.load()
        public = self.path + ".pub"
        pathlib.Path(public).write_bytes(self.run_cli("public", self.path))
        for data in map(os.urandom, (*SIZES, 3_000_000)):
            self.assertEqual(ring.open(self.run_cli("seal", self.path, "ctx", data=data), "ctx"), data)
            self.assertEqual(ring.open(self.run_cli("seal-to", public, "ctx", data=data), "ctx"), data)
            self.assertEqual(self.run_cli("open", self.path, "ctx", data=ring.seal(data, "ctx")), data)
        self.run_cli("open", self.path, "other", data=ring.seal(b"x", "ctx"), ok=False)
        self.run_cli("open", self.path, data=ring.seal(os.urandom(100_000))[:-1], ok=False)

    def test_keys(self):
        sealed = self.run_cli("seal", self.path, data=b"old")
        [old] = self.run_cli("ids", self.path).decode().split()
        current = self.run_cli("rotate", self.path).decode().strip()
        self.assertEqual(self.load().ids, [old, current])
        self.assertEqual(self.run_cli("open", self.path, data=sealed), b"old")
        self.run_cli("forget", self.path, current, ok=False)
        self.run_cli("forget", self.path, old)
        self.run_cli("open", self.path, data=sealed, ok=False)
        self.run_cli("new", self.path, ok=False)
        self.env["PQRKIT_KEY"] = "00" * 32
        self.run_cli("ids", self.path, ok=False)
        self.run_cli("nonsense", ok=False)

    @unittest.skipUnless(os.name == "nt", "device binding needs Windows")
    def test_device_binding(self):
        del self.env["PQRKIT_KEY"]
        self.env["PQRKIT_PASSWORD"] = "parola"
        ring, recovery = self.path + "2", pathlib.Path(self.path + ".recovery")
        device = pathlib.Path(ring + ".device")
        self.run_cli("new", ring)
        sealed = self.run_cli("seal", ring, data=b"data")

        self.run_cli("bind", ring, recovery)
        self.run_cli("bind", ring, self.path + ".again", ok=False)
        key = bytes.fromhex(recovery.read_text())
        self.assertNotIn(key, device.read_bytes())
        self.run_cli("rotate", ring)
        self.assertEqual(self.run_cli("open", ring, data=sealed), b"data")
        self.assertEqual(len(Keyring.load(pathlib.Path(ring).read_bytes(), "parola", key).ids), 2)

        blob = device.read_bytes()
        device.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
        self.run_cli("open", ring, data=sealed, ok=False)
        device.unlink()
        self.run_cli("open", ring, data=sealed, ok=False)
        self.run_cli("recover", ring, recovery)
        self.assertEqual(self.run_cli("open", ring, data=sealed), b"data")
        self.env["PQRKIT_PASSWORD"] = "yanlis"
        self.run_cli("open", ring, data=sealed, ok=False)

    def test_service(self):
        service = subprocess.Popen([CLI, "serve", self.path, "0"], stderr=subprocess.PIPE, text=True, encoding="utf-8", env=self.env)
        url = re.search(r"http://\S+", service.stderr.readline())[0]
        audit = []
        reader = threading.Thread(target=lambda: audit.extend(service.stderr))
        reader.start()
        self.addCleanup(service.stderr.close)
        self.addCleanup(reader.join)
        self.addCleanup(service.wait)
        self.addCleanup(service.kill)

        def call(path, token, data=None, context="ctx ğ"):
            query = urllib.parse.urlencode({"context": context})
            request = urllib.request.Request(f"{url}{path}?{query}", data, {"Authorization": f"Bearer {token}"})
            try:
                with urllib.request.urlopen(request) as response:
                    return response.read()
            except urllib.error.HTTPError as error:
                error.close()
                return error.code

        ring, sealer, opener = self.load(), "s" * 32, "o" * 32
        self.assertEqual(call("/public-key", sealer), ring.public_key)
        for data in map(os.urandom, (*SIZES, 5_000_000)):
            sealed = call("/seal", sealer, data)
            self.assertEqual(ring.open(sealed, "ctx ğ"), data)
            self.assertEqual(call("/open", opener, sealed), data)
        self.assertEqual(call("/open", opener, sealed, "other"), 422)
        self.assertEqual(call("/open", sealer, sealed), 401)
        self.assertEqual(call("/seal", opener, b"x"), 401)
        self.assertEqual(call("/open", "", sealed), 401)
        small = ring.seal(b"x", "ctx ğ")
        self.assertIn(429, [call("/open", opener, small) for _ in range(200)])

        service.kill()
        reader.join()
        self.assertEqual(len(audit), 2 * 6 + 4 + 200)
        self.assertRegex(audit[0], r"^time=\d+ operation=seal status=200 context=")
        self.assertNotIn(opener, "".join(audit))


if __name__ == "__main__":
    unittest.main()
