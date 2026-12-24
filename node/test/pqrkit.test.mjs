import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { Handshake, Keyring, Session, sealTo, sealerTo } from "../index.js";

test("seals and opens text and bytes", () => {
  const ring = new Keyring();
  assert.equal(ring.open(ring.seal("şifre", "ctx"), "ctx").toString(), "şifre");
  const data = randomBytes(200_000);
  assert.deepEqual(ring.open(ring.seal(data)), data);
  assert.deepEqual(ring.open(sealTo(ring.publicKey, data, "ctx"), "ctx"), data);
  assert.throws(() => ring.open(ring.seal("x", "a"), "b"), /cannot open/);
  assert.throws(() => sealTo(Buffer.alloc(3), "x"), /invalid public key/);
});

test("rotates, forgets, exports and imports", () => {
  const ring = new Keyring();
  const sealed = ring.seal("old");
  const [old] = ring.ids;
  const current = ring.rotate();
  assert.deepEqual(ring.ids, [old, current]);

  const key = randomBytes(32);
  assert.equal(Keyring.import(ring.export(key), key).open(sealed).toString(), "old");
  assert.equal(Keyring.import(ring.export("parola"), "parola").open(sealed).toString(), "old");
  assert.throws(() => Keyring.import(ring.export(key), randomBytes(32)), /cannot open/);
  assert.throws(() => ring.export(""), /password is empty/);
  assert.throws(() => ring.export(Buffer.alloc(31)), /32 bytes/);
  const both = ring.export("parola", key);
  assert.equal(Keyring.import(both, "parola", key).open(sealed).toString(), "old");
  assert.throws(() => Keyring.import(both, "parola"), /cannot open/);
  assert.throws(() => Keyring.import(both, "parola", randomBytes(32)), /cannot open/);
  assert.throws(() => ring.export(key, key), /needs a password/);

  ring.forget(old);
  assert.throws(() => ring.open(sealed), /cannot open/);
  assert.throws(() => ring.forget(current), /rotate before/);
});

test("streams", () => {
  const ring = new Keyring();
  const data = randomBytes(300_000);
  for (const sealer of [ring.sealer("file"), sealerTo(ring.publicKey, "file")]) {
    const sealed = Buffer.concat([sealer.update(data.subarray(0, 99_999)), sealer.update(data.subarray(99_999)), sealer.finish()]);
    assert.throws(() => sealer.finish(), /already finished/);
    const opener = ring.opener("file");
    assert.deepEqual(Buffer.concat([opener.update(sealed), opener.finish()]), data);
  }
});

test("holds a session", () => {
  const [alice, bob] = [new Keyring(), new Keyring()];
  const handshake = new Handshake(bob.publicKey);
  const bobSession = Session.accept(bob, alice.publicKey, handshake.hello);
  const aliceSession = handshake.finish(alice, bobSession.reply);
  const [first, second] = [aliceSession.send("1"), aliceSession.send("2")];
  assert.equal(bobSession.receive(second).toString(), "2");
  assert.equal(bobSession.receive(first).toString(), "1");
  assert.throws(() => bobSession.receive(first), /cannot open/);
  assert.equal(aliceSession.receive(bobSession.send("hi", "c"), "c").toString(), "hi");
  assert.deepEqual(aliceSession.derivePsk("wg"), bobSession.derivePsk("wg"));
  assert.equal(aliceSession.needsRekey, false);
});
