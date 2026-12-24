import { createInterface } from "node:readline";
import { Keyring, Session, sealTo } from "../node/index.js";

const ring = new Keyring();
let session;

const commands = {
  publicKey: () => ring.publicKey,
  accept: (peer, hello) => (session = Session.accept(ring, peer, hello)).reply,
  echo: (message) => session.send(session.receive(message, "to-node"), "to-python"),
  psk: () => session.derivePsk("wireguard"),
  open: (exported, key, message) => Keyring.import(exported, key).open(message, "ctx"),
  seal: (exported, key, data) => Keyring.import(exported, key).seal(data, "ctx"),
  sealTo: (publicKey, data) => sealTo(publicKey, data, "ctx"),
};

for await (const line of createInterface({ input: process.stdin })) {
  const [command, ...args] = JSON.parse(line);
  const result = commands[command](...args.map((arg) => Buffer.from(arg, "base64")));
  console.log(result.toString("base64"));
}
