# pqrkit

Hybrid post-quantum encryption for applications. One Rust core, used from Node.js, Python, Rust, the command line or a local HTTP service.

> **Not audited.** Do not protect critical data with it yet. The session protocol is experimental, and formats may change before 1.0.

- **Stored data:** encrypt fields and files, rotate keys without re-encrypting, delete old keys for good.
- **Encrypt-only machines:** a server that only has the public key can write backups it cannot read.
- **Live traffic:** sessions that use a new key for every message and delete the old one.
- **One format everywhere:** what Python seals, Node.js opens.

It uses standard algorithms only: X25519 + ML-KEM-768 (X-Wing), HKDF-SHA-256, AES-256-GCM and Argon2id.

```js
import { Keyring } from "pqrkit";

const ring = new Keyring();
const box = ring.seal("TR12 3456", "customer/42/iban");
ring.open(box, "customer/42/iban").toString();

ring.rotate();
```

```python
from pqrkit import Keyring

ring = Keyring()
box = ring.seal(b"TR12 3456", "customer/42/iban")
ring.open(box, "customer/42/iban")
```

## Build and test

Needs Rust 1.89+, Node.js 20.11+ and Python 3.10+.

```
node test.mjs
```

This builds everything and runs every test, including an independent implementation of the mathematics in `tests/reference.py`.

## Documentation

- [Guide](docs/KILAVUZ.md) (Turkish): installation, API, command line, service, key storage
- [Mathematics and format](docs/MATEMATIK.md) (Turkish): formulas, bounds, where each one is in the code
- [Status](docs/DURUM.md) (Turkish): what is done, what is missing
- [Security policy](SECURITY.md)

Licensed under Apache-2.0.
