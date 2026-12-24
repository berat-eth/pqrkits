import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

Q, N, K, DU, DV = 3329, 256, 3, 10, 4
P = 2**255 - 19
CHUNK, TAG = 65536, 16


def reverse7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETA = [pow(17, reverse7(i), Q) for i in range(128)]
GAMMA = [pow(17, 2 * reverse7(i) + 1, Q) for i in range(128)]


def ntt(f):
    f, i, length = f[:], 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            z, i = ZETA[i], i + 1
            for j in range(start, start + length):
                t = z * f[j + length] % Q
                f[j], f[j + length] = (f[j] + t) % Q, (f[j] - t) % Q
        length //= 2
    return f


def inverse_ntt(f):
    f, i, length = f[:], 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            z, i = ZETA[i], i - 1
            for j in range(start, start + length):
                t = f[j]
                f[j], f[j + length] = (t + f[j + length]) % Q, z * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply(f, g):
    out = []
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        out += [(a0 * b0 + a1 * b1 * GAMMA[i]) % Q, (a0 * b1 + a1 * b0) % Q]
    return out


def add(*polys):
    return [sum(xs) % Q for xs in zip(*polys)]


def dot(row, vector):
    return add(*(multiply(a, b) for a, b in zip(row, vector)))


def encode(f, d):
    return sum(x << (d * i) for i, x in enumerate(f)).to_bytes(32 * d, "little")


def decode(data, d):
    value = int.from_bytes(data, "little")
    return [(value >> (d * i)) & ((1 << d) - 1) for i in range(N)]


def split(data, size):
    return [data[i : i + size] for i in range(0, len(data), size)]


def compress(f, d):
    return [((x << (d + 1)) + Q) // (2 * Q) % (1 << d) for x in f]


def decompress(f, d):
    return [(2 * Q * x + (1 << d)) >> (d + 1) for x in f]


def uniform(rho, j, i):
    stream, out = hashlib.shake_128(rho + bytes([j, i])).digest(3 * 1024), []
    for a, b, c in split(stream, 3)[:1024]:
        out += [x for x in (a + 256 * (b % 16), b // 16 + 16 * c) if x < Q]
    return out[:N]


def small(sigma, n):
    bits = decode(hashlib.shake_256(sigma + bytes([n])).digest(128), 4)
    return [((x & 1) + (x >> 1 & 1) - (x >> 2 & 1) - (x >> 3 & 1)) % Q for x in bits]


def matrix(rho):
    return [[uniform(rho, j, i) for j in range(K)] for i in range(K)]


def ml_kem_keygen(d, z):
    g = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = g[:32], g[32:]
    s = [ntt(small(sigma, i)) for i in range(K)]
    e = [ntt(small(sigma, K + i)) for i in range(K)]
    t = [add(dot(row, s), noise) for row, noise in zip(matrix(rho), e)]
    public = b"".join(encode(f, 12) for f in t) + rho
    return public, (s, public, z)


def pke_encrypt(public, message, coins):
    t, rho = [decode(part, 12) for part in split(public[:-32], 384)], public[-32:]
    a = matrix(rho)
    y = [ntt(small(coins, i)) for i in range(K)]
    e1 = [small(coins, K + i) for i in range(K)]
    e2 = small(coins, 2 * K)
    u = [add(inverse_ntt(dot([a[j][i] for j in range(K)], y)), e1[i]) for i in range(K)]
    v = add(inverse_ntt(dot(t, y)), e2, decompress(decode(message, 1), 1))
    return b"".join(encode(compress(f, DU), DU) for f in u) + encode(compress(v, DV), DV)


def ml_kem_encaps(public, message):
    g = hashlib.sha3_512(message + hashlib.sha3_256(public).digest()).digest()
    return pke_encrypt(public, message, g[32:]), g[:32]


def ml_kem_decaps(secret, ciphertext):
    s, public, z = secret
    u = [ntt(decompress(decode(part, DU), DU)) for part in split(ciphertext[:960], 320)]
    v = decompress(decode(ciphertext[960:], DV), DV)
    noise = inverse_ntt(dot(s, u))
    message = encode(compress([(a - b) % Q for a, b in zip(v, noise)], 1), 1)
    again, shared = ml_kem_encaps(public, message)
    return shared if again == ciphertext else hashlib.shake_256(z + ciphertext).digest(32)


def x25519(scalar, point=(9).to_bytes(32, "little")):
    k = int.from_bytes(scalar, "little") & ~7 & ~(1 << 255) | 1 << 254
    u = int.from_bytes(point, "little") & ~(1 << 255)
    x2, z2, x3, z3 = 1, 0, u, 1
    for i in reversed(range(255)):
        bit = k >> i & 1
        if bit:
            x2, z2, x3, z3 = x3, z3, x2, z2
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        da, cb, aa, bb = d * a % P, c * b % P, a * a % P, b * b % P
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, u * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
        if bit:
            x2, z2, x3, z3 = x3, z3, x2, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def combine(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + rb"\.//^" + b"\\").digest()


def expand(seed):
    e = hashlib.shake_256(seed).digest(96)
    public, secret = ml_kem_keygen(e[:32], e[32:64])
    return public, secret, e[64:], x25519(e[64:])


def xwing_public(seed):
    public, _, _, x_public = expand(seed)
    return public + x_public


def xwing_encaps(public, eseed):
    ct_m, ss_m = ml_kem_encaps(public[:1184], eseed[:32])
    ct_x, ss_x = x25519(eseed[32:]), x25519(eseed[32:], public[1184:])
    return ct_m + ct_x, combine(ss_m, ss_x, ct_x, public[1184:])


def xwing_decaps(seed, ciphertext):
    _, secret, x_secret, x_public = expand(seed)
    ct_m, ct_x = ciphertext[:1088], ciphertext[1088:]
    return combine(ml_kem_decaps(secret, ct_m), x25519(x_secret, ct_x), ct_x, x_public)


def hkdf(secret, salt, label, info, size):
    info = b"pqrkit/1/" + label + b"\0" + info
    prk = hmac.digest(salt or bytes(32), secret, "sha256")
    out, block = b"", b""
    while len(out) < size:
        block = hmac.digest(prk, block + info + bytes([len(out) // 32 + 1]), "sha256")
        out += block
    return out[:size]


def nonce(i, last):
    return bytes(3) + i.to_bytes(8, "big") + bytes([last])


def seal(mode, key_id, salt, secret, context, data):
    header = bytes([1, mode]) + key_id
    keys = hkdf(secret, salt, b"message", header + context, 64)
    chunks = split(data, CHUNK) or [b""]
    body = [AESGCM(keys[:32]).encrypt(nonce(i, i == len(chunks) - 1), c, None) for i, c in enumerate(chunks)]
    return header + salt + keys[32:] + b"".join(body)


def unseal(message, salt_len, secret, context):
    header, salt, rest = message[:10], message[10 : 10 + salt_len], message[10 + salt_len :]
    keys = hkdf(secret, salt, b"message", header + context, 64)
    assert rest[:32] == keys[32:], "commitment"
    chunks = split(rest[32:], CHUNK + TAG)
    return b"".join(AESGCM(keys[:32]).decrypt(nonce(i, i == len(chunks) - 1), c, None) for i, c in enumerate(chunks))


def key_id(public):
    return hashlib.sha256(public).digest()[:8]


def import_seeds(exported, secret, device_key=None):
    if isinstance(secret, str):
        memory, passes = int.from_bytes(exported[2:6], "big"), int.from_bytes(exported[6:10], "big")
        kdf = Argon2id(
            salt=exported[10:34], length=32, iterations=passes, lanes=1, memory_cost=memory, secret=device_key
        )
        secret = kdf.derive(secret.encode())
    return split(unseal(exported, 24, secret, b""), 32)


def export_seeds(seeds, key):
    return seal(3, bytes(8), os.urandom(24), key, b"", b"".join(seeds))


def kem_seed(seed):
    return hkdf(seed, b"", b"kem", b"", 32)


def open_with_seeds(seeds, message, context):
    [seed] = [s for s in seeds if key_id(xwing_public(kem_seed(s))) == message[2:10]]
    if message[1] == 1:
        return unseal(message, 24, hkdf(seed, b"", b"seal", b"", 32), context)
    assert message[1] == 2
    return unseal(message, 1120, xwing_decaps(kem_seed(seed), message[10:1130]), context)


def seal_with_seed(seed, data, context):
    public = xwing_public(kem_seed(seed))
    return seal(1, key_id(public), os.urandom(24), hkdf(seed, b"", b"seal", b"", 32), context, data)


def seal_to(public, data, context):
    ciphertext, shared = xwing_encaps(public, os.urandom(64))
    return seal(2, key_id(public), ciphertext, shared, context, data)


class Responder:
    def __init__(self, seed, peer_public, hello):
        my_public = xwing_public(kem_seed(seed))
        assert hello[:10] == bytes([1, 5]) + key_id(my_public)
        to_me = xwing_decaps(kem_seed(seed), hello[10:1130])
        one_time_ct, one_time = xwing_encaps(hello[1130:], os.urandom(64))
        peer_ct, to_peer = xwing_encaps(peer_public, os.urandom(64))
        body = bytes([1, 6]) + key_id(peer_public) + one_time_ct + peer_ct
        transcript = hashlib.sha256(peer_public + my_public + hello + body).digest()
        keys = split(hkdf(to_me + one_time + to_peer, transcript, b"session", b"", 128), 32)
        self.receive_chain, self.send_chain, self.exporter, confirmation = keys
        self.reply, self.sent, self.received = body + confirmation, 0, 0

    def send(self, data, context):
        self.send_chain, key = split(hkdf(self.send_chain, b"", b"ratchet", b"", 64), 32)
        self.sent += 1
        return seal(7, (self.sent - 1).to_bytes(8, "big"), b"", key, context, data)

    def receive(self, message, context):
        assert message[:10] == bytes([1, 7]) + self.received.to_bytes(8, "big")
        self.receive_chain, key = split(hkdf(self.receive_chain, b"", b"ratchet", b"", 64), 32)
        self.received += 1
        return unseal(message, 0, key, context)

    def derive_psk(self, label):
        return hkdf(self.exporter, b"", b"psk", label, 32)
