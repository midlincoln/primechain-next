"""Receiving addresses from an extended public key (BIP32 public derivation, BIP84 native segwit).

The bank's Bitcoin keys are made in an ordinary wallet (Sparrow, Electrum); the desk gets only the
account's extended public key and derives a fresh address per order: m/84'/coin'/0'/0/index. It can
watch, never spend. Pure Python, standard library only.
"""
import hashlib
import hmac

# secp256k1
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
# Version bytes of extended public keys: xpub, ypub, zpub (main), tpub, upub, vpub (test and signet).
VERSIONS = {"0488b21e": "main", "049d7cb2": "main", "04b24746": "main",
            "043587cf": "test", "044a5262": "test", "045f1cf6": "test"}


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def _mul(k, pt=G):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def _compress(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def _decompress(b):
    x = int.from_bytes(b[1:], "big")
    y = pow((x * x * x + 7) % P, (P + 1) // 4, P)
    if (y & 1) != (b[0] & 1):
        y = P - y
    if (y * y - x * x * x - 7) % P:
        raise ValueError("not a point on secp256k1")
    return x, y


def b58decode_check(s):
    n = 0
    for c in s:
        if c not in B58:
            raise ValueError(f"not a base58 string (the character {c!r})")
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\0" * (len(s) - len(s.lstrip("1"))) + raw
    data, check = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4] != check:
        raise ValueError("bad checksum")
    return data


class ExtendedKey:
    def __init__(self, text):
        data = b58decode_check(text.strip())
        if len(data) != 78 or data.hex()[:8] not in VERSIONS:
            raise ValueError("not an extended public key (xpub, zpub, tpub or vpub)")
        self.net = VERSIONS[data.hex()[:8]]
        self.chain = data[13:45]
        self.key = data[45:78]
        if self.key[0] not in (2, 3):
            raise ValueError("an extended public key is needed, not a private one")
        self.point = _decompress(self.key)

    def child(self, index):
        """Non-hardened public child."""
        if index >= 2**31:
            raise ValueError("a public key derives only non-hardened children")
        i = hmac.new(self.chain, self.key + index.to_bytes(4, "big"), hashlib.sha512).digest()
        t = int.from_bytes(i[:32], "big")
        if t >= N:
            raise ValueError("invalid child (try the next index)")
        pt = _add(_mul(t), self.point)
        c = object.__new__(ExtendedKey)
        c.net, c.chain, c.point = self.net, i[32:], pt
        c.key = _compress(pt)
        return c


# bech32 (BIP173), witness version 0
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _convertbits(data, frombits, tobits):
    acc = bits = 0
    out = []
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & ((1 << tobits) - 1))
    if bits:
        out.append((acc << (tobits - bits)) & ((1 << tobits) - 1))
    return out


def bech32_address(hrp, program):
    data = [0] + _convertbits(program, 8, 5)
    hrpx = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = _polymod(hrpx + data + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def p2wpkh(pubkey, hrp):
    h = hashlib.new("ripemd160", hashlib.sha256(pubkey).digest()).digest()
    return bech32_address(hrp, h)


def receive_address(account_xpub, index, hrp=None):
    """The index-th receiving address (chain 0) of an account key; hrp: bc (main) or tb (test, signet)."""
    k = ExtendedKey(account_xpub)
    return p2wpkh(k.child(0).child(index).key, hrp or ("bc" if k.net == "main" else "tb"))
