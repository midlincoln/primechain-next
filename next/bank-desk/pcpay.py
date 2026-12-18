#!/usr/bin/env python3
"""pcpay: a tiny customer wallet for the reference bank drill, TEST NETWORKS ONLY (Bitcoin signet, Tron Nile).

For a customer who cannot run Sparrow or TronLink. One Bitcoin key (a P2WPKH address) and one Tron key, kept
in ~/.pcpay/keys.json (mode 0600). Coins come from public faucets; payments go out through public APIs
(mempool.space for signet, TronGrid for Nile). Standard library only.

    pcpay init                        make your two keys (once)
    pcpay btc-address | tron-address  where faucets send coins
    pcpay balance                     what you hold on both
    pcpay btc-send ADDRESS AMOUNT     pay signet BTC, AMOUNT in BTC (0.0003)
    pcpay tron-send ADDRESS AMOUNT    pay Nile USDT, AMOUNT in USDT (19.999999)
    pcpay selftest                    check the cryptography on published test values
"""
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import btcaddr as b  # noqa: E402

SIGNET = "https://mempool.space/signet/api"
NILE = "https://nile.trongrid.io"
NILE_USDT = "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf"
KEYS = os.path.expanduser("~/.pcpay/keys.json")


# ---------------------------------------------------------------- Keccak-256 (Ethereum and Tron)
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M64 = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def keccak256(data):
    rate = 136
    msg = bytearray(data) + b"\x01" + b"\x00" * ((-len(data) - 2) % rate) + b"\x80"
    A = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            A[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i:off + 8 * i + 8], "little")
        for rc in RC:
            C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
            D = [C[(x - 1) % 5] ^ _rol(C[(x + 1) % 5], 1) for x in range(5)]
            A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
            B = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    B[y][(2 * x + 3 * y) % 5] = _rol(A[x][y], ROT[x][y])
            A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            A[0][0] ^= rc
    return b"".join(A[i % 5][i // 5].to_bytes(8, "little") for i in range(25))[:32]


# ---------------------------------------------------------------- ECDSA on secp256k1 (RFC 6979 nonces)
def _rfc6979(priv, h):
    x, z = priv.to_bytes(32, "big"), (int.from_bytes(h, "big") % b.N).to_bytes(32, "big")
    V, K = b"\x01" * 32, b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + z, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + z, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < b.N:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def sign(priv, h):
    """(r, s, recovery id) with low s."""
    z = int.from_bytes(h, "big")
    k = _rfc6979(priv, h)
    R = b._mul(k)
    r = R[0] % b.N
    s = pow(k, -1, b.N) * (z + r * priv) % b.N
    rec = (R[1] & 1) | (2 if R[0] >= b.N else 0)
    if s > b.N // 2:
        s, rec = b.N - s, rec ^ 1
    return r, s, rec


def verify(pub, h, r, s):
    z = int.from_bytes(h, "big")
    w = pow(s, -1, b.N)
    pt = b._add(b._mul(z * w % b.N), b._mul(r * w % b.N, pub))
    return pt is not None and pt[0] % b.N == r


def recover(h, r, s, rec):
    x = r + (b.N if rec & 2 else 0)
    y = pow((x ** 3 + 7) % b.P, (b.P + 1) // 4, b.P)
    if (y & 1) != (rec & 1):
        y = b.P - y
    z = int.from_bytes(h, "big")
    rinv = pow(r, -1, b.N)
    return b._add(b._mul(s * rinv % b.N, (x, y)), b._mul((-z) * rinv % b.N))


def der(r, s):
    def enc(v):
        x = v.to_bytes(33, "big").lstrip(b"\0")
        if x[0] & 0x80:
            x = b"\0" + x
        return b"\x02" + bytes([len(x)]) + x
    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body


# ---------------------------------------------------------------- Bitcoin (segwit v0, BIP143)
def dsha(x):
    return hashlib.sha256(hashlib.sha256(x).digest()).digest()


def varint(n):
    return bytes([n]) if n < 0xFD else b"\xfd" + n.to_bytes(2, "little")


def bech32_decode(addr):
    addr = addr.lower()
    hrp, _, data = addr.rpartition("1")
    if not hrp or len(data) < 8 or any(c not in b.CHARSET for c in data):
        raise ValueError(f"not a Bitcoin address: {addr}")
    vals = [b.CHARSET.index(c) for c in data]
    hrpx = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    if b._polymod(hrpx + vals) != 1:
        raise ValueError("bad checksum (bech32 v0 addresses only)")
    prog = b._convertbits(vals[1:-6], 5, 8)
    if len(vals[1:-6]) * 5 % 8:
        prog = prog[:-1]
    return hrp, vals[0], bytes(prog)


def script_for(addr):
    hrp, ver, prog = bech32_decode(addr)
    if hrp != "tb":
        raise ValueError("a signet address starts with tb1 (this tool refuses real Bitcoin addresses)")
    if ver != 0 or len(prog) not in (20, 32):
        raise ValueError("only tb1q addresses (segwit v0) are supported")
    return bytes([0, len(prog)]) + prog


def bip143_sighash(version, ins, outs, locktime, i, script_code, amount):
    hp = dsha(b"".join(bytes.fromhex(t)[::-1] + v.to_bytes(4, "little") for t, v, _, _ in ins))
    hs = dsha(b"".join(seq.to_bytes(4, "little") for _, _, _, seq in ins))
    ho = dsha(b"".join(val.to_bytes(8, "little") + varint(len(sc)) + sc for val, sc in outs))
    t, v, _, seq = ins[i]
    pre = (version.to_bytes(4, "little") + hp + hs + bytes.fromhex(t)[::-1] + v.to_bytes(4, "little") + script_code
           + amount.to_bytes(8, "little") + seq.to_bytes(4, "little") + ho + locktime.to_bytes(4, "little") + (1).to_bytes(4, "little"))
    return dsha(pre)


def btc_tx(priv, utxos, to, amount, feerate, rbf=True):
    """utxos: [(txid, vout, value)]; returns (raw hex, fee, the inputs spent). All inputs are ours (P2WPKH).
    rbf=False: the transaction does not signal replacement (the bank's sends: a later one never replaces it)."""
    pub = b._compress(b._mul(priv))
    h160 = hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()
    mine = b"\x00\x14" + h160
    script_code = b"\x19\x76\xa9\x14" + h160 + b"\x88\xac"
    chosen, total = [], 0
    for u in sorted(utxos, key=lambda u: -u[2]):
        chosen.append(u)
        total += u[2]
        fee = int((11 + 68 * len(chosen) + 31 * 2) * feerate) + 1
        if total >= amount + fee:
            break
    else:
        raise ValueError(f"not enough signet BTC: you hold {total / 1e8:.8f}, need {(amount + fee) / 1e8:.8f} with the fee")
    change = total - amount - fee
    outs = [(amount, script_for(to))] + ([(change, mine)] if change >= 546 else [])
    if change < 546:
        fee += change
    ins = [(t, v, val, 0xFFFFFFFD if rbf else 0xFFFFFFFE) for t, v, val in chosen]
    wit = b""
    for i, (_, _, val, _) in enumerate(ins):
        r, s, _ = sign(priv, bip143_sighash(2, ins, outs, 0, i, script_code, val))
        sig = der(r, s) + b"\x01"
        wit += b"\x02" + varint(len(sig)) + sig + varint(len(pub)) + pub
    raw = (b"\x02\x00\x00\x00\x00\x01" + varint(len(ins))
           + b"".join(bytes.fromhex(t)[::-1] + v.to_bytes(4, "little") + b"\x00" + seq.to_bytes(4, "little") for t, v, _, seq in ins)
           + varint(len(outs)) + b"".join(val.to_bytes(8, "little") + varint(len(sc)) + sc for val, sc in outs)
           + wit + b"\x00\x00\x00\x00")
    return raw.hex(), fee, [(t, v) for t, v, _ in chosen]


# ---------------------------------------------------------------- Tron
def b58check(data):
    data = data + dsha(data)[:4]
    n, s = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = b.B58[r] + s
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + s


def tron_body(pub):
    return keccak256(pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))[-20:]


def tron_address(priv):
    return b58check(b"\x41" + tron_body(b._mul(priv)))


def tron_hex(addr):
    try:
        raw = b.b58decode_check(addr)
    except ValueError:
        raw = b""
    if len(raw) != 21 or raw[0] != 0x41:
        raise ValueError(f"not a Tron address: {addr}")
    return raw


# ---------------------------------------------------------------- the network
def http(url, body=None, text=False):
    data = (body if isinstance(body, bytes) else json.dumps(body).encode()) if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "pcpay-testnet/1",
                                                          "Content-Type": "text/plain" if text else "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        out = r.read()
    return out.decode() if text else json.loads(out)


def load():
    if not os.path.exists(KEYS):
        sys.exit("no keys yet: run  pcpay init")
    with open(KEYS) as f:
        k = json.load(f)
    return int(k["btc"], 16), int(k["tron"], 16)


def btc_address(priv):
    return b.p2wpkh(b._compress(b._mul(priv)), "tb")


def amount_units(text, decimals):
    whole, _, part = text.partition(".")
    if not (whole + part).isdigit() or len(part) > decimals:
        raise ValueError(f"not an amount with at most {decimals} decimals: {text}")
    return int(whole or 0) * 10**decimals + int(part.ljust(decimals, "0") or 0)


def cmd_balance(bk, tk):
    conf, unconf = btc_balance(bk)
    print(f"signet BTC  {btc_address(bk)}\n  {conf / 1e8:.8f} confirmed" + (f", {unconf / 1e8:.8f} on the way" if unconf else ""))
    trx, usdt, active = tron_balance(tk)
    print(f"Nile        {tron_address(tk)}\n  {trx / 1e6:.6f} TRX (pays fees), {usdt / 1e6:.6f} USDT"
          + ("" if active else "\n  (not active yet: a faucet's TRX activates it)"))


def btc_send(priv, to, amount, api=SIGNET, exclude=(), rbf=True):
    """Send `amount` satoshi; returns (txid, fee, the inputs spent). `exclude`: outpoints already spent by
    our own transactions the API may not show yet."""
    script_for(to)
    a = btc_address(priv)
    utxos = [(u["txid"], u["vout"], u["value"]) for u in http(f"{api}/address/{a}/utxo") if (u["txid"], u["vout"]) not in set(exclude)]
    try:
        feerate = max(1.0, float(http(f"{api}/v1/fees/recommended")["halfHourFee"]))
    except Exception:
        feerate = 2.0
    raw, fee, spent = btc_tx(priv, utxos, to, amount, feerate, rbf)
    txid = http(f"{api}/tx", raw.encode(), text=True).strip()
    if len(txid) != 64:
        raise ValueError(f"the network refused the transaction: {txid[:200]}")
    return txid, fee, spent


def btc_balance(priv, api=SIGNET):
    """(confirmed, unconfirmed) satoshi."""
    utxos = http(f"{api}/address/{btc_address(priv)}/utxo")
    return (sum(u["value"] for u in utxos if u["status"]["confirmed"]), sum(u["value"] for u in utxos if not u["status"]["confirmed"]))


def btc_tx_state(txid, api=SIGNET):
    """'final' (confirmed), 'pending' (in the mempool) or 'missing' (the network does not know it)."""
    try:
        st = http(f"{api}/tx/{txid}/status")
    except urllib.error.HTTPError as e:
        if e.code in (400, 404):
            return "missing"
        raise
    return "final" if st.get("confirmed") else "pending"


def _tron_broadcast(priv, tx):
    txid = hashlib.sha256(bytes.fromhex(tx["raw_data_hex"])).digest()
    if txid.hex() != tx["txID"]:
        raise ValueError("the transaction ID does not match its contents; not signing")
    r, s, rec = sign(priv, txid)
    tx["signature"] = [r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + f"{rec + 27:02x}"]
    return tx


def tron_send_usdt(priv, to, amount, api=NILE, contract=NILE_USDT):
    """Send `amount` micro-USDT; returns the transaction ID."""
    me = tron_address(priv)
    param = (b"\0" * 12 + tron_hex(to)[1:]).hex() + amount.to_bytes(32, "big").hex()
    got = http(f"{api}/wallet/triggersmartcontract", {
        "owner_address": me, "contract_address": contract, "function_selector": "transfer(address,uint256)",
        "parameter": param, "fee_limit": 100_000_000, "call_value": 0, "visible": True})
    tx = got.get("transaction")
    if not got.get("result", {}).get("result") or not tx:
        raise ValueError(f"Nile refused to build the transfer: {str(got)[:200]}")
    return _tron_send(priv, _tron_broadcast(priv, tx), api)


def tron_send_trx(priv, to, sun, api=NILE):
    """Send `sun` (micro-TRX); returns the transaction ID."""
    tron_hex(to)
    tx = http(f"{api}/wallet/createtransaction", {"owner_address": tron_address(priv), "to_address": to, "amount": sun, "visible": True})
    if "raw_data_hex" not in tx:
        raise ValueError(f"Nile refused to build the transfer: {str(tx)[:200]}")
    return _tron_send(priv, _tron_broadcast(priv, tx), api)


def _tron_send(priv, tx, api):
    res = http(f"{api}/wallet/broadcasttransaction", tx)
    if not res.get("result"):
        msg = res.get("message", "")
        try:
            msg = bytes.fromhex(msg).decode()
        except ValueError:
            pass
        raise ValueError(f"Nile refused it: {res.get('code', '')} {msg}")
    return tx["txID"]


def tron_balance(priv, api=NILE, contract=NILE_USDT):
    """(TRX in sun, USDT in micro-USDT, active)."""
    acct = http(f"{api}/v1/accounts/{tron_address(priv)}").get("data", [])
    if not acct:
        return 0, 0, False
    usdt = sum(int(tok.get(contract, 0)) for tok in acct[0].get("trc20", []))
    return acct[0].get("balance", 0), usdt, True


def tron_tx_state(txid, api=NILE):
    """'final' (in a block and succeeded), 'failed' (in a block, reverted), 'pending' (not in a block yet)."""
    info = http(f"{api}/wallet/gettransactioninfobyid", {"value": txid})
    if not info or "blockNumber" not in info:
        return "pending"
    result = info.get("receipt", {}).get("result", "SUCCESS")
    return "final" if result == "SUCCESS" and info.get("result") != "FAILED" else "failed"


def cmd_btc_send(bk, to, amount_text):
    amount = amount_units(amount_text, 8)
    txid, fee, _ = btc_send(bk, to, amount)
    print(f"sent {amount / 1e8:.8f} signet BTC to {to} (fee {fee} sat)\n  transaction {txid}\n"
          f"  see it: https://mempool.space/signet/tx/{txid}")


def cmd_tron_send(tk, to, amount_text):
    amount = amount_units(amount_text, 6)
    txid = tron_send_usdt(tk, to, amount)
    print(f"sent {amount / 1e6:.6f} USDT to {to}\n  transaction {txid}\n"
          f"  see it: https://nile.tronscan.org/#/transaction/{txid}")


def selftest():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert tron_body(b._mul(1)).hex() == "7e5f4552091a69125d5dfcb7b8c2659029395bdf"  # the well-known key 1
    # BIP143, native P2WPKH example: the sighash of input 1.
    ins = [("9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff", 0, 0, 0xFFFFFFEE),
           ("8ac60eb9575db5b2d987e29f301b5b819ea83a5c6579d282d189cc04b8e151ef", 1, 0, 0xFFFFFFFF)]
    outs = [(112340000, bytes.fromhex("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac")),
            (223450000, bytes.fromhex("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac"))]
    h = bip143_sighash(1, ins, outs, 17, 1, bytes.fromhex("1976a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac"), 600000000)
    assert h.hex() == "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670", h.hex()
    # RFC 6979 with the well-known key 1 and message "Satoshi Nakamoto" (the libsecp256k1 / python-ecdsa vector).
    r, s, rec = sign(1, hashlib.sha256(b"Satoshi Nakamoto").digest())
    assert (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex() == (
        "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
        "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5"), "rfc6979"
    for priv in (1, 0xC0FFEE, b.N - 2):
        hh = hashlib.sha256(str(priv).encode()).digest()
        r, s, rec = sign(priv, hh)
        assert verify(b._mul(priv), hh, r, s) and recover(hh, r, s, rec) == b._mul(priv)
    for bad in ("THE_ADDRESS_IT_PRINTED", "tb1qnotanaddress", ""):
        try:
            script_for(bad)
            raise AssertionError("accepted " + bad)
        except ValueError as e:
            assert "substring" not in str(e)
    try:
        tron_hex("TNotATronAddress0")
        raise AssertionError("accepted a bad Tron address")
    except ValueError:
        pass
    assert bech32_decode(b.p2wpkh(b._compress(b._mul(5)), "tb"))[2] == hashlib.new(
        "ripemd160", hashlib.sha256(b._compress(b._mul(5))).digest()).digest()
    print("selftest: keccak, Tron address of key 1, BIP143 sighash, RFC 6979, sign/verify/recover, bech32: PASS")


def main():
    a = sys.argv[1:]
    if a == ["selftest"]:
        return selftest()
    if a == ["init"]:
        if os.path.exists(KEYS):
            sys.exit(f"you already have keys in {KEYS}")
        os.makedirs(os.path.dirname(KEYS), mode=0o700, exist_ok=True)
        fd = os.open(KEYS, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"note": "pcpay test-network keys (signet, Nile): never for real money",
                       "btc": f"{int.from_bytes(os.urandom(32), 'big') % (b.N - 1) + 1:064x}",
                       "tron": f"{int.from_bytes(os.urandom(32), 'big') % (b.N - 1) + 1:064x}"}, f)
        bk, tk = load()
        print(f"your keys are in {KEYS}\n  signet BTC address: {btc_address(bk)}\n  Nile address:       {tron_address(tk)}")
        return
    bk, tk = load()
    if a == ["btc-address"]:
        print(btc_address(bk))
    elif a == ["tron-address"]:
        print(tron_address(tk))
    elif a == ["balance"]:
        cmd_balance(bk, tk)
    elif len(a) == 3 and a[0] == "btc-send":
        cmd_btc_send(bk, a[1], a[2])
    elif len(a) == 3 and a[0] == "tron-send":
        cmd_tron_send(tk, a[1], a[2])
    else:
        print(__doc__)
        return 64


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as e:
        sys.exit(f"pcpay: {e}")
