"""Reference verifier, in Python, for the PrimeChain cash spend proof (spec parts 1 to 4).
Independent of Plonky3: reads the proof file, replays the whole transcript, checks every
Merkle opening and the FRI arithmetic. It also checks the spend circuit's constraints at zeta (part 1).
Usage: python3 -I ref_verify.py golden.json"""
import json, sys
P = 15 * 2**27 + 1; R = 2**32 % P; RINV = pow(R, -1, P); W = 11
TWO_ADIC = [0x1, 0x78000000, 0x67055c21, 0x5ee99486, 0xbb4c4e4, 0x2d4cc4da, 0x669d6090, 0x17b56c64,
    0x67456167, 0x688442f9, 0x145e952d, 0x4fe61226, 0x4c734715, 0x11c33e2a, 0x62c3d2b1,
    0x77cad399, 0x54c131f4, 0x4cabd6a6, 0x5cf5713f, 0x3e9430e8, 0xba067a3, 0x18adc27d,
    0x21fd55bc, 0x4b859b3d, 0x3bd57996, 0x4483d85a, 0x3a26eef8, 0x1a427a41]
GEN = 31
# ---------- Keccak-f[1600]
RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,0x000000000000808B,0x0000000080000001,
      0x8000000080008081,0x8000000000008009,0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
      0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,
      0x000000000000800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
M64 = 2**64 - 1
def rol(x, n): return ((x << n) | (x >> (64 - n))) & M64 if n else x
def keccak_f(lanes):  # lanes[i], i = x + 5y
    a = [[lanes[x + 5*y] for y in range(5)] for x in range(5)]
    for rc in RC:
        c = [a[x][0]^a[x][1]^a[x][2]^a[x][3]^a[x][4] for x in range(5)]
        d = [c[(x-1)%5] ^ rol(c[(x+1)%5], 1) for x in range(5)]
        a = [[a[x][y]^d[x] for y in range(5)] for x in range(5)]
        b = [[0]*5 for _ in range(5)]
        for x in range(5):
            for y in range(5): b[y][(2*x+3*y)%5] = rol(a[x][y], ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x+1)%5][y]) & b[(x+2)%5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return [a[i % 5][i // 5] for i in range(25)]
def keccak256(msg):
    rate = 136; m = bytearray(msg) + b'\x01' + b'\x00' * ((-len(msg) - 2) % rate) + b'\x80'
    if len(m) % rate: m = bytearray(msg) + b'\x81'
    st = [0]*25
    for off in range(0, len(m), rate):
        for i in range(17): st[i] ^= int.from_bytes(m[off+8*i:off+8*i+8], 'little')
        st = keccak_f(st)
    return b''.join(st[i].to_bytes(8, 'little') for i in range(4))
def sponge_u64(words):  # PaddingFreeSponge<KeccakF, 25, 17, 4>: overwrite mode, no padding
    st = [0]*25; i = 0
    for w in words:
        st[i] = w; i += 1
        if i == 17: st = keccak_f(st); i = 0
    if i: st = keccak_f(st)
    if not words: pass
    return tuple(st[:4])
def leaf_hash(monty_vals):  # field elements (Montgomery form) packed two per u64, low first
    v = list(monty_vals); words = [v[k] | (v[k+1] << 32) if k + 1 < len(v) else v[k] for k in range(0, len(v), 2)]
    return sponge_u64(words)
def compress(a, b): return sponge_u64(list(a) + list(b))
# ---------- field and extension
def finv(a): return pow(a, P - 2, P)
def ef(c): return tuple(x % P for x in c)
def eadd(a, b): return tuple((x + y) % P for x, y in zip(a, b))
def esub(a, b): return tuple((x - y) % P for x, y in zip(a, b))
def emul(a, b):
    r = [0]*7
    for i in range(4):
        for j in range(4): r[i+j] += a[i]*b[j]
    return tuple((r[k] + W * (r[k+4] if k + 4 < 7 else 0)) % P for k in range(4))
def escal(a, s): return tuple(x * s % P for x in a)
def epow(a, e):
    r = (1, 0, 0, 0)
    while e:
        if e & 1: r = emul(r, a)
        a = emul(a, a); e >>= 1
    return r
def einv(a): return epow(a, P**4 - 2)
ONE = (1, 0, 0, 0); ZERO = (0, 0, 0, 0)
def rev(i, bits): return int(format(i, '0%db' % bits)[::-1], 2) if bits else 0
# ---------- postcard reader
class Rd:
    def __init__(s, b): s.b = b; s.p = 0
    def byte(s): v = s.b[s.p]; s.p += 1; return v
    def var(s):
        v = sh = 0
        while True:
            x = s.byte(); v |= (x & 0x7f) << sh; sh += 7
            if not x & 0x80: return v
    def felt(s): v = int.from_bytes(s.b[s.p:s.p+4], 'little'); s.p += 4; assert v < P; return v  # Montgomery form
    def efm(s): return tuple(s.felt() for _ in range(4))
    def vec(s, f): return [f() for _ in range(s.var())]
    def opt(s, f):
        t = s.byte(); assert t in (0, 1); return f() if t else None
    def digest(s): return tuple(s.var() for _ in range(4))
    def cap(s): return s.vec(s.digest)
    def multiproof(s): return (s.vec(lambda: s.vec(lambda: s.vec(s.felt))), s.vec(s.digest))  # salts[q][m], siblings
def parse(b):
    r = Rd(b); pr = {}
    pr['trace_c'], pr['quot_c'], pr['rand_c'] = r.cap(), r.cap(), r.opt(r.cap)
    ov = {}
    ov['trace_local'] = r.vec(r.efm); ov['trace_next'] = r.opt(lambda: r.vec(r.efm))
    ov['pre_local'] = r.opt(lambda: r.vec(r.efm)); ov['pre_next'] = r.opt(lambda: r.vec(r.efm))
    ov['quot'] = r.vec(lambda: r.vec(r.efm)); ov['random'] = r.opt(lambda: r.vec(r.efm))
    pr['ov'] = ov
    pr['rand_open'] = r.vec(lambda: r.vec(lambda: r.vec(lambda: r.vec(r.efm))))
    fri = {}
    fri['batch_pow'] = r.felt(); fri['commits'] = r.vec(r.cap); fri['commit_pows'] = r.vec(r.felt)
    fri['inputs'] = r.vec(lambda: (r.vec(lambda: r.vec(lambda: r.vec(r.felt))), r.multiproof()))
    fri['steps'] = r.vec(lambda: (r.vec(lambda: r.vec(r.efm)), r.multiproof()))
    fri['final'] = r.vec(r.efm); fri['query_pow'] = r.felt()
    pr['fri'] = fri; pr['degree_bits'] = r.var(); pr['ood_pow'] = r.felt()
    assert r.p == len(b), 'trailing bytes'
    return pr
def canon(m): return m * RINV % P
def cef(t): return tuple(canon(x) for x in t)
# ---------- transcript (spec part 2)
class Transcript:
    def __init__(s, start): s.inp = bytearray(start); s.out = []; s.calls = 0
    def absorb(s, b): s.out = []; s.inp += b
    def felts(s, monty_list): s.absorb(b''.join(m.to_bytes(4, 'little') for m in monty_list))
    def digest(s, d): s.absorb(b''.join(w.to_bytes(8, 'little') for w in d))
    def byte(s):
        if not s.out:
            h = keccak256(bytes(s.inp)); s.calls += 1; s.inp = bytearray(h); s.out = list(h)
        return s.out.pop()
    def u32(s): return int.from_bytes(bytes(s.byte() for _ in range(4)), 'little')
    def base(s):
        while True:
            v = s.u32() & (2**31 - 1)
            if v < P: return v
    def ext(s): return tuple(s.base() for _ in range(4))
    def bits(s, k): return s.u32() & ((1 << k) - 1)
    def pow_ok(s, k, witness_monty):
        if k == 0: return witness_monty == 0
        s.byte(); s.felts([witness_monty]); return s.bits(k) == 0
def seed(t, pid_name, pattern_hash, values):
    pid = bytearray(64); pid[0] = 1; pid[1:1+len(pid_name)] = pid_name; pid[63] = len(pid_name)
    inst = b''.join((8).to_bytes(4, 'big') + v.to_bytes(8, 'big') for v in values)
    S = bytes(pid) + pattern_hash + len(inst).to_bytes(4, 'big') + inst + b'\x80'
    t.felts([len(S) * R % P] + [int.from_bytes(S[i:i+3], 'little') * R % P for i in range(0, len(S), 3)])
# ---------- Merkle (spec part 4): pruned multi-opening, arity 2, one root
def merkle_verify(cap, height_log, indices, leaves, siblings):
    """leaves[q] = list of field elements (Montgomery) of the salted rows at indices[q]."""
    nodes = {}
    for i, lf in zip(indices, leaves):
        h = leaf_hash(lf)
        if i in nodes and nodes[i][1] != lf: return False  # duplicates must agree
        nodes[i] = (h, lf)
    cur = sorted((i, h) for i, (h, _) in nodes.items()); cursor = 0
    for _ in range(height_log):
        nxt = []; k = 0
        while k < len(cur):
            parent = cur[k][0] // 2; kids = []
            for pos in range(2):
                if k < len(cur) and cur[k][0] == 2 * parent + pos: kids.append(cur[k][1]); k += 1
                else:
                    if cursor >= len(siblings): return False
                    kids.append(siblings[cursor]); cursor += 1
            nxt.append((parent, compress(kids[0], kids[1])))
        cur = nxt
    return cursor == len(siblings) and len(cur) == 1 and cur[0][0] == 0 and len(cap) == 1 and cap[0] == cur[0][1]

# ---------- the spend circuit's constraints at zeta (spec part 1)
RC_INI = [0x69cbb6af, 0x46ad93f9, 0x60a00f4e, 0x6b1297cd, 0x23189afe, 0x732e7bef, 0x72c246de, 0x2c941900,
    0x0557eede, 0x1580496f, 0x3a3ea77b, 0x54f3f271, 0x0f49b029, 0x47872fe1, 0x221e2e36, 0x1ab7202e,
    0x487779a6, 0x3851c9d8, 0x38dc17c0, 0x209f8849, 0x268dcee8, 0x350c48da, 0x5b9ad32e, 0x0523272b,
    0x3f89055b, 0x01e894b2, 0x13ddedde, 0x1b2ef334, 0x7507d8b4, 0x6ceeb94e, 0x52eb6ba2, 0x50642905,
    0x05453f3f, 0x06349efc, 0x6922787c, 0x04bfff9c, 0x768c714a, 0x3e9ff21a, 0x15737c9c, 0x2229c807,
    0x0d47f88c, 0x097e0ecc, 0x27eadba0, 0x2d7d29e4, 0x3502aaa0, 0x0f475fd7, 0x29fbda49, 0x018afffd,
    0x0315b618, 0x6d4497d1, 0x1b171d9e, 0x52861abd, 0x2e5d0501, 0x3ec8646c, 0x6e5f250a, 0x148ae8e6,
    0x17f5fa4a, 0x3e66d284, 0x0051aa3b, 0x483f7913, 0x2cfe5f15, 0x023427ca, 0x2cc78315, 0x1e36ea47]
RC_FIN = [0x7290a80d, 0x6f7e5329, 0x598ec8a8, 0x76a859a0, 0x6559e868, 0x657b83af, 0x13271d3f, 0x1f876063,
    0x0aeeae37, 0x706e9ca6, 0x46400cee, 0x72a05c26, 0x2c589c9e, 0x20bd37a7, 0x6a2d3d10, 0x20523767,
    0x5b8fe9c4, 0x2aa501d6, 0x1e01ac3e, 0x1448bc54, 0x5ce5ad1c, 0x4918a14d, 0x2c46a83f, 0x4fcf6876,
    0x61d8d5c8, 0x6ddf4ff9, 0x11fda4d3, 0x02933a8f, 0x170eaf81, 0x5a9c314f, 0x49a12590, 0x35ec52a1,
    0x58eb1611, 0x5e481e65, 0x367125c9, 0x0eba33ba, 0x1fc28ded, 0x066399ad, 0x0cbec0ea, 0x75fd1af0,
    0x50f5bf4e, 0x643d5f41, 0x6f4fe718, 0x5b3cbbde, 0x1e3afb3e, 0x296fb027, 0x45e1547b, 0x4a8db2ab,
    0x59986d19, 0x30bcdfa3, 0x1db63932, 0x1d7c2824, 0x53b33681, 0x0673b747, 0x038a98a3, 0x2c5bce60,
    0x351979cd, 0x5008fb73, 0x547bca78, 0x711af481, 0x3f93bf64, 0x644d987b, 0x3c8bcd87, 0x608758b8]
RC_PAR = [0x5a8053c0, 0x693be639, 0x3858867d, 0x19334f6b, 0x128f0fd8, 0x4e2b1ccb, 0x61210ce0, 0x3c318939,
    0x0b5b2f22, 0x2edb11d5, 0x213effdf, 0x0cac4606, 0x241af16d]
def frac(n, k): return n * pow(pow(2, k, P), -1, P) % P
DIAG = [P-2, 1, 2, frac(1,1), 3, 4, frac(-1,1), P-3, P-4, frac(1,8), frac(1,2), frac(1,3), frac(1,27), frac(-1,8), frac(-1,4), frac(-1,27)]
def esum(xs):
    r = ZERO
    for x in xs: r = eadd(r, x)
    return r
def eb(v): return (v % P, 0, 0, 0)
def ext_layer(s):
    M = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
    s = [esum(escal(s[4*b + j], M[i][j]) for j in range(4)) for b in range(4) for i in range(4)]
    sums = [esum(s[k::4]) for k in range(4)]
    return [eadd(s[i], sums[i % 4]) for i in range(16)]
def int_layer(s):
    tot = esum(s)
    return [eadd(tot, escal(s[i], DIAG[i])) for i in range(16)]
def constraints(loc, nxt, s, pv):
    """Every constraint of the spend circuit, in the circuit's order; all vanish on an honest trace."""
    C = []; pos = 16; pub = [eb(v) for v in pv]
    def sbox(x, reg):  # degree 7 through one helper column holding x^3
        C.append(esub(reg, emul(emul(x, x), x))); return emul(emul(reg, reg), x)
    def full(st, rc):
        nonlocal pos
        new = []
        for i in range(16): new.append(sbox(eadd(st[i], eb(rc[i])), loc[pos + i]))
        st = ext_layer(new); post = loc[pos + 16:pos + 32]; pos += 32
        C.extend(esub(st[i], post[i]) for i in range(16)); return list(post)
    st = ext_layer(list(loc[:16]))
    for r in range(4): st = full(st, RC_INI[16*r:16*r+16])
    for r in range(13):
        x = sbox(eadd(st[0], eb(RC_PAR[r])), loc[pos]); C.append(esub(x, loc[pos + 1]))
        st[0] = loc[pos + 1]; pos += 2; st = int_layer(st)
    for r in range(4): st = full(st, RC_FIN[16*r:16*r+16])
    out = st; inp = loc[:16]; ninp = nxt[:16]; bit = loc[298]; nbit = nxt[298]
    NFV, CMV, LINK, ROOTV, NFS, CMS, ROOTS, OUT = range(8)
    DV, SV, DS, SS, NET, MODE = 40, 41, 42, 43, 44, 45
    when = lambda c, x: C.append(emul(c, x))
    C.append(emul(bit, esub(ONE, bit)))
    mode = pub[MODE]; C.append(emul(mode, esub(ONE, mode))); refresh = esub(ONE, mode)
    for sel, off, den, ser in ((NFV, 16, DV, SV), (NFS, 24, DS, SS)):  # nullifier = hash(key, tag 1, denomination, series, network)
        c = s[sel]
        for k in range(8): when(c, esub(out[k], pub[off + k]))
        when(c, esub(inp[4], eb(1))); when(c, esub(inp[5], pub[den])); when(c, esub(inp[6], pub[ser])); when(c, esub(inp[7], pub[NET]))
        for k in range(8, 16): when(c, inp[k])
        for k in range(4): when(c, esub(ninp[k], inp[k]))   # same key as the note in the next row
    for sel, den, ser, gate in ((CMV, DV, SV, ONE), (CMS, DS, SS, ONE), (OUT, DV, SV, refresh)):  # commitment = hash(key, randomness, denomination, series, network, tag 2)
        c = emul(s[sel], gate)
        when(c, esub(inp[8], pub[den])); when(c, esub(inp[9], pub[ser])); when(c, esub(inp[10], pub[NET]))
        when(c, esub(inp[11], eb(2)))
        for k in range(12, 16): when(c, inp[k])
    for k in range(8): when(emul(s[OUT], refresh), esub(out[k], pub[32 + k]))
    for k in range(8):                        # the path: this hash is the next row's left or right input
        when(s[LINK], eadd(emul(esub(ONE, nbit), esub(ninp[k], out[k])), emul(nbit, esub(ninp[8 + k], out[k]))))
    for k in range(8): when(s[ROOTV], esub(out[k], pub[k]))
    for k in range(8): when(s[ROOTS], esub(out[k], pub[8 + k]))
    return C
def constraint_check(ov, pv, alpha, zeta):
    zh = lambda x, shift: esub(epow(escal(x, finv(shift)), 128), ONE)   # vanishing polynomial of shift * <w_7>
    Z = zh(zeta, 1)
    if Z == ZERO: return False, 0
    C = constraints([cef(v) for v in ov['trace_local']], [cef(v) for v in ov['trace_next']], [cef(v) for v in ov['pre_local']], pv)
    acc = ZERO
    for c in C: acc = eadd(emul(acc, alpha), c)
    shifts = [GEN * pow(TWO_ADIC[10], i, P) % P for i in range(8)]      # the 8 quotient chunk domains
    q = ZERO
    for i in range(8):
        w = ONE
        for j in range(8):
            if j != i: w = emul(w, emul(zh(zeta, shifts[j]), einv(zh(eb(shifts[i]), shifts[j]))))
        v = [cef(x) for x in ov['quot'][i]]   # 4 base columns opened at zeta, recombined with 1, X, X^2, X^3
        q = eadd(q, emul(w, esum(emul(v[k], tuple(int(k == m) for m in range(4))) for k in range(4))))
    return emul(q, Z) == acc, len(C)

def verify(g, proof_bytes, public_values, label, consts):
    pr = parse(proof_bytes); ov = pr['ov']; fri = pr['fri']; Q = g['queries']; LB = g['log_blowup']
    res = {}
    res['shape'] = (pr['degree_bits'] == 8 and len(ov['trace_local']) == 299 and len(ov['trace_next']) == 299
        and len(ov['pre_local']) == 8 and ov['pre_next'] is None and len(ov['quot']) == 8
        and all(len(q) == 4 for q in ov['quot']) and len(ov['random']) == 4 and pr['ood_pow'] == 0)
    t = Transcript(label)
    seed(t, b'p3-uni-stark', consts['ph_stark'], [8, 7, 299, 8, 0, 8, 1, 0])
    if len(public_values) != 46 or any(not 0 <= v < P for v in public_values): return {'public values': False}
    t.digest(pr['trace_c'][0]); t.digest(consts['pre_c'])
    t.felts([v * R % P for v in public_values])
    alpha = t.ext()
    t.digest(pr['quot_c'][0]); t.digest(pr['rand_c'][0])
    zeta = t.ext()
    res['spend rules hold at zeta'], res['constraints'] = constraint_check(ov, public_values, alpha, zeta)
    # opening claims, in order: random, trace, quotient chunks, preprocessed (part 3)
    ro = pr['rand_open']
    z = zeta; zn = escal(zeta, TWO_ADIC[7])
    claims = [  # (commitment, [matrices: [(point, values in EF canonical)]])
        (pr['rand_c'][0], [[(z, [cef(v) for v in ov['random'] + ro[0][0][0]])]]),
        (pr['trace_c'][0], [[(z, [cef(v) for v in ov['trace_local'] + ro[1][0][0]]), (zn, [cef(v) for v in ov['trace_next'] + ro[1][0][1]])]]),
        (pr['quot_c'][0], [[(z, [cef(v) for v in ov['quot'][k] + ro[2][k][0]])] for k in range(8)]),
        (consts['pre_c'], [[(z, [cef(v) for v in ov['pre_local'] + ro[3][0][0]])]]),
    ]
    res['hiding values present'] = [len(x[0][0]) for x in ro] == [4, 4, 4, 0] and len(ro[2]) == 8
    seed(t, b'p3-fri-pcs', consts['ph_pcs'], [4, 1, 1, 1, 2, 8] + [1]*8 + [1, 1])
    for _, mats in claims:
        for mat in mats:
            for _, vals in mat: t.felts([x * R % P for v in vals for x in v])
    res['batch pow zero'] = t.pow_ok(0, fri['batch_pow'])
    a2 = t.ext()
    seed(t, b'p3-fri', consts['ph_fri'], [LB, 1] + [1]*8)
    betas = []
    for c in fri['commits']: t.digest(c[0]); betas.append(t.ext())
    res['commit pows zero'] = all(w == 0 for w in fri['commit_pows'])
    t.felts([x for v in fri['final'] for x in v])
    res['query proof of work'] = t.pow_ok(g['pow'], fri['query_pow'])
    idx = [t.bits(10) for _ in range(Q)]
    res['keccak calls'] = t.calls
    # Merkle openings of the four input commitments
    ok = True
    for (com, mats), (opened, (salts, sibs)) in zip(claims, fri['inputs']):
        leaves = [[x for m in range(len(mats)) for x in opened[q][m] + salts[q][m]] for q in range(Q)]
        widths_ok = all(len(opened[q][m]) == len(mats[m][0][1]) and len(salts[q][m]) == 4 for q in range(Q) for m in range(len(mats)))
        ok &= widths_ok and merkle_verify([com], 10, idx, leaves, sibs)
    res['input Merkle openings (4 commitments)'] = ok
    # reduced openings and folding (part 3)
    total = sum(len(vals) for _, mats in claims for mat in mats for _, vals in mat)
    apows = [ONE]
    for _ in range(total): apows.append(emul(apows[-1], a2))
    sums_z = []; off = 0
    for _, mats in claims:
        for mat in mats:
            for _, vals in mat:
                s = ZERO
                for j, v in enumerate(vals): s = eadd(s, emul(apows[off + j], v))
                sums_z.append((off, s)); off += len(vals)
    folds_ok = True; rows_by_round = [[] for _ in range(8)]; idx_by_round = [[] for _ in range(8)]
    for q, i in enumerate(idx):
        x = GEN * pow(TWO_ADIC[10], rev(i, 10), P) % P
        RO = ZERO; k = 0
        for ci, (_, mats) in enumerate(claims):
            opened = fri['inputs'][ci][0][q]
            for m, mat in enumerate(mats):
                row = [canon(v) for v in opened[m]]
                for zpt, vals in mat:
                    o, sz = sums_z[k]; k += 1
                    sx = ZERO
                    for j, rv in enumerate(row): sx = eadd(sx, escal(apows[o + j], rv))
                    d = esub(zpt, (x, 0, 0, 0))
                    if d == ZERO: return res | {'opening point equals query point': True}
                    RO = eadd(RO, emul(esub(sz, sx), einv(d)))
        e = RO; j = i
        for r in range(8):
            sib = cef(fri['steps'][r][0][q][0])
            lo, hi = (e, sib) if j % 2 == 0 else (sib, e)
            rows_by_round[r].append([fri['steps'][r][0][q][0], (lo, hi)]); j >>= 1; idx_by_round[r].append(j)
            lf = 10 - (r + 1)
            s = pow(TWO_ADIC[lf + 1], rev(j, lf), P)
            inv2s = finv(2 * s % P)
            e = eadd(escal(eadd(lo, hi), finv(2)), emul(escal(esub(lo, hi), inv2s), betas[r]))
        folds_ok &= (e == cef(fri['final'][0]))
    res['folding reaches the final value (50 queries)'] = folds_ok
    ok = True
    for r in range(8):
        sal, sibs = fri['steps'][r][1]
        leaves = [[x * R % P for v in rows_by_round[r][q][1] for x in v] + sal[q][0] for q in range(Q)]
        ok &= all(len(sal[q]) == 1 and len(sal[q][0]) == 4 for q in range(Q)) and merkle_verify(fri['commits'][r], 9 - r, idx_by_round[r], leaves, sibs)
    res['folding Merkle openings (8 rounds)'] = ok
    return res

if __name__ == '__main__':
    g = json.load(open(sys.argv[1])); calls = g['keccak_calls']; label = g['label'].encode()
    # Constants of the circuit (pattern hashes, selector commitment), read off the recorded run.
    c0 = bytes.fromhex(calls[0]['in']); body = c0[len(label):len(label) + 268]
    unpack = lambda b, n: b''.join((int.from_bytes(b[4*k:4*k+4], 'little') * RINV % P).to_bytes(3, 'little') for k in range(1, len(b)//4))[:n]
    ph_stark = unpack(body, 197)[64:96]
    pre = c0[len(label) + 268 + 32: len(label) + 268 + 64]; pre_c = tuple(int.from_bytes(pre[8*k:8*k+8], 'little') for k in range(4))
    c2 = bytes.fromhex(calls[2]['in']); ph_pcs = unpack(c2[32:32+396], 293)[64:96]
    c3 = bytes.fromhex(calls[3]['in']); ph_fri = unpack(c3[32:32+300], 221)[64:96]
    consts = dict(ph_stark=ph_stark, ph_pcs=ph_pcs, ph_fri=ph_fri, pre_c=pre_c)
    proof = bytes.fromhex(g['proof']); pv = [int(v) for v in g['public_values']]
    res = verify(g, proof, pv, label, consts)
    for k, v in res.items(): print('  %-46s %s' % (k, v))
    good = all(v is True or k in ('keccak calls', 'constraints') for k, v in res.items()) and res['keccak calls'] == len(calls)
    print('honest proof accepted:', good)
