"""Reference verifier, in Python, for the PrimeChain cash spend proof (spec parts 2 to 4).
Independent of Plonky3: reads the proof file, replays the whole transcript, checks every
Merkle opening and the FRI arithmetic. The constraint check at zeta (part 1) is not in yet.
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

def verify(g, proof_bytes, public_values, label, consts):
    pr = parse(proof_bytes); ov = pr['ov']; fri = pr['fri']; Q = g['queries']; LB = g['log_blowup']
    res = {}
    res['shape'] = (pr['degree_bits'] == 8 and len(ov['trace_local']) == 299 and len(ov['trace_next']) == 299
        and len(ov['pre_local']) == 8 and ov['pre_next'] is None and len(ov['quot']) == 8
        and all(len(q) == 4 for q in ov['quot']) and len(ov['random']) == 4 and pr['ood_pow'] == 0)
    t = Transcript(label)
    seed(t, b'p3-uni-stark', consts['ph_stark'], [8, 7, 299, 8, 0, 8, 1, 0])
    t.digest(pr['trace_c'][0]); t.digest(consts['pre_c'])
    t.felts([v * R % P for v in public_values])
    alpha = t.ext()
    t.digest(pr['quot_c'][0]); t.digest(pr['rand_c'][0])
    zeta = t.ext()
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
    good = all(v is True or k == 'keccak calls' for k, v in res.items()) and res['keccak calls'] == len(calls)
    print('honest proof accepted:', good)
