"""Independent replay of the start of the spend proof's Fiat-Shamir transcript (spec part 2).
Reads golden.json (recorded from Plonky3) and rebuilds the first Keccak inputs from the rules
in docs/stark-verifier-spec.md, without Plonky3."""
import json, sys
P = 15 * 2**27 + 1
R = 2**32 % P
RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,0x000000000000808B,0x0000000080000001,
      0x8000000080008081,0x8000000000008009,0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
      0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,
      0x000000000000800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
M = 2**64 - 1
def rol(x, n): return ((x << n) | (x >> (64 - n))) & M if n else x
def keccak_f(a):
    for rc in RC:
        c = [a[x][0]^a[x][1]^a[x][2]^a[x][3]^a[x][4] for x in range(5)]
        d = [c[(x-1)%5] ^ rol(c[(x+1)%5], 1) for x in range(5)]
        a = [[a[x][y]^d[x] for y in range(5)] for x in range(5)]
        b = [[0]*5 for _ in range(5)]
        for x in range(5):
            for y in range(5): b[y][(2*x+3*y)%5] = rol(a[x][y], ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x+1)%5][y]) & b[(x+2)%5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a
def keccak256(msg):  # legacy Keccak padding (0x01), not SHA3 (0x06)
    rate = 136; m = bytearray(msg) + b'\x01' + b'\x00' * ((-len(msg) - 2) % rate) + b'\x80'
    if len(m) % rate: m = bytearray(msg) + b'\x81'
    a = [[0]*5 for _ in range(5)]
    for off in range(0, len(m), rate):
        blk = m[off:off+rate]
        for i in range(rate // 8): a[i % 5][i // 5] ^= int.from_bytes(blk[8*i:8*i+8], 'little')
        a = keccak_f(a)
    return b''.join(a[i % 5][i // 5].to_bytes(8, 'little') for i in range(4))
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7f; n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n: return bytes(out)
def in_proof(digest):  # a Keccak digest is 4 u64 words; postcard writes each as a varint
    return b''.join(varint(int.from_bytes(digest[i:i+8], 'little')) for i in range(0, 32, 8)) in proof
def mont(x): return (x * R) % P
def felt(x): return mont(x).to_bytes(4, 'little')          # how the transcript absorbs a field element
def seed_elements(b):                                       # bytes -> length, then 3-byte little-endian chunks
    out = [len(b)] + [int.from_bytes(b[i:i+3], 'little') for i in range(0, len(b), 3)]
    return b''.join(felt(v) for v in out)

g = json.load(open(sys.argv[1])); calls = g['keccak_calls']; proof = bytes.fromhex(g['proof'])
ok = all(keccak256(bytes.fromhex(c['in'])).hex() == c['out'] for c in calls)
print('our Keccak-256 matches all', len(calls), 'recorded calls:', ok)

label = g['label'].encode()
c0 = bytes.fromhex(calls[0]['in'])
# The seed (spec part 2): protocol id (64), pattern hash (32), instance label, domain tag.
pid = bytearray(64); pid[0] = 1; pid[1:13] = b'p3-uni-stark'; pid[63] = 12
inst = b''.join(len(x).to_bytes(4, 'big') + x for x in
    [v.to_bytes(8, 'big') for v in [2, 7, 299, 8, 0, g['n_chunks'] if 'n_chunks' in g else 0, 1, 0]])
# the pattern hash is a constant of the circuit: take it from the recording, check the rest
seed_len = 64 + 32 + 4 + 96 + 1
body = c0[len(label):len(label) + 4 * (1 + -(-seed_len // 3))]
packed = [int.from_bytes(body[4*i:4*i+4], 'little') * pow(R, -1, P) % P for i in range(len(body) // 4)]
seed = b''.join(v.to_bytes(3, 'little') for v in packed[1:])[:seed_len]
print('seed length element', packed[0], '== 197:', packed[0] == 197)
print('protocol id matches:', seed[:64] == bytes(pid))
pattern_hash = seed[64:96]
n_chunks = int.from_bytes(seed[100 + 12*5 + 4: 100 + 12*5 + 12], 'big')
inst = b''.join(len(x).to_bytes(4, 'big') + x for x in [v.to_bytes(8, "big") for v in [8, 7, 299, 8, 0, n_chunks, 1, 0]])
print('instance values match (committed degree bits 8, trace degree bits 7, widths 299 and 8, periodic 0, chunks %d, next-row flags 1 0):' % n_chunks,
      seed[96:100] == len(inst).to_bytes(4, 'big') and seed[100:196] == inst and seed[196] == 0x80)
rebuilt_seed = seed_elements(bytes(pid) + pattern_hash + len(inst).to_bytes(4, 'big') + inst + b'\x80')
rest = c0[len(label) + len(rebuilt_seed):]
trace_c, pre_c, pv = rest[:32], rest[32:64], rest[64:]
print('call 0 = label + seed + trace commitment + preprocessed commitment + public values:',
      c0[:len(label)] == label and c0[len(label):len(label)+len(rebuilt_seed)] == rebuilt_seed
      and in_proof(trace_c) and pv == b''.join(felt(int(v)) for v in g['public_values']))
print('preprocessed commitment (a constant of the circuit):', pre_c.hex())
# alpha: 4 base elements, each from 4 output bytes taken from the END of the output buffer, reversed
def draw(out):
    buf = list(out); vals = []
    while len(vals) < 4:
        b = bytes(buf.pop() for _ in range(4)); v = int.from_bytes(b, 'little') & (2**31 - 1)
        if v < P: vals.append(v)
    return vals, buf
alpha, left = draw(bytes.fromhex(calls[0]['out']))
c1 = bytes.fromhex(calls[1]['in'])
print('call 1 = previous output + quotient commitment + random commitment:',
      c1[:32] == bytes.fromhex(calls[0]['out']) and in_proof(c1[32:64]) and in_proof(c1[64:96]) and len(c1) == 96)
zeta, _ = draw(bytes.fromhex(calls[1]['out']))
print('alpha =', alpha); print('zeta  =', zeta)

# ---- The opening argument (spec part 3): sizes of every Keccak call, and the query proof of work.
def seed_len_bytes(n_values):  # a seed with n instance values, as absorbed field elements
    s = 64 + 32 + 4 + 12 * n_values + 1
    return 4 * (1 + -(-s // 3))
sizes = [len(c['in']) // 2 for c in calls]
n_ef = (4 + 4) + 2 * (299 + 4) + 8 * (4 + 4) + 8   # random round, trace at ζ and gζ, 8 quotient chunks, preprocessed
expect = [537, 96, 32 + seed_len_bytes(16) + 16 * n_ef, 32 + seed_len_bytes(10) + 32] + [64] * 7 + [32 + 16, 32 + 4] + [32] * 6
print('Keccak call sizes match the spec (%d calls):' % len(expect), sizes == expect)
def take(state, n):  # squeeze n bytes from a digest's output buffer (from the end backwards)
    return bytes(state.pop() for _ in range(n))
out13 = list(bytes.fromhex(calls[12]['out']))
pow_bits = int.from_bytes(take(out13, 4), 'little') & ((1 << g['pow']) - 1)
print('query proof of work: low %d bits are zero:' % g['pow'], pow_bits == 0)
buf, idx = out13, []
k = 13
while len(idx) < g['queries']:
    if not buf: buf = list(bytes.fromhex(calls[k]['out'])); k += 1
    idx.append(int.from_bytes(take(buf, 4), 'little') & (2**10 - 1))
print('query indices (first 8 of %d, 10 bits each):' % len(idx), idx[:8], 'calls used up to', k)
