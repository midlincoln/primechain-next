import json, sys, random
ARGS = sys.argv[1:]; sys.argv = ['x', ARGS[0]]
src = open('ref_verify.py').read().split("if __name__ == '__main__':")[0]; exec(src)
g = json.load(open(sys.argv[1])); calls = g['keccak_calls']; label = g['label'].encode()
c0 = bytes.fromhex(calls[0]['in']); body = c0[len(label):len(label) + 268]
unpack = lambda b, n: b''.join((int.from_bytes(b[4*k:4*k+4], 'little') * RINV % P).to_bytes(3, 'little') for k in range(1, len(b)//4))[:n]
pre = c0[len(label)+300:len(label)+332]
consts = dict(ph_stark=unpack(body,197)[64:96], ph_pcs=unpack(bytes.fromhex(calls[2]['in'])[32:428],293)[64:96],
    ph_fri=unpack(bytes.fromhex(calls[3]['in'])[32:332],221)[64:96], pre_c=tuple(int.from_bytes(pre[8*k:8*k+8],'little') for k in range(4)))
proof = bytes.fromhex(g['proof']); pv = [int(v) for v in g['public_values']]
def accepted(pb, pvals, lab=label):
    try: r = verify(g, pb, pvals, lab, consts)
    except Exception as e: return False
    return all(v is True for k, v in r.items() if k not in ('keccak calls', 'constraints'))
random.seed(7)
tests = [('other public value (root)', proof, [pv[0] + 1] + pv[1:], label),
         ('other label (another system)', proof, pv, b'primechain-next/cash-spend/v2')]
n = len(proof)
for pos in sorted(random.sample(range(n), 8)):
    b = bytearray(proof); b[pos] ^= 1 << random.randrange(8); tests.append(('bit flipped at byte %d of %d' % (pos, n), bytes(b), pv, label))
for name, pb, pvals, lab in (tests if len(ARGS) == 1 else []): print('  %-40s refused: %s' % (name, not accepted(pb, pvals, lab)))
# A forged proof (GOLDEN_FORGED): made by the prover for a note that is not in the tree. Its
# openings are consistent, so only the spend rules can refuse it.
if len(ARGS) > 1:
    f = json.load(open(ARGS[1])); r = verify(g, bytes.fromhex(f['proof']), f['public_values'], label, consts)
    print('  note not in the tree: refused by', [k for k, v in r.items() if v is False])
