# Our STARK verifier: specification (draft, 2026-12-23)

Status: parts 1 and 2 written; part 2 checked by an independent replay; parts 3 to 5 to do.
Nothing built.

Validators will check every cash spend with a verifier of our own, written in C++ from this
specification, and with Plonky3's verifier; both must accept (docs/monetary-layer.md, "Trust in
the proof system", agreed 2026-12-23). This file says exactly what ours checks. It is written
from Plonky3 at commit 0d803737b6 and from the papers; Plonky3's code is used only to settle
formats. Any change to the pinned commit means rereading this file against it.

The verifier checks one circuit with one configuration (the spend circuit in
`experiments/stark_cash/pc_spend_circuit.rs` once its layout is final), never an arbitrary one.
Everything fixed by the circuit and the configuration is a constant in our code, not read from
the proof.

## Scope: what the verifier is made of

| Part | What | Plonky3 source (code lines, all of the crate, prover and tests included) |
|---|---|---|
| 1 | The STARK check: shape, transcript order, constraints at one point | `uni-stark/src` (4,056) |
| 2 | The transcript: domain separator, how values are absorbed and challenges drawn | `challenger/src` (3,761) |
| 3 | Opening proof: hiding FRI over two-adic cosets | `fri/src` (7,154), `commit/src` (1,988) |
| 4 | Merkle openings with salts (hiding commitments) | `merkle-tree/src` (6,583), `symmetric/src` (1,826) |
| 5 | Arithmetic: BabyBear, its degree-4 extension, Keccak-f, the Poseidon2 constants | `baby-bear`, `field/src/extension`, `keccak` |

Only a small part of these lines is verifier code. Our estimate for the C++ verifier is 2,500
to 4,000 lines, plus tests. The proving side stays in Rust, in the wallet.

## Part 1: the STARK check

From `uni-stark/src/verifier.rs` (`verify_with_preprocessed`) and `transcript.rs`.

### Fixed by the circuit and the configuration

- Field F = BabyBear (p = 15·2^27 + 1); challenge field EF = F[x]/(x^4 − 11), degree 4.
- Hiding on (`HidingFriPcs`, 4 random codewords). Trace degree 2^7 = 128 rows before hiding;
  `degree_bits` in the proof is one more (hiding doubles the committed domain), and must equal
  the constant. A proof with any other value is refused before anything else.
- Main width 299, preprocessed width 8, 44 public values, no periodic columns. The main trace
  is opened at ζ and at the next point (gζ, g the generator of the 128-row domain); the
  preprocessed trace at ζ only.
- The number of quotient chunks follows from the largest constraint degree (3) and hiding; our
  code holds it as a constant computed once from Plonky3 and checked by a test.
- The preprocessed (selector) commitment is a constant: the verifier never takes it from the
  proof.

### Shape checks (refuse on any mismatch)

1. `degree_bits` equals the constant.
2. Opened values: trace at ζ has 299 values, trace at gζ has 299, preprocessed at ζ has 8 and
   none at gζ, each quotient chunk has 4 base coordinates, the randomization opening has 4, and
   the number of chunks is the constant.
3. The randomization commitment and its opening are present (hiding is on).
4. Exactly 44 public values. The out-of-domain proof-of-work witness is zero when that
   proof of work is off (it is off in our configuration).

### Transcript order (the Fiat–Shamir part)

The order is part of the protocol; a value left out of it is the "Frozen Heart" mistake.

1. Our label, then Plonky3's domain separator (exact bytes: part 2).
2. Observe the trace commitment.
3. Observe the preprocessed commitment.
4. Observe the 44 public values. They are absorbed before the first challenge, so a proof
   cannot be moved to other public values (confirmed by the attack tests).
5. Draw α in EF.
6. Observe the quotient commitment, then the randomization commitment.
7. Draw ζ in EF.
8. The opening argument (part 3) runs inside the transcript, between a begin and an end marker.

The statement is bound to cash, not only to the circuit: the network, series and denomination
are public values, and the transcript starts with our label `primechain-next/cash-spend/v1`
(decided by the founder, 2026-12-23), so a proof made for any other system or version can never
count as a spend. A new circuit or new parameters get a new version in the label.

### The constraint check at ζ

1. ζ must not lie in the trace domain (its vanishing polynomial at ζ is not zero), for the
   initial domain and the committed one.
2. Selectors at ζ for the 128-row coset with shift s and generator g, u = ζ/s:
   Z = u^128 − 1, is_first_row = Z/(u − 1), is_last_row = Z/(u − g^−1),
   is_transition = u − g^−1, inv_vanishing = 1/Z.
3. Evaluate every constraint of the spend circuit at the opened values, in the same order as
   the circuit, folding with α: acc = acc·α + c for each constraint c. The constraints are our
   own code, written from the circuit, not generated from Plonky3; their order must match
   Plonky3's evaluation order exactly, and a test checks the folded value on real proofs.
4. Recompose the quotient at ζ from its chunks: with chunk domains D_i, the weight of chunk i
   is the product over j ≠ i of Z_j(ζ)/Z_j(first point of D_i); each chunk's 4 coordinates
   form one EF element. Check acc · inv_vanishing = quotient. Refuse otherwise.
5. Accept only if the opening argument (part 3) also accepts.

## Part 2: the transcript

From `challenger/src` (`hash_challenger.rs`, `serializing_challenger.rs`, `fs/`) and checked
byte for byte by `experiments/stark_cash/replay_transcript.py`, an independent Python replay
(its own Keccak, no Plonky3) against a recorded verification.

### The sponge

The transcript is a hash chain over bytes with Keccak-256 (the original Keccak padding,
0x01 ... 0x80, not SHA3's 0x06). It keeps an input buffer and an output buffer.

- *Absorb* bytes: append them to the input buffer and empty the output buffer.
- *Squeeze* one byte: if the output buffer is empty, hash the whole input buffer, replace the
  input buffer with the 32-byte digest, and fill the output buffer with the digest. Then take the
  **last** byte of the output buffer (bytes come out from the end backwards).
- The input buffer starts with our label, the 29 bytes `primechain-next/cash-spend/v1`.

### How values are absorbed

- A **field element** is absorbed as 4 bytes little-endian of its **Montgomery form**
  x·2^32 mod p, not of x itself. An extension element is its 4 coordinates in order.
- A **commitment** (a Merkle root of Keccak-f digests, cap of one root) is 32 bytes: 4 words of
  64 bits, each little-endian. In the proof file each word is a postcard varint.
- **Public values**: the 44 field elements in order, as above.
- Labels of the steps are **not** absorbed; the order of steps is fixed by the pattern hash in
  the seed, and our verifier simply performs the steps in that order.

### How challenges are drawn

- A **base field element**: squeeze 4 bytes b0, b1, b2, b3 (in the order squeezed), form the
  little-endian u32 of them, keep its low 31 bits; if the result is below p it is the element
  (as an ordinary number, not Montgomery form), else draw again. An EF challenge is 4 base
  elements, the coordinates in order.
- **Bits** (query indices): squeeze 4 bytes, little-endian u32, keep the low `bits` bits.
  There is no rejection here.
- **Proof of work** with k bits: squeeze one byte and discard it, absorb the witness (a field
  element, as above), draw k bits; they must all be zero. With k = 0 nothing happens and the
  witness must be zero.

### The seed

Right after the label, the domain separator absorbs one byte string S as field elements:
first the element |S| (here 197), then S cut into 3-byte little-endian chunks, each one
element (the last chunk may be shorter). S is:

| Bytes | Content |
|---|---|
| 64 | protocol id: version 1, `p3-uni-stark`, zeros, and the name length 12 in the last byte |
| 32 | the pattern hash: a constant of the circuit and configuration, taken from Plonky3 and checked by the replay |
| 4 | length of the instance label, 96, big-endian |
| 96 | eight values, each as a 4-byte big-endian length (8) and the value as 8 bytes big-endian: committed degree bits 8 (7 for the trace plus 1 for hiding), trace degree bits 7, main width 299, preprocessed width 8, periodic columns 0, quotient chunks 8, opens main next row 1, opens preprocessed next row 0 |
| 1 | the domain tag 0x80 |

So the seed is a constant of our circuit. Our verifier absorbs it as a fixed byte string, and a
test checks it against Plonky3.

### The STARK phase, as recorded

| Keccak call | Input |
|---|---|
| 1 | label (29) + seed (268) + trace commitment (32) + preprocessed commitment (32) + public values (176): 537 bytes. α is drawn from its digest. |
| 2 | previous digest (32) + quotient commitment (32) + randomization commitment (32): 96 bytes. ζ is drawn from its digest. |
| 3 to 19 | the opening argument (part 3) |

The preprocessed commitment of the measured circuit is
`e607530d84fdf4e9c0b04e4e7cda715ef7238fcf0330493a57de73844c8965c8`; it changes with the
circuit's final layout and is then fixed in our code.

## Parts still to write

- **Part 3, hiding FRI:** the batching of all openings with one challenge, the random
  codewords, the folding rounds and their challenges, the final polynomial, the query phase
  (50 queries), and the exact checks per query.
- **Part 4, Merkle openings:** leaf hashing of rows with their salts, the compression function,
  the order of paths, and how matrices of different heights share a tree.
- **Part 5, arithmetic:** BabyBear in Montgomery form or not (the proof's bytes decide), the
  extension's multiplication and inverse, Keccak-f[1600], and the Poseidon2 round constants and
  linear layers that the constraints use.

Then the test plan: honest proofs from the Rust prover must pass; every attack in the
experiment, plus a corrupted byte at each position of a proof, must be refused by ours and by
Plonky3's; and the folded constraint value must match Plonky3's on the same proof.
