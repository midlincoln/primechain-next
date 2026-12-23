# Our STARK verifier: specification (draft, 2026-12-23)

Status: parts 1 to 4 written. A reference verifier in Python
(`experiments/stark_cash/ref_verify.py`, no Plonky3 code) implements all four and accepts a real
proof. It refuses tampered proofs, and it refuses a proof forged for a note that is not in the
tree; only the spend rules (part 1) catch that one, since its openings are all consistent.
Still to do: part 5, then the C++ verifier.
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
   own code, written from the circuit, not generated from Plonky3; their order must match the
   circuit's evaluation order exactly. The measured circuit has 387 constraints, in this order:
   - the Poseidon2 permutation of the row's 16 inputs: the external linear layer first; then
     per full round 16 S-box constraints (helper column = x³, x = state + round constant) and 16
     constraints that the layer's output equals the round's columns; per partial round one
     S-box constraint and one for the stored output; 4 + 13 + 4 rounds;
   - the path bit is 0 or 1;
   - the nullifier rows, the commitment rows, the new note, the path links and the two roots,
     each multiplied by its selector column (`experiments/stark_cash/ref_verify.py`,
     `constraints`, follows the circuit line by line).
   A selector multiplies the constraint (degree goes up by one); the trace columns, selectors
   and public values are the opened values, and public values are taken into EF as constants.
4. Recompose the quotient at ζ from its chunks. The 8 chunk domains are the cosets
   D_i = 31·ω_10^i · ⟨ω_7⟩, with vanishing polynomial Z_i(X) = (X / (31·ω_10^i))^128 − 1. The
   weight of chunk i is the product over j ≠ i of Z_j(ζ) / Z_j(31·ω_10^i). A chunk is opened as
   4 base columns, each value in EF; the chunk's value is Σ_k v_k · e_k with e_k the k-th basis
   element of EF (1, X, X², X³). Check acc = quotient · Z(ζ), Z(X) = X^128 − 1 the vanishing
   polynomial of the trace domain. Refuse otherwise.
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
- Bytes are squeezed one at a time, so a value may take its bytes from two digests.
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

## Part 3: the opening argument (hiding FRI)

From `fri/src` (`hiding_pcs.rs`, `two_adic_pcs.rs`, `pcs_transcript.rs`, `transcript.rs`,
`verifier.rs`). All of it is implemented in the reference verifier, which accepts a real proof: the
19 Keccak calls, the proof of work, the reduced openings and the folding of all 50 queries.

### What is opened

Four commitments ("rounds"), in this order. Domains are cosets of size 256 (the 128-row trace
doubled by hiding); each is committed on a domain 4 times larger (blowup 4), so every matrix
has height 2^10 and there is a single height.

| Round | Commitment | Opened at | Values per point |
|---|---|---|---|
| 0 | randomization | ζ | 4 + 4 |
| 1 | trace | ζ and gζ, g the generator of the 128-row domain | 299 + 4 |
| 2 | quotient, 8 chunks (8 matrices) | ζ | 4 + 4 each |
| 3 | preprocessed (selectors) | ζ | 8 |

The "+ 4" are the hiding codewords: every committed matrix except the preprocessed one carries
4 random columns, and their values at each point come in the proof
(`opening_proof.0`) and are appended to the claimed values. The preprocessed matrix carries
none. All values are in EF.

Hiding budget: half the domain (128) must be at least 2 × (queries + 4 × points); with 50
queries and 2 points that is 116. Our verifier holds the parameters as constants, so this is a
check of the constants, done once in a test.

### Transcript

1. A second seed, absorbed like the first (part 2) but with protocol name `p3-fri-pcs` and 16
   instance values: the number of rounds (4), then for each round its number of matrices and
   for each matrix its number of points: 1, 1 | 1, 2 | 8, 1 × 8 | 1, 1.
2. All claimed values, in the order of the table (round, matrix, point), each EF element as
   4 field elements (686 values). With the previous digest and the seed this is the
   11,404-byte call.
3. Draw the batching challenge α' in EF (the batch proof of work is off: its witness must be 0).
4. A third seed, protocol name `p3-fri`, 10 instance values: log blowup 2, max log arity 1, then
   the log arity of each of the 8 rounds (all 1).
5. For each of the 8 folding rounds: absorb that round's commitment, draw β_i in EF. (The
   per-round proof of work is off: those witnesses must be 0.)
6. Absorb the final polynomial (1 coefficient, EF).
7. Query proof of work, 16 bits (part 2), with the witness from the proof.
8. Draw 50 query indices of 10 bits each.

### Checks per query (index i in 0..1023)

*Input openings.* For each round, the proof opens the committed rows at position i; part 4
says how they are authenticated against the commitment. The row x of the domain is
x = 31 · ω_10^rev10(i), with 31 the BabyBear generator, ω_10 the generator of order 2^10 and
rev10 the reversal of 10 bits. Refuse if x equals any opening point.

*Reduced opening.* With the powers 1, α', α'^2, ... running over the values of all matrices of
the same height (here one ladder for everything, in the table's order), for each matrix and each
of its points z with claimed values v_j and row values r_j:

    RO += (Σ_j α'^(o+j) · v_j − Σ_j α'^(o+j) · r_j) / (z − x)

where o is the offset of that point's first value in the ladder: the offset starts at 0 and runs
on across all points and matrices of one height (here 0 to 685), and is the same for every
query. The claimed part Σ α'^(o+j) · v_j is computed once per point, not per query.

*Folding.* Start with e = RO and j = i. For each round r = 1..8, with the sibling value s from
the proof (`commit_phase_openings[r].sibling_values[query]`, one value since arity is 2):

- if j is even the pair is (e, s), else (s, e): call them (lo, hi);
- j ← j >> 1; the height becomes 2^(10 − r);
- t = ω_(11 − r)^rev(10 − r)(j), the point of the pair;
- e ← (lo + hi)/2 + (lo − hi) · β_r / (2t).

The pair (lo, hi) is the row to authenticate at position j against round r's commitment
(part 4). After 8 rounds the height is 2^2 = blowup with final length 1.

*Final check.* With the final polynomial c (one coefficient) refuse unless e = c. (Generally:
c evaluated by Horner at ω_10^rev10(j) with j the index after folding.)

All 50 queries must pass, and every Merkle opening (input rounds and the 8 folding rounds)
must verify.

## Part 4: Merkle openings with salts

From `merkle-tree/src` (`hiding_mmcs.rs`, `mmcs/mod.rs`, `pruning.rs`) and `symmetric/src`
(`sponge.rs`, `serializing_hasher.rs`, `compression.rs`). Implemented in the reference verifier,
which checks all 12 trees of a real proof (4 input commitments, 8 folding rounds).

### Hashes

- **Keccak-f[1600] sponge** over 64-bit words: a state of 25 words (word i is lane x + 5y,
  i = x + 5y), rate 17, output the first 4 words. Words are **written over** the first state
  words (not XORed); after each 17 words the permutation runs; if the input does not end on a
  multiple of 17 the permutation runs once more. There is **no padding**: inputs of different
  lengths can collide (a row [a] and a row [a, 0] hash alike). This is safe only because every
  width is a constant of the circuit, and our verifier must check every width exactly.
- **Leaf**: the opened row of every matrix in the tree, each followed by its 4 salt elements,
  all concatenated in matrix order; field elements in Montgomery form, packed two per word
  (first in the low 32 bits); an odd last element is a word alone.
- **Inner node**: the sponge over the 8 words of the left child then the right child.
- A **commitment** is a cap of one root (a list of length 1 in the proof file); the walk must
  end at that root.

### What each tree holds

| Tree | Leaves | Row per leaf |
|---|---|---|
| randomization | 1024 | 4 + 4 random columns, salt 4 |
| trace | 1024 | 299 + 4, salt 4 |
| quotient | 1024 | 8 matrices, each 4 + 4, each with its own salt 4 |
| preprocessed | 1024 | 8, salt 4 |
| folding round r (1 to 8) | 2^(10 − r) | the pair (lo, hi) as 8 base elements, salt 4 |

The salts come in the proof, one list per query and matrix. Every count is checked: 50 queries,
the number of matrices, the width of each row, 4 salt elements.

### The pruned multi-opening

The 50 paths of one tree share one list of sibling digests, so a sibling shared by several paths
is sent once. To check it:

1. Take the query positions, sort them and drop duplicates. Two queries at the same position
   must carry identical rows and salts, else refuse.
2. Hash each leaf. Then, level by level up to the root: go through the known nodes in order of
   position; for each parent take its two children, the known node if present, else the next
   digest from the proof's list; compress them into the parent.
3. Refuse unless the list is used up exactly and the last node is the root.

## Parts still to write

- **Part 5, arithmetic:** the Poseidon2 constants (round constants
  `BABYBEAR_POSEIDON2_RC_16_*`, the 4×4 matrix [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] applied
  to each block of 4 then the sums of the blocks added, and the internal diagonal
  −2, 1, 2, 1/2, 3, 4, −1/2, −3, −4, 1/2^8, 1/4, 1/8, 1/2^27, −1/2^8, −1/16, −1/2^27 on top of the
  sum of the state), all already used by the reference verifier; the generator 31 and the table of two-adic generators ω_k (k = 0..27,
  `TWO_ADIC_GENERATORS` in `baby-bear/src/baby_bear.rs`, ordinary numbers); field elements in
  the proof file are 4 bytes little-endian in Montgomery form, EF elements 4 of them; the
  extension's multiplication and inverse, Keccak-f[1600], and the Poseidon2 round constants and
  linear layers that the constraints use.

Then the test plan: honest proofs from the Rust prover must pass; every attack in the
experiment, plus a corrupted byte at each position of a proof, must be refused by ours and by
Plonky3's; and the folded constraint value must match Plonky3's on the same proof.
