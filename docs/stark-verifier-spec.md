# Our STARK verifier: specification (draft, 2026-12-23)

Status: parts 1 to 5 written. A reference verifier in Python
(`experiments/stark_cash/ref_verify.py`, no Plonky3 code) implements all of it and accepts a real
proof. It refuses tampered proofs, and it refuses a proof forged for a note that is not in the
tree; only the spend rules (part 1) catch that one, since its openings are all consistent.
The C++ verifier (`next/src/stark_spend.cpp`, a library of its own, not yet linked into the
validator) does the same: it accepts the honest proof in about 34 ms on val1 and passes the
tests at the end of this file, the bit flip at every byte included (passed 2026-12-26).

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

### The spend statement (layout of 2026-12-23, one rule removed 2026-12-25)

A note of a kind (denomination d, series s) on network n is its key k (4 field elements) and
its randomness r (4 field elements). With H the first 8 lanes of Poseidon2 on 16 lanes:

- **Commitment** (the leaf): H(k, r, d, s, n, 2, 0, 0, 0, 0).
- **Nullifier:** H(k, 1, d, s, n, 0, ..., 0). The kind is inside, so the same key used in two
  kinds gives unrelated nullifiers. Nobody who sees the commitment can compute the nullifier
  without k.
- **Tree:** depth 32; a node is H(left, right) with the 8 lanes of each child.
- **Public values,** 46 in order: value root (8), stamp root (8), value nullifier (8), stamp
  nullifier (8), out (8), value denomination, value series, stamp denomination, stamp series,
  network, mode.
- **Mode 0, refresh:** out is the new note's commitment, added to the tree of the value note's kind.
  The circuit does not check what it opens to, so a payer can pay straight into a note whose secret
  only the receiver knows (founder, 2026-12-25; until then the spender had to prove it knew the new
  note). No money can come from this: a note is spent only by showing an opening of a leaf with this
  tree's kind and network inside, each leaf has one opening (collision resistance of H), and so one
  nullifier. A leaf made wrongly can never be spent: the payer's loss, which the check digits of a
  wallet's request guard against. A bank's buy already adds leaves nobody checks.
- **Mode 1, redeem:** out is the payee: a 20-byte address cut into 8 pieces of 20 bits, first
  byte first, each piece a field element. In both modes out is
  bound because every public value enters the transcript before the first challenge. A test
  checks that a redemption with another payee, or presented as a refresh, is refused.
- The stamp may be of another series than the value note; both must be on the same network.
- How the network id maps to n, and series and denominations to numbers, is protocol work (the
  cash transactions), not part of the circuit.

### Fixed by the circuit and the configuration

- Field F = BabyBear (p = 15·2^27 + 1); challenge field EF = F[x]/(x^4 − 11), degree 4.
- Hiding on (`HidingFriPcs`, 4 random codewords). Trace degree 2^7 = 128 rows before hiding;
  `degree_bits` in the proof is one more (hiding doubles the committed domain), and must equal
  the constant. A proof with any other value is refused before anything else.
- Main width 299, preprocessed width 7, 46 public values, no periodic columns. The main trace
  is opened at ζ and at the next point (gζ, g the generator of the 128-row domain); the
  preprocessed trace at ζ only.
- The number of quotient chunks follows from the largest constraint degree (3) and hiding; our
  code holds it as a constant computed once from Plonky3 and checked by a test.
- The preprocessed (selector) commitment is a constant: the verifier never takes it from the
  proof. It is the verifier key, and it must be **reproducible**: Plonky3's hiding Merkle tree
  salts every leaf, the selector tree too, so a key made with fresh randomness would differ on
  every run and nobody could check that it commits to the right selectors (a wrong key is a
  wrong circuit). The setup therefore draws its salts from a published seed (our label, padded
  to 32 bytes, last byte 1 for the tree and 2 for the hiding codewords), and anyone can rerun it
  and get the same key. Found 2026-12-23 when the key changed between two runs.

### Shape checks (refuse on any mismatch)

1. `degree_bits` equals the constant.
2. Opened values: trace at ζ has 299 values, trace at gζ has 299, preprocessed at ζ has 7 and
   none at gζ, each quotient chunk has 4 base coordinates, the randomization opening has 4, and
   the number of chunks is the constant.
3. The randomization commitment and its opening are present (hiding is on).
4. Exactly 46 public values, each below p, and the mode 0 or 1. The out-of-domain proof-of-work witness is zero when that
   proof of work is off (it is off in our configuration).

### Transcript order (the Fiat–Shamir part)

The order is part of the protocol; a value left out of it is the "Frozen Heart" mistake.

1. Our label, then Plonky3's domain separator (exact bytes: part 2).
2. Observe the trace commitment.
3. Observe the preprocessed commitment.
4. Observe the 46 public values. They are absorbed before the first challenge, so a proof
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
   circuit's evaluation order exactly. The circuit has 372 constraints, in this order:
   - the Poseidon2 permutation of the row's 16 inputs: the external linear layer first; then
     per full round 16 S-box constraints (helper column = x³, x = state + round constant) and 16
     constraints that the layer's output equals the round's columns; per partial round one
     S-box constraint and one for the stored output; 4 + 13 + 4 rounds;
   - the path bit is 0 or 1; the mode is 0 or 1;
   - the nullifier rows, the commitment rows, the path links and the two roots,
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
- **Public values**: the 46 field elements in order, as above.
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
| 96 | eight values, each as a 4-byte big-endian length (8) and the value as 8 bytes big-endian: committed degree bits 8 (7 for the trace plus 1 for hiding), trace degree bits 7, main width 299, preprocessed width 7, periodic columns 0, quotient chunks 8, opens main next row 1, opens preprocessed next row 0 |
| 1 | the domain tag 0x80 |

So the seed is a constant of our circuit. Our verifier absorbs it as a fixed byte string, and a
test checks it against Plonky3.

### The STARK phase, as recorded

| Keccak call | Input |
|---|---|
| 1 | label (29) + seed (268) + trace commitment (32) + preprocessed commitment (32) + public values (184): 545 bytes. α is drawn from its digest. |
| 2 | previous digest (32) + quotient commitment (32) + randomization commitment (32): 96 bytes. ζ is drawn from its digest. |
| 3 to 19 | the opening argument (part 3) |

The preprocessed commitment (the verifier key) is made from the published seed (part 1) and is
fixed in our code; as words, `0xd6d7886047c85f03, 0x58f1a23e54c1e84e, 0x7c7b5b00d1890cfc,
0x00ce9569897ee05b`. It changes only if the selectors change.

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
| 3 | preprocessed (selectors) | ζ | 7 |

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
   4 field elements (685 values). With the previous digest and the seed this is the
   11,388-byte call.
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
on across all points and matrices of one height (here 0 to 684), and is the same for every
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
| preprocessed | 1024 | 7, salt 4 |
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

## Part 5: arithmetic and constants

Every constant below is used by the reference verifier, which accepts real proofs with them.

### BabyBear

- p = 15·2^27 + 1 = 2013265921. Elements are numbers 0 ≤ x < p.
- **Montgomery form** is x·2^32 mod p. It appears in exactly three places: the proof file
  (each field element is 4 bytes little-endian of its Montgomery form, and a value ≥ p is
  refused), the transcript (part 2) and the Merkle leaves (part 4). Everything else, including
  every challenge drawn from the transcript, is an ordinary number. Our code converts at those
  three boundaries and computes with ordinary numbers in between.
- Generator of the multiplicative group: 31. Two-adic generators ω_k of order 2^k, k = 0..27
  (Plonky3's `TWO_ADIC_GENERATORS`; ω_k² = ω_(k−1)):

      0x1, 0x78000000, 0x67055c21, 0x5ee99486, 0xbb4c4e4, 0x2d4cc4da, 0x669d6090, 0x17b56c64,
      0x67456167, 0x688442f9, 0x145e952d, 0x4fe61226, 0x4c734715, 0x11c33e2a, 0x62c3d2b1,
      0x77cad399, 0x54c131f4, 0x4cabd6a6, 0x5cf5713f, 0x3e9430e8, 0xba067a3, 0x18adc27d,
      0x21fd55bc, 0x4b859b3d, 0x3bd57996, 0x4483d85a, 0x3a26eef8, 0x1a427a41

  The verifier uses ω_7 (the trace domain), ω_8 to ω_10 (the folding and the query points).
  A test checks that ω_k has order exactly 2^k.

### The extension EF

- EF = F[X]/(X^4 − 11). An element is (a0, a1, a2, a3) = a0 + a1·X + a2·X² + a3·X³, and
  the proof file and the transcript list the coordinates in that order.
- Product: the schoolbook product of the two polynomials, with X^4 replaced by 11.
- Inverse: a^(p^4 − 2), or any faster method that a test checks against it. Zero has no
  inverse; every place where the verifier divides has been shown above to refuse first
  (ζ in a domain, an opening point equal to a query point).

### Poseidon2, width 16 (the hash inside the spend circuit)

Used by the constraints only; the verifier never hashes with it, it checks the circuit's
columns against it.

- S-box x^7. 4 full rounds, 13 partial rounds, 4 full rounds; before the first round the
  external layer is applied once.
- **Full round**: add the 16 round constants, S-box every lane, external layer.
- **Partial round**: add the round constant to lane 0, S-box lane 0, internal layer.
- **External layer**: multiply each block of 4 lanes by
  [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]], then add to every lane i the sum of lanes
  i mod 4 over all four blocks.
- **Internal layer**: lane i becomes (sum of all lanes) + d_i · lane i, with
  d = −2, 1, 2, 1/2, 3, 4, −1/2, −3, −4, 1/2^8, 1/4, 1/8, 1/2^27, −1/2^8, −1/16, −1/2^27.
- Round constants: Plonky3's `BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL` (4 × 16),
  `_INTERNAL` (13), `_EXTERNAL_FINAL` (4 × 16), copied into the reference verifier and checked
  there by the honest proof passing the constraint check.

### Keccak

- Keccak-f[1600] (24 rounds), the standard permutation. It is used two ways: as Keccak-256
  with the original padding for the transcript (part 2), and as the padding-free sponge for the
  Merkle trees (part 4).
- A test checks our permutation against SHA3-256 from OpenSSL (the same permutation, other
  padding) and against the 19 recorded transcript calls.

## Tests the C++ verifier must pass

1. Each part against the recorded run: Keccak and the field first, then the transcript (the
   challenges α, ζ, the FRI challenges and the 50 query indices), the 12 Merkle trees, the 50
   folds, the 372 constraints.
2. The honest proof is accepted; Plonky3 and the Python reference verifier accept it too.
3. Refused by ours, by Plonky3's and by the reference verifier: the forged proof (a note not in
   the tree), other public values, another label, and a flipped bit at many positions of the
   proof. In the end, a flipped bit at **every** byte of the proof (150,000 runs at about
   25 ms each, about an hour, run off the validators). **Passed 2026-12-26** on the founder's PC (Core 2,
   two processes, 42 minutes): bit i mod 8 of byte i, for all 151,757 bytes of `honest.proof`, each
   refused by ours and by Plonky3's. `primechain-stark-tests every-byte DIR [processes] [from byte]`;
   not in ctest.
4. Malformed files: truncated, extra bytes, a field value ≥ p, a wrong count anywhere. The
   reader must refuse each without reading past the end.

## The second verifier (cash step 4, 2026-12-25)

`next/rust/cash-verifier` runs Plonky3's own verifier (`verify_with_preprocessed`) with the one
configuration of part 1: 128 rows, blow-up 4, 50 queries, 16 bits of grinding, hiding FRI, Keccak-256
transcript with our label. The verifier key is made once per process from the published setup seed.

- It refuses public values of p or more, any byte after the proof, and any proof that does not encode
  back to the same bytes. A panic inside it is a refusal.
- `air.rs` is the circuit as Plonky3 sees it. It is a copy of the one in
  `experiments/stark_cash/pc_spend_circuit.rs`; the vectors made by that prover check the copy.
- The Plonky3 source is an unchanged copy (`third_party/plonky3/README-PRIMECHAIN.md`). The two verifiers
  share the design of the proof system, not code: a flaw in the proof system itself would pass both.
