# Wire format (A3.2 N1, 2026-11-29)

**Status: built for review** (branch `a3.2-n1`). Code: `next/include/primechain_next/wire.hpp`,
`next/src/wire.cpp`; tests `next/tests/wire_tests.cpp` (`ctest -R next_wire`). It follows
small rules 1, 2, 5, 6 and 7 of `a3.2-plan.md`. Wire version 1 may still change until the
invited testnet; after that a change is a new version.

## Frame

Every message is one frame:

| Bytes | Field | |
|---|---|---|
| 4 | length | big-endian, the number of bytes after this field (10 + body) |
| 1 | version | 1 |
| 8 | network tag | the first 8 bytes of sha3(text("primechain-next/network") ‖ text(network ID)) |
| 1 | type | the table below |
| length − 10 | body | per type |

The header is 14 bytes. A receiver reads it in steps and refuses as early as it can:

1. **4 bytes (length):** refused if below 10, or if the body would be larger than the largest
   limit of any type accepted on this side (port).
2. **10 more bytes:** refused for an unknown version, a network tag that is not ours, an unknown
   type, a type not accepted on this side, or a body larger than the limit of its type.
3. **The body**, now read into a buffer of exactly that size: refused unless it decodes exactly
   (no trailing bytes, minimal encodings, every count bounded by the bytes left), and unless every
   network ID inside it is ours.

Unknown versions and types are refused, never skipped (rule 1). The codec never checks a
signature; signatures are checked by the receiver only after a frame has passed all three steps,
so a refused frame costs no signature check. There is no encryption (rule 2); links prove who is
on the other end in their handshake (N2). The network tag is only a filter against misdirected
traffic; the handshake compares the full network ID and genesis hash (F12).

## Types

Sides (rule 7): **V** = validator links (port 9340), **P** = public port (9339), **B** = block
files (9341). A type not marked for a side is refused there from its header.

| # | Type | Sides | Body | Limit |
|---|---|---|---|---|
| 1 | PROPOSAL | V | h, k, round, valid round + 1, proposer, signature, value (canonical `consensus::encode(Value)`), works | [72] |
| 2 | VOTE | V | h, k, round, phase, value hash or nil, signer, signature | fixed: 8,276 bytes (signature at most 8,192) |
| 3 | DECISION | V | h, k, value, works, certificate (canonical `encode(Certificate)`); h, k must be the certificate's | [72] |
| 4 | SYNC_REQUEST | V | h, k: decisions from that instance on (recent window, as in A3.1) | fixed: 20 |
| 16 | BLOCKS_REQUEST | V, B | from height, at most this many | fixed: 20 |
| 17 | BLOCKS_CHUNK | V, B | from height, then per height: block (canonical), its ring batch if any (canonical), its certificates (canonical); heights consecutive | [72] |
| 32 | RANGE | V, P | canonical range submission | [15] |
| 33 | PRIME | V, P | canonical prime submission | [15] |
| 34 | TRANSFER | V, P | canonical transfer | [15] |
| 35 | GOVERNANCE | V, P | canonical governance transaction (vote or ready) | [15] |
| 36 | RING_COMMIT | V, P | canonical | [15] |
| 37 | RING_PAYEE | V, P | canonical | [15] |
| 38 | RING_REVEAL | V, P | canonical | [29] + 512 |
| 39 | RING_WORK | V, P | canonical | [34] |
| 48 | STATUS_REQUEST | V, P, B | empty | fixed: 0 |
| 49 | STATUS | V, P, B | protocol version, genesis hash, height, tip hash, open instance h, k, round, build commit (≤ 64 bytes) | fixed: 188 |
| 50 | SUBMISSION_RESULT | V, P | sha3 of the submission's body, code (1 accepted, 2 refused, 3 busy), reason (≤ 256 bytes) | fixed: 299 |

Numbers in brackets are rows of `protocol-parameters.md`; every limit is the value in force
(D20). Fixed limits belong to small fixed-shape messages and are encoding bounds, not parameters.

**Works.** A ring-batch value hashes the batch and the hashes of its works (B3.8), so the
canonical value encoding carries hashes only. PROPOSAL and DECISION add one byte after the value:
1 = the works follow (count, then each canonical `RING_WORK`), and each must hash to the value's
hash at its position (checked when decoding: a hash, not a signature); 0 = the logged form
(hashes only), as a decision is kept once applied. Other value kinds always have 0.

**Submissions** are their canonical encodings, unchanged; validators relay them to each other
on their links, so they are accepted on V as well as P.

Integers in bodies are unsigned LEB128 varints in minimal form, hashes are 32 raw bytes, byte
strings and texts are length-prefixed (`codec.hpp`).

## Size limits and parameters

| # | Parameter | Start | Used for |
|---|---|---|---|
| 15 | public message size, at most | 256 KB (rule 6) | RANGE, PRIME, TRANSFER, GOVERNANCE, RING_COMMIT, RING_PAYEE |
| 15 | pending submissions per client, at most | 64 (rule 6) | enforced on the public port in N3 |
| 29 | certificate size, at most | 256 KB | RING_REVEAL (plus 512 bytes for its other fields) |
| 34 | mining message size, at most | 256 KB | RING_WORK |
| 72 | validator message size, at most (new, proposed) | 16 MB | PROPOSAL, DECISION, BLOCKS_CHUNK |

Parameter 72 must hold a single-item ring-batch proposal, [35] + [34] + 64 KB, so every valid
reveal and segment can always be proposed, and must not be below [15]; a vote that breaks either
rule is refused (`checkParameters`). A full ring batch with its works is larger: with the
starting values, 512 KB + 32 works (the cost budget [67] / [68]) × 256 KB + 64 KB ≈ 8.6 MB, which
16 MB holds. (An earlier draft required that bound at every vote; it ties the message size to the
cost weights, and an existing test that raises the budget to 100,000 units breaks it, so it was
dropped; see the open questions.) Largest frames: 256.5 KB on the public port (a reveal), 16 MB
on validator links and the block-file port.

A sender refuses to frame a message its receiver would refuse for size or side
(`encodeFrame`), so an honest node never sends one.

## Memory

- The length is checked before anything is allocated for the body; the body buffer is at most
  the limit of its type.
- A decoder allocates only for what it has read: a list count above the bytes left is refused
  before any allocation (added to the existing decoders in N1: transfer inputs and outputs,
  range divisors, parameter changes, block lists), and block lists and transfer inputs and
  outputs grow only by the elements decoded. A 92-byte frame claiming 2^20 inputs is refused
  with 296 bytes allocated (before N1 the decoder would have allocated about 48 MB for it).
- Decoded objects are larger than their encodings, so memory is a bounded multiple of the
  frame, not at most the frame. Measured worst cases (`next_wire_alloc`), the largest legal
  frames made of the smallest elements: a 256 KB transfer of empty outputs decodes to 7.3 MB
  (28×), a 256 KB RING_WORK of one-row segments to 11 MB (43×), a 1 MB block of minimal
  transfers to 49 MB (47×). The samples (ordinary messages) peak at 3.5× their size; the fuzz run
  at 30×. At the starting limits this means up to about 11 MB per public frame, and on a
  validator link a 16 MB frame of degenerate content could take several hundred MB (see open
  questions below).

## Open questions (for review)

- **Validator frames and memory.** Proposals, decisions and chunks come only from validators and
  chosen chain peers, but a faulty one could send 16 MB of degenerate content that decodes to
  ~750 MB. Options: per-block bounds as parameters (transfers per block, [8], and a range count)
  so decoders can refuse long lists from the header of a block; a smaller [72] once B3.8's
  cost budget is the binding limit; or a decoder memory budget per frame.
- **Ring batches larger than [72].** With a large cost budget ([67]) a proposer could build a
  ring batch whose works exceed [72]; `buildRingBatch` should also stop at [72] (a small engine
  change, not made in N1).
- **Blocks larger than [72].** The engine does not yet bound a closing prime's contents by size,
  so a valid block (or proposal) could exceed [72] and could then not be sent. N3 (mempool,
  [7], [8]) or a size rule in `buildPrimeContents` should keep every valid value under [72].
- **Limits at a vote.** Each node uses the limits in force at its own tip; around a change
  nodes a block apart may disagree on one frame. A decrease could take effect one notice later
  on the wire than in the table.
- **BLOCKS_CHUNK contents** (block, ring batch, certificates of the height) are a proposal for
  N4, which may change them before the testnet.

## Tests

| Test | What |
|---|---|
| `next_wire` | the type table; limits from the parameters; 27 samples covering all 17 types round-trip to the same bytes, and their signatures verify after transport; a 240 KB RING_WORK passes, a 320 KB one is refused by its sender, and a proposal carrying it passes on a validator link |
| `next_wire_refusals` | for every sample: every truncation, every body prefix with a consistent length, trailing bytes, versions 0/2/255, a wrong network tag, another network, every wrong side, an oversized length (from the 14 header bytes alone), and every byte corrupted; all 239 unknown types on every side; a network ID inside a body that is not ours; attached works that do not match their hashes. Every refusal happens with zero signature checks; a corrupted frame that still decodes is exactly the canonical encoding of what it decodes to, and fails its signature if it has one |
| `next_wire_alloc` | count bombs allocate no more than the bytes received; decode peaks of the samples and of dense frames |
| `next_wire_fuzz` | 240 s of random frames (some behind a valid header) and mutated valid frames (byte changes, bit flips, inserts, deletes, cuts, splices, with and without a consistent length), on all three sides: no crash, no signature check during decoding, every accepted frame is canonical, no mutated signed message verifies, decode memory at most 128 times the frame (30 times seen) |
