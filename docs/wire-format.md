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
files (9341), **Q** = a follower's local query socket (`DIR/query.sock`, T1a). A type not marked for a
side is refused there from its header.

| # | Type | Sides | Body | Limit |
|---|---|---|---|---|
| 1 | PROPOSAL | V | h, k, round, valid round + 1, proposer, signature, value (canonical `consensus::encode(Value)`), works | [72] |
| 2 | VOTE | V | h, k, round, phase, value hash or nil, signer, signature | fixed: 8,276 bytes (signature at most 8,192) |
| 3 | DECISION | V | h, k, value, works, certificate (canonical `encode(Certificate)`); h, k must be the certificate's | [72] |
| 4 | SYNC_REQUEST | V | h, k: decisions from that instance on (recent window, as in A3.1) | fixed: 20 |
| 5 | HELLO | V | protocol version, network ID (in full, ≤ 256 bytes), genesis hash, build commit (≤ 64 bytes), consensus public key (≤ 4,096 bytes), challenge (32 bytes); the first frame on a validator link (N2, `validator-program.md`) | fixed: 4,495 |
| 6 | AUTH | V | the sender's consensus-key signature over `linkAuthPayload` (≤ 8,192 bytes); the second frame | fixed: 8,194 |
| 16 | BLOCKS_REQUEST | V, B | from height, at most this many | fixed: 20 |
| 17 | BLOCKS_CHUNK | V, B | from height, count, then per height: block (canonical), its ring batch if any (canonical), its seal if the server keeps one (canonical, below); heights consecutive (N4) | [72] on V; on B the larger of [72] and the largest valid height (N4, below) |
| 32 | RANGE | V, P | canonical range submission | [15] |
| 33 | PRIME | V, P | canonical prime submission | [15] |
| 34 | TRANSFER | V, P | canonical transfer; from T1-0 with the memo after the fee (below) | [15] |
| 35 | GOVERNANCE | V, P | canonical governance transaction (vote or ready) | [15] |
| 36 | RING_COMMIT | V, P | canonical | [15] |
| 37 | RING_PAYEE | V, P | canonical | [15] |
| 38 | RING_REVEAL | V, P | canonical | [29] + 512 |
| 39 | RING_WORK | V, P | canonical | [34] |
| 48 | STATUS_REQUEST | V, P, B | empty | fixed: 0 |
| 49 | STATUS | V, P, B | protocol version, genesis hash, height, tip hash, open instance h, k, round, build commit (≤ 64 bytes); from N3 also the chain frontier and the accepted frontier (integers ≤ 64 bytes), for miners | fixed: 336 (188 before N3) |
| 50 | SUBMISSION_RESULT | V, P | sha3 of the submission's body, code (1 accepted, 2 refused, 3 busy), reason (≤ 256 bytes); all zero for a refusal made from a frame's header (the body was not read) | fixed: 299 |
| 51 | ACCOUNT_REQUEST | P | an address (≤ 256 bytes); proposed in N3 (`miner-and-wallet.md`) | fixed: 258 |
| 52 | ACCOUNT | P | address, height, tip, last nonce, key registered (0/1), truncated (0/1), count ≤ 1,000, then per holding: ring, asset, index, amount; the validator's answer, not a proof (A4) | fixed: 113,322 |
| 53–62 | HISTORY_REQUEST … QUERY_STATUS_REQUEST | Q | a follower's query requests (T1a, below) | fixed: 1,024 |
| 63 | QUERY_ANSWER | Q | the request's type, then its answer (T1a, below) | fixed: 4 MB + 1 |
| 64 | QUERY_REFUSED | Q | the request's type, a reason (≤ 256 bytes) | fixed: 259 |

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
| 72 | validator message size, at most (new, proposed) | 16 MB | PROPOSAL, DECISION, BLOCKS_CHUNK on validator links (and the floor of its limit on block files, N4) |
| 80 | memo bytes per transfer, at most (T1-0); 0 turns memos off | 64 | TRANSFER, and transfers inside blocks; checked by the engine at submission and at inclusion, not by the frame decoder (which takes up to 1,024, the hard bound) |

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

## Items per block and sendable values (A3.2 N2)

From the N1 review, carried into N2:

- **Items per block.** Parameter 8 (transfers per block, 10,000) and the new parameter 73 (ranges per
  block, 1,000) bound a block's lists; [8] also bounds each of its governance, ring-commit and
  ring-payee lists. The decoders of a block and of a prime value refuse a longer list from its count,
  before decoding any element (`Limits::max_block_items`, `max_block_ranges`, set by `makeContext`
  from the parameters; the Store's own decoding keeps the hard bounds). The engine enforces the same
  bounds: the proposer stops at them, a value or replayed block over them is refused, and a range
  past [73] is refused (only a prime can close that block).
- **Values fit a validator message.** A prime value's contents and a ring batch with its attached
  works must fit [72] minus 64 KB (`kValueMessageOverhead`, the room for the proposal's or decision's
  own fields and certificates). The builders (`buildPrimeContents`, `buildRingBatch`) stop there, and
  validity refuses a value over it, so every valid value can be sent. A single-item ring batch always
  fits ([72] ≥ [35] + [34] + 64 KB).
- **Limits around a vote.** A node's context uses, for each parameter, the larger of the value in
  force for its next block and for the block before (`transitionValues`): for one block after a vote
  changes a limit, frames sized by either value are accepted, so a peer a block ahead or behind is
  not refused. A decrease therefore takes effect on the wire one block after it does in the table.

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

- **Validator frames and memory** (N2: parameters 8 and 73 bound the lists; see above, and the
  measured worst case in `next/README.md`). Proposals, decisions and chunks come only from validators and
  chosen chain peers, but a faulty one could send 16 MB of degenerate content that decodes to
  ~750 MB. Options: per-block bounds as parameters (transfers per block, [8], and a range count)
  so decoders can refuse long lists from the header of a block; a smaller [72] once B3.8's
  cost budget is the binding limit; or a decoder memory budget per frame.
- **Ring batches larger than [72]** (done in N2). With a large cost budget ([67]) a proposer could build a
  ring batch whose works exceed [72]; `buildRingBatch` should also stop at [72] (a small engine
  change, not made in N1).
- **Blocks larger than [72]** (done in N4, below: the block-file limit is derived from the parameters
  so the largest valid height fits one frame). Before: the prime value's contents stop at [72] − 64 KB; a
  sealed block also holds its ranges, up to [73] of them, so a block in a BLOCKS_CHUNK could exceed [72]. The engine does not yet bound a closing prime's contents by size,
  so a valid block (or proposal) could exceed [72] and could then not be sent. N3 (mempool,
  [7], [8]) or a size rule in `buildPrimeContents` should keep every valid value under [72].
- **Limits at a vote** (N2: the larger of old and new for one block, above). Each node uses the limits in force at its own tip; around a change
  nodes a block apart may disagree on one frame. A decrease could take effect one notice later
  on the wire than in the table.
- **BLOCKS_CHUNK contents** (done in N4, below): a height's certificates were replaced by its seal.

## The public port (A3.2 N3)

On the public port (P) a frame is checked from its header against the public side's context, as on
validator links. What happens next differs (`validator-program.md`, Public port): a length below the
header or above the largest public limit, another version or another network closes the connection
(framing cannot be trusted); an unknown type, a validator-side type or a body over its type's limit is
answered with SUBMISSION_RESULT (refused, the reason, hash all zero), its body is skipped unread and the
connection goes on. Each counts as a violation of the client.

## Block files (A3.2 N4)

**BLOCKS_REQUEST** (16): from height, at most this many heights (a server sends at most 1,000, and
about `blocks_chunk_bytes`, 4 MB, but always at least one height). **BLOCKS_CHUNK** (17): from height,
the number of heights, then for each height, consecutive from the first:

| Field | |
|---|---|
| block | `bytes(encode(Block))`, canonical |
| ring batch | `u8` 0/1, then `bytes(encode(RingBatch))`: the batch applied before this block (B3.6) |
| seal | `u8` 0/1, then `bytes(encode(Seal))`, when the server keeps the certificates of this height (A3-3) |

An empty chunk (count 0) means the server has nothing at or after the height asked.

**The seal** (`consensus_messages.hpp`, new in N4) replaces the provisional "certificates of the height":
`text("primechain-next/block-seal")`, the certificate of the block's prime decision, the signed closing
prime (canonical `PrimeSubmission`), and `u8` 0/1 then the certificate the decided value embedded (its
`previous`). A certificate signs the hash of the prime **value** (A3.1 note 3), and that value is the
block's transfers, governance, ring commits and payees, the hash of its header, the signed closing prime
(journal data, D15: a block keeps only its hash) and the embedded previous certificate (which may differ
from the one another node kept for that instance, since any quorum is valid). With the seal, the receiver
rebuilds the value (`sealedValue`), checks that it hashes to what the certificate signed, that the
closing prime is the block's (its submission hash), that the header names the validator set, and the
certificate itself (`checkSeal`). So a certified header needs no re-execution to be trusted (F7); the
mathematics is then checked when the block is applied.

A server sends a seal for every height of its recent window ([14] W) and for the permanent checkpoints
(every [14] K heights) and both sides of every validator-set change (A3-3): the heights whose
certificates its node keeps. A height without a seal is vouched for by the next sealed one through the
hash chain (A3-3: "one certified block vouches for its whole history"). Validators keep their seals in
`chain/seals.dat` (`validator-program.md`).

**The largest valid height fits one frame (the N2 open item).** On the block-file side (B) the limit of
BLOCKS_CHUNK is the larger of [72] and `maxHeightBytes`, derived from the parameters in force: [73]
ranges of [3] divisors of [4]-byte integers (each range 512 bytes of fields besides), one new key per
range and for the prime (256 + 4,096 + 64 bytes each), the prime's contents (at most [72], as every
valid value), a ring batch of [35], a closing prime of [15], two certificates of at most 1 MB
(`kMaxCertificateBytes`, 128 signatures of 8 KB), and 64 KB for the header and counts. With the starting
values that is **100,444,878 bytes (about 96 MB)**; [72] is 16 MB. A server always sends at least one
height, so every valid height can be fetched; a chunk is otherwise kept near `blocks_chunk_bytes`. On
validator links (V) BLOCKS_CHUNK keeps [72] (the links' send queues are bounded); a height larger than
that is served only on the block-file port. Chosen over splitting a height across frames because the
receiver must hold the whole block to verify it either way: splitting would keep each frame small but not
the memory. Measured (`next_net_catchup_maximal`): a block of 1,000 ranges of 1,024 composites with
32-byte divisors (the largest smallest factor of a 64-byte integer) is 33.9 MB, twice [72]; a validator
link refuses to frame it, the block-file side frames it, and it arrives intact through a socket, read in
the three steps of a receiver.

Memory: a block-file client allocates a frame's body only after its header passed, and only from a peer
it chose (a server reads nothing from its clients but BLOCKS_REQUEST and STATUS_REQUEST, refused from the
header otherwise). A faulty chosen peer could still send a frame of up to the derived limit that decodes
to several times its size (the open question above, now for B as well as V).

## The transfer memo (T1-0)

A transfer's canonical encoding (`model.cpp`, `writeTransferFields`), with the memo added after the fee:

```
tag 8, version, network ID (text), sender (text),
input count, then per input: asset (integer), [v2: ring, index], amount,
output count, then per output: asset, [v2: ring, index], amount, receiver (text),
fee asset, [v2: fee ring, fee index], fee (amount),
memo (bytes)              <- T1-0
nonce, public key (bytes), signature (bytes)
```

- **One encoding.** The memo is a length-prefixed byte string, in transfer versions 1 and 2 alike.
  "No memo" is the empty string, a single zero byte; there is no flag and no second form (lengths are
  minimal varints).
- **Signed.** The signing payload is `"primechain-next/transfer"` followed by every field above but the
  signature, so the memo is covered; changing, adding or removing it breaks the signature. It is also
  in the transfer's hash and in the block's `transactions_root`.
- **Bounds.** The decoders take at most 1,024 bytes (`kMaxMemoBytes`, a hard bound and the upper bound
  of parameter 80); the engine refuses a memo longer than [80] in force at submission and at inclusion
  (a proposed value, a replayed block), and drops a waiting one when a vote lowers [80].
- **No meaning.** The engine checks only the length. UTF-8 is a convention of wallets.

This changes the encoding of every transfer (one more byte when empty) before launch; there is no
transfer without the field.

## The query socket (T1a)

**Status: written, not yet built** (branch `t1a-index`). Code: `next/include/primechain_next/query.hpp`,
`next/src/query.cpp`; the socket in `validator-program.md` ("Index and query socket"). Types 53–64 are
accepted only on side Q (`wire::kLocalQuery`); V, P and B refuse them from the header as the wrong side.
They are not `wire::Message` alternatives: `query.hpp` encodes and decodes their bodies, and
`wire::frameBody` frames them with the query socket's context.

| # | Type | Request body |
|---|---|---|
| 53 | HISTORY_REQUEST | address (text), asset flag (0/1) and asset (ring, q, index), from height (0: tip), cursor (0: newest), page (0: 100; at most 1,000) |
| 54 | ITEM_REQUEST | item hash |
| 55 | BLOCK_REQUEST | flag (1: by height, then the height; 0: the block hash), full (0/1) |
| 56 | LATEST_REQUEST | count (0: 100; at most 1,000) |
| 57 | REWARDS_REQUEST | address, from local time, to local time (unix seconds of the follower's apply times, local and approximate; 0: open) |
| 58 | POOL_REQUEST | empty |
| 59 | FACTOR_REQUEST | n (integer ≤ 64 bytes) |
| 60 | PRATT_REQUEST | p (integer ≤ 64 bytes) |
| 61 | VALIDATORS_REQUEST | empty |
| 62 | QUERY_STATUS_REQUEST | empty |

QUERY_ANSWER (63) is the request's type (one byte), then:

| For | Answer |
|---|---|
| 53 | index height, count, per entry: event, balance after it (amount), memo (bytes); more (0/1), next cursor |
| 54 | hash, kind (1 transfer, 2 governance, 3 ring commit, 4 ring payee, 5 ring reveal), height, position, the item (bytes), memo (bytes), events |
| 55 | block summary, full (0/1), then if full: the block (bytes), ring batch flag and bytes |
| 56 | count, block summaries |
| 57 | days, then totals: count, per line: local day, kind, total (amount), count |
| 58 | count, per asset: asset, amount; epoch length, last distribution height, its events, next distribution height |
| 59 | n, prime (0/1), factors (count, per prime: prime, exponent), steps (count, per step: m, d, height) |
| 60 | p, count, per node: prime, witness, factors of p − 1, height of its block |
| 61 | count, per validator: key ID (text), payout address; set digest, epoch length, epoch; proposals: count, per proposal: id, kind, effective height, expiry height, votes, quorum, scheduled (0/1) |
| 62 | STATUS body (bytes), index height, index bytes, memory bytes, stopped (text, ≤ 256 bytes) |

An **event** is: height, address, asset (ring, q, index), sign (0/1), amount, kind (1 sent, 2 received,
3 fee, 4 range-reward, 5 prime-reward, 6 distribution, 7 ring-deposit, 8 ring-refund, 9 ring-award),
reference kind (0 none, 1 item, 2 range, 3 prime), then the item hash, the range's start and end, or the
prime. A **block summary** is: height, hash, local time (unix seconds the follower applied it, by its own clock: local and approximate, not chain data; 0 unknown), prime,
provider, counts of ranges, transfers, governance items, ring commits, ring payees, ring reveals, ring
blocks, span flag, span start and end. `events.ix` and `blocks.ix` hold these encodings
(`validator-program.md`). Every list count is bounded by the bytes left, as everywhere in N1.

## Tests

| Test | What |
|---|---|
| `next_wire` | the type table; limits from the parameters; 27 samples covering all 17 types round-trip to the same bytes, and their signatures verify after transport; a 240 KB RING_WORK passes, a 320 KB one is refused by its sender, and a proposal carrying it passes on a validator link |
| `next_wire_refusals` | for every sample: every truncation, every body prefix with a consistent length, trailing bytes, versions 0/2/255, a wrong network tag, another network, every wrong side, an oversized length (from the 14 header bytes alone), and every byte corrupted; all 239 unknown types on every side; a network ID inside a body that is not ours; attached works that do not match their hashes. Every refusal happens with zero signature checks; a corrupted frame that still decodes is exactly the canonical encoding of what it decodes to, and fails its signature if it has one |
| `next_wire_alloc` | count bombs allocate no more than the bytes received; decode peaks of the samples and of dense frames |
| `next_wire_fuzz` | 240 s of random frames (some behind a valid header) and mutated valid frames (byte changes, bit flips, inserts, deletes, cuts, splices, with and without a consistent length), on all three sides: no crash, no signature check during decoding, every accepted frame is canonical, no mutated signed message verifies, decode memory at most 128 times the frame (30 times seen) |

A3.2 N2 adds HELLO and AUTH (19 types, 29 samples in `next_wire`), the parameter-8 check of a prime
value's lists, and in `next_wire_alloc` the block caps: 87,381 minimal transfers refused from the count;
10,000 decode to 6.1 MB (51x); 1,000 ranges x 1,024 minimal divisors to 45 MB (21x).

A3.2 N3 adds ACCOUNT_REQUEST and ACCOUNT (21 types; samples include an ACCOUNT of 1,000 holdings at the
largest field sizes, which fits its fixed limit) and the two frontiers in STATUS.

A3.2 N4 replaces a chunk's certificates with the seal of its height (samples: a chunk of two heights, the
second with a ring batch and a seal) and derives the block-file limit of BLOCKS_CHUNK (above).

T1-0 adds two transfer samples with memos (6 bytes, and 1,024 bytes, the decoders' bound, in version 2),
a memo in the prime value's second transfer, and the empty memo byte in the dense transfer and block
frames of `next_wire_alloc`.
