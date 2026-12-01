# PrimeChain Next engine

The core engine for PrimeChain Next, built from `docs/main-chain-design.md`
(decisions D1–D19). This tree is separate from the inherited v1 code and from
`experiments/`.

## Modules

| File | Contents |
|---|---|
| `numbers.hpp/.cpp` | `Integer` (GMP, arbitrary precision) and `Amount` (unsigned 128-bit, checked add/sub/mul) — D14 |
| `codec.hpp/.cpp` | Canonical strict codec: minimal LEB128 varints, minimal length-prefixed integers with a size bound, length-prefixed bytes and text; decoders reject truncation, non-minimal forms, oversize values and trailing bytes |
| `merkle.hpp/.cpp` | SHA3-256 Merkle tree, RFC 6962 shape (no leaf duplication); leaf/node/empty domain bytes 0x00/0x01/0x02 |
| `model.hpp/.cpp` | Range and prime submissions with domain-separated signing payloads, accepted ranges, block header (D9) and block; versioned encodings (D12) |
| `store.hpp/.cpp` | D19 persistence: append-only block file with checksummed frames, derived height index, atomic state snapshots |
| `parameters.hpp/.cpp` | D20 parameter table: ids, bounds, history, digest |
| `engine.hpp/.cpp` | In-memory engine: genesis {2, 3} (D7); range validation and competition (D1, D2, D4); Pratt-checked closing prime (D5); per-composite rewards (D8); block sealing; full replay; governance tally (A3-2); hooks to propose, check and apply consensus values |
| `registry.hpp/.cpp` | B3.4 ring registry: ring records and open commits, with their encodings |
| `engine_rings.cpp` | B3.4 engine part: RING_COMMIT, RING_REVEAL, deposits, gate 1, kappa, the opening rule, RING_PAYEE |
| `consensus.hpp/.cpp` | A3.1 consensus core: per-instance (h, k) two-phase rounds, certificates, retention, proposer skip, equivocation evidence, durable state for restart |
| `consensus_messages.hpp/.cpp` | A3.2: the consensus messages (proposal, vote, decision, certificate, value), their canonical encodings and decoders, signing payloads and the certificate check, moved out of `consensus` into the shared library |
| `wire.hpp/.cpp` | A3.2 N1 wire format: frames, the type table (numbers, sides, size limits from parameters), a codec for every network message (`docs/wire-format.md`) |
| `durable_file.hpp/.cpp` | A3.2 N2: the validator's consensus state on disk (`consensus.dat`, `certs.dat`), checksummed, refusing to open when corrupt |
| `../validator/` | A3.2 N2: `primechain-next-validator`, the validator program (subcommands, event loop, validator links, operator socket; `docs/validator-program.md`); N3: the public port |
| `keyfile.hpp/.cpp`, `mining.hpp/.cpp` | A3.2 N3 (shared library): key files and hex helpers (moved from the validator program), small-number main-chain mining (the reference miner and the dev miner) |
| `../clients/` | A3.2 N3: `primechain-next-miner` and `primechain-next-wallet` and their public-port client (`docs/miner-and-wallet.md`); they link only the shared library |

Two libraries (A3.2 rule 3): `primechain_next_shared` (numbers, codec, merkle, model, parameters,
rings, consensus messages, wire) is what a miner or wallet links; `primechain_next` (assets,
registry, store, engine, consensus `Node`) is the validator's and links the shared one.

## What A2.1 covers

- One authoritative in-memory state, updated incrementally and never
  reloaded per request.
- Range rules (D4): the highest end wins, ties go to the earliest arrival in this node's queue (the round proposer's choice; the vote makes it final),
  queued batches continue with their tail, and stale batches are dropped.
  Losers receive nothing.
- Closing prime: the gap must be covered; the Pratt witness is checked
  against the factorization of p − 1, derived from the divisors already
  recorded on chain.
- Rewards: `reward(p)`, currently 1,000,000 micro-units per prime, split 50% to
  the finder and 50% per composite. Each prime is its
  own asset.
- Replay from genesis re-verifies every block and must match bit for bit.
- Miner keys are registered once (`new_keys` in the block where a miner is
  first accepted). Miner signatures are journal data; blocks keep the
  evidence, the attribution and the hash of each full signed submission (D15).
  A chain to 19,997 takes 1.30 MB, 576 bytes per block.
- Header (D9) includes the reserved `extension_root`, `privacy_root` and
  `finance_root`.

Run the tests with `ctest -R '^next_'` (codec, engine rules, and a generated
chain to 20,000 with ML-DSA signatures followed by a replay).

## A2.2 (D16–D19)

- **Transfers (D16):** inputs and outputs per asset (strictly increasing
  input assets), several outputs per transfer (bulk send, up to
  `Policy::max_outputs`), a fee of at least `Policy::min_fee_micro_units`
  into the validator fee pool, and a per-sender nonce that is exactly the
  previous one plus 1 (first nonce 1). The key is optional once registered.
  **User transfers keep their signatures in blocks** (replay must re-verify
  balances), unlike miner submissions (D15). `transactions_root` is the
  Merkle root over the encoded transfers.
- **Automatic distributions (D17):** when the block being sealed has a height
  that is a multiple of `Policy::epoch_length`, the fee pool (per asset) is
  paid out to the validators' payout addresses in equal shares. The
  remainder goes one micro-unit each to the first validators in
  payout-address order. With no validators configured, the pool keeps
  accumulating. There is no validator share of block rewards (D8).
- **Validator records (D18):** `Genesis::validators`. Each record binds a
  consensus key to a payout address and is signed by both keys; invalid
  bindings are refused. The validator set's digest is in every header
  (`validator_epoch_digest`) and in the state root.
- **Persistence (D19):** `Engine::open(dir, policy, genesis)` loads the latest
  snapshot and replays only the blocks after it. Every sealed block is
  appended and fsynced (fail-stop on error); every `Policy::snapshot_interval`
  blocks the full state is snapshotted atomically. An incomplete final frame
  (an interrupted append) is truncated away. A damaged complete frame, a
  damaged snapshot, or a policy or validator-set mismatch refuses to open.

### Choices made in A2.2 that the design left open (for review)

1. **Mempool:** submission checks form, signature, caps, the fee minimum, and
   that the nonce is ahead of the sender's last one. Balances and exact
   nonce order are checked at inclusion; transfers failing there are
   dropped, not kept for later.
2. **Order within a block:** transfers (in submission order), then mining
   rewards (D8), then the epoch distribution (D17). Transfers cannot spend
   the same block's rewards.
3. **Asset existence:** an asset must be a recorded prime (2 and 3 exist
   but hold no units).
4. **Distribution order and remainder:** validators sorted by payout address
   (ties by key hash); remainder one unit each to the first ones; no
   validators means no distribution.
5. **Defaults:** `min_fee` 1, `max_outputs` 1000, `epoch_length` 100,
   `snapshot_interval` 1000. The policy digest covers the first three
   (`snapshot_interval` is local).
6. **Persistence layout:** frame = 8-byte length, block, SHA3-256; one
   `snapshot.dat` (latest only); the index is derived and rebuilt when
   inconsistent; snapshots refuse to load under a different policy or
   validator set. After `open`, `blocks()` holds only the blocks since the
   snapshot; the full history is on disk. (B3.7: a running persistent engine also drops blocks and
   ring batches below each snapshot it writes.)
7. **Copies of an opened engine share its store** (tests copy only in-memory
   engines).

Generated chain to 19,997 with 45 ten-output bulk transfers: 1.48 MB
(654 bytes per block), replay identical, peak memory about 30 MB.

## A3.1: consensus core (in-process)

`consensus::Node` runs one validator's consensus over its own `Engine`.
Messages are plain values handed to `receive()` and returned as `Outgoing`;
there is no networking yet (A3.2). The rules are Tendermint's Algorithm 1, as
in `experiments/prime_blocks/two_phase_model_tests.cpp`: prevote on the
round's proposal (or on a re-proposal justified by a polka at its valid
round), lock on a polka, carry the valid value forward, precommit nil on a
nil polka or timeout, decide on a precommit quorum in any round, and skip to
a higher round on n − q + 1 messages from it. q = ceil(2n/3).

- **Values:** a range batch (the proposer's highest-end pending batch, ties by
  its own queue), or the closing prime plus transfers and governance
  transactions (built by a dry run of block sealing). Every validator checks a
  value objectively against its own engine (`validateRange`,
  `checkPrimeValue`) and applies a decided one with `applyDecidedRange` /
  `applyDecidedPrime`, so engines stay bit-identical. A prime value carries
  the hash of the block header it seals; validators recompute it and reject
  a mismatch, so a prime decision's certificate certifies the block header
  (F7). Nil is a vote, never a decision.
- **Votes and proposals** sign the D10 domain: tag, network ID, validator-set
  digest, (h, k, r), phase, value hash or nil (ML-DSA with the consensus key).
- **Certificates:** {h, k, r, value hash, signer bitmap, precommit signatures
  in validator order}, verified against the set active at that instance
  (`consensus::verifyCertificate`). Retention: permanent at every K-th block
  and on both sides of a validator-set change; all certificates in a window
  of the last W blocks; decided values only in the window.
- **Proposer:** (h + k + r) mod |candidates| over the active set minus
  validators with ≥ M missed proposer turns (M = `Policy::proposer_skip_after`,
  3); nobody is skipped if everybody would be.
- **Governance (A3-2):** `GovernanceTx` votes and "ready" messages ride in
  prime decisions after the transfers and are tallied on chain; ready
  entries of proposals that lapse without passing are pruned at expiry. See
  the design notes for the exact rules.
- **Restart:** `Node::durable()` is the state to persist before sending
  (decisions of the open block, certificates, skip counters, lock, valid
  value, round, and every vote and proposal already signed, which are
  re-sent, never re-signed); `Node::restore` rebuilds from it plus the engine
  reopened from its Store.
- **Evidence:** two different validly signed votes from one signer at one
  (h, k, r, phase) give an `Evidence` record, kept in memory.

Tests: `ctest -R next_consensus_` (a simulated network with drop, delay,
reorder, partitions, crash and restart, a logical clock, and gossiped
submissions; see `next/tests/consensus_tests.cpp`).

Results (1 vCPU shared with a live validator, `nice -n 19`):

| Test | What it shows |
|---|---|
| `next_consensus_chain` | n = 3, ML-DSA votes: height 2,000 (frontier 17,389), engines and blocks identical, 8,646 certificates verified, one gossiped transfer included once; 735 s wall |
| `next_consensus_crash` | one of three down for 60 blocks: with skip (M = 3) 12 timeouts and none in the last 30 blocks, 22 s logical; without skip 160 timeouts, 97 s logical |
| `next_consensus_g2` | the G2 scenario (lost proposal, C crashes) decides in round ≥ 1 without C, for three proposer rotations |
| `next_consensus_partition` | n = 4, 20% loss: a 2\|2 split decides nothing, a 3\|1 split continues, the isolated node restarts from its Store and catches up |
| `next_consensus_byzantine4` | n = 4 with one equivocator: no conflicting decisions, evidence at honest nodes |
| `next_consensus_byzantine3` | n = 3 with one equivocator: the known fork happens; evidence extracted from the two certificates |
| `next_consensus_governance` | lapse; fee 1 → 7 after notice; add a validator with its ready message (it then signs); remove it; an add without ready never activates; a lapsed proposal's ready entry is pruned on every node; certificates verified across set changes; restart from a snapshot keeps governance state |
| `next_consensus_header` | n = 4, a Byzantine proposer forges the header hash in its prime values: the engine rejects them, they are never decided, and every certified header hash matches the sealed block |
| `next_consensus_retention` | K = 10, W = 5: certificates kept exactly at checkpoints and in the window |
| `next_consensus_fuzz` | 20 seeds, n = 3–5, loss up to 29%, delays up to 420 ms, 59 partitions, 37 crash/restarts, 3,636 instances: no conflicts, progress after healing |

Clean under AddressSanitizer and UndefinedBehaviorSanitizer.

## B3.1: parameter table (D20)

`parameters.hpp/.cpp`: every number is a protocol parameter (39, ids 1–39; 37 and 38 added in B3.4, 39 = [65] generator size in B3.5), with placeholder
hard bounds in code and a history, so `parameterAt(id, h)` gives the value for any block.
Votes are one kind, `ParamChange` (id, old value, new value), with notice; a change applies
from its effective height and never retroactively. Headers carry the digest of the table in
force. Details: `docs/main-chain-design.md`, "B3.1 implementation notes".

Test: `ctest -R next_parameters` (every parameter voted and in force exactly after the notice;
refusals at submission, inclusion and activation; reward, finder share, fee and epoch changing
only from block H; replay and restart keep the table and its history).

**Not yet built or run (2026-11-26, low memory on the host):** the consensus changes (proposer
skip, timeouts and retention from the table) and the adapted `next_consensus_governance` test;
also `next_generated_chain`, `next_consensus_chain` and the ASan builds.

## B3.2: ring mathematics (quadratic rings)

`rings.hpp/.cpp`: pure functions, no engine state yet (registry and batches come in B3.4/B3.5).

- Certificate type 1: D, factorization of |D|, generators (q, c0, c1) for every non-inert
  q <= M_K, and for D > 0 a unit eps != +-1 (norm +-1, need not be fundamental). Checks:
  eligibility |D| <= F^t, size limits (CertificateBytes, CertificateIntegerBytes),
  fundamental D, Minkowski coverage, norm, smaller root, no padding.
- **Roots are not stored:** r = -c0/c1 mod q.
- **No padding (R10):** a generator is valid only if neither g*eps nor g/eps has a smaller
  height c0^2 + c1^2. The height is strictly convex along g*eps^k, so this local test picks
  the minimum (two choices only in a tie). Byte length was not used: it has plateaus, so a
  few factors of eps could pass unnoticed.
- Segments (R7, R9): ring ID, start prime, row types (2 bits each, zero padding bits), one
  (c0, c1) per paid row. The checker recomputes every row type, checks each generator and
  that the segment ends exactly where R7 says (SegmentPaidRows, SegmentInertRows), and
  returns the new assets (ring, q, i, e).
- Ring ID = hash(type, degree, D) (R4). Signed integers: a sign byte (never "negative
  zero") and the magnitude.

Tests (`ctest -R next_rings`, vectors in `experiments/extensions/quadratic_vectors_v2.txt`
from `gen_quadratic_vectors_v2.gp`): 351 certificates (342 real with a unit), 992 non-PIDs
refused, 6,520 corrupted certificates refused; 681 segments with 2,414 rows and 2,342 new
ring primes; 7,214 corrupted segments and 34,473 malformed encodings refused.

## B3.3: assets and awards (R13)

`assets.hpp/.cpp`: the asset ledger. An asset is (ring, q, i); main-chain prime p is (0, p, 0).
Ring awards are computed from the rows and never written:
owned(X, a) = due from the row + received − sent, where the upstream part counts what a held
at the end of block h − 1 (`ring-records.md`, section 4).

- **Ownership history** per asset and address: a list (block, net). A new entry replaces the
  last one unless the asset paid something (was below a row) after it; entries that change
  nothing are dropped. Rows of a block are recorded before anything moves in that block.
- **Main-chain balances use the same ledger** (b3-plan item 5): the Engine keeps no separate
  balance map; `Engine::assets()` exposes it, the snapshot and the per-asset state hashes come from
  it. Transfers still name main primes (`Integer`); the asset field becomes (ring, q, i) when rows
  reach the chain (B3.5). With no rows every history has one entry, so nothing grows.
- **Awards (R11, A4):** a ring prime with index e issues e·v (v = `RingPrimeValue`, parameter 14,
  100,000, fixed per ring at opening: `Engine::ringTermsAt(h)`); miner 50%, founder's payee at h
  15%, 35% upstream: holders of a ring prime keep half, the rest goes in equal parts to the primes
  below, a main-chain prime keeps all. The part reaching 2 or 3 goes to the validators active at
  h. Units in the fee pool earn nothing; rounding remainders are never issued.
- **Spending:** every debited asset must exist and be owned (awards included); refusals: unknown
  asset, amount, not enough.

Tests (`ctest -R next_assets`):

| Test | What it checks |
|---|---|
| `next_assets` | asset names and encoding; history replace/append; rows refused (unknown ring, q not on chain or too new, twice, after the block's transfers, missing or too new primes below, e = 0); awards (miner, founder, payee changes, pro-rata 35%, validators for 2 and 3 with remainder, pool earns nothing, two ring levels and two embeddings); refused spending; snapshot round trip, every truncation refused |
| `next_assets_alice` | the three Alice/Ovanes cases of `spend_test.py`, natively, under A4 (v = 100,000) and with v = 500,000: who gets the award, the seller left with nothing, 4 of 7 transfers refused in the block after the split, restart and replay, the pay-at-once ledger alongside |
| `next_assets_spend` | replays all 8 runs of `spend_test.py` (3 scenarios, 5 random seeds, 2,935 blocks, 354 restarts) from `experiments/nested_rings/spend_vectors.txt` (`export_spend_vectors.py`): 8,490 accepted and 11,404 refused transfers decided as in Python; 83,968 balances equal to Python's pay-at-once ledger (sha3 of all lines) and to a C++ one, to the last unit; rounding loss and total issue equal; quadratic row shapes checked against the Kronecker symbol |

All 20 `next_` tests pass on this branch (2026-11-28), including `next_generated_chain` (chain to
19,997, 655 bytes per block, peak 30 MB) and `next_consensus_chain` (575 s wall) with balances on
the ledger. Peak memory: compiling `assets.cpp` about 350 MB, the consensus tests about 470 MB;
`next_assets_spend` runs in 27 s at 31 MB.

Choices left open by the docs (proposed): parts to several primes below are equal with the
remainder to the first (as D17); a prime below must come from an earlier block than the row
("lower rings first"); no validators at h means the 2/3 part is not issued; a main prime with
nominal issue 0 (2 and 3) counts as having no holders; zero moves are not recorded; the ledger's
`spend` requires debits to equal credits plus fee per asset. The issuance backlog (parameter 19)
came with B3.5 (below).

## B3.4: opening rings

Records (`model.hpp`): `RingCommit` (version, network, discoverer, commitment, deposit asset and
amount, nonce, optional key, signature), `RingReveal` (commit reference (height, index), salt,
certificate type, version, bytes; no signature), `RingPayee` (ring, new payee, nonce, signature of
the current payee). commitment = sha3("ring-commitment", network, discoverer, salt,
sha3("certificate", type, version, bytes)). Blocks carry `ring_commits`, `ring_payees` and
`ring_reveals` (B3.6: reveals moved into ring batches; blocks carry `ring_commits` and `ring_payees`);
commits and payee changes are leaves of `transactions_root`.

- **Commit:** accepted only while gate 1 (`RingGateOpen`) is open (refused on arrival when
  closed, nothing taken) and while fewer than kappa (`RingsPerEpoch`, new parameter 37) rings
  have opened in the current epoch. The deposit (`RingDeposit`, new parameter 38, 100,000; 0
  allowed) leaves the discoverer and is held by nobody (`AssetLedger::debit`). The commit also
  pays the minimum fee (`MinFee`, parameter 5, a policy tool) to the fee pool in the same asset,
  so commits are never free even at deposit 0; the fee is not refunded.
- **Reveal:** first matched against an unexpired sealed commit (an unmatched reveal is refused
  at submission and makes a block invalid on replay, so it costs nothing). Then type and
  version, size (`CertificateBytes`), encoding, eligibility |D| <= F^t, the B3.2 verifier, and
  the registry. A matching but invalid reveal is included: the deposit goes to the fee pool and
  the commit is settled at once. A valid reveal is refunded in its block, also a loser's.
- **Opening (R5):** after the block's reveals, commits are walked in (block, index) order; the
  walk stops at the first sealed one. Each revealed commit before it either opens its ring (the
  earliest) or loses to an earlier one. A commit not revealed by block height + W (the reveal
  window in force at the commit) expires at the start of block height + W + 1, its deposit going
  to the fee pool; so a revealed ring opens at most W blocks after its own commit.
- **Ring record** (`RingEntry`): number, ring ID, type, version, certificate hash, D and unit,
  founder, payee history, terms (`ringTermsAt(h)`, fixed), opening block, the winning commit,
  frontier (0 = no row yet), tip (`ringGenesisHash` until B3.5 writes ring blocks), pause state
  (a field only). Opening calls `AssetLedger::openRing`, a payee change `AssetLedger::setPayee`.
- **State:** the registry is in the snapshot; `extension_root` = Merkle root over the ring
  records by number, the open commits in order, then the block's reveals. `lastRingOutcomes()`
  lists what happened to each commit in the last block (refunded, forfeited with the reason,
  expired, opened, lost); it is not state.
- **Primality of the factors of D:** exact from chain data. A factor at or below the frontier is
  on chain; one above it is at most F^2 (eligibility), so trial division by the chain's primes
  up to its square root decides. No Pratt certificates are needed.
- **Consensus:** prime values carry the ring lists (hashed in `consensus::encode(Value)`), so
  `buildPrimeContents`/`checkPrimeValue`/`applyDecidedPrime` include them.

Choices left open by the docs (proposed): one nonce sequence per address for transfers, ring
commits and payee changes; the deposit is exactly the parameter, in any main-chain prime; a commit
is revealed in a later block, never its own; the salt is 32 bytes; order in a block: transfers,
ring commits, ring payee changes, governance, then expiry, reveals, openings, then rewards;
eligibility uses the frontier at the end of the previous block; a reveal of a ring that was open
before the commit's block forfeits, one opened in or after it is a refunded loser; kappa counts
openings, so the commits already in flight can push an epoch past it; kappa starts at 100 per
epoch (the doc leaves it to be set); a payee change applies from its block, the last in a block
counts; the ring frontier starts at 0 and the tip at a genesis hash. "Blocks under a pause of all
rings do not count toward the 10" is built in B3.6 (below).

**How B3.5 and B3.6 plug in** (both are now built, below). B3.5 reads D and the unit from `RingEntry` for `checkSegment`,
advances `frontier` and `tip` as ring blocks are accepted, and records rows in the ledger.
B3.6 moves `ring_reveals` from the main block into ring batches: the batch handler calls the
same `applyRingReveal` then `openRings` for the batch's open height (expiry stays at main
blocks), and `extension_root` takes the batch's ring blocks. Pausing sets `RingEntry::paused`
and the R5 window rule for a pause of all rings goes into `expireCommits`.

Tests (`ctest -R next_ring_open`):

| Test | What it checks |
|---|---|
| `next_ring_open_race` | the ring-records example (A commits at 100, B at 101 and reveals at 102, A at 105: ring opens for A at 105, B refunded at 102); B alone opens at once; block order within one block; expiry at 111 (deposit to the pool, B's ring opens at 101 + 10, a late reveal refused, later commits unblocked); a reveal in the last block of the window; a loser that reveals after the opening is refunded; the record fields and the ledger wiring; replay |
| `next_ring_open_rules` | copied reveals (wrong salt, wrong certificate, missing index, another's secret under one's own commit, a second reveal, a copy committed after the reveal loses and is refunded); a block with an unmatched reveal fails replay; invalid certificates (wrong generator, non-PID, garbage), too large (limit 1,024 bytes), duplicate ring: deposits to the pool with the reason, no delay for later commits; eligibility at F = 5 (-43 refused, -7 and 17 open, factors above F by trial division); deposit 0 by an address with no units; insufficient funds and a wrong deposit not included, and invalid on replay; gate 1 closed; kappa = 1 per epoch |
| `next_ring_open_payee` | RING_PAYEE only by the current payee, unknown ring, payee history in registry and ledger, the old payee refused (and invalid on replay), stale nonce, replay |
| `next_ring_open_governance` | gate 1 closed by vote: new commits refused, a commit made while open still opens after (R2) |
| `next_ring_open_persistence` | restart with snapshots every 3 blocks while commits are sealed and revealed; open, payee change and expiry after restart; second restart; replay from the block file; codec round trip; identical tip, state root, registry and ledger |

## B3.5: mining rings

Records (`rings.hpp`): `RingWork` (version, network, ring ID, miner, optional key, start prime, 1 to
`SegmentsPerSignature` consecutive complete segments, signature; at most `MiningMessageBytes`),
`RingBlock` (ring number, previous ring block hash, start prime, groups of miner + hash of the signed
`RING_WORK` + its accepted segments), `RingBatch` (version, network, open height h, hash of main block
h − 1, ring blocks by increasing ring number; at most `RingBatchBytes`). In a ring block a segment is
only its row types (2 bits each) and generators; ring and start follow from the ring record.
Code: `engine_mining.cpp`; files: `store.hpp/.cpp` (`RingFile`, `RowIndex`).

- **Checks.** A work is checked in full at submission (form, signature, size, segments per signature,
  each segment by the B3.2 `checkSegment` against the ring record's D and unit) and queued until all
  its segments are recorded. Every batch is checked again in full: open height h = next main block,
  previous main hash, one ring block per ring, previous ring block hash = the ring's tip, start prime =
  the prime after the ring's frontier, segments consecutive, each row (type by the Kronecker symbol,
  norm, smaller root, no padding, R7 end), every q at most the chain frontier, the size limits.
- **Generator size (parameter 65, `GeneratorBytes`, engine id 39, 4,096, a policy tool):** each
  coefficient of a recorded generator; checked inside `checkSegment` with the value in force at h.
- **Competition (R7, D4):** at a ring's next prime, the queued work reaching furthest wins, ties by
  arrival; its segments from there on are accepted (a tail), then the next position. A batch naming
  another valid work is valid too (the proposer's choice plus the vote decides).
- **Miner credit:** a decided batch carries the signed works its groups name
  (`Engine::RingBatchValue`); each group must name an attached work, credit its signer and copy its
  consecutive segments. The rings file keeps attribution and work hash, not the signature (D15).
- **Rows and issuance (R13, A4):** every row is recorded in the ledger in block h, inert rows too, and
  the ring record's frontier and tip advance (tip = hash of the ring block). A ring prime with index e
  issues e·v; if q's main block is before the ring's opening block it issues ⌊e·v·b / 10,000⌋, b =
  parameter 19 (`RingBacklogShareBp`, 10%), fixed in the ring's terms at opening (`RingTerms::backlog_bp`).
  The B3.3 split follows (miner 50%, founder's payee 15%, holders of q at the end of h − 1 35%).
- **`extension_root`:** unchanged form (ring records with frontier and tip, open commits, reveals);
  the batch at h is applied before main block h's prime, so block h's root covers the new tips. A
  missing, altered or extra batch makes the block differ from its replay.
- **Spending awards:** transfers of version 2 name assets (ring, q, i) for inputs, outputs and fee;
  version 1 keeps its encoding and names main-chain primes only. Ring primes that moved are hashed into
  `state_root` (nothing is added while none has moved).
- **Files (D19).** `rings.dat` (frames: length, open height, batch, SHA3) with `rings.idx` (offset,
  height, check); `rows.dat`, the row index: per ring, chunks of 1,024 slots, slot j = the main block of
  q, 32-byte records (height, miner id, shape, check); `miners.dat` (addresses). Only a directory of
  chunks and the miner table stay in memory; a persistent ledger holds the rows of the batch being
  applied and writes them after the batch is durable in `rings.dat`. The snapshot names the rows by
  count and an order-independent digest; on open the index must match it exactly. Every chunk,
  record, miner entry and index entry is checked on open; a bad one refuses to open; a missing rings
  index, row index or miner table is not recreated next to data that needs it. An incomplete final
  frame (an interrupted append) is cut away, as for `blocks.dat`. Restart: snapshot, then for each
  later main block h the batch with open height h, then the block; a batch decided after the last
  block is applied at the end. Rows in the index above the snapshot are ignored and written again.

Tests (`ctest -R next_ring_mine`, vectors `experiments/ring_issuance/a4_vectors.txt` from
`a4_rows.py`, a Python model of A4 issuance row by row, independent of the engine):

| Test | What it checks |
|---|---|
| `next_ring_mine_rows` | a valid work of 3 segments: rows (inert ones too), shapes, A4 issue with backlog, miner credited at once, frontier and tip, `extension_root`; refused works: another prime's generator, wrong norm, conjugate (larger root), wrong row type, segment ending early or running past its end, two equal segments (gap), a segment starting one prime late, a miner field not matching the key, a missing key, a segment of another ring, an unopened ring, rows above the chain frontier, segments already recorded, the same work twice; padded generators (g·ε, g/ε in Q(√97)); parameter 65 at 1 byte: refused at q = 43 (coefficient 293), a vote raising it to 2 takes effect after the notice, refused during it, never retroactive on replay; hand-made batches refused with state unchanged: credit to another miner, a work not attached, an extra work, wrong previous ring block hash, wrong start prime, a segment changed after signing, wrong open height, wrong main hash, two ring blocks for one ring, a second batch in one block; raw batches with wrong start or previous hash fail replay; a forged `extension_root`, a missing batch and a batch crediting another miner fail replay; segments per signature (2), message size (4,000), batch size (1,024: the proposer stays below it, a larger value is refused) |
| `next_ring_mine_compete` | same start: the work reaching further wins; identical segments: the earlier arrival, the copy also valid as a proposal, stale afterwards; tails (D gets 5–6, E the tail 7–8 of its 6–8); a work beyond a gap waits, then follows; two rings in one batch; a main-chain prime sold in block h − 1: buyer and seller share the upstream part pro rata; the blocks alone do not replay, both files do |
| `next_ring_mine_issuance` | the 218-block schedule of `a4_rows.py` (8 rings opening at blocks 6–176, 494 works with copies and gaps, 180 batches, 1,724 rows): every batch accepts what the simulation accepts; per ring rows, paid rows, backlog primes and units issued; every address's total; all 5,219 award lines (SHA3) equal to the last unit; spot checks of the backlog split; replay from both files; spending an award (version 2), a version 1 transfer naming a ring prime refused, an unknown ring prime refused, an overspend not included, v2 codec, replay |
| `next_ring_mine_persistence` | the same schedule with restarts at 40, 97, 150, 151 (snapshots every 7 blocks): identical tip, state root, registry, ledger, rows digest; no rows in memory after open; a batch decided after the last block applied on open; replay from the two files bit-identical (blocks and batches); a new directory from the two files alone rebuilds the row index (same ledger, registry and state); refused: corrupted rings file, rings index (checksum, missing entries, missing file), row record, chunk header, miner table, missing row index, an empty row index under a snapshot with rows, a missing rings file; an incomplete final ring frame is cut away |

Measured in these tests (small rings, Release; B3.7 measures at scale): the rings file takes about
38 bytes per row (a group's miner address and work hash dominate; generators are a few bytes per
paid row); the row index 32 bytes per slot, 152 bytes per row here because each ring's chunk has
1,024 slots and these rings reach about 220 rows; 10–15 ms per batch of about 10 rows (build, the
dry run on a copy of the engine, apply); the tests run in under 15 MB. All 19 non-consensus `next_`
tests pass (2026-11-28); the `next_consensus_*` tests were not run here (no consensus code changed).

Choices left open by the docs (proposed): one ring batch per main block (R1 allows one between two
main decisions); the batch at h is applied before block h's prime and its rows count from h; the
competition rule above; the batch carries the signed works and must name each one; every row is
recorded, inert rows too; the proposer fills rings in number order and stops at the first group that
would exceed the batch limit; works are journal data and register no keys (a miner without a
main-chain key sends it with each work); backlog means q's main block is before the ring's opening
block, with ⌊e·v·b/10,000⌋ rounded down per prime (b fixed per ring at opening); transfers of ring
primes are version 2. Under A4, plan items 1 (which rings count for the backlog) and 2 (paused rings
count as open) no longer matter: no share depends on the other rings. Ring IDs in works, numbers in
blocks (ring-records section 1).

**How B3.6 plugs in** (built, see B3.6 below). The consensus value of a ring batch is `Engine::RingBatchValue`: the proposer
calls `buildRingBatch()`, every validator `checkRingBatch(value)` (a dry run on a copy), and all apply
the decided value with `applyDecidedRingBatch(value)`, which writes the rings file and the row index.
It must be decided after main block h − 1 and before block h's prime; `lastRingBatchHeight()` enforces
one per block. B3.6 adds it to `consensus::Value` as a third kind, moves `ring_reveals` into the batch
(calling `applyRingReveal` and `openRings` there), and adds pausing (`RingEntry::paused` and
`RingsPaused` are already refused by the batch checks). No consensus code was changed in B3.5.

## B3.6: ring batches in consensus, pausing

Code: `consensus.hpp/.cpp` (the third kind of value), `engine_mining.cpp` (batch with reveals),
`engine_rings.cpp` (reveal checks, the pause rule of the reveal window), `engine.cpp` (governance,
`extension_root`), `registry.cpp` (`setPaused`, `extensionLeaves`).

- **Third kind of decision (agreed, A3-1, R1).** `consensus::Value::Kind::RingBatch` carries
  `Engine::RingBatchValue` (the batch and the signed works it names); `consensus::encode(Value)` hashes
  both. Validity: the previous decision in the sequence was not a ring batch (`Node::previous_ring_batch_`,
  kept in `Durable`) and `checkRingBatch` passes (a dry run). A decided batch is applied with
  `applyDecidedRingBatch`, which appends it to the rings file. Ring messages (`RingCommit`, `RingPayee`,
  `RingReveal`, `RingWork`) are consensus `Message`s and go to the engine like other submissions.
- **Proposer.** A valid closing prime first. Otherwise, after a main decision, a ring batch if there is
  one (checked by the proposer like everyone else); after a ring batch, main work first (proposed
  rule 1). A ring batch leads only in round 0; from round 1 on the proposer offers a range first (a
  batch only when there is no range), so a late, lost or refused batch costs at most one timeout per
  main decision (proposed). So a prime always closes without a batch.
- **One per main block (B3.5 rule kept, proposed).** `lastRingBatchHeight()` still allows one batch per
  open height. Together with the sequence rule this is stricter than R1's "one between two main
  decisions"; it keeps the rings file at one frame per open height and replay simple.
- **Reveals in the batch (agreed).** `RingBatch` is: version, network, open height h, hash of main block
  h − 1, ring blocks, reveals; at most parameter 35 bytes in all. Applied in that order: rows, then each
  reveal with `applyRingReveal`, then `openRings` for h (proposed order: a ring opened by a batch is
  mined from the next batch on). Expiry stays with the main block (`expireCommits`, then `openRings`
  again, in the prime's ring step). An unmatched reveal or a commit referenced twice makes the batch
  invalid; a matched reveal with a bad certificate is included and forfeits, as in B3.4. The proposer
  puts reveals in first, in arrival order, then ring blocks (proposed); a batch may carry only reveals.
  `closeBlock` (the single-node path of the tests) applies a reveals-only batch if reveals are queued and
  the block has none. RING_COMMIT and RING_PAYEE stay main-block transactions.
- **`extension_root` (agreed: covers every ring batch since the last prime).** Leaves
  (`extensionLeaves`): the ring records by number (with tip and pause state), the open commits, then the
  hash of the ring batch decided for the block, if any. Ring money counts from that block. A wrong root
  makes the block differ from its replay; in consensus a prime value whose header lacks the decided batch
  fails `checkPrimeValue` (header hash).
- **Restart mid-sequence.** A decided batch is in the rings file before the block is sealed; `Engine::open`
  applies a batch decided after the last block, and `Node::restore` skips that decision when it replays the
  open block (it shares no state with ranges, so the order does not matter).
- **Pausing (R2, parameter 36).** Governance kinds: `RingPause` (ring ≥ 1, pause or unpause; after the
  notice, parameter 11) and `EmergencyPause` (one ring, or all rings with ring = 0; in force from the block
  after the one that completes the quorum). Pause of all rings with notice is the parameter change
  36: 0 → 1 (and back). A paused ring is refused in batches and skipped by the proposer; its queued works
  wait. Under a pause of all rings no batch is built or accepted. The per-ring state is in the ring record
  (snapshot, `extension_root`); the all-rings state in the parameter table (policy digest).
- **"Shown faulty" (R2), as modelled (proposed).** An emergency pause is a quorum vote like the others, so
  the quorum's signatures are the finding; the proposal must carry `evidence`, the nonzero hash of the
  fault report (for example an input on which the verifier errs), and is recorded on chain with every vote.
  The engine does not check the report. An emergency can only pause; unpausing always takes the notice.
- **Reveal window under a pause of all rings (R5, agreed).** In every block under a pause of all rings,
  each sealed commit whose window still includes that block gets one more block (`expires_after + 1`), so
  a commit always has W unpaused blocks.
- **Proposed rules 2 and 3.** Paused rings still count as open (nothing to build under A4: no share
  depends on the other rings; κ counts openings). The backlog rule of B3.5 is unchanged.

Tests (`ctest -R next_ring_mine_pause`; consensus: `ctest -R '^next_consensus_rings'`):

| Test | What it checks |
|---|---|
| `next_ring_mine_pause` | pause of one ring with notice (mined during the notice, refused after it, the proposer leaves it out, its work waits, pause state in `extension_root`, a restart during the notice); unpause with notice; emergency pause of one ring (needs the fault report's hash, unknown ring not included, in force from the next block, recorded on chain, the other ring still mined, undone only with notice); pause of all rings with notice (no batch built or accepted, queued reveals wait); the reveal window: two commits get 3 extra blocks for 3 paused blocks, one reveals after its nominal window and opens, the other expires 3 blocks late; emergency pause of all rings; restarts; replay from the two files bit-identical |
| `next_consensus_rings` | n = 3 with ring traffic (commits, reveals, works through consensus): both rings open and are mined; missing batches (ring traffic cut off: blocks close, no batch); late batches (every ring batch proposal for block T held back: T closes without one; delivered afterwards they change nothing); on a detached engine: oversized, wrongly credited, unmatched-reveal and second-in-a-block batches refused, a prime value whose header lacks the decided batch refused, a prime closes without the batch (its `extension_root` differs), a batch after its block's prime refused with state unchanged; identical engines and ring batches; never two ring batches in a row |
| `next_consensus_rings_crash` | persistent n = 3: three crashes right after a ring batch decision (batch in the rings file, block not sealed) with restart; a longer outage of another node; identical rings and block files bit for bit |
| `next_consensus_rings_partition` | `next_consensus_partition` with ring traffic; identical rings and block files |
| `next_consensus_rings_byzantine` | n = 4, one Byzantine validator equivocates and turns its ring batch proposals into oversized or wrongly credited ones, and proposes the decided ring batch again right after it: all refused, the chain continues, no oversized batch decided, identical rings files |
| `next_consensus_rings_fuzz` | `next_consensus_fuzz` with ring traffic, 4 seeds (n = 3–5, loss, delays, partitions, crash/restarts): no conflicts, identical rings and block files after healing |

Run here (2026-11-28, Release, under the 1 GB memory cap): all non-consensus `next_` tests and the five
new `next_consensus_rings*` tests pass. The existing `next_consensus_*` tests (chain, fuzz and the rest)
were compiled but not run here (they need a validator pause on this host); their code paths changed
(proposer choice, new value kind), so they should be run before merging.

## B3.7: measurement

Programs in `next/bench/` (targets `primechain-next-ring-bench` and `primechain-next-consensus-bench`,
built only on request, not in `ctest`): a persistent engine driven to a height with up to 267 quadratic
rings of `quadratic_vectors_v2.txt` mined by `RING_WORK` and ring batches (the bench computes the row
generators), and n = 3 on the consensus tests' simulated network. Results, commands and proposals:
`docs/b3.7-measurements.md`.

- Memory meets A2: 70 MB at 20,000 without rings, 65 MB at 14,000 with 10 rings, 64 MB at 2,000
  with 267 rings (533,000 rows). Row index 33 bytes per row; rings file 7–46 bytes per row (7 when a
  work carries 16 segments). Look-ups: a row 10 µs, an award (R13) 25–30 µs.
- Not scaling: the dry run of every ring batch and prime value copies the engine (12 ms at 2,000,
  ~75 ms at 20,000), `state_root` hashes every asset each block (replay of 20,000 blocks: 298 s),
  `extension_root` re-hashes every ring each block, each work's signature is checked three times,
  restart reads the whole row index twice, and the consensus decision log keeps ring batch works
  for 1,000 blocks (~110 MB per node with 50 rings).
- Fixed here: a persistent engine now keeps only the blocks and ring batches since its latest snapshot
  in memory (they were kept for the life of the process); the divisor map is shared with dry-run
  copies (copied on write).

## B3.8: cheap rings

Branch `b3.8` (from `main` at dd9de90), for review. Spec: `docs/b3-plan.md` ("B3.8 design");
results: `docs/b3.7-measurements.md` section 10.

- **Open rings at most (parameter 66, 50):** `submitRingCommit` refuses a commit (no fee, not
  queued) and `applyRingCommit` does not include it while open rings plus unsettled commits reach
  the limit at the next block (`engine_rings.cpp`, `ringPlaces`). Paused rings count; a commit past
  its reveal window, a forfeited one and a loser free their place. Test `next_ring_open_cap`.
- **Cost budget per ring batch (parameters 67-71):** `Engine::ringBatchCost` counts works attached,
  rows, generators by ceil(b² / 16,384) and reveals by ceil(certificate bytes / 64), with the
  weights in force at the batch's block; `applyRingBatch` refuses a batch over the budget unless it
  holds a single item (one reveal or one segment, so nothing valid is ever unrecordable).
  `buildRingBatch` stops before the budget (a group may take only the first segments of a work),
  starts at ring (h mod rings), and tracks the batch size instead of encoding the batch for each
  candidate. Weights calibrated with `next/bench/cost_bench.cpp` and the ring bench. Test
  `next_ring_mine_budget`. Proposed here: the single-item exception, the rotation, the shapes
  (b² per generator, linear per certificate byte).
- **Dry runs on undo logs:** `checkRingBatch`, `buildPrimeContents`, `checkPrimeValue` run on the
  engine itself (`Engine::dryRun`): the asset ledger and the ring registry journal every key they
  change (`journal.hpp`, `AssetLedger::beginJournal`, `RingRegistry::beginJournal`), the engine its
  primes, asset hashes, keys and nonces; blocks and batches are truncated, queued works set aside,
  the store detached; the light rest is copied as a savepoint. The copy remains as a test switch;
  `next_ring_mine_dryrun` drives an undo-log engine and a copying one with the same random messages
  for 230 blocks and requires identical results, errors and state encodings, and an unchanged
  engine after every dry run.
- **Works checked once:** a positive full check (signature, segments) is remembered by work hash
  with the limits it used (bounded, 4,096, oldest dropped first; dropped once the work is recorded;
  not state); duplicates are refused before any check; a decided batch with works does not check
  their segments again. Certified batches and replays still check every segment.
- **`extension_root` cached per ring:** leaf hashes of ring records and open commits, dropped when
  the record may change; the root is built from them (`merkleRootOfLeafHashes`).
- **Decision log keeps work hashes:** the value hash of a ring batch covers the batch and the hashes
  of its attached works, not the works; the log keeps applied ring batches without their works
  (`consensus::withoutWorks`), so a logged value still hashes to its certificate. A node catching up
  or restoring applies such a value as a certified batch (`Engine::applyCertifiedRingBatch`: the
  hashes must be exactly the works the groups name; rows checked as from the rings file; the
  signatures were checked by the quorum that certified it, D15). It is never a valid proposal.
- Also: a reveal passes only the chain primes up to the Minkowski bound (B3.7 problem 9).

Not done here: the incremental `state_root` (problem 2, separate step), a one-pass restart
(problem 6), dropping the divisor map (problem 10). `next_consensus_chain` and
`next_consensus_fuzz` were not run (they need a validator pause).

## A3.2 N1: wire format

Branch `a3.2-n1` (from `main` at 5277843), for review. Spec: `docs/wire-format.md`; plan:
`docs/a3.2-plan.md`.

- **Frame:** 4-byte big-endian length, version 1, 8-byte network tag, type, body. The 14 header
  bytes are checked first (length against the largest limit on this side, then version,
  network, type, side, and the type's own limit); only then is the body read and decoded. Unknown
  versions and types are refused. The codec never checks a signature.
- **17 types** (`wire::typeTable()`): PROPOSAL, VOTE, DECISION, SYNC_REQUEST (validator links
  only); BLOCKS_REQUEST and BLOCKS_CHUNK (validator links and the block-file port: blocks by
  height with their ring batch and certificates, in chunks); RANGE, PRIME, TRANSFER, GOVERNANCE,
  RING_COMMIT, RING_PAYEE, RING_REVEAL, RING_WORK (public port, and relayed between validators);
  STATUS_REQUEST, STATUS, SUBMISSION_RESULT. Sides are data in the table, for N2/N3 to enforce.
- **Bodies reuse the canonical encodings** (blocks, submissions, ring records, `consensus::encode`
  of values and certificates). New decoders: `consensus::decode` for values and certificates.
  A proposal or decision of a ring batch carries its works after the value (or none, in the
  logged form), each checked against its hash.
- **Limits from parameters:** [15] 256 KB per public message and 64 pending per client (new, rule
  6), [29] + 512 for a reveal, [34] for a RING_WORK, and the new [72] validator message size,
  16 MB (proposed), which `checkParameters` keeps above a single-item ring-batch proposal.
- **Decoders allocate only for what they have read:** list counts above the bytes left are now
  refused before allocating (model.cpp: transfer inputs and outputs, divisors, parameter changes,
  block lists; `Reader::remaining`). Before, a 92-byte transfer could make the decoder allocate
  about 48 MB.

Tests (`ctest -R next_wire`, binary `primechain-next-wire-tests`, linked against the shared
library only):

| Test | Result |
|---|---|
| `next_wire` | 17 types, 27 samples: every one round-trips to the same bytes and its signatures verify after transport; limits from parameters 15, 29, 34, 72; a 240 KB RING_WORK passes, a 320 KB one is refused by its sender; 0.5 s |
| `next_wire_refusals` | 557,113 frames (every truncation, body prefix, trailing byte, bad version, wrong network, wrong side, oversized header, every corrupted byte, all 239 unknown types): every refusal with 0 signature checks; 247,968 corrupted frames still decode (signature and key bytes), each canonical, and every signed one fails its signature; about 2 min CPU |
| `next_wire_alloc` | count bombs (2^20 claimed inputs, outputs, items, signatures, transfers, ranges) refused with at most 4x the frame allocated; samples peak at 3.5x their size; dense worst cases: transfer 28x, RING_WORK 43x, block 47x (see `wire-format.md`) |
| `next_wire_fuzz` | 240 s in CTest (300 s run by hand: 2,355,136 frames, 213,736 accepted, all canonical; 162,445 signature checks, all after decoding; no mutated signed message verified; worst decode peak 241 KB, 30x a frame) |

The other Next suites (`ctest -R next_`, 36 more tests) pass on this branch;
`next_consensus_chain` and `next_consensus_fuzz` were not run (they need a validator pause).

## A3.2 N2: validator links

Branch `a3.2-n2` (from `main` at abb27af), for review. Spec: `docs/validator-program.md`; plan:
`docs/a3.2-plan.md`.

- **One program, `primechain-next-validator`** (rule 3, F11): `init` (keys and the validator record),
  `genesis` (the genesis file), `run`, `status`, `stop`, `version`. One thread, one `poll` loop that
  feeds the consensus `Node` with a monotonic clock in milliseconds: frames (`receive`), deadlines
  (`tick` at `nextDeadline()`), and on `test-` networks an in-process dev miner.
- **Validator links on TCP**, one per pair (the smaller key ID dials), reconnecting with backoff
  (250 ms doubling to 10 s). **Handshake (F12):** HELLO (protocol version, network ID, genesis hash,
  build commit, consensus key, a 32-byte challenge), then AUTH (an ML-DSA signature with the
  consensus key over both challenges, both keys, network and genesis). A key outside the active set,
  another network, another genesis, another protocol version or a proof that does not verify is
  refused and logged. Before the handshake only HELLO then AUTH are read, refused from the header
  otherwise. Only validator-side types are accepted (the wire table's sides). No encryption (rule 2).
- **Bounded send queue per peer:** 10,000 frames and 32 MB; a frame over either closes the link
  (no silent drop), a queue that does not move for 30 s too; the peer catches up on reconnect.
- **Persist before send (rule 4):** after every event the node's state is written and flushed
  (`DurableFile`), then its messages are queued. A before-decide hook in `Node` saves a `Deciding`
  record before a value is applied, and `Node::restore` finishes such a decision, so a SIGKILL inside
  a block seal cannot leave the Store ahead of the state. Files are checksummed; corruption, or a
  missing state file next to a chain, refuses to start (D19).
- **Operator socket (rule 7):** `DIR/control.sock`, mode 0600, `status` and `stop`; never on TCP.
- **Ports (rule 5):** configurable; startup fails if the port is taken; 8339–8341 are refused.
- **From the N1 review:** parameter 8 (transfers per block, 10,000; also each of the governance,
  ring-commit and ring-payee lists) and the new parameter 73 (ranges per block, 1,000; [73] × [3] ≥
  131,072) bound a block in validation and in decoding; `buildPrimeContents` and `buildRingBatch`
  stop at [72] − 64 KB and validity refuses a value above it; for one block after a vote changes a
  limit the wire takes the larger of old and new (`wire::transitionValues`). New wire types HELLO (5)
  and AUTH (6), validator links only.

Tests (`ctest -R next_net`; ports 19340–19377 on 127.0.0.1; each validator process in its own
systemd scope with MemoryMax=150M, no swap):

| Test | Result |
|---|---|
| `next_net_state` | in process: the state file round-trips; a deciding prime the Store already holds is finished, not applied twice, and the node decides the next block; a deciding range is applied on restore; corrupt state, corrupt certificate log, garbage after the last frame and a missing log are refused; an interrupted append is cut away (82 checks, under 1 s) |
| `next_net_three` | three processes decide blocks to height 15 and agree on the tip; two links each; `status` over the socket (mode 0600); build and decisions in every log (about 8 s) |
| `next_net_restart` | each validator in turn is SIGKILLed (by PID), the other two go on (3 more blocks), it is restarted from its files, rejoins, decides again and all three agree on the tip (about 27 s) |
| `next_net_handshake` | refused and logged: a key outside the set, a wrong genesis, a wrong network, protocol version 2, a forged proof, a proof by another key, a VOTE before the handshake, a validator process with another genesis (refused both ways); a correct handshake gets a proof back that verifies; the two good validators keep deciding (about 10 s) |
| `next_net_corrupt` | refused at startup with a clear message: a second process on a data directory, a port in use (the running validator untouched), a corrupt, badly checksummed or truncated state file, a corrupt certificate log, one or both state files missing next to a chain, a corrupt block file; with the files restored all three run again (about 7 s) |
| `next_net_caps` | parameter 8: the proposer takes 3 of 5 transfers, 4 are refused, replay refuses a block over it; parameter 72: 280 of 324 transfers fit (a 972,055-byte proposal frame under 1 MB), the full set is refused; parameter 73: replay refuses 129 ranges, bounds and the combined rule; limits around a vote (the larger for one block) |
| `next_net_ring_size` | the ring-batch builder stops at the room for a value (2 of 6 works when the room is halved, through a testing hook: 1 MB of works is too costly to build here), the full batch is refused, the first item is always taken |

`next_wire_alloc` now also shows the caps: a block of 87,381 minimal transfers is refused from its
count (2 MB peak for a 1 MB frame); at the cap, 10,000 minimal transfers decode to 6.1 MB (51x their
120 KB); the densest ranges, 1,000 × 1,024 minimal divisors, to 45 MB (21x of 2.1 MB). So a
degenerate validator frame now decodes to well under 100 MB (four lists at 6 MB and the ranges at
45 MB), against about 750 MB before.

**Memory and CPU per validator process** (this host, 3 validators, dev miner every 200 ms, 1 s
timeout base): peak RSS 11.3–12.4 MB, CPU about 0.8 s for 15 blocks (~30 decisions) in 8 s, about
1 s for 29 blocks over a 27 s run with restarts. The 150 MB cap is far away at these sizes; the
worst decode of a single legal validator frame (above) would still fit.

Not run here: `next_consensus_chain` and `next_consensus_fuzz` (they need a validator pause). The
other Next suites pass on this branch (see the report).

## A3.2 N3: public port

Branch `a3.2-n3` (from `main` at 0e7f49c), for review. Spec: `docs/validator-program.md` ("The public
port"), `docs/miner-and-wallet.md`; plan: `docs/a3.2-plan.md`.

- **Public port** in the validator (`public_listen`), public-side types only (rule 7): validator-side
  frames are refused from their header. Every refusal is answered with SUBMISSION_RESULT.
- **Per-client limits** (a client is an IPv4 address): [15] message size and 64 pending submissions,
  and the new parameters [74] frames per second (50), [75] bytes per second (1 MB, enforced by not
  reading), [76] connections (256), [77] connections per address (8), [78] violations before back-off
  (6) and [79] back-off (60 s), as v1's `recordClientViolation` but without its loopback exemption.
- **Separation (F13):** own listener, buffers and queue; per loop turn validator links and deadlines
  first, then at most 1 MB read and 32 submissions checked in 20 ms, yielding as soon as a validator
  link has bytes waiting; addresses served round-robin.
- **Mempool (F9):** what the engine drops after each decision is counted; at most [8] transfers (and as
  many governance transactions, ring commits and payees) wait; a voted fee or output limit drops what it
  now refuses.
- **Relay:** each submission accepted on the public port is sent to the peers once; relayed copies are
  not relayed again.
- **Reference miner and wallet** (rule 3: shared library only); ACCOUNT_REQUEST / ACCOUNT (types 51,
  52, proposed) for balances; STATUS carries the chain and accepted frontiers. `Node::submit` returns a
  submission's outcome.

Tests: `ctest -R next_net` (the N3 ones are `next_net_public*`; the table and the flood measurements
are in `docs/validator-program.md`). `next_net_three` and `next_net_restart` now mine with the reference
miner over the public port.

## A3.2 N4: catch-up from block files, follower mode

Branch `a3.2-n4` (from `main` at 712f388), for review. Spec: `docs/validator-program.md` ("Block files
and catch-up"), `docs/wire-format.md` ("Block files"), `docs/miner-and-wallet.md` ("Using a follower");
plan: `docs/a3.2-plan.md`.

- **Block-file port** (`blocks_listen`, 9341): BLOCKS_REQUEST by height, answered with chunks built from
  the Store's bytes; each height carries its block, its ring batch and, when its certificates are kept
  (A3-3), its **seal** (the prime decision's certificate, the signed closing prime and the embedded
  previous certificate), which binds the header to the certificate (`checkSeal`). Validators keep seals in
  `chain/seals.dat`. The public port's limits [74], [76]–[79] apply, counted separately; no new parameter.
- **The N2 open item:** on the block-file side the BLOCKS_CHUNK limit is derived from the parameters so
  the largest valid height always fits one frame (96 MB at the starting values; [72] stays on validator
  links). A block of 1,000 ranges (33.9 MB) is tested.
- **Catch-up client** (`next/validator/blocks.cpp`): one peer at a time, in the event loop; heights staged
  on disk until a sealed one verifies against the local validator set, then each checked in a dry run and
  applied (`Engine::applyFetchedHeight`); bad peers dropped for 10 minutes, failing ones retried with
  back-off; the Store is the progress (restart resumes); conflicting local blocks are rolled back to the
  common height once the peer's chain verifies (F6), the old store kept as `chain.rolledback-<time>`;
  only uncertified local blocks roll back: conflicting certified chains halt with a safety fault and
  evidence files.
- **Validators** catch up by themselves when a block peer is 3 or more blocks ahead, then join consensus
  at their tip (`Node::join`); a marker file (`chain/catchup.dat`) makes a restart resume the catch-up.
- **Follower mode** (`primechain-next-validator follow`): no consensus key; syncs and follows by block
  files, verifies everything, serves a local public port for the miner and wallet and forwards
  submissions to a validator.

Tests: `ctest -R "next_net_(catchup|follow)"` (table and measurements in `docs/validator-program.md`).

## A3.2 N5: local testnet

Branch `a3.2-n5` (from `main` at cf323b3), for review. Spec and how to run: `docs/local-testnet.md`; plan:
`docs/a3.2-plan.md`.

- **Relay** (`primechain-next-relay`, `next/tools/relay.cpp`): sits on every validator link and block-file
  connection between the three validators; per direction it drops, delays (with jitter), duplicates and
  reorders whole frames (it reads only each frame's length and type, never the body), and it partitions
  the validators into groups, either cutting connections or swallowing frames ("blackhole"). Changed at
  runtime over a local control socket.
- **Scenarios** (`next/tools/testnet/scenarios.py`, `ctest -R next_testnet`): crash and restart of each
  validator, a validator far behind catching up by block files, 2|1 partitions (each validator, cut and
  blackhole, a restart while cut off) and 1|1|1, loss with delay, duplicates and reordering, wallet transfers;
  a follower and two reference miners throughout; after every step all five nodes agree on tip and state root.
- **Long run** (`run24.sh`, `longrun.py`, `stop.sh`, `summary.sh`): the testnet for 24 hours at a slow pace,
  in one capped scope, with a random fault every 15–30 minutes, a transfer every ~10 minutes, and a CSV row
  every minute (heights, agreement, stalls, RSS and CPU per process); it stops itself if the host runs low on
  memory or v1's status check fails.

Results (this host, one vCPU shared with the live v1 validator, 2026-11-30):

- `ctest -R next_testnet`: 4 of 4 passed in 160 s (crash 29 s, catchup 25 s, partition 73 s, loss 33 s).
  Per process at the 150 ms test pace: validators 11.5–12.7 MB RSS, follower 10 MB, miners 8.6 MB, relay
  4.5–5 MB; validators used 0.3–2.9 s of CPU per test.
- Trial long runs (15 and 12 minutes, a fault every 1–2 minutes, faster pace): 9 faults (relay and follower
  SIGKILL, loss, clean stops, SIGKILL, 2|1 blackhole partitions), all healed, agreement 10–20 s after each
  heal, no disagreement, no stall, transfers included.
- The 24-hour run (pace 4 s per miner) passed: 24 hours (2026-11-30 16:32 to 2026-12-01 16:32 UTC, val1 paused for the run, v1 checked on val2): 11,586 blocks (483 per hour); 57 faults (13 SIGKILL, 1 stop, 7 outages, 12 two-one and 4 one-one-one partitions, 7 loss, 5 relay, 8 follower), all 57 healed, agreement a median 10 s and at most 26 s after each heal; 0 disagreements, 0 stalls, 0 unexpected exits; 136 of 136 transfers included (every other with a memo); validators 37-43 MB RSS mean (61-67 max), about 1.9% CPU; follower 24 MB mean (39 max), growing about 1 MB an hour (to be explained with T1a); relay 5 MB; miners 8.6 MB; whole scope 201 MB mean, 336 MB max; host available memory at least 1,076 MB; 119 MB on disk; v1 status never failed.

## Deferred

- **Monetary layer:** reserves, loans, banks.
- **A3.2 N6, A3.3:** deployment next to v1 (N1, the wire format, N2, the validator program and its links, N3, the public port with the reference miner and wallet, N4, catch-up from block files and follower mode, and N5, the local testnet, are built).
- **Ring mining in the reference miner** (RING_WORK): not in N3.
- **B3.7 proposals still open** (`docs/b3.7-measurements.md`, section 6): a one-pass restart (6),
  dropping the divisor map (10). Items 1, 3, 4, 5, 7, 9 and 13 are done in B3.8.
- An incremental state Merkle tree. `state_root` currently hashes one cached
  digest per asset.

## License

The code in this directory (`next/`) is released under the MIT license
(`LICENSE`). Contributions to it are accepted under the same license.
