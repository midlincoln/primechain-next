# Validator memory and disk audit (2026-12-11)

What a validator keeps, how each part grows, and when it runs out. Written before the disk
store (step 2 of D21) is designed, so that the design covers everything that grows, not only
what we happened to notice.

Status: the total per block is **measured** (testnet 2, three validators, 30,000 blocks, and a
local 60,000-block run): about 1.0 KB of memory per block after start-up. The split of that
total below is **computed** from the data structures (sizes on 64-bit Linux, GMP integers,
`std::map` nodes of about 48 bytes plus key and value). The computed parts add up to the
measured total; an instrumented run can confirm the split if we need it exact.

Paces used for horizons:

- **Testnet pace**: about 59,000 blocks a day (testnet 2 now: 2,450 an hour).
- **Users**: 10,000 / 100,000 / 1,000,000 accounts, for the public chain.

## 1. Grows with blocks (one entry or more per block, forever)

| Structure | Where | Per block | Notes |
|---|---|---|---|
| set of all primes (`primes_`) | engine | ~70 B | one entry per closing prime |
| prime records (`main_`: height, issue) | ledger | ~100 B | |
| asset digests and tree index (`asset_hashes_`) | engine | ~110 B | D21 |
| Merkle tree levels (`asset_tree_`) | engine | ~64 B | 32 B leaf + 32 B of upper levels |
| balances of the new prime's holders (`history_`) | ledger | ~400–600 B | the finder and range providers credited each block: 2–3 (asset, holder) entries of ~200 B |
| block offsets (`offsets_`, `frames_`) | store | ~16 B | index of the block file |
| certificates kept every 1,000 blocks | consensus | ~10 B | ~10 KB each, amortized |
| **Total** | | **~0.8–1.1 KB** | **measured: 1.0 KB** |

Horizon at testnet pace: about 57 MB a day. The validator service's cap (1,200 MB) is reached
in about **18 days** from 2026-12-11; the servers' 2 GB in about 33 days.

## 2. Grows with users (one entry per account, forever)

| Structure | Where | Per account | 10k / 100k / 1M accounts |
|---|---|---|---|
| public keys (`keys_`) | engine | **~2.1 KB** (ML-DSA-65 key 1,952 B + Ed448 57 B + address) | 21 MB / 210 MB / **2.1 GB** |
| nonces (`nonces_`) | engine | ~100 B | 1 MB / 10 MB / 100 MB |
| balances, per prime an account holds | ledger | ~200 B per (prime, holder); later changes replace it (section 3) | an account holding 50 primes: ~10 KB → 100 MB / 1 GB / **10 GB** |

The keys and the per-holder balances are each, on their own, larger than all of
section 1 once there are many users. **A disk store that covers only the per-block items
would not be enough for a public chain.**

## 3. Grows with ring payouts (corrected 2026-12-11)

The first version of this audit said every balance change is kept forever. **That was wrong.**
The ledger already applies R13's rule (`AssetLedger::move`): a new balance replaces the last
one, unless a ring row paid the holders of that prime in between. So:

- **Without rings** (testnet 2 today), each (prime, holder) pair has exactly one entry: its
  current balance. The "history" is just the balance table, which is core state (section 2).
- **With rings**, an old balance is kept only when a row paid that prime's holders since the
  holder's last change: one entry per (row paying prime l) × (holder of l who moved after
  it). These entries are needed for good: ring awards are computed when asked for (R13: the
  row is the payout record), from what each owner held at the end of the block before the row.

Materializing awards when a row is recorded would remove these entries, but it costs work in
proportion to the number of holders of every prime below, inside consensus, and R13 rejected
writing owners into blocks for the same size reason. Not recommended. The entries stay; they
move to disk with the balances, looked up by (prime, holder, block). `lookup.py` measured such
look-ups from a disk index at 0.5 ms (median).

## 4. Grows with rings, notes and banks

| Structure | Where | Notes |
|---|---|---|
| ring records, commits (`registry_`, `rings_`) | registry, ledger | per ring; few today |
| ring award rows | ledger | already moved to disk (B3.5 row index) |
| ring primes moved (`ring_asset_hashes_`) | engine | per ring prime that moved |
| open notes (`notes_`), banks (`banks_`) | engine | **copied in full on every dry run** ("light members"), so their cost is paid in CPU per block as well as in memory. Fine while small; the code comment already marks them to become journaled before main net. |

## 5. Bounded (does not grow with the chain)

Mempools (parameter 8: 10,000 items per list), relay memory (100,000 hashes, ~8 MB at most),
the checked-work cache (4,096 entries), the consensus window (1,000 decisions), the status
file's one-day series, public connections and their queues. Catch-up decoding can hold one
block-file frame (up to ~96 MB, noted in A3.2 N4): a fixed peak, not growth.

## 6. Peaks, not growth: the snapshot

Every 1,000 blocks the validator encodes the **whole** state into one buffer in memory and
writes it (`encodeState`). Today 3.9 MB at 30,000 blocks (~130 B per block, plus users and
history). Two effects: the write gets longer as the chain grows, and **memory briefly holds the
state twice** (the state plus its encoding). With a disk store the snapshot goes away: each block
commits only what it changed.

## 7. Disk (for completeness)

Per block on disk today (testnet 2 at 30,000 blocks): block file ~0.6 KB, seals ~1.4 KB,
certificates ~0.8 KB: **about 3 KB per block, ~175 MB a day** at testnet pace. Free space:
val1 20 GB, val2 17 GB, val3 40 GB, so val2 fills in about **95 days**. Seals and certificates
are signatures (ML-DSA, 3.3 KB each); whether every height needs them kept forever, or only
checkpoints plus a window (as the consensus memory already does), is a separate question.
Not urgent, but the earlier statement that disk "isn't the issue" holds only for weeks, not months.

## What this means for step 2

The disk store has to cover, to stop growth for good:

1. Everything in section 1 (prime records, primes, digests, tree).
2. The balance table with its kept ring-payout entries (sections 1–3): it is already minimal
   (R13), so it moves to disk as it is; no protocol change.
3. Accounts: keys and nonces (section 2).
4. And it replaces the snapshot (section 6).

Notes, banks and rings (section 4) can follow when they grow; disk retention of seals and
certificates (section 7) is a separate decision. What stays in memory afterwards is bounded:
the caches, the mempools, the consensus window, the top of the tree.

## Agreed scope of step 2: the state store (2026-12-11)

The validator's state moves from memory to a **state store** on disk: a view of the chain at
its latest block, derived from the blocks and rebuilt from them if lost, checked every block
against the state root. It replaces the snapshot. It holds:

1. per-prime data and the asset tree;
2. balances, with the kept ring-payout entries (section 3);
3. accounts: keys and nonces;
4. and memory stops mirroring two on-disk files: the block-file offsets (16 B per block,
   `blocks.idx`) and the checkpoint certificates (~10 KB every 1,000 blocks, `certs.dat`),
   keeping only the recent window.

What stays in memory has a fixed size set by configuration: the store's cache, the mempools,
the consensus window, the relay memory, the work cache, the catch-up buffer, connections, and
governance. Expected total: about 300–400 MB, whatever the chain's length.

## Revisit this audit when (agreed 2026-12-11)

Notes, banks and the ring registry stay in memory for now: they grow with use, not with
blocks. Repeat this audit, with numbers, before each of:

- **opening rings** on a testnet (ring records, commits, ring primes moved, kept payout entries);
- **lending** (notes) and **banks** in real use;
- **cash**;
- and before the **public testnet**.

Carried over from the state store work (2026-12-11), to settle at those revisits:

- the consensus certificates: the 1,000-block window and the checkpoints (about 10 MB per million
  blocks) stay in memory, and `Node::durable()` copies them at every save;
- `LastPaid` (R13 payout marks) is derived from ring rows and is not checked by `verify` yet;
- missed by this audit and fixed: opening read the whole block file into memory (about 600 MB at
  1M blocks); the certificate copy loaded at open was kept for the life of the process.

## Revisit before rings and lending on testnet 3 (2026-12-12)

Measured on val1 (benchmarks at low priority beside the live validator; CPU times are per thread, so
the sharing does not inflate them). Testnet 3 runs the state store (build e28e92b).

**Rings** (`primechain-next-ring-bench --hooks`, the consensus path, persistent engine):

| | 10 rings to 3,000 | 50 rings to 2,000 |
|---|---|---|
| node CPU per block (median) | ~7 ms, flat over height | ~16 ms, flat |
| of which checking ring works | 1.4 ms | 6.4 ms |
| engine memory | 12–16 MB | 12–19 MB |
| rows recorded | 30,000 | 98,000 |
| restart / replay from the files | 1.6 s / 15 s | 1.8 s / 15 s |

In November (B3.7) time per block grew with the chain's history (95 ms at 14,000 with 10 rings); with
dry-run layers and the state store it no longer does. Cost now grows with the number of rings (the
works to check), not with height.

**Notes** (`primechain-next-tests notes_bench`, persistent engine, 50 new notes per block):

- each open note adds **191 bytes to the light state**, which is written in full into the store at
  every block: at 4,000 open notes, 0.8 MB per block (about 22 GB of writes a day at testnet pace);
- memory about 6 KB per note while recent, mostly the signed transactions in the blocks kept in
  memory (trimmed every 1,000 blocks);
- a block issuing 50 notes: 270–410 ms (50 signatures checked); quiet blocks with 4,000 open: 23–70 ms
  (noisy).

**The running validator** (testnet 3 health log): 126 MB of its own memory at 24,600 blocks. Mostly
steps: about 70 MB in the first hour (the consensus window filling with 1,000 decisions) and two more
steps (likely allocator retention). Slow growth since height 12,000: about 0.33 KB per block, i.e.
~330 MB per million blocks. Not in the engine (the 1M-block engine run stayed at 27 MB): to find in
the validator (candidates: seals or certificates kept, catch-up or relay bookkeeping). **Open.**

**Limits for the drill on testnet 3:** up to **20 rings** and up to **500 open notes**. Expected extra
memory per validator: the consensus window keeps ring batch values for 1,000 blocks (about 2 MB per
ring by the B3.7 estimate, so ~45 MB at 20 rings); under the 1,200 MB cap with a wide margin.

**Before a public chain (unchanged, now with numbers):** notes move from the light state into state
store tables (the 191 B per note per block); the ring registry likewise; the decision log should keep
ring batch values by hash or on disk; find the validator's 0.33 KB per block.

## Revisit before banks in real use (2026-12-14)

Measured on testnet 3 at height ~109,000 (all three validators on 8a9474f, restarted at 103,150-103,222),
13 rings open, the lending drill and the part 2 live test behind it. Sizes of the new structures are
computed from the code, like section 4.

**The running validator (val3's status):**

| | |
|---|---|
| memory at joining consensus after the restart | 146 MB |
| after 40 min / 69 min | 225 MB / 250 MB (of which 140 MB its own, 110 MB pages of the state store files, which the system can take back) |
| peak of the previous run (7.5 h, to height 103,000) | 240 MB |
| the 1,200 MB cap | far off |

The rise after a restart is the consensus window filling (1,000 decisions, with the ring batch values of
13 rings), as on 2026-12-12. Memory at joining does not grow with height (199 MB at 65,949 on 2026-12-13
after a catch-up, 146 MB at 103,247 today). The 0.33 KB per block found on 2026-12-12 stays open but is
small: its own memory is 140 MB at 109,000 against 126 MB at 24,600.

**The light state:** 62.5 KB, written in full into the store at every block (`state_bytes`). The lending
work added four parts, all in the light state, all empty unless in use:

| Part | Size in the light state | Bound |
|---|---|---|
| account liens (note IDs) | 33 B each | 8 per address |
| diverted rings (ring, note, owner) | about 90 B each | the rings |
| part 2 liens (ring numbers) | 3-4 B each | the rings |
| open auctions | about 200 B plus 20 B per asset bid | the rings |

They grow with rings, so they are small next to the open notes (191 B each, unchanged).

**Banks.** A bank is about 300 B plus its owners and roles; **each depositor costs about 60 B, twice while
the deposit is fresh** (`deposits` and `fresh`), in the light state, so in every block's write. Redemptions,
Fed loans and FX locks are bounded per bank (16 loans, 256 locks). 1,000 depositors: about 0.1 MB more
per block; 100,000: about 10 MB per block, which the light state cannot carry.

**Disk** (val3): the chain is 237 MB at 109,000 blocks, **about 2.2 KB per block**: blocks 560 B, state
store 900 B, seals 350 B, certificates 200 B, ring rows 140 B. At the pace testnet 3 runs (88 blocks a
minute, 127,000 a day, not the 11,520 the protocol assumes) that is **about 280 MB a day per validator**.
Free space: val1 19 GB, val2 16 GB (also the follower, about 340 MB now, growing faster with its index),
val3 33 GB. **val2 fills in about 6-8 weeks** at this pace. The minimum block interval under discussion
would cut it twelvefold.

**Limits for banks on testnet 3:** up to **10 banks** and **1,000 depositors** in all, with the 500 open
notes and 20 rings from 2026-12-12: about 0.25 MB per block of light state at the limits, under 1 GB of
memory.

**Before a public chain (adds to the list above):** deposits move from the light state into state store
tables, with the notes and the ring registry; a pace for blocks that the disk estimates hold to (the
minimum interval); disk alerts on the validators.

## Revisit before the public testnet (2026-12-17)

Measured on testnet 4 (build 0787749, height ~13,900) and from testnet 3's whole run (299,432 blocks).

**The chain's own growth is fine.** The validator's own memory (`rss_anon`) stayed between 89 and 155 MB
over testnet 3's 300,000 blocks; the steps are snapshots and allocator retention, not growth. Pages of the
state store files (`rss_file`) grew about 0.85 MB per 1,000 blocks (255 MB at the end), which the system can
take back. Disk: testnet 3's chain directory was 539 MB at 299,432 blocks, **1.8 KB per block**. Seals and
certificates look large on a young chain (38 MB and 27 MB at 13,900 blocks) because the node keeps them for
the last 1,000 blocks plus one checkpoint every 100: over the long run about 330 B per block together.

**What outside clients can make a validator hold (bounded by the code):**

| | Bound | Worst case |
|---|---|---|
| public connections | 256, 8 per address | |
| replies waiting per connection | 1 MB (`public_send_bytes`) | 256 MB |
| a frame being read per connection | 256 KB (parameter MessageBytes) | 64 MB |
| submissions waiting for their check | 16 MB (`public_queue_bytes`) | 16 MB |
| **waiting transfers, notes, bank transactions, ring commits, ring payees** | **10,000 items each (parameter 8), no byte limit** | **see below** |

**Finding: the waiting lists can be filled by anyone, for good.** On arrival a transfer (likewise a note, a
bank transaction, a ring commit) is checked for its form, its signature and that its nonce is not used; not
that the sender holds anything. A transaction whose nonce is ahead of the chain's waits for the ones before
it and is never dropped. So one client with a fresh key and no coins can send 10,000 transfers with nonces
far ahead: the list stays full (every honest transfer is answered "busy") and nothing ever clears it. The
largest transfer is 57 KB encoded (1,000 outputs, key, memo; a one-output transfer with its key is 5.5 KB),
several times that decoded in memory: 10,000 of them are about 0.6 GB encoded and likely 1.5 GB or more in
memory, against the 1,200 MB cap. The validators relay accepted submissions to each other, so all three would
fill at once. At the per-client limits (50 frames a second, 8 connections per address) one address fills the
list in under a minute. This does not change any block; it is the validators' own admission policy.

**Proposed fix (local policy, no block rule changes, so no reset):**

1. A sender may have at most 16 transactions waiting, with nonces at most 16 above the chain's.
2. A transfer is admitted only if the sender holds its inputs now; other kinds only if the fee holding can
   pay. Checked again when the chain moves; what can no longer be paid is dropped.
3. Each list also has a byte limit (32 MB), besides the 10,000 items.
4. A transaction still waiting after 1,000 blocks is dropped.

**Built (2026-12-17):** as proposed, in `Engine::admitWaiting` and `Engine::rebuildWaiting`
(constants `kMaxWaitingPerSender`, `kMaxNonceAhead`, `kMaxWaitingBytes`, `kMaxWaitingBlocks` in engine.hpp).
Ring commits must hold the deposit and fee; a ring payee change counts against the current payee. A governance
vote waits only if it is signed by an active validator, and votes have only the byte limit (a validator may vote
many parameters at once). What follows from it: coins received in a block can be spent from the next block on,
not in the same one (a wallet waits for inclusion, as it already does). If a vote set the minimum fee (parameter
MinFee) and the ring deposit to 0, notes, bank transactions and commits from empty addresses could wait again
(at most 16 per address, 32 MB per list).

With the fix the waiting lists hold at most ~5 x 32 MB; with the connections above the worst case is about
500 MB on top of the validator's ~150 MB and the pages it can give back: under the 1,200 MB cap.

**Disk with outside miners.** The pace is limited by the validators' CPU, at most about 85 blocks a minute
(seen on testnet 4 with 1 s miners), about 120,000 blocks a day: **about 220 MB a day per validator**. Free:
val1 18 GB, val2 15 GB (also the follower and its index), val3 32 GB; val2 lasts about 6-8 weeks at that pace.
The journals are 1.3-3.1 GB. Before opening: a disk check in the health log with an alert below 5 GB.

**Still open from earlier revisits:** notes, deposits and the ring registry in the light state (written in full
every block); not a problem at drill sizes.

## Revisit before cash (2026-12-23)

For the STARK cash pool as decided (monetary-layer.md, "Wiring cash into the protocol"). Nothing is built;
these are the bounds the design must keep. Measured: a spend proof is 149 to 153 KB; our verifier takes
about 34 ms on val1 and Plonky3's 24 to 41 ms (one core, the validator running beside it).

**Per spend.** Each spend (refresh or redemption) carries one proof and spends two notes, the value note
and its stamp: two nullifiers. A refresh also adds one leaf.

| | Size | Kept |
|---|---|---|
| proof | ~150 KB | 1,000 blocks, then pruned |
| nullifier, two per spend | 32 B each, ~100 B with the index | for ever (notes never expire) |
| leaf, one per refresh or bought note | 32 B | for ever (wallets fetch all leaves) |
| per kind: frontier, last 100 roots, counts | ~4 KB | for ever, a handful of kinds |

**Worst case: every block full** (2 spends per block, the decided cap).

| Pace | Proofs on disk (1,000 blocks) | Kept for ever, per day |
|---|---|---|
| testnet 5, ~4,300 blocks an hour (~103,000 a day) | ~300 MB | ~48 MB (nullifiers 41 MB, leaves 7 MB) |
| the CPU limit, ~120,000 blocks a day | ~300 MB | ~56 MB |

This corrects the "about 15 MB a day" first written in monetary-layer.md, which counted one nullifier per
spend instead of two and left out the index. Against the chain's own ~220 MB a day at the CPU limit it adds a
quarter; against val2's
15 GB free, the 300 MB of proofs is the part to watch.

**CPU.** Both verifiers on every spend: ~70 ms. At 2 spends per block and the CPU limit of ~85 blocks a
minute, about 12 s of every minute, a fifth of the one core, on top of today's load. A spend is checked once
when it arrives and the result kept by its hash, so that proposing and checking a block does not verify it
again.

**Findings (to build in, not after):**

1. **Spam proofs cost CPU, not money.** A spend has no sender, so today's admission rules (16 per sender, a
   balance check) do not apply. A junk proof is refused, but only after up to 70 ms of work, and the public
   port allows 50 frames a second per client: one client could keep three cores busy. So: cheap checks first
   (the proof's shape while reading, the kind not frozen, the roots among the last 100, the nullifiers
   unseen), then the verifiers, with a fixed budget of verifications per second for all clients together
   (proposed 4, about a quarter of the core) and a client whose proof fails backed off like any other
   violation. A valid spend always costs its sender a stamp, so only failures need this budget.
2. **Waiting spends need their own bound:** at most 64 valid spends waiting (~10 MB), first come first
   served, and one waiting spend per nullifier (a second with the same nullifier is refused at once).
3. **Pruning proofs needs a block format that allows it.** Signature pruning (D15) is written down but not
   built. A block's transactions root must commit to the hash of each proof, not to the proof, and the proof
   travels beside the block and is kept for 1,000 blocks. A validator catching up from a checkpoint older
   than that relies on the checkpoint's certificates for the spends in between, as it does now for the
   blocks themselves.
4. **Nullifiers must stay out of the light state,** which is written in full every block (an open item from
   the earlier revisits): they go in the state store's own table, looked up, never loaded whole. The per-kind
   frontier and roots are small and can stay in the light state.
5. **Leaves for wallets:** served in ranges, 32 B each, so the 1 MB reply buffer per connection holds about
   32,000 leaves; a wallet asks for range after range. No new bound needed.
6. **Frames:** a spend of ~150 KB fits the public message limit (parameter MessageBytes, 256 KB). Two spends
   add ~300 KB to a proposal, far under ValidatorMessageBytes (16 MB).

**Agreed (founder, 2026-12-23):** findings 1 to 3 as proposed: a budget of 4 verifications a second for all
clients together, at most 64 valid spends waiting, and proofs that travel beside the block, committed by hash.

**Before opening cash on a testnet:** the disk check with an alert below 5 GB (from the revisit before the
public testnet), and the four findings above built.
