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
