# The state store (design for review, 2026-12-11)

Step 2 of D21. Scope and numbers: `memory-audit.md`. Status: **proposed**. No code until it is
agreed.

## 1. What it is

A validator's **state store** is its view of the chain at its latest block: per-prime data and
the asset tree, balances (with the ring-payout entries R13 keeps), accounts (keys and nonces),
fee pools and payout marks. It is derived from the blocks, rebuilt from them if lost, and checked
every block against the state root in the agreed header. It lives in an LMDB database in the
validator's data directory and replaces the snapshot file.

**Not changed:** the protocol, the block format, the state root, the wire format, the wallet
and miner. Testnet 2 upgrades in place; no reset.

## 2. Rules

1. **The store never defines anything.** Leaf encodings, tree order and the state root are
   defined by the protocol (D21) and computed by the engine from values; the store keeps bytes.
   Two validators with different storage (or none) compute the same root.
2. **One commit per block.** The store is always exactly the state after some block N, never a
   mix. LMDB's write transaction is atomic: after a crash it is at the last committed block.
3. **The block file is ahead or equal, never behind.** A block is appended (and synced) to the
   block file before the store commits it. On start, the blocks after the store's height are
   replayed from the block file.
4. **Nothing touches the store before a block is sealed.** All changes of the open block, and
   of every dry run, go to an in-memory overlay; sealing commits the overlay; a dry run throws
   it away.
5. **A reference backend in memory.** The same interface has an in-memory backend (plain maps).
   Tests run both side by side and compare the state root after every block.

## 3. Layout (LMDB named databases)

| Database | Key | Value |
|---|---|---|
| `meta` | fixed names | format version, genesis digest, policy digest, height, tip hash, state root at that height |
| `prime_by_index` | leaf index (8 bytes, big-endian) | prime, height, nominal issue, asset digest |
| `index_by_prime` | prime (length-prefixed, big-endian) | leaf index |
| `tree` | level (1 byte) + index (8 bytes) | node hash (levels above the leaves) |
| `balances` | asset id + address | the (block, net) entries of R13 (usually one) |
| `pools` | asset id | fee pool amount |
| `last_paid` | asset id | latest row block that paid holders |
| `accounts` | address | public key, nonce |
| `ring_assets` | asset id | ring asset digest |

`balances` is ordered by asset, then address, so "every holder of prime p" (needed by fee
payouts, awards and wallet queries) is one range scan. Keys are at most ~120 bytes (LMDB limit:
511).

Moves out of memory as well (memory-audit, "Agreed scope"): the block-file offsets are read
from `blocks.idx` on demand, and only the recent window of checkpoint certificates is kept in
memory; older ones are read from `certs.dat`.

The ring award rows stay in their own on-disk index (B3.5). It already counts only rows up to
the height the state names and rewrites later ones on replay, so it follows the store's height
under the same crash rules.

**Stays in memory for now** (audit section 4; revisit before rings, lending, banks, cash): the
ring registry, notes, banks, governance tallies and parameters. They are small, and they are
still written in full into the store's `meta` record at each commit, as today's snapshot does,
so a restart needs nothing else.

## 4. Reads, writes and dry runs

- **Reads** go to the overlay first, then to LMDB through one read transaction per block. LMDB
  reads are memory-mapped: a cached record costs about a microsecond, an uncached one a disk
  read (about 0.1 ms on the servers' SSDs).
- **Writes** go to the overlay: key → new value, or deleted.
- **Sealing a block:** the tree's changed paths are computed from the overlay (as today, about
  log₂(n) hashes per changed leaf), the state root is checked, then one LMDB write transaction
  applies the overlay and `meta` and commits (synced).
- **Dry runs** (a proposed block checked before voting) get their own overlay on top of the
  open block's, discarded afterwards. This replaces today's undo journals (`MapUndo`,
  `Heavy`) for everything in the store: simpler, and a dry run can no longer leave a trace.
- **The cache** is the operating system's file cache (LMDB has none of its own). Memory the
  program needs and file cache are logged separately (`RssAnon` and `RssFile`), so the health
  log is read correctly. File cache is given back under memory pressure; it never causes an
  out-of-memory kill.

## 5. Crash points

Each one is a test (section 7): the validator is killed there, restarted, and must end at the
same state root as a clean replay.

| # | The crash happens | Found on restart | What it does |
|---|---|---|---|
| C1 | while the open block is being built or a dry run runs | store and block file at N | nothing to repair; consensus continues from N |
| C2 | after the block file append of N+1, before the store commit | block file N+1, store N | replays block N+1 from the block file |
| C3 | during the LMDB commit | LMDB at N or N+1 (atomic) | as C2, or nothing to do |
| C4 | after the commit | both at N+1 | nothing to repair |
| C5 | during the first build of the store (upgrade, or a deleted store) | store at some K, or empty | continues the replay from K |
| C6 | the store is ahead of the block file (a lost or truncated block file) | store N, block file M < N | **refuses to start** and says so; the operator restores the block file or deletes the store (rebuilt from the blocks) |
| C7 | the store belongs to another chain or format | `meta` mismatch | refuses to start, as today for a wrong snapshot |
| C8 | the disk is full, or the map size is reached | a failed write | the map size is raised if the disk has room; otherwise fail-stop (the validator halts rather than going on without durability, as D19 does today) |

**What LMDB does not catch:** it has no checksums, so a disk that silently corrupts a page
would not be noticed until that record is used. Two guards:

- every block re-derives the root from the changed leaves and compares it with the agreed
  header (a damaged record on a changed path is found at once);
- a `verify` command recomputes the whole root from the store and compares it with `meta`;
  run at start after an unclean shutdown, and on demand.

## 6. Start, upgrade and operations

- **Start:** open the store; check `meta` (format, genesis, policy); replay the blocks after
  its height from the block file. An empty store is built by replaying from genesis.
- **Upgrade of testnet 2:** validators are upgraded one at a time, never two down at once. The
  first start builds the store from the blocks (measured replay speed: ~10 ms per block, so
  about 10 minutes at 60,000 blocks). The old snapshot is no longer read.
- **Map size:** a configuration setting (default 64 GB of address space; the file only grows as
  used), raised without rebuilding.
- **LMDB itself:** a pinned copy in `third_party/lmdb/` with its license (OpenLDAP Public
  License 2.8, permissive); every validator builds the same version.

## 7. Tests (before it runs on the testnet)

1. **Reference comparison:** generated chains (transfers, payouts, governance, rings in the
   existing ring tests) run on the in-memory backend and on LMDB side by side; the state root
   must match after every block. All existing tests run on the LMDB backend.
2. **Crash tests:** a test hook kills the process at each crash point C1–C5, hundreds of times
   at random blocks; each restart must reach the same root as a clean replay. C6–C8 are
   staged on purpose and must refuse or halt as described.
3. **Long run:** a validator built to 1,000,000+ blocks locally with its memory capped at
   300 MB; the program's own memory (`RssAnon`) must stay flat.
4. **Outside review:** a fresh reviewer, given the design and the code but not my reasoning,
   looks for crash and consistency holes.

## 8. Cost and risk

- The ledger and the engine's heavy members are rewritten against the store interface; the undo
  journals for them go away. This is the riskiest part: the ledger holds the award logic (R13).
  The reference backend and test 1 are what make it safe.
- Wallet queries read the same store; they become slightly slower for old primes (a disk read).
- Effort: several days of work, then the tests above. The testnet keeps running on the current
  build meanwhile; the 1,200 MB cap is about 18 days away (2026-12-29), and the miners can be
  slowed if the work takes longer.
