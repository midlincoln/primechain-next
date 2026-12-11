# The state store (design for review, 2026-12-11)

Step 2 of D21. Scope and numbers: `memory-audit.md`. Status: **proposed**. No code until it is
agreed.

## 1. What it is

A validator's **state store** is its view of the chain at its latest block: per-prime data and
the asset tree, balances (with the ring-payout entries R13 keeps), accounts (keys and nonces),
fee pools and payout marks. It is derived from the blocks, rebuilt from them if lost, and checked
every block against the state root in the agreed header. It lives in an LMDB database in the
validator's data directory and replaces the snapshot file.

**Protocol change (revised 2026-12-11):** the state root still hashed every account (key and
nonce) and every moved ring prime in full each block, and each prime's leaf was a hash over
**all** of that prime's holders, so one popular prime made every move of it cost as much as its
number of holders. Every part of the root now costs only what changed. Three append-only
Merkle trees (the RFC 6962 shape of D21; leaf = H(0x00 || fields)):

- **balances tree:** one leaf per (asset, holder) pair, appended when the pair first gets a
  balance; fields: asset id, address, its R13 entries (block, net). A pair whose balance goes
  back to zero keeps its leaf with no entries (removing leaves would renumber the rest).
  Covers main and ring primes alike.
- **pools tree:** one leaf per asset that has ever had a fee pool; fields: asset id, amount
  (zero after a payout).
- **accounts tree:** one leaf per registered account; fields: address, sha3(public key), nonce.

Leaf order is the order of first appearance in the blocks, the same on every validator.
Updating a leaf, or appending one, costs about log₂(n) hashes. The per-prime asset tree of D21
and the separate ring-asset list are no longer needed: which primes exist is already fixed by
the block headers. The **state root** = sha3 of: the tag, height, both frontiers, the
validator-set digest (cached), (count, root) of each of the three trees, the governance digest,
and the finance root. (A sorted tree would allow proofs that an address holds nothing; not
needed now.) Testnets are disposable, so this ships as a new testnet from a new genesis.

Growth to watch: a leaf is never removed, so the balances tree grows with every (asset,
holder) pair ever paid, about 100 bytes on disk each. One transfer can create up to 1,000 new
pairs (parameter 6) for one fee; fee by size (parameter 9) is the answer, part of the open fee
and dust question.

**Still hashed in full when they change:** notes and banks (the finance root). They grow with
lending, not blocks; they are part of the "before lending" revisit of `memory-audit.md`.

**Not changed:** the block format, the wire format, the wallet and miner.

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
| `primes` | prime (length-prefixed, big-endian: numeric order) | height, nominal issue |
| `tree` | tree (1 byte) + level (1 byte) + index (8 bytes) | node hash (leaves and upper levels of the three trees) |
| `balances` | asset id + address | leaf index, the (block, net) entries of R13 (usually one) |
| `pools` | asset id | leaf index, fee pool amount |
| `last_paid` | asset id | latest row block that paid holders |
| `accounts` | address | leaf index, public key, nonce |
| `pools_open` | asset id | (empty): pools with a nonzero amount, so an epoch payout does not scan every pool ever |
| `holdings` | address + asset id | (empty): what an address holds, so wallet balances and the bank rules do not scan every asset |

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
- **Testnet 3:** with the new state root this ships as a new testnet from a new genesis
  (testnet 2's data is deleted). A store lost later is rebuilt by replaying the block file
  (measured: ~10 ms per block).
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

## 9. As built (2026-12-11)

What the code does, where it differs from the sections above, and what is still open.

- **Commit:** `Engine::commitState` after every sealed block, after the block file append (rule 3).
  The light state (governance, rings, notes, banks, the ledger's light part) is the Meta record
  `light` in the same transaction. `snapshot.dat` is gone; `snapshot_interval` now only says how
  often a persistent engine trims the blocks it keeps in memory.
- **Open:** state at the tip → no replay (the tip block and its ring batch are loaded into
  memory). C2 → the blocks after the state are replayed. C5 (no `light` record) → the genesis
  state is seeded and every block is replayed, committing as it goes, so an interrupted rebuild
  continues. C6 → refused, naming the state directory to delete. C7 → the light state's policy and
  genesis checks refuse.
- **Dry runs** push a layer on the ledger's view; no commit happens at a depth above 1 or with
  `persistent_state_` off (also set off inside dry runs, so they never trim blocks). A copy of an
  engine (tests, and the test-only copy mode of dry runs) copies an LMDB view into memory: LMDB is
  never opened twice in one process.
- **Test 1 (reference comparison)** is done by replay: a block re-derived in memory must encode to
  the same bytes as the stored block, state root included, so an in-memory replay of a block file
  written with LMDB compares the two backends at every block (`next_ring_mine_persistence`,
  `next_persistence_crash`).
- **Test 2 (crash):** `next_state_crash` (200 kills during LMDB commits) and
  `next_persistence_crash` (60 kills of a mining engine at random moments; each reopen equals the
  in-memory replay of its block file; in one run 18 of 60 reopened with a tail to replay, C2).
  C5 and C6 are staged in `next_persistence`.
- **`verify`:** `primechain-next-validator verify --config FILE` (node stopped): every tree
  recomputed from its records, holdings and open pools against balances and pools, the state root
  against the tip block, and every frame of the block file. The validator runs the same check
  without the block file at every start (`state store verified ... in N ms` in its log); at large
  state sizes this should run only after an unclean stop.
- **Memory status:** `rss_anon_kb` and `rss_file_kb` in `status`.
- **Block file (stage 6), found while doing it:** opening read the whole `blocks.dat` into memory
  to check it, a start-up peak of the block file's size (about 600 MB at 1M blocks); the audit
  missed it. Opening now trusts `blocks.idx` when its entries increase and its last frame checks,
  scans only the frames after it (streaming), and keeps no offsets in memory (they are read from
  `blocks.idx`). Older frames are checked by their checksum when read, and all of them by `verify`.
- **Certificates (stage 6):** the copy of every certificate loaded at open was kept for the life
  of the process (and later loads returned that stale copy); `load()` now reads `certs.dat`. Still
  in memory: the 1,000-block window and the checkpoints (one per 1,000 blocks, about 10 MB per
  million blocks), and `Node::durable()` copies them at every save. Bounded, but it grows with the
  chain: on the revisit list (memory-audit.md).

### Outside review (2026-12-11) and what changed

A fresh reviewer read the design and the code (not my reasoning). It found no crash window that
leaves the files inconsistent undetected; it found gaps in `verify` and in fail-stop handling:

| # | Finding | Done |
|---|---|---|
| 1 | `verify` compared leaves and the root, never the nodes between: a damaged inner node passed and later forked the validator | `TreeCheck` checks every node of every level against its children, streaming (one bit per leaf; my first version built a map of all leaves, too big at millions) |
| 2 | `Primes` and `LastPaid` were neither in the root nor checked | `Primes` is now a fourth append-only tree in the state root (one leaf per main prime: prime, height, issued; the record never changes). `LastPaid` is derived from the ring rows (digest in the light state); its check is on the rings revisit list |
| 3 | a damaged record at start threw past the daemon's handler (abort, no advice) | `Engine::open` and the start check are caught; the message names the state directory to delete |
| 4 | a commit skipped because a dry-run layer was left open would be silent | fail-stop: a persistent engine throws |
| 5 | a damaged length field in the block file looked like a torn append and was truncated away with every valid frame after it | a length of 0 or over 64 MB is damage and is refused; only a frame that runs past the end of the file is cut |
| 6 | `verify` opens the engine (repairs a torn tail, replays a C2 tail) before checking | accepted: those are the same repairs a start does; documented |
| 7 | older block frames are checked only when read or by `verify` | accepted trade-off (section above) |
| 8 | `certs.dat` is read whole at each `load()` (small, transient); MDB_TXN_FULL not handled (fail-stop) | noted |

The state root now covers four trees: primes, balances, pools, accounts.
