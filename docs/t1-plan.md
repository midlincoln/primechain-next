# T1 work plan: wallet and explorer basics (agreed 2026-11-30)

**Status: agreed by the founder, 2026-11-30.** T1-0 (the memo) is pushed. **T1a is built and tested
(2026-12-01)**; T1b is next.

T1 is the first step of the T-track, the everyday tools around the chain:
- **T1:** wallet and explorer basics;
- **T2:** the governance and validator command line;
- **T3:** operations tools;
- **T4:** the ring client;
- **T5:** answers with proofs (A4).

T1 gives the founder and testnet users what v1's `primechain-client`, `primechain-wallet` and the
explorer views gave them: history, lookups, rewards, the factor and Pratt views, and the status
file for the launch page. Apart from the memo (T1-0), it changes no consensus rule and no state root.

## The idea: a follower that keeps an index

Today the wallet asks a validator for a balance. The answer is not proven (that is A4), and a
validator keeps no history or index.

**Proposal:** queries are served by a **follower** (`validator follow`, N4). It already holds a
verified copy of the chain. With `index = true` in its config, it also keeps an **index**, and
the tools ask it over a **local query socket**.

Why the follower, and not the validators:
- **Validators stay lean.** Indexes and queries are public work and grow with use. Rule 7 and F13
  keep validators for consensus. A validator never builds an index, even if asked.
- **The answer is trusted because the machine is yours.** The follower checked every block and
  certificate itself, so a local query needs no proof. Answers from someone else's follower still
  need A4.
- **Anyone can run one.** A miner, an exchange or the explorer website each runs their own; v1's
  "local copy for mining" becomes the standard setup.

**The index is derived, never state.** It is rebuilt from the block file by
`validator reindex --config FILE`, and a rebuild must equal the incremental index byte for byte.
A damaged index is rebuilt rather than refused: it holds nothing the blocks do not.

## What the index holds

Files under `<data_dir>/index/`. Each is append-only, with a checksum per frame, the same rules
as the Store (an incomplete last frame is cut off).

| File | One entry per | Holds |
|---|---|---|
| `blocks.ix` | height | block hash, time, closing prime, provider, counts of ranges, transfers, votes and ring items, the range span `[start, end]` |
| `txs.ix` | included transfer, governance item or ring item | item hash → (height, position) |
| `events.ix` | balance change of an address | height, address, asset, signed amount, kind, reference (item hash, or the range or prime) |
| `ranges.ix` | accepted range | `[start, end]`, height, provider, so `factor` can find the divisor of any integer below the frontier |

**Event kinds:**
- `sent` and `received`: one per output;
- `fee`: paid by the sender;
- `range-reward` and `prime-reward` (D8);
- `distribution`: a payout from the fee pool (D17);
- `ring-deposit` and `ring-refund` (B3.4);
- `ring-award`.

**Where the events come from:**
- The engine reports the credits and debits of the block it just applied, as it already does for
  ring outcomes with `lastRingOutcomes`. This is a list kept outside state. It does not touch the
  state root.
- The ledger already keeps the net change per block for each (asset, address) (B3.3). For every
  block, the index checks that its events sum to exactly that net change. A mismatch is a bug and
  stops indexing loudly.

**Memory.** The follower keeps in memory, for each address, the offsets of its events: about 16
bytes per event. Everything else is read from disk.
- At testnet scale (about 500 blocks an hour, a few events per block) that is a few MB a year.
- A sorted on-disk address index is left for when it is needed. The trigger is 50 MB of offsets,
  which the follower's `status` reports.

## The query socket

- `<data_dir>/query.sock` (mode 0660), next to `control.sock`.
- It uses the N1 frame format with new types 53–64.
- These types are refused on the public port and on validator links, as rule 7 requires for
  local-only messages.
- **Limits (starting values):**
  - 16 clients;
  - a page is 100 entries by default, at most 1,000;
  - answers up to 4 MB;
  - an export streams in pages.
- Queries run between block applications and never delay catching up.

| Query | Answer |
|---|---|
| `HistoryRequest` (address, asset or all, from height, page) | events, newest first, with a running balance |
| `ItemRequest` (hash) | the transfer, vote or ring item, its height and position, and its events |
| `BlockRequest` (height or hash) | the block summary, or the full block with `--full` |
| `LatestRequest` (count) | the last N block summaries |
| `RewardsRequest` (address, from, to) | rewards by kind and per day, totals |
| `PoolRequest` | the fee pool per asset, the last distribution, the next distribution height |
| `FactorRequest` (n) | the recorded divisor chain of `n`, so its full factorization from chain records; refused above the frontier |
| `PrattRequest` (p) | the full Pratt certificate of `p` built from chain records (the witness, then the factorization of p − 1, recursively), checked before it is sent |
| `ValidatorsRequest` | the active set, each validator's payout address, the epoch, pending governance proposals and their votes |
| `StatusRequest` | the existing status, plus index height and size |

## The tools

**`primechain-next-wallet`** (new commands; `balance` and `transfer` stay as they are):
- `history --address A [--asset P] [--page N]`: received, sent, fees, rewards, with a running
  balance.
- `tx HASH`: where a transfer is (pending in this wallet, included at height h, or unknown).
- `pending`: the wallet's own sent transfers not yet included. The wallet keeps a small local
  file, `sent.log`, next to its key: hash, nonce, time, to, amount. Nothing else is stored.
- `rewards --address A [--from DATE] [--to DATE]`: rewards by kind and per day.
- `send-many --file CSV`: several outputs in one transfer (the engine already allows it, up to
  the policy cap). This is v1's `bulk-send`.
- `transfer --memo TEXT` (T1-0); `history` and `tx` show the memo.

**`primechain-next-explorer`** (new, read-only):
- `block H|HASH [--full]`;
- `latest [N]`;
- `prime P`: block, provider, witness;
- `factor N`;
- `pratt P`;
- `validators`;
- `pool`;
- `export --from H --to H` (JSON lines, one block per line, like v1's `export-records-jsonl`);
- `status-json`.

All commands take `--query PATH` (the follower's `query.sock`) and print text, or JSON with
`--json`. The wallet's `history`, `tx` and `rewards` use the query socket. `balance` and
`transfer` still use any validator's public port, as now.

## The status file for the launch page

A follower with `status_json = PATH` writes the file atomically (write, then rename) after every
block, at most once every 5 seconds. It holds:
- network ID;
- height, tip hash and time;
- frontier;
- the last closing prime and its provider;
- blocks in the last hour and day;
- the active validators and how many are in step;
- the fee pool;
- total main-chain units issued;
- the follower's version.

It replaces v1's `launch-status-json` for the Next testnet. It is static JSON, which a web page
can poll.

## Tests (each a CTest; none needs a val1 pause unless noted)

1. **Rebuild equals incremental:** index a 2,000-block chain as it grows, rebuild it, compare
   byte for byte.
2. **Sums match the ledger:** at every height, each address's events sum to its ledger balance,
   for every asset. Run it over the chain test and the fuzz chain. This one needs a val1 pause,
   like those tests.
3. **Crash while indexing:** kill the follower between appends, restart, check the index.
4. **Factor and Pratt:** for every integer up to the test frontier, the factorization from chain
   records equals an independent one. Every Pratt certificate the explorer sends is checked by a
   separate verifier.
5. **Local only:** query types sent to the public port or a validator link are refused and count
   as a violation (N3 rules).
6. **Wallet:** `pending` → included → `tx` shows the height; `send-many` with 50 outputs; history
   pages are stable while blocks arrive.
7. **Status file:** written atomically, parses, values match `status`.
8. **24-hour testnet:** the N5 long-run follower gets `index = true`. Index memory and size are
   measured, and the index is rebuilt at the end and compared.

## T1-0 The memo (a consensus change, made before launch)

A memo is a short note carried by a transfer, such as an invoice or customer number. A bank or
exchange can use one deposit address for everyone and tell deposits apart by memo (M1).

- **Field:** `Transfer.memo`, optional bytes, at most **64** (a new parameter, 80, starting value
  64; 0 turns memos off). It sits after `fee` in the canonical encoding.
- **Signed:** the memo is covered by the sender's signature, so nobody can change it in transit.
  Empty and absent are the same thing: one encoding (a zero length).
- **Public and permanent:** wallets warn that anyone can read it. Private notes stay in the
  wallet as local labels.
- **No meaning to the engine:** it is not checked beyond its length, so it is UTF-8 by convention
  only, and `history` prints non-printable bytes as hex.
- **Fees:** unchanged (the minimum fee is per transfer). If memos are abused, a fee per memo byte
  is a later parameter change.
- **Tests:** round trip and size limit in the N1 codec tests; a changed memo fails the signature;
  a memo above the parameter is refused at submission and at inclusion; the chain and fuzz tests
  include memos (val1 pause).

## Steps

| Step | What | Done when |
|---|---|---|
| **T1-0 Memo** (built for review, branch `t1-0-memo`) | the field, parameter 80, signature, codec, wallet `--memo`; `main-chain-design.md` D16 and `wire-format.md` updated | the memo tests pass, and the chain and fuzz tests pass in a val1 pause |
| **T1a Index and query socket** (written, not yet built: branch `t1a-index`) | the engine reports block credits and debits; the four index files; `reindex`; the query socket and the queries above | tests 1–5 pass; a follower indexes the N5 chain at catch-up speed with at most a 20% slowdown |
| **T1b Tools and status file** | wallet `history`, `tx`, `pending`, `rewards`, `send-many`; `primechain-next-explorer`; the status file; docs (`miner-and-wallet.md`, a new `explorer.md`) | tests 6–8 pass; the founder can follow their own test wallet end to end |

Each step is built by one worker, reviewed, shown to the founder, run past the val1-pause tests,
then pushed. **Estimate: three sessions, T1-0 included.**

## T1a measured (this host, 2026-12-01)

- **Tests:** the five T1a tests pass (`next_index_codec`, `next_index_rebuild` with 2,000 blocks,
  `next_index_crash`, `next_index_factor`, `next_net_index`), and all 76 Next tests pass. The chain and fuzz
  tests passed in a val1 pause (18:17–18:21 UTC).
- **Catch-up with the index (the 20% target):** a fresh follower caught up the 11,588 blocks of the N5
  24-hour run in 250 and 256 s without the index, and in 258 and 243 s with it. Indexing took 1.1 s of
  that (about 0.5%). Follower memory was 42 MB either way.
- **Size:** 23,714 events; 4.1 MB on disk; 0.3 MB in memory.
- **Queries:** the socket answers at most 8 requests per loop turn, and starts none after 20 ms of the
  turn. Clients take turns going first. `status` reports the answer times and the turns cut short.
- **Times are local:** block times are this follower's own clock (`local_time`), approximate and
  different on every follower. Blocks carry no time.
- **Repair:** a damaged index is cut back to its last complete height and continues from there. Heights
  after the store's snapshot are indexed from the replay the follower does anyway at startup. Only a gap
  below that snapshot needs a replay from genesis, because the engine keeps no older state.
- **Open:** HISTORY and REWARDS read all of an address's events (fine at testnet scale; a sorted
  index comes when the 50 MB trigger is reached). The follower's slow memory growth in the 24-hour run
  (index off) is looked at separately.

## Not in T1

- **Proofs for remote answers:** A4 (T5).
- **A website explorer:** the status file and `export` are what a site needs. The site itself is
  later.
- **Governance and validator commands:** T2.
- **Ring client:** T4. The explorer shows ring awards in history but cannot open or mine rings.
- **Address labels, QR codes, fiat prices:** wallet features for later.
