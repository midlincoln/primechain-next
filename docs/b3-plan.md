# B3 work plan: quadratic rings in the engine (2026-11-25)

Rules: `rings-design.md` (R1–R13), `ring-records.md`, `protocol-parameters.md` (D20).
**Agreed to start 2026-11-26** (founder: "do a, b and c"); the step list is the plan, the
small rules below are still proposals.
Quadratic rings only (certificate type 1). Engine code in `next/`; no networking yet
(A3.2). Each step is built by one worker, reviewed, shown to the founder, then pushed.
No chain is live, so formats may still change freely.

| Step | What | Done when |
|---|---|---|
| **B3.1 Parameter table** (started 2026-11-26) | all engine numbers in one table in the state, with history; one kind of vote (parameter, old → new, height); replaces the fee-only vote | existing tests pass; every parameter can be voted, takes effect after notice, is never retroactive; history survives restart and replay |
| **B3.2 Ring mathematics** | the certificate verifier moved into `next/`, plus the unit check, the size limit and a segment checker (R7, R9) | all 351 certificates and 2,424 entries pass; every corrupted variant is rejected; padded generators are rejected; segment ends match the measured runs |
| **B3.3 Assets and awards** | asset (ring, q, i); ownership history; computed awards (R13) | the Alice and Ovanes cases, refused spending, restart and replay of `spend_test.py`, with the "pay everyone at once" ledger alongside, equal to the last unit |
| **B3.4 Opening rings** | commit, reveal, deposit, gate 1, payee, registry | races (A commits first, B reveals first), expiry, copied reveals, loser's refund, certificates too large |
| **B3.5 Mining rings** | signed work, batches, rings file with disk index, issuance (rule A4, with backlog), `extension_root` | wrong rows, gaps, wrong ends, wrong miner credit and wrong roots are rejected; issuance matches the simulation; replay from the two files is bit-identical |
| **B3.6 Consensus** (pushed 2026-11-28) | ring batch as third kind of decision | a prime closes with a missing, late or invalid batch; crash, partition, Byzantine and fuzz tests with rings; pausing one ring or all |
| **B3.7 Measurement** (pushed 2026-11-29: `b3.7-measurements.md`) | chain to 20,000 with many rings | memory, bytes per row, time per batch, look-up time; main chain no slower than agreed |
| **B3.8 Cheap rings** (agreed 2026-11-29; built 2026-11-29, `b3.7-measurements.md` section 10; the +20 % target was replaced by an absolute one, agreed 2026-11-29) | the four fixes from B3.7 (dry runs on an undo log; decision log keeps only hashes of works; `extension_root` cached per ring; each work checked once); the cap on open rings (parameter 66); a cost budget per ring batch (parameter 67) | **with 50 rings, ring work costs at most ~10 ms of CPU per main block on a validator host** (B3.7 tools, at 2,000 and 20,000; measured ~4.6 ms, budget 8,000 units ≈ 8 ms); time per block no longer grows with the history except `state_root` (separate Merkle step); a batch over its cost budget is refused; all tests pass; re-measured in `b3.7-measurements.md` |

B3.7 in short: memory meets A2 (70 MB at 20,000 without rings; 64 MB at 2,000 with 267 rings);
33 bytes per row in the row index, 7–46 in the rings file; look-ups 10–30 µs. Not met: time per
block is linear in the history (dry-run copy of the engine, `state_root`), `extension_root` is
linear in the ring count, and the consensus decision log keeps ring batch works for 1,000 blocks.
Two fixes made (history kept in memory; divisor map copied by dry runs). No slowdown number had been
agreed: proposed +20 % for the main block, and at most 50 open rings until the listed fixes land.
The full 20,000 with rings did not fit the host's 45-minute limit (10 rings reached 14,076).

Order: B3.1 and B3.2 are independent; then B3.3, B3.4, B3.5, B3.6, B3.7.

## B3.8 design (agreed in outline 2026-11-29)

**Target, not a rule (revised 2026-11-29):** with 50 open rings, ring work costs at most about
10 ms of CPU per main block on a validator host. The first target, at most 20% more than a
main block without rings, was dropped: B3.8 made the main block itself ~8× cheaper (1.8 ms),
so 20% of it (~360 µs) would fit only ~3 rows per block while 50 rings need 50; and main
blocks come minutes apart, so a few ms per block is well under 1% of a validator's time. CPU time differs between servers, so it cannot be checked by consensus; it is the
done-condition of B3.8, measured with `next/bench/`. What consensus enforces are the
limits below, which every validator checks identically.

1. **Priority (built, B3.6):** the closing prime first; a prime always closes without a
   batch; one batch per main block; a late or bad batch costs at most one round timeout.
2. **Open rings, at most (parameter 66, 50):** a `RING_COMMIT` is refused on arrival, with
   no fee, when open rings plus sealed commits reach the limit (R2).
3. **Cost budget per ring batch (parameter 67, a policy tool):** each batch has a cost in
   units, counted from what it contains; a batch over the budget is invalid, and the
   proposer stops adding to a batch before it. Proposed counting (weights are parameters
   too, D20, each with a hard bound):
   - each signature check (one per `RING_WORK`): a fixed number of units;
   - each row checked: units per row, plus units by generator size (bytes squared, since
     the norm check multiplies the coefficients);
   - each reveal: units by certificate size (the verifier's cost grows with it).

   Units are set so that 1 unit is about 1 µs on reference hardware (one validator host),
   from the B3.7 measurements; the starting budget (8,000) lets 50 rings keep up
   (~4,700 per block) with room to catch up, within the ~10 ms target. Bytes (parameter 35) stay as a second limit.
4. **Fixes for the cost per block** (`b3.7-measurements.md` section 6): dry runs on an undo
   log instead of a copy of the engine (problem 1); the decision log keeps the batch and
   the hashes of its works, not the works (problem 3); per-ring leaf hashes cached for
   `extension_root` (problem 4); a work's hash remembered once checked, so it is checked
   once and duplicates are refused cheaply (problem 5).
5. **Miners bundle segments (proposed):** at least 16 segments per work where the ring
   has them, via the cost budget (a signature costs as much as many rows), not a new rule.

`state_root` hashing every asset (problem 2) is the planned incremental Merkle tree, a
separate step.

## To settle inside the steps (proposed, not agreed)

1. **Backlog rule (proposed, built in B3.5):** a prime is older than a ring if its
   block came before the ring's opening block; it pays parameter 19 of v (rule A4).
   It depends on chain data only, so there is no race.
2. **Counting rings:** paused rings count as open (proposed), so a pause does not move
   money to the others.
3. **Integer weights:** not needed under rule A4 (they belonged to rule A3).
4. **Batch frequency:** at most one between two main decisions (R1); after a ring batch
   the proposer turns to main work first (proposed, built in B3.6). Also built as proposals in
   B3.6: still one batch per main block (B3.5); a ring batch leads only in round 0 of an
   instance, so a failed batch costs at most one timeout; in a batch, rows first, then reveals,
   then openings; the proposer puts reveals in first; an emergency pause is a quorum vote that
   names the hash of a fault report, takes effect from the next block and can only pause
   (`next/README.md`, B3.6).
5. **Main-chain balances** also get a history, so one rule serves all assets.

## Not in B3

Degrees above 2 and nested rings, networking, a miner client (A4), cash, banks, the
Merkle `state_root` (separate proposal), ranges for parameters (later model).

## Server

One build or test at a time, -j 1, under the memory cap. Full engine builds may need a
val1 pause; each is asked for separately.
