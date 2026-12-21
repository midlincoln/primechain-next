# Wallet light mode: asking validators directly (design, 2026-12-21; agreed, not built)

**Status:** from decision 3 in `wallet-gui.md` (light mode by default, follower optional). The
founder agreed the design on 2026-12-21 with the answers below. Not built yet.

## The goal

A newcomer installs the wallet, makes a key, mines, sees the open puzzles and solves one, with
no follower and no chain on their machine. The wallet talks only to the validators' public port
(9339), which anyone can reach today.

## What exists today

| Need | Today | Where |
|---|---|---|
| Balance and nonce of an address | `ACCOUNT_REQUEST` / `ACCOUNT` (51, 52, paged by 68) | public port: works without a follower |
| Send a transfer, a commit, a reveal | submissions (34, 42, ...) | public port |
| Tip height | `STATUS_REQUEST` / `STATUS` (48, 49) | public port |
| The puzzles (p, g, h, status, open commits) | `PUZZLES_REQUEST` (69) | follower's local query socket only |
| History, a transaction by hash, rewards | types 53-57 | follower's local query socket only (needs the index) |

So balance, sending and mining already work in light mode. What is missing for puzzles is one
query.

## Proposal

1. **`PUZZLES_REQUEST` on the public port.** Validators answer it from their state, which holds
   every puzzle with its open commits (at most 16 puzzles, 64 commits each); no index is needed.
   Same request and answer as on the query socket. This alone makes `puzzle-solve` work in light
   mode: it learns p, g and h, sees its commit arrive in a block (the commit list), and sees the
   result. A validator change and a rollout, no reset: blocks and state are unchanged.
2. **Small pages.** One puzzle per answer page, so an answer stays a few KB even with 64 commits.
   The account answer is paged the same way: a miner's balance is spread over thousands of prime
   labels (one per block it closed), and a page of 1,000 holdings is about 30 KB. Light mode asks
   for small pages (proposed: 100 holdings) and totals them itself.
3. **Ask two validators and compare.** Each answer names its height. The wallet asks at least two
   validators; when both report the same height and the same content it shows it; when they differ
   by a block it asks again; when they disagree at the same height it says so plainly. Until
   proof-carrying answers exist (A4), the screen marks these numbers "from validators, not
   checked here". A local follower, when present, takes precedence.
4. **Built for a bad line** (the founder's line silently stalls some connections, `wallet-gui.md`):
   - every read has a time limit (a few seconds), as `Connection::receive` already does;
   - on a time-out, a fresh connection, and the next validator in the list;
   - submissions are safe to resend: a transfer or a commit carries its nonce, so a resent copy is
     either the same transaction or refused as already used; the wallet checks the nonce in
     `ACCOUNT` before it decides a send failed;
   - a tunnel works with no new code: `ssh -L 9339:VALIDATOR:9339 host` and `--connect
     127.0.0.1:9339`. A built-in SOCKS proxy setting can follow if tunnels prove awkward.
5. **Limits on the validators.** Queries cost the validators work. Answers come from state only
   (no disk scans); a page size cap; the public port's per-connection limits apply. Rejected
   requests cost no signature check (the wire rule).

## Not in light mode (for now)

- **Full history and rewards:** these need the index, which validators do not keep. The light
  wallet shows the balance, its own sent log (the wallet already keeps one), and puzzle results;
  full history needs a follower.
- **The web page:** stays as built (`puzzles.json` from val2's follower).

## Steps

1. Validators: answer `PUZZLES_REQUEST` on the public port, one puzzle per page; tests; rollout one
   validator at a time.
2. Wallet: `puzzles` and `puzzle-solve` accept `--connect` (one or more validators) instead of
   `--query`; compare two answers; retry on time-outs; small account pages.
3. Test from the HP PC on the founder's line: list the puzzles, mine a little, run a test puzzle
   (opened by a vote) end to end, and note every stall and retry.

## Decided (2026-12-21)

1. **One puzzle per answer page.**
2. **Always ask two validators and compare** (the recommendation; the founder left it to us).
3. **An ssh tunnel is enough for a bad line at first.** This is how v1 mining ran on the founder's
   line: an ssh tunnel to the validator, with the miner pointed at a local port on 127.0.0.1. No
   proxy setting in the first version.
