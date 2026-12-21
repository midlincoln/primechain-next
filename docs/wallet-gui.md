# Wallet with a browser interface (proposal 2026-12-20; decisions 2026-12-21; not built yet)

**Status:** the founder agreed the four decisions below on 2026-12-21. The screens and steps
are still a sketch. Step 0 (the live puzzles page) is built.

## Decisions (2026-12-21)

1. **Browser interface served by the wallet** on 127.0.0.1, not a desktop application.
2. **64-bit only** for now; a portable 128-bit type waits until there is a reason.
3. **Light mode by default:** the wallet asks validators directly, at least two, and compares;
   a local follower is optional for careful users. Changed from the first proposal after
   outside feedback (2026-12-21): a solver needed about 15 minutes to sync a follower before
   seeing any puzzle, and anyone without one could not find p, g and h at all.
4. **The website stays read only:** no server-held keys and no faucet for now. Submitting
   (signing) happens only in the wallet on the user's own machine; the site may link to it.

## Why now

Until now the wallet is a command line used by the team. A wallet for other people to hold
their own keys, mine and solve puzzles makes us responsible for their coins: a lost key, a wrong
balance or a send to the wrong address costs them, not us. The design starts from that.

## Shape

- **One program:** the existing `primechain-next-wallet` gets a `serve` mode. It listens on
  127.0.0.1 only and serves plain HTML forms; the user opens it in their usual browser. No
  desktop toolkit, no scripts in the pages.
- **Same code as the command line:** every form calls the code the commands already use (send,
  puzzles, puzzle-solve, balance, history), so there is one place for bugs.
- **Light mode by default (decision 3):** the wallet asks at least two validators on their
  public port and shows any disagreement. This needs read-only queries on the public port
  (puzzles, balance and nonce, a transaction's status), which today exist only on a follower's
  local query socket: a validator change, designed before it is built. Until proof-carrying
  answers exist (A4), light-mode numbers are marked "from validators, not checked here".
- **A local follower as an option:** the wallet connects to a follower on the same machine
  (`validator follow` with `index = true`), which checks every block and certificate itself.
  On testnet 5 a follower uses about 105 MB of memory and 176 MB of disk (2026-12-20, height
  81,500) and needs about 15 minutes to sync from scratch (2026-12-21).
- **The website links to the wallet, never signs:** `puzzles.html` shows the live state
  (step 0) and may offer a "solve in your wallet" link to the local wallet's puzzle screen.

## Screens

| Screen | What it does |
|---|---|
| Wallet | create a key; unlock with a passphrase; back up (download the locked key file, print a recovery copy); restore |
| Receive | the address, with a copy button that is plain text |
| Send | amount, recipient, fee; a confirm page that shows exactly what will be signed |
| History | received, sent, fees, puzzle deposits and prizes |
| Mine | start and stop the miner, its speed, ranges and primes found, earnings |
| Puzzles | the list from the chain, links to the theory on primechainlabs.com, solve: checks x locally, then commit, wait a block, reveal, result; survives a restart (the state file exists) |
| Settings | network, validators to talk to, follower status |

## Responsibility

1. **Keys:** created and kept on the user's machine, encrypted with a passphrase (the `lock`
   command exists). Before the first receive, the wallet asks for a backup and checks it can be
   read back. Keys never leave the machine.
2. **Verified numbers:** from the local follower (above). Without one, the wallet asks more than
   one validator and shows any disagreement.
3. **Safe sending:** addresses are checked (form, network); the confirm page shows amount, fee
   and recipient in full; large sends ask twice.
4. **A local service done safely:** listens on 127.0.0.1 only; a random access token in the
   link it prints at start; every form carries a token so other web pages cannot submit to it;
   it stops when the user closes it.
5. **Releases:** binaries built for plain 64-bit Linux (no newer CPU features, so 2008-era PCs
   run them), signed, with their hashes published; reproducible builds later.
6. **Clear labels:** "testnet coins have no value" on every page until the main network.
7. **v1 keys:** v1 and Next use the same ML-DSA-65 keys (`next-plan.md`, L1), so the wallet can
   import a v1 key file and, once the genesis table exists, show the "v1" asset.

## Platforms

- **64-bit Linux first.** The code uses `__int128`, which GCC does not offer on 32-bit Linux, so
  32-bit machines cannot build or run it today. A portable 128-bit type would fix that (15
  source files). Open: do it before a public release, or require 64-bit.
- Windows and macOS later; the browser interface helps, since only the program needs porting.

## Steps (proposed)

0. **Built 2026-12-21: the live puzzles page.** `primechain-next-wallet puzzles --json`; on val2
   `next/tools/testnet/publish-puzzles.py` runs every minute (systemd timer
   `pcnext-publish-puzzles`), asks val2's follower, and uploads `puzzles.json` to the site when a
   puzzle changes or every 10 minutes; a short script on `puzzles.html` reads it and updates
   the status, winner and answer, and lists new puzzles. Read only: nothing is signed.
1. Design the light-mode public queries (validator side), then build them.
2. `serve` mode with Wallet, Receive, Send, History; light mode, follower optional; tests.
3. Mine and Puzzles screens.
4. Backup check, safe-send checks, release builds with hashes.
5. The founder's first real try on a 64-bit Linux PC (an HP dc7700p, Xubuntu 24.04, 2.9 GB):
   mine a little, then solve a puzzle.

## Open

- Network trouble at the founder's end: their ISP sometimes cuts TCP connections carrying
  larger messages (v1 mining had to go through an ssh tunnel). To check on the HP PC before the
  wallet design settles its transport: plain connections to port 9339, and the path MTU.
