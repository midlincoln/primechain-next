# Puzzles on the site, and more discrete-log puzzles (design, 2026-12-22)

Status: part A and stage 1 built and live (2026-12-22), plus the Linux guide (`site/wallet-linux.html`)
and the elliptic curves page (`site/puzzles-ec.html`). Founder asked (2026-12-22) for more DH puzzles, the solver and the reward
shown for each solved puzzle, a lookup by address, and the staged plan below. The site stays
read-only (decided 2026-12-21): it never holds keys or sends transactions.

## Part A: a ladder of discrete-log puzzles (no code change)

The chain already checks any discrete log in F_p with p up to 64 bytes (512 bits), so new
puzzles need only votes, not code. Each rung is a safe prime p = 2q + 1 (no Pohlig-Hellman
shortcut), so only index calculus or the number field sieve helps.

Measured with PARI/GP `znlog` on val1 (one core, 2026-12-22): 64 bits 0.4 s, 80 bits 2 s,
96 bits 11 s, 112 bits 52 s; about 4.5 times per 16 bits. Projected for PARI: 128 bits about
4 min, 160 bits about 1.5 h, 192 bits about a day. CADO-NFS is faster for the large rungs; a
256-bit DL is a real computation; the public record is 795 bits (2019).

Proposed rungs (prizes are for the founder to set; these are suggestions):

| Puzzle | p | Expected effort | Prize |
|---|---|---|---|
| 3 | 96-bit safe prime | seconds with PARI | 2 P |
| 4 | 128-bit safe prime | minutes with PARI | 5 P |
| 5 | 160-bit safe prime | hours with PARI, faster with CADO-NFS | 10 P |
| 6 | 192-bit safe prime | a day with PARI; CADO-NFS | 20 P |
| 7 | 256-bit safe prime | CADO-NFS, a serious run | 50 P |

Deposit 0.1 P and reveal window 3 blocks, as before. Prizes come from the Fed fund, topped up
by a transfer until the Fed tax is built (next reset). Votes with
`experiments/drill/puzzle_vote.cpp`, sequence 22 onwards; each explanation text goes on the
site (its hash is on chain). Elliptic-curve DL, factoring and LWE need a new check in the
code and wait for a reset.

## Part B: the site, in stages

All stages read published files; nothing on the site talks to validators.

### Stage 1: watch and check

- **Puzzle cards** for every puzzle from puzzles.json: status, p, g, h, prize, the opening
  height, the reveal and settle heights, and for solved ones the winner's address, the answer
  and the prize paid.
- **Lookup by address:** enter an address; the page lists the puzzles it solved and the prizes,
  with a total. Done in the browser from puzzles.json.
- **Answer checker:** pick a puzzle, enter x; the browser computes g^x mod p (BigInt) and says
  whether it is a solution. Nothing is sent.
- **Live chain box:** height and blocks in the last hour, from a small chain.json the val2
  publisher writes beside puzzles.json (top miners later, if the follower can list recent
  winners cheaply).
- The page generator moves from a scratch file into the repo (`site/tools/`).

### Stage 2: practice

- Practice puzzles of 24 to 40 bits made in the browser, solved there by baby-step giant-step
  and Pohlig-Hellman, with the steps shown.
- The measured table above as a chart: time against bits for each method.

### Stage 3: solve on chain

- "Solve this puzzle" writes the exact wallet commands for the puzzle and a checked answer.
- How to get the wallet: build steps (as done on the HP, 2026-12-22); ready binaries for
  Ubuntu 24.04 64-bit only if decided.

### Stage 4: hand off to a local wallet

- "Open in my wallet" passes the puzzle to `wallet serve` on 127.0.0.1; the local wallet signs
  and sends. Keys never touch the site.

Published 2026-12-22: the section is in the menu and indexed, with the Frontier post "What should a
blockchain pay for?".

## Open

- Prizes and rungs in Part A; when to open them (all at once or one by one).
- Ready binaries for download (stage 3).
