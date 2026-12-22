# Puzzle check kind 2: elliptic-curve discrete log (agreed and built, 2026-12-22)

Status: **built and live on testnet 5** (founder: "please do", then "roll out all those things",
2026-12-22). Rolled out to the three validators one at a time, then curve puzzles 1 to 5 opened
(sequences 27 to 31) with prizes 2, 5, 15, 40 and 10 P.
The page that teaches it, with the live puzzles: `site/puzzles-ec.html`.

## The puzzle

Find k with kG = P on the curve y² = x³ + ax + b over F_p. The opening vote gives p, a, b, G and
n (the order of G); the chain picks P from the block hash when the puzzle opens, so nobody knows
k. A claim (commit, then reveal, as for kind 1) reveals k with 0 ≤ k < n; validators check kG = P.

## What validators check at the opening

1. p is prime: a Pratt certificate for p, as for kind 1.
2. n is prime: a second Pratt certificate (the spec gets fields for it).
3. The curve is nonsingular: 4a³ + 27b² ≠ 0 mod p; G is on the curve and G ≠ O.
4. nG = O, so G has order exactly n (n is prime).
5. n > 4√p + 1 (checked with integers: (n − 1)² > 16p). With Hasse's bound this means the curve
   has exactly n points, so the group is cyclic and every point, P included, is a multiple of G.
   No point counting by the validators: the setter counts once (PARI's `ellcard`), the chain
   only checks.

Cost: two Pratt checks and one scalar multiplication at the opening, one scalar multiplication
per reveal. Small, as for kind 1.

## P from the block hash

x = sha3(block hash, puzzle ID, counter) mod p, for counter 0, 1, 2, … until x³ + ax + b is a
square mod p; y is its square root with the parity given by one more hash bit. To keep this
simple and exact, kind 2 requires p ≡ 3 (mod 4), where the square root is one exponentiation:
y = (x³ + ax + b)^((p+1)/4). About two tries on average.

## Limits

- p at most the integer limit (64 bytes, 512 bits), as for kind 1. Puzzles stay far below it.
- Prime n only (cofactor 1). Curves with a cofactor (Curve25519 style) can come later.
- Weak curves are allowed on purpose: an anomalous curve (n = p) passes every check above and is
  a good teaching puzzle (Smart's attack). The explanation text says what the curve is.

## Rollout, no reset

Kind 2 adds fields to the puzzle spec only when check = 2, so old blocks and kind 1 encode as
before. Validators with the old code would refuse a kind-2 proposal, so the order is: upgrade
all three validators, then vote the first kind-2 puzzle. No activation height.

## Proposed first ladder (prizes for the founder to set)

Only generic methods work (Pollard's rho, about √n steps), so each 16 bits mean 256 times the
work:

| Rung | n | Effort |
|---|---|---|
| EC 1 | 48 bits | seconds to minutes with PARI |
| EC 2 | 64 bits | hours with a good rho program |
| EC 3 | 80 bits | days to weeks on many cores, or GPUs |
| EC 4 | 96 bits | a serious distributed effort |
| EC 5 | anomalous, 256 bits | moments, for whoever recognises it |

The public record is 112 bits (2009, about 200 PlayStation 3 consoles).

## As built

- `next/src/ec.cpp`: affine arithmetic, the opening checks (`checkEcPuzzleSpec`) and the answer
  rule for both kinds (`puzzleAnswerValid`, used by the engine and the wallet).
- `puzzlePoint` in `next/src/model.cpp`; kind-2 fields in the proposal and the puzzle record are
  encoded only when check = 2.
- Wallet: `puzzles` shows the curve, G, n and P (JSON check "ec-discrete-log"); `puzzle-solve`
  checks k locally.
- Vote tool: `--curve A,B,GX,GY,N` and `--hints FILE` (primes from PARI's `factor`, for the Pratt
  certificates of random p and n).
- Tests: the engine's puzzles mode (a 20-bit curve, six refusals, a solve, the record codec) and a
  curve puzzle page among the wire samples.
- Texts: `docs/puzzles/ec-01-48.txt` to `ec-05-256.txt`; the anomalous one says only that the
  curve has exactly p points.
