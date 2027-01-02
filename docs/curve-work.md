# Curve work: extra work for miners on elliptic curves

Status: built. The checker is next/include/primechain_next/curvework.hpp and next/src/curvework.cpp.
The items ride in the closing prime's submission and are kept in the block; the field size and the
item count are voted parameters [100] and [101], read at the block's height. Changing the submission
and block encodings needs a new testnet.

## Why

Finding the next prime and its certificate takes milliseconds at the chain's current size, so the chain
runs as fast as the validators allow. Curve work adds a piece of work to each block that costs a miner
seconds to find and a validator about a millisecond per item to check, with a steady cost from block to
block. It is deterministic: no clocks and no difficulty retargeting are involved, only a field size and an
item count, which are protocol parameters.

The measurements behind the choice (candidate C2, against field generators, class groups, ECPP
certificates and curves by conductor) are at github.com/kaito-zero/primechain-mathlayer-bench.

## What a miner does

1. The field. `fieldSeed(network_id, anchor)` is SHA3-256 of a domain tag, the network and the anchor
   (the tip the block builds on), with the strings length-prefixed. `fieldPrime(field_seed, bits)` is
   the first BPSW prime walking up from (H mod 2^bits) with the top bit set, H being SHA3 output
   expanded from the seed; past 2^bits the walk starts again at 2^(bits-1) + 1, so q always has exactly
   the agreed size and a height can never get a field its own checker refuses. There is no address in it, so every miner at one height works in the same field: a
   validator derives q once per height and keeps it, and no miner can draw an easier field than
   another. The anchor is not known until the previous block is final, so no work can be done ahead
   of time.
2. The curve list. `curveSeed(network_id, anchor, provider)` is the same with another tag and the
   miner's address. Items found by one miner do not check under another miner's curve seed, so they
   cannot be copied out of a submission seen on the network.
3. The curves. Index i gives a curve y^2 = x^3 + a x + b over F_q, with a and b derived from the curve
   seed and i. There is no end to the list.
4. The items. The miner counts points on curves (SEA point counting) until it has `count` items with
   distinct traces. An item is the index, the trace t, a point P and the factorization of
   N = q + 1 - t.

next/tools/curvework/find.py is a reference finder with PARI/GP. It is what produced the test vectors.

## What a validator checks

For each item (`checkItem`):

- the curve for the index is not singular, and P is on it;
- the trace is inside the Hasse bound |t| <= 2 sqrt(q);
- the factors are BPSW primes, strictly ascending, and multiply to N. No factor may exceed N, and an
  exponent is refused before the power is computed when (bit length of the factor - 1) times the
  exponent reaches the bit length of N, since the power would then exceed N. Without that bound an
  exponent near 2^31 on a large factor makes GMP ask for gigabytes and kills the validator, whichever
  submission it is checking;
- [N]P is the identity, and the order of P, worked out from the factorization, has exactly one
  multiple in [q + 1 - 2 sqrt(q), q + 1 + 2 sqrt(q)]. That multiple is then the group order, so the
  trace is proven without counting points.

For the submission (`checkBlock`, given the height's q): q has the agreed size, the right number of
items, no index twice, no trace twice (distinct traces are distinct isogeny classes over F_q, so one
counted curve cannot be offered several times through isogenous copies).

The checks run in three stages, each for every item before the next: the cheap conditions (the curve,
the point, the Hasse bound, the factors' shape and product, then BPSW on the factors), then [N]P for
every item (one scalar multiplication each), then the order computations (several more). Junk can only
pass the first stage and then fails at its [N]P, since only the true group order kills P, so a bad item
behind real ones costs one multiplication per item rather than full checks. Measured at 128 bits on one
core (`primechain-curvework-tests staged`): four real items 6.3 ms; three real items and a junk one
last 1.0 ms (4.9 ms checking item by item); a junk one first 0.4 ms (0.26 ms item by item, since the
cheap stage now runs for all four first). The full cost can still be forced with real items, which is
real point counting for the sender. Hence the rule for the engine: check the curve work only for the
submission that is going to be used, never for every submission that arrives.

The checker needs only GMP and SHA3, which the validator already links.

## Costs

Checking, from `primechain-curvework-tests bench` (one core):

| field bits | check per item | field prime per height |
| --- | --- | --- |
| 64 | 0.43 ms | 0.05 ms |
| 128 | 1.04 ms | 0.11 ms |
| 192 | 1.98 ms | 0.13 ms |

Finding items with PARI 2.15 on one core of a testnet validator (2027-01-02, processor time a curve,
3 to 40 random curves a size; above about 190 bits the factoring varies a lot from curve to curve):

| field bits | counting the points | factoring N | 16 items |
| --- | --- | --- | --- |
| 62 | 7 ms | 0.2 ms | 0.1 s |
| 80 | 44 ms | 0.4 ms | 0.7 s |
| 96 | 68 ms | 1 ms | 1.1 s |
| 128 | 185 ms | 8 ms | 3.1 s |
| 160 | 378 ms | 31 ms | 6.5 s |
| 176 | 563 ms | 61 ms | 10 s |
| 192 | 0.8 s | 0.4 s | 20 s |
| 208 | 1.1 s | 1.3 s | 39 s |

The built-in finder takes 15 s for 16 items at 62 bits on the same machine, about 150 times PARI's
time. Beside a running validator a block's 16 items at 192 bits took 28, 35 and 45 s on the three
testnet servers. So small fields give no real delay: what they cost depends on whose program is used.

These are from a fast machine. On a single core validator with the chain running beside it, an item
at 128 bits has measured 4.6 to 6.8 ms and the field prime about 0.8 ms, so a block with 4 items asks
a few seconds of a miner and up to about 30 ms of a validator, once per height.

## Tests

- `next_curvework_unit`: BPSW against base 2 strong pseudoprimes and strong Lucas pseudoprimes; fixed
  vectors for both seeds; two miners at one height share the field seed but not the curve seed; each
  input changes the seeds that depend on it.
- `next_curvework_vectors`: 12 blocks from PARI (3 each at 32, 64, 128 and 192 bits) are accepted, and
  `fieldPrime` matches PARI's prime for each seed.
- `next_curvework_refusals`: on every vector, a wrong trace, a flipped trace sign, a point off the
  curve, a point used with another index, a changed exponent, a composite factor, a repeated trace, a
  repeated index, a missing item, another field size, the items under another miner's curve seed,
  the items in another field, exponents of 10^6, 5 x 10^7, 2^31 and 2^32 - 1 on the largest factor and
  a factor larger than N are each refused.
- `next_curvework_staged`: a cheap failure in the last item is found before a bad [N]P in the first,
  and three real items with a junk one last are refused at the junk item's [N]P. The group runs in about 50 ms under a 500 MB memory cap;
  without the exponent bound it dies there with GMP's allocation failure.
- `next_curvework_finder` and `next_curvework_pari`: items from the built-in finder and from PARI, on
  one and on several cores, pass the checker; a search told to stop ends in milliseconds; PARI missing
  or dying is a plain error.
- `next_net_public_miners` and `next_net_public_miners_pari`: two miners on a network of three
  validators, at 48 bits with the built-in finder and at 128 bits with PARI. Stale searches are dropped.
- The field prime keeps its size: a seed that walks past 2^4 wraps and gives 11, and 360 other seeds
  from 4 to 128 bits all give a prime of exactly the asked size.

## In the chain

- Where: `PrimeSubmission.curve_items`, signed with the rest of the submission, and
  `AcceptedPrime.curve_items` in the block, kept as evidence like the Pratt certificate, so a replay
  checks every block's curve work again.
- Parameters: [100] field bits (code id 87, bounds 32 to 256, starting value 128) and [101] items per
  closing prime (code id 88, bounds 0 to 16). The code's starting value of [101] is 0, so existing
  networks and the tests that do not ask for curve work are unchanged; a network turns it on in its
  genesis file with `parameter 88 4`, or by vote.
- When it is checked: in `closeAccepted`, which every path to a block goes through (the dev path, the
  proposer's dry run, a proposed or decided value, a replay), and in `bestPendingPrime`, which picks the
  first queued prime whose cheap checks pass and then whose curve work passes. Nothing is checked when a
  submission arrives. The height's field prime and each result are kept for the tip, so the proposer's
  pick, its dry run, the vote and the application check one set of items once.
- STATUS tells miners the two parameters (`curve_bits`, `curve_items`).
- Mining: `mining::nextWork` attaches the items and checks them before signing. The built-in finder
  covers fields of up to 62 bits (tests and small test networks). Above that the miner runs PARI's `gp`
  (`sudo apt install pari-gp pari-seadata`; without the second package PARI counts points about four
  times slower at 192 bits, and the miner says so), one process for each core (`--cores`), and kills them when another miner
  closes the block. `--curve-finder CMD` names another finder, with the arguments and output of
  `next/tools/curvework/find.py find`; it runs to its end even when the block is gone. The validator's dev miner uses only the
  built-in finder, since an external one takes seconds and would hold up its event loop; above 62 bits it
  leaves primes to external miners.

The items depend only on the tip and the miner's address, not on the prime, so a miner can start on
them as soon as a block is final, while the composites of the next gap are being covered.

## Open questions

1. Whether the field size or the item count should move with the chain height.
2. Items are independent, so a miner can find them on several cores at once. This sets an amount of
   work per block, not a sequential delay. More items at a smaller field size make the cost steadier;
   fewer items at a larger size make it harder to parallelize.
3. The weight of the items in the block cost table, given about 1 ms of checking each at 128 bits.
4. Whether BPSW is acceptable for the factors of N, or whether the largest factor should carry a
   certificate as the closing prime does.
