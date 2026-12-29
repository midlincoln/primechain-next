# Curve work: extra work for miners on elliptic curves

Status: built. The checker is next/include/primechain_next/curvework.hpp and next/src/curvework.cpp.
The items ride in the closing prime's submission and are kept in the block; the field size and the
item count are voted parameters [99] and [100], read at the block's height. Changing the submission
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

The cheap conditions come first: the block-level ones for all items, then within an item the curve,
the Hasse bound and the product of the factors, and only then BPSW on the factors and the scalar
multiplications. That refuses most malformed items cheaply, but an item can be right up to the last
scalar multiplication, so the full cost can always be forced. Hence the rule for the engine: check
the curve work only for the submission that is going to be used, never for every submission that
arrives.

The checker needs only GMP and SHA3, which the validator already links.

## Costs

Checking, from `primechain-curvework-tests bench` (one core):

| field bits | check per item | field prime per height |
| --- | --- | --- |
| 64 | 0.43 ms | 0.05 ms |
| 128 | 1.04 ms | 0.11 ms |
| 192 | 1.98 ms | 0.13 ms |

Finding 4 items with PARI's SEA on one core: about 2.8 s at 128 bits, about 4.6 s at 160 bits.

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
  a factor larger than N are each refused. The group runs in about 50 ms under a 500 MB memory cap;
  without the exponent bound it dies there with GMP's allocation failure.
- The field prime keeps its size: a seed that walks past 2^4 wraps and gives 11, and 360 other seeds
  from 4 to 128 bits all give a prime of exactly the asked size.

## In the chain

- Where: `PrimeSubmission.curve_items`, signed with the rest of the submission, and
  `AcceptedPrime.curve_items` in the block, kept as evidence like the Pratt certificate, so a replay
  checks every block's curve work again.
- Parameters: [99] field bits (code id 86, bounds 32 to 256, starting value 128) and [100] items per
  closing prime (code id 87, bounds 0 to 16). The code's starting value of [100] is 0, so existing
  networks and the tests that do not ask for curve work are unchanged; a network turns it on in its
  genesis file with `parameter 87 4`, or by vote.
- When it is checked: in `closeAccepted`, which every path to a block goes through (the dev path, the
  proposer's dry run, a proposed or decided value, a replay), and in `bestPendingPrime`, which picks the
  first queued prime whose cheap checks pass and then whose curve work passes. Nothing is checked when a
  submission arrives. The height's field prime and each result are kept for the tip, so the proposer's
  pick, its dry run, the vote and the application check one set of items once.
- STATUS tells miners the two parameters (`curve_bits`, `curve_items`).
- Mining: `mining::nextWork` attaches the items and checks them before signing. The built-in finder
  covers fields of up to 62 bits (tests and small test networks). Above that a miner passes
  `--curve-finder "python3 next/tools/curvework/find.py find"`. The validator's dev miner uses only the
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
