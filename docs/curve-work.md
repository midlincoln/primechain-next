# Curve work: extra work for miners on elliptic curves

Status: draft. The checker and its tests are in the tree (next/include/primechain_next/curvework.hpp,
next/src/curvework.cpp, next/tests/curvework_tests.cpp). Nothing here is wired into blocks yet: the
submission format, the engine and the parameters are open questions, listed at the end.

## Why

Finding the next prime and its certificate takes milliseconds at the chain's current size, so the chain
runs as fast as the validators allow. Curve work adds a piece of work to each block that costs a miner
seconds to find and a validator about a millisecond per item to check, with a steady cost from block to
block. It is deterministic: no clocks and no difficulty retargeting are involved, only a field size and an
item count, which are protocol parameters.

The measurements behind the choice (candidate C2, against field generators, class groups, ECPP
certificates and curves by conductor) are at github.com/kaito-zero/primechain-mathlayer-bench.

## What a miner does

1. The seed. `blockSeed(network_id, anchor, provider)` is SHA3-256 of a domain tag, the network, the
   anchor (the tip the block builds on) and the miner's address, with the strings length-prefixed.
   The anchor is not known until the previous block is final, so no work can be done ahead of time.
   The address means items found by one miner do not check under another miner's seed, so they
   cannot be copied out of a submission seen on the network.
2. The field. `fieldPrime(seed, bits)` is the least BPSW prime at or above (H mod 2^bits) with the top
   bit set, H being SHA3 output expanded from the seed.
3. The curves. Index i gives a curve y^2 = x^3 + a x + b over F_q, with a and b derived from the seed
   and i. There is no end to the list.
4. The items. The miner counts points on curves (SEA point counting) until it has `count` items with
   distinct traces. An item is the index, the trace t, a point P and the factorization of
   N = q + 1 - t.

next/tools/curvework/find.py is a reference finder with PARI/GP. It is what produced the test vectors.

## What a validator checks

For each item (`checkItem`):

- the curve for the index is not singular, and P is on it;
- the trace is inside the Hasse bound |t| <= 2 sqrt(q);
- the factors are BPSW primes, strictly ascending, and multiply to N;
- [N]P is the identity, and the order of P, worked out from the factorization, has exactly one
  multiple in [q + 1 - 2 sqrt(q), q + 1 + 2 sqrt(q)]. That multiple is then the group order, so the
  trace is proven without counting points.

For the block (`checkBlock`): the right number of items, no index twice, no trace twice (distinct
traces are distinct isogeny classes over F_q, so one counted curve cannot be offered several times
through isogenous copies).

The checker needs only GMP and SHA3, which the validator already links.

## Costs

Checking, from `primechain-curvework-tests bench` (one core):

| field bits | check per item | field prime per block |
| --- | --- | --- |
| 64 | 0.43 ms | 0.05 ms |
| 128 | 1.04 ms | 0.11 ms |
| 192 | 1.98 ms | 0.13 ms |

Finding 4 items with PARI's SEA on one core: about 2.8 s at 128 bits, about 4.6 s at 160 bits.

So a block with 4 items at 128 bits asks a few seconds of a miner and about 4 ms of each validator.

## Tests

- `next_curvework_unit`: BPSW against base 2 strong pseudoprimes and strong Lucas pseudoprimes, and a
  fixed vector for the block seed, which changes with each of its inputs.
- `next_curvework_vectors`: 12 blocks from PARI (3 each at 32, 64, 128 and 192 bits) are accepted, and
  `fieldPrime` matches PARI's prime for each seed.
- `next_curvework_refusals`: on every vector, a wrong trace, a flipped trace sign, a point off the
  curve, a point used with another index, a changed exponent, a composite factor, a repeated trace, a
  repeated index, a missing item and another field size are each refused.

## Open questions

1. Where the items go. The natural place is the closing prime's submission, since the block's miner is
   the one paid, but range submissions are another option.
2. The parameters: field bits and item count, and whether they should move with the chain height.
3. Items are independent, so a miner can find them on several cores at once. This sets an amount of
   work per block, not a sequential delay. More items at a smaller field size make the cost steadier;
   fewer items at a larger size make it harder to parallelize.
4. The weight of the items in the block cost table, given about 1 ms of checking each at 128 bits.
5. Whether BPSW is acceptable for the factors of N, or whether the largest factor should carry a
   certificate as the closing prime does.
