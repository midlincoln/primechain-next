# Chain Scale Estimates

This note records a basic sanity check for long-running Prime Mining tests.

The active chain height corresponds to a prime index:

```text
height h => frontier approximately p_(h + 1)
```

Using the prime number theorem, the `n`th prime is approximately:

```text
p_n ~= n(log n + log log n - 1)
```

This is not a consensus rule. It is only an estimator for understanding scale.

## Why This Matters

One feasibility objection is that primality certificates for extremely large primes may become expensive. The chain, however, advances by one prime per block. Even after many years of mining, the prime sizes remain small compared with cryptographic-size primes.

For example, after 10 years:

```text
1 block / minute       => about 5.26e6 blocks
1 block / second       => about 3.16e8 blocks
1 block / microsecond  => about 3.16e14 blocks
```

Approximate frontier sizes:

```text
1 block / minute       => around 9e7, about 27 bits
1 block / second       => around 7e9, about 33 bits
1 block / microsecond  => around 1e16, about 54 bits
```

Even the unrealistic microsecond schedule remains far below 1024-bit primes.

## Estimator Tool

Build the project, then run:

```bash
./build/primechain-estimator 10 1
```

Arguments:

- `10`: years
- `1`: blocks per second

Other examples:

```bash
./build/primechain-estimator 10 0.0166666667
./build/primechain-estimator 10 1000000
```

The estimator prints:

- estimated number of blocks,
- estimated prime index,
- estimated frontier prime,
- decimal digits,
- bit length,
- expected prime gap near the frontier.

## Design Implication

For the current testnet, `uint64_t` is enough for realistic and even extremely aggressive time-span simulations. Big integers are still needed later for protocol completeness, but they are not urgent for testing the cooperative architecture.

## Measured block size, and several primes per block (parked, 2026-12-22)

**Measured on testnet 5** (val2's follower files, 99,043 blocks; 2,000 recent and 2,000 older
blocks decoded, the same result):

| Part of a block | Bytes |
|---|---|
| Header (9 hashes, height, network name, prime) | 314 |
| Gap proof (about 13 composites before the prime, each with a divisor) | 116 |
| The prime and its Pratt certificate | 100 |
| Transfers, votes and the rest (almost none on testnet 5) | about 10 |
| **Block, kept for good** | **about 542** |

Signatures are not in blocks. Each block's seal (about 18.8 KB: the quorum certificate of 2
ML-DSA-65 signatures, 6.7 KB; the previous block's certificate again, 6.7 KB; the miner's signed
submission with its key, 5.4 KB) is kept only for recent heights and compacted away (a follower
kept 270). The state store grew by at most about 1.1 KB per block (110 MB after 99,000 blocks,
LMDB's preallocation included; not yet broken down). An earlier figure of about 34 KB per block
came from a 10-minute side-chain run's disk growth (seals and preallocation before any
compaction) and was wrong as a lasting cost.

**The idea:** a block closes up to 100 primes, sent by one miner in one signed submission.

- **Storage per prime:** only the header is shared, so from about 540 to about 220 bytes per
  prime (2.5 times less), not the large saving first expected.
- **Pace:** nothing in the protocol sets blocks per day (no clock brake), and finding 100 primes
  costs a miner about a second. At the same block rate the frontier moves up to 100 times
  faster and the chain grows faster per day; it saves space only if blocks come less often.
- **What it would save for sure:** consensus rounds, seals and validator CPU per prime (about
  175 ms of validator CPU per block today).
- **Cost:** a rewrite of the block format, the reward split (per prime, so the supply schedule
  must be rescaled), the gap proofs, the miner, the index, the explorer and the tests; and a reset.

**Parked.** Worth reopening if validator work per block becomes the limit, or if the frontier
should move faster than one prime per block. Before then: measure what the state store holds
per prime.
