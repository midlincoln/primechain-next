# ML-DSA-65 or ML-DSA-87

`next-plan.md` ("Security", item 2) holds the move from ML-DSA-65 to ML-DSA-87 "until the advisory's
details are public". They are now. This note has what was published, what the larger set costs us, and
what the move touches. **Agreed 2027-01-02: hybrid keys move to ML-DSA-87 at the next testnet reset.** The
change is built and waits for that reset; testnet 9 keeps ML-DSA-65.

## What was published

- **NSA, advisory PP-26-4956 (December 2026):** ML-DSA-87 for digital signatures in any use case, at all
  classification levels. It binds US national security systems, not us.
  <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
- **CIRG, on the lattice papers of 30 November 2026:** the new attack needs far more computation than the
  best known ones, so nothing is broken; choose the highest security level each application can support,
  prefer hybrids of different foundations, and keep schemes replaceable. <https://cirg.org/statements/1/>

We already have the hybrid and the replaceable scheme. The level is the part left open.

## Time

`primechain-next-signature-bench 2000` on one core of a 2.1 GHz Xeon, 600-byte messages, microseconds of
CPU, median and 90th percentile. Portable C, as in our builds.

| | key, bytes | signature, bytes | make a key | sign | check |
|---|---:|---:|---:|---:|---:|
| ML-DSA-65 | 1,952 | 3,309 | 124 / 136 | 323 / 740 | 113 / 125 |
| ML-DSA-87 | 2,592 | 4,627 | 174 / 188 | 413 / 839 | 181 / 197 |
| Ed448 (kept either way) | 57 | 114 | 167 / 181 | 172 / 186 | 181 / 196 |

A hybrid check is both halves: about 294 us now and 362 us with ML-DSA-87, 23% more.

## Size

| | now | with ML-DSA-87 | |
|---|---:|---:|---:|
| hybrid public key | 2,010 | 2,650 | +640 |
| hybrid signature | 3,424 | 4,742 | +1,318 |
| a block's seal: two certificates of two signatures, and the miner's signed submission with its key | 19,130 | 26,360 | +7,230 |

The seal figures count only keys and signatures. What matters is where the bytes stay:

- **Blocks: nothing.** Signatures are not in blocks, and seals are compacted away after the recent
  heights (`scale-estimates.md`).
- **Accounts: 640 bytes each, for good.** A key is registered once and kept. That is 640 MB more at a
  million accounts, where `memory-audit.md` already has keys at 2.1 GB.
- **The wire: 1,318 bytes for every signed message.**

Both sizes fit the present limits (8,192 for a signature, 4,096 for a bank's service key).

## What changes

- Tag 0x05 and `pchy3_` addresses, in `keys.hpp` and `keys.cpp`. The ML-DSA seed has its own label
  (`primechain-next-key-mldsa87-v1`). The Ed448 key keeps its label, so a seed has one Ed448 key under both
  tags; the signing domain moves to `primechain-next-hybrid-v2` so that the two never sign the same bytes.
- Tag 0x04 and `pchy2_` are retired and refused, as 0x03 and `pchy1_` were. A payment to a `pchy2_` address is
  refused by the wallet, and a program that reads an old key file says so instead of showing an address.
- The 24 words stay: they are the seed. `restore` gives the new key from them, and `renew-key --key OLD --out NEW`
  does it from an old key file. The old file is left as it is.
- A cash redemption's payee is read as a `pchy3_` address.
- Every address changes, because an address is the hash of the key. At a testnet reset there is nothing to
  migrate.
- The pinned addresses in `next_keys` and `mobile_core`. Both come out of an independent implementation too
  (Python: dilithium-py, `cryptography`, hashlib).
- **Not changed:** plain ML-DSA-65 keys, which are the validators' consensus keys, bank service keys and
  addresses from v1. Nor the website, which describes testnet 9: its address check (`site/puzzles.js`) and its
  pages need `pchy3_` at the reset.

## Why at a reset

Move at the next testnet reset, before there are balances to migrate. The cost is a quarter more time per
check and 640 bytes per account; the same move after launch costs every holder a transaction.

## Open

- These times are from one x86 server. A phone signs rather than checks, and has not been measured.
- Whether consensus keys and bank service keys should become hybrid at the same reset.
