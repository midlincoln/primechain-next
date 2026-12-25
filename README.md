# PrimeChain Next

PrimeChain Next is the successor design to the PrimeChain testnet
([midlincoln/primechain](https://github.com/midlincoln/primechain), paused at height 43997 on 2026-12-08).
It is in development: the mathematics and the core engine are taking shape, the economic
design is being discussed, and nothing here is deployed.

**In one paragraph.** Miners prove that integers are prime or composite, as in v1, but
the chain is compact: **one block per prime**, closing all the composite ranges found
since the previous prime. On top of the main chain, miners can open **rings of integers
of number fields** (quadratic first) once they certify, unconditionally, that the ring
is a principal ideal domain (Minkowski bound). Each opened ring records how every
main-chain prime factors in it, and those splits issue new money to the ring's miners,
the holders of the prime, and the ring's founder. A **monetary layer** turns this into an
economy: ring bonds, banks with reserves held by the validators, and a rule-based
"algebraic Fed" whose main lever is how many new rings it accepts.

## Where things stand

| Part | Status |
|---|---|
| Main chain: one block per prime, atomic composite ranges, Pratt-checked closing primes, replay | engine built and tested (`next/`) |
| Consensus: two-phase rounds, certificates, equivocation evidence, restart | core built and tested in simulation; networking (A3.2) in progress: wire format, validator links, the public port, catch-up from block files (with a follower mode for miners and wallets) and a local testnet with a fault relay (`docs/local-testnet.md`) built for review |
| Reference miner and wallet (`primechain-next-miner`, `primechain-next-wallet`) | minimal versions built for review (A3.2 N3): main-chain mining, balances, transfers |
| Protocol parameters: every number in one voted, versioned table | built (B3.1) |
| Rings: certificates, ring math, segments, encodings (quadratic) | built (B3.2), checked against PARI/GP vectors |
| Rings on chain: awards, opening, mining, consensus | designed; steps B3.3–B3.7 next |
| Higher degrees (cubic and up) | designed and tested in experiments; later upgrades |
| Monetary layer: issuance, lending, banks, the Fed | being designed now; changes often |
| Cash, privacy, ceremonies | directions agreed; later |
| Invited testnet next to v1 | after the steps above |

## Start here

**Design** (in `docs/`):

| Read | For |
|---|---|
| [next-plan.md](docs/next-plan.md) | the plan, the two tracks and the milestones |
| [main-chain-design.md](docs/main-chain-design.md) | main chain decisions D1–D20 and consensus (A3) |
| [extension-certificates.md](docs/extension-certificates.md) | how a ring is certified (Minkowski bound, class group) |
| [rings-design.md](docs/rings-design.md), [ring-records.md](docs/ring-records.md) | rings R1–R13: opening, mining, rewards, records |
| [degree-sheets.md](docs/degree-sheets.md) | what each new degree needs (cubic, quartic, …) |
| [protocol-parameters.md](docs/protocol-parameters.md) | every protocol number, its starting value and the rules for changing it |
| [b3-plan.md](docs/b3-plan.md) | the steps that put rings on chain |
| [monetary-layer.md](docs/monetary-layer.md) | money, issuance, lending ("rings are land"), banks, reserves, the Fed, cash |
| [validator-policy.md](docs/validator-policy.md) | who runs validators, now and later |
| [ceremonies.md](docs/ceremonies.md) | trusted-setup ceremonies hosted by the chain (planned) |

**Code:** [`next/`](next/README.md) is the engine (C++17, GMP, OpenSSL; MIT). Build with
CMake from the repository root and run `ctest -R '^next_'`. `next/README.md` lists the
modules and what each test covers. This repository holds only Next code: the v1 code it
was started from was removed on 2026-12-10 and lives on only in the v1 repository and in
git history. Outside code: mldsa-native (`third_party/`, ML-DSA-65), LMDB, Plonky3 (Rust, the second
cash verifier; needs `cargo` to build, nothing is downloaded), OpenSSL and GMP.

**Experiments** (`experiments/`, Python and PARI/GP, not engine code):

| Folder | What it checks |
|---|---|
| `extensions/` | certificate generator and test vectors used by the engine tests |
| `degrees/` | certificates and mining for degrees 3–7; subrings and links |
| `nested_rings/` | ring awards computed from rows; spends across a split |
| `ring_issuance/`, `fed_rings/` | issuance rules, money supply and holder yield by rings accepted |
| `cash_cycle/` | the cash note cycle |
| `ceremony/` | a toy isogeny ceremony on small primes |
| `prime_blocks/` | notes of the early size, replay and coordination experiments; two consensus model tests |

**Settled and moving.** The mathematics (certificates, ring math, test vectors) and the
main-chain engine are the settled part and the best place to review. The monetary
documents change almost daily.

## Reviewing and contributing

Reviews and corrections are welcome, especially independent checks of the certificate
rules and the test vectors (for example with your own PARI/GP or Sage). Please open an
issue or a pull request from your fork. `next/` is MIT-licensed; the license for the
documents and experiments is not chosen yet, so please ask before contributing there.

## Relation to the v1 testnet

The v1 testnet was paused at height 43997 on 2026-12-08, its data kept, and Next's first
testnet (`pcnext-testnet-1`) runs on the same three servers. Next uses its own ports
(9339–9341 instead of 8339–8341), data directories and services, and shares no code,
chain data, wallets or keys with v1; see
[dual-chain-deployment.md](docs/dual-chain-deployment.md).

**Testnet 2 (2026-12-10).** Testnet 1 ran for about three days (over 200,000 blocks, no
safety faults) and showed that each validator's work per block grew with the chain. Testnet 2
(`pcnext-testnet-2`) starts again from genesis with two protocol changes: closing primes carry
a self-contained Pratt certificate (validators no longer keep every divisor in memory), and the
state root is kept in an incremental Merkle tree (design D2 revised and D21 in
[main-chain-design.md](docs/main-chain-design.md)). On a 60,000-block test chain the time
per block stayed flat at about 10 ms (it was 76 ms and rising at 50,000 blocks) and memory
grows about 1 KB per block instead of 2.6 KB. Testnet-1 coins were test coins and do not carry
over; its data is kept on the servers.

**Testnet 3 (2026-12-11).** Testnet 2 ran about a day (36,157 blocks, no safety faults).
Testnet 3 (`pcnext-testnet-3`) starts again from genesis with the validator state moved to
disk: balances, fee pools, the prime list and accounts are kept in an LMDB state store,
committed with every block, and the state root is built from four append-only Merkle trees
([state-store-design.md](docs/state-store-design.md)). A validator restarts without
replaying the chain, and its own memory no longer grows with the number of holders. Test
coins from testnets 1 and 2 do not carry over.

**Testnet 4 (2026-12-16).** Testnet 3 ran five days and carried the first rings, ring
mortgages and banks. Testnet 4 (`pcnext-testnet-4`) starts again from genesis with what those
drills taught ([bank-drill-2026-12-15.md](docs/bank-drill-2026-12-15.md)): bank capital is paid
in before the founding, a bank's settlements and Fed repayments can be any size, a transaction
refused at inclusion is recorded in the block, and ring income beyond a debt returns to the
owner. A ring mortgage's grace and auction are 1,200 blocks each there, so that the drills can
run them (the protocol's values are 30 days and a week).

**Testnet 5 (2026-12-17).** Testnet 4 ran about 20 hours (45,045 blocks); the first outside miner
joined it and closed most blocks. Testnet 5 (`pcnext-testnet-5`) adds the Fed loan rules agreed
after its bank drill ([bank-drill-2026-12-16.md](docs/bank-drill-2026-12-16.md)): a loan owes
interest for the blocks used, and past its deadline the chain collects it itself. Validators now
admit to their waiting lists only what the sender can pay, with limits per sender and per list
([memory-audit.md](docs/memory-audit.md)).

**Testnet 6 (2026-12-25).** Testnet 5 ran eight days (364,861 blocks) with no safety fault; it carried
the reference bank with real test-network Bitcoin and USDT, and the first puzzles with prizes. Testnet 6
(`pcnext-testnet-6`) adds cash: private notes of 0.001, 0.01, 0.1 and 1 P, bought by banks and spent
with a STARK proof that two separate verifiers must accept. All cash is limited to 500 P and each kind
to 100 P. The genesis file is in [testnets/](testnets/README.md).

If Next becomes the public chain, v1 holder balances are meant to carry over through a published
snapshot or swap; the details (height, eligible balances, reserves, procedure) will be published before
any migration.

Earlier background: [prime-block-design.md](docs/prime-block-design.md),
[v1-lessons.md](docs/v1-lessons.md), [v1-baseline-measurements.md](docs/v1-baseline-measurements.md),
and the [whitepaper](prime-mining-whitepaper.md).
