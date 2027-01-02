# T1b commands: what you type and what you read (2026-11-30)

**Status:** chosen for the founder (who left the details to us), as the T1b part of `t1-plan.md`.
Built 2026-12-05: keys, wallet, explorer, status file (`miner-and-wallet.md`) and signed observer
checkpoints (`validator-program.md`, "Observer checkpoints"). Output below is illustrative.

## Common rules

- **Where answers come from:**
  - Every command that reads history asks your own follower, `--query PATH` (the `query.sock` in its
    data directory).
  - A default can be set once in `~/.primechain-next/wallet.conf` as `query = PATH`, along with
    `network = ID`, `connect = HOST:PORT` and `key = FILE`, so everyday commands need no options.
- **Amounts:**
  - Shown in **prime** (P) with six decimals: `1.000000 P` = 1 prime = 1,000,000 micro-units, fixed
    whatever the voted rewards are (`monetary-layer.md`, "The unit").
  - Input accepts either `2.5` (prime) or `2500000u` (micro-units). Without `--asset`, an amount is
    paid from any mix of the prime assets held (fewest assets, largest holdings first). The ledger itself is always in
    micro-units.
- **Assets:** a main-chain prime is shown as `p61`. A ring asset is shown as
  `(ring, q, i)`.
- **Times:** UTC, ISO 8601.
- **Formats:**
  - `--json` prints one JSON object (or JSON lines for lists) with exact micro-unit integers as
    strings.
  - Text output is for people. Scripts should use `--json`.
- **Exit codes:** 0 ok, 1 refused or not found, 2 cannot reach the follower or the validator,
  64 usage.

## Wallet (`primechain-next-wallet`)

| Command | What it does |
|---|---|
| `keygen [--words]` | a new key from 24 backup words, shown once; the key file is locked with a passphrase (see "Keys and safety") |
| `restore --words` | rebuild the key file from the 24 words, with a new passphrase |
| `upgrade --key FILE` | move an old ML-DSA-only address to a hybrid one (one signed migration) |
| `address` | as now |
| `watch --address A` | add an address to watch: `balance`, `history` and `rewards` work for it with no key on the machine |
| `balance` | as now, plus `--all`: every asset you hold, with totals |
| `transfer --to A --amount X [--asset p61] [--ring N] [--fee X] [--memo TEXT] [--wait S]` | as now; the memo is T1-0. Main-chain coins are spent first, ring coins when those run out; `--ring N` spends only ring N's coins, `--ring 0` none. `send-many` and `bulk-send` take `--ring` too |
| `send-many --file payouts.csv [--asset p61] [--fee X] [--memo TEXT] [--dry-run]` | several outputs in one signed transfer. The CSV has one `address,amount` per line, and `#` lines are comments. Up to the outputs cap (parameter 9); a longer file is split into several transfers with consecutive nonces. `--dry-run` prints the totals and the transfers it would send, and sends nothing |
| `bulk-send --to A --amount X [--fee X] [--execute]` | v1's name, kept for v1 users: pay one receiver X prime from any mix of your primes. In Next this is one transfer (many inputs, one fee, one signature) instead of v1's one transaction per prime. Like v1, it shows the plan and sends only with `--execute` |
| `history [--asset p61] [--since DATE] [--page N]` | received, sent, fees and rewards, newest first, with a running balance |
| `tx HASH` | pending in this wallet, included (height, time, outputs, memo), or unknown |
| `pending` | your sent transfers not yet included, from `sent.log`; with `--forget HASH` to drop one you know will never land (its nonce is reused by the next transfer, so only one of the two can land; a payout line is sent again only after the follower shows none of its transfers included) |
| `rewards [--since DATE] [--by day\|kind]` | range rewards, prime rewards, distributions and ring awards, with totals |

**Example `history`:**
```
2026-12-03T10:14:05Z  h 18422  received   +5.000000 p61   from pcpq1_9a1c…  memo "rent Dec"   bal 12.000000
2026-12-03T09:58:41Z  h 18390  prime      +0.900000 p6131 reward                              bal  0.900000
2026-12-02T22:03:10Z  h 17201  sent       -2.000000 p61   to pcpq1_e780…                       bal  7.000000
                                fee        -0.000001 p61
```

**Paying from a mix of primes (from v1's `bulk-send`, 2026-11-30):**
- **The plan is shown first.** `transfer`, `bulk-send` and `send-many` print the primes they will
  use (fewest assets, largest holdings first), the amount from each, the fee and the nonce.
  - `transfer` and `send-many` ask "send? [y/N]" unless `--yes` is given.
  - `bulk-send` sends only with `--execute`, as in v1.
- **All wallet-side:** `bulk-send`, `send-many` and the mix of primes need no protocol change; a
  transfer already carries several inputs.
- **Large payments are split by the wallet:** at most 256 primes per transfer (a wallet setting,
  `--max-inputs`). If an amount needs more, the wallet sends several transfers with consecutive
  nonces, like v1's `--max-tx`. The batch rules below keep a rerun from paying twice. Parameter 7,
  the same limit enforced by validators, is a technical parameter built with T2
  (`protocol-parameters.md`).
- **Better than v1:** one fee and one signature per transfer instead of one per prime, and a record
  of what went out (v1 paid the sent part again when a failed run was repeated).

**`send-many` for payout runs (the founder's first use: paying the v1 crowd, or any large list).**
- **No one is paid twice:** each file gets a batch ID (the hash of the file). `sent.log` records which
  lines went out in which transfer. Running the same file again sends only lines not yet included;
  lines already included are skipped and listed.
- **A changed file is refused** under the old batch ID unless `--new-batch` is given, so a corrected
  list is never mixed with half of an old one by accident.
- **A report at the end:** `payouts.csv.report` lists every line as paid (with height and transfer
  hash), pending or refused (with the reason).
- **Checked before anything is sent:** every address in the file, duplicate lines, and that the total
  plus fees is covered.

## Keys and safety (agreed 2026-11-30)

- **24 backup words.**
  - `keygen` makes the key from 24 words and shows them once; the user writes them down.
  - The words recreate the key (`restore --words`), so a lost key file or a forgotten passphrase is
    recovered from them. Without the words, a lost passphrase means a lost key, as in v1.
  - The words stand for a 32-byte seed. Two keys are derived from it deterministically, in one
    standard way (domain-separated hashes of the seed): an ML-DSA-87 key and an Ed448 key.
  - **Hybrid keys (agreed 2026-12-04):** a new address is the hash of both public keys, and every
    transfer carries both signatures; validators accept it only if both check (`next-plan.md`,
    "Security", item 2). About 170 bytes more per transfer.
  - **Ed448, not Ed25519 (2026-12-05):** after the December 2026 NSA and NCSC advisories, read on the
    cryptography list as a classical weakening of 256-bit curves, the classical half moved to Ed448 (a
    448-bit curve, as Fedora's planned ML-DSA-87 + Ed448 signatures) before any network used the first
    format. The first format (tag 0x03, Ed25519, `pchy1_`) is retired and refused.
  - **ML-DSA-87, not ML-DSA-65 (agreed 2027-01-02, from the next testnet reset):** [`signature-level.md`](signature-level.md).
    The second format (tag 0x04, ML-DSA-65, `pchy2_`) is retired and refused; the 24 words give the new key.
  - **Formats (built 2026-12-05, ML-DSA-87 2027-01-02, `next/include/primechain_next/keys.hpp`):**
    - the words are the standard BIP-39 English list: 24 words = the 32-byte seed plus an 8-bit
      checksum (no BIP-39 passphrase, no stretching: the words *are* the seed);
    - ML-DSA-87 seed = SHA3-256("primechain-next-key-mldsa87-v1" ‖ seed) (FIPS 204 KeyGen_internal);
      Ed448 private key = SHAKE256("primechain-next-key-ed448-v1" ‖ seed), 57 bytes (RFC 8032, pure
      Ed448, empty context);
    - public key = 0x05 ‖ ML-DSA-87 key (2,592) ‖ Ed448 key (57), 2,650 bytes; signature = 0x05 ‖
      ML-DSA-87 signature (4,627) ‖ Ed448 signature (114), 4,742 bytes; both halves sign
      "primechain-next-hybrid-v2" ‖ message;
    - address = `pchy3_` + the first 40 hex digits of SHA3-256(public key);
    - the key file keeps only 0x05 ‖ seed (33 bytes); both keys are derived when signing.
    - the Ed448 half of a pinned test seed is checked against an independent implementation (Python
      `cryptography`) in `next_keys`.
    - **Known point for review:** Edwards-curve implementations can disagree on rare malformed
      signatures (non-canonical encodings). Every validator must therefore verify with the same code;
      today all use OpenSSL from one build. Before outside validators join, pin one Ed448 verifier with
      explicit rules (as Zcash's ZIP 215 did for Ed25519), so a library update can never split consensus.
  - **Locked key file (built 2026-12-05):** `PCNXKEY2`: the public key, scrypt parameters (N 2^15, r 8,
    p 1, as v1's wallet), salt and nonce in the clear and authenticated; the secret encrypted with
    AES-256-GCM; a SHA3-256 checksum. `address` and `balance --key` need no passphrase.
  - Old ML-DSA-only keys (A3.2 test keys, addresses from v1) still sign as before; `upgrade --key FILE`
    sends the one signed migration to a hybrid address.
- **Passphrase on the key file.**
  - The key file is locked with a passphrase (scrypt + AES-GCM, as v1's miner identity file). A
    stolen file alone is useless.
  - In a terminal, the wallet asks for the passphrase.
  - Unattended programs (the miner) take it in one of two ways:
    - `--passphrase-file FILE` (mode 0600, recommended). It keeps the passphrase out of shell history
      and out of the process environment.
    - `PRIMECHAIN_NEXT_WALLET_PASSPHRASE`, like v1's `PRIMECHAIN_WALLET_PASSPHRASE`. The name differs
      so that v1 and Next on one machine never mix them up.
  - `keygen --plain` writes an unlocked file, for tests only, with a warning.
  - Today's plain key files (A3.2) are read with a warning; `lock --key FILE` adds a passphrase.
- **Watch-only.** `watch --address A` keeps the address in `wallet.conf`. It answers `balance`,
  `history`, `rewards` and `tx` from the follower; `transfer`, `send-many` and `bulk-send` refuse it.
- **Advice for miners (not enforced):** the key on a mining server is a hot key and should hold
  little. Move rewards regularly to an address whose key stays offline, and watch that address.
- **Later:** offline signing (sign on an offline machine, broadcast from another), with T2.

**`sent.log`** is kept next to the key (mode 0600). It holds one line per sent transfer:
`hash nonce time to amount asset`, and the coins each transaction holds until it is included or
forgotten (`spend` lines; see `miner-and-wallet.md`, "Held coins"). No key material goes in it.

## Explorer (`primechain-next-explorer`)

| Command | What it shows |
|---|---|
| `status` | network, height, tip, frontier, last prime and provider, blocks per hour, validators in step, index height |
| `latest [N]` | the last N blocks (default 10): height, time, prime, provider, transfers |
| `block H\|HASH [--full]` | one block; `--full` adds every range, transfer, vote and ring item |
| `prime P` | the block that closed with P, its provider and witness, and who holds units of p`P` now |
| `factor N` | the factorization of N, built from the divisors recorded on the chain, with the height of each record |
| `pratt P` | the full Pratt certificate of P from chain records, as a tree, checked before it is shown |
| `address A` | balances, first and last activity, totals received and sent, rewards (a v1 `address-report`) |
| `validators` | the active set, payout addresses, the epoch, open governance proposals and their votes |
| `pool` | the fee pool per asset, the last distribution and the next one |
| `miners [--since DATE]` | top providers by ranges and primes, with reward totals |
| `export --from H --to H` | JSON lines, one block per line (v1 `export-records-jsonl`) |

**Example `pratt 6131`:**
```
6131 is prime: witness 2, 6130 = 2 · 5 · 613
  2^6130 ≡ 1, and 2^(6130/2), 2^(6130/5), 2^(6130/613) ≢ 1 (mod 6131)
  613 is prime: witness 2, 612 = 2^2 · 3^2 · 17
    17 is prime: witness 3, 16 = 2^4
  (2, 3 and 5 are prime by definition)
records: 6130 → divisor 2 (h 3012), 3065 → 5 (h 1507), 613 prime (h 302) …
```

## Status file for the launch page

**Built 2026-12-05** (`validator-program.md`, "Status file for a launch page"; needs `index = true`).
`status_json = PATH` in the follower's config. It is rewritten atomically after each block, at most
once every 5 seconds. Its fields:
- `network`, `height`, `tip`, `time`;
- `frontier`;
- `last_prime` with `provider`;
- `blocks_last_hour` and `blocks_last_day`;
- `validators_active` and `validators_in_step`;
- `fee_pool` (per asset);
- `units_issued`;
- `top_miners_day` (5 entries);
- `version`.
