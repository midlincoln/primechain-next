# The reference miner and wallet (A3.2 N3, 2026-11-29)

**Status: built for review** (branch `a3.2-n3`; using a follower, N4, on branch `a3.2-n4`). Code: `next/clients/` (`miner.cpp`, `wallet.cpp`,
`client.cpp`); shared code in `next/src/mining.cpp` and `next/src/keyfile.cpp`. Rule 3 of
`a3.2-plan.md`: three programs, one shared library. The miner and wallet link only
`primechain_next_shared` (formats, checks, signatures, the wire codec) and the small public-port client
`primechain_next_client`; they never link validator code (the engine, the store, consensus). Anyone may
write their own: everything they send is a wire frame of `wire-format.md` on the public port.

## The miner: `primechain-next-miner`

| Command | What |
|---|---|
| `keygen --key FILE` | a new ML-DSA key file (mode 0600, the validator's key format); prints the address |
| `address --key FILE` | the address of a key |
| `status --network ID --connect HOST:PORT` | the validator's STATUS: height, tip, chain and accepted frontiers, instance, round, build |
| `mine --network ID --key FILE --connect HOST:PORT ...` | mines until stopped (SIGTERM, SIGINT), `--seconds S` or `--height H` |

`mine` options: `--connect` may be given several times (on failure the miner moves to the next one),
`--bind ADDR` (the local address to connect from), `--chunk N` (largest range, default 1,000; the
protocol allows [3] = 1,024), `--period-ms MS` (pause between rounds, default 200).

**How it mines.** Each round it asks for STATUS. If the tip or the accepted frontier changed since its
last accepted submission, it builds the next work from them (`mining::nextWork`, shared with the
validator's dev miner): a range of composites from the accepted frontier + 1, at most `--chunk` long and
never past the next prime, with the smallest divisor of each; or, when the gap to the next prime p is
covered, the prime p with a primitive root as its Pratt witness (D5: the factorization of p − 1 comes
from the divisors on chain). It signs it, sends it and waits for its SUBMISSION_RESULT: `accepted`,
`refused` with the reason (usually a race: another submission was decided first), or `busy` (it then
waits a second). One line per submission on stdout, with the round trip; a summary at the end.

**Limits.** Trial division: integers from 2^40 on are refused (the reference algorithm, not a fast one).
Main chain only: **ring mining (RING_WORK) is not in the miner yet**; it needs a ring opened on chain
and the segment search of `rings.hpp`, which is a step of its own (proposed for N5 or the invited
testnet). A miner submits to one validator at a time; the validator relays what it accepts to the others.

## The wallet: `primechain-next-wallet`

| Command | What |
|---|---|
| `keygen --key FILE`, `address --key FILE` | as for the miner (one key format for all three programs) |
| `balance --network ID --connect HOST:PORT (--key FILE \| --address ADDR)` | nonce, whether the key is registered, and every holding |
| `transfer --network ID --connect HOST:PORT --key FILE --to ADDR --amount N [--asset P] [--fee F] [--memo TEXT] [--wait S]` | sends N micro-units, with an optional memo |

`transfer` asks for the account (ACCOUNT), takes the main-chain prime P given, or else the largest
holding that covers N + fee, and builds a transfer (version 1, D16): one input (N + fee of P), one
output (N of P to the receiver), the fee in P (default 1, the minimum fee [5]), nonce = last + 1, the
public key only while it is not registered yet. It signs, submits and prints the SUBMISSION_RESULT;
with `--wait S` it then polls the account until the nonce is used (the transfer is in a block).

**Memo (T1-0).** `--memo TEXT` puts the text's bytes in the transfer's memo (D16), signed with the rest.
The wallet warns on stderr that a memo is public and permanent: anyone can read it in the chain. It
refuses a memo over 1,024 bytes (the decoders' bound) itself; the validator refuses one over parameter
80 in force (64 at the start), and the wallet prints its reason. Without `--memo` the memo is empty.

**Limits.** Main-chain primes only; ring primes need transfer version 2 (later). One input asset per
transfer. No local state: the nonce and the holdings come from the validator each time.

## Balance queries: ACCOUNT_REQUEST and ACCOUNT (proposed, types 51 and 52)

STATUS has no balances, so N3 adds one small query, **a proposal for the founder**: ACCOUNT_REQUEST
(type 51, body: the address) and ACCOUNT (type 52: address, height, tip, last nonce, key registered,
truncated, then up to 1,000 holdings, each ring, asset, index and amount). Public port only. The answer
is the validator's state at its tip, **not a proof**: the proof-carrying query API is A4, and until then
a careful wallet asks more than one validator (the test does). A validator answers it from its ledger
(every asset with a history, owned amounts; ring-prime awards that have never moved are not listed
yet), as a queued item like a submission, so its cost is bounded per loop turn.

## STATUS for miners

STATUS (type 49) now also carries the **chain frontier** (the last prime on chain) and the **accepted
frontier** (the last composite accepted in the open block), so a miner knows where the next range
starts and when the gap is covered. Its fixed limit grew from 188 to 336 bytes.

## Using a follower (A3.2 N4)

In v1 miners kept a local copy of the chain. In Next a miner or wallet can do the same without carrying
any engine code: it runs a **follower** next to it, `primechain-next-validator follow --config FILE`
(`validator-program.md`, "Follower mode"), and talks to the follower's local public port exactly as to a
validator's. The follower has no consensus key and does not vote. It syncs the chain from genesis by
block files, verifies every height itself (hash chain, certificates against the validator set, all
mathematics), keeps following new blocks, and forwards submissions to one validator's public port.

```
# follower.conf
network = <network ID>
data_dir = /var/lib/pcnext-follower
genesis = /etc/pcnext/genesis.txt
public_listen = 127.0.0.1:9339           # the default
block_peer = <validator 1>:9341          # one line per block-file port
block_peer = <validator 2>:9341
block_peer = <validator 3>:9341
upstream = <validator 1>:9339            # where submissions go

primechain-next-validator follow --config follower.conf
primechain-next-miner mine --network <ID> --key miner.key --connect 127.0.0.1:9339
primechain-next-wallet balance --network <ID> --key alice.key --connect 127.0.0.1:9339
```

What the miner and wallet get from it:

- **STATUS** from the verified copy: height, tip, chain frontier. The open block is not certified yet,
  so the accepted frontier (and the instance) come from the upstream validator when it is at the same
  tip; ranges are checked by the validators anyway, so a wrong frontier only costs a refused range.
- **ACCOUNT** from the verified copy: balances, nonce and key registration at the follower's tip, from
  state the follower checked itself (no longer only "the validator's answer", as long as the follower is
  trusted by its user).
- **Submissions** (ranges, primes, transfers, ...) are forwarded unchanged to the upstream validator, and
  its SUBMISSION_RESULT is passed back; a submission sent twice is forwarded once. When the upstream is
  unreachable or silent for 30 s the answer is busy. The validator then relays accepted submissions to
  the others as usual. The follower's public port has the same per-client limits as a validator's.

A follower knows of a new block within its poll interval (1 s by default), or at once when its upstream
reports it (it asks the upstream every 250 ms), so a miner working through it may see a new tip a moment
later than one connected to a validator; its submissions anchored to the old tip are refused as a race
(no violation) and it builds on the new tip.

Measured (`next_net_follow`, this host): the follower syncs, the reference miner mining only through it
gets every block decided (24 submissions forwarded, 24 results passed back in that run), and the
follower ends on the validators' tip and state root, at about 10 MB of memory.

## Tests

See `validator-program.md` (Tests): `next_net_three`, `next_net_restart`, `next_net_public` and
`next_net_public_flood` mine with the reference miner over the public port; `next_net_public_wallet`
sends a transfer end to end; the dev miner is now used only by `next_net_handshake` and
`next_net_corrupt` (test networks). `next_net_follow` (N4) mines through a follower.
