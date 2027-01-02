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
| `keygen --key FILE` | a new plain ML-DSA key file (mode 0600, the validator's key format); prints the address. A wallet key (hybrid, locked) also works: `mine --passphrase-file FILE` |
| `address --key FILE` | the address of a key |
| `status --network ID --connect HOST:PORT` | the validator's STATUS: height, tip, chain and accepted frontiers, instance, round, build |
| `curve-check [--bits B] [--cores N]` | is PARI here, and how long would a block's curve work take on this machine (`curve-work.md`) |
| `mine --network ID --key FILE --connect HOST:PORT ...` | mines until stopped (SIGTERM, SIGINT), `--seconds S` or `--height H` |
| `pipeline-mine --network ID --key FILE --connect HOST:PORT ...` | as `mine`, with fewer round trips (below) |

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

**pipeline-mine.** The same work as `mine`, built by the same `mining::nextWork`, but `mine` waits for
two round trips per submission (STATUS, then SUBMISSION_RESULT), four per block. `pipeline-mine` keeps a
connection to every `--connect` validator with up to two STATUS requests in flight on each (one every
`--status-ms`, default 60, about 17 frames a second per validator, under [74]). When any of them shows a
new tip, it sends the range that covers the rest of the gap and starts on the closing prime. The prime's
curve work (`curve-work.md`) runs beside this on `--cores` cores, all by default; when another miner
closes the block first, the search is dropped and the next block's starts at once (2027-01-02; before,
the miner heard nothing while it searched, and finished work for blocks that were gone). Without curve
work the range and the prime go back to back; the validator applies the range first, so the prime finds
the gap covered. A STATUS that only shows its own range arriving is not news: it sends again
for the same tip only after a refusal or after 60 s without a decision. On `pcnext-testnet-3` with one
outside miner (2026-12-13, about 220 ms to each validator), the share of block rewards went from about
0.61 with `mine` to about 0.88 per block. A validator that answers nothing for 15 s (or five
`--status-ms`, if longer) is taken as a stalled line: `no answer from HOST:PORT for 15 s; connecting again`
(2026-12-26).

**Limits.** Trial division: integers from 2^40 on are refused (the reference algorithm, not a fast one).
Main chain only: **ring mining (RING_WORK) is not in the miner yet**; it needs a ring opened on chain
and the segment search of `rings.hpp`, which is a step of its own (proposed for N5 or the invited
testnet). A miner submits to one validator at a time; the validator relays what it accepts to the others.

## The wallet: `primechain-next-wallet`

**T1b (2026-12-05):** the commands of `t1b-commands.md`, built except the explorer and status file.
Amounts: `2.5` is prime (six decimals), `2500000u` micro-units; shown as `1.000000`. Defaults may be set
in `~/.primechain-next/wallet.conf` (`query`, `network`, `connect`, `key`, `passphrase-file`, `watch`);
`PRIMECHAIN_NEXT_WALLET_CONF` names another file (several wallets on one machine). `--json` output is
always valid JSON: a memo that is not UTF-8 is escaped (the explorer gives it as `memo_hex`).

**A line that stalls (2026-12-26).** On some home lines a connection to a validator goes quiet for
seconds, without closing (measured on the founder's line: 5 to 10 s lost on most commands). Every command
that asks a validator, through `--connect` or `connect` in `wallet.conf`, now waits at most 5 s for data
(10 s for a submission), then asks again on a fresh connection, up to three times, and says so on stderr.
List several validators to have the next one asked after a stall: `--connect A:9339,B:9339,C:9339`, or once
in `wallet.conf`:

    network = pcnext-testnet-7
    connect = 137.184.129.231:9339,192.81.209.230:9339,134.209.215.17:9339

A submission sent again is the same signed transaction, so it cannot pay twice: if the first copy arrived,
the wallet reports it as waiting or already in a block. A balance that spans several pages fails as a whole
when a page cannot be had, instead of showing the pages it got. Test: `ctest -R next_net_public_stall` (a
relay between the wallet and a validator holds back answers).

| Command | What |
|---|---|
| `keygen --key FILE [--plain]` | a hybrid key (ML-DSA-65 + Ed448, `pchy2_`) from 24 words shown once; locked with a passphrase |
| `restore --key FILE [--words-file F]` | the same key from the 24 words, with a new passphrase |
| `lock --key FILE` | add a passphrase to a plain key file (in place, atomically) |
| `address --key FILE` | the address (no passphrase needed) |
| `balance --network ID --connect HOST:PORT (--key FILE \| --address ADDR) [--all]` | nonce, whether the key is registered, and every holding; `--all` adds every watched address and totals |
| `watch [--address A \| --remove A]` | watch-only addresses (`watch = A` lines in `wallet.conf`); no key on the machine. `history`, `rewards` and `tx` take them with `--address`; transfers need the key |
| `transfer ... --to ADDR --amount X [--asset P] [--fee X] [--memo TEXT] [--wait S] [--yes]` | pays X from any mix of main-chain primes; shows the plan and asks |
| `send-many ... --file CSV [--memo TEXT] [--dry-run] [--new-batch] [--query PATH] [--yes]` | a payout list, without paying anyone twice (below) |
| `bulk-send ... --to ADDR --amount X [--execute]` | v1's name: one receiver from any mix of primes; plan only without `--execute` |
| `upgrade ... --key OLD --to ADDR [--yes]` | moves an old (ML-DSA only) key's main-chain holdings to a hybrid address |
| `history --query PATH --network ID (--key \| --address) [--asset P] [--since DATE] [--page N] [--before C] [--json]` | received, sent, fees and rewards, newest first, with the running balance; each line names its cause when there is one, as `sent (fx-trade)` or `received (puzzle-prize)` (`--json`: `"cause"`) |
| `tx HASH --query PATH --network ID [--key FILE] [--json]` | included (height, position, memo, events), pending in this wallet, or unknown |
| `pending --query PATH --network ID --key FILE [--forget HASH]` | this wallet's transfers not yet included |
| `rewards --query PATH --network ID (--key \| --address) [--since DATE] [--by day\|kind] [--json]` | reward totals |

`--query PATH` is the `query.sock` of a follower with `index = true` (T1a); the times shown are that
follower's local clock when it applied each block (blocks carry no time), so they are approximate.

**Paying from a mix of primes.** The wallet takes the largest holdings first (fewest assets), one fee per
transfer from the largest holding left, at most `--max-inputs` (256) assets and `--max-outputs` outputs
per transfer; a send-many line is never split between transfers. Inputs are in increasing asset order
with one entry per asset, as the engine requires. The plan (nonce, outputs, primes used, fee) is printed
before anything is sent.

**`sent.log`** (`KEY.sent.log`, mode 0600): `tx HASH NONCE TIME TO AMOUNT ASSET` for each transfer,
written before it is sent; `line BATCH N HASH` for each send-many line; `file BATCH PATH`; `forget HASH`.
The next nonce is the lowest above the chain's that no transfer of this wallet still waiting holds, so
a forgotten transfer's nonce is reused first: a forgotten transfer and its replacement can never both
land. A refused transfer is marked forgotten at once; one sent without an answer stays pending until
included or forgotten. `pending --forget` refuses a transfer already included.

**Held coins (2026-12-13).** Every sent transaction that spends your holdings also writes
`spend HASH SIGNER NONCE ASSET:AMOUNTu ...`: transfers their inputs, notes and bank transactions their
fee and the money you pay, `note-cosign` the price you pay (with the note signer's nonce). Until
SIGNER's chain nonce reaches NONCE (included, or the nonce used by another transaction) or the hash
is forgotten, those coins are taken out of your holdings when the wallet plans anything, so two
transactions sent before either is included never plan the same coins (the testnet 3 drill: a lender
with two loans at once). The wallet prints how much it holds back. A price is planned by the note's
signer from your public balance, which does not show what you have promised; `note-cosign` refuses a
price that needs held coins and names the transaction the signer should forget (`pending --forget`,
which frees its nonce) before signing again. `pending` also lists co-signed notes still waiting.

**send-many.** The batch ID is a hash of the file. A rerun skips every line already sent in that batch
(paid if any transfer that carried it is included; skipped while one is still waiting) and sends only
the rest. A line whose transfers were all forgotten is sent again only with `--query`, after the
follower has caught up with the validator and shows none of them included; a file that changed since a batch
was sent from it is refused unless `--new-batch`. Every address and amount is checked, and repeated lines
refused, before anything is sent. `CSV.report` (written also when a run stops part-way) lists each line as `paid h HEIGHT HASH`,
`pending HASH`, `refused (REASON)` or `not-sent`. The wallet works the fee out:
the least one in force for each prime sent to each receiver (parameter 5, 10u at the start), from one holding.
`--fee X` pays X for each instead; when many transfers wait, a higher fee goes first (validator-program.md, "Which goes first").

**Memo (T1-0).** `--memo TEXT` puts the text's bytes in the transfer's memo (D16), signed with the rest.
The wallet warns on stderr that a memo is public and permanent: anyone can read it in the chain. It
refuses a memo over 1,024 bytes (the decoders' bound) itself; the validator refuses one over parameter
80 in force (64 at the start), and the wallet prints its reason. Without `--memo` the memo is empty.

**Limits.** Main-chain primes only; ring primes need transfer version 2 (later). Balances and nonces
come from the validator's ACCOUNT answer (not a proof); history from the follower's index.

### Notes (M2, 2026-12-06)

| Command | What it does |
|---|---|
| `note-issue --to HOLDER --pay HEIGHT:X[,...] [--price X --out FILE] [--lien-ring N] [--account-lien]` | promise HOLDER the payments (HEIGHT may be `+N`); with a price the holder pays it and co-signs the file; `--lien-ring` pledges a ring; `--account-lien`: while a payment is overdue your address is arrested and its coins and ring income go to the holder (2026-12-13) |
| `note-bid --note ID --ring N --amount X` | bid X at the auction of a mortgaged ring (version 3 pledges, 2026-12-13): the primes are locked until outbid (then returned) or the end; the lender's bid counts its debt |
| `note-endorse --note ID --to NEW [--recourse] [--price X --out FILE]` | pass a note you hold; with recourse you answer if the issuer does not pay |
| `note-pay --note ID --amount X` | pay towards a note; the chain pays whoever holds it |
| `note-cosign --file FILE` | sign a priced issue or endorsement as the holder, and send it; refused if the price needs coins held for your transactions still waiting |
| `notes [--key K \| --address A \| --note ID] --query PATH` | open notes you issued, hold or answer for: paid, next payment, overdue |

The explorer shows one note with `note ID` and lists notes in `block H --full`.

### Banks (M3 part 1, 2026-12-06)

| Command | What it does |
|---|---|
| `bank-found --founders YOU:X[,ADDR:X...] --deposit ADDR --operations ADDR [--name N] --out FILE` | found a bank: X is each founder's share; pay the capital to the operations address first (`transfer` or `send-many`); the file goes to every other founder and role address |
| `bank-cosign --file FILE` | co-sign a founding; the last co-signer sends it |
| `tx HASH` | included, or refused at height H with the reason (a refused transaction paid its fee and used its nonce, nothing else) |
| `transfer --to DEPOSIT_ADDRESS ...` | deposit at an active bank (main-chain primes) |
| `bank-redeem --bank ID --amount X [--to PAYEE]` | turn in deposits; the bank pays PAYEE within parameter 50 blocks |
| `bank-settle --bank ID --redemption ID --query PATH` | (operations key) pay a redemption; the chain takes it from the bank's operations addresses |
| `bank-reserve --bank ID --amount X` | (operations key) move primes into the reserve account |
| `bank-release --bank ID --amount X` | (operations key) take primes out of the reserve account, while not frozen and down to parameter 62 of the deposits; `--asset P` takes one prime only. A large amount goes out in several releases (at most 256 primes each), each checked by the chain on its own |
| `fed-borrow --bank ID --notes ID[,ID] --amount X` | (operations key) borrow from the Fed fund against notes the address holds (the discount window) |
| `fed-repay --bank ID --loan ID --query PATH` | (operations key) repay a Fed loan, exactly what is owed in the block that includes it (interest for the blocks used, a day at least), taken by the chain from the operations addresses |
| `fx-quote --bank ID --currency BTC\|USDT --side buy\|sell --primes X --amount N --until HEIGHT --out FILE` | (operations key) sign a quote for a customer; no connection needed |
| `bank-hello --bank ID` | (follower) connect to the bank's service at the endpoint in its record; it must sign a fresh challenge with the record's service key |
| `bank-prices --bank ID` | (follower) the bank's signed buy and sell prices per currency |
| `fx-request --bank ID --currency BTC\|USDT --side buy\|sell (--primes X \| --amount N) --out FILE` | (follower) a quote signed by the bank's service key, kept in FILE for `fx-buy` |
| `fx-order --quote FILE (--to ADDR \| --key FILE) --refund-address ADDR [--out FILE]` | (follower) sell to the bank: where to pay, the exact amount and the deadline, signed by the bank |
| `fx-status --bank ID --order ID` | (follower) the order's state, signed by the bank |
| `fx-buy --query PATH --quote FILE [--receive-address ADDR] [--out FILE]` | (customer) checks the quote is signed by the bank's service key or an operations address; a service quote is ordered first with the address where the bank sends the coins (the signed receipt kept with `--out`), then the quoted primes are locked; the bank sends the currency and fills, or refunds |
| `fx-pay --quote FILE --to ADDR --other-tx TXID [--order ID]` | (operations key) pay primes for currency the customer sent; names the amount, and the chain takes the primes from the operations addresses (2026-12-17); `--order`: the desk's order deadline held the price |
| `fx-fill --bank ID --trade ID --other-tx TXID`, `fx-refund --bank ID --trade ID` | (operations key) fill or refund a locked trade |
| `fx-dispute --quote FILE [--trade ID \| --other-tx TXID]` | (customer) dispute a filled trade, or a payment the bank never answered |
| `fx-orders --query PATH --bank ID` | a bank's open FX trades, its positions and the valuation prices |
| `bank-service --bank ID --endpoint HOST:PORT --service-key FILE` (or `--none`) | (operations key) where the bank's service answers and the key that signs its answers (only the public key goes on chain); `banks` shows them |
| `bank-rate --bank ID --rate PCT` | (operations key) set the yearly deposit rate; a rise applies at once, a cut after parameter 61 blocks |
| `banks [--bank ID] [--key K \| --address A] --query PATH` | banks, your deposits, pending redemptions |

The explorer shows one bank with `bank ID` and lists bank transactions in `block H --full`.

### Rings (T4; ring-find 2026-12-15)

| Command | What it does |
|---|---|
| `rings --query PATH --network ID` | the open rings: number, D, payee, mined up to |
| `ring-find [--query PATH --network ID \| --frontier F] [--d D \| --from A --to B [--smallest]] [--count N] [--gp PATH] [--out FILE]` | find an unopened quadratic PID (random fundamental D in 5..10^5 by default), make its certificate with PARI/GP, check it with the chain's verifier, write it as one vectors line (default `~/.primechain-next/ring-cert-<network>-<D>.txt`). Fields with class number above 1, or a certificate above the size limits, are skipped. Needs PARI/GP: `apt install pari-gp` (`ring-find-design.md`) |
| `ring-find --open ... --connect HOST:PORT --key FILE [--deposit X] [--yes]` | the same, then `ring-open` on the result |
| `ring-open --network ID --connect HOST:PORT --query PATH --key FILE --d D --vectors FILE [--deposit X] [--yes]` | commit to the ring of D from a vectors file, reveal once the commit is in a block, wait until it opens (rerun resumes) |
| `ring-payee --network ID --connect HOST:PORT --key FILE --ring N --to ADDR` | as the payee, name the next payee |

## The explorer: `primechain-next-explorer` (T1b, 2026-12-05)

Every answer comes from your own follower's query socket (`--query PATH --network ID`, or `query` and
`network` in `wallet.conf`); the explorer only asks and prints. `--json` on every command (JSON lines for
lists; micro-unit amounts and integers as strings). Exit codes as the wallet.

| Command | What |
|---|---|
| `status` | network, height, tip, frontiers, build, last prime and provider, blocks in the last hour and day, validators, the index |
| `latest [N]` | the last N blocks (10, at most 1,000) |
| `block H\|HASH [--full]` | a block's summary; `--full` lists its ranges, new keys, transfers (with outputs and memo), votes and ring items |
| `prime P` | the block that closed with P, its provider and witness |
| `factor N` | N's factorization from chain records, each divisor with its block |
| `pratt P` | P's Pratt certificate as a tree; checked by the explorer (`verifyPratt`) before it is shown |
| `address A` | holdings, first and last activity, totals by kind (sent, received, fees, rewards) |
| `validators` | the set, payout addresses, epoch, open and scheduled proposals with votes |
| `pool` | the fee pool per asset, the last distribution, the next |
| `miners [--since DATE] [--blocks N]` | top 20 providers of the last N blocks (1,000) by integers covered, with primes and rewards |
| `export --from H --to H` | JSON lines, one block per line (at most 100,000 per run) |

`block --json` and `export` carry every item: ranges, new keys, transfers (outputs, memo), votes,
ring commits and payees, and the ring batch's size and hash.

**Not yet:** `prime P` does not list who holds units of pP (the index keeps history by address, not
holders by asset); `status` does not show "validators in step" (a follower does not know it). Both come
with the status file and observer checkpoints. Times are the follower's local apply times (approximate).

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

## Cash

Private notes of fixed values (docs/monetary-layer.md, "Cash in the wallet, step 5"). All commands take
`--network`, `--connect` and `--key`. The wallet needs the prover program `primechain-cash-prover` in the
same folder; a build with Rust makes it.

    cash                                      your notes and stamps
    cash-request --amount 0.01 --count 2      a text asking for two new notes; give it to one payer or your bank
    cash-request --stamp --count 5            a text asking your bank for stamps (every spend uses up one)
    cash-pay --request TEXT                   pay someone's request
    cash-give --amount 0.01 [--with-stamp]    hand over a note as a text, offline
    cash-take --note TEXT [--stamp-note TEXT] make a note you were handed your own; do it at once
    cash-redeem --amount 0.01 [--to ADDR]     turn a note back into primes
    cash --recover                            after restoring a key: find its notes again
    cash-buy --request TEXT                   for a bank, with its operations key
    cash-claim [--to ADDR]                    claim your notes of a kind the validators closed for good
    cash-claim --text                         the same without primes: a text for your bank, then cash-claim
    cash-claim --note TEXT                    claim a note you were handed and never made your own
    cash-seal --claims TEXT                   for a bank or a friend: send that text and pay its fee

If a command stops before its payment is in a block, run the same command again: it goes on with the same
note and never pays twice. Whoever has your key file has your cash, and so has whoever reads a note's text.
