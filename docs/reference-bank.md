# Reference bank service (design sketch, 2026-12-17)

Status: **agreed 2026-12-17** (the founder: "yes on all 4"). Building from step 1. It builds on what is agreed in
[monetary-layer.md](monetary-layer.md): "The bank protocol, phase 1", "The FX desk", "FX details",
"Bank software is the bank's" and "The FX desk: as built".

## What it is for

Today a bank on the testnet is run by hand: someone types wallet commands (`bank-settle`, `fx-quote`,
`fx-fill`, ...) and checks Bitcoin and Tron by eye. That proved the chain's rules. It is not software a
bank could run, and the other half of an FX trade, the payment on another chain, has never happened.

The reference bank service is the program a bank runs all the time, next to its follower. A new bank
can start with it and replace any part (the agreed principle: the bank's software is the bank's; we ship a
reference, as with the miner). Its first job is the FX desk, end to end, with real payments on the
other chains' **test networks**.

## The pieces

| Piece | What it does |
|---|---|
| **Books** | reads the bank's state from its follower's index: deposits, redemptions due, Fed loans, FX locks and positions, the reserve; warns before a deadline |
| **Bank protocol server** | the TCP service of "The bank protocol, phase 1": `BANK_HELLO`, `PRICES`, `QUOTE_REQUEST`/`QUOTE`, `FX_ORDER`/`ORDER_ACK`, `ORDER_STATUS`, `INTERBANK_RATES`, `REFUSED` |
| **FX desk** | turns quotes into trades: watches Bitcoin and Tron for customers' payments, pays primes, sends coins, posts fills and refunds |
| **Signer** | holds the hot keys: the service key (signs answers) and one operations key (pays and fills up to a daily limit); the owners' keys stay offline |
| **Operator console** | status, set prices, approve what is over the limits, pause the desk |

Everything it does on our chain goes through records that already exist (`FX_TRADE`, `FX_FILL`,
`bank-settle`, ...). **Consensus never depends on it:** if it stops, customers wait; the chain does not.

## One addition on chain: the bank's service record

The bank record has no endpoint or service key yet. A new bank transaction **Service** (kind 12), signed
by an operations address, sets the bank's endpoint (host:port) and its service key; a newer one
replaces it. Wallets find banks from the chain, and `BANK_HELLO` is checked against this record, so
nobody can pose as a bank.

It adds a record kind and changes no old block, so it needs no reset: the validators are upgraded one at a
time, before anyone uses it (no activation height).

**Built 2026-12-17:** bank transaction kind 12 reuses two fields (`name` holds the endpoint, `evidence` the
service key), so no other transaction's encoding changes. Checked on arrival: both or neither, host:port
with a port from 1 to 65535, a key of at most 4 KB. Only an operations address of the bank may set it
(otherwise included as refused). Wallet: `bank-service`; `banks` shows the endpoint and the key's
fingerprint; the explorer names it. Test: `next_banks`.

## The other chains: test networks on the testnet

On a PrimeChain test network, **BTC means Bitcoin signet and USDT means USDT on Tron's Nile testnet.**
Both have free coins from public faucets, so nobody risks money, and everything else is real: addresses,
transactions, confirmations, fees. The testnet genesis notes say so; the chain's records do not change
(the other leg is an amount and a transaction ID either way).

- **Reaching them:** on the testnet, public APIs (mempool.space for signet, TronGrid for Nile); no
  Bitcoin or Tron node on our 2 GB servers. A real bank would run its own nodes; the service talks to
  them through one small interface, so either works.
- **Bitcoin:** a fresh address per order (derived from the bank's extended public key), so each payment
  is matched to its order.
- **USDT on Tron:** a fresh address per order would need TRX for fees on each one; instead one bank
  address, and each order gets a unique exact amount (the last digits), valid until it expires. Common
  practice at exchanges.

## Prices

Primes have no outside market, so a feed cannot set the price. **The operator sets a mid price** (primes
per BTC, per USDT) and a spread; the service quotes buy and sell around it, and may lean the price
against its open position (long BTC: buy cheaper, sell cheaper) so the 20% position limit is rarely hit. The
chain's own valuation price (median of settled trades) is shown beside it.

## A trade, end to end

**Customer sells BTC for primes:**
1. Their wallet asks the bank for a quote and sends `FX_ORDER` (quote, their prime address).
2. The bank answers `ORDER_ACK`: a fresh signet address, the exact amount, an expiry.
3. The customer pays from any signet wallet. The service sees the payment, waits for its confirmations
   (bank's policy: 1 on the testnet), and pays the primes with `FX_TRADE` naming the Bitcoin transaction.

**Customer buys BTC with primes:**
1. Quote; the customer locks the primes on chain (`fx-buy`, as today).
2. The service sees the lock in the index, sends the BTC to the customer's address, and posts `FX_FILL`
   with the Bitcoin transaction. After the dispute window the primes are the bank's.
3. If it cannot pay (no coins, over a limit), it refunds at once (`fx-refund`).

**Limits the service enforces on itself:** a size per trade and a total per day it does alone; above
them it waits for the operator. It checks the position limit before quoting, so trades are not refused
on chain.

## The customer side

Until there is a customer app, the wallet gets a few commands: `banks` (endpoints from the chain),
`bank-prices`, `fx-order` (ask, show, confirm) and `fx-status`. The customer's Bitcoin and Tron side is any
ordinary signet or Nile wallet (Sparrow, Electrum, TronLink). Keys are always made on the customer's
device (agreed 2026-12-05).

## The FX test on the testnet

Bank A runs the service on val2 (next to the follower; about 50 to 100 MB, checked against the memory audit).
Customers: us, Kaito, anyone with faucet coins.

| # | Scenario | Expected |
|---|---|---|
| 1 | customer sells signet BTC | primes paid, bank long |
| 2 | customer buys signet BTC | coins sent, fill, primes to the bank after the window |
| 3 | the same with Nile USDT | as 1 and 2 |
| 4 | payment after expiry, or a different amount | refund or a new quote, the customer's choice |
| 5 | the bank cannot pay | automatic refund |
| 6 | the bank's position near 20% | quotes lean, then stop on that side |
| 7 | customer disputes a fill | recorded; primes held until the bank refunds |
| 8 | service restarted mid-trade | picks up from the chain and its log, pays nothing twice |
| 9 | over the daily limit | waits for the operator |

## Build order

1. **Service record** on chain and the wallet's `banks` list (rolling upgrade, no reset).
2. **Service skeleton:** `BANK_HELLO`, `PRICES`, signed `QUOTE`, books, console.
   **Built 2026-12-17:** the bank protocol codec (`bank_protocol.hpp`: wire types 80-90 on their own side,
   never accepted on a validator's ports), the server `primechain-next-bank` (one config, answers on the
   endpoint in the bank record, signs with the service key, refuses to start if the record names another
   key), the desk `next/bank-desk/pcdesk.py` (operators admin/dealer/treasurer/viewer mapped to Unix users,
   prices as mid and spread with limits, pause, quotes rounded in the bank's favour and kept, a price move
   over `approval_move_pct` waits for a second operator, every action in the audit log), and the customer's
   `bank-hello` (the service proves the key in the record by signing a fresh challenge), `bank-prices` and
   `fx-request` (a quote file `fx-buy` takes; `fx-buy` accepts quotes signed by the service key).
   **Live on testnet 5 (2026-12-17):** Drill Bank A (17fc881d…) on val2, `137.184.129.231:9450`, service key
   06aabe90…; user `pcbank` (in group pcnext only for the follower's socket), units `pcbank-desk` and
   `pcbank-server`; operators admin (root) and dealer1; BTC mid 50,000 P, USDT 0.5 P, 2% spread.
3. **Customer sells** (watch signet and Nile, pay primes).
4. **Customer buys** (watch locks, send coins, fill, refund).
5. **The drill** above, with outside customers.

## Decided (the founder, 2026-12-17)

1. **Language of the service.** Recommended: **Python**. It is the bank's software, not consensus;
   Bitcoin and Tron have mature Python libraries (addresses, signing, APIs), and a bank's developers can
   read and change it. It calls our wallet for everything signed on our chain. The alternative, C++ like
   the rest, means writing Bitcoin and Tron transaction code ourselves.
2. **Public APIs for signet and Nile on the testnet** (recommended), own nodes later.
3. **Tron: one address and unique amounts** (recommended), or an address per order.
4. **Quotes signed by the service key** (as phase 1 says) instead of an operations key as today, once the
   service record exists.

## Decided after the sketch (the founder, 2026-12-17)

5. **Split:** the bank protocol server is a small C++ program, `primechain-next-bank` (frames, `BANK_HELLO`,
   signed `PRICES` and `QUOTE`, orders), sharing the wallet's codec and keys, so bank and customer always
   agree byte for byte. The desk is Python, as agreed: prices, limits, the other chains, the books and the
   console; it drives our chain through the wallet and answers the C++ server over a local socket.
6. **Several operators from the start:** named operators with roles (for example dealer, treasurer,
   viewer), an audit log of who did what; the service's own hot operations key only for small automatic
   trades within its limits; people sign larger actions with their own operations keys (the bank may
   list up to 64 role addresses); above a limit the bank sets, a second operator must approve (in the
   service at first). Later, possibly: a charter rule on chain ("above X, two signatures").

