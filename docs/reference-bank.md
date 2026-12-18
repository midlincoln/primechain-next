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
4. **Customer buys** (watch locks, send coins, fill, refund): built 2026-12-18, below.
5. **The drill** above, with outside customers.

## Step 3: the customer sells (agreed by the founder 2026-12-17, with the limits below)

**The flow.** `fx-request` (built) gives a quote; the customer's `fx-order` sends `FX_ORDER` with their
prime address and a refund address on the other chain; the server answers `ORDER_ACK` with where to pay,
the exact amount and a payment deadline; the desk watches the other chain and, once the payment is
confirmed, pays the primes with `FX_TRADE` (side sells) naming the payment's transaction. `fx-status`
shows the order (`ORDER_STATUS`, built).

1. **The bank's other-chain keys are made in ordinary wallets, not by the service.** The operator makes a
   signet wallet (Sparrow or Electrum) and gives the desk its extended public key; a TronLink wallet on
   Nile gives one receiving address. In step 3 the service only watches: no Bitcoin or Tron private key on
   the server. (Step 4, sending coins, needs a hot wallet; decided then.)
2. **Matching a payment to its order.** Bitcoin: a fresh address per order, derived from the extended
   public key (BIP84, index = order number; pure Python, tested on the BIP vectors). Tron: the one
   address, and each open order gets a unique exact amount: the quoted amount less 1 to 999 micro-USDT
   (the customer pays a fraction of a cent less; the bank absorbs it).
3. **A payment deadline apart from the quote.** A quote binds for 8 blocks, too short to pay in Bitcoin.
   The order holds the quoted price until a deadline set by the bank (testnet: about 60 minutes for BTC,
   15 for USDT, counted in our blocks). The price holds if the payment is **seen** before the deadline;
   the primes are paid once it is **confirmed** (1 Bitcoin confirmation on the testnet; Tron: solidified).
   The wallet's own quote-expiry check gives way to the order's deadline for the bank's `fx-pay`.
4. **Late, short or extra payments** go to the operators' queue with the facts. In step 3 the operator
   refunds by hand from the bank's wallet or offers a new quote; step 4 automates refunds (built).
5. **Who pays, and the limits (decision 6).** Up to a per-trade and a daily limit the desk pays at once
   with the service's hot operations key. Above them the order waits: a treasurer pays it with their own
   operations key (the desk shows the exact `fx-pay` command), and above a second limit a second operator
   must approve first. The desk sees the payment in the follower's index and marks the order paid.
6. **Never paying twice (drill scenario 8).** Every order moves through recorded states (ordered, seen,
   confirmed, paying, paid; or late, wrong, expired) in the desk's database, written before each step.
   Before paying, the desk checks the chain for an `FX_TRADE` already naming that payment. One payment on
   the other chain pays one order, once.
7. **The position limit.** Before acknowledging an order the desk checks the bank's open position on chain
   (`fx-orders --json`) plus its other open orders, so the chain does not refuse the payment later.
8. **The 64-coin limit (a chain change).** An `FX_TRADE` carries at most 64 coins, about 30 P of mined
   coins, so a customer could sell no more than that. Proposed, as fix 5 did for settlements: when the
   customer sells, the trade names the amount of primes and no coins, and the chain pays it from the
   bank's operations addresses. Today an `FX_TRADE` without coins is refused, so no old block changes: a
   rolling upgrade, one validator at a time.

**Customer side:** `fx-order --quote FILE --refund-address ADDR` (shows where and how much to pay, keeps
the order) and `fx-status --order ID`. Their Bitcoin and Tron side is any signet or Nile wallet.

**Test:** unit tests for derivation and matching (with recorded API answers); then drill scenarios 1, 3
(sell side), 4 and 8 live on testnet 5 with faucet coins, us and Kaito as customers.

**Limits agreed for the drill:** 20 P per trade and 200 P a day paid automatically; above 100 P a second
operator approves first, and the approver may not also pay.

**Built 2026-12-17:** `FX_TRADE` by amount (the customer sells; the chain pays from the operations
addresses; the list form stays valid; test `next_banks`). Desk: `btcaddr.py` (BIP32 public derivation and
BIP84 addresses, checked on the BIP84 vector), `chains.py` (mempool.space and TronGrid watchers), orders
with the states above, the watcher thread, automatic payment through the wallet's `fx-pay --order`,
`orders`, `order`, `paid`, `resolve` in the console (tests: `next_bank_desk`, with a fake chain and
recorded payments). Wallet: `fx-order` (keeps the bank's signed acknowledgement with `--out`, the
customer's evidence) and `fx-status`.

**Live test 2026-12-18 (passed):** the founder as customer (`pcpay`, a small signet and Nile wallet on val2,
`next/bank-desk/pcpay.py`) sold 0.0003 BTC and 20 USDT, paid automatically about a minute after each
payment was final; 0.001 BTC (49.5 P, over 20 P) waited and a treasurer paid by hand; 250 USDT (123.75 P,
over 100 P) was approved by one operator, the desk refused to let the approver also pay, and a second
treasurer paid (about 250 coins in one `FX_TRADE` by amount); a wrong BTC amount went to the queue, nothing
was paid, and it was refunded by hand.

## Step 4: the customer buys (agreed by the founder 2026-12-18)

1. **Where to send.** A lock on our chain has no field for the customer's address on the other chain, and
   none is added: the customer's wallet first sends `FX_ORDER` with the quote and their receiving address,
   the bank's signed `ORDER_ACK` repeats both (with the customer's prime address: the receipt is evidence
   in a dispute), and only then does the wallet lock the primes (`fx-buy --receive-address ADDR`, one
   command). An order nobody locks expires; the lock must be in a block by the receipt's height.
2. **The hot wallet.** One signet key and one Nile key on the desk's host, in a file only the desk's user
   reads (`hot_wallet` in the config); about a day's volume, filled by hand. The deposit keys of step 3
   stay offline.
3. **The automatic path.** The desk sees the lock in the follower's index (`fx-orders --json`, which names
   each lock's quote), matches it to the order by quote and customer, sends the coins from the hot wallet
   and posts `FX_FILL` naming the transaction, without waiting for a confirmation. After the dispute
   window the chain gives the primes to the bank. The bank pays the network fee (it is in the spread).
4. **The same limits as selling:** 20 P a trade and 200 P a day automatic; above 20 P a treasurer sends
   (`pcdesk send ID`, from the hot wallet); above 100 P one operator approves and another sends. The chain
   gives the bank 240 blocks (parameter 72) to fill; if nobody acts by 40 blocks before that, the desk
   refunds the primes rather than leave the customer waiting.
5. **Buy-side refunds are automatic:** when the hot wallet cannot cover the order, near the deadline, after
   a rejected approval, and for locks the desk did not agree to (no order, another address than the
   order's, after the order's deadline, a second lock for one order) the desk posts `fx-refund`. Locks of
   quotes the desk did not give (hand-made drill quotes) are left to a person.
6. **Sell-side refunds become automatic:** a wrong or late payment goes back to the customer's refund
   address from the hot wallet (BTC: less a 200 sat fee allowance; USDT: whole, the bank pays the TRX),
   within the same limits; above them a treasurer sends it (`send ID`) or resolves it by hand. A new quote
   instead stays a manual option. A USDT payment of an amount no order expects is not matched and stays
   with a person.
7. **Never sending twice.** The desk writes `sending` before it broadcasts; after a restart an order found
   in `sending` goes to a person. The bank's Bitcoin sends do not signal replacement, and the desk keeps
   the coins its own sends spent so a later send never reuses them. It watches its sends: one the network
   drops (three passes unknown) or that fails on Tron goes to a person, never to an automatic resend.
8. **No chain change, no reset.** Locks, fills and refunds exist since 2026-12-07.

States of a purchase: ordered, locked, sending, sent, filling, filled, done (the dispute window ended); or
cancel, refunding, refunded; a person is needed for waiting, approval, check, failed, disputed.

**Built 2026-12-18:** `ORDER_ACK` names the customer and their other-chain address (an off-chain codec
change; wallet and server change together); `fx-buy --receive-address` (orders, checks the receipt,
keeps it with `--out`, then locks); `fx-orders --json` gives each lock's quote and fill deadline. Desk:
`hotwallet.py` (sends through `pcpay`'s signing code), buy orders, the lock watcher, automatic send, fill
and refunds, `send` and `hot` in the console (tests `next_bank_desk`: purchase to done, limits and two
people, the deadline refund, the bank unable to pay, locks it did not agree to, restart and dropped sends,
sale refunds). Also: `balance` shows the total; `fx-order` without `--quote` says so; `pcpay` names a bad
address instead of a Python error.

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

