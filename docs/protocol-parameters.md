# Protocol parameters (2026-11-25)

**Decided (D20): every number is a protocol parameter.** It has a starting value and can
be changed by validator vote (A3-2) instead of being settled in the design. Design work
goes into the rules; starting values only need to be reasonable and safe.

## Rules for parameters

1. **All parameters live in one versioned table,** part of the state and of the policy
   digest in every header (D9). Every node computes with the same numbers.
2. **A change takes a quorum vote and notice** (A3-2, R2), and takes effect at a block
   height. Parameters are named in the vote, as old value → new value.
3. **Never retroactive.** A row, reward or fee uses the values in force at its own main
   block h. The table's history is kept, because ring awards are computed later (R13).
   The value of a ring prime (17) is fixed per ring when it opens (rule 4), so nobody
   gains by timing a row around a vote.
4. **Ring terms are fixed when the ring opens** (R6): founder share and schedule
   parameters and the value of a ring prime (17). A vote changes them for later rings
   only.
5. **Every parameter needs protocol approval to change** (agreed 2026-11-25): the same
   vote with notice for all of them, with no exception for small ones.
   **Ranges:** a model built later will suggest a comfortable range for each parameter.
   Hard bounds in code (proposed) will come from it, so that a vote cannot set a message
   limit to 0 or a reward to 2^100. Changing a bound is a protocol upgrade.
6. Shares of one reward always sum to 100%, so the last one is not a parameter.

## Two kinds of parameters, one vote (2026-11-30)

Every parameter changes the same way: a quorum of validators signs the change, and it takes effect
after notice (rule 5). In that sense the validators are both the "Fed" and the engineering committee.
**Money parameters** carry extra safeguards (`monetary-layer.md`, "The Fed's reward numbers"):

| Kind | Parameters | Notice | Step limit | Judged by |
|---|---|---|---|---|
| **Money** (marked 💰 below) | 1 main reward, 17 ring prime value, 19 backlog share, 25 rings per epoch (κ), 92 Fed tax, 93 Fed fund target | monetary notice (81, proposed 10,000 blocks) | at most 25% per vote for 1 and 17 (82, proposed) | the Fed's mandate; each vote names the goal it serves |
| **Technical** | all others (limits, sizes, fees, timeouts) | general notice (11, 100 blocks) | none | keeping validators fast and safe |

## Not parameters

Fixed by the mathematics or by a protocol upgrade: the rules themselves, what counts as a
proof, 2 and 3 as genesis, number types and encodings, signature and hash algorithms,
the quorum ceil(2n/3), one vote per validator, 100% backing of cash. Nothing already
issued can be changed by a vote.

## Table (starting values)

"Engine" means the value exists in the engine today; only the minimum fee can be voted on
so far. The rest is designed or planned.

| # | Parameter | Start | Where |
|---|---|---|---|
| | **Main chain** | | |
| 1 | 💰 main reward per prime (micro-units) | 1,000,000 | D8, engine |
| 2 | prime finder's share (composites get the rest) | 50% | D8, engine |
| 3 | composites per range, at most | 1,024 | D4, engine |
| 4 | main-chain integer size, at most | 64 bytes | D14, engine |
| 92 | 💰 **Fed tax**: share of all new money paid to the Fed fund, each main reward (before the split of 2) and each ring issuance (before R11; a ring keeps the rate it opened with) (decided 2026-12-12, built 2026-12-27: code id 81, in basis points) | 5% (decided 2026-12-12); **at most 10%, a hard bound no vote can pass** | monetary-layer, "The Fed tax and infrastructure pay" |
| 93 | 💰 **Fed fund target**: while the fund holds at least this, the tax of 92 is 0 (not built; waits for the pay design, 2026-12-27) | the lending core (sized to the banks' liabilities; proposed: a share of total deposits, with a fixed minimum) plus the operating reserve (96) | monetary-layer, "The Fed tax and infrastructure pay" |
| 94 | 💰 **pay per epoch** for each paid validator, from the Fed fund (built 2026-12-28: code id 84, in micro-units). All pay together is at most half of the epoch's income, a rule no vote can change. Observers and other infrastructure later | 0.5 P (founder, 2026-12-28) | monetary-layer, "The Fed tax and infrastructure pay" |
| 95 | work needed to be paid: share of the epoch's blocks a validator signed, late signatures included (built 2026-12-28: code id 85, in basis points) | 50% | monetary-layer, "The Fed tax and infrastructure pay" |
| 96 | operating reserve: epochs of pay and dividends the Fed fund keeps on top of the lending core | to be set | monetary-layer, "The Fed tax and infrastructure pay" |
| 97 | pieces the chain's payments move per block: for bank transactions, and as many again for its own steps (a piece: one asset from one address to another) | 1,000; bounds 100 – 10⁶ | monetary-layer, "Payments in pieces" |
| 98 | pieces the transfers of a block list; each other kind of transaction at most half as many | 2,000; bounds 1,000 – 10⁶, at least parameter 6 | monetary-layer, "Payments in pieces" |
| 99 | curve work: size of the height's field prime, the same for every miner at one height (built 2026-12-29: code id 86, in bits) | 128; bounds 32 to 256 | curve-work |
| 100 | curve work: items in each closing prime's submission; 0 turns curve work off (built 2026-12-29: code id 87) | 4 on networks that use it (genesis line `parameter 87 4`); the code's starting value is 0; bounds 0 to 16 | curve-work |
| | **Transfers** | | |
| 5 | **minimum fee per piece** (micro-units), paid by transfers, notes, bank transactions, cash buys and seals, ring and puzzle commits (what a piece is: monetary-layer.md, "Payments in pieces") | 10 (0.00001 P, as the cash stamp; founder, 2026-12-27); bounds 0 – 10,000 (0.01 P): more needs a new version of the program | D16, engine, votable |
| 6 | outputs per transfer, at most | 1,000 | D16, engine |
| 7 | inputs per transfer, at most: the prime assets one transfer spends. A technical limit, the twin of 6, so one transfer cannot make every validator check thousands of inputs for one fee. Not needed by the wallet: `bulk-send` and the mix of primes are wallet-side, and the wallet splits large payments itself (`t1b-commands.md`) | 256 (proposed 2026-11-30); until built, only the decoders' bounds apply | A3.2, to be built with T2 |
| 8 | transfers per block and waiting, at most; the same bound applies to each of a block's governance, ring-commit and ring-payee lists (proposed, A3.2 N2) | 10,000 (rule 6, agreed 2026-11-29); bounds 1 – 10⁶. Per block from A3.2 N2: the proposer stops at it, a block over it is refused, and decoders refuse a longer list from its count. Waiting from A3.2 N3: at most [8] transfers wait in a validator's mempool (and as many governance transactions, ring commits and ring payees, each list on its own); one more is refused as busy before its signature is checked, and after every block the oldest [8] are kept | A3.2 N2/N3, engine table |
| 9 | fee by size | replaced by 5, which is per piece (2026-12-27) | A3.2 |
| 80 | **memo bytes per transfer, at most** (T1-0): checked against the value in force at submission and at inclusion; a waiting transfer whose memo a vote now refuses is dropped from the mempool. The fee does not depend on the memo | 64 (agreed 2026-11-30); 0 turns memos off; bounds 0 – 1,024 (the decoders' hard bound) | D16, engine table, `wire-format.md` |
| 81 | **monetary notice** (blocks): the notice for changes of 1, 17, 19 and 25 (`monetary-layer.md`, "The Fed's reward numbers") | 10,000 (proposed 2026-11-30; recalibrate to about one week of blocks) | T2 |
| 82 | **largest step of a reward vote**: one vote moves 1 or 17 by at most this share of its current value; one waiting change each | 25% (proposed 2026-11-30) | T2 |
| 83 | **minimum capital of a new bank** (the founders' contributions together, checked at `BANK_FOUND`); applies to new registrations only | 1,000 P (agreed 2026-12-06, testnet; built, id 58) | monetary-layer, "Onboarding a bank" |
| 84 | **waiting period of a registered bank** before it may take deposits, in blocks | 1,000 (agreed 2026-12-06; built, id 59) | monetary-layer, "Onboarding a bank" |
| 85 | (built 2026-12-07 as id 71) **net open currency position of a bank, at most**, as a share of its capital (FX desk) | 20% (agreed 2026-12-03) | monetary-layer, "The FX desk" |
| 86 | (built 2026-12-07 as id 72) **FX delivery deadline** (blocks): a bank fills a customer's locked `FX_TRADE` (`FX_FILL`), or settles a late or wrong payment, within this | 240 (about 30 minutes; proposed 2026-12-05) | monetary-layer, "FX details" |
| 87 | (built 2026-12-07 as id 73) **FX dispute window** (blocks): a customer's locked primes go to the bank this long after `FX_FILL`, unless disputed | 2,880 (about 6 hours; proposed 2026-12-05) | monetary-layer, "FX details" |
| 88 | (built 2026-12-07 as id 74) **smallest FX trade counted for valuation** | 10 P (proposed 2026-12-05) | monetary-layer, "The FX desk" |
| 89 | (not used: the valuation price is the median of the latest 16 trades, 2026-12-07) **FX valuation window** (blocks): banks' currency holdings are valued at the volume-weighted median price of trades in this window | 11,520 (about a day; proposed 2026-12-05) | monetary-layer, "The FX desk" |
| 90 | **large exposure to one bank, at most**, as a share of the lending bank's capital (its loans to and notes of that bank, secured or not) | 25% (proposed 2026-12-05; Basel's large-exposure limit) | monetary-layer, "Interbank lending" |
| 91 | **notice before a bank's deposit rate cut** (blocks): a cut applies at the first 100-block boundary this far away; a rise applies at once | 1,000 (agreed 2026-12-07; built, id 61) | monetary-layer, "Banks, part 2, first batch" |
| | **Validators and consensus** | | |
| 10 | epoch length (the fee pool goes to the Fed fund) | 100 blocks | D17, engine |
| 11 | notice for voted changes | 100 blocks | A3-2, engine |
| 12 | proposer skipped after missed turns | 3 | A3-3, engine |
| 13 | round timeout, base and cap | 1 s, 60 s | D11, engine |
| 14 | certificate checkpoint every / recent window | 1,000 / 1,000 blocks | A3-3, engine |
| 15 | message size (a public message: range, prime, transfer, governance transaction, ring commit or payee) and pending submissions per miner or wallet | 256 KB and 64 (rule 6, agreed 2026-11-29); bounds 1 KB – 64 MB and 1 – 10⁶. From A3.2 N3 a client is an IPv4 address; pending = waiting for its check or accepted and still in the mempool; one more is refused as busy | A3.2, engine table (N1: the wire format; N3: the public port) |
| 16 | validator minimum reserve | to be set | A3-2 |
| 72 | **validator message size, at most** (proposal, decision, catch-up chunk); must hold a single-item ring-batch proposal, [35] + [34] + 64 KB (checked at every vote), and not be below 15 | 16 MB (proposed, A3.2 N1; a full ring batch with its ~32 works needs ~8.6 MB at the starting values); bounds 1 MB – 256 MB | A3.2 N1, engine table, `wire-format.md` |
| 73 | **ranges per block, at most** (range decisions in one block); together with [3] it must cover 131,072 composites, [73] × [3] ≥ 2^17 (about (ln 2^512)², the largest prime gap expected below the 64-byte integer bound, checked at every vote), so the cap can never make a gap impossible to close | 1,000 (proposed, A3.2 N2; 1,000 × 1,024 composites); bounds 16 – 10⁶. A range past it is refused (only a prime can close the block), a block holding more is refused, and decoders refuse a longer list from its count | A3.2 N2, engine table |
| 74 | **public frames per second per client** (A3.2 N3; a client is an IPv4 address): a token bucket holding 2 s of frames; a frame over it is refused as busy (a violation) and its body skipped unread | 50 (proposed); bounds 1 – 10⁶ | A3.2 N3, engine table |
| 75 | **public bytes per second per client**: a token bucket holding 2 s of bytes, and at least the largest public frame; over it the validator stops reading the client (TCP pushes back), which is no violation | 1 MB (proposed); bounds 64 KB – 1 GB | A3.2 N3, engine table |
| 76 | **public connections, at most** (in total); one more is told why and closed | 256 (proposed); bounds 1 – 65,536 | A3.2 N3, engine table |
| 77 | **public connections per client address, at most** | 8 (proposed); bounds 1 – 65,536 | A3.2 N3, engine table |
| 78 | **public violations before back-off**: refused frames, validator-side types, frames over [74], submissions over [15], invalid submissions (not races: a stale anchor or nonce is no violation); at [78] every connection of the address is closed | 6 (proposed, as v1's `recordClientViolation`); bounds 1 – 10⁶ | A3.2 N3, engine table |
| 79 | **public back-off (seconds)**: a backed-off address is refused (told why) for this long; its violation count is remembered as long | 60 (proposed, as v1); bounds 1 – 86,400 | A3.2 N3, engine table |
| | **Ring rewards** | | |
| 17 | 💰 **value of a new ring prime (micro-units)** | 100,000 | R6, rule A4 |
| 18 | exponent x of the weight 1/j^x of ring j (rule A3 only, unused under A4) | 1/2 | R6 |
| 19 | 💰 share paid for primes older than the ring | 10% | R6 |
| 20 | ring miner's share (gets what 21 and 22 leave) | 50% | R11 |
| 21 | upstream share (owners of the primes below) | 35% | R11 |
| 22 | founder's share | 15% | R11 |
| 23 | kept by holders on the way down | 1/2 | R11 |
| | **Opening rings** | | |
| 24 | gate 1 (new rings) | open | R2 |
| 25 | 💰 new rings per epoch, at most (kappa) | to be set | R2 |
| 66 | **open rings, at most (in total), a policy tool:** open rings (paused ones included) plus commits not yet settled; a `RING_COMMIT` past it is refused on arrival (no fee) and not included | 50 (proposed, from B3.7); bounds 0 – 10⁶ | R2, engine (B3.8) |
| 67 | **cost budget per ring batch (units, about 1 µs each on the reference host), a policy tool;** a batch over it is invalid unless it holds a single item (one reveal or one segment) | 8,000 (agreed 2026-11-29: 50 rings need ~4,700 per block to keep up, the rest is room to catch up; the dropped +20% target would have needed ~360, `b3.7-measurements.md` section 10); bounds 100 – 10⁹ | B3.8, engine |
| 68 | cost per `RING_WORK` attached to a ring batch (its ML-DSA check and hash) | 250 units (measured 210–510 µs per check); bounds 1 – 10⁶ | B3.8, engine |
| 69 | cost per row of a ring batch (checked on arrival, in the dry run, applied, written) | 85 units (measured ~85 µs per row all in: its share of the work's check, dry run, apply, row index and rings file with syncs, and what the batch adds to the main block); bounds 1 – 10⁶ | B3.8, engine |
| 70 | cost per generator, per started 16,384 byte² of its larger coefficient (b², the norm and unit products) | 10 units (measured 5 µs small, 1.4–2.3 ms at 4,096 bytes); bounds 1 – 10⁶ | B3.8, engine |
| 71 | cost per reveal, per started 64 bytes of its certificate (linear: one generator check per prime below the Minkowski bound, each bounded by parameter 30) | 128 units (measured 0.4–1.0 µs per byte, checked twice); bounds 1 – 10⁶ | B3.8, engine |
| 26 | reveal window | 10 blocks | R5 |
| 27 | **ring deposit (refundable, with each commit), a policy tool** | 100,000 micro-units (proposed); 0 allowed | R5 |
| 28 | eligibility: abs(D) <= F^t | t = 2 | R3 |
| 29 | certificate size, at most | 256 KB | R4 |
| 30 | certificate integer size, at most | 4,096 bytes | D14, engine |
| | **Mining rings** | | |
| 31 | paid rows per segment, at most | 32 | R7 |
| 32 | inert rows before a paid one, at most | 1,024 | R7 |
| 33 | segments per signature, at most | 64 | R7 |
| 34 | mining message size, at most | 256 KB | ring-records |
| 35 | ring batch size, at most | 512 KB (never below parameter 29 plus 512 bytes, so any valid reveal fits; checked at every vote) | ring-records |
| 65 | **generator size, at most (each coefficient of a recorded generator), a policy tool** | 4,096 bytes (proposed; covers real rings with regulator up to about 22,000, D near 10⁸) | R10, ring-records section 5 |
| 36 | pause of one ring / all rings | off | R2, engine (B3.6: all rings is this parameter; one ring is a vote kind on the ring record) |
| | **Cash (closed at launch)** | | |
| 37 | total cash limit | 0 (at most 5% of supply when cash opens, proposed) | monetary-layer |
| 38 | limit per kind (tranche) | 0 (at most 1% of supply when cash opens, proposed) | monetary-layer |
| 39 | denominations | 1,000 / 10,000 / 100,000 / 1,000,000 micro-units | monetary-layer |
| 40 | RSA key size, at least | 3,072 bits | monetary-layer |
| 41 | note exchange deadline; freeze deadline | to be set | monetary-layer |
| 42 | swap fee (paid separately in units) | to be set | monetary-layer |
| | **Later (banks, loans)** | | |
| 43 | membership stock, part paid in, dividend cap, loan limits | 6%, half, to be set | monetary-layer |
| | **Banks and the Fed (2026-11-27)** | | |
| 44 | **reserve ratio on demand deposits (ρ), a policy tool** | 10% (agreed 2026-12-01; was the US rule for decades; 100%, the Chicago Plan of 1933, dropped; built 2026-12-07, id 62, in basis points: a bank's reserve release must leave this share of its sight deposits) | monetary-layer |
| 45 | reserve ratio on term deposits (lendable until their date) | 0% (agreed 2026-12-01) | monetary-layer |
| 46 | grace period to move a deposit's reserve to the Fed | not needed (2026-12-07: the chain moves ρ of each deposit to the reserve itself) | monetary-layer |
| 47 | share of ring income on reserves paid to the bank (interest on reserves); the rest goes to the Fed fund | 90% (agreed 2026-12-01; the Fed keeps 10%) | monetary-layer |
| 48 | proof interval for banks (fingerprint and total of customer balances), in blocks | 10,000 (to tune on the testnet) | monetary-layer |
| 49 | (built 2026-12-07 as ids 64-69: spread 2%, floor 5%, haircuts 20% / 30%, term 345,600 blocks, limit 10 x paid-in Fed shares) Fed lending (the discount window): penalty rate (per 1,000 blocks), haircuts by kind of note, eligible notes, longest term, limit per bank in proportion to its Fed shares; lends only from the Fed fund | to be set (sketch agreed 2026-12-05) | monetary-layer, "The discount window" |
| 50 | blocks a bank has to pay a redemption before its reserve account pays and the bank is frozen | 100 (agreed 2026-12-06; built, id 60) | monetary-layer, "Banks, part 1: as built" |
| 51 | blocks a frozen bank has to fix the cause before wind-down | to be set | monetary-layer |
| 52 | withdrawal claim deposit | to be set | monetary-layer |
| 53 | minimum withdrawal claim | to be set | monetary-layer |
| 54 | cash freeze: presentation window (blocks) | to be set | monetary-layer |
| 55 | cash redemption speed limit per kind | 5% of the kind per 1,000 blocks (proposed) | monetary-layer |
| 56 | quorum for an emergency freeze | to be set | monetary-layer |
| | **Prudential rules for banks (2026-11-27)** | | |
| 57 | **capital ratio k** (capital to risk-weighted assets), a policy tool | 8% (agreed 2026-12-01; the Basel minimum) | monetary-layer |
| 58 | risk weights by kind of asset | open (0 / 20 / 50 / 100 / 150% proposed) | monetary-layer |
| 59 | leverage ratio ℓ | 4% (agreed 2026-12-01; Basel 3%, US 4–5%) | monetary-layer |
| 60 | liquidity coverage: horizon N (blocks), run-off share of demand deposits | open | monetary-layer |
| 61 | stable funding limit | open | monetary-layer |
| 62 | concentration limit c (per issuer address, per ring) | open | monetary-layer |
| 63 | value of overdue notes over time | open | monetary-layer |
| 64 | steps of enforcement (thresholds for limits, freeze, wind-down) | open | monetary-layer |

From A3.2 N4, [74] and [76]–[79] also limit the clients of the block-file port (9341), counted apart from
the public port's: requests per second, connections, connections per address, violations and back-off.
N4 adds no parameter: catch-up sizes and timeouts are local settings (`validator-program.md`), and the
block-file limit of BLOCKS_CHUNK is derived from [3], [4], [15], [35], [72] and [73] (`wire-format.md`).

The value of a ring prime (17) is a number of its own and does not follow the main
reward (1) when either is changed. A value of 0 stops ring issuance for new primes.

Local settings (snapshot interval, resend times, awards file, sync sizes) do not affect
what is valid, so each node chooses its own. A lower limit on sizes or key strength is
bounded in code (rule 5).

## Ring issuance (starting rule A4, agreed 2026-11-26)

**Parameter 17 is the value of each new ring prime,** not a budget shared by all rings.
The entry of a ring for main-chain prime q issues

  for each of its primes of norm q:  v · e,

where v is parameter 17 (starting value 100,000 micro-units, a tenth of the main reward)
and e is the prime's ramification index. By R12 a ring has on average one prime of norm
q per row (counted with e), so every ring earns about v per main-chain prime, in every
degree. Primes mined before the ring opened ("backlog") pay the share in parameter 19
(10%). Each payment is split by R11: ring miner 50%, holders of the main-chain prime 35%,
founder 15%. v is fixed for each ring when it opens (rule 4), so a vote on v changes
only later rings.

**Every accepted ring adds money, so the number of rings the validators accept is the
monetary lever** (the "algebraic Fed"), together with v. The limit on new rings (κ,
parameter 25) bounds it. Model, year 11 at constant speed, rings accepted every year
from year 1 (`experiments/fed_rings/per_ring.py`; unit: one year of main issuance):

| v (micro-units) | rings per year | supply growth, year 11 | yield to holders of main primes | supply, year 11 |
|---|---|---|---|---|
| 1,000,000 | 10 | 20% | 35% | 726 |
| **100,000** | **10** | **19%** | **3.5%** | **83** |
| 100,000 | 20 | 19% | 7% | 154 |
| 10,000 | 10 | 14% | 0.3% | 18 |

The yield comes from the backlog: each new ring pays 10% of v for every older main-chain
prime, and its holders get 35% of that, so

  yearly yield ≈ 35% · 10% · (v / main reward) · (rings accepted per year).

With main-chain issuance alone, growth in year 11 is 10% and there is no yield. Which
rings count for the backlog is still open.

### Previous rule A3 (2026-11-25, replaced)

Each main-chain prime q has a **ring budget** (parameter 17). The entry of ring
j for q issues

  for each of its primes of norm q:  budget · e · w_j / W,

where e is the prime's ramification index, w_j = 1/j^x (parameter 18 is x), and W is the
sum of w over the rings open when q was mined. An entry never issues more than the whole
budget; if it would, its primes are reduced in proportion. **The same rule for every
degree (agreed 2026-11-25):** by R12 a ring has on average one prime of norm q per row
(counted with e), so rings of all degrees earn alike. Over all rings, ring money stays close to main-chain money (1.0
to 1.1 times in simulation with all rows recorded). The result depends only on numbers
on chain, not on who records first. Primes mined before the ring opened ("backlog") pay
the reduced share; which rings count for them is open. The rule has a type and a version
(R6), so another rule can replace it for later rings.

Exact integer arithmetic for w_j is to be fixed with the implementation.

The ring count and the limit on new rings matter most: in simulation, 300 new rings cost
40 older ones two thirds of their later income, under this rule.
