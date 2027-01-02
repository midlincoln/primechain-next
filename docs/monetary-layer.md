# Monetary layer (design note)

Status: exploratory design, 2026-11-23. Not part of the invited-testnet
scope. Formats are reserved now (`finance_root` in D9; payee and liens in
R6) so the layer can be added later as versioned transaction types without a
fork.

## Motivation

The institutional model behind the validators follows the U.S. Federal
Reserve System. Miners are the banks, and validators are the regional Reserve
Banks: arithmetic decides what is valid; the institution decides who gets
credit under a common rule, and is paid for running the settlement service.
This note extends that analogy to capital, lending and monetary policy.

## Structure: three tiers and a ladder

```
miner ──(buys validator shares + holds reserves)──► bank ──(enough capital + meets criteria)──► validator
  │                                                  │                                            │
  pledges bonds to a bank, as a customer             pledges bonds to its validator,              consensus,
                                                     lends to customers                           discount window
```

- **Validators** (regional Reserve Banks): run consensus; are owned by
  their member banks through **membership stock** (see "Banks" below); run
  the discount window.
- **Banks** (member banks): any miner becomes a bank **automatically** by
  meeting on-chain criteria (subscribing to membership stock of one
  validator, required reserves, delinquency below a limit). Nobody approves
  it. Losing the criteria suspends new lending and pledging.
- **Customers:** ordinary users who borrow from banks.
- **Path to BFT:** banks are the pool of new, independent validators. Bank →
  validator requires capital and criteria and is activated by quorum with
  notice (it changes consensus). This replaces v1's admission by "mining
  enough for the reserve". Four or more independent validators give real
  Byzantine tolerance (D13).

## Money: labeled micro-units; splits are spin-offs (2026-11-23)

Supersedes an earlier draft with separate "deeds" per prime.

- **Every prime is an asset with micro-units:** main-chain primes (2, 3, 5, …)
  and ring primes (prime ideals in rings, e.g. the primes above 13 in
  Q(√17)). Wallets hold concrete primes, as in v1. **All micro-units have
  equal value**; the label records which prime they belong to.
- **A split is a spin-off.** When main-chain prime q splits or ramifies in a
  ring K, new micro-units of K's primes above q are issued (amount set by K's
  policy) and divided by R11: 50% to the entry's miner, 35% upstream, 15% to
  the founder, no validator share. The **upstream share goes pro rata to the
  holders of q's micro-units at the moment the entry is finalized**. q itself
  is unchanged; its holders keep their q-units and additionally receive
  units of the new primes.
- **Conjugates are distinct assets.** When q splits into x and y (different
  prime ideals), they are two assets, each receiving half of the split's
  issuance. There is still one entry, one proof and one miner reward per
  split (R8). They must be distinguishable because in larger rings they can
  have different futures. Which one is x is fixed by the canonical-generator
  rule.
- **Nesting:** when a ring prime splits further in a larger ring, its holders
  receive the spin-off, and the upstream share is divided along the path down
  to the main-chain prime (R11). Assets form a family tree that mirrors the
  factorization.
- **Ledger:** all money and ownership live on the main chain's ledger
  (committed by `finance_root`). Ring chains hold only the mathematical
  evidence. Awards from splits are computed from the rows and the ownership
  history and are not written per owner (R13 of `rings-design.md`).
- **Supply invariant,** checked every block: the change in total supply
  equals everything issued in that block (main reward plus ring payouts
  credited). Fees move money and never create it.
- **Saving:** holders of fertile primes (ones that split in many rings)
  accumulate more units over time.

## Rings are the evidence layer (2026-12-13)

Rings are the v1 evidence addendum (draft of 2026-08-12, an addendum to the v2
whitepaper), reorganised so that the evidence earns rewards in the spirit of
the main chain and is bounded by main-chain work. Nothing here changes a rule;
it records what the ring rules already deliver.

**What the addendum proposed.** For a mined prime p, anyone could submit a claim
about how p behaves in a field K = Q(α): splits, inert, partially splits or
ramifies (§4.1), checked by factoring the defining polynomial mod p. It also
proposed field data once a field was registered (discriminant, ring of
integers, class number, class group, units, ramification; §4.3), and
irreducible polynomials over F_p (§4.2). Rewards came from a pool of 1–5% of
issuance. Claims were one-off and unordered, with duplicate keys.

**What rings deliver instead (quadratic fields):**

| Addendum | Rings |
|---|---|
| Any prime, any field, one claim at a time | A field is opened once by certificate; then every main-chain prime is covered in order, with no gaps (R7) |
| Behaviour shown by factoring f mod p | Split and ramified rows carry a generator g of the prime ideal, N(g) = ±q: the factorization of q in O_K itself |
| Class number, a later manual claim (§4.3) | Class number 1 is **proved at opening** (below) |
| Discriminant, ring of integers, units | D is the ring's identity with its factorization checked; O_K = Z[ω] since D is fundamental; the fundamental unit is required for D > 0 |
| Ramification "information" | Ramified rows, with their generator |
| Irreducible quadratics over F_q (§4.2) | Every inert row: F_q[x]/(f) ≅ F_{q²} |
| A pool of 1–5% of issuance | One award per split or ramified prime: 50% miner, 35% upstream to the holders of q, 15% founder (R11), value fixed when the ring opens (A4) |

**Class number 1 is chain-certified evidence.** The opening certificate lists a
generator of the prime above every split or ramified q up to the Minkowski
bound M_K; the conjugate prime and inert primes (generated by q) are then
principal too. The chain must already hold a prime above M_K, so M_K lies below
the frontier (`verifyCertificate`, `rings.cpp`). Every ideal class contains an
ideal of norm at most M_K, so the generators prove that every class is trivial:
h(K) = 1. A
field's class number 1 is therefore no longer a claim but a fact the validators
checked, with the generators on chain, and an open ring is a certificate that
its field is a PID. Only PIDs open (agreed). For imaginary fields this is a
closed list of nine (D = −3, −4, −7, −8, −11, −19, −43, −67, −163;
Heegner–Baker–Stark); eight are open on testnet 3. Real fields are the open-ended
supply: infinitely many with h = 1 is Gauss's conjecture, unproved, and the
protocol does not depend on it.

**Bounded by the main chain.** Each row stands for one main-chain prime, so a
segment cannot run past the frontier (`rings.cpp`, `engine_mining.cpp`). A ring
that has caught up gains one row per main-chain block, and about half of the rows
pay. Every award traces back to a prime someone mined, and ring issuance per
block is at most about K · ½ · parameter 17 for K caught-up rings. Older primes
pay only the backlog share (parameter 19).

**Not covered yet:**

- **Higher degree:** cubic fields and up. This is where partial splitting
  appears, and where finding the evidence becomes harder than checking it.
  Opening stays PID-only.
- **Finite fields beyond degree 2 (§4.2), and primitive elements.** Degree 1
  is already on chain: each prime's Pratt witness a is a primitive root of
  F_p*. Higher degrees: see "Evidence beyond rings" below (replaces the
  earlier "tower record" sketch).
- **Weak asymmetry for quadratics.** Generators of quadratic prime ideals are
  cheap to find (Cornacchia; continued fractions with the unit). So quadratic
  rings are a complete, canonical, verified record rather than
  hard-to-find work. The asymmetry grows with degree and in finite-field
  towers.

## Evidence beyond rings: fields, curves, class groups (sketch, 2026-12-14)

Status: direction agreed in discussion with the founder; a sketch, not decided
in detail, no code. Pace is not the purpose: the chain's pace comes from the
validators' cycle (measured ~0.75 s per block on testnet 3), and a minimum
block interval is the planned brake. This is content.

The chain walks the integers and factors every composite (a divisor per
composite, full factorizations by recursion). Three kinds of evidence grow
out of that.

**A. Finite fields at prime powers (a block duty).** Every prime power
q = t^n lies inside exactly one gap between consecutive block primes, and a
field with q elements exists exactly when q is a prime power. The block that
closes a gap containing q carries a field record for F_q:

- t, n, and a monic f of degree n over F_t; x is its root in F_t[x]/(f);
- check 1: x^M ≡ a mod f, where M = (t^n − 1)/(t − 1) and a is t's Pratt
  witness (the norm of x is the witness one floor down);
- check 2: x^((t^n − 1)/r) ≢ 1 mod f for each prime r dividing M;
- M < q, so its factorization is already on chain; primes r dividing t − 1
  are covered by t's Pratt check, since x^((t^n−1)/r) = a^((t−1)/r).

Together these give x order exactly t^n − 1, so F_t[x]/(f) is a field and f
is irreducible. Check 1 must be explicit: the constant term of f alone does
not prove the norm before f is known to be irreducible. Example:
F_49 = F_7[x]/(x² + x + 3): x has order 48 and x^8 = 3, the witness of 7.
Frequency: 294 prime powers below 1.775 million; 99 between 1.78 and 4
million (about one per 1,500 blocks, nearly all squares of primes). Finding
f takes milliseconds or less. Open: any valid f or a canonical one (Conway
polynomials are canonical and compatible across subfields but costly to prove
minimal); reward or plain duty. Changes the block format: next reset, no
activation height.

Not chosen: requiring a generator of F_{p^n} for the block's own prime with
a validator-set n. Factoring M at p ≈ 1.77 million was measured: n ≤ 7 takes
milliseconds, n = 11 ranged from 24 ms to over 20 s on consecutive primes.
Difficulty jumps with the luck of M's factors, so it can't pace the chain and
could stall it.

**A, extended: the supersingular isogeny graph at prime squares
(proposed 2026-12-15).** At q = p², the block that carries the field record
for F_{p²} also carries the supersingular 2-isogeny graph over F_{p²}: every
supersingular j-invariant, written in the basis of that field record, and the
2-isogenies between them (pairs with Φ₂(j₁, j₂) = 0).

- Completeness is cheap to prove: Eichler's formula gives the exact count,
  floor(p/12) plus 0, 1, 1 or 2 for p ≡ 1, 5, 7, 11 (mod 12). The graph is
  connected, so a validator starts from one known supersingular j (1728 if
  p ≡ 3 mod 4, 0 if p ≡ 2 mod 3, else a CM root), checks each edge and
  counts; closing at exactly the formula's number proves the list complete.
- Measured with PARI (graph search from one curve): p = 1361 (q = 1,852,321):
  114 curves, 337 edges, 13 ms; p = 1367: 115, 342, 14 ms; p = 1373: 115,
  343, 22 ms; p = 31,607 (q ≈ 10^9): 2,635 curves, 7,902 edges, 0.5 s. Every
  count matched Eichler's formula.
- Size: about 10 to 20 KB per record at q ≈ 10^9, once per 1,300 to 2,000
  blocks.
- Link: for p ≡ 3 mod 4 the F_p-rational part is the CSIDH graph, on which
  the class group of Z[√−p] acts: evidence for the privacy layer, starting
  small.
- Not for every block prime: at p ≈ 3.4 million the graph would have about
  280,000 curves per block. At prime squares p is only about √frontier.

**B. Elliptic curves by conductor (an open track behind the chain).**
Every elliptic curve over Q has a conductor N; for each N there are finitely
many curves (sometimes none) in finitely many isogeny classes. Cremona's
complete tables reach N = 500,000 (about 3.06 million curves in 2.16 million
classes, from memory). The track hands out conductors in order from 500,001,
never past the frontier:

- work: modular symbols at level N (e.g. Cremona's eclib, GPL, run as a
  separate program, not linked into next/), all rational newforms, their
  curves;
- check per curve (cheap): the discriminant uses only the primes of N (on
  chain), Tate's algorithm at each, the product of local conductors is N;
- completeness is not cheaply checkable: a list for N is accepted when 2 or 3
  independent miners agree (quorum evidence, never a block rule);
- byproducts per curve: torsion, rank bounds, and for rank 0 the analytic
  order of Sha from the BSD formula (e.g. 571a: rank 0, Sha 4).

Speed: the frontier moves roughly 160,000 integers a day at 7.5 s blocks;
the track will fall far behind it, and that is fine. Cost per N at our sizes
must be measured. A plain search over small equations is not enough: near
1.775 million it hit 26 of 1,000 conductors in 60 s.

**B as block content (option, sketch, 2026-12-14).** Besides the track, each
block could carry new isogeny classes, found by any means. This adds content,
not pace: the clock interval stays the floor.

- requirement: n new isogeny classes with conductor in a window; the previous
  block's hash picks the window between 1 and the frontier, so nobody can
  work ahead of the block;
- check: the validator reduces each submitted curve to its minimal model,
  computes the conductor by Tate's algorithm, builds the whole isogeny class
  with Vélu's formulas (rational isogenies have prime degree 2, 3, 5, 7, 11,
  13, 17, 19, 37, 43, 67 or 163), and keys the class by its smallest minimal
  model; one curve in means the whole class is recorded;
- new means the class key is not yet on chain; keys live in the state store
  (32 bytes each, about 135 MB a year at n = 1 and 7.5 s blocks), and the set
  is the catalogue itself;
- republishing is welcome: Cremona's 2.16 million classes below 500,000 and
  the Stein–Watkins curves get a verified copy on chain within months, a
  download race at first. Supply outgrows demand: classes up to X grow
  roughly like X^(5/6), so about 12 million up to 4 million and about 130
  million up to 70 million (rough), while n = 2 asks for about 8 million a
  year;
- stalls: the chain cannot tell "all found" from "hard to find", and a given
  window may be thin. Time relief: if no block arrives within T, n steps down
  to 1, then 0 (a plain prime block). Each block states the n it met;
  validators accept a lower n only after T by their own clocks, like the
  minimum interval.

Open: n, window width, T, reward per class. Validator cost of Tate and Vélu
per class to be measured. Changes the block format: next reset, no
activation height.

**Curves over F_p for block primes (an option behind the chain).** For
a block prime p, the isogeny classes of curves over F_p are the traces t with
t² < 4p, and the number of curves with trace t is the Hurwitz class number
H(4p − t²) (Deuring). The identity Σ H(4p − t²) = 2p is a checksum, not a
proof: values could shift between traces and keep the sum. Checked with
PARI: the identity held at p = 13, 1361, 3,400,043 and 100,000,007; computing
all values took 4.4 s at p ≈ 3.4 million (7,375 traces) and 35 s at 10^8, and
checking each value costs as much as computing it. Too heavy as a block duty;
a track with quorum, like B, and it is class-number work, so it belongs with
C.

**C. Class groups of non-PID imaginary quadratic rings (an open track
behind the chain).** In |D| order, the structure of the class group of each
non-PID field. Why it belongs with B:

- CM: only 13 imaginary quadratic orders (the 9 PIDs and −12, −16, −27, −28)
  have CM curves over Q. For class number h > 1 the h j-values are conjugate
  over the ring class field, whose Galois group is the class group.
- Heegner points: for a rank-1 curve of conductor N from B, the standard
  construction of its rational point uses an imaginary quadratic ring where
  the primes of N split, summed over that ring's class group.

Certificate: generators and relations (Minkowski generation, genus theory
for the 2-part) are cheap to check; an unconditional class number is the
costly part (counting reduced forms; GRH methods are fast but conditional).

**The block's class group and forward links (sketch, 2026-12-19; NOT PURSUED,
founder, 2026-12-28: awkward alone, and a flood of new issuance. If forward primes come back,
then together with the other non-PID extensions, such as those of positive D).** A duty for every block and a reward rule built on it; discussed with the
founder, not decided except where marked.

- **Duty:** the block that closes at prime p carries the class group of
  Q(√−p): for p ≡ 1 mod 4 the group of discriminant −4p (the ring of
  integers Z[√−p]); for p ≡ 3 mod 4 both −p (the ring of integers) and −4p
  (the order Z[√−p], h(−4p) = h(−p) or 3·h(−p) for p ≡ 7 or 3 mod 8). Each
  record gives h, the structure Z/d₁ × … × Z/d_k and one reduced form per
  factor; any valid generators are accepted (no canonical record).
  Validators count the reduced forms and rebuild the group: milliseconds at
  our sizes (h ≈ 1,300 at p ≈ 3·10⁶), unconditional, and genus theory gives
  a free check (h(−4p) even, h(−p) odd). It always exists, so the block can
  never stall on it.
- **Why this group:** the class groups of −p and −4p act freely and
  transitively on the supersingular curves over F_p (surface and floor of a
  height-1 volcano, joined by 2-isogenies), so the record describes the same
  prime's curves as A's isogeny graphs. Characters of the group give the
  dihedral weight-1 forms and Artin representations of level p and CM forms;
  the table is complete, with nothing missed.
- **Which primes the field involves:** no prime ℓ < p is principal in
  Q(√−p) (that needs ℓ = x² + p·y² with y ≥ 1, so ℓ ≥ p), so every split
  prime below p is non-principal. Crediting only the split primes below the
  Minkowski bound (about 1.27·√p) was rejected: it moves income from new
  primes to the small old ones for ever.
- **Forward links:** from p upward, about 1 in 2h split primes is principal
  (Chebotarev): q = x² + p·y². When block q closes, it lists every earlier
  block prime p with such a representation (a search over x, y ≤ √q with a
  lookup of the chain's primes; validators redo it, so the list is complete).
  Measured: q = 3,000,161 is principal in 264 earlier fields with p ≡ 1 mod 4
  (about twice that in all).
- **Forward credit:** a link may credit the holders of p, pro rata, through a
  per-prime growth index (no per-owner writes), weighted by h_p, the class
  number certified at block p. The weight evens out the rates: a field
  catches new primes at 1/(2h_p), so every prime expects the same income.
  Optionally a small royalty to the solver of p's record.
- **A voted parameter, starting at zero (agreed with the founder):** rings
  issue only when the protocol lets new rings open; forward credit would
  otherwise issue in every block by default. So its size is a fixed budget
  per block set by vote, 0 until switched on, and the number of links only
  divides it. The vote also chooses whether the budget is new issuance (like
  ring spin-offs) or a share of the block reward (supply unchanged).

- **Forward links are ring rows (founder's reading):** a row in a PID ring is
  a split prime with a generator of norm q. In Q(√−p) only the principal
  class has generators, and the link q = x² + p·y² is exactly the generator
  x + y·√−p. So the block prime p opens the non-PID ring Q(√−p)
  automatically, with its class group as the opening certificate; its rows
  are the later primes principal in it; the R11 split can apply (the row's
  miner, the upstream holders of q, and the founder side: holders of p and
  the solver); and the voted budget is this ring family's issuance lever, as
  κ is for PID rings.
- **Principle: every field is a ring.** PID rings record all their split
  primes; non-PID rings record their principal primes. Scope: imaginary
  Q(√−p) now (cheap, unconditional); real Q(√p) are mostly PIDs (odd class
  number, often 1; bound about √p/2, always below the frontier) and fit the
  rings layer as it is; non-PID real fields (fundamental units of hundreds of
  digits, infinitely many generators through units) and higher degrees come
  later.

Open: the share of the block reward for the duty and its solver; the royalty;
whether the duty pays at all before the forward credit is switched on; how
the R11 split and the voted budget combine.

**Inventory of the evidence (2026-12-15).**

| Evidence | Where | Cost per item | Proof of completeness |
|---|---|---|---|
| Pratt certificate: generator of F_p* | every block (built) | microseconds | yes, per prime |
| Field record for F_{p^n} (A) | at prime powers | milliseconds | yes (orders checked) |
| Supersingular 2-isogeny graph over F_{p²} (A, extended) | at prime squares | ms to 0.5 s | yes (Eichler count) |
| Isogeny classes over Q (B as content) | every block, n per block | search, luck | no (new classes only) |
| Complete lists by conductor (B track) | behind the chain | modular symbols | quorum only |
| Byproducts of B: torsion, rank, Sha (BSD) | with B | cheap to costly | no |
| Class groups of imaginary quadratic fields (C) | behind the chain | costly class numbers | partly (GRH) |
| Curves over F_p by trace, H(4p − t²) | behind the chain, with C | seconds per prime | checksum only |
| Heegner points: rational points on rank-1 curves | B with C | costly | no (points are checkable) |
| Ring PID certificates | rings layer (built) | per ring | yes (Minkowski) |
| ECPP certificates for large primes | landmarks, primes of a given form (built-up primes use Pratt) | seconds | yes, per prime |

Open for all three: rewards (A as duty or bonus; B and C perhaps a founder
style share), quorum size for B, how C certifies class numbers, and how
miners pick work.

**Value of the evidence (sketch, 2026-12-15).** Most items are a few PARI
calls (`ffinit`, `polmodular`, `ellisomat`, `ellrank`, `quadclassunit`,
`ellheegner`), so a single record is cheap; the value is in coverage and
completeness, beyond what Cremona's tables and the LMFDB already list
(all curves to conductor 500,000).

1. Through the block reward (the base case). The work is part of what a
   block costs and is paid the way Pratt is; the chain is a public
   mathematical record, not wasted hashing.
2. Records as assets. The first to record an item (an isogeny class, a
   graph) owns it, like a ring founder; later work that builds on it (a
   Heegner point on that curve, a class group tied to that prime) pays the
   owner a small share, as spin-offs do for prime holdings. Later option.
3. A public dataset outside the chain, LMFDB style, built from the archive:
   reputation, grants and sponsorship rather than income.
4. Bounties for named targets (a curve of given rank, a complete list to a
   conductor): direct income, but only once there is outside demand.

The conductor tracks behind the chain stay open to anyone by default and
are not tied to side-chain credit.

## Instruments

| Instrument | What it is |
|---|---|
| Validator membership stock | Fed-style: bought at par by member banks (6% of capital, half paid in), not transferable, capped dividend, elects some of the validator's directors |
| **Prime holdings** | micro-units of a prime; they receive spin-off units whenever it splits or ramifies in a ring |
| **Ring bonds** | income from a ring: the founder share (R6) |
| Loans | on-chain objects: lender, borrower, amount, schedule by block height, collateral or lien |
| Reserves | units a bank keeps locked at its validator |

## Rules enforced by the chain (from chain data)

1. Only **banks** pledge bonds to validators. Others pledge to banks.
2. A loan against a bond is bounded by the bond's observed income (k × income
   over the last N blocks); total liens on one stream are capped.
3. Loans are registered with repayment schedules by block height; payments
   and arrears are visible on chain.
4. A bank's required reserves rise with its customers' arrears (a loan-loss
   reserve).
5. Validator surplus beyond costs and dividends goes to a **protocol
   treasury** that funds evidence bounties.

## Loans (2026-11-23)

**Superseded by "Loans as promissory notes" (2026-11-27) below;** kept for history.

These are transaction types (versioned, D12) on the main ledger. Their state
is committed by `finance_root`. None is needed for the invited testnet.

1. **Simple micro-unit loan (the main type):** borrow an amount of micro-units
   in any labels; repay the amount plus interest by block H, in any labels.
   The interest must at least cover the lender's forgone spin-offs (the
   expected spin-off yield per block of the units lent): opportunity cost.
2. **Pledged loan (discount-window model):** the borrower pledges specific
   units as collateral. They stay in the borrower's wallet, locked by a lien,
   and **the owner keeps their spin-offs**, as the Fed leaves coupons with the
   pledging bank. Spin-offs on pledged units are added to the collateral. On
   default after H, the lender claims the pledged units and their locked
   spin-offs.
3. **Same-label loan (optional, later):** units of prime p must be repaid as
   units of p, like securities lending.

Transactions: TRANSFER, PLEDGE (signed by both parties), REPAY, CLAIM (valid
only after H). Automatic rules: spin-off credit, locked spin-offs on pledged
units, no transfer of locked units, and the supply invariant.

**Labels are nearly equal in expectation.** For a fixed prime p, p splits in
about half of all quadratic rings (the Kronecker symbol (D/p) is +1 for about
half of discriminants), and every open ring records all primes up to F. So
every prime has roughly the same expected spin-off yield; only realized
outcomes differ. That justifies "all micro-units equal" economically, and
simple loans with repayment in any labels are fair in expectation.

**Good and bad money.** If some primes become clearly more fertile, people
will spend barren units and hoard fertile ones (Gresham's law). Whoever
predicts fertility well profits, and that is intended: it rewards insight.
Note that ring **founders choose D**, and so partly decide which primes split
in their rings (p splits iff (D/p) = +1). A founder holding certain primes
can favour them, although the spin-off is shared by all holders of those
primes. This should be watched, but it is not necessarily harmful. Tools if
needed: same-label loans, and market rates per label.

## Lending: rings are land (2026-11-27)

Supersedes the collateral part of "Loans" above: plain primes are money, so they are not
the main collateral.

**Why not primes.** A unit of any prime is money worth one micro-unit and can be spent
directly. Pledging primes to borrow micro-units only makes sense when a prime trades above
face value; lending up to face value against them carries no risk and serves no purpose.
Loans are made and repaid in micro-units of any labels; nobody expects the same prime
back, so same-label loans are dropped.

**Rings are land.** A ring bond (the founder share of a ring, R6) is not spendable money:
it is an income stream, like a Treasury bond or a field.

| Land | Ring |
|---|---|
| discovered and claimed by a settler | discovered by its founder (commit and reveal) |
| yields a harvest or rent every season, without end | yields ring income with every main-chain prime, without end |
| the landowner collects the rent | the payee collects the founder share (15%) |
| tenant farmers do the work and keep most of the harvest | ring miners record the rows and keep 50% |
| title deed, land registry | the ring record and its payee history |
| sold by transferring the title | sold by `RING_PAYEE` |
| mortgage: the owner keeps farming, the bank forecloses on default | lien: the payee keeps the income, the lender takes the ring on default |
| the government opens new territory | the validators accept new rings (κ, the "algebraic Fed") |
| land value ≈ rent / interest rate | ring bond value ≈ yearly founder income / rates |

Differences that matter: under rule A4 a new ring does not reduce older rings' income (new
land does not shrink old fields), though it adds money; the supply of land is set by
vote, so ring prices partly price Fed policy; the harvest is certain (mathematics), and
the risk lies in the value of money and the speed of the main chain.

Rough value: with v = 100,000 the founder gets 15,000 micro-units per main-chain prime.
If the main chain makes N primes a year, the ring pays 15,000 · N a year, and at a 3.5%
rate it is worth about 29 years of that income.

**Who lends to whom** (rule 1 above, as at the US Fed):

    founder / individual ──ring bond──► bank ──its own ring bonds──► Fed (validators)
                         ◄─micro-units─       ◄──────micro-units─────

- **Individuals and founders borrow from banks** (mortgages on rings). The bank judges
  the ring, sets the haircut and the rate, and runs the loan in its client app.
- **Banks borrow from the Fed** at the discount window, against ring bonds they hold;
  the Fed lends to member banks only. Banks also lend to each other against ring bonds
  (the money market, at a rate just below the Fed's).
- **Base rate:** the holder yield of money (about 3.5% at 10 rings a year, rule A4),
  since a lender gives up that income. Loan rates are the base rate plus risk.
  Accepting more rings raises the yield and so the rates, the reverse of a real Fed,
  because new money reaches holders as income rather than as cheap credit.

**Where the Fed's micro-units come from** (decided 2026-12-01: **A only**):

| | A. Fed lends its reserves | B. Fed creates the units |
|---|---|---|
| source | paid-in membership stock of its banks | new micro-units, destroyed on repayment |
| supply | unchanged: money moves | rises while loans are open |
| like | a credit union | the real Fed |
| limit | the size of the reserves | haircuts, rate, a voted cap |

**Decided (the founder, 2026-12-01): A only. The Fed never creates units,** not even in an
emergency: there is no money but primes and cash. The Fed lends only what its fund holds (the
banks' paid-in Fed shares and its cut of the income on reserves). B is dropped.

### Deposits are notes (agreed 2026-12-02)

**Why banks (the founder, 2026-12-02):** on chain anyone sends money anywhere, so payments are no
reason for banks. Their key services are **FX trade and loans**; taking deposits is their choice.

**The founder's point: a deposit is the bank's veksel to the customer.** Every deposit is a
promissory note issued by the bank and held by the customer, on chain. This supersedes the parts of
"Deposits, reserves and the Fed's view" below that keep customer balances inside the bank (the proof of
liabilities as a fingerprint of hidden balances, and the withdrawal claim built on it). Reason: with
balances inside the bank, the bank could keep its books as it liked; with deposits as notes, everything
a bank owes, and to whom, is on chain.

- **Term deposit = a term note:** "the bank pays the holder A at height H" (or a coupon schedule), as
  in "Loans as promissory notes".
- **Current deposit = a sight note:** payable whenever the holder presents it (a veksel "at sight").
  Historically this is where banknotes came from.
- **Only active banks issue sight notes** (agreed 2026-12-02): they are deposits, so they need the
  reserve account and the bank rules behind them. Everyone else issues notes as in "Loans as promissory
  notes" (discount, fixed schedule, floater, series).
- **How sight notes are kept (agreed 2026-12-02): one asset per bank, "deposit at bank X",** in the
  existing asset ledger (balances per asset and address). Each unit is the bank's promise to pay one
  micro-unit on demand; the bookkeeping is pooled per bank instead of one object per note. A customer's
  checking account at X is their balance of that asset; the wallet shows it like any asset.
  - **Depositing:** a transfer of prime units to a bank's deposit address credits the sender the same
    amount of "deposit at X" in the same transaction; the prime units become the bank's assets. Cash and
    FX-desk deposits: the bank credits the deposit asset itself, against what it received.
  - **Accounts (the founder, 2026-12-02):** a customer must be registered with the bank. An account is
    a chain record (bank, customer address), opened by the customer's own first deposit or by
    `ACCOUNT_OPEN`, signed by the customer and the bank (the bank may ask for whatever it needs first,
    such as a name). Each bank decides whom it accepts.
  - **Beneficiary (agreed 2026-12-02):** a transfer to a deposit address may name a beneficiary ("for
    Bob"); the bank then credits the beneficiary instead of the sender. **It is valid only if the
    beneficiary has an account at that bank;** otherwise it is refused, so no payment gets stuck. With no
    beneficiary named, the sender is credited (and the sender's account opened). Example: Alice redeems
    600 at X, "pay to Y's deposit address, for Bob"; X pays 600 prime units to Y's deposit address with
    beneficiary Bob; Bob's balance at Y goes from 1,000 to 1,600 (in note terms: his note for 1,000 is
    replaced by one for 1,600). Still only primes move between banks.
  - **Not transferable between customers (the founder, 2026-12-02):** a customer pays by redeeming,
    not by passing bank money on. Example: Alice holds 1,000 "deposit at X"; she redeems 600 with the
    instruction "pay Bob"; X pays Bob 600 in prime units; Alice's balance is 400. Bob receives primes
    and needs no account anywhere. So no bank ever holds another bank's deposits, and **no clearing
    between banks is needed.**
  - **Redeeming (presenting):** the holder redeems an amount, naming any address to be paid (their own,
    or a payee); the chain removes those units and records a pending payment that the bank must make in
    prime units within N blocks (parameter 50). The rest of the balance stays.
  - **Unpaid in time:** the payment is overdue, visible to all; the Fed pays the named address from the bank's
    reserve account and the bank is frozen. This replaces the withdrawal claim and its rebuttal.
  - **Interest on checking accounts:** each bank posts one rate, changed after notice for all its
    holders. The chain keeps a growth index per bank (as lending protocols do): balances are stored
    divided by the index at crediting, so interest accrues without touching accounts, and the bank's
    total is one multiplication, cheap to check against the ratios every block.
- **Banks in a signature compromise (agreed 2026-12-03).** After a deposit the primes are the bank's, in
  its addresses: migrating them to a new signature scheme is the bank's job. What the depositor still
  holds is the bank's note, registered to their address; their key matters for redeeming it. Two bank
  powers protect it:
  - **`ACCOUNT_RECOVER`:** the bank re-registers a customer's sight notes, and term notes still held by
    the customer they were issued to, to a new address, after checking who the customer is by its own
    means (a registered note can be re-issued by its issuer; a term note that was sold cannot). Signed by
    the bank, public on chain, effective after a notice period during which the customer can object.
  - **Emergency hold:** only while validators have declared a signature emergency, a bank may delay a
    redemption by up to N blocks, stating a reason, to check with the customer. Public and time-limited,
    so it cannot be used to stall withdrawals in normal times.

  So a depositor has a line of defence that a bare address lacks: a bank that knows them can recover
  their account and stop a thief. Abuse of either power is visible to customers, observers and the Fed.
- **Term deposits (agreed 2026-12-02): a note issued by the bank to the customer,** "bank X pays the
  holder 1,050 at height H", an ordinary note with the bank as issuer.
  1. **Offers on chain:** the bank posts its term offers (`TERM_OFFER`: term in blocks, rate, minimum
     amount; for example 10,000 blocks at 3%, 50,000 at 4%, minimum 100). It changes or withdraws them
     at will; notes already issued keep their terms.
  2. **Opening without the bank signing each time:** the customer accepts an offer by paying in (prime
     units to the deposit address, or from their checking balance); in the same transaction the chain
     issues the note on exactly those terms.
  3. **The rate is fixed at opening,** unlike a checking account, whose rate the bank may change after
     notice.
  4. **One payment at maturity** (principal and interest) by default; coupon schedules if the bank
     offers them.
  5. **No early withdrawal by right;** that is what lets the bank lend the money (reserves on term
     deposits are 0%, parameter 45). The holder can **sell the note** (term notes are transferable, like
     negotiable certificates of deposit, unlike checking money) or ask the bank to **buy it back** at a
     price the bank sets.
  6. **At maturity** the bank pays the holder by height H, by default into the holder's checking account
     at the bank, or to any address the holder names. **Automatic renewal** at the bank's offer of that
     time, if chosen at opening.
  7. **Not paid on time:** the note is overdue; the Fed pays the holder from the bank's reserves and the
     bank is frozen, as for checking accounts.
  8. **Protection:** the liquidity rule counts term notes falling due soon, so the bank must hold enough
     before a wave of maturities; deposit insurance, once built, covers term deposits too.
- **The bank's liabilities are computed:** sight notes outstanding are its demand deposits; term notes
  its term deposits. The reserve rule (parameters 44, 45) and the prudential rules apply to them. A
  proof of liabilities for deposits is no longer needed.
- **Takeovers:** the deposit asset and the term notes pass to the buyer with the bank; no customer list
  is needed.
- **Privacy:** amounts and holders are public on the testnet (level 1, as agreed); at launch, hidden
  amounts with proofs (level 2) cover notes and so deposits.

### Deposits, reserves and the Fed's view (2026-11-27)

**Partly superseded on 2026-12-02 by "Deposits are notes" above:** customer balances are no
longer kept inside the bank. Kept for the reserve, freeze and Fed rules, and for history.

**Principle (the founder, 2026-11-27): the protocol sets the rules for banks; banks build
their own software.** As with mining clients, we specify what the chain checks (bank
registration, address roles, the reserve rule, the proof of liabilities, settlement) and
provide a **reference banking setup** (bank mode of the reference client, a sample
customer app) as an example only. Customer apps, online banking, interest schemes and
internal ledgers are each bank's own choice. **On chain, per bank and per proof interval:
one transaction with a 32-byte fingerprint of the customer balances and their total.**
The balances themselves never leave the bank.

**Proposed: a thin bank layer on chain,** changing "banking is client side only"
(2026-11-25) to: deposits, reserves and the loan register are on chain; rates, credit
checks and customer service stay in client apps.

- **Bank addresses by role (2026-11-27, the founder's design).** A bank registers its
  addresses at its validator, each with one role:

  | Role | In | Out | Counts as |
  |---|---|---|---|
  | **deposit** | from customers | to customers | in = deposit, out = withdrawal |
  | **operations** | loan repayments, FX purchases, income | loan payouts, FX sales, costs | bank's own business |
  | **reserve account at the Fed** | from the bank | released by the Fed under the rule below | reserves, held by the Fed |
  | **cash** | units backing notes the bank bought | units returned when notes are redeemed | cash vault (cash is a separate design) |

  Transfers between one bank's own addresses are internal and change no total.
  **Deposit total per bank** = everything customers sent to its deposit addresses minus
  everything sent back, plus interest the bank credits (posted as one total per proof interval,
  not per customer). Inflows to operations addresses from outside must name a loan
  number or an FX trade; untagged inflows count as deposits, so a bank cannot hide
  deposits in operations.
- **Privacy this gives:** the chain sees a customer's deposit and withdrawal (address and
  amount). In between the money is mixed with all the bank's money, and only the bank's
  books say whose it is. The bank collects the ring income on everything it holds and
  pays customers what it promised, which can match or beat the holder yield because the
  bank also lends.
- **Every withdrawal is on chain (the founder, 2026-11-27),** whole or partial, whether
  paid to an address or in cash: a withdrawal to an address is the transfer itself; a
  cash withdrawal is a record by the bank with the amount and the hash of the customer's
  signed instruction. Cash deposits are recorded the same way. The deposit total is
  therefore exact at every block, not only at each proof.
- **Proof of liabilities (agreed 2026-11-27, required):** every proof interval (parameter
  48, counted in blocks; not the 100-block epoch) the bank publishes
  a fingerprint of all customer balances, keyed by customer key, that adds up to a total.
  The chain stores the fingerprint and the total; **the total must equal the chain's
  deposit total**, which closes the fake-withdrawal gap (a "withdrawal" to the bank's own
  address lowers the chain total but not what customers are owed). Each customer's app
  checks only its own entry. The full list stays with the bank and goes to the Fed only
  if the bank fails. A missing proof or a mismatch freezes new deposits and reserve
  releases until fixed.
- **Interbank settlement:** a payment from a customer of bank A to a customer of bank B
  is booked by the two banks and settled once per proof interval, netted, from A's reserve account
  to B's (as through Fedwire). The chain sees only "A → B: net amount", which lowers A's
  deposit total and raises B's.
- **Reserves are held by the Fed (decided 2026-11-27).** Each bank has a **reserve
  account** at its validator: a protocol account with no private key, so no single key
  can be stolen. Only two things move it: a release to the bank's deposit address that
  leaves the rule intact (checked by the chain), or a quorum decision of the validators
  (for example to pay depositors of a failed bank).
  - **Rule:** reserves ≥ ρ · demand deposits + ρ_term · term deposits. **The reserve
    ratio is a policy tool of the Fed** (agreed 2026-11-27; parameters 44 and 45, voted
    like any parameter). **Starting values (agreed 2026-12-01): 10% on demand deposits, 0% on
    term deposits;** with capital ratio k = 8% and leverage ratio ℓ = 4% (parameters 57, 59). Below 100%, banks lend from demand deposits and so create deposit money;
    the other prudential rules below then carry the safety.
    A deposit must be matched by the bank's transfer to its reserve account within a
    grace period (a parameter); until then the bank can move nothing else out.
  - **Withdrawals:** the bank pays from its deposit address; if short, it asks for a
    release, which the chain allows when the rule still holds after the withdrawal.
  - **Income on reserves (agreed 2026-11-27):** reserves are primes and earn ring income, which the
    Fed collects. The Fed pays the bank interest on reserves at a voted share of it
    (100% at first) and keeps the rest: the Fed's own interest-on-reserves lever and a
    source of validator income.
  - **Failure:** the Fed already holds the reserves, so it can pay a failed bank's
    depositors directly, from the bank's proof of liabilities.
- **Withdrawal claim and freeze (agreed 2026-11-27).** A customer whose signed withdrawal
  is not paid can file a **claim on chain**: the signed request plus their entry in the
  bank's last proof of liabilities, checked against the stored fingerprint. If the bank
  does not pay within N blocks (parameter 50), the Fed pays the customer from the bank's
  reserve account and **the bank's addresses are frozen.**
  - **What can be claimed:** the claimant's balance in the bank's last proof of
    liabilities (the claim is signed by that entry's key) **plus deposits sent from the
    claimant's address to the bank's deposit addresses since that proof** (visible on
    chain), so a customer who deposited after the last proof is covered too.
  - **Rebuttal by the bank:** withdrawals paid to the claimant since the proof (on chain,
    counted automatically), or the customer's own signed instructions since the proof.
    Every customer instruction (withdraw, pay, transfer) carries a sequence number and the
    balance after it, signed by the customer; the proof of liabilities records each
    entry's sequence number, so a newer signed instruction with a lower balance beats an
    old proof. A rebutted claim is cancelled.
  - **Against spam:** a claim deposit (parameter 52), refunded when the claim is paid and
    given to the bank when it is rebutted; a minimum claim amount (parameter 53); one
    open claim per key.
  - **Freeze triggers:** an unpaid claim past N; a missing or mismatched proof of
    liabilities; reserves below the rule after the grace period.
  - **Frozen means:** nothing leaves the bank's deposit, operations or cash addresses
    except payments to customers (withdrawals and claims); new deposits to a frozen bank
    are invalid, so nobody pays into it by mistake; incoming loan repayments are still
    accepted. The reserve account pays claims only.
  - **Unfreezing:** automatic once the cause is fixed (claims paid, proof posted, reserves
    restored), or by a validator quorum.
  - **Wind-down:** if the cause is not fixed within M blocks (parameter 51), a validator
    quorum winds the bank down: the Fed pays every customer in the last proof of
    liabilities from the reserves, then from the bank's other addresses, and the bank
    loses its status.
  Term deposits that may be lent out until a deadline are an option for later.
- **Loans are promissory notes** (see "Loans as promissory notes" below; this replaces
  the earlier loan register). Notes a bank holds are its loan book, visible on chain;
  overdue notes are computed by the chain.
- **The Fed's view is computed, not reported:** every bank's balance sheet (deposits by
  type, reserves, primes, ring bonds, loans, arrears) follows from the chain at every
  block, a live Call Report. Hidden bad loans are impossible for registered loans; an
  unregistered loan makes the bank look poorer. Fake loans to the bank's own addresses
  remain: borrower acknowledgement, attestation, examination and loss of bank status
  answer them, as in the US.
- **Privacy (agreed 2026-11-27):** the Fed sees totals per bank, the depositor sees their
  own balance. **Names are not required by the protocol** (decided 2026-11-27): an account
can be just a key; a bank collects names only if its services or its country require
it (unsecured loans, dollar desks). The
  role addresses above give this without new cryptography; this replaces the earlier
  plan of hidden amounts with proofs. A shielded pool (hidden parties and amounts, with
  ring income paid to the pool's public totals) stays a later option. Cash is separate.

### The bank protocol, phase 1 (agreed 2026-12-03)

**Transport:** TCP with the N1 frame format (length, type, payload) and a new range of message types for
banks. Each bank lists its **endpoint** (host:port) in its bank record; a follower lists all active banks
and their endpoints, so wallets find banks from the chain.

**Identity (the record built 2026-12-17, bank transaction Service, kind 12; see [reference-bank.md](reference-bank.md)):** the bank record also lists a **service key**, a hot key used only to sign the service's
answers (the owners' control stays offline). On connecting, the bank sends `BANK_HELLO` (bank ID,
service key, protocol version, features), signed; the client checks it against the bank record on
chain, so nobody can impersonate a bank.

**Messages** (public information only, so no encryption yet):

| Request | Answer |
|---|---|
| `INTERBANK_RATES` (added 2026-12-05) | the rates at which the bank lends and borrows between banks, by term, signed |
| `PRICES` (added 2026-12-05) | the bank's current buy and sell price per pair, with the largest amount at each, signed; live prices never go on chain |
| `QUOTE_REQUEST` (currency, buy or sell, amount) | `QUOTE`: price, amount, valid until height H, quote ID, signed by the service key |
| `TERM_OFFERS_REQUEST` | the bank's current term offers, signed |
| `FX_ORDER` (the quote, the customer's prime address, their address on the other chain) | `ORDER_ACK`: order ID, a fresh deposit address on Bitcoin or Tron, the memo to use, expiry; signed |
| `ORDER_STATUS` (order ID) | waiting, received or paid, with the transaction IDs on both chains |
| any | `REFUSED` with a reason |

Limits per client (requests per second, open connections), as on the public port (N3).

**How far a signed quote is enforced (corrects 2026-12-03 earlier):** a signed quote is about 3.4 KB and
the chain cannot see Bitcoin or Tron, so the chain cannot check a quote inside a trade or force a payout.
- **The trade is its own record, `FX_TRADE` (2026-12-05; replaces the 64-byte memo, which could not
  also hold the currency and amount the chain needs):** see "FX details".
- **Disputes:** if the bank does not honour a quote, the customer posts `FX_DISPUTE` on chain with the
  full signed quote and the other chain's transaction ID. Observers check the other chain and confirm in
  their checkpoints; confirmed and unpaid, the bank's FX is frozen and the dispute is public.
- Fully trust-free trades come later with hash-lock swaps.

**Consensus never depends on a bank's server** (above).

**Later phases:** phase 2, private requests (account opening, balances, a customer's own orders), needs
encryption (TLS with a hybrid post-quantum key exchange) and requests signed by the customer's key;
phase 3, whatever else banks offer.

### Exchanges through banks (noted 2026-12-03; details later)

**No listing is needed at launch:** banks' FX desks are the way in and out. If primes are later listed on
an exchange (for example Binance), **a bank is the middleman**: the exchange never runs our software.
- The bank runs everything on our chain and gives the exchange an API, as custodians do for exchanges
  today.
- **Deposits:** users send primes to the exchange's address at the bank with a memo carrying their
  exchange ID (the T1-0 memo); the bank reports each deposit to the exchange. **Withdrawals:** the
  exchange instructs the bank, which pays the user's address.
- **Custody, not a deposit (proposed):** the exchange's primes stay its own, in addresses the bank
  operates for it; they are neither the bank's assets nor its debts, so a bank failure does not touch
  them. A small public record may show which addresses a bank operates for which client.
- An exchange may also become a bank itself.

### The FX desk (agreed 2026-12-02: the simple model first)

**Banks trade their own bitcoin; they do not hold customers' bitcoin** (the founder, 2026-12-02).
- **Crypto only (the founder, 2026-12-02):** the desk trades primes against bitcoin, dollar
  stablecoins (USDT, USDC) and other crypto; no fiat dollars or bank transfers.
- **First pairs (the founder, 2026-12-03): BTC and USDT on Tron.** Tron is where most everyday USDT
  transfers happen (about a minute to final, roughly $1–2 per transfer, paid in TRX). Other networks
  (USDC on Ethereum or a cheaper Ethereum network) can be added later. The desk always names the
  network, so nobody sends to the wrong one. Known risk: Tether can freeze any address.
- **Banks run their own services (agreed 2026-12-03, the founder: the organic path).** Each bank runs its
  own TCP service speaking a standard PrimeChain **bank protocol** (the N1 frame format, with new message
  types), at an endpoint listed in its bank record. Wallets, observers, explorers and validators reach any
  bank through it, the same way for every bank.
  - **First use, live FX prices:** a wallet asks for a price and gets a **quote signed with the bank's
    service key**. The customer keeps it as evidence; the trade links to it on chain (see "The bank
    protocol, phase 1" for how far it can be enforced).
  - **No prices on chain (2026-12-05, replaces the earlier `FX_QUOTE`):** live buy and sell prices come
    from each bank's service (`PRICES`); the public price history is the chain's record of actual
    trades (`FX_TRADE`). See "FX details".
  - **Consensus never depends on a bank's server:** validators may query banks (for example to look at
    quotes), but a block is valid only by what is on chain and signed. A bank's service being down or
    slow can delay its customers, never the chain.
  - **Later uses:** term offers, account opening, order status, and whatever else banks offer, as further
    message types.
- **What the bank runs:** a follower with the index (T1a); a Bitcoin node (pruned) or a trusted service;
  Tron access (a node or a service such as TronGrid) and a wallet holding USDT plus TRX for fees; a hot
  wallet for daily trades and the bulk kept offline; a fresh deposit address per order; the reference
  desk tool. **On our chain:** `FX_TRADE` and `FX_FILL` ("FX details").
- **Customer sells BTC:** the customer sends BTC to the bank's bitcoin address; the bitcoin is now the
  bank's own; the bank pays primes from its operations address (or credits the customer's checking
  account), tagged as an FX trade.
- **Customer buys BTC (the reverse):** the customer pays primes to the bank; the bank sends BTC from its
  own holdings to the customer's bitcoin address.
- **The rate is each bank's own:** a buy and a sell price, from the bank's service; the gap is the
  bank's margin, and FX can be a large part of a bank's income, as at the many small desks of pre-euro
  European banks (the founder, 2026-12-05). Customers compare banks through any wallet or web page
  that asks every bank's `PRICES`, or use their own bank's app.
- **Trust:** whoever pays first trusts the other side (the customer sending BTC, or the bank when it
  sends BTC first). Every quote and trade is public, so a bank that cheats is seen. Trust-free trades
  come later with hash-and-time-locked swaps.
- **Foreign currencies (agreed 2026-12-03): BTC and USDT are treated as our foreign currencies, like
  ordinary currencies under Basel, not as Basel's crypto category.** They count at market value, and the
  bank's open position is limited. This supersedes "BTC does not count" (2026-12-02).
  - **Which currencies, decided by validators:** a currency (with its network, such as USDT on Tron) can
    be traded at a desk only once validators approve it by vote. To start: BTC and USDT on Tron.
  - **The position, computed by the chain:** every `FX_TRADE` and `FX_FILL` carries the currency and
    amount of the other leg; per bank and currency, position = bought − sold. Nothing is reported.
  - **The price, from actual trades (2026-12-05, replaces valuation at posted quotes):** holdings are
    valued at the volume-weighted median price of all banks' FX trades in the last day (parameter 89),
    counting only trades of at least parameter 88; never the last trade, so a few odd trades cannot
    move it. With no such trades in the day, observers attest a reference price from the banks'
    `PRICES` answers in their signed checkpoints.
  - **The limit:** net open position (the larger of all net long and all net short positions, in prime
    value, as in Basel's shorthand method) ≤ 20% of capital (parameter 85). An FX trade that would breach
    it is invalid: the chain refuses its prime leg. Trades that reduce the position are always allowed.
  - **Holdings checked by observers:** the bank registers its bitcoin and Tron addresses on chain;
    observers attest their balances in signed checkpoints (by hand at first). If holdings fall short of
    the position, the bank's FX is frozen and its currency counts as zero until fixed.
- **Only an FX desk: no deposits in other currencies (the founder, 2026-12-02), if ever.** Customer
  bitcoin in custody ("BTC at bank X") and bank-issued currency tokens are not planned. Trust-free
  hash-lock swaps remain a later option.

### FX details (agreed 2026-12-05)

**A dealer market, not an exchange (the founder, 2026-12-05).** Each bank runs its own desk with its own
prices; there is no shared order book, which would make the banks' desks redundant. This is also how
foreign exchange works today: customers choose a dealer.
- **Limit orders,** if a bank offers them ("buy me 0.1 BTC if your price reaches X"), are that bank's
  own service, held by it, not a shared book.
- **Customers bring their own address.** A customer makes their key with their own wallet; a bank never
  creates keys for customers (that would be custody of their keys). A bank may hand out a wallet app,
  but the key is made on the customer's device.

**The quote** (bank protocol, signed by the service key):
- quote ID (the hash of its contents), pair (currency and network), side, price, amount, all-in (no
  other fees), valid until a height;
- **validity is the bank's choice;** about 8 blocks (a minute) is the advice, since crypto prices move
  fast;
- **the price is locked when the customer's payment is first seen** on the other chain (broadcast on
  Bitcoin, in a block on Tron) before expiry, not at final confirmation.

**Two records on chain:**

| Record | Signed by | Fields | Effect |
|---|---|---|---|
| `FX_TRADE` | the payer of primes (bank or customer) | pair, side, the other leg's amount, quote ID, the other chain's transaction ID (zero if not yet paid), the prime transfer (when the bank pays, since 2026-12-17: the amount only, and the chain takes the primes from the operations addresses, as for settlements) | moves or locks the primes; updates the bank's position |
| `FX_FILL` | the bank | the `FX_TRADE` it fills, the other chain's transaction ID | records the bank's payment on the other chain |

**Customer sells BTC (or USDT):**
1. Quote and `FX_ORDER`; the bank answers `ORDER_ACK` with a fresh address and an expiry.
2. The customer pays; the bank sees the payment before expiry.
3. The bank waits for confirmations (its policy; the advice: 1 for small amounts, 3 for large; Tron
   about a minute).
4. The bank pays the primes in an `FX_TRADE` naming the Bitcoin or Tron transaction. The bank is long
   the currency; a trade that would breach the 20% limit is refused, so the bank checks before quoting.
- A payment that arrives late or for another amount: the customer chooses a refund (minus the network
  fee) or the bank's new quote, within parameter 86.

**Customer buys BTC (or USDT):**
1. Quote; the customer pays primes in an `FX_TRADE` they sign. **The primes are locked,** not yet the
   bank's.
2. The bank sends the currency and posts `FX_FILL` with the transaction ID within parameter 86 (about
   30 minutes). The bank is short; a fill that would breach the 20% limit is refused.
3. **The primes go to the bank after the dispute window** (parameter 87, about 6 hours) unless the
   customer posts `FX_DISPUTE`. With no `FX_FILL` by the deadline, the customer takes the primes back.
- A confirmed dispute returns the primes and freezes the bank's FX (observers check the other chain).

**What the bank chooses for itself:** quote validity, confirmations, sizes, and its hot wallet (the
advice: about a day's volume hot, the rest offline). Hot and cold addresses are all registered, and
observers attest the total.

**Public price history:** the explorer shows recent `FX_TRADE`s per pair and per bank, with the price
implied by the two amounts: real trades, not posted intentions. No prices are posted on chain; a
reference quote every 30 minutes would cost each bank about 300 KB a day in signatures.

**Two kinds of depositors (agreed 2026-11-27):**

1. **On-chain depositors** (for example a miner) deposit micro-units. The chain sees the
   deposit transfer, then only the bank's own activity. Hiding the entry as well is a job
   for the privacy layer.
2. **Off-chain depositors** bring bitcoin, USDT or other crypto (no fiat, 2026-12-02); the
   customer never appears on chain. Order:
   - **Testnet:** the bank converts at its **FX desk** (sells micro-units from its own
     stock at its quoted price) and records a micro-unit deposit. No protocol change.
   - **Next (not planned since 2026-12-02: only an FX desk, see "The FX desk"):** **bank-issued tokens** (for example "Bank X USD", "Bank X BTC"), backed 1:1:
     a new asset type on the ledger, with proof of backing (BTC from the bank's public
     bitcoin addresses, dollars by attestation). Micro-units and tokens can then be
     exchanged on chain, with banks as market makers.
   - **Later:** direct cross-chain swaps (hash and time locks on both chains).

**Model** (`experiments/lending/deposits.py`): a bank with 600M own units, 400M demand and
600M term deposits, 300M ring bonds; loans at 12% with 5% defaults; the Fed lends at 5%
against ring bonds with a 30% haircut. Return on capital is 13% at full reserve and 15%
at 0%. A run of 80% of demand deposits in five days needs no Fed help at full reserve,
100M at ρ = 50%, 193M at 20%, and exhausts the discount window at 0%. Paying 5% on term
deposits costs about 3 points of return. Off-chain consumer loans and the borrower's
currency risk: `experiments/lending/offchain_loan.py`.

### Onboarding a bank (agreed 2026-12-01)

**Automatic, with no vote (the founder, 2026-12-01).** A bank needs no one's approval; it needs
only to meet the rules, which are the same for every bank. This supersedes "registers its addresses
at its validator" above: with the regional model dropped (2026-11-30), a bank registers with the
system, not with one validator.

1. **`BANK_FOUND`** (a chain record, one transaction): the bank ID (the hash of the record), an
   optional name, the **founders**, the **charter** (below) and the **role addresses**: deposit,
   operations and cash, any number of each.
   - **Founders:** one or more addresses, each with a **contribution** (for example A 400 P,
     B 350 P, C 250 P). Every founder signs, and the contributions move into the bank's operations
     addresses in the same transaction: all of it happens or none of it does, so no founder pays in
     while another backs out. The **total** must reach the minimum capital; no single founder must.
     One founder is the case of a group of one.
   - **Every listed role address signs it**, so no bank can claim another person's address (whose
     incoming payments would then count as deposits).
   - An address belongs to at most one bank, in one role.
2. **All validators check it** like any transaction: the signatures, that no address is taken, and
   that the contributions reach the **minimum capital** (parameter 83). That is the only admission
   requirement: no deposits are needed.
3. **Registered:** the bank is visible on chain for a waiting period (parameter 84) before it may take
   deposits, so anyone can look at it first. The owners may already lend the bank's own capital by
   buying notes (anyone may buy notes).
4. **Active,** automatically when the wait ends: the chain creates its **reserve account** (keyless,
   its ID derived from the bank ID); deposits count toward its deposit total; the reserve rule and the
   prudential rules apply; proofs of liabilities are due every interval. The ratios bind once the bank
   uses other people's money (deposits, its own notes, Fed loans); lending only its own capital, it
   cannot lend more than it has.

**Owners and the charter (agreed 2026-12-01, the founder's idea: founding together). Voting is by
shares (the founder, 2026-12-01; no one-member-one-vote option).**
- **Ownership table on chain:** each founder receives shares in proportion to their contribution;
  anyone can see who owns the bank.
- **The charter,** chosen at founding and enforced by the chain:

  | Rule | Choices | Default |
  |---|---|---|
  | **Voting** | by shares, always | — |
  | **What passes** | a share of the votes | more than half; two thirds to close the bank |
  | **New members** | allowed or not, at what price | allowed, at the book value per share |
  | **Leaving** | redeem shares at book value, with notice, only if the bank still meets the minimum capital and the ratios afterwards | allowed, with notice |
  | **Selling shares** | transferable or not | not transferable at first: ownership changes only by joining and leaving |

- **The owners together are the control key:** an owner action (change addresses or operators' keys,
  admit members, pay out profits, close the bank) is valid when signed by enough owners under the
  charter. Everyday work (deposits, notes, FX) is done by the operators' role addresses.
- **Profits** are paid by shares; each payout is checked
  against the minimum capital and the ratios, so members cannot drain the capital.
- **Owners take the first loss:** a loss reduces the capital, the owners' shares, before it can reach
  any depositor.

**Later changes:** `BANK_UPDATE` (add or remove addresses, change operators' keys) is signed by the
owners under the charter and takes effect after notice. Leaving pays customers out first. Freezing and wind-down are
as above.

**Validators have no say over who becomes a bank;** they only enforce the rules. A change of the
minimum capital applies only to new registrations (parameters are never retroactive).

### The Fed fund: banks buy Fed shares (agreed 2026-12-01)

Since the validators' issuance share was dropped (2026-11-25), the Fed has no income of its own. **Its
money comes from shares that banks buy (the founder, 2026-12-01)**, as member banks buy stock in the
real Fed.
- **The Fed fund** is a keyless protocol account, moved only by the chain's rules.
- **Fed shares:** at founding a bank subscribes for Fed shares worth a share of its capital and pays part
  in, into the Fed fund (parameter 43: 6% subscribed, half paid in, as at the Fed). The subscription is
  recomputed when the bank's capital moves (as in "Membership stock" below). The shares are held at
  par, cannot be sold, and are refunded when the bank leaves; they pay a capped dividend from the Fed's
  income. They are held in the system, not in one validator (the regional model was dropped).
- **The fund lends** to banks (the discount window, with notes) and receives the interest.
- **The Fed's cut of the income on reserves (agreed 2026-12-01):** the Fed keeps 10% of the ring income
  earned by reserves and pays 90% to the banks as interest on reserves (parameter 47), so its fund grows
  beyond the shares.
- **No money creation (decided 2026-12-01):** the Fed lends only what its fund holds; it never creates
  units (option B above is dropped).
- **Banks nominate board members (agreed 2026-12-02):** when a board seat comes up (`next-plan.md`:
  7 seats, 14-year terms), banks nominate candidates, weighted by their Fed shares. Who confirms the
  nominees is open (proposed earlier: the observers, who have no money stake in policy).

### The discount window (sketch agreed 2026-12-05)

**Bagehot's rule (1873):** in a crisis, lend freely, at a penalty rate, against good collateral. Ours
follows it within one limit.

1. **A limited purse (the founder, 2026-12-05):** the Fed lends only what the Fed fund holds (paid-in
   Fed shares, the Fed's 10% of reserve income, interest earned). It never creates units and does not
   lend out banks' reserves, so one bank's failure never lands on the others. **If the fund is empty,
   the Fed cannot rescue anyone.** The purse is filled by the Fed tax and all protocol income
   (decided 2026-12-12, see "The Fed tax and infrastructure pay" below).
2. **Borrowing, one transaction signed by the bank only (`FED_BORROW`);** the fund is keyless, so the
   rules decide, not a person:
   - the bank pledges eligible notes to the fund (`NOTE_LIEN`);
   - the bank issues its own short note to the fund;
   - the fund pays the bank the pledged notes' value (their remaining payments) minus the haircut.
3. **Rules, set by the board's vote (parameter 49):**
   - **rate:** above market rates, a penalty, so the window is a last resort;
   - **haircut:** by kind of note (for example 30% ring-secured, 20% guaranteed by another bank);
   - **eligible notes:** not overdue, maturing soon, and not issued by the borrowing bank's own
     addresses;
   - **term:** short (for example up to 30 days);
   - **limit per bank:** in proportion to its Fed shares, so no bank drains the fund.
4. **Repaid:** the bank pays its note; the liens on its pledged notes are released. **Not repaid:** the
   pledged notes pass to the fund automatically and their payments flow to it; the bank is overdue to
   the Fed and frozen (parameters 50 and 51).

**What the protocol needs:** the note table, `NOTE_LIEN` and the fund's balance (all existing); one new
transaction, `FED_BORROW`, with eligibility checked from the note table and the bank records; and the
automatic transfer of pledged notes on default.

### Interbank lending (sketch agreed 2026-12-05)

1. **Unsecured:** bank A buys bank B's short note (the overnight market, like US fed funds). For A an
   asset with a low risk weight (20%, as Basel for claims on banks); for B a debt in its book.
2. **Secured (repo):** A lends against notes B pledges (`NOTE_LIEN`, haircut agreed between them); if
   B defaults, the pledged notes pass to A automatically.
3. **Lending reserves:** a bank with reserves above its requirement lends the surplus to a bank that is
   short: the reserve balance moves from A to B at the Fed together with B's note to A, in one
   transaction. Reserves go where they are needed without the Fed lending anything, which spares the
   limited purse.
4. **Large exposures:** A's total loans to and notes of B, at most 25% of A's capital (Basel's
   large-exposure rule, parameter 90), checked when a note is bought or pledged, so one failure does not
   topple the next bank.
5. **Rates offered over the bank protocol (the founder, 2026-12-05):** each bank may publish the rates
   at which it lends and borrows between banks (`INTERBANK_RATES`, signed, as `PRICES` for FX); deals
   are made bank to bank, and only the note and the payment go on chain.
6. **A reference rate from the chain:** the volume-weighted median rate of short interbank notes over
   the last day, computed from the note table: like SOFR or the former LIBOR, but from actual loans, not
   from what banks report. Floaters may use it as their index.

**Default:** an ordinary overdue note; A takes the loss or the pledged notes. If B is frozen, A's claim
joins B's wind-down after depositors.

**What the protocol needs:** notes, liens, bank records and reserve balances (existing); the paired
reserve move with a note; the exposure check; the reference rate computed from the note table; and the
`INTERBANK_RATES` message on the bank protocol (off chain).

### Deposit insurance (agreed 2026-12-02: designed now, built after the testnet)

Like the FDIC, but paid for by the banks and never backed by new money.
- **The insurance fund:** a keyless protocol account.
- **Premiums:** every proof interval each bank pays a share of its deposits into the fund, computed by
  the chain. The share is **risk-based**: higher for lower capital and leverage ratios and for overdue
  notes, so insured banks still pay for their own risk.
- **Payout, automatic:** when a bank is wound down and its reserves and other assets do not cover its
  customers, the fund pays each customer the shortfall, **up to a cap per customer key**, directly to
  the entries of the bank's last proof of liabilities.
- **Target size:** a share of insured deposits (the FDIC aims at about 1.35–2%). Until it is reached
  the fund only grows.
- **Limits, stated openly:**
  - without names the cap is per key, so large depositors could split across keys; banks may limit it;
  - a failure larger than the fund is paid pro rata from what the fund holds, since nothing creates
    money (the FDIC has a government credit line; this fund does not).
- **Numbers** (premium rates, the cap, the target) are parameters, proposed from testnet data.
- **Later:** the same fund machinery may serve crypto-security insurance (below).

### Bank software is the bank's (agreed 2026-12-05)

**The founder, 2026-12-05:** the banking client, the software a bank runs to manage itself (customers,
deposits, loans, the FX desk, its TCP service), is **the bank's responsibility**. The protocol defines
only the on-chain records and the bank protocol messages. We provide **reference tools**: a reference
bank management app (internal books built from the chain, the bank protocol service, the FX desk tool),
so a new bank can start with it and replace any part.

### When a bank fails (agreed 2026-12-05: learned on the testnet)

**The founder, 2026-12-05:** build the banks first, run them, and decide what happens when banks fail
from what we see, at the protocol level.
- **From the start (consensus rules, not client features):** the freeze (parameters 50 and 51: a bank
  that misses a withdrawal deadline can take no new deposits and make no new loans), and every claim on
  the chain's books (deposits and loans as notes, reserves at the Fed), so nothing needs retrofitting.
- **On the testnet:** several banks, some made to fail on purpose (a run on deposits, defaulted loans, an
  FX loss); first in the model (`experiments/lending/deposits.py`), then on chain.
- **Before mainnet:** the wind-down, meaning who is paid in what order, designed from what the testnet
  shows. Starting proposal: insured depositors, other depositors, other creditors (interbank, bonds),
  owners last.

### Prudential rules for banks (agreed 2026-11-27)

**All the usual measures of bank safety, enforced by the chain from chain data.** Both
sides of a bank's balance sheet are on chain, so the chain computes them at every block:

- **Assets:** units at the bank's addresses, its reserves at the Fed, notes it holds
  (overdue notes at a reduced value, below).
- **Liabilities:** the deposit total, notes the bank issued, loans from the Fed.
- **Capital** = assets − liabilities.

| Measure | Rule | Real-world model |
|---|---|---|
| **Capital adequacy** | capital ≥ k · risk-weighted assets. Weights by asset: units and reserves 0%, notes guaranteed by another bank 20%, notes secured by a ring lien 50%, unsecured notes 100%, overdue notes 150% | Basel capital ratio |
| **Leverage** | capital ≥ ℓ · total assets, without weights | Basel leverage ratio |
| **Reserves** | reserves at the Fed ≥ ρ · demand deposits + ρ_term · term deposits | reserve requirement |
| **Liquidity coverage** | liquid assets (units, reserves, Fed-eligible notes after haircut) ≥ what can leave within N blocks: demand deposits × a run-off share, plus term deposits and the bank's own notes falling due within N blocks | Basel liquidity coverage ratio |
| **Stable funding** | notes held with long maturities are funded by deposits and notes issued with long maturities, within a limit | Basel net stable funding ratio |
| **Concentration** | all notes issued or guaranteed by one address ≤ c · capital; all liens on one ring likewise | large-exposure limit |
| **Overdue notes** | counted at a falling value: for example 50% after a short grace, 0% later | loan-loss provisions |

**Enforcement, in steps** (like US "prompt corrective action"): a bank below a measure
cannot buy new notes or pay out its own profits; well below, its addresses are frozen
(the freeze rules above); if not fixed in time, it is wound down. Everything is computed,
so no bank reports and every customer and the Fed see the same figures.

**Limits:** concentration is per address, and a borrower can use many addresses; banks
judge that risk themselves. With low reserves, the withdrawal claim is no longer fully
covered by reserves at the Fed; a run beyond them is covered by the discount window up to the
Fed fund, then by the freeze and wind-down (customers paid from the bank's reserves and other assets),
or by a deposit insurance fund paid by banks (open). The Fed never creates units (2026-12-01).

All numbers are parameters (D20); their values are open and a later model will propose
ranges.

### Loans as promissory notes (agreed 2026-11-27)

**The founder's idea: a loan is a promissory note (veksel), not an entry in an account.**
An address signs a promise to pay; the note is a signed object that can be held, passed
on, pledged and paid. Lending tied to accounts (schedules, balances, arrears inside bank
ledgers) is avoided: the chain records signed promises and payments, which fits
cryptography, and banks decide prices and whom to trust.

| Transaction | Signed by | Effect |
|---|---|---|
| `NOTE_ISSUE` | issuer (the borrower); optionally a guarantor (aval); the first holder if a price is paid | a promise to pay the holder on a **schedule** (below): issuer, schedule, first holder; optional collateral (a `RING_LIEN` naming the note); **optional price,** paid by the first holder to the issuer in the same transaction |
| `NOTE_ENDORSE` | current holder; the buyer if a price is paid | passes the note to a new holder, with or without recourse (an endorser "with recourse" pays if the issuer does not); **optional price,** paid by the new holder in the same transaction |
| `NOTE_LIEN` | holder and lender | pledges a note: the holder keeps it, but it passes to the lender if the secured debt is not repaid by its deadline (used for the Fed's discount window) |
| `NOTE_PAY` | issuer (or anyone paying on the issuer's behalf) | pays the current holder what is due; the note closes after its last payment. Paying early or in part is allowed |
| (computed) | — | a payment unpaid at its height is **overdue** (the old "protest"), visible to all; the holder may claim any collateral and call on endorsers with recourse and guarantors |

**Schedules (the founder, 2026-11-27): notes are not only discount notes.** Three types,
computed by the chain from the note and chain data, so no outside price feed is needed:

1. **Discount (zero-coupon):** one payment of A at H. Interest is the discount.
2. **Fixed schedule:** a list of (height, amount): a **coupon bond** (coupons, then the
   principal), an instalment loan (equal payments), or any fixed plan.
3. **Floater:** principal P, payment heights, and each payment = P · (index + spread) ·
   period, with the principal at the end. **The index is one of the protocol's own
   rates:** the Fed's discount rate (parameter 49) or the holder yield measured on chain
   over the last N blocks. A floater issued today pays more if the Fed raises rates.

Endorsing passes all remaining payments. Splitting coupons from principal (stripping),
calls and conversions can be added as types later.

- **A loan = buying a note.** For a discount note the bank pays 1,000,000 for 1,060,000
  at H; for a coupon note or a floater it pays about face value and collects the coupons.
  Prices and rates are the market's; the protocol only computes what is due and when.
- **One instrument for every loan:** consumer loans (unsecured notes), mortgages on rings
  (note plus lien), interbank loans, and the Fed's lending.
- **The discount window is literal:** banks sell or pledge eligible notes to the Fed with a
  haircut (parameter 49). The Fed decides eligibility by vote: for example notes with a
  ring lien, notes endorsed by a bank, short maturities.
- **A bank's loan book is computed, not kept:** all open notes held by any of the
  bank's registered addresses, however they arrived (issued to the bank when someone
  borrowed, bought from another holder, or endorsed to it). They leave the book when paid
  or sold; pledged notes stay in it, flagged. **Notes the bank issued** (its bonds, or
  term deposits written as notes) are its borrowing. The Fed sees both sides, with
  maturities and overdue payments, at every block. No bank role or address is needed for
  notes: banks matter only at the discount window.
- **Credit history without names:** each address's record of paid and overdue notes is
  public, so a good payer borrows more cheaply even pseudonymously; a new address has no
  history.
- **Who may use notes (agreed 2026-11-27): anyone** may issue, hold and endorse notes
  (a miner, a shop, a ring founder; person-to-person lending). **Banks** are the main
  buyers and guarantors (a bank co-signing a note makes it as good as the bank: a
  banker's acceptance, for a fee). **Only banks can take notes to the Fed,** and the Fed
  decides which notes are eligible (for example guaranteed by a bank or secured by a
  ring lien). Lending outside banks, "shadow banking" in the US, is fully visible here.
- **A note is abstract (as a veksel):** it says who pays, how much, when, and to whom
  (the holder's address), never why; the underlying deal stays between the parties.
  **Payments go to the address that holds the note at that block,** nowhere else.
- **Delivery versus payment:** with a price, the note and the money change hands in one
  transaction signed by both sides, or not at all, so neither side has to go first.
  Without a price (credit for goods, a note issued to oneself for sale later) only the
  note moves.
- **Note ID and payments:** a note's ID is the SHA3-256 hash of its issue record (issuer,
  schedule, first holder, collateral, and a nonce so that two equal notes differ).
  `NOTE_ENDORSE` and `NOTE_PAY` name the note by its ID. A payment carries the ID and the
  amount only; **the chain routes it to whoever holds the note at that block**, so the
  issuer never needs to know who holds it after endorsements, and a payment cannot reach
  a former holder. The amount is applied to the oldest unpaid instalment first.
- **Where notes live:** note actions are transactions in main-chain blocks; open notes
  form a table in the state (issuer, holder, schedule, paid so far, next payment due),
  committed by `finance_root` in every header; overdue status is computed from the
  table and the height; fully paid notes leave the table, and their history in old
  blocks is the issuer's credit record.
- **Cryptography:** the chain's own ML-DSA-65 signatures and SHA3-256 hashes; no issuing
  key, no blind signatures, no contracts. Signatures can be pruned after finality (D15).
  Later, with the STARK proofs of the post-quantum cash: portable credit history across
  addresses, hidden amounts on consumer notes, identity attestation without names.
- **Notes are not money:** they do not count in the supply, and nobody must accept them.
  An issue fee (as for any transaction) limits spam. Who stands behind an address is the
  lender's business; the protocol does not ask.

### Notes, part 1: as built (2026-12-06)

Code: `NoteTx` in `next/include/primechain_next/model.hpp`, the table in `notes.hpp`, the rules in
`next/src/engine_notes.cpp`; tests `next_notes` and `next_net_index`.

- **One transaction, `NOTE` (wire type 40), three kinds:** issue, endorse, pay. The signer pays the fee
  and uses its nonce sequence (shared with transfers); at most parameter 8 waiting and per block, as
  transfers. Applied after the ring payees.
- **Amounts** are micro-units of main-chain primes, paid in any mix of primes (as the wallet pays).
- **Issue:** a schedule of 1 to 600 payments (height, amount), heights increasing, the first after the
  issuing block: one payment is a discount note, several a coupon bond or instalments. Optional price,
  paid by the first holder to the issuer in the same transaction; then the holder signs too.
- **Endorse:** only the holder; to another address; with or without recourse (the endorser is listed and
  answers if the issuer does not pay); optional price, paid by the new holder, who then signs too. The
  endorsement states what the note has been paid so far, and is refused if that changed before it was
  included, so a buyer never pays the price of a note that was paid down in the meantime (review,
  2026-12-06). The wallet reads it from the follower and shows the buyer what is still owed.
- **Pay:** anyone; the money goes to whoever holds the note at that block, the oldest payment first;
  early and partial payment allowed, more than is still owed refused. Fully paid notes leave the table.
- **Overdue** is computed: a payment due at or before the current height and not covered.
- **Note ID** = SHA3-256 over the issue's signed payload (unique by the issuer's nonce).
- **State:** the open notes are committed by the header's `finance_root` (zero while none is open, so
  older blocks keep their hashes) and by the state root; snapshots carry them. Blocks, consensus values
  and snapshots without notes keep their old encoding.
- **Two signatures:** the holder's key is not in the signed payload (it is added at co-signing and must
  be the key of the holder's address), so the signer signs first and the holder second.
- **Follower query:** `NOTES_REQUEST` (type 65): one note, an address's notes, or all; in pages (at most
  100 notes or about 2 MB, with a cursor), so notes issued to an address unasked cannot block its answer.
- **Wallet:** `note-issue`, `note-endorse`, `note-pay`, `note-cosign` (a priced issue or endorsement:
  the signer writes a file, the holder co-signs and sends it), `notes`. **Explorer:** `note ID`, notes in
  `block --full`.
- **Not yet:** floaters, guarantors (aval), liens on rings, note series, claims on endorsers with
  recourse (listed only), bank sight notes (M3).
- **Known limit, before main net:** the table's root is cached and recomputed only after a change, but
  is still a hash over every open note, and dry runs copy the table. Fine for the testnet; before main
  net the table becomes a journaled heavy member with an incremental root, and open notes get a bound
  (per issuer, or a deposit).

### Banks, part 1: as built (2026-12-06)

Code: `BankTx` in `next/include/primechain_next/model.hpp`, the table in `banks.hpp`, the rules in
`next/src/engine_banks.cpp`; test `next_banks`. Agreed sketch: 2026-12-06 ("ok. lets do banks").

- **One transaction, `BANK` (wire type 41), four kinds:** found, redeem, settle, reserve. The signer pays
  the fee and uses its nonce sequence; at most parameter 8 waiting and per block. Applied after the notes.
- **Found (`BANK_FOUND`):** founders with contributions (main-chain primes; they move to the first
  operations address in the same transaction), at least one deposit and one operations address, an
  optional name. The first founder signs and pays the fee; every other founder and every role address
  co-signs (the wallet passes one file around; the last co-signer sends it). The contributions together
  must reach parameter 83; an address has a role at one bank at most. Shares = contributions; the
  charter is the agreed default for every bank (more than half passes, two thirds closes, new members at
  book value, leaving with notice, shares not transferable). Bank ID = SHA3 over the signed founding.
- **Waiting, then active:** deposits are refused until parameter 84 blocks after the founding block.
  The reserve account is the keyless address `pcrs1_...` derived from the bank ID; nobody holds its key,
  so only the chain pays out of it.
- **Deposits:** a transfer of main-chain primes to an active bank's deposit address credits the sender
  that much "deposit at bank X"; the primes are the bank's. A bank's own role addresses cannot deposit
  with it (a soft rule: primes passed through another address still count; nothing is created by it,
  since every deposit is backed by primes paid in); a transfer to a waiting or frozen bank's deposit
  address is refused.
- **Redeem:** a customer turns in deposits and names any payee; a redemption is pending until settled,
  due within parameter 50 blocks.
- **Settle:** an operations address pays a redemption, exactly its amount, to the payee. Since bank
  drill fix 5 (2026-12-16) it names no money: the chain takes the amount from the bank's operations
  addresses (in role order, arrested ones left out), so a redemption of any size is one transaction.
- **Reserve:** an operations address moves primes into the reserve account.
- **The deadline:** in the first block after a redemption's deadline the bank is frozen (no new
  deposits) and the reserve account pays the payee what it holds, oldest deadline first; what it does
  not reach stays owed, paid by the bank (which can still settle) or from the reserve when the bank moves
  primes into it, and in any case retried every 100 blocks (so unpaid redemptions cost nothing between).
- **State:** the banks and pending redemptions are committed with the notes by `finance_root` (zero
  while there are neither notes nor banks) and by the state root; snapshots carry them.
- **Follower query:** `BANKS_REQUEST` (type 66): one bank or all (paged), an address's deposits, the
  pending redemptions. **Wallet:** `bank-found`, `bank-cosign`, `bank-redeem`, `bank-settle`,
  `bank-reserve`, `banks`; depositing is `transfer` to the deposit address. **Explorer:** `bank ID`,
  bank transactions in `block --full`.
- **Different from the agreed design, for part 1 (open to change):**
  - deposits are kept per customer in the bank's record, not as a "deposit at X" asset in the asset
    ledger: they are not transferable, so nothing needs the ledger yet, and the wallet shows them with
    `banks`;
  - roles are deposit and operations; the cash role, `ACCOUNT_OPEN`, beneficiaries and deposits the
    bank credits itself (cash, FX desk) come later;
  - a frozen bank cannot be unfrozen yet, and the reserve account cannot be drawn by the bank: both
    are Fed questions (below).
- **Not yet:** interest on deposits, term offers (term deposits are M2 notes the bank issues), the
  reserve ratio, owner votes and the charter's choices, the Fed fund and Fed shares, the prudential
  ratios, the discount window, the FX desk.
- **Fed questions found while building (2026-12-06), for the founder:** who unfreezes a frozen bank;
  who covers what the reserve does not reach; when a bank may draw on its reserve account (all four
  answered below); whether the Fed board may object to a bank during its waiting period.
- **Answered (the founder, 2026-12-07):**
  - **Unfreezing:** a frozen bank unfreezes automatically once everything it owes is paid; the Fed
    board may also unfreeze it by vote (once the board exists).
  - **The discount window stays open to a frozen bank,** and to a bank before its deadline: it may
    borrow (`FED_BORROW`, "The discount window" above) to pay its redemptions, avoid the freeze, or
    unfreeze.
  - **Who covers a shortfall, in order:** (1) borrowing from other banks: the bank issues a note to a
    lending bank, which pays primes into its operations account (an ordinary priced M2 note; each
    lender decides, also for a frozen bank); (2) the discount window, if it has eligible notes, at a
    penalty rate; (3) its reserve account; (4) its own capital: the chain takes the rest from its
    operations account, so owners lose before customers; (5) a Fed deposit fund that every bank pays
    into, covering each customer up to a limit (starting value 10,000 P per customer per bank);
    (6) anything beyond that stays owed by the bank. Part 2 adds notes signed by a bank's role
    addresses as the bank, and a published interbank rate (the average on bank-to-bank notes) for the
    board to watch. Steps 3 and 4 come with banks part 2; step 5 needs the Fed fund.
  - **Drawing on the reserve account:** a bank may withdraw freely as long as the reserve stays at or
    above its required level (parameter 44, ρ = 10% of its customers' demand deposits, set by the
    board's vote); a frozen bank cannot withdraw at all: its reserve is kept for its customers.
  - **No veto on new banks:** the Fed board cannot object to a bank during its waiting period
    (parameter 84). Becoming a bank stays automatic ("nobody approves it"). The waiting period is
    public notice, plus the chain's own checks before activation: the bank still holds its minimum
    capital, and no founder is a role address of a frozen bank. The board acts on banks only through
    rules that apply to all (reserve ratio, haircuts, minimum capital), never case by case.
  - **Interest on sight deposits:** each bank sets its own yearly rate (a transaction signed by its
    operations address; 0% for a new bank); the Fed steers it only through interest on reserves
    (parameter 47). A rise applies at once; a cut is announced and applies only 1,000 blocks later
    (a new parameter), and a newer announcement replaces a waiting one. The bank's entry shows the
    current and announced rate, and the wallet warns a customer whose bank has a cut coming, so they
    can redeem in time (the deadline, parameter 50, is well inside the notice). Every 100 blocks the
    chain credits interest to each customer's deposit balance: what the bank owes grows, no primes
    move, and the reserve requirement applies to the larger total. Term deposits are notes the bank
    issues, with the rate in the note.

### Founding a bank with many primes (found in the testnet 3 drill, 2026-12-15; for the next reset)

**The problem.** `BANK_FOUND` moves each founder's contribution in the founding transaction, and one
payment carries at most 256 assets (`kMaxNoteMoney`; 64 before 2026-12-27). Every prime is its own asset and a holding of one
prime is at most about 1 P (a miner's share of one prime's reward is about 0.5 P). So one founder can
contribute about 32 to 64 P, and the minimum capital of 1,000 P (parameter 83) needs 16 to 32 founders
who all co-sign. On testnet 3 the drill founders held 1,100 P each in about 2,200 primes and could not
found a bank. The unit tests passed because they use large holdings.

**The change (agreed 2026-12-15).** Capital is paid in before the founding, not inside it:

1. Founders move their capital to the bank's first operations address with ordinary transfers, as many
   as they need.
2. `BANK_FOUND` declares the founders and their shares (an amount each, no money list), the role
   addresses and the name; every founder and role address co-signs, as now.
3. At `BANK_FOUND` the chain checks that the operations addresses together hold at least the declared
   total in main-chain primes, and that the total reaches parameter 83. The Fed shares' paid-in part is
   taken from the operations addresses (it may span many primes: the chain picks them, as a reserve
   move does), and the activation check stays as it is.
4. Shares are the declared amounts. Primes at the operations address before the founding belong to the
   bank from then on; what founders paid in is not tracked per prime.

This changes which blocks are valid, so it waits for the next testnet reset (no activation heights).
Until then the drill runs with parameter 83 lowered to 30 P by a validator vote on testnet 3.

**Built 2026-12-16** (`BankFounder.share`; `engine_banks.cpp`; test `next_banks`). As built: a founder
who is also an operations address needs the fee beside the capital; the Fed shares are taken from the
operations addresses in role order; `wallet bank-found` checks the operations addresses' holdings first
and says to pay the capital in.

### Banks, part 2, first batch: as built (2026-12-07)

Code: the same files (`BankKind::Release`, `BankKind::Rate`, `Engine::bankStep` in `engine_banks.cpp`);
test `next_banks`. Built from the founder's answers of 2026-12-07 above ("please start").

- **Two new kinds of `BANK`:** release (5) and rate (6), each signed by an operations address.
- **Release:** primes move from the reserve account back to the signer, refused while the bank is
  frozen or if what stays is below parameter 62 (ρ, 10%; the design's parameter 44) of the bank's sight
  deposits, rounded up; redemptions not yet paid count as deposits here (review 2026-12-07).
- **Rate:** a yearly rate in basis points, 0 to 100%; 0% for a new bank. A rise (or the same rate)
  applies at once and drops an announced cut; a cut applies at the first 100-block boundary at least
  parameter 61 blocks away (1,000; the design's parameter 91), and a newer cut replaces a waiting one.
  `banks` shows the rate and an announced cut; a customer with deposits there sees a NOTE with the
  height and the blocks left.
- **Interest:** at every block divisible by 100 the chain credits each customer's deposits with one
  period's interest at the bank's rate (a year is 4,204,800 blocks, one every ~7.5 s; rounded down),
  then applies a cut that is due. Deposits made during a period earn from the next one (they are kept
  as "fresh" until the boundary; a redemption takes fresh deposits first), so depositing just before
  a boundary earns nothing. Interest stops crediting a customer above 2^100 micro-units (an overflow
  guard, far beyond any real balance).
- **Overdue redemptions:** paid from the reserve account, then from the bank's operations addresses in
  founding order (its own capital); what both do not reach stays owed and is retried every 100 blocks or
  when the bank moves primes into its reserve.
- **Unfreezing:** a frozen bank unfreezes as soon as none of its redemptions is past its deadline (by
  settling them, or by the deadline step paying them in full). If the reserve and capital pay in full
  in the same block, the bank is frozen and unfrozen in that block. Redemptions not yet due do not keep
  a bank frozen.
- **Activation checks:** at the end of the waiting period (parameter 84) the chain checks that the
  bank's operations addresses together still hold parameter 83 in main-chain primes and that no founder
  has a role at a frozen bank; if not, it checks again every 100 blocks, at most 10 times in all
  (review 2026-12-07: banks that never pass must not cost every block forever); after that the founders
  found the bank again. Until it passes the bank takes no deposits. The bank record now carries `active`, the rate, an announced cut and the fresh deposits.
- **Query and clients:** `BANKS_REQUEST` answers carry the rate and an announced cut. Wallet:
  `bank-release --bank ID --amount X`, `bank-rate --bank ID --rate PCT`. Explorer: the new kinds in
  `block --full`.
- **Open, for later batches:** the Fed deposit fund, the discount window, notes signed as the bank
  (interbank borrowing) and the interbank rate; a board vote to unfreeze; owner votes.

### Banks, part 2, second batch: as built (2026-12-07)

Scope agreed 2026-12-07: automatic reserves, the Fed fund with Fed shares, notes signed as the bank, the
discount window; deposit insurance stays after the testnet.

- **Automatic reserves (the founder, 2026-12-07: "deposit reserve is made automatically with the
  reserve ratio"):** when a deposit arrives, the chain moves ρ of it (parameter 62, at the value in
  force at that block, rounded up) from the deposit address to the reserve account in the same
  transaction. At every 100-block boundary, after interest, the chain tops the reserve up to ρ of the
  deposits plus unpaid redemptions from the operations addresses; if they cannot fill it the bank is
  **short**: it takes no deposits until the reserve is back at ρ (a reserve move by the bank clears it
  at once, or the next top-up). Short is not frozen. The grace period (parameter 46) is no longer
  needed.
- **The Fed fund:** the keyless address `pcfd1_...` (`fedFundAddress()`); only the chain pays out of it;
  anyone may send primes to it.
- **Fed shares:** at `BANK_FOUND` the chain moves the paid-in half of the subscription (parameter 63, 6%
  of the capital, so 3%, rounded up) from the first operations address to the Fed fund; the bank record
  keeps it as `fed_shares`. The activation check counts it as capital. Refund on leaving and the
  dividend come with closing and the Fed's income.
- **The discount window (numbers agreed 2026-12-07), two new kinds of `BANK`:**
  - **borrow (7):** an operations address of an active bank pledges 1 to 64 notes it holds and borrows
    an amount. Each note must be open, not overdue, not already pledged, end within parameter 68 blocks
    (30 days), not be issued by the borrowing bank, and **have another bank answering for it** (the
    founder, 2026-12-07, after review: otherwise a bank could pledge a note it wrote from a fresh key and
    walk away): its issuer or an endorser with recourse has a role at a different bank that is active,
    not frozen and shares no owner with the borrower. It counts at what it still owes less 20%
    (parameter 66; parameter 67, the 30% for other notes, is unused). The amount must be at least
    parameter 70 (1 P) and fit the pledged value, the bank's limit (parameter 69: 10 x its paid-in Fed
    shares, open loans and the new loan's interest included) and what the fund holds; a bank has at most
    16 open Fed loans. Rate: the discount rate below, fixed at borrowing; since 2026-12-17 a loan owes
    simple interest for the blocks used, at least for parameter 77 (11,520 blocks, a day) or its term if
    shorter. Open to a frozen bank. Loan ID = SHA3 over the signed
    borrow.
  - **repay (8):** an operations address pays exactly what is owed to the fund; the pledges end. As a
    settlement (fix 5), it names no money: the chain takes it from the operations addresses.
  - **Pledged notes** cannot be endorsed; payments on them still go to the holder (the bank).
  - **Not repaid (rules of 2026-12-17, after the second bank drill):** in the first block after the deadline
    the chain takes what is owed from the operations addresses, never from the reserve account. If that
    covers it, the loan closes, the notes stay the bank's and nothing freezes. Otherwise the bank is
    frozen, interest goes on, the chain tries again every 100 blocks, and the open pledged notes pass to
    the loan's own keyless account (`pcfl1_...`). What is paid on them there goes to the fund each block, up
    to the debt: only money received counts, ring units at face value. Paid in full, whoever paid: notes
    still open go back to the address that pledged them, money above the debt to the first operations
    address, and the bank unfreezes if nothing else is overdue. A note whose ring is at auction passes
    when the auction is over. Code: `defaultFedLoans`, `closeFedLoan`; test `next_banks`.
    **Open:** a note held by a keyless account cannot claim its pledged ring, as nobody signs for it.
- **The interbank rate:** every priced note issued by one bank's role address to another bank's is a
  sample, unless the two banks share an owner: the yearly rate it implies (price to total over the time
  to its last payment, capped at 1,000%). The chain keeps the latest 16; the rate is their **median**
  (0 while there are none). **The discount rate** is that plus parameter 64 (2%), at least parameter
  65 (5%) and **at most four times it (20%)** (the founder, 2026-12-07, after review: a few cheap notes
  must not set the Fed's rate). `banks` shows both rates and the open Fed loans.
- **Wallet:** `fed-borrow --bank ID --notes ID[,ID] --amount X`, `fed-repay --bank ID --loan ID --query
  PATH`. Explorer: the new kinds in `block --full`.

### The FX desk: as built (2026-12-07)

Scope agreed 2026-12-07 (cash stays after the launch): `FX_TRADE` and `FX_FILL` with locks, the position
limit, disputes recorded only, a simple desk tool. Three new kinds of `BANK`:
- **fx-trade (9):** pair (currency: BTC or USDT on Tron, fixed until governance, T2), side (seen from
  the customer), the other leg's amount (in satoshi or micro-USDT), the quote's hash, and the primes.
  The bank must be active and not frozen; a bank does not trade with its own role addresses.
  - **The customer sells** the currency: an operations address pays the primes to the customer's
    address at once, naming the customer's Bitcoin or Tron transaction. The bank goes long.
  - **The customer buys:** the customer signs; the primes are **locked** at the keyless FX account
    (`pcfx1_...`). At least parameter 74 (10 P); at most 256 open locked trades per bank and 4 per
    customer at one bank (review 2026-12-07: else anyone could fill a bank's slots with tiny trades).
- **fx-fill (10):** an operations address names the bank's payment on the other chain within parameter 72
  (240 blocks, about 30 minutes); the bank goes short. The primes go to the bank's first operations
  address when the dispute window, parameter 73 (2,880 blocks, about 6 hours), ends undisputed. With no
  fill by the deadline the primes go back to the customer. **A fill with no transaction is a refund:**
  the primes go back at once (any time), and a counted fill is undone; undoing an undisputed fill must
  pass the position limit (review 2026-12-07), a disputed one can always be refunded.
- **fx-dispute (11):** the customer disputes a filled trade within the window, with evidence (the signed
  quote, at most 8 KB): the primes stay locked until the bank refunds; who settles a dispute is decided
  later, when observers can check other chains. A customer can also dispute **without a locked trade**
  (they paid the currency and the bank never paid primes), naming the currency, the quote and their
  payment. Both are public; the second kind is shown apart, as **unverified claims**, since anyone can
  post one (review 2026-12-07). Nothing freezes automatically yet.
- **The position limit:** per bank and currency, net = bought − sold. Valued in primes, the larger of
  all net longs and all net shorts (Basel's shorthand) must stay within parameter 71 (20%) of the
  bank's capital (the founders' contributions). A trade or fill that would breach it is refused; one
  that reduces the currency's net position is always allowed.
- **The valuation price (the founder, 2026-12-07):** per currency, the median of the latest 16 trades of
  at least parameter 74 (10 P), across all banks, in primes per whole coin; a trade with a customer who
  is a role address of a bank sharing an owner is not counted. **Against manipulation (the founder,
  2026-12-07, after review; a bank could otherwise trade with fresh keys of its own at any price):**
  only settled trades count (a customer's sale when the bank pays; a customer's purchase when its
  dispute window ends, never a refunded one); a bank holds at most 2 of the 16 samples (its newest
  replaces its oldest); once there is a price, a sample must lie within half to double it. No minimum
  bid-offer spread: prices are each bank's own (the founder, 2026-12-07). **Before a currency has any priced
  trade,** a bank's open position in it is limited by amount: parameter 75 (1 BTC) and 76 (100,000
  USDT). Parameter 89 (a day's window) is not used.
- **The desk tool (wallet):** `fx-quote` (the bank signs a quote with an operations key: bank, currency,
  side, primes, amount, valid to a height; its hash is the quote ID), `fx-buy` (the customer locks the
  quoted primes), `fx-pay` (the bank pays a selling customer), `fx-fill`, `fx-refund`, `fx-dispute`
  (the quote is the evidence) and `fx-orders` (open trades with their stage, positions, valuation
  prices). Someone at the bank checks Bitcoin and Tron by hand. `banks` shows each bank's positions and
  disputes; the explorer shows each trade with the price it implies (the public price history).
- **Later:** the bank's own network service (`QUOTE_REQUEST`, `FX_ORDER`, `PRICES`), observers checking
  the bank's holdings, settling disputes and freezing the bank's FX, new currencies by validator vote,
  hash-lock swaps.

### Public debt: note series (2026-11-27)

**The founder's idea: an issuer writes a note to itself and investors buy in.** For a
public issue, one note is not enough: many investors buy parts. A **note series** is one
issue divided into equal units.

- `NOTE_SERIES_ISSUE`: issuer, schedule per unit, number of units (for example 1,000 units
  of 1,000,000 face), optional collateral and guarantor; all units start with the issuer.
- **Investors buy units** with endorse-and-pay transactions, in any number of units, from
  the issuer (the offering) or from each other later (the secondary market).
- **One payment for the whole series:** the issuer pays the total due to the series, and
  the chain divides it among the holders by units held at that block. Units still held
  by the issuer receive nothing and can be cancelled.
- **Overdue** applies to the whole series. Claiming the collateral is decided by holders
  of a majority of the units, and the proceeds are shared by units (open: whether a
  trustee address may act for the holders).
- **Uses:** a ring founder raising money against future ring income, a bank issuing
  bonds, a company or a person borrowing from many lenders, and later perhaps the Fed's
  treasury. The series's price is the market's; its schedule, payments and holders are on
  chain.

### Liens on rings (proposed)

The one protocol piece lending needs. A ring record already has a payee and a reserved
lien field (R6, `rings-design.md`). Proposed ring-record transactions on the main chain:

| Transaction | Signed by | Effect |
|---|---|---|
| `RING_LIEN` | payee and lender | records lender L, amount X, deadline H and the lien type; may name a promissory note it secures (then the note's holder is the lender) |
| `RING_LIEN_REPAY` | payee | pays L what is still owed (in the same transaction) and ends the lien |
| `RING_LIEN_CLAIM` | lender | valid only after H with X not repaid: L becomes the payee |

Lien types:

1. **Mortgage (default):** the payee keeps the founder income; the ring is only locked.
2. **Income repays (annuity):** from the next block the founder income goes to L until X
   has reached L, then back to the payee automatically (computed from the rows, R13).

Rules: while a lien is active the payee cannot change without the lender's signature, so a
pledged ring cannot be sold; one lien per ring at first.

**Owner, not payee (correction 2026-12-05):** since leasing (below), a ring has an owner and a payee.
`RING_LIEN` is signed by the **owner** and locks ownership (no sale, no new lease without the lender);
the payee, and so the income, is untouched by a mortgage.

**The mortgage keeps the rents with Alice, with an assignment of rents (agreed 2026-12-05).** As with
land: the borrower keeps possession and the income while she pays; the lender holds only the right to
take the ring. From commercial property comes a middle step before foreclosure:
- **Paid on time:** the income goes to the payee (the owner, or her tenant during a lease).
- **Overdue:** the lender may switch the 15% payee share to itself (`RING_LIEN_RENTS`, signed by the
  lender, valid only while a payment of the secured note is overdue). It counts toward the arrears, and
  the income returns to the payee automatically once they are paid.
- **Still unpaid at the deadline H:** the lender takes the ring (`RING_LIEN_CLAIM`).
- **A leased ring:** the tenant keeps the income for the lease (sale does not break a lease); the
  assignment then covers the rent Alice receives, if it is paid on chain (details in the mortgage
  walk-through).
- The lender keeps only what is owed: anything above the arrears stays the payee's. Rates, schedules, haircuts and
loan books stay in client apps; the chain only records the lien. This is a ring record,
not bank logic, so it fits "banking is client side" (2026-11-25).

### A mortgage on a ring, step by step (sketch agreed 2026-12-05)

**Level of detail (the founder, 2026-12-05):** general rules for on-chain transactions like these, enough
to be sure they work in our protocol; the details are refined later.

1. **Borrowing, one transaction:** Alice (the ring's owner) and bank B sign together: `NOTE_ISSUE`
   (Alice's promise, for example 12 monthly instalments, with B as first holder), the price (B pays
   Alice), and `RING_LIEN` (ring R, mortgage type, the note's ID, grace period G). All or nothing.
   The chain checks the owner's signature, no other lien and no conflicting lease or annuity, B's funds,
   and B's capital rules after the loan (k and ℓ). The lien follows the note: whoever holds the note is
   the lender.
2. **Paying:** `NOTE_PAY` as for any note; Alice keeps the ring's income meanwhile.
3. **Late:** the payment is overdue, visible to all. The lender may take the income until the arrears
   are paid (`RING_LIEN_RENTS`, above).
4. **Alice can always** repay in full, or sell the ring herself with the sale and `RING_LIEN_REPAY` in
   one transaction (the buyer gets the ring free of the lien, the bank its money, Alice the rest).
5. **Claim, after a payment has been overdue longer than G** (G chosen in the lien, at least 30 days by
   protocol): `RING_LIEN_CLAIM`, signed by the lender, **starts an auction**, not a seizure.
   - The auction runs a fixed period (for example a week); bids are in primes, locked when made.
   - **The lender may bid the debt itself** without paying (a credit bid).
   - **Proceeds:** the lender gets what it is owed, **Alice gets any surplus.** Below the debt, the
     lender takes it all and the rest remains Alice's unsecured, overdue note.
   - No other bid: the lender wins with its credit bid, takes the ring, and the debt is cancelled.
   - Why: a 10,000 P ring is not lost over a 1,000 P debt, and lending a little against a valuable ring
     in hope of a late payment does not pay.

**No smart contracts:** each step is a fixed transaction type with one rule for everyone, checked by every
validator from the chain's own state (the note table, the ring record, the height), versioned as any
protocol change (D12). Banks choose prices and terms, not code.

**What the protocol needs** (all deterministic, from state already committed in each block): the ring
record's owner, payee and lien fields; the open-note table with overdue status (`finance_root`); one new
state item, an open auction (ring, lender, debt, end height, best bid and bidder, locked funds); and the
transactions `RING_LIEN`, `RING_LIEN_RENTS`, `RING_LIEN_REPAY`, `RING_LIEN_CLAIM` and `RING_BID`, the
auction closing by rule at its end height.

### Ring mortgages, part 1: as built (2026-12-12, for the testnet 3 drill)

Built as a second version of the note transaction (`NOTE`, wire type 40), so that borrowing stays one
transaction (step 1 above) and version 1 notes encode exactly as before.

- **Pledge:** a version 2 `NOTE_ISSUE` may name `lien_ring` and `lien_grace` (1 block to a year). The
  issuer must be the ring's payee (owner = payee until leasing is built), and the ring must not be
  pledged already. The note's holder is the lender, so the lien follows the note when it is endorsed.
- **While the lien stands** the ring's payee cannot be changed by `RING_PAYEE` (no sale).
- **Paying:** `NOTE_PAY` as before. Paid in full: the lien ends. A payment that leaves nothing overdue
  gives the income back to the owner.
- **Claim:** a version 2 note of kind 4 (`NOTE_CLAIM`), signed by the holder, naming the note and the
  ring, valid only while a payment is overdue.
  - Within the grace (the oldest unpaid payment fell due at most `lien_grace` blocks ago): the ring's
    payee becomes the holder, who receives its income; the lien and the note stand.
  - Past the grace: the holder becomes the payee for good; the lien ends and the note leaves the table,
    settled by the ring.
- **State:** a lien table (ring → note, grace, owner), a light state section (tag 3), only when non-empty,
  and folded into `finance_root` only when non-empty, so earlier roots and snapshots are unchanged.
- **State checked when sent (2026-12-13):** a note transaction's state rules (the note, its holder, what is
  owed, the lien, the ring) are checked when it reaches a validator, not only at inclusion, so one that
  cannot succeed is refused with its reason. After each block, waiting note transactions the new state
  refuses are dropped. A note whose issue or endorsement is still waiting is judged at inclusion only.
- **Clients:** `wallet note-issue --lien-ring N [--lien-grace G]`, `wallet note-claim --note ID --ring N`;
  `wallet rings` shows the pledge (follower query type 67).

**Not built in part 1** (built in part 2, below, for version 3 pledges): the auction at a claim, income taken
by the lender counting toward the arrears, the 30-day minimum grace. Still open: repay-and-sell in one
transaction; owner versus payee (leasing); bank capital checks on secured notes.

### Ring mortgages, part 2: as built (2026-12-13)

The parts of the agreed sketch (step by step, above) that part 1 left out. The founder asked for them on
2026-12-13; details below were chosen to fit the sketch and the protocol, for review.

- **Versions:** the new rules apply to rings pledged by a **version 3** issue (the wallet issues version 3).
  Version 2 liens keep the part 1 rules (immediate foreclosure, income not counted), so testnet 3's earlier
  blocks, the drill's foreclosure among them, replay exactly as they were applied.
- **Grace of at least 30 days** (`kLienMinGrace` = 345,600 blocks at 7.5 s).
- **A claim past the grace starts an auction, not a seizure** (`kAuctionBlocks`, a week = 80,640 blocks). The
  lender's **credit bid** stands from the start: the debt still owed at the claim, without paying.
- **Bids:** `NOTE` kind 5 (`NOTE_BID`, version 3), signed by the bidder, naming the note and the ring, with
  the primes bid. A bid must be above the best; its primes are locked at a keyless escrow address and the bid
  it beats is returned at once. The lender may bid too: its credit plus primes. The auction's last block takes
  no bids, so the winner is known before that block's ring rows.
- **While at auction:** the note cannot be endorsed (the lender stays the lender), the ring's payee cannot
  change (the lien stands), and a second claim is refused.
- **The end** (the auction's last block): the winner becomes the ring's payee, before that block's ring rows.
  - **The credit bid stands** (no one bid more): the lender takes the ring and the debt is cancelled; primes
    the lender bid above its credit go to the owner.
  - **Another bid wins:** the lender is paid what is still owed and the owner gets the surplus, from the locked
    primes. (A bid always beats the credit bid, so it covers the debt; if income counted during the auction
    lowered the debt, the owner's surplus is larger.)
  - The lien ends either way.
- **Repaying in full during the auction** ends it: the best bid is returned, the lien ends.
- **Income the lender takes counts toward the arrears** (the assignment of rents): while the lender is the
  ring's payee (a claim within the grace), the founder share of every new row is added to the note's paid
  amount, at face value. Once nothing is overdue, the income goes back to the owner, at the next ring batch
  (before its rows) or at the end of a block without one, so rows already counted are never moved.
  **The founder shares past the debt go back to the owner** (2026-12-14): a block's rows all pay the payee
  of that block, so in the batch that pays the note off the creditor would otherwise keep more than was
  owed. The excess is moved from the creditor to the owner in the same ring units, right after the batch's
  awards. The same holds for rings diverted by an account lien. Found by the live test (a ring's backlog
  paid a 0.2 P note off in one batch). No activation heights (the founder, 2026-12-14): testnet 3 keeps the
  build it runs and gets this rule at its next reset.
- **State:** the rings pledged by version 3 issues and the open auctions, a light state section (tag 5) only
  when non-empty, folded into `finance_root` only when non-empty.
- **Policy:** the minimum grace and the auction's length are protocol values. Tests shorten them through the
  node policy, and a value other than the protocol's enters the policy digest, so the nodes of a network
  cannot disagree. (A new governance parameter would change testnet 3's genesis digest.)
- **Clients:** `wallet note-issue --lien-ring N [--lien-grace G]` (version 3, 30 days by default),
  `wallet note-claim`, `wallet note-bid --note ID --ring N --amount X`; `wallet rings` shows an auction (its
  end and best bid).
- **Tests:** `next_ring_open_auction`; `next_ring_mine_mortgage` (income counted, returned; events checked
  against the ledger every block).

**Still not built:** repay-and-sell in one transaction (the owner can repay first, then sell); owner versus
payee (leasing); bank capital checks on secured notes; a reserve price or minimum bid step (any bid above the
best is accepted).

### Account liens: arresting a defaulter's account (proposed 2026-12-13)

**Why:** the unsecured-default test on testnet 3 (`testnet3-rings-lending-drill.md`, 2026-12-13) showed
that a note without a ring pledge has no teeth. It goes overdue and stays open, visible to all, and the
holder can do nothing on chain. **The founder's question:** can the chain arrest the borrower's account
and collect on the note? It can: every note names its issuer's address, and the chain already computes
overdue status from the height.

**The term.** A note may carry an **account lien**, written into `NOTE_ISSUE` and signed by the issuer,
as a ring pledge is. The lien follows the note: whoever holds it is the creditor. Notes without the term
behave as today.

**Arrest.** From the first block in which a payment of such a note is overdue, the issuer's address is
**arrested**. No transaction starts or ends it; it follows from the note table and the height.
- **Outgoing:** the address may only pay its overdue notes (`NOTE_PAY`), and the fee for it. Every
  other spend from it is refused: transfers, prices of notes it buys, bank deposits, ring purchases,
  and endorsing away notes it holds (they are value too). It can still sign what moves no value away
  from it.
- **Incoming (the founder, 2026-12-13): every credit to an arrested address goes to collecting the note
  first, before anything else.** This covers transfers to it, ring income where it is the payee, block
  rewards, note payments it receives as a holder, and bank payouts. The chain moves the credit straight
  to the note's holder as a payment on the note, in the same block. Only what is left after the arrears
  are covered reaches the address.
- **The balance at the moment of default:** the holder sends `NOTE_COLLECT`, a note kind signed by the
  holder, naming the note. It takes from the issuer's balance up to the overdue amount, counted as a
  payment. A collect sent while nothing is overdue is refused at admission.
- **Release:** once nothing is overdue on any account-lien note of the address, the arrest ends by
  itself. Later payments that fall due may arrest the address again.

**Priority between creditors.** Several overdue account-lien notes on one address are served in order
of issue (the oldest note first), both for incoming credits and for collects. That is the same rule as a
mortgage queue: the earlier lender lent against an account that had no prior claims on it.

**Collecting only the arrears.** The lien takes what is overdue, not the whole note. Payments not yet due
stay in the schedule, so a borrower who has caught up is free again. Whether a lender may call the whole
note due (acceleration) after a long default is left open for now.

**How it meets the other liens.**
- **A ring pledge comes first for its own ring.** Income the ring lender has taken under the assignment
  of rents (`RING_LIEN_RENTS`, or a claim within the grace) never reaches the address. Only income that
  does reach it falls under the account lien.
- **Unsecured notes have no claim** on the arrested address. They are paid only from what is left after
  the account-lien notes are current.

**The honest limit.** Addresses are free. A borrower who plans to default can move value to a fresh
address before the due date, and nothing is frozen before default. The decision is deliberate: freezing
an account for the whole life of a loan would make borrowing too costly. The arrest therefore catches a
borrower who will not pay, or who is careless, and whatever the address keeps receiving: ring income,
validator and founder pay, rewards, deposits paid out. **Ring pledges stay the strong form of security,**
since ring income cannot be moved to another address. A lender can see the borrower's address, its
rings, its income and its credit record before lending, and price the loan to match.

**What the protocol needs** (deterministic, from state already committed in each block):
- the account-lien flag in the note (version 2 `NOTE_ISSUE`, alongside `lien_ring`);
- an index from address to its account-lien notes, ordered by issue, kept with the note table;
- a check at every debit of an address: if one of its account-lien notes is overdue, only `NOTE_PAY` to
  those notes and its fee pass;
- a step at every credit to an address: if it is arrested, the credit first pays the overdue notes in
  order (a note payment, recorded so explorers and wallets show where the coins went);
- `NOTE_COLLECT`, a new note kind signed by the holder.

**Clients.** The wallet shows an arrested address plainly ("arrested: 0.4 P overdue on note …; incoming
coins go to its holder first"), and warns a sender that a payment to an arrested address goes to its
creditor. `note-issue --account-lien`.

**Depends on** the stateful admission check proposed after the default test: an arrested address's
transfers must be refused when they arrive, not dropped at inclusion, or the borrower's wallet is stuck
behind them.

**Open:** acceleration after a long default; whether an account lien may also cover deposits the
borrower holds in a bank (claims on the bank, not coins in the address); a limit on how many account
liens an address may give.

### Account liens: decisions and as built (2026-12-13)

**Decided with the founder, 2026-12-13,** refining the proposal above:
- **No acceleration:** only what is overdue is collected; payments not yet due stay in the schedule.
- **Bank deposits are out of reach** for now (claims on a bank, not coins in the address).
- **At most 8 open account-lien notes per address.**
- **No `NOTE_COLLECT`: an automatic sweep at the end of every block.** Outgoing payments are blocked, so
  whatever an arrested address holds is either its balance at default or what came in since; one rule
  collects both, with no transaction and no fee for the creditor.
- **The order (the founder: "basically the smallest"):** main-chain primes before ring primes (only they pay
  fees and notes today); within each, the smallest prime first; at face value (all micro-units have equal
  value). The chain cannot see liquidity, so the order is a plain rule; smallest first hands the creditor
  the most fertile primes, one more reason to pay on time.
- **Ring income counts at face value.** Ring income is computed from the rows, not credited, so it cannot be
  swept as a balance. Instead, while the payee is arrested, the income of its rings goes to the holder of its
  oldest overdue account-lien note, and the founder share of every new row counts toward that note.

**As built** (`Engine::accountLienStep`, `updateDiversions`, `arrested` in `next/src/engine_notes.cpp`;
tests `next_account_liens` and `next_ring_mine_account_lien`):
- **Note version 3** (`NOTE`, wire type 40): an issue may set `account_lien`. Versions 1 and 2 encode as
  before.
- **Arrested:** an address with an account-lien note (held by someone else) that has a payment overdue at the
  last block applied, so from the block after the one a payment fell due in. Nothing is stored; it follows
  from the note table and the height.
- **Refused for an arrested address,** when sent and at inclusion, with the reason: transfers, ring commits,
  ring payee changes, bank transactions, note issues and endorsements, prices it would pay, and payments
  other than to its own overdue account-lien notes. A claim on a ring it holds a lien on is still allowed.
- **The sweep** (after the block's rewards and fee distributions, so they are caught too): for each arrested
  address, its overdue account-lien notes oldest first; each takes up to its overdue amount from the address's
  balances in the order above, at most 256 assets per address per block; the moves are note payments to the
  holder at that block. A note paid in full leaves the table and its liens end.
- **Ring income:** at a ring batch, before its rows are recorded, each ring whose payee is arrested (and not
  pledged by a ring mortgage, which comes first) gets the creditor as payee; after the rows, their founder
  shares are added to the note's paid amount (up to what is owed). When nothing is overdue any more, the
  payee goes back, at the next batch or at the end of a block without one. While diverted, the ring's payee
  cannot be changed and the ring cannot be pledged (the creditor cannot sell it).
- **State:** the account-lien notes and the diverted rings, a light state section (tag 4) only when
  non-empty, folded into `finance_root` only when non-empty, so earlier roots and snapshots are unchanged.
- **Follower and wallet:** the notes answer marks account-lien notes; the rings answer shows a diversion;
  `wallet note-issue --account-lien`; `wallet notes` shows "ARRESTED" while it applies; `wallet rings` shows
  where a ring's income goes.
- **Index:** the sweep is reported as sent and received changes, and the payee switch happens before the rows,
  so the follower's index stays consistent (checked block by block in the ring test).

**Not built yet:** ring income earned before the default stays in the arrested address (it is computed per
row and not listed per address, so the sweep cannot find it cheaply); it is frozen with the rest until the
arrest ends. An index of what each address is due, before main net. The arrest check scans the account-lien
notes; before main net, an index by issuer and by due height.

### Release cycles (idea, 2026-12-22; not decided)

Founder: debts released after 7 years, ring holdings returned to their founders after 49, after the
sabbatical and jubilee years of Deuteronomy 15 and Leviticus 25. Notes and questions:
[release-cycles.md](release-cycles.md).

### Leasing rings (agreed 2026-12-03)

**The founder's view:** few owners will sell a ring unless they must; renting it out is the sensible
middle way. Anyone can find a ring, but **banks are natural tenants:** they have capital, can mine, and
want steady income to match their term deposits.

**Why a tenant mines:** a ring pays only when its rows are recorded; each row's issuance goes 50% to the
miner who recorded it, 35% to holders of the main-chain prime below, 15% to whoever is the ring's payee at
that block (R11; ring records §4). A tenant that also mines a ring gets 65% of what it records; one that
popularises mining gets 15% of what others record. Rows recorded after the lease pay the owner again, so a
tenant wants the ring mined during the lease. Leases pass the reason to keep a ring mined from an idle
owner to an active tenant.

**`RING_LEASE`** (a ring record transaction), signed by the owner and the tenant: the ring, the tenant,
the end height, and the rent (an amount paid in the same transaction, and/or a rent note with a schedule).
- **Effect:** the payee is the tenant until the end height, then the owner again, automatically (a
  planned entry in the payee history).
- **Up-front rent** sells the next stretch of income while keeping the ring: cash for the owner with no
  risk of losing the ring. **Periodic rent** is a note from the tenant; if it goes overdue, the lease ends
  and the payee returns to the owner from the next block.
- **Nobody's share changes but the owner's:** miners keep their 50%, holders their 35%; the tenant gets
  the 15% for rows recorded during the lease; the owner gets the rent, then the 15% again.

**Rules:**
1. **Owner and payee become two fields** of the ring record (the same when there is no lease).
2. **Sale does not break a lease:** the owner may sell during a lease; the buyer becomes owner and gets
   the income when the lease ends.
3. **No subletting at first:** the tenant cannot reassign the income during the lease.
4. **Liens:** a lease on a mortgaged ring needs the lender's signature; an annuity lien and a lease cannot
   overlap (the same 15% cannot go to two parties).
5. **One lease per ring at a time;** ending early needs both signatures (or an overdue rent note).

## Cash (exploratory, 2026-11-23; still being thought through)

**Decided (2026-12-20, founder; replaces the RSA-first decision of
2026-11-25):** cash starts on the **STARK note pool** described below, with no
RSA stage. Reasons: it rests on hash functions only, so it is post-quantum
from the first note like the rest of Next; there is no signing key to
generate, share, break or steal, which matches keyless vaults; and no later
migration of RSA notes is needed. RSA remains only as a quantum canary
challenge (see "Puzzles and prizes"). The RSA-specific points below (key
size, threshold RSA, tranches per key, blind signing at refresh, "more spent
than signed" as the automatic freeze trigger) are kept as history and must be
restated for the pool. First step before any chain rules: an off-chain
measurement of proof size, proving time on an ordinary PC and verification
time, on one or two proof libraries.

**Earlier decision (2026-11-25, replaced 2026-12-20; it replaced the
class-group decision of 2026-11-24):** cash
starts with **RSA blind signatures, in small tranches**, with a **post-quantum
version planned later**: a STARK-based pool is the main candidate, and another
scheme may replace it if it proves better. Everything else in Next stays
post-quantum (ML-DSA).

- At least 3072 bits, following a published standard (RFC 9474, blind RSA); one
  key per series and denomination, shared so that 2 of 3 validators must sign
  (published threshold RSA). Key generation without a trusted dealer is open.
- **Cash is not post-quantum until then, and we say so.** A large quantum
  computer could forge notes; the loss is bounded by the cash outstanding
  (limit below). Payer privacy does not depend on RSA: the blinding is perfect.
- **Migration:** every note has a version and series. A post-quantum series is
  added as a new version; holders swap old notes for new ones until a deadline.
  This must happen before forgery is possible, since forged and honest RSA
  notes cannot be told apart.
- **Main post-quantum candidate: a note pool with STARK proofs** (the structure
  of Zcash's Orchard pool, without its elliptic curves). Notes are leaves of an
  on-chain hash tree. A spender proves "my note is in the tree" without showing
  which one and publishes a nullifier, so it cannot be spent twice. Fixed
  denominations, no hidden amounts. It rests on hash functions, and there is no
  signing key to break or steal. Anyone's note enters the tree when its backing
  enters the vault, so no validator signs notes.
  - Not measured yet: proof size (estimate about 100 KB, 120–150 KB for ten notes
    in one proof), proving time on a phone, verification time. Proofs could be
    pruned from storage, as signatures are (D15).
  - Counterfeiting through a flaw in the proof system would be invisible inside
    the pool, so the cash limit applies to the pool too.
  - To study first: Neptune Cash (described as private, post-quantum and built on
    STARKs; not checked by us).
- **Other candidates:** lattice blind signatures (Tanuki, Wombat), and the
  class-group action on supersingular curves (`experiments/cash_cycle/`, p = 419).
  The unknown class group of larger primes is no longer the obstacle (PEGASIS,
  2025, evaluates the action without it). Open for the curves are speed, size
  (about 70 KB per signature, our estimate), security proofs and maturity; no
  threshold blind signature from isogenies was found.

**Starting rules (2026-11-25; they replace the matching points below):**

1. Notes are unlabeled and 100% backed by units in an on-chain vault.
2. **Only banks buy notes from the vault; anyone redeems** (changed 2026-11-27).
3. Par both ways. Vault income (spin-offs) is seigniorage; backing is untouchable.
4. Anyone exchanges cash back directly on chain. Units with the fewest pending
   payouts leave the vault first ("oldest first", random and pro rata let a
   user trade barren primes for fertile ones at par).
5. Resale on chain is one atomic transaction; off chain, the receiver should
   swap at once.
6. Each note has its own one-time key that authorizes its swap or deposit (a
   bare serial can be stolen in transit).
7. Every validator checks a cash limit (raised only by vote with notice, zero
   until cash opens) and never accepts more notes of a kind than were printed.
   A kind is one series and denomination, with its own key.
8. **Tranches:** each kind also has its own small limit, so one broken RSA key
   puts only that kind at risk.
9. **Freeze:** if a kind's key is suspected broken (for example, more notes
   presented than printed), validators freeze the kind by vote. Its remaining
   backing is then paid out pro rata to the notes presented by a deadline, at most
   at par. Forged and honest notes cannot be told apart, so holders of that kind
   share the loss; no other kind is touched.

**Cash and the bank rules (2026-11-27):**

- **Vaults are keyless Fed accounts,** one per kind (series and denomination), like the
  reserve accounts; a frozen kind touches only its own vault. Ring income on the backing
  (seigniorage) goes to the Fed, as with reserves.
- **Banks buy notes** from their cash address and get units back there when they swap
  notes in. **Anyone can redeem** a note on chain directly; redemption cannot be blocked.
- **Withdrawals and deposits in cash are on chain** (see "every withdrawal is on chain"
  in the deposit rules): the bank records each one against the customer's signed
  instruction, so the deposit total stays exact at every block. The notes themselves stay
  unlinkable (blind signatures).
- **Refresh (agreed 2026-11-27):** a digital note can be copied, so whoever receives one
  should make the giver's copy worthless. Anyone holding a note can **refresh** it: one
  transaction with the old note (serial, signature, its one-time key signing the refresh)
  and a blinded new serial. The validators check the old note, record its serial as
  spent, and blind-sign the new one (2 of 3, partial signatures); the wallet unblinds it.
  Same kind and value, no units move, small fee; old and new notes cannot be linked.
  **The first spend of a serial wins** (redeem or refresh); a later one is rejected.
  Practice for receivers (not a protocol rule): banks credit a cash deposit, and shops
  deliver, only after their refresh or redemption is confirmed, so the giver's copy can
  never win. A bank recirculates deposited notes only after refreshing them. Notes taken
  offline, with no chance to refresh, are taken on trust.
- **No limit per bank** on cash held, as in the US; the risk (a broken key) is bounded by
  the total and per-kind limits whoever holds the notes. **Notes a bank holds do not
  count as reserves** (bearer notes cannot be shown to stay put); a bank swaps them for
  units to add reserves. Counting vault cash can come later.
- **No reporting of customers' cash** in the protocol; a bank whose country requires it
  does so in its own software.
- **Starting values (parameters, to be voted):** denominations 1,000 / 10,000 / 100,000 /
  1,000,000 micro-units; swap fee paid separately in units so notes stay round; each kind
  at most 1% of supply and all cash at most 5% when cash opens; backing of expired notes
  goes to the Fed treasury.
- **RSA keys:** at the testnet one party generates and splits the keys, said openly; later
  a key ceremony on chain (`ceremonies.md`).

**Freezing a kind (agreed 2026-11-27),** the emergency brake for forgery (rule 9):

- **Triggers:** (1) **proof of forgery,** automatic in the same block: the chain counts
  notes signed and notes spent per kind, and more spent than signed is proof; (2)
  **suspicion** (a leaked key, a hacked signing server, news of an attack on RSA at our
  key size): an **emergency vote** by a validator quorum, proposed by any validator,
  effective at once without the usual notice. Ending a freeze after a false alarm takes
  a normal vote with notice.
- **Redemption speed limit per kind** (for example at most 5% of a kind's notes per 1,000
  blocks): the automatic trigger fires only after the vault is drained, so the limit
  leaves a forger only a small slice before validators freeze. Refresh is not limited.
- **Effect:** no buying, refresh or redemption of the kind; a presentation window in which
  holders register their notes on chain; then the remaining backing is paid pro rata, at
  most par. Forged and honest notes cannot be told apart, so they share the loss; no
  other kind is touched. The kind's key is retired and a new series issued.
- Parameters: presentation window, redemption speed limit, emergency quorum.
- **Replaced for STARK cash (2026-12-26)** by "Claims on a closed kind" below: notes are opened, not proved.

Open: the exact limits when cash opens, distributed key generation, and a
ring founder exchanging barren primes before opening a ring (costs seigniorage
only, so it is bounded by the limit).

The model follows real currency.

- **Validators print, banks distribute.** Banks buy notes from their
  validator with reserves (labeled units), wholesale. Customers withdraw and
  deposit cash only at banks. Validators never deal with customers.
- **Notes:** unlabeled, fixed denominations, **100% backed** by labeled units
  in the issuing validator's reserve. They earn no spin-offs. The backing
  keeps earning spin-offs, and that seigniorage goes to the validator
  (dividends) and to the protocol treasury (evidence bounties).
- **Privacy, Chaum-style:** notes are signed **blind**, so neither the bank
  nor the validator can recognize a note later: RSA first, as in Chaum's 1982
  ecash (see the decision above). The planned post-quantum version hides the
  payer through a proof instead of a blind signature, if the pool is chosen.
- **Payments are off chain:** notes pass directly between wallets (QR code,
  message, NFC). On chain: issuance totals; withdrawals as account debits;
  and, at deposit or swap, the notes' serial numbers recorded as spent, so a
  note cannot be spent twice. An offline variant (Chaum–Fiat–Naor) reveals
  only someone who spends the same note twice.
- **Notes live in wallets,** like physical cash: losing an unbacked-up wallet
  loses its notes.
- **Note series:** old series must be exchanged by some block height, so
  spent-serial records can be pruned.
- **Legal tender (principle):** (1) any valid note can be **redeemed on chain
  directly** against the issuing validator's backing, so redemption cannot
  be blocked; (2) accepting cash deposits from anyone, for notes of any
  validator, is a **condition of bank status**, and refusals can be reported
  on chain.
- **Measures, at every block:** notes in validator vaults, in bank vaults,
  and with the public (M0); backing (= M0); deposits; M1 = cash + deposits.

### The STARK note pool (sketch, 2026-12-23; nothing built)

Each part says whether it is agreed or proposed. The pool itself was decided
on 2026-12-20 (top of this section).

**How it works (proposed).** One hash tree and one keyless vault per
denomination and series.

- **Note:** a secret held in a wallet. The chain stores only its commitment, a
  leaf of the tree.
- **Withdrawal:** the customer's wallet makes the note and gives the bank the
  commitment. The bank pays the units into the vault and the leaf is added.
  The bank knows whose leaf it is, but does not recognise the note when spent.
- **Spend:** a proof that "I hold a note in this tree" without saying which,
  and a nullifier, a number fixed by the note that marks it used. A nullifier
  seen before is refused. The proof is checked against one of the last N roots.
  - **Refresh:** adds one new commitment; no units move.
  - **Redeem:** names an address; the vault pays it at par.
- **What the spender signs up to is inside the proof:** the new commitment or
  the address, the denomination, series and network are public inputs, so
  nobody who sees a spend can redirect it. This replaces the one-time key
  (starting rule 6).
- **Paying someone online:** the receiver sends a fresh commitment and the
  payer refreshes straight into it. No secret changes hands, so the payer
  keeps no copy to race with. **Offline**, the payer hands over the secret and
  the receiver refreshes later, on trust until then.
- **Privacy:** a spend may be any note of its tree. A young tree with few notes
  hides little, and timing can still link a withdrawal to a quick redemption.
  A wallet must fetch all leaves (or whole ranges), never ask a server for the
  path of its own leaf, since that names the note.

**Trust in the proof system (agreed 2026-12-23).** Only the verifier guards
against forged money; a bad prover cannot create notes, but could leak a
wallet's secrets.

1. **We own a verifier in C++**, written from the papers and the library's
   specification. Library code settles format questions only. The parts known
   to go wrong are written and reviewed against the papers: every public value
   in the Fiat-Shamir hash, FRI parameters and degree bounds, and the
   constraints of our statement.
2. **Two verifiers:** ours and the library's both check each spend, and any
   disagreement refuses it. A straight port would share the original's
   mistakes, which is why ours is written separately.
3. **Attack tests, kept for ever:** corrupted proofs, proofs of false
   statements, fuzzing; all must be refused.
4. **Pinned code:** an exact commit, copied into our repository. Apache parts
   keep their notice in separate files.
5. **The prover runs in the wallet without network access,** and the parts that
   touch secrets are reviewed.
6. **Limits stay:** total and per-kind cash limits, one vault per kind, the
   redemption speed limit.

Two costs of point 2: if the library is in Rust, Rust enters the validator
build; and a disagreement caused by a harmless bug would refuse honest spends,
or split validators running different versions. Both verifiers therefore belong
to the consensus version and change together.

**Zero knowledge is a requirement, not a given (found 2026-12-23).** A STARK
shows a statement is true; it hides the secret only if randomness is mixed in
for that. Without it a spend could leak which note it is, or the secret itself.
Checked in the libraries' own pages and source:

| Library | Language | Hides the secret? | Notes |
|---|---|---|---|
| Plonky3 | Rust | yes, with its hiding FRI and the univariate STARK | audit report in the repository; active |
| Triton VM | Rust | yes, argued in its specification | a whole virtual machine, larger than we need; used by Neptune Cash |
| Winterfell | Rust | no, says so | calls itself research, not audited |
| ethSTARK | C++ | no, says so | audited, unmaintained since 2023 |
| Stone | C++ | no support found in the source | last commit 2024 |

So no C++ library we found fits. **Proposed:** measure **Plonky3** first, with
hiding on, and read Triton VM's specification for comparison. Plonky3 itself
warns that hiding commitments alone do not make a whole system zero knowledge,
so this needs its own review.

**Forgery and the freeze.** Leaves and nullifiers are public counts per tree. A
refresh adds one of each; a redemption adds only a nullifier. More nullifiers
than leaves proves forgery, but a forger can stay below that until the vault is
nearly empty, and can refresh a forged note into an ordinary one. So the
trigger comes late, as with RSA, and the redemption speed limit and the cash
limits are the real protection.

**Growth (estimates; the measurement replaces them).** With 100 KB proofs and
testnet 5's pace on 2026-12-22 (about 4,300 blocks an hour), one spend in every
block is about 10 GB a day. The per-block cap on spends must be low, and proofs
must be pruned once final (as signatures are, D15). What stays for ever is 32
bytes per leaf and 32 per nullifier before index overhead, about 64 MB per
million refreshes. Redo the validator memory audit before building.

**Decided (founder, 2026-12-23), on the proposals above and the measurement below:**

- **Hash inside the proof:** Poseidon2 for the cash tree, commitments and nullifiers
  only; SHA3 everywhere else. If the newer hash breaks, notes can be forged; the
  cash limits bound that.
- **Cash is expensive on purpose.** A spend costs every validator about 110 KB and
  up to 80 ms with two verifiers, some twenty times a transfer. Cash is for privacy
  and safe keeping; small everyday payments use transfers and bank deposits.
  1. **A fixed fee per spend,** the same for refresh and redemption, a voted
     parameter set to cover the cost, published, never raised for one person.
  2. **Stamp notes pay it:** a small denomination for fees only, bought from banks
     like any note. Each spend uses up one stamp in the same proof, so the fee
     names no account. The fee goes to the Fed fund, which pays the validators.
  3. **A cap on spends per block,** first come first served, with **a share kept
     for redemptions**, so turning cash back into units can never be crowded out.
     A fee that rises when blocks are full is left out until the testnet shows a
     need, and if added it follows a rule known in advance.
  4. **The smallest value note is many times the fee.**
- **Refreshing cannot be limited per note** without linking notes, which would end
  the privacy; price and the cap are the only limits. Daily refreshing is allowed
  and paid for; it gains nothing, since only a receiver needs to refresh.
- **Several notes per proof:** a spend proves at least a value note and a stamp
  together; batching is cheap (about 30 notes in 183 KB).
- **Notes never expire;** old series are swapped by choice. The price is that
  nullifiers are never pruned.
- **Security level: about 104 bits under the usual FRI conjecture** (ethSTARK), as
  most deployed STARKs use, said openly. The level the library proves is lower (65
  bits for the same proof). The cash limits bound the loss if the conjecture fails.

**First step:** measure one spend on a tree of depth 32, hiding on, at a stated
security level: proof size, proving time and memory on one core, verification
time, and the size of the verifier to rewrite. Off chain only.

**Measured (2026-12-23, val1, one core, Plonky3 at commit 0d803737b6).** The hash
work of one spend proved with hiding on: Poseidon2 permutations over BabyBear (16
wide), trace commitments with Keccak, FRI with a query proof of work of 16 bits.
The links between tree levels are not constrained yet, so a real spend circuit is
somewhat larger. Every corrupted proof was refused.

| Rows | Blowup | Queries | Proof | Prove | Verify | Conjectured | Proven (list decoding) | Memory |
|---|---|---|---|---|---|---|---|---|
| 128 | 4 | 50 | 135 KB | 0.13 s | 38 ms | 105 bits | 65 bits | 6 MB |
| 128 | 8 | 34 | 109 KB | 0.10 s | 19 ms | 104 bits | 66 bits | 7 MB |
| 256 | 4 | 50 | 150 KB | 0.13 s | 20 ms | 104 bits | 65 bits | 8 MB |
| 256 | 4 | 100 | 271 KB | 0.22 s | 47 ms | 104 bits | 94 bits | 8 MB |
| 1024 | 4 | 50 | 183 KB | 0.31 s | 22 ms | 102 bits | 65 bits | 19 MB |

- **Hiding sets a minimum size:** the mask must cover twice the queries plus the
  opening points, so a spend needs at least 128 rows although it uses about 34
  hashes.
- **Proving is cheap:** a tenth of a second and a few megabytes, so any phone can
  spend.
- **Size and verification are the limits:** about 110 to 135 KB and 20 to 40 ms
  per spend for each verifier, and two verifiers double the time.
- **Batching helps:** 1024 rows (room for about 30 notes) costs 183 KB, about 6 KB
  a note, but only for notes spent together by one wallet.
- **Security level, a choice:** about 104 bits rests on the usual conjecture about
  FRI (ethSTARK), which most deployed STARKs rely on; the level the library can
  prove is far lower (65 bits) unless queries are doubled (94 bits, 271 KB). The
  extension field (124 bits) caps the conjectured level.

**The full spend statement, measured the same day** (`experiments/stark_cash/`): a
value note and a stamp note in one proof, each with its nullifier, its commitment
and a path of depth 32 to its tree's root, plus the new note's commitment; the
denominations, series and network are public inputs. 69 hash rows, padded to 128.

| Blowup | Queries | Proof | Prove | Verify | Conjectured | Memory |
|---|---|---|---|---|---|---|
| 4 | 50 | 152 KB | 0.09 s | 24 ms | 104 bits | 7 MB |
| 8 | 34 | 122 KB | 0.16 s | 37 ms | 103 bits | 9 MB |

All eight attacks were refused: a different root (value or stamp), nullifier,
new note (a redirected spend), denomination or network; a corrupted proof; and a
proof made for a note that is not in the tree. Times vary by about half on val1,
which runs a validator beside the test. So one spend with its stamp costs about
120 to 150 KB and a few tens of milliseconds per verifier.

**Our own verifier, built the same day.** `docs/stark-verifier-spec.md` says exactly what
is checked; a Python reference verifier and the C++ verifier (`next/src/stark_spend.cpp`, not
yet linked into the validator) both accept the honest proof and refuse a forged one (a note
not in the tree), tampered ones and malformed files. The C++ one takes about 34 ms on val1.
The verifier key is made from a published seed, so anyone can remake it.

**Wiring cash into the protocol (decided, founder, 2026-12-23; sketch level, nothing built).**
"Cash notes" here, not the promissory notes of the lending section.

- **Three main-block transactions,** in a new `cash` list after the puzzles:
  - **Cash buy:** a bank, signed from its cash address, pays N times the denomination into a
    kind's keyless vault; N leaves are added to the kind's tree. Stamps are bought the same way.
  - **Cash refresh:** anyone, no account or signature: a proof and its public values; spends a
    value note and a stamp and adds one new leaf.
  - **Cash redeem:** the same, but the vault pays the named address at par. A bank's swap-in is
    a redemption to its cash address.
  - Both spends need: our verifier and Plonky3's to accept; each root among the last 100 roots
    of its tree; neither nullifier seen before; the kind not frozen.
- **Fee:** the stamp's value moves from the stamp vault to the Fed fund, so the fee is the
  stamp's denomination; a new fee is a new stamp series.
- **The circuit gets a public mode** (refresh or redeem). For a redemption the 8 values of the
  new note hold the payee's address instead; like every public value they are bound by the
  transcript, so the payee cannot be changed. This is part of fixing the circuit's final layout.
- **State per kind (series and denomination):** the tree's frontier (32 nodes), the last 100
  roots, the counts of leaves and nullifiers, a nullifier index in the state store, the vault,
  a frozen flag; committed under the header's reserved `privacy_root` and by the state root.
  Validators keep every leaf (32 bytes) so that wallets can fetch them all; a wallet never asks
  for the path of its own leaf. Validators need Poseidon2 in C++ for the tree.
- **Limits:** 2 spends per block, one of them kept for redemptions; proofs kept for 1,000 blocks
  (one checkpoint) and then pruned. At testnet 5's pace with every block full: 300 KB of proofs
  per block, at most about 300 MB on disk; kept for ever about 48 MB a day (two nullifiers per
  spend, with their index). The memory audit is redone with these numbers before building: done, `docs/memory-audit.md`,
  "Revisit before cash", with four findings to build in.
- **Freeze** as decided for cash (rule 9 and "Freezing a kind"): automatic when nullifiers
  exceed leaves, the redemption speed limit per kind, and an emergency vote (a new governance
  kind, CashFreeze).
- **The second verifier in the validator:** a small Rust library, verify only, built from
  vendored and pinned Plonky3 code and called from C++. Building the validator then needs Rust
  (about 10 minutes the first time at -j1 on our one-core machines). The wallet needs the Rust
  prover in any case.
- **Order of work:** the memory audit numbers; the final circuit (mode, layout); the state and
  the three transactions; the second verifier; the wallet prover; a drill on testnet 5 with
  Bank A.

**Cash step 3, the remaining details (decided, founder, 2026-12-23: all 12 accepted).** For the state and the
three transactions.

1. **Network as a field element:** n = the first 4 bytes of SHA3-256("primechain-next/cash-network"
   || network id), little endian, top two bits cleared (below 2^30, so below p). A collision between
   two networks would not let a note cross: every spend must also name a recent root of this chain's
   own tree.
2. **Kinds are opened by vote,** a new governance kind **CashSeriesOpen**: a series number (the next
   one, counting from 1), its role (value or stamp) and its denominations (at most 8). A kind is
   (series, denomination). The denomination is the note's value in micro-units, below p (about
   2,013 units), so the decided values 1,000 to 1,000,000 fit. A stamp series normally has one
   denomination, the fee. The circuit's value note must be of a value kind and its stamp of a stamp
   kind. This adds a governance kind beside CashFreeze; without it nobody can say which kinds
   exist.
3. **Which primes back a note:** a vault is an ordinary keyless account holding labeled primes.
   Cash buy pays any primes the bank chooses; a redemption pays the oldest first (in the order they
   came into the vault), so nobody picks labels out of another holder's backing.
4. **Who buys:** an active bank, signed from one of its operations addresses; no new role. A buy names
   one kind, N new leaves (at most 8 per block across all buys) and the money, N times the
   denomination, plus the usual fee, and is refused past the cash limits (CashTotalLimit,
   CashKindLimit, today 0). The cap of 8 leaves keeps the memory audit's figure within about a
   half more (256 B a block at most).
5. **Recent roots:** one root per kind is recorded at the end of each block that changed its tree;
   the last 100 are kept. A spend whose root has dropped out is refused and the wallet proves again
   (a tenth of a second); the nullifiers are the same, so nothing is lost.
6. **The two slots per block:** one for any spend, one for redemptions only. A spend over a limit,
   with a seen nullifier, an old root or a frozen kind is simply not included (it has no account to
   charge, so the "included as refused" rule does not apply); invalid ones are dropped from the
   waiting list.
7. **Redemption speed limit:** per kind, in windows of 1,000 blocks (height / 1,000), at most 5% of
   the kind's notes outstanding at the window's start, and at least 4 (parameters
   CashRedeemWindow, CashRedeemShareBp, CashRedeemMin). Further redemptions wait for the next
   window. At testnet pace a window is about 15 minutes, which leaves bank swap-ins room.
8. **Freeze:** automatic in the block where a kind's nullifiers would exceed its leaves (that spend is
   refused and the kind frozen); or by a CashFreeze vote, effective at once like EmergencyPause.
   For this step a frozen kind only stops: no buy, refresh or redemption. The payout came later: "Claims
   on a closed kind" below, which also makes the automatic freeze stop every kind.
9. **Block format:** a `cash` list after the puzzles, encoded only when it has entries. A spend in
   the list carries its mode, its 46 public values (184 bytes) and the SHA3 hash of its proof; the
   transactions root commits to that. The proofs travel in a **cash sidecar** beside the proposal;
   a validator votes for a block only after it has every proof and both verifiers accepted it.
   Sidecars are kept 1,000 blocks and then pruned; catch-up from an older checkpoint trusts the
   certificates for the spends in between, as agreed in the audit.
10. **The state:** per kind, the frontier (32 nodes), the 100 roots, the counts of leaves and
    nullifiers, the series role and a frozen flag, in the light state; the leaves and the nullifier
    index in the state store's own tables (audit finding 4). `privacy_root` commits to the per-kind
    records, each with a running hash of its nullifiers (h = SHA3(h || nullifier)), so the root
    covers the nullifiers without a tree over them. Validators get Poseidon2 in C++ for the tree.
11. **Queries for wallets:** the kinds and their roots, leaves by range (audit finding 5), and whether a
    nullifier is spent.
12. **Testnet 5:** this changes the block format and the state root, so it goes in at the next reset.

**Cash step 3, built (2026-12-23; not on a testnet yet).** The state and the three transactions as
decided above, in `next/src/engine_cash.cpp`, with the hashes and tree in `next/src/cash.cpp`.

- **Tests:** `ctest -R next_cash`. The test opens the series by vote, then has a bank buy notes; the
  buys left out are a buyer that is not an operations address and a buy over the kind limit. It then
  makes a refresh and a redemption with real proofs about the test chain's own trees (vectors
  `chain_refresh`, `chain_redeem`, made by the Rust prover from a witness file). It also checks the
  refusals (another payee, a wrong mode, an unknown root, a note spent twice), a freeze by vote, and a
  reopen from the store. Poseidon2 matches Plonky3's own known answer.
- **The proofs beside the block:** the consensus value hashes the cash list, which holds each proof's
  hash, but not the proofs. The wire carries the proofs after the value, as it carries ring works. A
  proposal without them is refused. A decided value or a stored block is replayed without them. A
  validator keeps proofs for 1,000 blocks.
- **For wallets:** a CASH submission (a buy, or a spend with its proof) and CASH_REQUEST / CASH_PAGE
  (the kinds with their roots, leaves 2,048 per page, whether a nullifier is spent).
- **Review (2026-12-23), before step 4.** Found and fixed:
  - A refused spend erased its proof even when a waiting spend used the same proof. Anyone could copy a
    waiting proof, change the public values, and leave proposers unable to build a block. A refused
    spend now removes only a proof it brought itself, and the block builder skips a spend whose proof
    is missing.
  - The payment of a buy was added without an overflow check.
  - A refresh into a full tree was refused only after its notes were recorded as spent.
  - Any address could fill the waiting list of buys; now only an active bank's operations address waits.
  - Refused proofs, and spends met in catch-up, each left a small record in memory for good.
  - A spend that is merely out of date counted as misbehaviour of the client, and a client's waiting
    spends did not count towards its limit (parameter 15).
- **Tests added with the review:** the slots, the speed limit, the automatic freeze, the full tree and the
  overflow (`next_cash`); three validators with real proofs, where a proposal without its proof is
  refused, one validator gets the proof only from the proposal, and one catches up without it
  (`next_consensus_cash`). The two client-accounting fixes in the daemon have no test of their own.
- **Second verifier, step 4 (2026-12-25):** every spend is checked by our verifier and then by Plonky3's
  own; it counts only if both accept. Plonky3's is a Rust library behind one C function
  (`next/rust/cash-verifier`), built offline from the copies in `third_party/`. About 0.1 s a spend for
  the two on a validator. `next_stark_both` compares them on the vectors and on some 600 damaged proofs
  and public values. The status line `cash_verifiers: 2 ours_accepted_plonky3_refused=0 plonky3_failed=0` (two names since outside
  reviewer 1, 2026-12-26) counts proofs that ours accepted
  and Plonky3's refused, and those Plonky3's failed on (an internal error): any such proof is a fault to report.
  Plonky3's is not asked about a proof ours refuses (that would let anyone make every validator check twice for
  nothing), so a zero shows one direction only; `next_stark_both` compares both directions offline. A build without Rust
  (`-DPRIMECHAIN_WITHOUT_PLONKY3=ON`) can mine, follow and use a wallet, but refuses to validate.
- **Cash in the wallet, step 5 (decided, founder, 2026-12-25; built, not on a testnet yet):**
  1. **Notes come from the wallet's key.** Note number i of a kind is made from the secret key, the network,
     the kind and i. The key file, or its 24 words, finds the notes again (`cash --recover`); whoever has
     the key has the cash.
  2. **Getting cash:** `cash-request` prints a text with the new notes' commitments, nothing secret; the
     bank pays it with `cash-buy`. Stamps are asked for the same way (`--stamp`).
  3. **Paying online:** the receiver makes the request and the payer pays into it with `cash-pay`; no secret
     changes hands. The circuit was changed for this ("The spend statement" in stark-verifier-spec.md).
  4. **Paying offline:** `cash-give` prints the note itself, `cash-take` refreshes it into the receiver's own.
     Until that is in a block the giver could still spend it.
  5. **No change:** exact notes, one stamp for each. `cash-give --with-stamp` serves a receiver without one.
  6. **Cashing in:** `cash-redeem`, to the wallet's own address or any `pchy3_` address.
  7. **The prover is a separate program** (`primechain-cash-prover`, Rust). The wallet starts it with no open
     files but its input and output, no environment, and the network system calls blocked (seccomp; on a
     system without it no proof is made). The wallet checks what comes back.
  8. **Privacy:** the wallet fetches every leaf and finds its own; it warns below 50 notes of a kind. It asks
     about a nullifier only once it has tried to spend that note, or with `--recover`, and says so.
  - **A request is paid once.** Two notes with one commitment have one nullifier, so the second would be
    lost: the payer's and the bank's wallets refuse a request whose note is already in the tree.
  - **A repeated command never pays twice:** the wallet records, before sending, which note goes to which
    target, and uses the same note again.
  - **Test:** `ctest -R next_net_public_cash`: three validators, a bank, a customer and a shop, all of the
    above with real proofs, the refusals, and a recovery from the key.
- **Claims on a closed kind (decided, founder, 2026-12-26: all seven points; built; drill passed on testnet 6 the same day).** They replace
  the presentation window of "Freezing a kind", which was written for blind signatures. With proofs, whoever
  can forge a spend could also forge any number of presentations, and holders would share the vault with them.
  1. **An automatic freeze stops every kind.** All kinds rest on the same proofs. A CashFreeze vote still stops
     one kind, and a vote with notice reopens the kinds found sound.
  2. **Two steps.** A freeze only pauses. A second vote, **CashClose**, with the usual notice, closes a frozen
     kind for good and opens its claims. A closed kind is never reopened.
  3. **A claim opens the note; there is no proof.** It shows the note's secret and its place in the tree. The
     chain computes the commitment, which must be the leaf at that place, and the nullifier, which must not be
     recorded. Each note is claimed once.
  4. **Sealed first, like the puzzles.** A seal, SHA3 over the claim with its payee and a salt, goes into a block;
     the claim follows at least one block and at most 1,000 blocks later. The claim sealed first keeps the note
     until it is paid, so copying an opened claim comes too late. Any address may send up to 16 seals and pays
     the fee, so a holder without primes asks a bank. A claim itself has no signer and no fee. No stamp is used.
  5. **The claim window, then everyone together.** In its last block the share is set: the note's value if
     the vault covers all claims, else vault / claims, rounded down. Claims are paid in the order they came,
     each at least 100 blocks after it was opened.
  6. **Latecomers** are paid at the same rate while the vault covers it, until the late window ends. The rest
     then goes to the Fed fund.
  7. **Each kind bears only its own loss.**
  - **The two windows are in the CashClose vote** (100 to 10,000,000 blocks, and at most 100,000,000), not in the
    parameter table: a new parameter would change the table's digest, which waits for a reset. For the public:
    14 days, then one year.
  - **Costs:** a claim shows which note was the holder's, so also the transaction that made it, and the payee.
    Spends before it stay unlinked. What a forger redeemed before the freeze is lost to that kind: a forged spend
    looks like any other, and the automatic freeze comes only when the vault is empty. The redemption speed limit
    slows this, and the validators' vote is the real brake.
  - **Limits per block:** 8 seal transactions, 64 claims, 64 payments (and about 512 vault lots). A kind full of the
    smallest notes (100,000 of 0.001 P) needs about 1,600 blocks to claim and as many to pay.
  - **State:** a closed kind's record holds its windows, counts, rate and a running hash of its claims; the seals have
    a running hash too. Both are absent until a kind is closed, so a running chain needs no reset, only new
    software on every validator before the first CashClose vote.
  - **Wallet:** `cash-claim`, `cash-claim --text` with `cash-seal --claims TEXT` for the bank's help, and
    `cash-claim --note TEXT` for a note taken offline and never refreshed.
  - **Tests:** `next_cash` (full value, a shared loss, a copied claim, late claims, limits, the end, a reopen)
    and `next_net_public_cash` (freeze, close and claims with the wallet).
- **Payee (decided, founder, 2026-12-23):** a redemption's payee is read as a `pchy3_` address (`pchy2_` until the next reset), since the 20 bytes do not
  name the kind of address. A `pcpq1_` holder redeems to a `pchy3_` address of their own.

### Isogeny cash from block work (research idea, 2026-12-19; not a decision)

**Update the same day: the block-work part does not hold.** PEGASIS (Dartois
et al., 2025) acts with any element of the class group through one
4-dimensional 2^e-isogeny (two equivalent ideals with uN(b) + vN(c) = 2^e,
Kani's lemma) and "does not require the computation of the structure of the
class group": 1.5 s at the CSIDH-512 level, 21 s at 2048, about 2 minutes at
4096 (SageMath). The paper also cites work that 512 bits is below NIST level 1
and more than 2,000 bits are needed, where the class group computation is
infeasible. So the group is not needed, and at safe sizes it could not be
finished even block by block. What stays: isogeny cash at large sizes is
practical, and the rotation rule below. The link between block work and
security is now the challenge ladder (see "Cryptography that improves with
time").

**Papers checked 2026-12-20** (read from author copies; a few only as
abstracts): a group built from block primes is unsafe. SCALLOP keeps its
conductor one large prime on purpose, and PEARL-SCALLOP describes the attack
on a conductor of small primes: climb the oriented volcano one prime at a
time. A threshold signature without a known group order exists on paper
(PQarrots, 2026 draft, on PEGASIS; honest-majority key generation). The
trusted-curve ceremony ("Supersingular curves you can trust", 2023) works if
one participant is honest, but CSIDH does not need it and its proofs are "not
well adapted" to curves over F_p. Isogeny blind signatures are the weak
point: CSI-Otter falls to concurrent attacks; Tanuki (2025) fixes that but
needs a known class group, so only at the unsafe 512-bit size. No blind
threshold isogeny signature exists at safe sizes. Hence the STARK decision
above, and isogenies as prize rungs first ("Puzzles and prizes").

The founder's idea: the evidence the blocks produce should be work that cash
actually needs, not work added for its own sake. Isogeny cash (the CSIDH
family, signatures as in CSI-FiSh) needs the class group of Z[√−P] for one
large prime P, and that group can be built from the small primes the chain
mines.

- **Why a large P:** the group acts on about √P supersingular curves over F_P,
  and a key is broken with about P^(1/4) work. Our block primes are far too
  small (10^5 breaks in microseconds, 10^15 in about a second); about 512 bits
  (10^154) is needed against ordinary computers, and many researchers ask for
  2,000 to 4,000 bits against quantum computers.
- **The group may be public:** the secret is a holder's path from the start
  curve, not the group. CSI-FiSh already relies on a published class group
  (the 512-bit computation of 2019, about 52 core-years). A known group
  slightly helps the quantum attack (Kuperberg), which the size must allow for.
- **Built from small primes:** the computation works over a factor base of
  small primes ℓ with −P a square mod ℓ; a relation is a product of the prime
  ideals above them that is trivial in the group. Relations are hard to find
  and cheap to check (multiply quadratic forms, get the identity), the pattern
  of our evidence.
- **Block duty (sketch):** a block whose prime ℓ splits in Q(√−P) carries a
  relation containing the ideal above ℓ; validators check it in milliseconds.
  As the frontier passes the factor base bound, relation collection is
  complete. The 2-part comes free from genus theory.
- **What does not split:** the final linear algebra over all relations is one
  large job; anyone may do it, since all relations are on chain, and anyone
  can check the resulting group.
- **Rotation (founder, 2026-12-19):** cash runs on the current prime while
  the blocks already collect relations for the next one. When the next group
  is complete, new notes are issued only on the new prime. Old notes are
  never cancelled: they stay valid and redeemable for ever, and holders swap
  them for new ones when they choose. The chain tells them plainly that an
  old prime grows less safe with time.
- **Risk stays inside its series:** each series has its own prime and its own
  vault. If an old prime is broken, forged notes can only drain that series'
  vault; the automatic freeze (more notes spent than signed) stops it, and its
  remaining backing is paid pro rata to the notes presented. No other series
  is touched, so the loss falls only on holders who did not swap.

Open: the factor base size and the cost of one relation at 512 bits and
above (if a relation takes much longer than a block, this becomes a track
behind the chain, like B and C); choosing P so it cannot be gamed (for example
from a block hash, with the CSIDH shape 4·ℓ1·…·ℓn − 1); a blind signature
from isogenies, which private notes need and which is still young research;
PEGASIS (2025), which evaluates the action without the class group and could
make the computation unnecessary; and how wallets warn holders of an old series
(for example by its age or a vote that it is weakening). The STARK pool stays the main candidate; this would be a
second kind of note under the version and series rules.

### Cryptography that improves with time (principle, founder, 2026-12-19)

No scheme is fixed for ever; the chain upgrades by version, and the work the
blocks do pays for and builds the next, stronger cash.

- **Everything has a version:** addresses (the `pchy3_` prefix is one),
  cash series and validator keys. A new scheme is added as a new version;
  holders move to it when they choose, and nothing old breaks. Accounts are
  not bound to ML-DSA: a hash-based standard (SLH-DSA, signatures about 8 to
  30 KB) can be offered as the conservative choice.
- **Cash is the conservative store:** a holder may change primes into cash,
  give up the income, and know the notes can be swapped back for units at par
  decades later. Vaults have no key, so breaking signatures cannot steal the
  backing; a STARK pool rests on hash functions only, the weakest assumption.
- **The extra work measures the margin (challenge ladder):** work cannot make
  a scheme stronger, but it can show how strong it still is. For each scheme
  in use (lattices for ML-DSA, isogeny walks, hashes, small RSA numbers) the
  chain posts a ladder of public challenges at sizes far below the live one,
  made from block hashes so nobody knows the answers in advance. A solution is
  hard to find and cheap to check, goes on chain, and is paid from cash
  seigniorage. The highest rung solved is a public record of the attack
  frontier; when it comes within a set distance of the live size, the chain
  opens a new series on stronger settings and wallets warn holders to swap.
  So cash pays for its own safety watch, and the evidence is work security
  needs, not work added for its own sake.
- **Quantum canary:** one rung is a small RSA or elliptic-curve challenge
  beyond ordinary computers but within reach of a modest quantum computer. A
  solution is public evidence of quantum capability and can trigger an
  emergency rotation before large quantum computers exist.
- **RSA cannot be improved by size:** Shor's algorithm factors any size, so
  RSA is not a long-term choice; it appears only as a canary.
- **Limits, said openly:** cash is never safer than the consensus (forged
  blocks could drain any vault), so validator keys are upgraded first and most
  carefully; a broken cash scheme pays only its own backing pro rata, never
  more; an untouched holding, cash or account, must still be swapped
  before its scheme weakens; and a strong attacker may break the live system
  without solving the ladder in public, so rewards must make showing a
  solution pay better than keeping quiet, which cannot be promised against a
  state.

### Puzzles and prizes (sketch, founder, 2026-12-20; not built)

The founder's idea: issuing cash is a protocol duty, so the protocol itself
also issues prizes for cryptographic puzzles. Each puzzle teaches a topic,
and solving or breaking it pays. Unlike puzzles set by a person outside a
chain (Bitcoin's puzzle keys, RSA's and Certicom's challenges), these are
issued, held and paid by the protocol.

- **A puzzle is data, never a protocol patch.** It has three parts: a prize
  vault (keyless, like cash vaults), a statement (public inputs such as p, g,
  h for a discrete log, or a curve and two points), and a check. Adding a
  puzzle never changes validator code.
- **One general check: the STARK verifier.** The cash pool needs a verifier
  for one fixed program (note in the tree, nullifier new). The same verifier
  checks any program given its hash. A puzzle names a program hash; a claim is
  a proof of knowing a witness that makes that program accept. Validators run
  only the one verifier, for every puzzle. Program sources sit on the site
  next to the explanation, and must build reproducibly to the same hash.
- **Direct checks for common shapes (optional):** proving a simple answer
  inside a STARK costs the solver much more than stating it. A few plain
  checks (modular power, point multiple, norm bound, Hamming distance, one
  AES call) may be built in as well; the verifier stays the general fallback.
- **Claims are bound to the claimant:** commit to a hash of answer and
  address first, reveal in a later block, so nobody who sees an answer in
  flight can take the prize.
- **Teaching:** each puzzle carries a short explanation (its hash on chain,
  the text on primechainlabs.com): what the problem is, why it matters, what
  a solution would mean. The site lists open puzzles, prizes and solvers.
- **Paid by the validators (founder, 2026-12-20):** prizes come solely from
  the validators' reserve, never from block issuance or the block reward.
  Validators open a puzzle by moving its prize from their reserve into the
  puzzle's vault; nothing is set aside per block. A cap limits how many are
  open at once. Ladder rungs open when the rung below is solved. Nothing
  counts time.
- **Weak cash as rungs (founder's idea):** series on deliberately small cash
  primes (for isogenies, about 160 bits for 2^40 work up to 320 bits for
  2^80; always far larger than block primes) are prize vaults only, never
  sold or circulated. Breaking one empties its vault; the next rung then
  opens; live sizes are set with a margin above the highest rung broken. At
  these sizes the class group, signatures and blind signatures are all
  feasible, so the rungs also rehearse a full isogeny note system in public.
  Nobody may know a rung's secret: a ceremony in which each block adds one
  secret step, safe if one contributor was honest, is the natural fit.
- **Families, from the founder's table:** discrete log in F_p (Diffie–Hellman,
  ElGamal), ECDLP (over F_p and F_2^m), AES with reduced rounds or key size,
  Reed–Solomon decoding (teaching only: error correction has no secret),
  McEliece decoding, pairing problems (BLS, SNARKs); plus isogeny rungs,
  lattice rungs (a watch on ML-DSA) and a small RSA or ECDLP rung as the
  quantum canary.

First step after the cash measurement: one puzzle by hand on a testnet (a
discrete log in F_p), to try vault, claim and payout. Agreed
(2026-12-20): prizes are paid from the Fed treasury, and each prize is
approved by a validator vote, so no single validator can move reserve into a
puzzle. Open: units or cash notes as prizes (units until cash exists), who sets
puzzles (the founder first, a vote later), and the ceremony for rungs.

#### Puzzles, part 1: discrete log in F_p (agreed and built 2026-12-20)

- **Opening:** a validator vote of a new kind, PuzzleOpen. It carries the check
  kind (1 = discrete log in F_p), p with a Pratt certificate whose witness is
  g (so validators know p is prime and g generates F_p*), the prize in
  micro-units, and the hash of the explanation text. When it takes effect, the
  prize moves from the Fed fund to the puzzle's keyless vault; if the fund holds
  less, the puzzle does not open. h is derived from the hash of the block
  before the opening, so nobody knows x with g^x = h. The same vote sets the
  puzzle's commit deposit and reveal window (3 blocks to start). Fixed limits
  bound the work: p at most the chain's integer size (64 bytes, 512 bits), at
  most 16 puzzles open at once, at most 64 open commits per puzzle; a commit
  not revealed within 100 blocks expires and its deposit goes to the fee
  pool. (No
  new table parameters: adding one changes the state root and needs a reset.)
- **Claiming (main-block transactions):** PuzzleCommit carries a hash of
  (network, solver, salt, answer), a deposit (voted parameter) and the fee,
  signed by the solver. PuzzleReveal, at least one block later, carries the salt
  and x; validators check g^x = h mod p.
- **Winner:** the earliest commit with a valid reveal. Reveals are accepted for
  3 blocks after the first valid one; then the prize goes to the winner, every
  deposit with a valid reveal is returned, and the answer stays on chain.
  Deposits of commits never revealed go to the fee pool when the puzzle closes.
- **Closing unsolved:** a PuzzleClose vote returns the prize to the Fed fund.
- **No reset:** puzzle data is encoded only when present, so old blocks and
  state roots are unchanged.
- **As built:** `next/src/engine_puzzles.cpp` (rules), the PUZZLE message
  (wire type 42), the puzzle table in snapshots and the state root, and the
  local query PUZZLES_REQUEST (type 69). Wallet: `puzzles` lists them (p, g,
  h, prize, status, winner); `puzzle-solve --puzzle ID --answer X` checks x
  locally, commits, waits a block, reveals and reports the result. Votes:
  `experiments/drill/puzzle_vote.cpp` (testnet tool; every validator runs it
  with the same arguments). Deposits and refunds show in wallets as ordinary
  sent and received entries, so older wallets read them. Tested: the
  `puzzles` mode of the engine tests (front-running, wrong answers, deposits,
  closing, an unfunded opening, restart) and an end-to-end run on a local
  testnet (votes, opening, wallet solve, prize paid).
- **Funding before the Fed tax** (built 2026-12-27, live from testnet 7): nothing
  flowed into the Fed fund on its own. On
  testnets 5 and 6 the first prizes were put into the Fed fund by a transfer; the tax
  comes at the next testnet reset (agreed 2026-12-20).

### Note design ideas (2026-11-24; display and metadata, not protocol)

- **Mint marks:** each note shows the seal of the validator that signed it,
  as US notes show their Federal Reserve district. The signature already
  identifies the validator.
- **Series named after ring cohorts:** for example "the Q(√17) series",
  honoring the ring's founder, with a motif from the ring (13 = (3+2i)(3−2i),
  fundamental units, …). Series must be retired eventually anyway, to prune
  spent serials.
- **Portraits and motifs by denomination,** each mathematician with the
  mathematics the chain uses: 1 Euclid (infinitely many primes), 2 Fermat
  (little theorem, the heart of Pratt certificates), 5 Euler (Euler product),
  10 Gauss (the Gaussian integers and their primes), 20 Dirichlet, 50 Riemann
  (zeta and its zeros), 100 Dedekind (ideal factorization), 500 Minkowski
  (lattices; the PID certificates), 1,000 Noether or Ramanujan, and a special
  Deuring note (supersingular curves, the privacy engine). Living
  mathematicians only with their permission; otherwise honor the theorem
  (e.g. Fermat's Last Theorem, 1995). Use public-domain portraits or
  original drawings.
- **Per-note picture of the class-group action:** the background is the
  isogeny graph of the series prime (supersingular curves as nodes,
  ℓ-isogenies for ℓ = 3, 5, 7, … as colored edges; for p = 419 the whole
  graph fits). A walk derived from the note's own random serial is
  highlighted, so every note is unique and literally pictures the
  mathematics that blind-signed it, without revealing anything (the serial
  is random and hidden from the issuer).
- Optional: prime denominations (2, 3, 5, 7, 11, …) as branding; collectible
  notes (prime serials, famous series) will probably arise on their own; truly
  physical cash (paper QR notes with online swap, or secure-hardware cards)
  is a separate project.

## Crypto-security insurance (direction for later, 2026-11-27)

**The founder's idea: insurance tied to cryptographic security.** An insurance policy is a
loan backwards: the policyholder pays first (the premium) and the insurer pays later, only
if an event happens. Here the event is **a piece of cryptography breaking,** recorded on
chain, and the contract then pays by itself.

- **Conditional note:** "pay A to the holder if a break of X is proved before block H",
  issued by the insurer; the premium is the price, paid in the same transaction. After H
  the note expires and the premium stays with the insurer.
- **Breaks with a proof the chain checks itself** (a witness, like a prime certificate):

  | What breaks | Witness | Check |
  |---|---|---|
  | an RSA key (a cash kind) | the two prime factors of its modulus N | p · q = N |
  | a hash function (SHA3) | two different inputs with the same hash | hash both |
  | a ceremony's result | its secret (for an isogeny ceremony, the walk or the endomorphism ring of the final curve) | recompute the public parameter |
  | a signature scheme (ML-DSA) | a valid signature under a **canary key** (made by a ceremony, so nobody has its secret key) on a challenge message | verify the signature |

- **Breaks without a checkable proof** (a stolen key, a software flaw) are recorded by a
  validator vote, as for the cash freeze; such policies name that condition.
- **When a break is proved,** in the same block: every policy on X pays its holder; **the
  finder receives a bounty** (a share of the payouts), so publishing a break pays better
  than using it in secret; and the protective rules fire (a broken cash kind freezes).
- **Fully collateralized:** a break hits every policy on X at once, so spreading risk does
  not work. The insurer locks the whole payout when issuing; the premium is its return.
  No insurer can then fail to pay.
- **A price for crypto risk:** the premium for "RSA-3072 broken within N blocks" is the
  market's estimate of that risk, a signal for the Fed when to move cash from RSA to the
  post-quantum version; likewise for ML-DSA and SHA3.
- **Protocol needs:** one more note type with conditions from a fixed list (factorization
  of a named modulus, hash collision, ceremony secret, canary signature, recorded by
  validators), the payout locked at issue, and a bounty share. No contracts.

### Insuring other chains (direction for later, 2026-11-28)

**The founder's question:** can the same notes insure other coins against their
cryptography breaking, and what is our value added? To be thought through further.

**Value added, in one sentence:** insurance against cryptographic breaks that pays on a
mathematical proof, runs on a chain that survives the break, and gives the market a price
for when each strength falls.

1. **Paid on a proof, not a vote or an adjuster.** Existing crypto insurance pays when
   members or a company accept a claim. Here the claim is the break itself, checked by the
   validators like a certificate: no oracle, no dispute.
2. **The insurer survives the break it insures.** Cover against a break of secp256k1
   (Bitcoin's and Ethereum's curve) or RSA, sold on those chains, fails in the very event it
   covers. This chain uses ML-DSA and SHA3 (post-quantum), so the payouts still work.
3. **Graded canaries give a price curve for crypto risk.** Canaries whose secret no one
   knows: for elliptic curves a point chosen from a hash (no ceremony needed); for RSA a
   modulus with unknown factors, made by a ceremony. Made at several strengths (curves of 80,
   100, 112, 128 bits; RSA 512 to 2048 bits), the small ones fall first, so each claimed
   canary is a dated early warning, and the prices of notes on each are the market's estimate
   of when each strength breaks (like credit default swaps on cryptography), a public signal
   for exchanges, custodians and standards bodies.

**Limits:**
- **Math breaks only.** Events on other chains (a given wallet robbed) cannot be checked
  without an outside feed; the cover is "this cryptography was broken", not "your coins were
  stolen".
- **Payouts are in our units,** so a buyer's loss and payout do not match exactly.
- **At full strength an attacker may prefer to steal** old coins rather than claim a
  canary; the graded small canaries are what get claimed while attackers are still weak.
- **Demand is unproven.** The likely buyers are custodians, exchanges and funds holding
  coins under old signatures.

**Deposit insurance** (banks paying premiums into a fund that pays depositors of a failed
bank) is a separate topic, open; it would make low reserve ratios safer.

## Banks: membership and evolution (2026-11-24)

Decided: **mimic the Federal Reserve as closely as possible.**

### Membership stock

A member bank of the Fed must buy stock in its regional Reserve Bank. We copy
the rules:

| Fed rule | PrimeChain |
|---|---|
| Subscription equal to **6% of the member bank's capital and surplus** | 6% of the bank's **capital** (units it owns itself, excluding depositors' fund shares); the percentage is a governance parameter, starting at 6% |
| **Half paid in, half callable** by the Reserve Bank | 3% paid in units on registration; 3% callable by quorum governance with notice; not paying a call suspends membership |
| Par value, **cannot be sold, transferred or pledged** | fixed par in units; no share market; returned at par when the bank leaves or loses membership |
| Subscription **adjusted when capital changes** (15% threshold) | recomputed from chain data at epoch boundaries; the bank tops up or is refunded when its capital moves by 15% or more |
| **Capped dividend:** 6% a year; large banks get the lesser of 6% and the 10-year Treasury yield | capped dividend per 1,000 blocks from the validator's income; large banks get the lesser of the cap and the **base rate** (expected spin-off yield, our Treasury analogue). Excess stays with the validator / protocol treasury |
| Member banks **elect directors** (Class A: bankers, Class B: public); Class C appointed by the Board of Governors | member banks of a validator elect part of its board; the rest is appointed by the validators jointly (our Board of Governors). The board chooses the operator; consensus keys stay with the operator (D10) |
| Stock gives **no control over monetary policy** | stock never adds consensus weight; policy levers (κ, y, z, rates) are set by validator governance |
| Membership gives access to the **discount window and cash services** | access to the validator's loans (pledged primes as collateral) and the right to run a cash desk |

Each bank is a member of **one validator** (the Fed's district), chosen at
registration. Paid-in capital is the validator's **reserve**, which it lends
back to member banks through the discount window.

### Stages

1. **Stage 0, at launch: bank = bond portfolio.** Assets: prime and ring-prime
   holdings plus membership stock. Income: spin-offs (protocol-created
   interest) and dividends. No deposits, no loans.
2. **Stage 1: deposits as on-chain fund shares.** Depositors buy a pro-rata
   share of the bank's portfolio and receive their fraction of its spin-offs,
   computed by the protocol (per-unit accumulator). Purpose: diversify
   spin-off luck across thousands of primes.
3. **Stage 2: lending from deposits (full reserve)**, together with
   **fixed-rate deposits**, since both put the bank at risk; the chain checks
   reserves against promises.
4. **Stage 3, only if demand justifies it:** fractional-reserve deposit
   tokens with protocol-enforced reserve ratios; validators as lenders of
   last resort.

Note: in PrimeChain **money is created by the protocol** (spin-offs, steered by
κ and y), not by bank lending. Banks start as holders of interest-bearing
money; credit creation is a deliberate, later step.

### Infrastructure: the chain is the bank's back office

**Superseded for now (2026-11-25):** banking is client side only. The protocol
gets no bank transactions; cash is settled when we come to it. A ring is not a
bank: it is a productive asset (ring bond). The text below is kept for later.

Money rules (membership, deposits, fund shares, loans, reserves, dividends)
run on chain, so depositors need not trust a bank's database. A bank's own
software stays thin: the reference client's single executable gets a
`bank` mode (full node, ~30 MB RAM; hot operational key plus an offline cold
treasury key, as for validators; customer API; later the cash desk). Stages
0–1 need only a wallet; the cash desk is the first piece that needs a
server.

## Validator income without an issuance share (2026-11-24)

**Decided:** the 10% validator share of block and ring rewards (D8, R11) is
dropped. As at the Fed, validators earn from services and assets, so they
earn only when the economy grows:

1. **Seigniorage:** banks buy cash notes with prime units; the validator holds
   those units, which earn spin-offs.
2. **Interest** on discount-window loans to member banks.
3. **Fees:** transactions, ring registrations, cash services.
4. **Spin-offs on paid-in capital** (membership stock is held as primes).

5. **The 35% upstream share of 2 and 3 in each ring** (R11, 2026-11-25), since
   the genesis primes have no holders. At most two entries per ring; the only
   issuance validators receive. It ties validator income to ring openings,
   which validators control through κ; to be watched when κ is set.

At launch validator income is close to zero (the founder runs all validators).

**Decided (2026-11-24): the freed 10% goes back to the miners.** The main chain
splits 50/50 between the prime finder and the composites (D8). The matching
ring split is 50/35/15 (entry's miner / upstream / founder), the same for split
and ramified primes (R11). Not chosen: lower issuance, a rule-based bounty treasury,
a coupon to all prime holders.

**Changed (founder, 2026-12-12):** validators no longer receive fees or the ring share of 2 and 3
directly. All protocol income, plus a Fed tax of 5% (at most 10%) of each main reward, goes to the
Fed fund, and validators are paid a salary from it ("The Fed tax and infrastructure pay" below). Items
1, 2 and 4 above (services and assets) are to be reviewed in the Fed discussion.

## Shares and BFT independence

Membership stock lets banks influence validators, but consensus must stay
independent:

- one validator, one consensus vote, always; shares never add consensus
  weight;
- concentration limits: no holder above X% of any validator, and limits on
  cross-ownership (nobody controls more than one validator);
- the board (partly elected by member banks) chooses a validator's operator,
  but consensus keys stay with the operator (D10). A change of control is a key rotation with notice.

Today all validators are run by the founder. This structure is the path away
from that dependence.

## Time

There are no clocks. **Time is main-chain block height**, one tick per prime,
and the same clock serves all rings (no ring passes the main frontier, R7).
Loan terms, schedules, arrears and dividends are in blocks. Rates are
expressed per block (or per 1,000 blocks), with fixed integer rounding.
Issuance per block is known exactly, so real rates are computable on chain. A
median validator timestamp may be shown for human-facing displays only.
Example: 1,000,000 micro-units at 1 basis point per 1,000 blocks, due at
H + 50,000, accrues 5,000 micro-units of interest.

## The Fed tax and infrastructure pay (decided 2026-12-12)

**This is where the Fed's own design starts.** The Fed has not been discussed as a whole yet; what
follows is agreed as a starting point, and the full Fed discussion comes later.

### One purse

```
all new money ─────tax (92: 5%, at most 10%)──►  Fed fund (one keyless wallet)
fees, ring share of 2 and 3 ──────────────────►        │
                                                       ├──► lending to banks (discount window)
                                                       └──► pay ──► validators, observers, other infrastructure
```

**Decided (founder, 2026-12-12):**
- **The Fed tax (parameter 92)** is a share of **all new money** paid to the Fed fund: each main
  reward and each ring issuance (extended to rings 2026-12-12, after the long-run model,
  `experiments/fed_policy`: taxing the main reward alone shrinks to a few per cent of new money as
  rings take over, and the fund could not pay validators). Start **5%**; **no vote can set it above
  10%** (a hard bound in code, rule 5). It is a money parameter (monetary notice 81, the Fed's
  mandate). It is taken before the split: before D8 on the main chain (at 5%: 47.5 / 47.5 / 5) and
  before R11 in rings (the rest splits 50/35/15). Total issuance is unchanged; the tax is part of it.
- **All protocol income lands in one wallet, the Fed fund** (keyless, moved only by the rules):
  the tax, transfer fees, and the ring upstream share of 2 and 3. Unlike v1, nothing is split
  between validator wallets directly.
- **Participants' wallets receive only pay.** The Fed never creates units: everything it pays or
  lends comes from what the fund holds.
- **The target (parameter 93) is a sum of two parts** (agreed 2026-12-12):
  - **the lending core**, sized to the banking system's liabilities (an approximation; proposed: a
    share of banks' total deposits, with a fixed minimum). Pay and dividends never touch it;
  - **an operating reserve**: a voted number of epochs of pay and dividends (parameter 96), so pay
    continues through a slow patch.

  While the fund holds at least the target, the tax is 0 and miners and ring payees get the full amounts (as the
  real Fed hands its surplus to the Treasury); it starts again when the fund falls below. Before any
  bank exists the purse simply fills.

### The Fed tax as built (2026-12-27)

- **Main chain:** the tax is `floor(reward x rate / 10,000)` of each block's reward, credited to the Fed
  fund in the block's own prime; the prime finder and the composites split the rest as before. The
  prime's total issue is unchanged.
- **Rings:** the rate is one of the ring's terms, copied when the ring opens and kept for good
  (founder, 2026-12-27). A later vote changes only the rings opened after it.
- **The vote:** code id 81 in the parameter table, basis points, 0 to 1,000 (10%), start 500. The usual
  governance notice applies; the separate monetary notice (81 in the documents) is not built.
- **No target yet** (founder, 2026-12-27): parameter 93 waits for the pay design, so the tax always
  applies.
- **One purse:** the fee pool goes to the Fed fund at the end of each epoch, and the ring share of 2 and
  3 goes there too. Validators receive nothing until their pay is built.
- **In the history:** `fed-tax` for the share of a main reward; the fund's part of a ring prime is a
  `ring-award`.
- **What the fund holds is in small pieces:** at most 0.05 P of each prime. The code never adds up the
  whole fund to check or make a payment; it reads primes, oldest first, only until it has enough. But a
  payment of 1 P from the fund is about 20 pieces, so a bank that borrows from the Fed, or the winner of
  a puzzle, receives many small holdings. A note payment or an FX trade takes at most 256
  assets, so such pieces pay at most about 12.8 P at a time (see the next section).

### Payments in pieces: a limit per block (decided and built 2026-12-27)

Every prime is its own asset, so a payment is a list of pieces (0.05 P each in the Fed fund). Measured on
a validator's machine (one core, a stored chain of 9,000 blocks): about 0.3 to 0.4 ms per piece, for each
of building, checking and applying a block. 300 P from the fund, 6,000 pieces, took 1.7 s to build and
2.3 s to apply. A round waits 1 s at first and 60 s at most, so the pieces per block need a bound.

**Agreed (founder, 2026-12-27):** a voted limit on the pieces the protocol's own payments move in one
block, 1,000 to start, and the four rules below:

1. **Two separate allowances of 1,000 (parameter 97):** one for payments asked for by a bank transaction, one for what the
   chain does by itself (late loans, overdue redemptions, reserves, puzzles). Neither can crowd out the other.
2. **Largest pieces first** (equal ones: the oldest prime first), instead of the oldest first. Fewer pieces
   per payment, and tiny amounts sent to an address cannot use up its allowance. A local index
   of holdings by amount serves this, derived from the balances like the holdings table; it also keeps
   each address's total, so checking what an address holds costs one read.
3. **What happens at the limit:**

| Payment | More pieces than the limit |
|---|---|
| The bank's side of an FX trade | refused, with the reason; make several smaller ones |
| Fed loan; puzzle prize (since 2026-12-28) | promised at once, paid over the next blocks (below) |
| Repaying the Fed; settling a redemption | pays what fits; the rest stays owed |
| Fed shares at founding | collected over the waiting period; the bank opens once they are paid |
| Late Fed loan; overdue redemption; reserve top-up | takes what fits, continues in the next block. A late loan freezes the bank unless the money for all of it is there |
| What a repaid loan's address still holds | goes back to the bank over blocks if needed; the loan stays listed, owing nothing, until then |
| Fee pools at an epoch's end | at most 1,000 assets (parameter 97); the others at the next epoch's end |
| A puzzle's winner, or the prize of a closed one | paid over blocks if needed |
| Account liens; cash claims | unchanged: they have their own limits (256 and 512) |

   A transaction that fits the limit, but not what is left of this block, waits for the next one. So does
   a repayment or a settlement larger than the limit: it starts with a whole block's allowance.
4. **Paying with small pieces:** note payments, FX trades and cash buys list at most 256 pieces (about
   12.8 P of Fed money; 64 before); larger sums are paid in several transactions.
5. **Transactions (parameter 98):** the transfers of a block list at most 2,000 pieces together, and each
   other kind of transaction at most half as many. What does not fit waits.

**The Fed fund's promises (agreed and built 2026-12-28).** The tax fills the fund with 0.05 P pieces, so 1,000
of them are about 50 P: one loan or prize could not be larger. Now:

1. **Promised first.** A loan or a prize in more pieces than parameter 97 is recorded with what is still to pay.
   Promised money is not free: no other loan or prize can count on it.
2. **Then paid, block by block,** with the pieces the chain's own steps have left, the oldest promise first. The
   limit per block does not change. Late loans and the other steps of banks come before it.
3. **A loan's interest and deadline run from its last part.** Its notes are pledged from the start. It can be
   repaid once it is paid out.
4. **A puzzle opens with the last part of its prize,** and its numbers are drawn from the block before that one. Until
   then it shows none. If the validators close it before, the part that arrived goes back to the fund.
5. **What fits in one block is paid at once, as before.** Blocks made before this rule stay valid if no loan or
   prize in them was refused for its pieces.

A loan of 300 P in 0.05 P pieces takes 6 blocks, a prize of 1,000 P takes 20.

**What a piece is (founder, 2026-12-27): one prime sent to one receiver.** A transfer counts its outputs. Its
inputs need no count: each is also in an output, but for one that pays the fee. Notes, bank transactions and
cash buys count the primes they list, and two for the record they change; a commit counts two.

**The fee (founder, 2026-12-27): at least 10u (0.00001 P) for each piece,** the price of a cash stamp. The
validators can vote it between 0 and 10,000u (0.01 P). Primes and ranges are free, a cash spend pays with its
stamp, and what the chain itself pays costs no fee. All fees go to the Fed fund.

| Payment | Pieces | Least fee |
|---|---|---|
| Part of one prime to one person | 1 | 10u |
| Ten primes to one person | 10 | 100u |
| 200 primes to one person | 200 | 2,000u |
| One prime split among 1,000 people | 1,000 | 10,000u (0.01 P) |
| A note issued | 2 | 20u |
| A note paid with one prime | 3 | 30u |

A fee is paid from one prime. That is easy at 10u; at the highest fee a prime of 0.45 P pays for 45 pieces, and
larger payments have to be split.

### Pay, like a salary (agreed 2026-12-12)

1. **A fixed, voted amount per epoch** for each paid role, the same for every participant in the
   role. A number, not a share, so it reads as pay and does not grow with issuance.
2. **Earned, not held:** paid only for work done in the epoch, measured on chain. For validators:
   signed at least a voted share of the epoch's blocks. A validator that was offline for the epoch
   is not paid for it.
3. **Guards, since validators vote their own pay:** a hard ceiling (proposed: all pay together at
   most half of the fund's income), the monetary notice, and a stated reason under the mandate.
   Later the board, or the observers (no money stake in policy), may confirm pay votes.
4. **Pay comes from income and the operating reserve, never from the lending core:** if paying would
   take the fund below the lending core, pay waits. Payroll can never empty the lender of last resort.
5. **Fees go to the Fed fund**, not to validators. This replaces D17's fee-pool payout (built; to be
   changed in code, fine on a testnet).

**Built 2026-12-28 (agreed with the founder the same day):**
- **Pay:** parameter 94, 0.5 P per validator per epoch (an epoch is 100 blocks, parameter 10). It goes to
  the payout address in the validator's record, so its key need not be on the server.
- **Ceiling:** all pay together is at most half of the epoch's income. This is a rule in the code, not a
  parameter, because validators vote on their own pay. If the voted pay does not fit, every paid
  validator gets the same smaller part. Income is the Fed tax on main rewards and the fees paid into
  the fund, in main-chain money; the fund's share of ring primes is not counted, as pay is not made in
  ring primes. Pay also never touches what the fund has promised (loans, prizes).
- **Work:** parameter 95, a validator must have signed at least 50% of the epoch's blocks. A block is
  final with the signatures of a quorum, so its certificate may lack an honest validator that was a
  little slower. So a validator that was outrun signs the block after it is decided (also when a peer sent
  it the decision), the others add
  that signature to the certificate, and the next block carries the completed certificate and
  records who signed, one bit per validator. Every validator checks the signatures
  before it votes for that block. The bits are in the block, so a replay counts the same.
- **Limits of the count:** the proposer of the next block chooses which late signatures it includes, so
  it can leave out a slow rival (never one that the quorum needed). Proposers take turns, and half of
  the blocks is enough to be paid, so one unfair proposer cannot cost anyone the pay. A quorum
  that works together could.
- **Payment:** promised at the end of the epoch and paid from the next block on, with the Fed fund's other
  promises (below), oldest first. Pay that was not earned or did not fit under the ceiling is not
  owed later.
- **Not built:** the fund target (93) and the lending core. Until the core has a size, the ceiling is what
  protects it: at least half of the income stays in the fund.

### A validator that signs twice is removed (agreed and built 2026-12-28)

An honest validator never signs two different votes for one step (the same height, instance, round and
phase). Two such signatures prove by themselves that it broke the rules, and they are the direct way to make
two different final blocks, so:
- **Removal by proof, without a vote:** anyone may send the two votes with their signatures (a governance
  transaction of kind double vote, unsigned, without a fee). The chain checks both signatures and removes
  the validator with the block that holds the proof. Validators send the proof by themselves when they
  receive both votes.
- **For good:** the key is written into the state and never comes back, not even by vote. The operator may
  apply again with a new key, by the usual vote.
- **Pay is lost:** it is not paid for the running epoch, and what is left of an earlier promise stays in the
  Fed fund. The chain pays its promises before it reads the proofs in a block, so pay that falls due in
  the same block as the proof is still paid.
- **The last validator is never removed**, or nobody could close a block.
- **Not covered:** two different proposals (they alone cannot make two final blocks); voting for another value
  in a later round against its own lock (this can also lead to two final blocks, but no two votes prove it: an
  honest validator may do it with a newer proof of a quorum, so people have to look into it); silence and
  slowness (these cost pay only); and a quorum that signs twice together: it also decides whether the proof enters
  a block.
- **With three validators** one that signs twice can still make two final blocks before it is removed. The
  others then stop (a safety fault) and people decide. Four validators withstand one.
- **Mistakes count too**, since the chain cannot tell them from intent. The validator program guards against the
  likely one, a lost or old chain directory (`validator-program.md`, "What this validator signed"). It cannot
  guard against one key running on two machines.
- **Later, when outside validators are close:** a deposit that a validator loses with the removal (first to
  those it harmed, the rest to the Fed fund; the size is open), and an owner key kept off the server that
  can replace the signing key.

### The order of payments (agreed 2026-12-12)

Each epoch, the fund's income is used in this order; what is left stays in the purse:
1. **Pay:** validators, then observers and other infrastructure.
2. **The dividend on Fed shares** (capped, as at the real Fed, about 6%; parameter 43). The shares
   are held in the system, so the Fed fund pays it, not individual validators.
3. **Other compensation**, voted, within the ceiling of point 3 above.
4. **The rest stays in the purse.**

If income and the operating reserve do not cover 1 to 3, they are paid in that order until they run
out; what is unpaid is not carried as a debt. Pay comes first because the chain must keep running.
The lending core is never used for running costs.

**Who is paid (founder, 2026-12-12):** validators first; later observers (the watcher servers that
sign checkpoints) and other infrastructure (block-file and catch-up servers, explorers). **Open:**
how their work is measured on chain. Validators' work is visible in certificates; an observer's in
its signed checkpoints; serving blocks or an explorer leaves no trace on chain yet and needs a
design of its own before it can be paid. Until then only roles whose work the chain can check are
paid.

## The Fed's reward numbers (2026-11-30)

**Decided (founder, 2026-11-30): the reward is a plain number the validators vote on.** No automatic
schedule, halving or decay. The numbers, their limits and every pending change are public, so anyone
can see what issuance will be.

| Number | Parameter | Start | Applies to |
|---|---|---|---|
| main reward per prime | 1 | 1,000,000 micro-units | each main-chain block (D8: half to the prime finder, half to the composites) |
| value of a new ring prime | 17 | 100,000 micro-units (a tenth of the main reward) | each prime of norm q in an entry of a ring (rule A4); **fixed per ring when it opens** |
| backlog share | 19 | 10% | ring primes for main-chain primes older than the ring |
| new rings per epoch (κ) | 25 | to be set | how many rings may open: the other money lever |
| Fed tax | 92 | 5% (at most 10%) | each main-chain block, before the D8 split; paid to the Fed fund until it holds the target (93) |

**Main chain and rings are separate numbers.** The ring discount is already in place: a ring prime
is worth a tenth of a main block, a backlog prime 10% of that, and a ring keeps the value it opened
with even if the Fed later changes 17. Changing 1 does not change 17, nor the reverse
(`protocol-parameters.md`).

**The Fed's mandate (founder, 2026-11-30).** Validators vote the numbers to keep the chain's
economics sustainable, so that the chain is maintained over the long run:
1. **Miners keep mining:** main-chain and ring mining stay worth doing as prime gaps widen and
   costs change.
2. **Validators can keep running the chain:** validators are paid a salary from the Fed fund,
   for work done (2026-12-12, "The Fed tax and infrastructure pay"; this replaced "fees and services
   cover the cost, without a share of issuance", 2026-11-24).
3. **Money holds its value predictably:** issuance changes slowly and is known in advance, so that
   holders, and lending in this layer, can plan.

**One lever per goal (founder, 2026-12-12).** Each goal has its own signal and its own lever, after the
long-run model (`experiments/fed_policy`), where steering inflation with α starved the miners because
most new money comes from rings:

| Goal | Signal | Lever |
|---|---|---|
| 1. Miners keep mining | miners' income against their costs | α, the main reward (1) |
| 2. The network can be run | the Fed fund against pay and its target | the Fed tax (92) |
| 3. Money holds its value | inflation, from the banks' FX prices | κ, new rings per epoch (25) |

- Several levers may move in the same vote; each moves only on its own signal. A vote names the
  signal that moved and the lever that answers it. One lever is never used to fix another goal.
- Ring money cannot be withdrawn (a ring's v is fixed when it opens), so κ can only slow new money;
  above target it falls, and it does not rise again until inflation is back below target.
- v (17) and the backlog share (19) stay as set; they shape each new ring, not the money supply
  from year to year.

**The chain's pace is a money decision (founder, 2026-12-12).** Ring issuance follows the main
chain's pace, and α cannot fall below what mining costs, so a faster chain mints more and no lever
fully offsets it (the model: a 10x speed-up gives about 50% inflation in one year, about 30% in five
steps). Any change expected to change the block pace, whether a parameter such as the round
timeout (13) or a software upgrade, takes the monetary notice (81), states its expected effect on
issuance, and comes in small steps. **Open:** whether to make the pace an explicit parameter (a
minimum block interval), and whether a ring's value should be set per unit of time rather than per
prime.

Validators vote knowing their own income (fees, services, and the ring share of 2 and 3), but never
choose a weaker policy because it pays them more. A vote that mainly benefits validators must say
why it serves the three goals (founder, 2026-11-30).

Each vote states which goal it serves. The explorer shows the measures the votes are judged by:
- supply growth per year;
- miner income per block (main and rings);
- the fee pool against the validators' running costs;
- rings opened against κ.

**Monetary policy: money in step with production (founder, 2026-12-12).**
- **The issuance function:** each main-chain prime pays α micro-units (parameter 1, starting at
  1,000,000, the same for every prime); each new ring prime pays v (parameter 17); κ rings may open
  per epoch (25). Issuance per day is α times the primes found per day, plus the rings' issuance.
  α, v and κ change only by validator vote, with monetary notice.
- **The goal:** keep the amount of money in step with what the economy produces, as a central bank
  does (MV = PY: money times how often it is spent equals prices times output). Money growing faster
  than production shows up as rising prices; slower, as falling prices.
- **Production is not on chain.** Output is a real economic quantity; the chain cannot measure it,
  and a feed that claimed to would decide policy. So the Fed does not target production directly.
- **Issuance is measured against inflation**, the visible result of money and production being out
  of step:
  1. **supply growth** (monetary inflation), computed exactly on chain from issuance;
  2. **what the unit buys outside**, from actual trades at the banks' FX desks (the valuation price,
     the median of the latest 16 settled trades per currency, built 2026-12-07), not from an
     anonymous price feed;
  3. **on-chain demand for money:** payment volume, loan demand and note rates, the interbank
     reference rate, and the holders' yield.
- **Open:** the exact measure of price inflation (which currencies and over which period, for
  example a yearly change in the valuation price), and how far one vote should move α, v or κ in
  response (each vote is already limited to 25%, parameter 82).

**The unit: 1 prime = 1,000,000 micro-units, fixed (founder, 2026-11-30).**
- The unit is a measure, like 1 BTC = 10⁸ satoshi. It is **not** "what a block pays".
- If a vote sets the main reward to 800,000, a block earns 0.8 prime.
- Ring payments are counted in the same unit (one unit of account, 2026-11-23).
- **Paying "10 prime" means 10,000,000 micro-units in any mix of the prime assets the sender holds.**
  - The wallet chooses the mix.
  - A payee who wants particular assets asks for them.
- **Units of different primes are equal as money but not as holdings.** Holders of p61 receive the
  35% ring share where 61 splits or ramifies. So assets of equal face value can carry different
  future income, like bonds with different coupons.
- **Notation, to keep the two meanings apart:**
  - amounts: "10 prime" or "10.000000 P";
  - assets: p61, p67;
  - "10 primes" is avoided, since it could mean ten prime numbers.

**Limits, so that holders can trust the numbers (proposed, starting values):**
- **Longer notice for money:**
  - Parameters 1, 17, 19 and 25 take effect only after **monetary notice**: parameter 81, starting
    at 10,000 blocks. This is to be recalibrated to about one week once the real block pace is
    measured.
  - Other parameters keep the general notice (11).
- **Small steps:**
  - One vote moves 1 or 17 by at most **25%** of its current value, up or down. This is parameter 82.
  - Only one change of each may be waiting at a time.
  - A bigger move takes several votes, each with its full notice.
- **Hard bounds in code:**
  - 1 between 0 and 10,000,000;
  - 17 between 0 and the main reward in force.
  - Changing a bound is a protocol upgrade, not a vote.
- **Never retroactive** (rule 3): a block is paid with the numbers in force at its height, and a ring
  with the numbers it opened with.
- **Visible:** the explorer (`validators`), the status file and `status` show the current numbers and
  every voted change waiting, with the height at which it takes effect.

The engine already reads 1 and 17 from the voted table. The limits (81, 82, the bounds and one
waiting change) come with T2, the governance command line.

## Bond values and policy levers

- **Prime bond:** 50% of reward(p) up front, then 35% of one entry in each
  ring where p splits or ramifies (at most one per ring). With K rings open, a
  prime earns at most K payments, typically about K/2. Its income depends on
  future ring openings.
- **Ring bond:** nothing up front (a discovery reward is optional), then the
  founder share of each entry, from about half of all future main-chain
  primes. Its income depends on the main chain's pace.
- Long-run, found rings earn more than found primes. This is intended:
  discovering a ring is harder and creates a new productive chain.

Validator levers, all voted with notice and **fixed at issuance** for the
rings they apply to:

| Lever | Sets |
|---|---|
| κ | how many rings may open per epoch (gate 1 as a quota) |
| y | the founder share for newly opened rings |
| z, decay | how much rings may issue |

**No rate vote:** prime-bond yields follow from κ, and lending rates follow
from bond yields. Unlike conventional monetary expansion, a higher κ
*raises* prime-bond income. This needs to be understood before κ is set.

## Open: controlling issuance from rings

Without control, issuance per block ≈ reward(p) + ½·R·K, so it grows with
the number of open rings K. Candidates:

| Option | Mechanism |
|---|---|
| A | budget per epoch shared by all rings (Kaspa-like) |
| B | lifetime budget per cohort of rings opened by one decision |
| C | decay per ring: geometric (finite total), hyperbolic, or halving per N entries |
| D | decay across rings: later rings start with lower rewards |

These can be combined (for example C plus an A-style ceiling). Goals:

1. monetary stability (bounded, predictable issuance);
2. profitable mining (main and rings);
3. workable lending (predictable bond income);
4. balance between main mining, ring discovery and ring mining.

**Simulated and chosen (2026-11-25):** a budget per main-chain prime, equal to its main
reward and shared by the open rings, older ones getting more (a variant of A with D).
Decay per ring (C) does not bound the total: 351 rings issue about 64 times the main
chain. A bounded total means that new rings dilute old ones (A) or earn little (D), so
the limit on new rings (κ) is needed with any rule. Numbers are parameters (D20,
`protocol-parameters.md`).

**Changed (2026-11-26): rule A4.** Each ring prime has a fixed value (parameter 17,
100,000 micro-units to start) instead of sharing one budget, so every accepted ring adds
money. The number of rings accepted and that value are the monetary levers; with 10
rings a year, supply grows about 19% in year 11 and holders of main-chain primes earn
about 3.5% a year from the backlog shares of new rings (`protocol-parameters.md`).

**Decided (2026-11-23): one unit of account.** All micro-units are equal,
whether issued by the main chain or by any ring. Ring issuance is the same
money, so budgets across rings (options A–D) are well defined.
