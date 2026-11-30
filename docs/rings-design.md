# Rings layer design (B1)

Status: in progress. Decisions are recorded as they are agreed. Plan:
`next-plan.md`, track B1. Certificates: `extension-certificates.md`.

## Structure (agreed earlier in discussion)

- **Ring registry:** records ring openings (certificates and discoverers),
  using commit–reveal.
- **Two chains, main and extensions (agreed 2026-11-28):** the main chain (the clock
  and the ledger) and one extension chain (the rings file) holding the ring batches in
  decision order. For every main-chain prime in order, each opened ring records how
  that prime factors in it (with generators). A ring's blocks link to that ring's
  previous block: this is an index inside the extension chain (order check, proofs for
  one ring, pause and history per ring), not a chain with its own consensus or ledger.
- **Discoverer:** earns a share of the ring's own issuance. The main chain's
  reward split (D8) is unchanged.
- **Ring assets:** held and transferred on the main ledger, like main-chain
  primes (R1).

### Protocol messages (versioned, D12)

1. `RING_COMMIT`: discoverer address, commitment = hash(certificate ‖ address
   ‖ salt), refundable deposit (parameter 27), minimum fee (parameter 5), signature.
2. `RING_REVEAL`: the commitment it answers, the salt, and the certificate
   (field identity D, claimed eligibility prime F, factorization of |D|,
   generators). Validators check, in order:
   1. it matches an earlier finalized commitment by the same discoverer;
   2. claimed F ≤ current chain frontier;
   3. the eligibility rule holds for F;
   4. the certificate verifies;
   5. the ring is not open yet. The earliest revealed commitment wins, and the
      ring opens once no earlier commitment is still sealed (R5).
3. `RING_WORK`: ring ID, miner, start prime, segments of rows in order of the
   main-chain prime (R7), signature; format in `ring-records.md`. It replaced the
   one-entry-per-prime `FIELD_ENTRY` (2026-11-25).

## Decided

### R1. Structure: two chains, main and extensions (2026-11-23, wording 2026-11-28)

- **Two chains (agreed 2026-11-28):** main and extensions. Consensus, finality and
  money are shared with the main chain; the per-ring links below are an index inside
  the extension chain. A ring block contains: ring ID, previous ring
  block hash, `depends_on` (the hash of the main-chain block that finalized
  the prime(s) it records), the entries, and the validators' signatures.
- **One consensus sequence, two files (agreed 2026-11-25,** replacing "final on
  their own"**).** Ring batches (complete segments from any rings) are a third
  kind of decision, in the same sequence as ranges and primes (A3-1). Main
  blocks stay in the main file; ring blocks go to one append-only rings file,
  linked per ring, with an index.
- **Links:** ring blocks point to the main blocks that finalized their primes,
  and the next main header points back through `extension_root`. A ring entry
  never changes a main-chain mathematical record; it only adds new money.
- **`extension_root` is required for correctness** (revised 2026-11-25): a
  Merkle root over pairs (ring ID → hash of that ring's latest decided block),
  including the registry. It covers every ring batch decided since the last
  prime. **Ring money counts from the main block that first includes it,** and
  a wrong root makes that block invalid. It also lets a light client prove any
  ring fact from one main header plus short proof paths.
- **Protection of the main chain:** a prime can always close without a ring
  batch; at most one ring batch between two main decisions, with a size limit;
  validators can pause one ring or all rings (R2).
- Example: q = 13 splits in Q(√17). The miner submits a `RING_WORK` segment with the row for 13 (generator
  (a + b√17)/2 of norm ±13). Validators check that 13 is final on the main
  chain with 13 ≤ F, that the rows of its segment are correct and complete (R7,
  R9), the norm equation, and uniqueness (R10). It becomes Q(√17)'s next
  block, and the next main header's snapshot points to it.

### R2. Validator gates, with advance notice (2026-11-23)

Two policy gates, voted by validator quorum, following the institutional
model in which validators provide settlement and policy, as regional
Reserve Banks do:

- **Gate 1, new rings (global):** open or closed. While closed, `RING_COMMIT`
  is rejected on arrival, and no fee is taken.
- **Open rings, at most (parameter 66, a policy tool; 50 proposed, 2026-11-29):** a
  limit on the total, since rings never close and κ limits only openings per epoch.
  Proposed rule: a `RING_COMMIT` is rejected on arrival, like gate 1 closed and with no
  fee, when open rings plus still-sealed commits reach the limit. So the limit is never
  passed, and a losing or expired commit frees its place. Paused rings count as open.
  To build with B3.8.
- **Gate 2, mining per ring (amended 2026-11-23):** a ring accepted while
  gate 1 is open is **immediately open for mining** once R5 settles whose it is,
  with no separate validator approval. Validators can only **pause** mining on a ring: with
  notice like other gate changes, or immediately as an emergency pause (below).
  The discoverer share accrues while mining is not paused.
- **Notice:** gate changes take effect only after a notice period of N blocks
  following the finalized vote, so miners can predict the rules (Nash
  credibility). N is parameter 11 (100 blocks to start).
- **Exception:** an **emergency pause** of a single ring takes effect
  immediately, and only if its verifier is shown to be faulty. It is recorded
  on chain. An **emergency pause of all rings** works the same way
  (2026-11-25), since rings share the consensus sequence and the ledger (R1).
  Built in B3.6 (proposed model of "shown faulty"): a quorum vote naming the hash
  of a fault report, in force from the block after the quorum; it can only pause,
  and unpausing takes the notice. A pause with notice is a vote like other
  parameter changes (one ring: its own vote kind; all rings: parameter 36).
- Commitments finalized while gate 1 was open may still be revealed within
  the reveal window after it closes.
- Gate states are part of the policy digest in every block header (D9).

### R3. Eligibility: |D| ≤ F² (2026-11-23)

A quadratic ring Q(√D) may be submitted when **gate 1 is open and
√|D| ≤ F**, i.e. the integer check **|D| ≤ F²**, where F is the main-chain
frontier. The same rule applies to real and imaginary fields, with no π.

- Eligibility (policy) and proof (mathematics) are separate: the certificate
  still gives generators for the non-inert primes up to the Minkowski bound
  M_K. Since M_K < √|D| ≤ F, every prime a certificate refers to is already
  on the main chain.
- With genesis F = 3: |D| ≤ 9, so six fields — D = 5, 8, −3, −4, −7, −8,
  i.e. Q(√5), Q(√2), Q(√−3), Q(i), Q(√−7), Q(√−2), all PIDs with empty
  certificates.
- Higher degrees: rule to be set in B2 (for example M_K ≤ F); the typed
  certificates (R4) allow it without a format change.

### R4. Generic, typed certificates and entries (2026-11-23)

- **Certificate size: at most 256 KB** (agreed 2026-11-25, starting value). In real
  rings the generators grow with the regulator, so from F ≈ 10⁴ this limits which
  rings can open before |D| ≤ F² does (`ring-records.md`, section 5). A compact
  form can come as a later certificate version.
- The block and registry never look inside a certificate. A registry entry
  stores the certificate **type** (1 = quadratic; more types later), a
  **version**, and the certificate bytes. Validators dispatch on the type.
- **Ring ID** = hash(type ‖ degree ‖ canonical identity bytes). For quadratic
  fields the canonical identity is D. A degree-2 field must use type 1, so the
  same field cannot be registered twice under different types.
- **Elements** are encoded as n integer coefficients plus a denominator,
  relative to the field's defining polynomial. For quadratic fields that is
  (a, b) / 2.
- **Field-chain entries** list the prime ideals above q as (e, f, generator)
  items, with the check Σ e·f = n.
- **Each degree has a sheet** answering the same questions (2026-11-25,
  `degree-sheets.md`).
- **Adding a certificate type** (for example cubic) is a protocol upgrade
  agreed by the validator community. It activates with notice at a block
  boundary (D12 versioning, R2 notice) and changes no existing chain.
- **Subfields:** fields of prime degree (2, 3, 5, …) have no proper subfields,
  so cubic rings are separate trees, like quadratic ones. From degree 4
  onward a field can contain smaller ones (for example Q(ζ₈) ⊃ Q(i), Q(√2),
  Q(√−2)), and a prime found in the smaller ring can split further. Then a
  ring block may carry an optional `depends_on_subfield` link to the subfield
  ring's block for the same q. Validators check consistency: the bigger
  ring's primes must map down (by the relative norm) to the smaller ring's
  primes. These are the edges between rings in the DAG.

### R5. Commit–reveal for new rings only (2026-11-23)

- Applies to ring registrations (`RING_COMMIT` → `RING_REVEAL`). The reveal
  must come **within 10 blocks** after the commit is finalized, otherwise the
  commit expires.
- **When a ring opens (agreed 2026-11-25).** The earliest commit wins, so a
  revealed ring opens as soon as **no earlier commit is still sealed** (each has
  been revealed or has expired). With none waiting, that is at once. Otherwise it
  waits, at most until 10 blocks after its own commit. Only commits before it can
  delay it; commits in one block count in their order in the block. If several
  revealed commits name the same ring, the earliest gets it.
- A **refundable deposit** (parameter 27, a policy tool) and the minimum fee
  (parameter 5, not refunded) accompany the commit. The deposit is returned with a
  valid reveal (also when an earlier commit gets the ring) and goes to the fee pool
  if the commit expires without one (anti-spam).
- Ring rows and main-chain ranges do not use commit–reveal: each prize is
  small, and copies are handled by arrival order (D4) and one entry per q per
  ring (R10). This can be strengthened later if copying is observed.

### R6. Founder record and reward schedule (2026-11-23)

Each ring's registry record carries:

- **founder (identity):** permanent attribution of who discovered the ring;
  never changes;
- **payee:** who currently receives the founder share. It starts as the
  founder and can be changed by a signed assignment;
- **liens (optional, versioned):** "pay lender L until X units are repaid,
  then return to the payee", so ring bonds can be pledged; proposed as
  `RING_LIEN` with a mortgage type (default) and an annuity type ("Lending: rings
  are land" in `monetary-layer.md`);
- **reward schedule:** a type plus parameters (founder share y, decay kind
  and rate, value of a ring prime), **copied from the validators' current policy when the
  ring is registered and fixed for that ring afterwards**. Validators may
  change the policy for future rings only, with notice. Existing ring bonds
  keep their terms.

The starting schedule (rule A4, 2026-11-26, `protocol-parameters.md`) gives each
ring prime a fixed value (100,000 micro-units to start), so every accepted ring adds
money and the number of rings accepted is the monetary lever. It replaced a budget per
main-chain prime shared by the open rings (A3, chosen after a simulation of options A–D
in `monetary-layer.md`). Its numbers are protocol parameters (D20); the format
covers the other options.

### R7. Ordering by main-chain prime, in segments (revised 2026-11-25)

Replaces ordering by norm. For quadratic rings the paid primes keep the same
order, since each has norm q.

- **One row per main-chain prime.** A ring's ledger goes through 2, 3, 5, 7, …
  in order and gives every prime a row: split, ramified or inert. Each ring
  has an explicit frontier ("complete up to q"), with **q ≤ F**. This replaces
  the earlier invariant that no norm passes F (in higher degrees a row may
  contain ring primes of norm q² and up).
- **Segment:** any number of inert primes, then one or more paid (split or
  ramified) primes, then the first inert prime after them, which closes the
  segment. A segment also closes at its **32nd paid prime**, with no closing
  inert prime; this covers long runs and rings that have no inert primes at
  all, such as Q(√2, √3).
- **At most 1,024 inert primes** before the first paid prime (2026-11-25). At
  1,024 with no paid prime, the segment closes as an **empty segment**, which
  pays nothing. A miner who wants the next paid primes submits it along with
  the following segment, so the ring is not stalled. It bounds message size;
  the longest run measured is 20.
- **One submission is exactly one complete segment.** Arithmetic fixes where a
  segment ends, so miners have no choice there. Nobody can copy a segment and
  extend it. Identical submissions are a tie, settled by the round's proposer
  plus the vote (a copier with a faster path to the proposer can still win).
  Segments are decided in order.
- **One signature may cover 1 to 64 consecutive segments** (agreed 2026-11-25; 64
  is a starting value), since an ML-DSA signature (3.3 KB) is far larger than a
  typical segment. Each segment still competes and is accepted on its own, like
  the tail of a range (D4).
- Each paid prime in a segment is rewarded separately (R11).
- Example, Q(√17): [2 | 3], [5, 7, 11 | 13, 17, 19 | 23],
  [29, 31, 37, 41 | 43, 47, 53, 59 | 61].
- **Why no holes:** every ring prime lies above exactly one main-chain prime,
  so covering every q covers all ring primes; since the ring is a PID, every
  other element is a product of them, up to units.
- **Measured run lengths** (all 351 PIDs with |D| ≤ 2209, primes to 20,000):
  longest inert run 20 (D = 2104), longest split/ramified run 23 (D = 721),
  latest first paid prime 41 (D = −163). Nothing guarantees a bound, so the
  rules do not assume one.
- A global order across all trees is **not** part of consensus. It is a
  derived index, as is order by norm.

### R8. Conjugates: one entry per split prime (2026-11-23)

When q splits into π and π̄, one entry is recorded with **one canonical
generator**; the conjugate is derived from it. There is one miner reward per
split q, since finding one generator finds both. As **assets**, π and π̄ are
distinct (different prime ideals, possibly different futures in larger
rings), and each receives half of the split's issuance.

**Asset name (agreed 2026-11-25): (ring number, q, i),** where i = 0 is the prime
with the smaller root (or the ramified prime) and i = 1 the one with the larger.
Main-chain prime p is (0, p, 0). Ring numbers follow the order of opening; signed
messages use the ring ID (R4). The name denotes the ideal, so the choice of
generator modulo units does not matter. The recorded generator is the one for
i = 0.

### R9. Inert primes are marked but not paid (revised 2026-11-25)

- The miner marks inert primes in the segment (about 2 bits each, no
  generator). Without the marks, "inert" and "not mined yet" would look the
  same after a ring's last entry.
- They pay nothing and create no asset. The main chain already paid for their
  primality.
- **Validators verify every row and never search for generators.** Inertness:
  one Kronecker symbol in quadratic rings; in degree n, irreducibility of the
  ring's polynomial mod q. The finitely many primes dividing the polynomial's
  index need a check covered by the ring's certificate (quadratics have
  none).

### R10. Units and associates (2026-11-23)

- A recorded generator must have norm ±q for a prime q > 1. Units (norm ±1)
  can never pass.
- **No padding (agreed 2026-11-25).** In real quadratic rings a generator could be
  made arbitrarily long by multiplying it by units. The certificate therefore
  contains a unit ε ≠ ±1 (not necessarily fundamental), and a generator is valid
  only if neither multiplying nor dividing it by ε makes its encoding shorter.
  Degree 3 and up: a length cap instead (proposed, `degree-sheets.md`).
- **Generator size is a policy tool (2026-11-28):** each coefficient of a recorded
  generator has at most parameter 65 bytes (4,096 proposed). Raising it lets rings with
  larger regulators be mined, at the cost of larger rows; the certificate limit (29) still
  decides which rings can open.
- **Exactly one row per rational prime q per ring,** so the same prime ideal
  cannot be recorded twice under different associates (π and π·ε).
- Special treatment of units (for example recording fundamental units as
  evidence) would be a new versioned entry type.

### R11. Ring reward split and upstream flow (2026-11-23, starting values)

- Each ring entry's issuance (in the same equal micro-units as the main
  chain; one unit of account) is split (revised 2026-11-24) **50% to the
  entry's miner** (found the generator), **35% upstream**, **15% to the ring's
  discoverer** (R6). The miner's proportion matches the main-chain prime
  finder's 50% (D8). There is no general validator share (`monetary-layer.md`).
- **Split and ramified entries issue the same total.** For split q, half of
  every share is paid in x and half in y (R8); for ramified q, all of it is
  paid in the single prime x.
- **Upstream** goes to the holders of the primes below, by one rule at every
  height (agreed 2026-11-25): **of whatever reaches a prime, its holders receive
  half (rounded down) and the rest is passed in equal parts to the primes
  directly below; the main-chain prime keeps all that reaches it.** So for
  quadratic and cubic rings everything goes to the main-chain prime's holders.
  The total stays 35% at any depth. Rings that are not PIDs, not open, or have
  not reached q are skipped. A ring that sits in a larger ring in several ways counts
  once per embedding, with an equal part each; this also splits a genuine tie between
  names of the same subring. Links are records that anyone may add later
  (2026-11-26, `degree-sheets.md`). Holders are those **at the end of the
  block before the entry is paid** (R13; spin-off model, `monetary-layer.md`).
- **Revised 2026-11-30 (founder): the 35% upstream share of the genesis primes 2 and 3 is not
  issued at all.** They have no holders (D7). The entry's miner (50%) and the ring's discoverer (15%)
  are paid as usual. This removes the validators' only issuance, so their income is fees and services
  only and they gain nothing from opening more rings (`monetary-layer.md`, the Fed's mandate). To be
  built with T2 (a consensus change; the ledger no longer needs the validator history for it).
  *Previous rule, replaced:* their 35% goes to the
  validators (2026-11-25), at most twice per ring. It is shared equally
  between the payout addresses of the validators active at the main block that
  pays the entry (remainder to the first by payout address; agreed 2026-11-25,
  instead of the epoch distribution, D17), in units of the new ring primes. The miner's 50% and the founder's
  15% are unchanged. This is the only issuance validators receive.
- Only split and ramified primes are paid (R9), so inert primes pay no
  one. A main-chain prime keeps earning for its **current holders**, not its
  original finder (confirmed 2026-11-24), each time it splits or ramifies in
  another ring.
- The numbers are starting values, to be finalized with the economics.

### R12. Galois and non-Galois rings; only degree-1 primes pay (2026-11-25)

- Rings may be opened whether or not they are Galois. A non-Galois ring K and
  its Galois closure are different rings, and each may be opened if it is a
  PID. This does not change the order of work: quadratic rings (all Galois)
  come first.
- **Each prime above q with f = 1 (norm exactly q) issues e/n of the entry's
  full amount,** where n is the degree. Under rule A4 this is e times the value
  of a ring prime, in every degree (`protocol-parameters.md`). Primes with f > 1 issue nothing and
  create no asset. In quadratic rings this is R8, R9 and R11 unchanged: split
  1/2 + 1/2, ramified 1, inert 0.
- The average issuance per row is 1/n in every ring (a transitive group has
  one fixed point on average; Chebotarev). Measured for primes to 100,000 in
  nine rings of degree 2 to 5, Galois or not: within 0.004 of 1/n.
- A prime with f = 1 is never merely extended from a smaller ring, so no prime
  ideal is issued twice, whatever order rings open in. Below it lie only
  primes with f = 1.

### R13. Ring awards are computed, not written (revised 2026-11-25)

Replaces payout records and claims (agreed earlier the same day).

- **The row is the payout record.** It says which prime produced which new primes, in
  which ring, by which miner, and in which main block h. The registry gives the
  founder's payee and the schedule, and the ledger fixes who owned the primes below.
  So what an address is due can be computed by every validator, and nothing is
  written for an owner:
  **owned = due from the row + received − sent.**
  Exact formula: `ring-records.md`, section 4.
- **There are no claims and no distribution script.** Awards belong to their owners
  from block h. Units are checked when spent.
- **All owned units earn from higher rings,** spent before or not. Each ring prime is
  issued once, so what an owner is due can be looked up.
- A balance counts as it stood at the end of the block before h; payouts apply before
  the block's transfers. If a prime is sold in the block of its split, the award goes
  to the seller. Units held by no one (fee pool) earn nothing.
- Amounts are rounded down per holder, and **the remainder is never issued**.
- The ledger keeps the ownership history that payouts refer to; a new entry replaces
  the last one if no payout lies between them.
- **Awards file:** a node may keep a list of awards per address, so that it can be
  browsed as in v1. It is rebuilt from the chain and is not part of any block.
- Writing owners into blocks was considered and not chosen: the size would grow with
  the number of owners, in every ring.
- Tested in `experiments/nested_rings/` (`lookup.py`, `spend_test.py`), outside the
  engine. The engine must repeat these tests, with the "pay everyone at once" ledger
  alongside.

## Proposed (awaiting agreement)

- **Merkle `state_root` (proposed 2026-11-25):** today it is one flat hash over
  every asset, key and nonce. A tree rehashes only what changed and allows
  short proofs.
- **Segments above degree 2 (proposed 2026-11-25):** a segment ends at an
  unpaid row rather than an inert one (some rings have no inert primes); the
  32 and 1,024 limits stay. The same thing in quadratic rings.
- **Lower rings first (proposed 2026-11-25):** a higher ring waits for its PID
  subrings, so that lower owners receive their share.
- **Automorphisms (proposed 2026-11-25):** no Galois flag. A certificate of
  degree ≥ 3 may list automorphisms; the ring is shown as Galois when n
  distinct ones verify. They shorten entries and never affect rewards.
- **Ties (reviewed 2026-11-23):** there is no global arrival order and there
  are no timestamps. Main-chain range ties (same end) are settled by the
  round proposer's choice plus the vote (D4). Ring certificates go to the
  earliest finalized commit (R5). Ring rows: one per q per ring (R10); if
  two compete, the proposer's choice plus the vote decides. A content-hash
  tie-break without sealed commits was rejected, because a copier could grind
  a lower hash.

## Open

- Ring issuance: starting rule and parameters in `protocol-parameters.md`; the
  backlog rule is proposed (B3.5: a prime is older than a ring if its block came
  before the ring's opening block), to agree.
- Canonical field identity for degree ≥ 3, and names of ring primes there.
