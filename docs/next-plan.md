# PrimeChain Next: plan

Status: agreed 2026-11-23. Supersedes the earlier milestone list in
`working-plan.md` and in the README as the working plan for Next.

## What we learned first (phase 0, done)

- `round-change-audit.md`: v1's round-change path compared against PBFT; the
  G2 stall; a two-phase (Tendermint-style) design, tested in models.
- `extension-certificates.md`: certificates for quadratic fields and an
  independent GMP verifier (1,165 certificates; the nine Heegner–Stark fields).
- `v1-baseline-measurements.md`: v1 runs at 36 integers/hour. The dominant
  cost is rebuilding node state per request (1.3–2.5 s of CPU each), not
  arithmetic and not the network.

Two consequences shape the plan:

1. **The first engineering priority is an in-memory engine.**
2. **One proper integer type everywhere** (decision D14 in
   `main-chain-design.md`). The in-order frontier will stay small in practice,
   but mathematical integers use arbitrary precision with a canonical bounded
   encoding across the main chain, rings, curves and landmarks. Amounts are
   checked 128-bit, and counters are 64-bit.

## Roles of the layers

- **Main chain:** the clock and the ledger. One block per prime. It opens
  rings through its frontier F, supplies certified primes to the layers
  above, and anchors them through `extension_root`.
- **Rings layer:** the ring registry (F-proofs with commit–reveal and
  discoverer attribution), and one extension chain (two chains in all,
  agreed 2026-11-28), where each opened ring records how each main-chain prime
  factors in it; a ring's records are linked per ring as an index.
- **Evidence and privacy:** class groups and supersingular curves, which
  later enable privacy.

## Two tracks

| Weeks | Track A: main chain | Track B: rings and evidence |
|---|---|---|
| 1 | **A1 Main-chain design:** block format (Merkle roots, `extension_root`, reserved privacy roots), segment submissions sliced at primes, evidence rule, two-phase any-quorum consensus with growing timeouts, signing domains, versioned types, reward as a function | **B1 Rings design:** registry (commit–reveal, discoverer, fees), field-chain format, anchoring. Quadratic first |
| 2–4 | **A2 Core engine:** one in-memory state with incremental updates; prime-block storage and index; segment checking with the sieve rule; deterministic slicing; replay reproducing v1 reward accounting; v1 features ported. Target < 200 MB of memory | **B2 Cubic and quartic certificates:** Dedekind–Kummer, O_K certification, canonical field identity |
| 4–6 | **A3 Consensus and network:** two-phase rounds, locks persisted before votes are sent, growing timeouts, equivocation evidence, process tests from the model scenarios; 3 local processes, then the 3 servers on 9339–9341 | **B3 Rings on chain:** registry and the extension chain wired into the engine through `extension_root`, using the same consensus, batched |
| 6–8 | **A4 + B4 Invited testnet:** main chain plus quadratic rings from day one; segment-miner client; proof-carrying query API; multi-day rehearsal next to v1, measured against the baseline | |
| later | **T-track (from 2026-11-30):** T1 wallet and explorer (`t1-plan.md`, `t1b-commands.md`), T2 governance and validator CLI, T3 operations tools, T4 ring client, T5 answers with proofs (A4). **L1 v1 carry-over** (agreed 2026-11-30, design after T1): see below. Public-launch preparation | **B5 Evidence expansion:** class groups, supersingular curves and isogeny graphs (p = 419 first), Diophantine searches; ceremonies for trusted public parameters (`ceremonies.md`); a web fallback with rewards. **B6 Privacy activation:** stealth addresses, then ring signatures, when the certified evidence allows |

The tracks meet only at the `extension_root` slot (fixed in A1) and at wiring
the rings into the engine (B3, after A2). The rings layer sits behind
`extension_root`, so if it has problems it can be paused without stopping the
main chain.

## Order to the testnet (agreed 2026-11-30, revised the same day)

The founder moved the money layer ahead of the launch, banks first, in the order the banks were
first discussed (deposits, reserves and interest, then cash and loans).

| Step | What |
|---|---|
| N5 | the 24-hour local testnet run; push with its results |
| **T1** | index and query socket (T1a); wallet, explorer, status file and signed observer checkpoints (T1b) |
| **M1 Banks: design refresh** | design only, alongside T1: banks connect to the validators as a whole, not to one regional validator (the regional model was dropped on 2026-11-30) |
| **M2 Notes** | promissory notes (veksels): `NOTE_ISSUE`, `NOTE_ENDORSE`, `NOTE_PAY`, overdue status, the three schedules, note series. Notes come first because deposits are notes (2026-12-02). **Part 1 built 2026-12-06:** issue (discount and fixed schedules, optional price), endorse (recourse, optional price), pay, overdue, the notes table under `finance_root`; wallet and explorer commands (`monetary-layer.md`, "Notes, part 1: as built"). Still to come: floaters, guarantors (aval), liens, note series |
| **M3 Banks** | `BANK_FOUND` and onboarding, the ownership table and charter, deposits as notes: term notes, and sight notes kept as one "deposit at bank X" asset per bank (deposit, redeem to any address with a deadline, interest index; not transferable, so no interbank clearing), reserve accounts held by the Fed, the reserve ratio, interest on reserves, the Fed fund and Fed shares, the prudential ratios, freezes; then the discount window on eligible notes (`monetary-layer.md`). **Part 1 built 2026-12-06:** founding, waiting, deposits, redemption with a deadline, settlement, the reserve account, freeze and reserve payment; wallet and explorer (`monetary-layer.md`, "Banks, part 1: as built"). **Part 2, first batch, built 2026-12-07:** reserve releases above ρ, deposit rates with notice before a cut, interest credits, overdue redemptions paid from the bank's capital after its reserve, unfreezing, activation checks ("Banks, part 2, first batch: as built") |
| **FX desk** | the bank's reference tool: quote, sell micro-units from stock for outside money, issue the sight note. No protocol change |
| **T2** | governance and validator commands; parameters 7, 81 and 82; the bounds |
| **Testnet** | invited: main chain, rings, wallet, banks with deposits and interest, notes; first outside observers |

**After the launch:** cash (blind signatures) as the first upgrade at a set height, with deposit
insurance (designed 2026-12-02, `monetary-layer.md`); then privacy
level 2 and observer recovery.

## Decision gates

- **A1:** evidence rule A/B/C; segment cap K; several miners per decision;
  stating "3 validators = crash-tolerant" plainly.
- **A2:** memory budget.
- **B1:** commit–reveal parameters; refundable deposit; discoverer share.
- **B2/B3:** eligibility rule (Minkowski or Bach); canonical identity.
- **B5/B6:** which evidence earns rewards; security threshold for privacy
  activation.
- **Before public launch:** migration and swap of v1 balances (L1 below).

## L1 v1 carry-over (agreed 2026-11-30, revised the same day; design document after T1)

v1 awards move to Next **as a one-time table in Next's first block**, not by a premine and sends by
hand. **Next does not build on v1:** it starts from prime 2 with its own rules and records and never
reads v1 data (revised at the founder's objection: starting from v1's frontier would make early Next
primes depend on v1's divisor records, and protocol changes would complicate replay).

- **Cutoff:** v1 is frozen at an announced height, and the full list of balances (address, prime,
  amount) is published with its hash.
- **Genesis table:** Next's first block carries, per address, the sum of its v1 holdings as one
  separate asset, **"v1"**, apart from Next's prime assets, so nothing collides with what Next mines.
  Replay only reads the table, like the genesis validator list; later protocol changes do not touch it.
- **Same keys:** v1 and Next use the same ML-DSA-65 keys and `pcpq1_` addresses, so holders (Kaito and
  the others) need to do nothing.
- **Old `pc1_` (Ed25519) addresses, if any hold balances:** claimed by a message signed with the old
  key that names a new address.
- **Founder or team allocation, if any:** a separate, public line in the same table, never mixed into
  the v1 list.
- **Checkable by anyone:** a tool recomputes the table from a v1 copy and compares its hash with Next's
  first block.
- **Rehearsal:** on the testnet with a copy of v1's real balances, together with Kaito, before the
  public launch.
- **Open:** what the "v1" asset is worth or can be exchanged for in Next (left to the design document);
  and if investors arrive first and object to carrying the v1 rewards over, the rule is revisited then.

## Open: why validators keep the Fed's mandate (noted 2026-11-30, to discuss before outside validators join)

A written mandate (`monetary-layer.md`) does not make anyone keep it; the design has to make good
policy the policy that pays validators best, and limit the damage when they stray.

**In place:**
1. **Small temptation:** validators get no issuance except the tiny ring share of 2 and 3. Their
   income is fees and services, which grow only if the chain is used.
2. **Limited damage:** hard bounds, at most 25% per vote, and monetary notice (parameters 81, 82).
3. **Public votes:** each is signed, states its goal, and is shown next to the measures.

**To design (starting points):**
4. **A locked stake:** validators hold a large amount of prime units, locked for a long time (for
   example a year), so a weak policy costs them too.
5. **A check from outside:** today only validators can remove a validator. Options:
   - holders can block a vote during its notice if enough of them object;
   - validators serve fixed terms and are re-approved.
6. **Last resort:** users and miners can follow a version of the chain without misbehaving
   validators.

**Agreed (the founder, 2026-11-30): the aim is independent validators.**
- **Aim:** each validator is run by its own person or group, holds its own keys, and follows the
  protocol version approved by the validators' vote. A validator that does not run the approved
  version is excluded.
- **Not the aim:** one body holding every key.
- **Today:** one body with one member, the founder. This will be said openly, with what it does and
  does not allow. No one can spend others' coins, mint outside the rules or fake a prime, because
  followers check every block.
- **Why the aim:** with independent operators, rule changes need 2/3 of them, quiet censorship needs
  collusion, and the chain survives the loss of any one of them. From four validators on, a single bad
  one can do nothing.
- **First candidates:** Kaito, if he stays involved; an applicant from Discord who went quiet.
- **The details are discussed later:** the operator agreement, the stake, removal, and the role of
  banks and holders. They are not needed now, unless elections are held on chain; that would need
  new, versioned transaction types (D12).

Items 1–3 suffice while the founder runs the validators. Items 4 and one form of 5 are needed before
outside validators join (with T2 and validator admission).

**Direction (the founder, 2026-11-30, to discuss):** model the whole validator system on the
Fed, but with no president appointing the board. Who takes the president's place is open.
- **Board terms (agreed 2026-11-30): exactly the Fed's.**
  - 7 seats, 14-year terms, one seat coming up every 2 years.
  - No second full term.
  - A member who leaves early is replaced only for the rest of that seat's term.
  - The founder appoints the first board with terms of 2, 4, 6, 8, 10, 12 and 14 years (as the Fed did
    in 1936).
  - Terms are counted in calendar dates, set in the board's charter.
  - Seats may stay empty until suitable people are found.
- **Nominations (agreed 2026-12-02):** after the founder's first board, banks nominate candidates for
  each seat that comes up, weighted by their Fed shares (`monetary-layer.md`, "The Fed fund"). Who
  confirms them is open.

**Validators' incentive to stay honest (parked deliberately by the founder, 2026-12-04):** a large,
separate topic, to be designed on its own. Starting points (`foundations-notes.md`, sections 5–6):
- **Accountability first:** two conflicting signed votes are their own proof; detection is certain.
- **Bounded penalties:** with certain detection, a modest penalty deters (Becker 1968): the bond
  (item 4) or the seat, never more. Transparency instead of severity.
- **Stated openly:** BFT needs n ≥ 3f + 1. Today's 3 validators survive one crash but no dishonest
  validator; 4 tolerate one, 7 tolerate two. Aim: at least 4 independent validators at mainnet launch,
  7 later.

**Voting (agreed 2026-12-04):**
- **Institutions vote in public:** banks (nominations), validators (parameters, versions) and the board
  sign their votes on the chain, so every vote can be checked and attributed, as with legislators'
  recorded votes.
- **One yes/no vote per nominee** (approval voting), not rankings; ranked rules can always be gamed
  (Gibbard–Satterthwaite).
- **No secret-ballot cryptography** unless individual holders ever vote; it would then be designed
  separately (verifiable, receipt-free, coercion-resistant).
- **A cap per bank** on the nomination weight (for example 20%) is to be decided with the Fed
  ownership rules, so that one large bank cannot carry a nomination alone (the governance result in
  `foundations-notes.md`, section 4).

## Observers and recovery (agreed 2026-11-30)

**Observers:** like the Fed's examiners, they do not run payments; they check and report.
- **What they are:** followers (N4) run by known, independent parties, with the index on (T1a).
- **What they do:**
  - check every block and keep a full copy of the chain file;
  - publish a **signed checkpoint** every N blocks (height, block hash, state root);
  - raise alarms on conflicting signatures, transfers left waiting while blocks arrive, validators
    offline or on an old version, and announced rule changes;
  - serve the explorer, history and status file (T1).
- **What they don't do:** they never vote or sign blocks, so they cost consensus nothing.
- **The path to validator:** someone runs an observer first, shows uptime, then may become a validator
  (the "observer uptime" criterion of `validator-economy-v0.md`).
- **First candidates:** Kaito and the Discord applicant, on testnet.

**Signed checkpoints:** a small addition to T1b. The follower signs its status file with its own
observer key. No protocol change.

**Recovery: when validators are captured, the observers start new validators and the chain goes on.**
- **When:** only for these four reasons:
  1. a halt (no blocks for T hours);
  2. provable cheating (conflicting signatures or an invalid block);
  3. proven blocking of transactions over a long window;
  4. stolen keys.

  A policy disagreement within the rules is **not** a reason. It goes through objections and the
  mandate.
- **Steps:**
  1. **Last good block:** from the signed checkpoints, the last height h* that all observers agree on
     before the capture.
  2. **Recovery statement:** signed by at least 2/3 of the registered observers. It holds h* and its
     hash, the evidence, and the new validator set (keys and operators).
  3. **New validators start from the state at h*.** Every balance, address and nonce stays as it was.
  4. **Valid user transfers after h* are carried over.** The owners signed them, and nonces prevent
     double spending.
  5. **Switching:** followers, wallets and miners set to trust the registered observers switch
     automatically on a valid statement; anyone else switches by hand.
- **Limits on observers:**
  - evidence is required;
  - the 2/3 threshold;
  - balances are fixed at h*, and anyone can check them;
  - a short wait before activation, except after a halt;
  - the new validators are named.
- **Precedent:** chains have restarted from an agreed last good state, for example Solana's
  coordinated restarts and Cosmos chains restarting from an exported state. Here the restart is run
  by independent observers, not by the captured validators.
- **Capture test:** in the long-run harness:
  1. capture the test validators (stop them, or make them sign conflicting blocks);
  2. the observers sign a recovery statement;
  3. new validators start from h*;
  4. check that the balances at h* are identical, that the valid transfers are carried over, and
     that the followers switch.
- **When it is built:** after T1, alongside validator admission. It needs the recovery statement and a
  change of validator set without the old validators' signatures. Starting values (N, T, the window,
  the wait) are proposed then.

## Security: never stuck with one signature scheme (agreed 2026-12-03)

**The founder:** we must stay flexible in the key scheme, so that one compromised algorithm never traps
the chain. Prompted by reports (Metzdowd cryptography list, 2026-12-01) of Anthropic results that are
"not an immediate break" but "lower long-term confidence in structured lattices". ML-DSA-65 (Dilithium),
used for every key in the chain, is a structured lattice scheme.
1. **Scheme agility, checked end to end:** every key carries a scheme and version; an address holder can
   move to a new scheme with one signed migration; validators can rotate their consensus keys likewise.
   Addresses are hashes of keys, so a key is not exposed until its first use.
2. **Hybrid signatures for every key, no PQ-only (agreed 2026-12-04):** ML-DSA-65 plus Ed448 (Ed25519
   until 2026-12-05: moved to the 448-bit curve after the December 2026 advisories on 256-bit curves,
   before any network used it; `t1b-commands.md`); a signature is valid only if both parts check, so a
   forger must break both (a lattice break alone or a quantum computer alone is not enough). Cost: +57
   bytes of key and +114 bytes of signature, about 3% of a transfer. ML-DSA-65 -> ML-DSA-87 for
   the hybrid keys was agreed on 2027-01-02, from the next testnet reset (`signature-level.md`). Applies to validator consensus keys and to user keys from T1b on; both halves derive from
   the same 24 words (4). Following the cryptography list (cirg.org statement 2026-11-30, Gutmann,
   Fairbrother, 2026-12-02/03): "change to hybrid, no PQ-only allowed". Addresses carried over from v1
   (ML-DSA only) keep working and move to hybrid with one signed migration (1).
3. **An emergency scheme ready:** SLH-DSA (SPHINCS+, FIPS 205), which rests only on hash functions;
   large signatures (about 8–17 KB), so for validator keys, cold keys and emergency migration.

4. **Keys always derive from the 24-word seed in one standard way** (T1b), so an owner can later
   prove ownership by a zero-knowledge proof of the seed, built only on hash functions (a STARK), even
   after the signature scheme is broken and even for keys already used.
5. **A migration path with a deadline,** decided by validator vote: the new scheme is added, holders move
   their funds by height H, and after H old-scheme signatures are no longer accepted.
6. **Rescue after the deadline:** funds not moved in time stay claimable by a seed proof (4) or by
   commit, delay and reveal (the owner first posts a hash committing to the move, waits, then reveals the
   old signature; an attacker cannot jump ahead). Lost access is the exception, not the rule.

7. **Banks as a further line of defence:** deposited primes are migrated by the bank; depositors' notes
   are protected by `ACCOUNT_RECOVER` and the emergency hold (`monetary-layer.md`, "Banks in a signature
   compromise"). A clear advantage of banks for the chain.

Old blocks need no new signatures: final history rests on hashes and finality, not on old signatures
staying unforgeable (signatures may even be pruned after finality, D15).

To do: review the code and formats for (1) and propose (2), (3) and (4)–(6) concretely, before the
testnet.

## Alongside

- v3 position paper and a reply on Metzdowd, once A2–A4 have results.
- Collaborators.
- The optional landmark/ECPP track for "difficult primes".
- Economics: the issuance function and the discoverer share.

## Working rule

A clean design comes first: open decisions and worked examples, agreed in
discussion, before implementation (`feedback`: design before code).
