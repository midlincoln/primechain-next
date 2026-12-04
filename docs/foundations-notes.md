# Foundations notes: information, work, validators and politics (2026-12-04)

**Status:** notes from a discussion between the founder and Claude, kept as material for the papers.
Not a design decision. Literature marked *(to verify)* is cited from memory and must be checked before
it goes into a paper. Numbers are order-of-magnitude estimates, not measurements.

## 1. Information wants to be free: what physics and information theory say

**The founder's starting picture:** a pure enantiomer racemizes over time because the mixture has
higher entropy. Does protected information likewise drift toward being unprotected?

- **The isomorphism is exact.** Shannon's entropy H = −Σ p log p is Gibbs' entropy; Jaynes (1957) read
  statistical mechanics as inference. Landauer (1961): erasing one bit costs at least kT ln 2.
  Bennett (1982): copying can in principle cost nothing; only erasure has a price.
- **Computational secrecy is metastable, like a pure enantiomer.** Its lifetime is set by a barrier:
  - brute force is crossing the barrier (for 256-bit keys, beyond the Sun's energy even at Landauer's
    limit);
  - cryptanalysis is a catalyst: it lowers the barrier without changing where things end (the 2026
    structured-lattice results are a possible catalyst for ML-DSA);
  - a quantum computer is tunnelling (Grover halves the exponent; Shor removes the barrier for RSA and
    Ed25519).
- **Perfect secrecy is stable.** Shannon (1949): a one-time pad leaks nothing, ever, if the key is
  random, as long as the message and used once. It is a theorem; it fails only when its assumptions
  fail (Venona: reused pads). The price is stated by the theorem itself: as much key as message.
  Other routes: Wyner's wiretap channel (1975), Csiszár–Körner (1978), Maurer (1993), BB84 (1984).
- **The one place nature refuses copying:** the no-cloning theorem (Wootters–Zurek 1982) for unknown
  quantum states.
- **Brand's "information also wants to be expensive"** (1984): the founder finds no support for it as
  a law, and physics agrees: copying is free. **Bitcoin locates the cost:** the ledger is free to copy;
  what is expensive is *agreement on which copy counts* (the double-spend problem is the copying
  problem). That is how information became money.
- **PrimeChain's version:** a new prime or factorization is expensive to find and free to check. The
  expensive half and the free half in one object.
- **For the design:** hybrid keys are two independent barriers on different chemistry; SLH-DSA and the
  seed proof rest on hashes, the barrier we trust most; migration with a deadline is re-purifying the
  sample before it racemizes (`next-plan.md`, "Security").

## 2. The sieve and what the chain records

- Every composite n has a prime factor ≤ √n (if n = ab with a ≤ b then a² ≤ n). At most one prime
  factor exceeds √n.
- **Sieve of Eratosthenes:** with the primes ≤ √B, mark their multiples in a range up to B. Unmarked
  numbers are prime; marked numbers are exactly the composites, and the first marking prime is the
  smallest prime factor. Dividing out the marks leaves at most one large prime, so the full
  factorization follows.
- **The reach squares each round:** primes to 194 sieve to 37,636, those to about 1.4 billion, and so
  on. The primes already on the chain sieve the next stretch of the frontier.
- **Pratt certificates come free:** p − 1 is below p, so its factorization is already recorded.

## 3. What our work costs in joules

- **Bitcoin:** about 6×10²³ hashes per block, about 10¹³ J (2.5 GWh) per block, set artificially by
  the difficulty.
- **Us:** a block closes with the next prime, about ln N numbers after the last. Per number, sieving
  costs about log log N steps while the primes ≤ √N fit in memory.

| Frontier N | Per number | Per block |
|---|---|---|
| up to 10¹⁹ | ~0.1–1 µJ | ~10⁻⁵ J |
| 10²⁴ | ~1 µJ | ~10⁻⁴ J |
| 10³⁰ | ~30 µJ | ~2 mJ |
| 10⁴⁰ | ~0.01–1 J | ~1–100 J |

- **When would one block cost as much as Bitcoin's?** Only for numbers of about 10–40 million digits
  (record-Mersenne size), searched at random. Consecutive scanning never gets there: the frontier
  moves linearly with work (at 10⁹ numbers per second, about 3×10¹⁶ per year), so it stays below
  2⁶⁴ for centuries.
- **The real joules are the servers:** three validators at about 100 W and a block every ~7.5 s is
  about 2 kJ per block, 10⁸ times the mathematics and 10⁹–10¹⁰ times less than Bitcoin.
- **The real long-run cost is storage:** we record a fact about every number. Pruning, checkpoints
  and follower sync (D15) answer it.

## 4. Useful work: what others found

- **Primecoin** (Sunny King, 2013): Cunningham and bi-twin chains, origin divisible by the block hash,
  probable primes only (Fermat base 2 plus Euler–Lagrange–Lifchitz). Still running, tiny. Lessons:
  useful work alone did not create value; probable is not proven; its security still rested on
  burned energy.
- **Hoffmann, "Challenges of Proof-of-Useful-Work"** (arXiv 2209.03865, 2022). Properties PoW needs:
  work bound to the block, a chance for small miners, fast verification, adjustable difficulty.
  Findings: verification is every scheme's main weakness; useful results bloat the chain and slow
  syncing; mathematical problems suit best; schemes that rely on authorities (Coinami) become "a
  hybrid of Proof-of-Authority and PoUW", which he criticizes as centralization.
- **Where we stand:** validators give security, miners give knowledge, so block binding and
  difficulty are not needed for security; verification is proven and cheap. Two points still apply:
  data size, and fairness for small miners (the N5b test).
- **Our answer to the authority critique:** nobody chooses the problems (the frontier is fixed by
  mathematics), and everyone re-verifies every result. We trust validators for ordering, not for the
  truth of the mathematics.
- **Lee Hyunseok, "Verifiable Constraints for Long-Horizon Proof-of-Work Ledgers"** (cryptography list,
  2026-12-03), on the HEN design:
  - any reward that is concave and zero at zero rewards splitting into fake identities (three
    identities earn 39% more), and a cap per entity needs a trusted judge of identity;
  - a holder above half the quorum can pass a proposal alone.
  Our rewards are proportional, so the first does not apply; the second applies wherever votes are
  weighted by holdings (bank nominations; hence a cap per bank, `next-plan.md`).

## 5. The price of removing proof of work

**The founder's point:** replacing proof of work with useful work brings validators, and so more
centralization: "less BFT". This is right and should be said first, by us.
- BFT with n validators survives f dishonest ones only if n ≥ 3f + 1. Three validators survive a crash
  but no liar; four tolerate one; seven tolerate two. Bitcoin tolerates an attacker below roughly half
  the hashpower (less, given selfish mining), and anyone may join.
- **What we get in exchange:** finality without forks, almost no energy, and miners free to do useful
  work.
- **How the gap closes:** more independent validators (4 at launch, 7 later), observers and recovery,
  and later open entry under public rules.

## 6. Game theory, fairness and politics

**The founder's view:** this is not separate from politics. A chain is an executable constitution:
every rule explicit, every payoff measurable, every failure visible. It may be the sharpest example of
the mathematics behind political structures, and it could show their boundaries before such
structures are tried at a cost in lives. Bitcoin and PrimeChain are two such experiments.

**Literature to build on** *(to verify)*:
- **Bitcoin's equilibria:** Kroll, Davey, Felten (2013), honest mining is *a* Nash equilibrium; Eyal
  and Sirer (2014), selfish mining breaks it from about 25–33% of hashpower; Budish (2018/2022), the
  security cost must scale with the value protected, burned every block.
- **Where BFT provably gains:** Budish, Lewis-Pye, Roughgarden (2024): permissionless proof of work must
  prepay security in energy, while accountable finality lets an attack be punished afterwards, since
  conflicting signatures prove who cheated. Our gain, if validators have something at risk.
- **Players who may lie:** BAR model (Aiyer et al. 2005); (k,t)-robust equilibria (Abraham, Dolev,
  Gonen, Halpern 2006): a strategy that holds against coalitions of k and t faulty players.
- **Fair rewards:** Chen, Papadimitriou, Roughgarden (2019): proportional rewards are the only rule that
  is symmetric, Sybil-proof and collusion-proof. FruitChains (Pass and Shi 2017): small miners' fair
  share.
- **Deterrence:** Becker (1968): penalty × probability of detection must exceed the gain. Where
  detection is unlikely, states escalate penalties, in some to death. Accountable BFT makes detection
  certain, so a modest, bounded penalty suffices. Transparency instead of severity, a mathematical
  argument.
- **Voting:** Arrow, Gibbard–Satterthwaite (every rule with three or more options can be gamed);
  election cryptography (Helios; Juels–Catalano–Jakobsson) protects individual voters from coercion.
  Institutions vote in public (`next-plan.md`, "Voting").

## 7. Open questions for a paper, "The game theory of PrimeChain"

1. **Validators:** under what bond and penalty is honest validation a (k,t)-robust equilibrium? (The
   founder has parked this as its own topic.)
2. **Miners:** do our rewards meet the Chen–Papadimitriou–Roughgarden axioms; is a small miner's
   expected share proportional?
3. **Attack cost:** our cost of attack against Budish's bound for Bitcoin, in numbers.
4. **Governance:** bank nominations weighted by Fed shares, with a cap; when does one holder or a
   small coalition decide alone?
5. **Institutions as experiments:** which of our rules (board terms, observers, recovery after
   capture) can be stated as theorems about what no coalition can do?
