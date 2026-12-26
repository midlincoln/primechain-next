# Cash: brief for an outside review (draft, 2026-12-26)

PrimeChain Next is a blockchain in development whose blocks are found by searching for primes.
It has private cash: notes held in wallets, spent with STARK proofs, so that a spend does not
show which note it was. Cash runs on our testnets only. Before anyone uses it for real value, we
would like someone outside the project to try to break it.

This page says what the cash does, which files matter, what we are least sure of, and what we
can give a reviewer. The repository is public: github.com/midlincoln/primechain-next.

## What the cash does, in short

- A **note** is a secret in a wallet. The chain stores only its commitment, a leaf in a hash tree
  of depth 32. There is one tree and one vault per kind (series and denomination).
- A **bank buys** notes: it pays the value into the kind's vault, and the leaves are added.
- A **spend** is a STARK proof that the spender knows a note in the tree, without saying which
  one, plus the note's nullifier, which marks it as used. It either **refreshes** the note into a
  new commitment (that is how a payment works) or **redeems** it to an address, which the vault
  pays. Every spend also uses up a small **stamp** note, which pays the fee, so that the fee
  names no account.
- Hashes inside the proof are Poseidon2 over BabyBear. The proof system is Plonky3's uni-stark
  with hiding FRI, at a pinned commit, with one fixed circuit and configuration.
- **Two verifiers check every spend:** our own, written in C++ from a specification, and
  Plonky3's, called from Rust. Both must accept.
- **If something goes wrong:** a kind can be frozen, automatically or by the validators' vote,
  and then closed for good. Holders then claim by revealing their note (no proof), and the vault
  is shared among them.
- **Limits:** a total and a per-kind cash limit, two spends per block, and a speed limit on
  redemptions. They bound the loss if the proofs can be forged.

The full design, with the reasons for each choice, is the "Cash" section of
`docs/monetary-layer.md`, from "The STARK note pool" onwards.

## What we would like found

In order of importance:

1. **Making money:** a spend accepted for a note that does not exist, a note spent twice, or a
   kind's vault paying out more than was put in.
2. **Taking someone else's money:** redirecting a spend or a claim, or spending a note without
   its secret.
3. **Stopping the chain:** a spend, proof or claim that makes validators disagree, crash or run
   out of memory, or that leaves block builders unable to build.
4. **Losing the privacy:** a spend that shows which note it was, or a leak of a note's secret
   through the proof, the wallet or its queries.

## Where to look

| Part | Files | Lines |
|---|---|---|
| Specification of our verifier | `docs/stark-verifier-spec.md` | 420 |
| Our verifier (C++, standard library only) | `next/src/stark_spend.cpp`, `next/include/primechain_next/stark_spend.hpp` | about 800 |
| The circuit as Plonky3 sees it, and Plonky3's verifier | `next/rust/cash-verifier/src/air.rs`, `lib.rs` | about 250 |
| The prover the wallet runs | `next/rust/cash-verifier/src/bin/primechain-cash-prover.rs` | 151 |
| The circuit as first measured, with attacks | `experiments/stark_cash/pc_spend_circuit.rs` | 364 |
| A reference verifier in Python, and a transcript replay | `experiments/stark_cash/ref_verify.py`, `replay_transcript.py` | about 460 |
| Hashes and the tree in C++ | `next/src/cash.cpp` | 131 |
| The chain's rules: buy, spend, freeze, close, claims | `next/src/engine_cash.cpp` | 879 |
| The wallet: notes from the key, texts, the prover's sandbox | `next/clients/cash_wallet.cpp`, `.hpp` | about 490 |
| Tests | `next/tests/stark_spend_tests.cpp`, `cash_tests.cpp`, the cash parts of `next_tests.cpp` and `net_tests.cpp` | |

The Plonky3 source is an unchanged copy in `third_party/plonky3`, at commit 0d803737b6. We are
not asking for a review of Plonky3 itself, only of how we use it.

## What we are least sure of

1. **The circuit.** Does it really bind every part of the statement: that the note is a leaf of
   the tree named by the root, that the nullifier belongs to that note, and that the
   denomination, series and network are the note's own? Are the path bits and selectors
   constrained in every row where they matter? On 2026-12-25 we removed the rule that the
   spender knows the new note's opening, so that a payer can pay straight into a receiver's note.
   We think this is safe (the reasoning is in the spec, "The spend statement"), and we would like
   it checked.
2. **Our verifier against the specification, and the specification against Plonky3.** In
   particular: everything that should enter the Fiat-Shamir transcript does; every width and
   count is checked, since the Merkle sponge has no padding; the hiding budget; the verifier key,
   which is made from a published seed so anyone can remake it.
3. **The security level.** Two estimates for the proof system alone, both from Plonky3's own estimator
   (`uni-stark/src/security.rs` over `p3-security`, `conjectured_security_report` and
   `proven_security_report`, at the pinned commit), run on our one configuration: 128 trace rows
   (256 with hiding), blow-up 4, 50 queries, 16 bits of query grinding, hiding FRI with 4 random
   codewords, BabyBear with its degree-4 extension, Keccak-256 commitments
   (`experiments/stark_cash/pc_spend_circuit.rs`, line 285). About **104 bits** under the FRI
   conjecture the estimator calls conjectured (as in ethSTARK), and **65 bits** proven, in the list
   decoding regime; the proof is about 150 KB. We have not checked the estimator ourselves. These are
   estimates for one component, not a statement that the whole system is secure: they say nothing
   about the circuit, our verifier, the transcript, the hashes or zero knowledge. Is this a reasonable
   choice for cash with limits on it, and are the parameters right for that level?
4. **Zero knowledge.** Plonky3's documentation warns that hiding commitments alone do not make a
   whole system zero knowledge. Is our configuration zero knowledge for this statement?
5. **The two verifiers.** They share the design of the proof system, not code, so a flaw in the
   design would pass both. Could the two disagree on an honest proof, and so split the
   validators, or be used to slow them down?
6. **The chain's rules.** The recent-roots window (100 roots), the order of checks in a spend,
   the automatic freeze, the claims (a sealed claim first, then the note's secret, then payment
   in shares), and rounding in the shares.
7. **The wallet.** Notes are derived from the wallet's key (8 bytes reduced mod p per element, a
   bias of about 2^-33). The prover runs with its network system calls blocked by seccomp. The
   wallet downloads every leaf instead of asking for its own path, and asks about a nullifier
   only after trying to spend it.

## Known gaps

- **Outside reviewer 1 (2026-12-26)** found four faults in tests, governance and reporting, and none in the
  accounting they traced; they did not run the Rust verifier, the network tests or any attack. Their
  report covers no proof soundness, privacy or strength, and recommends keeping cash on the testnet.
  Fixed since: the comparison test that could pass with nothing compared, a cash series vote out of order,
  the Rust version (1.88), and the verifier counters, which now name their direction.

- The every-byte flip test of the specification passed on 2026-12-26: a flipped bit at each of the
  151,757 bytes of a proof, every copy refused by both verifiers. It flips one bit per byte, not every
  bit, and only in the honest proof.
- The cash readers have not been fuzzed.
- There is no formal proof of the circuit. One outside review so far (above), of tests, governance and
  accounting, not of the proofs.

## What we can give a reviewer

- Proofs, public values and witnesses for honest and forged spends in
  `experiments/stark_cash/vectors`, and a recording of one full verification (every Keccak call of
  the transcript) made on request.
- Build instructions and the test commands (`ctest -R "stark|cash"`). Building needs CMake, a C++20
  compiler and Rust. All Rust code is vendored, so the build runs without network access.
- Access to our current testnet, with test notes and a bank that sells them, so that a reviewer can
  try spends on a live chain of three validators.
- Answers from us on any point of the design, and the reasons we decided as we did.

## How to report

To the founder, privately, before anything is published. We will say publicly what was found and
what we changed, with the reviewer's name if they wish.
