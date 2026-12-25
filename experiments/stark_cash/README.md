# STARK cash: spend proof measurement (off chain)

Two programs for Plonky3 (github.com/Plonky3/Plonky3, commit 0d803737b6, MIT or Apache 2.0),
run as examples of its `p3-poseidon2-air` crate:

- `pc_spend.rs`: only the hash work of a spend (Poseidon2 rows, no links), for a first size.
- `pc_spend_circuit.rs`: the full spend statement (since 2026-12-25 without the rule on the new note's
  opening; the wallet's prover is `next/rust/cash-verifier/src/bin`). Public: the value and stamp tree roots, both
  nullifiers, the new note's commitment (or the payee), the denominations, series and network.
  Private: both notes' keys and randomness, both paths of depth 32. One Poseidon2 permutation per
  row, 128 rows, fixed selector columns. It also runs attacks that must all be refused.

To run: copy both into `poseidon2-air/examples/` of the Plonky3 checkout, add
`postcard = { workspace = true, features = ["alloc"] }` to that crate's dev-dependencies, then

    cargo build --release -j1 -p p3-poseidon2-air --example pc_spend_circuit
    ROWS=128 BLOWUP=2 QUERIES=50 POW=16 target/release/examples/pc_spend_circuit

With `GOLDEN=golden.json` the circuit program also records one verification: the proof, the
public values and every Keccak call of the transcript. `replay_transcript.py golden.json`
rebuilds the start of that transcript from the rules in docs/stark-verifier-spec.md, with its
own Keccak and without Plonky3 (run it with `python3 -I`). The recording is not kept in git
(about 330 KB); make a fresh one.

`ref_verify.py golden.json` is a reference verifier in Python, written from the spec with no
Plonky3 code: it parses the proof file, replays the whole transcript, checks the spend rules at ζ,
all Merkle openings and the FRI folding, and accepts the honest proof (about 6 s). `attack_ref.py golden.json`
tampers with the proof and the public values and checks it refuses; with a second file,
recorded by the circuit program with `GOLDEN_FORGED=forged.json`, it also checks that a proof
made for a note that is not in the tree is refused (only the spend rules catch it).

`vectors/` holds proofs and their public values from the Rust prover: a refresh, a redemption
(`MODE=1`) and a forged refresh (a note not in the tree), for the C++ verifier's tests (`ctest -R next_stark`). Remake them with the
circuit program (`GOLDEN`, `GOLDEN_FORGED`) when the circuit changes; the verifier key is the
same on every run, as the setup uses a published seed.

`vectors/chain_refresh` and `vectors/chain_redeem` are proofs about real trees: the fixed notes of
the validator's cash test (`ctest -R next_cash`). The witnesses come from
`primechain-cash-tests chain-witness <dir> primechain-next-dev pchy2_00112233445566778899aabbccddeeff00112233`;
the circuit program proves a witness file with `WITNESS=<file> OUT=<stem>` (format at
`witness_from_file`) and writes `<stem>.proof` and `<stem>.public`. Remake both if the notes, the
tree or the circuit change.

Results and decisions: docs/monetary-layer.md, "The STARK note pool".
The circuit's layout is final (docs/stark-verifier-spec.md, part 1, "The spend statement").
