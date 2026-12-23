# STARK cash: spend proof measurement (off chain)

Two programs for Plonky3 (github.com/Plonky3/Plonky3, commit 0d803737b6, MIT or Apache 2.0),
run as examples of its `p3-poseidon2-air` crate:

- `pc_spend.rs`: only the hash work of a spend (Poseidon2 rows, no links), for a first size.
- `pc_spend_circuit.rs`: the full spend statement. Public: the value and stamp tree roots, both
  nullifiers, the new note's commitment (or the payee), the denominations, series and network.
  Private: both notes' keys and randomness, both paths of depth 32. One Poseidon2 permutation per
  row, 128 rows, fixed selector columns. It also runs attacks that must all be refused.

To run: copy both into `poseidon2-air/examples/` of the Plonky3 checkout, add
`postcard = { workspace = true, features = ["alloc"] }` to that crate's dev-dependencies, then

    cargo build --release -j1 -p p3-poseidon2-air --example pc_spend_circuit
    ROWS=128 BLOWUP=2 QUERIES=50 POW=16 target/release/examples/pc_spend_circuit

Results and decisions: docs/monetary-layer.md, "The STARK note pool".
This is a measurement, not the production circuit: the tree, nullifier and commitment layouts,
the tags and the parameters are placeholders until they are designed.
