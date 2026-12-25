# Plonky3, vendored

The 20 crates of Plonky3 0.8.0 that its verifier needs, unchanged, from
https://github.com/Plonky3/Plonky3 at commit 0d803737b681774186cd283b1fd2d8e493655c82
(MIT or Apache-2.0, see the licence files). `Cargo.toml` here is the original workspace file: it lists
crates that were not copied, and only gives the 20 their shared settings.

The outside crates they use are in `third_party/rust-vendor`, as `cargo vendor` writes them, with
checksums. Both are used by `next/rust/cash-verifier`.
