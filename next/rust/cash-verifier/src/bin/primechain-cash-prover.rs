//! The wallet's prover of a cash spend (docs/monetary-layer.md, cash step 5). A program of its own, so
//! that the wallet can start it with the network system calls blocked: it reads the witness from
//! standard input and writes the 46 public values (little-endian u32) and then the proof to standard
//! output. It opens nothing but /dev/urandom, and its messages never repeat its input.
//!
//! Input, whitespace-separated numbers: mode (0 refresh, 1 redeem), network; for the value note and
//! then the stamp: denomination, series, key[4], randomness[4], leaf index, 32 siblings of 8 values
//! (bottom up); then the 8 out values: the new note's commitment, or the payee (20 bits each).
//!
//! `primechain-cash-prover key` prints the verifier key (the constant in next/src/stark_spend.cpp).
use std::io::{Read, Write};
use std::process::ExitCode;

use p3_baby_bear::{
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL as RC_F, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL as RC_I,
    BABYBEAR_POSEIDON2_RC_16_INTERNAL as RC_P, GenericPoseidon2LinearLayersBabyBear as LL, default_babybear_poseidon2_16,
};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{RoundConstants, generate_trace_rows};
use p3_symmetric::Permutation;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed};
use primechain_cash_verifier::air::*;
use primechain_cash_verifier::{Config, P, ROWS, config, config_with, verify};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

fn fresh() -> Result<StdRng, &'static str> {
    let mut s = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| "no randomness")?;
    f.read_exact(&mut s).map_err(|_| "no randomness")?;
    Ok(StdRng::from_seed(s))
}

struct Input<'a>(std::str::SplitAsciiWhitespace<'a>);
impl Input<'_> {
    fn number(&mut self) -> Result<u64, &'static str> {
        self.0.next().ok_or("the witness is too short")?.parse().map_err(|_| "the witness has something that is not a number")
    }
    fn felt(&mut self) -> Result<F, &'static str> {
        let v = self.number()?;
        if v >= P as u64 { Err("the witness has a value outside the field") } else { Ok(F::new(v as u32)) }
    }
    fn felts<const N: usize>(&mut self) -> Result<[F; N], &'static str> {
        let mut out = [F::ZERO; N];
        for x in &mut out { *x = self.felt()?; }
        Ok(out)
    }
}

fn hash(x: [F; 16]) -> [F; 8] {
    let o = default_babybear_poseidon2_16().permute(x);
    core::array::from_fn(|i| o[i])
}

fn prove(text: &str) -> Result<(Vec<u32>, Vec<u8>), &'static str> {
    let mut input = Input(text.split_ascii_whitespace());
    let mut rng = fresh()?;
    let mode = input.number()?;
    if mode > 1 { return Err("the mode is 0 or 1"); }
    let net = input.felt()?;
    let mut rows: Vec<[F; 16]> = (0..ROWS).map(|_| rng.random()).collect(); // unused rows are random
    let mut bits = vec![F::ZERO; ROWS];
    let mut public = vec![F::ZERO; NPUB];
    for (row, root, nullifier, p_den, p_ser) in [(R_NFV, 0, 16, P_DV, P_SV), (R_NFS, 8, 24, P_DS, P_SS)] {
        let (den, series) = (input.felt()?, input.felt()?);
        let key: [F; 4] = input.felts()?;
        let randomness: [F; 4] = input.felts()?;
        let index = input.number()?;
        if index >> DEPTH != 0 { return Err("the leaf index is outside the tree"); }
        let mut nf = [F::ZERO; 16];
        nf[..4].copy_from_slice(&key);
        nf[4..8].copy_from_slice(&[F::new(TAG_NF), den, series, net]);
        let mut cm = [F::ZERO; 16];
        cm[..4].copy_from_slice(&key);
        cm[4..8].copy_from_slice(&randomness);
        cm[8..12].copy_from_slice(&[den, series, net, F::new(TAG_CM)]);
        rows[row] = nf;
        rows[row + 1] = cm;
        public[nullifier..nullifier + 8].copy_from_slice(&hash(nf));
        let mut node = hash(cm);
        for level in 0..DEPTH {
            let sibling: [F; 8] = input.felts()?;
            let right = (index >> level) & 1 == 1;
            let mut x = [F::ZERO; 16];
            let (l, r) = if right { (sibling, node) } else { (node, sibling) };
            x[..8].copy_from_slice(&l);
            x[8..].copy_from_slice(&r);
            rows[row + 2 + level] = x;
            bits[row + 2 + level] = if right { F::ONE } else { F::ZERO };
            node = hash(x);
        }
        public[root..root + 8].copy_from_slice(&node);
        public[p_den] = den;
        public[p_ser] = series;
    }
    let out: [F; 8] = input.felts()?;
    if mode == 1 && out.iter().any(|v| v.as_canonical_u32() >= 1 << 20) { return Err("the payee has a value over 20 bits"); }
    if input.0.next().is_some() { return Err("the witness is too long"); }
    public[32..40].copy_from_slice(&out);
    public[P_NET] = net;
    public[P_MODE] = F::new(mode as u32);

    let air = SpendAir { rows: ROWS };
    let degree_bits = ROWS.trailing_zeros() as usize;
    let (pk, _) = setup_preprocessed::<Config, _>(&config(), &air, degree_bits)
        .map_err(|_| "setup failed")?
        .ok_or("setup failed")?;
    let rc = RoundConstants::<F, 16, 4, 13>::new(RC_I, RC_P, RC_F);
    let hashes = generate_trace_rows::<F, LL, 16, 7, 1, 4, 13>(rows, &rc, 0);
    let mut trace = Vec::with_capacity(ROWS * WIDTH);
    for r in 0..ROWS {
        trace.extend_from_slice(&hashes.values[r * NP..(r + 1) * NP]);
        trace.push(bits[r]);
    }
    // Fresh randomness here is what hides the notes: never the published setup seed.
    let secret = config_with(fresh()?, fresh()?);
    let proof = prove_with_preprocessed(&secret, &air, RowMajorMatrix::new(trace, WIDTH), &public, Some(&pk))
        .map_err(|_| "proving failed")?;
    let bytes = postcard::to_allocvec(&proof).map_err(|_| "proving failed")?;
    let values: Vec<u32> = public.iter().map(|v| v.as_canonical_u32()).collect();
    if !verify(&bytes, &values) { return Err("the new proof does not verify"); }
    Ok((values, bytes))
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("cash prover: internal error"))); // a panic text could hold a secret
    if std::env::args().nth(1).as_deref() == Some("key") {
        let made = setup_preprocessed::<Config, _>(&config(), &SpendAir { rows: ROWS }, ROWS.trailing_zeros() as usize);
        println!("{:x?}", made.expect("setup").expect("setup").1.commitment);
        return ExitCode::SUCCESS;
    }
    let mut text = String::new();
    if std::io::stdin().lock().take(1 << 20).read_to_string(&mut text).is_err() {
        eprintln!("cash prover: cannot read the witness");
        return ExitCode::FAILURE;
    }
    match prove(&text) {
        Ok((values, proof)) => {
            let mut out: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
            out.extend_from_slice(&proof);
            let mut stdout = std::io::stdout().lock();
            if stdout.write_all(&out).and_then(|_| stdout.flush()).is_err() { return ExitCode::FAILURE; }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("cash prover: {e}");
            ExitCode::FAILURE
        }
    }
}
