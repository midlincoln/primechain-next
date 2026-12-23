//! PrimeChain cash: the full spend statement, proved with hiding on.
//! Public: two tree roots (value and stamp), two nullifiers, the new note's commitment (or the
//! payee), the two denominations, the series and the network. Private: the notes' keys and
//! randomness, both Merkle paths. One Poseidon2 permutation per row; fixed selector columns
//! say what each row is.
#![allow(deprecated)]
use core::borrow::Borrow;
use std::time::Instant;
use p3_air::symbolic::AirLayout;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL as RC_F, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL as RC_I,
    BABYBEAR_POSEIDON2_RC_16_INTERNAL as RC_P, BabyBear, GenericPoseidon2LinearLayersBabyBear as LL, default_babybear_poseidon2_16};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeCharacteristicRing;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::{FullRound, PartialRound, Poseidon2Cols, RoundConstants, SBox, generate_trace_rows, num_cols};
use p3_symmetric::{CryptographicHasher, CompressionFunctionFromHasher, PaddingFreeSponge, Permutation, SerializingHasher};
use p3_uni_stark::{OpeningShape, StarkConfig, StarkSecurityParams, prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

type F = BabyBear;
type Challenge = BinomialExtensionField<F, 4>;
const NP: usize = num_cols::<16, 7, 1, 4, 13>();
const WIDTH: usize = NP + 1; // the last column is the path bit
const DEPTH: usize = 32;
const NFV: usize = 0; const CMV: usize = 1; const LINK: usize = 2; const ROOTV: usize = 3;
const NFS: usize = 4; const CMS: usize = 5; const ROOTS: usize = 6; const OUT: usize = 7; const NSEL: usize = 8;
// public values (final layout, 2026-12-23): value root 0..8, stamp root 8..16, value nullifier 16..24,
// stamp nullifier 24..32, out 32..40 (the new note's commitment, or the payee when redeeming),
// value denomination 40, value series 41, stamp denomination 42, stamp series 43, network 44, mode 45
const NPUB: usize = 46;
const P_DV: usize = 40; const P_SV: usize = 41; const P_DS: usize = 42; const P_SS: usize = 43; const P_NET: usize = 44; const P_MODE: usize = 45;
const TAG_NF: u32 = 1; const TAG_CM: u32 = 2;
// row layout
const R_NFV: usize = 0; const R_CMV: usize = 1; const R_NFS: usize = R_CMV + DEPTH + 1; const R_CMS: usize = R_NFS + 1;
const R_OUT: usize = R_CMS + DEPTH + 1;

struct SpendAir { rows: usize }

impl BaseAir<F> for SpendAir {
    fn width(&self) -> usize { WIDTH }
    fn preprocessed_width(&self) -> usize { NSEL }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let mut v = F::zero_vec(self.rows * NSEL);
        let mut set = |r: usize, s: usize| v[r * NSEL + s] = F::ONE;
        set(R_NFV, NFV); set(R_CMV, CMV); set(R_NFS, NFS); set(R_CMS, CMS); set(R_OUT, OUT);
        set(R_CMV + DEPTH, ROOTV); set(R_CMS + DEPTH, ROOTS);
        for r in R_CMV..R_CMV + DEPTH { set(r, LINK); }
        for r in R_CMS..R_CMS + DEPTH { set(r, LINK); }
        Some(RowMajorMatrix::new(v, NSEL))
    }
    fn main_next_row_columns(&self) -> Vec<usize> { let mut c: Vec<usize> = (0..16).collect(); c.push(NP); c }
    fn preprocessed_next_row_columns(&self) -> Vec<usize> { vec![] }
    fn num_public_values(&self) -> usize { NPUB }
    fn max_constraint_degree(&self) -> Option<usize> { Some(3) }
}

fn full_round<AB: AirBuilder<F = F>>(st: &mut [AB::Expr; 16], fr: &FullRound<AB::Var, 16, 7, 1>, rc: &[F; 16], b: &mut AB) {
    for i in 0..16 { st[i] = st[i].clone() + rc[i]; sbox::<AB>(&fr.sbox[i], &mut st[i], b); }
    LL::external_linear_layer(st);
    for i in 0..16 { b.assert_eq(st[i].clone(), fr.post[i]); st[i] = fr.post[i].into(); }
}
fn partial_round<AB: AirBuilder<F = F>>(st: &mut [AB::Expr; 16], pr: &PartialRound<AB::Var, 7, 1>, rc: F, b: &mut AB) {
    st[0] = st[0].clone() + rc; sbox::<AB>(&pr.sbox, &mut st[0], b);
    b.assert_eq(st[0].clone(), pr.post_sbox); st[0] = pr.post_sbox.into();
    LL::internal_linear_layer(st);
}
fn sbox<AB: AirBuilder<F = F>>(s: &SBox<AB::Var, 7, 1>, x: &mut AB::Expr, b: &mut AB) {
    let x3: AB::Expr = s.0[0].into();
    b.assert_eq(x3.clone(), x.cube());
    *x = x3.square() * x.clone();
}

impl<AB: AirBuilder<F = F>> Air<AB> for SpendAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let (loc, nxt) = (main.current_slice(), main.next_slice());
        let s: Vec<AB::Expr> = b.preprocessed().current_slice().iter().map(|&x| x.into()).collect();
        let p: Vec<AB::Expr> = b.public_values().iter().map(|&x| x.into()).collect();
        let local: &Poseidon2Cols<AB::Var, 16, 7, 1, 4, 13> = loc[..NP].borrow();
        let next: &Poseidon2Cols<AB::Var, 16, 7, 1, 4, 13> = nxt[..NP].borrow();
        let bit: AB::Expr = loc[NP].into();
        let nbit: AB::Expr = nxt[NP].into();
        let inp: Vec<AB::Expr> = local.inputs.iter().map(|&x| x.into()).collect();
        let ninp: Vec<AB::Expr> = next.inputs.iter().map(|&x| x.into()).collect();

        let mut st: [AB::Expr; 16] = local.inputs.map(|x| x.into());
        LL::external_linear_layer(&mut st);
        for r in 0..4 { full_round::<AB>(&mut st, &local.beginning_full_rounds[r], &RC_I[r], b); }
        for r in 0..13 { partial_round::<AB>(&mut st, &local.partial_rounds[r], RC_P[r], b); }
        for r in 0..4 { full_round::<AB>(&mut st, &local.ending_full_rounds[r], &RC_F[r], b); }
        let out = st; // the permutation output, first 8 lanes are the hash

        let one = AB::Expr::ONE;
        b.assert_zero(bit.clone() * (one.clone() - bit.clone()));
        // the mode is 0 (refresh) or 1 (redeem); the new note is checked only when refreshing
        let mode = p[P_MODE].clone();
        b.assert_zero(mode.clone() * (one.clone() - mode.clone()));
        let refresh = one.clone() - mode;
        // nullifier rows: hash of (key, TAG_NF, denomination, series, network, 0...); the key is
        // the same as in the note's commitment row below
        for (sel, off, den, ser) in [(NFV, 16, P_DV, P_SV), (NFS, 24, P_DS, P_SS)] {
            for k in 0..8 { b.when(s[sel].clone()).assert_eq(out[k].clone(), p[off + k].clone()); }
            b.when(s[sel].clone()).assert_eq(inp[4].clone(), AB::Expr::from(F::new(TAG_NF)));
            b.when(s[sel].clone()).assert_eq(inp[5].clone(), p[den].clone());
            b.when(s[sel].clone()).assert_eq(inp[6].clone(), p[ser].clone());
            b.when(s[sel].clone()).assert_eq(inp[7].clone(), p[P_NET].clone());
            for k in 8..16 { b.when(s[sel].clone()).assert_zero(inp[k].clone()); }
            for k in 0..4 { b.when(s[sel].clone()).assert_eq(ninp[k].clone(), inp[k].clone()); }
        }
        // commitment rows: (key, randomness, denomination, series, network, TAG_CM, 0...); the new
        // note is of the value note's kind
        for (sel, den, ser, gate) in [(CMV, P_DV, P_SV, one.clone()), (CMS, P_DS, P_SS, one.clone()), (OUT, P_DV, P_SV, refresh.clone())] {
            let c = s[sel].clone() * gate;
            b.when(c.clone()).assert_eq(inp[8].clone(), p[den].clone());
            b.when(c.clone()).assert_eq(inp[9].clone(), p[ser].clone());
            b.when(c.clone()).assert_eq(inp[10].clone(), p[P_NET].clone());
            b.when(c.clone()).assert_eq(inp[11].clone(), AB::Expr::from(F::new(TAG_CM)));
            for k in 12..16 { b.when(c.clone()).assert_zero(inp[k].clone()); }
        }
        for k in 0..8 { b.when(s[OUT].clone() * refresh.clone()).assert_eq(out[k].clone(), p[32 + k].clone()); }
        // tree: this row's hash goes left (bit 0) or right (bit 1) of the next row's input
        for k in 0..8 {
            let left = ninp[k].clone() - out[k].clone();
            let right = ninp[8 + k].clone() - out[k].clone();
            b.when(s[LINK].clone()).assert_zero((one.clone() - nbit.clone()) * left + nbit.clone() * right);
        }
        for k in 0..8 { b.when(s[ROOTV].clone()).assert_eq(out[k].clone(), p[k].clone()); }
        for k in 0..8 { b.when(s[ROOTS].clone()).assert_eq(out[k].clone(), p[8 + k].clone()); }
    }
}

/// Keccak-256 for the Fiat-Shamir transcript; when LOG is on it records every call, so the
/// transcript can be replayed byte for byte by another verifier.
static LOG_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LOG: std::sync::Mutex<Vec<(Vec<u8>, [u8; 32])>> = std::sync::Mutex::new(Vec::new());
#[derive(Clone, Copy)]
struct LogKeccak;
impl p3_symmetric::CryptographicHasher<u8, [u8; 32]> for LogKeccak {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
        let v: Vec<u8> = input.into_iter().collect();
        let out = Keccak256Hash {}.hash_slice(&v);
        if LOG_ON.load(std::sync::atomic::Ordering::SeqCst) { LOG.lock().unwrap().push((v, out)); }
        out
    }
}
/// Our label, absorbed before Plonky3's own domain separator (founder, 2026-12-23).
const LABEL: &[u8] = b"primechain-next/cash-spend/v1";
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn seeded() -> StdRng { use std::io::Read; let mut s = [0u8; 32]; std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut s).unwrap(); StdRng::from_seed(s) }
fn env(k: &str, d: usize) -> usize { std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d) }

/// The witness: Poseidon2 inputs per row, path bits, and the public values.
fn witness(rows: usize, rng: &mut StdRng) -> (Vec<[F; 16]>, Vec<F>, Vec<F>) {
    let perm = default_babybear_poseidon2_16();
    let h = |x: [F; 16]| -> [F; 8] { let o = perm.permute(x); core::array::from_fn(|i| o[i]) };
    let (denom, series, stamp, stamp_series, net) = (F::new(1_000_000), F::new(1), F::new(1_000), F::new(2), F::new(5));
    let redeem = env("MODE", 0) == 1;
    let mut inputs: Vec<[F; 16]> = (0..rows).map(|_| rng.random()).collect();
    let mut bits = vec![F::ZERO; rows];
    let mut pubv = vec![F::ZERO; NPUB];
    let note = |r_nf: usize, den: F, series: F, pub_root: usize, pub_nf: usize, inputs: &mut Vec<[F; 16]>, bits: &mut Vec<F>, pubv: &mut Vec<F>, rng: &mut StdRng| {
        let key: [F; 4] = rng.random(); let rnd: [F; 4] = rng.random();
        let mut nf_in = [F::ZERO; 16]; nf_in[..4].copy_from_slice(&key);
        nf_in[4] = F::new(TAG_NF); nf_in[5] = den; nf_in[6] = series; nf_in[7] = net;
        let mut cm_in = [F::ZERO; 16]; cm_in[..4].copy_from_slice(&key); cm_in[4..8].copy_from_slice(&rnd);
        cm_in[8] = den; cm_in[9] = series; cm_in[10] = net; cm_in[11] = F::new(TAG_CM);
        inputs[r_nf] = nf_in; inputs[r_nf + 1] = cm_in;
        pubv[pub_nf..pub_nf + 8].copy_from_slice(&h(nf_in));
        let mut cur = h(cm_in);
        for lvl in 0..DEPTH {
            let sib: [F; 8] = rng.random(); let bit = rng.random::<bool>();
            let mut x = [F::ZERO; 16];
            if bit { x[..8].copy_from_slice(&sib); x[8..].copy_from_slice(&cur); } else { x[..8].copy_from_slice(&cur); x[8..].copy_from_slice(&sib); }
            let r = r_nf + 2 + lvl; inputs[r] = x; bits[r] = if bit { F::ONE } else { F::ZERO };
            cur = h(x);
        }
        pubv[pub_root..pub_root + 8].copy_from_slice(&cur);
    };
    note(R_NFV, denom, series, 0, 16, &mut inputs, &mut bits, &mut pubv, rng);
    note(R_NFS, stamp, stamp_series, 8, 24, &mut inputs, &mut bits, &mut pubv, rng);
    let key: [F; 4] = rng.random(); let rnd: [F; 4] = rng.random();
    let mut o = [F::ZERO; 16]; o[..4].copy_from_slice(&key); o[4..8].copy_from_slice(&rnd);
    o[8] = denom; o[9] = series; o[10] = net; o[11] = F::new(TAG_CM);
    if redeem {
        // the payee: a 20-byte address as 8 values of 20 bits, first byte first; the row is unused
        let addr: [u8; 20] = rng.random();
        for k in 0..8 {
            let mut v = 0u32;
            for bit in 0..20 { let i = 20 * k + bit; v = (v << 1) | ((addr[i / 8] >> (7 - i % 8)) & 1) as u32; }
            pubv[32 + k] = F::new(v);
        }
    } else {
        inputs[R_OUT] = o; pubv[32..40].copy_from_slice(&h(o));
    }
    pubv[P_DV] = denom; pubv[P_SV] = series; pubv[P_DS] = stamp; pubv[P_SS] = stamp_series; pubv[P_NET] = net;
    pubv[P_MODE] = if redeem { F::ONE } else { F::ZERO };
    (inputs, bits, pubv)
}

/// A witness from a file (whitespace-separated numbers), for proofs about real trees (the validator's
/// tests, and the wallet later): mode, network; then for the value note and the stamp: denomination,
/// series, key[4], randomness[4], leaf index, 32 siblings of 8 values (bottom up); then for mode 0 the
/// new note's key[4] and randomness[4], for mode 1 the payee's 8 values of 20 bits.
fn witness_from_file(rows: usize, path: &str, rng: &mut StdRng) -> (Vec<[F; 16]>, Vec<F>, Vec<F>) {
    let perm = default_babybear_poseidon2_16();
    let h = |x: [F; 16]| -> [F; 8] { let o = perm.permute(x); core::array::from_fn(|i| o[i]) };
    let text = std::fs::read_to_string(path).expect("witness file");
    let mut it = text.split_whitespace().map(|w| w.parse::<u64>().expect("a number"));
    let mut next = || it.next().expect("witness too short");
    let mut felt = || { let v = next(); assert!(v < 2013265921, "not a field element"); F::new(v as u32) };
    let mode = felt(); let net = felt();
    let mut inputs: Vec<[F; 16]> = (0..rows).map(|_| rng.random()).collect();
    let mut bits = vec![F::ZERO; rows];
    let mut pubv = vec![F::ZERO; NPUB];
    let mut note = |r_nf: usize, pub_root: usize, pub_nf: usize, p_den: usize, p_ser: usize, felt: &mut dyn FnMut() -> F| {
        let den = felt(); let series = felt();
        let key: [F; 4] = core::array::from_fn(|_| felt()); let rnd: [F; 4] = core::array::from_fn(|_| felt());
        let index = { use p3_field::PrimeField32; felt().as_canonical_u32() as u64 };
        let mut nf_in = [F::ZERO; 16]; nf_in[..4].copy_from_slice(&key);
        nf_in[4] = F::new(TAG_NF); nf_in[5] = den; nf_in[6] = series; nf_in[7] = net;
        let mut cm_in = [F::ZERO; 16]; cm_in[..4].copy_from_slice(&key); cm_in[4..8].copy_from_slice(&rnd);
        cm_in[8] = den; cm_in[9] = series; cm_in[10] = net; cm_in[11] = F::new(TAG_CM);
        inputs[r_nf] = nf_in; inputs[r_nf + 1] = cm_in;
        pubv[pub_nf..pub_nf + 8].copy_from_slice(&h(nf_in));
        let mut cur = h(cm_in);
        for lvl in 0..DEPTH {
            let sib: [F; 8] = core::array::from_fn(|_| felt()); let bit = (index >> lvl) & 1 == 1;
            let mut x = [F::ZERO; 16];
            if bit { x[..8].copy_from_slice(&sib); x[8..].copy_from_slice(&cur); } else { x[..8].copy_from_slice(&cur); x[8..].copy_from_slice(&sib); }
            let r = r_nf + 2 + lvl; inputs[r] = x; bits[r] = if bit { F::ONE } else { F::ZERO };
            cur = h(x);
        }
        pubv[pub_root..pub_root + 8].copy_from_slice(&cur);
        pubv[p_den] = den; pubv[p_ser] = series;
    };
    note(R_NFV, 0, 16, P_DV, P_SV, &mut felt);
    note(R_NFS, 8, 24, P_DS, P_SS, &mut felt);
    if mode == F::ONE {
        for k in 0..8 { let v = felt(); use p3_field::PrimeField32; assert!(v.as_canonical_u32() < (1 << 20)); pubv[32 + k] = v; }
    } else {
        let mut o = [F::ZERO; 16];
        for k in 0..8 { o[k] = felt(); }
        o[8] = pubv[P_DV]; o[9] = pubv[P_SV]; o[10] = net; o[11] = F::new(TAG_CM);
        inputs[R_OUT] = o; pubv[32..40].copy_from_slice(&h(o));
    }
    pubv[P_NET] = net; pubv[P_MODE] = mode;
    (inputs, bits, pubv)
}

fn main() {
    let rows = env("ROWS", 128);
    let log_blowup = env("BLOWUP", 2);
    let queries = env("QUERIES", 50);
    let pow = env("POW", 16);
    assert!(rows.is_power_of_two() && rows > R_OUT);

    type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
    let u64_hash = U64Hash::new(KeccakF {});
    type FieldHash = SerializingHasher<U64Hash>;
    type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
    type ValMmcs = MerkleTreeHidingMmcs<[F; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, MyCompress, StdRng, 2, 4, 4>;
    type ChallengeMmcs = ExtensionMmcs<F, Challenge, ValMmcs>;
    type Challenger = SerializingChallenger32<F, HashChallenger<u8, LogKeccak, 32>>;
    type Dft = p3_dft::Radix2DitParallel<F>;
    type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
    type Cfg = StarkConfig<Pcs, Challenge, Challenger>;
    // One configuration per source of salts: the prover's is fresh randomness; the setup's is a
    // published seed, so that anyone can remake the verifier key (the selector commitment) and
    // check it holds the right circuit.
    let make = |val_rng: StdRng, pcs_rng: StdRng| {
        let val_mmcs = ValMmcs::new(FieldHash::new(u64_hash), MyCompress::new(u64_hash), 0, val_rng);
        let fri = FriParameters { log_blowup, log_final_poly_len: 0, max_log_arity: 1, num_queries: queries,
            batch_proof_of_work_bits: 0, commit_proof_of_work_bits: 0, query_proof_of_work_bits: pow, mmcs: ChallengeMmcs::new(val_mmcs.clone()) };
        (val_mmcs, fri, pcs_rng)
    };
    let (val_mmcs, fri, pcs_rng) = make(seeded(), seeded());
    let air = SpendAir { rows };
    let degree_bits = rows.trailing_zeros() as usize;
    let params = StarkSecurityParams::from_air::<F, Challenge, _>(fri.security_regime(), &air, AirLayout::from_air::<F>(&air),
        TwoAdicMultiplicativeCoset::new(F::ONE, degree_bits).unwrap(), 124, 128, 2, OpeningShape::hiding(4), fri.grinding_sites());
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri, 4, pcs_rng);
    let config = Cfg::new(pcs, Challenger::from_hasher(LABEL.to_vec(), LogKeccak));
    let setup_seed = |tag: u8| { let mut s = [0u8; 32]; s[..LABEL.len()].copy_from_slice(LABEL); s[31] = tag; StdRng::from_seed(s) };
    let (sv, sf, sr) = make(setup_seed(1), setup_seed(2));
    let setup_config = Cfg::new(Pcs::new(Dft::default(), sv, sf, 4, sr), Challenger::from_hasher(LABEL.to_vec(), LogKeccak));
    let (pk, vk) = setup_preprocessed::<Cfg, _>(&setup_config, &air, degree_bits).unwrap().unwrap();
    println!("verifier key (selector commitment, from the published seed): {:?}", vk.commitment);

    let mut rng = seeded();
    let t = Instant::now();
    let from_file = std::env::var("WITNESS").ok();
    let (inputs, bits, pubv) = match &from_file { Some(p) => witness_from_file(rows, p, &mut rng), None => witness(rows, &mut rng) };
    let rc = RoundConstants::<F, 16, 4, 13>::new(RC_I, RC_P, RC_F);
    let pt = generate_trace_rows::<F, LL, 16, 7, 1, 4, 13>(inputs, &rc, 0);
    let mut v = Vec::with_capacity(rows * WIDTH);
    for r in 0..rows { v.extend_from_slice(&pt.values[r * NP..(r + 1) * NP]); v.push(bits[r]); }
    let trace = RowMajorMatrix::new(v, WIDTH);
    let proof = prove_with_preprocessed(&config, &air, trace, &pubv, Some(&pk)).expect("prove");
    let t_prove = t.elapsed().as_secs_f64();
    let bytes = postcard::to_allocvec(&proof).unwrap();
    let mut ts = Vec::new();
    for _ in 0..5 { let t = Instant::now(); verify_with_preprocessed(&config, &air, &proof, &pubv, Some(&vk)).expect("verify"); ts.push(t.elapsed().as_secs_f64() * 1e3); }
    if let Ok(path) = std::env::var("GOLDEN") {
        // One verification with the transcript recorded: the proof, the public values in
        // canonical form, and every Keccak call (input, output) in order.
        LOG.lock().unwrap().clear();
        LOG_ON.store(true, std::sync::atomic::Ordering::SeqCst);
        verify_with_preprocessed(&config, &air, &proof, &pubv, Some(&vk)).expect("verify");
        LOG_ON.store(false, std::sync::atomic::Ordering::SeqCst);
        use p3_field::PrimeField32;
        let pv: Vec<String> = pubv.iter().map(|x| x.as_canonical_u32().to_string()).collect();
        let calls: Vec<String> = LOG.lock().unwrap().iter().map(|(i, o)| format!("{{\"in\":\"{}\",\"out\":\"{}\"}}", hex(i), hex(o))).collect();
        std::fs::write(&path, format!("{{\"label\":\"{}\",\"rows\":{rows},\"log_blowup\":{log_blowup},\"queries\":{queries},\"pow\":{pow},\"public_values\":[{}],\"proof\":\"{}\",\"keccak_calls\":[\n{}\n]}}\n",
            String::from_utf8_lossy(LABEL), pv.join(","), hex(&bytes), calls.join(",\n"))).unwrap();
        println!("golden transcript: {} Keccak calls written to {path}", calls.len());
    }
    ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if from_file.is_some() {
        // A proof about a real tree: write it and its public values (ordinary numbers), and stop.
        use p3_field::PrimeField32;
        let out = std::env::var("OUT").expect("OUT: the path stem for .proof and .public");
        std::fs::write(format!("{out}.proof"), &bytes).unwrap();
        let pv: Vec<String> = pubv.iter().map(|x| x.as_canonical_u32().to_string()).collect();
        std::fs::write(format!("{out}.public"), pv.join(" ") + "\n").unwrap();
        println!("proof {} bytes in {:.2} s, verified; written to {out}.proof and {out}.public", bytes.len(), t_prove);
        return;
    }

    // Attacks: each must be refused.
    let mut refused = Vec::new();
    for (name, idx) in [("other root", 0usize), ("other stamp root", 8), ("other nullifier", 16), ("other new note (redirect)", 32), ("other denomination", P_DV), ("other series", P_SV), ("other stamp denomination", P_DS), ("other network", P_NET), ("other mode", P_MODE)] {
        let mut pv = pubv.clone(); pv[idx] += F::ONE;
        refused.push((name, verify_with_preprocessed(&config, &air, &proof, &pv, Some(&vk)).is_err()));
    }
    let mut bad = bytes.clone(); let n = bad.len(); bad[n / 3] ^= 4;
    let r = match postcard::from_bytes::<p3_uni_stark::Proof<Cfg>>(&bad) { Ok(p) => verify_with_preprocessed(&config, &air, &p, &pubv, Some(&vk)).is_err(), Err(_) => true };
    refused.push(("corrupted proof", r));
    // A note that is not in the tree: an honest witness with a wrong public root, proved anyway.
    let (inputs2, bits2, mut pub2) = witness(rows, &mut rng);
    pub2[0] += F::ONE;
    let pt2 = generate_trace_rows::<F, LL, 16, 7, 1, 4, 13>(inputs2, &rc, 0);
    let mut v2 = Vec::with_capacity(rows * WIDTH);
    for r in 0..rows { v2.extend_from_slice(&pt2.values[r * NP..(r + 1) * NP]); v2.push(bits2[r]); }
    let forged = prove_with_preprocessed(&config, &air, RowMajorMatrix::new(v2, WIDTH), &pub2, Some(&pk));
    if let (Ok(path), Ok(p)) = (std::env::var("GOLDEN_FORGED"), &forged) {
        // The forged proof and the public values it claims, for other verifiers to refuse.
        use p3_field::PrimeField32;
        let pv: Vec<String> = pub2.iter().map(|x| x.as_canonical_u32().to_string()).collect();
        std::fs::write(&path, format!("{{\"public_values\":[{}],\"proof\":\"{}\"}}\n", pv.join(","), hex(&postcard::to_allocvec(p).unwrap()))).unwrap();
    }
    let r = match forged { Err(_) => true, Ok(p) => verify_with_preprocessed(&config, &air, &p, &pub2, Some(&vk)).is_err() };
    refused.push(("note not in the tree", r));

    println!("rows={rows} width={WIDTH} blowup=2^{log_blowup} queries={queries} pow={pow} | proof {} bytes | prove {:.2} s | verify median {:.1} ms | conjectured {} bits, proven {:?}",
        bytes.len(), t_prove, ts[2], proof.conjectured_security(&params).security_bits, proof.proven_security(&params));
    for (n, r) in &refused { println!("   {:<28} refused: {}", n, r); }
    assert!(refused.iter().all(|(_, r)| *r), "an attack was accepted");
}
