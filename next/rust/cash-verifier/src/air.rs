//! The spend circuit (docs/stark-verifier-spec.md, part 1), as in experiments/stark_cash/
//! pc_spend_circuit.rs: one Poseidon2 permutation per row, and fixed selector columns that say what
//! each row is. The C++ verifier (next/src/stark_spend.cpp) writes the same constraints by hand.
use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL as RC_F, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL as RC_I,
    BABYBEAR_POSEIDON2_RC_16_INTERNAL as RC_P, BabyBear, GenericPoseidon2LinearLayersBabyBear as LL,
};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::{FullRound, PartialRound, Poseidon2Cols, SBox, num_cols};

pub type F = BabyBear;
const NP: usize = num_cols::<16, 7, 1, 4, 13>();
const WIDTH: usize = NP + 1; // the last column is the path bit
const DEPTH: usize = 32;
const NFV: usize = 0; const CMV: usize = 1; const LINK: usize = 2; const ROOTV: usize = 3;
const NFS: usize = 4; const CMS: usize = 5; const ROOTS: usize = 6; const OUT: usize = 7; const NSEL: usize = 8;
// public values (final layout, 2026-12-23): value root 0..8, stamp root 8..16, value nullifier 16..24,
// stamp nullifier 24..32, out 32..40 (the new note's commitment, or the payee when redeeming),
// value denomination 40, value series 41, stamp denomination 42, stamp series 43, network 44, mode 45
pub const NPUB: usize = 46;
const P_DV: usize = 40; const P_SV: usize = 41; const P_DS: usize = 42; const P_SS: usize = 43; const P_NET: usize = 44; const P_MODE: usize = 45;
const TAG_NF: u32 = 1; const TAG_CM: u32 = 2;
// row layout
const R_NFV: usize = 0; const R_CMV: usize = 1; const R_NFS: usize = R_CMV + DEPTH + 1; const R_CMS: usize = R_NFS + 1;
const R_OUT: usize = R_CMS + DEPTH + 1;

pub struct SpendAir {
    pub rows: usize,
}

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
