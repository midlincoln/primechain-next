//! The second check of a cash spend proof: Plonky3's own verifier, with the prover's one configuration,
//! behind one C function. The first check is our own verifier (next/src/stark_spend.cpp); a spend counts
//! only if both accept (docs/monetary-layer.md, cash step 4).
#![allow(deprecated)]
pub mod air;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

use air::{F, NPUB, SpendAir};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{PreprocessedVerifierKey, Proof, StarkConfig, setup_preprocessed, verify_with_preprocessed};
use rand::SeedableRng;
use rand::rngs::StdRng;

/// Absorbed before Plonky3's own domain separator, and the seed of the published setup.
pub const LABEL: &[u8] = b"primechain-next/cash-spend/v1";
pub const ROWS: usize = 128;
const LOG_BLOWUP: usize = 2;
const QUERIES: usize = 50;
const POW_BITS: usize = 16;
/// BabyBear's modulus: public values are ordinary numbers below it.
pub const P: u32 = 2013265921;

type Challenge = BinomialExtensionField<F, 4>;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs =
    MerkleTreeHidingMmcs<[F; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, Compress, StdRng, 2, 4, 4>;
type ChallengeMmcs = ExtensionMmcs<F, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Dft = p3_dft::Radix2DitParallel<F>;
type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

pub fn setup_seed(tag: u8) -> StdRng {
    let mut s = [0u8; 32];
    s[..LABEL.len()].copy_from_slice(LABEL);
    s[31] = tag;
    StdRng::from_seed(s)
}

/// The one configuration. The two generators salt commitments and mask the trace: a prover must give
/// fresh secret randomness, or its proofs do not hide the notes.
pub fn config_with(salts: StdRng, masks: StdRng) -> Config {
    let hash = U64Hash::new(KeccakF {});
    let mmcs = ValMmcs::new(FieldHash::new(hash), Compress::new(hash), 0, salts);
    let fri = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: POW_BITS,
        mmcs: ChallengeMmcs::new(mmcs.clone()),
    };
    let pcs = Pcs::new(Dft::default(), mmcs, fri, 4, masks);
    Config::new(pcs, Challenger::from_hasher(LABEL.to_vec(), Keccak256Hash {}))
}

/// The configuration from the published seed: for the setup, and for verifying (a verifier makes no
/// commitments, so it uses no randomness).
pub fn config() -> Config {
    config_with(setup_seed(1), setup_seed(2))
}

/// The verifier key (the commitment to the fixed selector columns), made once from the published seed.
fn verifier_key() -> &'static PreprocessedVerifierKey<Config> {
    static KEY: OnceLock<PreprocessedVerifierKey<Config>> = OnceLock::new();
    KEY.get_or_init(|| {
        let air = SpendAir { rows: ROWS };
        let made = setup_preprocessed::<Config, _>(&config(), &air, ROWS.trailing_zeros() as usize);
        made.expect("cash verifier setup").expect("the circuit has fixed columns").1
    })
}

pub fn verify(proof: &[u8], public: &[u32]) -> bool {
    if public.len() != NPUB || public.iter().any(|&v| v >= P) {
        return false;
    }
    let Ok((parsed, rest)) = postcard::take_from_bytes::<Proof<Config>>(proof) else { return false };
    // One encoding per proof: nothing after it, and it writes back to the same bytes.
    if !rest.is_empty() || postcard::to_allocvec(&parsed).ok().as_deref() != Some(proof) {
        return false;
    }
    let values: Vec<F> = public.iter().map(|&v| F::new(v)).collect();
    verify_with_preprocessed(&config(), &SpendAir { rows: ROWS }, &parsed, &values, Some(verifier_key())).is_ok()
}

/// 1: the proof is accepted; 0: refused; -1: the verifier panicked (the caller refuses the proof).
///
/// # Safety
/// `proof` points to `proof_len` readable bytes and `public` to `public_len` readable u32 values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn primechain_plonky3_verify_spend(
    proof: *const u8,
    proof_len: usize,
    public: *const u32,
    public_len: usize,
) -> i32 {
    if proof.is_null() || public.is_null() {
        return 0;
    }
    let (proof, public) =
        unsafe { (std::slice::from_raw_parts(proof, proof_len), std::slice::from_raw_parts(public, public_len)) };
    static QUIET: OnceLock<()> = OnceLock::new();
    QUIET.get_or_init(|| std::panic::set_hook(Box::new(|_| {}))); // a panic is a refusal, not a log line
    match catch_unwind(AssertUnwindSafe(|| verify(proof, public))) {
        Ok(accepted) => accepted as i32,
        Err(_) => -1,
    }
}
