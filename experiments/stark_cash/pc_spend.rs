//! PrimeChain cash measurement: the hash work of one note spend, proved with hiding on.
//! A spend hashes about 34 times (32 tree levels, the commitment, the nullifier); we prove
//! ROWS Poseidon2 permutations over BabyBear. The tree wiring between rows is not
//! constrained here, so a real spend circuit is somewhat larger.
#![allow(deprecated)]
use std::time::Instant;
use p3_air::symbolic::AirLayout;
use p3_baby_bear::{BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    BABYBEAR_POSEIDON2_RC_16_INTERNAL, BABYBEAR_S_BOX_DEGREE, BabyBear, GenericPoseidon2LinearLayersBabyBear};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::PrimeCharacteristicRing;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2_air::{Poseidon2Air, RoundConstants};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{OpeningShape, StarkConfig, StarkSecurityParams, prove, verify};
use rand::SeedableRng;
use rand::rngs::StdRng;

type Val = BabyBear;
type Challenge = BinomialExtensionField<Val, 4>;

fn seeded() -> StdRng { use std::io::Read; let mut s = [0u8; 32]; std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut s).unwrap(); StdRng::from_seed(s) }

fn env(k: &str, d: usize) -> usize { std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d) }

fn main() {
    let rows = env("ROWS", 64);
    let log_blowup = env("BLOWUP", 2);
    let queries = env("QUERIES", 50);
    let pow = env("POW", 16);
    let regs = env("REGS", 1);
    assert!(regs == 1, "REGS: only 1 is built in");

    type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
    let u64_hash = U64Hash::new(KeccakF {});
    type FieldHash = SerializingHasher<U64Hash>;
    type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
    type ValMmcs = MerkleTreeHidingMmcs<[Val; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, MyCompress, StdRng, 2, 4, 4>;
    let val_mmcs = ValMmcs::new(FieldHash::new(u64_hash), MyCompress::new(u64_hash), 0, seeded());
    type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Keccak256Hash, 32>>;

    let air: Poseidon2Air<Val, GenericPoseidon2LinearLayersBabyBear, 16, BABYBEAR_S_BOX_DEGREE, 1,
        BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16> =
        Poseidon2Air::new(RoundConstants::new(BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
            BABYBEAR_POSEIDON2_RC_16_INTERNAL, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL));

    let fri = FriParameters { log_blowup, log_final_poly_len: 0, max_log_arity: 1, num_queries: queries,
        batch_proof_of_work_bits: 0, commit_proof_of_work_bits: 0, query_proof_of_work_bits: pow, mmcs: challenge_mmcs };
    let degree_bits = rows.trailing_zeros() as usize;
    let params = StarkSecurityParams::from_air::<Val, Challenge, _>(fri.security_regime(), &air,
        AirLayout::from_air::<Val>(&air), TwoAdicMultiplicativeCoset::new(Val::ONE, degree_bits).unwrap(),
        124, 128, 1, OpeningShape::hiding(4), fri.grinding_sites());

    let t = Instant::now();
    let trace = air.generate_random_trace_rows(rows, log_blowup);
    let width = trace.width;
    type Dft = p3_dft::Radix2DitParallel<Val>;
    type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri, 4, seeded());
    let config = StarkConfig::<Pcs, Challenge, Challenger>::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}));
    let proof = prove(&config, &air, trace, &[]).expect("prove");
    let t_prove = t.elapsed();
    let bytes = postcard::to_allocvec(&proof).expect("serialize");
    let mut vs = Vec::new();
    for _ in 0..5 { let t = Instant::now(); verify(&config, &air, &proof, &[]).expect("verify"); vs.push(t.elapsed().as_secs_f64() * 1e3); }
    vs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    // a corrupted proof must fail
    let mut bad = bytes.clone(); let n = bad.len(); bad[n / 2] ^= 1;
    let refused = match postcard::from_bytes::<p3_uni_stark::Proof<StarkConfig<Pcs, Challenge, Challenger>>>(&bad) {
        Ok(p) => verify(&config, &air, &p, &[]).is_err(), Err(_) => true };
    println!("rows={rows} width={width} blowup=2^{log_blowup} queries={queries} pow={pow} | proof {} bytes | prove {:.2} s | verify median {:.1} ms | conjectured {} bits, proven {:?} | corrupted proof refused: {refused}",
        bytes.len(), t_prove.as_secs_f64(), vs[2], proof.conjectured_security(&params).security_bits, proof.proven_security(&params));
}
