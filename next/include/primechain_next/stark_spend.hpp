// Our own verifier for the cash spend proof (docs/stark-verifier-spec.md).
//
// It checks one circuit with one configuration, never an arbitrary one: every shape, count and
// constant of the spend circuit is fixed here, and a proof of any other shape is refused while
// it is read. It has no dependencies beyond the C++ standard library.
//
// Status: experimental. Nothing in the validator calls it yet; the circuit's layout is still
// the measured placeholder (experiments/stark_cash/pc_spend_circuit.rs).
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace primechain_next::stark {

// The public values, in order (docs/stark-verifier-spec.md, part 1): value root 0..7, stamp root
// 8..15, value nullifier 16..23, stamp nullifier 24..31, out 32..39 (the new note's commitment when
// refreshing, the payee when redeeming), then the indices below.
inline constexpr std::size_t kSpendPublicValues = 46;
inline constexpr std::size_t kPubOut = 32;
inline constexpr std::size_t kPubValueDenom = 40, kPubValueSeries = 41;
inline constexpr std::size_t kPubStampDenom = 42, kPubStampSeries = 43;
inline constexpr std::size_t kPubNetwork = 44, kPubMode = 45;  // mode: 0 refresh, 1 redeem

struct VerifyResult {
    bool accepted = false;
    std::string reason;  // why it was refused; empty when accepted
};

// Verify a spend proof (the postcard bytes the Rust prover writes) against its 46 public
// values, given as ordinary numbers below p (layout above).
VerifyResult verifySpend(const std::vector<std::uint8_t>& proof,
                         const std::array<std::uint32_t, kSpendPublicValues>& public_values);

// Poseidon2 over BabyBear, width 16 (Plonky3's default constants, the permutation the circuit
// proves), on ordinary numbers below p. The cash tree, commitments and nullifiers use it.
void poseidon2Permute(std::array<std::uint32_t, 16>& state);

// Building blocks, exposed for the tests.
namespace detail {
inline constexpr std::uint32_t kP = 2013265921u;  // 15 * 2^27 + 1
void keccakF(std::array<std::uint64_t, 25>& lanes);
std::array<std::uint8_t, 32> keccak256(const std::vector<std::uint8_t>& message);
std::array<std::uint8_t, 32> sha3_256ForTest(const std::vector<std::uint8_t>& message);
std::uint32_t twoAdicGenerator(unsigned k);
std::uint32_t pow(std::uint32_t base, std::uint64_t exponent);
}  // namespace detail

}  // namespace primechain_next::stark
