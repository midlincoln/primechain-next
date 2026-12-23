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

inline constexpr std::size_t kSpendPublicValues = 44;

struct VerifyResult {
    bool accepted = false;
    std::string reason;  // why it was refused; empty when accepted
};

// Verify a spend proof (the postcard bytes the Rust prover writes) against its 44 public
// values, given as ordinary numbers below p: the two roots, the two nullifiers, the new note,
// the two denominations, the series and the network (spec part 1).
VerifyResult verifySpend(const std::vector<std::uint8_t>& proof,
                         const std::array<std::uint32_t, kSpendPublicValues>& public_values);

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
