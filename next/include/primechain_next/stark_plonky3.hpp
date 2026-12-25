// The second check of a cash spend proof: Plonky3's own verifier (next/rust/cash-verifier), compiled
// from the copy in third_party/. A spend counts only if this and our verifier (stark_spend.hpp) accept.
#pragma once

#include "primechain_next/stark_spend.hpp"

namespace primechain_next::stark {

// False only in a build made with PRIMECHAIN_WITHOUT_PLONKY3 (no Rust): such a build is for miners,
// wallets and development, not for a validator.
bool havePlonky3();

VerifyResult verifySpendPlonky3(const std::vector<std::uint8_t>& proof,
                                const std::array<std::uint32_t, kSpendPublicValues>& public_values);

// Both, ours first (it refuses a malformed proof while reading it). `disagreed` is set when ours
// accepts and Plonky3's refuses: a fault in one of them, for the operator to report.
VerifyResult verifySpendBoth(const std::vector<std::uint8_t>& proof,
                             const std::array<std::uint32_t, kSpendPublicValues>& public_values, bool& disagreed);

}  // namespace primechain_next::stark
