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

// Both, ours first (it refuses a malformed proof while reading it). Plonky3's is not asked about a proof ours
// refuses: anyone could make every validator do the second check for nothing. So only one direction is seen
// here: `disagreed` when ours accepts and Plonky3's refuses, `failed` when Plonky3's fails (an internal
// error, not a refusal). Either is a fault to report. The other direction is compared offline
// (next_stark_both).
VerifyResult verifySpendBoth(const std::vector<std::uint8_t>& proof,
                             const std::array<std::uint32_t, kSpendPublicValues>& public_values, bool& disagreed, bool& failed);

}  // namespace primechain_next::stark
