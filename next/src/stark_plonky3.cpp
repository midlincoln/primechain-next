#include "primechain_next/stark_plonky3.hpp"

#ifndef PRIMECHAIN_WITHOUT_PLONKY3
extern "C" std::int32_t primechain_plonky3_verify_spend(const std::uint8_t* proof, std::size_t proof_len,
                                                        const std::uint32_t* public_values, std::size_t public_len);
#endif

namespace primechain_next::stark {

#ifdef PRIMECHAIN_WITHOUT_PLONKY3
bool havePlonky3() { return false; }
VerifyResult verifySpendPlonky3(const std::vector<std::uint8_t>&, const std::array<std::uint32_t, kSpendPublicValues>&) {
    return {false, "this build has no Plonky3 verifier"};
}
#else
bool havePlonky3() { return true; }
VerifyResult verifySpendPlonky3(const std::vector<std::uint8_t>& proof,
                                const std::array<std::uint32_t, kSpendPublicValues>& public_values) {
    if (proof.empty()) return {false, "empty proof"};
    const auto r = primechain_plonky3_verify_spend(proof.data(), proof.size(), public_values.data(), public_values.size());
    if (r == 1) return {true, {}};
    return {false, r == 0 ? "Plonky3's verifier refuses it" : "Plonky3's verifier failed on it"};
}
#endif

VerifyResult verifySpendBoth(const std::vector<std::uint8_t>& proof,
                             const std::array<std::uint32_t, kSpendPublicValues>& public_values, bool& disagreed, bool& failed) {
    disagreed = failed = false;
    const VerifyResult ours = verifySpend(proof, public_values);
    if (!ours.accepted || !havePlonky3()) return ours;
    const VerifyResult theirs = verifySpendPlonky3(proof, public_values);
    failed = !theirs.accepted && theirs.reason == "Plonky3's verifier failed on it";
    disagreed = !theirs.accepted && !failed;
    return theirs;
}

}  // namespace primechain_next::stark
