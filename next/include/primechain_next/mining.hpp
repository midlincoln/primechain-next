#pragma once
// A3.2 N3: main-chain mining for small numbers (trial division), shared by the reference miner
// (`primechain-next-miner`) and the validator's dev miner (test networks only). It builds the next
// range of composites with their divisors, or, once the gap to the next prime is covered, the closing
// prime with its self-contained Pratt certificate (D2 revised, pratt.hpp). Primality is tested first
// with a deterministic Miller-Rabin test; certificates are built only for primes. Integers from 2^50
// on are refused: trial division is the reference algorithm for divisors, not a fast one.
#include "primechain_next/model.hpp"

#include <optional>
#include <variant>

namespace primechain::next::mining {

constexpr std::uint64_t kLargest = 1ull << 50;  // raised from 2^40 for side chains (2026-12-20): worst case ~3e7 trial divisions

std::uint64_t smallestFactor(std::uint64_t n);
bool isPrime(std::uint64_t n);
std::uint64_t nextPrime(std::uint64_t n);
std::uint64_t primitiveRoot(std::uint64_t p);

// What a miner knows of the chain (from STATUS): the tip to anchor to and the two frontiers.
struct ChainView {
    std::string network_id;
    Hash256 tip{};
    Integer chain_frontier{0};
    Integer accepted_frontier{0};
};

using Work = std::variant<RangeSubmission, PrimeSubmission>;
// The next submission, signed with the miner's key: a range from accepted_frontier + 1 of at most
// `chunk` composites (never past the next prime), or the next prime when the gap is covered.
std::optional<Work> nextWork(const ChainView& view, const Bytes& public_key, const Bytes& secret_key,
                             std::uint64_t chunk, std::string& error);

}  // namespace primechain::next::mining
