#pragma once
// A3.2 N3: main-chain mining for small numbers (trial division), shared by the reference miner
// (`primechain-next-miner`) and the validator's dev miner (test networks only). It builds the next
// range of composites with their divisors, or, once the gap to the next prime is covered, the closing
// prime with its self-contained Pratt certificate (D2 revised, pratt.hpp). Primality is tested first
// with a deterministic Miller-Rabin test; certificates are built only for primes. Integers from 2^50
// on are refused: trial division is the reference algorithm for divisors, not a fast one.
#include "primechain_next/model.hpp"

#include <atomic>
#include <functional>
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
    std::uint64_t curve_bits{0};   // curve work for the open block (STATUS, parameters [100] and [101])
    std::uint64_t curve_items{0};
};

// Finds `count` curve work items in the field q (from field_seed) on the miner's curve list (curve_seed).
using CurveFinder = std::function<bool(const curvework::Seed& field_seed, const curvework::Seed& curve_seed,
                                       const Integer& q, unsigned bits, std::uint32_t count,
                                       std::vector<curvework::Item>& out, std::string& error)>;
// The built-in finder (fields of at most curvework::kSmallFinderBits bits), on `threads` cores; it ends
// with the error "stopped" soon after *stop becomes true.
CurveFinder smallCurveFinder(unsigned threads = 1, const std::atomic<bool>* stop = nullptr);
// An external finder: runs `command FIELD_HEX CURVE_HEX BITS COUNT` and reads find.py's output, e.g.
// "python3 next/tools/curvework/find.py find".
CurveFinder externalCurveFinder(const std::string& command);

using Work = std::variant<RangeSubmission, PrimeSubmission>;
// The next submission, signed with the miner's key: a range from accepted_frontier + 1 of at most
// `chunk` composites (never past the next prime), or the next prime when the gap is covered. A prime
// carries view.curve_items items from `finder` (the built-in one if empty), checked before signing.
std::optional<Work> nextWork(const ChainView& view, const Bytes& public_key, const Bytes& secret_key,
                             std::uint64_t chunk, std::string& error, const CurveFinder& finder = {});

}  // namespace primechain::next::mining
