#pragma once
// D2 revised (testnet 2): self-contained Pratt certificates for the closing primes. The validator checks
// a certificate from its own content (no divisor map); the reference miner builds one for primes below
// 2^64, after a deterministic Miller-Rabin test.
#include "primechain_next/model.hpp"

#include <string>
#include <vector>

namespace primechain::next {

// True when n >= 3 is proved prime by (witness, factors) and the steps: the root and every step pass
// the Pratt conditions, every factor >= kPrattSmall has a step, small factors are prime by trial
// division, the steps are listed by strictly decreasing prime below n, and every step is used.
bool checkPratt(const Integer& n, const Integer& witness, const std::vector<Integer>& factors,
                const std::vector<PrattStep>& steps, std::string& error);

namespace pratt {

// Deterministic Miller-Rabin for 64-bit integers (bases 2..37: exact below 3.3 * 10^24).
bool isPrime64(std::uint64_t n);
// The certificate of a prime 3 <= p < 2^64 (false if p is not prime).
bool build(std::uint64_t p, Integer& witness, std::vector<Integer>& factors, std::vector<PrattStep>& steps);
// Fills s.witness, s.factors and s.steps (the reference miner and the tests).
bool certify(PrimeSubmission& s);

}  // namespace pratt
}  // namespace primechain::next
