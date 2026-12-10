#include "primechain_next/pratt.hpp"

#include <algorithm>
#include <map>
#include <set>

namespace primechain::next {
namespace {

Integer powModZ(const Integer& base, const Integer& exponent, const Integer& modulus) {
    Integer r;
    mpz_powm(r.get_mpz_t(), base.get_mpz_t(), exponent.get_mpz_t(), modulus.get_mpz_t());
    return r;
}

bool smallPrime(const Integer& q) {  // q < kPrattSmall: trial division
    const unsigned long n = q.get_ui();
    if (n < 2) return false;
    for (unsigned long d = 2; d * d <= n; ++d)
        if (n % d == 0) return false;
    return true;
}

// The Pratt conditions for one node; large factors are collected for the caller.
bool checkNode(const Integer& n, const Integer& a, const std::vector<Integer>& factors, std::set<Integer>& large,
               std::string& error) {
    const std::string at = "certificate of " + n.get_str() + ": ";
    if (n < 3) { error = at + "below 3"; return false; }
    if (factors.empty() || factors.size() > kMaxPrattFactors) { error = at + "bad factor count"; return false; }
    if (a <= 1 || a >= n) { error = at + "witness out of range"; return false; }
    Integer m = n - 1;
    const Integer n1 = m;
    for (std::size_t i = 0; i < factors.size(); ++i) {
        const Integer& q = factors[i];
        if (q < 2 || (i > 0 && q <= factors[i - 1])) { error = at + "factors not ascending"; return false; }
        if (m % q != 0) { error = at + "factor " + q.get_str() + " does not divide n - 1"; return false; }
        while (m % q == 0) m /= q;
        if (q < kPrattSmall) {
            if (!smallPrime(q)) { error = at + "factor " + q.get_str() + " is not prime"; return false; }
        } else {
            large.insert(q);
        }
    }
    if (m != 1) { error = at + "the factors do not cover n - 1"; return false; }
    if (powModZ(a, n1, n) != 1) { error = at + "witness fails the Fermat condition"; return false; }
    for (const auto& q : factors)
        if (powModZ(a, n1 / q, n) == 1) { error = at + "witness is not a primitive root"; return false; }
    return true;
}

}  // namespace

bool checkPratt(const Integer& n, const Integer& witness, const std::vector<Integer>& factors,
                const std::vector<PrattStep>& steps, std::string& error) {
    if (steps.size() > kMaxPrattSteps) { error = "too many certificate steps"; return false; }
    std::set<Integer> needed;
    if (!checkNode(n, witness, factors, needed, error)) return false;
    for (std::size_t i = 0; i < steps.size(); ++i) {
        const auto& st = steps[i];
        if (st.prime >= (i == 0 ? n : steps[i - 1].prime)) { error = "certificate steps not in decreasing order"; return false; }
        if (st.prime < kPrattSmall) { error = "certificate step for a small prime"; return false; }
        if (!needed.erase(st.prime)) { error = "certificate step " + st.prime.get_str() + " is not used"; return false; }
        if (!checkNode(st.prime, st.witness, st.factors, needed, error)) return false;
    }
    // A step refers only to smaller primes and the steps decrease, so a factor still needed here has no step.
    if (!needed.empty()) { error = "no certificate step for factor " + needed.begin()->get_str(); return false; }
    return true;
}

namespace pratt {
namespace {

std::uint64_t mulMod(std::uint64_t a, std::uint64_t b, std::uint64_t m) {
    return static_cast<std::uint64_t>(static_cast<unsigned __int128>(a) * b % m);
}

std::uint64_t powMod64(std::uint64_t b, std::uint64_t e, std::uint64_t m) {
    std::uint64_t r = 1 % m;
    b %= m;
    for (; e; e >>= 1) {
        if (e & 1) r = mulMod(r, b, m);
        b = mulMod(b, b, m);
    }
    return r;
}

std::vector<std::uint64_t> distinctFactors(std::uint64_t m) {  // trial division (the reference algorithm)
    std::vector<std::uint64_t> qs;
    for (std::uint64_t d = 2; d * d <= m; d += (d == 2 ? 1 : 2))
        if (m % d == 0) {
            qs.push_back(d);
            while (m % d == 0) m /= d;
        }
    if (m > 1) qs.push_back(m);
    return qs;
}

std::uint64_t primitiveRoot(std::uint64_t p, const std::vector<std::uint64_t>& qs) {
    for (std::uint64_t a = 2;; ++a) {
        bool ok = true;
        for (auto q : qs)
            if (powMod64(a, (p - 1) / q, p) == 1) { ok = false; break; }
        if (ok) return a;
    }
}

void addSteps(std::uint64_t p, std::map<std::uint64_t, PrattStep, std::greater<>>& steps) {
    for (auto q : distinctFactors(p - 1)) {
        if (q < kPrattSmall || steps.count(q)) continue;
        const auto qs = distinctFactors(q - 1);
        PrattStep st;
        st.prime = Integer(static_cast<unsigned long>(q));
        st.witness = Integer(static_cast<unsigned long>(primitiveRoot(q, qs)));
        for (auto f : qs) st.factors.emplace_back(static_cast<unsigned long>(f));
        steps.emplace(q, st);
        addSteps(q, steps);
    }
}

}  // namespace

bool isPrime64(std::uint64_t n) {
    if (n < 2) return false;
    for (std::uint64_t p : {2ull, 3ull, 5ull, 7ull, 11ull, 13ull, 17ull, 19ull, 23ull, 29ull, 31ull, 37ull})
        if (n % p == 0) return n == p;
    std::uint64_t d = n - 1;
    int s = 0;
    while ((d & 1) == 0) { d >>= 1; ++s; }
    for (std::uint64_t a : {2ull, 3ull, 5ull, 7ull, 11ull, 13ull, 17ull, 19ull, 23ull, 29ull, 31ull, 37ull}) {
        std::uint64_t x = powMod64(a, d, n);
        if (x == 1 || x == n - 1) continue;
        bool composite = true;
        for (int r = 1; r < s; ++r) {
            x = mulMod(x, x, n);
            if (x == n - 1) { composite = false; break; }
        }
        if (composite) return false;
    }
    return true;
}

bool build(std::uint64_t p, Integer& witness, std::vector<Integer>& factors, std::vector<PrattStep>& steps) {
    if (p < 3 || !isPrime64(p)) return false;
    const auto qs = distinctFactors(p - 1);
    witness = Integer(static_cast<unsigned long>(primitiveRoot(p, qs)));
    factors.clear();
    for (auto q : qs) factors.emplace_back(static_cast<unsigned long>(q));
    std::map<std::uint64_t, PrattStep, std::greater<>> all;
    addSteps(p, all);
    steps.clear();
    for (auto& [q, st] : all) steps.push_back(std::move(st));
    return true;
}

bool certify(PrimeSubmission& s) {
    if (s.prime < 3 || !s.prime.fits_ulong_p()) return false;
    return build(s.prime.get_ui(), s.witness, s.factors, s.steps);
}

}  // namespace pratt
}  // namespace primechain::next
