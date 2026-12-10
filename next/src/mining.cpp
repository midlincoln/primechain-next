// A3.2 N3: small-number main-chain mining, shared by the reference miner and the dev miner.
#include "primechain_next/mining.hpp"
#include "primechain_next/pratt.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/keys.hpp"

#include <algorithm>

namespace primechain::next::mining {

std::uint64_t smallestFactor(std::uint64_t n) {
    if (n < 4) return n;
    if (n % 2 == 0) return 2;
    for (std::uint64_t d = 3; d * d <= n; d += 2)
        if (n % d == 0) return d;
    return n;
}

bool isPrime(std::uint64_t n) { return pratt::isPrime64(n); }  // deterministic Miller-Rabin (exact for 64 bits)

std::uint64_t nextPrime(std::uint64_t n) {
    do ++n;
    while (!isPrime(n));
    return n;
}

std::uint64_t primitiveRoot(std::uint64_t p) {
    if (p == 2) return 1;
    std::vector<std::uint64_t> qs;
    for (std::uint64_t m = p - 1; m > 1;) {
        const std::uint64_t d = smallestFactor(m);
        qs.push_back(d);
        while (m % d == 0) m /= d;
    }
    for (std::uint64_t a = 2;; ++a) {
        bool ok = true;
        for (auto q : qs) {
            Integer r;
            mpz_powm_ui(r.get_mpz_t(), Integer(a).get_mpz_t(), (p - 1) / q, Integer(p).get_mpz_t());
            if (r == 1) { ok = false; break; }
        }
        if (ok) return a;
    }
}

std::optional<Work> nextWork(const ChainView& view, const Bytes& public_key, const Bytes& secret_key,
                             std::uint64_t chunk, std::string& error) {
    if (view.chain_frontier < 0 || view.chain_frontier >= kLargest || view.accepted_frontier < view.chain_frontier ||
        view.accepted_frontier >= kLargest) {
        error = "the frontier is beyond the reference miner's small-number arithmetic (2^40)";
        return std::nullopt;
    }
    if (chunk == 0) { error = "chunk must be at least 1"; return std::nullopt; }
    const std::uint64_t accepted = view.accepted_frontier.get_ui();
    const std::uint64_t p = nextPrime(view.chain_frontier.get_ui());
    const Address provider = addressOfKey(public_key);
    if (accepted + 1 >= p) {  // the gap is covered: close the block with p
        PrimeSubmission s;
        s.network_id = view.network_id;
        s.anchor = view.tip;
        s.prime = p;
        if (!pratt::certify(s)) { error = "no Pratt certificate for " + std::to_string(p); return std::nullopt; }
        s.provider = provider;
        s.public_key = public_key;
        auto sig = signWithKey(secret_key, primeSigningPayload(s), error);
        if (!sig) return std::nullopt;
        s.signature = *sig;
        return Work(s);
    }
    RangeSubmission r;
    r.network_id = view.network_id;
    r.anchor = view.tip;
    r.start = accepted + 1;
    const std::uint64_t end = std::min(p - 1, accepted + chunk);
    r.end = end;
    for (std::uint64_t n = accepted + 1; n <= end; ++n) r.divisors.emplace_back(smallestFactor(n));
    r.provider = provider;
    r.public_key = public_key;
    auto sig = signWithKey(secret_key, rangeSigningPayload(r), error);
    if (!sig) return std::nullopt;
    r.signature = *sig;
    return Work(r);
}

}  // namespace primechain::next::mining
