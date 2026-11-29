// B3.8 calibration of the ring batch cost weights (parameters 67-71, docs/b3.7-measurements.md
// "after B3.8"): CPU time of the pieces a ring batch makes every validator do, on this host.
// Not a test: no ctest entry, built only on request (target primechain-next-cost-bench).
//
// Usage: primechain-next-cost-bench --vectors quadratic_vectors_v2.txt [--repeat R]
//
//  S  one ML-DSA signature check of a RING_WORK payload (with the work's hash), per payload size
//  G  one generator check (norm, root, the two products with the unit of R10), per coefficient size
//     in bytes; the unit has the same size as the generator (the worst case for a real ring)
//  V  verifyCertificate of each certificate of the vectors (the reveal's main cost), with its size
// Times are CPU times of this thread (CLOCK_THREAD_CPUTIME_ID), medians of R repetitions.
#include "primechain/crypto/signature.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/rings.hpp"
#include "quadratic_fields.hpp"

#include <time.h>

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <random>

using namespace primechain::next;
namespace crypto = primechain::crypto;

namespace {

double cpuUs() {
    timespec c{};
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c);
    return c.tv_sec * 1e6 + c.tv_nsec / 1e3;
}

template <class F>
double medianUs(int repeat, F&& f) {
    std::vector<double> v;
    for (int i = 0; i < repeat; ++i) {
        const double t = cpuUs();
        f();
        v.push_back(cpuUs() - t);
    }
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}

Integer randomOfBytes(std::mt19937_64& rng, std::size_t bytes) {
    Integer x = 0;
    for (std::size_t i = 0; i < bytes; ++i) x = x * 256 + static_cast<unsigned long>(rng() % 256);
    mpz_setbit(x.get_mpz_t(), bytes * 8 - 1);  // exactly `bytes` bytes
    return x;
}

bool trialPrime(const Integer& n) { return n > 1 && mpz_probab_prime_p(n.get_mpz_t(), 30) > 0; }

}  // namespace

int main(int argc, char** argv) {
    std::string vectors;
    int repeat = 15;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--vectors" && i + 1 < argc) vectors = argv[++i];
        else if (a == "--repeat" && i + 1 < argc) repeat = std::stoi(argv[++i]);
        else { std::cerr << "usage: primechain-next-cost-bench --vectors FILE [--repeat R]\n"; return 2; }
    }
    std::cout << std::fixed << std::setprecision(2);
    std::mt19937_64 rng(67);
    std::string error;

    // S: signature checks (the engine checks each RING_WORK's ML-DSA signature and hashes the work).
    auto key = crypto::generateProtocolSignatureKeyPair(error);
    if (!key) { std::cerr << error << "\n"; return 1; }
    for (const std::size_t bytes : {200u, 1000u, 4000u, 16000u, 64000u}) {
        Bytes payload(bytes);
        for (auto& b : payload) b = static_cast<std::uint8_t>(rng());
        const auto sig = crypto::signProtocolMessage(key->private_key, payload, error);
        const double us = medianUs(repeat * 4, [&] {
            std::string e;
            if (!crypto::verifyProtocolMessageSignature(key->public_key, payload, *sig, e)) std::abort();
            (void)sha3(payload);
        });
        std::cout << "S\tpayload_bytes=" << bytes << "\tverify_and_hash_us=" << us << "\n";
    }

    // G: generator checks by coefficient size (bytes), with a unit of the same size.
    const Integer d(5);
    for (const std::size_t b : {1u, 2u, 4u, 8u, 16u, 32u, 64u, 128u, 256u, 512u, 1024u, 2048u, 4096u}) {
        const QuadElement g{randomOfBytes(rng, b), randomOfBytes(rng, b)};
        const QuadElement u{randomOfBytes(rng, b), randomOfBytes(rng, b)};
        const Integer q = randomOfBytes(rng, std::max<std::size_t>(b, 2)) | 1;
        volatile long sink = 0;
        const double us = medianUs(repeat * 4, [&] {
            const Integer n = quadNorm(d, g);
            const Integer r = n % q;  // the root check reduces modulo q
            const Integer h = quadHeight(g);
            const bool reduced = quadHeight(quadMul(d, g, u)) >= h && quadHeight(quadMul(d, g, quadConjugate(d, u))) >= h;
            sink = sink + static_cast<long>(mpz_sgn(r.get_mpz_t())) + reduced;
        });
        std::cout << "G\tcoefficient_bytes=" << b << "\tb2=" << b * b << "\tcheck_us=" << us << "\n";
    }

    // V: certificates (verifyCertificate, as at a reveal), with the frontier at the first eligible prime.
    if (!vectors.empty()) {
        const auto fields = bench::loadFields(vectors, 1000);
        const auto small = bench::sieve(2000000);
        std::vector<Integer> primes;
        for (auto p : small) primes.emplace_back(static_cast<unsigned long>(p));
        const CertificateLimits limits;
        std::size_t n = 0;
        for (const auto& f : fields) {
            QuadCertificate c;
            if (!decode(f.certificate, c, limits, error)) { std::cerr << "decode: " << error << "\n"; return 1; }
            Integer frontier;
            for (const auto& p : primes)
                if (eligible(c.d, p, limits.eligibility_exponent)) { frontier = p; break; }
            std::vector<Integer> below;  // the chain's primes up to the frontier
            for (const auto& p : primes) { if (p > frontier) break; below.push_back(p); }
            std::size_t max_coefficient = 0;
            for (const auto& g : c.generators)
                max_coefficient = std::max({max_coefficient, integerMagnitude(g.g.c0 < 0 ? Integer(-g.g.c0) : g.g.c0).size(),
                                            integerMagnitude(g.g.c1 < 0 ? Integer(-g.g.c1) : g.g.c1).size()});
            bool ok = true;
            const double us = medianUs(repeat, [&] {
                std::string e;
                ok = verifyCertificate(c, frontier, below, trialPrime, limits, e);
            });
            if (!ok) { std::cerr << "certificate D=" << f.d << " does not verify\n"; return 1; }
            std::cout << "V\tD=" << f.d << "\tbytes=" << f.certificate.size() << "\tgenerators=" << c.generators.size()
                      << "\tmax_coefficient_bytes=" << max_coefficient << "\tverify_us=" << us << "\tus_per_byte="
                      << us / static_cast<double>(f.certificate.size()) << "\n";
            ++n;
        }
        std::cout << "# " << n << " certificates\n";
    }
    return 0;
}
