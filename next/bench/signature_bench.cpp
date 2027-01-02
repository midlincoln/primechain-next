// ML-DSA-65 against ML-DSA-87 for our hybrid keys (docs/signature-level.md): sizes, and the CPU time
// of making, signing with and checking each, next to the Ed448 half that either would keep.
// Not a test: no ctest entry, built only on request (target primechain-next-signature-bench).
//
// Usage: primechain-next-signature-bench [repeat, default 400]
//
// Times are CPU times of this thread, median and 90th percentile. Signing retries until a candidate is
// short enough, so its time varies from message to message; checking does not.
#include <openssl/evp.h>
#include <time.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

#define MLD_CONFIG_API_NO_SUPERCOP
#define MLD_CONFIG_API_PARAMETER_SET 65
#define MLD_CONFIG_API_NAMESPACE_PREFIX PQCP_MLDSA_NATIVE_MLDSA65
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_API_PARAMETER_SET
#undef MLD_CONFIG_API_NAMESPACE_PREFIX
#define MLD_CONFIG_API_PARAMETER_SET 87
#define MLD_CONFIG_API_NAMESPACE_PREFIX PQCP_MLDSA_NATIVE_MLDSA87
#include "mldsa_native.h"

namespace {

using Bytes = std::vector<std::uint8_t>;

double cpuUs() {
    timespec c{};
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c);
    return c.tv_sec * 1e6 + c.tv_nsec / 1e3;
}

void require(bool ok, const char* what) {
    if (!ok) { std::fprintf(stderr, "signature bench: %s\n", what); std::exit(1); }
}

struct Times { std::vector<double> key, sign, check; };

void row(const char* name, std::size_t pk, std::size_t sig, Times t) {
    const auto at = [](std::vector<double>& v, double q) { std::sort(v.begin(), v.end()); return v[static_cast<std::size_t>(q * (v.size() - 1))]; };
    std::printf("%-12s %6zu %6zu  %7.0f %7.0f  %7.0f %7.0f  %7.0f %7.0f\n", name, pk, sig, at(t.key, .5), at(t.key, .9), at(t.sign, .5), at(t.sign, .9), at(t.check, .5), at(t.check, .9));
}

// Every signature is checked, and refused again with one bit of it turned over.
template <class Make, class Sign, class Check>
Times measure(int repeat, std::size_t sig_size, Make make, Sign sign, Check check) {
    Times t;
    Bytes message(600), sig(sig_size);
    for (int i = 0; i < repeat; ++i) {
        for (std::size_t j = 0; j < message.size(); ++j) message[j] = static_cast<std::uint8_t>(i * 31 + j);
        double at = cpuUs(); make(i); t.key.push_back(cpuUs() - at);
        at = cpuUs(); require(sign(sig, message), "signing failed"); t.sign.push_back(cpuUs() - at);
        at = cpuUs(); const bool good = check(sig, message); t.check.push_back(cpuUs() - at);
        require(good, "a good signature was refused");
        sig[static_cast<std::size_t>(i) % sig.size()] ^= 1;
        require(!check(sig, message), "a damaged signature was accepted");
    }
    return t;
}

#define ML_ROW(SET, NS)                                                                                          \
    {                                                                                                            \
        Bytes pk(MLDSA##SET##_PUBLICKEYBYTES), sk(MLDSA##SET##_SECRETKEYBYTES);                                  \
        row("ML-DSA-" #SET, pk.size(), MLDSA##SET##_BYTES,                                                       \
            measure(repeat, MLDSA##SET##_BYTES,                                                                  \
                [&](int i) { std::array<std::uint8_t, 32> seed{}; seed[0] = static_cast<std::uint8_t>(i); seed[1] = static_cast<std::uint8_t>(i >> 8); \
                             require(NS##_keypair_internal(pk.data(), sk.data(), seed.data()) == 0, "key failed"); }, \
                [&](Bytes& s, const Bytes& m) { std::size_t n = 0; return NS##_signature(s.data(), &n, m.data(), m.size(), nullptr, 0, sk.data()) == 0 && n == s.size(); }, \
                [&](const Bytes& s, const Bytes& m) { return NS##_verify(s.data(), s.size(), m.data(), m.size(), nullptr, 0, pk.data()) == 0; })); \
    }

void ed448(int repeat) {
    EVP_PKEY* key = nullptr;
    const auto done = [&] { EVP_PKEY_free(key); key = nullptr; };
    row("Ed448", 57, 114, measure(repeat, 114,
        [&](int i) { done(); std::array<std::uint8_t, 57> priv{}; priv[0] = static_cast<std::uint8_t>(i); priv[1] = static_cast<std::uint8_t>(i >> 8);
                     key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, nullptr, priv.data(), priv.size()); require(key != nullptr, "key failed"); },
        [&](Bytes& s, const Bytes& m) { EVP_MD_CTX* c = EVP_MD_CTX_new(); std::size_t n = s.size();
            const bool ok = EVP_DigestSignInit(c, nullptr, nullptr, nullptr, key) == 1 && EVP_DigestSign(c, s.data(), &n, m.data(), m.size()) == 1 && n == s.size(); EVP_MD_CTX_free(c); return ok; },
        [&](const Bytes& s, const Bytes& m) { EVP_MD_CTX* c = EVP_MD_CTX_new();
            const bool ok = EVP_DigestVerifyInit(c, nullptr, nullptr, nullptr, key) == 1 && EVP_DigestVerify(c, s.data(), s.size(), m.data(), m.size()) == 1; EVP_MD_CTX_free(c); return ok; }));
    done();
}

}  // namespace

int main(int argc, char** argv) {
    const int repeat = argc > 1 ? std::atoi(argv[1]) : 400;
    require(repeat > 0, "repeat must be positive");
    std::printf("%d messages of 600 bytes; microseconds of CPU, median then 90th percentile\n", repeat);
    std::printf("%-12s %6s %6s  %7s %7s  %7s %7s  %7s %7s\n", "scheme", "key B", "sig B", "make", "p90", "sign", "p90", "check", "p90");
    ML_ROW(65, PQCP_MLDSA_NATIVE_MLDSA65)
    ML_ROW(87, PQCP_MLDSA_NATIVE_MLDSA87)
    ed448(repeat);
}
