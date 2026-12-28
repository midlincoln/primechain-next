// Tests for curve work (docs/curve-work.md): BPSW, the block seed, field primes, accepted blocks
// from PARI vectors, refusals of tampered items, and check timings.
//   primechain-curvework-tests unit | vectors | refusals | bench
#include "primechain_next/curvework.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "curvework_vectors.inc"

using namespace primechain::next;
using namespace primechain::next::curvework;

namespace {

int failures = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) { std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); ++failures; } \
    } while (0)

Seed seedFromHex(const char* hex) {
    Seed s{};
    for (int i = 0; i < 32; ++i) {
        unsigned v = 0;
        std::sscanf(hex + 2 * i, "%2x", &v);
        s[i] = static_cast<std::uint8_t>(v);
    }
    return s;
}

std::vector<Item> itemsOf(const Vec& v) {
    std::vector<Item> out;
    for (const auto& [idx, t, x, y, fac] : v.items) {
        Item it;
        it.index = idx;
        Integer tv(t);
        it.traceNegative = tv < 0;
        it.trace = tv < 0 ? Integer(-tv) : tv;
        it.x = Integer(x);
        it.y = Integer(y);
        for (const auto& [p, e] : fac) it.factors.push_back({Integer(p), e});
        out.push_back(it);
    }
    return out;
}

void unit() {
    // primes, composites, and the classic pseudoprimes each half of BPSW must catch
    for (unsigned long p : {2ul, 3ul, 5ul, 97ul, 7919ul, 2147483647ul, 1000000007ul}) CHECK(isProbablePrime(Integer(p)));
    for (unsigned long c : {0ul, 1ul, 4ul, 561ul, 1105ul, 8911ul, 1000000008ul}) CHECK(!isProbablePrime(Integer(c)));
    // strong pseudoprimes to base 2 (caught by the Lucas half)
    for (unsigned long c : {2047ul, 3277ul, 4033ul, 4681ul, 8321ul, 3215031751ul}) CHECK(!isProbablePrime(Integer(c)));
    // strong Lucas pseudoprimes with Selfridge parameters (caught by the base 2 half)
    for (unsigned long c : {5459ul, 5777ul, 10877ul, 16109ul, 18971ul, 22499ul}) CHECK(!isProbablePrime(Integer(c)));
    CHECK(isProbablePrime(Integer("170141183460469231731687303715884105727")));   // 2^127 - 1
    // the block seed: a fixed vector (next/tools/curvework/find.py seed), and each input changes it
    primechain::Hash256 anchor{};
    for (int i = 0; i < 32; ++i) anchor[i] = static_cast<std::uint8_t>(i);
    const Seed s = blockSeed("pcnext-testnet-8", anchor, "pc1example");
    CHECK(s == seedFromHex("52096348f0ecd4e143816d123e0fa872f4ddccd588ec3f968e3c1ba4bcebbd67"));
    CHECK(blockSeed("pcnext-testnet-9", anchor, "pc1example") != s);
    CHECK(blockSeed("pcnext-testnet-8", anchor, "pc1other") != s);
    anchor[31] ^= 1;
    CHECK(blockSeed("pcnext-testnet-8", anchor, "pc1example") != s);
    // length prefixes: moving a byte from the network to the address gives another seed
    anchor[31] ^= 1;
    CHECK(blockSeed("pcnext-testnet-", anchor, "8pc1example") != s);
    CHECK(!isProbablePrime(Integer("170141183460469231731687303715884105729")));
}

void vectors() {
    for (const Vec& v : kVectors) {
        const Seed seed = seedFromHex(v.seedHex);
        CHECK(fieldPrime(seed, v.bits) == Integer(v.q));
        std::string error;
        const bool ok = checkBlock(seed, Params{v.bits, 4}, itemsOf(v), error);
        if (!ok) std::printf("vector %u bits: %s\n", v.bits, error.c_str());
        CHECK(ok);
    }
}

void expectRefused(const Vec& v, const std::function<void(std::vector<Item>&, Params&)>& tamper, const char* what) {
    std::vector<Item> items = itemsOf(v);
    Params params{v.bits, 4};
    tamper(items, params);
    std::string error;
    const bool ok = checkBlock(seedFromHex(v.seedHex), params, items, error);
    if (ok) std::printf("not refused: %s\n", what);
    CHECK(!ok);
}

void refusals() {
    for (const Vec& v : kVectors) {
        expectRefused(v, [](auto& it, auto&) { it[0].trace += 2; }, "wrong trace");
        expectRefused(v, [](auto& it, auto&) { it[1].traceNegative = !it[1].traceNegative; }, "trace sign flipped");
        expectRefused(v, [](auto& it, auto&) { it[0].y += 1; }, "point off the curve");
        expectRefused(v, [](auto& it, auto&) { it[2].index += 1000; }, "point used with another curve");
        expectRefused(v, [](auto& it, auto&) { it[0].factors.back().exponent += 1; }, "factor exponent changed");
        // a composite "factor": merge the first two distinct primes that appear once
        {
            std::vector<Item> probe = itemsOf(v);
            for (std::size_t k = 0; k < probe.size(); ++k) {
                auto& fs = probe[k].factors;
                if (fs.size() >= 2 && fs[0].exponent == 1 && fs[1].exponent == 1) {
                    expectRefused(v, [k](auto& it, auto&) {
                        auto& f = it[k].factors;
                        Factor merged{f[0].prime * f[1].prime, 1};
                        f.erase(f.begin(), f.begin() + 2);
                        auto pos = f.begin();
                        while (pos != f.end() && pos->prime < merged.prime) ++pos;
                        f.insert(pos, merged);
                    }, "composite factor");
                    break;
                }
            }
        }
        expectRefused(v, [](auto& it, auto&) { it[3] = it[2]; it[3].index += 1; }, "repeated trace");
        expectRefused(v, [](auto& it, auto&) { it[3].index = it[0].index; }, "repeated index");
        expectRefused(v, [](auto& it, auto&) { it.pop_back(); }, "too few items");
        expectRefused(v, [](auto&, auto& p) { p.bits += 1; }, "another field size");
    }
}

void bench() {
    for (unsigned bits : {32u, 64u, 128u, 192u}) {
        double total = 0;
        int n = 0;
        for (const Vec& v : kVectors) {
            if (v.bits != bits) continue;
            const Seed seed = seedFromHex(v.seedHex);
            const Integer q(v.q);
            const std::vector<Item> items = itemsOf(v);
            const int reps = 50;
            const auto t0 = std::chrono::steady_clock::now();
            for (int r = 0; r < reps; ++r)
                for (const Item& it : items) {
                    std::string error;
                    if (!checkItem(seed, q, it, error)) { std::printf("bench: %s\n", error.c_str()); ++failures; }
                }
            total += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            n += reps * static_cast<int>(items.size());
        }
        const auto t1 = std::chrono::steady_clock::now();
        const Seed s0 = seedFromHex(kVectors[0].seedHex);
        for (int r = 0; r < 20; ++r) (void)fieldPrime(s0, bits);
        const double fp = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t1).count() / 20;
        std::printf("bits %3u: check %.3f ms per item (%d checks), field prime %.3f ms per block\n", bits, total / n, n, fp);
    }
}

}  // namespace

int main(int argc, char** argv) {
    const std::string mode = argc > 1 ? argv[1] : "unit";
    if (mode == "unit") unit();
    else if (mode == "vectors") vectors();
    else if (mode == "refusals") refusals();
    else if (mode == "bench") bench();
    else { std::printf("unknown mode %s\n", mode.c_str()); return 2; }
    if (failures) { std::printf("%d failure(s)\n", failures); return 1; }
    std::printf("PASS %s\n", mode.c_str());
    return 0;
}
