// Tests for curve work (docs/curve-work.md): BPSW, the block seed, field primes, accepted blocks
// from PARI vectors, refusals of tampered items, and check timings.
//   primechain-curvework-tests unit | vectors | refusals | finder | bench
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
    // the seeds: fixed vectors (next/tools/curvework/find.py seed), and what each depends on
    primechain::Hash256 anchor{};
    for (int i = 0; i < 32; ++i) anchor[i] = static_cast<std::uint8_t>(i);
    const Seed f = fieldSeed("pcnext-testnet-8", anchor);
    const Seed c = curveSeed("pcnext-testnet-8", anchor, "pc1example");
    CHECK(f == seedFromHex("c1daddc88f4ce278ba1f6e29b17de53eac130c6f2b67411ef92e7ecee07c1bec"));
    CHECK(c == seedFromHex("40130aee98b752114c9fbbfb5da8893af4dd71329c02094c6e43f5ff3a983f97"));
    CHECK(curveSeed("pcnext-testnet-8", anchor, "pc1other") ==
          seedFromHex("9ad1475e24c24518e28f50f1b2ab8bd1988534ef2ab78c7f14c577bb12a29135"));
    CHECK(f != c);  // the two tags keep them apart even with an empty address
    CHECK(fieldSeed("pcnext-testnet-8", anchor) != curveSeed("pcnext-testnet-8", anchor, ""));
    CHECK(fieldSeed("pcnext-testnet-9", anchor) != f);
    CHECK(curveSeed("pcnext-testnet-9", anchor, "pc1example") != c);
    CHECK(curveSeed("pcnext-testnet-8", anchor, "pc1other") != c);
    CHECK(curveSeed("pcnext-testnet-", anchor, "8pc1example") != c);  // length prefixes
    anchor[31] ^= 1;
    CHECK(fieldSeed("pcnext-testnet-8", anchor) != f);
    CHECK(curveSeed("pcnext-testnet-8", anchor, "pc1example") != c);
    // the field prime stays inside its size: this seed starts at 15 for 4 bits and walks past 16,
    // so it wraps to 9 and finds 11
    const Seed wrap = seedFromHex("749fcb387f731e0251778c71adb5d66174ca7f8e7dd0d21f16f5ddf240b7db89");
    CHECK(fieldPrime(wrap, 4) == 11);
    for (unsigned bits : {4u, 5u, 6u, 8u, 12u, 16u, 32u, 64u, 128u})
        for (int k = 0; k < 40; ++k) {
            Seed sk = wrap;
            sk[0] = static_cast<std::uint8_t>(k);
            const Integer q = fieldPrime(sk, bits);
            CHECK(mpz_sizeinbase(q.get_mpz_t(), 2) == bits && isProbablePrime(q));
        }
}

void finder() {
    // the built-in finder: items it finds pass the checker, at several sizes up to its limit
    for (unsigned bits : {32u, 40u, 48u, 56u, 62u})
        for (int k = 0; k < 3; ++k) {
            primechain::Hash256 anchor{};
            anchor[0] = static_cast<std::uint8_t>(bits);
            anchor[1] = static_cast<std::uint8_t>(k);
            const Integer q = fieldPrime(fieldSeed("finder-test", anchor), bits);
            const Seed c = curveSeed("finder-test", anchor, "pc1miner");
            std::vector<Item> items;
            std::string error;
            const auto t0 = std::chrono::steady_clock::now();
            const bool found = findItemsSmall(c, q, 4, items, error);
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            CHECK(found);
            const bool ok = found && checkBlock(c, q, Params{bits, 4}, items, error);
            if (!ok) std::printf("finder %u bits: %s\n", bits, error.c_str());
            CHECK(ok);
            if (k == 0) std::printf("finder: 4 items at %u bits in %.1f ms\n", bits, ms);
        }
    {  // above its limit it says so
        std::vector<Item> items;
        std::string error;
        const Integer q = fieldPrime(Seed{}, 64);
        CHECK(!findItemsSmall(Seed{}, q, 1, items, error) && error.find("external finder") != std::string::npos);
    }
    // find.py's output reads back into the same items (the first 128 bit vector, written as find.py writes it)
    const Vec& v = kVectors[6];
    std::string text = "q " + std::string(v.q) + "\n";
    for (const auto& [idx, t, x, y, fac] : v.items) {
        text += "item " + std::to_string(idx) + " t " + t + " x " + x + " y " + y + " N";
        for (const auto& [p, e] : fac) text += " " + p + "^" + std::to_string(e);
        text += "\n";
    }
    std::vector<Item> read;
    std::string error;
    CHECK(parseFinderOutput(text, read, error) && read.size() == 4);
    CHECK(checkBlock(seedFromHex(v.curveSeedHex), Integer(v.q), Params{v.bits, 4}, read, error));
    CHECK(!parseFinderOutput("item 1 t 5 x 2 y\n", read, error));
    CHECK(!parseFinderOutput("item 1 t 5 x 2 y 3 N 7^x\n", read, error));
}

void vectors() {
    for (const Vec& v : kVectors) {
        CHECK(fieldPrime(seedFromHex(v.fieldSeedHex), v.bits) == Integer(v.q));
        std::string error;
        const bool ok = checkBlock(seedFromHex(v.curveSeedHex), Integer(v.q), Params{v.bits, 4}, itemsOf(v), error);
        if (!ok) std::printf("vector %u bits: %s\n", v.bits, error.c_str());
        CHECK(ok);
    }
}

void expectRefused(const Vec& v, const std::function<void(std::vector<Item>&, Params&, Seed&, Integer&)>& tamper,
                   const char* what) {
    std::vector<Item> items = itemsOf(v);
    Params params{v.bits, 4};
    Seed curves = seedFromHex(v.curveSeedHex);
    Integer q(v.q);
    tamper(items, params, curves, q);
    std::string error;
    const bool ok = checkBlock(curves, q, params, items, error);
    if (ok) std::printf("not refused: %s\n", what);
    CHECK(!ok);
}

void refusals() {
    for (const Vec& v : kVectors) {
        expectRefused(v, [](auto& it, auto&, auto&, auto&) { it[0].trace += 2; }, "wrong trace");
        expectRefused(v, [](auto& it, auto&, auto&, auto&) { it[1].traceNegative = !it[1].traceNegative; }, "trace sign flipped");
        expectRefused(v, [](auto& it, auto&, auto&, auto&) { it[0].y += 1; }, "point off the curve");
        expectRefused(v, [](auto& it, auto&, auto&, auto&) { it[2].index += 1000; }, "point used with another curve");
        expectRefused(v, [](auto& it, auto&, auto&, auto&) { it[0].factors.back().exponent += 1; }, "factor exponent changed");
        // a composite "factor": merge the first two distinct primes that appear once
        {
            std::vector<Item> probe = itemsOf(v);
            for (std::size_t k = 0; k < probe.size(); ++k) {
                auto& fs = probe[k].factors;
                if (fs.size() >= 2 && fs[0].exponent == 1 && fs[1].exponent == 1) {
                    expectRefused(v, [k](auto& it, auto&, auto&, auto&) {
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
        expectRefused(v, [](auto& it, auto&, auto&, auto&) { it[3] = it[2]; it[3].index += 1; }, "repeated trace");
        expectRefused(v, [](auto& it, auto&, auto&, auto&) { it[3].index = it[0].index; }, "repeated index");
        expectRefused(v, [](auto& it, auto&, auto&, auto&) { it.pop_back(); }, "too few items");
        expectRefused(v, [](auto&, auto& p, auto&, auto&) { p.bits += 1; }, "another field size");
        // huge exponents on the largest factor: refused before the power is computed, in any memory
        for (std::uint32_t e : {1000000u, 50000000u, 1u << 31, 0xffffffffu})
            expectRefused(v, [e](auto& it, auto&, auto&, auto&) { it[0].factors.back().exponent = e; }, "huge exponent");
        // a "factor" larger than N
        expectRefused(v, [](auto& it, auto&, auto&, auto& q) { it[0].factors.back().prime = q * q; }, "factor larger than N");
        // the items of one miner under another miner's curve seed (same height, same field): copied
        expectRefused(v, [](auto&, auto&, auto& c, auto&) { c[0] ^= 1; }, "items copied into another miner's submission");
        // the right curves in another field
        expectRefused(v, [&v](auto&, auto&, auto&, auto& q) {
            Seed other = seedFromHex(v.fieldSeedHex);
            other[0] ^= 1;
            q = fieldPrime(other, v.bits);
        }, "another field prime");
    }
}

void bench() {
    for (unsigned bits : {32u, 64u, 128u, 192u}) {
        double total = 0;
        int n = 0;
        for (const Vec& v : kVectors) {
            if (v.bits != bits) continue;
            const Seed seed = seedFromHex(v.curveSeedHex);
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
        const Seed s0 = seedFromHex(kVectors[0].fieldSeedHex);
        for (int r = 0; r < 20; ++r) (void)fieldPrime(s0, bits);
        const double fp = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t1).count() / 20;
        std::printf("bits %3u: check %.3f ms per item (%d checks), field prime %.3f ms per height\n", bits, total / n, n, fp);
    }
}

}  // namespace

int main(int argc, char** argv) {
    const std::string mode = argc > 1 ? argv[1] : "unit";
    if (mode == "unit") unit();
    else if (mode == "vectors") vectors();
    else if (mode == "refusals") refusals();
    else if (mode == "finder") finder();
    else if (mode == "bench") bench();
    else { std::printf("unknown mode %s\n", mode.c_str()); return 2; }
    if (failures) { std::printf("%d failure(s)\n", failures); return 1; }
    std::printf("PASS %s\n", mode.c_str());
    return 0;
}
