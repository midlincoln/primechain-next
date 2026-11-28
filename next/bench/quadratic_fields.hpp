#pragma once
// B3.7 bench helpers: small number theory and the row generators a quadratic-ring miner records
// (smaller root, no padding, R10), for the certificates of quadratic_vectors_v2.txt. Bench side
// only: the engine checks every generator itself.
#include "primechain_next/assets.hpp"
#include "primechain_next/rings.hpp"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace bench {
using namespace primechain::next;
__extension__ typedef unsigned __int128 u128x;

inline void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

// ---------------------------------------------------------------- small number theory (bench side)
inline std::vector<std::uint64_t> sieve(std::uint64_t limit) {
    std::vector<bool> composite(limit + 1, false);
    std::vector<std::uint64_t> out;
    for (std::uint64_t n = 2; n <= limit; ++n) {
        if (composite[n]) continue;
        out.push_back(n);
        for (std::uint64_t m = n * n; m <= limit; m += n) composite[m] = true;
    }
    return out;
}
inline std::uint64_t smallestFactor(std::uint64_t n) {
    for (std::uint64_t k = 2; k * k <= n; ++k) if (n % k == 0) return k;
    return n;
}
inline std::uint64_t powMod(std::uint64_t a, std::uint64_t e, std::uint64_t m) {
    u128x r = 1, b = a % m;
    for (; e; e >>= 1, b = b * b % m) if (e & 1) r = r * b % m;
    return static_cast<std::uint64_t>(r);
}
inline std::uint64_t primitiveRoot(std::uint64_t p) {
    std::vector<std::uint64_t> qs;
    for (std::uint64_t m = p - 1; m > 1;) {
        const auto q = smallestFactor(m);
        if (qs.empty() || qs.back() != q) qs.push_back(q);
        m /= q;
    }
    for (std::uint64_t a = 2;; ++a) {
        bool ok = true;
        for (auto q : qs) if (powMod(a, (p - 1) / q, p) == 1) { ok = false; break; }
        if (ok) return a;
    }
}
// A square root of a mod p (p odd prime, a a square mod p): Tonelli-Shanks.
inline std::uint64_t sqrtMod(std::uint64_t a, std::uint64_t p) {
    a %= p;
    if (a == 0) return 0;
    if (p % 4 == 3) return powMod(a, (p + 1) / 4, p);
    std::uint64_t q = p - 1, s = 0;
    while (q % 2 == 0) { q /= 2; ++s; }
    std::uint64_t z = 2;
    while (powMod(z, (p - 1) / 2, p) != p - 1) ++z;
    std::uint64_t m = s, c = powMod(z, q, p), t = powMod(a, q, p), r = powMod(a, (q + 1) / 2, p);
    while (t != 1) {
        std::uint64_t i = 0, tt = t;
        while (tt != 1) { tt = static_cast<std::uint64_t>((u128x)tt * tt % p); ++i; }
        std::uint64_t b = c;
        for (std::uint64_t j = 0; j + i + 1 < m; ++j) b = static_cast<std::uint64_t>((u128x)b * b % p);
        m = i;
        c = static_cast<std::uint64_t>((u128x)b * b % p);
        t = static_cast<std::uint64_t>((u128x)t * c % p);
        r = static_cast<std::uint64_t>((u128x)r * b % p);
    }
    return r;
}
inline std::int64_t isqrtExact(i128 x) {  // -1 unless x is a perfect square
    if (x < 0) return -1;
    auto r = static_cast<std::int64_t>(std::sqrt(static_cast<long double>(x)));
    while (static_cast<i128>(r) * r > x) --r;
    while (static_cast<i128>(r + 1) * (r + 1) <= x) ++r;
    return static_cast<i128>(r) * r == x ? r : -1;
}
inline i128 floorDiv(i128 a, i128 b) {
    i128 q = a / b;
    if ((a % b != 0) && ((a < 0) != (b < 0))) --q;
    return q;
}

// ---------------------------------------------------------------- a field and its row generators
struct Field {
    long d{0};
    Integer D;
    bool one_mod4{false};
    std::optional<QuadElement> unit, unit_inverse;
    Bytes certificate;
    Hash256 id{};
    std::size_t unit_digits{0};
    std::vector<std::vector<QuadElement>> table;  // table[n]: elements of norm +-n, balanced (real fields)
};

inline std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    out.push_back(cur);
    return out;
}

inline i128 norm(const Field& f, i128 c0, i128 c1) {
    const i128 d = f.d;
    return f.one_mod4 ? c0 * c0 + c0 * c1 + c1 * c1 * ((1 - d) / 4) : c0 * c0 - (d / 4) * c1 * c1;
}
// A positive definite integer form for lattice reduction: the norm (D < 0), or twice
// sigma1^2 + sigma2^2 (D > 0).
inline i128 form(const Field& f, i128 c0, i128 c1) {
    if (f.d < 0) return norm(f, c0, c1);
    const i128 d = f.d;
    return f.one_mod4 ? 4 * c0 * c0 + 4 * c0 * c1 + c1 * c1 * (1 + d) : 4 * c0 * c0 + d * c1 * c1;
}

inline void buildTable(Field& f) {
    if (f.d < 0) return;
    const double s = std::sqrt(static_cast<double>(f.d));
    const double w1 = f.one_mod4 ? (1 + s) / 2 : s / 2, w2 = f.one_mod4 ? (1 - s) / 2 : -s / 2;
    const double a = f.unit->c0.get_d(), b = f.unit->c1.get_d();
    const double eps = std::max(std::fabs(a + b * w1), std::fabs(a + b * w2));
    const long nmax = static_cast<long>(std::sqrt(f.d / 3.0)) + 2;
    f.table.assign(static_cast<std::size_t>(nmax) + 1, {});
    for (long n = 2; n <= nmax; ++n) {
        const auto bound = static_cast<std::int64_t>(2 * std::sqrt(n * eps / f.d)) + 2;
        for (std::int64_t c1 = -bound; c1 <= bound; ++c1)
            for (int sign : {1, -1}) {
                const i128 target = sign * n;
                if (f.one_mod4) {  // c0 = (-c1 +- sqrt(D c1^2 + 4 target)) / 2
                    const std::int64_t r = isqrtExact(static_cast<i128>(f.d) * c1 * c1 + 4 * target);
                    if (r < 0) continue;
                    for (std::int64_t t : {-c1 + r, -c1 - r})
                        if (t % 2 == 0 && norm(f, t / 2, c1) == target) f.table[n].push_back({Integer(static_cast<long>(t / 2)), Integer(static_cast<long>(c1))});
                } else {  // c0^2 = (D/4) c1^2 + target
                    const std::int64_t r = isqrtExact(static_cast<i128>(f.d / 4) * c1 * c1 + target);
                    if (r < 0) continue;
                    for (std::int64_t t : {r, -r})
                        if (norm(f, t, c1) == target) f.table[n].push_back({Integer(static_cast<long>(t)), Integer(static_cast<long>(c1))});
                }
            }
    }
}

// The roots of f mod q (one for a ramified q); false for an inert q.
inline bool roots(const Field& f, std::uint64_t q, std::uint64_t& small, std::uint64_t& large) {
    const RowType t = rowType(f.D, Integer(static_cast<unsigned long>(q)));
    if (t == RowType::Inert) return false;
    std::vector<std::uint64_t> rs;
    if (q == 2) {
        for (std::uint64_t x = 0; x < 2; ++x)
            if (isRoot(f.D, Integer(2), Integer(static_cast<unsigned long>(x)))) rs.push_back(x);
    } else {
        const std::uint64_t dm = static_cast<std::uint64_t>(((f.d % static_cast<long>(q)) + static_cast<long>(q)) % static_cast<long>(q));
        if (f.one_mod4) {
            const std::uint64_t s = sqrtMod(dm, q), inv2 = (q + 1) / 2;
            rs.push_back(static_cast<std::uint64_t>((u128x)(1 + s) * inv2 % q));
            rs.push_back(static_cast<std::uint64_t>((u128x)(1 + q - s) * inv2 % q));
        } else {
            const std::uint64_t m = static_cast<std::uint64_t>((((f.d / 4) % static_cast<long>(q)) + static_cast<long>(q)) % static_cast<long>(q));
            const std::uint64_t s = sqrtMod(m, q);
            rs.push_back(s);
            rs.push_back((q - s) % q);
        }
    }
    require(!rs.empty(), "no root");
    small = *std::min_element(rs.begin(), rs.end());
    large = *std::max_element(rs.begin(), rs.end());
    return true;
}

inline QuadElement divideExact(const Field& f, const QuadElement& a, const QuadElement& b, bool& ok) {
    const Integer n = quadNorm(f.D, b);
    const QuadElement t = quadMul(f.D, a, quadConjugate(f.D, b));
    ok = t.c0 % n == 0 && t.c1 % n == 0;
    if (!ok) return {};
    return {Integer(t.c0 / n), Integer(t.c1 / n)};
}

// The generator a miner records for q (smaller root, no padding), found by lattice reduction of
// the prime (q, omega - r), then division by an element of small norm (D > 0), then unit reduction.
inline QuadElement generatorFor(const Field& f, std::uint64_t q) {
    std::uint64_t small = 0, large = 0;
    require(roots(f, q, small, large), "inert row has no generator");
    // Lagrange reduction of the basis (q, 0), (-r, 1) under `form`.
    i128 u0 = static_cast<i128>(q), u1 = 0, v0 = -static_cast<i128>(small), v1 = 1;
    auto F = [&](i128 a, i128 b) { return form(f, a, b); };
    auto B = [&](i128 a0, i128 a1, i128 b0, i128 b1) { return (F(a0 + b0, a1 + b1) - F(a0, a1) - F(b0, b1)) / 2; };
    if (F(v0, v1) < F(u0, u1)) { std::swap(u0, v0); std::swap(u1, v1); }
    for (int guard = 0; guard < 200; ++guard) {
        const i128 fu = F(u0, u1);
        const i128 m = floorDiv(2 * B(u0, u1, v0, v1) + fu, 2 * fu);
        v0 -= m * u0;
        v1 -= m * u1;
        if (F(v0, v1) >= fu) break;
        std::swap(u0, v0);
        std::swap(u1, v1);
    }
    std::vector<std::pair<i128, i128>> cands{{u0, u1}, {v0, v1}, {u0 + v0, u1 + v1}, {u0 - v0, u1 - v1}};
    std::optional<QuadElement> g;
    const i128 Q = static_cast<i128>(q);
    for (const auto& [c0, c1] : cands) {
        const i128 n = norm(f, c0, c1);
        if (n == 0 || n % Q != 0) continue;
        const i128 k = (n < 0 ? -n : n) / Q;
        const QuadElement a{Integer(static_cast<long>(c0)), Integer(static_cast<long>(c1))};
        if (k == 1) { g = a; break; }
        if (f.d < 0 || k >= static_cast<i128>(f.table.size())) continue;
        for (const auto& b : f.table[static_cast<std::size_t>(k)]) {
            bool ok = false;
            const QuadElement x = divideExact(f, a, b, ok);
            if (!ok) continue;
            const Integer nx = quadNorm(f.D, x);
            if (nx == Integer(static_cast<unsigned long>(q)) || nx == -Integer(static_cast<unsigned long>(q))) { g = x; break; }
        }
        if (g) break;
    }
    require(g.has_value(), "no generator found for q = " + std::to_string(q) + " in D = " + std::to_string(f.d));
    const Integer Qi(static_cast<unsigned long>(q));
    auto r = derivedRoot(Qi, *g);
    if (!r || *r != Integer(static_cast<unsigned long>(small))) {
        *g = quadConjugate(f.D, *g);
        r = derivedRoot(Qi, *g);
    }
    require(r && *r == Integer(static_cast<unsigned long>(small)), "generator root");
    if (f.unit) {  // R10: walk to the minimum of the height along g * unit^k
        for (int guard = 0; guard < 10000; ++guard) {
            const QuadElement up = quadMul(f.D, *g, *f.unit), down = quadMul(f.D, *g, *f.unit_inverse);
            const Integer h = quadHeight(*g);
            if (quadHeight(up) < h) g = up;
            else if (quadHeight(down) < h) g = down;
            else break;
        }
        require(isReduced(f.D, *g, f.unit), "generator reduction");
    }
    return *g;
}

inline std::vector<Field> loadFields(const std::string& path, std::size_t max_unit_digits) {
    std::ifstream in(path);
    require(in.good(), "cannot open " + path);
    std::vector<Field> out;
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream s(line);
        std::string tag, dd, factors, gens, unit;
        s >> tag;
        if (tag != "FIELD") continue;
        s >> dd >> factors >> gens >> unit;
        if (unit.size() < 5) unit = "UNIT=";  // imaginary fields: no unit
        Field f;
        f.d = std::stol(dd.substr(2));
        f.D = Integer(f.d);
        f.one_mod4 = ((f.d % 4) + 4) % 4 == 1;
        QuadCertificate cert;
        cert.d = f.D;
        for (const auto& x : split(factors.substr(8), '*')) {
            const auto pe = split(x, '^');
            cert.factors.emplace_back(Integer(pe[0]), std::stoul(pe[1]));
        }
        const std::string g = gens.substr(5);
        if (!g.empty())
            for (const auto& x : split(g, ',')) {
                const auto v = split(x, ':');
                cert.generators.push_back({Integer(v[0]), {Integer(v[2]), Integer(v[3])}});
            }
        const std::string u = unit.substr(5);
        if (!u.empty() && u != "-") {
            const auto v = split(u, ':');
            cert.unit = QuadElement{Integer(v[0]), Integer(v[1])};
            f.unit = cert.unit;
            const Integer n = quadNorm(f.D, *f.unit);
            QuadElement inv = quadConjugate(f.D, *f.unit);
            inv.c0 *= n;
            inv.c1 *= n;
            f.unit_inverse = inv;
            f.unit_digits = std::max(v[0].size(), v[1].size());
        }
        if (f.unit_digits > max_unit_digits) continue;
        f.certificate = encode(cert);
        f.id = quadraticRingId(f.D);
        out.push_back(std::move(f));
    }
    std::stable_sort(out.begin(), out.end(), [](const Field& a, const Field& b) {
        if ((a.d < 0) != (b.d < 0)) return a.d < 0;
        return a.unit_digits < b.unit_digits;
    });
    return out;
}

}  // namespace bench
