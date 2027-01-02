#include "primechain_next/curvework.hpp"

#include "primechain_next/crypto.hpp"

#include <algorithm>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>

namespace primechain::next::curvework {
namespace {

constexpr unsigned kMinBits = 32;
constexpr unsigned kMaxBits = 512;

Integer modq(const Integer& v, const Integer& q) {
    Integer r;
    mpz_mod(r.get_mpz_t(), v.get_mpz_t(), q.get_mpz_t());
    return r;
}

// H(seed, tag, index): SHA3-256 blocks of seed || tag || index (8 bytes, big-endian) || k,
// concatenated big-endian until at least `bits` + 64 bits are available.
Integer derive(const Seed& seed, const std::string& tag, std::uint64_t index, unsigned bits) {
    const unsigned blocks = (bits + 64 + 255) / 256;
    Integer out = 0;
    for (unsigned k = 0; k < blocks; ++k) {
        std::vector<std::uint8_t> in(seed.begin(), seed.end());
        in.insert(in.end(), tag.begin(), tag.end());
        for (int s = 7; s >= 0; --s) in.push_back(static_cast<std::uint8_t>(index >> (8 * s)));
        in.push_back(static_cast<std::uint8_t>(k));
        const primechain::Hash256 hsh = primechain::crypto::sha3_256(in);
        for (std::uint8_t byte : hsh) out = out * 256 + byte;
    }
    return out;
}

// ---------- BPSW ----------
bool strongProbablePrimeBase2(const Integer& n) {
    Integer d = n - 1;
    unsigned s = 0;
    while (mpz_even_p(d.get_mpz_t())) { d /= 2; ++s; }
    Integer x, two = 2;
    mpz_powm(x.get_mpz_t(), two.get_mpz_t(), d.get_mpz_t(), n.get_mpz_t());
    const Integer n1 = n - 1;
    if (x == 1 || x == n1) return true;
    for (unsigned r = 1; r < s; ++r) {
        x = modq(x * x, n);
        if (x == n1) return true;
        if (x == 1) return false;
    }
    return false;
}

Integer half(const Integer& v, const Integer& n) {  // v / 2 mod n, v in [0, n)
    Integer w = v;
    if (mpz_odd_p(w.get_mpz_t())) w += n;
    return w / 2;
}

bool strongLucasProbablePrime(const Integer& n) {
    if (mpz_perfect_square_p(n.get_mpz_t())) return false;
    long D = 5;
    for (;;) {
        Integer Dz = D;
        const int j = mpz_jacobi(Dz.get_mpz_t(), n.get_mpz_t());
        if (j == -1) break;
        if (j == 0 && mpz_cmpabs_ui(n.get_mpz_t(), static_cast<unsigned long>(D < 0 ? -D : D)) != 0) return false;
        D = D > 0 ? -(D + 2) : -(D - 2);
    }
    const long P = 1;
    const long Qs = (1 - D) / 4;
    const Integer Dm = modq(Integer(D), n), Qm = modq(Integer(Qs), n), Pm = modq(Integer(P), n);
    Integer d = n + 1;
    unsigned s = 0;
    while (mpz_even_p(d.get_mpz_t())) { d /= 2; ++s; }
    Integer U = 1, V = Pm, Qk = Qm;
    const size_t nb = mpz_sizeinbase(d.get_mpz_t(), 2);
    for (size_t i = nb - 1; i-- > 0;) {
        U = modq(U * V, n);
        V = modq(V * V - 2 * Qk, n);
        Qk = modq(Qk * Qk, n);
        if (mpz_tstbit(d.get_mpz_t(), i)) {
            const Integer U2 = half(modq(Pm * U + V, n), n);
            const Integer V2 = half(modq(Dm * U + Pm * V, n), n);
            U = U2; V = V2;
            Qk = modq(Qk * Qm, n);
        }
    }
    if (U == 0 || V == 0) return true;
    for (unsigned r = 1; r < s; ++r) {
        V = modq(V * V - 2 * Qk, n);
        if (V == 0) return true;
        Qk = modq(Qk * Qk, n);
    }
    return false;
}

// ---------- curve arithmetic, Jacobian coordinates (Z = 0 is the point at infinity) ----------
struct Jac { Integer X, Y, Z; };

struct Curve {
    Integer q, a;
    Jac dbl(const Jac& p) const {
        if (p.Z == 0 || p.Y == 0) return {0, 1, 0};
        const Integer XX = modq(p.X * p.X, q), YY = modq(p.Y * p.Y, q), YYYY = modq(YY * YY, q);
        const Integer ZZ = modq(p.Z * p.Z, q);
        const Integer S = modq(4 * p.X * YY, q);
        const Integer M = modq(3 * XX + a * modq(ZZ * ZZ, q), q);
        const Integer X3 = modq(M * M - 2 * S, q);
        const Integer Y3 = modq(M * (S - X3) - 8 * YYYY, q);
        const Integer Z3 = modq(2 * p.Y * p.Z, q);
        return {X3, Y3, Z3};
    }
    Jac add(const Jac& p, const Jac& r) const {
        if (p.Z == 0) return r;
        if (r.Z == 0) return p;
        const Integer Z1Z1 = modq(p.Z * p.Z, q), Z2Z2 = modq(r.Z * r.Z, q);
        const Integer U1 = modq(p.X * Z2Z2, q), U2 = modq(r.X * Z1Z1, q);
        const Integer S1 = modq(p.Y * r.Z * Z2Z2, q), S2 = modq(r.Y * p.Z * Z1Z1, q);
        if (U1 == U2) return S1 == S2 ? dbl(p) : Jac{0, 1, 0};
        const Integer H = modq(U2 - U1, q), R = modq(S2 - S1, q);
        const Integer HH = modq(H * H, q), HHH = modq(H * HH, q), V = modq(U1 * HH, q);
        const Integer X3 = modq(R * R - HHH - 2 * V, q);
        const Integer Y3 = modq(R * (V - X3) - S1 * HHH, q);
        const Integer Z3 = modq(p.Z * r.Z * H, q);
        return {X3, Y3, Z3};
    }
    Jac mul(const Jac& p, const Integer& k) const {
        Jac acc{0, 1, 0};
        const size_t nb = mpz_sizeinbase(k.get_mpz_t(), 2);
        for (size_t i = nb; i-- > 0;) {
            acc = dbl(acc);
            if (mpz_tstbit(k.get_mpz_t(), i)) acc = add(acc, p);
        }
        return acc;
    }
};

}  // namespace

namespace {
std::vector<std::uint8_t> seedInput(const std::string& tag, const std::string& network_id, const Hash256& anchor) {
    std::vector<std::uint8_t> in;
    auto put = [&in](const std::string& v) {
        for (int s = 3; s >= 0; --s) in.push_back(static_cast<std::uint8_t>(v.size() >> (8 * s)));
        in.insert(in.end(), v.begin(), v.end());
    };
    put(tag);
    put(network_id);
    in.insert(in.end(), anchor.begin(), anchor.end());
    return in;
}
}  // namespace

Seed fieldSeed(const std::string& network_id, const Hash256& anchor) {
    return primechain::crypto::sha3_256(seedInput("primechain-next curve field v1", network_id, anchor));
}

Seed curveSeed(const std::string& network_id, const Hash256& anchor, const Address& provider) {
    auto in = seedInput("primechain-next curve list v1", network_id, anchor);
    for (int s = 3; s >= 0; --s) in.push_back(static_cast<std::uint8_t>(provider.size() >> (8 * s)));
    in.insert(in.end(), provider.begin(), provider.end());
    return primechain::crypto::sha3_256(in);
}

bool isProbablePrime(const Integer& n) {
    if (n < 2) return false;
    static const unsigned long small[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71};
    for (unsigned long p : small) {
        if (n == p) return true;
        if (mpz_divisible_ui_p(n.get_mpz_t(), p)) return false;
    }
    return strongProbablePrimeBase2(n) && strongLucasProbablePrime(n);
}

Integer fieldPrime(const Seed& field_seed, unsigned bits) {
    Integer x = derive(field_seed, "q", 0, bits);
    Integer top;
    mpz_ui_pow_ui(top.get_mpz_t(), 2, bits);
    x = modq(x, top);
    mpz_setbit(x.get_mpz_t(), bits - 1);
    if (mpz_even_p(x.get_mpz_t())) x += 1;
    // Walk upward, and past 2^bits start again at 2^(bits-1) + 1, so q always has exactly `bits` bits
    // (a prime is always found: there is one between 2^(bits-1) and 2^bits).
    Integer bottom;
    mpz_ui_pow_ui(bottom.get_mpz_t(), 2, bits - 1);
    while (!isProbablePrime(x)) {
        x += 2;
        if (x >= top) x = bottom + 1;
    }
    return x;
}

void curveCoefficients(const Seed& curve_seed, std::uint64_t index, const Integer& q, Integer& a, Integer& b) {
    const unsigned bits = static_cast<unsigned>(mpz_sizeinbase(q.get_mpz_t(), 2));
    a = modq(derive(curve_seed, "a", index, bits), q);
    b = modq(derive(curve_seed, "b", index, bits), q);
}

namespace {

// Three stages, so a submission's items can be checked stage by stage: every item's cheap conditions
// (microseconds), then every item's [N]P (one scalar multiplication each), then every item's order
// (several more). Junk fails in the first two, so a bad item behind real ones costs one
// multiplication per item in front of it, not a full check.
struct Staged {
    Integer a, N, w;
};

// Stage 1: the curve, the point, the Hasse bound, the factors (shape, product, then BPSW).
bool cheapStage(const Seed& curve_seed, const Integer& q, const Item& item, Staged& st, std::string& error) {
    const std::string at = "item " + std::to_string(item.index) + ": ";
    Integer& a = st.a;
    Integer b;
    curveCoefficients(curve_seed, item.index, q, a, b);
    if (modq(4 * a * a * a + 27 * b * b, q) == 0) { error = at + "singular curve"; return false; }
    if (item.x < 0 || item.x >= q || item.y < 0 || item.y >= q) { error = at + "point out of range"; return false; }
    if (modq(item.y * item.y - (item.x * item.x * item.x + a * item.x + b), q) != 0) {
        error = at + "point not on the curve";
        return false;
    }
    // Hasse bound: |t| <= floor(sqrt(4q))
    Integer w;
    Integer fourq = 4 * q;
    mpz_sqrt(w.get_mpz_t(), fourq.get_mpz_t());
    if (item.trace < 0 || item.trace > w) { error = at + "trace outside the Hasse bound"; return false; }
    const Integer t = item.traceNegative ? Integer(-item.trace) : item.trace;
    if (item.traceNegative && item.trace == 0) { error = at + "negative zero trace"; return false; }
    const Integer N = q + 1 - t;
    if (item.factors.empty() || item.factors.size() > kMaxItemFactors) { error = at + "bad factor count"; return false; }
    Integer prod = 1;
    for (std::size_t i = 0; i < item.factors.size(); ++i) {
        const Factor& f = item.factors[i];
        if (f.exponent == 0 || f.prime < 2 || (i > 0 && f.prime <= item.factors[i - 1].prime)) {
            error = at + "factors not ascending";
            return false;
        }
        // Bound the power before computing it: f.prime >= 2^(pbits - 1), so if (pbits - 1) * exponent
        // reaches N's bit length, f.prime^exponent is already larger than N. Without this, an exponent
        // near 2^31 on a large factor asks GMP for gigabytes and the process dies.
        if (f.prime > N) { error = at + "factors exceed the group order"; return false; }
        const std::uint64_t pbits = mpz_sizeinbase(f.prime.get_mpz_t(), 2);
        if ((pbits - 1) * std::uint64_t{f.exponent} >= mpz_sizeinbase(N.get_mpz_t(), 2)) {
            error = at + "factor exponent too large";
            return false;
        }
        Integer pe;
        mpz_pow_ui(pe.get_mpz_t(), f.prime.get_mpz_t(), f.exponent);
        prod *= pe;
        if (prod > N) { error = at + "factors exceed the group order"; return false; }
    }
    if (prod != N) { error = at + "factors do not multiply to q + 1 - t"; return false; }
    for (const Factor& f : item.factors)  // BPSW only once the product is right
        if (!isProbablePrime(f.prime)) { error = at + "factor " + f.prime.get_str() + " is not prime"; return false; }
    st.N = N;
    st.w = w;
    return true;
}

// Stage 2: [N]P is the identity.
bool killStage(const Integer& q, const Item& item, const Staged& st, std::string& error) {
    const Curve c{q, st.a};
    if (c.mul(Jac{item.x, item.y, 1}, st.N).Z != 0) {
        error = "item " + std::to_string(item.index) + ": [N]P is not the identity";
        return false;
    }
    return true;
}

// Stage 3: the order of P from the factorization has exactly one multiple in the Hasse interval.
bool orderStage(const Integer& q, const Item& item, const Staged& st, std::string& error) {
    const Curve c{q, st.a};
    const Jac P{item.x, item.y, 1};
    Integer o = st.N;
    for (const Factor& f : item.factors) {
        for (std::uint32_t k = 0; k < f.exponent; ++k) {
            const Integer cand = o / f.prime;
            if (c.mul(P, cand).Z == 0) o = cand; else break;
        }
    }
    const Integer lo = q + 1 - st.w, hi = q + 1 + st.w;
    Integer above = hi / o, below = (lo - 1) / o;
    if (above - below != 1) {
        error = "item " + std::to_string(item.index) + ": the order of P does not pin down the group order";
        return false;
    }
    return true;
}

}  // namespace

bool checkItem(const Seed& curve_seed, const Integer& q, const Item& item, std::string& error) {
    Staged st;
    return cheapStage(curve_seed, q, item, st, error) && killStage(q, item, st, error) && orderStage(q, item, st, error);
}

bool checkBlock(const Seed& curve_seed, const Integer& q, const Params& params, const std::vector<Item>& items,
                std::string& error) {
    if (params.bits < kMinBits || params.bits > kMaxBits) { error = "field size out of range"; return false; }
    if (mpz_sizeinbase(q.get_mpz_t(), 2) != params.bits) { error = "the field prime is not of the agreed size"; return false; }
    if (items.size() != params.count) { error = "wrong number of items"; return false; }
    std::set<std::uint64_t> indices;
    std::set<std::pair<bool, Integer>> traces;
    for (const Item& it : items) {  // the cheap block-level conditions for every item first
        if (!indices.insert(it.index).second) { error = "repeated curve index " + std::to_string(it.index); return false; }
        const bool neg = it.traceNegative && it.trace != 0;
        if (!traces.insert({neg, it.trace}).second) { error = "repeated trace (same isogeny class)"; return false; }
    }
    std::vector<Staged> st(items.size());  // then each stage for every item before the next stage
    for (std::size_t i = 0; i < items.size(); ++i)
        if (!cheapStage(curve_seed, q, items[i], st[i], error)) return false;
    for (std::size_t i = 0; i < items.size(); ++i)
        if (!killStage(q, items[i], st[i], error)) return false;
    for (std::size_t i = 0; i < items.size(); ++i)
        if (!orderStage(q, items[i], st[i], error)) return false;
    return true;
}

}  // namespace primechain::next::curvework

// ---------------------------------------------------------------- finding items (miners only)

namespace primechain::next::curvework {
namespace {

using u64 = std::uint64_t;
__extension__ using u128m = unsigned __int128;

u64 mulmod(u64 a, u64 b, u64 m) { return static_cast<u64>(static_cast<u128m>(a) * b % m); }
u64 addmod(u64 a, u64 b, u64 m) { const u64 s = a + b; return s >= m || s < a ? s - m : s; }
u64 submod(u64 a, u64 b, u64 m) { return a >= b ? a - b : a + (m - b); }
u64 powmod(u64 b, u64 e, u64 m) {
    u64 r = 1 % m;
    for (b %= m; e; e >>= 1, b = mulmod(b, b, m))
        if (e & 1) r = mulmod(r, b, m);
    return r;
}
u64 invmod(u64 a, u64 m) { return powmod(a, m - 2, m); }  // m prime

bool isPrime64(u64 n) {
    if (n < 2) return false;
    for (u64 p : {2ull, 3ull, 5ull, 7ull, 11ull, 13ull, 17ull, 19ull, 23ull, 29ull, 31ull, 37ull}) {
        if (n == p) return true;
        if (n % p == 0) return false;
    }
    u64 d = n - 1;
    unsigned s = 0;
    while ((d & 1) == 0) { d >>= 1; ++s; }
    for (u64 a : {2ull, 3ull, 5ull, 7ull, 11ull, 13ull, 17ull, 19ull, 23ull, 29ull, 31ull, 37ull}) {
        u64 x = powmod(a, d, n);
        if (x == 1 || x == n - 1) continue;
        bool composite = true;
        for (unsigned r = 1; r < s && composite; ++r) {
            x = mulmod(x, x, n);
            if (x == n - 1) composite = false;
        }
        if (composite) return false;
    }
    return true;
}

u64 gcd64(u64 a, u64 b) { while (b) { const u64 t = a % b; a = b; b = t; } return a; }

u64 rho(u64 n) {  // a nontrivial factor of an odd composite n
    for (u64 c = 1;; ++c) {
        u64 x = 2, y = 2, d = 1;
        auto f = [&](u64 v) { return addmod(mulmod(v, v, n), c, n); };
        while (d == 1) {
            x = f(x);
            y = f(f(y));
            d = gcd64(x > y ? x - y : y - x, n);
        }
        if (d != n) return d;
    }
}

void factor64(u64 n, std::map<u64, std::uint32_t>& out) {
    if (n == 1) return;
    for (u64 p : {2ull, 3ull, 5ull, 7ull, 11ull, 13ull}) while (n % p == 0) { ++out[p]; n /= p; }
    if (n == 1) return;
    if (isPrime64(n)) { ++out[n]; return; }
    const u64 d = rho(n);
    factor64(d, out);
    factor64(n / d, out);
}

struct Aff { u64 x, y; bool inf; };

struct SmallCurve {
    u64 q, a;
    Aff add(const Aff& P, const Aff& Q) const {
        if (P.inf) return Q;
        if (Q.inf) return P;
        u64 l;
        if (P.x == Q.x) {
            if (addmod(P.y, Q.y, q) == 0) return {0, 0, true};
            l = mulmod(addmod(mulmod(3, mulmod(P.x, P.x, q), q), a, q), invmod(mulmod(2, P.y, q), q), q);
        } else {
            l = mulmod(submod(Q.y, P.y, q), invmod(submod(Q.x, P.x, q), q), q);
        }
        const u64 x3 = submod(submod(mulmod(l, l, q), P.x, q), Q.x, q);
        return {x3, submod(mulmod(l, submod(P.x, x3, q), q), P.y, q), false};
    }
    Aff mul(Aff P, u64 k) const {
        Aff r{0, 0, true};
        for (; k; k >>= 1, P = add(P, P))
            if (k & 1) r = add(r, P);
        return r;
    }
};

u64 sqrtmod(u64 n, u64 p) {  // Tonelli-Shanks, n a square mod the odd prime p
    if (n == 0) return 0;
    u64 Q = p - 1, S = 0;
    while ((Q & 1) == 0) { Q >>= 1; ++S; }
    u64 z = 2;
    while (powmod(z, (p - 1) / 2, p) != p - 1) ++z;
    u64 M = S, c = powmod(z, Q, p), t = powmod(n, Q, p), R = powmod(n, (Q + 1) / 2, p);
    while (t != 1) {
        u64 i = 0, tt = t;
        while (tt != 1) { tt = mulmod(tt, tt, p); ++i; }
        u64 b = c;
        for (u64 j = 0; j + 1 < M - i; ++j) b = mulmod(b, b, p);
        M = i; c = mulmod(b, b, p); t = mulmod(t, c, p); R = mulmod(R, b, p);
    }
    return R;
}

bool stopped(const std::atomic<bool>* stop) { return stop && stop->load(std::memory_order_relaxed); }

// The multiples of P's order in [lo, hi] by baby-step giant-step: m with [m]P = O.
std::optional<u64> killer(const SmallCurve& c, const Aff& P, u64 lo, u64 hi, const std::atomic<bool>* stop) {
    const u64 width = hi - lo + 1;
    u64 s = 1;
    while (s * s < width) ++s;
    std::unordered_map<u64, u64> baby;  // x of [j]P -> j, j in [0, s]
    Aff J{0, 0, true};
    baby.reserve(s + 1);
    for (u64 j = 0; j <= s; ++j) {
        if (j % 1024 == 0 && stopped(stop)) return std::nullopt;
        if (J.inf) { if (j > 0) return j; } else baby.emplace(J.x, j);
        J = c.add(J, P);
    }
    const Aff G = c.mul(P, s);
    Aff R = c.mul(P, lo);
    for (u64 i = 0; i * s <= width + s; ++i) {
        if (i % 1024 == 0 && stopped(stop)) return std::nullopt;
        const u64 base = lo + i * s;
        if (R.inf) return base;
        const auto it = baby.find(R.x);
        if (it != baby.end()) {  // [base]P = +-[j]P
            for (u64 m : {base - it->second, base + it->second})
                if (m > 0 && c.mul(P, m).inf) return m;
        }
        R = c.add(R, G);
    }
    return std::nullopt;
}

// The item of curve `index` of the list, if its order comes out (nearly always) and nobody says stop.
std::optional<Item> smallItem(const Seed& curve_seed, const Integer& q, std::uint64_t index, u64 lo, u64 hi,
                              const std::atomic<bool>* stop) {
    const u64 qq = q.get_ui();
    Integer az, bz;
    curveCoefficients(curve_seed, index, q, az, bz);
    const u64 a = az.get_ui(), b = bz.get_ui();
    if (addmod(mulmod(4, mulmod(a, mulmod(a, a, qq), qq), qq), mulmod(27, mulmod(b, b, qq), qq), qq) == 0) return std::nullopt;
    const SmallCurve c{qq, a};
    // points from x = index-derived starts; the first few that pin the order down
    for (u64 x = 1 + index % 97, tries = 0; tries < 64 && !stopped(stop); ++x) {
        const u64 rhs = addmod(addmod(mulmod(x, mulmod(x, x, qq), qq), mulmod(a, x, qq), qq), b, qq);
        if (rhs != 0 && powmod(rhs, (qq - 1) / 2, qq) != 1) continue;
        ++tries;
        const Aff P{x, sqrtmod(rhs, qq), false};
        const auto m = killer(c, P, lo, hi, stop);
        if (!m) continue;
        std::map<u64, std::uint32_t> f;
        factor64(*m, f);
        u64 o = *m;
        for (const auto& [p, e] : f)
            for (std::uint32_t k = 0; k < e && c.mul(P, o / p).inf; ++k) o /= p;
        if (hi / o - (lo - 1) / o != 1) continue;  // the order does not pin N down: another point
        const u64 n = hi / o * o;
        Item it;
        it.index = index;
        const Integer t = q + 1 - Integer(std::to_string(n));
        it.traceNegative = t < 0;
        it.trace = t < 0 ? Integer(-t) : t;
        it.x = Integer(std::to_string(P.x));
        it.y = Integer(std::to_string(P.y));
        std::map<u64, std::uint32_t> fn;
        factor64(n, fn);
        for (const auto& [p, e] : fn) it.factors.push_back({Integer(std::to_string(p)), e});
        return it;
    }
    return std::nullopt;
}

}  // namespace

std::string toHex(const Seed& seed) { return primechain::crypto::toHex(seed); }

bool findItems(const std::function<CurveSolver()>& make_solver, std::uint32_t count, std::vector<Item>& out, std::string& error,
               unsigned threads, const std::atomic<bool>* stop) {
    out.clear();
    std::mutex mutex;  // next, out, traces and failure
    std::uint64_t next = 0;
    std::set<std::pair<bool, Integer>> traces;
    std::string failure;
    std::atomic<bool> done{count == 0};
    auto search = [&] {
        try {
            const CurveSolver solve = make_solver();
            while (!done && !stopped(stop)) {
                std::uint64_t index;
                { const std::lock_guard<std::mutex> lock(mutex); index = next++; }
                auto it = solve(index);
                if (!it) continue;
                const std::lock_guard<std::mutex> lock(mutex);
                if (done) return;
                if (!traces.insert({it->traceNegative && it->trace != 0, it->trace}).second) continue;  // same class: next curve
                out.push_back(std::move(*it));
                if (out.size() == count) done = true;
            }
        } catch (const std::exception& e) {
            const std::lock_guard<std::mutex> lock(mutex);
            if (!done) { failure = e.what(); done = true; }
        }
    };
    std::vector<std::thread> others;
    try {
        for (unsigned k = 1; k < std::min(threads, count); ++k) others.emplace_back(search);
    } catch (const std::system_error&) {}  // no more threads to be had: those there are do it
    search();
    for (auto& t : others) t.join();
    if (!done || !failure.empty()) {
        out.clear();
        error = failure.empty() ? "stopped" : failure;
        return false;
    }
    std::sort(out.begin(), out.end(), [](const Item& a, const Item& b) { return a.index < b.index; });
    return true;
}

bool findItemsSmall(const Seed& curve_seed, const Integer& q, std::uint32_t count, std::vector<Item>& out,
                    std::string& error, unsigned threads, const std::atomic<bool>* stop) {
    out.clear();
    if (q < 5 || mpz_sizeinbase(q.get_mpz_t(), 2) > kSmallFinderBits) {
        error = "the built-in curve finder handles fields of at most " + std::to_string(kSmallFinderBits) +
                " bits; use PARI (docs/curve-work.md)";
        return false;
    }
    Integer wz;
    const Integer fourq = 4 * q;
    mpz_sqrt(wz.get_mpz_t(), fourq.get_mpz_t());
    const u64 qq = q.get_ui(), w = wz.get_ui(), lo = qq + 1 - w, hi = qq + 1 + w;
    return findItems([&]() -> CurveSolver { return [&](std::uint64_t index) { return smallItem(curve_seed, q, index, lo, hi, stop); }; },
                     count, out, error, threads, stop);
}

bool parseFinderOutput(const std::string& text, std::vector<Item>& out, std::string& error) {
    out.clear();
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        std::istringstream in(line);
        std::string word;
        if (!(in >> word) || word != "item") continue;
        Item it;
        std::string kt, kx, ky, kn, t, x, y;
        if (!(in >> it.index >> kt >> t >> kx >> x >> ky >> y >> kn) || kt != "t" || kx != "x" || ky != "y" || kn != "N") {
            error = "malformed finder line: " + line;
            return false;
        }
        try {
            const Integer tv(t);
            it.traceNegative = tv < 0;
            it.trace = tv < 0 ? Integer(-tv) : tv;
            it.x = Integer(x);
            it.y = Integer(y);
            for (std::string pe; in >> pe;) {
                const auto hat = pe.find('^');
                if (hat == std::string::npos) throw std::invalid_argument(pe);
                it.factors.push_back({Integer(pe.substr(0, hat)), static_cast<std::uint32_t>(std::stoul(pe.substr(hat + 1)))});
            }
        } catch (const std::exception&) {
            error = "malformed finder line: " + line;
            return false;
        }
        out.push_back(std::move(it));
    }
    return true;
}

}  // namespace primechain::next::curvework
