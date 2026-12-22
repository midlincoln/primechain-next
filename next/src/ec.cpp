#include "primechain_next/ec.hpp"
#include "primechain_next/pratt.hpp"

namespace primechain::next::ec {
namespace {

Integer mod(const Integer& v, const Integer& p) {
    Integer r = v % p;
    if (r < 0) r += p;
    return r;
}

Integer inverse(const Integer& v, const Integer& p) {  // p prime, v != 0 mod p
    Integer r;
    const Integer m = mod(v, p);
    mpz_invert(r.get_mpz_t(), m.get_mpz_t(), p.get_mpz_t());
    return r;
}

}  // namespace

bool onCurve(const Curve& c, const Point& P) {
    if (P.infinity) return true;
    if (P.x < 0 || P.x >= c.p || P.y < 0 || P.y >= c.p) return false;
    return mod(P.y * P.y - (P.x * P.x * P.x + c.a * P.x + c.b), c.p) == 0;
}

Point add(const Curve& c, const Point& P, const Point& Q) {
    if (P.infinity) return Q;
    if (Q.infinity) return P;
    Integer s;
    if (P.x == Q.x) {
        if (mod(P.y + Q.y, c.p) == 0) return Point{};  // P + (-P) = O, also doubling a point with y = 0
        s = mod((3 * P.x * P.x + c.a) * inverse(2 * P.y, c.p), c.p);
    } else {
        s = mod((Q.y - P.y) * inverse(Q.x - P.x, c.p), c.p);
    }
    const Integer x = mod(s * s - P.x - Q.x, c.p);
    return affine(x, mod(s * (P.x - x) - P.y, c.p));
}

Point mul(const Curve& c, Integer k, Point P) {
    Point r;
    while (k > 0) {
        if (mpz_odd_p(k.get_mpz_t())) r = add(c, r, P);
        P = add(c, P, P);
        k >>= 1;
    }
    return r;
}

}  // namespace primechain::next::ec

namespace primechain::next {
using namespace ec;

// Kind 2 (docs/puzzles-ec-check.md): p = 3 mod 4 (proved prime above), a nonsingular curve, G on it of prime
// order n (its own certificate), and n > 4 sqrt(p) + 1, so by Hasse's bound the curve has exactly n points.
bool checkEcPuzzleSpec(const PuzzleSpec& z, std::string& error) {
    if (z.p % 4 != 3) { error = "governance: a curve puzzle needs p = 3 mod 4"; return false; }
    for (const Integer* v : {&z.a, &z.b, &z.gx, &z.gy})
        if (*v < 0 || *v >= z.p) { error = "governance: curve values must be in [0, p)"; return false; }
    Integer disc = (4 * z.a * z.a % z.p * z.a + 27 * z.b * z.b) % z.p;
    if (disc == 0) { error = "governance: the curve is singular"; return false; }
    const Curve c{z.p, z.a, z.b};
    const Point G = affine(z.gx, z.gy);
    if (!onCurve(c, G)) { error = "governance: G is not on the curve"; return false; }
    std::string why;
    if (!checkPratt(z.n, z.n_witness, z.n_factors, z.n_steps, why)) { error = "governance: the order's certificate fails: " + why; return false; }
    if ((z.n - 1) * (z.n - 1) <= 16 * z.p) { error = "governance: the order n must exceed 4 sqrt(p) + 1"; return false; }
    if (!mul(c, z.n, G).infinity) { error = "governance: n G is not the point at infinity"; return false; }
    return true;
}

bool puzzleAnswerValid(const Puzzle& z, const Integer& answer, std::string& error) {
    if (answer < 0) { error = "a negative answer"; return false; }
    if (z.spec.check == kPuzzleEcLog) {
        if (answer >= z.spec.n) { error = "the answer must be below n, the order of G"; return false; }
        const Point P = mul(Curve{z.spec.p, z.spec.a, z.spec.b}, answer, affine(z.spec.gx, z.spec.gy));
        if (P != affine(z.target, z.target_y)) { error = "wrong answer: k G is not P"; return false; }
        return true;
    }
    const Integer& p = z.spec.p;
    if (answer >= p - 1) { error = "the answer is at most p - 2"; return false; }
    Integer y;
    mpz_powm(y.get_mpz_t(), z.spec.witness.get_mpz_t(), answer.get_mpz_t(), p.get_mpz_t());
    if (y != z.target) { error = "wrong answer: g^x is not h"; return false; }
    return true;
}

}  // namespace primechain::next
