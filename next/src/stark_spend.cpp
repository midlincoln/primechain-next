// The spend proof verifier. Each section follows one part of docs/stark-verifier-spec.md, and
// the code follows experiments/stark_cash/ref_verify.py, the Python reference verifier.
#include "primechain_next/stark_spend.hpp"

#include <algorithm>
#include <map>
#include <stdexcept>
#include <utility>

namespace primechain_next::stark {
namespace {

using detail::kP;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
__extension__ typedef unsigned __int128 u128;

struct Refused : std::runtime_error {
    using std::runtime_error::runtime_error;
};
[[noreturn]] void refuse(const std::string& why) { throw Refused(why); }

// ---------------------------------------------------------------- part 5: BabyBear
u32 add(u32 a, u32 b) { u32 r = a + b; return r >= kP ? r - kP : r; }
u32 sub(u32 a, u32 b) { return a >= b ? a - b : a + kP - b; }
u32 mul(u32 a, u32 b) { return static_cast<u32>(static_cast<u64>(a) * b % kP); }
u32 inv(u32 a) {
    if (a == 0) refuse("division by zero");
    return detail::pow(a, kP - 2);
}
constexpr u32 kR = static_cast<u32>((u64{1} << 32) % kP);  // Montgomery: x is stored as x * 2^32 mod p
u32 toMonty(u32 x) { return mul(x, kR); }
u32 kRInv() { static const u32 v = inv(kR); return v; }
u32 fromMonty(u32 m) { return mul(m, kRInv()); }
constexpr u32 kGenerator = 31;
constexpr u32 kTwoAdic[28] = {
    0x1, 0x78000000, 0x67055c21, 0x5ee99486, 0xbb4c4e4, 0x2d4cc4da, 0x669d6090, 0x17b56c64,
    0x67456167, 0x688442f9, 0x145e952d, 0x4fe61226, 0x4c734715, 0x11c33e2a, 0x62c3d2b1,
    0x77cad399, 0x54c131f4, 0x4cabd6a6, 0x5cf5713f, 0x3e9430e8, 0xba067a3, 0x18adc27d,
    0x21fd55bc, 0x4b859b3d, 0x3bd57996, 0x4483d85a, 0x3a26eef8, 0x1a427a41};

// ---------------------------------------------------------------- part 5: EF = F[X]/(X^4 - 11)
struct E {
    std::array<u32, 4> c{};
    bool operator==(const E& o) const { return c == o.c; }
    bool operator!=(const E& o) const { return c != o.c; }
    bool zero() const { return c == std::array<u32, 4>{}; }
};
E base(u32 a) { return E{{a % kP, 0, 0, 0}}; }
const E kOne = base(1);
const E kZero{};
E operator+(const E& a, const E& b) { E r; for (int i = 0; i < 4; ++i) r.c[i] = add(a.c[i], b.c[i]); return r; }
E operator-(const E& a, const E& b) { E r; for (int i = 0; i < 4; ++i) r.c[i] = sub(a.c[i], b.c[i]); return r; }
E operator*(const E& a, u32 s) { E r; for (int i = 0; i < 4; ++i) r.c[i] = mul(a.c[i], s); return r; }
E operator*(const E& a, const E& b) {
    u64 t[7] = {};
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j) t[i + j] = (t[i + j] + static_cast<u64>(a.c[i]) * b.c[j]) % kP;
    E r;
    for (int k = 0; k < 4; ++k) r.c[k] = static_cast<u32>((t[k] + (k + 4 < 7 ? 11 * t[k + 4] : 0)) % kP);
    return r;
}
E& operator+=(E& a, const E& b) { return a = a + b; }
E epow(E a, u128 e) {
    E r = kOne;
    while (e) { if (e & 1) r = r * a; a = a * a; e >>= 1; }
    return r;
}
E einv(const E& a) {
    if (a.zero()) refuse("division by zero in the extension");
    const u128 p = kP;
    return epow(a, p * p * p * p - 2);
}
E fromMontyE(const E& m) { E r; for (int i = 0; i < 4; ++i) r.c[i] = fromMonty(m.c[i]); return r; }

unsigned reverseBits(unsigned i, unsigned bits) {
    unsigned r = 0;
    for (unsigned b = 0; b < bits; ++b) r |= ((i >> b) & 1u) << (bits - 1 - b);
    return r;
}

// ---------------------------------------------------------------- part 5: Keccak
std::array<u64, 4> spongeU64(const std::vector<u64>& words) {  // padding-free, overwrite mode
    std::array<u64, 25> st{};
    std::size_t i = 0;
    for (u64 w : words) {
        st[i++] = w;
        if (i == 17) { detail::keccakF(st); i = 0; }
    }
    if (i) detail::keccakF(st);
    return {st[0], st[1], st[2], st[3]};
}
using Digest = std::array<u64, 4>;
Digest leafHash(const std::vector<u32>& monty) {
    std::vector<u64> words;
    for (std::size_t k = 0; k < monty.size(); k += 2)
        words.push_back(k + 1 < monty.size() ? (monty[k] | (static_cast<u64>(monty[k + 1]) << 32)) : monty[k]);
    return spongeU64(words);
}
Digest compress(const Digest& a, const Digest& b) {
    return spongeU64({a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]});
}

// ---------------------------------------------------------------- the circuit and its configuration
constexpr unsigned kTraceWidth = 299, kPreWidth = 8, kChunks = 8, kQueries = 50, kRounds = 8;
constexpr unsigned kLogHeight = 10, kQueryPowBits = 16, kNumConstraintsExpected = 388;
const std::vector<std::uint8_t> kLabel = [] {
    const std::string s = "primechain-next/cash-spend/v1";
    return std::vector<std::uint8_t>(s.begin(), s.end());
}();
// Pattern hashes of the three transcript seeds: constants of this circuit's shape (spec part 2).
constexpr std::uint8_t kPatternStark[32] = {0xa6, 0x4d, 0xe0, 0xbb, 0x94, 0x3f, 0xc9, 0x6b, 0xf9, 0x26, 0x39,
    0x37, 0xaf, 0x55, 0x05, 0xea, 0xce, 0x75, 0xb4, 0x2d, 0xc6, 0xa1, 0x64, 0x1f, 0xf9, 0x1b, 0xd0, 0xab, 0x89,
    0x9f, 0xfb, 0x1e};
constexpr std::uint8_t kPatternPcs[32] = {0x66, 0x5e, 0xdf, 0x46, 0x6f, 0x49, 0xc7, 0xb0, 0x44, 0x61, 0x2a,
    0x11, 0xf3, 0x5e, 0x6c, 0x78, 0xb1, 0x12, 0x1f, 0x2b, 0x63, 0x8e, 0x8e, 0xc6, 0x08, 0x99, 0xf9, 0x23, 0xe7,
    0x3c, 0xc8, 0xc9};
constexpr std::uint8_t kPatternFri[32] = {0xd1, 0x02, 0xa2, 0x85, 0xeb, 0xcb, 0x68, 0x15, 0x4d, 0x14, 0x96,
    0x63, 0xed, 0xb5, 0x0d, 0x96, 0x74, 0x89, 0x18, 0xbc, 0x65, 0x59, 0x96, 0xe2, 0xe8, 0xf1, 0x50, 0xc1, 0x85,
    0xe4, 0x47, 0xfe};
// The verifier key: the selector commitment, made from the published setup seed.
constexpr Digest kPreprocessedCommitment = {
    0xe70309f6b0957021ULL, 0x8e7121bed39d9e3bULL, 0x03289cc91e7d89f2ULL, 0xdb0a4eec8185138fULL};

// ---------------------------------------------------------------- reading the proof file
// Postcard: integers as varints, vectors with a varint length, options as a 0/1 byte, field
// elements as 4 bytes (Montgomery form), EF as 4 of them. Every length is checked against the
// circuit's constant before anything is allocated.
class Reader {
public:
    explicit Reader(const std::vector<std::uint8_t>& b) : b_(b) {}
    std::uint8_t byte() { if (p_ >= b_.size()) refuse("proof ends early"); return b_[p_++]; }
    u64 varint() {
        u64 v = 0;
        for (unsigned shift = 0;; shift += 7) {
            if (shift > 63) refuse("varint too long");
            const std::uint8_t x = byte();
            if (shift == 63 && (x & 0x7e)) refuse("varint overflows 64 bits");
            v |= static_cast<u64>(x & 0x7f) << shift;
            if (!(x & 0x80)) {
                if (x == 0 && shift) refuse("varint not minimal");
                return v;
            }
        }
    }
    void length(u64 expected, const char* what) {
        if (varint() != expected) refuse(std::string("wrong count: ") + what);
    }
    u64 lengthAtMost(u64 max, const char* what) {
        const u64 n = varint();
        if (n > max) refuse(std::string("count too large: ") + what);
        return n;
    }
    void some(bool expected, const char* what) {
        const std::uint8_t t = byte();
        if (t > 1 || (t == 1) != expected) refuse(std::string("wrong option: ") + what);
    }
    u32 felt() {  // Montgomery form, as stored
        if (b_.size() - p_ < 4 || p_ > b_.size()) refuse("proof ends early");
        u32 v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<u32>(b_[p_ + i]) << (8 * i);
        p_ += 4;
        if (v >= kP) refuse("field value out of range");
        return v;
    }
    E efm() { E r; for (int i = 0; i < 4; ++i) r.c[i] = felt(); return r; }
    Digest digest() { Digest d; for (auto& w : d) w = varint(); return d; }
    Digest cap() { length(1, "cap"); return digest(); }
    std::vector<E> efs(u64 n, const char* what) {
        length(n, what);
        std::vector<E> v(n);
        for (auto& x : v) x = efm();
        return v;
    }
    std::vector<u32> felts(u64 n, const char* what) {
        length(n, what);
        std::vector<u32> v(n);
        for (auto& x : v) x = felt();
        return v;
    }
    bool done() const { return p_ == b_.size(); }
private:
    const std::vector<std::uint8_t>& b_;
    std::size_t p_ = 0;
};

struct MultiProof {
    std::vector<std::vector<std::vector<u32>>> salts;  // [query][matrix] -> 4
    std::vector<Digest> siblings;
};
MultiProof readMultiProof(Reader& r, unsigned matrices, unsigned height_log) {
    MultiProof m;
    r.length(kQueries, "salt queries");
    m.salts.resize(kQueries);
    for (auto& q : m.salts) {
        r.length(matrices, "salt matrices");
        q.resize(matrices);
        for (auto& s : q) s = r.felts(4, "salt");
    }
    const u64 n = r.lengthAtMost(static_cast<u64>(kQueries) * height_log, "Merkle siblings");
    m.siblings.resize(n);
    for (auto& d : m.siblings) d = r.digest();
    return m;
}

struct Proof {
    Digest trace_c, quot_c, rand_c;
    std::vector<E> trace_local, trace_next, pre_local, random;
    std::vector<std::vector<E>> quot;
    std::vector<std::vector<std::vector<std::vector<E>>>> rand_open;  // [round][matrix][point] -> values
    std::vector<Digest> commits;
    // input openings: per round, [query][matrix] -> row (Montgomery form), and its multiproof
    std::vector<std::vector<std::vector<std::vector<u32>>>> input_rows;
    std::vector<MultiProof> input_proofs;
    std::vector<std::vector<E>> step_siblings;  // [round][query]
    std::vector<MultiProof> step_proofs;
    E final_value;
    u32 query_pow = 0;
};

// Per round of the opening: matrices, points per matrix, row width per matrix (spec part 3).
struct RoundShape { unsigned matrices, points, width, hidden; };
constexpr RoundShape kInputRounds[4] = {
    {1, 1, 8, 4},                 // randomization: 4 + 4 random columns
    {1, 2, kTraceWidth + 4, 4},   // trace, at zeta and g zeta
    {kChunks, 1, 8, 4},           // quotient chunks
    {1, 1, kPreWidth, 0},         // preprocessed: no hiding columns
};

Proof readProof(const std::vector<std::uint8_t>& bytes) {
    Reader r(bytes);
    Proof pr;
    pr.trace_c = r.cap();
    pr.quot_c = r.cap();
    r.some(true, "randomization commitment");
    pr.rand_c = r.cap();
    pr.trace_local = r.efs(kTraceWidth, "trace at zeta");
    r.some(true, "trace at g zeta");
    pr.trace_next = r.efs(kTraceWidth, "trace at g zeta");
    r.some(true, "preprocessed at zeta");
    pr.pre_local = r.efs(kPreWidth, "preprocessed at zeta");
    r.some(false, "preprocessed at g zeta");
    r.length(kChunks, "quotient chunks");
    pr.quot.resize(kChunks);
    for (auto& q : pr.quot) q = r.efs(4, "quotient chunk");
    r.some(true, "randomization at zeta");
    pr.random = r.efs(4, "randomization at zeta");
    r.length(4, "hiding rounds");
    pr.rand_open.resize(4);
    for (unsigned k = 0; k < 4; ++k) {
        const RoundShape& s = kInputRounds[k];
        r.length(s.matrices, "hiding matrices");
        pr.rand_open[k].resize(s.matrices);
        for (auto& m : pr.rand_open[k]) {
            r.length(s.points, "hiding points");
            m.resize(s.points);
            for (auto& pt : m) pt = r.efs(s.hidden, "hiding values");
        }
    }
    if (r.felt() != 0) refuse("batch proof of work witness must be zero");
    r.length(kRounds, "folding commitments");
    pr.commits.resize(kRounds);
    for (auto& c : pr.commits) c = r.cap();
    r.length(kRounds, "folding proof of work witnesses");
    for (unsigned k = 0; k < kRounds; ++k)
        if (r.felt() != 0) refuse("folding proof of work witness must be zero");
    r.length(4, "input batches");
    pr.input_rows.resize(4);
    for (unsigned k = 0; k < 4; ++k) {
        const RoundShape& s = kInputRounds[k];
        r.length(kQueries, "input queries");
        pr.input_rows[k].resize(kQueries);
        for (auto& q : pr.input_rows[k]) {
            r.length(s.matrices, "input matrices");
            q.resize(s.matrices);
            for (auto& row : q) row = r.felts(s.width, "input row");
        }
        pr.input_proofs.push_back(readMultiProof(r, s.matrices, kLogHeight));
    }
    r.length(kRounds, "folding steps");
    pr.step_siblings.resize(kRounds);
    for (unsigned k = 0; k < kRounds; ++k) {
        r.length(kQueries, "folding queries");
        pr.step_siblings[k].resize(kQueries);
        for (auto& v : pr.step_siblings[k]) v = r.efs(1, "folding sibling")[0];
        pr.step_proofs.push_back(readMultiProof(r, 1, kLogHeight - 1 - k));
    }
    pr.final_value = r.efs(1, "final polynomial")[0];
    pr.query_pow = r.felt();
    if (r.varint() != kLogHeight - 2) refuse("wrong degree bits");
    if (r.felt() != 0) refuse("out-of-domain proof of work witness must be zero");
    if (!r.done()) refuse("trailing bytes after the proof");
    return pr;
}

// ---------------------------------------------------------------- part 2: the transcript
class Transcript {
public:
    Transcript() : in_(kLabel) {}
    void absorb(const std::uint8_t* p, std::size_t n) { out_.clear(); in_.insert(in_.end(), p, p + n); }
    void montys(const std::vector<u32>& m) {
        for (u32 v : m) { std::uint8_t b[4] = {std::uint8_t(v), std::uint8_t(v >> 8), std::uint8_t(v >> 16), std::uint8_t(v >> 24)}; absorb(b, 4); }
    }
    void values(const std::vector<u32>& canonical) {
        std::vector<u32> m;
        for (u32 v : canonical) m.push_back(toMonty(v));
        montys(m);
    }
    void ext(const E& e) { values({e.c[0], e.c[1], e.c[2], e.c[3]}); }
    void digest(const Digest& d) {
        for (u64 w : d) { std::uint8_t b[8]; for (int i = 0; i < 8; ++i) b[i] = std::uint8_t(w >> (8 * i)); absorb(b, 8); }
    }
    std::uint8_t squeeze() {
        if (out_.empty()) {
            const auto h = detail::keccak256(in_);
            in_.assign(h.begin(), h.end());
            out_.assign(h.begin(), h.end());
        }
        const std::uint8_t v = out_.back();
        out_.pop_back();
        return v;
    }
    u32 word() { u32 v = 0; for (int i = 0; i < 4; ++i) v |= static_cast<u32>(squeeze()) << (8 * i); return v; }
    u32 drawBase() { for (;;) { const u32 v = word() & 0x7fffffffu; if (v < kP) return v; } }
    E drawExt() { E e; for (auto& c : e.c) c = drawBase(); return e; }
    unsigned drawBits(unsigned k) { return word() & ((1u << k) - 1); }
    bool powOk(unsigned k, u32 witness_monty) {
        squeeze();
        montys({witness_monty});
        return drawBits(k) == 0;
    }
    void seed(const char* name, const std::uint8_t* pattern, const std::vector<u64>& instance) {
        std::vector<std::uint8_t> s(64, 0);
        const std::string n(name);
        s[0] = 1;
        std::copy(n.begin(), n.end(), s.begin() + 1);
        s[63] = static_cast<std::uint8_t>(n.size());
        s.insert(s.end(), pattern, pattern + 32);
        const u32 inst_len = static_cast<u32>(12 * instance.size());
        for (int i = 3; i >= 0; --i) s.push_back(std::uint8_t(inst_len >> (8 * i)));
        for (u64 v : instance) {
            for (int i = 3; i >= 0; --i) s.push_back(std::uint8_t(8u >> (8 * i)));
            for (int i = 7; i >= 0; --i) s.push_back(std::uint8_t(v >> (8 * i)));
        }
        s.push_back(0x80);
        std::vector<u32> elems{static_cast<u32>(s.size())};
        for (std::size_t i = 0; i < s.size(); i += 3) {
            u32 acc = 0;
            for (std::size_t j = 0; j < 3 && i + j < s.size(); ++j) acc |= static_cast<u32>(s[i + j]) << (8 * j);
            elems.push_back(acc);
        }
        values(elems);
    }
private:
    std::vector<std::uint8_t> in_, out_;
};

// ---------------------------------------------------------------- part 4: pruned Merkle openings, arity 2
bool merkleVerify(const Digest& root, unsigned height_log, const std::vector<unsigned>& indices,
                  const std::vector<std::vector<u32>>& leaves, const std::vector<Digest>& siblings) {
    std::map<unsigned, const std::vector<u32>*> rows;
    for (std::size_t q = 0; q < indices.size(); ++q) {
        if (indices[q] >= (1u << height_log)) return false;
        auto [it, fresh] = rows.emplace(indices[q], &leaves[q]);
        if (!fresh && *it->second != leaves[q]) return false;  // duplicate queries must agree
    }
    std::vector<std::pair<unsigned, Digest>> cur;
    for (const auto& [i, row] : rows) cur.emplace_back(i, leafHash(*row));
    std::size_t cursor = 0;
    for (unsigned level = 0; level < height_log; ++level) {
        std::vector<std::pair<unsigned, Digest>> next;
        for (std::size_t k = 0; k < cur.size();) {
            const unsigned parent = cur[k].first / 2;
            Digest kids[2];
            for (unsigned pos = 0; pos < 2; ++pos) {
                if (k < cur.size() && cur[k].first == 2 * parent + pos) kids[pos] = cur[k++].second;
                else if (cursor < siblings.size()) kids[pos] = siblings[cursor++];
                else return false;
            }
            next.emplace_back(parent, compress(kids[0], kids[1]));
        }
        cur.swap(next);
    }
    return cursor == siblings.size() && cur.size() == 1 && cur[0].first == 0 && cur[0].second == root;
}

// ---------------------------------------------------------------- part 1: the spend constraints
constexpr u32 kRcInitial[64] = {
    0x69cbb6af, 0x46ad93f9, 0x60a00f4e, 0x6b1297cd, 0x23189afe, 0x732e7bef, 0x72c246de, 0x2c941900,
    0x0557eede, 0x1580496f, 0x3a3ea77b, 0x54f3f271, 0x0f49b029, 0x47872fe1, 0x221e2e36, 0x1ab7202e,
    0x487779a6, 0x3851c9d8, 0x38dc17c0, 0x209f8849, 0x268dcee8, 0x350c48da, 0x5b9ad32e, 0x0523272b,
    0x3f89055b, 0x01e894b2, 0x13ddedde, 0x1b2ef334, 0x7507d8b4, 0x6ceeb94e, 0x52eb6ba2, 0x50642905,
    0x05453f3f, 0x06349efc, 0x6922787c, 0x04bfff9c, 0x768c714a, 0x3e9ff21a, 0x15737c9c, 0x2229c807,
    0x0d47f88c, 0x097e0ecc, 0x27eadba0, 0x2d7d29e4, 0x3502aaa0, 0x0f475fd7, 0x29fbda49, 0x018afffd,
    0x0315b618, 0x6d4497d1, 0x1b171d9e, 0x52861abd, 0x2e5d0501, 0x3ec8646c, 0x6e5f250a, 0x148ae8e6,
    0x17f5fa4a, 0x3e66d284, 0x0051aa3b, 0x483f7913, 0x2cfe5f15, 0x023427ca, 0x2cc78315, 0x1e36ea47};
constexpr u32 kRcFinal[64] = {
    0x7290a80d, 0x6f7e5329, 0x598ec8a8, 0x76a859a0, 0x6559e868, 0x657b83af, 0x13271d3f, 0x1f876063,
    0x0aeeae37, 0x706e9ca6, 0x46400cee, 0x72a05c26, 0x2c589c9e, 0x20bd37a7, 0x6a2d3d10, 0x20523767,
    0x5b8fe9c4, 0x2aa501d6, 0x1e01ac3e, 0x1448bc54, 0x5ce5ad1c, 0x4918a14d, 0x2c46a83f, 0x4fcf6876,
    0x61d8d5c8, 0x6ddf4ff9, 0x11fda4d3, 0x02933a8f, 0x170eaf81, 0x5a9c314f, 0x49a12590, 0x35ec52a1,
    0x58eb1611, 0x5e481e65, 0x367125c9, 0x0eba33ba, 0x1fc28ded, 0x066399ad, 0x0cbec0ea, 0x75fd1af0,
    0x50f5bf4e, 0x643d5f41, 0x6f4fe718, 0x5b3cbbde, 0x1e3afb3e, 0x296fb027, 0x45e1547b, 0x4a8db2ab,
    0x59986d19, 0x30bcdfa3, 0x1db63932, 0x1d7c2824, 0x53b33681, 0x0673b747, 0x038a98a3, 0x2c5bce60,
    0x351979cd, 0x5008fb73, 0x547bca78, 0x711af481, 0x3f93bf64, 0x644d987b, 0x3c8bcd87, 0x608758b8};
constexpr u32 kRcPartial[13] = {0x5a8053c0, 0x693be639, 0x3858867d, 0x19334f6b, 0x128f0fd8, 0x4e2b1ccb,
    0x61210ce0, 0x3c318939, 0x0b5b2f22, 0x2edb11d5, 0x213effdf, 0x0cac4606, 0x241af16d};

u32 frac(int sign, unsigned k) {  // sign / 2^k
    const u32 v = inv(detail::pow(2, k));
    return sign > 0 ? v : sub(0, v);
}
const std::array<u32, 16>& diag() {
    static const std::array<u32, 16> d = {kP - 2, 1, 2, frac(1, 1), 3, 4, frac(-1, 1), kP - 3, kP - 4,
        frac(1, 8), frac(1, 2), frac(1, 3), frac(1, 27), frac(-1, 8), frac(-1, 4), frac(-1, 27)};
    return d;
}
void externalLayer(std::array<E, 16>& s) {
    static const u32 M[4][4] = {{2, 3, 1, 1}, {1, 2, 3, 1}, {1, 1, 2, 3}, {3, 1, 1, 2}};
    std::array<E, 16> t;
    for (int b = 0; b < 4; ++b)
        for (int i = 0; i < 4; ++i) {
            E acc;
            for (int j = 0; j < 4; ++j) acc += s[4 * b + j] * M[i][j];
            t[4 * b + i] = acc;
        }
    for (int i = 0; i < 16; ++i) {
        E sum;
        for (int b = 0; b < 4; ++b) sum += t[4 * b + i % 4];
        s[i] = t[i] + sum;
    }
}
void internalLayer(std::array<E, 16>& s) {
    E total;
    for (const E& x : s) total += x;
    for (int i = 0; i < 16; ++i) s[i] = total + s[i] * diag()[i];
}

void externalLayerPlain(std::array<u32, 16>& s) {
    static const u32 M[4][4] = {{2, 3, 1, 1}, {1, 2, 3, 1}, {1, 1, 2, 3}, {3, 1, 1, 2}};
    std::array<u32, 16> t{};
    for (int b = 0; b < 4; ++b)
        for (int i = 0; i < 4; ++i) {
            u32 acc = 0;
            for (int j = 0; j < 4; ++j) acc = add(acc, mul(s[4 * b + j], M[i][j]));
            t[4 * b + i] = acc;
        }
    for (int i = 0; i < 16; ++i) {
        u32 sum = 0;
        for (int b = 0; b < 4; ++b) sum = add(sum, t[4 * b + i % 4]);
        s[i] = add(t[i], sum);
    }
}
u32 pow7(u32 x) {
    const u32 x3 = mul(mul(x, x), x);
    return mul(mul(x3, x3), x);
}

// Folds every constraint into acc = acc * alpha + c, in the circuit's order.
struct Folder {
    E alpha, acc;
    unsigned count = 0;
    void add(const E& c) { acc = acc * alpha + c; ++count; }
};

void spendConstraints(Folder& f, const std::vector<E>& loc, const std::vector<E>& nxt, const std::vector<E>& sel,
                      const std::array<u32, kSpendPublicValues>& pv) {
    unsigned pos = 16;
    auto sbox = [&](const E& x, const E& reg) {  // x^7 through a helper column holding x^3
        f.add(reg - x * x * x);
        return reg * reg * x;
    };
    std::array<E, 16> st;
    std::copy(loc.begin(), loc.begin() + 16, st.begin());
    externalLayer(st);
    auto full = [&](const u32* rc) {
        for (int i = 0; i < 16; ++i) st[i] = sbox(st[i] + base(rc[i]), loc[pos + i]);
        externalLayer(st);
        for (int i = 0; i < 16; ++i) { f.add(st[i] - loc[pos + 16 + i]); st[i] = loc[pos + 16 + i]; }
        pos += 32;
    };
    for (int r = 0; r < 4; ++r) full(kRcInitial + 16 * r);
    for (int r = 0; r < 13; ++r) {
        const E x = sbox(st[0] + base(kRcPartial[r]), loc[pos]);
        f.add(x - loc[pos + 1]);
        st[0] = loc[pos + 1];
        pos += 2;
        internalLayer(st);
    }
    for (int r = 0; r < 4; ++r) full(kRcFinal + 16 * r);
    const std::array<E, 16>& out = st;
    const E bit = loc[298], nbit = nxt[298];
    enum { NFV, CMV, LINK, ROOTV, NFS, CMS, ROOTS, OUT };
    auto pub = [&](unsigned k) { return base(pv[k]); };
    auto when = [&](const E& c, const E& x) { f.add(c * x); };
    f.add(bit * (kOne - bit));
    const E mode = pub(kPubMode), refresh = kOne - mode;  // 0 refresh, 1 redeem
    f.add(mode * refresh);
    struct NoteRows { int nf, cm; unsigned nf_pub, den, ser; };
    for (const NoteRows& n : {NoteRows{NFV, CMV, 16, kPubValueDenom, kPubValueSeries},
                              NoteRows{NFS, CMS, 24, kPubStampDenom, kPubStampSeries}}) {
        const E& c = sel[n.nf];  // nullifier = hash(key, tag 1, denomination, series, network)
        for (unsigned k = 0; k < 8; ++k) when(c, out[k] - pub(n.nf_pub + k));
        when(c, loc[4] - base(1));
        when(c, loc[5] - pub(n.den));
        when(c, loc[6] - pub(n.ser));
        when(c, loc[7] - pub(kPubNetwork));
        for (unsigned k = 8; k < 16; ++k) when(c, loc[k]);
        for (unsigned k = 0; k < 4; ++k) when(c, nxt[k] - loc[k]);  // same key as the note in the next row
    }
    struct CmRow { int s; unsigned den, ser; bool gated; };
    for (const CmRow& r : {CmRow{CMV, kPubValueDenom, kPubValueSeries, false}, CmRow{CMS, kPubStampDenom, kPubStampSeries, false},
                           CmRow{OUT, kPubValueDenom, kPubValueSeries, true}}) {
        const E c = r.gated ? sel[r.s] * refresh : sel[r.s];  // commitment = hash(key, randomness, kind, network, tag 2)
        when(c, loc[8] - pub(r.den));
        when(c, loc[9] - pub(r.ser));
        when(c, loc[10] - pub(kPubNetwork));
        when(c, loc[11] - base(2));
        for (unsigned k = 12; k < 16; ++k) when(c, loc[k]);
    }
    for (unsigned k = 0; k < 8; ++k) when(sel[OUT] * refresh, out[k] - pub(32 + k));  // the new note, when refreshing
    for (unsigned k = 0; k < 8; ++k)  // the path: this hash is the next row's left or right input
        when(sel[LINK], (kOne - nbit) * (nxt[k] - out[k]) + nbit * (nxt[8 + k] - out[k]));
    for (unsigned k = 0; k < 8; ++k) when(sel[ROOTV], out[k] - pub(k));
    for (unsigned k = 0; k < 8; ++k) when(sel[ROOTS], out[k] - pub(8 + k));
}

E vanishing(const E& x, u32 shift) { return epow(x * inv(shift), 128) - kOne; }  // of shift * <w_7>

bool constraintCheck(const Proof& pr, const std::array<u32, kSpendPublicValues>& pv, const E& alpha, const E& zeta) {
    const E z = vanishing(zeta, 1);
    if (z.zero()) refuse("zeta lies in the trace domain");
    auto canon = [](const std::vector<E>& v) { std::vector<E> r; for (const E& x : v) r.push_back(fromMontyE(x)); return r; };
    Folder f{alpha, kZero};
    spendConstraints(f, canon(pr.trace_local), canon(pr.trace_next), canon(pr.pre_local), pv);
    if (f.count != kNumConstraintsExpected) refuse("constraint count differs from the circuit");
    u32 shifts[kChunks];
    for (unsigned i = 0; i < kChunks; ++i) shifts[i] = mul(kGenerator, detail::pow(kTwoAdic[kLogHeight], i));
    E q;
    for (unsigned i = 0; i < kChunks; ++i) {
        E w = kOne;
        for (unsigned j = 0; j < kChunks; ++j)
            if (j != i) w = w * vanishing(zeta, shifts[j]) * einv(vanishing(base(shifts[i]), shifts[j]));
        E chunk;  // 4 base columns, each opened in EF, recombined with 1, X, X^2, X^3
        for (unsigned k = 0; k < 4; ++k) {
            E basis; basis.c[k] = 1;
            chunk += fromMontyE(pr.quot[i][k]) * basis;
        }
        q += w * chunk;
    }
    return q * z == f.acc;
}

// ---------------------------------------------------------------- the whole check
VerifyResult verifyOrThrow(const std::vector<std::uint8_t>& bytes, const std::array<u32, kSpendPublicValues>& pv) {
    for (u32 v : pv)
        if (v >= kP) refuse("public value out of range");
    if (pv[kPubMode] > 1) refuse("mode must be 0 (refresh) or 1 (redeem)");
    const Proof pr = readProof(bytes);
    Transcript t;
    t.seed("p3-uni-stark", kPatternStark, {8, 7, kTraceWidth, kPreWidth, 0, kChunks, 1, 0});
    t.digest(pr.trace_c);
    t.digest(kPreprocessedCommitment);
    t.values(std::vector<u32>(pv.begin(), pv.end()));
    const E alpha = t.drawExt();
    t.digest(pr.quot_c);
    t.digest(pr.rand_c);
    const E zeta = t.drawExt();
    if (!constraintCheck(pr, pv, alpha, zeta)) refuse("the spend rules do not hold at zeta");

    // Opening claims (part 3): [round][matrix][point] -> (point, values in EF, ordinary form).
    struct Point { E z; std::vector<E> values; };
    const E zeta_next = zeta * kTwoAdic[7];
    auto cat = [](const std::vector<E>& a, const std::vector<E>& b) {
        std::vector<E> r;
        for (const E& x : a) r.push_back(fromMontyE(x));
        for (const E& x : b) r.push_back(fromMontyE(x));
        return r;
    };
    std::vector<std::vector<std::vector<Point>>> claims(4);
    claims[0] = {{Point{zeta, cat(pr.random, pr.rand_open[0][0][0])}}};
    claims[1] = {{Point{zeta, cat(pr.trace_local, pr.rand_open[1][0][0])}, Point{zeta_next, cat(pr.trace_next, pr.rand_open[1][0][1])}}};
    for (unsigned k = 0; k < kChunks; ++k) claims[2].push_back({Point{zeta, cat(pr.quot[k], pr.rand_open[2][k][0])}});
    claims[3] = {{Point{zeta, cat(pr.pre_local, pr.rand_open[3][0][0])}}};
    const Digest commitments[4] = {pr.rand_c, pr.trace_c, pr.quot_c, kPreprocessedCommitment};

    std::vector<u64> shape{4};
    for (const auto& round : claims) {
        shape.push_back(round.size());
        for (const auto& m : round) shape.push_back(m.size());
    }
    t.seed("p3-fri-pcs", kPatternPcs, shape);
    for (const auto& round : claims)
        for (const auto& m : round)
            for (const auto& pt : m)
                for (const E& v : pt.values) t.ext(v);
    const E alpha2 = t.drawExt();  // batch proof of work is off; its witness was checked to be zero
    std::vector<u64> fri_shape{2, 1};
    for (unsigned k = 0; k < kRounds; ++k) fri_shape.push_back(1);
    t.seed("p3-fri", kPatternFri, fri_shape);
    std::vector<E> betas;
    for (const Digest& c : pr.commits) { t.digest(c); betas.push_back(t.drawExt()); }
    t.ext(fromMontyE(pr.final_value));
    if (!t.powOk(kQueryPowBits, pr.query_pow)) refuse("query proof of work fails");
    std::vector<unsigned> idx(kQueries);
    for (auto& i : idx) i = t.drawBits(kLogHeight);

    // Input openings against the four commitments (part 4).
    for (unsigned k = 0; k < 4; ++k) {
        std::vector<std::vector<u32>> leaves(kQueries);
        for (unsigned q = 0; q < kQueries; ++q)
            for (unsigned m = 0; m < kInputRounds[k].matrices; ++m) {
                const auto& row = pr.input_rows[k][q][m];
                const auto& salt = pr.input_proofs[k].salts[q][m];
                leaves[q].insert(leaves[q].end(), row.begin(), row.end());
                leaves[q].insert(leaves[q].end(), salt.begin(), salt.end());
            }
        if (!merkleVerify(commitments[k], kLogHeight, idx, leaves, pr.input_proofs[k].siblings))
            refuse("an input Merkle opening fails");
    }

    // Reduced openings and folding (part 3).
    std::size_t total = 0;
    for (const auto& round : claims) for (const auto& m : round) for (const auto& pt : m) total += pt.values.size();
    std::vector<E> ap{kOne};
    for (std::size_t k = 0; k < total; ++k) ap.push_back(ap.back() * alpha2);
    std::vector<std::pair<std::size_t, E>> at_z;  // per point: ladder offset, sum over its claimed values
    std::size_t off = 0;
    for (const auto& round : claims)
        for (const auto& m : round)
            for (const auto& pt : m) {
                E s;
                for (std::size_t j = 0; j < pt.values.size(); ++j) s += ap[off + j] * pt.values[j];
                at_z.emplace_back(off, s);
                off += pt.values.size();
            }
    const u32 half = inv(2);
    std::vector<std::vector<std::vector<u32>>> step_leaves(kRounds, std::vector<std::vector<u32>>(kQueries));
    std::vector<std::vector<unsigned>> step_idx(kRounds, std::vector<unsigned>(kQueries));
    for (unsigned q = 0; q < kQueries; ++q) {
        const u32 x = mul(kGenerator, detail::pow(kTwoAdic[kLogHeight], reverseBits(idx[q], kLogHeight)));
        E ro;
        std::size_t point = 0;
        for (unsigned k = 0; k < 4; ++k)
            for (unsigned m = 0; m < claims[k].size(); ++m) {
                std::vector<u32> row;
                for (u32 v : pr.input_rows[k][q][m]) row.push_back(fromMonty(v));
                for (const Point& pt : claims[k][m]) {
                    const auto& [o, sz] = at_z[point++];
                    E sx;
                    for (std::size_t j = 0; j < row.size(); ++j) sx += ap[o + j] * row[j];
                    const E d = pt.z - base(x);
                    if (d.zero()) refuse("an opening point equals a query point");
                    ro += (sz - sx) * einv(d);
                }
            }
        E e = ro;
        unsigned j = idx[q];
        for (unsigned r = 0; r < kRounds; ++r) {
            const E sib = fromMontyE(pr.step_siblings[r][q]);
            const E lo = (j % 2 == 0) ? e : sib, hi = (j % 2 == 0) ? sib : e;
            j >>= 1;
            for (const E& v : {lo, hi}) for (u32 c : v.c) step_leaves[r][q].push_back(toMonty(c));
            const auto& salt = pr.step_proofs[r].salts[q][0];
            step_leaves[r][q].insert(step_leaves[r][q].end(), salt.begin(), salt.end());
            step_idx[r][q] = j;
            const unsigned lf = kLogHeight - 1 - r;
            const u32 s = detail::pow(kTwoAdic[lf + 1], reverseBits(j, lf));
            e = (lo + hi) * half + (lo - hi) * inv(add(s, s)) * betas[r];
        }
        if (e != fromMontyE(pr.final_value)) refuse("folding does not reach the final value");
    }
    for (unsigned r = 0; r < kRounds; ++r)
        if (!merkleVerify(pr.commits[r], kLogHeight - 1 - r, step_idx[r], step_leaves[r], pr.step_proofs[r].siblings))
            refuse("a folding Merkle opening fails");
    return VerifyResult{true, ""};
}

}  // namespace

void poseidon2Permute(std::array<u32, 16>& s) {
    for (u32& x : s)
        if (x >= kP) x %= kP;
    externalLayerPlain(s);
    auto full = [&](const u32* rc) {
        for (int i = 0; i < 16; ++i) s[i] = pow7(add(s[i], rc[i]));
        externalLayerPlain(s);
    };
    for (int r = 0; r < 4; ++r) full(kRcInitial + 16 * r);
    for (int r = 0; r < 13; ++r) {
        s[0] = pow7(add(s[0], kRcPartial[r]));
        u32 total = 0;
        for (u32 x : s) total = add(total, x);
        for (int i = 0; i < 16; ++i) s[i] = add(total, mul(s[i], diag()[i]));
    }
    for (int r = 0; r < 4; ++r) full(kRcFinal + 16 * r);
}

namespace detail {
std::uint32_t pow(std::uint32_t b, std::uint64_t e) {
    std::uint32_t r = 1;
    b %= kP;
    while (e) { if (e & 1) r = mul(r, b); b = mul(b, b); e >>= 1; }
    return r;
}
std::uint32_t twoAdicGenerator(unsigned k) { return k < 28 ? kTwoAdic[k] : 0; }

void keccakF(std::array<std::uint64_t, 25>& a) {
    static const u64 rc[24] = {0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
        0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL,
        0x8000000000008009ULL, 0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL,
        0x000000008000000AULL, 0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL,
        0x800000008000000AULL, 0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL,
        0x8000000080008008ULL};
    static const unsigned rot[25] = {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};
    auto rol = [](u64 x, unsigned n) { return n ? (x << n) | (x >> (64 - n)) : x; };
    for (int round = 0; round < 24; ++round) {
        u64 c[5], d[5], b[25];
        for (int x = 0; x < 5; ++x) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; ++x) d[x] = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
        for (int i = 0; i < 25; ++i) a[i] ^= d[i % 5];
        for (int x = 0; x < 5; ++x)
            for (int y = 0; y < 5; ++y) b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], rot[x + 5 * y]);
        for (int x = 0; x < 5; ++x)
            for (int y = 0; y < 5; ++y) a[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
        a[0] ^= rc[round];
    }
}
namespace {
std::array<std::uint8_t, 32> keccakPad(const std::vector<std::uint8_t>& m, std::uint8_t first) {
    std::vector<std::uint8_t> b(m);
    b.push_back(first);
    while (b.size() % 136) b.push_back(0);
    b.back() |= 0x80;
    std::array<u64, 25> st{};
    for (std::size_t off = 0; off < b.size(); off += 136) {
        for (int i = 0; i < 17; ++i) {
            u64 w = 0;
            for (int j = 0; j < 8; ++j) w |= static_cast<u64>(b[off + 8 * i + j]) << (8 * j);
            st[i] ^= w;
        }
        keccakF(st);
    }
    std::array<std::uint8_t, 32> out{};
    for (int i = 0; i < 32; ++i) out[i] = std::uint8_t(st[i / 8] >> (8 * (i % 8)));
    return out;
}
}  // namespace
std::array<std::uint8_t, 32> keccak256(const std::vector<std::uint8_t>& m) { return keccakPad(m, 0x01); }
std::array<std::uint8_t, 32> sha3_256ForTest(const std::vector<std::uint8_t>& m) { return keccakPad(m, 0x06); }
}  // namespace detail

VerifyResult verifySpend(const std::vector<std::uint8_t>& proof,
                         const std::array<std::uint32_t, kSpendPublicValues>& public_values) {
    try {
        return verifyOrThrow(proof, public_values);
    } catch (const Refused& e) {
        return VerifyResult{false, e.what()};
    } catch (const std::bad_alloc&) {
        return VerifyResult{false, "out of memory"};
    }
}

}  // namespace primechain_next::stark
