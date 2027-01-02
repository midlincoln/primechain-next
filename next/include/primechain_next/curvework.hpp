#pragma once
// Curve work (docs/curve-work.md): extra work for the miner of a block, on elliptic curves over a
// prime field chosen by the block. Measurements: github.com/kaito-zero/primechain-mathlayer-bench (C2).
//
// Two seeds. The field seed (network and anchor) fixes a prime q of `bits` bits, the same for every
// miner at one height, so a validator derives q once per block and keeps it. The curve seed (network,
// anchor and the miner's address) fixes an endless list of curves y^2 = x^3 + a x + b over F_q, one
// per index, different for each miner. A block carries `count` items. Each item names a curve by its
// index and gives its trace t, a point P and the factorization of N = q + 1 - t. Finding an item means
// counting points on a curve (expensive); checking it costs a few scalar multiplications:
//   1. P is on curve(index);
//   2. the factors multiply to N and are prime;
//   3. [N]P = O, and the order of P, worked out from the factorization, has exactly one multiple
//      in the Hasse interval [q + 1 - 2 sqrt(q), q + 1 + 2 sqrt(q)], which is then N.
// The traces in one block must be distinct (distinct isogeny classes over F_q). The cheap conditions
// come first, so most malformed items are refused before any scalar multiplication.
//
// Primality here is the deterministic BPSW test (strong base 2 plus strong Lucas with Selfridge
// parameters). No composite is known to pass it, and every validator computes the same answer.
#include "primechain_next/crypto.hpp"
#include "primechain_next/numbers.hpp"

#include <atomic>
#include <optional>
#include <functional>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace primechain::next::curvework {

using Seed = std::array<std::uint8_t, 32>;

constexpr std::size_t kMaxItemFactors = 64;  // factors of N in one item, at most

struct Factor {
    Integer prime;
    std::uint32_t exponent{1};
    bool operator==(const Factor&) const = default;
};

struct Item {
    std::uint64_t index{0};
    Integer trace;            // stored as |t|; the sign is traceNegative
    bool traceNegative{false};
    Integer x, y;             // the point P
    std::vector<Factor> factors;  // N = q + 1 - t, primes strictly ascending
    bool operator==(const Item&) const = default;
};

struct Params {
    unsigned bits{128};       // size of the field prime q (32 to 512)
    std::uint32_t count{4};   // items per block
};

// The field seed for one height: SHA3-256 of a domain tag, the network and the anchor (the tip the
// block builds on, unknown before the previous block is final). No address, so every miner at the
// height works in the same field and a validator derives it once. Strings are length-prefixed.
Seed fieldSeed(const std::string& network_id, const Hash256& anchor);
// The curve seed for one miner at one height: as above with another tag and the miner's address, so
// one miner's items do not check under another's seed and cannot be copied into their submission.
Seed curveSeed(const std::string& network_id, const Hash256& anchor, const Address& provider);

// Deterministic BPSW primality test.
bool isProbablePrime(const Integer& n);
// The field prime for a field seed: the first BPSW prime walking up from (H mod 2^bits) | 2^(bits-1),
// wrapping to 2^(bits-1) + 1 past 2^bits, so it always has exactly `bits` bits (bits >= 2).
Integer fieldPrime(const Seed& field_seed, unsigned bits);
// The curve with this index in a miner's list: a and b in [0, q).
void curveCoefficients(const Seed& curve_seed, std::uint64_t index, const Integer& q, Integer& a, Integer& b);

// Checks one item; error names the first failed condition.
bool checkItem(const Seed& curve_seed, const Integer& q, const Item& item, std::string& error);
// Checks a submission's items against the height's field prime q (fieldPrime, derived once per
// height): q's size, the count, distinct indices, distinct traces, every item. Call it only for the
// submission that will be used, not for every one that arrives: work that is expensive to check is a
// weapon if anyone can make a validator check it for free.
bool checkBlock(const Seed& curve_seed, const Integer& q, const Params& params, const std::vector<Item>& items,
                std::string& error);

// Finding items, for miners. Validators never call these.
//
// A built-in finder for fields of at most kSmallFinderBits bits (baby-step giant-step on a point's
// order, Pollard rho for N), enough for tests and test networks. Larger fields need SEA point
// counting: an external finder such as next/tools/curvework/find.py.
constexpr unsigned kSmallFinderBits = 62;
// `count` items with distinct traces from the start of the miner's curve list; false with an error
// if q has more than kSmallFinderBits bits. With `threads` above 1 the curves are searched side by side
// (the items may then skip a curve of the list, which the rules allow). When `stop` becomes true the
// search ends within milliseconds: false, with the error "stopped".
bool findItemsSmall(const Seed& curve_seed, const Integer& q, std::uint32_t count, std::vector<Item>& out,
                    std::string& error, unsigned threads = 1, const std::atomic<bool>* stop = nullptr);
// The search both finders share: `threads` workers, each with a solver of its own, take the curves of the
// list in turn until `count` items with distinct traces are there. A solver gives the item of one curve,
// or nothing if that curve is of no use; it may throw, which ends the search with its message.
using CurveSolver = std::function<std::optional<Item>(std::uint64_t index)>;
bool findItems(const std::function<CurveSolver()>& make_solver, std::uint32_t count, std::vector<Item>& out, std::string& error,
               unsigned threads = 1, const std::atomic<bool>* stop = nullptr);
// Reads the item lines of find.py's output ("item INDEX t T x X y Y N p^e p^e ..."); other lines
// are ignored. False with an error on a malformed item line.
bool parseFinderOutput(const std::string& text, std::vector<Item>& out, std::string& error);
std::string toHex(const Seed& seed);

}  // namespace primechain::next::curvework
