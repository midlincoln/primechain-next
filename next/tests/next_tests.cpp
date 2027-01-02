// Tests for PrimeChain Next A2.1: codec, number types, engine rules (D1-D14), replay.
// Usage: primechain-next-tests codec|engine|chain [limit]
#include "primechain_next/consensus_messages.hpp"
#include "primechain_next/crypto.hpp"
#include "primechain_next/ec.hpp"
#include "primechain_next/pratt.hpp"
#include "primechain_next/engine.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/wire.hpp"

#include <algorithm>
#include <filesystem>
#include <cstdlib>
#include <chrono>
#include <fstream>
#include <map>
#include <set>
#include <iostream>
#include <stdexcept>
#include <random>
#include <malloc.h>
#include <iterator>
#include <thread>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
#include "primechain_next/store.hpp"

using namespace primechain::next;
namespace crypto = primechain::crypto;

// Most tests are about other things than the fee: they pay 1u, whatever the size. feeTests has the fee for each
// piece (parameter 5), and the network tests pay it with the wallet.
struct TestPolicy : Policy {
    TestPolicy() { min_fee_micro_units = 0; }
};

namespace {

std::size_t checks = 0;
void require(bool condition, const std::string& message) {
    ++checks;
    if (!condition) throw std::runtime_error(message);
}

// ---- test helpers: arithmetic by trial division (test-only, independent of the engine) ----
std::uint64_t smallestFactor(std::uint64_t n) {
    for (std::uint64_t k = 2; k * k <= n; ++k) if (n % k == 0) return k;
    return n;
}
bool isPrime(std::uint64_t n) { return n >= 2 && smallestFactor(n) == n; }
std::uint64_t nextPrime(std::uint64_t n) { do ++n; while (!isPrime(n)); return n; }
std::uint64_t primitiveRoot(std::uint64_t p) {
    std::vector<std::uint64_t> qs;
    for (std::uint64_t m = p - 1; m > 1;) {
        const auto q = smallestFactor(m);
        if (qs.empty() || qs.back() != q) qs.push_back(q);
        m /= q;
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

struct Miner {
    crypto::SignatureKeyPair key;
    primechain::Address address;
};

Miner newMiner() {
    std::string error;
    auto key = crypto::generateProtocolSignatureKeyPair(error);
    require(key.has_value(), "key generation: " + error);
    return {*key, crypto::addressFromProtocolPublicKey(key->public_key)};
}

Bytes sign(const Miner& m, const Bytes& payload) {
    std::string error;
    auto signature = signWithKey(m.key.private_key, payload, error);  // plain ML-DSA-65 or hybrid (T1b)
    require(signature.has_value(), "signing: " + error);
    return *signature;
}

// T1b: a miner with a hybrid key (ML-DSA-87 + Ed448) from a fresh seed.
Miner newHybridMiner(const Seed* fixed = nullptr) {
    std::string error;
    Seed seed{};
    if (fixed) seed = *fixed;
    else require(randomSeed(seed), "random seed");
    auto key = hybridKeyFromSeed(seed, error);
    require(key.has_value(), "hybrid key: " + error);
    Miner m;
    m.key.public_key = key->public_key;
    m.key.private_key = key->secret_key;
    m.address = addressOfKey(key->public_key);
    return m;
}

RangeSubmission makeRange(const Engine& e, const Miner& m, std::uint64_t start, std::uint64_t end) {
    RangeSubmission r;
    r.network_id = e.policy().network_id;
    r.anchor = e.tip();
    r.start = start;
    r.end = end;
    for (auto n = start; n <= end; ++n) r.divisors.emplace_back(smallestFactor(n));
    r.provider = m.address;
    if (!e.hasKey(m.address)) r.public_key = m.key.public_key;  // registered miners omit their key
    r.signature = sign(m, rangeSigningPayload(r));
    return r;
}

PrimeSubmission makePrime(const Engine& e, const Miner& m, std::uint64_t p) {
    PrimeSubmission s;
    s.network_id = e.policy().network_id;
    s.anchor = e.tip();
    s.prime = p;
    require(pratt::certify(s), "pratt certificate");
    s.provider = m.address;
    if (const auto count = static_cast<std::uint32_t>(e.parameter(Param::CurveWorkItems)); count > 0) {  // curve work
        const auto bits = static_cast<unsigned>(e.parameter(Param::CurveWorkBits));
        const Integer q = curvework::fieldPrime(curvework::fieldSeed(s.network_id, s.anchor), bits);
        std::string error;
        require(curvework::findItemsSmall(curvework::curveSeed(s.network_id, s.anchor, s.provider), q, count, s.curve_items, error),
                "curve work: " + error);
    }
    if (!e.hasKey(m.address)) s.public_key = m.key.public_key;
    s.signature = sign(m, primeSigningPayload(s));
    return s;
}

void submit(Engine& e, const RangeSubmission& r) {
    std::string error;
    require(e.submitRange(r, error), "range rejected: " + error);
}

// History labels (2026-12-26): every cause an engine with report_changes noted, per test (see causesSeen).
std::set<MoneyCause> g_causes;

void closeWith(Engine& e, const Miner& m) {
    std::string error;
    const auto p = e.acceptedFrontier().get_ui() + 1;
    require(e.closeBlock(makePrime(e, m, p), error).has_value(), "prime rejected: " + error);
    if (e.policy().report_changes && e.lastChangesHeight() == e.height())
        for (const auto& c : e.lastChanges()) g_causes.insert(c.cause);
}

// The labels a test's money moves must carry; each one missing is named.
void requireCauses(const std::string& test, std::initializer_list<MoneyCause> expected) {
    std::string seen;
    for (const auto c : g_causes) seen += std::string(" ") + (c == MoneyCause::None ? "none" : moneyCauseName(c));
    std::cout << test << ": history labels seen:" << seen << "\n";
    for (const auto c : expected) require(g_causes.count(c) == 1, test + ": no money move labelled " + moneyCauseName(c));
    g_causes.clear();
}

// Mine every block whose closing prime is <= limit; ranges split across miners for variety.
void mineTo(Engine& e, std::uint64_t limit, const std::vector<Miner>& miners) {
    std::size_t turn = 0;
    for (std::uint64_t p = nextPrime(e.chainFrontier().get_ui()); p <= limit; p = nextPrime(p)) {
        const auto a = e.chainFrontier().get_ui() + 1, b = p - 1;
        if (b - a >= 3) {
            const auto mid = a + (b - a) / 2;
            submit(e, makeRange(e, miners[turn++ % miners.size()], a, mid));
            require(e.decideNextRange().has_value(), "first half decided");
            submit(e, makeRange(e, miners[turn++ % miners.size()], a, b));  // overlaps: only its tail is new
        } else {
            submit(e, makeRange(e, miners[turn++ % miners.size()], a, b));
        }
        while (e.decideNextRange()) {}
        require(e.acceptedFrontier() == p - 1, "gap covered before " + std::to_string(p));
        closeWith(e, miners[turn++ % miners.size()]);
    }
}

std::uint64_t peakRssKiB() {
    std::ifstream status("/proc/self/status");
    std::string key;
    std::uint64_t value = 0;
    while (status >> key) {
        if (key == "VmHWM:") { status >> value; return value; }
        status.ignore(1 << 10, '\n');
    }
    return 0;
}

// ---------------------------------------------------------------- codec & numbers
void codecTests() {
    // Amount: checked 128-bit arithmetic, never wraps.
    require(!Amount::max().add(Amount(1)).has_value(), "Amount add overflow detected");
    require(!Amount(0).sub(Amount(1)).has_value(), "Amount underflow detected");
    require(!Amount::max().mul(2).has_value(), "Amount mul overflow detected");
    require(Amount(1000000).mul(1000000000000ull)->str() == "1000000000000000000", "Amount beyond 2^64 ok");
    require(Amount::max().str() == "340282366920938463463374607431768211455", "Amount max decimal");

    {   // D4.6: range lists are bounded at 1,024 before they are decoded.
        std::string error;
        for (const std::size_t n : {std::size_t(1024), std::size_t(1025)}) {
            RangeSubmission r;
            r.network_id = "net";
            r.start = 10; r.end = Integer(10) + n - 1;
            r.divisors.assign(n, Integer(2));
            r.provider = "p";
            RangeSubmission back;
            require(decode(encode(r), back, Limits{}, error) == (n == 1024), "range of " + std::to_string(n) + " composites");
            AcceptedRange a;
            a.provider = "p"; a.accepted_start = r.start; a.end = r.end; a.divisors = r.divisors;
            AcceptedRange aback;
            require(decode(encode(a), aback, Limits{}, error) == (n == 1024), "accepted range of " + std::to_string(n));
        }
    }

    // Integer and varint round trips at boundaries.
    const std::vector<Integer> values{0, 1, 127, 128, 255, 256, Integer("18446744073709551615"),
                                      Integer("18446744073709551616"), Integer("123456789012345678901234567890")};
    for (const auto& v : values) {
        Writer w;
        w.integer(v);
        w.amount(Amount(7));
        Reader r(w.data(), 64);
        Integer back;
        Amount a;
        require(r.integer(back) && back == v && r.amount(a) && a == Amount(7) && r.done(), "round trip " + v.get_str());
    }
    for (std::uint64_t v : {0ull, 1ull, 127ull, 128ull, 300ull, 18446744073709551615ull}) {
        Writer w;
        w.varint(v);
        Reader r(w.data(), 64);
        std::uint64_t back = 0;
        require(r.varint(back) && back == v && r.done(), "varint round trip");
    }
    // Strictness: non-minimal varint, varint overflow, leading zero in an integer, oversize, truncation.
    {
        const Bytes nonMinimal{0x80, 0x00};
        Reader r(nonMinimal, 64);
        std::uint64_t v = 0;
        require(!r.varint(v), "non-minimal varint rejected");
    }
    {
        const Bytes overflow{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02};
        Reader r(overflow, 64);
        std::uint64_t v = 0;
        require(!r.varint(v), "varint above 2^64 rejected");
    }
    {
        const Bytes leadingZero{0x02, 0x00, 0x05};
        Reader r(leadingZero, 64);
        Integer v;
        require(!r.integer(v), "integer with leading zero rejected");
    }
    {
        Writer w;
        w.integer(Integer(1) << 600);  // 76 bytes
        Reader r(w.data(), 64);
        Integer v;
        require(!r.integer(v), "oversize integer rejected");
    }
    bool threw = false;
    try { Writer w; w.integer(Integer(-1)); } catch (const std::invalid_argument&) { threw = true; }
    require(threw, "negative integers are not encodable");

    // T1-0: the transfer memo. Round trip, one encoding for "no memo" (a zero length after the fee),
    // the decoders' hard bound, and the memo is part of what is signed.
    {
        Transfer t;
        t.network_id = "net";
        t.sender = "s";
        t.inputs = {{Integer(7), Amount(3)}};
        t.outputs = {{Integer(7), Amount(2), "r"}};
        t.fee_asset = 7;
        t.fee = Amount(1);
        t.nonce = 1;
        t.signature = Bytes{1, 2, 3};
        std::string error;
        const Bytes plain = encode(t);
        Transfer back;
        require(decode(plain, back, Limits{}, error) && back.memo.empty() && encode(back) == plain, "no memo round trip");
        // The fee is the last amount: an amount of 1 then the empty memo (0x00), then nonce 1.
        Writer tail;
        tail.amount(Amount(1));
        tail.varint(0);
        tail.varint(1);
        require(std::search(plain.begin(), plain.end(), tail.data().begin(), tail.data().end()) != plain.end(),
                "an empty memo is one zero byte after the fee");
        for (const std::size_t n : {std::size_t(1), std::size_t(64), std::size_t(kMaxMemoBytes), std::size_t(kMaxMemoBytes + 1)}) {
            Transfer m = t;
            m.memo.assign(n, static_cast<std::uint8_t>(n));
            Transfer mback;
            const bool ok = decode(encode(m), mback, Limits{}, error);
            require(ok == (n <= kMaxMemoBytes), "memo of " + std::to_string(n) + " bytes against the decoders' bound");
            if (ok) require(mback.memo == m.memo && encode(mback) == encode(m), "memo round trip, " + std::to_string(n) + " bytes");
            require(encode(m).size() == plain.size() + n + (n < 128 ? 0 : 1), "memo encoded as length + bytes");
            require(transferSigningPayload(m) != transferSigningPayload(t), "the memo is in the signing payload");
        }
        {   // a non-minimal memo length is refused (one encoding)
            Transfer m = t;
            m.memo = Bytes{0x41};
            Bytes enc = encode(m);
            Writer one;
            one.amount(Amount(1));
            one.varint(1);
            one.u8(0x41);
            const auto at = std::search(enc.begin(), enc.end(), one.data().begin(), one.data().end());
            require(at != enc.end(), "memo found after the fee");
            const auto len = at + static_cast<std::ptrdiff_t>(one.data().size()) - 2;  // the length byte
            *len = 0x81;
            enc.insert(len + 1, 0x00);  // 0x81 0x00 is a non-minimal 1
            Transfer mback;
            require(!decode(enc, mback, Limits{}, error), "non-minimal memo length refused");
        }
    }

    // Merkle: distinct shapes give distinct roots; empty root is fixed and differs from one empty leaf.
    require(merkleRoot({}) != merkleRoot({Bytes{}}), "empty tree differs from one empty leaf");
    require(merkleRoot({Bytes{1}, Bytes{2}, Bytes{3}}) != merkleRoot({Bytes{1}, Bytes{2}, Bytes{3}, Bytes{3}}),
            "no duplication ambiguity");
    std::cout << "codec: PASS (" << checks << " checks)\n";
}

// ---------------------------------------------------------------- engine rules
void engineTests() {
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner()};
    const Miner X = newMiner(), Y = newMiner(), Z = newMiner(), W = newMiner(), F = newMiner();
    Engine e;
    std::string error;

    // D7: genesis seeds 2 and 3; height = prime index.
    require(e.height() == 2 && e.chainFrontier() == 3 && e.blocks().size() == 2, "genesis {2,3}");
    require(e.blocks()[0].header.prime == 2 && e.blocks()[1].header.prime == 3, "genesis primes");
    mineTo(e, 13, miners);
    require(e.height() == 6 && e.chainFrontier() == 13, "blocks close at 5, 7, 11, 13 with height = prime index");
    for (std::size_t i = 2; i < e.blocks().size(); ++i)
        require(!e.blocks()[i].ranges.empty() && e.blocks()[i].prime, "every mined gap has a composite");

    // Key registry: each miner's key is stored exactly once, in the block where it is first accepted.
    std::map<Address, int> key_blocks;
    for (const auto& b : e.blocks())
        for (const auto& k : b.new_keys) ++key_blocks[k.address];
    require(key_blocks.size() == miners.size(), "one key record per miner");
    for (const auto& [address, n] : key_blocks) require(n == 1 && e.hasKey(address), "key stored once");
    {
        auto unknown = makeRange(e, W, e.acceptedFrontier().get_ui() + 1, e.acceptedFrontier().get_ui() + 1);
        unknown.public_key.clear();
        unknown.signature = sign(W, rangeSigningPayload(unknown));
        require(!e.validateRange(unknown, error), "unknown miner without key rejected");
    }
    // The block stores the accepted prime and the hash of the full signed submission (signature included).
    {
        const Engine before = e;
        Engine probe = before;
        const auto a = probe.chainFrontier().get_ui() + 1, p = nextPrime(probe.chainFrontier().get_ui());
        submit(probe, makeRange(probe, miners[0], a, p - 1));
        while (probe.decideNextRange()) {}
        const auto sub = makePrime(probe, miners[1], p);
        const auto block = probe.closeBlock(sub, error);
        require(block && block->prime && block->prime->submission_hash == submissionHash(sub) &&
                    block->prime->provider == miners[1].address,
                "accepted prime keeps the signed submission's hash");
        auto altered = sub;
        altered.signature[5] ^= 1;
        require(submissionHash(altered) != submissionHash(sub), "submission hash covers the signature bytes");
    }

    // Rejections.
    mineTo(e, 1009, miners);
    require(e.chainFrontier() == 1009, "frontier at 1009");
    {
        auto bad = makeRange(e, X, 1010, 1012);
        bad.divisors[1] = 3;  // 1011 = 3 * 337, so 3 is right; break 1012 instead
        bad.divisors[2] = 5;
        bad.signature = sign(X, rangeSigningPayload(bad));
        require(!e.validateRange(bad, error), "wrong divisor rejected");
        auto sig = makeRange(e, X, 1010, 1012);
        sig.signature[10] ^= 1;
        require(!e.validateRange(sig, error), "bad signature rejected");
        auto stranger = makeRange(e, X, 1010, 1012);
        stranger.provider = Y.address;
        require(!e.validateRange(stranger, error), "provider must match key");
        auto withPrime = makeRange(e, X, 1010, 1012);
        withPrime.end = 1013;
        withPrime.divisors.emplace_back(7);  // 1013 is prime: no valid divisor exists
        withPrime.signature = sign(X, rangeSigningPayload(withPrime));
        require(!e.validateRange(withPrime, error), "range containing a prime rejected");
        auto tooLong = makeRange(e, X, 1010, 1010 + 1024);  // 1,025 integers
        require(!e.validateRange(tooLong, error) && error == "range is longer than 1,024 composites", "1,025 rejected: " + error);
        auto longest = makeRange(e, X, 1010, 1010 + 1023);  // within the limit, but it contains primes
        require(!e.validateRange(longest, error) && error != "range is longer than 1,024 composites", "1,024 passes the length limit");
        auto anchor = makeRange(e, X, 1010, 1012);
        anchor.anchor[0] ^= 1;
        anchor.signature = sign(X, rangeSigningPayload(anchor));
        require(!e.validateRange(anchor, error), "wrong anchor rejected");
    }

    // D4: X 1010-1011 vs Y 1010-1012 -> Y wins, X gets nothing.
    submit(e, makeRange(e, X, 1010, 1011));
    submit(e, makeRange(e, Y, 1010, 1012));
    {
        PrimeSubmission early = makePrime(e, F, 1013);
        require(!e.validatePrime(early, error), "prime before the gap is covered rejected");
    }
    auto won = e.decideNextRange();
    require(won && won->provider == Y.address && won->accepted_start == 1010 && won->end == 1012, "highest end wins");
    require(e.pendingCount() == 0 && !e.decideNextRange(), "X became stale");
    {
        auto badWitness = makePrime(e, F, 1013);
        badWitness.witness = 4;  // a square is never a primitive root
        badWitness.signature = sign(F, primeSigningPayload(badWitness));
        require(!e.validatePrime(badWitness, error), "bad Pratt witness rejected");
    }
    closeWith(e, F);
    require(e.balance(X.address, 1013) == Amount(0), "loser X gets nothing");
    require(e.balance(Y.address, 1013) == Amount(474999), "Y gets the whole composite share (3 x 158,333; the Fed tax of 5% came first)");
    require(e.balance(F.address, 1013) == Amount(475001), "the finder gets its half plus the remainder 1");

    // D4 tail and D8 rewards: gap 1130-1150, prime 1151.
    mineTo(e, 1129, miners);
    require(e.chainFrontier() == 1129, "frontier at 1129");
    submit(e, makeRange(e, Y, 1130, 1140));
    require(e.decideNextRange()->end == 1140, "Y 1130-1140 accepted");
    submit(e, makeRange(e, W, 1130, 1145));
    submit(e, makeRange(e, Z, 1130, 1150));
    auto tail = e.decideNextRange();
    require(tail && tail->provider == Z.address && tail->accepted_start == 1141 && tail->end == 1150 &&
                tail->divisors.size() == 10, "Z's tail 1141-1150 accepted");
    require(e.pendingCount() == 0, "W (end 1145) became stale");
    closeWith(e, F);
    require(e.balance(Y.address, 1151) == Amount(248809), "D8: Y 11 composites -> 248,809");
    require(e.balance(Z.address, 1151) == Amount(226190), "D8: Z 10 composites -> 226,190");
    require(e.balance(F.address, 1151) == Amount(475001), "D8: prime finder 475,001");
    require(*e.balance(Y.address, 1151).add(e.balance(Z.address, 1151))->add(e.balance(F.address, 1151)) == Amount(950000) &&
                e.balance(fedFundAddress(), 1151) == Amount(50000),
            "D8: the whole reward is paid (5% of it the Fed tax), nothing else issued");
    require(e.balance(W.address, 1151) == Amount(0), "stale W gets nothing");

    // Tie: same end, earliest arrival wins (gap {1152}, prime 1153).
    submit(e, makeRange(e, X, 1152, 1152));
    submit(e, makeRange(e, Y, 1152, 1152));
    require(e.decideNextRange()->provider == X.address, "tie goes to the earliest arrival");
    closeWith(e, F);
    require(e.balance(Y.address, 1153) == Amount(0), "later tie loser gets nothing");

    // Replay reproduces the chain bit for bit; a tampered block is rejected.
    auto replayed = Engine::replay(e.policy(), e.blocks(), error);
    require(replayed && replayed->stateRoot() == e.stateRoot() && replayed->tip() == e.tip(), "replay identical: " + error);
    auto tampered = e.blocks();
    tampered.back().ranges.front().provider = Y.address;
    require(!Engine::replay(e.policy(), tampered, error), "tampered attribution detected");
    tampered = e.blocks();
    tampered[10].ranges.front().divisors.front() += 1;
    require(!Engine::replay(e.policy(), tampered, error), "tampered divisor detected");

    // Strict block decoding: round trip, trailing bytes, unknown version.
    const Bytes raw = encode(e.blocks().back());
    Block decoded;
    require(decode(raw, decoded, e.policy().limits, error) && encode(decoded) == raw, "block round trip");
    Bytes trailing = raw;
    trailing.push_back(0);
    require(!decode(trailing, decoded, e.policy().limits, error), "trailing bytes rejected");
    Bytes versioned = raw;
    versioned[1] = 2;  // block version byte
    require(!decode(versioned, decoded, e.policy().limits, error), "unknown version rejected");
    std::cout << "engine: PASS (" << checks << " checks)\n";
}


// ---------------------------------------------------------------- A2.2: transfers, validators, persistence
ValidatorRecord makeValidator(const std::string& network_id, Miner& payout_out) {
    const Miner consensus = newMiner();
    payout_out = newMiner();
    ValidatorRecord v;
    v.consensus_key = consensus.key.public_key;
    v.payout_address = payout_out.address;
    v.payout_key = payout_out.key.public_key;
    const Bytes payload = validatorBindingPayload(network_id, v);
    v.consensus_signature = sign(consensus, payload);
    v.payout_signature = sign(payout_out, payload);
    return v;
}

Transfer makeTransfer(const Engine& e, const Miner& from, std::vector<TransferInput> inputs,
                      std::vector<TransferOutput> outputs, const Integer& fee_asset, std::uint64_t fee, std::uint64_t nonce) {
    Transfer t;
    t.network_id = e.policy().network_id;
    t.sender = from.address;
    t.inputs = std::move(inputs);
    t.outputs = std::move(outputs);
    t.fee_asset = fee_asset;
    t.fee = Amount(fee);
    t.nonce = nonce;
    if (!e.hasKey(from.address)) t.public_key = from.key.public_key;
    t.signature = sign(from, transferSigningPayload(t));
    return t;
}

// A prime asset in which `who` holds at least `min` micro-units.
Integer assetWith(const Engine& e, const Miner& who, std::uint64_t min) {
    for (std::uint64_t p = 5; p <= e.chainFrontier().get_ui(); p = nextPrime(p))
        if (!(e.balance(who.address, p) < Amount(min))) return Integer(p);
    throw std::runtime_error("no asset with enough balance");
}

void mineOne(Engine& e, const std::vector<Miner>& miners) { mineTo(e, nextPrime(e.chainFrontier().get_ui()), miners); }

// One block as validators close it (buildPrimeContents, applyDecidedPrime): what is left out keeps waiting.
void mineDecided(Engine& e, const std::vector<Miner>& miners) {
    const auto p = nextPrime(e.chainFrontier().get_ui());
    submit(e, makeRange(e, miners[0], e.chainFrontier().get_ui() + 1, p - 1));
    while (e.decideNextRange()) {}
    std::string error;
    const PrimeSubmission prime = makePrime(e, miners[1], e.acceptedFrontier().get_ui() + 1);
    const auto contents = e.buildPrimeContents(prime, error);
    require(contents && e.applyDecidedPrime(prime, *contents, error).has_value(), "decided prime: " + error);
    if (e.policy().report_changes && e.lastChangesHeight() == e.height())
        for (const auto& c : e.lastChanges()) g_causes.insert(c.cause);
}

// Memory audit 2026-12-17: who may wait, how many, how far ahead, how long.
void admissionTests() {
    TestPolicy policy;
    policy.epoch_length = 100000;
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner()};
    Engine e(policy);
    mineTo(e, 200, miners);
    const Miner& A = miners[0];
    const Miner nobody = newMiner();
    const Integer asset = assetWith(e, A, 100000);
    std::string error;
    auto to = [&](std::uint64_t nonce, const Miner* from = nullptr) {
        return makeTransfer(e, from ? *from : miners[0], {{asset, Amount(2)}}, {{asset, Amount(1), nobody.address}}, asset, 1, nonce);
    };
    // 1. A sender with nothing cannot make anything wait.
    require(!e.submitTransfer(to(1, &nobody), error) && error.find("does not hold the inputs") != std::string::npos,
            "no coins, no waiting: " + error);
    // 2. Nonces at most 16 past the chain's.
    require(!e.submitTransfer(to(17), error) && error.find("too far ahead") != std::string::npos, "nonce 17 refused: " + error);
    require(e.submitTransfer(to(16), error), "nonce 16 waits: " + error);
    // 3. At most 16 waiting per sender (two signings of one nonce are two items); the same item twice is refused.
    const Transfer second = to(15);
    for (std::uint64_t n = 2; n <= 15; ++n) require(e.submitTransfer(to(n), error), "waiting " + std::to_string(n) + ": " + error);
    require(e.submitTransfer(to(15), error), "another signing of nonce 15 is another item: " + error);
    require(e.pendingTransferCount() == 16, "16 waiting, with a gap at nonce 1");
    require(!e.submitTransfer(to(1), error) && error.find("are waiting already") != std::string::npos, "a 17th is refused: " + error);
    require(!e.submitTransfer(second, error), "and nothing more from this sender");
    // 4. They wait for nonce 1 (the gap), but not for ever: dropped after 1,000 blocks; then the sender is free.
    mineDecided(e, miners);
    require(e.pendingTransferCount() == 16, "still waiting after a block: " + std::to_string(e.pendingTransferCount()));
    require(!e.submitTransfer(to(1), error), "still full after a block");
    const std::uint64_t start = e.height();
    while (e.height() <= start + kMaxWaitingBlocks) mineDecided(e, miners);
    require(e.pendingTransferCount() == 0, "dropped after 1,000 blocks");
    require(e.submitTransfer(to(1), error), "the sender may send again: " + error);
    mineDecided(e, miners);
    require(e.nonce(A.address) == 1 && e.pendingTransferCount() == 0, "and it is included");
    // 5. Governance: only an active validator's vote waits (this engine has none).
    GovernanceTx g;
    g.kind = GovernanceTxKind::Vote;
    g.proposal.network_id = e.policy().network_id;
    g.proposal.kind = GovernanceKind::ParamChange;
    g.proposal.changes.push_back({static_cast<std::uint32_t>(Param::MinFee), 1, 2});
    g.proposal.expiry_height = e.height() + 100;
    g.proposal.sequence = 1;
    g.signer_key = A.key.public_key;
    g.signature = sign(A, governanceSigningPayload(g));
    require(!e.submitGovernance(g, error) && error.find("not an active validator") != std::string::npos, "a stranger's vote: " + error);
    std::cout << "  admission: no coins refused, 16 ahead at most, 16 per sender, dropped after 1,000 blocks, strangers' votes refused\n";
}

// The waiting list by fee per piece (2026-12-27; engine_queue.cpp).
void queueTests() {
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner(), newMiner()};
    const Miner &A = miners[0], &B = miners[1], &C = miners[2], &D = miners[3];
    const Miner to = newMiner();
    std::string error;
    auto pay = [&](const Engine& e, const Miner& from, std::uint64_t nonce, std::uint64_t fee, std::size_t outputs) {
        const Integer x = assetWith(e, from, 200000);
        std::vector<TransferOutput> out(outputs, {x, Amount(1), to.address});
        return makeTransfer(e, from, {{x, Amount(outputs + fee)}}, out, x, fee, nonce);
    };
    auto senders = [](const Block& b) {
        std::vector<Address> out;
        for (const auto& t : b.transfers) out.push_back(t.sender);
        return out;
    };
    {
        TestPolicy policy;
        policy.epoch_length = 100000;
        policy.parameters[static_cast<std::uint32_t>(Param::TransactionPieces)] = 1000;
        Engine e(policy);
        mineTo(e, 200, miners);
        // 1. Three large ones wait at the smallest fee; a small payment that comes after them goes first.
        for (std::uint64_t n = 1; n <= 3; ++n) require(e.submitTransfer(pay(e, A, n, 1, 900), error), "large: " + error);
        require(e.submitTransfer(pay(e, B, 1, 1, 1), error), "small: " + error);
        mineDecided(e, miners);
        require(senders(e.blocks().back()) == std::vector<Address>{B.address, A.address} && e.nonce(A.address) == 1, "the small one first, then one large");
        // 2. A large one that pays more passes the two still waiting.
        require(e.submitTransfer(pay(e, C, 1, 50, 900), error), "a better fee: " + error);
        mineDecided(e, miners);
        require(senders(e.blocks().back()) == std::vector<Address>{C.address}, "the better fee first");
        mineDecided(e, miners);
        mineDecided(e, miners);
        require(e.nonce(A.address) == 3 && e.pendingTransferCount() == 0, "the others in their turn");
        // 3. One sender's own keep their order, whatever they pay and however they arrive.
        require(e.submitTransfer(pay(e, A, 5, 100, 1), error) && e.submitTransfer(pay(e, A, 4, 1, 1), error), "out of order: " + error);
        mineDecided(e, miners);
        require(e.nonce(A.address) == 5, "nonce 4, then 5, in one block");
        // 4. Two with one nonce: the better paying one is included, and the other is gone.
        require(e.submitTransfer(pay(e, B, 2, 1, 1), error) && e.submitTransfer(pay(e, B, 2, 9, 1), error), "a higher fee for the same nonce: " + error);
        mineDecided(e, miners);
        require(e.blocks().back().transfers.size() == 1 && e.blocks().back().transfers[0].fee == Amount(9) && e.pendingTransferCount() == 0, "the higher fee");
        // 5. What cannot be included yet uses up nothing of the block.
        for (std::uint64_t n = 7; n <= 9; ++n) require(e.submitTransfer(pay(e, A, n, 5000, 900), error), "after a gap: " + error);  // 6 is missing
        require(e.submitTransfer(pay(e, D, 1, 1, 900), error), "another's: " + error);
        mineDecided(e, miners);
        require(senders(e.blocks().back()) == std::vector<Address>{D.address} && e.pendingTransferCount() == 3, "the gap holds up nobody else");
    }
    {   // 6. A full list (4) makes room for what pays more, and only for that.
        TestPolicy policy;
        policy.epoch_length = 100000;
        policy.parameters[static_cast<std::uint32_t>(Param::TransfersPerBlock)] = 4;
        Engine e(policy);
        mineTo(e, 200, miners);
        for (std::uint64_t n = 1; n <= 4; ++n) require(e.submitTransfer(pay(e, A, n, 2, 1), error), "fills it: " + error);
        require(!e.submitTransfer(pay(e, B, 1, 2, 1), error) && error.find("busy") == 0, "the same fee waits outside: " + error);
        require(!e.submitTransfer(pay(e, B, 2, 90, 1), error) && error.find("busy") == 0, "a nonce that is missing one is worth nothing: " + error);
        const auto dropped = e.mempoolDrops().transfers;
        require(e.submitTransfer(pay(e, B, 1, 3, 1), error), "a better one gets in: " + error);
        require(e.pendingTransferCount() == 4 && e.mempoolDrops().transfers == dropped + 1, "for one of the others");
        require(e.submitTransfer(pay(e, C, 1, 3, 1), error), "and again: " + error);
        mineDecided(e, miners);
        require(e.nonce(A.address) == 2 && e.nonce(B.address) == 1 && e.nonce(C.address) == 1 && e.pendingTransferCount() == 0,
                "A's last two made room, so its first two still count");
        // 7. High fees after a gap do not keep a list full.
        for (std::uint64_t n = 4; n <= 7; ++n) require(e.submitTransfer(pay(e, A, n, 5000, 1), error), "after a gap: " + error);
        // One that is refused changes nothing for those after it, even if it would have closed the gap.
        Transfer unsigned_one = pay(e, A, 3, 5000, 1);
        unsigned_one.signature.clear();
        require(!e.submitTransfer(unsigned_one, error), "refused");
        require(e.submitTransfer(pay(e, B, 2, 1, 1), error), "an ordinary one takes the place of one of them: " + error);
        mineDecided(e, miners);
        require(e.nonce(B.address) == 2, "and is included");
    }
    std::cout << "  queue: fee per piece first, nonce order kept, a higher fee replaces, gaps use up nothing, full lists make room\n";
}

void transferTests() {
    TestPolicy policy;
    policy.max_outputs = 8;
    policy.epoch_length = 1000;  // no distribution during these checks
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner()};
    Engine e(policy);
    mineTo(e, 200, miners);
    const Miner& A = miners[0];
    const Integer asset = assetWith(e, A, 10000);
    const Amount before = e.balance(A.address, asset);
    std::vector<Miner> receivers;
    std::vector<TransferOutput> outs;
    for (int i = 0; i < 5; ++i) {
        receivers.push_back(newMiner());
        outs.push_back({asset, Amount(10), receivers.back().address});
    }
    std::string error;
    // Bulk send: one transfer, five outputs, fee 1.
    const Transfer bulk = makeTransfer(e, A, {{asset, Amount(51)}}, outs, asset, 1, 1);
    require(e.submitTransfer(bulk, error), "bulk transfer accepted: " + error);
    const Amount fee_pool_before = e.feePoolBalance(asset);
    mineOne(e, miners);
    const Block& b = e.blocks().back();
    require(b.transfers.size() == 1 && encode(b.transfers[0]) == encode(bulk), "transfer included with the closing prime");
    require(b.header.transactions_root == merkleRoot({encode(bulk)}), "transactions_root over the transfer");
    for (const auto& r : receivers) require(e.balance(r.address, asset) == Amount(10), "each output credited");
    require(e.balance(A.address, asset) == *before.sub(Amount(51)), "sender debited inputs");
    require(e.feePoolBalance(asset) == *fee_pool_before.add(Amount(1)), "fee reaches the fee pool");
    require(e.nonce(A.address) == 1, "nonce advanced");
    // B3.3: balances live in the asset ledger, as (0, p, 0) with a history (b3-plan item 5).
    require(e.assets().owned(AssetId::main(asset), A.address) == e.balance(A.address, asset) &&
                e.assets().pool(AssetId::main(asset)) == e.feePoolBalance(asset) &&
                e.assets().issued(AssetId::main(asset)) == Amount(1000000) && e.assets().issued(AssetId::main(Integer(2))) == Amount{} &&
                e.assets().exists(AssetId::main(asset)) && !e.assets().exists(AssetId{1, asset, 0}),
            "main-chain balances in the asset ledger; 2 and 3 have no holders");

    // Rejections at submission.
    auto rejected = [&](Transfer t, const std::string& what, bool resign = true) {
        if (resign) t.signature = sign(A, transferSigningPayload(t));
        std::string reason;
        require(!e.submitTransfer(t, reason), what + " rejected");
    };
    Transfer t = makeTransfer(e, A, {{asset, Amount(11)}}, {{asset, Amount(10), receivers[0].address}}, asset, 1, 2);
    { auto bad = t; bad.signature[7] ^= 1; rejected(bad, "bad signature", false); }
    { auto bad = t; bad.nonce = 1; rejected(bad, "replayed nonce"); }
    { auto bad = t; bad.nonce = 0; rejected(bad, "zero nonce"); }
    { auto bad = t; bad.inputs[0].amount = Amount(12); rejected(bad, "conservation violation"); }
    { auto bad = t; bad.outputs.assign(9, {asset, Amount(1), receivers[0].address}); bad.inputs[0].amount = Amount(10);
      rejected(bad, "too many outputs"); }
    { auto bad = t; bad.outputs[0].asset = 104729; rejected(bad, "unknown asset"); }
    { auto bad = t; bad.outputs[0].amount = Amount(0); bad.inputs[0].amount = Amount(1); rejected(bad, "zero output"); }
    { auto bad = t; bad.network_id = "other"; rejected(bad, "wrong network"); }
    {   // unknown sender without key
        const Miner X = newMiner();
        Transfer u = makeTransfer(e, X, {{asset, Amount(2)}}, {{asset, Amount(1), A.address}}, asset, 1, 1);
        u.public_key.clear();
        u.signature = sign(X, transferSigningPayload(u));
        require(!e.submitTransfer(u, error), "unknown sender without key rejected");
    }
    // At inclusion (all pass submission checks): a nonce gap waits (left out); a second transfer spending the
    // coins the first one spends is included as refused (bank drill fix 1): it pays its fee and uses its nonce.
    // (An overspend of coins the sender never held is refused on arrival: memory audit 2026-12-17.)
    const Transfer gap = makeTransfer(e, A, {{asset, Amount(2)}}, {{asset, Amount(1), receivers[1].address}}, asset, 1, 4);  // t has 2
    const Miner& B = miners[1];
    const Integer b_asset = assetWith(e, B, 2);
    Integer b_fee = b_asset;
    for (std::uint64_t p = 5; p <= e.chainFrontier().get_ui(); p = nextPrime(p))
        if (Integer(p) != b_asset && !(e.balance(B.address, p) < Amount(1))) { b_fee = p; break; }
    require(b_fee != b_asset, "B holds a second asset for the fee");
    const Amount b_all = e.balance(B.address, b_asset);
    const Transfer spend = makeTransfer(e, B, {{b_asset, b_all}}, {{b_asset, *b_all.sub(Amount(1)), A.address}}, b_asset, 1, 1);
    std::vector<TransferInput> again_in{{b_asset, *b_all.sub(Amount(1))}, {b_fee, Amount(1)}};
    if (b_fee < b_asset) std::swap(again_in[0], again_in[1]);
    const Transfer overspend = makeTransfer(e, B, again_in, {{b_asset, *b_all.sub(Amount(1)), A.address}}, b_fee, 1, 2);
    require(e.submitTransfer(gap, error) && e.submitTransfer(spend, error) && e.submitTransfer(overspend, error) &&
                e.submitTransfer(t, error),
            "submission-time checks pass: " + error);
    const Amount b_before = e.balance(B.address, b_fee);
    mineOne(e, miners);
    {
        const Block& blk = e.blocks().back();
        require(blk.transfers.size() == 3 && encode(blk.transfers[0]) == encode(spend) && encode(blk.transfers[1]) == encode(overspend) &&
                    encode(blk.transfers[2]) == encode(t),
                "the spend, the second spend (refused) and the funded transfer (all one piece, in order of arrival) are included; the gap is not");
        require(blk.refused == std::vector<RefusalMark>{{RefusedSection::Transfers, 1}}, "the second spend is marked refused");
        require(e.lastRefusals().size() == 1 && e.lastRefusals()[0].first == sha3(encode(overspend)) &&
                    e.lastRefusals()[0].second.find("insufficient balance") != std::string::npos,
                "the reason is known to the engine that applied it");
    }
    require(e.nonce(A.address) == 2 && e.nonce(B.address) == 2, "the gap changes nothing; the refusal uses B's nonce");
    require(e.balance(B.address, b_fee) == *b_before.sub(Amount(1)) && e.balance(B.address, b_asset) == Amount{},
            "the refusal pays only its fee: " + b_before.str() + " -> " + e.balance(B.address, b_fee).str());
    {   // Replay checks the marks: a refused transfer unmarked, or a good one marked, makes the block invalid.
        auto unmarked = e.blocks();
        unmarked.back().refused.clear();  // the second spend then fails as an ordinary transfer
        require(!Engine::replay(policy, unmarked, error) && error.find("invalid transfer in block") != std::string::npos,
                "an unmarked refusal is invalid: " + error);
        auto wrong = e.blocks();
        wrong.back().refused = {{RefusedSection::Transfers, 0}, {RefusedSection::Transfers, 1}};  // the good spend marked
        require(!Engine::replay(policy, wrong, error) && error.find("marked refused applies") != std::string::npos,
                "a marked good transfer is invalid: " + error);
        auto beyond = e.blocks();
        beyond.back().refused = {{RefusedSection::Transfers, 2}, {RefusedSection::Banks, 0}};
        require(!Engine::replay(policy, beyond, error) && error.find("names no transaction") != std::string::npos,
                "a mark beyond the lists is invalid: " + error);
        Block copy;
        require(decode(encode(e.blocks().back()), copy, Limits{}, error) && copy.refused == e.blocks().back().refused,
                "the marks survive encoding: " + error);
    }

    // Replay with transfers; a tampered transfer amount is detected.
    auto replayed = Engine::replay(policy, e.blocks(), error);
    require(replayed && replayed->stateRoot() == e.stateRoot() && replayed->tip() == e.tip() && replayed->assets() == e.assets(),
            "replay with transfers: " + error);
    auto tampered = e.blocks();
    for (auto& blk : tampered)
        if (!blk.transfers.empty()) { blk.transfers[0].outputs[0].amount = Amount(11); break; }
    require(!Engine::replay(policy, tampered, error), "tampered transfer detected (signature)");
    std::cout << "transfers: PASS (" << checks << " checks)\n";
}

void distributionTests() {
    TestPolicy policy;
    policy.epoch_length = 10;
    std::vector<Miner> payouts(3);
    Genesis genesis;
    for (auto& p : payouts) genesis.validators.push_back(makeValidator(policy.network_id, p));
    {   // a broken binding is refused
        Genesis bad = genesis;
        bad.validators[0].payout_signature[3] ^= 1;
        bool threw = false;
        try { Engine x(policy, bad); } catch (const std::invalid_argument&) { threw = true; }
        require(threw, "invalid validator binding refused");
    }
    const std::vector<Miner> miners{newMiner(), newMiner()};
    Engine e(policy, genesis);
    require(e.blocks()[0].header.validator_epoch_digest == e.blocks()[2 - 1].header.validator_epoch_digest,
            "validator set digest in headers");
    std::vector<Address> order;
    for (const auto& v : e.validators()) order.push_back(v.payout_address);
    require(std::is_sorted(order.begin(), order.end()), "validators in payout-address order");
    // Mine through the first epoch (height 10) and check that validators get no share of issuance (D8).
    while (e.height() < 10) mineOne(e, miners);
    for (std::size_t i = 0; i < e.blocks().size(); ++i) {
        const auto& blk = e.blocks()[i];
        if (!blk.prime) continue;
        const Integer& p = blk.prime->prime;
        for (const auto& payout : order) require(e.balance(payout, p) == Amount{}, "no validator share of the reward");
        // The Fed tax (parameter 92, 5%): 50,000 of the prime's 1,000,000 to the Fed fund, the rest to the miners.
        Amount all = e.balance(fedFundAddress(), p);
        require(all == Amount(50000), "the Fed fund gets 5% of every main reward");
        for (const auto& m : miners) all = *all.add(e.balance(m.address, p));
        require(all == Amount(1000000) && e.assets().issued(AssetId::main(p)) == Amount(1000000), "the tax is part of the issue, not on top");
    }
    // Fees go to the Fed fund at the end of an epoch (one purse, 2026-12-27), not to the validators.
    const Miner& A = miners[0];
    const Integer asset = assetWith(e, A, 100);
    std::vector<Amount> before;
    for (const auto& a : order) before.push_back(e.balance(a, asset));
    const Amount fund_before = e.balance(fedFundAddress(), asset);
    std::string error;
    require(e.submitTransfer(makeTransfer(e, A, {{asset, Amount(17)}}, {{asset, Amount(10), miners[1].address}}, asset, 7, 1), error),
            "fee transfer: " + error);
    mineOne(e, miners);
    require(e.feePoolBalance(asset) == Amount(7), "fee accumulates until the epoch ends");
    while (e.height() < 20) mineOne(e, miners);
    require(e.feePoolBalance(asset) == Amount{}, "fee pool emptied");
    for (std::size_t k = 0; k < order.size(); ++k)
        require(e.balance(order[k], asset) == before[k], "validators receive no fees");
    require(e.balance(fedFundAddress(), asset) == *fund_before.add(Amount(7)), "the fee of 7 reached the Fed fund");
    auto replayed = Engine::replay(policy, genesis, e.blocks(), error);
    require(replayed && replayed->stateRoot() == e.stateRoot(), "replay with distributions: " + error);
    require(!Engine::replay(policy, Genesis{}, e.blocks(), error), "replay under a different validator set fails");
    std::cout << "distribution: PASS (" << checks << " checks)\n";
}

void flipByte(const std::string& path, std::uintmax_t offset) {
    std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
    f.seekg(static_cast<std::streamoff>(offset));
    char c = 0;
    f.get(c);
    f.seekp(static_cast<std::streamoff>(offset));
    f.put(static_cast<char>(c ^ 0x5a));
}

void persistenceTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-store-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const fs::path root(tmpl);
    TestPolicy policy;
    policy.snapshot_interval = 7;
    policy.epoch_length = 5;
    std::vector<Miner> payouts(3);
    Genesis genesis;
    for (auto& p : payouts) genesis.validators.push_back(makeValidator(policy.network_id, p));
    const std::vector<Miner> miners{newMiner(), newMiner()};
    const std::string dir = (root / "chain").string();
    std::string error;
    Hash256 tip{}, state{};
    std::uint64_t height = 0;
    {
        auto e = Engine::open(dir, policy, genesis, error);
        require(e.has_value(), "create store: " + error);
        mineTo(*e, 300, miners);
        const Miner& A = miners[0];
        const Integer asset = assetWith(*e, A, 100);
        require(e->submitTransfer(makeTransfer(*e, A, {{asset, Amount(30)}}, {{asset, Amount(29), miners[1].address}}, asset, 1, 1), error),
                "transfer: " + error);
        mineOne(*e, miners);
        tip = e->tip(); state = e->stateRoot(); height = e->height();
    }
    require(fs::exists(dir + "/state/data.mdb") && !fs::exists(dir + "/snapshot.dat"), "state store written, no snapshot");
    const std::string behind = (root / "behind").string();
    fs::copy(dir, behind, fs::copy_options::recursive);  // the chain and its state at `height`
    {
        auto e = Engine::open(dir, policy, genesis, error);
        require(e && e->tip() == tip && e->stateRoot() == state && e->height() == height, "reopen identical: " + error);
        require(e->blocks().size() == 1 && e->blocks().back().header.height == height, "reopen replays nothing: the state store is at the tip");
        mineOne(*e, miners);  // appending continues after reopen
        mineOne(*e, miners);
        tip = e->tip(); state = e->stateRoot(); height = e->height();
    }
    {
        auto e = Engine::open(dir, policy, genesis, error);
        require(e && e->tip() == tip && e->stateRoot() == state, "reopen after continuing: " + error);
    }
    {   // C2: blocks in the block file after the committed state (a crash between append and commit) are replayed.
        const std::string c2 = (root / "c2-tail").string();
        fs::copy(dir, c2, fs::copy_options::recursive);
        fs::remove_all(c2 + "/state");
        fs::copy(behind + "/state", c2 + "/state", fs::copy_options::recursive);
        auto e = Engine::open(c2, policy, genesis, error);
        require(e && e->tip() == tip && e->stateRoot() == state && !e->blocks().empty(), "C2: the tail is replayed: " + error);
    }
    {   // C5: a deleted state store is rebuilt from the block file.
        const std::string c5 = (root / "c5-rebuild").string();
        fs::copy(dir, c5, fs::copy_options::recursive);
        fs::remove_all(c5 + "/state");
        auto e = Engine::open(c5, policy, genesis, error);
        require(e && e->tip() == tip && e->stateRoot() == state, "C5: rebuilt from the blocks: " + error);
    }
    {   // C6: a state store ahead of the block file is refused, with what to do.
        const std::string c6 = (root / "c6-ahead").string();
        fs::copy(behind, c6, fs::copy_options::recursive);
        fs::remove_all(c6 + "/state");
        fs::copy(dir + "/state", c6 + "/state", fs::copy_options::recursive);
        require(!Engine::open(c6, policy, genesis, error) && error.find("ahead of the block file") != std::string::npos,
                "C6: state ahead of the blocks refused: " + error);
    }
    // Interrupted append: an incomplete final frame is dropped, the chain is unchanged.
    const auto size = fs::file_size(dir + "/blocks.dat");
    { std::ofstream f(dir + "/blocks.dat", std::ios::app | std::ios::binary); f.write("\x64\0\0\0\0\0\0\0partial", 15); }
    {
        auto e = Engine::open(dir, policy, genesis, error);
        require(e && e->tip() == tip && fs::file_size(dir + "/blocks.dat") == size, "incomplete final frame dropped: " + error);
    }
    // A damaged complete frame (with the state store deleted, so the frame is read), a different genesis: refused.
    const std::string copy1 = (root / "c1").string();
    fs::copy(dir, copy1, fs::copy_options::recursive);
    fs::remove_all(copy1 + "/state");
    flipByte(copy1 + "/blocks.dat", size - 40);
    require(!Engine::open(copy1, policy, genesis, error) && error.find("corrupt") != std::string::npos,
            "damaged block frame refused: " + error);
    {   // `verify`: a healthy store passes; a balance record changed on disk behind the trees' back is found.
        const std::string bad = (root / "tampered").string();
        fs::copy(dir, bad, fs::copy_options::recursive);
        {
            auto e = Engine::open(dir, policy, genesis, error);
            require(e && e->verifyState(error), "verify passes on a healthy store: " + error);
        }
        {
            auto backend = state::openLmdb(bad + "/state", 1ull << 30, error);
            require(backend != nullptr, "open the copy's state: " + error);
            state::StateView v(backend);
            std::optional<std::pair<Bytes, Bytes>> first;
            v.scanPrefix(state::Table::Balances, {}, [&](const Bytes& k, const Bytes& val) {
                if (val.size() > 3) first.emplace(k, val);
                return !first;
            });
            require(first.has_value(), "a balance record");
            first->second.back() ^= 0x01;  // the last byte of its last entry
            v.put(state::Table::Balances, first->first, first->second);
            v.commit();
        }
        auto e = Engine::open(bad, policy, genesis, error);
        require(e && !e->verifyState(error) && error.find("tree 1") != std::string::npos, "verify finds the changed record: " + error);
    }
    {   // An inner node of the balances tree damaged on disk: found by verify (outside review, finding 1).
        const std::string bad = (root / "inner").string();
        fs::copy(dir, bad, fs::copy_options::recursive);
        {
            auto backend = state::openLmdb(bad + "/state", 1ull << 30, error);
            require(backend != nullptr, "open the copy's state: " + error);
            state::StateView v(backend);
            require(state::treeSize(v, state::TreeId::Balances) > 2, "a balances tree with inner nodes");
            Bytes key{static_cast<std::uint8_t>(state::TreeId::Balances), 1};
            state::appendU64(key, 0);
            auto node = v.get(state::Table::Tree, key);
            require(node.has_value(), "inner node (1, 0)");
            (*node)[0] ^= 0x01;
            v.put(state::Table::Tree, key, *node);
            v.commit();
        }
        auto e = Engine::open(bad, policy, genesis, error);
        require(e && !e->verifyState(error) && error.find("level 1") != std::string::npos, "verify finds the damaged inner node: " + error);
    }
    {   // State store design section 10: the fast start check and the background scrub.
        auto scrubPass = [&](Engine& e, std::string& why) {  // one full pass, in small slices
            for (int i = 0; i < 1000000; ++i) {
                bool done = false;
                if (!e.scrubStep(0, done, why)) return false;
                if (done) return true;
            }
            why = "the pass did not end";
            return false;
        };
        auto damaged = [&](const std::string& name, const std::function<void(state::StateView&)>& change) {
            const std::string bad = (root / name).string();
            fs::copy(dir, bad, fs::copy_options::recursive);
            if (change) {
                auto backend = state::openLmdb(bad + "/state", 1ull << 30, error);
                require(backend != nullptr, "open the copy's state: " + error);
                state::StateView v(backend);
                change(v);
                v.commit();
            }
            return bad;
        };
        {   // healthy: the start check passes, a pass ends without damage and counts itself
            auto e = Engine::open(dir, policy, genesis, error);
            require(e && e->verifyTip(error), "start check on a healthy store: " + error);
            require(scrubPass(*e, error) && e->scrubPosition().passes == 1 && e->scrubPosition().phase == 0,
                    "a scrub pass over a healthy store: " + error);
            require(scrubPass(*e, error) && e->scrubPosition().passes == 2, "a second pass: " + error);
        }
        {   // a balance record changed behind the trees' back: the start check cannot see it, the scrub does
            const std::string bad = damaged("scrub-record", [&](state::StateView& v) {
                std::optional<std::pair<Bytes, Bytes>> first;
                v.scanPrefix(state::Table::Balances, {}, [&](const Bytes& k, const Bytes& val) {
                    if (val.size() > 3) first.emplace(k, val);
                    return !first;
                });
                require(first.has_value(), "a balance record");
                first->second.back() ^= 0x01;
                v.put(state::Table::Balances, first->first, first->second);
            });
            auto e = Engine::open(bad, policy, genesis, error);
            require(e && e->verifyTip(error), "start check passes (the record is off the tops): " + error);
            require(!scrubPass(*e, error) && error.find("tree 1") != std::string::npos, "the scrub finds the record: " + error);
        }
        {   // an inner node: found by the scrub
            const std::string bad = damaged("scrub-inner", [&](state::StateView& v) {
                require(state::treeSize(v, state::TreeId::Balances) > 2, "a balances tree with inner nodes");
                Bytes key{static_cast<std::uint8_t>(state::TreeId::Balances), 1};
                state::appendU64(key, 0);
                auto node = v.get(state::Table::Tree, key);
                require(node.has_value(), "inner node (1, 0)");
                (*node)[0] ^= 0x01;
                v.put(state::Table::Tree, key, *node);
            });
            auto e = Engine::open(bad, policy, genesis, error);
            require(e && e->verifyTip(error), "start check passes (an inner node): " + error);
            require(!scrubPass(*e, error) && error.find("level 1") != std::string::npos, "the scrub finds the inner node: " + error);
        }
        {   // a tree's top node: refused by the start check
            const std::string bad = damaged("scrub-top", [&](state::StateView& v) {
                std::uint64_t width = state::treeSize(v, state::TreeId::Balances);
                std::uint8_t level = 0;
                for (; width > 1; ++level) width = (width + 1) / 2;
                Bytes key{static_cast<std::uint8_t>(state::TreeId::Balances), level};
                state::appendU64(key, 0);
                auto node = v.get(state::Table::Tree, key);
                require(node.has_value(), "the top node");
                (*node)[5] ^= 0x01;
                v.put(state::Table::Tree, key, *node);
            });
            auto e = Engine::open(bad, policy, genesis, error);
            require(e && !e->verifyTip(error) && error.find("state root") != std::string::npos, "start check refuses a damaged top: " + error);
        }
        {   // an index entry without its record (holdings), and an open-pool entry without a pool
            const std::string bad = damaged("scrub-holding", [&](state::StateView& v) {
                Bytes key{3, 'z', 'z', 'z'};
                state::appendU64(key, 0);
                key.push_back(1);
                key.push_back(7);
                for (int i = 0; i < 4; ++i) key.push_back(0);
                v.put(state::Table::Holdings, key, {});
            });
            auto e = Engine::open(bad, policy, genesis, error);
            require(e && !scrubPass(*e, error) && error.find("holdings") != std::string::npos, "the scrub finds a stray holding: " + error);
            require(!e->verifyState(error), "verify finds it too");
            const std::string bad2 = damaged("scrub-pool", [&](state::StateView& v) {
                Bytes key;
                state::appendU64(key, 0);
                key.push_back(2);  // q = 65521: no pool on this short chain
                key.push_back(0xff);
                key.push_back(0xf1);
                for (int i = 0; i < 4; ++i) key.push_back(0);
                v.put(state::Table::PoolsOpen, key, {});
            });
            auto e2 = Engine::open(bad2, policy, genesis, error);
            require(e2 && !scrubPass(*e2, error) && error.find("open pools") != std::string::npos, "the scrub finds a stray open pool: " + error);
        }
        {   // a damaged early block frame: opening trusts the index (it checks the last frame), the scrub reads them all
            const std::string bad = damaged("scrub-frame", nullptr);
            Bytes idx;
            {
                std::ifstream in(bad + "/blocks.idx", std::ios::binary);
                idx.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
            }
            std::uint64_t offset = 0;
            for (int i = 7; i >= 0; --i) offset = (offset << 8) | idx.at(8 * 3 + static_cast<std::size_t>(i));  // frame 3
            flipByte(bad + "/blocks.dat", offset + 20);
            auto e = Engine::open(bad, policy, genesis, error);
            require(e && e->verifyTip(error), "opens (frame 3 is not read): " + error);
            require(!scrubPass(*e, error) && error.find("frame 3") != std::string::npos, "the scrub finds the damaged frame: " + error);
        }
    }
    {   // A damaged length field in an early block frame is refused, and nothing is cut (finding 5).
        const std::string bad = (root / "length").string();
        fs::copy(dir, bad, fs::copy_options::recursive);
        fs::remove_all(bad + "/state");
        fs::remove(bad + "/blocks.idx");  // so opening scans the whole file
        Bytes idx;
        {
            std::ifstream in(dir + "/blocks.idx", std::ios::binary);
            idx.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        }
        std::uint64_t offset = 0;
        for (int i = 7; i >= 0; --i) offset = (offset << 8) | idx.at(8 * 3 + static_cast<std::size_t>(i));  // frame 3
        const auto before = fs::file_size(bad + "/blocks.dat");
        {
            std::fstream f(bad + "/blocks.dat", std::ios::in | std::ios::out | std::ios::binary);
            f.seekp(static_cast<std::streamoff>(offset + 6));
            f.put(static_cast<char>(0x7f));  // the length becomes about 2^55
        }
        require(!Engine::open(bad, policy, genesis, error) && error.find("corrupt") != std::string::npos &&
                    fs::file_size(bad + "/blocks.dat") == before,
                "a damaged length is refused and the file is not cut: " + error);
    }
    require(!Engine::open(dir, policy, Genesis{}, error), "different validator set refused");
    Policy other = policy;
    other.reward_micro_units = 2000000;
    require(!Engine::open(dir, other, genesis, error), "different policy refused");
    fs::remove_all(root);
    std::cout << "persistence: PASS (" << checks << " checks)\n";
}

// State store crash points C1-C4 (docs/state-store-design.md section 5): a child mines blocks with transfers
// into a persistent engine; the parent kills it with SIGKILL at a random moment (building a block, between
// the block file append and the state commit, during the commit, after it), reopens the chain and checks it
// is exactly the in-memory replay of its block file (the reference backend, every block's root compared).
void persistenceCrashTests(std::uint64_t rounds) {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-crash-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const fs::path root(tmpl);
    TestPolicy policy;
    policy.snapshot_interval = 5;  // trims the in-memory blocks often
    policy.epoch_length = 5;       // fee pools are paid out often
    std::vector<Miner> payouts(3);
    Genesis genesis;
    for (auto& p : payouts) genesis.validators.push_back(makeValidator(policy.network_id, p));
    const std::vector<Miner> miners{newMiner(), newMiner()};
    const std::string dir = (root / "chain").string();
    std::mt19937_64 rng(0xc4a5u);
    std::uint64_t tails = 0, at_tip = 0, last_height = 0, transfers = 0;
    for (std::uint64_t round = 0; round < rounds; ++round) {
        const pid_t child = ::fork();
        require(child >= 0, "fork");
        if (child == 0) {
            try {
                std::string error;
                auto e = Engine::open(dir, policy, genesis, error);
                if (!e) _exit(3);
                for (std::uint64_t n = 0;; ++n) {
                    mineOne(*e, miners);
                    if (e->height() > 40 && n % 2 == 0) {  // transfers: balances, the fee pool and nonces change
                        const Miner& from = miners[n % 4 == 0 ? 0 : 1];
                        const Miner& to = miners[n % 4 == 0 ? 1 : 0];
                        try {
                            const Integer asset = assetWith(*e, from, 100);
                            e->submitTransfer(makeTransfer(*e, from, {{asset, Amount(20)}}, {{asset, Amount(19), to.address}}, asset, 1,
                                                           e->nonce(from.address) + 1),
                                              error);
                        } catch (const std::exception&) {
                        }
                    }
                }
            } catch (...) {
                _exit(4);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(round == 0 ? 3000 : 20 + rng() % 400));
        ::kill(child, SIGKILL);
        int status = 0;
        ::waitpid(child, &status, 0);
        require(WIFSIGNALED(status), "the child was still mining when killed (exit " + std::to_string(WEXITSTATUS(status)) + ")");
        std::string error;
        auto e = Engine::open(dir, policy, genesis, error);
        require(e.has_value(), "reopen after kill " + std::to_string(round) + ": " + error);
        require(e->height() >= last_height, "never behind an earlier reopen");
        last_height = e->height();
        (e->blocks().size() > 1 ? tails : at_tip) += 1;  // more than the tip block: blocks after the commit were replayed (C2)
        const Hash256 tip = e->tip(), state = e->stateRoot();
        e.reset();
        std::vector<Block> blocks;
        {
            Store store;
            require(store.open(dir, error), "store: " + error);
            for (std::uint64_t i = 0; i < store.blockCount(); ++i) {
                Bytes raw;
                Block b;
                require(store.read(i, raw, error) && decode(raw, b, policy.limits, error), "read block");
                blocks.push_back(std::move(b));
            }
        }
        auto reference = Engine::replay(policy, genesis, blocks, error);  // memory backend; each block re-derived
        require(reference && reference->tip() == tip && reference->stateRoot() == state,
                "round " + std::to_string(round) + ": the reopened chain equals its in-memory replay: " + error);
        transfers = reference->nonce(miners[0].address) + reference->nonce(miners[1].address);
    }
    require(transfers > rounds, "transfers were included");
    fs::remove_all(root);
    std::cout << "persistence crash: " << rounds << " kills up to height " << last_height << "; " << tails
              << " reopened with a block file tail replayed, " << at_tip << " at the tip; " << transfers
              << " transfers; each equal to the in-memory replay ("
              << checks << " checks)\n";
}

// State store stage 7: a long run into a persistent engine (blocks, the state store), with a transfer in
// every block (random assets, to existing and new addresses), reporting time per block, the program's
// own memory (RssAnon), mapped file pages (RssFile) and the files' sizes. Resumes from `dir`.
// Not a ctest entry: primechain-next-tests longrun DIR HEIGHT [EVERY]
double seconds() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
std::uint64_t statusKiB(const std::string& field) {
    std::ifstream status("/proc/self/status");
    std::string key;
    std::uint64_t value = 0;
    while (status >> key) {
        if (key == field) { status >> value; return value; }
        status.ignore(1 << 10, '\n');
    }
    return 0;
}
void longRun(const std::string& dir, std::uint64_t target, std::uint64_t every) {
    namespace fs = std::filesystem;
    TestPolicy policy;
    policy.network_id = "longrun";
    std::vector<Miner> payouts(3);
    Genesis genesis;
    for (auto& p : payouts) genesis.validators.push_back(makeValidator(policy.network_id, p));
    std::string error;
    // The validators are new on every start, so a resumed run must use the genesis it began with.
    const std::string gfile = dir + ".genesis";
    if (fs::exists(gfile)) {
        std::ifstream in(gfile, std::ios::binary);
        Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        Reader r(raw, 1 << 20);
        std::uint64_t n = 0;
        require(r.varint(n), "genesis file");
        genesis.validators.assign(n, {});
        for (auto& v : genesis.validators) {
            Bytes b;
            require(r.bytes(b, 1 << 20) && decode(b, v, policy.limits, error), "genesis record: " + error);
        }
    } else {
        Writer w;
        w.varint(genesis.validators.size());
        for (const auto& v : genesis.validators) w.bytes(encode(v));
        std::ofstream out(gfile, std::ios::binary);
        out.write(reinterpret_cast<const char*>(w.data().data()), static_cast<std::streamsize>(w.data().size()));
    }
    const double t_open = seconds();
    auto e = Engine::open(dir, policy, genesis, error);
    require(e.has_value(), "open: " + error);
    std::cout << "open at height " << e->height() << " in " << seconds() - t_open << " s, RssAnon " << statusKiB("RssAnon:")
              << " KiB" << std::endl;
    const std::vector<Miner> miners{newMiner(), newMiner()};
    std::vector<Address> receivers;
    std::mt19937_64 rng(e->height());
    double t0 = seconds();
    std::uint64_t h0 = e->height(), sent = 0, refused = 0;
    auto bytesOf = [&](const std::string& path) {
        std::error_code ec;
        const auto n = fs::file_size(path, ec);
        return ec ? 0 : static_cast<std::uint64_t>(n);
    };
    while (e->height() < target) {
        mineOne(*e, miners);
        const std::uint64_t h = e->height();
        if (h > 60 && !std::getenv("LONGRUN_NO_TRANSFERS")) {  // a transfer: a random asset the miner holds, to three receivers (a new one every 10th block)
            const Miner& from = miners[h % 2];
            const bool fixed = std::getenv("LONGRUN_FIXED") != nullptr;  // same asset and receivers: no new keys
            if ((!fixed && h % 10 == 0) || receivers.size() < 3) receivers.push_back(newMiner().address);
            const std::uint64_t frontier = e->chainFrontier().get_ui();
            for (int tries = 0; tries < 8; ++tries) {
                const Integer asset(fixed ? Integer(5) : Integer(nextPrime(5 + rng() % (frontier - 5))));
                if (asset > frontier || e->balance(from.address, asset) < Amount(100)) continue;
                std::vector<TransferOutput> outs;
                for (int k = 0; k < 3; ++k) outs.push_back({asset, Amount(1 + rng() % 20), receivers[rng() % receivers.size()]});
                Amount total;
                for (const auto& o : outs) total = *total.add(o.amount);
                const Transfer t = makeTransfer(*e, from, {{asset, *total.add(Amount(1))}}, outs, asset, 1, e->nonce(from.address) + 1);
                (e->submitTransfer(t, error) ? sent : refused) += 1;
                break;
            }
        }
        if (h % every == 0 || h == target) {
            const double t1 = seconds();
            std::cout << "height " << h << " ms_per_block " << (h > h0 ? 1000.0 * (t1 - t0) / static_cast<double>(h - h0) : 0.0)
                      << " rss_anon_kb " << statusKiB("RssAnon:") << " rss_file_kb " << statusKiB("RssFile:") << " hwm_kb "
                      << statusKiB("VmHWM:") << " malloc_used_kb " << mallinfo2().uordblks / 1024 << " malloc_free_kb "
                      << mallinfo2().fordblks / 1024 << " blocks_mb " << bytesOf(dir + "/blocks.dat") / 1000000 << " state_mb "
                      << bytesOf(dir + "/state/data.mdb") / 1000000 << " transfers " << sent << " refused " << refused
                      << " receivers " << receivers.size() << std::endl;
            t0 = t1;
            h0 = h;
        }
    }
    double tv = seconds();  // the state part alone is what a validator runs at every start
    require(e->verifyState(error), "state verify at the end: " + error);
    std::cout << "state verify ok at height " << e->height() << " in " << seconds() - tv << " s" << std::endl;
    tv = seconds();
    require(e->verifyState(error, true), "verify at the end: " + error);
    std::cout << "verify ok at height " << e->height() << " in " << seconds() - tv << " s" << std::endl;
}

// State store design section 10, measured on a long-run directory (it must have finished: its genesis file
// is next to it): the start check, then one full scrub pass in 10 ms slices back to back (the work alone;
// a validator spreads it at scrub_budget_percent). Not a ctest entry: primechain-next-tests scrub_bench DIR [SECONDS]
void scrubBench(const std::string& dir, double limit_s) {
    namespace fs = std::filesystem;
    TestPolicy policy;
    policy.network_id = "longrun";
    Genesis genesis;
    std::string error;
    {
        std::ifstream in(dir + ".genesis", std::ios::binary);
        require(in.good(), "the long run's genesis file " + dir + ".genesis");
        Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        Reader r(raw, 1 << 20);
        std::uint64_t n = 0;
        require(r.varint(n), "genesis file");
        genesis.validators.assign(n, {});
        for (auto& v : genesis.validators) {
            Bytes b;
            require(r.bytes(b, 1 << 20) && decode(b, v, policy.limits, error), "genesis record: " + error);
        }
    }
    double t = seconds();
    auto e = Engine::open(dir, policy, genesis, error);
    require(e.has_value(), "open: " + error);
    const double open_s = seconds() - t;
    t = seconds();
    require(e->verifyTip(error), "start check: " + error);
    std::cout << "height " << e->height() << ": open " << open_s << " s, start check " << 1000.0 * (seconds() - t)
              << " ms, RssAnon " << statusKiB("RssAnon:") << " KiB" << std::endl;
    const double start = seconds();
    double longest = 0, phase_start = start;
    std::uint64_t slices = 0;
    int phase = e->scrubPosition().phase;
    for (bool done = false; !done && seconds() - start < limit_s;) {
        const double s0 = seconds();
        require(e->scrubStep(10, done, error), "scrub: " + error);
        longest = std::max(longest, seconds() - s0);
        ++slices;
        if (e->scrubPosition().phase != phase || done) {
            std::cout << "  phase " << phase << " " << seconds() - phase_start << " s" << std::endl;
            phase = e->scrubPosition().phase;
            phase_start = seconds();
        }
    }
    const double work = seconds() - start;
    std::cout << "scrub pass: " << work << " s of work in " << slices << " slices, longest slice " << 1000.0 * longest
              << " ms; at 5% about " << work * 20 / 3600 << " h per pass; RssAnon " << statusKiB("RssAnon:")
              << " KiB, VmHWM " << statusKiB("VmHWM:") << " KiB" << std::endl;
}

// ---------------------------------------------------------------- B3.1: parameter table (D20)
struct Val {
    Miner consensus;
    Miner payout;
    ValidatorRecord record;
};
Val newVal(const std::string& network_id) {
    Val v{newMiner(), newMiner(), {}};
    v.record.consensus_key = v.consensus.key.public_key;
    v.record.payout_address = v.payout.address;
    v.record.payout_key = v.payout.key.public_key;
    const Bytes payload = validatorBindingPayload(network_id, v.record);
    v.record.consensus_signature = sign(v.consensus, payload);
    v.record.payout_signature = sign(v.payout, payload);
    return v;
}
std::uint32_t pid(Param p) { return static_cast<std::uint32_t>(p); }

// One block with ranges by `ranger` and the prime by `finder` (distinct roles, so rewards are visible).
Block mineBlock(Engine& e, const Miner& ranger, const Miner& finder) {
    std::string error;
    const std::uint64_t p = nextPrime(e.chainFrontier().get_ui());
    submit(e, makeRange(e, ranger, e.chainFrontier().get_ui() + 1, p - 1));
    while (e.decideNextRange()) {}
    auto b = e.closeBlock(makePrime(e, finder, p), error);
    require(b.has_value(), "block: " + error);
    return *b;
}

void parameterTests() {
    std::string error;
    // 1. The table: every default within its bounds, ids unique, genesis checked.
    {
        std::set<std::uint32_t> ids;
        for (const auto& s : parameterSpecs()) {
            require(ids.insert(pid(s.id)).second, "unique parameter id");
            require(s.min <= s.start && s.start <= s.max, std::string("default within bounds: ") + s.name);
        }
        require(checkParameters(defaultParameters()).empty(), "defaults pass");
        {  // B3.6: a ring batch must hold a certificate at its limit plus 512 bytes
            ParameterValues v = defaultParameters();
            v[pid(Param::RingBatchBytes)] = v[pid(Param::CertificateBytes)] + 511;
            require(!checkParameters(v).empty(), "batch limit below certificate limit + 512 refused");
            v[pid(Param::RingBatchBytes)] = v[pid(Param::CertificateBytes)] + 512;
            require(checkParameters(v).empty(), "batch limit = certificate limit + 512 accepted");
        }
        {  // Bank drill fix 2: a minimum in P must be reachable with 0.45 P holdings within its asset limit.
            ParameterValues v = defaultParameters();
            v[pid(Param::FxMinSample)] = 115200000;
            v[pid(Param::MinFedLoan)] = 115200000;
            v[pid(Param::RingDeposit)] = 450000 - 2 * v[pid(Param::MinFee)];
            require(checkParameters(v).empty(), "minimums at 256 x 0.45 P (one asset for the ring deposit and fee) accepted");
            v[pid(Param::FxMinSample)] = 115200001;
            require(checkParameters(v).find("parameter 88") != std::string::npos, "[88] above 115.2 P refused");
            v[pid(Param::FxMinSample)] = 115200000;
            v[pid(Param::MinFedLoan)] = 115200001;
            require(checkParameters(v).find("parameter 49") != std::string::npos, "smallest Fed loan above 115.2 P refused");
            v[pid(Param::MinFedLoan)] = 115200000;
            v[pid(Param::MinFee)] += 1;
            require(checkParameters(v).find("ring deposit") != std::string::npos, "ring deposit plus fee above 0.45 P refused");
        }
        TestPolicy bad;
        bad.parameters[pid(Param::MaxRangeComposites)] = 1025;
        bool threw = false;
        try { Engine x(bad); } catch (const std::invalid_argument&) { threw = true; }
        require(threw, "genesis out of bounds refused");
        TestPolicy unknown;
        unknown.parameters[999] = 1;
        threw = false;
        try { Engine x(unknown); } catch (const std::invalid_argument&) { threw = true; }
        require(threw, "unknown genesis parameter refused");
        TestPolicy shares;
        shares.parameters[pid(Param::RingUpstreamShareBp)] = 9000;
        threw = false;
        try { Engine x(shares); } catch (const std::invalid_argument&) { threw = true; }
        require(threw, "ring shares above 100% refused");
    }

    TestPolicy policy;
    policy.min_fee_micro_units = 1;
    policy.governance_notice = 3;
    policy.epoch_length = 1000;
    policy.parameters[pid(Param::CurveWorkBits)] = 32;  // voting every parameter up turns curve work on, at 33 bits
    std::vector<Val> vals;
    Genesis genesis;
    for (int i = 0; i < 3; ++i) {
        vals.push_back(newVal(policy.network_id));
        genesis.validators.push_back(vals.back().record);
    }
    const Miner R = newMiner(), F = newMiner();
    std::uint64_t sequence = 0;
    auto proposal = [&](const Engine& e, std::vector<ParameterChange> changes) {
        GovernanceProposal p;
        p.network_id = policy.network_id;
        p.kind = GovernanceKind::ParamChange;
        p.changes = std::move(changes);
        p.effective_height = 0;
        p.expiry_height = e.height() + 50;
        p.sequence = ++sequence;
        p.validator_set_digest = e.validatorSetDigest();
        return p;
    };
    auto vote = [&](Engine& e, const GovernanceProposal& p, std::initializer_list<int> who) {
        bool ok = true;
        for (int i : who) {
            GovernanceTx t;
            t.kind = GovernanceTxKind::Vote;
            t.proposal = p;
            t.signer_key = vals[i].consensus.key.public_key;
            t.signature = sign(vals[i].consensus, governanceSigningPayload(t));
            std::string why;
            ok &= e.submitGovernance(t, why);
        }
        return ok;
    };
    // The order in which the engine finds the validators (for rewards) is not needed here.

    // 2. Every parameter can be voted and takes effect exactly after the notice.
    {
        Engine e(policy, genesis);
        mineTo(e, 200, {R, F});
        const std::uint64_t h = e.height() + 1;  // the block that includes the votes
        std::map<std::uint32_t, u128> want;
        for (const auto& s : parameterSpecs()) {
            const u128 old = e.parameter(s.id);
            const u128 next = old < s.max ? old + 1 : old - 1;
            want[pid(s.id)] = next;
            require(vote(e, proposal(e, {{pid(s.id), old, next}}), {0, 1}), std::string("vote accepted: ") + s.name);
        }
        mineBlock(e, R, F);
        require(e.height() == h && e.scheduledChanges() == parameterSpecs().size(), "every change scheduled at quorum");
        const std::uint64_t effective = h + policy.governance_notice;
        while (e.height() + 1 < effective) mineBlock(e, R, F);
        for (const auto& s : parameterSpecs())
            require(e.parameterAt(s.id, effective - 1) != want[pid(s.id)] && e.parameter(s.id) == want[pid(s.id)],
                    std::string("in force exactly from inclusion + notice: ") + s.name);
        require(e.parameters().changeCount() == parameterSpecs().size(), "one history entry per change");
        for (const auto& s : parameterSpecs())
            require(e.parameterAt(s.id, 1) == defaultParameters().at(pid(s.id)) || pid(s.id) == pid(Param::GovernanceNotice) ||
                        pid(s.id) == pid(Param::EpochLength) || pid(s.id) == pid(Param::MinFee) ||
                        pid(s.id) == pid(Param::CurveWorkBits),
                    "past values unchanged");
        require(e.parameterAt(Param::GovernanceNotice, 1) == 3 && e.parameterAt(Param::EpochLength, 1) == 1000 && e.parameterAt(Param::MinFee, 1) == 1, "genesis values kept");
        // R6 rule 4: a ring takes its terms from the table in force at its opening block (B3.3).
        require(e.ringTermsAt(effective - 1).prime_value == 100000 && e.ringTermsAt(effective).prime_value == 100001 &&
                    e.ringTermsAt(effective).upstream_bp == e.parameter(Param::RingUpstreamShareBp),
                "ring terms follow the table, never retroactively");
        const auto& b = e.blocks();
        require(b[effective - 2].header.policy_digest == parametersDigest(e.parameters().valuesAt(effective - 1)) &&
                    b[effective - 2].header.policy_digest != parametersDigest(e.parameters().valuesAt(effective)),
                "header digest names the table of its own block");
        mineBlock(e, R, F);
        require(e.blocks().back().header.policy_digest == parametersDigest(e.parameters().valuesAt(effective)), "new digest from H");
        auto replayed = Engine::replay(policy, genesis, e.blocks(), error);
        require(replayed && replayed->stateRoot() == e.stateRoot() && replayed->tip() == e.tip() &&
                    replayed->parameters() == e.parameters(),
                "replay reproduces the table and its history: " + error);
    }

    // 3. Refused: out of bounds, unknown, no effect, unordered (form); stale and inconsistent (inclusion);
    //    and a change whose old value was moved by an earlier one (activation).
    {
        Engine e(policy, genesis);
        mineTo(e, 100, {R, F});
        auto formRefused = [&](std::vector<ParameterChange> c, const std::string& what) {
            require(!vote(e, proposal(e, std::move(c)), {0}), "refused at submission: " + what);
        };
        formRefused({{pid(Param::MaxRangeComposites), 1024, 1025}}, "above the hard bound");
        formRefused({{pid(Param::RsaKeyBits), 3072, 2048}}, "below the hard bound");
        formRefused({{999, 0, 1}}, "unknown parameter");
        formRefused({{pid(Param::MinFee), 1, 1}}, "no effect");
        formRefused({{pid(Param::MaxOutputs), 1000, 900}, {pid(Param::MinFee), 1, 2}}, "ids out of order");
        formRefused({}, "empty");
        const auto stale = proposal(e, {{pid(Param::MinFee), 5, 6}});
        const auto shares = proposal(e, {{pid(Param::RingUpstreamShareBp), 3500, 9000}});
        require(vote(e, stale, {0, 1}) && vote(e, shares, {0, 1}), "form passes");
        mineBlock(e, R, F);
        require(e.votesFor(proposalId(stale)) == 0 && e.votesFor(proposalId(shares)) == 0 && e.scheduledChanges() == 0,
                "stale old value and shares above 100% are not included");
        const auto first = proposal(e, {{pid(Param::MinFee), 1, 2}});
        const auto second = proposal(e, {{pid(Param::MinFee), 1, 3}, {pid(Param::MaxOutputs), 1000, 999}});
        require(vote(e, first, {0, 1}) && vote(e, second, {0, 2}), "both votes accepted");
        mineBlock(e, R, F);
        require(e.scheduledChanges() == 2, "both pass at inclusion (1 is still in force)");
        for (int i = 0; i < 4; ++i) mineBlock(e, R, F);
        require(e.minFee() == 2 && e.parameter(Param::MaxOutputs) == 1000 && e.scheduledChanges() == 0,
                "the second change is dropped whole at activation: its old value moved");
    }

    // 4. Changes at H affect blocks >= H only: reward, finder share, fee, epoch length.
    {
        Engine e(policy, genesis);
        mineTo(e, 100, {R, F});
        const auto p = proposal(e, {{pid(Param::MainReward), 1000000, 2000000},
                                    {pid(Param::FinderShareBp), 5000, 7000},
                                    {pid(Param::MinFee), 1, 5},
                                    {pid(Param::EpochLength), 1000, 7}});
        require(vote(e, p, {1, 2}), "vote");
        const Integer asset = assetWith(e, R, 1000);
        require(e.submitTransfer(makeTransfer(e, R, {{asset, Amount(11)}}, {{asset, Amount(10), F.address}}, asset, 1, 1), error),
                "fee 1 accepted before the change: " + error);
        mineBlock(e, R, F);
        const std::uint64_t H = e.height() + policy.governance_notice;
        while (e.height() + 1 < H) {
            const Block b = mineBlock(e, R, F);
            const Integer q = b.header.prime;
            const std::uint64_t count = Integer(q - b.ranges.front().accepted_start).get_ui();
            const std::uint64_t comp = 475000 / count;  // half of what the 5% tax leaves
            require(e.balance(F.address, q) == Amount(475000 + 475000 % count) && e.balance(fedFundAddress(), q) == Amount(50000) &&
                        e.balance(R.address, q) == Amount(comp * count),
                    "old reward and split before H");
        }
        require(e.parameterAt(Param::MinFee, H - 1) == 1 && e.minFee() == 5, "old fee until block H - 1, new fee for H");
        const Block b = mineBlock(e, R, F);  // block H
        require(b.header.height == H, "block H");
        const Integer q = b.header.prime;
        const std::uint64_t count = Integer(q - b.ranges.front().accepted_start).get_ui();
        const std::uint64_t comp_total = 1900000ull * 3000 / 10000, comp = comp_total / count;
        require(e.balance(fedFundAddress(), q) == Amount(100000) && e.balance(F.address, q) == Amount(1900000 - comp_total + comp_total % count) &&
                    e.balance(R.address, q) == Amount(comp * count),
                "new reward and split from H");
        require(e.minFee() == 5, "new fee after H");
        require(!e.submitTransfer(makeTransfer(e, R, {{asset, Amount(11)}}, {{asset, Amount(10), F.address}}, asset, 1, 2), error) &&
                    error == "fee below minimum",
                "fee 1 refused after H");
        require(e.submitTransfer(makeTransfer(e, R, {{asset, Amount(15)}}, {{asset, Amount(10), F.address}}, asset, 5, 2), error),
                "fee 5 accepted: " + error);
        std::uint64_t paid_at = 0;
        while (!paid_at) {
            mineBlock(e, R, F);
            if (e.feePoolBalance(asset) == Amount{} && e.height() % 7 == 0) paid_at = e.height();
            require(e.height() < H + 20, "epoch payout within 7 blocks");
        }
        require(paid_at >= H, "new epoch length used only from H");
        auto replayed = Engine::replay(policy, genesis, e.blocks(), error);
        require(replayed && replayed->stateRoot() == e.stateRoot() && replayed->parameters() == e.parameters(), "replay: " + error);
    }

    // 4a. The Fed tax (parameter 92 in the documents): at most 10%, whatever the vote; a vote moves it for the
    //     blocks from H on; a ring takes the rate of its opening block; at 0 the fund gets nothing.
    {
        Engine e(policy, genesis);
        mineTo(e, 100, {R, F});
        ParameterValues high = defaultParameters();
        high[pid(Param::FedTaxBp)] = 1001;
        require(high.at(pid(Param::FedTaxBp)) == 1001 && !checkParameters(high).empty(), "a genesis table above 10% is refused");
        require(!vote(e, proposal(e, {{pid(Param::FedTaxBp), 500, 1001}}), {0}), "a vote above 10% is refused");
        std::uint64_t rate = 500;
        for (const std::uint64_t next : {1000ull, 333ull, 0ull}) {
            require(vote(e, proposal(e, {{pid(Param::FedTaxBp), rate, next}}), {0, 1}), "tax vote");
            mineBlock(e, R, F);
            const std::uint64_t H = e.height() + policy.governance_notice;
            while (e.height() < H) {
                const Block b = mineBlock(e, R, F);
                const Integer q = b.header.prime;
                const std::uint64_t tax = 1000000ull * (e.height() < H ? rate : next) / 10000, mined = 1000000 - tax;
                const std::uint64_t count = Integer(q - b.ranges.front().accepted_start).get_ui(), comp = (mined / 2) / count;
                require(e.balance(fedFundAddress(), q) == Amount(tax) && e.balance(R.address, q) == Amount(comp * count) &&
                            e.balance(F.address, q) == Amount(mined - comp * count),
                        "the tax first, then half and half, exactly from H");
            }
            require(e.ringTermsAt(H - 1).tax_bp == rate && e.ringTermsAt(H).tax_bp == next, "a ring takes the rate of its opening block");
            rate = next;
        }
        auto replayed = Engine::replay(policy, genesis, e.blocks(), error);
        require(replayed && replayed->stateRoot() == e.stateRoot(), "replay across tax votes: " + error);
    }

    // 4b. T1-0: parameter 80 voted down (64 -> 8). Before H a 64-byte memo passes and is included; at H
    //     a waiting 9-byte memo is dropped from the mempool; from H 9 bytes are refused at submission
    //     and 8 pass; replay reproduces it.
    {
        Engine e(policy, genesis);
        mineTo(e, 100, {R, F});
        const Integer asset = assetWith(e, R, 1000);
        auto memoTransfer = [&](std::uint64_t nonce, std::size_t n) {
            Transfer t = makeTransfer(e, R, {{asset, Amount(2)}}, {{asset, Amount(1), F.address}}, asset, 1, nonce);
            t.memo.assign(n, 'm');
            t.signature = sign(R, transferSigningPayload(t));
            return t;
        };
        require(vote(e, proposal(e, {{pid(Param::MaxMemoBytes), 64, 8}}), {0, 1}), "vote on parameter 80");
        require(e.submitTransfer(memoTransfer(1, 64), error), "a 64-byte memo before the change: " + error);
        mineBlock(e, R, F);
        const std::uint64_t H = e.height() + policy.governance_notice;
        require(e.blocks().back().transfers.size() == 1 && e.blocks().back().transfers[0].memo.size() == 64,
                "the 64-byte memo is included before H");
        while (e.height() + 2 < H) mineBlock(e, R, F);
        // Block H - 1 is decided as in consensus (mineBlock's closeBlock empties the mempool), so the
        // mempool is revalidated against [80] for block H.
        require(e.submitTransfer(memoTransfer(3, 9), error), "a 9-byte memo waits (nonce gap): " + error);
        const auto dropped = e.mempoolDrops().transfers;
        {
            const std::uint64_t p = nextPrime(e.chainFrontier().get_ui());
            submit(e, makeRange(e, R, e.chainFrontier().get_ui() + 1, p - 1));
            while (e.decideNextRange()) {}
            const PrimeSubmission prime = makePrime(e, F, p);
            const auto built = e.buildPrimeContents(prime, error);
            require(built && built->transfers.empty(), "the gap transfer is not proposed: " + error);
            require(e.applyDecidedPrime(prime, *built, error).has_value(), "block H - 1 decided: " + error);
        }
        require(e.height() + 1 == H, "next block is H");
        require(e.parameterAt(Param::MaxMemoBytes, H - 1) == 64 && e.parameter(Param::MaxMemoBytes) == 8, "[80] is 8 from H");
        require(e.pendingTransferCount() == 0 && e.mempoolDrops().transfers == dropped + 1,
                "the waiting 9-byte memo is dropped when [80] falls");
        require(!e.submitTransfer(memoTransfer(2, 9), error) && error.find("parameter 80") != std::string::npos,
                "a 9-byte memo is refused from H: " + error);
        require(e.submitTransfer(memoTransfer(2, 8), error), "an 8-byte memo passes from H: " + error);
        const Block b = mineBlock(e, R, F);
        require(b.header.height == H && b.transfers.size() == 1 && b.transfers[0].memo.size() == 8, "the 8-byte memo in block H");
        auto replayed = Engine::replay(policy, genesis, e.blocks(), error);
        require(replayed && replayed->stateRoot() == e.stateRoot() && replayed->parameters() == e.parameters(),
                "replay with the memo change: " + error);
    }

    // 5. Restart from a snapshot keeps the table and its history.
    {
        namespace fs = std::filesystem;
        std::string tmpl = (fs::temp_directory_path() / "pcnext-params-XXXXXX").string();
        require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
        Policy pp = policy;
        pp.snapshot_interval = 5;
        Hash256 state{}, tip{};
        ParameterTable table;
        {
            auto e = Engine::open(tmpl + "/chain", pp, genesis, error);
            require(e.has_value(), "open: " + error);
            mineTo(*e, 60, {R, F});
            require(vote(*e, proposal(*e, {{pid(Param::MaxOutputs), 1000, 10}}), {0, 2}), "vote");
            mineBlock(*e, R, F);
            for (int i = 0; i < 9; ++i) mineBlock(*e, R, F);
            require(e->parameter(Param::MaxOutputs) == 10, "change in force");
            state = e->stateRoot(); tip = e->tip(); table = e->parameters();
        }
        auto e = Engine::open(tmpl + "/chain", pp, genesis, error);
        require(e && e->stateRoot() == state && e->tip() == tip && e->parameters() == table &&
                    e->parameters().historyDigest() == table.historyDigest(),
                "restart from snapshot keeps the table: " + error);
        require(e->blocks().size() < e->height(), "the snapshot was used");
        fs::remove_all(tmpl);
    }
    std::cout << "parameters: PASS (" << checks << " checks, " << parameterSpecs().size() << " parameters)\n";
}

// ---------------------------------------------------------------- generated chain + replay
void chainTest(std::uint64_t limit) {
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner(), newMiner()};
    Engine e;
    const auto t0 = std::chrono::steady_clock::now();
    std::size_t transfers = 0;
    std::vector<Miner> receivers;
    for (int i = 0; i < 10; ++i) receivers.push_back(newMiner());
    while (nextPrime(e.chainFrontier().get_ui()) <= limit) {
        if (e.height() > 20 && e.height() % 50 == 0) {  // a 10-output bulk send every 50 blocks
            const Miner& A = miners[0];
            const Integer asset = assetWith(e, A, 1000);
            std::vector<TransferOutput> outs;
            for (const auto& r : receivers) outs.push_back({asset, Amount(7), r.address});
            std::string error;
            Transfer t = makeTransfer(e, A, {{asset, Amount(170)}}, outs, asset, 100, e.nonce(A.address) + 1);  // 10 pieces at 10u
            if (transfers % 2 == 1) {  // T1-0: every other bulk send carries a memo
                const std::string memo = "payroll " + std::to_string(e.height());
                t.memo.assign(memo.begin(), memo.end());
                t.signature = sign(A, transferSigningPayload(t));
            }
            require(e.submitTransfer(t, error), "bulk transfer: " + error);
            ++transfers;
        }
        mineOne(e, miners);
    }
    const auto t1 = std::chrono::steady_clock::now();
    // Round-trip every block through the canonical encoding, then replay from the decoded copies.
    std::vector<Block> decoded(e.blocks().size());
    std::string error;
    std::size_t bytes = 0;
    for (std::size_t i = 0; i < decoded.size(); ++i) {
        const Bytes raw = encode(e.blocks()[i]);
        bytes += raw.size();
        require(decode(raw, decoded[i], e.policy().limits, error), "decode block: " + error);
    }
    auto replayed = Engine::replay(e.policy(), decoded, error);
    const auto t2 = std::chrono::steady_clock::now();
    require(replayed && replayed->stateRoot() == e.stateRoot() && replayed->tip() == e.tip(), "replay identical: " + error);
    auto secs = [](auto a, auto b) { return std::chrono::duration<double>(b - a).count(); };
    std::size_t included = 0;
    for (const auto& b : e.blocks()) included += b.transfers.size();
    require(included == transfers, "every bulk transfer included");
    std::cout << "chain: PASS\nblocks: " << e.height() << " (last prime " << e.chainFrontier().get_str() << ")\n"
              << "bulk transfers (10 outputs each): " << included << "\n"
              << "encoded chain bytes: " << bytes << " (" << bytes / e.blocks().size() << " per block)\n"
              << "mine+sign+verify seconds: " << secs(t0, t1) << "\nreplay seconds: " << secs(t1, t2) << "\n"
              << "peak RSS KiB: " << peakRssKiB() << "\nchecks: " << checks << '\n';
}

}  // namespace


// ---------------------------------------------------------------- A3.2 N2: items per block, value size
// Parameter 8 caps the transfers of a block (and each of its governance, ring-commit and ring-payee
// lists); parameter 73 its ranges. The proposer stops at [8] and at the room [72] leaves for a value;
// a block over either is refused, and so is a range past [73] or a replayed block holding more.
void capsTests() {
    std::string error;
    // 1. Parameter 8: at most 3 transfers wait (A3.2 N3: "per block and waiting"), the proposer takes
    //    them, a value with 4 is refused, and after the block two more can wait.
    {
        TestPolicy policy;
        policy.epoch_length = 1000;
        policy.parameters[pid(Param::TransfersPerBlock)] = 3;
        const std::vector<Miner> miners{newMiner()};
        Engine e(policy);
        mineTo(e, 60, miners);
        const Miner& A = miners[0];
        const Integer asset = assetWith(e, A, 1000);
        const Miner B = newMiner();
        std::vector<Transfer> ts;
        for (std::uint64_t n = 1; n <= 5; ++n) {
            ts.push_back(makeTransfer(e, A, {{asset, Amount(2)}}, {{asset, Amount(1), B.address}}, asset, 1, n));
            if (n <= 3) require(e.submitTransfer(ts.back(), error), "transfer queued: " + error);
            else
                require(!e.submitTransfer(ts.back(), error) && error.find("parameter 8") != std::string::npos,
                        "no more than parameter 8 transfers wait: " + error);
        }
        const auto p = nextPrime(e.chainFrontier().get_ui());
        const auto a = e.chainFrontier().get_ui() + 1;
        if (a <= p - 1) {
            submit(e, makeRange(e, A, a, p - 1));
            while (e.decideNextRange()) {}
        }
        const PrimeSubmission prime = makePrime(e, A, p);
        const auto built = e.buildPrimeContents(prime, error);
        require(built && built->transfers.size() == 3, "the proposer stops at parameter 8 (3 transfers): " + error);
        require(e.checkPrimeValue(prime, *built, error), "the built value is valid: " + error);
        auto four = *built;
        four.transfers.push_back(ts[3]);
        require(!e.checkPrimeValue(prime, four, error) && error.find("parameter 8") != std::string::npos,
                "a value with 4 transfers is refused: " + error);
        require(e.applyDecidedPrime(prime, *built, error).has_value(), "the block of 3 applies: " + error);
        require(e.blocks().back().transfers.size() == 3 && e.pendingTransferCount() == 0, "the block took the three");
        require(e.submitTransfer(ts[3], error) && e.submitTransfer(ts[4], error), "after the block two more can wait: " + error);
        // Replay refuses a block holding more transfers than [8] (built by hand with 4).
        auto blocks = e.blocks();
        blocks.back().transfers.push_back(ts[3]);
        require(!Engine::replay(policy, blocks, error) && error.find("parameter 8") != std::string::npos,
                "replay refuses a block over parameter 8: " + error);
    }
    // 2. Parameter 72: transfers totalling more than 1 MB; the proposer stops below 1 MB - 64 KB, the
    //    whole set is refused, and the built value frames on a validator link.
    {
        TestPolicy policy;
        policy.epoch_length = 1000;
        policy.parameters[pid(Param::ValidatorMessageBytes)] = 1u << 20;  // the lowest bound
        policy.parameters[pid(Param::RingBatchBytes)] = 512u << 10;
        policy.parameters[pid(Param::MiningMessageBytes)] = 256u << 10;  // [72] >= [35] + [34] + 64 KB
        policy.parameters[pid(Param::CertificateBytes)] = 256u << 10;
        const std::vector<Miner> miners{newMiner()};
        Engine e(policy);
        mineTo(e, 60, miners);
        const Miner& A = miners[0];
        const Integer asset = assetWith(e, A, 10000);
        const Miner B = newMiner();
        // At most 16 transfers wait per sender (memory audit 2026-12-17): A first funds 20 senders.
        std::vector<Miner> senders;
        std::vector<TransferOutput> funding;
        for (int i = 0; i < 20; ++i) {
            senders.push_back(newMiner());
            funding.push_back({asset, Amount(100), senders.back().address});
        }
        require(e.submitTransfer(makeTransfer(e, A, {{asset, Amount(2001)}}, funding, asset, 1, 1), error), "funding: " + error);
        mineTo(e, nextPrime(e.chainFrontier().get_ui()), miners);
        require(e.balance(senders.back().address, asset) == Amount(100), "the senders are funded");
        std::vector<Transfer> ts;
        std::size_t total = 0;
        for (std::uint64_t n = 1; total < (1u << 20) + (64u << 10); ++n) {
            for (const auto& from : senders) {
                if (total >= (1u << 20) + (64u << 10)) break;
                ts.push_back(makeTransfer(e, from, {{asset, Amount(2)}}, {{asset, Amount(1), B.address}}, asset, 1, n));
                total += encode(ts.back()).size();
                const bool queued = e.submitTransfer(ts.back(), error);
                require(queued, "transfer queued: " + error);
            }
        }
        const auto p = nextPrime(e.chainFrontier().get_ui());
        const auto a = e.chainFrontier().get_ui() + 1;
        if (a <= p - 1) {
            submit(e, makeRange(e, A, a, p - 1));
            while (e.decideNextRange()) {}
        }
        const PrimeSubmission prime = makePrime(e, A, p);
        const auto built = e.buildPrimeContents(prime, error);
        require(built.has_value(), "contents built: " + error);
        std::size_t bytes = 0;
        for (const auto& t : built->transfers) bytes += encode(t).size();
        require(built->transfers.size() < ts.size() && bytes <= (1u << 20) - (64u << 10),
                "the proposer stops below [72] - 64 KB (" + std::to_string(built->transfers.size()) + " of " +
                    std::to_string(ts.size()) + " transfers, " + std::to_string(bytes) + " bytes)");
        require(e.checkPrimeValue(prime, *built, error), "the built value is valid: " + error);
        PrimeContents all = *built;
        all.transfers = ts;
        require(!e.checkPrimeValue(prime, all, error) && error.find("parameter 72") != std::string::npos,
                "the full set is refused: " + error);
        consensus::Proposal proposal;
        proposal.id = {e.height() + 1, 0};
        proposal.value.kind = consensus::Value::Kind::Prime;
        proposal.value.prime = prime;
        proposal.value.contents = *built;
        proposal.signature = Bytes(4627, 7);
        const wire::Context ctx = wire::makeContext(policy.network_id, wire::kValidatorLink, e.parameters(), e.height() + 1);
        Bytes frame;
        require(wire::encodeFrame(proposal, ctx, frame, error) && frame.size() <= (1u << 20), "the built value is sendable: " + error);
        std::cout << "  size stop: " << built->transfers.size() << " of " << ts.size() << " transfers, proposal frame "
                  << frame.size() << " bytes (limit " << (1u << 20) << ")\n";
    }
    // 3. Parameter 73: a replayed block with more ranges is refused (a real gap of 129 composites
    //    first appears above 1.3 million, too far to mine here; the range check uses the same count).
    {
        TestPolicy policy;
        policy.parameters[pid(Param::RangesPerBlock)] = 128;
        const std::vector<Miner> miners{newMiner()};
        Engine e(policy);
        mineTo(e, 30, miners);
        auto blocks = e.blocks();
        while (blocks.back().ranges.size() <= 128) blocks.back().ranges.push_back(blocks.back().ranges.front());
        require(!Engine::replay(policy, blocks, error) && error.find("parameter 73") != std::string::npos,
                "replay refuses a block over parameter 73: " + error);
        // Bounds and the combined rule (D20).
        auto v = policy.genesisParameters();
        v[pid(Param::RangesPerBlock)] = 127;
        require(checkParameters(v).find("131,072") != std::string::npos, "[73] x [3] must cover 131,072 composites");
        v[pid(Param::RangesPerBlock)] = 15;
        require(checkParameters(v).find("out of bounds") != std::string::npos, "[73] has a lower bound of 16");
        const auto d = defaultParameters();
        require(d.at(pid(Param::TransfersPerBlock)) == 10000 && d.at(pid(Param::RangesPerBlock)) == 1000,
                "starting values: 10,000 transfers, 1,000 ranges per block");
    }
    // 4. One block after a vote changes a limit, the wire accepts the larger of old and new.
    {
        ParameterTable table(defaultParameters());
        table.set(10, {{pid(Param::ValidatorMessageBytes), 2u << 20}, {pid(Param::TransfersPerBlock), 50}});
        const auto before = wire::makeContext("n", wire::kValidatorLink, table, 9);
        const auto during = wire::makeContext("n", wire::kValidatorLink, table, 10);
        const auto after = wire::makeContext("n", wire::kValidatorLink, table, 11);
        const auto P = static_cast<std::uint8_t>(wire::Type::Proposal);
        require(before.limits.body[P] == (16u << 20) && during.limits.body[P] == (16u << 20) && after.limits.body[P] == (2u << 20),
                "a decreased size limit takes effect on the wire one block later");
        require(during.decode_limits.max_block_items == 10000 && after.decode_limits.max_block_items == 50,
                "so does a decreased item cap");
        ParameterTable up(defaultParameters());
        up.set(10, {{pid(Param::ValidatorMessageBytes), 32u << 20}});
        require(wire::makeContext("n", wire::kValidatorLink, up, 10).limits.body[P] == (32u << 20),
                "an increased limit is accepted from its first block");
    }
    std::cout << "caps: PASS (" << checks << " checks)\n";
}

// ---------------------------------------------------------------- T1-0: the transfer memo
// A memo is signed with the transfer; its length is checked against parameter 80 in force, at
// submission and at inclusion (a proposed value, and a replayed block). The governance change of
// [80] is in parameterTests (section 4b).
void memoTests() {
    std::string error;
    TestPolicy policy;
    policy.epoch_length = 1000;
    const std::vector<Miner> miners{newMiner()};
    Engine e(policy);
    mineTo(e, 100, miners);
    require(e.parameter(Param::MaxMemoBytes) == 64, "parameter 80 starts at 64");
    const Miner& A = miners[0];
    const Integer asset = assetWith(e, A, 1000);
    const Miner B = newMiner();
    auto withMemo = [&](std::uint64_t nonce, Bytes memo) {
        Transfer t = makeTransfer(e, A, {{asset, Amount(2)}}, {{asset, Amount(1), B.address}}, asset, 1, nonce);
        t.memo = std::move(memo);
        t.signature = sign(A, transferSigningPayload(t));
        return t;
    };
    const Bytes text{'i', 'n', 'v', 'o', 'i', 'c', 'e', ' ', '4', '2'};
    // 1. The memo is signed: a changed, removed or added memo fails the signature.
    {
        const Transfer t = withMemo(1, text);
        auto changed = t;
        changed.memo[0] ^= 1;
        require(!e.submitTransfer(changed, error) && error == "invalid signature", "a changed memo fails the signature: " + error);
        auto removed = t;
        removed.memo.clear();
        require(!e.submitTransfer(removed, error) && error == "invalid signature", "a removed memo fails the signature: " + error);
        auto added = withMemo(1, {});
        added.memo = text;
        require(!e.submitTransfer(added, error) && error == "invalid signature", "an added memo fails the signature: " + error);
    }
    // 2. At submission: 64 bytes pass, 65 are refused.
    const Transfer t64 = withMemo(1, Bytes(64, 0xe2));  // any bytes: no meaning to the engine
    const Transfer t65 = withMemo(2, Bytes(65, 'x'));
    require(e.submitTransfer(t64, error), "a memo of 64 bytes is accepted: " + error);
    require(!e.submitTransfer(t65, error) && error.find("parameter 80") != std::string::npos,
            "a memo of 65 bytes is refused at submission: " + error);
    require(e.pendingTransferCount() == 1, "only the 64-byte memo waits");
    // 3. At inclusion: the proposer's value carries the memo; a value holding a 65-byte memo is refused.
    {
        const auto p = nextPrime(e.chainFrontier().get_ui());
        const auto a = e.chainFrontier().get_ui() + 1;
        if (a <= p - 1) {
            submit(e, makeRange(e, A, a, p - 1));
            while (e.decideNextRange()) {}
        }
        const PrimeSubmission prime = makePrime(e, A, p);
        const auto built = e.buildPrimeContents(prime, error);
        require(built && built->transfers.size() == 1 && built->transfers[0].memo == t64.memo, "the memo is proposed: " + error);
        require(e.checkPrimeValue(prime, *built, error), "the built value is valid: " + error);
        auto bad = *built;
        bad.transfers.push_back(t65);
        require(!e.checkPrimeValue(prime, bad, error) && error.find("parameter 80") != std::string::npos,
                "a value holding a 65-byte memo is refused at inclusion: " + error);
        const auto block = e.applyDecidedPrime(prime, *built, error);
        require(block && block->transfers.size() == 1 && encode(block->transfers[0]) == encode(t64) &&
                    block->header.transactions_root == merkleRoot({encode(t64)}),
                "the memo is in the block and its transactions root: " + error);
        Block decoded;
        require(decode(encode(*block), decoded, Limits{}, error) && decoded.transfers[0].memo == t64.memo, "the memo survives the block codec");
    }
    // 4. Replay: the chain replays; a block whose transfer carries a 65-byte memo (signed) is refused,
    //    and so is one whose memo was changed after signing.
    {
        auto replayed = Engine::replay(policy, e.blocks(), error);
        require(replayed && replayed->stateRoot() == e.stateRoot(), "replay with a memo: " + error);
        auto blocks = e.blocks();
        blocks.back().transfers[0] = withMemo(1, Bytes(65, 'x'));
        require(!Engine::replay(policy, blocks, error) && error.find("parameter 80") != std::string::npos,
                "replay refuses a block holding a memo above parameter 80: " + error);
        blocks = e.blocks();
        blocks.back().transfers[0].memo[3] ^= 1;
        require(!Engine::replay(policy, blocks, error) && error.find("invalid signature") != std::string::npos,
                "replay refuses a block whose memo was changed: " + error);
    }
    // 5. Parameter 80 = 0 turns memos off; an empty memo still passes.
    {
        Policy off = policy;
        off.parameters[pid(Param::MaxMemoBytes)] = 0;
        Engine z(off);
        mineTo(z, 60, miners);
        const Integer q = assetWith(z, A, 100);
        Transfer one = makeTransfer(z, A, {{q, Amount(2)}}, {{q, Amount(1), B.address}}, q, 1, 1);
        one.memo = Bytes{'a'};
        one.signature = sign(A, transferSigningPayload(one));
        require(!z.submitTransfer(one, error) && error.find("parameter 80") != std::string::npos, "memos off: one byte refused");
        require(z.submitTransfer(makeTransfer(z, A, {{q, Amount(2)}}, {{q, Amount(1), B.address}}, q, 1, 1), error),
                "memos off: no memo passes: " + error);
        Policy above = policy;
        above.parameters[pid(Param::MaxMemoBytes)] = kMaxMemoBytes + 1;
        bool threw = false;
        try { Engine x(above); } catch (const std::invalid_argument&) { threw = true; }
        require(threw, "parameter 80 above the decoders' bound is refused");
    }
    std::cout << "memo: PASS (" << checks << " checks)\n";
}

// T1b: hybrid keys and 24 words (keys.hpp).
void keysTests() {
    std::string error;
    auto words = [](const Seed& s) {
        std::string out;
        for (const auto& w : seedToWords(s)) out += (out.empty() ? "" : " ") + w;
        return out;
    };
    auto filled = [](std::uint8_t b) { Seed s; s.fill(b); return s; };
    // 1. BIP-39 English test vectors (256-bit entropy), and the round trip.
    require(words(filled(0x00)) == "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
                                   "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
                                   "abandon art", "BIP-39 vector 00");
    require(words(filled(0x7f)) == "legal winner thank year wave sausage worth useful legal winner thank year wave sausage "
                                   "worth useful legal winner thank year wave sausage worth title", "BIP-39 vector 7f");
    require(words(filled(0x80)) == "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount "
                                   "doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless", "BIP-39 vector 80");
    require(words(filled(0xff)) == "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            "BIP-39 vector ff");
    int swaps = 0, caught = 0;
    for (int i = 0; i < 200; ++i) {
        Seed s{}, back{};
        require(randomSeed(s), "random seed");
        auto w = seedToWords(s);
        require(wordsToSeed(w, back, error) && back == s, "words round trip: " + error);
        std::swap(w[3], w[17]);
        if (w[3] == w[17]) continue;
        ++swaps;
        if (!wordsToSeed(w, back, error)) ++caught;
        else require(back != s, "a swap that passes the checksum gives another seed");
    }
    // The checksum is 8 bits: about 1 in 256 swaps passes it (BIP-39 by design).
    require(caught >= swaps - 8, "swapped words are caught by the checksum (" + std::to_string(caught) + " of " +
                                     std::to_string(swaps) + ")");
    {
        auto w = seedToWords(filled(0x7f));
        Seed back{};
        for (auto& x : w) x[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(x[0])));
        require(wordsToSeed(w, back, error) && back == filled(0x7f), "capitals are accepted: " + error);
        w[5] = "bitcoinx";
        require(!wordsToSeed(w, back, error) && error.find("word 6") != std::string::npos, "an unknown word is named: " + error);
        w.pop_back();
        require(!wordsToSeed(w, back, error) && error.find("24") != std::string::npos, "23 words are refused: " + error);
    }
    // 2. Deterministic keys, sizes and the address.
    const Seed seed = filled(0x42);
    auto k1 = hybridKeyFromSeed(seed, error), k2 = hybridKeyFromSeed(seed, error), k3 = hybridKeyFromSeed(filled(0x43), error);
    require(k1 && k2 && k3, "hybrid keys: " + error);
    require(k1->public_key == k2->public_key && k1->secret_key == k2->secret_key, "the same seed gives the same key");
    require(k1->public_key != k3->public_key, "another seed gives another key");
    require(k1->public_key.size() == kHybridPublicKeyBytes && k1->secret_key.size() == kHybridSecretKeyBytes &&
                isHybridPublicKey(k1->public_key) && isHybridSecretKey(k1->secret_key), "hybrid sizes and tags");
    const Address a1 = addressOfKey(k1->public_key);
    require(a1.rfind("pchy3_", 0) == 0 && a1.size() == 46 && isUserAddress(a1), "a hybrid address: " + a1);
    // Pinned: the derivation is a standard; a change here would orphan every backup.
    require(a1 == "pchy3_a6011fc52a72d0108f415b9201cb3023adaf954d", "the pinned address of seed 0x42..: " + a1);
    // The same address comes out of Python alone: dilithium-py's ML-DSA-87 key_derive(SHA3-256(label || seed)),
    // `cryptography`'s Ed448, hashlib. So does the ML-DSA half, by its SHA3-256.
    require(primechain::next::hex(sha3(Bytes(k1->public_key.begin() + 1, k1->public_key.begin() + 1 + 2592))) ==
                "eb3cf58a6d8d54cf48176fe46776971a138dee19a9d7f5146d1b3f8a3f63f809",
            "the ML-DSA-87 public key of seed 0x42.. matches an independent implementation");
    // The Ed448 half, cross-checked outside this code: Python's `cryptography` (41.0.7), Ed448 private key =
    // SHAKE256("primechain-next-key-ed448-v1" || seed, 57 bytes), its raw public key.
    require(primechain::next::hex(Bytes(k1->public_key.end() - 57, k1->public_key.end())) ==
                "66f68b9a7b1d7562111a5af77193f2c14df09e37cbe56b1f1924e5c3c3049386f5c30e833c68cf5df8b72fb8252b445b9d705229bbc61f5b80",
            "the Ed448 public key of seed 0x42.. matches an independent implementation");
    // The retired format (2026-12-04: tag 0x03, Ed25519, pchy1_) is no longer a hybrid key.
    Bytes old_format = k1->public_key;
    old_format[0] = 0x03;
    old_format.resize(1 + 1952 + 32);
    require(!isHybridPublicKey(old_format) && !isUserAddress("pchy1_99b7c53852782c62e60462acd33034d0a2195cb9"),
            "the retired Ed25519 format (0x03, pchy1_) is not accepted");
    // Nor is the second one (testnets up to 9: tag 0x04, ML-DSA-65, pchy2_). A key file that holds it is named
    // as such, so that no program shows an address nobody can sign for.
    {
        old_format.assign(1 + 1952 + 57, 0x11);
        old_format[0] = 0x04;
        Bytes old_secret(seed.begin(), seed.end());
        old_secret.insert(old_secret.begin(), 0x04);
        require(isRetiredHybridKey(old_format) && isRetiredHybridKey(old_secret) && !isHybridPublicKey(old_format) &&
                    !isHybridSecretKey(old_secret) && !isUserAddress("pchy2_a052e674cd594b45b5f8275419dd5ffd78889fb4"),
                "the retired ML-DSA-65 format (0x04, pchy2_) is not accepted");
        require(!isRetiredHybridKey(k1->public_key) && !isRetiredHybridKey(k1->secret_key), "the present one is not retired");
        require(!signWithKey(old_secret, Bytes{1}, error) && error.find("renew-key") != std::string::npos,
                "signing with a retired key names the way out: " + error);
        require(!verifyWithKey(old_format, Bytes{1}, Bytes(1 + 3309 + 114, 0x04)), "a retired key verifies nothing");
    }
    // 3. Signatures: both halves must verify.
    const Bytes msg{'p', 'a', 'y', ' ', '1'};
    auto sig = signWithKey(k1->secret_key, msg, error);
    require(sig && sig->size() == kHybridSignatureBytes, "hybrid signature: " + error);
    require(verifyWithKey(k1->public_key, msg, *sig), "a hybrid signature verifies");
    require(!verifyWithKey(k3->public_key, msg, *sig), "not under another key");
    require(!verifyWithKey(k1->public_key, Bytes{'p', 'a', 'y', ' ', '2'}, *sig), "not for another message");
    auto bad = *sig;
    bad[100] ^= 1;
    require(!verifyWithKey(k1->public_key, msg, bad), "a broken ML-DSA half fails");
    bad = *sig;
    bad[bad.size() - 10] ^= 1;
    require(!verifyWithKey(k1->public_key, msg, bad), "a broken Ed448 half fails");
    bad.assign(sig->begin(), sig->end() - 114);
    require(!verifyWithKey(k1->public_key, msg, bad), "the ML-DSA half alone fails");
    // A half lifted out of a hybrid signature does not pass as a plain signature under the half key.
    const Bytes ml_pk(k1->public_key.begin() + 1, k1->public_key.begin() + 1 + 2592);
    require(!verifyWithKey(ml_pk, msg, Bytes(sig->begin() + 1, sig->begin() + 1 + 4627)), "the halves are domain separated");
    // 4. Plain ML-DSA-65 keys keep working, side by side.
    const Miner plain = newMiner();
    const auto psig = signWithKey(plain.key.private_key, msg, error);
    require(psig && verifyWithKey(plain.key.public_key, msg, *psig) && addressOfKey(plain.key.public_key) == plain.address &&
                isUserAddress(plain.address), "a plain ML-DSA-65 key signs and verifies as before");
    require(!verifyWithKey(k1->public_key, msg, *psig) && !verifyWithKey(plain.key.public_key, msg, *sig), "no mixing of the two kinds");
    require(!isUserAddress("pchy3_xyz") && !isUserAddress("pchy1_" + std::string(40, 'a')) && !isUserAddress("pc1_" + std::string(40, 'a')), "other strings are not user addresses");

    // 5. The engine: a hybrid miner mines, is paid, and sends; a plain key moves its funds to a hybrid address.
    TestPolicy policy;
    policy.epoch_length = 1000;
    const Miner H = newHybridMiner(), P = newMiner();
    Engine e(policy);
    mineTo(e, 200, {H, P});
    require(e.hasKey(H.address), "the hybrid key is registered by its first submission");
    const Integer hAsset = assetWith(e, H, 1000), pAsset = assetWith(e, P, 1000);
    Transfer t = makeTransfer(e, H, {{hAsset, Amount(11)}}, {{hAsset, Amount(10), P.address}}, hAsset, 1, 1);
    auto broken = t;
    broken.signature[broken.signature.size() - 1] ^= 1;
    require(!e.submitTransfer(broken, error) && error == "invalid signature", "a broken Ed448 half is refused by the engine: " + error);
    require(e.submitTransfer(t, error), "a hybrid transfer is accepted: " + error);
    Transfer up = makeTransfer(e, P, {{pAsset, Amount(1001)}}, {{pAsset, Amount(1000), H.address}}, pAsset, 1, 1);
    require(e.submitTransfer(up, error), "a plain key pays a hybrid address (the upgrade path): " + error);
    const std::size_t heightBefore = e.blocks().size();
    mineOne(e, {H, P});
    const auto& last = e.blocks().back();
    require(e.blocks().size() == heightBefore + 1 && e.pendingTransferCount() == 0 && last.transfers.size() == 2 &&
                encode(last.transfers[0]) != encode(last.transfers[1]), "both transfers included in the next block");
    // An old key that only ever received (never registered) sends two transfers in one block, as
    // wallet upgrade does: each carries the key, so the second is not refused as "unknown sender".
    const Miner Q = newMiner();
    require(e.submitTransfer(makeTransfer(e, H, {{hAsset, Amount(51)}}, {{hAsset, Amount(50), Q.address}}, hAsset, 1, 2), error),
            "H pays Q: " + error);
    mineOne(e, {H, P});
    require(!e.hasKey(Q.address), "Q's key is not registered (it only received)");
    require(e.submitTransfer(makeTransfer(e, Q, {{hAsset, Amount(11)}}, {{hAsset, Amount(10), H.address}}, hAsset, 1, 1), error) &&
                e.submitTransfer(makeTransfer(e, Q, {{hAsset, Amount(11)}}, {{hAsset, Amount(10), H.address}}, hAsset, 1, 2), error),
            "two transfers from an unregistered key, each with the key, both wait: " + error);
    mineOne(e, {H, P});
    require(e.pendingTransferCount() == 0 && e.hasKey(Q.address), "both included; Q's key now registered");
    auto replayed = Engine::replay(e.policy(), e.blocks(), error);
    require(replayed && replayed->stateRoot() == e.stateRoot(), "replay with hybrid signatures is identical: " + error);
    std::cout << "keys: BIP-39 vectors, determinism, both halves, plain keys, engine and replay ok\n";
}

// M2 Notes, part 1: NOTE_ISSUE, NOTE_ENDORSE, NOTE_PAY (monetary-layer.md, "Loans as promissory notes").
NoteTx makeNote(const Engine& e, const Miner& signer, NoteKind kind, std::uint64_t nonce, const Integer& fee_asset,
                const Hash256& note = {}, std::vector<NotePayment> schedule = {}, const Address& holder = {},
                std::vector<NoteMoney> money = {}, const Miner* holder_signs = nullptr, bool recourse = false) {
    NoteTx n;
    n.network_id = e.policy().network_id;
    n.kind = kind;
    n.signer = signer.address;
    n.note = note;
    n.schedule = std::move(schedule);
    n.holder = holder;
    n.recourse = recourse;
    n.money = std::move(money);
    n.fee_asset = fee_asset;
    n.fee = Amount(1);
    n.nonce = nonce;
    if (!e.hasKey(signer.address)) n.public_key = signer.key.public_key;
    if (holder_signs && !e.hasKey(holder_signs->address)) n.holder_key = holder_signs->key.public_key;
    const Bytes payload = noteSigningPayload(n);
    n.signature = sign(signer, payload);
    if (holder_signs) n.holder_signature = sign(*holder_signs, payload);
    return n;
}

// Memory audit before lending (2026-12-12): a persistent engine with a growing number of open notes. Per
// step: open notes, the light state's size (written in full into the store at every block), time per block
// and the program's own memory. Not a ctest entry: primechain-next-tests notes_bench DIR NOTES [PER_BLOCK]
void notesBench(const std::string& dir, std::uint64_t target, std::uint64_t per_block) {
    namespace fs = std::filesystem;
    fs::remove_all(dir);
    TestPolicy policy;
    policy.network_id = "notesbench";
    std::vector<Miner> payouts(3);
    Genesis genesis;
    for (auto& p : payouts) genesis.validators.push_back(makeValidator(policy.network_id, p));
    std::string error;
    auto e = Engine::open(dir, policy, genesis, error);
    require(e.has_value(), "open: " + error);
    const std::vector<Miner> miners{newMiner(), newMiner()};
    while (e->height() < 300) mineOne(*e, miners);
    const Miner& A = miners[0];
    std::uint64_t nonce = e->nonce(A.address), issued = 0;
    const std::size_t base_light = e->stateEncoding().size();
    std::cout << "height " << e->height() << ": light state " << base_light << " B, RssAnon " << statusKiB("RssAnon:")
              << " KiB" << std::endl;
    std::uint64_t next_report = 0;
    double t0 = seconds();
    std::uint64_t h0 = e->height();
    while (issued < target) {
        const Integer fee = assetWith(*e, A, per_block + 10);
        for (std::uint64_t k = 0; k < per_block && issued < target; ++k, ++issued) {
            std::vector<NotePayment> schedule;
            for (std::uint64_t j = 1; j <= 12; ++j) schedule.push_back({e->height() + 100000 * j, Amount(1000)});
            const NoteTx n = makeNote(*e, A, NoteKind::Issue, ++nonce, fee, {}, schedule, newMiner().address);
            require(e->submitNote(n, error), "note: " + error);
        }
        mineOne(*e, miners);
        if (issued >= next_report || issued >= target) {
            const double t1 = seconds();
            const std::uint64_t h = e->height();
            // Time per block with these notes open and nothing new submitted (10 empty blocks).
            const double tq = seconds();
            for (int i = 0; i < 10; ++i) mineOne(*e, miners);
            const double quiet_ms = 100.0 * (seconds() - tq);
            std::cout << "open notes " << issued << ": light state " << e->stateEncoding().size() << " B ("
                      << (issued ? (e->stateEncoding().size() - base_light) / issued : 0) << " B per note), ms per block "
                      << 1000.0 * (t1 - t0) / static_cast<double>(h - h0) << " issuing, " << quiet_ms << " quiet; RssAnon "
                      << statusKiB("RssAnon:") << " KiB, state_mb " << fs::file_size(dir + "/state/data.mdb") / 1000000 << std::endl;
            next_report = next_report ? next_report * 2 : 250;
            t0 = seconds();
            h0 = e->height();
        }
    }
}

// M3: an unsigned bank transaction; signBank signs it as `signer` and, for a founding, as every co-signer.
BankTx makeBank(const Engine& e, const Miner& signer, BankKind kind, std::uint64_t nonce, const Integer& fee_asset) {
    BankTx b;
    b.network_id = e.policy().network_id;
    b.kind = kind;
    b.signer = signer.address;
    b.fee_asset = fee_asset;
    b.fee = Amount(1);
    b.nonce = nonce;
    return b;
}

// The least fee: parameter 5 for each piece (founder, 2026-12-27). A piece is one prime sent to one receiver; a note, a
// bank transaction, a cash buy or a commit counts 2, and the primes it lists.
void feeTests() {
    const Policy policy;  // the start values
    const std::vector<Miner> miners{newMiner(), newMiner()};
    const Miner &A = miners[0], &B = miners[1];
    Engine e(policy);
    mineTo(e, 400, miners);
    require(e.minFee() == 10, "10u a piece at the start");
    std::vector<Integer> primes;  // A's, in increasing order
    for (const auto& x : e.assets().assets())
        if (x.isMain() && !(e.balance(A.address, x.q) < Amount(200000))) primes.push_back(x.q);
    require(primes.size() >= 3, "A holds three primes");
    const Integer p = primes[0], q = primes[1], f = primes[2];
    std::string error;
    auto low = [&](const std::string& what) { require(error.find("fee below") != std::string::npos, what + ": " + error); };
    // Transfers: outputs count, inputs do not.
    struct Case { std::vector<TransferInput> in; std::vector<TransferOutput> out; std::uint64_t pieces; std::string what; };
    const std::vector<Case> cases{
        {{{p, Amount(5)}}, {{p, Amount(5), B.address}}, 1, "part of one prime to one person"},
        {{{p, Amount(5)}, {q, Amount(5)}}, {{p, Amount(5), B.address}, {q, Amount(5), B.address}}, 2, "two primes to one person"},
        {{{p, Amount(5)}}, std::vector<TransferOutput>(5, {p, Amount(1), B.address}), 5, "one prime in five parts"}};
    std::uint64_t n = 0;
    Amount paid;
    for (const auto& c : cases) {
        auto with = [&](std::uint64_t fee) {
            auto in = c.in;
            in.push_back({f, Amount(fee)});
            return makeTransfer(e, A, in, c.out, f, fee, n + 1);
        };
        require(!e.submitTransfer(with(10 * c.pieces - 1), error), c.what + ": 1u short");
        low(c.what);
        require(e.submitTransfer(with(10 * c.pieces), error), c.what + ": " + error);
        paid = *paid.add(Amount(10 * c.pieces));
        ++n;
    }
    const Amount before = e.balance(A.address, f), pool = e.feePoolBalance(f);
    mineDecided(e, miners);
    require(e.nonce(A.address) == n && paid == Amount(80) && e.balance(A.address, f) == *before.sub(paid) &&
                e.feePoolBalance(f) == *pool.add(paid),
            "all three included, and the fees go to the pool");
    // The others: 2, and what they list.
    const std::vector<NotePayment> due{{e.height() + 100, Amount(500)}};
    auto note = [&](std::uint64_t fee) {
        NoteTx x = makeNote(e, A, NoteKind::Issue, n + 1, f, {}, due, B.address);
        x.fee = Amount(fee);
        x.signature = sign(A, noteSigningPayload(x));
        return x;
    };
    require(!e.submitNote(note(19), error), "a note for 19u");
    low("a note is 2 pieces");
    require(e.submitNote(note(20), error), "a note for 20u: " + error);
    const Hash256 id = noteId(note(20));
    mineDecided(e, miners);
    ++n;
    auto pay = [&](std::uint64_t fee) {
        NoteTx x = makeNote(e, A, NoteKind::Pay, n + 1, f, id, {}, {}, {{p, Amount(100)}, {q, Amount(100)}});
        x.fee = Amount(fee);
        x.signature = sign(A, noteSigningPayload(x));
        return x;
    };
    require(!e.submitNote(pay(39), error), "a payment in two primes for 39u");
    low("a note payment in two primes is 4 pieces");
    require(e.submitNote(pay(40), error), "a payment in two primes for 40u: " + error);
    BankTx bank = makeBank(e, A, BankKind::Found, n + 2, f);
    bank.fee = Amount(19);
    require(!e.submitBank(bank, error), "a bank transaction for 19u");
    low("a bank transaction is 2 pieces");
    bank.fee = Amount(20);
    require(!e.submitBank(bank, error) && error.find("fee below") == std::string::npos, "20u is enough (it fails later): " + error);
    CashTx buy;
    buy.network_id = policy.network_id;
    buy.kind = CashTxKind::Seal;
    buy.buyer = A.address;
    buy.nonce = n + 2;
    buy.seals.resize(1);
    buy.fee_asset = f;
    buy.fee = Amount(19);
    require(!e.submitCash(buy, {}, error), "a cash seal for 19u");
    low("a cash seal is 2 pieces");
    buy.fee = Amount(20);
    require(!e.submitCash(buy, {}, error) && error.find("fee below") == std::string::npos, "20u is enough (it fails later): " + error);
    // The vote: 0 to 10,000u a piece.
    ParameterValues v = defaultParameters();
    auto& least = v[static_cast<std::uint32_t>(Param::MinFee)];
    for (const std::uint64_t ok : {0, 10, 10000}) {
        least = ok;
        require(checkParameters(v).empty(), std::to_string(ok) + "u a piece can be voted: " + checkParameters(v));
    }
    least = 10001;
    require(!checkParameters(v).empty(), "above 0.01 P a piece cannot");
    std::cout << "  fees: 10u for each prime to each receiver; notes, banks and cash 2 pieces and what they list; at most 0.01 P a piece by vote\n";
}

void signBank(const Engine& e, BankTx& b, const Miner& signer, const std::vector<const Miner*>& all) {
    if (!e.hasKey(signer.address)) b.public_key = signer.key.public_key;
    b.cosigners.clear();
    for (const auto& a : bankFoundCosigners(b)) {
        BankSignature s;
        s.address = a;
        for (const Miner* m : all)
            if (m->address == a && !e.hasKey(a)) s.key = m->key.public_key;
        b.cosigners.push_back(s);
    }
    const Bytes payload = bankSigningPayload(b);
    b.signature = sign(signer, payload);
    for (auto& s : b.cosigners)
        for (const Miner* m : all)
            if (m->address == s.address) s.signature = sign(*m, payload);
}

void banksTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-banks-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = tmpl + "/chain";
    TestPolicy policy;
    policy.epoch_length = 1000;  // no distribution during these checks
    policy.snapshot_interval = 4;
    policy.parameters[pid(Param::FedTaxBp)] = 0;  // the Fed fund's money is counted to the unit here
    policy.parameters[pid(Param::BankMinCapital)] = 3000;  // 3,000u for the test
    policy.parameters[pid(Param::BankWaiting)] = 3;
    policy.parameters[pid(Param::RedeemDeadline)] = 2;
    policy.parameters[pid(Param::RateNotice)] = 150;
    policy.parameters[pid(Param::DiscountTerm)] = 30;
    policy.parameters[pid(Param::MinFedLoan)] = 100;
    policy.parameters[pid(Param::FxDeadline)] = 4;
    policy.parameters[pid(Param::FxDisputeWindow)] = 4;
    policy.parameters[pid(Param::FxMinSample)] = 100;
    policy.parameters[pid(Param::FxCapBtc)] = 1000;  // satoshi
    // Founders F1, F2 (miners, so they hold primes); the bank's deposit and operations keys; customers C1, C2.
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner()};
    const Miner &F1 = miners[0], &F2 = miners[1], &C1 = miners[2];
    const Miner D = newMiner(), O = newMiner(), C2 = newMiner();
    const std::vector<const Miner*> everyone{&F1, &F2, &C1, &D, &O, &C2};
    std::string error;
    auto opened = Engine::open(dir, policy, Genesis{}, error);
    require(opened.has_value(), "store: " + error);
    Engine& e = *opened;
    mineTo(e, 200, miners);
    const Integer a = assetWith(e, F1, 10000), b = assetWith(e, F2, 10000), c = assetWith(e, C1, 10000);
    std::set<Integer> seen_assets{a, b, c};  // a, b and c may be the same prime: totals count each once
    auto heldBy = [&](const Address& who) {
        Amount t;
        for (const auto& x : seen_assets) t = *t.add(e.balance(who, x));
        return t;
    };
    // Mine until the next n blocks hold no period boundary (interest, top-ups, retries), so a sequence's
    // amounts do not depend on where the test's heights fall.
    auto clearOfBoundary = [&](std::uint64_t n) {
        while (e.height() % kBankPeriod + n >= kBankPeriod) mineOne(e, miners);
    };
    require(e.banks().empty() && e.blocks().back().header.finance_root == Hash256{}, "no banks: finance_root is zero");

    // 1. Founding: F1 puts in 2,000u, F2 1,000u (capital 3,000u = parameter 83); D takes deposits, O operates.
    // Bank drill 2026-12-15: the capital is paid in first, by ordinary transfers to the operations address;
    // the founding declares the shares. Before it is paid in, a founding is refused at inclusion.
    const Amount o_a = e.balance(O.address, a), o_b = e.balance(O.address, b);
    BankTx found = makeBank(e, F1, BankKind::Found, 2, a);
    found.name = "First Test Bank";
    found.founders = {{F1.address, Amount(2000)}, {F2.address, Amount(1000)}};
    found.roles = {{BankRole::Deposit, D.address}, {BankRole::Operations, O.address}};
    signBank(e, found, F1, everyone);
    {
        BankTx bad = found;
        bad.cosigners.pop_back();
        require(!e.submitBank(bad, error) && error == "every founder and role address must sign", "all must sign: " + error);
        bad = found;
        bad.cosigners.back().signature = bad.cosigners.front().signature;
        require(!e.submitBank(bad, error), "a wrong co-signature is refused");
        bad = found;
        bad.roles = {{BankRole::Deposit, D.address}};
        signBank(e, bad, F1, everyone);
        require(!e.submitBank(bad, error) && error == "a bank needs a deposit address and an operations address", "roles: " + error);
        bad = found;
        bad.founders[1].share = Amount{};
        signBank(e, bad, F1, everyone);
        require(!e.submitBank(bad, error) && error == "every founder declares a share", "a share is declared: " + error);
        bad = found;
        bad.nonce = 1;
        signBank(e, bad, F1, everyone);
        require(e.submitBank(bad, error), "form ok: " + error);
        mineOne(e, miners);
        // Bank drill fix 1: included as refused, so F1's nonce 1 is used and later transactions are not blocked.
        require(e.banks().empty() && e.nonce(F1.address) == 1 && e.blocks().back().refused == std::vector<RefusalMark>{{RefusedSection::Banks, 0}} &&
                    e.lastRefusals().size() == 1 && e.lastRefusals()[0].second == "the operations addresses hold less than the declared capital",
                "nothing paid in yet: refused at inclusion, with its reason");
    }
    require(e.submitTransfer(makeTransfer(e, F1, {{a, Amount(2001)}}, {{a, Amount(2000), O.address}}, a, 1, 2), error), "F1 pays in: " + error);
    require(e.submitTransfer(makeTransfer(e, F2, {{b, Amount(1000)}}, {{b, Amount(999), O.address}}, b, 1, 1), error), "F2 pays in: " + error);
    mineOne(e, miners);
    {
        BankTx bad = found;
        bad.founders[1].share = Amount(999);  // 2,999u < 3,000u, though O holds it: refused at inclusion
        bad.nonce = 3;
        signBank(e, bad, F1, everyone);
        require(e.submitBank(bad, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.banks().empty() && e.nonce(F1.address) == 3 && e.lastRefusals().size() == 1 &&
                    e.lastRefusals()[0].second == "capital below parameter 83",
                "capital below parameter 83 is refused at inclusion");
        bad = found;  // 3,000u declared, 2,999u paid in
        bad.nonce = 4;
        signBank(e, bad, F1, everyone);
        require(e.submitBank(bad, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.banks().empty() && e.nonce(F1.address) == 4, "declared capital not held by the operations address: refused");
    }
    require(e.submitTransfer(makeTransfer(e, F2, {{b, Amount(2)}}, {{b, Amount(1), O.address}}, b, 1, 2), error), "F2 pays the rest: " + error);
    mineOne(e, miners);
    found.nonce = 5;
    signBank(e, found, F1, everyone);
    require(e.submitBank(found, error), "found: " + error);
    mineOne(e, miners);
    const Hash256 id = bankId(found);
    require(e.banks().banks.count(id) == 1, "the bank is registered");
    const Bank& bank = e.banks().banks.at(id);
    require(bank.registered == e.height() && bank.owners.size() == 2 && bank.owners[0].second == Amount(2000) &&
                bank.owners[1].second == Amount(1000) && !bank.frozen && bank.name == "First Test Bank",
            "owners hold shares by contribution");
    {
        // The contributions went to the operations address, less the paid-in Fed shares: 3% of 3,000u = 90u
        // (parameter 63: 6% subscribed, half paid in), now in the Fed fund.
        Amount before = o_a;
        if (!(a == b)) before = *before.add(o_b);
        require(heldBy(O.address) == *before.add(Amount(2910)) && bank.fed_shares == Amount(90) && heldBy(fedFundAddress()) == Amount(90),
                "contributions less 90u of Fed shares: " + heldBy(O.address).str());
    }
    require(e.blocks().back().header.finance_root == financeRoot(e.notes(), e.banks()) &&
                e.blocks().back().header.finance_root != Hash256{},
            "finance_root commits to the banks");
    {
        BankTx again = found;  // the same role addresses cannot found a second bank
        again.nonce = 6;
        again.name = "Second";
        signBank(e, again, F1, everyone);
        require(e.submitBank(again, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.banks().banks.size() == 1, "a role address belongs to one bank");
    }

    {
        // A founder who is also the operations address declares at most what it holds, less the fee.
        const Miner X = newMiner();
        const std::vector<const Miner*> two{&C1, &X};
        BankTx phantom = makeBank(e, C1, BankKind::Found, e.nonce(C1.address) + 1, c);
        phantom.founders = {{C1.address, e.mainBalance(C1.address)}};  // the fee comes out of it too: 1u short
        phantom.roles = {{BankRole::Deposit, X.address}, {BankRole::Operations, C1.address}};
        signBank(e, phantom, C1, two);
        require(e.submitBank(phantom, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.banks().banks.size() == 1, "capital the operations address does not hold beside the fee is refused");
    }

    // 2. Waiting period: deposits are refused until registered + parameter 84.
    std::uint64_t c1_nonce = e.nonce(C1.address);
    {
        const std::uint64_t active_at = bank.registered + 3;
        if (e.height() + 1 < active_at) {
            require(e.submitTransfer(makeTransfer(e, C1, {{c, Amount(501)}}, {{c, Amount(500), D.address}}, c, 1, c1_nonce + 1), error), "queued");
            mineOne(e, miners);
            require(e.nonce(C1.address) == c1_nonce, "a deposit before the waiting period ends is refused");
        }
        while (e.height() + 1 < active_at) mineOne(e, miners);
    }

    // 3. Deposits: C1 pays 500u to the deposit address and holds 500u of deposits at the bank.
    const Amount d_before = e.balance(D.address, c);
    require(e.submitTransfer(makeTransfer(e, C1, {{c, Amount(501)}}, {{c, Amount(500), D.address}}, c, 1, ++c1_nonce), error), "deposit: " + error);
    mineOne(e, miners);
    require(e.nonce(C1.address) == c1_nonce, "the deposit is included");
    require(e.banks().banks.at(id).deposits.at(C1.address) == Amount(500) && e.balance(D.address, c) == *d_before.add(Amount(450)) &&
                heldBy(reserveAddress(id)) == Amount(50),
            "500u of deposits; the primes are the bank's, 10% (parameter 62) in its reserve at once");

    // 4. Redeem and settle: C1 redeems 200u to C2; the bank pays from O.
    BankTx redeem = makeBank(e, C1, BankKind::Redeem, ++c1_nonce, c);
    redeem.bank = id;
    redeem.amount = Amount(200);
    redeem.payee = C2.address;
    signBank(e, redeem, C1, everyone);
    {
        BankTx too_much = redeem;
        too_much.amount = Amount(501);
        signBank(e, too_much, C1, everyone);
        require(e.submitBank(too_much, error), "form ok");
        mineOne(e, miners);
        require(e.nonce(C1.address) == c1_nonce && e.banks().banks.at(id).deposits.at(C1.address) == Amount(500),
                "redeeming more than one holds is refused (fix 1: included as refused, the nonce is used)");
        redeem.nonce = ++c1_nonce;
        signBank(e, redeem, C1, everyone);
    }
    require(e.submitBank(redeem, error), "redeem: " + error);
    mineOne(e, miners);
    const Hash256 rid = redemptionId(redeem);
    require(e.banks().redemptions.count(rid) && e.banks().banks.at(id).deposits.at(C1.address) == Amount(300),
            "the redemption is pending; 300u of deposits left");
    const Amount c2_before = e.mainBalance(C2.address);
    BankTx settle = makeBank(e, O, BankKind::Settle, 1, a);
    settle.bank = id;
    settle.redemption = rid;
    settle.money = {{a, Amount(200)}};
    signBank(e, settle, O, everyone);
    require(!e.submitBank(settle, error) && error == "a settlement carries no money: the chain pays from the operations addresses",
            "bank drill fix 5: a settlement names no money: " + error);
    settle.money.clear();
    settle.redemption[0] ^= 1;  // no such redemption
    signBank(e, settle, O, everyone);
    require(e.submitBank(settle, error), "form ok");
    mineOne(e, miners);
    require(e.banks().redemptions.count(rid) && e.nonce(O.address) == 1, "an unknown redemption is refused (fix 1: the nonce is used)");
    settle.nonce = 2;
    settle.redemption = rid;
    signBank(e, settle, O, everyone);
    require(e.submitBank(settle, error), "settle: " + error);
    mineOne(e, miners);
    require(!e.banks().redemptions.count(rid) && e.mainBalance(C2.address) == *c2_before.add(Amount(200)),
            "the chain paid C2 200u from the operations address");

    // 5. Reserve: O moves 150u into the reserve account; only the chain pays out of it.
    BankTx reserve = makeBank(e, O, BankKind::Reserve, 3, a);
    reserve.bank = id;
    reserve.money = {{a, Amount(150)}};
    signBank(e, reserve, O, everyone);
    require(e.submitBank(reserve, error), "reserve: " + error);
    mineOne(e, miners);
    require(heldBy(reserveAddress(id)) == Amount(200), "150u more in the reserve account: 200u");

    // 6. Part 2. Releases: with 300u of deposits and rho 10%, 30u must stay in the reserve (200u: 150u in a,
    // 50u in c).
    std::uint64_t o_nonce = 3;
    auto money = [](std::map<Integer, Amount> m) {
        std::vector<NoteMoney> out;
        for (const auto& [x, amount] : m) out.push_back({x, amount});
        return out;
    };
    auto twoAssets = [&](std::uint64_t in_c) {  // 150u of a and in_c of c, merged if a == c
        std::map<Integer, Amount> m{{a, Amount(150)}};
        m[c] = *m[c].add(Amount(in_c));
        return money(m);
    };
    BankTx release = makeBank(e, O, BankKind::Release, o_nonce + 1, a);
    release.bank = id;
    release.money = twoAssets(21);
    signBank(e, release, O, everyone);
    require(e.submitBank(release, error), "form ok: " + error);
    mineOne(e, miners);
    require(e.nonce(O.address) == ++o_nonce, "a release below parameter 62 of the deposits is refused (fix 1: the nonce is used)");
    release.nonce = o_nonce + 1;
    release.money = twoAssets(20);
    signBank(e, release, O, everyone);
    require(e.submitBank(release, error), "release: " + error);
    mineOne(e, miners);
    require(e.nonce(O.address) == ++o_nonce && heldBy(reserveAddress(id)) == Amount(30), "170u released; 30u stay");
    {
        BankTx stranger = makeBank(e, C1, BankKind::Release, ++c1_nonce, c);
        stranger.bank = id;
        stranger.money = {{a, Amount(1)}};
        signBank(e, stranger, C1, everyone);
        require(e.submitBank(stranger, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.nonce(C1.address) == c1_nonce, "only an operations address releases (refused, fix 1)");
        BankTx bad = release;
        bad.rate = 5;
        signBank(e, bad, O, everyone);
        require(!e.submitBank(bad, error) && error == "only a rate change names a rate", "rate only on a rate change: " + error);
    }

    // 7. Overdue: O keeps only 50u; C1 redeems 300u to C2 and the bank does not pay. After parameter 50 blocks
    // the bank is frozen; the reserve pays its 30u, then the operations address its 50u (owners before
    // customers); 220u stays owed.
    clearOfBoundary(15);
    {
        std::vector<TransferInput> in;
        std::vector<TransferOutput> out;
        std::map<Integer, Amount> held;
        for (const auto& x : seen_assets) held[x] = e.balance(O.address, x);
        for (const auto& [x, amount] : held) {
            if (amount == Amount{}) continue;
            const Amount spent = x == a ? *amount.sub(Amount(50)) : amount;  // 50u stay
            in.push_back({x, spent});
            out.push_back({x, x == a ? *spent.sub(Amount(1)) : spent, F1.address});  // 1u is the fee
        }
        const bool queued = e.submitTransfer(makeTransfer(e, O, in, out, a, 1, ++o_nonce), error);
        require(queued, "drain O: " + error);
        mineOne(e, miners);
        require(e.nonce(O.address) == o_nonce && e.balance(O.address, a) == Amount(50), "O holds 50u");
    }
    BankTx late = makeBank(e, C1, BankKind::Redeem, ++c1_nonce, c);
    late.bank = id;
    late.amount = Amount(300);
    late.payee = C2.address;
    signBank(e, late, C1, everyone);
    require(e.submitBank(late, error), "redeem: " + error);
    mineOne(e, miners);
    const Hash256 lid = redemptionId(late);
    const std::uint64_t due = e.banks().redemptions.at(lid).due;
    require(due == e.height() + 2 && !e.banks().banks.at(id).deposits.count(C1.address), "due in parameter 50 blocks; no deposits left");
    const Amount c2_mid = heldBy(C2.address);
    while (e.height() < due) mineOne(e, miners);
    require(!e.banks().banks.at(id).frozen, "not frozen within the deadline");
    mineOne(e, miners);
    require(e.banks().banks.at(id).frozen && e.banks().banks.at(id).frozen_at == e.height(), "frozen after the deadline");
    require(heldBy(C2.address) == *c2_mid.add(Amount(80)) && heldBy(reserveAddress(id)) == Amount{} && heldBy(O.address) == Amount{},
            "the reserve, then the operations address, paid what they held");
    require(e.banks().redemptions.at(lid).amount == Amount(220), "220u stays owed");
    std::uint64_t f1_nonce = e.nonce(F1.address);
    {
        const std::uint64_t n = e.nonce(C1.address);
        require(e.submitTransfer(makeTransfer(e, C1, {{c, Amount(11)}}, {{c, Amount(10), D.address}}, c, 1, n + 1), error), "queued");
        mineOne(e, miners);
        require(e.nonce(C1.address) == n + 1 && e.blocks().back().refused.size() == 1,
                "a frozen bank takes no deposits (the transfer is refused, fix 1)");
        c1_nonce = n + 1;
        // O gets primes again (not a retry: those come every kBankPeriod blocks), and cannot release while frozen.
        require(e.submitTransfer(makeTransfer(e, F1, {{a, Amount(301)}}, {{a, Amount(300), O.address}}, a, 1, ++f1_nonce), error), "refill: " + error);
        mineOne(e, miners);
        require(e.balance(O.address, a) == Amount(300) && e.banks().banks.at(id).frozen, "O refilled; still frozen");
        BankTx frozen_release = makeBank(e, O, BankKind::Release, o_nonce + 1, a);
        frozen_release.bank = id;
        frozen_release.money = {{a, Amount(1)}};
        signBank(e, frozen_release, O, everyone);
        require(e.submitBank(frozen_release, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.nonce(O.address) == ++o_nonce, "a frozen bank cannot release its reserve (refused, fix 1)");
    }
    // The bank pays the rest; with nothing overdue it unfreezes and takes deposits again.
    settle = makeBank(e, O, BankKind::Settle, ++o_nonce, a);
    settle.bank = id;
    settle.redemption = lid;
    signBank(e, settle, O, everyone);
    require(e.submitBank(settle, error), "settle: " + error);
    mineOne(e, miners);
    require(e.banks().redemptions.empty() && heldBy(C2.address) == *c2_mid.add(Amount(300)), "a frozen bank settles the rest");
    require(!e.banks().banks.at(id).frozen && e.banks().banks.at(id).frozen_at == 0, "paid: the bank unfreezes");

    // 8. Deposit rates: a rise applies at once; deposits earn from the first full period after they arrive.
    const Integer big = assetWith(e, C1, 200000);
    seen_assets.insert(big);
    BankTx rate = makeBank(e, O, BankKind::Rate, ++o_nonce, a);
    rate.bank = id;
    rate.rate = kMaxBankRate + 1;
    signBank(e, rate, O, everyone);
    require(!e.submitBank(rate, error) && error == "a deposit rate is at most 100% a year", "rate bound: " + error);
    rate.rate = kMaxBankRate;  // 100% a year, so the test's small deposits earn whole micro-units
    signBank(e, rate, O, everyone);
    require(e.submitBank(rate, error), "rate: " + error);
    mineOne(e, miners);
    require(e.banks().banks.at(id).rate == kMaxBankRate && e.banks().banks.at(id).next_rate_at == 0, "a rise applies at once");
    const Amount x(100000);
    if ((e.height() + 1) % kBankPeriod == 0) mineOne(e, miners);  // not in a boundary block
    require(e.submitTransfer(makeTransfer(e, C1, {{big, *x.add(Amount(1))}}, {{big, x, D.address}}, big, 1, ++c1_nonce), error), "deposit: " + error);
    mineOne(e, miners);
    require(e.banks().banks.at(id).deposits.at(C1.address) == x && e.banks().banks.at(id).fresh.at(C1.address) == x, "a fresh deposit");
    auto toBoundary = [&] {
        do mineOne(e, miners);
        while (e.height() % kBankPeriod != 0);
    };
    toBoundary();
    require(e.banks().banks.at(id).deposits.at(C1.address) == x && e.banks().banks.at(id).fresh.empty(), "no interest on a fresh deposit");
    toBoundary();
    const Amount x1 = *x.add(bankInterest(x, kMaxBankRate));
    require(bankInterest(x, kMaxBankRate) == Amount(2) && e.banks().banks.at(id).deposits.at(C1.address) == x1,
            "a full period earns interest: " + e.banks().banks.at(id).deposits.at(C1.address).str());
    // A cut is announced and applies at the first period boundary parameter 61 blocks away (150 here).
    rate = makeBank(e, O, BankKind::Rate, ++o_nonce, a);
    rate.bank = id;
    rate.rate = 500;
    signBank(e, rate, O, everyone);
    require(e.submitBank(rate, error), "cut: " + error);
    mineOne(e, miners);
    const std::uint64_t cut_at = (e.height() + 150 + kBankPeriod - 1) / kBankPeriod * kBankPeriod;
    require(e.banks().banks.at(id).rate == kMaxBankRate && e.banks().banks.at(id).next_rate == 500 &&
                e.banks().banks.at(id).next_rate_at == cut_at,
            "a cut waits for its notice");
    Amount expect = x1;
    while (e.height() < cut_at) {
        toBoundary();
        expect = *expect.add(bankInterest(expect, kMaxBankRate));
    }
    require(e.banks().banks.at(id).rate == 500 && e.banks().banks.at(id).next_rate_at == 0 &&
                e.banks().banks.at(id).deposits.at(C1.address) == expect,
            "the old rate up to the cut, then the new one");
    // A rise replaces an announced cut.
    rate = makeBank(e, O, BankKind::Rate, ++o_nonce, a);
    rate.bank = id;
    rate.rate = 100;
    signBank(e, rate, O, everyone);
    require(e.submitBank(rate, error), "cut: " + error);
    mineOne(e, miners);
    require(e.banks().banks.at(id).next_rate == 100, "announced");
    rate = makeBank(e, O, BankKind::Rate, ++o_nonce, a);
    rate.bank = id;
    rate.rate = 800;
    signBank(e, rate, O, everyone);
    require(e.submitBank(rate, error), "rise: " + error);
    mineOne(e, miners);
    require(e.banks().banks.at(id).rate == 800 && e.banks().banks.at(id).next_rate_at == 0, "a rise applies and drops the cut");

    // 8a. The bank's service record (reference-bank.md, 2026-12-17): set by an operations address, checked on
    // arrival, replaced, withdrawn.
    {
        const Miner service = newMiner();
        auto serviceTx = [&](const std::string& endpoint, const Bytes& key) {
            BankTx t = makeBank(e, O, BankKind::Service, ++o_nonce, a);
            t.bank = id;
            t.name = endpoint;
            t.evidence = key;
            signBank(e, t, O, everyone);
            return t;
        };
        for (const auto& [endpoint, key, why] : std::vector<std::tuple<std::string, Bytes, std::string>>{
                 {"bank.example:9450", {}, "both an endpoint and a key"},
                 {"", service.key.public_key, "both an endpoint and a key"},
                 {"bank.example", service.key.public_key, "host:port"},
                 {"bank.example:0", service.key.public_key, "host:port"},
                 {"bank.example:70000", service.key.public_key, "host:port"},
                 {"bank example:9450", service.key.public_key, "host:port"}}) {
            const BankTx bad = serviceTx(endpoint, key);
            --o_nonce;
            std::string reason;
            const bool ok = e.submitBank(bad, reason);
            require(!ok && reason.find(why) != std::string::npos, "service record refused (" + endpoint + "): " + reason);
        }
        require(e.submitBank(serviceTx("bank-a.example:9450", service.key.public_key), error), "service: " + error);
        mineOne(e, miners);
        require(e.banks().banks.at(id).endpoint == "bank-a.example:9450" && e.banks().banks.at(id).service_key == service.key.public_key,
                "the service record is in the bank table");
        // Only an operations address sets it: a customer's is included as refused (fee paid, nothing set).
        BankTx stranger = makeBank(e, C1, BankKind::Service, ++c1_nonce, big);
        stranger.bank = id;
        stranger.name = "evil.example:9450";
        stranger.evidence = C1.key.public_key;
        signBank(e, stranger, C1, everyone);
        require(e.submitBank(stranger, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.nonce(C1.address) == c1_nonce && e.banks().banks.at(id).endpoint == "bank-a.example:9450", "a customer cannot set it");
        require(e.submitBank(serviceTx("", {}), error), "withdraw: " + error);
        mineOne(e, miners);
        require(e.banks().banks.at(id).endpoint.empty() && e.banks().banks.at(id).service_key.empty(), "withdrawn");
        require(e.submitBank(serviceTx("10.0.0.7:9450", service.key.public_key), error), "set again: " + error);
        mineOne(e, miners);
        require(e.banks().banks.at(id).endpoint == "10.0.0.7:9450", "set again");
    }

    // 8b. The automatic reserve and its top-up (the founder, 2026-12-07). 10% of every deposit went to the
    // reserve at once, and the top-ups at the boundaries kept it at rho through the interest.
    {
        Amount d;
        for (const auto& [who, x] : e.banks().banks.at(id).deposits) d = *d.add(x);
        require(!e.banks().banks.at(id).reserve_short && !(heldBy(reserveAddress(id)) < reserveShare(d, 1000)), "the reserve is at rho");
    }
    // Run it down: O gives all its primes away; C1 redeems 60,000u and the bank does not pay, so the
    // reserve pays at the deadline. C1 then lends O exactly what is left and O settles, keeping nothing;
    // at the next boundary the reserve is below rho of the remaining deposits and O cannot fill it.
    clearOfBoundary(12);
    {
        std::vector<TransferInput> in;
        std::vector<TransferOutput> out;
        for (const auto& x : seen_assets) {
            const Amount have = e.balance(O.address, x);
            if (have == Amount{}) continue;
            in.push_back({x, have});
            const Amount give = x == a ? *have.sub(Amount(1)) : have;  // 1u of a is the fee
            if (give != Amount{}) out.push_back({x, give, F1.address});
        }
        const bool queued = e.submitTransfer(makeTransfer(e, O, in, out, a, 1, ++o_nonce), error);
        require(queued, "O gives its primes away: " + error);
        mineOne(e, miners);
        require(e.nonce(O.address) == o_nonce && heldBy(O.address) == Amount{}, "O holds nothing");
    }
    BankTx run = makeBank(e, C1, BankKind::Redeem, ++c1_nonce, big);
    run.bank = id;
    run.amount = Amount(60000);
    run.payee = C2.address;
    signBank(e, run, C1, everyone);
    require(e.submitBank(run, error), "redeem: " + error);
    mineOne(e, miners);
    const Hash256 run_id = redemptionId(run);
    const Amount reserve_before = heldBy(reserveAddress(id));
    while (e.height() <= e.banks().redemptions.at(run_id).due) mineOne(e, miners);
    const Amount rest = e.banks().redemptions.at(run_id).amount;
    require(e.banks().banks.at(id).frozen && heldBy(reserveAddress(id)) == Amount{} && rest == *Amount(60000).sub(reserve_before),
            "overdue: the reserve paid all it held");
    {
        const Amount lend = *rest.add(Amount(1));  // the settlement and O's fee
        const bool queued = e.submitTransfer(makeTransfer(e, C1, {{big, *lend.add(Amount(1))}}, {{big, lend, O.address}}, big, 1, ++c1_nonce), error);
        require(queued, "C1 lends O: " + error);
        BankTx pay = makeBank(e, O, BankKind::Settle, ++o_nonce, big);
        pay.bank = id;
        pay.redemption = run_id;
        signBank(e, pay, O, everyone);
        {   // O holds nothing yet, so its settlement may not wait (memory audit 2026-12-17); after the loan it may.
            std::string why;
            const bool early = e.submitBank(pay, why);
            require(!early && why == "the fee holding cannot pay the fee", "an empty fee holding cannot queue: " + why);
        }
        mineOne(e, miners);
        { std::string why; const bool ok = e.submitBank(pay, why); require(ok, "settle: " + why); }
        mineOne(e, miners);
        require(e.banks().redemptions.empty() && !e.banks().banks.at(id).frozen && heldBy(O.address) == Amount{},
                "settled with nothing to spare: unfrozen");
    }
    toBoundary();
    require(e.banks().banks.at(id).reserve_short && !e.banks().banks.at(id).frozen, "below rho and nothing to fill it: short, not frozen");
    {
        const bool queued = e.submitTransfer(makeTransfer(e, C1, {{big, Amount(101)}}, {{big, Amount(100), D.address}}, big, 1, ++c1_nonce), error);
        require(queued, "queued: " + error);
        mineOne(e, miners);
        require(e.nonce(C1.address) == c1_nonce && e.blocks().back().refused.size() == 1,
                "a bank short of its reserve takes no deposits (refused, fix 1)");
    }
    // O fills the reserve by hand: deposits are taken again at once.
    {
        const bool queued = e.submitTransfer(makeTransfer(e, C1, {{big, Amount(10001)}}, {{big, Amount(10000), O.address}}, big, 1, ++c1_nonce), error);
        require(queued, "C1 lends O again: " + error);
        mineOne(e, miners);  // O's fee holding must hold the fee when the fill arrives (memory audit 2026-12-17)
        BankTx fill = makeBank(e, O, BankKind::Reserve, ++o_nonce, big);
        fill.bank = id;
        fill.money = {{big, Amount(9000)}};
        signBank(e, fill, O, everyone);
        require(e.submitBank(fill, error), "fill: " + error);
        mineOne(e, miners);
        require(!e.banks().banks.at(id).reserve_short, "filled: no longer short");
        const bool again = e.submitTransfer(makeTransfer(e, C1, {{big, Amount(101)}}, {{big, Amount(100), D.address}}, big, 1, ++c1_nonce), error);
        require(again, "queued: " + error);
        mineOne(e, miners);
        require(e.nonce(C1.address) == c1_nonce, "deposits are taken again");
    }

    // 9. Activation checks: a second bank whose operations address gives away its capital in the waiting
    // period is not activated; once refilled, it is, at the next retry (kBankPeriod blocks later).
    const Miner D2 = newMiner(), O2 = newMiner();
    // Founded by C2, who owns no share of the first bank (so bank 2 can back bank 1's paper below).
    const std::vector<const Miner*> second{&C2, &D2, &O2};
    require(e.submitTransfer(makeTransfer(e, C2, {{big, Amount(3001)}}, {{big, Amount(3000), O2.address}}, big, 1, e.nonce(C2.address) + 1), error),
            "C2 pays in: " + error);
    mineOne(e, miners);
    BankTx found2 = makeBank(e, C2, BankKind::Found, e.nonce(C2.address) + 1, big);
    found2.founders = {{C2.address, Amount(3000)}};
    found2.roles = {{BankRole::Deposit, D2.address}, {BankRole::Operations, O2.address}};
    signBank(e, found2, C2, second);
    require(e.submitBank(found2, error), "found 2: " + error);
    mineOne(e, miners);
    const Hash256 id2 = bankId(found2);
    require(e.banks().banks.count(id2) == 1, "the second bank is registered");
    const std::uint64_t start = e.banks().banks.at(id2).registered + 3;
    require(e.submitTransfer(makeTransfer(e, O2, {{big, Amount(2910)}}, {{big, Amount(2909), C2.address}}, big, 1, 1), error), "drain O2: " + error);
    mineOne(e, miners);
    require(e.height() < start - 1 && e.balance(O2.address, big) == Amount{}, "O2 gave its capital away in the waiting period");
    while (e.height() < start) mineOne(e, miners);
    require(!e.banks().banks.at(id2).active, "below parameter 83 at the end of the wait: not activated");
    require(e.submitTransfer(makeTransfer(e, C2, {{big, Amount(5001)}}, {{big, Amount(5000), O2.address}}, big, 1, e.nonce(C2.address) + 1), error),
            "refill O2: " + error);
    while (e.height() + 2 < start + kBankPeriod) mineOne(e, miners);
    require(!e.banks().banks.at(id2).active, "checks are retried every kBankPeriod blocks");
    mineOne(e, miners);
    require(e.banks().banks.at(id2).active, "refilled: activated at the retry");
    require(e.banks().banks.at(id).active, "the first bank was activated at the end of its wait");
    // The interbank rate: O2 (bank 2) sells O (bank 1) a note: 550u in a tenth of a year for 500u now, so
    // 10% over the term, 100% a year; the discount rate would be that plus 2%, but is capped.
    {
        const std::uint64_t end = e.height() + 1 + kBlocksPerYear / 10;
        Integer pay_in = a;  // O holds what the fund lent it, in whichever asset the fund paid
        for (const auto& x : seen_assets)
            if (!(e.balance(O.address, x) < Amount(500))) pay_in = x;
        const NoteTx ib = makeNote(e, O2, NoteKind::Issue, 2, big, {}, {{end, Amount(550)}}, O.address, {{pay_in, Amount(500)}}, &O);
        require(e.submitNote(ib, error), "interbank note: " + error);
        mineOne(e, miners);
        require(e.notes().count(noteId(ib)) && e.banks().interbank == std::vector<std::uint64_t>{10000} && interbankRate(e.banks()) == 10000 &&
                    discountRate(e.banks(), 200, 500) == 2000,
                "one interbank sample at 100% a year; the discount rate is capped at 4 x the 5% floor");
        // Bank drill 2026-12-15, fix 3: short notes. 2 P repaying 2.0001 P after 3,000 blocks gains 0.5 bp,
        // which used to round to 0 before annualizing; it is 7.00% a year.
        require(interbankSample(Amount(2000100), Amount(2000000), 3000) == 700 &&
                    interbankSample(Amount(2004000), Amount(2000000), 100000) == 840 &&
                    interbankSample(Amount(550), Amount(500), kBlocksPerYear / 10) == 10000 &&
                    interbankSample(Amount(500), Amount(500), 10) == 0 && interbankSample(Amount(1000), Amount(1), 1) == 100000,
                "interbank samples: short notes keep their rate; no gain is 0; capped at 1,000%");
    }
    // 9b. The discount window. Someone gives the Fed fund 1,000u (it lends only what it holds); bank 2 (O2)
    // owes O 1,000u on a note due in 20 blocks, so another bank answers for it: pledged at the 20% haircut
    // it lends at most 800u; bank 1's limit is 10 x 90u of Fed shares = 900u. A note only C1 answers for
    // is not eligible.
    clearOfBoundary(5);
    std::uint64_t f1_n = e.nonce(F1.address);
    {
        const bool queued = e.submitTransfer(makeTransfer(e, F1, {{a, Amount(1001)}}, {{a, Amount(1000), fedFundAddress()}}, a, 1, ++f1_n), error);
        require(queued, "gift to the fund: " + error);
    }
    const NoteTx owe = makeNote(e, O2, NoteKind::Issue, 3, big, {}, {{e.height() + 20, Amount(1000)}}, O.address);
    require(e.submitNote(owe, error), "note: " + error);
    const NoteTx weak = makeNote(e, C1, NoteKind::Issue, ++c1_nonce, c, {}, {{e.height() + 20, Amount(1000)}}, O.address);
    require(e.submitNote(weak, error), "note: " + error);
    mineOne(e, miners);
    const Hash256 nid = noteId(owe);
    require(e.notes().count(nid) && e.notes().count(noteId(weak)) && heldBy(fedFundAddress()) == Amount(90 + 90 + 1000),
            "both notes are O's; the fund holds two banks' Fed shares and the gift");
    {
        BankTx unbacked = makeBank(e, O, BankKind::Borrow, o_nonce + 1, big);
        unbacked.bank = id;
        unbacked.notes = {noteId(weak)};
        unbacked.amount = Amount(100);
        signBank(e, unbacked, O, everyone);
        require(e.submitBank(unbacked, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.nonce(O.address) == ++o_nonce && e.banks().loans.empty(), "a note no other bank answers for is refused (fix 1)");
    }
    BankTx borrow = makeBank(e, O, BankKind::Borrow, o_nonce + 1, big);
    borrow.bank = id;
    borrow.notes = {nid};
    borrow.amount = Amount(801);
    signBank(e, borrow, O, everyone);
    require(e.submitBank(borrow, error), "form ok: " + error);
    mineOne(e, miners);
    require(e.nonce(O.address) == ++o_nonce && e.banks().loans.empty(), "more than the note less its haircut is refused (fix 1)");
    borrow.nonce = o_nonce + 1;
    borrow.amount = Amount(600);
    signBank(e, borrow, O, everyone);
    const Amount o_before = heldBy(O.address);
    require(e.submitBank(borrow, error), "borrow: " + error);
    mineOne(e, miners);
    ++o_nonce;
    const Hash256 lid1 = fedLoanId(borrow);
    require(e.banks().loans.count(lid1) && e.banks().loans.at(lid1).principal == Amount(600) && e.banks().loans.at(lid1).rate == 2000 &&
                e.banks().loans.at(lid1).least == e.height() + 30 && heldBy(O.address) == *o_before.add(Amount(599)),
            "600u lent (less O's fee); the rate is fixed, the least interest is the term's (30 blocks, below parameter 77)");
    {
        NoteTx pass = makeNote(e, O, NoteKind::Endorse, o_nonce + 1, big, nid, {}, F1.address);
        require(!e.submitNote(pass, error) && error == "the note is pledged to the Fed fund",
                "a pledged note cannot be endorsed (refused when sent): " + error);
        mineOne(e, miners);
        require(e.nonce(O.address) == o_nonce && e.notes().at(nid).holder == O.address, "the note stays with O");
    }
    {
        const bool queued = e.submitTransfer(makeTransfer(e, C1, {{big, Amount(1001)}}, {{big, Amount(1000), O.address}}, big, 1, ++c1_nonce), error);
        require(queued, "C1 sends O what it repays with: " + error);  // applied before the bank transactions of the block
    }
    BankTx repay = makeBank(e, O, BankKind::Repay, ++o_nonce, big);
    repay.bank = id;
    repay.loan = lid1;
    signBank(e, repay, O, everyone);
    require(e.submitBank(repay, error), "repay: " + error);
    mineOne(e, miners);
    require(e.banks().loans.empty(), "repaid: the pledge ends");
    // Interest for the blocks used (2026-12-17): 10 P at 20% a year, a day at least; payments take interest first.
    {
        FedLoan l{id, O.address, Amount(10000000), Amount{}, 2000, 1000, 1000 + 11520, 1000 + 345600, {}};
        const Amount day = termInterest(l.principal, 2000, 11520);
        require(day == Amount(5479) && fedLoanOwed(l, 1001) == Amount(10005479) && fedLoanOwed(l, 1000 + 11520) == Amount(10005479) &&
                    fedLoanOwed(l, 1000 + 23040) == Amount(10010958) && fedLoanOwed(l, 1000 + 345600) == Amount(10164383),
                "a Fed loan costs the blocks used, a day at least");
        fedLoanPay(l, Amount(4383), 1000 + 345600);
        require(l.principal == Amount(10000000) && l.interest == Amount(160000) && fedLoanOwed(l, 1000 + 345600) == Amount(10160000),
                "a small payment lowers the interest only");
        fedLoanPay(l, Amount(5160000), 1000 + 345600);
        require(l.principal == Amount(5000000) && l.interest == Amount{} && fedLoanOwed(l, 1000 + 345600 + 11520) == Amount(5002739),
                "then the principal; interest runs on what is left");
    }
    // Not repaid by a bank that can pay (2026-12-17): the chain takes it from the operations address; the note stays O's.
    BankTx borrow2 = makeBank(e, O, BankKind::Borrow, ++o_nonce, big);
    borrow2.bank = id;
    borrow2.notes = {nid};
    borrow2.amount = Amount(600);
    signBank(e, borrow2, O, everyone);
    require(e.submitBank(borrow2, error), "borrow again: " + error);
    mineOne(e, miners);
    const std::uint64_t loan_due = e.banks().loans.at(fedLoanId(borrow2)).due;
    while (e.height() <= loan_due) mineOne(e, miners);
    require(e.banks().loans.empty() && e.notes().at(nid).holder == O.address && !e.banks().banks.at(id).frozen &&
                heldBy(fedFundAddress()) == Amount(90 + 90 + 1000),
            "not repaid: the bank had the money, so the chain took it; the fund is whole, the note free, no freeze");
    // Not repaid by a bank without money: O sends all it has away. The note goes to the loan's own account, the
    // bank is frozen, and only what the issuer really pays lowers the debt; the rest goes back to the bank.
    clearOfBoundary(5);
    {
        const NoteTx owe2 = makeNote(e, O2, NoteKind::Issue, 4, big, {}, {{e.height() + 20, Amount(1000)}}, O.address);
        require(e.submitNote(owe2, error), "a second note: " + error);
        mineOne(e, miners);
        const Hash256 nid2 = noteId(owe2);
        o_nonce = e.nonce(O.address);
        BankTx b3 = makeBank(e, O, BankKind::Borrow, ++o_nonce, big);
        b3.bank = id;
        b3.notes = {nid2};
        b3.amount = Amount(600);
        signBank(e, b3, O, everyone);
        require(e.submitBank(b3, error), "borrow a third time: " + error);
        mineOne(e, miners);
        const Hash256 lid3 = fedLoanId(b3);
        const std::uint64_t due3 = e.banks().loans.at(lid3).due;
        const Address taken = fedLoanAddress(lid3);
        auto empty = [&] {  // O keeps nothing (the fee comes out of the last asset)
            std::vector<TransferInput> in;
            std::vector<TransferOutput> out;
            for (const auto& x : seen_assets) {
                const Amount have = e.balance(O.address, x);
                if (have == Amount{}) continue;
                in.push_back({x, have});
                out.push_back({x, have, F1.address});
            }
            if (out.empty()) return;
            for (auto& o : out)
                if (Amount(1) < o.amount) { o.amount = *o.amount.sub(Amount(1)); require(e.submitTransfer(makeTransfer(e, O, in, out, o.asset, 1, ++o_nonce), error), "O empties: " + error); break; }
        };
        while (e.height() < due3 - 1) mineOne(e, miners);
        empty();
        mineOne(e, miners);
        require(heldBy(O.address) == Amount{} && e.height() == due3, "O holds nothing at the deadline");
        mineOne(e, miners);
        require(e.notes().at(nid2).holder == taken && e.banks().banks.at(id).frozen && e.banks().loans.count(lid3) &&
                    fedLoanOwed(e.banks().loans.at(lid3), e.height()) == Amount(600),
                "nothing to take: the note passes, the bank is frozen, all of it stays owed");
        const Amount fund0 = heldBy(fedFundAddress());
        require(e.submitNote(makeNote(e, O2, NoteKind::Pay, 5, big, nid2, {}, {}, {{big, Amount(250)}}), error), "pay 250u: " + error);
        mineOne(e, miners);
        require(heldBy(fedFundAddress()) == *fund0.add(Amount(250)) && fedLoanOwed(e.banks().loans.at(lid3), e.height()) == Amount(350) &&
                    e.banks().banks.at(id).frozen && heldBy(taken) == Amount{},
                "a payment on the note lowers the debt as it arrives");
        require(e.submitNote(makeNote(e, O2, NoteKind::Pay, 6, big, nid2, {}, {}, {{big, Amount(500)}}), error), "pay 500u: " + error);
        mineOne(e, miners);
        require(e.banks().loans.empty() && heldBy(fedFundAddress()) == *fund0.add(Amount(600)) && heldBy(O.address) == Amount(150) &&
                    e.notes().at(nid2).holder == O.address && !e.banks().banks.at(id).frozen,
                "paid in full: 150u above the debt and the note's open rest go back to the bank, which unfreezes");
    }

    // 9c. The FX desk (built 2026-12-07). Bank 1's capital is 3,000u, so its net open position is at most
    // 600u of value (parameter 71, 20%). C1 is the customer; O the bank's desk.
    {
        auto oNext = [&] { return e.nonce(O.address) + 1; };
        auto cNext = [&] { return e.nonce(C1.address) + 1; };
        require(e.submitTransfer(makeTransfer(e, C1, {{big, Amount(3001)}}, {{big, Amount(3000), O.address}}, big, 1, cNext()), error),
                "fund the desk: " + error);
        mineOne(e, miners);
        auto pay = [&](std::uint64_t sat, std::uint64_t primes, std::uint8_t tag) {  // the customer sold BTC: the bank pays primes
            BankTx t = makeBank(e, O, BankKind::FxTrade, oNext(), big);
            t.bank = id;
            t.currency = kFxBtc;
            t.side = kFxCustomerSells;
            t.other_amount = Amount(sat);
            t.quote[0] = tag;
            t.other_tx[0] = tag;
            t.payee = C1.address;
            t.money = {{big, Amount(primes)}};
            signBank(e, t, O, everyone);
            return t;
        };
        auto buy = [&](std::uint64_t sat, std::uint64_t primes, std::uint8_t tag) {  // the customer buys BTC: primes locked
            BankTx t = makeBank(e, C1, BankKind::FxTrade, cNext(), big);
            t.bank = id;
            t.currency = kFxBtc;
            t.side = kFxCustomerBuys;
            t.other_amount = Amount(sat);
            t.quote[0] = tag;
            t.money = {{big, Amount(primes)}};
            signBank(e, t, C1, everyone);
            return t;
        };
        auto fill = [&](const Hash256& trade, std::uint8_t tag) {  // tag 0: a refund
            BankTx t = makeBank(e, O, BankKind::FxFill, oNext(), big);
            t.bank = id;
            t.trade = trade;
            t.other_tx[0] = tag;
            signBank(e, t, O, everyone);
            return t;
        };
        auto refused = [&](const BankTx& t, const Address& who, const std::string& what) {  // fix 1: included as refused
            const std::uint64_t n = e.nonce(who);
            require(e.submitBank(t, error), "form ok: " + error);
            mineOne(e, miners);
            require(e.nonce(who) == n + 1 && e.lastRefusals().size() == 1 && e.lastRefusals()[0].first == sha3(encode(t)), what);
        };
        auto pos = [&] { return e.banks().banks.at(id).fx.count(kFxBtc) ? e.banks().banks.at(id).fx.at(kFxBtc) : FxPosition{}; };
        {
            BankTx bad = buy(100, 40, 1);
            bad.payee = C2.address;
            signBank(e, bad, C1, everyone);
            require(!e.submitBank(bad, error), "a buy names no payee");
            BankTx self = pay(100, 40, 1);
            self.payee = D.address;
            signBank(e, self, O, everyone);
            refused(self, O.address, "a bank does not trade with itself");
        }
        // Before any priced trade the open BTC position is limited by amount (parameter 75: 1,000 sat here).
        refused(pay(1001, 400, 2), O.address, "above the cap before a price");
        const Amount c1_before = heldBy(C1.address);
        BankTx p1 = pay(500, 200, 3);
        require(e.submitBank(p1, error), "pay: " + error);
        mineOne(e, miners);
        require(heldBy(C1.address) == *c1_before.add(Amount(200)) && pos().bought == Amount(500), "the bank paid 200u for 500 sat: long");
        require(fxPrice(e.banks(), kFxBtc) == Amount(40000000), "a price sample: 200u for 500 sat is 40,000,000u per coin");
        // Priced now: 1,500 sat at that price is 600u, the limit; 10 sat more is refused.
        require(e.submitBank(pay(1000, 400, 4), error), "pay to the limit: " + error);
        mineOne(e, miners);
        require(pos().bought == Amount(1500), "long 1,500 sat = 600u: at the limit");
        refused(pay(10, 4, 5), O.address, "beyond 20% of capital is refused");
        {
            BankTx t = pay(10, 4, 5);
            BankTx back;
            require(decode(encode(t), back, policy.limits, error) && back == t, "FX trade round trip: " + error);
        }
        // The customer buys 300 sat for 120u: locked, filled (reducing the position: always allowed), then the
        // dispute window passes and the primes go to the bank.
        const BankTx b1 = buy(300, 120, 6);
        require(e.submitBank(b1, error), "buy: " + error);
        mineOne(e, miners);
        const Hash256 t1 = fxTradeId(b1);
        require(e.banks().fx_locks.count(t1) && heldBy(fxEscrowAddress()) == Amount(120), "120u locked");
        {
            BankTx stranger = makeBank(e, C2, BankKind::FxFill, e.nonce(C2.address) + 1, big);
            stranger.bank = id;
            stranger.trade = t1;
            stranger.other_tx[0] = 7;
            signBank(e, stranger, C2, everyone);
            refused(stranger, C2.address, "only an operations address fills");
        }
        require(e.submitBank(fill(t1, 7), error), "fill: " + error);
        mineOne(e, miners);
        require(pos().sold == Amount(300) && e.banks().fx_locks.at(t1).filled_at == e.height(), "filled: short 300 sat against the long");
        require(e.banks().fx_prices.at(kFxBtc).size() == 2, "a fill is not a price sample until it settles");
        require(e.submitBank(pay(300, 120, 13), error), "back to the limit: " + error);
        mineOne(e, miners);
        refused(fill(t1, 0), O.address, "undoing an undisputed fill past the limit is refused");
        const Amount o_before = heldBy(O.address);
        const std::uint64_t release_at = e.banks().fx_locks.at(t1).due;
        while (e.height() <= release_at) mineOne(e, miners);
        require(!e.banks().fx_locks.count(t1) && heldBy(O.address) == *o_before.add(Amount(120)) && heldBy(fxEscrowAddress()) == Amount{},
                "undisputed: the primes went to the bank");
        // Not filled by the deadline: the primes go back.
        // Bank drill 2026-12-15, fix 2: a lock below parameter 74 is allowed (it is only not a price sample).
        const BankTx small = buy(100, 99, 14);
        require(e.submitBank(small, error), "small buy: " + error);
        mineOne(e, miners);
        require(e.banks().fx_locks.count(fxTradeId(small)), "a lock below parameter 74 is accepted");
        require(e.submitBank(fill(fxTradeId(small), 0), error), "refund the small lock: " + error);
        mineOne(e, miners);
        require(!e.banks().fx_locks.count(fxTradeId(small)), "the small lock is refunded");
        const Amount c1_mid = heldBy(C1.address);
        const BankTx b2 = buy(100, 100, 8);
        require(e.submitBank(b2, error), "buy: " + error);
        mineOne(e, miners);
        const std::uint64_t deadline = e.banks().fx_locks.at(fxTradeId(b2)).deadline;
        while (e.height() <= deadline) mineOne(e, miners);
        require(!e.banks().fx_locks.count(fxTradeId(b2)) && heldBy(C1.address) == *c1_mid.sub(Amount(1)), "unfilled: back to the customer (less the fee)");
        // Disputed: held past the window, until the bank refunds; the fill is undone in the position.
        const BankTx b3 = buy(100, 100, 9);
        require(e.submitBank(b3, error), "buy: " + error);
        mineOne(e, miners);
        const Hash256 t3 = fxTradeId(b3);
        require(e.submitBank(fill(t3, 10), error), "fill: " + error);
        mineOne(e, miners);
        require(pos().sold == Amount(400), "filled");
        BankTx dispute = makeBank(e, C1, BankKind::FxDispute, cNext(), big);
        dispute.bank = id;
        dispute.trade = t3;
        dispute.evidence = {1, 2, 3};
        signBank(e, dispute, C1, everyone);
        require(e.submitBank(dispute, error), "dispute: " + error);
        mineOne(e, miners);
        const std::uint64_t window = e.height() + 6;
        while (e.height() <= window) mineOne(e, miners);
        require(e.banks().fx_locks.count(t3) && e.banks().fx_locks.at(t3).disputed && e.banks().banks.at(id).fx_disputes == 1,
                "disputed: still locked after the window");
        const Amount c1_late = heldBy(C1.address);
        require(e.submitBank(fill(t3, 0), error), "refund: " + error);
        mineOne(e, miners);
        require(!e.banks().fx_locks.count(t3) && heldBy(C1.address) == *c1_late.add(Amount(100)) && pos().sold == Amount(300),
                "refunded: the primes went back and the fill is undone");
        // A dispute with no locked trade (the bank took the customer's bitcoin and did not pay) is recorded.
        BankTx open_dispute = makeBank(e, C1, BankKind::FxDispute, cNext(), big);
        open_dispute.bank = id;
        open_dispute.currency = kFxBtc;
        open_dispute.quote[0] = 11;
        open_dispute.other_tx[0] = 11;
        open_dispute.evidence = {4, 5, 6};
        signBank(e, open_dispute, C1, everyone);
        require(e.submitBank(open_dispute, error), "dispute: " + error);
        mineOne(e, miners);
        require(e.banks().banks.at(id).fx_disputes == 1 && e.banks().banks.at(id).fx_claims == 1, "recorded as an unverified claim");
        {
            BankTx back;
            require(decode(encode(open_dispute), back, policy.limits, error) && back == open_dispute, "FX dispute round trip: " + error);
        }
        // At most 4 open trades per customer at a bank; they stay open, so replay and reopening cover the locks.
        for (std::uint8_t tag = 20; tag < 24; ++tag) {
            require(e.submitBank(buy(100, 100, tag), error), "buy: " + error);
            mineOne(e, miners);
        }
        refused(buy(100, 100, 24), C1.address, "a fifth open trade of one customer is refused");
        require(e.banks().fx_locks.size() == 4 && e.banks().fx_open.at(id) == 4, "four open FX trades");
    }



    // 10. Encodings, replay and reopening.
    {
        for (const BankTx* t : {&found, &redeem, &settle, &reserve, &release, &rate, &borrow, &repay}) {
            BankTx back;
            require(decode(encode(*t), back, policy.limits, error) && back == *t, "bank transaction round trip: " + error);
            Bytes longer = encode(*t);
            longer.push_back(0);
            require(!decode(longer, back, policy.limits, error), "trailing bytes refused");
        }
    }
    const Hash256 root = e.stateRoot();
    const BankTable table = e.banks();
    {
        std::vector<Block> all;
        for (std::uint64_t h = 1; h <= e.height(); ++h) {
            Bytes raw;
            std::optional<Bytes> ring;
            Block blk;
            require(e.storedHeight(h, raw, ring, error) && decode(raw, blk, policy.limits, error), "stored block: " + error);
            all.push_back(blk);
        }
        auto replayed = Engine::replay(policy, all, error);
        require(replayed && replayed->stateRoot() == root && replayed->banks() == table, "replay reproduces the banks: " + error);
    }
    opened.reset();
    auto again = Engine::open(dir, policy, Genesis{}, error);
    require(again && again->stateRoot() == root && again->banks() == table, "reopening (snapshot and replay) keeps the banks: " + error);
    fs::remove_all(tmpl);
    std::cout << "banks: founding, waiting period, deposits, redemption and settlement, reserve, releases above rho, deadline "
                 "freeze paid from the reserve then the operations address, unfreezing, deposit rates and interest, activation "
                 "checks, automatic reserves, Fed shares, the discount window and the interbank rate, the FX desk, encodings, replay and reopening ok\n";
}

// Account liens (monetary-layer.md, "Account liens"; 2026-12-13).
NoteTx lienIssue(const Engine& e, const Miner& signer, const Integer& fee_asset, std::vector<NotePayment> schedule, const Address& holder) {
    NoteTx n = makeNote(e, signer, NoteKind::Issue, e.nonce(signer.address) + 1, fee_asset, {}, std::move(schedule), holder);
    n.version = 3;
    n.account_lien = true;
    n.signature = sign(signer, noteSigningPayload(n));
    return n;
}

void accountLienTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-alien-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = tmpl + "/chain";
    TestPolicy policy;
    policy.epoch_length = 1000;  // no distribution during these checks
    policy.snapshot_interval = 4;
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner()};
    const Miner &A = miners[0], &B = miners[1], &C = miners[2];
    const Miner D = newMiner();  // the borrower: mines nothing
    std::string error;
    auto opened = Engine::open(dir, policy, Genesis{}, error);
    require(opened.has_value(), "store: " + error);
    Engine* e = &*opened;
    mineTo(*e, 200, miners);
    const Integer a = assetWith(*e, A, 10000);
    Integer b = 0;
    for (std::uint64_t p = 5; p <= e->chainFrontier().get_ui() && b == 0; p = nextPrime(p))
        if (Integer(p) != a && !(e->balance(B.address, p) < Amount(10000))) b = Integer(p);
    require(b != 0, "two assets");
    const Integer small = a < b ? a : b, large = a < b ? b : a;
    auto send = [&](const Miner& from, const Integer& x, std::uint64_t amount, const Address& to) {
        require(e->submitTransfer(makeTransfer(*e, from, {{x, Amount(amount + 1)}}, {{x, Amount(amount), to}}, x, 1, e->nonce(from.address) + 1), error),
                "transfer: " + error);
    };
    send(A, a, 500, D.address);
    send(B, b, 200, D.address);
    mineOne(*e, miners);
    require(e->balance(D.address, a) == Amount(500) && e->balance(D.address, b) == Amount(200), "D is funded");

    // 1. Form: version 3 only on an issue.
    {
        NoteTx bad = makeNote(*e, D, NoteKind::Pay, 1, large, sha3(Bytes{1}), {}, {}, {{large, Amount(1)}});
        bad.version = 3;
        bad.account_lien = true;
        bad.signature = sign(D, noteSigningPayload(bad));
        require(!e->submitNote(bad, error) && error == "only an issue carries an account lien", "an account lien is on an issue: " + error);
    }
    // 2. D owes B 300 and then C 300, both with an account lien, due at h1; D holds 700 (500 + 200) less its fees.
    const std::uint64_t h1 = e->height() + 4;
    const NoteTx n1 = lienIssue(*e, D, large, {{h1, Amount(300)}}, B.address);
    require(e->submitNote(n1, error), "note 1: " + error);
    mineOne(*e, miners);
    const NoteTx n2 = lienIssue(*e, D, large, {{h1, Amount(300)}}, C.address);
    require(e->submitNote(n2, error), "note 2: " + error);
    mineOne(*e, miners);
    const Hash256 id1 = noteId(n1), id2 = noteId(n2);
    require(e->accountLiens().size() == 2 && !e->arrested(D.address), "two account liens; nothing overdue yet");
    // An encoding round trip of a version 3 note.
    {
        NoteTx back;
        require(decode(encode(n1), back, policy.limits, error) && back == n1 && back.account_lien, "version 3 round trip: " + error);
    }
    while (e->height() < h1 - 1) mineOne(*e, miners);
    require(!e->arrested(D.address), "due at h1: not overdue before it");
    mineOne(*e, miners);  // h1: D could still pay in it
    require(e->height() == h1 && e->arrested(D.address) && e->notes().count(noteId(n1)), "h1 is in and unpaid: arrested for the next block");
    const Amount b_before = e->balance(B.address, small) , c_before = e->balance(C.address, small);
    const Amount d_total = *e->balance(D.address, small).add(e->balance(D.address, large));
    const Amount b_large = e->balance(B.address, large), c_large = e->balance(C.address, large);
    mineOne(*e, miners);  // h1 + 1: overdue at h1, so arrested in this block; swept at its end
    // Each creditor got 300, oldest note first, smallest prime first: D keeps only the larger prime.
    const Amount b_got = *(*e->balance(B.address, small).sub(b_before)).add(*e->balance(B.address, large).sub(b_large));
    const Amount c_got = *(*e->balance(C.address, small).sub(c_before)).add(*e->balance(C.address, large).sub(c_large));
    require(b_got == Amount(300) && c_got == Amount(300), "B and C were paid 300 each: " + b_got.str() + ", " + c_got.str());
    require(e->balance(D.address, small) == Amount{} && e->balance(D.address, large) == *d_total.sub(Amount(600)),
            "the smaller prime went first");
    require(!e->notes().count(id1) && !e->notes().count(id2) && e->accountLiens().empty() && !e->arrested(D.address),
            "both notes paid by the sweep: their liens end, D is free");
    require(*e->balance(B.address, small).sub(b_before) == (a < b ? Amount(300) : Amount(200)), "note 1 took the smaller prime first");

    // 3. A debt larger than the balance: D stays arrested; what it receives goes to the holder.
    const Amount left = e->balance(D.address, large);  // 98: 700 less two fees and 600
    const std::uint64_t h2 = e->height() + 3;
    const NoteTx n3 = lienIssue(*e, D, large, {{h2, Amount(500)}, {h2 + 50, Amount(5)}}, B.address);
    require(e->submitNote(n3, error), "note 3: " + error);
    mineOne(*e, miners);
    const Hash256 id3 = noteId(n3);
    while (e->height() <= h2) mineOne(*e, miners);  // swept at the end of h2 + 1
    require(e->arrested(D.address) && e->balance(D.address, large) == Amount{} &&
                e->notes().at(id3).paid == *left.sub(Amount(1)),
            "D's balance (less the fee) went to B; D is still arrested: paid " + e->notes().at(id3).paid.str());
    // Outgoing: refused when sent, with the reason.
    require(!e->submitTransfer(makeTransfer(*e, D, {{large, Amount(2)}}, {{large, Amount(1), A.address}}, large, 1, e->nonce(D.address) + 1), error) &&
                error.find("arrested") != std::string::npos,
            "an arrested address cannot send: " + error);
    require(!e->submitNote(lienIssue(*e, D, large, {{e->height() + 9, Amount(5)}}, C.address), error) && error.find("arrested") != std::string::npos,
            "an arrested address cannot issue: " + error);
    // Incoming: A sends D 150; at the block's end it goes to B.
    const Amount b3 = e->balance(B.address, a);
    send(A, a, 150, D.address);
    mineOne(*e, miners);
    require(e->balance(D.address, a) == Amount{} && !(*e->balance(B.address, a).sub(b3) < Amount(150)) &&
                e->notes().at(id3).paid == *left.sub(Amount(1))->add(Amount(150)),
            "D's incoming coins paid the note");
    // Enough comes in: only the overdue part is taken, D keeps the rest and is free again (the last 5 is not due yet).
    const Amount owed = noteOverdueAmount(e->notes().at(id3), e->height());
    send(A, a, 1000, D.address);
    mineOne(*e, miners);
    require(!e->arrested(D.address) && e->notes().count(id3) && e->balance(D.address, a) == *Amount(1000).sub(owed),
            "only the overdue part was taken; D is free");
    send(D, a, 10, A.address);
    mineOne(*e, miners);
    require(e->nonce(D.address) == 4, "a free address sends again");  // 3 issues, then this transfer

    // 4. At most 8 open account liens per address (note 3 is still open).
    for (int i = 0; i < 7; ++i) {
        require(e->submitNote(lienIssue(*e, D, a, {{e->height() + 500, Amount(1)}}, C.address), error), "lien " + std::to_string(i) + ": " + error);
        mineOne(*e, miners);
    }
    require(e->accountLiens().size() == 8, "eight open account liens");
    require(!e->submitNote(lienIssue(*e, D, a, {{e->height() + 500, Amount(1)}}, C.address), error) &&
                error == "an address gives at most 8 open account liens",
            "a ninth is refused: " + error);

    // 5. Replay and reopening.
    const Hash256 root = e->stateRoot();
    const std::set<Hash256> liens = e->accountLiens();
    {
        std::vector<Block> all;
        for (std::uint64_t h = 1; h <= e->height(); ++h) {
            Bytes raw;
            std::optional<Bytes> ring;
            Block blk;
            require(e->storedHeight(h, raw, ring, error) && decode(raw, blk, policy.limits, error), "stored block: " + error);
            all.push_back(blk);
        }
        auto replayed = Engine::replay(policy, all, error);
        require(replayed && replayed->stateRoot() == root && replayed->accountLiens() == liens, "account liens replay: " + error);
    }
    opened.reset();
    auto again = Engine::open(dir, policy, Genesis{}, error);
    require(again && again->stateRoot() == root && again->accountLiens() == liens, "account liens survive reopening: " + error);
    fs::remove_all(tmpl);
    std::cout << "account liens: form, arrest, sweep order and priority, incoming coins, release, the cap of 8, replay and reopening ok\n";
}

void notesTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-notes-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = tmpl + "/chain";
    TestPolicy policy;
    policy.epoch_length = 1000;  // no distribution during these checks
    policy.snapshot_interval = 4;
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner()};
    const Miner &A = miners[0], &B = miners[1], &C = miners[2];
    std::string error;
    auto opened = Engine::open(dir, policy, Genesis{}, error);
    require(opened.has_value(), "store: " + error);
    Engine& e = *opened;
    mineTo(e, 200, miners);
    const Integer a = assetWith(e, A, 10000), b = assetWith(e, B, 10000);
    require(e.blocks().back().header.finance_root == Hash256{} && e.notes().empty(), "no notes: finance_root is zero");

    // 1. A discount note, sold: A promises B 1,000 at height h0; B pays 900 now. Delivery versus payment.
    const std::uint64_t h0 = e.height() + 6;
    const Amount a_before = e.balance(A.address, b), b_before = e.balance(B.address, b);
    NoteTx issue = makeNote(e, A, NoteKind::Issue, 1, a, {}, {{h0, Amount(1000)}}, B.address, {{b, Amount(900)}}, &B);
    // Refusals at submission: the form.
    {
        NoteTx unsigned_holder = issue;
        unsigned_holder.holder_signature.clear();
        require(!e.submitNote(unsigned_holder, error), "a priced issue needs the holder's signature");
        NoteTx bad = makeNote(e, A, NoteKind::Issue, 1, a, {}, {{h0, Amount(5)}, {h0, Amount(5)}}, B.address);
        require(!e.submitNote(bad, error) && error == "payment heights must increase", "heights must increase: " + error);
        bad = makeNote(e, A, NoteKind::Pay, 1, a, noteId(issue));
        require(!e.submitNote(bad, error) && error == "a payment needs money", "a payment needs money: " + error);
        bad = makeNote(e, A, NoteKind::Endorse, 1, a, noteId(issue), {}, A.address);
        require(!e.submitNote(bad, error), "endorse to another holder");
        bad = issue;
        bad.network_id = "other";
        require(!e.submitNote(bad, error) && error == "wrong network", "wrong network");
        bad = issue;
        bad.schedule[0].amount = Amount(1001);  // the holder signed other terms
        require(!e.submitNote(bad, error), "a changed note no longer verifies");
    }
    require(e.submitNote(issue, error), "issue accepted: " + error);
    mineOne(e, miners);
    const Hash256 id = noteId(issue);
    require(e.blocks().back().notes.size() == 1 && e.notes().count(id), "the note is in the block and the table");
    const Note& n0 = e.notes().at(id);
    require(n0.issuer == A.address && n0.holder == B.address && n0.paid == Amount{} && n0.issued == e.height(), "issuer, holder, nothing paid");
    const Amount a_fee = a == b ? Amount(1) : Amount{};  // A's fee, when it is paid in the same asset
    require(e.balance(A.address, b) == *a_before.add(Amount(900))->sub(a_fee) && e.balance(B.address, b) == *b_before.sub(Amount(900)),
            "the price moved from the holder to the issuer in the same transaction: A " + e.balance(A.address, b).str() + " from " +
                a_before.str() + ", B " + e.balance(B.address, b).str() + " from " + b_before.str());
    require(e.nonce(A.address) == 1 && e.nonce(B.address) == 0, "the issuer's nonce is used, not the holder's");
    require(e.blocks().back().header.finance_root == financeRoot(e.notes()) && e.blocks().back().header.finance_root != Hash256{},
            "finance_root commits to the open notes");

    // 2. B endorses to C with recourse (no price): C holds it; B answers if A does not pay.
    require(e.submitNote(makeNote(e, B, NoteKind::Endorse, 1, b, id, {}, C.address, {}, nullptr, true), error), "endorse: " + error);
    // Not the holder: A cannot endorse it (form passes, the state refuses: left out of the block).
    require(e.submitNote(makeNote(e, A, NoteKind::Endorse, 2, a, id, {}, B.address), error),
            "a non-holder's endorsement passes the form check: " + error);
    mineOne(e, miners);
    require(e.notes().at(id).holder == C.address && e.notes().at(id).recourse == std::vector<Address>{B.address},
            "C holds the note; B is liable with recourse");
    require(e.blocks().back().notes.size() == 1 && e.nonce(A.address) == 1, "the non-holder's endorsement was left out");

    // 2b. An endorsement states what was paid; a payment between signing and inclusion makes it fail (a buyer never
    // pays the price of a note that was paid down meanwhile).
    {
        NoteTx stale = makeNote(e, C, NoteKind::Endorse, 1, a, id, {}, A.address);
        stale.paid = Amount(1);  // signed against another state
        stale.signature = sign(C, noteSigningPayload(stale));
        require(!e.submitNote(stale, error) && error == "the note was paid since the endorsement was signed",
                "an endorsement signed for another paid amount is refused when sent: " + error);
        mineOne(e, miners);
        require(e.notes().at(id).holder == C.address && e.nonce(C.address) == 0, "the note is unchanged");
        NoteTx issue_paid = makeNote(e, A, NoteKind::Issue, 2, a, {}, {{h0, Amount(5)}}, B.address);
        issue_paid.paid = Amount(1);
        issue_paid.signature = sign(A, noteSigningPayload(issue_paid));
        require(!e.submitNote(issue_paid, error) && error == "only an endorsement states what was paid", "paid only on endorsements: " + error);
    }
    // 3. Overdue: computed from the schedule and the height.
    while (e.height() < h0) mineOne(e, miners);
    require(!noteOverdue(e.notes().at(id), h0 - 1) && noteOverdue(e.notes().at(id), e.height()) &&
                noteOverdueAmount(e.notes().at(id), e.height()) == Amount(1000),
            "unpaid at its height: overdue by 1,000");

    // 4. Payments go to the holder at that block (C), oldest first; partial, then the rest. Too much is refused.
    const Amount c_before = e.balance(C.address, a);
    require(e.submitNote(makeNote(e, A, NoteKind::Pay, 2, a, id, {}, {}, {{a, Amount(400)}}), error), "pay 400: " + error);
    mineOne(e, miners);
    require(e.balance(C.address, a) == *c_before.add(Amount(400)) && e.notes().at(id).paid == Amount(400) &&
                noteOverdueAmount(e.notes().at(id), e.height()) == Amount(600),
            "400 reached the holder; 600 still overdue");
    require(!e.submitNote(makeNote(e, A, NoteKind::Pay, 3, a, id, {}, {}, {{a, Amount(601)}}), error) &&
                error == "payment exceeds what is still owed",
            "paying more than is owed is refused when sent: " + error);
    require(e.notes().at(id).paid == Amount(400) && e.nonce(A.address) == 2, "nothing paid");
    const Amount pool_before = e.feePoolBalance(a);
    require(e.submitNote(makeNote(e, A, NoteKind::Pay, 3, a, id, {}, {}, {{a, Amount(600)}}), error), "pay the rest: " + error);
    // The same payment twice: both pass when sent; the second cannot succeed once the first is in: it is included
    // as refused (bank drill fix 1), paying its fee and using its nonce, instead of waiting for ever.
    require(e.submitNote(makeNote(e, A, NoteKind::Pay, 4, a, id, {}, {}, {{a, Amount(600)}}), error), "a second payment waits: " + error);
    mineOne(e, miners);
    require(e.notes().empty() && e.balance(C.address, a) == *c_before.add(Amount(1000)), "fully paid: the note leaves the table");
    require(e.nonce(A.address) == 4 && e.pendingNoteCount() == 0 &&
                e.blocks().back().refused == std::vector<RefusalMark>{{RefusedSection::Notes, 1}},
            "the second payment is included as refused");
    require(e.blocks().back().header.finance_root == Hash256{} && e.feePoolBalance(a) == *pool_before.add(Amount(2)),
            "finance_root is zero again; both fees went to the pool");

    // 5. A coupon note issued to oneself, then sold by endorsement: A sells it to B (both sign).
    const std::uint64_t h1 = e.height() + 10;
    NoteTx coupons = makeNote(e, A, NoteKind::Issue, 5, a, {}, {{h1, Amount(50)}, {h1 + 10, Amount(50)}, {h1 + 20, Amount(1050)}}, A.address);
    require(e.submitNote(coupons, error), "a coupon note to oneself: " + error);
    mineOne(e, miners);
    const Hash256 cid = noteId(coupons);
    require(e.notes().at(cid).holder == A.address, "A holds its own note");
    require(e.submitNote(makeNote(e, A, NoteKind::Endorse, 6, a, cid, {}, B.address, {{b, Amount(1000)}}, &B), error),
            "sold to B for 1,000: " + error);
    mineOne(e, miners);
    require(e.notes().at(cid).holder == B.address && *noteNextPayment(e.notes().at(cid)) == NotePayment{h1, Amount(50)},
            "B holds it; the next payment is the first coupon");
    require(e.submitNote(makeNote(e, A, NoteKind::Pay, 7, a, cid, {}, {}, {{a, Amount(70)}}), error), "pay 70: " + error);
    mineOne(e, miners);
    require(*noteNextPayment(e.notes().at(cid)) == NotePayment{h1 + 10, Amount(30)}, "70 covers the first coupon and 20 of the second");

    // 6. Encodings: a note transaction and a block with notes decode to themselves.
    {
        NoteTx back;
        require(decode(encode(coupons), back, policy.limits, error) && back == coupons, "note round trip: " + error);
        Bytes extra = encode(coupons);
        extra.push_back(0);
        require(!decode(extra, back, policy.limits, error), "trailing bytes refused");
        Block block;
        const Block* with = nullptr;
        for (const auto& x : e.blocks()) if (!x.notes.empty()) with = &x;
        require(with && decode(encode(*with), block, policy.limits, error) && encode(block) == encode(*with), "block with notes round trip: " + error);
        consensus::Value v;
        v.kind = consensus::Value::Kind::Prime;
        v.prime = makePrime(e, A, 3);
        v.contents.notes = with->notes;
        consensus::Value v2;
        require(consensus::decode(consensus::encode(v), v2, policy.limits, error) && consensus::encode(v2) == consensus::encode(v),
                "a consensus value with notes round trip: " + error);
        v.contents.notes.clear();
        const Bytes plain = consensus::encode(v);
        require(consensus::decode(plain, v2, policy.limits, error) && v2.contents.notes.empty(), "and without notes: " + error);
    }

    // 7. Replay and reopening reproduce the notes exactly.
    const Hash256 root = e.stateRoot();
    const NoteTable table = e.notes();
    {
        std::vector<Block> all;
        for (std::uint64_t h = 1; h <= e.height(); ++h) {
            Bytes raw;
            std::optional<Bytes> ring;
            Block blk;
            require(e.storedHeight(h, raw, ring, error) && decode(raw, blk, policy.limits, error), "stored block: " + error);
            all.push_back(blk);
        }
        auto replayed = Engine::replay(policy, all, error);
        require(replayed && replayed->stateRoot() == root && replayed->notes() == table, "replay reproduces the notes: " + error);
    }
    opened.reset();
    auto again = Engine::open(dir, policy, Genesis{}, error);
    require(again && again->stateRoot() == root && again->notes() == table, "reopening (snapshot and replay) keeps the notes: " + error);
    fs::remove_all(tmpl);
    std::cout << "notes: issue with price, endorse with recourse, overdue, partial and full payment, coupons, encodings, "
                 "replay and reopening ok\n";
}

// Bank drill 2026-12-15, fix 4: a bank at the starting parameters (1,000 P of capital, 10 P for an FX
// price sample) with mined holdings only. A prime pays 1 P in all, so nobody holds more than 1 P of one
// asset, and every payment here is put together from many assets, as on the testnet.
void banksRealTests() {
    TestPolicy policy;
    policy.report_changes = true;  // history labels
    g_causes.clear();
    policy.epoch_length = 1000;
    policy.parameters[pid(Param::FedTaxBp)] = 0;  // the Fed fund's money is counted to the unit here
    policy.parameters[pid(Param::BankWaiting)] = 2;
    policy.parameters[pid(Param::FxDeadline)] = 4;
    policy.parameters[pid(Param::FxDisputeWindow)] = 4;
    const std::vector<Miner> miners{newMiner(), newMiner(), newMiner()};
    const Miner &F1 = miners[0], &F2 = miners[1], &C1 = miners[2];
    const Miner D = newMiner(), O = newMiner(), C2 = newMiner();
    const std::vector<const Miner*> everyone{&F1, &F2, &C1, &D, &O, &C2};
    const Amount P(1000000);
    auto ps = [&](std::uint64_t n) { return *P.mul(n); };
    std::string error;
    Engine e(policy);
    const double t0 = seconds();
    mineTo(e, 2000, miners);
    while (e.mainBalance(F1.address) < ps(610) || e.mainBalance(F2.address) < ps(410) || e.mainBalance(C1.address) < ps(80))
        mineTo(e, e.chainFrontier().get_ui() + 500, miners);
    std::cout << "banks_real: mined to " << e.chainFrontier().get_str() << " (height " << e.height() << ") in " << seconds() - t0 << " s\n";

    // A holder's assets, largest first (or in asset order).
    auto holdings = [&](const Address& who, bool largest_first) {
        std::vector<NoteMoney> h;
        for (std::uint64_t p = 2; p <= e.chainFrontier().get_ui(); p = nextPrime(p))
            if (const Amount b = e.balance(who, p); b != Amount{}) h.push_back({Integer(p), b});
        if (largest_first) std::stable_sort(h.begin(), h.end(), [](const NoteMoney& x, const NoteMoney& y) { return y.amount < x.amount; });
        return h;
    };
    {
        std::size_t count = 0;
        for (const Miner* m : {&F1, &F2, &C1})
            for (const auto& x : holdings(m->address, true)) {
                require(!(P < x.amount), "mined holdings are at most 1 P per asset");
                ++count;
            }
        require(count > 3 * 64, "the miners hold many small assets");
    }
    // Up to `need`, from at most `limit` assets, largest first, in asset order; `skip` is kept for the fee.
    // At most 0.5 P from one asset: here one miner often both covers a gap and closes the prime and so
    // holds all of it, while testnet holdings are about 0.5 P a prime.
    const Amount half(500000);
    auto gather = [&](const Address& who, const Amount& need, std::size_t limit, const Integer* skip) {
        std::vector<NoteMoney> out;
        Amount sum;
        for (const auto& x : holdings(who, true)) {
            if (!(sum < need) || out.size() == limit) break;
            if (skip && x.asset == *skip) continue;
            const Amount part = half < x.amount ? half : x.amount;
            const Amount take = need < *sum.add(part) ? *need.sub(sum) : part;
            out.push_back({x.asset, take});
            sum = *sum.add(take);
        }
        std::sort(out.begin(), out.end(), [](const NoteMoney& x, const NoteMoney& y) { return x.asset < y.asset; });
        return out;
    };
    auto sum = [](const std::vector<NoteMoney>& m) {
        Amount t;
        for (const auto& x : m) t = *t.add(x.amount);
        return t;
    };
    // A fee asset outside `money`: the holder's smallest asset with at least 1u.
    auto feeAsset = [&](const Address& who, const std::vector<NoteMoney>& money) {
        auto h = holdings(who, true);
        for (auto it = h.rbegin(); it != h.rend(); ++it)
            if (std::none_of(money.begin(), money.end(), [&](const NoteMoney& m) { return m.asset == it->asset; })) return it->asset;
        throw std::runtime_error("no fee asset left");
    };
    // Pays exactly `amount` from `from` to `to` by ordinary transfers of at most 900 outputs, fee 1u each.
    auto send = [&](const Miner& from, const Address& to, const Amount& amount) {
        Amount left = amount;
        while (left != Amount{}) {
            std::vector<NoteMoney> pieces = gather(from.address, left, 900, nullptr);
            const Integer fee = feeAsset(from.address, pieces);
            std::vector<TransferInput> in;
            std::vector<TransferOutput> out;
            for (const auto& m : pieces) out.push_back({m.asset, m.amount, to});
            bool fee_in = false;
            for (const auto& m : pieces) {
                if (!fee_in && fee < m.asset) { in.push_back({fee, Amount(1)}); fee_in = true; }
                in.push_back({m.asset, m.amount});
            }
            if (!fee_in) in.push_back({fee, Amount(1)});
            require(e.submitTransfer(makeTransfer(e, from, in, out, fee, 1, e.nonce(from.address) + 1), error), "send: " + error);
            mineOne(e, miners);
            left = *left.sub(sum(pieces));
        }
    };

    // 1. Founding at parameter 83 (1,000 P): F1 pays in 600 P, F2 400 P, then the founding declares the shares.
    require(e.parameter(Param::BankMinCapital) == ps(1000).raw(), "the starting minimum capital, 1,000 P");
    const Amount o_start = e.mainBalance(O.address);
    send(F1, O.address, ps(600));
    send(F2, O.address, ps(400));
    require(e.mainBalance(O.address) == *o_start.add(ps(1000)), "1,000 P paid in from " + std::to_string(holdings(O.address, false).size()) + " assets");
    BankTx found = makeBank(e, F1, BankKind::Found, e.nonce(F1.address) + 1, feeAsset(F1.address, {}));
    found.name = "Realistic Bank";
    found.founders = {{F1.address, ps(600)}, {F2.address, ps(400)}};
    found.roles = {{BankRole::Deposit, D.address}, {BankRole::Operations, O.address}};
    signBank(e, found, F1, everyone);
    require(e.submitBank(found, error), "found: " + error);
    mineOne(e, miners);
    const Hash256 id = bankId(found);
    require(e.banks().banks.count(id) == 1 && e.banks().banks.at(id).fed_shares == ps(30) && e.mainBalance(fedFundAddress()) == ps(30),
            "founded at 1,000 P; 30 P of Fed shares (3%) taken from the operations address");
    while (e.height() < e.banks().banks.at(id).registered + 2) mineOne(e, miners);

    // 2. A deposit of 50 P, an ordinary transfer from many assets.
    send(C1, D.address, ps(50));
    require(e.banks().banks.at(id).deposits.at(C1.address) == ps(50), "50 P of deposits");

    // 3. Redeem 40 P to C2, above the ~32 P one money list carries: the chain pays it from the operations
    // address (bank drill fix 5).
    BankTx redeem = makeBank(e, C1, BankKind::Redeem, e.nonce(C1.address) + 1, feeAsset(C1.address, {}));
    redeem.bank = id;
    redeem.amount = ps(40);
    redeem.payee = C2.address;
    signBank(e, redeem, C1, everyone);
    require(e.submitBank(redeem, error), "redeem: " + error);
    mineOne(e, miners);
    const Hash256 rid = redemptionId(redeem);
    require(e.banks().redemptions.count(rid) == 1, "the redemption is pending");
    {
        BankTx settle = makeBank(e, O, BankKind::Settle, e.nonce(O.address) + 1, Integer(2));
        settle.bank = id;
        settle.redemption = rid;
        settle.fee_asset = feeAsset(O.address, {});
        require(gather(O.address, ps(40), 64, nullptr).size() == 64, "40 P is more than 64 holdings of 0.5 P");
        signBank(e, settle, O, everyone);
        require(e.submitBank(settle, error), "settle: " + error);
        mineOne(e, miners);
        require(!e.banks().redemptions.count(rid) && e.mainBalance(C2.address) == ps(40), "C2 was paid 40 P");
    }

    // 4. FX at parameter 74 (10 P). The bank buys 0.1 BTC from C1 for 10 P: the first price sample.
    BankTx pay = makeBank(e, O, BankKind::FxTrade, e.nonce(O.address) + 1, Integer(2));
    pay.bank = id;
    pay.currency = kFxBtc;
    pay.side = kFxCustomerSells;
    pay.other_amount = Amount(10000000);  // satoshi
    pay.quote[0] = 1;
    pay.other_tx[0] = 1;
    pay.payee = C1.address;
    pay.money = gather(O.address, ps(10), kMaxNoteMoney, nullptr);
    pay.fee_asset = feeAsset(O.address, pay.money);
    signBank(e, pay, O, everyone);
    require(e.submitBank(pay, error), "the bank pays: " + error);
    mineOne(e, miners);
    require(fxPrice(e.banks(), kFxBtc) == ps(100), "a price sample: 10 P for 0.1 BTC is 100 P per coin");
    {   // Step 3 (agreed 2026-12-17): the bank pays by amount, no money list; the chain takes the primes from
        // the operations addresses, so more than 64 mined coins can be paid at once.
        require(gather(O.address, ps(40), 64, nullptr).size() == 64, "40 P is more than 64 holdings");
        BankTx byamt = makeBank(e, O, BankKind::FxTrade, e.nonce(O.address) + 1, feeAsset(O.address, {}));
        byamt.bank = id;
        byamt.currency = kFxBtc;
        byamt.side = kFxCustomerSells;
        byamt.other_amount = Amount(40000000);  // 0.4 BTC for 40 P: 100 P per coin, as the first sample
        byamt.quote[0] = 3;
        byamt.other_tx[0] = 3;
        byamt.payee = C2.address;
        BankTx zero = byamt;  // neither a list nor an amount
        signBank(e, zero, O, everyone);
        require(!e.submitBank(zero, error) && error.find("names its primes") != std::string::npos, "no primes refused: " + error);
        BankTx lockless = byamt;  // a customer's lock always carries its money
        lockless.side = kFxCustomerBuys;
        lockless.payee.clear();
        lockless.other_tx = Hash256{};
        lockless.amount = ps(40);
        signBank(e, lockless, O, everyone);
        require(!e.submitBank(lockless, error) && error.find("names its primes") != std::string::npos, "a lock by amount refused: " + error);
        byamt.amount = ps(40);
        signBank(e, byamt, O, everyone);
        const Amount before = e.mainBalance(C2.address);
        require(e.submitBank(byamt, error), "the bank pays by amount: " + error);
        mineOne(e, miners);
        require(e.mainBalance(C2.address) == *before.add(ps(40)), "C2 was paid 40 P from the operations addresses");
        require(fxPrice(e.banks(), kFxBtc) == ps(100), "the payment by amount is a price sample at 100 P per coin");
    }
    // C1 buys 0.1 BTC: 10 P locked from more than 16 assets (the old limit), filled, then undisputed.
    BankTx buy = makeBank(e, C1, BankKind::FxTrade, e.nonce(C1.address) + 1, Integer(2));
    buy.bank = id;
    buy.currency = kFxBtc;
    buy.side = kFxCustomerBuys;
    buy.other_amount = Amount(10000000);
    buy.quote[0] = 2;
    buy.money = gather(C1.address, ps(10), kMaxNoteMoney, nullptr);
    buy.fee_asset = feeAsset(C1.address, buy.money);
    require(sum(buy.money) == ps(10) && buy.money.size() > 16, "10 P from " + std::to_string(buy.money.size()) + " assets");
    signBank(e, buy, C1, everyone);
    {
        BankTx wide = buy;  // 257 assets: above the limit of one money list
        wide.money.clear();
        for (const auto& x : holdings(C1.address, false))
            if (wide.money.size() < kMaxNoteMoney + 1 && x.asset != buy.fee_asset) wide.money.push_back({x.asset, Amount(1)});
        signBank(e, wide, C1, everyone);
        require(!e.submitBank(wide, error) && error == "an FX trade carries at most 256 assets", "257 assets refused: " + error);
    }
    require(e.submitBank(buy, error), "buy: " + error);
    mineOne(e, miners);
    const Hash256 t1 = fxTradeId(buy);
    require(e.banks().fx_locks.count(t1) && e.mainBalance(fxEscrowAddress()) == ps(10), "10 P locked");
    BankTx fill = makeBank(e, O, BankKind::FxFill, e.nonce(O.address) + 1, feeAsset(O.address, {}));
    fill.bank = id;
    fill.trade = t1;
    fill.other_tx[0] = 2;
    signBank(e, fill, O, everyone);
    require(e.submitBank(fill, error), "fill: " + error);
    mineOne(e, miners);
    const Amount o_before = e.mainBalance(O.address);
    const std::uint64_t due = e.banks().fx_locks.at(t1).due;
    while (e.height() <= due) mineOne(e, miners);
    require(!e.banks().fx_locks.count(t1) && e.mainBalance(fxEscrowAddress()) == Amount{} && e.mainBalance(O.address) == *o_before.add(ps(10)),
            "undisputed: the 10 P went to the bank");
    require(e.banks().fx_prices.at(kFxBtc).size() == 2 && fxPrice(e.banks(), kFxBtc) == ps(100), "the settled buy is the second sample");
    // 5. Fix 5: a settlement the operations addresses cannot cover is refused at inclusion, with its reason.
    {
        BankTx more = makeBank(e, C1, BankKind::Redeem, e.nonce(C1.address) + 1, feeAsset(C1.address, {}));
        more.bank = id;
        more.amount = ps(9);
        more.payee = C2.address;
        signBank(e, more, C1, everyone);
        require(e.submitBank(more, error), "redeem: " + error);
        mineOne(e, miners);
        send(O, F1.address, *e.mainBalance(O.address).sub(ps(5)));  // O keeps 5 P
        BankTx settle = makeBank(e, O, BankKind::Settle, e.nonce(O.address) + 1, feeAsset(O.address, {}));
        settle.bank = id;
        settle.redemption = redemptionId(more);
        signBank(e, settle, O, everyone);
        require(e.submitBank(settle, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.banks().redemptions.count(redemptionId(more)) && e.lastRefusals().size() == 1 &&
                    e.lastRefusals()[0].second == "the operations addresses hold less than the redemption",
                "9 P owed, 5 P held: refused at inclusion");
    }
    // History labels: a trade not filled goes back at its deadline (fx-refund); a filled one disputed (fx-dispute).
    {
        auto lock = [&](std::uint8_t tag) {
            BankTx t = makeBank(e, C1, BankKind::FxTrade, e.nonce(C1.address) + 1, Integer(2));
            t.bank = id;
            t.currency = kFxBtc;
            t.side = kFxCustomerBuys;
            t.other_amount = Amount(1000000);
            t.quote[0] = tag;
            t.money = gather(C1.address, ps(1), kMaxNoteMoney, nullptr);
            t.fee_asset = feeAsset(C1.address, t.money);
            signBank(e, t, C1, everyone);
            require(e.submitBank(t, error), "a 1 P lock: " + error);
            mineOne(e, miners);
            const Hash256 tid = fxTradeId(t);
            require(e.banks().fx_locks.count(tid) == 1, "1 P locked");
            return tid;
        };
        const Hash256 lone = lock(7);
        const std::uint64_t lone_due = e.banks().fx_locks.at(lone).due;
        const Hash256 argued = lock(8);
        BankTx fill2 = makeBank(e, O, BankKind::FxFill, e.nonce(O.address) + 1, feeAsset(O.address, {}));
        fill2.bank = id;
        fill2.trade = argued;
        fill2.other_tx[0] = 8;
        signBank(e, fill2, O, everyone);
        require(e.submitBank(fill2, error), "fill: " + error);
        mineOne(e, miners);
        BankTx dispute = makeBank(e, C1, BankKind::FxDispute, e.nonce(C1.address) + 1, feeAsset(C1.address, {}));
        dispute.bank = id;
        dispute.trade = argued;
        dispute.evidence = Bytes{'n', 'o', ' ', 'B', 'T', 'C'};
        signBank(e, dispute, C1, everyone);
        require(e.submitBank(dispute, error), "dispute: " + error);
        mineOne(e, miners);
        while (e.height() <= lone_due) mineOne(e, miners);
        require(!e.banks().fx_locks.count(lone), "the unfilled lock went back");
    }
    requireCauses("banks_real", {MoneyCause::None, MoneyCause::BankFound, MoneyCause::BankRedeem, MoneyCause::BankSettle,
                                 MoneyCause::FxTrade, MoneyCause::FxFill, MoneyCause::FxDispute, MoneyCause::BankDeposit,
                                 MoneyCause::ReserveShare, MoneyCause::FxPaid, MoneyCause::FxRefund});
    std::cout << "banks_real: founding at 1,000 P, a 50 P deposit, a 40 P settlement, FX at 10 P (price, lock, fill, release) "
                 "from mined holdings ok in "
              << seconds() - t0 << " s\n";
}

// D2 revised and D21 (testnet 2): Pratt certificates, Miller-Rabin, the incremental asset tree.
// Puzzles, part 1 (monetary-layer.md, "Puzzles, part 1"): a discrete-log puzzle opened by a vote and paid from
// the Fed fund; the earliest commit with a valid reveal wins; deposits; closing; a restart from disk.
void puzzleTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-puzzle-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = (fs::path(tmpl) / "chain").string();
    TestPolicy policy;
    policy.min_fee_micro_units = 1;  // a commit pays 2u
    policy.report_changes = true;  // history labels
    g_causes.clear();
    policy.governance_notice = 3;
    policy.epoch_length = 1000;
    policy.parameters[pid(Param::FedTaxBp)] = 0;  // the Fed fund's money is counted to the unit here
    policy.snapshot_interval = 5;
    const Val val = newVal(policy.network_id);
    Genesis genesis;
    genesis.validators.push_back(val.record);
    const std::vector<Miner> miners{newMiner(), newMiner()};
    const Miner S = newMiner(), T = newMiner(), U = newMiner();
    std::string error;
    auto e = Engine::open(dir, policy, genesis, error);
    require(e.has_value(), "create store: " + error);
    mineTo(*e, 1500, miners);
    const Integer a = assetWith(*e, miners[0], 5000);
    std::uint64_t n0 = e->nonce(miners[0].address);
    // Fund the Fed fund and the solvers.
    require(e->submitTransfer(makeTransfer(*e, miners[0], {{a, Amount(4004)}},
                                           {{a, Amount(1000), fedFundAddress()}, {a, Amount(1000), S.address},
                                            {a, Amount(1000), T.address}, {a, Amount(1000), U.address}}, a, 4, ++n0), error),
            "funding: " + error);
    mineDecided(*e, miners);
    require(e->mainBalance(fedFundAddress()) == Amount(1000), "the Fed fund holds 1000");

    // The puzzle: p with its Pratt certificate; g is the certificate's witness.
    const std::uint64_t p = nextPrime(200000);
    PuzzleSpec spec;
    spec.p = p;
    {
        Integer w;
        std::vector<Integer> f;
        std::vector<PrattStep> st;
        require(pratt::build(p, w, f, st), "certificate");
        spec.witness = w;
        spec.factors = f;
        spec.steps = st;
    }
    spec.prize = Amount(600);
    spec.deposit = Amount(10);
    spec.reveal_window = 3;
    spec.explanation = sha3(Bytes{'d', 'l', 'o', 'g'});
    std::uint64_t sequence = 0;
    auto vote = [&](Engine& eng, GovernanceProposal prop) {
        prop.network_id = policy.network_id;
        prop.validator_set_digest = eng.validatorSetDigest();
        prop.expiry_height = eng.height() + 50;
        prop.sequence = ++sequence;
        GovernanceTx t;
        t.kind = GovernanceTxKind::Vote;
        t.proposal = prop;
        t.signer_key = val.consensus.key.public_key;
        t.signature = sign(val.consensus, governanceSigningPayload(t));
        std::string why;
        const bool ok = eng.submitGovernance(t, why);
        error = why;
        return std::make_pair(ok, proposalId(t.proposal));
    };
    {  // a bad certificate (a witness that is not a generator) and a zero prize are refused
        GovernanceProposal bad;
        bad.kind = GovernanceKind::PuzzleOpen;
        bad.puzzle = spec;
        bad.puzzle.witness = 1;
        require(!vote(*e, bad).first && error.find("certificate") != std::string::npos, "bad certificate refused: " + error);
        bad.puzzle = spec;
        bad.puzzle.prize = Amount{};
        require(!vote(*e, bad).first && error.find("prize") != std::string::npos, "a prize is needed: " + error);
        --sequence;
        --sequence;
    }
    GovernanceProposal open;
    open.kind = GovernanceKind::PuzzleOpen;
    open.puzzle = spec;
    const auto [voted, id] = vote(*e, open);
    require(voted, "open vote: " + error);
    for (int i = 0; i < 8 && !(e->puzzles().count(id) && e->puzzles().at(id).status == Puzzle::Status::Open); ++i) mineDecided(*e, miners);
    require(e->puzzles().count(id) && e->puzzles().at(id).status == Puzzle::Status::Open, "the puzzle opens after the notice");
    const Puzzle& z0 = e->puzzles().at(id);
    require(e->mainBalance(fedFundAddress()) == Amount(400) && e->mainBalance(puzzleVaultAddress(id)) == Amount(600),
            "the prize moved from the Fed fund to the vault");
    require(z0.target >= 2 && z0.target <= Integer(p - 2), "h in [2, p - 2]");
    // Solve it by brute force (the test's p is small).
    std::uint64_t x = 0;
    {
        Integer y = 1;
        const Integer g = spec.witness, P = p;
        for (x = 0; y != z0.target; ++x) y = Integer(y * g) % P;  // ends with y = g^x
        Integer check;
        mpz_powm_ui(check.get_mpz_t(), g.get_mpz_t(), x, P.get_mpz_t());
        require(check == z0.target, "brute force found x");
    }
    auto salt = [](std::uint8_t b) { return Bytes(kPuzzleSaltBytes, b); };
    auto commit = [&](const Miner& who, std::uint64_t answer, std::uint8_t sb) {
        PuzzleTx t;
        t.network_id = policy.network_id;
        t.kind = PuzzleKind::Commit;
        t.puzzle = id;
        t.solver = who.address;
        t.commitment = puzzleCommitment(policy.network_id, id, who.address, salt(sb), Integer(answer));
        t.deposit_asset = a;
        t.deposit = spec.deposit;
        t.nonce = e->nonce(who.address) + 1;
        if (!e->hasKey(who.address)) t.public_key = who.key.public_key;
        t.signature = sign(who, puzzleSigningPayload(t));
        return t;
    };
    auto reveal = [&](const Miner& who, std::uint64_t answer, std::uint8_t sb) {
        PuzzleTx t;
        t.network_id = policy.network_id;
        t.kind = PuzzleKind::Reveal;
        t.puzzle = id;
        t.solver = who.address;
        t.salt = salt(sb);
        t.answer = answer;
        return t;
    };
    const Amount s0 = e->mainBalance(S.address), t0 = e->mainBalance(T.address), u0 = e->mainBalance(U.address);
    // S commits first; U commits a wrong answer.
    require(e->submitPuzzle(commit(S, x, 1), error), "S commits: " + error);
    require(e->submitPuzzle(commit(U, x + 1, 3), error), "U commits: " + error);
    {  // a reveal in the same block as its commit is left out (it comes at least one block later)
        require(e->submitPuzzle(reveal(S, x, 1), error), "S's early reveal is queued: " + error);
        const Block b = [&] { mineDecided(*e, miners); return e->blocks().back(); }();
        require(b.puzzles.size() == 2, "the block holds the two commits only");
        require(e->pendingPuzzleCount() == 1, "the reveal waits");
    }
    // S's waiting reveal is included in the next block: the first valid one opens the window.
    mineDecided(*e, miners);
    require(e->puzzles().at(id).first_valid == e->height(), "S's reveal is the first valid one");
    // U's wrong answer and T's commit after the window opened are queued (their form is fine) but never included.
    require(e->submitPuzzle(reveal(U, x + 1, 3), error), "U's wrong reveal is queued: " + error);
    require(e->submitPuzzle(commit(T, x, 2), error), "T's late commit is queued: " + error);
    mineDecided(*e, miners);
    require(e->blocks().back().puzzles.empty(), "the wrong reveal and the late commit are left out");
    for (const auto& c : e->puzzles().at(id).commits) require(c.solver != T.address, "commits are closed in the window");
    for (int i = 0; i < 6 && e->puzzles().at(id).status == Puzzle::Status::Open; ++i) mineDecided(*e, miners);
    const Puzzle& z = e->puzzles().at(id);
    require(z.status == Puzzle::Status::Solved && z.winner == S.address && z.answer == Integer(x), "S wins with x");
    require(e->mainBalance(S.address) == *(*s0.add(Amount(600))).sub(Amount(2)), "S: prize, deposit back, fee paid (2 pieces)");
    require(e->mainBalance(U.address) == *u0.sub(Amount(12)), "U: wrong answer, deposit forfeited and fee paid");
    require(e->mainBalance(T.address) == t0, "T's late commit was never included");
    require(e->mainBalance(puzzleVaultAddress(id)) == Amount{}, "the vault is empty");
    require(e->pendingPuzzleCount() == 0, "waiting puzzle transactions of a solved puzzle are dropped");

    // Earliest commit wins although a later commit reveals first.
    GovernanceProposal open2 = open;
    open2.puzzle.prize = Amount(300);
    const auto [voted2, id2] = vote(*e, open2);
    require(voted2, "second puzzle: " + error);
    for (int i = 0; i < 8 && !(e->puzzles().count(id2) && e->puzzles().at(id2).status == Puzzle::Status::Open); ++i) mineDecided(*e, miners);
    require(e->puzzles().at(id2).status == Puzzle::Status::Open, "second puzzle open");
    std::uint64_t x2 = 0;
    {
        Integer y = 1;
        const Integer g = spec.witness, P = p;
        for (x2 = 0; y != e->puzzles().at(id2).target; ++x2) y = Integer(y * g) % P;
    }
    auto commit2 = [&](const Miner& who, std::uint8_t sb) { PuzzleTx t = commit(who, x2, sb); t.puzzle = id2;
        t.commitment = puzzleCommitment(policy.network_id, id2, who.address, salt(sb), Integer(x2));
        t.signature = sign(who, puzzleSigningPayload(t)); return t; };
    auto reveal2 = [&](const Miner& who, std::uint8_t sb) { PuzzleTx t = reveal(who, x2, sb); t.puzzle = id2; return t; };
    require(e->submitPuzzle(commit2(S, 4), error), "S commits on puzzle 2: " + error);
    mineDecided(*e, miners);
    require(e->submitPuzzle(commit2(T, 5), error), "T commits later: " + error);
    mineDecided(*e, miners);
    require(e->submitPuzzle(reveal2(T, 5), error), "T reveals first: " + error);
    mineDecided(*e, miners);
    require(e->puzzles().at(id2).first_valid == e->height(), "T's reveal opens the window");
    require(e->submitPuzzle(reveal2(S, 4), error), "S reveals within the window: " + error);
    for (int i = 0; i < 6 && e->puzzles().at(id2).status == Puzzle::Status::Open; ++i) mineDecided(*e, miners);
    require(e->puzzles().at(id2).winner == S.address, "the earliest commit wins, not the earliest reveal");

    // Closing an unsolved puzzle returns its prize; an opening the Fed fund cannot pay is dropped.
    const Amount fund_before = e->mainBalance(fedFundAddress());
    GovernanceProposal open3 = open;
    open3.puzzle.prize = Amount(50);
    const auto [voted3, id3] = vote(*e, open3);
    require(voted3, "third puzzle: " + error);
    for (int i = 0; i < 8 && !(e->puzzles().count(id3) && e->puzzles().at(id3).status == Puzzle::Status::Open); ++i) mineDecided(*e, miners);
    require(e->mainBalance(fedFundAddress()) == *fund_before.sub(Amount(50)), "third prize moved");
    GovernanceProposal close;
    close.kind = GovernanceKind::PuzzleClose;
    close.puzzle_id = id3;
    require(vote(*e, close).first, "close vote: " + error);
    for (int i = 0; i < 8 && e->puzzles().at(id3).status != Puzzle::Status::Closed; ++i) mineDecided(*e, miners);
    require(e->puzzles().at(id3).status == Puzzle::Status::Closed && e->mainBalance(fedFundAddress()) == fund_before,
            "closing returns the prize to the Fed fund");
    GovernanceProposal open4 = open;
    open4.puzzle.prize = *fund_before.add(Amount(1));
    const auto [voted4, id4] = vote(*e, open4);
    require(voted4, "fourth puzzle vote: " + error);
    for (int i = 0; i < 8; ++i) mineDecided(*e, miners);
    require(!e->puzzles().count(id4) && e->mainBalance(fedFundAddress()) == fund_before, "an opening the fund cannot pay is dropped");

    // Check kind 2 (docs/puzzles-ec-check.md): an elliptic-curve puzzle on a 20-bit curve of prime order.
    Hash256 idE{};
    {
        PuzzleSpec es;
        es.check = kPuzzleEcLog;
        es.p = 821467;  // = 3 mod 4
        {
            Integer w;
            std::vector<Integer> f;
            std::vector<PrattStep> st;
            require(pratt::build(821467, w, f, st), "certificate of p");
            es.witness = w;
            es.factors = f;
            es.steps = st;
            Integer nw;
            std::vector<Integer> nf;
            std::vector<PrattStep> nst;
            require(pratt::build(822049, nw, nf, nst), "certificate of n");
            es.n = 822049;
            es.n_witness = nw;
            es.n_factors = nf;
            es.n_steps = nst;
        }
        es.a = 666747;
        es.b = 785982;
        es.gx = 500952;
        es.gy = 526246;
        es.prize = Amount(20);
        es.deposit = Amount(10);
        es.reveal_window = 3;
        es.explanation = sha3(Bytes{'e', 'c'});
        auto refusedSpec = [&](PuzzleSpec bad, const std::string& want, const std::string& what) {
            GovernanceProposal prop;
            prop.kind = GovernanceKind::PuzzleOpen;
            prop.puzzle = bad;
            require(!vote(*e, prop).first && error.find(want) != std::string::npos, what + " refused: " + error);
            --sequence;
        };
        PuzzleSpec bad = es;
        bad.gy = es.gy + 1;
        refusedSpec(bad, "not on the curve", "G off the curve");
        bad = es;
        bad.a = 0;
        bad.b = 0;
        bad.gy = 0;
        refusedSpec(bad, "singular", "a singular curve");
        bad = es;
        bad.n_witness = 1;
        refusedSpec(bad, "order's certificate", "a bad certificate of n");
        bad = es;
        {  // a prime that is not the order of G
            Integer w;
            std::vector<Integer> f;
            std::vector<PrattStep> st;
            require(pratt::build(822067, w, f, st), "certificate of another prime");
            bad.n = 822067;
            bad.n_witness = w;
            bad.n_factors = f;
            bad.n_steps = st;
        }
        refusedSpec(bad, "point at infinity", "a wrong order");
        bad = es;
        bad.check = kPuzzleDiscreteLog;
        refusedSpec(bad, "curve fields", "a discrete log puzzle with curve fields");
        bad = es;
        bad.check = 3;
        refusedSpec(bad, "unknown puzzle check", "an unknown check kind");

        GovernanceProposal openE;
        openE.kind = GovernanceKind::PuzzleOpen;
        openE.puzzle = es;
        const auto [votedE, gotE] = vote(*e, openE);
        require(votedE, "curve puzzle vote: " + error);
        idE = gotE;
        for (int i = 0; i < 8 && !(e->puzzles().count(idE) && e->puzzles().at(idE).status == Puzzle::Status::Open); ++i) mineDecided(*e, miners);
        require(e->puzzles().count(idE) && e->puzzles().at(idE).status == Puzzle::Status::Open, "the curve puzzle opens");
        const Puzzle zE = e->puzzles().at(idE);
        const ec::Curve c{es.p, es.a, es.b};
        const ec::Point G = ec::affine(es.gx, es.gy), P = ec::affine(zE.target, zE.target_y);
        require(ec::onCurve(c, P), "P is on the curve");
        // Baby-step giant-step: k = i m + j.
        std::uint64_t k = 0;
        {
            const std::uint64_t m = 907;  // > sqrt(822049)
            std::map<std::pair<Integer, Integer>, std::uint64_t> baby;
            ec::Point R;
            for (std::uint64_t j = 0; j < m; ++j) {
                if (!R.infinity) baby.emplace(std::make_pair(R.x, R.y), j);
                R = ec::add(c, R, G);
            }
            ec::Point step = ec::mul(c, Integer(static_cast<unsigned long>(m)), G);
            step.y = (es.p - step.y) % es.p;
            ec::Point S2 = P;
            bool found = false;
            for (std::uint64_t i = 0; i <= m && !found; ++i) {
                if (S2.infinity) { k = i * m; found = true; break; }
                const auto it = baby.find(std::make_pair(S2.x, S2.y));
                if (it != baby.end()) { k = i * m + it->second; found = true; break; }
                S2 = ec::add(c, S2, step);
            }
            require(found && ec::mul(c, Integer(static_cast<unsigned long>(k)), G) == P, "baby-step giant-step found k");
        }
        std::string why;
        require(puzzleAnswerValid(zE, Integer(static_cast<unsigned long>(k)), why), "k is valid: " + why);
        require(!puzzleAnswerValid(zE, Integer(static_cast<unsigned long>(k + 1)), why), "k + 1 is not");
        require(!puzzleAnswerValid(zE, Integer(static_cast<unsigned long>(k)) + es.n, why) && why.find("below n") != std::string::npos,
                "k + n is refused (answers are below n)");
        auto commitE = [&](const Miner& who, const Integer& answer, std::uint8_t sb) {
            PuzzleTx t;
            t.network_id = policy.network_id;
            t.kind = PuzzleKind::Commit;
            t.puzzle = idE;
            t.solver = who.address;
            t.commitment = puzzleCommitment(policy.network_id, idE, who.address, salt(sb), answer);
            t.deposit_asset = a;
            t.deposit = es.deposit;
            t.nonce = e->nonce(who.address) + 1;
            if (!e->hasKey(who.address)) t.public_key = who.key.public_key;
            t.signature = sign(who, puzzleSigningPayload(t));
            return t;
        };
        auto revealE = [&](const Miner& who, const Integer& answer, std::uint8_t sb) {
            PuzzleTx t;
            t.network_id = policy.network_id;
            t.kind = PuzzleKind::Reveal;
            t.puzzle = idE;
            t.solver = who.address;
            t.salt = salt(sb);
            t.answer = answer;
            return t;
        };
        const Integer K(static_cast<unsigned long>(k));
        require(e->submitPuzzle(commitE(U, K + 1, 7), error), "U commits a wrong k: " + error);
        require(e->submitPuzzle(commitE(T, K, 8), error), "T commits: " + error);
        mineDecided(*e, miners);
        require(e->submitPuzzle(revealE(U, K + 1, 7), error), "U's wrong reveal is queued: " + error);
        require(e->submitPuzzle(revealE(T, K, 8), error), "T reveals: " + error);
        mineDecided(*e, miners);
        require(e->puzzles().at(idE).first_valid == e->height(), "T's reveal is the first valid one");
        for (int i = 0; i < 6 && e->puzzles().at(idE).status == Puzzle::Status::Open; ++i) mineDecided(*e, miners);
        const Puzzle& wonE = e->puzzles().at(idE);
        require(wonE.status == Puzzle::Status::Solved && wonE.winner == T.address && wonE.answer == K, "T wins the curve puzzle");
        require(e->mainBalance(puzzleVaultAddress(idE)) == Amount{}, "the curve vault is paid out");
        {  // the record (with P's y) round-trips
            Writer w;
            encode(w, idE, wonE);
            Reader r(w.data(), policy.limits.max_integer_bytes);
            Hash256 back_id{};
            Puzzle back;
            require(decode(r, back_id, back, policy.limits) && back_id == idE && back == wonE, "curve puzzle record codec");
        }
    }

    // A restart from disk gives the same state, puzzles included.
    const Hash256 tip = e->tip(), state = e->stateRoot();
    const PuzzleTable table = e->puzzles();
    e.reset();
    auto again = Engine::open(dir, policy, genesis, error);
    require(again && again->tip() == tip && again->stateRoot() == state && again->puzzles() == table, "restart: " + error);
    // Blocks with puzzle transactions round-trip through the codec.
    std::size_t with = 0;
    for (const auto& b : again->blocks()) {
        if (b.puzzles.empty()) continue;
        ++with;
        Block back;
        require(decode(encode(b), back, policy.limits, error) && encode(back) == encode(b), "block codec: " + error);
    }
    fs::remove_all(tmpl);
    std::cout << "puzzles: " << checks << " checks passed\n";
    requireCauses("puzzles", {MoneyCause::None, MoneyCause::PuzzleCommit, MoneyCause::PuzzleFund, MoneyCause::PuzzleClose,
                              MoneyCause::PuzzleRefund, MoneyCause::PuzzlePrize});
}

void certificateTests() {
    std::string error;
    // Miller-Rabin agrees with trial division, and on known strong pseudoprimes.
    for (std::uint64_t n = 0; n < 200000; ++n)
        require(pratt::isPrime64(n) == (n >= 2 && smallestFactor(n) == n), "miller-rabin " + std::to_string(n));
    for (std::uint64_t n : {3215031751ull, 2152302898747ull, 3474749660383ull, 341550071728321ull, 3825123056546413051ull})
        require(!pratt::isPrime64(n), "strong pseudoprime " + std::to_string(n));
    require(pratt::isPrime64(18446744073709551557ull), "largest 64-bit prime");
    // Certificates for primes with large factors in p - 1 (steps) are built and accepted.
    std::size_t with_steps = 0;
    for (std::uint64_t p : {3ull, 5ull, 65537ull, 1000003ull, 2147483647ull, 1099511627689ull, 18446744073709551557ull}) {
        PrimeSubmission s;
        s.prime = Integer(std::to_string(p));
        require(pratt::certify(s), "certify " + std::to_string(p));
        require(checkPratt(s.prime, s.witness, s.factors, s.steps, error), "check " + std::to_string(p) + ": " + error);
        if (!s.steps.empty()) ++with_steps;
    }
    require(with_steps >= 2, "some certificates need steps");
    PrimeSubmission s;
    s.prime = Integer("18446744073709551557");
    require(pratt::certify(s) && !s.steps.empty(), "a certificate with steps");
    auto refused = [&](PrimeSubmission t, const std::string& what) {
        require(!checkPratt(t.prime, t.witness, t.factors, t.steps, error), what + " refused");
    };
    { auto t = s; t.witness = 1; refused(t, "witness 1"); }
    { auto t = s; t.factors.pop_back(); refused(t, "a missing factor"); }
    { auto t = s; std::swap(t.factors[0], t.factors[1]); refused(t, "unsorted factors"); }
    { auto t = s; t.steps.pop_back(); refused(t, "a missing step"); }
    { auto t = s; t.steps.push_back(t.steps.back()); refused(t, "a repeated step"); }
    { auto t = s; t.steps[0].witness = t.steps[0].prime - 1; refused(t, "a bad step witness"); }
    { auto t = s; t.prime += 2; refused(t, "another number"); }
    {   // a composite cannot be certified: 561 = 3 * 11 * 17 (Carmichael)
        PrimeSubmission t; t.prime = 561; t.witness = 2; t.factors = {2, 5}; refused(t, "a Carmichael number");
    }
    {   // an unused step
        auto t = s; PrattStep extra; extra.prime = 65537; extra.witness = 3; extra.factors = {2};
        t.steps.push_back(extra); refused(t, "an unused step");
    }
    // The incremental tree equals the reference tree for every size, after appends, sets and truncations.
    IncrementalMerkle tree;
    std::vector<Hash256> leaves;
    auto leaf = [](std::uint64_t i) { Bytes b(8); for (int k = 0; k < 8; ++k) b[k] = static_cast<std::uint8_t>(i >> (8 * k)); return merkleLeafHash(b); };
    require(tree.root() == merkleRootOfLeafHashes({}), "empty tree");
    for (std::uint64_t i = 0; i < 300; ++i) {
        tree.set(i, leaf(i)); leaves.push_back(leaf(i));
        require(tree.root() == merkleRootOfLeafHashes(leaves), "append " + std::to_string(i));
    }
    for (std::uint64_t i = 0; i < 300; i += 7) {
        tree.set(i, leaf(1000 + i)); leaves[i] = leaf(1000 + i);
        require(tree.root() == merkleRootOfLeafHashes(leaves), "set " + std::to_string(i));
    }
    for (std::size_t n : {299u, 256u, 255u, 129u, 5u, 1u}) {
        tree.truncate(n); leaves.resize(n);
        require(tree.root() == merkleRootOfLeafHashes(leaves), "truncate " + std::to_string(n));
        tree.set(n, leaf(5000 + n)); leaves.push_back(leaf(5000 + n));
        require(tree.root() == merkleRootOfLeafHashes(leaves), "append after truncate " + std::to_string(n));
    }
    std::cout << "certificates: Miller-Rabin, Pratt steps and refusals, incremental Merkle tree ok\n";
}

// Cash step 3 (monetary-layer.md, "Cash step 3, the remaining details"): series opened by vote, notes
// bought by a bank, a refresh and a redemption with real proofs about this chain's trees (the vectors
// chain_refresh and chain_redeem, made from cash_tests' fixed notes by the Rust prover), the limits,
// a freeze by vote, and a reopen from the store.
// The cash rules that no honest proof can reach, or that would need hundreds of proofs. Everything runs
// inside a dry run, so the engine is left as it was.
namespace primechain::next {
struct CashTestAccess {
    // A puzzle voted closed while its prize is still arriving: no more of it is paid, and its part goes back.
    static void closeOpening(const Engine& engine, const Hash256& id) {
        const Amount whole = *engine.mainBalance(fedFundAddress()).add(engine.mainBalance(puzzleVaultAddress(id)));
        require(engine.dryRun([&](Engine& sim) {
            sim.puzzles_.at(id).status = Puzzle::Status::Closing;
            for (int block = 0; block < 9 && sim.puzzles_.at(id).status != Puzzle::Status::Closed; ++block) {
                sim.step_pieces_ = 100;
                sim.fundPuzzles();
                require(sim.banks_.payouts.empty(), "nothing more is promised");
                sim.puzzleStep();
            }
            return sim.puzzles_.at(id).status == Puzzle::Status::Closed && sim.mainHeld(fedFundAddress()) == whole;
        }), "a closed opening gives its part back");
    }
    // Payments in pieces (2026-12-27): the steps of the chain itself, each called alone with 100 pieces.
    static void pieces(const Engine& engine, const Hash256& id, const Address& rich, const Address& nobody) {
        std::string why;
        constexpr std::size_t kLimit = 100;
        auto scenario = [&](const std::string& name, const std::function<void(Engine&)>& f) {
            const Hash256 before = engine.stateRoot();
            require(engine.dryRun([&](Engine& sim) { f(sim); return true; }), name);
            require(engine.stateRoot() == before && engine.verifyState(why), name + ": the dry run left no trace: " + why);
        };
        auto count = [](const Engine& sim, const Address& a) { return sim.ledger_.heldBy(a).size(); };
        auto largest = [](const Engine& sim, const Address& a, std::size_t n) {  // of its n largest pieces
            Amount t;
            sim.ledger_.scanLargest(a, [&](const AssetId&, const Amount& v) { t = n ? *t.add(v) : t; return n > 0 && --n > 0; });
            return t;
        };
        auto give = [&](Engine& sim, const Address& to, std::size_t n) {  // n whole pieces from `rich`
            std::size_t p = n;
            const auto m = sim.moveMain(rich, to, largest(sim, rich, n), Hash256{}, p);
            require(!m.cut && p == 0 && count(sim, to) >= n, "gave " + std::to_string(n) + " pieces");
            return m.amount;
        };
        const Address fund = fedFundAddress(), ops = engine.operationsOf(id).at(0);
        scenario("largest first", [&](Engine& sim) {
            std::vector<std::pair<AssetId, Amount>> all, seen;
            Amount total;
            for (const auto& x : sim.ledger_.heldBy(rich))
                if (x.isMain()) {
                    all.emplace_back(x, sim.ledger_.owned(x, rich));
                    total = *total.add(all.back().second);
                }
            std::sort(all.begin(), all.end(), [](const auto& x, const auto& y) {
                return x.second == y.second ? x.first < y.first : y.second < x.second;
            });
            sim.ledger_.scanLargest(rich, [&](const AssetId& x, const Amount& v) { seen.emplace_back(x, v); return true; });
            require(all.size() > 3 * kLimit && seen == all && sim.ledger_.mainTotal(rich) == total, "the size index lists every holding, largest first");
            const Amount want = *largest(sim, rich, 7).add(Amount(1));
            require(sim.piecesFor({rich}, want, kLimit) == 8 && sim.piecesFor({rich}, total, kLimit) == kLimit + 1, "pieces are counted to one past the limit");
        });
        scenario("a payment that may not be split", [&](Engine& sim) {
            const Amount fits = largest(sim, rich, kLimit), over = *fits.add(Amount(1));
            sim.tx_pieces_ = kLimit;
            sim.waits_ = false;
            require(sim.admitPayment({rich}, fits, false, why) && !sim.waits_, "exactly the limit: made");
            require(!sim.admitPayment({rich}, over, false, why) && !sim.waits_ && why.find("split it") != std::string::npos, "one piece more: refused: " + why);
            require(sim.admitPayment({rich}, over, true, why) && !sim.waits_, "one that may be split pays what fits");
            sim.tx_pieces_ = kLimit - 1;
            require(!sim.admitPayment({rich}, fits, false, why) && sim.waits_, "fits a block, but not this one any more: waits");
            sim.waits_ = false;
            require(!sim.admitPayment({rich}, over, true, why) && sim.waits_, "one that may be split starts with a whole block");
            sim.waits_ = false;
        });
        scenario("Fed shares over several blocks", [&](Engine& sim) {
            Bank& bank = sim.banks_.banks.at(id);
            give(sim, ops, 250);
            const Amount due = largest(sim, ops, 250), had = bank.fed_shares, fund0 = sim.mainHeld(fund);
            bank.active = false;
            bank.fed_due = due;
            for (int block = 1; block <= 3; ++block) {
                bank.registered = sim.height_ + 2 - sim.parameter(Param::BankWaiting);  // its checks are now
                sim.step_pieces_ = kLimit;
                sim.bankStep();
                require((bank.fed_due == Amount{}) == (block == 3) && bank.active == (block == 3) && *bank.fed_due.add(bank.fed_shares) == *had.add(due),
                        "Fed shares, block " + std::to_string(block) + ": a bank opens once they are paid");
            }
            require(sim.mainHeld(fund) == *fund0.add(due), "the fund has them all");
        });
        auto lend = [&](Engine& sim, const Amount& principal) {  // a loan one block past its deadline
            Hash256 loan{};
            loan[0] = 77;
            const std::uint64_t h = sim.height_ + 1;
            sim.banks_.loans.emplace(loan, FedLoan{id, ops, principal, Amount{}, 0, h - 1, h - 1, h - 1, {}});
            sim.finance_root_cache_.reset();
            return loan;
        };
        auto step = [&](Engine& sim) {
            sim.again_ = sim.banks_.behind;
            sim.banks_.behind = false;
            sim.step_pieces_ = kLimit;
            sim.bankStep();
        };
        scenario("a late loan with the money there", [&](Engine& sim) {
            give(sim, ops, 250);
            const Hash256 loan = lend(sim, largest(sim, ops, 250));
            const Amount owed = sim.banks_.loans.at(loan).principal, fund0 = sim.mainHeld(fund);
            const bool frozen = sim.banks_.banks.at(id).frozen;
            for (int block = 1; block <= 3; ++block) {
                step(sim);
                require(!frozen && !sim.banks_.banks.at(id).frozen && (sim.banks_.loans.count(loan) == 0) == (block == 3) && sim.banks_.behind == (block < 3),
                        "late loan, block " + std::to_string(block) + ": paid on without a freeze");
            }
            require(sim.mainHeld(fund) == *fund0.add(owed), "the fund has its money back");
        });
        scenario("a late loan and only small pieces", [&](Engine& sim) {
            give(sim, ops, 250);
            const Hash256 loan = lend(sim, *sim.mainHeld(ops).add(Amount(1)));
            step(sim);
            require(sim.banks_.loans.count(loan) && sim.banks_.behind && sim.banks_.banks.at(id).frozen, "many pieces do not put off the freeze");
        });
        scenario("what a paid loan's address still holds", [&](Engine& sim) {
            const Hash256 root = sim.stateRoot();
            const Hash256 loan = lend(sim, Amount(1));
            const Amount given = give(sim, fedLoanAddress(loan), 150), had = sim.mainHeld(ops);
            step(sim);
            require(sim.banks_.loans.count(loan) && fedLoanOwed(sim.banks_.loans.at(loan), sim.height_ + 1) == Amount{} && !sim.banks_.banks.at(id).frozen,
                    "paid; the rest of its address is on its way");
            require(sim.stateRoot() != root, "it is part of the state");
            step(sim);
            require(!sim.banks_.loans.count(loan) && sim.mainHeld(ops) == *had.add(*given.sub(Amount(1))) && sim.mainHeld(fedLoanAddress(loan)) == Amount{},
                    "the surplus is the bank's, then the loan is gone");
        });
        scenario("a prize over several blocks", [&](Engine& sim) {
            Hash256 puzzle{};
            puzzle[0] = 78;
            Puzzle z;
            z.spec.prize = give(sim, puzzleVaultAddress(puzzle), 150);
            sim.step_pieces_ = kLimit;
            require(!sim.emptyVault(puzzle, z, nobody) && count(sim, nobody) == kLimit, "100 pieces of the prize first");
            sim.step_pieces_ = kLimit;
            require(sim.emptyVault(puzzle, z, nobody) && sim.mainHeld(nobody) == z.spec.prize, "then the rest");
            z.spec.prize = Amount(1);
            give(sim, puzzleVaultAddress(puzzle), 150);
            sim.step_pieces_ = kLimit;
            require(sim.emptyVault(puzzle, z, nobody), "what others sent to the vault does not hold the puzzle up");
        });
        scenario("the fee pools, some at a time", [&](Engine& sim) {
            const auto open = sim.ledger_.openPools();
            require(open.size() >= 3 && sim.ledger_.openPools(2).size() == 2, "three pools are open");
            sim.ledger_.distributePool({fund}, sim.height_ + 1, 2);
            require(sim.ledger_.openPools().size() == open.size() - 2, "two paid out, the others wait");
        });
        scenario("the size index is checked", [&](Engine& sim) {
            std::optional<Bytes> key;
            sim.ledger_.state().scanPrefix(state::Table::HoldingSizes, {}, [&](const Bytes& k, const Bytes& v) {
                if (v.empty()) key = k;
                return !key;
            });
            require(key.has_value(), "an entry");
            sim.ledger_.state().erase(state::Table::HoldingSizes, *key);
            require(!sim.ledger_.verifyState(why) && why.find("holding sizes") != std::string::npos, "a missing entry is found: " + why);
        });
    }

    static void rules(const Engine& engine, CashTx sample_redeem, const Miner& ops, const Miner& stranger, const Integer& a, const Integer& b) {
        const CashKindId vid{1, 1000}, sid{2, 10};
        auto scenario = [&](const std::string& name, const std::function<void(Engine&)>& f) {
            const Hash256 before = engine.cashRoot();
            require(engine.dryRun([&](Engine& sim) {
                sim.cash_trust_proofs_ = true;  // the spends below carry no proof
                sim.cashBegin();
                f(sim);
                return true;
            }), name);
            require(engine.cashRoot() == before, name + ": the dry run left no trace");
        };
        {  // A waiting series opens first: the next one may not be set to open before it.
            std::string why;
            require(engine.dryRun([&](Engine& sim) {
                GovernanceProposal three;
                three.kind = GovernanceKind::CashSeriesOpen;
                three.cash_series = {3, CashRole::Value, {100}};
                sim.scheduled_.emplace_back(sim.height_ + 1000, three);
                GovernanceProposal four = three;
                four.cash_series.series = 4;
                require(!sim.checkCashProposal(four, why) && why.find("would open before series 3") != std::string::npos,
                        "series 4 set before the waiting series 3 is refused: " + why);
                four.effective_height = sim.height_ + 1000;
                require(sim.checkCashProposal(four, why), "series 4 at the same height is accepted: " + why);
                four.cash_series.series = 5;
                require(!sim.checkCashProposal(four, why) && why.find("the next cash series is 4") != std::string::npos,
                        "the numbers count the waiting series: " + why);
                return true;
            }), "series order with a waiting series");
        }
        std::uint32_t next = 1000;
        auto spend = [&](const Engine& sim, bool redeem) {
            CashTx t = sample_redeem;
            t.kind = redeem ? CashTxKind::Redeem : CashTxKind::Refresh;
            auto& pv = t.public_values;
            for (std::size_t i = 0; i < 8; ++i) {
                pv[i] = sim.cash_kinds_.at(vid).roots.back()[i];
                pv[8 + i] = sim.cash_kinds_.at(sid).roots.back()[i];
                pv[16 + i] = ++next;
                pv[24 + i] = ++next;
                if (!redeem) pv[32 + i] = ++next;
            }
            pv[45] = redeem ? 1 : 0;
            return t;
        };
        auto buy = [&](const Engine& sim, const Miner& who, const CashKindId& id, std::size_t notes) {
            CashTx t;
            t.network_id = sim.policy().network_id;
            t.kind = CashTxKind::Buy;
            t.buyer = who.address;
            t.series = id.first;
            t.denomination = id.second;
            t.money = {{a, Amount(std::uint64_t(id.second) * notes)}};
            for (std::size_t i = 0; i < notes; ++i) t.leaves.push_back({++next, 1, 1, 1, 1, 1, 1, 1});
            t.fee_asset = a;
            t.fee = Amount(1);
            t.nonce = sim.nonce(who.address) + 1;
            return t;
        };
        std::string error;
        auto stamps = [&](Engine& sim) {  // six more stamps, in a block of their own
            require(sim.applyCash(buy(sim, ops, sid, 6), error), "stamps: " + error);
            sim.cashStep();
            sim.cashBegin();
        };
        scenario("slots", [&](Engine& sim) {
            stamps(sim);
            const CashTx first = spend(sim, false);
            require(sim.applyCash(first, error), "one refresh fits: " + error);
            require(!sim.applyCash(spend(sim, false), error) && error.find("for redemptions") != std::string::npos, "a second refresh does not: " + error);
            CashTx again = spend(sim, true);
            for (std::size_t i = 16; i < 24; ++i) again.public_values[i] = first.public_values[i];
            require(!sim.applyCash(again, error) && error == "a note already spent", "a note spent earlier in the block: " + error);
            require(sim.applyCash(spend(sim, true), error), "a redemption takes the second slot: " + error);
            require(!sim.applyCash(spend(sim, true), error) && error.find("most cash spends") != std::string::npos, "a third spend does not fit: " + error);
            sim.cashStep();
            sim.cashBegin();
            require(sim.applyCash(spend(sim, true), error), "the next block has new slots: " + error);
        });
        scenario("speed limit", [&](Engine& sim) {
            stamps(sim);
            CashKindState& v = sim.cash_kinds_.at(vid);
            v.window_outstanding = 60;  // 5% is 3: the floor of 4 holds
            v.window_redeemed = 4;
            require(!sim.applyCash(spend(sim, true), error) && error.find("speed limit") != std::string::npos, "the floor: " + error);
            require(sim.applyCash(spend(sim, false), error), "a refresh is not held to it: " + error);
            v.window_outstanding = 200;  // 5% is 10
            v.window_redeemed = 10;
            require(!sim.applyCash(spend(sim, true), error) && error.find("speed limit") != std::string::npos, "the share: " + error);
            v.window_redeemed = 9;
            require(sim.applyCash(spend(sim, true), error) && v.window_redeemed == 10, "the tenth redemption fits: " + error);
            sim.cashStep();
            v.window += 1;  // another window than this block's
            sim.cashBegin();
            require(v.window_redeemed == 0 && v.window_outstanding == v.tree.size - v.spent, "a new window starts from the notes outstanding");
            require(sim.applyCash(spend(sim, true), error), "and redeems again: " + error);
        });
        for (const bool stamp : {false, true})
            scenario("automatic freeze", [&](Engine& sim) {
                stamps(sim);
                CashKindState& k = sim.cash_kinds_.at(stamp ? sid : vid);
                CashKindState& other = sim.cash_kinds_.at(stamp ? vid : sid);
                k.spent = k.tree.size;  // every note ever made is spent: one more is a forgery
                const CashKindState k0 = k, other0 = other;
                const Address vv = cashVaultAddress(1, 1000), sv = cashVaultAddress(2, 10);
                const Amount in_v = sim.mainBalance(vv), in_s = sim.mainBalance(sv);
                const CashTx t = spend(sim, true);
                require(sim.applyCash(t, error), "the spend is included: " + error);
                cash::Digest n;
                std::copy(t.public_values.begin() + 16, t.public_values.begin() + 24, n.begin());
                CashKindState frozen0 = other0;
                frozen0.frozen = true;
                require(std::all_of(sim.cash_kinds_.begin(), sim.cash_kinds_.end(), [](const auto& e) { return e.second.frozen; }),
                        "every kind freezes: all rest on the same proofs");
                require(k.spent == k0.spent && other == frozen0 && sim.mainBalance(vv) == in_v &&
                            sim.mainBalance(sv) == in_s && !sim.cashNullifierSpent(n),
                        "and nothing else happens");
                require(!sim.applyCash(spend(sim, true), error) && error == "the kind is frozen", "a frozen kind takes no spend: " + error);
            });
        scenario("full tree", [&](Engine& sim) {
            stamps(sim);
            CashKindState& v = sim.cash_kinds_.at(vid);
            const std::uint64_t left = v.tree.size - v.spent;
            v.tree.size = cash::kTreeCapacity;
            v.spent = v.tree.size - left;
            const CashKindState v0 = v, s0 = sim.cash_kinds_.at(sid);
            const CashTx t = spend(sim, false);
            require(!sim.applyCash(t, error) && error == "the kind's tree is full", "no refresh into a full tree: " + error);
            cash::Digest n;
            std::copy(t.public_values.begin() + 16, t.public_values.begin() + 24, n.begin());
            require(v == v0 && sim.cash_kinds_.at(sid) == s0 && !sim.cashNullifierSpent(n), "a refused refresh changes nothing");
            require(!sim.applyCash(buy(sim, ops, vid, 1), error) && error == "the kind's tree is full", "no buy either: " + error);
            require(sim.applyCash(spend(sim, true), error), "a redemption still works: " + error);
        });
        // Claims on a closed kind: (1, 100), which has no notes yet, gets five notes and what its vault holds.
        const cash::Felt net = cash::networkNumber(engine.policy().network_id);
        const CashKindId cid{1, 100};
        const Address vault = cashVaultAddress(1, 100), fed = fedFundAddress();
        const Address thief = "pchy3_ffffffffffffffffffffffffffffffffffffffff", holder = "pchy3_1111111111111111111111111111111111111111";
        auto claim = [&](std::uint32_t i, const Address& to) {
            CashTx t;
            t.network_id = engine.policy().network_id;
            t.kind = CashTxKind::Claim;
            t.series = cid.first;
            t.denomination = cid.second;
            t.note_key = {i + 1, 7, 7, 7};
            t.note_randomness = {i + 1, 8, 8, 8};
            t.leaf = i;
            t.payee = to;
            t.salt[0] = 1;
            return t;
        };
        auto seal = [&](Engine& sim, const std::vector<CashTx>& claims) {
            CashTx t;
            t.network_id = sim.policy().network_id;
            t.kind = CashTxKind::Seal;
            t.buyer = ops.address;
            for (const auto& c : claims) t.seals.push_back(cashClaimSeal(c));
            t.fee_asset = a;
            t.fee = Amount(1);
            t.nonce = sim.nonce(ops.address) + 1;
            return sim.applyCash(t, error);
        };
        auto block = [&](Engine& sim, std::uint64_t blocks = 1) {  // ends this block; the height moves by hand
            sim.cashStep();
            sim.height_ += blocks;
            sim.cashBegin();
        };
        auto refused = [&](Engine& sim, const CashTx& t, const std::string& why, const std::string& what) {
            const Hash256 before = sim.cashRoot();
            require(!sim.applyCash(t, error) && error.find(why) != std::string::npos, what + ": " + error);
            require(sim.cashRoot() == before, what + " changes nothing");
        };
        auto fill = [&](Engine& sim, std::uint64_t units, std::uint64_t spent) {
            CashKindState& k = sim.cash_kinds_.at(cid);
            for (std::uint32_t i = 0; i < 5; ++i)
                sim.addCashLeaf(k, cid, cash::noteCommitment({i + 1, 7, 7, 7}, {i + 1, 8, 8, 8}, 100, 1, net));
            require(sim.ledger_.spend(ops.address, {{AssetId::main(a), Amount(units)}}, {{AssetId::main(a), vault, Amount(units)}},
                                      AssetId::main(a), Amount{}, sim.height_ + 1) == SpendRefusal::None, "fill the vault");
            for (std::uint64_t u = 0; u < units; u += 20) sim.addCashLot(k, cid, {a, Amount(20)});  // several lots for one note
            k.spent = spent;
        };
        auto close = [&](Engine& sim) {
            GovernanceProposal p;
            p.kind = GovernanceKind::CashClose;
            p.cash_kind_series = 1;
            p.cash_kind_denomination = 100;
            p.cash_claim_blocks = 200;
            p.cash_late_blocks = 500;
            sim.activateCashProposal(p, sim.height_ + 1);
        };
        scenario("claims at full value", [&](Engine& sim) {
            fill(sim, 400, 1);  // note 0 was spent honestly: its nullifier is recorded and its value left the vault
            sim.ledger_.state().put(state::Table::CashNullifiers, [&] {
                Bytes b;
                cash::appendDigest(b, cash::noteNullifier({1, 7, 7, 7}, 100, 1, net));
                return b;
            }(), Bytes{1});
            CashKindState& k = sim.cash_kinds_.at(cid);
            close(sim);
            require(!k.closing, "a kind that is not frozen is not closed");
            require(!seal(sim, {claim(1, holder)}) && error.find("no cash kind takes claims") != std::string::npos, "no seals before a kind is closed: " + error);
            refused(sim, claim(1, holder), "not closed", "no claims either");
            k.frozen = true;
            close(sim);
            const std::uint64_t start = sim.height_ + 1;
            require(k.closing && k.closing->claim_end == start + 200 && k.closing->late_end == start + 700, "closed");
            GovernanceProposal reopen;
            reopen.kind = GovernanceKind::CashFreeze;
            reopen.cash_kind_series = 1;
            reopen.cash_kind_denomination = 100;
            reopen.cash_freeze = false;
            sim.activateCashProposal(reopen, sim.height_ + 1);
            require(k.frozen && k.closing && !sim.checkCashProposal(reopen, error), "a closed kind is never reopened: " + error);

            refused(sim, claim(1, holder), "not sealed", "a claim without a seal");
            const Amount had = sim.balance(ops.address, a);
            require(seal(sim, {claim(0, holder), claim(1, holder), claim(2, holder), claim(3, holder)}), "four seals: " + error);
            require(sim.balance(ops.address, a) == *had.sub(Amount(1)), "one fee for them");
            refused(sim, claim(1, holder), "one block after", "a claim in its seal's block");
            block(sim);
            refused(sim, claim(0, holder), "already spent", "a note spent before the freeze");
            CashTx wrong = claim(1, holder);
            wrong.payee = thief;
            refused(sim, wrong, "not sealed", "a copied claim with another payee");
            require(sim.applyCash(claim(1, holder), error), "note 1 is claimed: " + error);
            refused(sim, claim(1, holder), "already claimed", "the same claim twice");
            wrong = claim(2, holder);
            wrong.leaf = 3;
            require(seal(sim, {wrong, claim(1, thief), claim(2, thief)}), "a thief who saw notes 1 and 2 seals later: " + error);
            block(sim);
            refused(sim, wrong, "not at that place", "a note named at another's place");
            refused(sim, claim(1, thief), "already claimed", "the later seal does not take the note");
            require(sim.applyCash(claim(2, thief), error) && sim.cashClaim(cid, 2)->payee == thief, "the thief opens first: " + error);
            require(sim.applyCash(claim(2, holder), error) && sim.cashClaim(cid, 2)->payee == holder && k.closing->claims == 2,
                    "but the earlier seal takes the note back: " + error);
            refused(sim, claim(2, thief), "already claimed", "and keeps it");

            // The state survives encoding.
            {
                Writer w;
                sim.encodeCash(w);
                const Bytes raw = w.data();
                const auto kinds = sim.cash_kinds_;
                const Hash256 root = sim.cashRoot();
                Reader r(raw, sim.policy().limits.max_integer_bytes);
                require(sim.decodeCash(r, error) && r.done() && sim.cash_kinds_ == kinds && sim.cashRoot() == root && sim.cash_seals_ == 7, "the closing is encoded: " + error);
            }
            CashKindState& q = sim.cash_kinds_.at(cid);
            block(sim, 199 - 3);
            require(!q.closing->rated && sim.balance(holder, a) == Amount(0), "nothing is paid before the window ends");
            while (sim.height_ + 1 < start + 200) block(sim);
            block(sim);
            require(q.closing->rated && q.closing->rate == Amount(100) && q.closing->paid == 2 && sim.balance(holder, a) == Amount(200) &&
                        sim.balance(thief, a) == Amount(0) && q.closing->left == Amount(200) && sim.mainBalance(vault) == Amount(200),
                    "in the window's last block everyone is paid the full value");
            refused(sim, claim(2, holder), "already claimed", "a paid note");
            // Late: note 3's seal is still good; it is paid 100 blocks after it is opened.
            require(sim.applyCash(claim(3, holder), error), "a late claim: " + error);
            block(sim, 99);
            block(sim);
            require(q.closing->paid == 2, "not paid before 100 blocks");
            block(sim);
            require(q.closing->paid == 3 && sim.balance(holder, a) == Amount(300) && q.closing->left == Amount(100), "then at the same rate");
            const Amount fed0 = sim.mainBalance(fed);
            while (sim.height_ + 1 < start + 700) block(sim, std::min<std::uint64_t>(50, start + 700 - sim.height_ - 1));
            require(!q.closing->done, "the late window's last block still takes claims");
            block(sim);
            block(sim);
            require(q.closing->done && q.closing->left == Amount(0) && sim.mainBalance(vault) == Amount(0) &&
                        sim.mainBalance(fed) == *fed0.add(Amount(100)) && q.lots_head == q.lots_tail,
                    "after it the rest goes to the Fed fund");
            refused(sim, claim(4, holder), "have ended", "a claim after the end");
            require(!seal(sim, {claim(4, holder)}), "no seals after the end either: " + error);
        });
        scenario("claims share a loss", [&](Engine& sim) {
            fill(sim, 300, 2);  // two forged notes were redeemed before the freeze
            CashKindState& k = sim.cash_kinds_.at(cid);
            k.frozen = true;
            close(sim);
            const std::uint64_t start = sim.height_ + 1;
            require(seal(sim, {claim(0, holder), claim(1, holder), claim(2, holder), claim(3, thief), claim(4, holder)}), "seals: " + error);
            block(sim);
            for (std::uint32_t i = 0; i < 4; ++i) require(sim.applyCash(claim(i, i == 3 ? thief : holder), error), "claim: " + error);
            while (sim.height_ + 1 < start + 200) block(sim, std::min<std::uint64_t>(50, start + 200 - sim.height_ - 1));
            block(sim);
            require(k.closing->rated && k.closing->rate == Amount(75) && k.closing->paid == 4 && sim.balance(holder, a) == Amount(225) &&
                        sim.balance(thief, a) == Amount(75) && k.closing->left == Amount(0),
                    "300 units for four notes: 75 each");
            refused(sim, claim(4, holder), "nothing is left", "a late claim on an empty vault");
        });
        scenario("claims with a rounding remainder", [&](Engine& sim) {  // outside reviewer 1, 2026-12-26
            fill(sim, 200, 3);
            CashKindState& k = sim.cash_kinds_.at(cid);
            k.frozen = true;
            close(sim);
            const auto start = sim.height_ + 1;
            require(seal(sim, {claim(0, holder), claim(1, holder), claim(2, holder), claim(3, holder)}), "seal for rounding");
            block(sim);
            for (std::uint32_t i = 0; i < 3; ++i)
                require(sim.applyCash(claim(i, holder), error), "claim for rounding");
            while (sim.height_ + 1 < start + 200) block(sim);
            block(sim);
            require(k.closing->rate == Amount(66) && k.closing->paid == 3 &&
                    sim.balance(holder, a) == Amount(198) && sim.mainBalance(vault) == Amount(2) &&
                    k.closing->left == Amount(2), "three equal payouts leave two units");
            refused(sim, claim(3, holder), "nothing is left", "remainder cannot fund another share");
            const Amount before = sim.mainBalance(fed);
            sim.policy_.report_changes = true;  // history labels: the rest is labelled cash-rest
            bool labelled = false;
            while (sim.height_ + 1 <= start + 701) {
                block(sim);
                for (const auto& c : sim.lastChanges())
                    labelled |= c.cause == MoneyCause::CashRest && c.address == fed && !c.negative && c.amount == Amount(2);
            }
            require(k.closing->done && k.closing->left == Amount{} && sim.mainBalance(vault) == Amount{} &&
                    sim.mainBalance(fed) == *before.add(Amount(2)) && k.lots_head == k.lots_tail,
                    "the Fed fund receives exactly the rounding remainder");
            require(labelled, "the remainder's move is labelled cash-rest");
        });
        scenario("claim limits", [&](Engine& sim) {
            fill(sim, 500, 0);
            CashKindState& k = sim.cash_kinds_.at(cid);
            k.frozen = true;
            close(sim);
            for (std::uint8_t i = 0; i < kMaxCashSealTxPerBlock; ++i) {
                CashTx c = claim(1, holder);
                c.salt[1] = i;
                require(seal(sim, {c}), "a seal fits: " + error);
            }
            require(!seal(sim, {claim(0, holder)}) && error.find("most sealed claims") != std::string::npos, "not nine: " + error);
            block(sim);
            CashTx c = claim(1, holder);
            require(seal(sim, {c}) && sim.cash_seals_ == kMaxCashSealTxPerBlock, "a seal already there is skipped, not refused: " + error);
            sim.cash_block_.claims = kMaxCashClaimsPerBlock;
            refused(sim, c, "most claims", "a full block");
            k.closing->late_end += 10000;
            block(sim, 999);
            const bool good = sim.checkCashClaim(c, nullptr, error);
            require(good, "a seal of 1,000 blocks ago is good: " + error);
            block(sim);
            refused(sim, c, "not sealed", "a seal older than that is not");
            std::size_t rows = 0;
            sim.ledger_.state().scanPrefix(state::Table::CashClaims, {}, [&](const Bytes&, const Bytes&) { return ++rows > 0; });
            require(rows == 0, "old seals are forgotten: " + std::to_string(rows) + " rows");
        });
        scenario("buys", [&](Engine& sim) {
            CashTx t = buy(sim, ops, vid, 1);
            t.money = {{a, Amount::fromRaw(~u128{0})}, {b, Amount(1001)}};  // wraps to 1,000
            require(!sim.applyCash(t, error) && error == "the payment overflows", "amounts that overflow: " + error);
            require(!sim.applyCash(buy(sim, stranger, vid, 1), error) && error.find("operations address") != std::string::npos, "only a bank buys: " + error);
            require(!sim.applyCash(buy(sim, ops, vid, 2), error) && error.find("over the cash limits") != std::string::npos, "the kind limit: " + error);
            require(sim.applyCash(buy(sim, ops, sid, 8), error), "eight notes in a block: " + error);
            require(!sim.applyCash(buy(sim, ops, sid, 1), error) && error.find("most bought notes") != std::string::npos, "not nine: " + error);
        });
    }
};
}  // namespace primechain::next

void cashTests(const std::string& vectors) {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-cash-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = (fs::path(tmpl) / "chain").string();
    TestPolicy policy;
    policy.report_changes = true;  // history labels
    g_causes.clear();
    policy.governance_notice = 3;
    policy.epoch_length = 100000;
    policy.snapshot_interval = 5;
    policy.parameters[pid(Param::FedTaxBp)] = 0;  // the Fed fund's money is counted to the unit here
    policy.parameters[pid(Param::BankMinCapital)] = 3000;
    policy.parameters[pid(Param::BankWaiting)] = 1;
    policy.parameters[pid(Param::CashKindLimit)] = 3000;   // three notes of 1,000
    policy.parameters[pid(Param::CashTotalLimit)] = 5000;
    const Val val = newVal(policy.network_id);
    Genesis genesis;
    genesis.validators.push_back(val.record);
    const std::vector<Miner> miners{newMiner(), newMiner()};
    const Miner& F = miners[0];
    const Miner D = newMiner(), O = newMiner();
    const std::vector<const Miner*> everyone{&F, &D, &O};
    const Address payee = "pchy3_00112233445566778899aabbccddeeff00112233";
    std::string error;
    auto e = Engine::open(dir, policy, genesis, error);
    require(e.has_value(), "create store: " + error);
    mineTo(*e, 3000, miners);
    const Integer a = assetWith(*e, F, 7000);
    std::uint64_t f_nonce = e->nonce(F.address);
    require(e->submitTransfer(makeTransfer(*e, F, {{a, Amount(6201)}}, {{a, Amount(6200), O.address}}, a, 1, ++f_nonce), error),
            "pay in: " + error);
    mineDecided(*e, miners);
    BankTx found = makeBank(*e, F, BankKind::Found, ++f_nonce, a);
    found.name = "Cash Test Bank";
    found.founders = {{F.address, Amount(3000)}};
    found.roles = {{BankRole::Deposit, D.address}, {BankRole::Operations, O.address}};
    signBank(*e, found, F, everyone);
    require(e->submitBank(found, error), "found: " + error);
    for (int i = 0; i < 3; ++i) mineDecided(*e, miners);
    require(e->banks().banks.size() == 1 && bankActive(e->banks().banks.begin()->second), "the bank is active");
    require(e->blocks().back().header.privacy_root == Hash256{}, "no cash series: privacy_root is zero");

    std::uint64_t sequence = 0;
    auto vote = [&](GovernanceProposal prop) {
        prop.network_id = policy.network_id;
        prop.validator_set_digest = e->validatorSetDigest();
        prop.expiry_height = e->height() + 50;
        prop.sequence = ++sequence;
        GovernanceTx t;
        t.kind = GovernanceTxKind::Vote;
        t.proposal = prop;
        t.signer_key = val.consensus.key.public_key;
        t.signature = sign(val.consensus, governanceSigningPayload(t));
        const bool ok = e->submitGovernance(t, error);
        if (!ok) --sequence;
        return ok;
    };
    auto series = [&](std::uint32_t n, CashRole role, std::vector<std::uint32_t> dens) {
        GovernanceProposal p;
        p.kind = GovernanceKind::CashSeriesOpen;
        p.cash_series = {n, role, std::move(dens)};
        return p;
    };
    require(!vote(series(0, CashRole::Value, {1000})) && error.find("count from 1") != std::string::npos, "series 0 refused: " + error);
    require(!vote(series(1, CashRole::Value, {1000, 1000})) && error.find("increasing") != std::string::npos, "denominations increase: " + error);
    require(!vote(series(1, CashRole::Value, {})) && error.find("1 to 8") != std::string::npos, "a series has a denomination: " + error);
    // One series at a time, the next number only (outside reviewer 1, 2026-12-26: a vote for series 2 before
    // series 1 was put in a block, used a sequence number, and then nothing opened).
    require(!vote(series(2, CashRole::Stamp, {10})) && error.find("the next cash series is 1") != std::string::npos,
            "series 2 before series 1 is refused: " + error);
    require(vote(series(1, CashRole::Value, {100, 1000, 10000})), "open value series 1: " + error);
    mineDecided(*e, miners);
    // While series 1 waits for its notice the next number is 2 (testnet 6 voted 1 and 2 together, 2026-12-25).
    require(e->cashSeries().empty() && !vote(series(3, CashRole::Stamp, {10})) && error.find("the next cash series is 2") != std::string::npos,
            "series 3 while series 1 waits is refused: " + error);
    require(vote(series(2, CashRole::Stamp, {10})), "series 2 while series 1 waits: " + error);
    for (int i = 0; i < 8 && e->cashSeries().size() < 2; ++i) mineDecided(*e, miners);
    require(e->cashSeries().size() == 2 && e->cashKinds().size() == 4, "two series, four kinds");
    mineDecided(*e, miners);  // a vote takes effect after its block is sealed: the next header commits it
    require(e->blocks().back().header.privacy_root == e->cashRoot() && e->cashRoot() != Hash256{}, "privacy_root commits to the cash state");

    // The fixed notes (cash_tests.cpp, writeChainWitnesses).
    const cash::Felt net = cash::networkNumber(policy.network_id);
    std::vector<cash::Digest> values, stamps;
    for (std::uint32_t i = 0; i < 3; ++i) values.push_back(cash::noteCommitment({i + 1, 21, 22, 23}, {i + 101, 31, 32, 33}, 1000, 1, net));
    for (std::uint32_t j = 0; j < 2; ++j) stamps.push_back(cash::noteCommitment({j + 51, 41, 42, 43}, {j + 151, 61, 62, 63}, 10, 2, net));
    std::uint64_t o_nonce = e->nonce(O.address);
    auto buy = [&](const Miner& who, std::uint64_t nonce, std::uint32_t s, std::uint32_t d, std::vector<cash::Digest> leaves) {
        CashTx t;
        t.network_id = policy.network_id;
        t.kind = CashTxKind::Buy;
        t.buyer = who.address;
        t.series = s;
        t.denomination = d;
        t.money = {{a, Amount(static_cast<std::uint64_t>(d) * leaves.size())}};
        t.leaves = std::move(leaves);
        t.fee_asset = a;
        t.fee = Amount(1);
        t.nonce = nonce;
        if (!e->hasKey(who.address)) t.public_key = who.key.public_key;
        t.signature = sign(who, cashSigningPayload(t));
        return t;
    };
    {
        CashTx nine = buy(O, o_nonce + 1, 1, 1000, std::vector<cash::Digest>(9, values[0]));
        require(!e->submitCash(nine, {}, error), "nine notes in one buy are refused");
        CashTx stranger = buy(D, e->nonce(D.address) + 1, 1, 1000, {values[0]});  // the deposit address, not operations
        require(!e->submitCash(stranger, {}, error) && error.find("operations address") != std::string::npos, "only a bank's operations address waits: " + error);
        CashTx four = buy(O, o_nonce + 3, 1, 1000, {values[0], values[1], values[2], values[0]});  // 4,000 > the kind limit (waits; never fits)
        require(e->submitCash(four, {}, error), "form ok: " + error);
        mineDecided(*e, miners);
        require(e->blocks().back().cash.empty() && e->cashKinds().at({1, 1000}).tree.size == 0, "a buy over the limit is left out");
    }
    require(e->submitCash(buy(O, ++o_nonce, 1, 1000, values), {}, error), "buy three notes: " + error);
    require(e->submitCash(buy(O, ++o_nonce, 2, 10, stamps), {}, error), "buy two stamps: " + error);
    mineDecided(*e, miners);
    {
        const auto& v = e->cashKinds().at({1, 1000});
        const auto& s = e->cashKinds().at({2, 10});
        cash::Tree tv, ts;
        for (const auto& x : values) tv.append(x);
        for (const auto& x : stamps) ts.append(x);
        require(e->blocks().back().cash.size() == 2 && v.tree == tv && s.tree == ts && v.roots == std::vector<cash::Digest>{tv.root()} &&
                    s.roots == std::vector<cash::Digest>{ts.root()},
                "the notes are in the trees and the roots recorded");
        require(e->mainBalance(cashVaultAddress(1, 1000)) == Amount(3000) && e->mainBalance(cashVaultAddress(2, 10)) == Amount(20),
                "the vaults hold the notes' value");
        require(e->cashLeaves({1, 1000}, 0, 100) == values && e->cashLeaves({1, 1000}, 2, 100) == std::vector<cash::Digest>{values[2]},
                "leaves are served in ranges");
        require(e->blocks().back().header.privacy_root == e->cashRoot(), "privacy_root follows the cash state");
    }

    auto readBytes = [](const std::string& path) {
        std::ifstream f(path, std::ios::binary);
        return Bytes(std::istreambuf_iterator<char>(f), {});
    };
    auto spend = [&](const std::string& name, CashTxKind kind, Bytes& proof) {
        proof = readBytes(vectors + "/" + name + ".proof");
        require(!proof.empty(), "vector " + name + " is missing");
        std::ifstream f(vectors + "/" + name + ".public");
        CashTx t;
        t.network_id = policy.network_id;
        t.kind = kind;
        for (auto& x : t.public_values) f >> x;
        t.proof_hash = sha3(proof);
        return t;
    };
    Bytes refresh_proof, redeem_proof;
    const CashTx refresh = spend("chain_refresh", CashTxKind::Refresh, refresh_proof);
    const CashTx redeem = spend("chain_redeem", CashTxKind::Redeem, redeem_proof);
    require(cash::Digest{refresh.public_values[0], refresh.public_values[1], refresh.public_values[2], refresh.public_values[3],
                         refresh.public_values[4], refresh.public_values[5], refresh.public_values[6], refresh.public_values[7]} ==
                e->cashKinds().at({1, 1000}).roots.back(),
            "the vector's root is this chain's root (rerun chain-witness and the prover if the notes changed)");
    {
        CashTx wrong = refresh;
        wrong.proof_hash[0] ^= 1;
        require(!e->submitCash(wrong, refresh_proof, error) && error == "the proof does not match its hash", "proof hash checked: " + error);
        wrong = refresh;
        wrong.kind = CashTxKind::Redeem;
        require(!e->submitCash(wrong, refresh_proof, error) && error.find("mode") != std::string::npos, "mode checked: " + error);
        wrong = redeem;
        wrong.public_values[32] ^= 1;  // another payee
        require(!e->submitCash(wrong, redeem_proof, error) && error.find("refused") != std::string::npos, "another payee refused: " + error);
        wrong = refresh;
        wrong.public_values[0] ^= 1;  // a root never recorded
        require(!e->submitCash(wrong, refresh_proof, error) && error.find("last 100") != std::string::npos, "unknown root refused: " + error);

        // A root must be one of the kind the public values name (kaito-zero, PR #9): a recent, real root of
        // another kind would otherwise let a note of a cheap kind be spent from a dear one's vault.
        const auto& value_roots = e->cashKinds().at({1, 1000}).roots;
        const auto& stamp_roots = e->cashKinds().at({2, 10}).roots;
        require(!value_roots.empty() && !stamp_roots.empty() && value_roots.back() != stamp_roots.back(), "both kinds have roots, and they differ");
        wrong = refresh;
        std::copy(stamp_roots.back().begin(), stamp_roots.back().end(), wrong.public_values.begin());
        const bool took_value = e->submitCash(wrong, refresh_proof, error);
        require(!took_value && error.find("last 100") != std::string::npos, "the stamp kind's root as the note's, refused: " + error);
        wrong = refresh;
        std::copy(value_roots.back().begin(), value_roots.back().end(), wrong.public_values.begin() + 8);
        const bool took_stamp = e->submitCash(wrong, refresh_proof, error);
        require(!took_stamp && error.find("last 100") != std::string::npos, "the note kind's root as the stamp's, refused: " + error);
    }
    const Amount fed0 = e->mainBalance(fedFundAddress());
    require(e->submitCash(refresh, refresh_proof, error), "refresh: " + error);
    require(!e->submitCash(refresh, refresh_proof, error), "the same spend twice is refused");
    {
        // A stranger copies the waiting spend's proof and changes its nullifiers: refused, and the waiting
        // spend keeps its proof (losing it would leave the proposer unable to build a block).
        CashTx copy = refresh;
        copy.public_values[16] ^= 1;
        copy.public_values[24] ^= 1;
        require(!e->submitCash(copy, refresh_proof, error) && error.find("refused") != std::string::npos, "a copied proof is refused: " + error);
        require(e->cashProof(refresh.proof_hash).has_value(), "the waiting spend keeps its proof");
    }
    mineDecided(*e, miners);
    {
        const auto& v = e->cashKinds().at({1, 1000});
        const auto& s = e->cashKinds().at({2, 10});
        const cash::Digest out{refresh.public_values[32], refresh.public_values[33], refresh.public_values[34], refresh.public_values[35],
                               refresh.public_values[36], refresh.public_values[37], refresh.public_values[38], refresh.public_values[39]};
        require(e->blocks().back().cash.size() == 1 && v.tree.size == 4 && v.spent == 1 && s.spent == 1 && v.roots.size() == 2 &&
                    e->cashLeaves({1, 1000}, 3, 1) == std::vector<cash::Digest>{out},
                "the refresh spends a note and a stamp and adds the new note");
        require(e->mainBalance(cashVaultAddress(1, 1000)) == Amount(3000) && e->mainBalance(cashVaultAddress(2, 10)) == Amount(10) &&
                    e->mainBalance(fedFundAddress()) == *fed0.add(Amount(10)),
                "the stamp's value goes to the Fed fund");
        require(e->cashNullifierSpent({refresh.public_values[16], refresh.public_values[17], refresh.public_values[18], refresh.public_values[19],
                                       refresh.public_values[20], refresh.public_values[21], refresh.public_values[22], refresh.public_values[23]}),
                "the nullifier is recorded");
        require(!e->submitCash(refresh, refresh_proof, error) && error == "a note already spent", "a spent note is refused: " + error);
    }
    require(e->submitCash(redeem, redeem_proof, error), "redeem: " + error);
    mineDecided(*e, miners);
    require(e->blocks().back().cash.size() == 1 && e->balance(payee, a) == Amount(1000) &&
                e->mainBalance(cashVaultAddress(1, 1000)) == Amount(2000) && e->mainBalance(cashVaultAddress(2, 10)) == Amount(0) &&
                e->cashKinds().at({1, 1000}).window_redeemed == 1 && e->cashKinds().at({1, 1000}).tree.size == 4,
            "the redemption pays the payee from the vault, oldest primes first, and adds no note");
    CashTestAccess::rules(*e, redeem, O, D, a, a == Integer(5) ? Integer(7) : Integer(5));

    // A freeze by vote takes effect at once; the kind then takes no buy.
    GovernanceProposal freeze;
    freeze.kind = GovernanceKind::CashFreeze;
    freeze.cash_kind_series = 1;
    freeze.cash_kind_denomination = 1000;
    require(!vote(freeze) && error.find("report") != std::string::npos, "a freeze names its report: " + error);
    freeze.evidence = sha3(Bytes{'r'});
    require(vote(freeze), "freeze vote: " + error);
    mineDecided(*e, miners);
    mineDecided(*e, miners);
    require(e->cashKinds().at({1, 1000}).frozen && !e->cashKinds().at({2, 10}).frozen, "the kind is frozen, the others not");
    require(!e->submitCash(buy(O, e->nonce(O.address) + 1, 1, 1000, {values[0]}), {}, error) && error == "the kind is frozen",
            "a frozen kind takes no buy: " + error);

    // Closed by vote after the notice; then a holder claims note 2 (notes 0 and 1 are spent).
    GovernanceProposal shut;
    shut.kind = GovernanceKind::CashClose;
    shut.cash_kind_series = 2;
    shut.cash_kind_denomination = 10;
    shut.cash_claim_blocks = 100;
    shut.cash_late_blocks = 100;
    shut.evidence = freeze.evidence;
    require(!vote(shut) && error.find("only a frozen") != std::string::npos, "an open kind is not closed: " + error);
    shut.cash_kind_series = 1;
    shut.cash_kind_denomination = 1000;
    shut.cash_claim_blocks = 99;
    require(!vote(shut) && error.find("claim window") != std::string::npos, "the window has a floor: " + error);
    shut.cash_claim_blocks = 100;
    require(vote(shut), "close vote: " + error);
    for (int i = 0; i < 8 && !e->cashKinds().at({1, 1000}).closing; ++i) mineDecided(*e, miners);
    require(e->cashKinds().at({1, 1000}).closing.has_value(), "the kind is closed");
    CashTx open;
    open.network_id = policy.network_id;
    open.kind = CashTxKind::Claim;
    open.series = 1;
    open.denomination = 1000;
    open.note_key = {3, 21, 22, 23};
    open.note_randomness = {103, 31, 32, 33};
    open.leaf = 2;
    open.payee = D.address;
    {
        CashTx t;
        t.network_id = policy.network_id;
        t.kind = CashTxKind::Seal;
        t.buyer = O.address;
        t.seals = {cashClaimSeal(open)};
        t.fee_asset = a;
        t.fee = Amount(1);
        t.nonce = e->nonce(O.address) + 1;
        t.signature = sign(O, cashSigningPayload(t));
        CashTx bad = t;
        bad.seals[0][0] ^= 1;
        require(!e->submitCash(bad, {}, error), "a seal is signed: " + error);
        require(!e->submitCash(open, {}, error) && error.find("not sealed") != std::string::npos, "a claim waits for its seal: " + error);
        require(e->submitCash(t, {}, error), "seal: " + error);
        for (const CashTx& x : {t, open}) {
            CashTx back;
            const bool read = decode(encode(x), back, policy.limits, error);
            require(read && back == x, "seals and claims are encoded: " + error);
        }
        mineDecided(*e, miners);
        require(e->blocks().back().cash.size() == 1, "the seal is in a block");
        require(e->submitCash(open, {}, error) && !e->submitCash(open, {}, error) && error == "already waiting", "claim: " + error);
        mineDecided(*e, miners);
        require(e->blocks().back().cash.size() == 1 && e->cashClaim({1, 1000}, 2)->payee == D.address, "the claim is on the chain");
        require(e->blocks().back().header.privacy_root == e->cashRoot(), "privacy_root covers claims");
        Block full = e->blocks().back(), read;  // the most cash a block may hold is read back; one more is not
        full.cash.assign(kMaxCashTxPerBlock, t);
        require(decode(encode(full), read, policy.limits, error) && read.cash.size() == kMaxCashTxPerBlock, "a block full of claims: " + error);
        full.cash.push_back(t);
        require(!decode(encode(full), read, policy.limits, error), "one more is refused");
        consensus::Value v, v2;
        v.kind = consensus::Value::Kind::Prime;
        v.contents.cash.assign(kMaxCashTxPerBlock, t);
        require(consensus::decode(consensus::encode(v), v2, policy.limits, error) && v2.contents.cash.size() == kMaxCashTxPerBlock, "a value full of claims: " + error);
    }

    // Reopen from the store: the same cash state, with no proof needed for the replay.
    const auto kinds = e->cashKinds();
    const Hash256 root = e->cashRoot();
    const std::uint64_t height = e->height();
    e.reset();
    auto again = Engine::open(dir, policy, genesis, error);
    require(again.has_value(), "reopen: " + error);
    require(again->height() == height && again->cashKinds() == kinds && again->cashRoot() == root &&
                again->cashLeaves({1, 1000}, 0, 100).size() == 4,
            "the cash state survives a reopen");
    const Amount had = again->balance(D.address, a);
    while (again->height() < again->cashKinds().at({1, 1000}).closing->claim_end) mineDecided(*again, miners);
    mineDecided(*again, miners);
    require(again->cashKinds().at({1, 1000}).closing->paid == 1 && again->balance(D.address, a) == *had.add(Amount(1000)),
            "the claim is paid at full value after the reopen");
    std::cout << "cash: series by vote, bank buys, a refresh and a redemption with real proofs, a copied proof, slots, speed limit, both freezes, full tree, reopen ok\n";
    requireCauses("cash", {MoneyCause::None, MoneyCause::BankFound, MoneyCause::CashBuy, MoneyCause::CashRedeem,
                           MoneyCause::CashSeal, MoneyCause::CashStamp, MoneyCause::CashClaimPaid});
}

// Pieces per block (2026-12-27; monetary-layer.md, "Payments in pieces"), at 100 for the chain's payments and
// 1,000 for transfers: what does not fit waits, a settlement is paid over several blocks, a block with too
// many is invalid, and replay and reopening agree.
void pieceTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-pieces-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = tmpl + "/chain";
    TestPolicy policy;
    policy.epoch_length = 100000;
    policy.snapshot_interval = 5;
    policy.parameters[pid(Param::PaymentPieces)] = 100;
    policy.parameters[pid(Param::TransactionPieces)] = 1000;
    policy.parameters[pid(Param::BankMinCapital)] = 3000;
    policy.parameters[pid(Param::BankWaiting)] = 2;
    policy.parameters[pid(Param::RedeemDeadline)] = 3;
    const std::vector<Miner> miners{newMiner(), newMiner()};
    const Miner &F = miners[0], &C = miners[1];
    const Miner D = newMiner(), O = newMiner(), X = newMiner(), Y = newMiner();
    const std::vector<const Miner*> everyone{&F, &C, &D, &O, &X, &Y};
    std::string error;
    auto opened = Engine::open(dir, policy, Genesis{}, error);
    require(opened.has_value(), "store: " + error);
    Engine& e = *opened;
    mineTo(e, 5000, miners);
    // The assets of which `who` holds at least `min`, but not `fee`.
    auto assets = [&](const Miner& who, std::uint64_t min, std::size_t n, const Integer& fee) {
        std::vector<Integer> out;
        for (std::uint64_t p = 5; out.size() < n && p <= e.chainFrontier().get_ui(); p = nextPrime(p))
            if (Integer(p) != fee && !(e.balance(who.address, p) < Amount(min))) out.push_back(p);
        require(out.size() == n, "enough assets");
        return out;
    };
    // `amount` of each of n assets to each address, in one transfer.
    auto spread = [&](const Miner& from, const std::vector<Address>& to, std::size_t n, std::uint64_t amount, std::uint64_t nonce) {
        const Integer fee = assetWith(e, from, 100000);
        std::vector<TransferInput> in;
        std::vector<TransferOutput> out;
        for (const auto& x : assets(from, amount * to.size(), n, fee)) {
            in.push_back({x, Amount(amount * to.size())});
            for (const auto& a : to) out.push_back({x, Amount(amount), a});
        }
        in.push_back({fee, Amount(1)});
        std::sort(in.begin(), in.end(), [](const auto& x, const auto& y) { return x.asset < y.asset; });
        std::sort(out.begin(), out.end(), [](const auto& x, const auto& y) { return x.asset == y.asset ? x.receiver < y.receiver : x.asset < y.asset; });
        return makeTransfer(e, from, in, out, fee, 1, nonce);
    };
    auto pieces = [&](const Address& a) {
        std::size_t n = 0;
        for (std::uint64_t p = 2; p <= e.chainFrontier().get_ui(); p = nextPrime(p)) n += e.balance(a, p) != Amount{};
        return n;
    };

    // 1. Transfers: each of these sends 300 primes to two addresses, 600 pieces of 1,000.
    std::vector<Address> two{X.address, Y.address};
    std::sort(two.begin(), two.end());
    for (std::uint64_t n = 1; n <= 3; ++n) require(e.submitTransfer(spread(F, two, 300, 10, n), error), "transfer: " + error);
    {
        // A block with two of them is invalid.
        const auto p = nextPrime(e.chainFrontier().get_ui());
        submit(e, makeRange(e, miners[0], e.chainFrontier().get_ui() + 1, p - 1));
        while (e.decideNextRange()) {}
        const PrimeSubmission prime = makePrime(e, miners[1], e.acceptedFrontier().get_ui() + 1);
        auto contents = e.buildPrimeContents(prime, error);
        require(contents && contents->transfers.size() == 1, "one of three fits: " + error);
        auto more = *contents;
        more.transfers.push_back(spread(F, two, 300, 10, 2));
        require(!e.checkPrimeValue(prime, more, error) && error.find("parameter 98") != std::string::npos, "two are too many: " + error);
        require(e.applyDecidedPrime(prime, *contents, error).has_value(), "the block: " + error);
    }
    require(e.pendingTransferCount() == 2 && e.nonce(F.address) == 1, "the other two wait");
    mineDecided(e, miners);
    mineDecided(e, miners);
    require(e.pendingTransferCount() == 0 && e.nonce(F.address) == 3 && e.mainBalance(X.address) == Amount(9000), "one a block");

    // 2. A bank with its capital in 400 pieces, and a deposit in 300.
    require(e.submitTransfer(spread(F, {O.address}, 400, 2000, 4), error), "capital: " + error);
    mineDecided(e, miners);
    BankTx found = makeBank(e, F, BankKind::Found, 5, assetWith(e, F, 100));
    found.name = "Bank of small pieces";
    found.founders = {{F.address, Amount(500000)}};
    found.roles = {{BankRole::Deposit, D.address}, {BankRole::Operations, O.address}};
    signBank(e, found, F, everyone);
    require(e.submitBank(found, error), "found: " + error);
    mineDecided(e, miners);
    const Hash256 id = bankId(found);
    require(e.banks().banks.count(id) && e.banks().banks.at(id).fed_shares == Amount(15000) && e.banks().banks.at(id).fed_due == Amount{}, "founded; shares paid");
    while (!e.banks().banks.at(id).active) mineDecided(e, miners);
    require(e.submitTransfer(spread(C, {D.address}, 300, 2000, 1), error), "deposit: " + error);
    mineDecided(e, miners);
    require(e.banks().banks.at(id).deposits.at(C.address) == Amount(600000), "the deposit is booked");

    // 3. Settlement: 300,000u to an empty address takes more than 100 pieces. The first Settle pays 100 of them,
    // the second waits for the next block; neither is refused.
    std::uint64_t cn = e.nonce(C.address), on = e.nonce(O.address);
    const Miner P1 = newMiner(), P2 = newMiner();
    auto redeem = [&](const Address& to, std::uint64_t amount) {
        BankTx r = makeBank(e, C, BankKind::Redeem, ++cn, assetWith(e, C, 100));
        r.bank = id;
        r.amount = Amount(amount);
        r.payee = to;
        signBank(e, r, C, everyone);
        require(e.submitBank(r, error), "redeem: " + error);
        mineDecided(e, miners);
        return redemptionId(r);
    };
    const Hash256 r1 = redeem(P1.address, 300000);
    require(e.banks().redemptions.count(r1), "the redemption is recorded");
    for (int i = 0; i < 2; ++i) {
        BankTx s = makeBank(e, O, BankKind::Settle, ++on, assetWith(e, O, 100));
        s.bank = id;
        s.redemption = r1;
        signBank(e, s, O, everyone);
        require(e.submitBank(s, error), "settle: " + error);
    }
    mineDecided(e, miners);
    require(pieces(P1.address) == 100 && e.banks().redemptions.count(r1) && e.pendingBankCount() == 1 && e.lastRefusals().empty() &&
                *e.banks().redemptions.at(r1).amount.add(e.mainBalance(P1.address)) == Amount(300000),
            "100 pieces paid, the rest stays owed, the second Settle waits");
    mineDecided(e, miners);
    require(!e.banks().redemptions.count(r1) && e.mainBalance(P1.address) == Amount(300000) && e.pendingBankCount() == 0 && e.nonce(O.address) == on,
            "and the next block pays the rest");

    // 4. Not settled in time: the chain pays, 100 pieces a block, the bank frozen until it is done.
    const Hash256 r2 = redeem(P2.address, 300000);
    while (e.height() < e.banks().redemptions.at(r2).due) mineDecided(e, miners);
    std::size_t blocks = 0;
    while (e.banks().redemptions.count(r2)) {
        const std::size_t before = pieces(P2.address);
        mineDecided(e, miners);
        require(++blocks < 10 && pieces(P2.address) <= before + 100 && (!e.banks().redemptions.count(r2) || (e.banks().behind && e.banks().banks.at(id).frozen)),
                "at most 100 pieces a block, one block after the other");
    }
    require(blocks > 1 && e.mainBalance(P2.address) == Amount(300000), "paid over " + std::to_string(blocks) + " blocks");
    mineDecided(e, miners);
    require(!e.banks().banks.at(id).frozen, "and open again");

    // 5. The steps one by one (fees in three assets first, so three pools are open).
    for (int i = 0; i < 3; ++i) {
        const auto x = assets(C, 1000, 3, Integer(0))[static_cast<std::size_t>(i)];
        require(e.submitTransfer(makeTransfer(e, C, {{x, Amount(2)}}, {{x, Amount(1), Y.address}}, x, 1, ++cn), error), "a fee: " + error);
    }
    mineDecided(e, miners);
    CashTestAccess::pieces(e, id, F.address, newMiner().address);

    // 6. The whole state checks, and replay and reopening agree.
    require(e.verifyState(error, true), "verify: " + error);
    const Hash256 root = e.stateRoot();
    std::vector<Block> all;
    for (std::uint64_t h = 1; h <= e.height(); ++h) {
        Bytes raw;
        std::optional<Bytes> ring;
        Block blk;
        require(e.storedHeight(h, raw, ring, error) && decode(raw, blk, policy.limits, error), "stored block: " + error);
        all.push_back(blk);
    }
    auto replayed = Engine::replay(policy, all, error);
    require(replayed && replayed->stateRoot() == root, "replay agrees: " + error);
    opened.reset();
    auto again = Engine::open(dir, policy, Genesis{}, error);
    require(again && again->stateRoot() == root, "reopening agrees: " + error);
    for (int i = 0; i < 1000000; ++i) {
        bool done = false;
        require(again->scrubStep(0, done, error), "scrub: " + error);
        if (done) break;
    }
    fs::remove_all(tmpl);
    std::cout << "pieces: transfers wait, payments go on over blocks, largest first, freeze rules, replay ok\n";
}

// The Fed fund's promises (founder, 2026-12-28): a loan and a prize in more pieces than a block moves are paid over
// blocks; what is promised is not lent twice; a restart in the middle goes on; a closed opening gives its part back.
void promiseTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-promise-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = tmpl + "/chain";
    TestPolicy policy;
    policy.epoch_length = 100000;
    policy.snapshot_interval = 1;
    policy.governance_notice = 3;
    policy.parameters[pid(Param::FedTaxBp)] = 0;  // the fund holds what this test sends it
    policy.parameters[pid(Param::PaymentPieces)] = 100;
    policy.parameters[pid(Param::TransactionPieces)] = 2000;
    policy.parameters[pid(Param::BankMinCapital)] = 3000;
    policy.parameters[pid(Param::BankWaiting)] = 2;
    policy.parameters[pid(Param::DiscountLimit)] = 100;
    policy.parameters[pid(Param::MinFedLoan)] = 1;
    const Val val = newVal(policy.network_id);
    Genesis genesis;
    genesis.validators.push_back(val.record);
    const std::vector<Miner> miners{newMiner(), newMiner()};
    const Miner D1 = newMiner(), O1 = newMiner(), D2 = newMiner(), O2 = newMiner();
    const std::vector<const Miner*> everyone{&miners[0], &miners[1], &D1, &O1, &D2, &O2};
    std::string error;
    auto e = Engine::open(dir, policy, genesis, error);
    require(e.has_value(), "store: " + error);
    mineTo(*e, 9000, miners);
    const Address fund = fedFundAddress();
    auto send = [&](const Miner& from, const Address& to, std::size_t n, std::uint64_t amount) {  // n primes, one transfer
        const Integer fee = assetWith(*e, from, 100000);
        std::vector<TransferInput> in;
        std::vector<TransferOutput> out;
        for (std::uint64_t q = 5; out.size() < n && q <= e->chainFrontier().get_ui(); q = nextPrime(q)) {
            if (Integer(q) == fee || e->balance(from.address, q) < Amount(amount) || e->balance(to, q) != Amount{}) continue;
            in.push_back({q, Amount(amount)});
            out.push_back({q, Amount(amount), to});
        }
        require(out.size() == n, "enough primes");
        in.push_back({fee, Amount(1)});
        std::sort(in.begin(), in.end(), [](const auto& x, const auto& y) { return x.asset < y.asset; });
        require(e->submitTransfer(makeTransfer(*e, from, in, out, fee, 1, e->nonce(from.address) + 1), error), "send: " + error);
        mineDecided(*e, miners);
    };
    std::vector<Hash256> ids;
    for (int i = 0; i < 2; ++i) {
        const Miner &F = miners[static_cast<std::size_t>(i)], &D = i ? D2 : D1, &O = i ? O2 : O1;
        send(F, O.address, 50, 20000);
        BankTx found = makeBank(*e, F, BankKind::Found, e->nonce(F.address) + 1, assetWith(*e, F, 100));
        found.founders = {{F.address, Amount(500000)}};
        found.roles = {{BankRole::Deposit, D.address}, {BankRole::Operations, O.address}};
        signBank(*e, found, F, everyone);
        require(e->submitBank(found, error), "found: " + error);
        mineDecided(*e, miners);
        ids.push_back(bankId(found));
        require(e->banks().banks.count(ids.back()), "founded");
    }
    while (!e->banks().banks.at(ids[1]).active) mineDecided(*e, miners);
    send(miners[0], fund, 300, 1000);
    send(miners[1], fund, 300, 1000);
    const Amount held = e->mainBalance(fund);
    require(held == Amount(630000), "the fund: 600 small pieces and two banks' shares");
    const NoteTx owe = makeNote(*e, O2, NoteKind::Issue, e->nonce(O2.address) + 1, assetWith(*e, O2, 100), {}, {{e->height() + 5000, Amount(500000)}}, O1.address);
    require(e->submitNote(owe, error), "note: " + error);
    mineDecided(*e, miners);
    require(e->notes().count(noteId(owe)), "one large note");

    // A loan of 330,000u on it: 304 pieces or so.
    auto bankTx = [&](BankKind kind) {
        BankTx b = makeBank(*e, O1, kind, e->nonce(O1.address) + 1, assetWith(*e, O1, 100));
        b.bank = ids[0];
        return b;
    };
    BankTx borrow = bankTx(BankKind::Borrow);
    borrow.notes = {noteId(owe)};
    borrow.amount = Amount(330000);
    signBank(*e, borrow, O1, everyone);
    const Hash256 loan = fedLoanId(borrow);
    const Amount had = e->mainBalance(O1.address);
    require(e->submitBank(borrow, error), "borrow: " + error);
    mineDecided(*e, miners);
    require(e->banks().loans.count(loan) && e->lastRefusals().empty(), "the loan is made");
    const FedLoan first = e->banks().loans.at(loan);
    int blocks = 1;
    for (; fedPayoutLeft(e->banks(), loan) != Amount{}; ++blocks) {
        const Amount left = fedPayoutLeft(e->banks(), loan);
        const FedLoan& l = e->banks().loans.at(loan);
        require(blocks < 10 && left < Amount(330000) && *e->mainBalance(fund).add(Amount(330000)) == *held.add(left), "a part each block");
        require(l.since == e->height() && l.due - l.since == first.due - first.since && l.least - l.since == first.least - first.since && l.principal == Amount(330000),
                "the interest and the deadline wait for the last part");
        if (blocks == 1) {  // not repaid before it is paid out; a restart in the middle changes nothing
            BankTx repay = bankTx(BankKind::Repay);
            repay.loan = loan;
            signBank(*e, repay, O1, everyone);
            std::string why;
            if (e->submitBank(repay, why)) {
                mineDecided(*e, miners);
                require(e->lastRefusals().size() == 1 && e->banks().loans.count(loan), "a repayment before the last part is refused");
            } else {
                require(why.find("still paying") != std::string::npos, "a repayment before the last part is refused: " + why);
                mineDecided(*e, miners);
            }
            require(e->verifyState(error, true), "verify: " + error);
            const Hash256 root = e->stateRoot();
            const auto promised = e->banks().payouts;
            e.reset();
            e = Engine::open(dir, policy, genesis, error);
            require(e && e->stateRoot() == root && e->banks().payouts == promised && promised.size() == 1, "reopened in the middle: " + error);
            continue;
        }
        mineDecided(*e, miners);
    }
    const FedLoan& paid = e->banks().loans.at(loan);
    require(blocks == 4 && paid.since == e->height() && paid.due == first.due + 3 && e->mainBalance(fund) == Amount(300000), "paid out in four blocks: " + std::to_string(blocks));
    require(!(e->mainBalance(O1.address) < *had.add(Amount(329990))), "the bank has it all");
    for (int i = 0; i < 6 && e->banks().loans.count(loan); ++i) {  // it can be repaid now, in parts too
        BankTx repay = bankTx(BankKind::Repay);
        repay.loan = loan;
        signBank(*e, repay, O1, everyone);
        require(e->submitBank(repay, error), "repay: " + error);
        mineDecided(*e, miners);
    }
    require(!e->banks().loans.count(loan) && !(e->mainBalance(fund) < Amount(630000)), "repaid, with interest");

    // Two prizes a block apart: the fund can promise only the first. It opens with its last part.
    send(miners[0], fund, 200, 1000);
    send(miners[1], fund, 200, 1000);
    std::uint64_t sequence = 0;
    auto vote = [&](std::uint64_t from, std::uint64_t prize) {
        GovernanceTx g;
        g.kind = GovernanceTxKind::Vote;
        GovernanceProposal& q = g.proposal;
        q.kind = GovernanceKind::PuzzleOpen;
        const std::uint64_t modulus = nextPrime(from);
        q.puzzle.p = modulus;
        std::vector<Integer> f;
        std::vector<PrattStep> st;
        require(pratt::build(modulus, q.puzzle.witness, f, st), "certificate");
        q.puzzle.factors = f;
        q.puzzle.steps = st;
        q.puzzle.prize = Amount(prize);
        q.puzzle.deposit = Amount(10);
        q.puzzle.reveal_window = 3;
        q.network_id = policy.network_id;
        q.validator_set_digest = e->validatorSetDigest();
        q.effective_height = e->height() + 8;
        q.expiry_height = e->height() + 50;
        q.sequence = ++sequence;
        g.signer_key = val.consensus.key.public_key;
        g.signature = sign(val.consensus, governanceSigningPayload(g));
        require(e->submitGovernance(g, error), "vote: " + error);
        return proposalId(q);
    };
    const Hash256 za = vote(200000, 700000);
    mineDecided(*e, miners);
    const Hash256 zb = vote(300000, 690000);
    for (int i = 0; i < 20 && e->banks().payouts.empty(); ++i) mineDecided(*e, miners);
    require(e->banks().payouts.size() == 1, "one prize is promised");
    for (int i = 0; i < 2; ++i) mineDecided(*e, miners);
    require(e->puzzles().size() == 1, "the other did not fit beside it");
    const Hash256 z = e->puzzles().begin()->first;
    require(z == za && zb != za && e->puzzles().at(z).status == Puzzle::Status::Opening && e->puzzles().at(z).target == 0, "opening: no numbers yet");
    CashTestAccess::closeOpening(*e, z);
    while (fedPayoutLeft(e->banks(), z) != Amount{}) mineDecided(*e, miners);
    const Puzzle& open = e->puzzles().at(z);
    require(open.status == Puzzle::Status::Open && open.opened == e->height() && open.target >= 2 && e->mainBalance(puzzleVaultAddress(z)) == open.spec.prize,
            "open with its last part, the numbers drawn then");

    require(e->verifyState(error, true), "verify: " + error);
    const Hash256 root = e->stateRoot();
    std::vector<Block> all;
    for (std::uint64_t h = 1; h <= e->height(); ++h) {
        Bytes raw;
        std::optional<Bytes> ring;
        Block blk;
        require(e->storedHeight(h, raw, ring, error) && decode(raw, blk, policy.limits, error), "stored block: " + error);
        all.push_back(blk);
    }
    auto replayed = Engine::replay(policy, genesis, all, error);
    require(replayed && replayed->stateRoot() == root, "replay agrees: " + error);
    e.reset();
    fs::remove_all(tmpl);
    std::cout << "promises: a loan and a prize over blocks, nothing promised twice, restart, close, replay ok\n";
}

// Validator pay (founder, 2026-12-28): a fixed voted pay for each validator that signed its share of the epoch,
// all together at most half of the fund's income, never from promised money, and the same after a restart.
// A validator that signed two votes for one step is removed by the proof alone (founder, 2026-12-28).
// Curve work (docs/curve-work.md): items in the closing prime, checked only for the prime about to be
// used, once per tip, and kept in the block.
void curveWorkTests() {
    std::string error;
    TestPolicy policy;
    policy.parameters[pid(Param::CurveWorkItems)] = 2;
    policy.parameters[pid(Param::CurveWorkBits)] = 32;
    const Miner A = newMiner(), B = newMiner();
    Engine e(policy);
    mineTo(e, 60, {A, B});  // every closing prime carries two items (makePrime finds them)
    require(e.height() > 5 && e.blocks().back().prime && e.blocks().back().prime->curve_items.size() == 2,
            "blocks carry their curve work");

    const std::uint64_t p = nextPrime(e.chainFrontier().get_ui());
    submit(e, makeRange(e, A, e.chainFrontier().get_ui() + 1, p - 1));
    while (e.decideNextRange()) {}
    const PrimeSubmission good = makePrime(e, A, p);
    require(good.curve_items.size() == 2, "the miner found two items");
    auto resign = [&](PrimeSubmission s, const Miner& m) {
        s.provider = m.address;
        s.public_key = e.hasKey(m.address) ? Bytes{} : m.key.public_key;
        s.signature = sign(m, primeSigningPayload(s));
        return s;
    };
    auto refused = [&](const PrimeSubmission& s, const std::string& want, const std::string& what) {
        std::string why;
        require(!e.buildPrimeContents(s, why) && why.find(want) != std::string::npos, what + " refused: " + why);
    };
    {
        auto s = good;
        s.curve_items.clear();
        refused(resign(s, A), "curve work: 0 items", "a prime without curve work");
        s = good;
        s.curve_items.push_back(s.curve_items.front());
        refused(resign(s, A), "curve work: 3 items", "a prime with too many items");
        refused(resign(good, B), "curve work", "another miner's items, signed by B");
        s = good;
        s.curve_items[1].trace += 2;
        refused(resign(s, A), "curve work", "a changed trace");
        s = good;
        const Integer q33 = curvework::fieldPrime(curvework::fieldSeed(s.network_id, s.anchor), 33);
        require(curvework::findItemsSmall(curvework::curveSeed(s.network_id, s.anchor, A.address), q33, 2, s.curve_items, error),
                "items in a 33 bit field");
        refused(resign(s, A), "curve work", "items in another field");
        s = good;  // the exponent bound reaches the engine too
        s.curve_items[0].factors.back().exponent = 1u << 31;
        refused(resign(s, A), "exponent too large", "a huge exponent");
    }

    // Nothing is checked on arrival; the proposer checks the prime it picks, and each result is kept.
    auto bad = good;
    bad.curve_items[0].y += 1;
    bad = resign(bad, B);
    const std::uint64_t before = e.curveWorkChecks();
    require(e.submitPrime(bad, error) && e.submitPrime(good, error), "both primes queued: " + error);
    require(e.curveWorkChecks() == before, "curve work is not checked on arrival");
    const auto pick = e.bestPendingPrime();
    require(pick && pick->provider == A.address, "the proposer skips the prime whose curve work fails");
    const std::uint64_t picked = e.curveWorkChecks();
    require(picked - before == 2, "each queued prime checked once until one passes");
    require(e.bestPendingPrime() && e.curveWorkChecks() == picked, "asked again: no new check");
    const auto contents = e.buildPrimeContents(good, error);
    require(contents && e.checkPrimeValue(good, *contents, error), "the value checks: " + error);
    require(e.curveWorkChecks() == picked, "building and checking the value reuse the result");

    const auto block = e.closeBlock(good, error);
    require(block && block->prime && block->prime->curve_items == good.curve_items, "the block keeps the items: " + error);
    auto replayed = Engine::replay(policy, e.blocks(), error);
    require(replayed && replayed->stateRoot() == e.stateRoot() && replayed->tip() == e.tip(),
            "a replay checks every block's curve work again: " + error);
    auto broken = e.blocks();
    broken.back().prime->curve_items[0].x += 1;
    require(!Engine::replay(policy, broken, error), "a stored block with changed curve work does not replay");

    // The encoding: items round trip; too many items and a zero exponent are refused.
    PrimeSubmission back;
    require(decode(encode(good), back, policy.limits, error) && back.curve_items == good.curve_items, "items round trip: " + error);
    auto many = good;
    many.curve_items.assign(kMaxCurveItems + 1, good.curve_items.front());
    require(!decode(encode(many), back, policy.limits, error), "more than 16 items refused by the decoder");
    auto zero = good;
    zero.curve_items[0].factors[0].exponent = 0;
    require(!decode(encode(zero), back, policy.limits, error), "a zero exponent refused by the decoder");
    std::cout << "curve work: PASS (" << e.height() << " blocks, " << e.curveWorkChecks() << " item sets checked)\n";
}

void doubleVoteTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-double-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = tmpl + "/chain";
    TestPolicy policy;
    policy.epoch_length = 10;
    policy.snapshot_interval = 1;
    policy.governance_notice = 3;
    policy.parameters[pid(Param::ValidatorPay)] = 40000;
    std::vector<Val> vals;
    Genesis genesis;
    for (int i = 0; i < 3; ++i) {
        vals.push_back(newVal(policy.network_id));
        genesis.validators.push_back(vals.back().record);
    }
    const std::vector<Miner> miners{newMiner(), newMiner()};
    std::string error;
    auto e = Engine::open(dir, policy, genesis, error);
    require(e.has_value(), "store: " + error);
    auto signersOf = [&](std::vector<std::size_t> who) {  // the bitmap in the order of the set in force
        Bytes out((e->validators().size() + 7) / 8, 0);
        for (std::size_t i = 0; i < e->validators().size(); ++i)
            for (const auto w : who)
                if (e->validators()[i].consensus_key == vals[w].record.consensus_key) out[i / 8] |= static_cast<std::uint8_t>(1u << (i % 8));
        return out;
    };
    auto block = [&](std::vector<std::size_t> who) {
        const auto p = nextPrime(e->chainFrontier().get_ui());
        submit(*e, makeRange(*e, miners[0], e->chainFrontier().get_ui() + 1, p - 1));
        while (e->decideNextRange()) {}
        const PrimeSubmission prime = makePrime(*e, miners[1], e->acceptedFrontier().get_ui() + 1);
        const auto contents = e->buildPrimeContents(prime, error, who.empty() ? Bytes{} : signersOf(who));
        require(contents && e->checkPrimeValue(prime, *contents, error) && e->applyDecidedPrime(prime, *contents, error), "block: " + error);
    };
    auto reopen = [&] {
        const Hash256 root = e->stateRoot();
        e.reset();
        e = Engine::open(dir, policy, genesis, error);
        require(e && e->stateRoot() == root, "the same after a restart: " + error);
    };
    auto active = [&](std::size_t w) {
        return std::any_of(e->validators().begin(), e->validators().end(), [&](const ValidatorRecord& v) { return v.consensus_key == vals[w].record.consensus_key; });
    };
    const Hash256 a = sha3(Bytes{1}), b = sha3(Bytes{2}), set = e->validatorSetDigest();
    auto signVote = [&](std::size_t w, consensus::Vote v, const std::string& network, const Hash256& digest) {
        return sign(vals[w].consensus, consensus::voteSigningPayload(network, digest, v));
    };
    auto proof = [&](std::size_t w, std::optional<Hash256> x, std::optional<Hash256> y) {
        if (y < x) std::swap(x, y);
        GovernanceTx t;
        t.kind = GovernanceTxKind::DoubleVote;
        t.proposal.network_id = policy.network_id;
        t.signer_key = vals[w].record.consensus_key;
        const consensus::Vote v{{5, 1}, 2, consensus::Phase::Precommit, x, 0, {}};
        consensus::Vote v2 = v;
        v2.value = y;
        t.proof = {set, 5, 1, 2, 2, x, y, signVote(w, v, policy.network_id, set), signVote(w, v2, policy.network_id, set)};
        return t;
    };
    auto refused = [&](GovernanceTx t, const char* what) { require(!e->submitGovernance(t, error), std::string("refused: ") + what); };
    // Epoch one: everyone signs, so everyone is promised pay; the last block of the epoch leaves the promise open.
    while (e->height() % 10 != 0) block({});
    for (int i = 0; i < 10; ++i) block({0, 1, 2});
    require(e->banks().payouts.size() == 3, "three are promised their pay");
    block({0, 1, 2});
    require(e->banks().payouts.empty() && e->mainBalance(vals[2].record.payout_address) == Amount(40000), "and paid with the next block");
    while (e->height() % 10 != 9) block({0, 1, 2});  // the next block ends the epoch: all three have earned it
    const GovernanceTx good = proof(2, a, b);
    // What is not a proof.
    { auto t = good; t.proof.second = t.proof.first; t.proof.second_signature = t.proof.first_signature; refused(t, "the same vote twice"); }
    { auto t = good; std::swap(t.proof.first, t.proof.second); std::swap(t.proof.first_signature, t.proof.second_signature); refused(t, "the wrong order"); }
    { auto t = good; t.signer_key = vals[1].record.consensus_key; refused(t, "another validator's key"); }
    { auto t = good; t.proof.second_signature = signVote(1, {{5, 1}, 2, consensus::Phase::Precommit, t.proof.second, 0, {}}, policy.network_id, set); refused(t, "one vote of another validator"); }
    { auto t = good; t.proof.second_signature = signVote(2, {{5, 1}, 3, consensus::Phase::Precommit, t.proof.second, 0, {}}, policy.network_id, set); refused(t, "votes of two rounds"); }
    { auto t = good; t.proof.second_signature = signVote(2, {{6, 1}, 2, consensus::Phase::Precommit, t.proof.second, 0, {}}, policy.network_id, set); refused(t, "votes of two heights"); }
    { auto t = good; t.proof.second_signature = signVote(2, {{5, 2}, 2, consensus::Phase::Precommit, t.proof.second, 0, {}}, policy.network_id, set); refused(t, "votes of two instances"); }
    { auto t = good; t.proof.second_signature = signVote(2, {{5, 1}, 2, consensus::Phase::Prevote, t.proof.second, 0, {}}, policy.network_id, set); refused(t, "a prevote and a precommit"); }
    { auto t = good; t.proof.second_signature = signVote(2, {{5, 1}, 2, consensus::Phase::Precommit, t.proof.second, 0, {}}, "another", set); refused(t, "a vote of another network"); }
    { auto t = good; t.proof.second_signature = signVote(2, {{5, 1}, 2, consensus::Phase::Precommit, t.proof.second, 0, {}}, policy.network_id, a); refused(t, "a vote under another set"); }
    { auto t = good; t.proof.phase = 3; refused(t, "an unknown phase"); }
    { auto t = good; t.signature = Bytes{1}; refused(t, "a signature nothing needs"); }
    { auto t = good; t.proposal.network_id = "another"; refused(t, "another network"); }
    {   // A key that is no validator's.
        const Val stranger = newVal(policy.network_id);
        vals.push_back(stranger);
        refused(proof(3, a, b), "a key outside the set");
        vals.pop_back();
    }
    {   // One encoding, and it reads back.
        GovernanceTx back;
        require(decode(encode(good), back, Limits{}, error) && encode(back) == encode(good) && back.proof == good.proof, "encoding: " + error);
        const GovernanceTx nil = proof(2, std::nullopt, b);
        require(!nil.proof.first && decode(encode(nil), back, Limits{}, error) && back.proof == nil.proof, "a vote for nothing is a vote too");
    }
    require(active(2) && e->bannedKeys().empty(), "nothing happened yet");
    // The vote to bring the key back is prepared before, to be sent after.
    require(e->submitGovernance(good, error), "the proof: " + error);
    refused(proof(2, std::nullopt, b), "a second proof while one waits");
    const Amount pay2 = e->mainBalance(vals[2].record.payout_address), pay1 = e->mainBalance(vals[1].record.payout_address);
    block({0, 1, 2});
    require(e->blocks().back().governance.size() == 1 && !active(2) && e->validators().size() == 2, "removed with the block that holds the proof");
    require(e->bannedKeys().count(sha3(vals[2].record.consensus_key)) == 1 && e->pendingGovernanceCount() == 0, "and its key is banned");
    require(e->banks().payouts.size() == 2 && e->banks().payroll.empty(), "the epoch's pay is promised to the other two only");
    refused(good, "the proof again");
    refused(proof(2, std::nullopt, a), "another proof against it");
    reopen();
    require(!active(2) && e->bannedKeys().size() == 1, "after a restart too");
    block({0, 1});
    require(e->mainBalance(vals[2].record.payout_address) == pay2, "the removed validator lost the pay of the epoch");
    require(e->mainBalance(vals[1].record.payout_address) == *pay1.add(Amount(40000)), "the others are paid");
    // The rest go on, and a vote of all of them does not bring the key back; a new key of the same operator may come.
    auto vote = [&](std::size_t who, const ValidatorRecord& record, std::uint64_t sequence) {
        GovernanceTx g;
        g.kind = GovernanceTxKind::Vote;
        g.proposal.network_id = policy.network_id;
        g.proposal.kind = GovernanceKind::ValidatorAdd;
        g.proposal.validator = record;
        g.proposal.expiry_height = 60;
        g.proposal.sequence = sequence;
        g.proposal.validator_set_digest = e->validatorSetDigest();
        g.signer_key = vals[who].record.consensus_key;
        g.signature = sign(vals[who].consensus, governanceSigningPayload(g));
        require(e->submitGovernance(g, error), "add vote: " + error);
        return g.proposal;
    };
    auto ready = [&](const Val& v, const GovernanceProposal& p) {
        GovernanceTx g;
        g.kind = GovernanceTxKind::Ready;
        g.proposal = p;
        g.signer_key = v.record.consensus_key;
        g.signature = sign(v.consensus, governanceSigningPayload(g));
        require(e->submitGovernance(g, error), "ready: " + error);
    };
    vote(0, vals[2].record, 1);
    ready(vals[2], vote(1, vals[2].record, 1));
    for (int i = 0; i < 6; ++i) block({0, 1});
    require(!active(2) && e->validators().size() == 2, "a banned key does not come back by vote");
    const Val fresh = newVal(policy.network_id);
    vote(0, fresh.record, 2);
    ready(fresh, vote(1, fresh.record, 2));
    for (int i = 0; i < 6; ++i) block({0, 1});
    require(e->validators().size() == 3, "a new key may");
    // Down to one: the last validator stays, or nobody could close a block.
    vals.push_back(fresh);
    for (const std::size_t w : {std::size_t{3}, std::size_t{1}, std::size_t{0}}) {
        require(e->submitGovernance(proof(w, a, b), error), "proof: " + error);
        block({0});
    }
    require(e->validators().size() == 1 && active(0) && e->bannedKeys().size() == 4, "the last one is not removed");
    reopen();
    block({0});
    // Pay in more pieces than one block moves: the rest of a promise is lost with the proof.
    e.reset();
    policy.epoch_length = 210;
    policy.parameters[pid(Param::PaymentPieces)] = 100;
    policy.parameters[pid(Param::ValidatorPay)] = 100000000;  // the ceiling decides: half of about 208 taxes of one piece each
    vals.resize(3);
    e = Engine::open(tmpl + "/chain2", policy, genesis, error);
    require(e.has_value(), "second store: " + error);
    block({});
    while (e->height() % 210 != 0) block({0, 1, 2});
    require(e->banks().payouts.size() == 3, "three promises");
    const FedPayout last = e->banks().payouts.back();
    std::size_t w = 0;
    while (vals[w].record.payout_address != last.to) ++w;
    require(e->submitGovernance(proof(w, a, b), error), "proof: " + error);
    block({0, 1, 2});
    const Amount got = e->mainBalance(last.to);
    require(e->banks().payouts.empty() && got != Amount{} && got < last.left, "it got what this block could pay, the rest is lost");
    for (std::size_t i = 0; i < 3; ++i)
        if (i != w) require(e->mainBalance(vals[i].record.payout_address) == last.left, "the others got everything");
    block({});
    require(e->mainBalance(last.to) == got, "and nothing comes later");
    fs::remove_all(tmpl);
    std::cout << "double vote: PASS\n";
}

void payTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-pay-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = tmpl + "/chain";
    // The rule itself.
    require(validatorPayEach(Amount(500000), 3, Amount(5000000), Amount(9000000)) == Amount(500000), "0.5 P each from 5 P");
    require(validatorPayEach(Amount(500000), 6, Amount(5000000), Amount(9000000)) == Amount(416666), "six share half of the income");
    require(validatorPayEach(Amount(500000), 3, Amount(5000000), Amount(300)) == Amount(100), "never more than the fund has free");
    require(validatorPayEach(Amount(500000), 0, Amount(5000000), Amount(300)) == Amount{}, "nobody to pay");
    TestPolicy policy;
    policy.epoch_length = 10;
    policy.snapshot_interval = 1;
    policy.governance_notice = 3;
    policy.parameters[pid(Param::ValidatorPay)] = 40000;
    std::vector<Val> vals;
    Genesis genesis;
    for (int i = 0; i < 3; ++i) {
        vals.push_back(newVal(policy.network_id));
        genesis.validators.push_back(vals.back().record);
    }
    const std::vector<Miner> miners{newMiner(), newMiner()};
    std::string error;
    auto e = Engine::open(dir, policy, genesis, error);
    require(e.has_value(), "store: " + error);
    auto primeNow = [&] {
        const auto p = nextPrime(e->chainFrontier().get_ui());
        submit(*e, makeRange(*e, miners[0], e->chainFrontier().get_ui() + 1, p - 1));
        while (e->decideNextRange()) {}
        return makePrime(*e, miners[1], e->acceptedFrontier().get_ui() + 1);
    };
    auto block = [&](std::uint8_t signers) {
        const PrimeSubmission prime = primeNow();
        const auto contents = e->buildPrimeContents(prime, error, signers ? Bytes{signers} : Bytes{});
        require(contents && e->checkPrimeValue(prime, *contents, error) && e->applyDecidedPrime(prime, *contents, error), "block: " + error);
    };
    auto paid = [&](std::size_t i) { return e->mainBalance(e->validators()[i].payout_address); };
    auto reopen = [&] {
        const Hash256 root = e->stateRoot();
        const BankTable table = e->banks();
        e.reset();
        e = Engine::open(dir, policy, genesis, error);
        require(e && e->stateRoot() == root && e->banks() == table, "the same after a restart: " + error);
    };
    while (e->height() % 10 != 0) block(0);
    require(e->banks().payroll.empty() && e->banks().payouts.empty(), "blocks that name no signers count for nothing");
    block(7);
    const FedPayroll one = e->banks().payroll;
    block(0);
    require(e->banks().payroll == one, "nor in the middle of an epoch");
    reopen();  // the state on disk is the one its block names (found by next_net_catchup_rollback, 2026-12-28)
    while (e->height() % 10 != 0) block(0);
    block(0);
    while (e->height() % 10 != 0) block(0);
    require(e->banks().payroll.empty() && e->banks().payouts.empty(), "that epoch is paid and over");
    const Amount base = paid(0);
    require(base != Amount{} && paid(1) == base && paid(2) == base, "half of one block's tax, in three parts");
    // Validator 0 signs all ten, 1 exactly half, 2 four.
    for (int i = 0; i < 9; ++i) {
        block(static_cast<std::uint8_t>(1 | (i < 5 ? 2 : 0) | (i < 4 ? 4 : 0)));
        if (i == 4) reopen();
    }
    require(e->banks().payroll.blocks == 9 && e->banks().payroll.income == Amount(9 * 50000), "nine blocks and their tax");
    {   // Forged lists: a bit for a validator there is not, a wrong length, and another list than the header's.
        const PrimeSubmission prime = primeNow();
        auto contents = e->buildPrimeContents(prime, error, Bytes{1});
        require(contents.has_value(), "contents: " + error);
        require(!e->buildPrimeContents(prime, error, Bytes{9}) && !e->buildPrimeContents(prime, error, Bytes{1, 0}), "a list that does not fit is refused");
        contents->signers = Bytes{3};
        require(!e->checkPrimeValue(prime, *contents, error), "the header covers the signers");
        contents->signers.clear();
        require(!e->checkPrimeValue(prime, *contents, error), "and their absence");
        contents->signers = Bytes{1};
        require(e->applyDecidedPrime(prime, *contents, error).has_value(), "the tenth: " + error);
    }
    require(e->banks().payroll.empty() && e->banks().payouts.size() == 2 && paid(0) == base, "two are promised their pay");
    reopen();
    const Amount before = e->mainBalance(fedFundAddress());
    block(7);
    require(paid(0) == *base.add(Amount(40000)) && paid(1) == paid(0) && paid(2) == base, "paid in the next block, the third not");
    require(e->banks().payouts.empty() && e->mainBalance(fedFundAddress()) == *before.sub(Amount(80000 - 50000)), "from the Fed fund");
    // All three sign, and a vote raises the pay far above the income: together they get half of it.
    GovernanceProposal raise;
    raise.network_id = policy.network_id;
    raise.kind = GovernanceKind::ParamChange;
    raise.changes = {{pid(Param::ValidatorPay), 40000, 100000000}};
    raise.expiry_height = e->height() + 50;
    raise.sequence = 1;
    raise.validator_set_digest = e->validatorSetDigest();
    for (const auto& v : vals) {
        GovernanceTx g;
        g.kind = GovernanceTxKind::Vote;
        g.proposal = raise;
        g.signer_key = v.consensus.key.public_key;
        g.signature = sign(v.consensus, governanceSigningPayload(g));
        require(e->submitGovernance(g, error), "pay vote: " + error);
    }
    while (e->height() % 10 != 0) block(7);
    block(7);
    while (e->height() % 10 != 0) block(7);
    const Amount first = paid(0), third = paid(2);
    block(7);
    require(paid(0) == *first.add(Amount(83333)) && paid(2) == *third.add(Amount(83333)), "half of 500,000 in three parts");
    fs::remove_all(tmpl);
    std::cout << "validator pay: PASS\n";
}

int main(int argc, char** argv) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "engine";
        if (mode == "codec") codecTests();
        else if (mode == "engine") engineTests();
        else if (mode == "transfers") { transferTests(); distributionTests(); admissionTests(); queueTests(); feeTests(); }
        else if (mode == "persistence") persistenceTests();
        else if (mode == "notes_bench") notesBench(argv[2], std::stoull(argv[3]), argc > 4 ? std::stoull(argv[4]) : 50);
        else if (mode == "scrub_bench") scrubBench(argv[2], argc > 3 ? std::stod(argv[3]) : 1e18);
        else if (mode == "longrun") longRun(argv[2], std::stoull(argv[3]), argc > 4 ? std::stoull(argv[4]) : 10000);
        else if (mode == "persistence_crash") persistenceCrashTests(argc > 2 ? std::stoull(argv[2]) : 60);
        else if (mode == "parameters") parameterTests();
        else if (mode == "chain") chainTest(argc > 2 ? std::stoull(argv[2]) : 20000);
        else if (mode == "caps") capsTests();
        else if (mode == "memo") memoTests();
        else if (mode == "keys") keysTests();
        else if (mode == "notes") notesTests();
        else if (mode == "account_liens") accountLienTests();
        else if (mode == "banks") banksTests();
        else if (mode == "banks_real") banksRealTests();
        else if (mode == "pay") payTests();
        else if (mode == "doublevote") doubleVoteTests();
        else if (mode == "curvework") curveWorkTests();
        else if (mode == "pieces") { pieceTests(); promiseTests(); }
        else if (mode == "certificates") certificateTests();
        else if (mode == "puzzles") puzzleTests();
        else if (mode == "cash") cashTests(argc > 2 ? argv[2] : "experiments/stark_cash/vectors");
        else throw std::runtime_error("usage: primechain-next-tests codec|engine|transfers|persistence|parameters|chain|caps|memo [limit]");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "next test failed: " << e.what() << '\n';
        return 1;
    }
}
