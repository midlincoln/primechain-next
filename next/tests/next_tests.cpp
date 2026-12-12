// Tests for PrimeChain Next A2.1: codec, number types, engine rules (D1-D14), replay.
// Usage: primechain-next-tests codec|engine|chain [limit]
#include "primechain_next/crypto.hpp"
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

// T1b: a miner with a hybrid key (ML-DSA-65 + Ed448) from a fresh seed.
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
    if (!e.hasKey(m.address)) s.public_key = m.key.public_key;
    s.signature = sign(m, primeSigningPayload(s));
    return s;
}

void submit(Engine& e, const RangeSubmission& r) {
    std::string error;
    require(e.submitRange(r, error), "range rejected: " + error);
}

void closeWith(Engine& e, const Miner& m) {
    std::string error;
    const auto p = e.acceptedFrontier().get_ui() + 1;
    require(e.closeBlock(makePrime(e, m, p), error).has_value(), "prime rejected: " + error);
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
    require(e.balance(Y.address, 1013) == Amount(499998), "Y gets the whole composite share (3 x 166,666)");
    require(e.balance(F.address, 1013) == Amount(500002), "the finder gets its half plus the remainder 2");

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
    require(e.balance(Y.address, 1151) == Amount(261899), "D8: Y 11 composites -> 261,899");
    require(e.balance(Z.address, 1151) == Amount(238090), "D8: Z 10 composites -> 238,090");
    require(e.balance(F.address, 1151) == Amount(500011), "D8: prime finder 500,011");
    require(*e.balance(Y.address, 1151).add(e.balance(Z.address, 1151))->add(e.balance(F.address, 1151)) == Amount(1000000),
            "D8: the whole reward is paid, nothing else issued");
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

void transferTests() {
    Policy policy;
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
    require(e.feePoolBalance(asset) == *fee_pool_before.add(Amount(1)), "fee reaches the validator fee pool");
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
    { auto bad = t; bad.fee = Amount(0); bad.inputs[0].amount = Amount(10); rejected(bad, "fee below minimum"); }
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
    // Dropped at inclusion: a nonce gap and an overspend (both pass submission checks).
    const Transfer gap = makeTransfer(e, A, {{asset, Amount(2)}}, {{asset, Amount(1), receivers[1].address}}, asset, 1, 3);
    const Miner& B = miners[1];
    const Integer b_asset = assetWith(e, B, 1);
    const Transfer overspend = makeTransfer(e, B, {{b_asset, *e.balance(B.address, b_asset).add(Amount(1))}},
                                            {{b_asset, e.balance(B.address, b_asset), A.address}}, b_asset, 1, 1);
    require(e.submitTransfer(gap, error) && e.submitTransfer(overspend, error) && e.submitTransfer(t, error),
            "submission-time checks pass: " + error);
    mineOne(e, miners);
    require(e.blocks().back().transfers.size() == 1 && encode(e.blocks().back().transfers[0]) == encode(t),
            "only the in-order, funded transfer is included");
    require(e.nonce(A.address) == 2 && e.nonce(B.address) == 0, "dropped transfers change nothing");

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
    Policy policy;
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
    }
    // Fees are distributed too: a fee of 7 in one asset during epoch 2 -> 3, 2, 2.
    const Miner& A = miners[0];
    const Integer asset = assetWith(e, A, 100);
    std::vector<Amount> before;
    for (const auto& a : order) before.push_back(e.balance(a, asset));
    std::string error;
    require(e.submitTransfer(makeTransfer(e, A, {{asset, Amount(17)}}, {{asset, Amount(10), miners[1].address}}, asset, 7, 1), error),
            "fee transfer: " + error);
    mineOne(e, miners);
    require(e.feePoolBalance(asset) == Amount(7), "fee accumulates until the epoch ends");
    while (e.height() < 20) mineOne(e, miners);
    require(e.feePoolBalance(asset) == Amount{}, "fee pool emptied");
    for (std::size_t k = 0; k < order.size(); ++k)
        require(e.balance(order[k], asset) == *before[k].add(Amount(k == 0 ? 3 : 2)), "fee shares 3, 2, 2");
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
    Policy policy;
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
    Policy policy;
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
    Policy policy;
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
        Policy bad;
        bad.parameters[pid(Param::MaxRangeComposites)] = 1025;
        bool threw = false;
        try { Engine x(bad); } catch (const std::invalid_argument&) { threw = true; }
        require(threw, "genesis out of bounds refused");
        Policy unknown;
        unknown.parameters[999] = 1;
        threw = false;
        try { Engine x(unknown); } catch (const std::invalid_argument&) { threw = true; }
        require(threw, "unknown genesis parameter refused");
        Policy shares;
        shares.parameters[pid(Param::RingUpstreamShareBp)] = 9000;
        threw = false;
        try { Engine x(shares); } catch (const std::invalid_argument&) { threw = true; }
        require(threw, "ring shares above 100% refused");
    }

    Policy policy;
    policy.governance_notice = 3;
    policy.epoch_length = 1000;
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
                        pid(s.id) == pid(Param::EpochLength),
                    "past values unchanged");
        require(e.parameterAt(Param::GovernanceNotice, 1) == 3 && e.parameterAt(Param::EpochLength, 1) == 1000, "genesis values kept");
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
            const std::uint64_t comp = 500000 / count;
            require(e.balance(F.address, q) == Amount(500000 + 500000 % count) &&
                        e.balance(R.address, q) == Amount(comp * count),
                    "old reward and split before H");
        }
        require(e.parameterAt(Param::MinFee, H - 1) == 1 && e.minFee() == 5, "old fee until block H - 1, new fee for H");
        const Block b = mineBlock(e, R, F);  // block H
        require(b.header.height == H, "block H");
        const Integer q = b.header.prime;
        const std::uint64_t count = Integer(q - b.ranges.front().accepted_start).get_ui();
        const std::uint64_t comp_total = 2000000ull * 3000 / 10000, comp = comp_total / count;
        require(e.balance(F.address, q) == Amount(2000000 - comp_total + comp_total % count) &&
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
            Transfer t = makeTransfer(e, A, {{asset, Amount(71)}}, outs, asset, 1, e.nonce(A.address) + 1);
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
        Policy policy;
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
        Policy policy;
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
        std::vector<Transfer> ts;
        std::size_t total = 0;
        for (std::uint64_t n = 1; total < (1u << 20) + (64u << 10); ++n) {
            ts.push_back(makeTransfer(e, A, {{asset, Amount(2)}}, {{asset, Amount(1), B.address}}, asset, 1, n));
            total += encode(ts.back()).size();
            require(e.submitTransfer(ts.back(), error), "transfer queued: " + error);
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
        Policy policy;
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
    Policy policy;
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
    require(a1.rfind("pchy2_", 0) == 0 && a1.size() == 46 && isUserAddress(a1), "a hybrid address: " + a1);
    // Pinned: the derivation is a standard; a change here would orphan every backup.
    require(a1 == "pchy2_a052e674cd594b45b5f8275419dd5ffd78889fb4", "the pinned address of seed 0x42..: " + a1);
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
    const Bytes ml_pk(k1->public_key.begin() + 1, k1->public_key.begin() + 1953);
    require(!verifyWithKey(ml_pk, msg, Bytes(sig->begin() + 1, sig->begin() + 3310)), "the halves are domain separated");
    // 4. Plain ML-DSA-65 keys keep working, side by side.
    const Miner plain = newMiner();
    const auto psig = signWithKey(plain.key.private_key, msg, error);
    require(psig && verifyWithKey(plain.key.public_key, msg, *psig) && addressOfKey(plain.key.public_key) == plain.address &&
                isUserAddress(plain.address), "a plain ML-DSA-65 key signs and verifies as before");
    require(!verifyWithKey(k1->public_key, msg, *psig) && !verifyWithKey(plain.key.public_key, msg, *sig), "no mixing of the two kinds");
    require(!isUserAddress("pchy2_xyz") && !isUserAddress("pchy1_" + std::string(40, 'a')) && !isUserAddress("pc1_" + std::string(40, 'a')), "other strings are not user addresses");

    // 5. The engine: a hybrid miner mines, is paid, and sends; a plain key moves its funds to a hybrid address.
    Policy policy;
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
    Policy policy;
    policy.epoch_length = 1000;  // no distribution during these checks
    policy.snapshot_interval = 4;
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
    BankTx found = makeBank(e, F1, BankKind::Found, 1, a);
    found.name = "First Test Bank";
    found.founders = {{F1.address, {{a, Amount(2000)}}}, {F2.address, {{b, Amount(1000)}}}};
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
        bad.founders[1].contribution = {{b, Amount(999)}};  // 2,999u < 3,000u: refused at inclusion
        signBank(e, bad, F1, everyone);
        require(e.submitBank(bad, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.banks().empty() && e.nonce(F1.address) == 0, "capital below parameter 83 is refused at inclusion");
    }
    const Amount o_a = e.balance(O.address, a), o_b = e.balance(O.address, b);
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
        again.nonce = 2;
        again.name = "Second";
        signBank(e, again, F1, everyone);
        require(e.submitBank(again, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.banks().banks.size() == 1, "a role address belongs to one bank");
    }

    {
        // A founder who is also the operations address must hold its contribution too (review 2026-12-06).
        const Miner X = newMiner();
        const std::vector<const Miner*> two{&C1, &X};
        BankTx phantom = makeBank(e, C1, BankKind::Found, e.nonce(C1.address) + 1, c);
        phantom.founders = {{C1.address, {{c, *e.balance(C1.address, c).add(Amount(1))}}}};
        phantom.roles = {{BankRole::Deposit, X.address}, {BankRole::Operations, C1.address}};
        signBank(e, phantom, C1, two);
        require(e.submitBank(phantom, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.banks().banks.size() == 1, "a contribution the founder does not hold is refused");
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
        require(e.nonce(C1.address) == c1_nonce - 1, "redeeming more than one holds is refused");
    }
    require(e.submitBank(redeem, error), "redeem: " + error);
    mineOne(e, miners);
    const Hash256 rid = redemptionId(redeem);
    require(e.banks().redemptions.count(rid) && e.banks().banks.at(id).deposits.at(C1.address) == Amount(300),
            "the redemption is pending; 300u of deposits left");
    const Amount c2_before = e.balance(C2.address, a);
    BankTx settle = makeBank(e, O, BankKind::Settle, 1, a);
    settle.bank = id;
    settle.redemption = rid;
    settle.money = {{a, Amount(199)}};
    signBank(e, settle, O, everyone);
    require(e.submitBank(settle, error), "form ok");
    mineOne(e, miners);
    require(e.banks().redemptions.count(rid) && e.nonce(O.address) == 0, "a settlement pays exactly what is owed");
    settle.money = {{a, Amount(200)}};
    signBank(e, settle, O, everyone);
    require(e.submitBank(settle, error), "settle: " + error);
    mineOne(e, miners);
    require(!e.banks().redemptions.count(rid) && e.balance(C2.address, a) == *c2_before.add(Amount(200)), "C2 was paid 200u");

    // 5. Reserve: O moves 150u into the reserve account; only the chain pays out of it.
    BankTx reserve = makeBank(e, O, BankKind::Reserve, 2, a);
    reserve.bank = id;
    reserve.money = {{a, Amount(150)}};
    signBank(e, reserve, O, everyone);
    require(e.submitBank(reserve, error), "reserve: " + error);
    mineOne(e, miners);
    require(heldBy(reserveAddress(id)) == Amount(200), "150u more in the reserve account: 200u");

    // 6. Part 2. Releases: with 300u of deposits and rho 10%, 30u must stay in the reserve (200u: 150u in a,
    // 50u in c).
    std::uint64_t o_nonce = 2;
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
    require(e.nonce(O.address) == o_nonce, "a release below parameter 62 of the deposits is refused");
    release.money = twoAssets(20);
    signBank(e, release, O, everyone);
    require(e.submitBank(release, error), "release: " + error);
    mineOne(e, miners);
    require(e.nonce(O.address) == ++o_nonce && heldBy(reserveAddress(id)) == Amount(30), "170u released; 30u stay");
    {
        BankTx stranger = makeBank(e, C1, BankKind::Release, c1_nonce + 1, c);
        stranger.bank = id;
        stranger.money = {{a, Amount(1)}};
        signBank(e, stranger, C1, everyone);
        require(e.submitBank(stranger, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.nonce(C1.address) == c1_nonce, "only an operations address releases");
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
        require(e.nonce(C1.address) == n, "a frozen bank takes no deposits");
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
        require(e.nonce(O.address) == o_nonce, "a frozen bank cannot release its reserve");
    }
    // The bank pays the rest; with nothing overdue it unfreezes and takes deposits again.
    settle = makeBank(e, O, BankKind::Settle, ++o_nonce, a);
    settle.bank = id;
    settle.redemption = lid;
    settle.money = {{a, Amount(220)}};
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
        pay.money = {{big, rest}};
        signBank(e, pay, O, everyone);
        require(e.submitBank(pay, error), "settle: " + error);
        mineOne(e, miners);  // the transfer applies before the bank transactions of the same block
        require(e.banks().redemptions.empty() && !e.banks().banks.at(id).frozen && heldBy(O.address) == Amount{},
                "settled with nothing to spare: unfrozen");
    }
    toBoundary();
    require(e.banks().banks.at(id).reserve_short && !e.banks().banks.at(id).frozen, "below rho and nothing to fill it: short, not frozen");
    {
        const bool queued = e.submitTransfer(makeTransfer(e, C1, {{big, Amount(101)}}, {{big, Amount(100), D.address}}, big, 1, c1_nonce + 1), error);
        require(queued, "queued: " + error);
        mineOne(e, miners);
        require(e.nonce(C1.address) == c1_nonce, "a bank short of its reserve takes no deposits");
    }
    // O fills the reserve by hand: deposits are taken again at once.
    {
        const bool queued = e.submitTransfer(makeTransfer(e, C1, {{big, Amount(10001)}}, {{big, Amount(10000), O.address}}, big, 1, ++c1_nonce), error);
        require(queued, "C1 lends O again: " + error);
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
    BankTx found2 = makeBank(e, C2, BankKind::Found, e.nonce(C2.address) + 1, big);
    found2.founders = {{C2.address, {{big, Amount(3000)}}}};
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
        require(e.nonce(O.address) == o_nonce && e.banks().loans.empty(), "a note no other bank answers for is refused");
    }
    BankTx borrow = makeBank(e, O, BankKind::Borrow, o_nonce + 1, big);
    borrow.bank = id;
    borrow.notes = {nid};
    borrow.amount = Amount(801);
    signBank(e, borrow, O, everyone);
    require(e.submitBank(borrow, error), "form ok: " + error);
    mineOne(e, miners);
    require(e.nonce(O.address) == o_nonce && e.banks().loans.empty(), "more than the note less its haircut is refused");
    borrow.amount = Amount(600);
    signBank(e, borrow, O, everyone);
    const Amount o_before = heldBy(O.address);
    require(e.submitBank(borrow, error), "borrow: " + error);
    mineOne(e, miners);
    ++o_nonce;
    const Hash256 lid1 = fedLoanId(borrow);
    const Amount owed1 = *Amount(600).add(termInterest(Amount(600), discountRate(e.banks(), 200, 500), 30));
    require(e.banks().loans.count(lid1) && e.banks().loans.at(lid1).owed == owed1 && heldBy(O.address) == *o_before.add(Amount(599)),
            "600u lent (less O's fee), owed with interest for the term");
    {
        NoteTx pass = makeNote(e, O, NoteKind::Endorse, o_nonce + 1, big, nid, {}, F1.address);
        require(e.submitNote(pass, error), "form ok: " + error);
        mineOne(e, miners);
        require(e.nonce(O.address) == o_nonce && e.notes().at(nid).holder == O.address, "a pledged note cannot be endorsed");
    }
    {
        const bool queued = e.submitTransfer(makeTransfer(e, C1, {{big, Amount(1001)}}, {{big, Amount(1000), O.address}}, big, 1, ++c1_nonce), error);
        require(queued, "C1 sends O what it repays with: " + error);  // applied before the bank transactions of the block
    }
    BankTx repay = makeBank(e, O, BankKind::Repay, ++o_nonce, big);
    repay.bank = id;
    repay.loan = lid1;
    repay.money = {{big, owed1}};
    signBank(e, repay, O, everyone);
    require(e.submitBank(repay, error), "repay: " + error);
    mineOne(e, miners);
    require(e.banks().loans.empty(), "repaid: the pledge ends");
    // Default: borrow again against the same note and do not repay; the note passes to the fund.
    BankTx borrow2 = makeBank(e, O, BankKind::Borrow, ++o_nonce, big);
    borrow2.bank = id;
    borrow2.notes = {nid};
    borrow2.amount = Amount(600);
    signBank(e, borrow2, O, everyone);
    require(e.submitBank(borrow2, error), "borrow again: " + error);
    mineOne(e, miners);
    const std::uint64_t loan_due = e.banks().loans.at(fedLoanId(borrow2)).due;
    while (e.height() <= loan_due) mineOne(e, miners);
    require(e.banks().loans.empty() && e.notes().at(nid).holder == fedFundAddress() && !e.banks().banks.at(id).frozen,
            "not repaid: the note passes to the fund, which it covers; nothing stays owed");
    const Amount fund_before = heldBy(fedFundAddress());
    {
        NoteTx pay = makeNote(e, O2, NoteKind::Pay, 4, big, nid, {}, {}, {{big, Amount(1000)}});
        require(e.submitNote(pay, error), "pay: " + error);
        mineOne(e, miners);
        require(heldBy(fedFundAddress()) == *fund_before.add(Amount(1000)), "the issuer now pays the fund");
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
        auto refused = [&](const BankTx& t, const Address& who, const std::string& what) {
            const std::uint64_t n = e.nonce(who);
            require(e.submitBank(t, error), "form ok: " + error);
            mineOne(e, miners);
            require(e.nonce(who) == n, what);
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
        const Amount c1_mid = heldBy(C1.address);
        refused(buy(100, 99, 14), C1.address, "a locked trade is at least parameter 74");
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

void notesTests() {
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "pcnext-notes-XXXXXX").string();
    require(mkdtemp(tmpl.data()) != nullptr, "temp dir");
    const std::string dir = tmpl + "/chain";
    Policy policy;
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
        require(e.submitNote(stale, error), "queued: " + error);
        mineOne(e, miners);
        require(e.notes().at(id).holder == C.address && e.nonce(C.address) == 0, "an endorsement signed for another paid amount is refused");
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
    require(e.submitNote(makeNote(e, A, NoteKind::Pay, 3, a, id, {}, {}, {{a, Amount(601)}}), error), "overpay queued");
    mineOne(e, miners);
    require(e.notes().at(id).paid == Amount(400) && e.nonce(A.address) == 2, "paying more than is owed is refused");
    const Amount pool_before = e.feePoolBalance(a);
    require(e.submitNote(makeNote(e, A, NoteKind::Pay, 3, a, id, {}, {}, {{a, Amount(600)}}), error), "pay the rest: " + error);
    mineOne(e, miners);
    require(e.notes().empty() && e.balance(C.address, a) == *c_before.add(Amount(1000)), "fully paid: the note leaves the table");
    require(e.blocks().back().header.finance_root == Hash256{} && e.feePoolBalance(a) == *pool_before.add(Amount(1)),
            "finance_root is zero again; the payer's fee went to the pool");

    // 5. A coupon note issued to oneself, then sold by endorsement: A sells it to B (both sign).
    const std::uint64_t h1 = e.height() + 10;
    NoteTx coupons = makeNote(e, A, NoteKind::Issue, 4, a, {}, {{h1, Amount(50)}, {h1 + 10, Amount(50)}, {h1 + 20, Amount(1050)}}, A.address);
    require(e.submitNote(coupons, error), "a coupon note to oneself: " + error);
    mineOne(e, miners);
    const Hash256 cid = noteId(coupons);
    require(e.notes().at(cid).holder == A.address, "A holds its own note");
    require(e.submitNote(makeNote(e, A, NoteKind::Endorse, 5, a, cid, {}, B.address, {{b, Amount(1000)}}, &B), error),
            "sold to B for 1,000: " + error);
    mineOne(e, miners);
    require(e.notes().at(cid).holder == B.address && *noteNextPayment(e.notes().at(cid)) == NotePayment{h1, Amount(50)},
            "B holds it; the next payment is the first coupon");
    require(e.submitNote(makeNote(e, A, NoteKind::Pay, 6, a, cid, {}, {}, {{a, Amount(70)}}), error), "pay 70: " + error);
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

// D2 revised and D21 (testnet 2): Pratt certificates, Miller-Rabin, the incremental asset tree.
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

int main(int argc, char** argv) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "engine";
        if (mode == "codec") codecTests();
        else if (mode == "engine") engineTests();
        else if (mode == "transfers") { transferTests(); distributionTests(); }
        else if (mode == "persistence") persistenceTests();
        else if (mode == "longrun") longRun(argv[2], std::stoull(argv[3]), argc > 4 ? std::stoull(argv[4]) : 10000);
        else if (mode == "persistence_crash") persistenceCrashTests(argc > 2 ? std::stoull(argv[2]) : 60);
        else if (mode == "parameters") parameterTests();
        else if (mode == "chain") chainTest(argc > 2 ? std::stoull(argv[2]) : 20000);
        else if (mode == "caps") capsTests();
        else if (mode == "memo") memoTests();
        else if (mode == "keys") keysTests();
        else if (mode == "notes") notesTests();
        else if (mode == "banks") banksTests();
        else if (mode == "certificates") certificateTests();
        else throw std::runtime_error("usage: primechain-next-tests codec|engine|transfers|persistence|parameters|chain|caps|memo [limit]");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "next test failed: " << e.what() << '\n';
        return 1;
    }
}
