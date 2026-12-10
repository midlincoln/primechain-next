// Tests for T1a: a follower's index and its query answers (docs/t1-plan.md, tests 1-5).
// Usage: primechain-next-index-tests codec | rebuild [blocks] | crash | factor [blocks]
//
//   codec    the query messages (types 53-64): round trips, refusals, and test 5 at the codec level: every
//            query type is refused from its header on the public port, validator links and the block-file
//            port (wrong side), and accepted on the query socket only (the process-level part of test 5 is
//            net_tests `index`)
//   rebuild  tests 1 and 2: a chain built block by block (transfers with memos, epoch distributions) is
//            indexed as it grows; at every height the events of each touched (asset, address) sum to its
//            ledger balance (all pairs every 100 heights); then the index is rebuilt from the store and
//            compared byte for byte; the queries are checked against the engine
//   crash    test 3: every way an append can be cut (each file at each height boundary, and inside a
//            frame) reopens to exactly the index of the last complete height; damage (a flipped byte) is
//            refused by a plain open, cut back by a repairing open to the last height before it, and the
//            heights above are indexed again (extendIndex) to the same bytes; a rebuild restores them too
//   factor   test 4: for every integer up to the frontier, the factorization from chain records equals
//            one by trial division; every Pratt certificate the follower sends checks under an independent
//            verifier written here
//
// Ring events (deposits, refunds, awards) are not built here: the chain and fuzz tests with rings run in a
// val1 pause (test 2's second half; the engine's report is checked against the ledger at every height there).
#include "index.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/pratt.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/query.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <unistd.h>

using namespace primechain::next;
using namespace primechain::next::validator;
namespace crypto = primechain::crypto;
namespace fs = std::filesystem;

namespace {

std::size_t checks = 0;
void require(bool condition, const std::string& message) {
    ++checks;
    if (!condition) throw std::runtime_error("FAILED: " + message);
}

// ---- arithmetic by trial division (test-only, independent of the engine and of query.cpp)
std::uint64_t smallestFactor(std::uint64_t n) {
    for (std::uint64_t k = 2; k * k <= n; ++k)
        if (n % k == 0) return k;
    return n;
}
bool isPrime(std::uint64_t n) { return n >= 2 && smallestFactor(n) == n; }
std::uint64_t nextPrime(std::uint64_t n) {
    do ++n;
    while (!isPrime(n));
    return n;
}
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
            if (r == 1) {
                ok = false;
                break;
            }
        }
        if (ok) return a;
    }
}
std::map<std::uint64_t, std::uint64_t> trialFactors(std::uint64_t n) {
    std::map<std::uint64_t, std::uint64_t> f;
    while (n > 1) {
        const auto q = smallestFactor(n);
        ++f[q];
        n /= q;
    }
    return f;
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
    auto signature = crypto::signProtocolMessage(m.key.private_key, payload, error);
    require(signature.has_value(), "signing: " + error);
    return *signature;
}

ValidatorRecord makeValidator(const std::string& network_id, Miner& payout) {
    const Miner consensus = newMiner();
    payout = newMiner();
    ValidatorRecord v;
    v.consensus_key = consensus.key.public_key;
    v.payout_address = payout.address;
    v.payout_key = payout.key.public_key;
    const Bytes payload = validatorBindingPayload(network_id, v);
    v.consensus_signature = sign(consensus, payload);
    v.payout_signature = sign(payout, payload);
    return v;
}

Transfer makeTransfer(const Engine& e, const Miner& from, const Integer& asset, std::uint64_t amount,
                      const std::vector<Address>& to, const std::string& memo) {
    Transfer t;
    t.network_id = e.policy().network_id;
    t.sender = from.address;
    t.inputs = {{asset, Amount(amount * to.size() + 1)}};
    for (const auto& r : to) t.outputs.push_back({asset, Amount(amount), r});
    t.fee_asset = asset;
    t.fee = Amount(1);
    t.nonce = e.nonce(from.address) + 1;
    t.memo.assign(memo.begin(), memo.end());
    if (!e.hasKey(from.address)) t.public_key = from.key.public_key;
    t.signature = sign(from, transferSigningPayload(t));
    return t;
}

// A main-chain asset in which `who` holds at least `min`.
std::optional<Integer> assetWith(const Engine& e, const Address& who, std::uint64_t min) {
    for (std::uint64_t p = 5; p <= e.chainFrontier().get_ui(); p = nextPrime(p))
        if (!(e.balance(who, Integer(p)) < Amount(min))) return Integer(p);
    return std::nullopt;
}

std::string tempDir(const std::string& name) {
    const fs::path base = fs::temp_directory_path() / ("pcnx-index-" + name + "-" + std::to_string(::getpid()));
    fs::remove_all(base);
    fs::create_directories(base);
    return base.string();
}

Bytes slurp(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

const char* const kDerived[] = {"blocks.ix", "txs.ix", "events.ix", "ranges.ix"};

void requireSameFiles(const std::string& a, const std::string& b, const std::string& what) {
    for (const char* name : kDerived) {
        const Bytes x = slurp(a + "/" + name), y = slurp(b + "/" + name);
        require(!x.empty() && x == y, what + ": " + name + " equal byte for byte (" + std::to_string(x.size()) + " and " +
                                          std::to_string(y.size()) + " bytes)");
    }
}

// ---------------------------------------------------------------- a chain indexed as it grows

struct World {
    std::string root;
    Policy policy;
    Genesis genesis;
    std::vector<Miner> miners, receivers, payouts;
    std::optional<Engine> engine;
    Index index;
    std::map<std::string, Bytes> memos;  // transfer hash (hex) -> memo
    std::vector<Hash256> transfer_hashes;
    std::map<std::pair<query::Asset, Address>, i128> sums;  // from the events, for test 2
    std::vector<std::array<std::uint64_t, 4>> sizes;        // file sizes after each height (index 0: height 0)
};

std::array<std::uint64_t, 4> fileSizes(const std::string& dir) {
    std::array<std::uint64_t, 4> s{};
    for (std::size_t i = 0; i < 4; ++i) s[i] = fs::file_size(dir + "/" + kDerived[i]);
    return s;
}

// Test 2: the events of every (asset, address) sum to its ledger balance.
void checkSums(World& w, const std::vector<query::Event>& events, bool all) {
    for (const auto& ev : events) {
        const i128 v = static_cast<i128>(ev.amount.raw());
        w.sums[std::make_pair(ev.asset, ev.address)] += ev.negative ? -v : v;
    }
    auto check = [&](const query::Asset& a, const Address& who, i128 sum) {
        const Amount owned = w.engine->assets().owned(AssetId{a.ring, a.q, a.index}, who);
        require(sum >= 0 && static_cast<u128>(sum) == owned.raw(),
                "events sum to the ledger balance of " + who.substr(0, 12) + " in " + query::assetText(a) + " at height " +
                    std::to_string(w.engine->height()));
    };
    if (all) {
        for (const auto& [key, sum] : w.sums) check(key.first, key.second, sum);
    } else {
        for (const auto& ev : events) check(ev.asset, ev.address, w.sums[std::make_pair(ev.asset, ev.address)]);
    }
}

void indexTip(World& w) {
    std::string error;
    const Block& b = w.engine->blocks().back();
    require(w.index.add(*w.engine, b, std::nullopt, 1700000000 + b.header.height * 7, error), "index height " +
                                                                                               std::to_string(b.header.height) + ": " + error);
    std::vector<query::Event> events;
    require(w.index.eventsAt(b.header.height, events, error), "events at " + std::to_string(b.header.height) + ": " + error);
    checkSums(w, events, b.header.height % 100 == 0);
    w.sizes.push_back(fileSizes(w.index.dir()));
}

void mineBlock(World& w, std::size_t turn) {
    Engine& e = *w.engine;
    std::string error;
    const std::uint64_t p = nextPrime(e.chainFrontier().get_ui());
    const std::uint64_t a = e.chainFrontier().get_ui() + 1, b = p - 1;
    const Miner& m = w.miners[turn % w.miners.size()];
    if (a <= b) {
        RangeSubmission r;
        r.network_id = e.policy().network_id;
        r.anchor = e.tip();
        r.start = a;
        r.end = b;
        for (auto n = a; n <= b; ++n) r.divisors.emplace_back(smallestFactor(n));
        r.provider = m.address;
        if (!e.hasKey(m.address)) r.public_key = m.key.public_key;
        r.signature = sign(m, rangeSigningPayload(r));
        require(e.submitRange(r, error), "range: " + error);
        while (e.decideNextRange()) {}
    }
    const Miner& f = w.miners[(turn + 1) % w.miners.size()];
    PrimeSubmission s;
    s.network_id = e.policy().network_id;
    s.anchor = e.tip();
    s.prime = p;
    require(pratt::certify(s), "pratt certificate");
    s.provider = f.address;
    if (!e.hasKey(f.address)) s.public_key = f.key.public_key;
    s.signature = sign(f, primeSigningPayload(s));
    require(e.closeBlock(s, error).has_value(), "prime " + std::to_string(p) + ": " + error);
}

void growChain(World& w, std::uint64_t blocks) {
    std::string error;
    while (w.engine->height() < blocks) {
        Engine& e = *w.engine;
        const std::uint64_t h = e.height();
        if (h > 10 && h % 10 == 0) {  // a bulk send from a miner, every other one with a memo (T1-0)
            if (const auto asset = assetWith(e, w.miners[0].address, 1000)) {
                std::vector<Address> to;
                for (const auto& r : w.receivers) to.push_back(r.address);
                const std::string memo = (h % 20 == 0) ? "invoice " + std::to_string(h) : "";
                const Transfer t = makeTransfer(e, w.miners[0], *asset, 7, to, memo);
                require(e.submitTransfer(t, error), "bulk transfer: " + error);
                const Hash256 hash = sha3(encode(t));
                w.memos[hex(hash)] = t.memo;
                w.transfer_hashes.push_back(hash);
            }
        }
        if (h > 30 && h % 25 == 0) {  // a receiver pays a miner back (its first transfer registers its key)
            if (const auto asset = assetWith(e, w.receivers[0].address, 2)) {
                const Transfer t = makeTransfer(e, w.receivers[0], *asset, 1, {w.miners[1].address}, "refund");
                require(e.submitTransfer(t, error), "transfer back: " + error);
                const Hash256 hash = sha3(encode(t));
                w.memos[hex(hash)] = t.memo;
                w.transfer_hashes.push_back(hash);
            }
        }
        mineBlock(w, static_cast<std::size_t>(h));
        indexTip(w);
    }
}

void startWorld(World& w, const std::string& name) {
    w.root = tempDir(name);
    w.policy.network_id = "test-index";
    w.policy.epoch_length = 50;          // D17: distributions to the two validators every 50 blocks
    w.policy.snapshot_interval = 100;
    w.policy.report_changes = true;
    for (int i = 0; i < 2; ++i) {
        Miner payout;
        w.genesis.validators.push_back(makeValidator(w.policy.network_id, payout));
        w.payouts.push_back(payout);
    }
    for (int i = 0; i < 3; ++i) w.miners.push_back(newMiner());
    for (int i = 0; i < 3; ++i) w.receivers.push_back(newMiner());
    std::string error;
    auto e = Engine::open(w.root + "/chain", w.policy, w.genesis, error);
    require(e.has_value(), "open the chain: " + error);
    w.engine.emplace(std::move(*e));
    require(w.index.open(w.root + "/index", error), "open the index: " + error);
    w.sizes.push_back(fileSizes(w.root + "/index"));
    for (const auto& b : w.engine->blocks()) {  // the genesis seeds
        require(w.index.add(*w.engine, b, std::nullopt, 0, error), "index a genesis seed: " + error);
        w.sizes.push_back(fileSizes(w.root + "/index"));
    }
}

QueryEnv envOf(const World& w) {
    QueryEnv env;
    env.index = &w.index;
    env.engine = &*w.engine;
    env.status = []() { return wire::Status{}; };
    return env;
}

template <typename A>
A ask(const World& w, const query::Request& r, const std::string& what) {
    query::Answer a;
    std::string reason;
    require(answerQuery(envOf(w), r, a, reason), what + ": " + reason);
    // Every answer survives its codec and fits the limit.
    const Bytes body = query::encodeAnswer(a);
    require(body.size() <= query::kMaxAnswerBytes + 1, what + ": within 4 MB");
    query::Answer back;
    std::string error;
    require(query::decodeAnswer(body, back, error) && back == a, what + ": the answer round-trips: " + error);
    require(std::holds_alternative<A>(a), what + ": the answer's type");
    return std::get<A>(a);
}

bool refused(const World& w, const query::Request& r) {
    query::Answer a;
    std::string reason;
    return !answerQuery(envOf(w), r, a, reason) && !reason.empty();
}

// ---------------------------------------------------------------- codec (and test 5 at the codec level)

void codecTest() {
    const std::string network = "test-index";
    std::vector<query::Request> requests = {
        query::HistoryRequest{"pcx-someone", query::Asset{0, Integer(97), 0}, 120, 4096, 50},
        query::HistoryRequest{"pcx-someone", std::nullopt, 0, 0, 0},
        query::ItemRequest{sha3(Bytes{1, 2, 3})},
        query::BlockRequest{std::uint64_t{42}, Hash256{}, true},
        query::BlockRequest{std::nullopt, sha3(Bytes{4}), false},
        query::LatestRequest{10},
        query::RewardsRequest{"pcx-someone", 1700000000, 1800000000},
        query::PoolRequest{},
        query::FactorRequest{Integer(1001)},
        query::PrattRequest{Integer(1009)},
        query::ValidatorsRequest{},
        query::StatusRequest{},
        query::NotesRequest{"pcx-someone", Hash256{}, sha3(Bytes{9})},  // M2 (type 65)
        query::NotesRequest{"", sha3(Bytes{5}), Hash256{}},
        query::BanksRequest{sha3(Bytes{7}), "pcx-someone", Hash256{}, sha3(Bytes{12})},  // M3 (type 66)
        query::BanksRequest{Hash256{}, "", sha3(Bytes{8}), Hash256{}},
    };
    const wire::Context local = query::queryContext(network);
    std::set<std::uint8_t> seen;
    for (const auto& r : requests) {
        const wire::Type type = query::typeOf(r);
        seen.insert(static_cast<std::uint8_t>(type));
        const Bytes body = query::encodeRequest(r);
        query::Request back;
        std::string error;
        require(query::decodeRequest(type, body, back, error) && back == r, "request round trip: " + error);
        Bytes trailing = body;
        trailing.push_back(0);
        require(!query::decodeRequest(type, trailing, back, error), "trailing bytes refused");
        Bytes frame;
        require(query::frame(type, body, network, frame, error), "a request frames on the query socket: " + error);
        wire::Header h;
        require(wire::checkHeader(frame.data(), local, h) == wire::Refusal::None && h.type == static_cast<std::uint8_t>(type),
                "the query socket accepts it from its header");
    }
    require(seen.size() == 12, "every request type has a sample");
    // Test 5 (codec): every query type (53-64) is refused from its header on every other side.
    for (std::uint8_t t = wire::kFirstQueryType; t <= wire::kLastQueryType; ++t) {
        const wire::TypeInfo* info = wire::typeInfo(t);
        require(info && info->sides == wire::kLocalQuery, "type " + std::to_string(t) + " is local only");
        Bytes frame;
        std::string error;
        require(wire::frameBody(static_cast<wire::Type>(t), {}, local, frame, error), "framed locally");
        for (std::uint8_t side : {wire::kValidatorLink, wire::kPublicPort, wire::kBlockFiles}) {
            const wire::Context other = wire::makeContext(network, side, defaultParameters());
            wire::Header h;
            require(wire::checkHeader(frame.data(), other, h) == wire::Refusal::WrongSide,
                    std::string(info->name) + " is refused as wrong side on side " + std::to_string(side));
            Bytes out;
            require(!wire::frameBody(static_cast<wire::Type>(t), {}, other, out, error), "and not framed there");
        }
    }
    // Answers and refusals round-trip; a Pratt certificate checks; a broken one does not.
    query::PrattAnswer pratt;
    pratt.p = 7;
    pratt.nodes = {{Integer(2), Integer(1), {}, 1}, {Integer(3), Integer(2), {{Integer(2), 1}}, 2},
                   {Integer(7), Integer(3), {{Integer(2), 1}, {Integer(3), 1}}, 3}};
    std::string why;
    require(query::verifyPratt(pratt, why), "a Pratt certificate of 7 checks: " + why);
    auto bad = pratt;
    bad.nodes[2].witness = 2;  // 2^3 = 1 mod 7: not a primitive root
    require(!query::verifyPratt(bad, why), "a wrong witness is refused");
    bad = pratt;
    bad.nodes.erase(bad.nodes.begin() + 1);
    require(!query::verifyPratt(bad, why), "a missing node is refused");
    query::NotesAnswer notes;  // M2
    notes.height = 77;
    notes.notes.push_back(query::NoteEntry{sha3(Bytes{6}), Note{"pcx-a", "pcx-b", {{80, Amount(5)}, {90, Amount(7)}}, Amount(3), 70, {"pcx-c"}}});
    notes.more = true;
    query::BanksAnswer banks;  // M3
    banks.height = 88;
    query::BankEntry be;
    be.id = sha3(Bytes{10});
    be.name = "First";
    be.registered = 40;
    be.active = true;
    be.owners = {{"pcx-a", Amount(2000)}, {"pcx-b", Amount(1000)}};
    be.roles = {{BankRole::Deposit, "pcx-d"}, {BankRole::Operations, "pcx-o"}};
    be.reserve = reserveAddress(be.id);
    be.deposits = Amount(500);
    be.customers = 1;
    be.deposit = Amount(500);
    be.rate = 250;  // part 2
    be.next_rate = 100;
    be.next_rate_at = 1200;
    be.fed_shares = Amount(90);
    be.reserve_short = true;
    banks.banks.push_back(be);
    banks.redemptions.push_back(query::RedemptionEntry{sha3(Bytes{11}), Redemption{be.id, "pcx-c", "pcx-e", Amount(200), 95}});
    banks.discount_rate = 700;
    banks.interbank_rate = 500;
    banks.loans.push_back(query::LoanEntry{sha3(Bytes{12}), FedLoan{be.id, "pcx-o", Amount(602), 120, {sha3(Bytes{13})}}});
    std::vector<query::Answer> answers = {query::Answer(pratt), query::Answer(query::LatestAnswer{}), query::Answer(query::StatusAnswer{}),
                                          query::Answer(notes), query::Answer(banks)};
    for (const auto& a : answers) {
        query::Answer back;
        std::string error;
        require(query::decodeAnswer(query::encodeAnswer(a), back, error) && back == a, "answer round trip: " + error);
    }
    query::Refused r{53, "a page is at most 1000 entries"};
    query::Refused rb;
    std::string error;
    require(query::decodeRefused(query::encodeRefused(r), rb, error) && rb == r, "refusal round trip");
    std::cout << "index codec: PASS (" << checks << " checks)\n";
}

// ---------------------------------------------------------------- rebuild (tests 1 and 2), queries

void rebuildTest(std::uint64_t blocks) {
    const auto t0 = std::chrono::steady_clock::now();
    World w;
    startWorld(w, "rebuild");
    growChain(w, blocks);
    std::vector<query::Event> none;
    checkSums(w, none, true);  // every pair at the tip
    const auto t1 = std::chrono::steady_clock::now();
    std::string error;
    require(w.index.sync(error), "sync: " + error);
    // Test 1: the rebuild equals the incremental index byte for byte.
    const std::string rebuilt = w.root + "/rebuilt";
    require(rebuildIndex(*w.engine, w.genesis, rebuilt, w.root + "/scratch", {}, error), "rebuild: " + error);
    const auto t2 = std::chrono::steady_clock::now();
    requireSameFiles(w.root + "/index", rebuilt, "rebuild of " + std::to_string(blocks) + " blocks");
    require(!fs::exists(w.root + "/scratch"), "the scratch directory is removed");
    {
        Index reopened;
        require(reopened.open(w.root + "/index", error) && reopened.height() == w.engine->height() &&
                    reopened.eventCount() == w.index.eventCount(),
                "the index reopens at the tip: " + error);
    }
    // Queries, against the engine.
    const std::uint64_t tip = w.engine->height();
    const auto latest = ask<query::LatestAnswer>(w, query::LatestRequest{5}, "latest");
    require(latest.blocks.size() == 5 && latest.blocks[0].height == tip && latest.blocks[4].height == tip - 4, "latest 5, newest first");
    require(latest.blocks[0].hash == w.engine->tip() && latest.blocks[0].local_time == 1700000000 + tip * 7,
            "the tip's hash and local time");
    const auto by_height = ask<query::BlockAnswer>(w, query::BlockRequest{std::uint64_t{100}, Hash256{}, false}, "block 100");
    const auto by_hash = ask<query::BlockAnswer>(w, query::BlockRequest{std::nullopt, by_height.summary.hash, true}, "block by hash");
    require(by_hash.summary == by_height.summary && by_hash.full && !by_hash.block.empty(), "a block by hash is the block by height");
    Block decoded;
    require(decode(by_hash.block, decoded, Limits{}, error) && blockHash(decoded.header) == by_height.summary.hash, "the full block");
    // Items: every transfer, with its memo and its events (one sent and one received per output, a fee).
    for (const auto& hash : w.transfer_hashes) {
        const auto item = ask<query::ItemAnswer>(w, query::ItemRequest{hash}, "item");
        Transfer t;
        require(item.kind == query::ItemKind::Transfer && decode(item.item, t, Limits{}, error) && sha3(item.item) == hash, "the transfer");
        require(item.memo == w.memos[hex(hash)] && t.memo == item.memo, "the item's memo");
        require(item.events.size() == 2 * t.outputs.size() + 1, "its events: sent and received per output, and the fee");
    }
    require(refused(w, query::ItemRequest{sha3(Bytes{9, 9})}), "an unknown item is refused");
    // History of a receiver: newest first, running balances, memos, stable pages.
    const Address who = w.receivers[0].address;
    std::vector<query::HistoryEntry> all;
    std::uint64_t before = 0;
    for (int page = 0; page < 1000; ++page) {
        const auto h = ask<query::HistoryAnswer>(w, query::HistoryRequest{who, std::nullopt, 0, before, 7}, "history page");
        require(h.entries.size() <= 7, "a page holds at most what was asked");
        all.insert(all.end(), h.entries.begin(), h.entries.end());
        if (!h.more) break;
        before = h.next_before;
    }
    require(all.size() == w.index.eventsOf(who)->size(), "the pages hold every event once");
    std::map<query::Asset, Amount> last;
    bool memo_seen = false;
    for (std::size_t i = 0; i < all.size(); ++i) {
        const auto& e = all[i];
        if (i > 0) require(all[i - 1].event.height >= e.event.height, "newest first");
        const auto it = last.find(e.event.asset);
        if (it == last.end()) {
            require(e.balance == w.engine->assets().owned(AssetId{e.event.asset.ring, e.event.asset.q, e.event.asset.index}, who),
                    "the newest balance is the ledger's");
        } else {
            require(e.balance == it->second, "the running balance follows the events");
        }
        const i128 v = static_cast<i128>(e.event.amount.raw());
        const i128 earlier = static_cast<i128>(e.balance.raw()) - (e.event.negative ? -v : v);
        require(earlier >= 0, "never negative");
        last[e.event.asset] = Amount::fromRaw(static_cast<u128>(earlier));
        if (!e.memo.empty()) memo_seen = true;
    }
    require(memo_seen, "the history shows memos");
    // Rewards of a miner, by kind and day; the pool and its last distribution; the validators; the status.
    const auto rewards = ask<query::RewardsAnswer>(w, query::RewardsRequest{w.miners[0].address, 0, 0}, "rewards");
    require(!rewards.totals.empty() && !rewards.days.empty(), "a miner has rewards");
    const auto pool = ask<query::PoolAnswer>(w, query::PoolRequest{}, "pool");
    require(pool.epoch_length == 50 && pool.last_distribution == tip / 50 * 50 && pool.next_distribution == pool.last_distribution + 50,
            "the epoch");
    require(!pool.last_payouts.empty(), "the last distribution paid the validators");
    for (const auto& e : pool.last_payouts) require(e.kind == query::EventKind::Distribution, "distribution events");
    const auto validators = ask<query::ValidatorsAnswer>(w, query::ValidatorsRequest{}, "validators");
    require(validators.validators.size() == 2 && validators.set_digest == w.engine->validatorSetDigest(), "the validators");
    const auto status = ask<query::StatusAnswer>(w, query::StatusRequest{}, "status");
    require(status.index_height == tip && status.index_bytes == w.index.bytes() && status.stopped.empty(), "the status");
    require(refused(w, query::LatestRequest{1001}) && refused(w, query::HistoryRequest{who, std::nullopt, 0, 0, 1001}),
            "a page above 1,000 is refused");
    auto secs = [](auto a, auto b) { return std::chrono::duration<double>(b - a).count(); };
    std::cout << "index rebuild: PASS (" << checks << " checks)\n"
              << "  blocks: " << tip << ", events: " << w.index.eventCount() << ", index bytes: " << w.index.bytes()
              << ", memory: " << w.index.memoryBytes() << " bytes\n"
              << "  build and index: " << secs(t0, t1) << " s, rebuild: " << secs(t1, t2) << " s\n";
    fs::remove_all(w.root);
}

// ---------------------------------------------------------------- crash (test 3)

void copyIndex(const std::string& from, const std::string& to) {
    fs::remove_all(to);
    fs::create_directories(to);
    for (const auto& entry : fs::directory_iterator(from)) fs::copy_file(entry.path(), fs::path(to) / entry.path().filename());
}

bool prefixOf(const std::string& dir, const std::string& full, const std::array<std::uint64_t, 4>& sizes) {
    for (std::size_t i = 0; i < 4; ++i) {
        const Bytes a = slurp(dir + "/" + kDerived[i]), b = slurp(full + "/" + kDerived[i]);
        if (a.size() != sizes[i] || b.size() < sizes[i] || !std::equal(a.begin(), a.end(), b.begin())) return false;
    }
    return true;
}

void crashTest() {
    World w;
    startWorld(w, "crash");
    growChain(w, 260);
    std::string error;
    require(w.index.sync(error), "sync: " + error);
    const std::string full = w.root + "/index", work = w.root + "/work";
    const std::uint64_t top = w.engine->height();
    std::size_t cases = 0;
    for (std::uint64_t k = 2; k + 1 <= top; k += (k < 20 ? 1 : 17)) {
        const auto& at = w.sizes[k];
        const auto& next = w.sizes[k + 1];
        // An append of height k + 1 cut at each step: after each of the other files, and inside its blocks.ix frame.
        for (int stage = 0; stage < 5; ++stage) {
            copyIndex(full, work);
            std::array<std::uint64_t, 4> cut = at;  // blocks, txs, events, ranges
            if (stage >= 1) cut[1] = next[1];
            if (stage >= 2) cut[2] = next[2];
            if (stage >= 3) cut[3] = next[3];
            if (stage == 4) cut[0] = at[0] + (next[0] - at[0]) / 2;  // half of the blocks.ix frame
            for (std::size_t i = 0; i < 4; ++i) fs::resize_file(work + "/" + kDerived[i], cut[i]);
            // A partial frame in a file whose height did not complete (stage 1: txs.ix cut inside its frame).
            if (stage == 1 && next[2] > at[2]) fs::resize_file(work + "/" + kDerived[2], at[2] + (next[2] - at[2]) / 2);
            Index ix;
            require(ix.open(work, error), "reopens after a cut append: " + error);
            require(ix.height() == k, "the last complete height after a cut at height " + std::to_string(k + 1) + ", stage " +
                                          std::to_string(stage) + ": " + std::to_string(ix.height()));
            require(prefixOf(work, full, at), "the files are exactly the index of height " + std::to_string(k));
            ++cases;
        }
    }
    // Damage is refused (rebuilt, never served): a flipped byte inside a complete frame.
    copyIndex(full, work);
    {
        std::fstream f(work + "/events.ix", std::ios::in | std::ios::out | std::ios::binary);
        f.seekp(static_cast<std::streamoff>(w.sizes[top / 2][2] + 6));
        char c = 0;
        f.read(&c, 1);
        f.seekp(static_cast<std::streamoff>(w.sizes[top / 2][2] + 6));
        c = static_cast<char>(c ^ 0x5a);
        f.write(&c, 1);
    }
    {
        Index ix;
        require(!ix.open(work, error), "a flipped byte is damage, refused: " + error);
    }
    // Incremental repair: cut back to the last height before the damaged frame (every height from 3 on has
    // events, so it is top / 2), then only the heights above are indexed again: the same bytes.
    const std::string damaged = w.root + "/damaged";
    copyIndex(work, damaged);
    {
        Index ix;
        require(ix.open(work, error, /*repair=*/true) && !ix.repaired().empty(), "a repairing open cuts the damage off: " + error);
        require(ix.height() == top / 2, "repaired to the last height before the damage: " + std::to_string(ix.height()));
        require(prefixOf(work, full, w.sizes[top / 2]), "the repaired files are exactly the index of that height");
        require(alignIndex(*w.engine, ix, error) && ix.height() == top / 2, "it matches the store: " + error);
        require(extendIndex(*w.engine, w.genesis, ix, w.root + "/scratch", {}, error) && ix.height() == top,
                "the missing heights are indexed again: " + error);
        require(!fs::exists(w.root + "/scratch"), "the scratch directory is removed");
    }
    requireSameFiles(full, work, "the repair after damage");
    // A full rebuild of the damaged copy gives the same bytes too.
    require(rebuildIndex(*w.engine, w.genesis, damaged, w.root + "/scratch", {}, error), "rebuild: " + error);
    requireSameFiles(full, damaged, "the rebuild after damage");
    // Truncation (F6 rollback): cut back, then index the same heights again: the same bytes.
    {
        copyIndex(full, work);
        Index ix;
        require(ix.open(work, error) && ix.truncate(top - 40, error) && ix.height() == top - 40, "truncate: " + error);
        require(prefixOf(work, full, w.sizes[top - 40]), "a truncated index is the index of that height");
    }
    std::cout << "index crash: PASS (" << checks << " checks, " << cases << " cut appends)\n";
    fs::remove_all(w.root);
}

// ---------------------------------------------------------------- factor and Pratt (test 4)

// An independent Pratt verifier: trial division for the primality of every node and factor, GMP only for
// the modular powers.
bool independentPratt(const query::PrattAnswer& a, std::uint64_t p) {
    std::map<std::uint64_t, const query::PrattNode*> nodes;
    for (const auto& n : a.nodes) {
        if (!n.p.fits_ulong_p()) return false;
        nodes[n.p.get_ui()] = &n;
    }
    if (!nodes.count(p) || a.p != p) return false;
    for (const auto& [q, node] : nodes) {
        if (!isPrime(q)) return false;
        if (q == 2) continue;
        const auto expected = trialFactors(q - 1);
        std::map<std::uint64_t, std::uint64_t> got;
        for (const auto& [f, e] : node->factors) {
            if (!f.fits_ulong_p()) return false;
            got[f.get_ui()] = e;
        }
        if (got != expected) return false;
        Integer r;
        mpz_powm_ui(r.get_mpz_t(), node->witness.get_mpz_t(), q - 1, Integer(q).get_mpz_t());
        if (r != 1) return false;
        for (const auto& [f, e] : expected) {
            mpz_powm_ui(r.get_mpz_t(), node->witness.get_mpz_t(), (q - 1) / f, Integer(q).get_mpz_t());
            if (r == 1 || !nodes.count(f)) return false;
        }
    }
    return true;
}

void factorTest(std::uint64_t blocks) {
    World w;
    startWorld(w, "factor");
    growChain(w, blocks);
    const std::uint64_t frontier = w.engine->chainFrontier().get_ui();
    std::size_t primes = 0;
    for (std::uint64_t n = 2; n <= frontier; ++n) {
        const auto f = ask<query::FactorAnswer>(w, query::FactorRequest{Integer(n)}, "factor " + std::to_string(n));
        std::map<std::uint64_t, std::uint64_t> got;
        for (const auto& [q, e] : f.factors) got[q.get_ui()] = e;
        require(got == trialFactors(n), "the factorization of " + std::to_string(n) + " from chain records");
        require(f.prime == isPrime(n), "prime or composite: " + std::to_string(n));
        for (const auto& s : f.steps) require(s.d > 1 && s.d < s.m && s.m % s.d == 0, "a recorded divisor divides");
        if (isPrime(n)) {
            ++primes;
            const auto c = ask<query::PrattAnswer>(w, query::PrattRequest{Integer(n)}, "pratt " + std::to_string(n));
            require(independentPratt(c, n), "the Pratt certificate of " + std::to_string(n) + " checks independently");
        } else {
            require(refused(w, query::PrattRequest{Integer(n)}), "no Pratt certificate for a composite");
        }
    }
    require(refused(w, query::FactorRequest{Integer(frontier + 1)}) && refused(w, query::FactorRequest{Integer(1)}),
            "refused above the frontier and below 2");
    std::cout << "index factor: PASS (" << checks << " checks, every integer up to " << frontier << ", " << primes
              << " Pratt certificates)\n";
    fs::remove_all(w.root);
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "";
        const std::uint64_t arg = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 0;
        if (mode == "codec") codecTest();
        else if (mode == "rebuild") rebuildTest(arg ? arg : 2000);
        else if (mode == "crash") crashTest();
        else if (mode == "factor") factorTest(arg ? arg : 400);
        else throw std::runtime_error("usage: primechain-next-index-tests codec | rebuild [blocks] | crash | factor [blocks]");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "index test failed: " << e.what() << '\n';
        return 1;
    }
}
