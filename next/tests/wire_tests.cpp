// Tests for PrimeChain Next A3.2 N1: the wire format (docs/wire-format.md).
// Usage: primechain-next-wire-tests unit | refusals | alloc | fuzz [seconds] | seeds DIR
//
// Links the shared library only (A3.2 rule 3): nothing here needs the validator's engine.
#include "primechain_next/bank_protocol.hpp"
#include "primechain_next/crypto.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/wire.hpp"

#include <gmp.h>
#include <malloc.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <new>
#include <random>
#include <stdexcept>

using namespace primechain::next;
using namespace primechain::next::wire;
using primechain::next::consensus::Certificate;
using primechain::next::consensus::Decision;
using primechain::next::consensus::InstanceId;
using primechain::next::consensus::Phase;
using primechain::next::consensus::Proposal;
using primechain::next::consensus::SyncRequest;
using primechain::next::consensus::Value;
using primechain::next::consensus::Vote;
namespace crypto = primechain::crypto;

// ---------------------------------------------------------------- allocation accounting
// Every heap allocation of the process (operator new and GMP's limbs) is counted, so a test can
// measure the peak a single decode adds.
namespace {
std::size_t g_live = 0, g_peak = 0;
inline void noteAlloc(void* p) {
    if (!p) return;
    g_live += malloc_usable_size(p);
    if (g_live > g_peak) g_peak = g_live;
}
inline void noteFree(void* p) {
    if (p) g_live -= malloc_usable_size(p);
}
void* gmpAlloc(std::size_t n) {
    void* p = std::malloc(n);
    if (!p) std::abort();
    noteAlloc(p);
    return p;
}
void* gmpRealloc(void* old, std::size_t, std::size_t n) {
    noteFree(old);
    void* p = std::realloc(old, n);
    if (!p) std::abort();
    noteAlloc(p);
    return p;
}
void gmpFree(void* p, std::size_t) {
    noteFree(p);
    std::free(p);
}
}  // namespace

void* operator new(std::size_t n) {
    void* p = std::malloc(n ? n : 1);
    if (!p) throw std::bad_alloc();
    noteAlloc(p);
    return p;
}
void operator delete(void* p) noexcept {
    noteFree(p);
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept {
    noteFree(p);
    std::free(p);
}

namespace {

std::size_t checks = 0;
void require(bool condition, const std::string& message) {
    ++checks;
    if (!condition) throw std::runtime_error("FAILED: " + message);
}

const std::string kNetwork = "primechain-next-wire-test";

// ---------------------------------------------------------------- keys and signature counting

struct Key {
    crypto::SignatureKeyPair pair;
    primechain::Address address;
};
Key newKey() {
    std::string error;
    auto pair = crypto::generateProtocolSignatureKeyPair(error);
    require(pair.has_value(), "key generation: " + error);
    return {*pair, crypto::addressFromProtocolPublicKey(pair->public_key)};
}
Bytes sign(const Key& k, const Bytes& payload) {
    std::string error;
    auto s = crypto::signProtocolMessage(k.pair.private_key, payload, error);
    require(s.has_value(), "signing: " + error);
    return *s;
}

std::size_t g_signature_checks = 0;  // every signature check made by the receiver below

consensus::Crypto countingCrypto() {
    consensus::Crypto c = consensus::mldsa();
    auto verify = c.verify;
    c.verify = [verify](const Bytes& key, const Bytes& payload, const Bytes& signature) {
        ++g_signature_checks;
        return verify(key, payload, signature);
    };
    return c;
}

Hash256 hashOf(int i) {
    Writer w;
    w.varint(static_cast<std::uint64_t>(i));
    return sha3(w.data());
}

struct World {
    Key miner = newKey(), wallet = newKey(), receiver = newKey();
    std::vector<Key> validators;
    std::vector<Bytes> keys;
    Hash256 set_digest = hashOf(77);
    consensus::Crypto crypto = countingCrypto();
    World() {
        for (int i = 0; i < 3; ++i) {
            validators.push_back(newKey());
            keys.push_back(validators.back().pair.public_key);
        }
    }
};

// ---------------------------------------------------------------- sample messages (one or more of every type)

RangeSubmission makeRange(const World& w) {
    RangeSubmission r;
    r.network_id = kNetwork;
    r.anchor = hashOf(1);
    r.start = 90;
    r.end = 96;
    for (int n = 90; n <= 96; ++n) r.divisors.emplace_back(n % 2 == 0 ? 2 : (n % 3 == 0 ? 3 : (n % 5 == 0 ? 5 : 7)));
    r.provider = w.miner.address;
    r.public_key = w.miner.pair.public_key;
    r.signature = sign(w.miner, rangeSigningPayload(r));
    return r;
}

PrimeSubmission makePrime(const World& w) {
    PrimeSubmission p;
    p.network_id = kNetwork;
    p.anchor = hashOf(1);
    p.prime = 97;
    p.witness = 5;
    p.factors = {2, 3};
    p.provider = w.miner.address;
    p.public_key = w.miner.pair.public_key;
    p.signature = sign(w.miner, primeSigningPayload(p));
    return p;
}

Transfer makeTransfer(const World& w, bool rings, const Bytes& memo = {}) {
    Transfer t;
    t.version = rings ? kTransferVersionRings : kVersion1;
    t.network_id = kNetwork;
    t.sender = w.wallet.address;
    t.inputs = {{Integer(7), Amount(10), rings ? 1u : 0u, rings ? 2u : 0u}};
    t.outputs = {{Integer(7), Amount(3), w.receiver.address, rings ? 1u : 0u, rings ? 2u : 0u},
                 {Integer(7), Amount(6), w.miner.address, rings ? 1u : 0u, rings ? 2u : 0u}};
    t.fee_asset = 7;
    t.fee = Amount(1);
    t.nonce = 1;
    t.memo = memo;  // T1-0
    t.public_key = w.wallet.pair.public_key;
    if (rings) {
        t.fee_ring = 1;
        t.fee_index = 2;
    }
    t.signature = sign(w.wallet, transferSigningPayload(t));
    return t;
}

GovernanceTx makeGovernance(const World& w, bool add) {
    GovernanceTx g;
    g.kind = GovernanceTxKind::Vote;
    g.proposal.network_id = kNetwork;
    if (add) {
        g.proposal.kind = GovernanceKind::ValidatorAdd;
        ValidatorRecord& v = g.proposal.validator;
        v.consensus_key = w.receiver.pair.public_key;
        v.payout_address = w.wallet.address;
        v.payout_key = w.wallet.pair.public_key;
        const Bytes payload = validatorBindingPayload(kNetwork, v);
        v.consensus_signature = sign(w.receiver, payload);
        v.payout_signature = sign(w.wallet, payload);
    } else {
        g.proposal.kind = GovernanceKind::ParamChange;
        g.proposal.changes = {{static_cast<std::uint32_t>(Param::MinFee), 1, 2}};
    }
    g.proposal.effective_height = 10;
    g.proposal.expiry_height = 20;
    g.proposal.sequence = 1;
    g.proposal.validator_set_digest = w.set_digest;
    g.signer_key = w.validators[0].pair.public_key;
    g.signature = sign(w.validators[0], governanceSigningPayload(g));
    return g;
}

Bytes quadCertificate() {
    QuadCertificate c;
    c.d = Integer(-4);
    c.factors = {{Integer(2), 2}};
    return encode(c);
}

RingReveal makeReveal() {
    RingReveal v;
    v.commit_height = 5;
    v.commit_index = 0;
    v.salt.assign(kRingSaltBytes, 0x5a);
    v.certificate = quadCertificate();
    return v;
}

RingCommit makeCommit(const World& w) {
    RingCommit c;
    c.network_id = kNetwork;
    c.discoverer = w.miner.address;
    const RingReveal v = makeReveal();
    c.commitment = ringCommitment(kNetwork, c.discoverer, v.salt, certificateHash(v.certificate_type, v.certificate_version, v.certificate));
    c.deposit_asset = 7;
    c.deposit = Amount(100000);
    c.nonce = 2;
    c.public_key = w.miner.pair.public_key;
    c.signature = sign(w.miner, ringCommitSigningPayload(c));
    return c;
}

RingPayee makePayee(const World& w) {
    RingPayee p;
    p.network_id = kNetwork;
    p.ring = 1;
    p.payee = w.receiver.address;
    p.nonce = 3;
    p.public_key = w.miner.pair.public_key;
    p.signature = sign(w.miner, ringPayeeSigningPayload(p));
    return p;
}

// M2: a note payment (signed by the miner).
NoteTx makeNoteTx(const World& w) {
    NoteTx n;
    n.network_id = kNetwork;
    n.kind = NoteKind::Pay;
    n.signer = w.miner.address;
    n.note = hashOf(7);
    n.money = {{Integer(97), Amount(500)}};
    n.fee_asset = Integer(97);
    n.fee = Amount(1);
    n.nonce = 4;
    n.public_key = w.miner.pair.public_key;
    n.signature = sign(w.miner, noteSigningPayload(n));
    return n;
}

BankTx makeBankTx(const World& w) {  // M3: a redemption
    BankTx b;
    b.network_id = kNetwork;
    b.kind = BankKind::Redeem;
    b.signer = w.miner.address;
    b.bank = hashOf(8);
    b.amount = Amount(200);
    b.payee = "pcx-payee";
    b.fee_asset = Integer(97);
    b.fee = Amount(1);
    b.nonce = 5;
    b.public_key = w.miner.pair.public_key;
    b.signature = sign(w.miner, bankSigningPayload(b));
    return b;
}

PuzzleTx makePuzzleTx(const World& w) {  // puzzles part 1: a commit
    PuzzleTx t;
    t.network_id = kNetwork;
    t.kind = PuzzleKind::Commit;
    t.puzzle = hashOf(11);
    t.solver = w.miner.address;
    t.commitment = hashOf(12);
    t.deposit_asset = Integer(97);
    t.deposit = Amount(10);
    t.nonce = 6;
    t.public_key = w.miner.pair.public_key;
    t.signature = sign(w.miner, puzzleSigningPayload(t));
    return t;
}

// Light mode: a PUZZLE_PAGE with an open puzzle and its largest list of commits.
PuzzlePage makePuzzlePage(const World& w) {
    PuzzlePage p;
    p.height = 104110;
    p.tip = hashOf(30);
    p.found = true;
    p.id = hashOf(31);
    p.puzzle.spec.p = Integer("18446744073709550147");
    p.puzzle.spec.witness = 2;
    p.puzzle.spec.factors = {Integer(2), Integer("9223372036854775073")};
    p.puzzle.spec.prize = Amount(5000000);
    p.puzzle.spec.deposit = Amount(100000);
    p.puzzle.spec.explanation = hashOf(32);
    p.puzzle.status = Puzzle::Status::Open;
    p.puzzle.target = Integer("426726358807351074");
    p.puzzle.opened = 81346;
    for (std::size_t i = 0; i < kMaxPuzzleCommits; ++i)
        p.puzzle.commits.push_back({104000 + i, i, w.miner.address, hashOf(static_cast<int>(40 + i % 100)), Integer(97), Amount(100000), i % 2 == 0});
    p.vault = Amount(5000000);
    p.more = true;
    return p;
}

// Check kind 2: a curve puzzle (the 256-bit anomalous curve of docs/puzzles-ec-check.md), solved.
PuzzlePage makeEcPuzzlePage(const World& w) {
    PuzzlePage p = makePuzzlePage(w);
    auto& z = p.puzzle.spec;
    z.check = kPuzzleEcLog;
    z.p = Integer("102023375298776671957018174170277098914593864365784421588779441013469492322003");
    z.a = Integer("76017448202274076495415632277754530443461728708577772676361493985104476739823");
    z.b = Integer("57256751170810767155923323859942041216013532327317135306597245095622158577466");
    z.gx = Integer("38862766290725261349603844621220571328032984664310854427722560011203577611585");
    z.gy = Integer("44506757282364173599361885939749146970832897260106421404635288628856539331000");
    z.n = z.p;
    z.n_witness = 5;
    z.n_factors = {Integer(2), Integer(3)};
    z.n_steps = {PrattStep{Integer(65537), Integer(3), {Integer(2)}}};
    p.puzzle.status = Puzzle::Status::Solved;
    p.puzzle.target = Integer("12345678901234567890123456789");
    p.puzzle.target_y = Integer("98765432109876543210987654321");
    p.puzzle.winner = w.miner.address;
    p.puzzle.answer = Integer("31415926535897932384626433832795");
    p.puzzle.commits.clear();
    p.more = false;
    return p;
}

// `coefficient_bytes` > 0 makes big generators (size tests).
RingWork makeWork(const World& w, std::size_t segments = 2, std::size_t coefficient_bytes = 0) {
    RingWork x;
    x.network_id = kNetwork;
    x.ring_id = hashOf(9);
    x.miner = w.miner.address;
    x.public_key = w.miner.pair.public_key;
    x.start = 101;
    Integer big = 1;
    if (coefficient_bytes) mpz_ui_pow_ui(big.get_mpz_t(), 256, coefficient_bytes - 1);
    for (std::size_t i = 0; i < segments; ++i) {
        Segment s;
        s.ring_id = x.ring_id;
        s.start = 101 + 12 * static_cast<long>(i);
        s.rows = {RowType::Inert, RowType::Split, RowType::Ramified};
        s.generators = {{coefficient_bytes ? big : Integer(3), Integer(-2)}, {Integer(5), Integer(0)}};
        x.segments.push_back(s);
    }
    x.signature = sign(w.miner, ringWorkSigningPayload(x));
    return x;
}

RingBatch makeBatch(const RingWork& work) {
    RingBatch b;
    b.network_id = kNetwork;
    b.open_height = 6;
    b.previous_main = hashOf(5);
    RingBlock block;
    block.ring = 1;
    block.previous = hashOf(4);
    block.start = 101;
    RingGroup g;
    g.miner = work.miner;
    g.work_hash = ringWorkHash(work);
    for (auto s : work.segments) {  // as a decoder returns them: ring ID and start come from the ring record
        s.ring_id = {};
        s.start = 0;
        g.segments.push_back(s);
    }
    block.groups.push_back(g);
    b.blocks.push_back(block);
    b.reveals.push_back(makeReveal());
    return b;
}

Certificate makeCertificate(const World& w, InstanceId id, std::uint64_t round, const Hash256& value) {
    Certificate c;
    c.id = id;
    c.round = round;
    c.value = value;
    c.signers = {0};
    for (std::uint32_t i = 0; i < w.validators.size(); ++i) {
        c.signers[0] |= static_cast<std::uint8_t>(1u << i);
        const Vote v{id, round, Phase::Precommit, value, i, {}};
        c.signatures.push_back(sign(w.validators[i], voteSigningPayload(kNetwork, w.set_digest, v)));
    }
    return c;
}

Value rangeValue(const World& w, bool previous) {
    Value v;
    v.kind = Value::Kind::Range;
    v.range = makeRange(w);
    if (previous) v.previous = makeCertificate(w, {6, 0}, 1, hashOf(60));
    return v;
}

Value primeValue(const World& w) {
    Value v;
    v.kind = Value::Kind::Prime;
    v.prime = makePrime(w);
    v.contents.transfers = {makeTransfer(w, false), makeTransfer(w, true, Bytes{'m', 'e', 'm', 'o'})};
    v.contents.governance = {makeGovernance(w, false)};
    v.contents.ring_commits = {makeCommit(w)};
    v.contents.ring_payees = {makePayee(w)};
    v.contents.header_hash = hashOf(61);
    v.previous = makeCertificate(w, {6, 1}, 0, hashOf(62));
    return v;
}

// Cash step 3: a buy and a refresh as wallets submit them, and a prime value with a spend whose proof
// rides beside it (not hashed).
CashTx makeCashBuy(const World& w) {
    CashTx t;
    t.network_id = kNetwork;
    t.kind = CashTxKind::Buy;
    t.buyer = w.miner.address;
    t.series = 1;
    t.denomination = 1000;
    t.leaves = {CashDigest{1, 2, 3, 4, 5, 6, 7, 8}, CashDigest{2013265920u, 0, 0, 0, 0, 0, 0, 9}};
    t.money = {{Integer(181), Amount(2000)}};
    t.fee_asset = Integer(181);
    t.fee = Amount(1);
    t.nonce = 7;
    t.public_key = w.miner.pair.public_key;
    t.signature = sign(w.miner, cashSigningPayload(t));
    return t;
}
CashTx makeCashRefresh(const Bytes& proof) {
    CashTx t;
    t.network_id = kNetwork;
    t.kind = CashTxKind::Refresh;
    for (std::size_t i = 0; i < t.public_values.size(); ++i) t.public_values[i] = static_cast<std::uint32_t>(i * 40000000u % 2013265921u);
    t.public_values[45] = 0;
    t.proof_hash = sha3(proof);
    return t;
}
Bytes cashProof() { return Bytes(1500, 0x5c); }

Value cashValue(const World& w) {
    Value v = primeValue(w);
    v.contents.cash = {makeCashBuy(w), makeCashRefresh(cashProof())};
    v.contents.cash_proofs = {cashProof()};
    v.contents.signers = {5};
    v.tip = makeCertificate(w, {6, 0}, 0, hashOf(64));
    return v;
}

Value ringValue(const World& w, bool dropped) {
    Value v;
    v.kind = Value::Kind::RingBatch;
    const RingWork work = makeWork(w);
    v.ring.batch = makeBatch(work);
    v.ring.works = {work};
    v.previous = makeCertificate(w, {6, 2}, 0, hashOf(63));
    return dropped ? consensus::withoutWorks(v) : v;
}

Proposal makeProposal(const World& w, Value value, std::int64_t valid_round) {
    Proposal p;
    p.id = {7, 0};
    p.round = 2;
    p.valid_round = valid_round;
    p.value = std::move(value);
    p.proposer = 1;
    p.signature = sign(w.validators[1], proposalSigningPayload(kNetwork, w.set_digest, p));
    return p;
}

Vote makeVote(const World& w, bool nil) {
    Vote v;
    v.id = {7, 0};
    v.round = 2;
    v.phase = nil ? Phase::Prevote : Phase::Precommit;
    if (!nil) v.value = hashOf(70);
    v.signer = 2;
    v.signature = sign(w.validators[2], voteSigningPayload(kNetwork, w.set_digest, v));
    return v;
}

Decision makeDecision(const World& w, Value value) {
    Decision d;
    d.id = {7, 3};
    d.value = std::move(value);
    d.certificate = makeCertificate(w, d.id, 1, consensus::valueHash(d.value));
    return d;
}

Block makeBlock(const World& w, std::uint64_t height) {
    Block b;
    b.header.network_id = kNetwork;
    b.header.height = height;
    b.header.previous_hash = hashOf(100 + static_cast<int>(height));
    b.header.prime = 97;
    b.header.policy_digest = hashOf(2);
    b.header.state_root = hashOf(3);
    AcceptedRange r;
    r.provider = w.miner.address;
    r.accepted_start = 90;
    r.end = 96;
    r.submission_hash = hashOf(11);
    r.divisors = makeRange(w).divisors;
    b.ranges = {r};
    b.new_keys = {{w.miner.address, w.miner.pair.public_key}};
    b.transfers = {makeTransfer(w, false)};
    b.governance = {makeGovernance(w, false)};
    b.prime = AcceptedPrime{kVersion1, Integer(97), Integer(5), {Integer(2), Integer(3)}, {}, w.miner.address, hashOf(12)};
    b.ring_commits = {makeCommit(w)};
    b.ring_payees = {makePayee(w)};
    return b;
}

BlocksChunk makeChunk(const World& w) {
    BlocksChunk c;
    c.from_height = 40;
    for (std::uint64_t h = 40; h < 42; ++h) {
        ChainItem item;
        item.block = makeBlock(w, h);
        if (h == 41) item.ring_batch = makeBatch(makeWork(w));
        // A3.2 N4: the seal of the prime decision (h, 2); height 40 is served without one.
        if (h == 41) item.seal = consensus::Seal{makeCertificate(w, {h, 2}, 0, hashOf(200 + static_cast<int>(h))), makePrime(w),
                                                 makeCertificate(w, {h, 1}, 0, hashOf(100 + static_cast<int>(h))),
                                                 makeCertificate(w, {h - 1, 1}, 0, hashOf(150 + static_cast<int>(h)))};
        c.items.push_back(std::move(item));
    }
    return c;
}

struct Sample {
    std::string name;
    Message message;
};

std::vector<Sample> samples(const World& w) {
    std::vector<Sample> s;
    s.push_back({"proposal range (first instance)", makeProposal(w, rangeValue(w, false), -1)});
    s.push_back({"proposal range", makeProposal(w, rangeValue(w, true), 1)});
    s.push_back({"proposal prime", makeProposal(w, primeValue(w), -1)});
    s.push_back({"proposal ring batch", makeProposal(w, ringValue(w, false), 0)});
    s.push_back({"proposal prime with cash and its proofs", makeProposal(w, cashValue(w), -1)});
    s.push_back({"vote nil", makeVote(w, true)});
    s.push_back({"vote", makeVote(w, false)});
    s.push_back({"decision range", makeDecision(w, rangeValue(w, true))});
    s.push_back({"decision prime", makeDecision(w, primeValue(w))});
    s.push_back({"decision ring batch (logged form)", makeDecision(w, ringValue(w, true))});
    s.push_back({"decision ring batch (with works)", makeDecision(w, ringValue(w, false))});
    s.push_back({"sync request", SyncRequest{{12, 3}}});
    s.push_back({"blocks request", BlocksRequest{40, 2}});
    s.push_back({"blocks chunk", makeChunk(w)});
    s.push_back({"blocks chunk (empty)", BlocksChunk{99, {}}});
    s.push_back({"range", makeRange(w)});
    s.push_back({"prime", makePrime(w)});
    s.push_back({"transfer v1", makeTransfer(w, false)});
    s.push_back({"transfer v2", makeTransfer(w, true)});
    // T1-0: a memo (signed, after the fee); the largest one the decoders take (kMaxMemoBytes).
    s.push_back({"transfer v1 with memo", makeTransfer(w, false, Bytes{'i', 'n', 'v', '-', '4', '2'})});
    s.push_back({"transfer v2, largest memo", makeTransfer(w, true, Bytes(kMaxMemoBytes, 0xff))});
    s.push_back({"governance param change", makeGovernance(w, false)});
    s.push_back({"governance validator add", makeGovernance(w, true)});
    s.push_back({"ring commit", makeCommit(w)});
    s.push_back({"ring payee", makePayee(w)});
    s.push_back({"note", makeNoteTx(w)});
    s.push_back({"bank", makeBankTx(w)});
    s.push_back({"puzzle", makePuzzleTx(w)});
    s.push_back({"cash buy", CashSubmission{makeCashBuy(w), {}}});
    s.push_back({"cash refresh with its proof", CashSubmission{makeCashRefresh(cashProof()), cashProof()}});
    s.push_back({"cash request, kinds", CashRequest{CashQuery::Kinds, 0, 0, 0, {}}});
    s.push_back({"cash request, leaves", CashRequest{CashQuery::Leaves, 1, 1000, 4096, {}}});
    s.push_back({"cash request, nullifier", CashRequest{CashQuery::Nullifier, 0, 0, 0, CashDigest{9, 8, 7, 6, 5, 4, 3, 2}}});
    {
        CashPage kinds{41, hashOf(35), CashQuery::Kinds, {}, {}, false, true};
        for (std::size_t i = 0; i < kCashPageKinds; ++i)
            kinds.kinds.push_back({static_cast<std::uint32_t>(i + 1), 1000, CashRole::Value, 5, 2, i == 3, Amount(3000),
                                   std::vector<CashDigest>(kCashRecentRoots, CashDigest{2013265920u, 1, 2, 3, 4, 5, 6, 7})});
        s.push_back({"cash page, kinds (largest)", kinds});
        CashPage leaves{41, hashOf(36), CashQuery::Leaves, {}, std::vector<CashDigest>(kCashPageLeaves, CashDigest{1, 1, 1, 1, 1, 1, 1, 1}), false, false};
        s.push_back({"cash page, leaves (largest)", leaves});
        s.push_back({"cash page, nullifier", CashPage{41, hashOf(37), CashQuery::Nullifier, {}, {}, true, false}});
    }
    s.push_back({"ring reveal", makeReveal()});
    s.push_back({"ring work", makeWork(w)});
    s.push_back({"status request", StatusRequest{}});
    s.push_back({"status", Status{kWireVersion, hashOf(20), 41, hashOf(21), {42, 1}, 3, "5277843abcde", Integer(181), Integer(170)}});
    s.push_back({"submission result", SubmissionResult{hashOf(22), ResultCode::Refused, "nonce is not ahead"}});
    // A3.2 N2: the validator-link handshake.
    s.push_back({"hello", Hello{kWireVersion, kNetwork, hashOf(23), "abb27af", w.keys[0], hashOf(24)}});
    s.push_back({"auth", Auth{Bytes(3309, 0x5a)}});
    // A3.2 N3 (proposed): the account query of the public port.
    s.push_back({"account request", AccountRequest{"PCaddress-of-a-wallet"}});
    s.push_back({"account page request", AccountPageRequest{"PCaddress-of-a-wallet", AccountCursor{3, Integer(181), 1}}});
    // Light mode: the puzzles on the public port, one per answer.
    s.push_back({"puzzle request", PuzzleRequest{hashOf(33)}});
    s.push_back({"puzzle request, first", PuzzleRequest{}});
    s.push_back({"puzzle page", makePuzzlePage(w)});
    s.push_back({"puzzle page, curve", makeEcPuzzlePage(w)});
    s.push_back({"puzzle page, none", PuzzlePage{41, hashOf(34), false, {}, {}, {}, false}});
    // the largest legal page request: a 256-byte address and a cursor at a 64-byte prime
    s.push_back({"account page request, largest", AccountPageRequest{std::string(256, 'a'),
                                                                     AccountCursor{UINT64_MAX, (Integer(1) << 511) + 1, UINT32_MAX}}});
    {
        Account a{"PCaddress-of-a-wallet", 41, hashOf(25), 7, true, false, {}};
        a.holdings.push_back({0, Integer(181), 0, Amount(499999)});
        a.holdings.push_back({3, Integer(181), 1, Amount(12)});
        s.push_back({"account", a});
        Account full{"PCfull", 41, hashOf(26), 0, false, true, {}};
        for (std::size_t i = 0; i < kMaxHoldings; ++i)
            full.holdings.push_back({UINT64_MAX, (Integer(1) << 511) + Integer(i), UINT32_MAX, Amount::fromRaw(~u128(0))});
        s.push_back({"account, largest", full});
    }
    return s;
}

// ---------------------------------------------------------------- the receiver: decode, then check signatures

const ParameterValues& params() {
    static const ParameterValues v = defaultParameters();
    return v;
}

std::uint8_t sideFor(Type t) {
    const std::uint8_t sides = typeInfo(static_cast<std::uint8_t>(t))->sides;
    for (std::uint8_t s : {kValidatorLink, kPublicPort, kBlockFiles})
        if (sides & s) return s;
    return kValidatorLink;
}

Context contextFor(Type t) { return makeContext(kNetwork, sideFor(t), params()); }

bool verifyCert(const World& w, const Certificate& c) {
    return consensus::verifyCertificate(c, w.keys, w.set_digest, kNetwork, w.crypto);
}

// Every signature a receiver would check for this message (counted in g_signature_checks).
bool verifySignatures(const World& w, const Message& m) {
    auto key = [&](const Bytes& k, const Bytes& payload, const Bytes& sig) { return w.crypto.verify(k, payload, sig); };
    return std::visit(
        [&](const auto& x) -> bool {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_same_v<T, Proposal>) {
                if (x.proposer >= w.keys.size()) return false;
                return key(w.keys[x.proposer], proposalSigningPayload(kNetwork, w.set_digest, x), x.signature) &&
                       (!x.value.previous || verifyCert(w, *x.value.previous));
            } else if constexpr (std::is_same_v<T, Vote>) {
                return x.signer < w.keys.size() && key(w.keys[x.signer], voteSigningPayload(kNetwork, w.set_digest, x), x.signature);
            } else if constexpr (std::is_same_v<T, Decision>) {
                return x.certificate.value == consensus::valueHash(x.value) && verifyCert(w, x.certificate);
            } else if constexpr (std::is_same_v<T, BlocksChunk>) {
                bool ok = true;
                for (const auto& item : x.items)
                    if (item.seal)
                        ok = verifyCert(w, item.seal->certificate) && (!item.seal->previous || verifyCert(w, *item.seal->previous)) &&
                             key(item.seal->prime.public_key, primeSigningPayload(item.seal->prime), item.seal->prime.signature) && ok;
                return ok;
            } else if constexpr (std::is_same_v<T, RangeSubmission>) {
                return key(x.public_key, rangeSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, PrimeSubmission>) {
                return key(x.public_key, primeSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, Transfer>) {
                return key(x.public_key, transferSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, GovernanceTx>) {
                return key(x.signer_key, governanceSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, RingCommit>) {
                return key(x.public_key, ringCommitSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, RingPayee>) {
                return key(x.public_key, ringPayeeSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, RingWork>) {
                return key(x.public_key, ringWorkSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, NoteTx>) {
                return key(x.public_key, noteSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, BankTx>) {
                return key(x.public_key, bankSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, PuzzleTx>) {
                return x.kind != PuzzleKind::Commit || key(x.public_key, puzzleSigningPayload(x), x.signature);
            } else if constexpr (std::is_same_v<T, CashSubmission>) {  // a spend is bound by its proof, not a signature
                return x.tx.kind != CashTxKind::Buy || key(x.tx.public_key, cashSigningPayload(x.tx), x.tx.signature);
            } else {
                return true;  // unsigned: requests, status, results, reveals (matched to their commit)
            }
        },
        m);
}

bool isSigned(Type t);
// A cash spend carries no signature (its proof binds it); a cash buy does.
bool isSignedMessage(const Message& m) {
    if (const auto* c = std::get_if<CashSubmission>(&m)) return c->tx.kind == CashTxKind::Buy;
    return isSigned(typeOf(m));
}

bool isSigned(Type t) {
    switch (t) {
    case Type::SyncRequest: case Type::BlocksRequest: case Type::BlocksChunk: case Type::RingReveal:
    case Type::StatusRequest: case Type::Status: case Type::SubmissionResult: case Type::AccountRequest: case Type::Account: case Type::AccountPageRequest:
    case Type::PuzzleRequest: case Type::PuzzlePage: case Type::CashRequest: case Type::CashPage:
    case Type::Hello: case Type::Auth: return false;  // AUTH is checked against both HELLOs of its link (N2)
    default: return true;
    }
}

// A receiver: the codec first, signatures only for a frame the codec accepted.
struct Outcome {
    Refusal refusal{Refusal::None};
    bool signatures_ok{false};
    std::size_t signature_checks{0};
    Message message;
};
Outcome receive(const World& w, const Bytes& frame, const Context& context) {
    Outcome o;
    std::string error;
    const std::size_t before = g_signature_checks;
    o.refusal = decodeFrame(frame, context, o.message, error);
    require(g_signature_checks == before, "the codec checks no signature");
    if (o.refusal == Refusal::None) o.signatures_ok = verifySignatures(w, o.message);
    o.signature_checks = g_signature_checks - before;
    return o;
}

Bytes frameOf(const Message& m, const Context& c) {
    Bytes out;
    std::string error;
    require(encodeFrame(m, c, out, error), "encode frame: " + error);
    return out;
}

void putLength(Bytes& frame, std::uint32_t length) {
    for (int i = 0; i < 4; ++i) frame[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(length >> (24 - 8 * i));
}

// ---------------------------------------------------------------- unit: table and round trips

void unitTest() {
    require(checkParameters(defaultParameters()).empty(), "default parameters valid: " + checkParameters(defaultParameters()));
    // The table: one entry per message alternative, unique numbers, every type on some side.
    std::map<std::uint8_t, int> numbers;
    for (const auto& t : typeTable()) {
        require(++numbers[static_cast<std::uint8_t>(t.type)] == 1, std::string("type number unique: ") + t.name);
        require(t.sides != 0 && (t.sides & ~(kValidatorLink | kPublicPort | kBlockFiles | kLocalQuery | kBankService)) == 0, std::string("sides: ") + t.name);
        // The bank protocol's types (80-90) are on the bank side only, and no other type is.
        const bool bank = static_cast<std::uint8_t>(t.type) >= kFirstBankType && static_cast<std::uint8_t>(t.type) <= kLastBankType;
        require(bank == (t.sides == kBankService) && (bank || !(t.sides & kBankService)), std::string("bank side only: ") + t.name);
        // T1a: the query socket's types (53-64) are local only, and on no other side (index_tests `codec`).
        const bool local = isLocalQueryType(static_cast<std::uint8_t>(t.type));
        require(local == ((t.sides & kLocalQuery) != 0) && (!local || t.sides == kLocalQuery), std::string("local only: ") + t.name);
    }
    require(typeTable().size() == std::variant_size_v<Message> + static_cast<std::size_t>(kLastQueryType - kFirstQueryType + 1) + 4 +  // + PUZZLES (69), SUPPLY (74), GOVERNANCE (75), SUMMARY (76)
                                      static_cast<std::size_t>(kLastBankType - kFirstBankType + 1),
            "one table entry per message type (and per query-socket and bank-protocol type)");
    // Rule 7: consensus messages only on validator links; submissions on the public port.
    for (Type t : {Type::Proposal, Type::Vote, Type::Decision, Type::SyncRequest})
        require(typeInfo(static_cast<std::uint8_t>(t))->sides == kValidatorLink, "consensus on validator links only");
    for (Type t : {Type::Range, Type::Prime, Type::Transfer, Type::Governance, Type::RingCommit, Type::RingPayee,
                   Type::RingReveal, Type::RingWork})
        require(typeInfo(static_cast<std::uint8_t>(t))->sides & kPublicPort, "submissions on the public port");
    // Limits from parameters.
    const Context pub = makeContext(kNetwork, kPublicPort, params());
    const Context val = makeContext(kNetwork, kValidatorLink, params());
    require(pub.limits.body[static_cast<std::uint8_t>(Type::Transfer)] == 256u * 1024, "transfer limit is parameter 15");
    require(pub.limits.body[static_cast<std::uint8_t>(Type::RingWork)] == 256u * 1024, "ring work limit is parameter 34");
    require(pub.limits.body[static_cast<std::uint8_t>(Type::RingReveal)] == 256u * 1024 + 512, "reveal limit is parameter 29 + 512");
    require(val.limits.body[static_cast<std::uint8_t>(Type::Proposal)] == 16u << 20, "proposal limit is parameter 72");
    require(pub.limits.max_body == 256u * 1024 + 512, "public port: largest frame is a reveal");
    require(val.limits.max_body == 16u << 20, "validator link: largest frame is parameter 72");
    {
        ParameterValues v = params();
        v[static_cast<std::uint32_t>(Param::MessageBytes)] = 4096;
        require(makeContext(kNetwork, kPublicPort, v).limits.body[static_cast<std::uint8_t>(Type::Range)] == 4096,
                "a voted limit is the one in force");
        v[static_cast<std::uint32_t>(Param::ValidatorMessageBytes)] = 1u << 20;
        require(checkParameters(v).empty(), "1 MB holds a single-item ring-batch proposal at the default [35], [34]");
        v[static_cast<std::uint32_t>(Param::RingBatchBytes)] = 1u << 20;
        require(!checkParameters(v).empty(), "parameter 72 must hold a single-item ring-batch proposal");
    }
    require(networkTag(kNetwork) != networkTag(kNetwork + "x"), "network tags differ");

    World w;
    std::map<Type, int> seen;
    for (const auto& s : samples(w)) {
        const Type type = typeOf(s.message);
        ++seen[type];
        const Context c = contextFor(type);
        const Bytes frame = frameOf(s.message, c);
        require(frame.size() >= kHeaderBytes && frame[4] == kWireVersion && frame[13] == static_cast<std::uint8_t>(type),
                "frame header: " + s.name);
        const Outcome o = receive(w, frame, c);
        require(o.refusal == Refusal::None, "round trip decodes: " + s.name + " (" + refusalName(o.refusal) + ")");
        require(typeOf(o.message) == type, "same type back: " + s.name);
        require(frameOf(o.message, c) == frame, "same bytes back: " + s.name);
        require(o.signatures_ok, "signatures still verify after transport: " + s.name);
        require(!isSignedMessage(s.message) || o.signature_checks > 0 || type == Type::BlocksChunk, "signatures were checked: " + s.name);
        // The objects the signatures and hashes are made of come back unchanged.
        std::visit(
            [&](const auto& got) {
                using T = std::decay_t<decltype(got)>;
                const T& sent = std::get<T>(s.message);
                if constexpr (std::is_same_v<T, Proposal>) {
                    require(consensus::valueHash(got.value) == consensus::valueHash(sent.value) &&
                                got.value.ring_works_dropped == sent.value.ring_works_dropped &&
                                got.value.ring.works == sent.value.ring.works && got.valid_round == sent.valid_round,
                            "proposal value: " + s.name);
                } else if constexpr (std::is_same_v<T, Decision>) {
                    require(consensus::valueHash(got.value) == consensus::valueHash(sent.value) &&
                                got.value.ring_works_dropped == sent.value.ring_works_dropped &&
                                got.value.ring_work_hashes == sent.value.ring_work_hashes &&
                                got.value.ring.works == sent.value.ring.works && got.id == sent.id,
                            "decision value: " + s.name);
                } else if constexpr (std::is_same_v<T, Vote>) {
                    require(got.value == sent.value && got.phase == sent.phase && got.signer == sent.signer, "vote: " + s.name);
                } else if constexpr (std::is_same_v<T, RingWork> || std::is_same_v<T, RingReveal> ||
                                     std::is_same_v<T, Status> || std::is_same_v<T, SubmissionResult> ||
                                     std::is_same_v<T, AccountRequest> || std::is_same_v<T, Account> ||
                                     std::is_same_v<T, AccountPageRequest> || std::is_same_v<T, PuzzleRequest> ||
                                     std::is_same_v<T, PuzzlePage> || std::is_same_v<T, BlocksRequest>) {
                    require(got == sent, "equal after transport: " + s.name);
                } else if constexpr (std::is_same_v<T, BlocksChunk>) {
                    require(got.items.size() == sent.items.size() && got.from_height == sent.from_height, "chunk: " + s.name);
                    for (std::size_t i = 0; i < got.items.size(); ++i)
                        require(blockHash(got.items[i].block.header) == blockHash(sent.items[i].block.header) &&
                                    encode(got.items[i].block) == encode(sent.items[i].block) &&
                                    got.items[i].ring_batch.has_value() == sent.items[i].ring_batch.has_value(),
                                "chunk item: " + s.name);
                } else {
                    require(encodeBody(Message(got)) == encodeBody(Message(sent)), "canonical body: " + s.name);
                }
            },
            o.message);
    }
    for (const auto& t : typeTable())
        if (t.sides != kLocalQuery && t.sides != kBankService) require(seen[t.type] > 0, std::string("a sample of every type: ") + t.name);

    // Big but legal: a RING_WORK just under parameter 34 passes on the public port; one over it is
    // refused by its sender and, from the header alone, by its receiver.
    {
        const Context pubc = makeContext(kNetwork, kPublicPort, params());
        const RingWork big = makeWork(w, 60, 4000);  // 60 segments, 4,000-byte coefficients: ~240 KB
        const Bytes frame = frameOf(big, pubc);
        require(frame.size() > 200000 && frame.size() < 256 * 1024 + kHeaderBytes, "big ring work size");
        require(receive(w, frame, pubc).refusal == Refusal::None, "big ring work accepted");
        const RingWork huge = makeWork(w, 80, 4000);  // ~320 KB
        Bytes out;
        std::string error;
        require(!encodeFrame(huge, pubc, out, error), "an oversized message is not framed by its sender");
        // A proposal carrying it is fine on a validator link (parameter 72).
        Value v;
        v.kind = Value::Kind::RingBatch;
        v.ring.batch = makeBatch(huge);
        v.ring.works = {huge};
        const Context valc = makeContext(kNetwork, kValidatorLink, params());
        const Bytes pf = frameOf(makeProposal(w, v, -1), valc);
        require(receive(w, pf, valc).refusal == Refusal::None, "big ring-batch proposal on a validator link");
    }
    // A3.2 N2: parameter 8 bounds a prime value's lists when decoding (refused from the count).
    {
        ParameterValues v = params();
        v[static_cast<std::uint32_t>(Param::TransfersPerBlock)] = 1;  // the sample has 2 transfers
        const Context small = makeContext(kNetwork, kValidatorLink, v);
        const Bytes pf = frameOf(makeProposal(w, primeValue(w), -1), contextFor(Type::Proposal));
        require(receive(w, pf, small).refusal == Refusal::BadBody, "a prime value over parameter 8 is refused");
        v[static_cast<std::uint32_t>(Param::TransfersPerBlock)] = 2;
        require(receive(w, pf, makeContext(kNetwork, kValidatorLink, v)).refusal == Refusal::None, "at parameter 8 it passes");
    }
    std::cout << "wire unit: PASS (" << checks << " checks, " << typeTable().size() << " types, "
              << samples(w).size() << " samples)\n";
}

// ---------------------------------------------------------------- refusals

void refusalTest() {
    World w;
    const auto all = samples(w);
    std::map<Refusal, std::size_t> counts;
    std::size_t corrupted_decoded = 0, corrupted_signed_refused = 0, cases = 0;
    auto refused = [&](const Bytes& frame, const Context& c, const std::string& what, Refusal expect = Refusal::None) {
        const Outcome o = receive(w, frame, c);
        ++cases;
        ++counts[o.refusal];
        require(o.refusal != Refusal::None, "refused: " + what);
        require(o.signature_checks == 0, "refused before any signature check: " + what);
        if (expect != Refusal::None)
            require(o.refusal == expect, what + ": expected " + refusalName(expect) + ", got " + refusalName(o.refusal));
    };
    for (const auto& s : all) {
        const Type type = typeOf(s.message);
        const Context c = contextFor(type);
        const Bytes frame = frameOf(s.message, c);
        const std::size_t body = frame.size() - kHeaderBytes;
        // Truncated: every prefix of the frame (the length says more is coming).
        const std::size_t step = frame.size() > 20000 ? 7 : 1;
        for (std::size_t n = 0; n < frame.size(); n += (n < 64 ? 1 : step))
            refused(Bytes(frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(n)), c, "prefix of " + s.name);
        // Truncated body with a consistent length: every strict prefix of the body is not a message.
        for (std::size_t n = 0; n < body; n += (n < 64 ? 1 : step)) {
            Bytes f(frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(kHeaderBytes + n));
            putLength(f, static_cast<std::uint32_t>(kHeaderTail + n));
            refused(f, c, "body prefix of " + s.name, Refusal::BadBody);
        }
        // Trailing bytes after the frame, and inside the body (length extended).
        {
            Bytes f = frame;
            f.push_back(0);
            refused(f, c, "trailing byte after " + s.name, Refusal::TrailingBytes);
            putLength(f, static_cast<std::uint32_t>(kHeaderTail + body + 1));
            if (body + 1 <= c.limits.body[static_cast<std::uint8_t>(type)]) refused(f, c, "trailing byte in body of " + s.name, Refusal::BadBody);
        }
        // Wrong version, network, side; unknown type.
        for (int version : {0, 2, 255}) {
            Bytes f = frame;
            f[4] = static_cast<std::uint8_t>(version);
            refused(f, c, "version " + std::to_string(version) + ": " + s.name, Refusal::BadVersion);
        }
        {
            Bytes f = frame;
            f[5] ^= 1;
            refused(f, c, "network tag: " + s.name, Refusal::WrongNetwork);
            const Context other = makeContext(kNetwork + "-other", c.side, params());
            refused(frame, other, "other network: " + s.name, Refusal::WrongNetwork);
        }
        for (std::uint8_t side : {kValidatorLink, kPublicPort, kBlockFiles})
            if (!(typeInfo(static_cast<std::uint8_t>(type))->sides & side))
                refused(frame, makeContext(kNetwork, side, params()), "wrong side: " + s.name, Refusal::WrongSide);
        // Oversized: a header announcing one byte more than the type's limit is refused from the
        // header alone (14 bytes; no body is read or allocated).
        {
            const std::uint32_t limit = c.limits.body[static_cast<std::uint8_t>(type)];
            Bytes header(frame.begin(), frame.begin() + kHeaderBytes);
            putLength(header, static_cast<std::uint32_t>(kHeaderTail + limit + 1));
            Header h;
            const Refusal r = checkHeader(header.data(), c, h);
            require(r == Refusal::Oversized, "oversized from the header: " + s.name);
            refused(header, c, "oversized header only: " + s.name, Refusal::Oversized);
            putLength(header, 0xffffffffu);
            std::uint32_t length = 0;
            require(checkLength(header.data(), c, length) == Refusal::Oversized, "oversized from the length alone: " + s.name);
            putLength(header, 3);
            require(checkLength(header.data(), c, length) == Refusal::BadLength, "length below the header: " + s.name);
        }
        // Corrupted: every byte changed (and a sample of bit flips). Each such frame is refused by the
        // codec with no signature check, or it decodes to another canonical message (exactly these
        // bytes) whose signature then fails, for a signed type.
        const std::size_t cstep = frame.size() > 20000 ? 13 : 1;
        for (std::size_t i = 0; i < frame.size(); i += cstep)
            for (std::uint8_t flip : {std::uint8_t(0xff), std::uint8_t(1u << (i % 8))}) {
                Bytes f = frame;
                f[i] ^= flip;
                const Outcome o = receive(w, f, c);
                ++cases;
                if (o.refusal != Refusal::None) {
                    ++counts[o.refusal];
                    require(o.signature_checks == 0, "corrupted frame refused before any signature check: " + s.name);
                    continue;
                }
                ++corrupted_decoded;
                require(frameOf(o.message, c) == f, "a decoded corrupted frame is canonical: " + s.name + " at byte " + std::to_string(i) + " flip " + std::to_string(flip) + " of " + std::to_string(frame.size()));
                if (isSignedMessage(o.message)) {
                    require(!o.signatures_ok, "a corrupted signed message fails its signature: " + s.name + " byte " + std::to_string(i));
                    ++corrupted_signed_refused;
                }
            }
    }
    // Unknown types, on every side.
    for (int t = 0; t < 256; ++t) {
        if (typeInfo(static_cast<std::uint8_t>(t))) continue;
        for (std::uint8_t side : {kValidatorLink, kPublicPort, kBlockFiles}) {
            const Context c = makeContext(kNetwork, side, params());
            Bytes f = frameOf(StatusRequest{}, c);
            f[13] = static_cast<std::uint8_t>(t);
            refused(f, c, "unknown type " + std::to_string(t), Refusal::UnknownType);
        }
    }
    // Inner network IDs: a correct frame tag around a body for another network.
    {
        RangeSubmission r = makeRange(w);
        r.network_id = "elsewhere";
        const Context c = makeContext(kNetwork, kPublicPort, params());
        Bytes f = frameOf(r, c);
        refused(f, c, "range for another network", Refusal::WrongNetwork);
        Transfer t = makeTransfer(w, false);
        t.network_id = "elsewhere";
        Value v = primeValue(w);
        v.contents.transfers.push_back(t);
        const Context vc = makeContext(kNetwork, kValidatorLink, params());
        refused(frameOf(makeProposal(w, v, -1), vc), vc, "proposal with a transfer for another network", Refusal::WrongNetwork);
    }
    // Works that do not match the value's hashes.
    {
        const Context vc = makeContext(kNetwork, kValidatorLink, params());
        Value v = ringValue(w, false);
        Proposal p = makeProposal(w, v, -1);
        Bytes good = frameOf(p, vc);
        p.value.ring.works[0] = makeWork(w, 3);  // the value bytes still name the old work's hash...
        Writer body;
        body.varint(p.id.h);
        body.varint(p.id.k);
        body.varint(p.round);
        body.varint(0);
        body.varint(p.proposer);
        body.bytes(p.signature);
        body.bytes(consensus::encode(v));  // ...the original value
        body.u8(1);
        body.varint(1);
        body.bytes(encode(p.value.ring.works[0]));  // with another work attached
        Bytes f(good.begin(), good.begin() + kHeaderBytes);
        f.insert(f.end(), body.data().begin(), body.data().end());
        putLength(f, static_cast<std::uint32_t>(kHeaderTail + body.data().size()));
        refused(f, vc, "attached work does not match its hash", Refusal::BadBody);
    }
    std::cout << "wire refusals: PASS (" << checks << " checks, " << cases << " frames; refused:";
    for (const auto& [r, n] : counts)
        if (r != Refusal::None) std::cout << " " << refusalName(r) << " " << n;
    std::cout << "; " << corrupted_decoded << " corrupted frames decoded, " << corrupted_signed_refused
              << " of them refused by their signature, the rest unsigned)\n";
}

// ---------------------------------------------------------------- allocation

std::size_t peakDecode(const Bytes& frame, const Context& c, Refusal& refusal) {
    Message m;
    std::string error;
    const std::size_t base = g_live;
    g_peak = g_live;
    refusal = decodeFrame(frame, c, m, error);
    return g_peak - base;
}

Bytes rawFrame(Type type, const Bytes& body, const Context& c) {
    Bytes f;
    const std::uint32_t length = static_cast<std::uint32_t>(kHeaderTail + body.size());
    for (int s = 24; s >= 0; s -= 8) f.push_back(static_cast<std::uint8_t>(length >> s));
    f.push_back(kWireVersion);
    f.insert(f.end(), c.tag.begin(), c.tag.end());
    f.push_back(static_cast<std::uint8_t>(type));
    f.insert(f.end(), body.begin(), body.end());
    return f;
}

void allocTest() {
    mp_set_memory_functions(gmpAlloc, gmpRealloc, gmpFree);
    World w;
    const Context pub = makeContext(kNetwork, kPublicPort, params());
    const Context val = makeContext(kNetwork, kValidatorLink, params());
    // 1. Count bombs: a small body claiming a huge list. Nothing is allocated for the claim.
    struct Bomb {
        std::string name;
        Type type;
        Bytes body;
    };
    std::vector<Bomb> bombs;
    auto big = std::uint64_t(1) << 20;
    {
        Writer t;  // transfer: tag, version, network, sender, then 2^20 inputs
        const Bytes enc = encode(makeTransfer(w, false));
        Reader probe(enc, 64);
        std::uint64_t tag = 0;
        probe.varint(tag);
        t.varint(tag);
        t.varint(1);
        t.text(kNetwork);
        t.text(w.wallet.address);
        t.varint(big);
        bombs.push_back({"transfer inputs", Type::Transfer, t.data()});
        Writer t2;
        t2.varint(tag);
        t2.varint(1);
        t2.text(kNetwork);
        t2.text(w.wallet.address);
        t2.varint(0);
        t2.varint(big);
        bombs.push_back({"transfer outputs", Type::Transfer, t2.data()});
    }
    {
        Bytes enc = encode(makeRange(w));  // cut after the divisor count and claim 1,024 divisors
        RangeSubmission r = makeRange(w);
        r.divisors.clear();
        Bytes e = encode(r);
        // the count byte follows the end integer; locate it as the first difference from enc
        std::size_t i = 0;
        while (i < e.size() && e[i] == enc[i]) ++i;
        Bytes body(e.begin(), e.begin() + static_cast<std::ptrdiff_t>(i));
        Writer c;
        c.varint(1024);
        body.insert(body.end(), c.data().begin(), c.data().end());
        bombs.push_back({"range divisors", Type::Range, body});
    }
    {
        Writer b;  // a blocks chunk claiming 2^20 items
        b.varint(1);
        b.varint(big);
        bombs.push_back({"chunk items", Type::BlocksChunk, b.data()});
        Writer v;  // a decision whose certificate claims 2^20 signatures
        v.text("primechain-next/consensus-certificate");
        v.varint(7);
        v.varint(3);
        v.varint(1);
        v.hash(hashOf(1));
        v.bytes(Bytes(1u << 17, 0xff));  // bitmap of 2^20 signers
        v.varint(big);
        Writer d;
        d.varint(7);
        d.varint(3);
        d.bytes(consensus::encode(rangeValue(w, false)));
        d.u8(0);
        d.bytes(v.data());
        bombs.push_back({"certificate signatures", Type::Decision, d.data()});
        Writer pv;  // a prime value claiming 2^20 transfers
        pv.text("primechain-next/consensus-value");
        pv.u8(2);
        pv.bytes(encode(makePrime(w)));
        pv.varint(big);
        Writer p;
        p.varint(7);
        p.varint(0);
        p.varint(0);
        p.varint(0);
        p.varint(0);
        p.bytes({});
        p.bytes(pv.data());
        bombs.push_back({"value transfers", Type::Proposal, p.data()});
        Block blk = makeBlock(w, 1);  // a block claiming 2^20 ranges
        blk.ranges.clear();
        blk.new_keys.clear();
        blk.transfers.clear();
        blk.governance.clear();
        blk.prime.reset();
        blk.ring_commits.clear();
        blk.ring_payees.clear();
        Bytes e = encode(blk);
        Bytes head(e.begin(), e.end() - 7);  // header, then: ranges count (0) ... -> replace from the ranges count on
        Writer bc;
        bc.varint(1);
        bc.varint(1);
        Writer cnt;
        cnt.varint(1u << 20);
        head.insert(head.end(), cnt.data().begin(), cnt.data().end());
        bc.bytes(head);
        bombs.push_back({"block ranges", Type::BlocksChunk, bc.data()});
    }
    for (const auto& b : bombs) {
        const Context& c = typeInfo(static_cast<std::uint8_t>(b.type))->sides & kPublicPort ? pub : val;
        const Bytes f = rawFrame(b.type, b.body, c);
        Refusal r;
        const std::size_t peak = peakDecode(f, c, r);
        require(r != Refusal::None, "count bomb refused: " + b.name);
        require(peak <= 4 * f.size() + 4096, "count bomb allocates no more than the bytes received: " + b.name + " (" +
                                                 std::to_string(peak) + " bytes for a " + std::to_string(f.size()) + "-byte frame)");
        std::cout << "  count bomb " << b.name << ": " << f.size() << "-byte frame, refused (" << refusalName(r)
                  << "), peak " << peak << " bytes\n";
    }
    // 2. Valid samples: decode peak against the frame and its limit.
    double worst = 0;
    for (const auto& s : samples(w)) {
        const Type type = typeOf(s.message);
        const Context c = contextFor(type);
        const Bytes f = frameOf(s.message, c);
        Refusal r;
        const std::size_t peak = peakDecode(f, c, r);
        require(r == Refusal::None, "sample decodes: " + s.name);
        // ACCOUNT (A3.2 N3) is a reply only a wallet decodes: its densest sample (1,000 holdings of the
        // largest fields) takes a little more than its encoding, bounded at 4 times the frame. The
        // largest ACCOUNT_PAGE_REQUEST is a small frame whose 64-byte cursor prime GMP allocates in
        // limbs, a few hundred bytes over its limit; it too stays within 4 times the frame.
        require(peak <= c.limits.body[static_cast<std::uint8_t>(type)] + kHeaderBytes || type == Type::StatusRequest ||
                    ((type == Type::Account || type == Type::AccountPageRequest) && peak <= 4 * f.size()),
                "decode stays within the frame limit: " + s.name + " (" + std::to_string(peak) + " bytes)");
        worst = std::max(worst, double(peak) / double(f.size()));
    }
    std::cout << "  samples: worst decode peak " << worst << "x the frame size\n";
    // 3. Dense frames: the largest legal frames made of the smallest elements (the decoder's worst
    // ratio of memory to bytes). Reported; the bound checked is a fixed factor of the frame.
    {
        Writer t;
        const Bytes enc = encode(makeTransfer(w, false));
        Reader probe(enc, 64);
        std::uint64_t tag = 0;
        probe.varint(tag);
        t.varint(tag);
        t.varint(1);
        t.text(kNetwork);
        t.text("");
        t.varint(0);
        const std::size_t outputs = (256 * 1024 - 64) / 3;
        t.varint(outputs);
        for (std::size_t i = 0; i < outputs; ++i) {
            t.integer(Integer(0));
            t.amount(Amount(0));
            t.text("");
        }
        t.integer(Integer(0));
        t.amount(Amount(0));
        t.bytes({});  // T1-0: the memo (empty)
        t.varint(1);
        t.bytes({});
        t.bytes({});
        const Bytes f = rawFrame(Type::Transfer, t.data(), pub);
        require(f.size() <= pub.limits.body[static_cast<std::uint8_t>(Type::Transfer)] + kHeaderBytes, "dense transfer fits");
        Refusal r;
        const std::size_t peak = peakDecode(f, pub, r);
        require(r == Refusal::None, std::string("dense transfer decodes: ") + refusalName(r));
        const double ratio = double(peak) / double(f.size());
        std::cout << "  dense transfer (" << outputs << " empty outputs): " << f.size() << "-byte frame, decode peak "
                  << peak << " bytes (" << ratio << "x)\n";
        require(ratio < 128, "decode memory is a bounded multiple of the frame");
    }
    {
        // A dense RING_WORK: 256 KB of minimal segments (4 bytes each on the wire, ~100 in memory).
        Writer x;
        x.varint(1);
        x.text(kNetwork);
        x.hash(hashOf(9));
        x.text("");
        x.integer(Integer(0));
        const std::size_t n = std::min<std::size_t>(65536, (256 * 1024 - 128) / 4);
        x.varint(n);
        for (std::size_t i = 0; i < n; ++i) {
            x.integer(Integer(0));
            x.varint(1);
            x.u8(0);
            x.varint(0);
        }
        x.bytes({});
        x.bytes({});
        const Bytes f = rawFrame(Type::RingWork, x.data(), pub);
        Refusal r;
        const std::size_t peak = peakDecode(f, pub, r);
        require(r == Refusal::None, std::string("dense ring work decodes: ") + refusalName(r));
        const double ratio = double(peak) / double(f.size());
        std::cout << "  dense ring work (" << n << " one-row segments): " << f.size() << "-byte frame, decode peak " << peak
                  << " bytes (" << ratio << "x)\n";
        require(ratio < 128, "decode memory is a bounded multiple of the frame (ring work)");
    }
    {
        // A dense block chunk: one block of minimal transfers (validator side). A3.2 N2: parameter 8
        // (10,000) bounds the count; 1 MB of them (~50,000) is refused from the count, and the cap
        // itself is measured.
        Writer tx;
        const Bytes enc = encode(makeTransfer(w, false));
        Reader probe(enc, 64);
        std::uint64_t tag = 0;
        probe.varint(tag);
        tx.varint(tag);
        tx.varint(1);
        tx.text("");
        tx.text("");
        tx.varint(0);
        tx.varint(0);
        tx.integer(Integer(0));
        tx.amount(Amount(0));
        tx.bytes({});  // T1-0: the memo (empty)
        tx.varint(1);
        tx.bytes({});
        tx.bytes({});
        Block blk = makeBlock(w, 1);
        blk.ranges.clear();
        blk.new_keys.clear();
        blk.transfers.clear();
        blk.governance.clear();
        blk.ring_commits.clear();
        blk.ring_payees.clear();
        blk.prime.reset();
        Bytes e = encode(blk);  // ... ranges 0, keys 0, transfers 0, governance 0, prime 0, commits 0, payees 0
        Bytes head(e.begin(), e.end() - 7);
        Writer rest;
        rest.varint(0);
        rest.varint(0);
        const std::size_t cap = static_cast<std::size_t>(params().at(static_cast<std::uint32_t>(Param::TransfersPerBlock)));
        const Bytes head_copy = head;
        auto chunkOf = [&](std::size_t count) {
            Bytes h = head_copy;
            Writer rs;
            rs.varint(0);
            rs.varint(0);
            rs.varint(count);
            for (std::size_t i = 0; i < count; ++i) rs.bytes(tx.data());
            rs.varint(0);
            rs.u8(0);
            rs.varint(0);
            rs.varint(0);
            h.insert(h.end(), rs.data().begin(), rs.data().end());
            Writer c;
            c.varint(1);
            c.varint(1);
            c.bytes(h);
            c.u8(0);
            c.varint(0);
            return c.data();
        };
        {
            const Context blocks = makeContext(kNetwork, kBlockFiles, params());
            const std::size_t over = (1u << 20) / (tx.data().size() + 1);
            const Bytes f = rawFrame(Type::BlocksChunk, chunkOf(over), blocks);
            Refusal r;
            const std::size_t peak = peakDecode(f, blocks, r);
            std::cout << "  block of " << over << " minimal transfers (above [8] = " << cap << "): " << refusalName(r)
                      << ", decode peak " << peak << " bytes\n";
            require(r == Refusal::BadBody && peak <= 3 * f.size(), "a block over parameter 8 is refused from its count (the body and the block copied, nothing decoded)");
        }
        const std::size_t n = cap;
        rest.varint(n);
        for (std::size_t i = 0; i < n; ++i) rest.bytes(tx.data());
        rest.varint(0);
        rest.u8(0);
        rest.varint(0);
        rest.varint(0);
        head.insert(head.end(), rest.data().begin(), rest.data().end());
        Writer bc;
        bc.varint(1);
        bc.varint(1);
        bc.bytes(head);
        bc.u8(0);
        bc.varint(0);
        const Context blocks = makeContext(kNetwork, kBlockFiles, params());
        const Bytes f = rawFrame(Type::BlocksChunk, bc.data(), blocks);
        Refusal r;
        const std::size_t peak = peakDecode(f, blocks, r);
        // The block itself is not valid (empty network ID inside its transfers is only checked by the
        // engine); what matters is that it decodes and what that costs.
        std::cout << "  dense block chunk (" << n << " minimal transfers): " << f.size() << "-byte frame, "
                  << refusalName(r) << ", decode peak " << peak << " bytes (" << double(peak) / double(f.size()) << "x)\n";
        require(r == Refusal::None, std::string("dense block decodes: ") + refusalName(r));
        require(double(peak) / double(f.size()) < 128, "decode memory is a bounded multiple of the frame (block)");
        // A3.2 N2: the densest a block can decode to under the caps. Its transfers, governance, ring-commit
        // and ring-payee lists hold at most [8] each; its ranges at most [73] with [3] divisors each. The
        // ranges are the largest part: [73] x [3] minimal divisors.
        Block ranges = makeBlock(w, 1);
        ranges.transfers.clear();
        ranges.governance.clear();
        ranges.ring_commits.clear();
        ranges.ring_payees.clear();
        AcceptedRange dense = ranges.ranges.front();
        dense.divisors.assign(1024, Integer(2));
        const std::size_t max_ranges = static_cast<std::size_t>(params().at(static_cast<std::uint32_t>(Param::RangesPerBlock)));
        ranges.ranges.assign(max_ranges, dense);
        BlocksChunk rc;
        rc.from_height = ranges.header.height;
        rc.items.push_back({ranges, std::nullopt, {}});
        const Context chain = makeContext(kNetwork, kBlockFiles, params());
        const Bytes rf = frameOf(rc, chain);
        Refusal rr;
        const std::size_t rpeak = peakDecode(rf, chain, rr);
        std::cout << "  block of " << max_ranges << " ranges x 1,024 minimal divisors ([73] x [3]): " << rf.size()
                  << "-byte frame, " << refusalName(rr) << ", decode peak " << rpeak << " bytes ("
                  << double(rpeak) / double(rf.size()) << "x)\n";
        require(rr == Refusal::None, "the densest range block decodes");
        ranges.ranges.push_back(dense);
        BlocksChunk over;
        over.from_height = ranges.header.height;
        over.items.push_back({ranges, std::nullopt, {}});
        Writer ob;
        ob.raw(encodeBody(over));
        const Bytes of = rawFrame(Type::BlocksChunk, ob.data(), chain);
        require(peakDecode(of, chain, rr) <= 3 * of.size() && rr == Refusal::BadBody,
                "a block over parameter 73 is refused from its count");
    }
    // 4. Streaming: the body buffer is allocated only after the header has passed, and is at most the limit.
    {
        Bytes header = rawFrame(Type::Proposal, {}, val);
        putLength(header, 0x7fffffff);
        std::uint32_t length = 0;
        const std::size_t base = g_live;
        g_peak = g_live;
        const Refusal r = checkLength(header.data(), val, length);
        const std::size_t used = g_peak - base;
        Header h;
        g_peak = g_live;
        const Refusal rh = checkHeader(header.data(), val, h);
        const std::size_t used_header = g_peak - base;
        require(r == Refusal::Oversized && rh == Refusal::Oversized, "2 GB length refused from the header");
        require(used == 0 && used_header == 0, "nothing allocated to refuse a length");
    }
    std::cout << "wire alloc: PASS (" << checks << " checks)\n";
}

// ---------------------------------------------------------------- fuzz

void fuzzTest(std::uint64_t seconds) {
    mp_set_memory_functions(gmpAlloc, gmpRealloc, gmpFree);
    World w;
    std::vector<std::pair<Bytes, Context>> corpus;
    for (const auto& s : samples(w)) {
        const Context c = contextFor(typeOf(s.message));
        corpus.push_back({frameOf(s.message, c), c});
    }
    const std::vector<Context> contexts = {makeContext(kNetwork, kValidatorLink, params()),
                                           makeContext(kNetwork, kPublicPort, params()),
                                           makeContext(kNetwork, kBlockFiles, params())};
    std::mt19937_64 rng(20261129);
    auto pick = [&](std::size_t n) { return static_cast<std::size_t>(rng() % n); };
    const auto start = std::chrono::steady_clock::now();
    std::uint64_t frames = 0, accepted = 0, accepted_signed_ok = 0, sig_checks = 0;
    std::map<Refusal, std::uint64_t> counts;
    double worst_ratio = 0;
    std::size_t worst_peak = 0;
    while (std::chrono::steady_clock::now() - start < std::chrono::seconds(seconds)) {
        for (int batch = 0; batch < 64; ++batch) {
            Bytes f;
            Context c = contexts[pick(3)];
            const int mode = static_cast<int>(pick(10));
            if (mode < 2) {  // random bytes, sometimes behind a plausible header
                const std::size_t n = pick(4) == 0 ? pick(70000) : pick(600);
                f.resize(n);
                for (auto& b : f) b = static_cast<std::uint8_t>(rng());
                if (mode == 1 && n >= kHeaderBytes) {
                    const auto& t = typeTable()[pick(typeTable().size())];
                    putLength(f, static_cast<std::uint32_t>(n - kLengthBytes));
                    f[4] = kWireVersion;
                    std::copy(c.tag.begin(), c.tag.end(), f.begin() + 5);
                    f[13] = static_cast<std::uint8_t>(t.type);
                }
            } else {  // mutations of a valid frame, mostly keeping its length consistent
                const auto& [base, bc] = corpus[pick(corpus.size())];
                f = base;
                c = pick(8) ? bc : c;
                const int edits = 1 + static_cast<int>(pick(pick(4) == 0 ? 32 : 4));
                for (int e = 0; e < edits && !f.empty(); ++e) {
                    const std::size_t at = kHeaderBytes <= f.size() && pick(10) ? kHeaderBytes + pick(f.size() - kHeaderBytes + 1)
                                                                               : pick(f.size() + 1);
                    switch (pick(6)) {
                    case 0: if (at < f.size()) f[at] = static_cast<std::uint8_t>(rng()); break;
                    case 1: if (at < f.size()) f[at] ^= static_cast<std::uint8_t>(1u << pick(8)); break;
                    case 2: f.insert(f.begin() + static_cast<std::ptrdiff_t>(at), static_cast<std::uint8_t>(rng())); break;
                    case 3: if (at < f.size()) f.erase(f.begin() + static_cast<std::ptrdiff_t>(at)); break;
                    case 4: f.resize(at); break;
                    case 5: {  // splice a piece of another frame
                        const Bytes& other = corpus[pick(corpus.size())].first;
                        const std::size_t from = pick(other.size()), len = pick(std::min<std::size_t>(64, other.size() - from) + 1);
                        f.insert(f.begin() + static_cast<std::ptrdiff_t>(std::min(at, f.size())), other.begin() + static_cast<std::ptrdiff_t>(from),
                                 other.begin() + static_cast<std::ptrdiff_t>(from + len));
                        break;
                    }
                    }
                }
                if (f.size() >= kLengthBytes && pick(5)) putLength(f, static_cast<std::uint32_t>(f.size() - kLengthBytes));
            }
            ++frames;
            Message m;
            std::string error;
            const std::size_t before = g_signature_checks;
            const std::size_t base_live = g_live;
            g_peak = g_live;
            const Refusal r = decodeFrame(f, c, m, error);
            const std::size_t peak = g_peak - base_live;
            require(g_signature_checks == before, "the codec checks no signature (fuzz)");
            ++counts[r];
            if (!f.empty()) {
                worst_ratio = std::max(worst_ratio, double(peak) / double(f.size()));
                worst_peak = std::max(worst_peak, peak);
            }
            require(peak <= 128 * f.size() + 65536, "fuzz: decode memory bounded by the frame (" + std::to_string(peak) + " for " +
                                                       std::to_string(f.size()) + " bytes, type " +
                                                        std::to_string(f.size() > 13 ? f[13] : 0) + ", " + refusalName(r) + ")");
            if (r != Refusal::None) continue;
            ++accepted;
            // Canonical: an accepted frame is exactly the encoding of what it decoded to.
            Bytes again;
            require(encodeFrame(m, c, again, error) && again == f, "fuzz: an accepted frame re-encodes to itself");
            const std::size_t sb = g_signature_checks;
            if (verifySignatures(w, m) && isSignedMessage(m)) {
                // Only an unchanged message (or one changed only where no signature reaches) verifies.
                bool known = false;
                for (const auto& [base, bc] : corpus) known |= base == f;
                if (!known) {
                    const Type t = typeOf(m);
                    // A blocks chunk carries signed certificates over unsigned blocks; not counted here.
                    require(t == Type::BlocksChunk, "fuzz: a mutated signed message verified");
                }
                ++accepted_signed_ok;
            }
            sig_checks += g_signature_checks - sb;
        }
    }
    std::cout << "wire fuzz: PASS (" << seconds << " s, " << frames << " frames, " << accepted << " accepted (canonical), "
              << accepted_signed_ok << " with valid signatures (unmutated), " << sig_checks
              << " signature checks, all after decoding; worst decode peak " << worst_peak << " bytes, " << worst_ratio
              << "x a frame; refused:";
    for (const auto& [r, n] : counts)
        if (r != Refusal::None) std::cout << " " << refusalName(r) << " " << n;
    std::cout << ")\n";
}

// ---------------------------------------------------------------- seeds for decode_fuzz

// One file per sample: the frame on its own side, and the model objects it carries, each behind the
// target byte decode_fuzz.cpp reads first.
void writeSeeds(const std::string& dir) {
    World w;
    int n = 0;
    auto put = [&](std::uint8_t target, const Bytes& body) {
        Bytes f{target};
        f.insert(f.end(), body.begin(), body.end());
        std::ofstream(dir + "/seed-" + std::to_string(n++), std::ios::binary)
            .write(reinterpret_cast<const char*>(f.data()), static_cast<std::streamsize>(f.size()));
    };
    for (const auto& s : samples(w)) {
        const std::uint8_t side = sideFor(typeOf(s.message));
        const std::uint8_t target = side & kPublicPort ? 0 : side & kBlockFiles ? 1 : side & kValidatorLink ? 2 : 3;
        put(target, frameOf(s.message, contextFor(typeOf(s.message))));
        std::visit([&](const auto& x) {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_same_v<T, Transfer>) put(5, encode(x));
            else if constexpr (std::is_same_v<T, PrimeSubmission>) put(6, encode(x));
            else if constexpr (std::is_same_v<T, RangeSubmission>) put(7, encode(x));
            else if constexpr (std::is_same_v<T, GovernanceTx>) put(8, encode(x));
            else if constexpr (std::is_same_v<T, NoteTx>) put(9, encode(x));
            else if constexpr (std::is_same_v<T, BankTx>) put(10, encode(x));
            else if constexpr (std::is_same_v<T, BlocksChunk>)
                for (const auto& item : x.items) put(4, encode(item.block));
        }, s.message);
    }
    std::cout << "wrote " << n << " seeds to " << dir << "\n";
}

}  // namespace

// ---------------------------------------------------------------- the bank protocol (bank_protocol.hpp)

void bankTest() {
    namespace bp = primechain::next::bankproto;
    const Key service = newKey(), other = newKey();
    require(addressOfKey(service.pair.public_key) == service.address, "the service key's address");
    Hash256 bank{};
    bank[0] = 7;
    bp::FxQuote q{kNetwork, bank, kFxBtc, kFxCustomerBuys, Amount(50'500'000), Amount(100'000), 120, service.address, service.pair.public_key, {}};
    q.signature = sign(service, bp::quotePayload(q));
    bp::Hello hello{kNetwork, bank, service.pair.public_key, bp::kProtocolVersion, {"prices", "quote"}, 100, {}, {}};
    hello.challenge[3] = 9;
    hello.signature = sign(service, bp::signingPayload(hello));
    bp::Prices prices{kNetwork, bank, 100, 140, {{kFxBtc, Amount(49'500'000'000), Amount(50'500'000'000), Amount(1'000'000), Amount(500'000)}}, {}};
    prices.signature = sign(service, bp::signingPayload(prices));
    bp::OrderAck ack{kNetwork, bank, {}, bp::quoteId(q), "pchy3_customer", "tb1qexamplerefundaddress", "tb1qexampledepositaddress", Amount(100'000), 130, {}};
    ack.order[1] = 1;
    ack.signature = sign(service, bp::signingPayload(ack));
    bp::OrderStatus status{kNetwork, bank, ack.order, "paid", "f00d", {}, 131, {}};
    status.signature = sign(service, bp::signingPayload(status));
    const std::vector<bp::Message> all = {bp::HelloRequest{hello.challenge}, hello, bp::PricesRequest{}, prices,
                                          bp::QuoteRequest{kFxBtc, kFxCustomerBuys, Amount{}, Amount(100'000)}, bp::QuoteAnswer{q},
                                          bp::FxOrder{bp::encodeQuote(q), "pcpq1_customer", "tb1qcustomer"}, ack,
                                          bp::OrderStatusRequest{ack.order}, status, bp::Refused{84, "the bank does not sell BTC now"}};
    const Context bankc = makeContext(kNetwork, kBankService, params()), pub = makeContext(kNetwork, kPublicPort, params());
    const Context val = makeContext(kNetwork, kValidatorLink, params());
    for (const auto& m : all) {
        Bytes f;
        std::string error;
        require(bp::frame(m, kNetwork, f, error), "bank frame: " + error);
        Header h;
        require(checkHeader(f.data(), bankc, h) == Refusal::None, "a bank frame on the bank side");
        require(checkHeader(f.data(), pub, h) == Refusal::WrongSide && checkHeader(f.data(), val, h) == Refusal::WrongSide,
                "never on a validator's ports");
        bp::Message back;
        require(bp::decodeBody(bp::typeOf(m), Bytes(f.begin() + kHeaderBytes, f.end()), back, error) && back == m,
                "bank message round trip: " + error);
        Bytes longer(f.begin() + kHeaderBytes, f.end());
        longer.push_back(0);
        require(!bp::decodeBody(bp::typeOf(m), longer, back, error), "trailing bytes refused");
    }
    // Signatures: each signed answer verifies with the service key, and fails after a change or with another key.
    require(verifyWithKey(service.pair.public_key, bp::signingPayload(hello), hello.signature) &&
                verifyWithKey(service.pair.public_key, bp::signingPayload(prices), prices.signature) &&
                verifyWithKey(service.pair.public_key, bp::signingPayload(ack), ack.signature) &&
                verifyWithKey(service.pair.public_key, bp::signingPayload(status), status.signature),
            "signed answers verify");
    auto changed = prices;
    changed.lines[0].bank_sells = Amount(40'000'000'000);
    require(!verifyWithKey(service.pair.public_key, bp::signingPayload(changed), changed.signature), "a changed price fails");
    require(!verifyWithKey(other.pair.public_key, bp::signingPayload(hello), hello.signature), "another key fails");
    auto wrong_challenge = hello;
    wrong_challenge.challenge[3] = 10;
    require(!verifyWithKey(service.pair.public_key, bp::signingPayload(wrong_challenge), hello.signature), "a replayed hello fails");
    // A quote: decoding checks its signature; its ID is the hash of its encoding.
    bp::FxQuote back;
    std::string error;
    require(bp::decodeQuote(bp::encodeQuote(q), back, error) && back == q && bp::quoteId(back) == sha3(bp::encodeQuote(q)), "quote: " + error);
    auto forged = q;
    forged.primes = Amount(1);
    require(!bp::decodeQuote(bp::encodeQuote(forged), back, error), "a forged quote is refused");
    forged = q;
    forged.signer = other.address;
    forged.key = other.pair.public_key;
    forged.signature = sign(other, bp::quotePayload(forged));
    require(bp::decodeQuote(bp::encodeQuote(forged), back, error) && back.key != service.pair.public_key,
            "a quote signed by another key decodes, but names that key (the wallet checks it against the record)");
    std::cout << "bank protocol: PASS (" << all.size() << " message types round trip; signatures, replays, forgeries, sides)\n";
}

int main(int argc, char** argv) {
    const std::string mode = argc > 1 ? argv[1] : "";
    const std::uint64_t arg = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 0;
    try {
        if (mode == "unit") unitTest();
        else if (mode == "refusals") refusalTest();
        else if (mode == "alloc") allocTest();
        else if (mode == "fuzz") fuzzTest(arg ? arg : 60);
        else if (mode == "seeds" && argc > 2) writeSeeds(argv[2]);
        else if (mode == "bank") bankTest();
        else {
            std::cerr << "usage: primechain-next-wire-tests unit|refusals|alloc|fuzz [seconds] | seeds DIR\n";
            return 2;
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    return 0;
}
