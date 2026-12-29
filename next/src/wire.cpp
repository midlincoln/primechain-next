// A3.2 N1: the wire format. See wire.hpp and docs/wire-format.md.
#include "primechain_next/wire.hpp"

#include "primechain_next/merkle.hpp"

#include <stdexcept>
#include <type_traits>

namespace primechain::next::wire {

namespace {

using consensus::Certificate;
using consensus::Decision;
using consensus::Proposal;
using consensus::SyncRequest;
using consensus::Value;
using consensus::Vote;

constexpr std::uint8_t kAll = kValidatorLink | kPublicPort | kBlockFiles;
constexpr std::uint8_t kSubmission = kValidatorLink | kPublicPort;  // validators relay submissions
constexpr std::uint8_t kChain = kValidatorLink | kBlockFiles;

// Fixed bounds of the small fixed-shape bodies: a varint is at most 10 bytes, a hash 32.
constexpr std::uint32_t kVarint = 10;
constexpr std::uint32_t kVoteBytes = 3 * kVarint + 1 + 1 + 32 + kVarint + kVarint + 8192;  // signature <= 8,192 (Limits)
constexpr std::uint32_t kMaxBuild = 64;
constexpr std::uint32_t kMaxReason = 256;
constexpr std::uint32_t kMaxMainInteger = 64;  // Limits::max_integer_bytes
constexpr std::uint32_t kStatusBytes = 5 * kVarint + 2 * 32 + kVarint + kMaxBuild + 2 * (kVarint + kMaxMainInteger);
constexpr std::uint32_t kResultBytes = 32 + 1 + kVarint + kMaxReason;
constexpr std::uint32_t kMaxNetworkId = 256;   // Limits::max_text
constexpr std::uint32_t kMaxKey = 4096;        // Limits::max_key_bytes
constexpr std::uint32_t kMaxSignature = 8192;  // Limits::max_signature_bytes
constexpr std::uint32_t kHelloBytes = kVarint + (2 + kMaxNetworkId) + 32 + (1 + kMaxBuild) + (2 + kMaxKey) + 32;
constexpr std::uint32_t kAuthBytes = 2 + kMaxSignature;
constexpr std::uint32_t kAccountRequestBytes = 2 + kMaxNetworkId;
constexpr std::uint32_t kAccountPageRequestBytes = kAccountRequestBytes + kVarint + (kVarint + kMaxMainInteger) + kVarint;
constexpr std::uint32_t kHoldingBytes = kVarint + (kVarint + kMaxMainInteger) + kVarint + 19;  // amount: 128-bit varint
constexpr std::uint32_t kAccountBytes = (2 + kMaxNetworkId) + kVarint + 32 + kVarint + 1 + 1 + kVarint + kVarint +
                                        static_cast<std::uint32_t>(kMaxHoldings) * kHoldingBytes;
// T1a: the query socket (query.hpp: kMaxRequestBytes, kMaxAnswerBytes and kMaxReasonBytes).
constexpr std::uint32_t kQueryRequestBytes = 1024;
constexpr std::uint32_t kQueryAnswerBytes = (4u << 20) + 1;  // the request's type, then up to 4 MB
constexpr std::uint32_t kQueryRefusedBytes = 1 + 2 + kMaxReason;

const std::vector<TypeInfo> kTypes = {
    {Type::Proposal, "PROPOSAL", kValidatorLink, LimitSource::ValidatorMessageBytes, 0},
    {Type::Vote, "VOTE", kValidatorLink, LimitSource::Fixed, kVoteBytes},
    {Type::Decision, "DECISION", kValidatorLink, LimitSource::ValidatorMessageBytes, 0},
    {Type::SyncRequest, "SYNC_REQUEST", kValidatorLink, LimitSource::Fixed, 2 * kVarint},
    {Type::Hello, "HELLO", kValidatorLink, LimitSource::Fixed, kHelloBytes},
    {Type::Auth, "AUTH", kValidatorLink, LimitSource::Fixed, kAuthBytes},
    {Type::BlocksRequest, "BLOCKS_REQUEST", kChain, LimitSource::Fixed, 2 * kVarint},
    {Type::BlocksChunk, "BLOCKS_CHUNK", kChain, LimitSource::ChunkBytes, 0},
    {Type::Range, "RANGE", kSubmission, LimitSource::MessageBytes, 0},
    {Type::Prime, "PRIME", kSubmission, LimitSource::MessageBytes, 0},
    {Type::Transfer, "TRANSFER", kSubmission, LimitSource::MessageBytes, 0},
    {Type::Governance, "GOVERNANCE", kSubmission, LimitSource::MessageBytes, 0},
    {Type::RingCommit, "RING_COMMIT", kSubmission, LimitSource::MessageBytes, 0},
    {Type::RingPayee, "RING_PAYEE", kSubmission, LimitSource::MessageBytes, 0},
    {Type::RingReveal, "RING_REVEAL", kSubmission, LimitSource::RevealBytes, 0},
    {Type::RingWork, "RING_WORK", kSubmission, LimitSource::MiningMessageBytes, 0},
    {Type::Note, "NOTE", kSubmission, LimitSource::MessageBytes, 0},
    {Type::Bank, "BANK", kSubmission, LimitSource::MessageBytes, 0},
    {Type::Puzzle, "PUZZLE", kSubmission, LimitSource::MessageBytes, 0},
    {Type::Cash, "CASH", kSubmission, LimitSource::MessageBytes, 0},
    {Type::StatusRequest, "STATUS_REQUEST", kAll, LimitSource::Fixed, 0},
    {Type::Status, "STATUS", kAll, LimitSource::Fixed, kStatusBytes},
    {Type::SubmissionResult, "SUBMISSION_RESULT", kSubmission, LimitSource::Fixed, kResultBytes},
    {Type::AccountRequest, "ACCOUNT_REQUEST", kPublicPort, LimitSource::Fixed, kAccountRequestBytes},
    {Type::Account, "ACCOUNT", kPublicPort, LimitSource::Fixed, kAccountBytes},
    {Type::AccountPageRequest, "ACCOUNT_PAGE_REQUEST", kPublicPort, LimitSource::Fixed, kAccountPageRequestBytes},
    {Type::PuzzleRequest, "PUZZLE_REQUEST", kPublicPort, LimitSource::Fixed, 32},
    {Type::PuzzlePage, "PUZZLE_PAGE", kPublicPort, LimitSource::Fixed, static_cast<std::uint32_t>(kPuzzlePageBytes)},
    {Type::CashRequest, "CASH_REQUEST", kPublicPort, LimitSource::Fixed, 64},
    {Type::CashPage, "CASH_PAGE", kPublicPort, LimitSource::Fixed, static_cast<std::uint32_t>(kCashPageBytes)},
    // T1a: the local query socket only (query.hpp); every other side refuses them from the header.
    {Type::HistoryRequest, "HISTORY_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::ItemRequest, "ITEM_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::BlockRequest, "BLOCK_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::LatestRequest, "LATEST_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::RewardsRequest, "REWARDS_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::PoolRequest, "POOL_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::FactorRequest, "FACTOR_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::PrattRequest, "PRATT_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::ValidatorsRequest, "VALIDATORS_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::QueryStatusRequest, "QUERY_STATUS_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::QueryAnswer, "QUERY_ANSWER", kLocalQuery, LimitSource::Fixed, kQueryAnswerBytes},
    {Type::QueryRefused, "QUERY_REFUSED", kLocalQuery, LimitSource::Fixed, kQueryRefusedBytes},
    {Type::NotesRequest, "NOTES_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::BanksRequest, "BANKS_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::RingsRequest, "RINGS_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::PuzzlesRequest, "PUZZLES_REQUEST", kLocalQuery, LimitSource::Fixed, kQueryRequestBytes},
    {Type::BankHelloRequest, "BANK_HELLO_REQUEST", kBankService, LimitSource::Fixed, 64},
    {Type::BankHello, "BANK_HELLO", kBankService, LimitSource::Fixed, 64u << 10},
    {Type::BankPricesRequest, "BANK_PRICES_REQUEST", kBankService, LimitSource::Fixed, 64},
    {Type::BankPrices, "BANK_PRICES", kBankService, LimitSource::Fixed, 64u << 10},
    {Type::BankQuoteRequest, "BANK_QUOTE_REQUEST", kBankService, LimitSource::Fixed, 256},
    {Type::BankQuote, "BANK_QUOTE", kBankService, LimitSource::Fixed, 64u << 10},
    {Type::BankFxOrder, "BANK_FX_ORDER", kBankService, LimitSource::Fixed, 64u << 10},
    {Type::BankOrderAck, "BANK_ORDER_ACK", kBankService, LimitSource::Fixed, 64u << 10},
    {Type::BankOrderStatusRequest, "BANK_ORDER_STATUS_REQUEST", kBankService, LimitSource::Fixed, 64},
    {Type::BankOrderStatus, "BANK_ORDER_STATUS", kBankService, LimitSource::Fixed, 64u << 10},
    {Type::BankRefused, "BANK_REFUSED", kBankService, LimitSource::Fixed, 1024},
};

std::uint32_t clamp32(u128 v) { return v > 0xffffffffu ? 0xffffffffu : static_cast<std::uint32_t>(v); }

u128 param(const ParameterValues& values, Param id) {
    const auto it = values.find(static_cast<std::uint32_t>(id));
    if (it == values.end()) throw std::invalid_argument("wire: parameter missing from the table");
    return it->second;
}

// ---------------------------------------------------------------- bodies

void writeCashDigest(Writer& w, const CashDigest& d) {  // 32 bytes: eight little-endian u32
    Bytes b;
    for (auto v : d)
        for (unsigned i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
    w.raw(b);
}

bool readCashDigest(Reader& r, CashDigest& d) {
    for (auto& v : d) {
        v = 0;
        for (unsigned i = 0; i < 4; ++i) {
            std::uint8_t b = 0;
            if (!r.u8(b)) return false;
            v |= std::uint32_t{b} << (8 * i);
        }
        if (v >= 2013265921u) return false;
    }
    return true;
}

void writeWorks(Writer& w, const Value& v) {
    // Works attached (1) only for a ring batch that carries them; the logged form (0) keeps hashes only.
    const bool attached = v.kind == Value::Kind::RingBatch && !v.ring_works_dropped;
    w.u8(attached ? 1 : 0);
    if (attached) {
        w.varint(v.ring.works.size());
        for (const auto& work : v.ring.works) w.bytes(encode(work));
    }
    // Cash step 3: the sidecar, the proof of each spend in order (none in the logged form, or for other values).
    w.varint(v.kind == Value::Kind::Prime ? v.contents.cash_proofs.size() : 0);
    if (v.kind == Value::Kind::Prime)
        for (const auto& p : v.contents.cash_proofs) w.bytes(p);
}

bool readCashProofs(Reader& r, Value& v, std::string& error) {
    std::uint64_t count = 0;
    if (!r.varint(count) || count > kCashSpendsPerBlock) { error = "bad cash proof count"; return false; }
    if (count == 0) return true;
    std::vector<const CashTx*> spends;
    if (v.kind == Value::Kind::Prime)
        for (const auto& c : v.contents.cash)
            if (cashHasProof(c.kind)) spends.push_back(&c);
    if (count != spends.size()) { error = "the cash proofs do not match the value's spends"; return false; }
    for (std::uint64_t i = 0; i < count; ++i) {
        Bytes proof;
        if (!r.bytes(proof, kMaxCashProofBytes) || sha3(proof) != spends[i]->proof_hash) {
            error = "a cash proof does not match its spend";
            return false;
        }
        v.contents.cash_proofs.push_back(std::move(proof));
    }
    return true;
}

bool readWorks(Reader& r, const Bytes& body, Value& v, const Limits& limits, std::string& error) {
    std::uint8_t attached = 0;
    if (!r.u8(attached) || attached > 1) { error = "bad works flag"; return false; }
    if (!attached) return readCashProofs(r, v, error);  // decode(Value) left a ring batch in its logged form
    if (v.kind != Value::Kind::RingBatch) { error = "works attached to a value that is not a ring batch"; return false; }
    std::uint64_t count = 0;
    if (!r.varint(count) || count != v.ring_work_hashes.size() || count > r.remaining()) {
        error = "attached works do not match the value";
        return false;
    }
    for (std::uint64_t i = 0; i < count; ++i) {
        Bytes raw;
        RingWork work;
        std::string inner;
        if (!r.bytes(raw, body.size()) || !decode(raw, work, limits.max_text, inner)) { error = "bad ring work: " + inner; return false; }
        if (ringWorkHash(work) != v.ring_work_hashes[i]) { error = "attached work does not match its hash"; return false; }
        v.ring.works.push_back(std::move(work));
    }
    v.ring_works_dropped = false;
    v.ring_work_hashes.clear();
    return readCashProofs(r, v, error);
}

bool readValue(Reader& r, const Bytes& body, Value& v, const Limits& limits, std::string& error) {
    Bytes raw;
    std::string inner;
    if (!r.bytes(raw, body.size()) || !consensus::decode(raw, v, limits, inner)) { error = "bad value: " + inner; return false; }
    return readWorks(r, body, v, limits, error);
}

void writeOptionalBytes(Writer& w, const std::optional<Bytes>& b) {
    w.u8(b ? 1 : 0);
    if (b) w.bytes(*b);
}

struct BodyWriter {
    Writer& w;
    void operator()(const Proposal& p) const {
        w.varint(p.id.h);
        w.varint(p.id.k);
        w.varint(p.round);
        w.varint(static_cast<std::uint64_t>(p.valid_round + 1));
        w.varint(p.proposer);
        w.bytes(p.signature);
        w.bytes(consensus::encode(p.value));
        writeWorks(w, p.value);
    }
    void operator()(const Vote& v) const {
        w.varint(v.id.h);
        w.varint(v.id.k);
        w.varint(v.round);
        w.u8(static_cast<std::uint8_t>(v.phase));
        w.u8(v.value ? 1 : 0);
        if (v.value) w.hash(*v.value);
        w.varint(v.signer);
        w.bytes(v.signature);
    }
    void operator()(const Decision& d) const {
        w.varint(d.id.h);
        w.varint(d.id.k);
        w.bytes(consensus::encode(d.value));
        writeWorks(w, d.value);
        w.bytes(consensus::encode(d.certificate));
    }
    void operator()(const SyncRequest& s) const {
        w.varint(s.from.h);
        w.varint(s.from.k);
    }
    void operator()(const BlocksRequest& b) const {
        w.varint(b.from_height);
        w.varint(b.max_count);
    }
    void operator()(const BlocksChunk& c) const {
        w.varint(c.from_height);
        w.varint(c.items.size());
        for (const auto& item : c.items) {
            w.bytes(encode(item.block));
            writeOptionalBytes(w, item.ring_batch ? std::optional<Bytes>(encode(*item.ring_batch)) : std::nullopt);
            writeOptionalBytes(w, item.seal ? std::optional<Bytes>(consensus::encode(*item.seal)) : std::nullopt);
        }
    }
    void operator()(const StatusRequest&) const {}
    void operator()(const Status& s) const {
        w.varint(s.protocol_version);
        w.hash(s.genesis);
        w.varint(s.height);
        w.hash(s.tip);
        w.varint(s.instance.h);
        w.varint(s.instance.k);
        w.varint(s.round);
        w.text(s.build);
        w.integer(s.chain_frontier);
        w.integer(s.accepted_frontier);
        w.varint(s.curve_bits);
        w.varint(s.curve_items);
    }
    void operator()(const AccountRequest& a) const { w.text(a.address); }
    void operator()(const PuzzleRequest& q) const { w.hash(q.after); }
    void operator()(const CashRequest& q) const {
        w.u8(static_cast<std::uint8_t>(q.what));
        w.varint(q.series);
        w.varint(q.denomination);
        w.varint(q.from);
        writeCashDigest(w, q.nullifier);
    }
    void operator()(const CashPage& p) const {
        w.varint(p.height);
        w.hash(p.tip);
        w.u8(static_cast<std::uint8_t>(p.what));
        w.varint(p.kinds.size());
        for (const auto& k : p.kinds) {
            w.varint(k.series);
            w.varint(k.denomination);
            w.u8(static_cast<std::uint8_t>(k.role));
            w.varint(k.leaves);
            w.varint(k.spent);
            w.u8(k.frozen ? 1 : 0);
            w.amount(k.vault);
            w.varint(k.roots.size());
            for (const auto& r : k.roots) writeCashDigest(w, r);
        }
        w.varint(p.leaves.size());
        for (const auto& l : p.leaves) writeCashDigest(w, l);
        w.u8(p.spent ? 1 : 0);
        w.u8(p.more ? 1 : 0);
        if (p.what == CashQuery::Claim) {
            const auto& c = p.claim;
            std::uint8_t flags = 0;
            for (bool b : {c.settled, c.claimed, c.done, c.rated, c.closed}) flags = static_cast<std::uint8_t>(flags << 1 | (b ? 1 : 0));
            w.u8(flags);
            for (auto v : {c.claim_end, c.late_end, c.claims, c.paid}) w.varint(v);
            w.amount(c.rate);
            w.amount(c.left);
            w.text(c.payee);
        }
    }
    void operator()(const PuzzlePage& p) const {
        w.varint(p.height);
        w.hash(p.tip);
        w.u8(p.found ? 1 : 0);
        if (p.found) {
            encode(w, p.id, p.puzzle);
            w.amount(p.vault);
        }
        w.u8(p.more ? 1 : 0);
    }
    void operator()(const AccountPageRequest& a) const {
        w.text(a.address);
        w.varint(a.after.ring);
        w.integer(a.after.asset);
        w.varint(a.after.index);
    }
    void operator()(const Account& a) const {
        w.text(a.address);
        w.varint(a.height);
        w.hash(a.tip);
        w.varint(a.nonce);
        w.u8(a.key_registered ? 1 : 0);
        w.u8(a.truncated ? 1 : 0);
        w.varint(a.piece_fee);
        w.varint(a.holdings.size());
        for (const auto& h : a.holdings) {
            w.varint(h.ring);
            w.integer(h.asset);
            w.varint(h.index);
            w.amount(h.amount);
        }
    }
    void operator()(const SubmissionResult& s) const {
        w.hash(s.submission);
        w.u8(static_cast<std::uint8_t>(s.code));
        w.text(s.reason);
    }
    void operator()(const Hello& h) const {
        w.varint(h.protocol_version);
        w.text(h.network_id);
        w.hash(h.genesis);
        w.text(h.build);
        w.bytes(h.consensus_key);
        w.hash(h.challenge);
    }
    void operator()(const Auth& a) const { w.bytes(a.signature); }
    // Submissions: exactly their canonical encodings.
    template <typename T>
    void operator()(const T& submission) const {
        w.raw(encode(submission));
    }
};

// Network IDs named inside a body must be ours (refused as WrongNetwork, before any signature check).
bool ourNetwork(const Value& v, const std::string& n) {
    if (v.kind == Value::Kind::Range) return v.range.network_id == n;
    if (v.kind == Value::Kind::RingBatch) {
        for (const auto& w : v.ring.works)
            if (w.network_id != n) return false;
        return v.ring.batch.network_id == n;
    }
    if (v.prime.network_id != n) return false;
    for (const auto& t : v.contents.transfers)
        if (t.network_id != n) return false;
    for (const auto& g : v.contents.governance)
        if (g.proposal.network_id != n) return false;
    for (const auto& c : v.contents.ring_commits)
        if (c.network_id != n) return false;
    for (const auto& p : v.contents.ring_payees)
        if (p.network_id != n) return false;
    for (const auto& x : v.contents.notes)
        if (x.network_id != n) return false;
    return true;
}

bool ourNetwork(const Message& m, const std::string& n) {
    return std::visit(
        [&](const auto& x) -> bool {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_same_v<T, Proposal> || std::is_same_v<T, Decision>) return ourNetwork(x.value, n);
            else if constexpr (std::is_same_v<T, BlocksChunk>) {
                for (const auto& item : x.items) {
                    if (item.block.header.network_id != n) return false;
                    if (item.ring_batch && item.ring_batch->network_id != n) return false;
                    if (item.seal && item.seal->prime.network_id != n) return false;
                }
                return true;
            } else if constexpr (std::is_same_v<T, GovernanceTx>) return x.proposal.network_id == n;
            else if constexpr (std::is_same_v<T, Hello>) return x.network_id == n;
            else if constexpr (std::is_same_v<T, RangeSubmission> || std::is_same_v<T, PrimeSubmission> ||
                               std::is_same_v<T, Transfer> || std::is_same_v<T, RingCommit> ||
                               std::is_same_v<T, RingPayee> || std::is_same_v<T, RingWork> || std::is_same_v<T, NoteTx> ||
                               std::is_same_v<T, BankTx> || std::is_same_v<T, PuzzleTx>)
                return x.network_id == n;
            else if constexpr (std::is_same_v<T, CashSubmission>) return x.tx.network_id == n;
            else return true;  // no network ID inside (votes, requests, reveals, status)
        },
        m);
}

template <typename T>
bool decodeCanonical(const Bytes& body, Message& out, const Limits& limits, std::string& error) {
    T value;
    if (!decode(body, value, limits, error)) return false;
    out = std::move(value);
    return true;
}

bool decodeTyped(Type type, const Bytes& body, Message& out, const Limits& limits, std::string& error) {
    Reader r(body, limits.max_integer_bytes);
    auto fail = [&](const std::string& why) {
        if (error.empty()) error = r.error().empty() ? why : why + ": " + r.error();
        return false;
    };
    auto finish = [&](auto&& message) {
        if (!r.done()) return fail("trailing bytes in body");
        out = std::move(message);
        return true;
    };
    switch (type) {
    case Type::Proposal: {
        Proposal p;
        std::uint64_t valid_round = 0, proposer = 0;
        if (!r.varint(p.id.h) || !r.varint(p.id.k) || !r.varint(p.round) || !r.varint(valid_round) ||
            valid_round > static_cast<std::uint64_t>(INT64_MAX) || !r.varint(proposer) || proposer > UINT32_MAX ||
            !r.bytes(p.signature, limits.max_signature_bytes))
            return fail("bad proposal header");
        p.valid_round = static_cast<std::int64_t>(valid_round) - 1;
        p.proposer = static_cast<std::uint32_t>(proposer);
        if (!readValue(r, body, p.value, limits, error)) return fail("bad proposal value");
        return finish(std::move(p));
    }
    case Type::Vote: {
        Vote v;
        std::uint8_t phase = 0, has_value = 0;
        std::uint64_t signer = 0;
        if (!r.varint(v.id.h) || !r.varint(v.id.k) || !r.varint(v.round) || !r.u8(phase) || phase < 1 || phase > 2 ||
            !r.u8(has_value) || has_value > 1)
            return fail("bad vote");
        v.phase = static_cast<consensus::Phase>(phase);
        if (has_value) {
            Hash256 h{};
            if (!r.hash(h)) return fail("bad vote value");
            v.value = h;
        }
        if (!r.varint(signer) || signer > UINT32_MAX || !r.bytes(v.signature, limits.max_signature_bytes))
            return fail("bad vote signer");
        v.signer = static_cast<std::uint32_t>(signer);
        return finish(std::move(v));
    }
    case Type::Decision: {
        Decision d;
        Bytes raw;
        std::string inner;
        if (!r.varint(d.id.h) || !r.varint(d.id.k)) return fail("bad decision header");
        if (!readValue(r, body, d.value, limits, error)) return fail("bad decision value");
        if (!r.bytes(raw, body.size()) || !consensus::decode(raw, d.certificate, limits, inner))
            return fail("bad decision certificate: " + inner);
        if (d.certificate.id != d.id) return fail("decision and certificate name different instances");
        return finish(std::move(d));
    }
    case Type::SyncRequest: {
        SyncRequest s;
        if (!r.varint(s.from.h) || !r.varint(s.from.k)) return fail("bad sync request");
        return finish(s);
    }
    case Type::BlocksRequest: {
        BlocksRequest b;
        if (!r.varint(b.from_height) || !r.varint(b.max_count)) return fail("bad blocks request");
        return finish(b);
    }
    case Type::BlocksChunk: {
        BlocksChunk c;
        std::uint64_t count = 0;
        if (!r.varint(c.from_height) || !r.varint(count) || count > r.remaining()) return fail("bad blocks chunk");
        for (std::uint64_t i = 0; i < count; ++i) {
            ChainItem item;
            Bytes raw;
            std::string inner;
            std::uint8_t has_batch = 0, has_seal = 0;
            if (!r.bytes(raw, body.size()) || !decode(raw, item.block, limits, inner)) return fail("bad block: " + inner);
            if (item.block.header.height != c.from_height + i) return fail("blocks in a chunk are not consecutive");
            if (!r.u8(has_batch) || has_batch > 1) return fail("bad ring batch flag");
            if (has_batch) {
                RingBatch batch;
                if (!r.bytes(raw, body.size()) || !decode(raw, batch, limits.max_text, inner)) return fail("bad ring batch: " + inner);
                item.ring_batch = std::move(batch);
            }
            if (!r.u8(has_seal) || has_seal > 1) return fail("bad seal flag");
            if (has_seal) {
                consensus::Seal seal;
                if (!r.bytes(raw, body.size()) || !consensus::decode(raw, seal, limits, inner)) return fail("bad seal: " + inner);
                if (seal.certificate.id.h != item.block.header.height) return fail("seal for another height");
                item.seal = std::move(seal);
            }
            c.items.push_back(std::move(item));
        }
        return finish(std::move(c));
    }
    case Type::StatusRequest: return finish(StatusRequest{});
    case Type::Status: {
        Status s;
        if (!r.varint(s.protocol_version) || !r.hash(s.genesis) || !r.varint(s.height) || !r.hash(s.tip) ||
            !r.varint(s.instance.h) || !r.varint(s.instance.k) || !r.varint(s.round) || !r.text(s.build, kMaxBuild) ||
            !r.integer(s.chain_frontier) || !r.integer(s.accepted_frontier) || !r.varint(s.curve_bits) ||
            !r.varint(s.curve_items))
            return fail("bad status");
        return finish(std::move(s));
    }
    case Type::SubmissionResult: {
        SubmissionResult s;
        std::uint8_t code = 0;
        if (!r.hash(s.submission) || !r.u8(code) || code < 1 || code > 3 || !r.text(s.reason, kMaxReason))
            return fail("bad submission result");
        s.code = static_cast<ResultCode>(code);
        return finish(std::move(s));
    }
    case Type::Hello: {
        Hello h;
        if (!r.varint(h.protocol_version) || !r.text(h.network_id, kMaxNetworkId) || !r.hash(h.genesis) ||
            !r.text(h.build, kMaxBuild) || !r.bytes(h.consensus_key, kMaxKey) || !r.hash(h.challenge))
            return fail("bad hello");
        return finish(std::move(h));
    }
    case Type::Auth: {
        Auth a;
        if (!r.bytes(a.signature, kMaxSignature)) return fail("bad auth");
        return finish(std::move(a));
    }
    case Type::AccountRequest: {
        AccountRequest a;
        if (!r.text(a.address, kMaxNetworkId)) return fail("bad account request");
        return finish(std::move(a));
    }
    case Type::PuzzleRequest: {
        PuzzleRequest q;
        if (!r.hash(q.after)) return fail("bad puzzle request");
        return finish(std::move(q));
    }
    case Type::PuzzlePage: {
        PuzzlePage p;
        std::uint8_t found = 0, more = 0;
        if (!r.varint(p.height) || !r.hash(p.tip) || !r.u8(found) || found > 1) return fail("bad puzzle page");
        p.found = found == 1;
        if (p.found && (!decode(r, p.id, p.puzzle, limits) || !r.amount(p.vault))) return fail("bad puzzle page entry");
        if (!r.u8(more) || more > 1) return fail("bad puzzle page");
        p.more = more == 1;
        return finish(std::move(p));
    }
    case Type::AccountPageRequest: {
        AccountPageRequest a;
        std::uint64_t index = 0;
        if (!r.text(a.address, kMaxNetworkId) || !r.varint(a.after.ring) || !r.integer(a.after.asset) ||
            !r.varint(index) || index > UINT32_MAX)
            return fail("bad account page request");
        a.after.index = static_cast<std::uint32_t>(index);
        return finish(std::move(a));
    }
    case Type::Account: {
        Account a;
        std::uint8_t registered = 0, truncated = 0;
        std::uint64_t count = 0;
        if (!r.text(a.address, kMaxNetworkId) || !r.varint(a.height) || !r.hash(a.tip) || !r.varint(a.nonce) ||
            !r.u8(registered) || registered > 1 || !r.u8(truncated) || truncated > 1 || !r.varint(a.piece_fee) || !r.varint(count) ||
            count > kMaxHoldings || count > r.remaining())
            return fail("bad account");
        a.key_registered = registered == 1;
        a.truncated = truncated == 1;
        for (std::uint64_t i = 0; i < count; ++i) {
            AccountHolding h;
            std::uint64_t index = 0;
            if (!r.varint(h.ring) || !r.integer(h.asset) || !r.varint(index) || index > UINT32_MAX || !r.amount(h.amount))
                return fail("bad account holding");
            h.index = static_cast<std::uint32_t>(index);
            a.holdings.push_back(std::move(h));
        }
        return finish(std::move(a));
    }
    case Type::Range: return decodeCanonical<RangeSubmission>(body, out, limits, error);
    case Type::Prime: return decodeCanonical<PrimeSubmission>(body, out, limits, error);
    case Type::Transfer: return decodeCanonical<Transfer>(body, out, limits, error);
    case Type::Governance: return decodeCanonical<GovernanceTx>(body, out, limits, error);
    case Type::RingCommit: return decodeCanonical<RingCommit>(body, out, limits, error);
    case Type::RingPayee: return decodeCanonical<RingPayee>(body, out, limits, error);
    case Type::Note: return decodeCanonical<NoteTx>(body, out, limits, error);
    case Type::Bank: return decodeCanonical<BankTx>(body, out, limits, error);
    case Type::Puzzle: return decodeCanonical<PuzzleTx>(body, out, limits, error);
    case Type::Cash: return decodeCanonical<CashSubmission>(body, out, limits, error);
    case Type::CashRequest: {
        CashRequest q;
        std::uint8_t what = 0;
        std::uint64_t series = 0, den = 0;
        if (!r.u8(what) || what < 1 || what > 4 || !r.varint(series) || series > UINT32_MAX || !r.varint(den) || den > UINT32_MAX ||
            !r.varint(q.from) || !readCashDigest(r, q.nullifier))
            return fail("bad cash request");
        q.what = static_cast<CashQuery>(what);
        q.series = static_cast<std::uint32_t>(series);
        q.denomination = static_cast<std::uint32_t>(den);
        return finish(std::move(q));
    }
    case Type::CashPage: {
        CashPage p;
        std::uint8_t what = 0, spent = 0, more = 0;
        std::uint64_t count = 0;
        if (!r.varint(p.height) || !r.hash(p.tip) || !r.u8(what) || what < 1 || what > 4 || !r.varint(count) || count > kCashPageKinds ||
            count > r.remaining())
            return fail("bad cash page");
        p.what = static_cast<CashQuery>(what);
        for (std::uint64_t i = 0; i < count; ++i) {
            CashKindInfo k;
            std::uint64_t series = 0, den = 0, roots = 0;
            std::uint8_t role = 0, frozen = 0;
            if (!r.varint(series) || series > UINT32_MAX || !r.varint(den) || den > UINT32_MAX || !r.u8(role) || role < 1 || role > 2 ||
                !r.varint(k.leaves) || !r.varint(k.spent) || !r.u8(frozen) || frozen > 1 || !r.amount(k.vault) || !r.varint(roots) ||
                roots > kCashRecentRoots || roots * 32 > r.remaining())
                return fail("bad cash kind");
            k.series = static_cast<std::uint32_t>(series);
            k.denomination = static_cast<std::uint32_t>(den);
            k.role = static_cast<CashRole>(role);
            k.frozen = frozen == 1;
            k.roots.resize(roots);
            for (auto& x : k.roots)
                if (!readCashDigest(r, x)) return fail("bad cash root");
            p.kinds.push_back(std::move(k));
        }
        if (!r.varint(count) || count > kCashPageLeaves || count * 32 > r.remaining()) return fail("bad cash leaf count");
        p.leaves.resize(count);
        for (auto& l : p.leaves)
            if (!readCashDigest(r, l)) return fail("bad cash leaf");
        if (!r.u8(spent) || spent > 1 || !r.u8(more) || more > 1) return fail("bad cash page");
        p.spent = spent == 1;
        p.more = more == 1;
        if (p.what == CashQuery::Claim) {
            auto& c = p.claim;
            std::uint8_t flags = 0;
            if (!r.u8(flags) || flags > 31 || !r.varint(c.claim_end) || !r.varint(c.late_end) || !r.varint(c.claims) || !r.varint(c.paid) ||
                !r.amount(c.rate) || !r.amount(c.left) || !r.text(c.payee, limits.max_text))
                return fail("bad cash claim page");
            c.closed = flags & 1;
            c.rated = flags & 2;
            c.done = flags & 4;
            c.claimed = flags & 8;
            c.settled = flags & 16;
        }
        return finish(std::move(p));
    }
    case Type::RingReveal: return decodeCanonical<RingReveal>(body, out, limits, error);
    case Type::RingWork: {
        RingWork work;
        if (!decode(body, work, limits.max_text, error)) return false;
        out = std::move(work);
        return true;
    }
    case Type::HistoryRequest: case Type::ItemRequest: case Type::BlockRequest: case Type::LatestRequest:
    case Type::RewardsRequest: case Type::PoolRequest: case Type::FactorRequest: case Type::PrattRequest:
    case Type::ValidatorsRequest: case Type::QueryStatusRequest: case Type::QueryAnswer: case Type::QueryRefused:
    case Type::NotesRequest: case Type::BanksRequest: case Type::RingsRequest: case Type::PuzzlesRequest:
        return fail("a local query message (decoded by query.hpp)");  // T1a: never a wire::Message
    case Type::BankHelloRequest: case Type::BankHello: case Type::BankPricesRequest: case Type::BankPrices:
    case Type::BankQuoteRequest: case Type::BankQuote: case Type::BankFxOrder: case Type::BankOrderAck:
    case Type::BankOrderStatusRequest: case Type::BankOrderStatus: case Type::BankRefused:
        return fail("a bank protocol message (decoded by bank_protocol.hpp)");
    }
    return fail("unknown type");
}

std::uint32_t readBe32(const std::uint8_t* p) {
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
}

}  // namespace

NetworkTag networkTag(const std::string& network_id) {
    Writer w;
    w.text("primechain-next/network");
    w.text(network_id);
    const Hash256 h = sha3(w.data());
    NetworkTag tag{};
    for (std::size_t i = 0; i < tag.size(); ++i) tag[i] = h[i];
    return tag;
}

const std::vector<TypeInfo>& typeTable() { return kTypes; }

const TypeInfo* typeInfo(std::uint8_t type) {
    for (const auto& t : kTypes)
        if (static_cast<std::uint8_t>(t.type) == type) return &t;
    return nullptr;
}

Context makeContext(const std::string& network_id, std::uint8_t side, const ParameterValues& values) {
    if (side != kValidatorLink && side != kPublicPort && side != kBlockFiles && side != kLocalQuery && side != kBankService)
        throw std::invalid_argument("wire: a context is for exactly one side");
    Context c;
    c.network_id = network_id;
    c.tag = networkTag(network_id);
    c.side = side;
    for (const auto& t : kTypes) {
        std::uint32_t limit = 0;
        switch (t.source) {
        case LimitSource::Fixed: limit = t.fixed_limit; break;
        case LimitSource::MessageBytes: limit = clamp32(param(values, Param::MessageBytes)); break;
        case LimitSource::MiningMessageBytes: limit = clamp32(param(values, Param::MiningMessageBytes)); break;
        case LimitSource::RevealBytes: limit = clamp32(param(values, Param::CertificateBytes) + kRevealOverhead); break;
        case LimitSource::ValidatorMessageBytes: limit = clamp32(param(values, Param::ValidatorMessageBytes)); break;
        case LimitSource::ChunkBytes:  // A3.2 N4: a single valid height always fits a block-file frame
            limit = side == kBlockFiles ? clamp32(std::max<u128>(param(values, Param::ValidatorMessageBytes), maxHeightBytes(values)))
                                        : clamp32(param(values, Param::ValidatorMessageBytes));
            break;
        }
        // The length field counts the rest of the header too; keep every limit representable.
        limit = std::min<std::uint32_t>(limit, 0xffffffffu - kHeaderTail);
        c.limits.body[static_cast<std::uint8_t>(t.type)] = limit;
        if (t.sides & side) c.limits.max_body = std::max(c.limits.max_body, limit);
    }
    // A3.2 N2: per-block item counts (parameters 8 and 73), refused from a list's count.
    c.decode_limits.max_block_items = static_cast<std::size_t>(std::min<u128>(param(values, Param::TransfersPerBlock), 1u << 20));
    c.decode_limits.max_block_ranges = static_cast<std::size_t>(std::min<u128>(param(values, Param::RangesPerBlock), 1u << 20));
    return c;
}

std::uint64_t maxHeightBytes(const ParameterValues& values) {
    auto p = [&](Param id) { return static_cast<std::uint64_t>(std::min<u128>(param(values, id), u128(1) << 40)); };
    const std::uint64_t integer = p(Param::MaxIntegerBytes) + kVarint;         // an integer with its length
    const std::uint64_t range = 512 + p(Param::MaxRangeComposites) * integer;  // tag, provider, start, end, hash, divisors
    const std::uint64_t ranges = p(Param::RangesPerBlock) * (range + kVarint);
    const std::uint64_t keys = (p(Param::RangesPerBlock) + 1) * (kMaxNetworkId + kMaxKey + 64);
    const std::uint64_t contents = p(Param::ValidatorMessageBytes);  // a valid prime value fits [72] - 64 KB
    const std::uint64_t ring = p(Param::RingBatchBytes) + kVarint + 1;
    const std::uint64_t seal = 1 + 3 * kVarint + 64 + p(Param::MessageBytes) + 3 * (kMaxCertificateBytes + kVarint);
    return ranges + keys + contents + ring + seal + (64u << 10);  // header, prime, list counts, framing
}

ParameterValues transitionValues(const ParameterTable& table, std::uint64_t next_height) {
    ParameterValues values = table.valuesAt(next_height);
    if (next_height > 0)
        for (const auto& [id, value] : table.valuesAt(next_height - 1)) values[id] = std::max(values[id], value);
    return values;
}

Context makeContext(const std::string& network_id, std::uint8_t side, const ParameterTable& table,
                    std::uint64_t next_height) {
    return makeContext(network_id, side, transitionValues(table, next_height));
}

Bytes linkAuthPayload(const std::string& network_id, const Hash256& genesis, const Hello& signer, const Hello& receiver) {
    Writer w;
    w.text("primechain-next/link-auth");
    w.varint(1);
    w.text(network_id);
    w.hash(genesis);
    w.hash(receiver.challenge);
    w.hash(signer.challenge);
    w.bytes(signer.consensus_key);
    w.bytes(receiver.consensus_key);
    return w.data();
}

Type typeOf(const Message& m) {
    static constexpr Type kOrder[] = {Type::Proposal,  Type::Vote,       Type::Decision,         Type::SyncRequest,
                                      Type::BlocksRequest, Type::BlocksChunk, Type::Range,       Type::Prime,
                                      Type::Transfer,  Type::Governance, Type::RingCommit,       Type::RingPayee,
                                      Type::RingReveal, Type::RingWork,  Type::StatusRequest,    Type::Status,
                                      Type::SubmissionResult, Type::Hello, Type::Auth, Type::AccountRequest,
                                      Type::Account, Type::Note, Type::Bank, Type::AccountPageRequest,
                                      Type::Puzzle, Type::PuzzleRequest, Type::PuzzlePage, Type::Cash,
                                      Type::CashRequest, Type::CashPage};
    static_assert(std::size(kOrder) == std::variant_size_v<Message>);
    return kOrder[m.index()];
}

const char* refusalName(Refusal r) {
    switch (r) {
    case Refusal::None: return "none";
    case Refusal::Truncated: return "truncated";
    case Refusal::BadLength: return "bad length";
    case Refusal::Oversized: return "oversized";
    case Refusal::BadVersion: return "bad version";
    case Refusal::WrongNetwork: return "wrong network";
    case Refusal::UnknownType: return "unknown type";
    case Refusal::WrongSide: return "wrong side";
    case Refusal::BadBody: return "bad body";
    case Refusal::TrailingBytes: return "trailing bytes";
    }
    return "?";
}

Refusal checkLength(const std::uint8_t* first4, const Context& context, std::uint32_t& length) {
    length = readBe32(first4);
    if (length < kHeaderTail) return Refusal::BadLength;
    if (length - kHeaderTail > context.limits.max_body) return Refusal::Oversized;
    return Refusal::None;
}

Refusal checkHeader(const std::uint8_t* first14, const Context& context, Header& out) {
    out = {};
    if (const Refusal r = checkLength(first14, context, out.length); r != Refusal::None) return r;
    out.version = first14[4];
    for (std::size_t i = 0; i < kNetworkTagBytes; ++i) out.tag[i] = first14[5 + i];
    out.type = first14[5 + kNetworkTagBytes];
    out.body_bytes = out.length - static_cast<std::uint32_t>(kHeaderTail);
    if (out.version != kWireVersion) return Refusal::BadVersion;
    if (out.tag != context.tag) return Refusal::WrongNetwork;
    const TypeInfo* info = typeInfo(out.type);
    if (!info) return Refusal::UnknownType;
    if (!(info->sides & context.side)) return Refusal::WrongSide;
    if (out.body_bytes > context.limits.body[out.type]) return Refusal::Oversized;
    return Refusal::None;
}

Refusal decodeBody(const Header& header, const Bytes& body, const Context& context, Message& out, std::string& error) {
    error.clear();
    if (body.size() != header.body_bytes) return Refusal::Truncated;
    if (!decodeTyped(static_cast<Type>(header.type), body, out, context.decode_limits, error)) {
        if (error.empty()) error = "bad body";
        return Refusal::BadBody;
    }
    if (!ourNetwork(out, context.network_id)) {
        error = "network ID in the body is not ours";
        return Refusal::WrongNetwork;
    }
    return Refusal::None;
}

Refusal decodeFrame(const Bytes& frame, const Context& context, Message& out, std::string& error) {
    error.clear();
    if (frame.size() < kHeaderBytes) {
        // Refuse what the bytes present already show (a length that is bad or too large) first.
        if (frame.size() >= kLengthBytes) {
            std::uint32_t length = 0;
            if (const Refusal r = checkLength(frame.data(), context, length); r != Refusal::None) return r;
        }
        return Refusal::Truncated;
    }
    Header header;
    if (const Refusal r = checkHeader(frame.data(), context, header); r != Refusal::None) return r;
    if (frame.size() < kHeaderBytes + header.body_bytes) return Refusal::Truncated;
    if (frame.size() > kHeaderBytes + header.body_bytes) return Refusal::TrailingBytes;
    const Bytes body(frame.begin() + kHeaderBytes, frame.end());
    return decodeBody(header, body, context, out, error);
}

Bytes encodeBody(const Message& message) {
    Writer w;
    std::visit(BodyWriter{w}, message);
    return w.data();
}

Bytes encodeValue(const Value& value) {
    Writer w;
    w.bytes(consensus::encode(value));
    writeWorks(w, value);
    return w.data();
}

bool decodeValue(const Bytes& data, Value& out, const Limits& limits, std::string& error) {
    Reader r(data, limits.max_integer_bytes);
    out = Value{};
    if (!readValue(r, data, out, limits, error)) return false;
    if (!r.done()) { error = "trailing bytes after a value"; return false; }
    return true;
}

bool encodeFrame(const Message& message, const Context& context, Bytes& out, std::string& error) {
    return frameBody(typeOf(message), encodeBody(message), context, out, error);
}

Bytes encodeChunkBody(std::uint64_t from_height, const std::vector<RawChainItem>& items) {
    Writer w;
    w.varint(from_height);
    w.varint(items.size());
    for (const auto& item : items) {
        w.bytes(item.block);
        writeOptionalBytes(w, item.ring_batch);
        writeOptionalBytes(w, item.seal);
    }
    return w.data();
}

bool frameBody(Type type, const Bytes& body, const Context& context, Bytes& out, std::string& error) {
    const TypeInfo* info = typeInfo(static_cast<std::uint8_t>(type));
    if (!info) { error = "unknown type"; return false; }
    if (!(info->sides & context.side)) { error = std::string(info->name) + " is not sent on this side"; return false; }
    if (body.size() > context.limits.body[static_cast<std::uint8_t>(type)]) {
        error = std::string(info->name) + " exceeds its size limit";
        return false;
    }
    const std::uint32_t length = static_cast<std::uint32_t>(kHeaderTail + body.size());
    out.clear();
    out.reserve(kHeaderBytes + body.size());
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(length >> shift));
    out.push_back(kWireVersion);
    out.insert(out.end(), context.tag.begin(), context.tag.end());
    out.push_back(static_cast<std::uint8_t>(type));
    out.insert(out.end(), body.begin(), body.end());
    return true;
}

}  // namespace primechain::next::wire
