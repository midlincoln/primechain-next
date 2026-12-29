#include "primechain_next/parameters.hpp"

#include "primechain_next/merkle.hpp"
#include "primechain_next/model.hpp"

#include <algorithm>
#include <stdexcept>

namespace primechain::next {
namespace {

constexpr u128 kBp = 10000;
constexpr u128 kMaxMoney = 1000000000000000ull;  // 10^15 micro-units: placeholder bound

// Placeholder hard bounds, marked as such: generous, to be replaced by the ranges a later model suggests.
const std::vector<ParamSpec> kSpecs = {
    {Param::MainReward, "main reward per prime", 0, kMaxMoney, 1000000},
    {Param::FinderShareBp, "prime finder share (bp)", 0, kBp, 5000},
    {Param::MaxRangeComposites, "composites per range", 1, 1024, 1024},    // 1,024 is also the decoder's bound
    {Param::MaxIntegerBytes, "main-chain integer bytes", 16, 64, 64},      // 64 is also the decoder's bound
    {Param::MinFee, "minimum fee per piece", 0, 10000, 10},
    {Param::MaxOutputs, "outputs per transfer", 1, 100000, 1000},
    {Param::EpochLength, "epoch length (blocks)", 1, 1000000000, 100},
    {Param::GovernanceNotice, "governance notice (blocks)", 1, 1000000000, 100},
    {Param::ProposerSkipAfter, "proposer skip after (missed turns)", 1, 1000, 3},
    {Param::TimeoutBaseMs, "round timeout base (ms)", 1, 3600000, 1000},
    {Param::TimeoutCapMs, "round timeout cap (ms)", 1, 3600000, 60000},
    {Param::CheckpointInterval, "certificate checkpoint interval (blocks)", 1, 1000000000, 1000},
    {Param::CertificateWindow, "certificate window (blocks)", 1, 1000000000, 1000},
    {Param::RingPrimeValue, "value of a new ring prime (A4)", 0, kMaxMoney, 100000},
    {Param::RingWeightExpNum, "ring weight exponent numerator", 0, 16, 1},
    {Param::RingWeightExpDen, "ring weight exponent denominator", 1, 16, 2},
    {Param::RingBacklogShareBp, "ring backlog share (bp)", 0, kBp, 1000},
    {Param::RingUpstreamShareBp, "ring upstream share (bp)", 0, kBp, 3500},
    {Param::RingFounderShareBp, "ring founder share (bp)", 0, kBp, 1500},
    {Param::RingKeptDownBp, "kept on the way down (bp)", 0, kBp, 5000},
    {Param::RingGateOpen, "new rings allowed", 0, 1, 1},
    {Param::RingRevealWindow, "reveal window (blocks)", 1, 1000000, 10},
    {Param::RingEligibilityExponent, "eligibility exponent t", 1, 8, 2},
    {Param::CertificateBytes, "certificate bytes", 256, 64u << 20, 256u << 10},
    {Param::CertificateIntegerBytes, "certificate integer bytes", 64, 1u << 20, 4096},
    {Param::SegmentPaidRows, "paid rows per segment", 1, 65536, 32},
    {Param::SegmentInertRows, "inert rows before a paid one", 1, 1u << 20, 1024},
    {Param::SegmentsPerSignature, "segments per signature", 1, 65536, 64},
    {Param::MiningMessageBytes, "mining message bytes", 1024, 64u << 20, 256u << 10},
    {Param::RingBatchBytes, "ring batch bytes", 1024, 256u << 20, 512u << 10},
    {Param::RingsPaused, "all rings paused", 0, 1, 0},
    {Param::CashTotalLimit, "cash total limit", 0, kMaxMoney * 1000, 0},
    {Param::CashKindLimit, "cash limit per kind", 0, kMaxMoney * 1000, 0},
    {Param::RsaKeyBits, "RSA key bits", 3072, 16384, 3072},
    {Param::MembershipStockBp, "membership stock (bp of capital)", 0, kBp, 600},
    {Param::MembershipPaidInBp, "membership paid in (bp)", 0, kBp, 5000},
    // Proposed starting value: the doc leaves kappa to be set; 100 per epoch is permissive (one per
    // block on average with 100-block epochs). Gate 1 is the way to stop new rings.
    {Param::RingsPerEpoch, "new rings per epoch (kappa)", 1, 1000000, 100},
    {Param::RingDeposit, "ring deposit (micro-units)", 0, kMaxMoney, 100000},  // a policy tool; 0 allowed
    // [65] a policy tool (R10): each coefficient of a recorded generator; 4,096 proposed. The upper
    // bound is the decoders' hard bound for ring records (kMaxGeneratorBytes).
    {Param::GeneratorBytes, "generator bytes per coefficient", 1, 1u << 20, 4096},
    // [66] B3.8, a policy tool (R2): open rings (paused ones included) plus commits not yet settled,
    // at most. 50 from B3.7; 0 refuses every new commit (as gate 1 closed). Placeholder upper bound.
    {Param::OpenRingsMax, "open rings at most", 0, 1000000, 50},
    // [67]-[71] B3.8, the cost budget per ring batch (a policy tool) and its weights, calibrated on the
    // reference host (one validator, docs/b3.7-measurements.md section 10): 1 unit is about 1 us of a
    // validator's CPU. A work's ML-DSA check and hashing ~220-250 us; a row ~85 us all in (its share of the
    // work's check on arrival, the dry run, the apply, the row index and rings file with their syncs, and
    // what the batch adds to the main block); a generator ~5 us, growing as b^2 (1.4-2.3 ms at 4,096
    // bytes); a certificate 0.4-1.0 us per byte, checked in the dry run and the apply. 8,000 units: 50
    // rings need ~4,700 per block to keep up, with room to catch up (proposed; the 20% target would need
    // ~360, about 3 rows per block, see the measurements). Placeholder bounds: a budget of at least 100 units, weights
    // of at least 1 (nothing in a batch is free) and at most 10^6 units each.
    {Param::RingBatchCost, "ring batch cost budget (units)", 100, 1000000000, 8000},
    {Param::RingCostSignature, "ring batch cost per work (units)", 1, 1000000, 250},
    {Param::RingCostRow, "ring batch cost per row (units)", 1, 1000000, 85},
    {Param::RingCostGenerator, "ring batch cost per generator per 16,384 byte^2 (units)", 1, 1000000, 10},
    {Param::RingCostCertificate, "ring batch cost per 64 certificate bytes (units)", 1, 1000000, 128},
    // [15] A3.2 (rule 6, agreed 2026-11-29): 256 KB per public message (a submission: range, prime,
    // transfer, governance transaction, ring commit or payee; a RING_WORK has [34], a reveal [29]), and
    // 64 pending submissions per client (enforced on the public port, N3). Placeholder bounds.
    {Param::MessageBytes, "public message bytes", 1024, 64u << 20, 256u << 10},
    {Param::PendingPerClient, "pending submissions per client", 1, 1000000, 64},
    // [72] A3.2 N1 (proposed): a validator message (proposal, decision, catch-up chunk). 16 MB holds a
    // full ring batch with the ~32 works the default cost budget allows (8.6 MB); the rule below only
    // requires a single-item batch to fit. Placeholder bounds 1 MB - 256 MB.
    {Param::ValidatorMessageBytes, "validator message bytes", 1u << 20, 256u << 20, 16u << 20},
    // [8] A3.2 N2 (rule 6, agreed 2026-11-29: 10,000): transfers per block; the same bound applies to each
    // of the block's governance, ring-commit and ring-payee lists (proposed), so decoders can refuse a
    // long list from its count. Placeholder bounds 1 - 10^6.
    {Param::TransfersPerBlock, "transfers per block", 1, 1000000, 10000},
    // [73] A3.2 N2 (new, proposed): range decisions per block. 1,000 x 1,024 composites covers any
    // prime gap expected below 2^512 many times over (rule below). Placeholder bounds 16 - 10^6.
    {Param::RangesPerBlock, "ranges per block", 16, 1000000, 1000},
    // [74]-[79] A3.2 N3 (new, proposed): the public port's per-client limits; a client is an IPv4 address.
    // 50 frames and 1 MB per second (a miner submits a few per second; 2 s of burst), 256 connections in
    // all and 8 per address, 6 violations then a 60 s back-off (v1's recordClientViolation: 6 and 60 s).
    // Placeholder bounds.
    {Param::PublicMessagesPerSecond, "public frames per second per client", 1, 1000000, 50},
    {Param::PublicBytesPerSecond, "public bytes per second per client", 64u << 10, 1u << 30, 1u << 20},
    {Param::PublicConnections, "public connections", 1, 65536, 256},
    {Param::PublicConnectionsPerIp, "public connections per client address", 1, 65536, 8},
    {Param::PublicViolations, "public violations before back-off", 1, 1000000, 6},
    {Param::PublicBackoffSeconds, "public back-off seconds", 1, 86400, 60},
    // [80] T1-0 (agreed 2026-11-30): memo bytes per transfer, at most; 64 (an invoice or customer
    // number), 0 turns memos off. The upper bound is the decoders' hard bound (kMaxMemoBytes).
    {Param::MaxMemoBytes, "memo bytes per transfer", 0, kMaxMemoBytes, 64},
    // [83], [84], [50] M3 banks part 1 (testnet starting values, agreed 2026-12-06): 1,000 P; 1,000 blocks; 100 blocks.
    {Param::BankMinCapital, "minimum capital of a new bank", 1, u128(1) << 100, u128(1000) * 1000000},
    {Param::BankWaiting, "waiting period of a new bank", 0, 10000000, 1000},
    {Param::RedeemDeadline, "redemption deadline", 1, 1000000, 100},
    {Param::RateNotice, "notice before a deposit rate cut", 0, 10000000, 1000},
    {Param::ReserveRatio, "reserve ratio on sight deposits (basis points)", 0, 10000, 1000},
    {Param::FedSubscription, "Fed shares subscribed at founding (basis points of capital)", 0, 10000, 600},
    {Param::DiscountSpread, "discount rate above the interbank average (basis points)", 0, 10000, 200},
    {Param::DiscountFloor, "discount rate floor (basis points)", 0, 10000, 500},
    {Param::HaircutBank, "haircut, notes another bank answers for (basis points)", 0, 10000, 2000},
    {Param::HaircutOther, "haircut, other notes (basis points)", 0, 10000, 3000},
    {Param::DiscountTerm, "longest Fed loan (blocks)", 1, 10000000, 345600},
    {Param::DiscountLimit, "Fed loans per bank, multiple of paid-in Fed shares", 0, 1000, 10},
    {Param::MinFedLoan, "smallest Fed loan (micro-units)", 1, u128(1) << 100, 1000000},
    {Param::FxPositionLimit, "net open FX position, basis points of capital", 0, 10000, 2000},
    {Param::FxDeadline, "FX fill deadline (blocks)", 1, 100000, 240},
    {Param::FxDisputeWindow, "FX dispute window (blocks)", 1, 1000000, 2880},
    {Param::FxMinSample, "smallest FX trade for the valuation price (micro-units)", 1, u128(1) << 100, 10000000},
    {Param::FxCapBtc, "open BTC position before any price (satoshi)", 0, u128(1) << 63, 100000000},
    {Param::FxCapUsdt, "open USDT position before any price (micro-USDT)", 0, u128(1) << 63, 100000000000ULL},
    {Param::FedMinInterest, "interest of a Fed loan, at least (blocks)", 0, 10000000, 11520},  // a day
    {Param::CashRedeemWindow, "cash redemption window (blocks)", 1, 10000000, 1000},
    {Param::CashRedeemShareBp, "cash redemptions per window, share of notes (bp)", 0, 10000, 500},
    {Param::CashRedeemMin, "cash redemptions per window, at least", 0, 1000000, 4},
    {Param::FedTaxBp, "Fed tax, share of all new money (bp)", 0, 1000, 500},  // at most 10%: no vote can pass it
    {Param::PaymentPieces, "pieces the chain's payments move per block", 100, 1000000, 1000},
    {Param::TransactionPieces, "pieces the transfers of a block list", 1000, 1000000, 2000},
    {Param::ValidatorPay, "pay per validator per epoch", 0, kMaxMoney, 500000},  // capped by kPayShareBp of the fund's income
    {Param::ValidatorWorkBp, "blocks signed to be paid, share of the epoch (bp)", 1, kBp, 5000},
    {Param::CurveWorkBits, "curve work: field size (bits)", 32, 256, 128},
    {Param::CurveWorkItems, "curve work: items per closing prime", 0, 16, 0},  // a network turns it on (genesis or vote)
};

u128 at(const ParameterValues& v, Param id) { return v.at(static_cast<std::uint32_t>(id)); }

}  // namespace

const std::vector<ParamSpec>& parameterSpecs() { return kSpecs; }

const ParamSpec* findParam(std::uint32_t id) {
    for (const auto& s : kSpecs)
        if (static_cast<std::uint32_t>(s.id) == id) return &s;
    return nullptr;
}

ParameterValues defaultParameters() {
    ParameterValues v;
    for (const auto& s : kSpecs) v[static_cast<std::uint32_t>(s.id)] = s.start;
    return v;
}

std::string checkParameters(const ParameterValues& values) {
    if (values.size() != kSpecs.size()) return "parameter table incomplete";
    for (const auto& [id, value] : values) {
        const ParamSpec* s = findParam(id);
        if (!s) return "unknown parameter " + std::to_string(id);
        if (value < s->min || value > s->max) return std::string("parameter out of bounds: ") + s->name;
    }
    if (at(values, Param::RingUpstreamShareBp) + at(values, Param::RingFounderShareBp) > kBp)
        return "ring shares exceed 100%";
    if (at(values, Param::TimeoutCapMs) < at(values, Param::TimeoutBaseMs)) return "timeout cap below base";
    // B3.6: a reveal rides in a ring batch, so a batch must hold the largest valid certificate
    // plus the reveal's other fields and the batch header (512 bytes is ample for both).
    if (at(values, Param::RingBatchBytes) < at(values, Param::CertificateBytes) + 512)
        return "ring batch limit below the certificate limit plus 512 bytes";
    // A3.2 N1: a validator message must hold a single-item ring batch with its one work, so every
    // valid reveal and segment can be proposed ([35] + [34] + 64 KB for the proposal's own fields),
    // and anything the public port accepts.
    {
        const u128 need = at(values, Param::RingBatchBytes) + at(values, Param::MiningMessageBytes) + (64u << 10);
        if (at(values, Param::ValidatorMessageBytes) < need)
            return "validator message limit below a single-item ring-batch proposal";
        if (at(values, Param::ValidatorMessageBytes) < at(values, Param::MessageBytes))
            return "validator message limit below the public message limit";
    }
    // A3.2 N2 (proposed): a block's ranges must be able to cover a prime gap of (ln 2^512)^2 ~ 126,000
    // composites (Cramer's estimate for the largest gap at the 64-byte integer bound), so the range cap
    // can never make a gap impossible to close.
    if (at(values, Param::RangesPerBlock) * at(values, Param::MaxRangeComposites) < (u128(1) << 17))
        return "ranges per block times composites per range below 131,072";
    // A transfer with the most outputs must fit in a block.
    if (at(values, Param::TransactionPieces) < at(values, Param::MaxOutputs))
        return "pieces per block (parameter 98) below the outputs one transfer may have";
    // Bank drill 2026-12-15, fix 2: every minimum in P must be reachable with mined holdings of about
    // 0.45 P per prime (half of 1 P after the highest Fed tax, 10%) within the asset limit of its transaction (minimum <= limit x 0.45 P). Founding
    // capital ([83]) is paid in by transfers beforehand, so no single transaction carries it.
    {
        constexpr u128 kHolding = 450000;  // about one finder's share of a prime, in micro-units
        const u128 list = u128(kMaxNoteMoney) * kHolding;
        if (at(values, Param::FxMinSample) > list)
            return "parameter 88 (smallest FX trade for the price) above 256 assets of 0.45 P";
        if (at(values, Param::MinFedLoan) > list)  // a repayment pays the whole loan in at most 64 assets
            return "parameter 49 (smallest Fed loan) above 256 assets of 0.45 P";
        if (at(values, Param::RingDeposit) + 2 * at(values, Param::MinFee) > kHolding)  // one asset pays both; a commit is 2 pieces
            return "ring deposit plus minimum fee above one asset of 0.45 P";
    }
    return {};
}

Hash256 parametersDigest(const ParameterValues& values) {
    Writer w;
    w.text("primechain-next/parameters");
    w.varint(1);
    w.varint(values.size());
    for (const auto& [id, value] : values) {
        w.varint(id);
        w.amount(Amount::fromRaw(value));
    }
    return sha3(w.data());
}

ParameterTable::ParameterTable(const ParameterValues& genesis) {
    for (const auto& [id, value] : genesis) history_[id].push_back({0, value});
}

u128 ParameterTable::value(Param id, std::uint64_t height) const {
    const auto it = history_.find(static_cast<std::uint32_t>(id));
    if (it == history_.end() || it->second.empty()) throw std::logic_error("parameter missing from table");
    u128 v = it->second.front().second;
    for (const auto& [from, value] : it->second) {
        if (from > height) break;
        v = value;
    }
    return v;
}

ParameterValues ParameterTable::valuesAt(std::uint64_t height) const {
    ParameterValues out;
    for (const auto& [id, entries] : history_) out[id] = value(static_cast<Param>(id), height);
    return out;
}

void ParameterTable::set(std::uint64_t height, const ParameterValues& changes) {
    for (const auto& [id, value] : changes) {
        auto& entries = history_.at(id);
        if (!entries.empty() && entries.back().first > height) throw std::logic_error("parameter history out of order");
        if (!entries.empty() && entries.back().first == height) entries.back().second = value;
        else entries.push_back({height, value});
    }
}

std::size_t ParameterTable::changeCount() const {
    std::size_t n = 0;
    for (const auto& [id, entries] : history_) n += entries.size() - 1;
    return n;
}

Hash256 ParameterTable::historyDigest() const {
    Writer w;
    w.text("primechain-next/parameter-history");
    encode(w);
    return sha3(w.data());
}

void ParameterTable::encode(Writer& w) const {
    w.varint(history_.size());
    for (const auto& [id, entries] : history_) {
        w.varint(id);
        w.varint(entries.size());
        for (const auto& [from, value] : entries) {
            w.varint(from);
            w.amount(Amount::fromRaw(value));
        }
    }
}

bool ParameterTable::decode(Reader& r, std::string& error) {
    history_.clear();
    std::uint64_t count = 0;
    if (!r.varint(count) || count != kSpecs.size()) { error = "bad parameter table"; return false; }
    std::uint64_t previous = 0;
    for (std::uint64_t i = 0; i < count; ++i) {
        std::uint64_t id = 0, entries = 0;
        if (!r.varint(id) || (i > 0 && id <= previous) || !findParam(static_cast<std::uint32_t>(id)) || !r.varint(entries) ||
            entries == 0 || entries > (1u << 24)) {
            error = "bad parameter entry";
            return false;
        }
        previous = id;
        auto& list = history_[static_cast<std::uint32_t>(id)];
        for (std::uint64_t j = 0; j < entries; ++j) {
            std::uint64_t from = 0;
            Amount value;
            if (!r.varint(from) || !r.amount(value) || (j == 0 && from != 0) || (j > 0 && from <= list.back().first)) {
                error = "bad parameter history";
                return false;
            }
            list.push_back({from, value.raw()});
        }
    }
    for (std::uint64_t h : {std::uint64_t(0)})
        if (!checkParameters(valuesAt(h)).empty()) { error = "parameter table out of bounds"; return false; }
    return true;
}

}  // namespace primechain::next
