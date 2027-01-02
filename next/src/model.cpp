#include "primechain_next/model.hpp"

#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <type_traits>

namespace primechain::next {
namespace {

enum Tag : std::uint64_t {
    kRangeTag = 1, kPrimeTag = 2, kAcceptedTag = 3, kHeaderTag = 4, kBlockTag = 5, kAcceptedPrimeTag = 6, kKeyTag = 7,
    kTransferTag = 8, kValidatorTag = 9, kProposalTag = 10, kGovernanceTag = 11, kRingCommitTag = 12,
    kRingRevealTag = 13, kRingPayeeTag = 14, kNoteTag = 15, kBankTag = 16, kPuzzleTag = 17, kCashTag = 18, kCashSubmissionTag = 19
};

// Optional sections after a block's ring payees (and after a consensus value's header hash, and in a
// snapshot): a tag byte, then a non-empty list; present only when non-empty, in increasing tag order.
constexpr std::uint8_t kSectionNotes = 1, kSectionBanks = 2, kSectionRefused = 3, kSectionPuzzles = 4, kSectionCash = 5, kSectionSigners = 6;

void writeRangeFields(Writer& w, const RangeSubmission& r) {
    w.varint(kRangeTag);
    w.varint(r.version);
    w.text(r.network_id);
    w.hash(r.anchor);
    w.integer(r.start);
    w.integer(r.end);
    w.varint(r.divisors.size());
    for (const auto& d : r.divisors) w.integer(d);
    w.text(r.provider);
    w.bytes(r.public_key);
}

void writePratt(Writer& w, const Integer& witness, const std::vector<Integer>& factors,
                 const std::vector<PrattStep>& steps) {
    w.integer(witness);
    w.varint(factors.size());
    for (const auto& q : factors) w.integer(q);
    w.varint(steps.size());
    for (const auto& st : steps) {
        w.integer(st.prime);
        w.integer(st.witness);
        w.varint(st.factors.size());
        for (const auto& q : st.factors) w.integer(q);
    }
}

bool readFactorList(Reader& r, std::vector<Integer>& out) {
    std::uint64_t count = 0;
    if (!r.varint(count) || count > kMaxPrattFactors || count > r.remaining()) return false;
    out.resize(count);
    for (auto& q : out) if (!r.integer(q)) return false;
    return true;
}

bool readPratt(Reader& r, Integer& witness, std::vector<Integer>& factors, std::vector<PrattStep>& steps) {
    std::uint64_t count = 0;
    if (!r.integer(witness) || !readFactorList(r, factors) || !r.varint(count) || count > kMaxPrattSteps ||
        count > r.remaining())
        return false;
    steps.resize(count);
    for (auto& st : steps)
        if (!r.integer(st.prime) || !r.integer(st.witness) || !readFactorList(r, st.factors)) return false;
    return true;
}


// Curve work items (docs/curve-work.md). The encoding is canonical: a zero trace has no sign, and an
// exponent fits 32 bits and is at least 1, so each list of items has one encoding.
void writeCurveItems(Writer& w, const std::vector<curvework::Item>& items) {
    w.varint(items.size());
    for (const auto& it : items) {
        w.varint(it.index);
        w.integer(it.trace);
        w.varint(it.traceNegative && it.trace != 0 ? 1 : 0);
        w.integer(it.x);
        w.integer(it.y);
        w.varint(it.factors.size());
        for (const auto& f : it.factors) {
            w.integer(f.prime);
            w.varint(f.exponent);
        }
    }
}

bool readCurveItems(Reader& r, std::vector<curvework::Item>& items) {
    std::uint64_t count = 0;
    if (!r.varint(count) || count > kMaxCurveItems || count > r.remaining()) return false;
    items.resize(count);
    for (auto& it : items) {
        std::uint64_t sign = 0, factors = 0;
        if (!r.varint(it.index) || !r.integer(it.trace) || !r.varint(sign) || sign > 1 || (sign == 1 && it.trace == 0) ||
            !r.integer(it.x) || !r.integer(it.y) || !r.varint(factors) || factors > curvework::kMaxItemFactors ||
            factors > r.remaining())
            return false;
        it.traceNegative = sign == 1;
        it.factors.resize(factors);
        for (auto& f : it.factors) {
            std::uint64_t e = 0;
            if (!r.integer(f.prime) || !r.varint(e) || e == 0 || e > 0xffffffffull) return false;
            f.exponent = static_cast<std::uint32_t>(e);
        }
    }
    return true;
}

void writePrimeFields(Writer& w, const PrimeSubmission& p) {
    w.varint(kPrimeTag);
    w.varint(p.version);
    w.text(p.network_id);
    w.hash(p.anchor);
    w.integer(p.prime);
    writePratt(w, p.witness, p.factors, p.steps);
    writeCurveItems(w, p.curve_items);
    w.text(p.provider);
    w.bytes(p.public_key);
}

void writeTransferFields(Writer& w, const Transfer& t) {
    w.varint(kTransferTag);
    w.varint(t.version);
    w.text(t.network_id);
    w.text(t.sender);
    const bool rings = t.version >= kTransferVersionRings;  // B3.5: (ring, index) after each asset
    w.varint(t.inputs.size());
    for (const auto& in : t.inputs) {
        w.integer(in.asset);
        if (rings) { w.varint(in.ring); w.varint(in.index); }
        w.amount(in.amount);
    }
    w.varint(t.outputs.size());
    for (const auto& out : t.outputs) {
        w.integer(out.asset);
        if (rings) { w.varint(out.ring); w.varint(out.index); }
        w.amount(out.amount);
        w.text(out.receiver);
    }
    w.integer(t.fee_asset);
    if (rings) { w.varint(t.fee_ring); w.varint(t.fee_index); }
    w.amount(t.fee);
    w.bytes(t.memo);  // T1-0: after the fee, covered by the signature
    w.varint(t.nonce);
    w.bytes(t.public_key);
}

void writeValidatorFields(Writer& w, const ValidatorRecord& v) {
    w.varint(kValidatorTag);
    w.varint(v.version);
    w.bytes(v.consensus_key);
    w.text(v.payout_address);
    w.bytes(v.payout_key);
}

void writeRingCommitFields(Writer& w, const RingCommit& c) {
    w.varint(kRingCommitTag);
    w.varint(c.version);
    w.text(c.network_id);
    w.text(c.discoverer);
    w.hash(c.commitment);
    w.integer(c.deposit_asset);
    w.amount(c.deposit);
    w.varint(c.nonce);
    w.bytes(c.public_key);
}

void writeRingPayeeFields(Writer& w, const RingPayee& p) {
    w.varint(kRingPayeeTag);
    w.varint(p.version);
    w.text(p.network_id);
    w.varint(p.ring);
    w.text(p.payee);
    w.varint(p.nonce);
    w.bytes(p.public_key);
}

void writeNoteFields(Writer& w, const NoteTx& n) {
    w.varint(kNoteTag);
    w.varint(n.version);
    w.text(n.network_id);
    w.u8(static_cast<std::uint8_t>(n.kind));
    w.text(n.signer);
    w.hash(n.note);
    w.varint(n.schedule.size());
    for (const auto& p : n.schedule) {
        w.varint(p.height);
        w.amount(p.amount);
    }
    w.text(n.holder);
    w.u8(n.recourse ? 1 : 0);
    w.amount(n.paid);
    w.varint(n.money.size());
    for (const auto& m : n.money) {
        w.integer(m.asset);
        w.amount(m.amount);
    }
    w.integer(n.fee_asset);
    w.amount(n.fee);
    w.varint(n.nonce);
    w.bytes(n.public_key);
    if (n.version >= 2) {  // ring mortgages: version 1 encodings are unchanged
        w.varint(n.lien_ring);
        w.varint(n.lien_grace);
    }
    if (n.version >= 3) w.u8(n.account_lien ? 1 : 0);  // account liens: versions 1 and 2 are unchanged
    // holder_key is not signed: the holder adds it when co-signing, after the signer; it must still be
    // the key of the holder's address (checked), so leaving it out of the payload gives nothing away.
}

void writeMoney(Writer& w, const std::vector<NoteMoney>& money) {
    w.varint(money.size());
    for (const auto& m : money) {
        w.integer(m.asset);
        w.amount(m.amount);
    }
}

bool readMoney(Reader& r, std::vector<NoteMoney>& money) {
    std::uint64_t count = 0;
    if (!r.varint(count) || count > kMaxNoteMoney || count > r.remaining()) return false;
    money.clear();
    for (std::uint64_t i = 0; i < count; ++i) {
        NoteMoney m;
        if (!r.integer(m.asset) || !r.amount(m.amount)) return false;
        money.push_back(std::move(m));
    }
    return true;
}

void writeBankFields(Writer& w, const BankTx& b) {
    w.varint(kBankTag);
    w.varint(b.version);
    w.text(b.network_id);
    w.u8(static_cast<std::uint8_t>(b.kind));
    w.text(b.signer);
    w.hash(b.bank);
    w.text(b.name);
    w.varint(b.founders.size());
    for (const auto& f : b.founders) {
        w.text(f.address);
        w.amount(f.share);
    }
    w.varint(b.roles.size());
    for (const auto& r : b.roles) {
        w.u8(static_cast<std::uint8_t>(r.role));
        w.text(r.address);
    }
    w.amount(b.amount);
    w.text(b.payee);
    w.hash(b.redemption);
    writeMoney(w, b.money);
    w.varint(b.rate);
    w.varint(b.notes.size());
    for (const auto& n : b.notes) w.hash(n);
    w.hash(b.loan);
    w.varint(b.currency);
    w.varint(b.side);
    w.amount(b.other_amount);
    w.hash(b.quote);
    w.hash(b.other_tx);
    w.hash(b.trade);
    w.bytes(b.evidence);
    w.integer(b.fee_asset);
    w.amount(b.fee);
    w.varint(b.nonce);
    w.bytes(b.public_key);
}

void writeHeader(Writer& w, const BlockHeader& h) {
    w.varint(kHeaderTag);
    w.varint(h.version);
    w.text(h.network_id);
    w.varint(h.height);
    w.hash(h.previous_hash);
    w.integer(h.prime);
    w.hash(h.policy_digest);
    w.hash(h.validator_epoch_digest);
    w.hash(h.ranges_root);
    w.hash(h.transactions_root);
    w.hash(h.state_root);
    w.hash(h.extension_root);
    w.hash(h.privacy_root);
    w.hash(h.finance_root);
}

bool expectTag(Reader& r, std::uint64_t tag, std::uint64_t& version) {
    std::uint64_t got = 0;
    if (!r.varint(got) || got != tag) return false;
    return r.varint(version) && version == kVersion1;  // unknown versions are rejected (D12)
}

bool readRange(Reader& r, RangeSubmission& out, const Limits& l, bool with_signature) {
    std::uint64_t count = 0;
    if (!expectTag(r, kRangeTag, out.version) || !r.text(out.network_id, l.max_text) || !r.hash(out.anchor) ||
        !r.integer(out.start) || !r.integer(out.end) || !r.varint(count) || count > kMaxRangeComposites)
        return false;
    if (count > r.remaining()) return false;  // N1: no allocation beyond the bytes received
    out.divisors.resize(count);
    for (auto& d : out.divisors) if (!r.integer(d)) return false;
    if (!r.text(out.provider, l.max_text) || !r.bytes(out.public_key, l.max_key_bytes)) return false;
    return !with_signature || r.bytes(out.signature, l.max_signature_bytes);
}

bool readPrime(Reader& r, PrimeSubmission& out, const Limits& l) {
    return expectTag(r, kPrimeTag, out.version) && r.text(out.network_id, l.max_text) && r.hash(out.anchor) &&
           r.integer(out.prime) && readPratt(r, out.witness, out.factors, out.steps) && readCurveItems(r, out.curve_items) &&
           r.text(out.provider, l.max_text) && r.bytes(out.public_key, l.max_key_bytes) &&
           r.bytes(out.signature, l.max_signature_bytes);
}

bool readAccepted(Reader& r, AcceptedRange& out, const Limits& l) {
    std::uint64_t count = 0;
    if (!expectTag(r, kAcceptedTag, out.version) || !r.text(out.provider, l.max_text) ||
        !r.integer(out.accepted_start) || !r.integer(out.end) || !r.hash(out.submission_hash) ||
        !r.varint(count) || count > kMaxRangeComposites)
        return false;
    if (count > r.remaining()) return false;  // N1: no allocation beyond the bytes received
    out.divisors.resize(count);
    for (auto& d : out.divisors) if (!r.integer(d)) return false;
    return true;
}

// (ring, index) of a version 2 transfer; the index fits 32 bits.
bool readRingIndex(Reader& r, bool rings, std::uint64_t& ring, std::uint32_t& index) {
    if (!rings) return true;
    std::uint64_t i = 0;
    if (!r.varint(ring) || !r.varint(i) || i > 0xffffffffu) return false;
    index = static_cast<std::uint32_t>(i);
    return true;
}

bool readTransfer(Reader& r, Transfer& t, const Limits& l) {
    std::uint64_t n_in = 0, n_out = 0, tag = 0;
    // Versions 1 and 2 (B3.5: ring primes); other versions are rejected (D12).
    if (!r.varint(tag) || tag != kTransferTag || !r.varint(t.version) ||
        (t.version != kVersion1 && t.version != kTransferVersionRings) || !r.text(t.network_id, l.max_text) ||
        !r.text(t.sender, l.max_text) || !r.varint(n_in) || n_in > l.max_list)
        return false;
    const bool rings = t.version == kTransferVersionRings;
    // A3.2 N1: lists grow only by the elements decoded (memory follows the bytes received).
    if (n_in > r.remaining()) return false;
    t.inputs.clear();
    t.inputs.reserve(std::min<std::uint64_t>(n_in, r.remaining() / 2));  // an input takes at least 2 bytes
    for (std::uint64_t i = 0; i < n_in; ++i) {
        TransferInput in;
        if (!r.integer(in.asset) || !readRingIndex(r, rings, in.ring, in.index) || !r.amount(in.amount)) return false;
        t.inputs.push_back(std::move(in));
    }
    if (!r.varint(n_out) || n_out > l.max_list || n_out > r.remaining()) return false;
    t.outputs.clear();
    t.outputs.reserve(std::min<std::uint64_t>(n_out, r.remaining() / 3));  // an output takes at least 3 bytes
    for (std::uint64_t i = 0; i < n_out; ++i) {
        TransferOutput out;
        if (!r.integer(out.asset) || !readRingIndex(r, rings, out.ring, out.index) || !r.amount(out.amount) ||
            !r.text(out.receiver, l.max_text))
            return false;
        t.outputs.push_back(std::move(out));
    }
    return r.integer(t.fee_asset) && readRingIndex(r, rings, t.fee_ring, t.fee_index) && r.amount(t.fee) &&
           r.bytes(t.memo, kMaxMemoBytes) && r.varint(t.nonce) && r.bytes(t.public_key, l.max_key_bytes) && r.bytes(t.signature, l.max_signature_bytes);
}

bool readValidator(Reader& r, ValidatorRecord& v, const Limits& l) {
    return expectTag(r, kValidatorTag, v.version) && r.bytes(v.consensus_key, l.max_key_bytes) &&
           r.text(v.payout_address, l.max_text) && r.bytes(v.payout_key, l.max_key_bytes) &&
           r.bytes(v.consensus_signature, l.max_signature_bytes) && r.bytes(v.payout_signature, l.max_signature_bytes);
}

bool readAcceptedPrime(Reader& r, AcceptedPrime& out, const Limits& l) {
    return expectTag(r, kAcceptedPrimeTag, out.version) && r.integer(out.prime) &&
           readPratt(r, out.witness, out.factors, out.steps) && readCurveItems(r, out.curve_items) &&
           r.text(out.provider, l.max_text) && r.hash(out.submission_hash);
}

bool readKey(Reader& r, KeyRecord& out, const Limits& l) {
    std::uint64_t version = 0;
    return expectTag(r, kKeyTag, version) && r.text(out.address, l.max_text) && r.bytes(out.public_key, l.max_key_bytes);
}

bool readHeader(Reader& r, BlockHeader& h, const Limits& l) {
    return expectTag(r, kHeaderTag, h.version) && r.text(h.network_id, l.max_text) && r.varint(h.height) &&
           r.hash(h.previous_hash) && r.integer(h.prime) && r.hash(h.policy_digest) &&
           r.hash(h.validator_epoch_digest) && r.hash(h.ranges_root) && r.hash(h.transactions_root) &&
           r.hash(h.state_root) && r.hash(h.extension_root) && r.hash(h.privacy_root) &&
           r.hash(h.finance_root);
}

bool readProposal(Reader& r, GovernanceProposal& p, const Limits& l) {
    std::uint8_t kind = 0;
    if (!expectTag(r, kProposalTag, p.version) || !r.text(p.network_id, l.max_text) || !r.u8(kind) || kind < 1 || kind > 10)
        return false;
    p.kind = static_cast<GovernanceKind>(kind);
    if (p.kind == GovernanceKind::ParamChange) {
        std::uint64_t count = 0;
        if (!r.varint(count) || count == 0 || count > 256) return false;
        if (count > r.remaining()) return false;
        p.changes.resize(count);
        for (auto& c : p.changes) {
            std::uint64_t id = 0;
            Amount old_value, new_value;
            if (!r.varint(id) || id > UINT32_MAX || !r.amount(old_value) || !r.amount(new_value)) return false;
            c = {static_cast<std::uint32_t>(id), old_value.raw(), new_value.raw()};
        }
    }
    if (p.kind == GovernanceKind::ValidatorAdd && !readValidator(r, p.validator, l)) return false;
    if (p.kind == GovernanceKind::ValidatorRemove && !r.hash(p.remove_key_hash)) return false;
    if (p.kind == GovernanceKind::RingPause) {
        std::uint8_t pause = 0;
        if (!r.varint(p.ring) || !r.u8(pause) || pause > 1) return false;
        p.pause = pause == 1;
    }
    if (p.kind == GovernanceKind::EmergencyPause && (!r.varint(p.ring) || !r.hash(p.evidence))) return false;
    if (p.kind == GovernanceKind::PuzzleOpen) {
        auto& z = p.puzzle;
        if (!r.varint(z.check) || !r.integer(z.p) || !readPratt(r, z.witness, z.factors, z.steps) || !r.amount(z.prize) ||
            !r.amount(z.deposit) || !r.varint(z.reveal_window) || !r.hash(z.explanation))
            return false;
        if (z.check == kPuzzleEcLog && (!r.integer(z.a) || !r.integer(z.b) || !r.integer(z.gx) || !r.integer(z.gy) ||
                                        !r.integer(z.n) || !readPratt(r, z.n_witness, z.n_factors, z.n_steps)))
            return false;
    }
    if (p.kind == GovernanceKind::PuzzleClose && !r.hash(p.puzzle_id)) return false;
    auto u32 = [&](std::uint32_t& v) {
        std::uint64_t x = 0;
        if (!r.varint(x) || x > UINT32_MAX) return false;
        v = static_cast<std::uint32_t>(x);
        return true;
    };
    if (p.kind == GovernanceKind::CashSeriesOpen) {  // cash step 3
        std::uint8_t role = 0;
        std::uint64_t count = 0;
        if (!u32(p.cash_series.series) || !r.u8(role) || role < 1 || role > 2 || !r.varint(count) ||
            count > kMaxCashDenominations)
            return false;
        p.cash_series.role = static_cast<CashRole>(role);
        p.cash_series.denominations.resize(count);
        for (auto& d : p.cash_series.denominations)
            if (!u32(d)) return false;
    }
    if (p.kind == GovernanceKind::CashFreeze) {
        std::uint8_t freeze = 0;
        if (!u32(p.cash_kind_series) || !u32(p.cash_kind_denomination) || !r.u8(freeze) || freeze > 1 || !r.hash(p.evidence))
            return false;
        p.cash_freeze = freeze == 1;
    }
    if (p.kind == GovernanceKind::CashClose) {
        if (!u32(p.cash_kind_series) || !u32(p.cash_kind_denomination) || !r.varint(p.cash_claim_blocks) ||
            !r.varint(p.cash_late_blocks) || !r.hash(p.evidence))
            return false;
    }
    return r.varint(p.effective_height) && r.varint(p.expiry_height) && r.varint(p.sequence) &&
           r.hash(p.validator_set_digest);
}

bool readGovernance(Reader& r, GovernanceTx& t, const Limits& l) {
    std::uint8_t kind = 0;
    if (!expectTag(r, kGovernanceTag, t.version) || !r.u8(kind) || kind < 1 || kind > 3) return false;
    t.kind = static_cast<GovernanceTxKind>(kind);
    if (t.kind == GovernanceTxKind::DoubleVote) {
        DoubleVote& d = t.proof;
        auto value = [&](std::optional<Hash256>& v) {
            std::uint8_t has = 0;
            if (!r.u8(has) || has > 1) return false;
            v.reset();
            if (has) v.emplace();
            return !has || r.hash(*v);
        };
        return r.text(t.proposal.network_id, l.max_text) && r.bytes(t.signer_key, l.max_key_bytes) && r.hash(d.set_digest) && r.varint(d.h) &&
               r.varint(d.k) && r.varint(d.round) && r.u8(d.phase) && value(d.first) && value(d.second) &&
               r.bytes(d.first_signature, l.max_signature_bytes) && r.bytes(d.second_signature, l.max_signature_bytes);
    }
    return readProposal(r, t.proposal, l) && r.bytes(t.signer_key, l.max_key_bytes) &&
           r.bytes(t.signature, l.max_signature_bytes);
}

void writePuzzleFields(Writer& w, const PuzzleTx& t) {
    w.varint(kPuzzleTag);
    w.varint(t.version);
    w.text(t.network_id);
    w.u8(static_cast<std::uint8_t>(t.kind));
    w.hash(t.puzzle);
    w.text(t.solver);
    if (t.kind == PuzzleKind::Commit) {
        w.hash(t.commitment);
        w.integer(t.deposit_asset);
        w.amount(t.deposit);
        w.varint(t.nonce);
        w.bytes(t.public_key);
    } else {
        w.bytes(t.salt);
        w.integer(t.answer);
    }
}

bool readPuzzle(Reader& r, PuzzleTx& t, const Limits& l) {
    std::uint8_t kind = 0;
    if (!expectTag(r, kPuzzleTag, t.version) || !r.text(t.network_id, l.max_text) || !r.u8(kind) || kind < 1 || kind > 2 ||
        !r.hash(t.puzzle) || !r.text(t.solver, l.max_text))
        return false;
    t.kind = static_cast<PuzzleKind>(kind);
    if (t.kind == PuzzleKind::Commit)
        return r.hash(t.commitment) && r.integer(t.deposit_asset) && r.amount(t.deposit) && r.varint(t.nonce) &&
               r.bytes(t.public_key, l.max_key_bytes) && r.bytes(t.signature, l.max_signature_bytes);
    return r.bytes(t.salt, kPuzzleSaltBytes) && r.integer(t.answer);
}

constexpr std::uint32_t kCashFieldP = 2013265921u;

void writeCashFields(Writer& w, const CashTx& t) {
    w.varint(kCashTag);
    w.varint(t.version);
    w.text(t.network_id);
    w.u8(static_cast<std::uint8_t>(t.kind));
    if (t.kind == CashTxKind::Buy) {
        w.text(t.buyer);
        w.varint(t.series);
        w.varint(t.denomination);
        w.varint(t.leaves.size());
        for (const auto& leaf : t.leaves)
            for (auto v : leaf) w.varint(v);
        writeMoney(w, t.money);
        w.integer(t.fee_asset);
        w.amount(t.fee);
        w.varint(t.nonce);
        w.bytes(t.public_key);
    } else if (t.kind == CashTxKind::Seal) {
        w.text(t.buyer);
        w.varint(t.seals.size());
        for (const auto& s : t.seals) w.hash(s);
        w.integer(t.fee_asset);
        w.amount(t.fee);
        w.varint(t.nonce);
        w.bytes(t.public_key);
    } else if (t.kind == CashTxKind::Claim) {
        w.varint(t.series);
        w.varint(t.denomination);
        for (auto v : t.note_key) w.varint(v);
        for (auto v : t.note_randomness) w.varint(v);
        w.varint(t.leaf);
        w.text(t.payee);
        w.hash(t.salt);
    } else {
        for (auto v : t.public_values) w.varint(v);
        w.hash(t.proof_hash);
    }
}

bool readCash(Reader& r, CashTx& t, const Limits& l) {
    std::uint8_t kind = 0;
    if (!expectTag(r, kCashTag, t.version) || !r.text(t.network_id, l.max_text) || !r.u8(kind) || kind < 1 || kind > 5)
        return false;
    t.kind = static_cast<CashTxKind>(kind);
    auto felt = [&](std::uint32_t& v) {  // a field element: below p
        std::uint64_t x = 0;
        if (!r.varint(x) || x >= kCashFieldP) return false;
        v = static_cast<std::uint32_t>(x);
        return true;
    };
    if (t.kind == CashTxKind::Buy) {
        std::uint64_t count = 0;
        if (!r.text(t.buyer, l.max_text) || !felt(t.series) || !felt(t.denomination) || !r.varint(count) ||
            count == 0 || count > kMaxCashLeavesPerBlock)
            return false;
        t.leaves.resize(count);
        for (auto& leaf : t.leaves)
            for (auto& v : leaf)
                if (!felt(v)) return false;
        return readMoney(r, t.money) && r.integer(t.fee_asset) && r.amount(t.fee) && r.varint(t.nonce) &&
               r.bytes(t.public_key, l.max_key_bytes) && r.bytes(t.signature, l.max_signature_bytes);
    }
    if (t.kind == CashTxKind::Seal) {
        std::uint64_t count = 0;
        if (!r.text(t.buyer, l.max_text) || !r.varint(count) || count == 0 || count > kMaxCashSealsPerTx) return false;
        t.seals.resize(count);
        for (auto& s : t.seals)
            if (!r.hash(s)) return false;
        return r.integer(t.fee_asset) && r.amount(t.fee) && r.varint(t.nonce) && r.bytes(t.public_key, l.max_key_bytes) &&
               r.bytes(t.signature, l.max_signature_bytes);
    }
    if (t.kind == CashTxKind::Claim) {
        if (!felt(t.series) || !felt(t.denomination)) return false;
        for (auto* part : {&t.note_key, &t.note_randomness})
            for (auto& v : *part)
                if (!felt(v)) return false;
        return r.varint(t.leaf) && r.text(t.payee, l.max_text) && r.hash(t.salt);
    }
    for (auto& v : t.public_values)
        if (!felt(v)) return false;
    return r.hash(t.proof_hash);
}

bool readRingCommit(Reader& r, RingCommit& c, const Limits& l) {
    return expectTag(r, kRingCommitTag, c.version) && r.text(c.network_id, l.max_text) && r.text(c.discoverer, l.max_text) &&
           r.hash(c.commitment) && r.integer(c.deposit_asset) && r.amount(c.deposit) && r.varint(c.nonce) &&
           r.bytes(c.public_key, l.max_key_bytes) && r.bytes(c.signature, l.max_signature_bytes);
}

bool readRingReveal(Reader& r, RingReveal& v) {
    return expectTag(r, kRingRevealTag, v.version) && r.varint(v.commit_height) && r.varint(v.commit_index) &&
           r.bytes(v.salt, kRingSaltBytes) && r.varint(v.certificate_type) && r.varint(v.certificate_version) &&
           r.bytes(v.certificate, kMaxCertificateBytes);
}

bool readRingPayee(Reader& r, RingPayee& p, const Limits& l) {
    return expectTag(r, kRingPayeeTag, p.version) && r.text(p.network_id, l.max_text) && r.varint(p.ring) &&
           r.text(p.payee, l.max_text) && r.varint(p.nonce) && r.bytes(p.public_key, l.max_key_bytes) &&
           r.bytes(p.signature, l.max_signature_bytes);
}

bool readNote(Reader& r, NoteTx& n, const Limits& l) {
    std::uint8_t kind = 0, recourse = 0;
    std::uint64_t count = 0;
    std::uint64_t tag = 0;
    if (!r.varint(tag) || tag != kNoteTag || !r.varint(n.version) || n.version < 1 || n.version > 3) return false;
    if (!r.text(n.network_id, l.max_text) || !r.u8(kind) || kind < 1 || kind > (n.version >= 3 ? 5 : n.version >= 2 ? 4 : 3) ||
        !r.text(n.signer, l.max_text) || !r.hash(n.note) || !r.varint(count) || count > kMaxNoteSchedule || count > r.remaining())
        return false;
    n.kind = static_cast<NoteKind>(kind);
    n.schedule.clear();
    for (std::uint64_t i = 0; i < count; ++i) {
        NotePayment p;
        if (!r.varint(p.height) || !r.amount(p.amount)) return false;
        n.schedule.push_back(p);
    }
    if (!r.text(n.holder, l.max_text) || !r.u8(recourse) || recourse > 1 || !r.amount(n.paid) || !r.varint(count) || count > kMaxNoteMoney ||
        count > r.remaining())
        return false;
    n.recourse = recourse == 1;
    n.money.clear();
    for (std::uint64_t i = 0; i < count; ++i) {
        NoteMoney m;
        if (!r.integer(m.asset) || !r.amount(m.amount)) return false;
        n.money.push_back(std::move(m));
    }
    n.lien_ring = n.lien_grace = 0;
    n.account_lien = false;
    std::uint8_t account_lien = 0;
    return r.integer(n.fee_asset) && r.amount(n.fee) && r.varint(n.nonce) && r.bytes(n.public_key, l.max_key_bytes) &&
           (n.version < 2 || (r.varint(n.lien_ring) && r.varint(n.lien_grace))) &&
           (n.version < 3 || (r.u8(account_lien) && account_lien <= 1 && ((n.account_lien = account_lien == 1), true))) &&
           r.bytes(n.holder_key, l.max_key_bytes) && r.bytes(n.signature, l.max_signature_bytes) &&
           r.bytes(n.holder_signature, l.max_signature_bytes);
}

bool readHashes(Reader& r, std::vector<Hash256>& out, std::size_t max) {
    std::uint64_t count = 0;
    if (!r.varint(count) || count > max || count > r.remaining()) return false;
    out.assign(count, Hash256{});
    for (auto& h : out)
        if (!r.hash(h)) return false;
    return true;
}

bool readBank(Reader& r, BankTx& b, const Limits& l) {
    std::uint8_t kind = 0;
    std::uint64_t count = 0;
    if (!expectTag(r, kBankTag, b.version) || !r.text(b.network_id, l.max_text) || !r.u8(kind) || kind < 1 || kind > 12 ||
        !r.text(b.signer, l.max_text) || !r.hash(b.bank) || !r.text(b.name, kMaxBankName) || !r.varint(count) ||
        count > kMaxBankFounders || count > r.remaining())
        return false;
    b.kind = static_cast<BankKind>(kind);
    b.founders.clear();
    for (std::uint64_t i = 0; i < count; ++i) {
        BankFounder f;
        if (!r.text(f.address, l.max_text) || !r.amount(f.share)) return false;
        b.founders.push_back(std::move(f));
    }
    if (!r.varint(count) || count > kMaxBankRoles || count > r.remaining()) return false;
    b.roles.clear();
    for (std::uint64_t i = 0; i < count; ++i) {
        std::uint8_t role = 0;
        BankRoleAddress a;
        if (!r.u8(role) || role < 1 || role > 2 || !r.text(a.address, l.max_text)) return false;
        a.role = static_cast<BankRole>(role);
        b.roles.push_back(std::move(a));
    }
    if (!r.amount(b.amount) || !r.text(b.payee, l.max_text) || !r.hash(b.redemption) || !readMoney(r, b.money) || !r.varint(b.rate) || !readHashes(r, b.notes, kMaxPledgedNotes) || !r.hash(b.loan) ||
        !r.varint(b.currency) || !r.varint(b.side) || !r.amount(b.other_amount) || !r.hash(b.quote) || !r.hash(b.other_tx) ||
        !r.hash(b.trade) || !r.bytes(b.evidence, kMaxFxEvidence) ||
        !r.integer(b.fee_asset) || !r.amount(b.fee) || !r.varint(b.nonce) || !r.bytes(b.public_key, l.max_key_bytes) ||
        !r.bytes(b.signature, l.max_signature_bytes) || !r.varint(count) || count > kMaxBankFounders + kMaxBankRoles ||
        count > r.remaining())
        return false;
    b.cosigners.clear();
    for (std::uint64_t i = 0; i < count; ++i) {
        BankSignature s;
        if (!r.text(s.address, l.max_text) || !r.bytes(s.key, l.max_key_bytes) || !r.bytes(s.signature, l.max_signature_bytes))
            return false;
        b.cosigners.push_back(std::move(s));
    }
    return true;
}

template <typename T, typename F>
bool decodeStrict(const Bytes& data, T& out, const Limits& limits, std::string& error, F read) {
    Reader r(data, limits.max_integer_bytes);
    if (!read(r, out) || !r.done()) {
        error = r.error().empty() ? (r.done() ? "invalid record" : "trailing bytes") : r.error();
        return false;
    }
    return true;
}

}  // namespace

Bytes encodeCurveItems(const std::vector<curvework::Item>& items) {
    Writer w;
    writeCurveItems(w, items);
    return w.data();
}

Bytes rangeSigningPayload(const RangeSubmission& range) {
    Writer w;
    w.text("primechain-next/range-submission");
    writeRangeFields(w, range);
    return w.data();
}

Bytes primeSigningPayload(const PrimeSubmission& prime) {
    Writer w;
    w.text("primechain-next/prime-submission");
    writePrimeFields(w, prime);
    return w.data();
}

Bytes encode(const RangeSubmission& range) {
    Writer w;
    writeRangeFields(w, range);
    w.bytes(range.signature);
    return w.data();
}

Bytes encode(const PrimeSubmission& prime) {
    Writer w;
    writePrimeFields(w, prime);
    w.bytes(prime.signature);
    return w.data();
}

Bytes encode(const AcceptedRange& range) {
    Writer w;
    w.varint(kAcceptedTag);
    w.varint(range.version);
    w.text(range.provider);
    w.integer(range.accepted_start);
    w.integer(range.end);
    w.hash(range.submission_hash);
    w.varint(range.divisors.size());
    for (const auto& d : range.divisors) w.integer(d);
    return w.data();
}

Bytes transferSigningPayload(const Transfer& transfer) {
    Writer w;
    w.text("primechain-next/transfer");
    writeTransferFields(w, transfer);
    return w.data();
}

Bytes validatorBindingPayload(const std::string& network_id, const ValidatorRecord& record) {
    Writer w;
    w.text("primechain-next/validator-binding");
    w.text(network_id);
    writeValidatorFields(w, record);
    return w.data();
}

Bytes encode(const Transfer& transfer) {
    Writer w;
    writeTransferFields(w, transfer);
    w.bytes(transfer.signature);
    return w.data();
}

Bytes encode(const ValidatorRecord& record) {
    Writer w;
    writeValidatorFields(w, record);
    w.bytes(record.consensus_signature);
    w.bytes(record.payout_signature);
    return w.data();
}

Bytes encode(const AcceptedPrime& prime) {
    Writer w;
    w.varint(kAcceptedPrimeTag);
    w.varint(prime.version);
    w.integer(prime.prime);
    writePratt(w, prime.witness, prime.factors, prime.steps);
    writeCurveItems(w, prime.curve_items);
    w.text(prime.provider);
    w.hash(prime.submission_hash);
    return w.data();
}

Bytes encode(const KeyRecord& key) {
    Writer w;
    w.varint(kKeyTag);
    w.varint(kVersion1);
    w.text(key.address);
    w.bytes(key.public_key);
    return w.data();
}

Bytes encode(const GovernanceProposal& p) {
    Writer w;
    w.varint(kProposalTag);
    w.varint(p.version);
    w.text(p.network_id);
    w.u8(static_cast<std::uint8_t>(p.kind));
    if (p.kind == GovernanceKind::ParamChange) {
        w.varint(p.changes.size());
        for (const auto& c : p.changes) {
            w.varint(c.id);
            w.amount(Amount::fromRaw(c.old_value));
            w.amount(Amount::fromRaw(c.new_value));
        }
    }
    if (p.kind == GovernanceKind::ValidatorAdd) {
        const Bytes v = encode(p.validator);
        w.raw(v);
    }
    if (p.kind == GovernanceKind::ValidatorRemove) w.hash(p.remove_key_hash);
    if (p.kind == GovernanceKind::RingPause) {
        w.varint(p.ring);
        w.u8(p.pause ? 1 : 0);
    }
    if (p.kind == GovernanceKind::EmergencyPause) {
        w.varint(p.ring);
        w.hash(p.evidence);
    }
    if (p.kind == GovernanceKind::PuzzleOpen) {  // puzzles part 1: kind-specific fields only (older kinds keep their encoding)
        const auto& z = p.puzzle;
        w.varint(z.check);
        w.integer(z.p);
        writePratt(w, z.witness, z.factors, z.steps);
        w.amount(z.prize);
        w.amount(z.deposit);
        w.varint(z.reveal_window);
        w.hash(z.explanation);
        if (z.check == kPuzzleEcLog) {  // kind 2 fields, after the kind 1 ones
            w.integer(z.a);
            w.integer(z.b);
            w.integer(z.gx);
            w.integer(z.gy);
            w.integer(z.n);
            writePratt(w, z.n_witness, z.n_factors, z.n_steps);
        }
    }
    if (p.kind == GovernanceKind::PuzzleClose) w.hash(p.puzzle_id);
    if (p.kind == GovernanceKind::CashSeriesOpen) {  // cash step 3
        w.varint(p.cash_series.series);
        w.u8(static_cast<std::uint8_t>(p.cash_series.role));
        w.varint(p.cash_series.denominations.size());
        for (auto d : p.cash_series.denominations) w.varint(d);
    }
    if (p.kind == GovernanceKind::CashFreeze) {
        w.varint(p.cash_kind_series);
        w.varint(p.cash_kind_denomination);
        w.u8(p.cash_freeze ? 1 : 0);
        w.hash(p.evidence);
    }
    if (p.kind == GovernanceKind::CashClose) {
        w.varint(p.cash_kind_series);
        w.varint(p.cash_kind_denomination);
        w.varint(p.cash_claim_blocks);
        w.varint(p.cash_late_blocks);
        w.hash(p.evidence);
    }
    w.varint(p.effective_height);
    w.varint(p.expiry_height);
    w.varint(p.sequence);
    w.hash(p.validator_set_digest);
    return w.data();
}

Bytes encode(const GovernanceTx& t) {
    Writer w;
    w.varint(kGovernanceTag);
    w.varint(t.version);
    w.u8(static_cast<std::uint8_t>(t.kind));
    if (t.kind == GovernanceTxKind::DoubleVote) {
        const DoubleVote& d = t.proof;
        w.text(t.proposal.network_id);
        w.bytes(t.signer_key);
        w.hash(d.set_digest);
        w.varint(d.h);
        w.varint(d.k);
        w.varint(d.round);
        w.u8(d.phase);
        for (const auto* v : {&d.first, &d.second}) {
            w.u8(*v ? 1 : 0);
            if (*v) w.hash(**v);
        }
        w.bytes(d.first_signature);
        w.bytes(d.second_signature);
        return w.data();
    }
    w.raw(encode(t.proposal));
    w.bytes(t.signer_key);
    w.bytes(t.signature);
    return w.data();
}

Hash256 proposalId(const GovernanceProposal& proposal) {
    Writer w;
    w.text("primechain-next/governance-proposal-id");
    w.bytes(encode(proposal));
    return sha3(w.data());
}

Bytes governanceSigningPayload(const GovernanceTx& tx) {
    Writer w;
    w.text(tx.kind == GovernanceTxKind::Vote ? "primechain-next/governance-vote" : "primechain-next/governance-ready");
    w.text(tx.proposal.network_id);
    w.hash(proposalId(tx.proposal));
    return w.data();
}

bool decode(const Bytes& data, GovernanceProposal& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, GovernanceProposal& o) { return readProposal(r, o, limits); });
}

bool decode(const Bytes& data, GovernanceTx& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, GovernanceTx& o) { return readGovernance(r, o, limits); });
}

Bytes encode(const BlockHeader& header) {
    Writer w;
    writeHeader(w, header);
    return w.data();
}

Bytes encode(const Block& block) {
    Writer w;
    w.varint(kBlockTag);
    w.varint(block.version);
    writeHeader(w, block.header);
    w.varint(block.ranges.size());
    for (const auto& range : block.ranges) w.bytes(encode(range));
    w.varint(block.new_keys.size());
    for (const auto& key : block.new_keys) w.bytes(encode(key));
    w.varint(block.transfers.size());
    for (const auto& t : block.transfers) w.bytes(encode(t));
    w.varint(block.governance.size());
    for (const auto& g : block.governance) w.bytes(encode(g));
    w.u8(block.prime ? 1 : 0);
    if (block.prime) w.bytes(encode(*block.prime));
    w.varint(block.ring_commits.size());
    for (const auto& c : block.ring_commits) w.bytes(encode(c));
    w.varint(block.ring_payees.size());
    for (const auto& p : block.ring_payees) w.bytes(encode(p));
    if (!block.notes.empty()) {  // M2/M3: optional sections, absent when empty (older blocks keep their encoding)
        w.u8(kSectionNotes);
        w.varint(block.notes.size());
        for (const auto& n : block.notes) w.bytes(encode(n));
    }
    if (!block.banks.empty()) {
        w.u8(kSectionBanks);
        w.varint(block.banks.size());
        for (const auto& b : block.banks) w.bytes(encode(b));
    }
    if (!block.refused.empty()) {  // fix 1
        w.u8(kSectionRefused);
        w.bytes(encodeRefusals(block.refused));
    }
    if (!block.puzzles.empty()) {  // puzzles part 1 (never marked refused: an invalid one is left out)
        w.u8(kSectionPuzzles);
        w.varint(block.puzzles.size());
        for (const auto& z : block.puzzles) w.bytes(encode(z));
    }
    if (!block.cash.empty()) {  // cash step 3 (never marked refused)
        w.u8(kSectionCash);
        w.varint(block.cash.size());
        for (const auto& c : block.cash) w.bytes(encode(c));
    }
    if (!block.signers.empty()) {
        w.u8(kSectionSigners);
        w.bytes(block.signers);
    }
    return w.data();
}

Bytes signersLeaf(const Bytes& signers) {
    Writer w;
    w.text("primechain-next/signers");
    w.bytes(signers);
    return w.data();
}

Bytes encodeRefusals(const std::vector<RefusalMark>& refused) {
    Writer w;
    w.varint(refused.size());
    for (const auto& x : refused) {
        w.u8(static_cast<std::uint8_t>(x.section));
        w.varint(x.position);
    }
    return w.data();
}

// Strictly increasing, known sections; positions are checked against the lists by whoever has them.
bool decodeRefusals(const Bytes& data, std::vector<RefusalMark>& out, std::size_t max_count) {
    Reader r(data, 16);
    std::uint64_t n = 0;
    if (!r.varint(n) || n == 0 || n > max_count || n > r.remaining()) return false;
    out.clear();
    for (std::uint64_t i = 0; i < n; ++i) {
        std::uint8_t s = 0;
        std::uint64_t p = 0;
        if (!r.u8(s) || s < 1 || s > 4 || !r.varint(p) || p > 0xffffffffULL) return false;
        RefusalMark x{static_cast<RefusedSection>(s), static_cast<std::uint32_t>(p)};
        if (!out.empty() && !(out.back() < x)) return false;
        out.push_back(x);
    }
    return r.done();
}

bool decode(const Bytes& data, RangeSubmission& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, RangeSubmission& o) { return readRange(r, o, limits, true); });
}

bool decode(const Bytes& data, PrimeSubmission& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, PrimeSubmission& o) { return readPrime(r, o, limits); });
}

bool decode(const Bytes& data, AcceptedRange& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, AcceptedRange& o) { return readAccepted(r, o, limits); });
}

bool decode(const Bytes& data, Block& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, Block& b) {
        // A3.2 N1: each list grows only by the elements actually decoded, so memory follows the
        // bytes received, not a count claimed by the sender.
        auto readList = [&](auto& list, std::size_t max_bytes, std::size_t max_count) {
            std::uint64_t n = 0;
            if (!r.varint(n) || n > limits.max_list || n > max_count || n > r.remaining()) return false;
            list.clear();
            for (std::uint64_t i = 0; i < n; ++i) {
                Bytes raw;
                std::string inner;
                typename std::decay_t<decltype(list)>::value_type item;
                if (!r.bytes(raw, max_bytes) || !decode(raw, item, limits, inner)) return false;
                list.push_back(std::move(item));
            }
            return true;
        };
        if (!expectTag(r, kBlockTag, b.version) || !readHeader(r, b.header, limits) ||
            !readList(b.ranges, limits.max_list * (limits.max_integer_bytes + 2), limits.max_block_ranges) ||
            !readList(b.new_keys, limits.max_key_bytes + 1024, limits.max_list) ||
            !readList(b.transfers, limits.max_list * 64 + limits.max_key_bytes + limits.max_signature_bytes,
                      limits.max_block_items) ||
            !readList(b.governance, 4 * limits.max_key_bytes + 2 * limits.max_signature_bytes + 1024,
                      limits.max_block_items))
            return false;
        std::uint8_t has_prime = 0;
        if (!r.u8(has_prime) || has_prime > 1) return false;
        b.prime.reset();
        if (has_prime) {
            Bytes raw;
            std::string inner;
            AcceptedPrime prime;
            if (!r.bytes(raw, 4 * limits.max_integer_bytes + limits.max_text + 256) || !decode(raw, prime, limits, inner))
                return false;
            b.prime = prime;
        }
        const std::size_t tx_bytes = 4 * limits.max_text + limits.max_key_bytes + limits.max_signature_bytes + 256;
        if (!readList(b.ring_commits, tx_bytes, limits.max_block_items) || !readList(b.ring_payees, tx_bytes, limits.max_block_items))
            return false;
        b.notes.clear();
        b.banks.clear();
        b.refused.clear();
        b.puzzles.clear();
        b.cash.clear();
        b.signers.clear();
        // M2/M3: optional sections, each present only when non-empty, in tag order (one encoding per block).
        const std::size_t note_bytes = 2 * limits.max_text + 2 * limits.max_key_bytes + 2 * limits.max_signature_bytes +
                                       kMaxNoteSchedule * 24 + kMaxNoteMoney * (limits.max_integer_bytes + 24) + 512;
        const std::size_t bank_bytes = (kMaxBankFounders + kMaxBankRoles + 1) *
                                           (2 * limits.max_text + limits.max_key_bytes + limits.max_signature_bytes) +
                                       (kMaxBankFounders + 1) * kMaxNoteMoney * (limits.max_integer_bytes + 24) + 1024;
        std::uint8_t last = 0;
        while (!r.done()) {
            std::uint8_t tag = 0;
            if (!r.u8(tag) || tag <= last) return false;
            last = tag;
            if (tag == kSectionNotes) {
                if (!readList(b.notes, note_bytes, limits.max_block_items) || b.notes.empty()) return false;
            } else if (tag == kSectionBanks) {
                if (!readList(b.banks, bank_bytes, limits.max_block_items) || b.banks.empty()) return false;
            } else if (tag == kSectionRefused) {  // fix 1: every mark names a transaction of the block
                Bytes raw;
                if (!r.bytes(raw, 16 * 4 * limits.max_block_items) || !decodeRefusals(raw, b.refused, 4 * limits.max_block_items))
                    return false;
                for (const auto& x : b.refused) {
                    const std::size_t n = x.section == RefusedSection::Transfers     ? b.transfers.size()
                                          : x.section == RefusedSection::RingCommits ? b.ring_commits.size()
                                          : x.section == RefusedSection::Notes       ? b.notes.size()
                                                                                     : b.banks.size();
                    if (x.position >= n) return false;
                }
            } else if (tag == kSectionPuzzles) {
                if (!readList(b.puzzles, tx_bytes, limits.max_block_items) || b.puzzles.empty()) return false;
            } else if (tag == kSectionCash) {
                const std::size_t cash_bytes = kMaxCashLeavesPerBlock * 40 + kMaxNoteMoney * (limits.max_integer_bytes + 24) + tx_bytes;
                if (!readList(b.cash, cash_bytes, kMaxCashTxPerBlock) || b.cash.empty()) return false;
            } else if (tag == kSectionSigners) {
                if (!r.bytes(b.signers, limits.max_list) || b.signers.empty()) return false;
            } else {
                return false;
            }
        }
        return true;
    });
}

Hash256 submissionHash(const RangeSubmission& range) {
    Writer w;
    w.text("primechain-next/range-submission-id");
    const Bytes body = encode(range);
    w.bytes(body);
    return sha3(w.data());
}

bool decode(const Bytes& data, AcceptedPrime& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, AcceptedPrime& o) { return readAcceptedPrime(r, o, limits); });
}

bool decode(const Bytes& data, KeyRecord& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, KeyRecord& o) { return readKey(r, o, limits); });
}

bool decode(const Bytes& data, Transfer& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, Transfer& o) { return readTransfer(r, o, limits); });
}

bool decode(const Bytes& data, ValidatorRecord& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, ValidatorRecord& o) { return readValidator(r, o, limits); });
}

Hash256 submissionHash(const PrimeSubmission& prime) {
    Writer w;
    w.text("primechain-next/prime-submission-id");
    const Bytes body = encode(prime);
    w.bytes(body);
    return sha3(w.data());
}

Bytes ringCommitSigningPayload(const RingCommit& commit) {
    Writer w;
    w.text("primechain-next/ring-commit");
    writeRingCommitFields(w, commit);
    return w.data();
}

Bytes ringPayeeSigningPayload(const RingPayee& payee) {
    Writer w;
    w.text("primechain-next/ring-payee");
    writeRingPayeeFields(w, payee);
    return w.data();
}

Bytes encode(const RingCommit& commit) {
    Writer w;
    writeRingCommitFields(w, commit);
    w.bytes(commit.signature);
    return w.data();
}

Bytes encode(const RingPayee& payee) {
    Writer w;
    writeRingPayeeFields(w, payee);
    w.bytes(payee.signature);
    return w.data();
}

Bytes noteSigningPayload(const NoteTx& tx) {
    Writer w;
    w.text("primechain-next/note");
    writeNoteFields(w, tx);
    return w.data();
}

Bytes encode(const NoteTx& tx) {
    Writer w;
    writeNoteFields(w, tx);
    w.bytes(tx.holder_key);
    w.bytes(tx.signature);
    w.bytes(tx.holder_signature);
    return w.data();
}

bool decode(const Bytes& data, NoteTx& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, NoteTx& o) { return readNote(r, o, limits); });
}

Hash256 noteId(const NoteTx& issue) {
    Writer w;
    w.text("primechain-next/note-id");
    w.bytes(noteSigningPayload(issue));
    return sha3(w.data());
}

Bytes bankSigningPayload(const BankTx& tx) {
    Writer w;
    w.text("primechain-next/bank");
    writeBankFields(w, tx);
    return w.data();
}

Bytes encode(const BankTx& tx) {
    Writer w;
    writeBankFields(w, tx);
    w.bytes(tx.signature);
    w.varint(tx.cosigners.size());
    for (const auto& s : tx.cosigners) {
        w.text(s.address);
        w.bytes(s.key);
        w.bytes(s.signature);
    }
    return w.data();
}

bool decode(const Bytes& data, BankTx& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, BankTx& o) { return readBank(r, o, limits); });
}

Hash256 bankId(const BankTx& found) {
    Writer w;
    w.text("primechain-next/bank-id");
    w.bytes(bankSigningPayload(found));
    return sha3(w.data());
}

Hash256 redemptionId(const BankTx& redeem) {
    Writer w;
    w.text("primechain-next/redemption-id");
    w.bytes(bankSigningPayload(redeem));
    return sha3(w.data());
}

Hash256 fedLoanId(const BankTx& borrow) {
    Writer w;
    w.text("primechain-next/fed-loan-id");
    w.bytes(bankSigningPayload(borrow));
    return sha3(w.data());
}

namespace {
Address keylessAddress(const char* prefix, const Hash256& d) {
    static const char* digits = "0123456789abcdef";
    std::string out = prefix;
    for (std::size_t i = 0; i < 20; ++i) {
        out += digits[d[i] >> 4];
        out += digits[d[i] & 15];
    }
    return out;
}
}  // namespace

Hash256 fxTradeId(const BankTx& trade) {
    Writer w;
    w.text("primechain-next/fx-trade-id");
    w.bytes(bankSigningPayload(trade));
    return sha3(w.data());
}

Address auctionEscrowAddress() {
    Writer w;
    w.text("primechain-next/auction-escrow");
    return keylessAddress("pcau1_", sha3(w.data()));
}

Address fxEscrowAddress() {
    Writer w;
    w.text("primechain-next/fx-escrow");
    return keylessAddress("pcfx1_", sha3(w.data()));
}

bool fxCurrencyKnown(std::uint64_t c) { return c == kFxBtc || c == kFxUsdtTron; }
std::uint64_t fxDecimals(std::uint64_t c) { return c == kFxBtc ? 8 : 6; }
const char* fxCurrencyName(std::uint64_t c) { return c == kFxBtc ? "BTC" : c == kFxUsdtTron ? "USDT-TRON" : "?"; }

Address fedFundAddress() {
    Writer w;
    w.text("primechain-next/fed-fund");
    return keylessAddress("pcfd1_", sha3(w.data()));
}

Address fedLoanAddress(const Hash256& loan) {
    Writer w;
    w.text("primechain-next/fed-loan");
    w.hash(loan);
    return keylessAddress("pcfl1_", sha3(w.data()));
}

Address reserveAddress(const Hash256& bank) {
    Writer w;
    w.text("primechain-next/reserve-account");
    w.hash(bank);
    const Hash256 d = sha3(w.data());
    static const char* digits = "0123456789abcdef";
    std::string out = "pcrs1_";
    for (std::size_t i = 0; i < 20; ++i) {
        out += digits[d[i] >> 4];
        out += digits[d[i] & 15];
    }
    return out;
}

Bytes encode(const RingReveal& v) {
    Writer w;
    w.varint(kRingRevealTag);
    w.varint(v.version);
    w.varint(v.commit_height);
    w.varint(v.commit_index);
    w.bytes(v.salt);
    w.varint(v.certificate_type);
    w.varint(v.certificate_version);
    w.bytes(v.certificate);
    return w.data();
}

bool decode(const Bytes& data, RingCommit& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, RingCommit& o) { return readRingCommit(r, o, limits); });
}

bool decode(const Bytes& data, RingReveal& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, RingReveal& o) { return readRingReveal(r, o); });
}

bool decode(const Bytes& data, RingPayee& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, RingPayee& o) { return readRingPayee(r, o, limits); });
}

Hash256 certificateHash(std::uint64_t type, std::uint64_t version, const Bytes& certificate) {
    Writer w;
    w.text("primechain-next/certificate");
    w.varint(type);
    w.varint(version);
    w.bytes(certificate);
    return sha3(w.data());
}

// ring-records section 2: hash(tag || network || discoverer || salt || hash(certificate)).
Hash256 ringCommitment(const std::string& network_id, const Address& discoverer, const Bytes& salt,
                       const Hash256& certificate_hash) {
    Writer w;
    w.text("primechain-next/ring-commitment");
    w.text(network_id);
    w.text(discoverer);
    w.bytes(salt);
    w.hash(certificate_hash);
    return sha3(w.data());
}

Hash256 blockHash(const BlockHeader& header) {
    Writer w;
    w.text("primechain-next/block-header");
    const Bytes body = encode(header);
    w.bytes(body);
    return sha3(w.data());
}

std::vector<Bytes> rangesRootLeaves(const Block& block) {
    std::vector<Bytes> leaves;
    leaves.reserve(block.ranges.size() + block.new_keys.size() + 1);
    for (const auto& range : block.ranges) leaves.push_back(encode(range));
    for (const auto& key : block.new_keys) leaves.push_back(encode(key));
    if (block.prime) leaves.push_back(encode(*block.prime));
    return leaves;
}


Bytes puzzleSigningPayload(const PuzzleTx& tx) {
    Writer w;
    w.text("primechain-next/puzzle");
    writePuzzleFields(w, tx);
    return w.data();
}

Bytes encode(const PuzzleTx& tx) {
    Writer w;
    writePuzzleFields(w, tx);
    if (tx.kind == PuzzleKind::Commit) w.bytes(tx.signature);
    return w.data();
}

bool decode(const Bytes& data, PuzzleTx& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, PuzzleTx& o) { return readPuzzle(r, o, limits); });
}

Hash256 puzzleCommitment(const std::string& network_id, const Hash256& puzzle, const Address& solver, const Bytes& salt,
                         const Integer& answer) {
    Writer w;
    w.text("primechain-next/puzzle-commitment");
    w.text(network_id);
    w.hash(puzzle);
    w.text(solver);
    w.bytes(salt);
    w.integer(answer);
    return sha3(w.data());
}

Address puzzleVaultAddress(const Hash256& puzzle) {
    Writer w;
    w.text("primechain-next/puzzle-vault");
    w.hash(puzzle);
    return keylessAddress("pcpz1_", sha3(w.data()));
}

Bytes cashSigningPayload(const CashTx& tx) {
    Writer w;
    w.text("primechain-next/cash");
    writeCashFields(w, tx);
    return w.data();
}

Bytes encode(const CashTx& tx) {
    Writer w;
    writeCashFields(w, tx);
    if (cashSigned(tx.kind)) w.bytes(tx.signature);
    return w.data();
}

bool decode(const Bytes& data, CashTx& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, CashTx& o) { return readCash(r, o, limits); });
}

Hash256 cashTxId(const CashTx& tx) { return sha3(encode(tx)); }

const char* moneyCauseName(MoneyCause c) {
    switch (c) {
    case MoneyCause::None: return "";
    case MoneyCause::BankFound: return "bank-found";
    case MoneyCause::BankRedeem: return "bank-redeem";
    case MoneyCause::BankSettle: return "bank-settle";
    case MoneyCause::BankReserve: return "bank-reserve";
    case MoneyCause::BankRelease: return "bank-release";
    case MoneyCause::BankRate: return "bank-rate";
    case MoneyCause::BankBorrow: return "fed-borrow";
    case MoneyCause::BankRepay: return "fed-repay";
    case MoneyCause::FxTrade: return "fx-trade";
    case MoneyCause::FxFill: return "fx-fill";
    case MoneyCause::FxDispute: return "fx-dispute";
    case MoneyCause::BankService: return "bank-service";
    case MoneyCause::BankDeposit: return "bank-deposit";
    case MoneyCause::ReserveShare: return "reserve-share";
    case MoneyCause::ReserveTopUp: return "reserve-top-up";
    case MoneyCause::RedemptionOverdue: return "redemption-overdue";
    case MoneyCause::FedLoanDefault: return "fed-loan-default";
    case MoneyCause::FedLoanClosed: return "fed-loan-closed";
    case MoneyCause::FxPaid: return "fx-paid";
    case MoneyCause::FxRefund: return "fx-refund";
    case MoneyCause::NoteIssue: return "note-issue";
    case MoneyCause::NoteEndorse: return "note-endorse";
    case MoneyCause::NotePay: return "note-pay";
    case MoneyCause::NoteClaim: return "note-claim";
    case MoneyCause::NoteBid: return "note-bid";
    case MoneyCause::NoteAuction: return "note-auction";
    case MoneyCause::AccountLien: return "account-lien";
    case MoneyCause::PuzzleCommit: return "puzzle-commit";
    case MoneyCause::PuzzleReveal: return "puzzle-reveal";
    case MoneyCause::PuzzleFund: return "puzzle-fund";
    case MoneyCause::PuzzleClose: return "puzzle-close";
    case MoneyCause::PuzzleRefund: return "puzzle-refund";
    case MoneyCause::PuzzlePrize: return "puzzle-prize";
    case MoneyCause::CashBuy: return "cash-buy";
    case MoneyCause::CashRefresh: return "cash-refresh";
    case MoneyCause::CashRedeem: return "cash-redeem";
    case MoneyCause::CashSeal: return "cash-seal";
    case MoneyCause::CashClaim: return "cash-claim";
    case MoneyCause::CashStamp: return "cash-stamp";
    case MoneyCause::CashClaimPaid: return "cash-claim-paid";
    case MoneyCause::CashRest: return "cash-rest";
    case MoneyCause::ValidatorPay: return "validator-pay";
    case MoneyCause::RingIncome: return "ring-income";
    }
    return nullptr;
}

bool isMoneyCause(std::uint8_t v) { return moneyCauseName(static_cast<MoneyCause>(v)) != nullptr; }

Hash256 cashClaimSeal(const CashTx& claim) {
    Writer w;
    w.text("primechain-next/cash-claim-seal");
    writeCashFields(w, claim);
    return sha3(w.data());
}

Bytes encode(const CashSubmission& s) {
    Writer w;
    w.varint(kCashSubmissionTag);
    w.varint(kVersion1);
    w.bytes(encode(s.tx));
    w.bytes(s.proof);
    return w.data();
}

bool decode(const Bytes& data, CashSubmission& out, const Limits& limits, std::string& error) {
    return decodeStrict(data, out, limits, error, [&](Reader& r, CashSubmission& o) {
        std::uint64_t version = 0;
        Bytes raw;
        std::string inner;
        return expectTag(r, kCashSubmissionTag, version) && version == kVersion1 && r.bytes(raw, 64u << 10) &&
               decode(raw, o.tx, limits, inner) &&
               r.bytes(o.proof, kMaxCashProofBytes) && cashHasProof(o.tx.kind) != o.proof.empty();
    });
}

Address cashVaultAddress(std::uint32_t series, std::uint32_t denomination) {
    Writer w;
    w.text("primechain-next/cash-vault");
    w.varint(series);
    w.varint(denomination);
    return keylessAddress("pccv1_", sha3(w.data()));
}

std::optional<Address> cashPayee(const std::array<std::uint32_t, kCashPublicValues>& pv) {
    std::array<std::uint8_t, 20> bytes{};
    for (std::size_t i = 0; i < 8; ++i) {
        const std::uint32_t v = pv[32 + i];
        if (v >= (1u << 20)) return std::nullopt;
        for (unsigned b = 0; b < 20; ++b) {  // bit 19 of piece i is bit 20 * i of the address, first byte first
            const unsigned at = 20 * i + b;
            if (v >> (19 - b) & 1) bytes[at / 8] |= static_cast<std::uint8_t>(0x80 >> (at % 8));
        }
    }
    Hash256 d{};
    std::copy(bytes.begin(), bytes.end(), d.begin());
    return keylessAddress(kHybridAddressPrefix, d);
}

std::array<std::uint32_t, 8> cashPayeeValues(const Address& a) {
    std::array<std::uint32_t, 8> out{};
    if (a.size() != 46 || a.rfind(kHybridAddressPrefix, 0) != 0) return out;
    std::array<std::uint8_t, 20> bytes{};
    for (std::size_t i = 0; i < 20; ++i) {
        auto nib = [&](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
        const int hi = nib(a[6 + 2 * i]), lo = nib(a[7 + 2 * i]);
        if (hi < 0 || lo < 0) return {};
        bytes[i] = static_cast<std::uint8_t>(hi << 4 | lo);
    }
    for (unsigned at = 0; at < 160; ++at)
        if (bytes[at / 8] & (0x80 >> (at % 8))) out[at / 20] |= 1u << (19 - at % 20);
    return out;
}

Integer puzzleTarget(const Integer& p, const Hash256& previous_block, const Hash256& puzzle) {
    // Enough hash output to exceed p by 128 bits, so the reduction is close to uniform.
    const std::size_t want = (mpz_sizeinbase(p.get_mpz_t(), 2) + 128 + 7) / 8;
    Bytes stream;
    for (std::uint64_t i = 0; stream.size() < want; ++i) {
        Writer w;
        w.text("primechain-next/puzzle-target");
        w.hash(previous_block);
        w.hash(puzzle);
        w.varint(i);
        const Hash256 d = sha3(w.data());
        stream.insert(stream.end(), d.begin(), d.end());
    }
    Integer x;
    mpz_import(x.get_mpz_t(), want, 1, 1, 1, 0, stream.data());
    const Integer range = p - 3;  // h in [2, p - 2]
    return Integer(x % range) + 2;
}

void puzzlePoint(const PuzzleSpec& z, const Hash256& previous_block, const Hash256& puzzle, Integer& px, Integer& py) {
    const Integer& p = z.p;
    const std::size_t want = (mpz_sizeinbase(p.get_mpz_t(), 2) + 128 + 7) / 8;
    const Integer half = (p - 1) / 2, quarter = (p + 1) / 4;
    for (std::uint64_t attempt = 0;; ++attempt) {
        Bytes stream;
        for (std::uint64_t i = 0; stream.size() < want + 1; ++i) {
            Writer w;
            w.text("primechain-next/puzzle-point");
            w.hash(previous_block);
            w.hash(puzzle);
            w.varint(attempt);
            w.varint(i);
            const Hash256 d = sha3(w.data());
            stream.insert(stream.end(), d.begin(), d.end());
        }
        Integer x;
        mpz_import(x.get_mpz_t(), want, 1, 1, 1, 0, stream.data());
        x %= p;
        Integer rhs = (x * x % p * x + z.a * x + z.b) % p;
        if (rhs < 0) rhs += p;
        Integer e;
        mpz_powm(e.get_mpz_t(), rhs.get_mpz_t(), half.get_mpz_t(), p.get_mpz_t());
        if (rhs == 0 || e != 1) continue;  // not a nonzero square: next x (a prime-order curve has no point with y = 0)
        Integer y;
        mpz_powm(y.get_mpz_t(), rhs.get_mpz_t(), quarter.get_mpz_t(), p.get_mpz_t());  // p = 3 mod 4
        if ((mpz_odd_p(y.get_mpz_t()) ? 1 : 0) != (stream[want] & 1)) y = p - y;
        px = x;
        py = y;
        return;
    }
}


void encode(Writer& w, const Hash256& id, const Puzzle& z) {
    w.hash(id);
    GovernanceProposal carrier;  // the spec, in its proposal encoding
    carrier.kind = GovernanceKind::PuzzleOpen;
    carrier.puzzle = z.spec;
    w.bytes(encode(carrier));
    w.u8(static_cast<std::uint8_t>(z.status));
    w.integer(z.target);
    if (z.spec.check == kPuzzleEcLog) w.integer(z.target_y);
    w.varint(z.opened);
    w.varint(z.first_valid);
    w.varint(z.settled);
    w.text(z.winner);
    w.integer(z.answer);
    w.varint(z.commits.size());
    for (const auto& c : z.commits) {
        w.varint(c.height);
        w.varint(c.index);
        w.text(c.solver);
        w.hash(c.commitment);
        w.integer(c.deposit_asset);
        w.amount(c.deposit);
        w.u8(c.revealed ? 1 : 0);
    }
}

bool decode(Reader& r, Hash256& id, Puzzle& z, const Limits& l) {
    Bytes raw;
    GovernanceProposal carrier;
    std::string inner;
    std::uint8_t status = 0, revealed = 0;
    std::uint64_t commits = 0;
    z = Puzzle{};
    if (!r.hash(id) || !r.bytes(raw, 64u << 10) || !decode(raw, carrier, l, inner) || carrier.kind != GovernanceKind::PuzzleOpen ||
        !r.u8(status) || status < 1 || status > 5 || !r.integer(z.target) ||
        (carrier.puzzle.check == kPuzzleEcLog && !r.integer(z.target_y)) || !r.varint(z.opened) || !r.varint(z.first_valid) ||
        !r.varint(z.settled) || !r.text(z.winner, l.max_text) || !r.integer(z.answer) || !r.varint(commits) ||
        commits > kMaxPuzzleCommits)
        return false;
    {  // canonical: the carrier holds the spec only, as encode() writes it
        GovernanceProposal canon;
        canon.kind = GovernanceKind::PuzzleOpen;
        canon.puzzle = carrier.puzzle;
        if (encode(canon) != raw) return false;
    }
    z.spec = carrier.puzzle;
    z.status = static_cast<Puzzle::Status>(status);
    for (std::uint64_t j = 0; j < commits; ++j) {
        PuzzleCommitRecord c;
        if (!r.varint(c.height) || !r.varint(c.index) || !r.text(c.solver, l.max_text) || !r.hash(c.commitment) ||
            !r.integer(c.deposit_asset) || !r.amount(c.deposit) || !r.u8(revealed) || revealed > 1)
            return false;
        c.revealed = revealed == 1;
        z.commits.push_back(std::move(c));
    }
    return true;
}

}  // namespace primechain::next
