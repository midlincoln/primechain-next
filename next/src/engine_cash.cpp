// Cash, step 3 (docs/monetary-layer.md, "Wiring cash into the protocol" and "Cash step 3, the remaining
// details"; decided 2026-12-23).
//
// A kind (series, denomination) is opened by a CashSeriesOpen vote. Each kind has a keyless vault, a
// depth-32 Poseidon2 tree of note commitments, its last 100 roots, a count and running hash of its
// nullifiers, and a frozen flag. A bank buys notes into a kind's tree by paying their value into the
// vault. A spend (refresh or redemption) carries the public values of a STARK proof; the proof travels
// beside the block. A spend uses up a value note and a stamp (two nullifiers): the stamp's value goes
// to the Fed fund; a refresh adds the new note, a redemption pays the payee from the vault, oldest
// primes first. Cash transactions are never included as refused: an invalid one is left out (live) or
// makes the block invalid (strict).
//
// Claims (monetary-layer.md, "Claims on a closed kind"; decided 2026-12-26): a frozen kind can be closed for
// good by vote. Its holders then seal and open claims that show the note's secret, checked against the tree
// and the nullifiers without any proof, and the vault is shared among the claimed notes.
//
// In the state store: the leaves of every kind (wallets fetch them in ranges), the nullifiers (looked
// up, never loaded whole) and each vault's lots in the order they came in. The per-kind records are in
// the light state and committed by privacy_root.
#include "primechain_next/engine.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/stark_plonky3.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>

namespace primechain::next {

namespace stark = primechain_next::stark;

namespace {
using state::Table;
using Kid = CashKindId;

Bytes kindKey(const Kid& k) {
    Bytes out;
    for (std::uint32_t v : {k.first, k.second})
        for (int b = 3; b >= 0; --b) out.push_back(static_cast<std::uint8_t>(v >> (8 * b)));
    return out;
}
Bytes indexedKey(const Kid& k, std::uint64_t i) {
    Bytes out = kindKey(k);
    state::appendU64(out, i);
    return out;
}
Bytes digestBytes(const cash::Digest& d) {
    Bytes out;
    cash::appendDigest(out, d);
    return out;
}
cash::Digest slice(const std::array<std::uint32_t, kCashPublicValues>& pv, std::size_t at) {
    cash::Digest d;
    for (std::size_t i = 0; i < 8; ++i) d[i] = pv[at + i];
    return d;
}
void writeDigest(Writer& w, const cash::Digest& d) {
    for (auto v : d) w.varint(v);
}
bool readDigest(Reader& r, cash::Digest& d) {
    for (auto& v : d) {
        std::uint64_t x = 0;
        if (!r.varint(x) || x >= cash::kFieldP) return false;
        v = static_cast<std::uint32_t>(x);
    }
    return true;
}
Hash256 chain(const Hash256& h, const Bytes& item) {
    Writer w;
    w.hash(h);
    w.bytes(item);
    return sha3(w.data());
}
constexpr std::size_t kMaxWaitingSpends = 64;      // memory audit, finding 2
constexpr std::size_t kMaxWaitingClaims = 256;     // seal transactions, and claims, each (a claim is under 300 bytes)
bool cashHasClosing(const std::map<CashKindId, CashKindState>& kinds) {
    return std::any_of(kinds.begin(), kinds.end(), [](const auto& e) { return e.second.closing.has_value(); });
}
constexpr double kVerificationsPerSecond = 4.0;    // memory audit, finding 1 (all clients together)
Kid cashValueKind(const CashTx& t) {
    return {t.public_values[stark::kPubValueSeries], t.public_values[stark::kPubValueDenom]};
}
Kid cashStampKind(const CashTx& t) {
    return {t.public_values[stark::kPubStampSeries], t.public_values[stark::kPubStampDenom]};
}
// Table::CashClaims, by the first byte of the key:
//   S seal                -> block, place among all seals
//   H block seal          -> (empty): when to forget a seal
//   L kind leaf           -> CashClaimRecord
//   N nullifier           -> kind leaf
//   Q kind place          -> leaf, the block its claim was opened in
Bytes claimKey(char table, const Bytes& rest) {
    Bytes out{static_cast<std::uint8_t>(table)};
    out.insert(out.end(), rest.begin(), rest.end());
    return out;
}
Bytes hashBytes(const Hash256& h) { return Bytes(h.begin(), h.end()); }
Bytes twoNumbers(std::uint64_t a, std::uint64_t b) {
    Bytes out;
    state::appendU64(out, a);
    state::appendU64(out, b);
    return out;
}
std::uint64_t numberAt(const Bytes& b, std::size_t at) {
    if (b.size() < at + 8) throw std::logic_error("a stored cash claim row is malformed");
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) v = v << 8 | b[at + i];
    return v;
}
Bytes encodeClaim(const Engine::CashClaimRecord& c) {
    Writer w;
    w.varint(c.sealed);
    w.varint(c.order);
    w.varint(c.place);
    w.text(c.payee);
    writeDigest(w, c.nullifier);
    w.u8(c.paid ? 1 : 0);
    return w.data();
}
}  // namespace

// ---------------------------------------------------------------- the votes

bool Engine::checkCashProposal(const GovernanceProposal& p, std::string& error) const {
    if (p.kind == GovernanceKind::CashSeriesOpen) {
        const auto& s = p.cash_series;
        if (s.series == 0) { error = "governance: cash series count from 1"; return false; }
        if (cash_series_.count(s.series)) { error = "governance: that cash series is already open"; return false; }
        // Outside reviewer 1 (2026-12-26): a vote for a later number used to be scheduled and then vanish at
        // activation. One series at a time, the next number only.
        for (const auto& [effective, q] : scheduled_)
            if (q.kind == GovernanceKind::CashSeriesOpen) {
                error = "governance: cash series " + std::to_string(q.cash_series.series) + " is voted and waits for its notice; vote the next one after it opens";
                return false;
            }
        if (s.series != cash_series_.size() + 1) {
            error = "governance: the next cash series is " + std::to_string(cash_series_.size() + 1);
            return false;
        }
        if (s.role != CashRole::Value && s.role != CashRole::Stamp) { error = "governance: unknown cash role"; return false; }
        if (s.denominations.empty() || s.denominations.size() > kMaxCashDenominations) {
            error = "governance: a cash series has 1 to 8 denominations";
            return false;
        }
        for (std::size_t i = 0; i < s.denominations.size(); ++i) {
            const auto d = s.denominations[i];
            if (d == 0 || d >= cash::kFieldP || (i > 0 && d <= s.denominations[i - 1])) {
                error = "governance: cash denominations are increasing, each from 1 to p - 1";
                return false;
            }
        }
        return true;
    }
    if (p.kind == GovernanceKind::CashFreeze) {
        if (!cash_kinds_.count({p.cash_kind_series, p.cash_kind_denomination})) { error = "governance: no such cash kind"; return false; }
        if (p.cash_freeze && p.evidence == Hash256{}) {
            error = "governance: a cash freeze needs the hash of its report";
            return false;
        }
        if (cash_kinds_.at({p.cash_kind_series, p.cash_kind_denomination}).closing) { error = "governance: that cash kind is closed for good"; return false; }
    }
    if (p.kind == GovernanceKind::CashClose) {
        const auto it = cash_kinds_.find({p.cash_kind_series, p.cash_kind_denomination});
        if (it == cash_kinds_.end()) { error = "governance: no such cash kind"; return false; }
        if (it->second.closing) { error = "governance: that cash kind is closed already"; return false; }
        if (!it->second.frozen) { error = "governance: only a frozen cash kind can be closed"; return false; }
        if (p.evidence == Hash256{}) { error = "governance: closing a cash kind needs the hash of its report"; return false; }
        if (p.cash_claim_blocks < kMinCashClaimBlocks || p.cash_claim_blocks > kMaxCashClaimBlocks || p.cash_late_blocks > kMaxCashLateBlocks) {
            error = "governance: a claim window is 100 to 10,000,000 blocks, the late one at most 100,000,000";
            return false;
        }
    }
    return true;
}

void Engine::activateCashProposal(const GovernanceProposal& p, std::uint64_t height) {
    if (p.kind == GovernanceKind::CashSeriesOpen) {
        const auto& s = p.cash_series;
        if (s.series != cash_series_.size() + 1 || cash_series_.count(s.series)) return;  // series count from 1, in order
        cash_series_[s.series] = s.role;
        for (auto d : s.denominations) {
            CashKindState k;
            k.role = s.role;
            cash_kinds_.emplace(Kid{s.series, d}, std::move(k));
        }
    } else if (p.kind == GovernanceKind::CashFreeze) {
        const auto it = cash_kinds_.find({p.cash_kind_series, p.cash_kind_denomination});
        if (it != cash_kinds_.end() && !it->second.closing) it->second.frozen = p.cash_freeze;
    } else if (p.kind == GovernanceKind::CashClose) {
        const auto it = cash_kinds_.find({p.cash_kind_series, p.cash_kind_denomination});
        if (it == cash_kinds_.end() || it->second.closing || !it->second.frozen) return;  // unfrozen meanwhile
        CashClosing c;
        c.closed = height;
        c.claim_end = height + p.cash_claim_blocks;
        c.late_end = c.claim_end + p.cash_late_blocks;
        it->second.closing = c;
    }
}

// ---------------------------------------------------------------- form

bool Engine::checkCashForm(const CashTx& t, std::string& error) const {
    if (t.version != kVersion1) { error = "unsupported cash transaction version"; return false; }
    if (t.network_id != policy_.network_id) { error = "wrong network"; return false; }
    if (t.kind == CashTxKind::Buy) {
        if (t.buyer.empty()) { error = "missing buyer"; return false; }
        if (t.nonce == 0) { error = "nonces start at 1"; return false; }
        if (t.leaves.empty() || t.leaves.size() > kMaxCashLeavesPerBlock) { error = "a buy adds 1 to 8 notes"; return false; }
        for (const auto& leaf : t.leaves)
            if (!cash::validDigest(leaf)) { error = "a note commitment is not in the field"; return false; }
        if (t.money.empty() || t.money.size() > kMaxNoteMoney) { error = "a buy pays in 1 to 64 primes"; return false; }
        for (std::size_t i = 0; i < t.money.size(); ++i) {
            if (!ledger_.isMainPrime(t.money[i].asset)) { error = "unknown asset in the payment"; return false; }
            if (t.money[i].amount == Amount{}) { error = "a zero amount in the payment"; return false; }
            for (std::size_t j = 0; j < i; ++j)
                if (t.money[j].asset == t.money[i].asset) { error = "an asset twice in the payment"; return false; }
        }
        if (!ledger_.isMainPrime(t.fee_asset)) { error = "unknown fee asset"; return false; }
        if (t.fee < Amount::fromRaw(parameter(Param::MinFee))) { error = "fee below the minimum"; return false; }
        return checkSigned(cashSigningPayload(t), t.buyer, t.public_key, t.signature, error);
    }
    if (t.kind == CashTxKind::Seal) {
        if (t.buyer.empty()) { error = "missing sender"; return false; }
        if (t.nonce == 0) { error = "nonces start at 1"; return false; }
        if (t.seals.empty() || t.seals.size() > kMaxCashSealsPerTx) { error = "1 to 16 seals at a time"; return false; }
        if (!ledger_.isMainPrime(t.fee_asset)) { error = "unknown fee asset"; return false; }
        if (t.fee < Amount::fromRaw(parameter(Param::MinFee))) { error = "fee below the minimum"; return false; }
        return checkSigned(cashSigningPayload(t), t.buyer, t.public_key, t.signature, error);
    }
    if (t.kind == CashTxKind::Claim) {
        for (const auto* part : {&t.note_key, &t.note_randomness})
            for (auto v : *part)
                if (v >= cash::kFieldP) { error = "the note's secret is not in the field"; return false; }
        if (!isUserAddress(t.payee)) { error = "the payee is not an address"; return false; }
        return true;
    }
    if (!cashHasProof(t.kind)) { error = "unknown cash transaction kind"; return false; }
    const std::uint32_t mode = t.public_values[stark::kPubMode];
    if (mode != (t.kind == CashTxKind::Redeem ? 1u : 0u)) { error = "the proof's mode does not match the transaction"; return false; }
    if (t.kind == CashTxKind::Redeem && !cashPayee(t.public_values)) { error = "the payee is not an address"; return false; }
    if (t.proof_hash == Hash256{}) { error = "missing proof hash"; return false; }
    return true;
}

bool Engine::checkCashBuyer(const Address& buyer, std::string& error) const {
    const auto role = bankRoleOf(banks_, buyer);
    if (!role || role->second != BankRole::Operations) { error = "a buyer is a bank's operations address"; return false; }
    if (!bankActive(banks_.banks.at(role->first))) { error = "the bank is not active"; return false; }
    return true;
}

// The checks of a spend that need no proof (cheap, done first; memory audit finding 1).
bool Engine::checkCashSpendState(const CashTx& t, std::string& error) const {
    const auto v = cash_kinds_.find(cashValueKind(t));
    const auto s = cash_kinds_.find(cashStampKind(t));
    if (v == cash_kinds_.end() || s == cash_kinds_.end()) { error = "no such cash kind"; return false; }
    if (v->second.role != CashRole::Value) { error = "the note is not of a value kind"; return false; }
    if (s->second.role != CashRole::Stamp) { error = "the stamp is not of a stamp kind"; return false; }
    if (v->second.frozen || s->second.frozen) { error = "the kind is frozen"; return false; }
    if (t.public_values[stark::kPubNetwork] != cash::networkNumber(policy_.network_id)) { error = "the proof is for another network"; return false; }
    const cash::Digest vroot = slice(t.public_values, 0), sroot = slice(t.public_values, 8);
    auto recent = [](const CashKindState& k, const cash::Digest& r) { return std::find(k.roots.begin(), k.roots.end(), r) != k.roots.end(); };
    if (!recent(v->second, vroot) || !recent(s->second, sroot)) { error = "the proof names a root that is not among the last 100"; return false; }
    const cash::Digest nv = slice(t.public_values, 16), ns = slice(t.public_values, 24);
    if (nv == ns) { error = "the two nullifiers are equal"; return false; }
    if (cashNullifierSpent(nv) || cashNullifierSpent(ns)) { error = "a note already spent"; return false; }
    return true;
}

bool Engine::cashNullifierSpent(const cash::Digest& n) const {
    return ledger_.state().get(Table::CashNullifiers, digestBytes(n)).has_value();
}

// ---------------------------------------------------------------- claims

bool Engine::checkCashSealer(const CashTx& t, std::string& error) const {
    if (std::none_of(cash_kinds_.begin(), cash_kinds_.end(), [](const auto& e) { return e.second.closing && !e.second.closing->done; })) {
        error = "no cash kind takes claims now";
        return false;
    }
    if (arrested(t.buyer)) { error = arrestText(t.buyer); return false; }
    return true;
}

std::optional<Engine::CashClaimRecord> Engine::cashClaim(const CashKindId& id, std::uint64_t leaf) const {
    const auto raw = ledger_.state().get(Table::CashClaims, claimKey('L', indexedKey(id, leaf)));
    if (!raw) return std::nullopt;
    CashClaimRecord c;
    Reader r(*raw, policy_.limits.max_integer_bytes);
    std::uint8_t paid = 0;
    if (!r.varint(c.sealed) || !r.varint(c.order) || !r.varint(c.place) || !r.text(c.payee, policy_.limits.max_text) ||
        !readDigest(r, c.nullifier) || !r.u8(paid) || !r.done())
        throw std::logic_error("a stored cash claim is malformed");
    c.paid = paid == 1;
    return c;
}

// The note is opened, not proved: whoever could forge proofs gains nothing here. Its commitment must be the
// leaf at the place named, its nullifier not recorded as spent, and the claim sealed in an earlier block. The
// claim sealed first keeps the note until it is paid, so copying an opened claim comes too late.
bool Engine::checkCashClaim(const CashTx& t, CashClaimRecord* record, std::string& error) const {
    const std::uint64_t h = height_ + 1;
    const Kid id{t.series, t.denomination};
    const auto k = cash_kinds_.find(id);
    if (k == cash_kinds_.end()) { error = "no such cash kind"; return false; }
    if (!k->second.closing || h < k->second.closing->closed) { error = "the kind is not closed: its notes are not claimed"; return false; }
    const CashClosing& c = *k->second.closing;
    if (h > c.late_end || c.done) { error = "claims on this kind have ended"; return false; }
    const auto seal = ledger_.state().get(Table::CashClaims, claimKey('S', hashBytes(cashClaimSeal(t))));
    if (!seal) { error = "the claim is not sealed (or its seal is older than 1,000 blocks)"; return false; }
    CashClaimRecord n;
    n.sealed = numberAt(*seal, 0);
    n.order = numberAt(*seal, 8);
    if (n.sealed >= h) { error = "a claim is opened at least one block after its seal"; return false; }
    if (n.sealed + kCashSealBlocks < h) { error = "the claim is not sealed (or its seal is older than 1,000 blocks)"; return false; }
    const cash::Felt network = cash::networkNumber(policy_.network_id);
    const auto leaf = ledger_.state().get(Table::CashLeaves, indexedKey(id, t.leaf));
    if (!leaf || *leaf != digestBytes(cash::noteCommitment(t.note_key, t.note_randomness, t.denomination, t.series, network))) {
        error = "the note is not at that place in the kind's tree";
        return false;
    }
    n.nullifier = cash::noteNullifier(t.note_key, t.denomination, t.series, network);
    if (cashNullifierSpent(n.nullifier)) { error = "a note already spent"; return false; }
    const auto by = ledger_.state().get(Table::CashClaims, claimKey('N', digestBytes(n.nullifier)));
    if (by && *by != indexedKey(id, t.leaf)) { error = "the note is already claimed"; return false; }  // two notes with one key are one note
    n.payee = t.payee;
    n.place = c.claims;
    if (const auto held = cashClaim(id, t.leaf)) {
        if (held->paid || held->nullifier != n.nullifier || held->order <= n.order) { error = "the note is already claimed"; return false; }
        n.place = held->place;
    } else if (c.rated) {  // late: only while the vault covers it beside the claims not paid yet
        const auto owed = c.rate.mul(c.claims - c.paid + 1);
        if (c.rate == Amount{} || !owed || c.left < *owed) { error = "nothing is left in the kind's vault"; return false; }
    }
    if (record) *record = n;
    return true;
}

// After the block's claims. In the last block of the claim window the share is set: the notes' value if the
// vault covers every claim, else an equal part. Claims are then paid in the order they came, each at least 100
// blocks after it was opened, so that one sealed earlier can still take its place. After the late window the
// rest goes to the Fed fund.
void Engine::cashClaimStep() {
    const std::uint64_t h = height_ + 1;
    std::size_t claims = 0, lots = 0;
    for (auto& [id, k] : cash_kinds_) {
        if (!k.closing || k.closing->done) continue;
        CashClosing& c = *k.closing;
        if (!c.rated) {
            if (h < c.claim_end) continue;
            const auto left = Amount(k.tree.size - k.spent).mul(id.second);  // what the vault holds
            if (!left) throw std::logic_error("a cash vault overflows");
            c.left = *left;
            const u128 each = c.claims == 0 ? u128{id.second} : left->raw() / c.claims;
            c.rate = Amount::fromRaw(std::min<u128>(each, id.second));
            c.rated = true;
        }
        const Kid kid = id;
        auto pay = [&](const Address& to, const Amount& amount, const Hash256& item) {
            const std::uint64_t head = k.lots_head;
            payFromVault(k, kid, to, amount, item);
            c.left = *c.left.sub(amount);
            lots += static_cast<std::size_t>(k.lots_head - head) + 1;
        };
        while (c.paid < c.claims && claims < kMaxCashClaimsPerBlock && lots < kMaxCashClaimLotsPerBlock) {
            const auto row = ledger_.state().get(Table::CashClaims, claimKey('Q', indexedKey(id, c.paid)));
            if (!row) throw std::logic_error("a cash claim is missing from its queue");
            const std::uint64_t leaf = numberAt(*row, 0);
            if (h < numberAt(*row, 8) + kCashClaimSettle) break;
            auto claim = cashClaim(id, leaf);
            if (!claim) throw std::logic_error("a cash claim is missing");
            if (c.rate != Amount{}) pay(claim->payee, c.rate, sha3(indexedKey(id, leaf)));
            claim->paid = true;
            ledger_.state().put(Table::CashClaims, claimKey('L', indexedKey(id, leaf)), encodeClaim(*claim));
            ++c.paid;
            ++claims;
        }
        if (h <= c.late_end || c.paid < c.claims) continue;
        // The rest, the oldest lots first, as many as this block still takes.
        while (c.left != Amount{} && lots < kMaxCashClaimLotsPerBlock) {
            const auto raw = ledger_.state().get(Table::CashLots, indexedKey(id, k.lots_head));
            if (!raw) throw std::logic_error("a cash vault lot is missing");
            Reader r(*raw, policy_.limits.max_integer_bytes);
            NoteMoney m;
            if (!r.integer(m.asset) || !r.amount(m.amount) || !r.done()) throw std::logic_error("a cash vault lot is malformed");
            const Amount have = *m.amount.sub(k.head_used);
            pay(fedFundAddress(), have < c.left ? have : c.left, sha3(kindKey(id)));
        }
        c.done = c.left == Amount{};
    }
}

// Our verifier and Plonky3's own, both, on the proof the spend names (kept by hash), once per spend: the
// result is kept.
bool Engine::cashProofAccepted(const CashTx& t, std::string& error) const {
    const Hash256 id = cashTxId(t);
    if (cash_cache_->verified.count(id)) return true;
    const auto it = cash_cache_->proofs.find(t.proof_hash);
    if (it == cash_cache_->proofs.end()) { error = "the spend's proof is not here"; return false; }
    std::array<std::uint32_t, stark::kSpendPublicValues> pv{};
    std::copy(t.public_values.begin(), t.public_values.end(), pv.begin());
    bool disagreed = false, failed = false;
    const auto r = stark::verifySpendBoth(it->second, pv, disagreed, failed);
    if (disagreed) ++cash_cache_->disagreements;
    if (failed) ++cash_cache_->plonky3_failures;
    if (!r.accepted) { error = "the spend proof is refused: " + r.reason; return false; }
    cash_cache_->verified.insert(id);
    return true;
}

void Engine::addCashProof(const Bytes& proof) {
    if (proof.empty() || proof.size() > kMaxCashProofBytes) return;
    const Hash256 h = sha3(proof);
    if (cash_cache_->proofs.emplace(h, proof).second) cash_cache_->seen[h] = height_;
}

// Proofs are kept for 1,000 blocks after their block (one checkpoint; memory audit finding 3). A proof
// that came with a proposal not decided, and is not waiting here, goes after 16 blocks.
void Engine::pruneCashProofs(const Block& sealed) {
    auto& c = *cash_cache_;
    for (const auto& t : sealed.cash)
        if (cashHasProof(t.kind) && c.proofs.count(t.proof_hash)) c.included[t.proof_hash] = sealed.header.height;  // absent in catch-up
    std::set<Hash256> waiting;
    for (const auto& t : pending_cash_)
        if (cashHasProof(t.kind)) waiting.insert(t.proof_hash);
    const std::uint64_t h = sealed.header.height;
    for (auto it = c.proofs.begin(); it != c.proofs.end();) {
        const auto inc = c.included.find(it->first);
        const std::uint64_t seen = c.seen.count(it->first) ? c.seen.at(it->first) : h;
        const bool old = inc != c.included.end() ? inc->second + 1000 < h : !waiting.count(it->first) && seen + 16 < h;
        if (!old) { ++it; continue; }
        c.seen.erase(it->first);
        if (inc != c.included.end()) c.included.erase(inc);
        it = c.proofs.erase(it);
    }
    if (c.verified.size() > 4096) c.verified.clear();  // only a cache of results; a spend is checked again if needed
}

std::optional<Bytes> Engine::cashProof(const Hash256& proof_hash) const {
    const auto it = cash_cache_->proofs.find(proof_hash);
    if (it == cash_cache_->proofs.end()) return std::nullopt;
    return it->second;
}

// ---------------------------------------------------------------- submission

bool Engine::submitCash(const CashTx& t, const Bytes& proof, std::string& error) {
    if (!checkCashForm(t, error)) return false;
    if (t.kind == CashTxKind::Buy) {
        const std::size_t buys = static_cast<std::size_t>(std::count_if(pending_cash_.begin(), pending_cash_.end(),
                                                                        [](const CashTx& x) { return x.kind == CashTxKind::Buy; }));
        if (buys >= parameter(Param::TransfersPerBlock)) { error = "busy: the mempool holds the most cash buys parameter 8 allows"; return false; }
        const auto k = cash_kinds_.find({t.series, t.denomination});
        if (k == cash_kinds_.end()) { error = "no such cash kind"; return false; }
        if (k->second.frozen) { error = "the kind is frozen"; return false; }
        // Checked here too, so that addresses that can never buy do not fill the waiting list.
        if (!checkCashBuyer(t.buyer, error)) return false;
        if (t.nonce <= nonce(t.buyer)) { error = "nonce already used"; return false; }
        if (arrested(t.buyer)) { error = arrestText(t.buyer); return false; }
        if (!admitWaiting(kWaitCash, t.buyer, t.nonce, encode(t), error)) return false;
        pending_cash_.push_back(t);
        return true;
    }
    if (!cashHasProof(t.kind)) {  // seals and claims bring no proof
        const std::size_t waiting = static_cast<std::size_t>(std::count_if(pending_cash_.begin(), pending_cash_.end(),
                                                                           [&](const CashTx& x) { return x.kind == t.kind; }));
        if (waiting >= kMaxWaitingClaims) { error = "busy: 256 cash claims are waiting"; return false; }
        if (t.kind == CashTxKind::Seal) {
            if (!checkCashSealer(t, error)) return false;
            if (t.nonce <= nonce(t.buyer)) { error = "nonce already used"; return false; }
            if (!canPay(t.buyer, t.fee_asset, t.fee)) { error = "insufficient balance for the fee"; return false; }
            if (!admitWaiting(kWaitCash, t.buyer, t.nonce, encode(t), error)) return false;
        } else {
            if (!checkCashClaim(t, nullptr, error)) return false;
            const Hash256 id = cashTxId(t);
            if (std::any_of(pending_cash_.begin(), pending_cash_.end(), [&](const CashTx& x) { return x.kind == t.kind && cashTxId(x) == id; })) {
                error = "already waiting";
                return false;
            }
        }
        pending_cash_.push_back(t);
        return true;
    }
    std::size_t spends = 0;
    const cash::Digest nv = slice(t.public_values, 16), ns = slice(t.public_values, 24);
    for (const auto& x : pending_cash_) {
        if (!cashHasProof(x.kind)) continue;
        ++spends;
        const cash::Digest a = slice(x.public_values, 16), b = slice(x.public_values, 24);
        if (a == nv || a == ns || b == nv || b == ns) { error = "a spend of that note is already waiting"; return false; }
    }
    if (spends >= kMaxWaitingSpends) { error = "busy: 64 cash spends are waiting"; return false; }
    if (proof.empty() || proof.size() > kMaxCashProofBytes) { error = "the proof is empty or too large"; return false; }
    if (sha3(proof) != t.proof_hash) { error = "the proof does not match its hash"; return false; }
    if (!checkCashSpendState(t, error)) return false;
    // A fixed budget of verifications for all clients together (memory audit finding 1): a token bucket.
    if (!cash_cache_->verified.count(cashTxId(t))) {
        using clock = std::chrono::steady_clock;
        const double now = std::chrono::duration<double>(clock::now().time_since_epoch()).count();
        auto& b = cash_cache_->bucket;
        b.tokens = std::min(kVerificationsPerSecond, b.tokens + (now - b.at) * kVerificationsPerSecond);
        b.at = now;
        if (b.tokens < 1.0) { error = "busy: cash proofs are being checked at the most allowed; try again in a second"; return false; }
        b.tokens -= 1.0;
    }
    // A refused spend takes out only a proof it brought itself: the same proof may belong to a waiting or
    // included spend (anyone can copy a proof and change the public values).
    const bool known = cash_cache_->proofs.count(t.proof_hash) > 0;
    addCashProof(proof);
    if (!cashProofAccepted(t, error)) {
        if (!known) {
            cash_cache_->proofs.erase(t.proof_hash);
            cash_cache_->seen.erase(t.proof_hash);
        }
        return false;
    }
    pending_cash_.push_back(t);
    return true;
}

// ---------------------------------------------------------------- the vaults

void Engine::addCashLot(CashKindState& k, const Kid& id, const NoteMoney& m) {
    Writer w;
    w.integer(m.asset);
    w.amount(m.amount);
    ledger_.state().put(Table::CashLots, indexedKey(id, k.lots_tail++), w.data());
    k.lots_chain = chain(k.lots_chain, w.data());
}

// Pays `amount` from the kind's vault, oldest lots first.
void Engine::payFromVault(CashKindState& k, const Kid& id, const Address& to, const Amount& amount, const Hash256& item) {
    std::vector<std::pair<AssetId, Amount>> debits;
    Amount left = amount;
    while (left != Amount{}) {
        if (k.lots_head >= k.lots_tail) throw std::logic_error("a cash vault holds less than its notes");
        const Bytes key = indexedKey(id, k.lots_head);
        const auto raw = ledger_.state().get(Table::CashLots, key);
        if (!raw) throw std::logic_error("a cash vault lot is missing");
        Reader r(*raw, policy_.limits.max_integer_bytes);
        NoteMoney m;
        if (!r.integer(m.asset) || !r.amount(m.amount) || !r.done()) throw std::logic_error("a cash vault lot is malformed");
        const Amount have = *m.amount.sub(k.head_used);
        const Amount take = have < left ? have : left;
        const AssetId asset = AssetId::main(m.asset);
        const auto it = std::find_if(debits.begin(), debits.end(), [&](const auto& d) { return d.first == asset; });
        if (it == debits.end()) debits.emplace_back(asset, take);
        else it->second = *it->second.add(take);
        left = *left.sub(take);
        if (take == have) {
            ledger_.state().erase(Table::CashLots, key);
            ++k.lots_head;
            k.head_used = Amount{};
        } else {
            k.head_used = *k.head_used.add(take);
        }
    }
    std::sort(debits.begin(), debits.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::vector<AssetLedger::Credit> credits;
    for (const auto& [asset, a] : debits) credits.push_back({asset, to, a});
    const Address vault = cashVaultAddress(id.first, id.second);
    if (policy_.report_changes)
        for (const auto& c : credits) {
            noteChange(BalanceChange::Kind::Sent, vault, c.asset, true, c.amount, item);
            noteChange(BalanceChange::Kind::Received, to, c.asset, false, c.amount, item);
        }
    const SpendRefusal refused = ledger_.spend(vault, debits, credits, debits.front().first, Amount{}, height_ + 1);
    if (refused != SpendRefusal::None) throw std::logic_error(std::string("ledger refused a cash vault payment: ") + refusalText(refused));
}

void Engine::addCashLeaf(CashKindState& k, const Kid& id, const cash::Digest& leaf) {
    const std::uint64_t i = k.tree.size;
    if (!k.tree.append(leaf)) throw std::logic_error("a cash tree is full");
    ledger_.state().put(Table::CashLeaves, indexedKey(id, i), digestBytes(leaf));
    k.changed = true;
}

// Notes outstanding of every kind, at their value (the cash limits).
std::optional<Amount> Engine::cashOutstanding(const Kid* only) const {
    Amount total;
    for (const auto& [id, k] : cash_kinds_) {
        if (only && id != *only) continue;
        if (k.closing) continue;  // closed for good: no longer cash
        const auto v = Amount(k.tree.size - k.spent).mul(id.second);
        if (!v) return std::nullopt;
        const auto t = total.add(*v);
        if (!t) return std::nullopt;
        total = *t;
    }
    return total;
}

// ---------------------------------------------------------------- inclusion

void Engine::cashBegin() {
    const std::uint64_t h = height_ + 1;
    const std::uint64_t window = h / static_cast<std::uint64_t>(parameter(Param::CashRedeemWindow));
    for (auto& [id, k] : cash_kinds_) {
        k.changed = false;
        if (k.window != window) {
            k.window = window;
            k.window_outstanding = k.tree.size - k.spent;
            k.window_redeemed = 0;
        }
    }
    cash_block_ = {};
    // Seals past their 1,000 blocks (at most 128 a block were taken).
    std::vector<Bytes> old;
    if (cash_seals_ > 0 && h > kCashSealBlocks + 1)
        ledger_.state().scanPrefix(Table::CashClaims, Bytes{'H'}, [&](const Bytes& key, const Bytes&) {
            if (numberAt(key, 1) + kCashSealBlocks >= h) return false;
            old.push_back(key);
            return old.size() < 4 * kMaxCashSealTxPerBlock * kMaxCashSealsPerTx;
        });
    for (const auto& key : old) {
        ledger_.state().erase(Table::CashClaims, key);
        ledger_.state().erase(Table::CashClaims, claimKey('S', Bytes(key.begin() + 9, key.end())));
    }
}

bool Engine::applyCash(const CashTx& t, std::string& error) {
    const std::uint64_t h = height_ + 1;
    const Hash256 item = cashTxId(t);
    if (t.kind == CashTxKind::Buy) {
        const Kid id{t.series, t.denomination};
        const auto it = cash_kinds_.find(id);
        if (it == cash_kinds_.end()) { error = "no such cash kind"; return false; }
        CashKindState& k = it->second;
        if (k.frozen) { error = "the kind is frozen"; return false; }
        if (cash_block_.leaves + t.leaves.size() > kMaxCashLeavesPerBlock) { error = "the block holds the most bought notes (8)"; return false; }
        if (!checkCashBuyer(t.buyer, error)) return false;
        if (arrested(t.buyer)) { error = arrestText(t.buyer); return false; }
        if (t.nonce != nonce(t.buyer) + 1) { error = "nonce out of order"; return false; }
        if (k.tree.size + t.leaves.size() > cash::kTreeCapacity) { error = "the kind's tree is full"; return false; }
        Amount paid;
        for (const auto& m : t.money) {
            const auto sum = paid.add(m.amount);
            if (!sum) { error = "the payment overflows"; return false; }
            paid = *sum;
        }
        const auto due = Amount(t.leaves.size()).mul(t.denomination);
        if (!due || paid != *due) { error = "the payment is not the notes' value"; return false; }
        const auto kind_after = cashOutstanding(&id), all_after = cashOutstanding(nullptr);
        if (!kind_after || !all_after || !kind_after->add(*due) || !all_after->add(*due) ||
            Amount::fromRaw(parameter(Param::CashKindLimit)) < *kind_after->add(*due) ||
            Amount::fromRaw(parameter(Param::CashTotalLimit)) < *all_after->add(*due)) {
            error = "over the cash limits (parameters 32 and 33)";
            return false;
        }
        std::vector<std::pair<AssetId, Amount>> debits;
        std::vector<AssetLedger::Credit> credits;
        const Address vault = cashVaultAddress(id.first, id.second);
        bool fee_counted = false;
        for (const auto& m : t.money) {
            Amount d = m.amount;
            if (m.asset == t.fee_asset) {
                const auto with_fee = d.add(t.fee);
                if (!with_fee) { error = "payment and fee overflow"; return false; }
                d = *with_fee;
                fee_counted = true;
            }
            debits.emplace_back(AssetId::main(m.asset), d);
            credits.push_back({AssetId::main(m.asset), vault, m.amount});
        }
        if (!fee_counted) debits.emplace_back(AssetId::main(t.fee_asset), t.fee);
        std::sort(debits.begin(), debits.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        for (const auto& [asset, a] : debits)
            if (ledger_.owned(asset, t.buyer) < a) { error = "insufficient balance for the notes and fee"; return false; }
        if (!t.public_key.empty() && !registerKey(t.buyer, t.public_key, error)) return false;
        if (policy_.report_changes) {
            for (const auto& c : credits) {
                noteChange(BalanceChange::Kind::Sent, t.buyer, c.asset, true, c.amount, item);
                noteChange(BalanceChange::Kind::Received, vault, c.asset, false, c.amount, item);
            }
            noteChange(BalanceChange::Kind::Fee, t.buyer, AssetId::main(t.fee_asset), true, t.fee, item);
        }
        const SpendRefusal refused = ledger_.spend(t.buyer, debits, credits, AssetId::main(t.fee_asset), t.fee, h);
        if (refused != SpendRefusal::None) { error = std::string("the ledger refused the payment: ") + refusalText(refused); return false; }
        setNonce(t.buyer, t.nonce);
        for (const auto& m : t.money) addCashLot(k, id, m);
        for (const auto& leaf : t.leaves) addCashLeaf(k, id, leaf);
        cash_block_.leaves += t.leaves.size();
        return true;
    }
    if (t.kind == CashTxKind::Seal) {
        if (cash_block_.seal_txs >= kMaxCashSealTxPerBlock) { error = "the block holds the most sealed claims"; return false; }
        if (!checkCashSealer(t, error)) return false;
        if (!chargeRefusal(t.buyer, t.nonce, t.public_key, AssetId::main(t.fee_asset), t.fee, item, error)) return false;  // the fee and the nonce
        ++cash_block_.seal_txs;
        for (const auto& s : t.seals) {
            // One already there is left as it is: whoever sent it first, it can only pay the payee it names.
            if (ledger_.state().get(Table::CashClaims, claimKey('S', hashBytes(s)))) continue;
            ledger_.state().put(Table::CashClaims, claimKey('S', hashBytes(s)), twoNumbers(h, cash_seals_++));
            Bytes when;
            state::appendU64(when, h);
            when.insert(when.end(), s.begin(), s.end());
            ledger_.state().put(Table::CashClaims, claimKey('H', when), {});
            cash_seals_chain_ = chain(cash_seals_chain_, hashBytes(s));
        }
        return true;
    }
    if (t.kind == CashTxKind::Claim) {
        if (cash_block_.claims >= kMaxCashClaimsPerBlock) { error = "the block holds the most claims (64)"; return false; }
        CashClaimRecord n;
        if (!checkCashClaim(t, &n, error)) return false;
        ++cash_block_.claims;
        const Kid id{t.series, t.denomination};
        CashClosing& c = *cash_kinds_.at(id).closing;
        const Bytes at = indexedKey(id, t.leaf);
        if (n.place == c.claims) {
            ++c.claims;
            ledger_.state().put(Table::CashClaims, claimKey('Q', indexedKey(id, n.place)), twoNumbers(t.leaf, h));
            ledger_.state().put(Table::CashClaims, claimKey('N', digestBytes(n.nullifier)), at);
        }
        ledger_.state().put(Table::CashClaims, claimKey('L', at), encodeClaim(n));
        c.chain = chain(c.chain, encodeClaim(n));
        return true;
    }
    // A spend.
    const bool redeem = t.kind == CashTxKind::Redeem;
    if (cash_block_.spends >= kCashSpendsPerBlock) { error = "the block holds the most cash spends (2)"; return false; }
    if (!redeem && cash_block_.refreshes >= 1) { error = "the block's second cash slot is for redemptions"; return false; }
    if (!checkCashSpendState(t, error)) return false;
    const Kid vid = cashValueKind(t), sid = cashStampKind(t);
    CashKindState& v = cash_kinds_.at(vid);
    CashKindState& s = cash_kinds_.at(sid);
    if (redeem) {
        const u128 share = static_cast<u128>(v.window_outstanding) * parameter(Param::CashRedeemShareBp) / 10000;
        const u128 limit = std::max<u128>(share, parameter(Param::CashRedeemMin));
        if (v.window_redeemed >= limit) { error = "the kind's redemptions in this window are at the speed limit"; return false; }
    }
    if (!redeem && v.tree.size >= cash::kTreeCapacity) { error = "the kind's tree is full"; return false; }
    if (!cash_trust_proofs_ && !cashProofAccepted(t, error)) return false;
    // Every check is done: nothing below may refuse, since the state changes from here on.
    ++cash_block_.spends;
    if (!redeem) ++cash_block_.refreshes;
    // Proof of forgery: more notes spent than ever made. All kinds rest on the same proofs, so all freeze in this
    // block (decided 2026-12-26); the spend does nothing else.
    if (v.spent + 1 > v.tree.size || s.spent + 1 > s.tree.size) {
        for (auto& [id, k] : cash_kinds_) k.frozen = true;
        return true;
    }
    for (auto [k, at] : {std::pair<CashKindState*, std::size_t>{&v, 16}, std::pair<CashKindState*, std::size_t>{&s, 24}}) {
        const cash::Digest n = slice(t.public_values, at);
        Bytes where = kindKey(k == &v ? vid : sid);
        state::appendU64(where, h);
        ledger_.state().put(Table::CashNullifiers, digestBytes(n), where);
        ++k->spent;
        k->nullifier_chain = chain(k->nullifier_chain, digestBytes(n));
    }
    payFromVault(s, sid, fedFundAddress(), Amount(sid.second), item);  // the fee: the stamp's value
    if (redeem) {
        payFromVault(v, vid, *cashPayee(t.public_values), Amount(vid.second), item);
        ++v.window_redeemed;
    } else {
        addCashLeaf(v, vid, slice(t.public_values, stark::kPubOut));
    }
    return true;
}

// End of the cash section: a kind whose tree changed records its new root (the last 100 are kept).
void Engine::cashStep() {
    cashClaimStep();
    for (auto& [id, k] : cash_kinds_) {
        if (!k.changed) continue;
        k.roots.push_back(k.tree.root());
        if (k.roots.size() > kCashRecentRoots) k.roots.erase(k.roots.begin());
        k.changed = false;
    }
}

// ---------------------------------------------------------------- queries

std::vector<cash::Digest> Engine::cashLeaves(const CashKindId& id, std::uint64_t from, std::size_t max) const {
    std::vector<cash::Digest> out;
    const Bytes prefix = kindKey(id);
    ledger_.state().scan(Table::CashLeaves, indexedKey(id, from), prefix, [&](const Bytes&, const Bytes& value) {
        cash::Digest d;
        if (value.size() != 32 || !cash::readDigest(value.data(), d)) throw std::logic_error("a stored cash leaf is malformed");
        out.push_back(d);
        return out.size() < max;
    });
    return out;
}

// ---------------------------------------------------------------- state

void Engine::encodeCash(Writer& w) const {
    w.varint(cash_series_.size());
    for (const auto& [series, role] : cash_series_) {
        w.varint(series);
        w.u8(static_cast<std::uint8_t>(role));
    }
    w.varint(cash_kinds_.size());
    for (const auto& [id, k] : cash_kinds_) {
        w.varint(id.first);
        w.varint(id.second);
        w.u8(static_cast<std::uint8_t>(k.role));
        w.varint(k.tree.size);
        for (const auto& f : k.tree.frontier) writeDigest(w, f);
        w.varint(k.roots.size());
        for (const auto& r : k.roots) writeDigest(w, r);
        w.varint(k.spent);
        w.hash(k.nullifier_chain);
        w.u8(k.closing ? 2 : k.frozen ? 1 : 0);
        if (k.closing) {
            const auto& c = *k.closing;
            for (auto v : {c.closed, c.claim_end, c.late_end, c.claims, c.paid}) w.varint(v);
            w.u8(static_cast<std::uint8_t>((c.rated ? 1 : 0) | (c.done ? 2 : 0)));
            w.amount(c.rate);
            w.amount(c.left);
            w.hash(c.chain);
        }
        w.varint(k.window);
        w.varint(k.window_outstanding);
        w.varint(k.window_redeemed);
        w.varint(k.lots_head);
        w.varint(k.lots_tail);
        w.amount(k.head_used);
        w.hash(k.lots_chain);
    }
    // Absent until a kind is closed, so that the state of a chain without claims is what it always was.
    if (cashHasClosing(cash_kinds_)) {
        w.varint(cash_seals_);
        w.hash(cash_seals_chain_);
    }
}

bool Engine::decodeCash(Reader& r, std::string& error) {
    auto fail = [&](const char* why) { error = why; return false; };
    cash_series_.clear();
    cash_kinds_.clear();
    cash_seals_ = 0;
    cash_seals_chain_ = {};
    std::uint64_t n = 0;
    if (!r.varint(n) || n == 0 || n > r.remaining()) return fail("bad cash series count");
    for (std::uint64_t i = 0; i < n; ++i) {
        std::uint64_t series = 0;
        std::uint8_t role = 0;
        if (!r.varint(series) || series != i + 1 || !r.u8(role) || role < 1 || role > 2) return fail("bad cash series");
        cash_series_[static_cast<std::uint32_t>(series)] = static_cast<CashRole>(role);
    }
    if (!r.varint(n) || n > r.remaining()) return fail("bad cash kind count");
    for (std::uint64_t i = 0; i < n; ++i) {
        std::uint64_t series = 0, den = 0, roots = 0;
        std::uint8_t role = 0, frozen = 0;
        CashKindState k;
        if (!r.varint(series) || !cash_series_.count(static_cast<std::uint32_t>(series)) || !r.varint(den) || den == 0 ||
            den >= cash::kFieldP || !r.u8(role) || role != static_cast<std::uint8_t>(cash_series_.at(static_cast<std::uint32_t>(series))) ||
            !r.varint(k.tree.size) || k.tree.size > cash::kTreeCapacity)
            return fail("bad cash kind");
        k.role = static_cast<CashRole>(role);
        for (auto& f : k.tree.frontier)
            if (!readDigest(r, f)) return fail("bad cash frontier");
        if (!r.varint(roots) || roots > kCashRecentRoots) return fail("bad cash roots");
        k.roots.resize(roots);
        for (auto& x : k.roots)
            if (!readDigest(r, x)) return fail("bad cash root");
        if (!r.varint(k.spent) || k.spent > k.tree.size || !r.hash(k.nullifier_chain) || !r.u8(frozen) || frozen > 2)
            return fail("bad cash kind record");
        if (frozen == 2) {
            CashClosing c;
            std::uint8_t flags = 0;
            if (!r.varint(c.closed) || !r.varint(c.claim_end) || !r.varint(c.late_end) || !r.varint(c.claims) || !r.varint(c.paid) ||
                c.closed > c.claim_end || c.claim_end > c.late_end || c.paid > c.claims || c.claims > k.tree.size || !r.u8(flags) ||
                flags > 3 || !r.amount(c.rate) || !r.amount(c.left) || !r.hash(c.chain))
                return fail("bad closing of a cash kind");
            c.rated = flags & 1;
            c.done = flags & 2;
            k.closing = c;
        }
        if (!r.varint(k.window) || !r.varint(k.window_outstanding) || !r.varint(k.window_redeemed) || !r.varint(k.lots_head) ||
            !r.varint(k.lots_tail) || k.lots_head > k.lots_tail || !r.amount(k.head_used) || !r.hash(k.lots_chain))
            return fail("bad cash kind record");
        k.frozen = frozen != 0;
        if (!cash_kinds_.emplace(Kid{static_cast<std::uint32_t>(series), static_cast<std::uint32_t>(den)}, std::move(k)).second)
            return fail("duplicate cash kind");
    }
    if (cashHasClosing(cash_kinds_) && (!r.varint(cash_seals_) || !r.hash(cash_seals_chain_))) return fail("bad cash seals");
    return true;
}

Hash256 Engine::cashRoot() const {
    if (cash_series_.empty()) return Hash256{};
    Writer w;
    w.text("primechain-next/cash-state");
    encodeCash(w);
    return sha3(w.data());
}

}  // namespace primechain::next
