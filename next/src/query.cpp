// T1a: the messages of a follower's local query socket. See query.hpp and docs/wire-format.md.
#include "primechain_next/query.hpp"

#include <map>
#include <type_traits>

namespace primechain::next::query {

namespace {

constexpr std::size_t kMaxInteger = 64;   // main-chain integers (Limits::max_integer_bytes)
constexpr std::size_t kMaxText = 256;     // addresses, key IDs (Limits::max_text)

bool readFlag(Reader& r, bool& v) {
    std::uint8_t b = 0;
    if (!r.u8(b) || b > 1) return false;
    v = b == 1;
    return true;
}

bool readU32(Reader& r, std::uint32_t& v) {
    std::uint64_t x = 0;
    if (!r.varint(x) || x > UINT32_MAX) return false;
    v = static_cast<std::uint32_t>(x);
    return true;
}

// A list count: refused above the bytes left (each element takes at least one byte).
bool readCount(Reader& r, std::uint64_t& n) { return r.varint(n) && n <= r.remaining(); }

void writeFactors(Writer& w, const std::vector<std::pair<Integer, std::uint64_t>>& f) {
    w.varint(f.size());
    for (const auto& [q, e] : f) {
        w.integer(q);
        w.varint(e);
    }
}

bool readFactors(Reader& r, std::vector<std::pair<Integer, std::uint64_t>>& f) {
    std::uint64_t n = 0;
    if (!readCount(r, n)) return false;
    f.clear();
    for (std::uint64_t i = 0; i < n; ++i) {
        Integer q;
        std::uint64_t e = 0;
        if (!r.integer(q) || !r.varint(e)) return false;
        f.emplace_back(std::move(q), e);
    }
    return true;
}

void writeEvents(Writer& w, const std::vector<Event>& events) {
    w.varint(events.size());
    for (const auto& e : events) encode(w, e);
}

bool readEvents(Reader& r, std::vector<Event>& events) {
    std::uint64_t n = 0;
    if (!readCount(r, n)) return false;
    events.clear();
    for (std::uint64_t i = 0; i < n; ++i) {
        Event e;
        if (!decode(r, e)) return false;
        events.push_back(std::move(e));
    }
    return true;
}

void writeLine(Writer& w, const RewardLine& l) {
    w.varint(l.local_day);
    w.u8(static_cast<std::uint8_t>(l.kind));
    w.amount(l.total);
    w.varint(l.count);
}

bool readKind(Reader& r, EventKind& k) {
    std::uint8_t b = 0;
    if (!r.u8(b) || b < 1 || b > 9) return false;
    k = static_cast<EventKind>(b);
    return true;
}

bool readLines(Reader& r, std::vector<RewardLine>& lines) {
    std::uint64_t n = 0;
    if (!readCount(r, n)) return false;
    lines.clear();
    for (std::uint64_t i = 0; i < n; ++i) {
        RewardLine l;
        if (!r.varint(l.local_day) || !readKind(r, l.kind) || !r.amount(l.total) || !r.varint(l.count)) return false;
        lines.push_back(std::move(l));
    }
    return true;
}

void writeLines(Writer& w, const std::vector<RewardLine>& lines) {
    w.varint(lines.size());
    for (const auto& l : lines) writeLine(w, l);
}

// ---------------------------------------------------------------- requests

struct RequestWriter {
    Writer& w;
    void operator()(const HistoryRequest& q) const {
        w.text(q.address);
        w.u8(q.asset ? 1 : 0);
        if (q.asset) encode(w, *q.asset);
        w.varint(q.from_height);
        w.varint(q.before);
        w.varint(q.page);
    }
    void operator()(const ItemRequest& q) const { w.hash(q.hash); }
    void operator()(const BlockRequest& q) const {
        w.u8(q.height ? 1 : 0);
        if (q.height) w.varint(*q.height);
        else w.hash(q.hash);
        w.u8(q.full ? 1 : 0);
    }
    void operator()(const LatestRequest& q) const { w.varint(q.count); }
    void operator()(const RewardsRequest& q) const {
        w.text(q.address);
        w.varint(q.from_local_time);
        w.varint(q.to_local_time);
    }
    void operator()(const PoolRequest&) const {}
    void operator()(const FactorRequest& q) const { w.integer(q.n); }
    void operator()(const PrattRequest& q) const { w.integer(q.p); }
    void operator()(const ValidatorsRequest&) const {}
    void operator()(const StatusRequest&) const {}
    void operator()(const NotesRequest& q) const {
        w.text(q.address);
        w.hash(q.note);
        w.hash(q.after);
    }
    void operator()(const BanksRequest& q) const {
        w.hash(q.bank);
        w.text(q.address);
        w.hash(q.after);
        w.hash(q.redemption);
    }
    void operator()(const RingsRequest& q) const { w.varint(q.after); }
    void operator()(const PuzzlesRequest& q) const { w.hash(q.after); }
};

// ---------------------------------------------------------------- answers

struct AnswerWriter {
    Writer& w;
    void operator()(const HistoryAnswer& a) const {
        w.varint(a.index_height);
        w.varint(a.entries.size());
        for (const auto& e : a.entries) {
            encode(w, e.event);
            w.amount(e.balance);
            w.bytes(e.memo);
        }
        w.u8(a.more ? 1 : 0);
        w.varint(a.next_before);
    }
    void operator()(const ItemAnswer& a) const {
        w.hash(a.hash);
        w.u8(static_cast<std::uint8_t>(a.kind));
        w.varint(a.height);
        w.varint(a.position);
        w.bytes(a.item);
        w.bytes(a.memo);
        writeEvents(w, a.events);
        if (a.refused) {
            w.u8(1);
            w.text(a.reason);
        }
    }
    void operator()(const BlockAnswer& a) const {
        encode(w, a.summary);
        w.u8(a.full ? 1 : 0);
        if (!a.full) return;
        w.bytes(a.block);
        w.u8(a.ring_batch ? 1 : 0);
        if (a.ring_batch) w.bytes(*a.ring_batch);
    }
    void operator()(const LatestAnswer& a) const {
        w.varint(a.blocks.size());
        for (const auto& b : a.blocks) encode(w, b);
    }
    void operator()(const RewardsAnswer& a) const {
        writeLines(w, a.days);
        writeLines(w, a.totals);
    }
    void operator()(const PoolAnswer& a) const {
        w.varint(a.pool.size());
        for (const auto& p : a.pool) {
            encode(w, p.asset);
            w.amount(p.amount);
        }
        w.varint(a.epoch_length);
        w.varint(a.last_distribution);
        writeEvents(w, a.last_payouts);
        w.varint(a.next_distribution);
    }
    void operator()(const FactorAnswer& a) const {
        w.integer(a.n);
        w.u8(a.prime ? 1 : 0);
        writeFactors(w, a.factors);
        w.varint(a.steps.size());
        for (const auto& s : a.steps) {
            w.integer(s.m);
            w.integer(s.d);
            w.varint(s.height);
        }
    }
    void operator()(const PrattAnswer& a) const {
        w.integer(a.p);
        w.varint(a.nodes.size());
        for (const auto& n : a.nodes) {
            w.integer(n.p);
            w.integer(n.witness);
            writeFactors(w, n.factors);
            w.varint(n.height);
        }
    }
    void operator()(const ValidatorsAnswer& a) const {
        w.varint(a.validators.size());
        for (const auto& v : a.validators) {
            w.text(v.key_id);
            w.text(v.payout);
        }
        w.hash(a.set_digest);
        w.varint(a.epoch_length);
        w.varint(a.epoch);
        w.varint(a.proposals.size());
        for (const auto& p : a.proposals) {
            w.hash(p.id);
            w.u8(p.kind);
            w.varint(p.effective_height);
            w.varint(p.expiry_height);
            w.varint(p.votes);
            w.varint(p.quorum);
            w.u8(p.scheduled ? 1 : 0);
        }
    }
    void operator()(const StatusAnswer& a) const {
        w.bytes(a.status);
        w.varint(a.index_height);
        w.varint(a.index_bytes);
        w.varint(a.memory_bytes);
        w.text(a.stopped);
    }
    void operator()(const NotesAnswer& a) const {
        w.varint(a.height);
        w.varint(a.notes.size());
        for (const auto& e : a.notes) {
            encode(w, e.id, e.note);
            w.u8(e.account_lien ? 1 : 0);
        }
        w.u8(a.more ? 1 : 0);
    }
    void operator()(const RingsAnswer& a) const {
        w.varint(a.height);
        w.varint(a.open_commits);
        w.varint(a.rings.size());
        for (const auto& x : a.rings) {
            w.varint(x.number);
            w.hash(x.ring_id);
            w.u8(x.d < 0 ? 1 : 0);
            w.integer(x.d < 0 ? Integer(-x.d) : x.d);
            w.text(x.founder);
            w.text(x.payee);
            w.varint(x.opened);
            w.integer(x.frontier);
            w.u8(x.paused ? 1 : 0);
            w.hash(x.lien_note);
            w.varint(x.lien_grace);
            w.text(x.lien_owner);
            w.hash(x.diverted_note);
            w.text(x.diverted_owner);
            w.varint(x.auction_end);
            w.text(x.auction_best);
            w.amount(x.auction_amount);
            w.u8(x.part2 ? 1 : 0);
        }
        w.u8(a.more ? 1 : 0);
    }
    void operator()(const PuzzlesAnswer& a) const {
        w.varint(a.height);
        w.varint(a.puzzles.size());
        for (const auto& x : a.puzzles) {
            encode(w, x.id, x.puzzle);
            w.amount(x.vault);
        }
        w.u8(a.more ? 1 : 0);
    }
    void operator()(const BanksAnswer& a) const {
        w.varint(a.height);
        w.varint(a.banks.size());
        for (const auto& b : a.banks) {
            w.hash(b.id);
            w.text(b.name);
            w.varint(b.registered);
            w.u8(b.active ? 1 : 0);
            w.u8(b.frozen ? 1 : 0);
            w.varint(b.frozen_at);
            w.varint(b.owners.size());
            for (const auto& [o, x] : b.owners) {
                w.text(o);
                w.amount(x);
            }
            w.varint(b.roles.size());
            for (const auto& r : b.roles) {
                w.u8(static_cast<std::uint8_t>(r.role));
                w.text(r.address);
            }
            w.text(b.reserve);
            w.amount(b.deposits);
            w.varint(b.customers);
            w.amount(b.deposit);
            w.varint(b.rate);
            w.varint(b.next_rate);
            w.varint(b.next_rate_at);
            w.amount(b.fed_shares);
            w.u8(b.reserve_short ? 1 : 0);
            w.varint(b.fx.size());
            for (const auto& [c, p] : b.fx) {
                w.varint(c);
                w.amount(p.bought);
                w.amount(p.sold);
            }
            w.varint(b.fx_disputes);
            w.varint(b.fx_claims);
            w.text(b.endpoint);
            w.bytes(b.service_key);
        }
        w.varint(a.redemptions.size());
        for (const auto& e : a.redemptions) {
            w.hash(e.id);
            w.hash(e.redemption.bank);
            w.text(e.redemption.customer);
            w.text(e.redemption.payee);
            w.amount(e.redemption.amount);
            w.varint(e.redemption.due);
        }
        w.u8(a.more ? 1 : 0);
        w.varint(a.discount_rate);
        w.varint(a.interbank_rate);
        w.varint(a.loans.size());
        for (const auto& e : a.loans) {
            w.hash(e.id);
            w.hash(e.loan.bank);
            w.text(e.loan.borrower);
            w.amount(e.loan.principal);
            w.amount(e.loan.interest);
            w.varint(e.loan.rate);
            w.varint(e.loan.since);
            w.varint(e.loan.least);
            w.varint(e.loan.due);
            w.varint(e.loan.notes.size());
            for (const auto& n : e.loan.notes) w.hash(n);
        }
        w.varint(a.fx_prices.size());
        for (const auto& [c, p] : a.fx_prices) {
            w.varint(c);
            w.amount(p);
        }
        w.varint(a.fx_locks.size());
        for (const auto& e : a.fx_locks) {
            const FxLock& l = e.lock;
            w.hash(e.id);
            w.hash(l.bank);
            w.text(l.customer);
            w.varint(l.currency);
            w.amount(l.other_amount);
            w.varint(l.money.size());
            for (const auto& m : l.money) {
                w.integer(m.asset);
                w.amount(m.amount);
            }
            w.hash(l.quote);
            w.varint(l.deadline);
            w.varint(l.filled_at);
            w.hash(l.other_tx);
            w.u8(l.disputed ? 1 : 0);
            w.varint(l.due);
        }
        w.varint(a.interbank_samples);  // bank drill fix 2: tells "no samples yet" from 0%
    }
};

bool decodeAnswerBody(std::size_t index, Reader& r, const Bytes& body, Answer& out) {
    switch (index) {
    case 0: {
        HistoryAnswer a;
        std::uint64_t n = 0;
        if (!r.varint(a.index_height) || !readCount(r, n)) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            HistoryEntry e;
            if (!decode(r, e.event) || !r.amount(e.balance) || !r.bytes(e.memo, kMaxMemoBytes)) return false;
            a.entries.push_back(std::move(e));
        }
        if (!readFlag(r, a.more) || !r.varint(a.next_before)) return false;
        out = std::move(a);
        return true;
    }
    case 1: {
        ItemAnswer a;
        std::uint8_t kind = 0;
        if (!r.hash(a.hash) || !r.u8(kind) || kind < 1 || kind > 7 || !r.varint(a.height) || !r.varint(a.position) ||
            !r.bytes(a.item, body.size()) || !r.bytes(a.memo, kMaxMemoBytes) || !readEvents(r, a.events))
            return false;
        if (!r.done()) {  // bank drill fix 1
            std::uint8_t flag = 0;
            if (!r.u8(flag) || flag != 1 || !r.text(a.reason, 4096)) return false;
            a.refused = true;
        }
        a.kind = static_cast<ItemKind>(kind);
        out = std::move(a);
        return true;
    }
    case 2: {
        BlockAnswer a;
        if (!decode(r, a.summary) || !readFlag(r, a.full)) return false;
        if (a.full) {
            bool has_batch = false;
            if (!r.bytes(a.block, body.size()) || !readFlag(r, has_batch)) return false;
            if (has_batch) {
                Bytes b;
                if (!r.bytes(b, body.size())) return false;
                a.ring_batch = std::move(b);
            }
        }
        out = std::move(a);
        return true;
    }
    case 3: {
        LatestAnswer a;
        std::uint64_t n = 0;
        if (!readCount(r, n)) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            BlockSummary b;
            if (!decode(r, b)) return false;
            a.blocks.push_back(std::move(b));
        }
        out = std::move(a);
        return true;
    }
    case 4: {
        RewardsAnswer a;
        if (!readLines(r, a.days) || !readLines(r, a.totals)) return false;
        out = std::move(a);
        return true;
    }
    case 5: {
        PoolAnswer a;
        std::uint64_t n = 0;
        if (!readCount(r, n)) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            PoolEntry p;
            if (!decode(r, p.asset) || !r.amount(p.amount)) return false;
            a.pool.push_back(std::move(p));
        }
        if (!r.varint(a.epoch_length) || !r.varint(a.last_distribution) || !readEvents(r, a.last_payouts) ||
            !r.varint(a.next_distribution))
            return false;
        out = std::move(a);
        return true;
    }
    case 6: {
        FactorAnswer a;
        std::uint64_t n = 0;
        if (!r.integer(a.n) || !readFlag(r, a.prime) || !readFactors(r, a.factors) || !readCount(r, n)) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            FactorStep s;
            if (!r.integer(s.m) || !r.integer(s.d) || !r.varint(s.height)) return false;
            a.steps.push_back(std::move(s));
        }
        out = std::move(a);
        return true;
    }
    case 7: {
        PrattAnswer a;
        std::uint64_t n = 0;
        if (!r.integer(a.p) || !readCount(r, n)) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            PrattNode node;
            if (!r.integer(node.p) || !r.integer(node.witness) || !readFactors(r, node.factors) || !r.varint(node.height))
                return false;
            a.nodes.push_back(std::move(node));
        }
        out = std::move(a);
        return true;
    }
    case 8: {
        ValidatorsAnswer a;
        std::uint64_t n = 0;
        if (!readCount(r, n)) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            ValidatorEntry v;
            if (!r.text(v.key_id, kMaxText) || !r.text(v.payout, kMaxText)) return false;
            a.validators.push_back(std::move(v));
        }
        if (!r.hash(a.set_digest) || !r.varint(a.epoch_length) || !r.varint(a.epoch) || !readCount(r, n)) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            ProposalEntry p;
            if (!r.hash(p.id) || !r.u8(p.kind) || !r.varint(p.effective_height) || !r.varint(p.expiry_height) ||
                !r.varint(p.votes) || !r.varint(p.quorum) || !readFlag(r, p.scheduled))
                return false;
            a.proposals.push_back(std::move(p));
        }
        out = std::move(a);
        return true;
    }
    case 9: {
        StatusAnswer a;
        if (!r.bytes(a.status, body.size()) || !r.varint(a.index_height) || !r.varint(a.index_bytes) ||
            !r.varint(a.memory_bytes) || !r.text(a.stopped, kMaxReasonBytes))
            return false;
        out = std::move(a);
        return true;
    }
    case 10: {
        NotesAnswer a;
        std::uint64_t n = 0;
        if (!r.varint(a.height) || !readCount(r, n) || n > kMaxPage) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            NoteEntry e;
            if (!decode(r, e.id, e.note, kMaxText) || !readFlag(r, e.account_lien)) return false;
            a.notes.push_back(std::move(e));
        }
        if (!readFlag(r, a.more)) return false;
        out = std::move(a);
        return true;
    }
    case 11: {
        BanksAnswer a;
        std::uint64_t n = 0;
        if (!r.varint(a.height) || !readCount(r, n) || n > kMaxPage) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            BankEntry b;
            std::uint64_t count = 0;
            if (!r.hash(b.id) || !r.text(b.name, kMaxBankName) || !r.varint(b.registered) || !readFlag(r, b.active) ||
                !readFlag(r, b.frozen) || !r.varint(b.frozen_at) || !readCount(r, count) || count > kMaxBankFounders)
                return false;
            for (std::uint64_t j = 0; j < count; ++j) {
                Address o;
                Amount x;
                if (!r.text(o, kMaxText) || !r.amount(x)) return false;
                b.owners.emplace_back(std::move(o), x);
            }
            if (!readCount(r, count) || count > kMaxBankRoles) return false;
            for (std::uint64_t j = 0; j < count; ++j) {
                std::uint8_t role = 0;
                BankRoleAddress ra;
                if (!r.u8(role) || role < 1 || role > 2 || !r.text(ra.address, kMaxText)) return false;
                ra.role = static_cast<BankRole>(role);
                b.roles.push_back(std::move(ra));
            }
            if (!r.text(b.reserve, kMaxText) || !r.amount(b.deposits) || !r.varint(b.customers) || !r.amount(b.deposit) ||
                !r.varint(b.rate) || !r.varint(b.next_rate) || !r.varint(b.next_rate_at) || !r.amount(b.fed_shares) ||
                !readFlag(r, b.reserve_short) || !readCount(r, count) || count > 16)
                return false;
            for (std::uint64_t j = 0; j < count; ++j) {
                std::uint64_t c = 0;
                FxPosition p;
                if (!r.varint(c) || !r.amount(p.bought) || !r.amount(p.sold)) return false;
                b.fx.emplace_back(c, p);
            }
            if (!r.varint(b.fx_disputes) || !r.varint(b.fx_claims) || !r.text(b.endpoint, kMaxText) || !r.bytes(b.service_key, kMaxServiceKey))
                return false;
            a.banks.push_back(std::move(b));
        }
        if (!readCount(r, n) || n > kMaxPage) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            RedemptionEntry e;
            auto& x = e.redemption;
            if (!r.hash(e.id) || !r.hash(x.bank) || !r.text(x.customer, kMaxText) || !r.text(x.payee, kMaxText) ||
                !r.amount(x.amount) || !r.varint(x.due))
                return false;
            a.redemptions.push_back(std::move(e));
        }
        if (!readFlag(r, a.more) || !r.varint(a.discount_rate) || !r.varint(a.interbank_rate) || !readCount(r, n) || n > kMaxPage)
            return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            LoanEntry e;
            std::uint64_t count = 0;
            if (!r.hash(e.id) || !r.hash(e.loan.bank) || !r.text(e.loan.borrower, kMaxText) || !r.amount(e.loan.principal) ||
                !r.amount(e.loan.interest) || !r.varint(e.loan.rate) || !r.varint(e.loan.since) || !r.varint(e.loan.least) ||
                !r.varint(e.loan.due) || !readCount(r, count) || count > kMaxPledgedNotes)
                return false;
            e.loan.notes.assign(count, Hash256{});
            for (auto& h : e.loan.notes)
                if (!r.hash(h)) return false;
            a.loans.push_back(std::move(e));
        }
        if (!readCount(r, n) || n > 16) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            std::uint64_t c = 0;
            Amount p;
            if (!r.varint(c) || !r.amount(p)) return false;
            a.fx_prices.emplace_back(c, p);
        }
        if (!readCount(r, n) || n > kMaxPage) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            FxLockEntry e;
            FxLock& l = e.lock;
            std::uint64_t count = 0;
            if (!r.hash(e.id) || !r.hash(l.bank) || !r.text(l.customer, kMaxText) || !r.varint(l.currency) || !r.amount(l.other_amount) ||
                !readCount(r, count) || count > kMaxPage)
                return false;
            for (std::uint64_t j = 0; j < count; ++j) {
                NoteMoney m;
                if (!r.integer(m.asset) || !r.amount(m.amount)) return false;
                l.money.push_back(std::move(m));
            }
            if (!r.hash(l.quote) || !r.varint(l.deadline) || !r.varint(l.filled_at) || !r.hash(l.other_tx) || !readFlag(r, l.disputed) ||
                !r.varint(l.due))
                return false;
            a.fx_locks.push_back(std::move(e));
        }
        if (!r.done() && (!r.varint(a.interbank_samples) || a.interbank_samples > 1000)) return false;  // optional (fix 2)
        out = std::move(a);
        return true;
    }
    case 12: {
        RingsAnswer a;
        std::uint64_t n = 0;
        if (!r.varint(a.height) || !r.varint(a.open_commits) || !readCount(r, n) || n > kMaxPage) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            RingInfo x;
            std::uint8_t negative = 0;
            if (!r.varint(x.number) || !r.hash(x.ring_id) || !r.u8(negative) || negative > 1 || !r.integer(x.d) ||
                !r.text(x.founder, kMaxText) || !r.text(x.payee, kMaxText) || !r.varint(x.opened) || !r.integer(x.frontier) ||
                !readFlag(r, x.paused) || !r.hash(x.lien_note) || !r.varint(x.lien_grace) || !r.text(x.lien_owner, kMaxText) ||
                !r.hash(x.diverted_note) || !r.text(x.diverted_owner, kMaxText) || !r.varint(x.auction_end) ||
                !r.text(x.auction_best, kMaxText) || !r.amount(x.auction_amount) || !readFlag(r, x.part2))
                return false;
            if (negative) x.d = -x.d;
            a.rings.push_back(std::move(x));
        }
        if (!readFlag(r, a.more)) return false;
        out = std::move(a);
        return true;
    }
    case 13: {
        PuzzlesAnswer a;
        std::uint64_t n = 0;
        if (!r.varint(a.height) || !readCount(r, n) || n > kMaxPage) return false;
        for (std::uint64_t i = 0; i < n; ++i) {
            PuzzleInfo x;
            if (!decode(r, x.id, x.puzzle, Limits{}) || !r.amount(x.vault)) return false;
            a.puzzles.push_back(std::move(x));
        }
        if (!readFlag(r, a.more)) return false;
        out = std::move(a);
        return true;
    }
    }
    return false;
}

Integer powMod(const Integer& base, const Integer& exponent, const Integer& modulus) {
    Integer out;
    mpz_powm(out.get_mpz_t(), base.get_mpz_t(), exponent.get_mpz_t(), modulus.get_mpz_t());
    return out;
}

}  // namespace

// ---------------------------------------------------------------- small records

bool operator<(const Asset& a, const Asset& b) {
    if (a.ring != b.ring) return a.ring < b.ring;
    if (a.q != b.q) return a.q < b.q;
    return a.index < b.index;
}

void encode(Writer& w, const Asset& a) {
    w.varint(a.ring);
    w.integer(a.q);
    w.varint(a.index);
}

bool decode(Reader& r, Asset& a) { return r.varint(a.ring) && r.integer(a.q) && readU32(r, a.index); }

std::string assetText(const Asset& a) {
    if (a.ring == 0 && a.index == 0) return "p" + a.q.get_str();
    return "(" + std::to_string(a.ring) + ", " + a.q.get_str() + ", " + std::to_string(a.index) + ")";
}

const char* eventKindName(EventKind kind) {
    switch (kind) {
    case EventKind::Sent: return "sent";
    case EventKind::Received: return "received";
    case EventKind::Fee: return "fee";
    case EventKind::RangeReward: return "range-reward";
    case EventKind::PrimeReward: return "prime-reward";
    case EventKind::Distribution: return "distribution";
    case EventKind::RingDeposit: return "ring-deposit";
    case EventKind::RingRefund: return "ring-refund";
    case EventKind::RingAward: return "ring-award";
    }
    return "?";
}

bool isReward(EventKind kind) {
    return kind == EventKind::RangeReward || kind == EventKind::PrimeReward || kind == EventKind::Distribution ||
           kind == EventKind::RingAward;
}

const char* itemKindName(ItemKind kind) {
    switch (kind) {
    case ItemKind::Transfer: return "transfer";
    case ItemKind::Governance: return "governance";
    case ItemKind::RingCommit: return "ring-commit";
    case ItemKind::RingPayee: return "ring-payee";
    case ItemKind::RingReveal: return "ring-reveal";
    case ItemKind::Note: return "note";
    case ItemKind::Bank: return "bank";
    }
    return "?";
}

void encode(Writer& w, const Event& e) {
    w.varint(e.height);
    w.text(e.address);
    encode(w, e.asset);
    w.u8(e.negative ? 1 : 0);
    w.amount(e.amount);
    w.u8(static_cast<std::uint8_t>(e.kind));
    w.u8(static_cast<std::uint8_t>(e.ref));
    switch (e.ref) {
    case RefKind::None: break;
    case RefKind::Item: w.hash(e.item); break;
    case RefKind::Range:
        w.integer(e.start);
        w.integer(e.end);
        break;
    case RefKind::Prime: w.integer(e.end); break;
    }
}

bool decode(Reader& r, Event& e) {
    e = Event{};
    std::uint8_t ref = 0;
    if (!r.varint(e.height) || !r.text(e.address, kMaxText) || !decode(r, e.asset) || !readFlag(r, e.negative) ||
        !r.amount(e.amount) || !readKind(r, e.kind) || !r.u8(ref) || ref > 3)
        return false;
    e.ref = static_cast<RefKind>(ref);
    switch (e.ref) {
    case RefKind::None: return true;
    case RefKind::Item: return r.hash(e.item);
    case RefKind::Range: return r.integer(e.start) && r.integer(e.end);
    case RefKind::Prime: return r.integer(e.end);
    }
    return false;
}

void encode(Writer& w, const BlockSummary& b) {
    w.varint(b.height);
    w.hash(b.hash);
    w.varint(b.local_time);
    w.integer(b.prime);
    w.text(b.provider);
    for (std::uint64_t n : {b.ranges, b.transfers, b.governance, b.ring_commits, b.ring_payees, b.ring_reveals, b.ring_blocks})
        w.varint(n);
    w.u8(b.has_span ? 1 : 0);
    if (b.has_span) {
        w.integer(b.span_start);
        w.integer(b.span_end);
    }
}

bool decode(Reader& r, BlockSummary& b) {
    b = BlockSummary{};
    if (!r.varint(b.height) || !r.hash(b.hash) || !r.varint(b.local_time) || !r.integer(b.prime) || !r.text(b.provider, kMaxText) ||
        !r.varint(b.ranges) || !r.varint(b.transfers) || !r.varint(b.governance) || !r.varint(b.ring_commits) ||
        !r.varint(b.ring_payees) || !r.varint(b.ring_reveals) || !r.varint(b.ring_blocks) || !readFlag(r, b.has_span))
        return false;
    if (b.has_span && (!r.integer(b.span_start) || !r.integer(b.span_end))) return false;
    return true;
}

// ---------------------------------------------------------------- requests

namespace {
// Alternatives 0-9 are types 53-62; alternative 10 (notes, M2) is type 65 and 11 (banks, M3) type 66 (63 and
// 64 are the answer and refusal).
wire::Type typeAt(std::size_t index) {
    if (index == 10) return wire::Type::NotesRequest;
    if (index == 11) return wire::Type::BanksRequest;
    if (index == 12) return wire::Type::RingsRequest;
    if (index == 13) return wire::Type::PuzzlesRequest;
    return static_cast<wire::Type>(wire::kFirstQueryType + index);
}
int indexOfType(std::uint8_t type) {
    if (type == static_cast<std::uint8_t>(wire::Type::NotesRequest)) return 10;
    if (type == static_cast<std::uint8_t>(wire::Type::BanksRequest)) return 11;
    if (type == static_cast<std::uint8_t>(wire::Type::RingsRequest)) return 12;
    if (type == static_cast<std::uint8_t>(wire::Type::PuzzlesRequest)) return 13;
    if (type >= wire::kFirstQueryType && type <= static_cast<std::uint8_t>(wire::Type::QueryStatusRequest))
        return type - wire::kFirstQueryType;
    return -1;
}
}  // namespace

wire::Type typeOf(const Request& request) { return typeAt(request.index()); }

bool isRequestType(std::uint8_t type) { return indexOfType(type) >= 0; }

Bytes encodeRequest(const Request& request) {
    Writer w;
    std::visit(RequestWriter{w}, request);
    return w.data();
}

bool decodeRequest(wire::Type type, const Bytes& body, Request& out, std::string& error) {
    const auto t = static_cast<std::uint8_t>(type);
    if (!isRequestType(t)) { error = "not a query request type"; return false; }
    Reader r(body, kMaxInteger);
    bool ok = false;
    switch (indexOfType(t)) {
    case 0: {
        HistoryRequest q;
        bool has_asset = false;
        ok = r.text(q.address, kMaxText) && readFlag(r, has_asset);
        if (ok && has_asset) {
            Asset a;
            ok = decode(r, a);
            q.asset = std::move(a);
        }
        ok = ok && r.varint(q.from_height) && r.varint(q.before) && r.varint(q.page);
        if (ok) out = std::move(q);
        break;
    }
    case 1: {
        ItemRequest q;
        ok = r.hash(q.hash);
        if (ok) out = q;
        break;
    }
    case 2: {
        BlockRequest q;
        bool by_height = false;
        ok = readFlag(r, by_height);
        if (ok && by_height) {
            std::uint64_t h = 0;
            ok = r.varint(h);
            q.height = h;
        } else if (ok) {
            ok = r.hash(q.hash);
        }
        ok = ok && readFlag(r, q.full);
        if (ok) out = q;
        break;
    }
    case 3: {
        LatestRequest q;
        ok = r.varint(q.count);
        if (ok) out = q;
        break;
    }
    case 4: {
        RewardsRequest q;
        ok = r.text(q.address, kMaxText) && r.varint(q.from_local_time) && r.varint(q.to_local_time);
        if (ok) out = std::move(q);
        break;
    }
    case 5: ok = true; out = PoolRequest{}; break;
    case 6: {
        FactorRequest q;
        ok = r.integer(q.n);
        if (ok) out = std::move(q);
        break;
    }
    case 7: {
        PrattRequest q;
        ok = r.integer(q.p);
        if (ok) out = std::move(q);
        break;
    }
    case 8: ok = true; out = ValidatorsRequest{}; break;
    case 9: ok = true; out = StatusRequest{}; break;
    case 10: {
        NotesRequest q;
        ok = r.text(q.address, kMaxText) && r.hash(q.note) && r.hash(q.after);
        if (ok) out = std::move(q);
        break;
    }
    case 11: {
        BanksRequest q;
        ok = r.hash(q.bank) && r.text(q.address, kMaxText) && r.hash(q.after) && r.hash(q.redemption);
        if (ok) out = std::move(q);
        break;
    }
    case 12: {
        RingsRequest q;
        ok = r.varint(q.after);
        if (ok) out = q;
        break;
    }
    case 13: {
        PuzzlesRequest q;
        ok = r.hash(q.after);
        if (ok) out = q;
        break;
    }
    default: break;
    }
    if (!ok) {
        error = "bad query request" + (r.error().empty() ? std::string() : ": " + r.error());
        return false;
    }
    if (!r.done()) {
        error = "trailing bytes in a query request";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- answers

wire::Type requestTypeOf(const Answer& answer) { return typeAt(answer.index()); }

Bytes encodeAnswer(const Answer& answer) {
    Writer w;
    w.u8(static_cast<std::uint8_t>(requestTypeOf(answer)));
    std::visit(AnswerWriter{w}, answer);
    return w.data();
}

bool decodeAnswer(const Bytes& body, Answer& out, std::string& error) {
    Reader r(body, kMaxInteger);
    std::uint8_t type = 0;
    if (!r.u8(type) || !isRequestType(type)) { error = "bad query answer: unknown request type"; return false; }
    if (!decodeAnswerBody(static_cast<std::size_t>(indexOfType(type)), r, body, out)) {
        error = "bad query answer" + (r.error().empty() ? std::string() : ": " + r.error());
        return false;
    }
    if (!r.done()) { error = "trailing bytes in a query answer"; return false; }
    return true;
}

Bytes encodeRefused(const Refused& refused) {
    Writer w;
    w.u8(refused.request);
    w.text(refused.reason.size() > kMaxReasonBytes ? refused.reason.substr(0, kMaxReasonBytes) : refused.reason);
    return w.data();
}

bool decodeRefused(const Bytes& body, Refused& out, std::string& error) {
    Reader r(body, kMaxInteger);
    out = Refused{};
    if (!r.u8(out.request) || !r.text(out.reason, kMaxReasonBytes) || !r.done()) {
        error = "bad query refusal";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- Pratt certificates

bool verifyPratt(const PrattAnswer& answer, std::string& error) {
    if (answer.nodes.empty() || answer.nodes.back().p != answer.p) { error = "the certificate does not end with p"; return false; }
    std::map<Integer, const PrattNode*> nodes;
    for (const auto& n : answer.nodes)
        if (!nodes.emplace(n.p, &n).second) { error = "a prime appears twice: " + n.p.get_str(); return false; }
    for (const auto& n : answer.nodes) {
        const std::string at = "node " + n.p.get_str() + ": ";
        if (n.p < 2) { error = at + "below 2"; return false; }
        if (n.p == 2) {
            if (!n.factors.empty()) { error = at + "2 takes no factors"; return false; }
            continue;
        }
        const Integer m = n.p - 1;
        Integer product = 1;
        for (const auto& [q, e] : n.factors) {
            if (e == 0 || e > 4096) { error = at + "bad exponent"; return false; }
            if (q >= n.p || !nodes.count(q)) { error = at + "factor " + q.get_str() + " has no node below p"; return false; }
            Integer power;
            mpz_pow_ui(power.get_mpz_t(), q.get_mpz_t(), static_cast<unsigned long>(e));
            product *= power;
            if (powMod(n.witness, m / q, n.p) == 1) { error = at + "the witness fails for q = " + q.get_str(); return false; }
        }
        if (product != m) { error = at + "the factors do not multiply to p - 1"; return false; }
        if (n.witness < 2 || n.witness >= n.p || powMod(n.witness, m, n.p) != 1) { error = at + "the witness fails"; return false; }
    }
    return true;
}

// ---------------------------------------------------------------- framing

wire::Context queryContext(const std::string& network_id) {
    return wire::makeContext(network_id, wire::kLocalQuery, defaultParameters());
}

bool frame(wire::Type type, const Bytes& body, const std::string& network_id, Bytes& out, std::string& error) {
    return wire::frameBody(type, body, queryContext(network_id), out, error);
}

}  // namespace primechain::next::query
