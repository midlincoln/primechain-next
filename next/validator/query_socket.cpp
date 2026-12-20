// T1a: a follower's local query socket and its answers. See index.hpp, query.hpp and
// docs/validator-program.md ("Index and query socket").
#include "index.hpp"

#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <set>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <optional>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace primechain::next::validator {

namespace {

using query::Answer;

constexpr std::uint64_t kSecondsPerDay = 86400;

struct Loaded {
    Block block;
    std::optional<RingBatch> batch;
};

// The stored block (and ring batch) of height h, decoded; cached for the length of one answer.
class Heights {
public:
    explicit Heights(const Engine& engine) : engine_(engine) {}
    const Loaded* get(std::uint64_t h, std::string& error) {
        if (const auto it = cache_.find(h); it != cache_.end()) return &it->second;
        Bytes raw;
        std::optional<Bytes> raw_batch;
        if (!engine_.storedHeight(h, raw, raw_batch, error)) return nullptr;
        Loaded l;
        std::string inner;
        if (!decode(raw, l.block, engine_.policy().limits, inner)) {
            error = "the stored block at height " + std::to_string(h) + " does not decode: " + inner;
            return nullptr;
        }
        if (raw_batch) {
            RingBatch b;
            if (!decode(*raw_batch, b, engine_.policy().limits.max_text, inner)) {
                error = "the stored ring batch at height " + std::to_string(h) + " does not decode: " + inner;
                return nullptr;
            }
            l.batch = std::move(b);
        }
        if (cache_.size() >= 256) cache_.clear();
        return &cache_.emplace(h, std::move(l)).first->second;
    }

private:
    const Engine& engine_;
    std::map<std::uint64_t, Loaded> cache_;
};

i128 signedOf(const query::Event& e) {
    const i128 v = static_cast<i128>(e.amount.raw());
    return e.negative ? -v : v;
}

AssetId assetIdOf(const query::Asset& a) { return AssetId{a.ring, a.q, a.index}; }

// The memo of the transfer an event refers to (T1-0), if it is one.
Bytes memoOf(const Index& index, Heights& heights, const query::Event& e, std::string& error) {
    if (e.ref != query::RefKind::Item ||
        (e.kind != query::EventKind::Sent && e.kind != query::EventKind::Received && e.kind != query::EventKind::Fee))
        return {};
    std::vector<Index::TxEntry> found;
    if (!index.items(e.item, found, error)) return {};
    for (const auto& t : found) {
        if (t.kind != query::ItemKind::Transfer || t.height != e.height) continue;
        const Loaded* l = heights.get(t.height, error);
        if (l && t.position < l->block.transfers.size()) return l->block.transfers[t.position].memo;
    }
    return {};
}

std::uint64_t pageOf(std::uint64_t asked, std::string& reason, bool& ok) {
    ok = true;
    if (asked == 0) return query::kDefaultPage;
    if (asked > query::kMaxPage) {
        reason = "a page is at most " + std::to_string(query::kMaxPage) + " entries";
        ok = false;
    }
    return asked;
}

// The largest integer the indexed ranges and primes cover: the closing prime of the index's last block.
bool indexedFrontier(const Index& index, Integer& out, std::string& error) {
    if (index.height() == 0) {
        error = "the index is empty";
        return false;
    }
    Index::BlockEntry e;
    if (!index.entry(index.height(), e, error)) return false;
    out = e.summary.prime;
    return true;
}

// The factorization of n from the recorded divisors (every integer up to the indexed frontier is a
// closing prime or lies in an accepted range, D2).
bool factorize(const Index& index, Heights& heights, const Integer& n, query::FactorAnswer& out, std::string& error) {
    out = query::FactorAnswer{};
    out.n = n;
    std::map<Integer, std::uint64_t> primes;
    std::vector<Integer> todo{n};
    std::size_t steps = 0;
    while (!todo.empty()) {
        const Integer m = todo.back();
        todo.pop_back();
        if (++steps > 100000) {
            error = "the divisor chain is too long";
            return false;
        }
        Index::RangeEntry r;
        bool found = false;
        if (!index.rangeContaining(m, r, found, error)) return false;
        if (!found) {
            ++primes[m];
            continue;
        }
        const Loaded* l = heights.get(r.height, error);
        if (!l) return false;
        std::optional<Integer> d;
        for (const auto& range : l->block.ranges)
            if (range.accepted_start <= m && m <= range.end) {
                const Integer at = m - range.accepted_start;
                const std::size_t i = static_cast<std::size_t>(at.get_ui());
                if (i < range.divisors.size()) d = range.divisors[i];
                break;
            }
        if (!d || *d <= 1 || *d >= m || m % *d != 0) {
            error = "no recorded proper divisor of " + m.get_str() + " in block " + std::to_string(r.height);
            return false;
        }
        out.steps.push_back(query::FactorStep{m, *d, r.height});
        const Integer cofactor = m / *d;
        todo.push_back(*d);
        todo.push_back(cofactor);
    }
    out.prime = out.steps.empty();
    for (const auto& [p, e] : primes) out.factors.emplace_back(p, e);
    return true;
}

bool answerHistory(const QueryEnv& env, Heights& heights, const query::HistoryRequest& q, Answer& out, std::string& reason) {
    const Index& index = *env.index;
    bool ok = true;
    const std::uint64_t page = pageOf(q.page, reason, ok);
    if (!ok) return false;
    query::HistoryAnswer a;
    a.index_height = index.height();
    // T1a cost note: every page walks the address's events from the newest (one pread and decode each, and
    // with the index behind the engine one more pass over all of them for the running balances), so a page
    // deep in a long history costs O(events of the address), not O(page).
    const std::vector<std::uint64_t>* offsets = index.eventsOf(q.address);
    if (!offsets) {
        out = std::move(a);
        return true;
    }
    // Running balances, newest first: from the ledger now when the index is at the engine's height, else
    // from the sum of every event (the index stopped behind the chain).
    const bool live = index.height() == env.engine->height();
    std::map<query::Asset, i128> running;
    std::string error;
    if (!live) {
        for (const std::uint64_t offset : *offsets) {
            query::Event e;
            if (!index.event(offset, e, error)) { reason = error; return false; }
            running[e.asset] += signedOf(e);
        }
    }
    for (std::size_t i = offsets->size(); i-- > 0;) {
        const std::uint64_t offset = (*offsets)[i];
        query::Event e;
        if (!index.event(offset, e, error)) { reason = error; return false; }
        if (q.asset && !(e.asset == *q.asset)) continue;
        auto it = running.find(e.asset);
        if (it == running.end())
            it = running.emplace(e.asset, static_cast<i128>(env.engine->assets().owned(assetIdOf(e.asset), q.address).raw())).first;
        const i128 after = it->second;
        it->second -= signedOf(e);
        if (q.before != 0 && offset >= q.before) continue;
        if (q.from_height != 0 && e.height > q.from_height) continue;
        if (a.entries.size() == page) {
            a.more = true;
            break;
        }
        query::HistoryEntry entry;
        entry.balance = Amount::fromRaw(after < 0 ? 0 : static_cast<u128>(after));
        entry.memo = memoOf(index, heights, e, error);
        entry.event = std::move(e);
        a.entries.push_back(std::move(entry));
        a.next_before = offset;
    }
    if (!a.more) a.next_before = 0;
    out = std::move(a);
    return true;
}

bool answerItem(const QueryEnv& env, Heights& heights, const query::ItemRequest& q, Answer& out, std::string& reason) {
    const Index& index = *env.index;
    std::vector<Index::TxEntry> found;
    if (!index.items(q.hash, found, reason)) return false;
    if (found.empty()) {
        reason = "unknown item: not included in an indexed block (a pending transfer is not here)";
        return false;
    }
    const Index::TxEntry& t = found.front();
    const Loaded* l = heights.get(t.height, reason);
    if (!l) return false;
    query::ItemAnswer a;
    a.hash = q.hash;
    a.kind = t.kind;
    a.height = t.height;
    a.position = t.position;
    a.refused = t.refused;  // bank drill fix 1
    a.reason = t.reason;
    const Block& b = l->block;
    const std::size_t i = static_cast<std::size_t>(t.position);
    bool ok = false;
    switch (t.kind) {
    case query::ItemKind::Transfer:
        if ((ok = i < b.transfers.size())) {
            a.item = encode(b.transfers[i]);
            a.memo = b.transfers[i].memo;
        }
        break;
    case query::ItemKind::Governance:
        if ((ok = i < b.governance.size())) a.item = encode(b.governance[i]);
        break;
    case query::ItemKind::RingCommit:
        if ((ok = i < b.ring_commits.size())) a.item = encode(b.ring_commits[i]);
        break;
    case query::ItemKind::RingPayee:
        if ((ok = i < b.ring_payees.size())) a.item = encode(b.ring_payees[i]);
        break;
    case query::ItemKind::RingReveal:
        if ((ok = l->batch && i < l->batch->reveals.size())) a.item = encode(l->batch->reveals[i]);
        break;
    case query::ItemKind::Note:
        if ((ok = i < b.notes.size())) a.item = encode(b.notes[i]);
        break;
    case query::ItemKind::Bank:
        if ((ok = i < b.banks.size())) a.item = encode(b.banks[i]);
        break;
    }
    if (!ok || sha3(a.item) != q.hash) {
        reason = "the index names an item the stored block does not hold (height " + std::to_string(t.height) + ")";
        return false;
    }
    std::vector<query::Event> events;
    if (!index.eventsAt(t.height, events, reason)) return false;
    for (auto& e : events)
        if (e.ref == query::RefKind::Item && e.item == q.hash) a.events.push_back(std::move(e));
    out = std::move(a);
    return true;
}

bool answerBlock(const QueryEnv& env, const query::BlockRequest& q, Answer& out, std::string& reason) {
    const Index& index = *env.index;
    std::uint64_t h = 0;
    if (q.height) h = *q.height;
    else if (!index.findBlock(q.hash, h, reason)) return false;
    Index::BlockEntry e;
    if (!index.entry(h, e, reason)) return false;
    query::BlockAnswer a;
    a.summary = e.summary;
    a.full = q.full;
    if (q.full && !env.engine->storedHeight(h, a.block, a.ring_batch, reason)) return false;
    out = std::move(a);
    return true;
}

bool answerLatest(const QueryEnv& env, const query::LatestRequest& q, Answer& out, std::string& reason) {
    const Index& index = *env.index;
    bool ok = true;
    const std::uint64_t count = pageOf(q.count, reason, ok);
    if (!ok) return false;
    query::LatestAnswer a;
    for (std::uint64_t h = index.height(); h >= 1 && a.blocks.size() < count; --h) {
        Index::BlockEntry e;
        if (!index.entry(h, e, reason)) return false;
        a.blocks.push_back(e.summary);
    }
    out = std::move(a);
    return true;
}

bool answerRewards(const QueryEnv& env, const query::RewardsRequest& q, Answer& out, std::string& reason) {
    const Index& index = *env.index;
    query::RewardsAnswer a;
    // Days are of the follower's local apply times (local, approximate: blocks carry no time).
    using DayKey = std::pair<std::uint64_t, std::uint8_t>;
    std::map<DayKey, query::RewardLine> days;
    std::map<std::uint8_t, query::RewardLine> totals;
    // T1a cost note: this reads every event of the address (one pread and decode each) to keep the reward
    // events; an address with many transfers pays for all of them on every request.
    if (const auto* offsets = index.eventsOf(q.address)) {
        std::uint64_t time_height = 0, local_time = 0;
        for (const std::uint64_t offset : *offsets) {
            query::Event e;
            if (!index.event(offset, e, reason)) return false;
            if (!query::isReward(e.kind) || e.negative) continue;
            if (e.height != time_height) {
                time_height = e.height;
                local_time = index.timeOf(e.height);
            }
            if ((q.from_local_time != 0 && (local_time == 0 || local_time < q.from_local_time)) ||
                (q.to_local_time != 0 && (local_time == 0 || local_time > q.to_local_time)))
                continue;
            const std::uint64_t day = local_time / kSecondsPerDay;
            const std::uint8_t kind = static_cast<std::uint8_t>(e.kind);
            const DayKey key(day, kind);
            query::RewardLine& by_day = days[key];
            query::RewardLine& total = totals[kind];
            by_day.local_day = day;
            for (query::RewardLine* line : {&by_day, &total}) {
                const std::optional<Amount> sum = line->total.add(e.amount);
                if (!sum) {
                    reason = "reward totals overflow";
                    return false;
                }
                line->total = *sum;
                line->kind = e.kind;
                ++line->count;
            }
        }
    }
    for (auto& [key, line] : days) a.days.push_back(line);
    for (auto& [key, line] : totals) a.totals.push_back(line);
    out = std::move(a);
    return true;
}

bool answerPool(const QueryEnv& env, const query::PoolRequest&, Answer& out, std::string& reason) {
    const Engine& engine = *env.engine;
    query::PoolAnswer a;
    for (const auto& x : engine.assets().openPools())
        if (const Amount amount = engine.assets().pool(x); amount != Amount{})
            a.pool.push_back(query::PoolEntry{query::Asset{x.ring, x.q, x.i}, amount});
    const std::uint64_t length = std::max<std::uint64_t>(1, static_cast<std::uint64_t>(engine.parameter(Param::EpochLength)));
    a.epoch_length = length;
    a.last_distribution = engine.height() / length * length;
    a.next_distribution = a.last_distribution + length;
    if (a.last_distribution >= 1 && a.last_distribution <= env.index->height()) {
        std::vector<query::Event> events;
        if (!env.index->eventsAt(a.last_distribution, events, reason)) return false;
        for (auto& e : events)
            if (e.kind == query::EventKind::Distribution) a.last_payouts.push_back(std::move(e));
    }
    out = std::move(a);
    return true;
}

bool belowFrontier(const QueryEnv& env, const Integer& n, std::string& reason) {
    Integer frontier;
    if (!indexedFrontier(*env.index, frontier, reason)) return false;
    if (n < 2) {
        reason = "only integers from 2 on have a factorization";
        return false;
    }
    if (n > frontier) {
        reason = n.get_str() + " is above the frontier the index covers (" + frontier.get_str() + ")";
        return false;
    }
    return true;
}

bool answerFactor(const QueryEnv& env, Heights& heights, const query::FactorRequest& q, Answer& out, std::string& reason) {
    if (!belowFrontier(env, q.n, reason)) return false;
    query::FactorAnswer a;
    if (!factorize(*env.index, heights, q.n, a, reason)) return false;
    out = std::move(a);
    return true;
}

bool answerPratt(const QueryEnv& env, Heights& heights, const query::PrattRequest& q, Answer& out, std::string& reason) {
    const Index& index = *env.index;
    if (!belowFrontier(env, q.p, reason)) return false;
    {
        Index::RangeEntry r;
        bool found = false;
        if (!index.rangeContaining(q.p, r, found, reason)) return false;
        if (found) {
            reason = q.p.get_str() + " is composite (recorded in the range accepted in block " + std::to_string(r.height) + ")";
            return false;
        }
    }
    std::map<Integer, query::PrattNode> nodes;
    std::vector<Integer> todo{q.p};
    while (!todo.empty()) {
        const Integer x = todo.back();
        todo.pop_back();
        if (nodes.count(x)) continue;
        query::PrattNode node;
        node.p = x;
        if (x == 2) {  // the genesis seeds (D7): 2 is the base case, 3 has the witness 2
            node.witness = 1;
            node.height = 1;
        } else if (x == 3) {
            node.witness = 2;
            node.height = 2;
            node.factors.emplace_back(Integer(2), std::uint64_t{1});
            todo.push_back(Integer(2));
        } else {
            std::uint64_t h = 0;
            if (!index.heightOfPrime(x, h, reason)) return false;
            const Loaded* l = heights.get(h, reason);
            if (!l) return false;
            if (!l->block.prime) {
                reason = "block " + std::to_string(h) + " has no prime record";
                return false;
            }
            node.witness = l->block.prime->witness;
            node.height = h;
            query::FactorAnswer f;
            if (!factorize(index, heights, Integer(x - 1), f, reason)) return false;
            node.factors = f.factors;
            for (const auto& [factor, e] : f.factors) todo.push_back(factor);
        }
        nodes.emplace(x, std::move(node));
    }
    query::PrattAnswer a;
    a.p = q.p;
    for (auto& [p, node] : nodes) a.nodes.push_back(std::move(node));
    // Checked before it is sent: a certificate that does not check is a bug, never an answer.
    std::string why;
    if (!query::verifyPratt(a, why)) {
        reason = "the certificate built from chain records does not check: " + why;
        return false;
    }
    out = std::move(a);
    return true;
}

bool answerValidators(const QueryEnv& env, const query::ValidatorsRequest&, Answer& out, std::string&) {
    const Engine& engine = *env.engine;
    query::ValidatorsAnswer a;
    for (const auto& v : engine.validators()) a.validators.push_back(query::ValidatorEntry{keyId(v.consensus_key), v.payout_address});
    a.set_digest = engine.validatorSetDigest();
    a.epoch_length = std::max<std::uint64_t>(1, static_cast<std::uint64_t>(engine.parameter(Param::EpochLength)));
    a.epoch = engine.height() / a.epoch_length;
    const std::uint64_t quorum = Engine::quorum(engine.validators().size());
    for (const auto& [proposal, votes] : engine.proposalTallies()) {
        query::ProposalEntry p;
        p.id = proposalId(proposal);
        p.kind = static_cast<std::uint8_t>(proposal.kind);
        p.effective_height = proposal.effective_height;
        p.expiry_height = proposal.expiry_height;
        p.votes = votes;
        p.quorum = quorum;
        a.proposals.push_back(p);
    }
    for (const auto& [effective, proposal] : engine.scheduledProposals()) {
        query::ProposalEntry p;
        p.id = proposalId(proposal);
        p.kind = static_cast<std::uint8_t>(proposal.kind);
        p.effective_height = effective;
        p.expiry_height = proposal.expiry_height;
        p.quorum = quorum;
        p.scheduled = true;
        a.proposals.push_back(p);
    }
    out = std::move(a);
    return true;
}

// M2: open notes from the engine's state (not the index): one by ID, those an address is party to, or all.
bool answerNotes(const QueryEnv& env, const query::NotesRequest& q, Answer& out, std::string& reason) {
    const Engine& engine = *env.engine;
    query::NotesAnswer a;
    a.height = engine.height();
    if (q.note != Hash256{}) {
        const auto it = engine.notes().find(q.note);
        if (it == engine.notes().end()) {
            reason = "no open note with that ID (unknown, or fully paid)";
            return false;
        }
        a.notes.push_back(query::NoteEntry{it->first, it->second, engine.accountLiens().count(it->first) > 0});
    } else {
        // A page: at most kDefaultPage notes and about 2 MB (a note is at most ~15 KB), so anyone who issues an
        // address many notes cannot push its answer past kMaxAnswerBytes.
        std::size_t bytes = 0;
        for (auto it = engine.notes().upper_bound(q.after); it != engine.notes().end(); ++it) {
            const auto& [id, n] = *it;
            const bool party = q.address.empty() || n.issuer == q.address || n.holder == q.address ||
                               std::find(n.recourse.begin(), n.recourse.end(), q.address) != n.recourse.end();
            if (!party) continue;
            if (a.notes.size() >= query::kDefaultPage || bytes > (2u << 20)) {
                a.more = true;
                break;
            }
            bytes += 128 + n.schedule.size() * 24 + n.recourse.size() * 64;
            a.notes.push_back(query::NoteEntry{id, n, engine.accountLiens().count(id) > 0});
        }
    }
    out = std::move(a);
    return true;
}

bool answerPuzzles(const QueryEnv& env, const query::PuzzlesRequest& q, Answer& out, std::string&) {
    const Engine& engine = *env.engine;
    query::PuzzlesAnswer a;
    a.height = engine.height();
    const auto& table = engine.puzzles();
    for (auto it = q.after == Hash256{} ? table.begin() : table.upper_bound(q.after); it != table.end(); ++it) {
        if (a.puzzles.size() >= query::kDefaultPage) {
            a.more = true;
            break;
        }
        a.puzzles.push_back(query::PuzzleInfo{it->first, it->second, engine.mainBalance(puzzleVaultAddress(it->first))});
    }
    out = std::move(a);
    return true;
}

bool answerRings(const QueryEnv& env, const query::RingsRequest& q, Answer& out, std::string&) {
    const Engine& engine = *env.engine;
    const RingRegistry& reg = engine.rings();
    query::RingsAnswer a;
    a.height = engine.height();
    for (const auto& [key, c] : reg.commits()) a.open_commits += 1;
    for (auto it = reg.rings().upper_bound(q.after); it != reg.rings().end(); ++it) {
        if (a.rings.size() >= query::kDefaultPage) {
            a.more = true;
            break;
        }
        const RingEntry& r = it->second;
        query::RingInfo x;
        x.number = r.number;
        x.ring_id = r.ring_id;
        x.d = r.d;
        x.founder = r.founder;
        x.payee = r.founder;
        for (const auto& [from, who] : r.payees)
            if (from <= a.height + 1) x.payee = who;  // the payee for the next block
        x.opened = r.opened;
        x.frontier = r.frontier;
        x.paused = r.paused;
        if (const auto l = engine.liens().find(r.number); l != engine.liens().end()) {
            x.lien_note = l->second.note;
            x.lien_grace = l->second.grace;
            x.lien_owner = l->second.owner;
        }
        if (const auto au = engine.auctions().find(r.number); au != engine.auctions().end()) {
            x.auction_end = au->second.end;
            x.auction_best = au->second.best;
            x.auction_amount = au->second.best_amount;
        }
        x.part2 = engine.auctionLiens().count(r.number) > 0;
        if (const auto d = engine.diversions().find(r.number); d != engine.diversions().end()) {
            x.diverted_note = d->second.note;
            x.diverted_owner = d->second.owner;
        }
        a.rings.push_back(std::move(x));
    }
    out = std::move(a);
    return true;
}

bool answerBanks(const QueryEnv& env, const query::BanksRequest& q, Answer& out, std::string& reason) {
    const Engine& engine = *env.engine;
    const BankTable& t = engine.banks();
    query::BanksAnswer a;
    a.height = engine.height();
    a.discount_rate = discountRate(t, static_cast<std::uint64_t>(engine.parameter(Param::DiscountSpread)),
                                   static_cast<std::uint64_t>(engine.parameter(Param::DiscountFloor)));
    a.interbank_rate = interbankRate(t);
    a.interbank_samples = t.interbank.size();
    auto entry = [&](const Hash256& id, const Bank& b) {
        query::BankEntry e;
        e.id = id;
        e.name = b.name;
        e.registered = b.registered;
        e.active = bankActive(b);
        e.frozen = b.frozen;
        e.frozen_at = b.frozen_at;
        e.owners = b.owners;
        e.roles = b.roles;
        e.reserve = reserveAddress(id);
        e.deposits = bankDeposits(b);
        e.customers = b.deposits.size();
        e.rate = b.rate;
        e.next_rate = b.next_rate;
        e.next_rate_at = b.next_rate_at;
        e.fed_shares = b.fed_shares;
        e.reserve_short = b.reserve_short;
        e.fx.assign(b.fx.begin(), b.fx.end());
        e.fx_disputes = b.fx_disputes;
        e.fx_claims = b.fx_claims;
        e.endpoint = b.endpoint;
        e.service_key = b.service_key;
        if (!q.address.empty())
            if (const auto d = b.deposits.find(q.address); d != b.deposits.end()) e.deposit = d->second;
        return e;
    };
    std::set<Hash256> listed;
    if (q.bank != Hash256{}) {
        const auto it = t.banks.find(q.bank);
        if (it == t.banks.end()) {
            reason = "no bank with that ID";
            return false;
        }
        a.banks.push_back(entry(it->first, it->second));
        listed.insert(it->first);
    } else {
        for (auto it = t.banks.upper_bound(q.after); it != t.banks.end(); ++it) {  // every bank: `after` pages the banks
            if (a.banks.size() >= query::kDefaultPage) {
                a.more = true;
                break;
            }
            a.banks.push_back(entry(it->first, it->second));
            listed.insert(it->first);
        }
    }
    for (const auto& [id, l] : t.loans)  // the listed banks' Fed loans (few: each needs Fed shares)
        if (listed.count(l.bank) && a.loans.size() < query::kDefaultPage) a.loans.push_back(query::LoanEntry{id, l});
    for (const auto& [id, l] : t.fx_locks)  // the listed banks' open FX trades (at most 256 per bank)
        if (listed.count(l.bank) && a.fx_locks.size() < query::kMaxPage) a.fx_locks.push_back(query::FxLockEntry{id, l});
    for (const std::uint64_t c : {kFxBtc, kFxUsdtTron})
        if (const auto p = fxPrice(t, c)) a.fx_prices.emplace_back(c, *p);
    if (q.redemption != Hash256{}) {
        const auto it = t.redemptions.find(q.redemption);
        if (it != t.redemptions.end() && listed.count(it->second.bank)) a.redemptions.push_back(query::RedemptionEntry{it->first, it->second});
        out = std::move(a);
        return true;
    }
    const Hash256 from = q.bank != Hash256{} ? q.after : Hash256{};  // one bank: `after` pages its redemptions
    for (auto it = t.redemptions.upper_bound(from); it != t.redemptions.end(); ++it) {
        const auto& [id, r] = *it;
        if (!listed.count(r.bank)) continue;
        if (!q.address.empty() && r.customer != q.address && r.payee != q.address) continue;
        if (a.redemptions.size() >= query::kDefaultPage) {
            a.more = true;
            break;
        }
        a.redemptions.push_back(query::RedemptionEntry{id, r});
    }
    out = std::move(a);
    return true;
}

bool answerStatus(const QueryEnv& env, Answer& out) {
    query::StatusAnswer a;
    if (env.status) a.status = wire::encodeBody(wire::Message(env.status()));
    a.index_height = env.index->height();
    a.index_bytes = env.index->bytes();
    a.memory_bytes = env.index->memoryBytes();
    a.stopped = env.stopped.size() > query::kMaxReasonBytes ? env.stopped.substr(0, query::kMaxReasonBytes) : env.stopped;
    out = std::move(a);
    return true;
}

}  // namespace

bool answerQuery(const QueryEnv& env, const query::Request& request, Answer& out, std::string& reason) {
    if (!env.index || !env.engine) {
        reason = "no index";
        return false;
    }
    Heights heights(*env.engine);
    if (const auto* q = std::get_if<query::HistoryRequest>(&request)) return answerHistory(env, heights, *q, out, reason);
    if (const auto* q = std::get_if<query::ItemRequest>(&request)) return answerItem(env, heights, *q, out, reason);
    if (const auto* q = std::get_if<query::BlockRequest>(&request)) return answerBlock(env, *q, out, reason);
    if (const auto* q = std::get_if<query::LatestRequest>(&request)) return answerLatest(env, *q, out, reason);
    if (const auto* q = std::get_if<query::RewardsRequest>(&request)) return answerRewards(env, *q, out, reason);
    if (const auto* q = std::get_if<query::PoolRequest>(&request)) return answerPool(env, *q, out, reason);
    if (const auto* q = std::get_if<query::FactorRequest>(&request)) return answerFactor(env, heights, *q, out, reason);
    if (const auto* q = std::get_if<query::PrattRequest>(&request)) return answerPratt(env, heights, *q, out, reason);
    if (const auto* q = std::get_if<query::ValidatorsRequest>(&request)) return answerValidators(env, *q, out, reason);
    if (const auto* q = std::get_if<query::NotesRequest>(&request)) return answerNotes(env, *q, out, reason);
    if (const auto* q = std::get_if<query::BanksRequest>(&request)) return answerBanks(env, *q, out, reason);
    if (const auto* q = std::get_if<query::RingsRequest>(&request)) return answerRings(env, *q, out, reason);
    if (const auto* q = std::get_if<query::PuzzlesRequest>(&request)) return answerPuzzles(env, *q, out, reason);
    return answerStatus(env, out);
}

// ---------------------------------------------------------------- the socket

QuerySocket::~QuerySocket() {
    for (auto& c : clients_)
        if (c->fd >= 0) ::close(c->fd);
    if (fd_ >= 0) {
        ::close(fd_);
        ::unlink(path_.c_str());
    }
}

bool QuerySocket::open(const std::string& path, const std::string& network_id, std::string& error) {
    path_ = path;
    network_id_ = network_id;
    context_ = query::queryContext(network_id);
    sockaddr_un addr{};
    if (path.size() >= sizeof addr.sun_path) {
        error = "data directory path too long for the query socket";
        return false;
    }
    // The data directory's lock is held: an existing file is left over from a process that was killed.
    ::unlink(path.c_str());
    fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd_ < 0) {
        error = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    addr.sun_family = AF_UNIX;
    std::strcpy(addr.sun_path, path.c_str());
    const mode_t old = ::umask(0117);  // 0660: the follower's user and group (local tools), nobody else
    const int rc = ::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    ::umask(old);
    if (rc != 0 || ::chmod(path.c_str(), 0660) != 0 || ::listen(fd_, 16) != 0) {
        error = "cannot open the query socket " + path + ": " + std::strerror(errno);
        return false;
    }
    const int flags = ::fcntl(fd_, F_GETFL, 0);
    return flags >= 0 && ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK) == 0;
}

void QuerySocket::poll(std::vector<pollfd>& fds) const {
    if (fd_ < 0) return;
    fds.push_back({fd_, POLLIN, 0});
    for (const auto& c : clients_) {
        short events = 0;
        if (c->in.size() < kInCap) events |= POLLIN;
        if (c->out_sent < c->out.size()) events |= POLLOUT;
        fds.push_back({c->fd, events, 0});
    }
}

bool QuerySocket::waiting() const {
    for (const auto& c : clients_)
        if (!c->dead && c->out.empty() && complete(*c)) return true;
    return false;
}

void QuerySocket::serve(const std::vector<pollfd>& fds, std::size_t first, const QueryEnv& env, std::size_t max_per_turn,
                        double budget_ms) {
    if (fd_ < 0 || first >= fds.size() || fds[first].fd != fd_) return;
    const std::size_t polled = std::min(clients_.size(), fds.size() - first - 1);
    for (std::size_t i = 0; i < polled; ++i) {
        Client& c = *clients_[i];
        const pollfd& p = fds[first + 1 + i];
        if (c.dead || p.fd != c.fd) continue;
        if (p.revents & POLLOUT) flush(c);
        if (!c.dead && (p.revents & (POLLIN | POLLHUP | POLLERR))) read(c);
    }
    // Answers between block applications: at most max_per_turn in this turn, one per client at a time
    // (the next request of a client is answered once its previous answer is sent).
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    std::size_t answered = 0;
    const std::size_t n = clients_.size();
    for (std::size_t k = 0; k < n; ++k) {
        if (answered >= max_per_turn) break;
        const double spent = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
        if (answered > 0 && spent >= budget_ms) {
            ++stats_.over_budget_turns;
            break;
        }
        Client& c = *clients_[(turn_ + k) % n];
        if (c.dead || !c.out.empty() || !complete(c)) continue;
        const auto t0 = Clock::now();
        answerNext(c, env);
        const double ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
        stats_.answer_ms += ms;
        stats_.max_answer_ms = std::max(stats_.max_answer_ms, ms);
        ++answered;
        if (!c.dead) flush(c);
    }
    if (n > 0) turn_ = (turn_ + 1) % n;
    if (fds[first].revents & POLLIN) accept();
    std::erase_if(clients_, [](const std::unique_ptr<Client>& c) { return c->dead; });
}

void QuerySocket::accept() {
    for (;;) {
        const int fd = ::accept4(fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) return;
        if (clients_.size() >= query::kMaxClients) {
            ++stats_.refused_connections;
            ::close(fd);
            continue;
        }
        ++stats_.connections;
        auto c = std::make_unique<Client>();
        c->fd = fd;
        clients_.push_back(std::move(c));
    }
}

void QuerySocket::read(Client& c) {
    std::uint8_t buffer[16384];
    while (!c.dead && c.in.size() < kInCap) {
        const std::size_t want = std::min(sizeof buffer, kInCap - c.in.size());
        const ssize_t n = ::recv(c.fd, buffer, want, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) close(c);
            return;
        }
        if (n == 0) {
            close(c);
            return;
        }
        c.in.insert(c.in.end(), buffer, buffer + n);
    }
}

void QuerySocket::flush(Client& c) {
    while (!c.dead && c.out_sent < c.out.size()) {
        const ssize_t n = ::send(c.fd, c.out.data() + c.out_sent, c.out.size() - c.out_sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) close(c);
            return;
        }
        c.out_sent += static_cast<std::size_t>(n);
        stats_.bytes_out += static_cast<std::uint64_t>(n);
    }
    if (c.out_sent == c.out.size()) {
        c.out.clear();
        c.out.shrink_to_fit();
        c.out_sent = 0;
    }
}

bool QuerySocket::complete(const Client& c) const {
    if (c.in.size() < wire::kHeaderBytes) return false;
    wire::Header header;
    if (wire::checkHeader(c.in.data(), context_, header) != wire::Refusal::None) return true;  // to be refused
    // An answer type (QUERY_ANSWER may announce 4 MB) is refused from its header too: its body would never
    // fit kInCap, and the client would wait forever.
    if (!query::isRequestType(header.type)) return true;
    return c.in.size() >= wire::kHeaderBytes + header.body_bytes;
}

void QuerySocket::reply(Client& c, wire::Type type, const Bytes& body) {
    Bytes frame;
    std::string error;
    if (!wire::frameBody(type, body, context_, frame, error)) {
        close(c);
        return;
    }
    c.out = std::move(frame);
    c.out_sent = 0;
}

void QuerySocket::answerNext(Client& c, const QueryEnv& env) {
    wire::Header header;
    const wire::Refusal r = wire::checkHeader(c.in.data(), context_, header);
    if (r != wire::Refusal::None || !query::isRequestType(header.type)) {
        // Not a request of this socket (another network, version, an answer type, over its size): the
        // stream cannot be trusted further.
        ++stats_.bad_frames;
        close(c);
        return;
    }
    const Bytes body(c.in.begin() + static_cast<std::ptrdiff_t>(wire::kHeaderBytes),
                     c.in.begin() + static_cast<std::ptrdiff_t>(wire::kHeaderBytes + header.body_bytes));
    c.in.erase(c.in.begin(), c.in.begin() + static_cast<std::ptrdiff_t>(wire::kHeaderBytes + header.body_bytes));
    ++stats_.requests;
    const auto type = static_cast<wire::Type>(header.type);
    query::Request request;
    std::string reason;
    bool ok = query::decodeRequest(type, body, request, reason);
    Bytes answer;
    if (ok) {
        query::Answer a;
        try {
            ok = answerQuery(env, request, a, reason);
        } catch (const std::exception& e) {
            ok = false;
            reason = std::string("internal error: ") + e.what();
        }
        if (ok) {
            answer = query::encodeAnswer(a);
            if (answer.size() > query::kMaxAnswerBytes + 1) {
                ok = false;
                reason = "the answer exceeds 4 MB: ask for a smaller page";
            }
        }
    }
    if (ok) {
        ++stats_.answers;
        reply(c, wire::Type::QueryAnswer, answer);
    } else {
        ++stats_.refused;
        reply(c, wire::Type::QueryRefused, query::encodeRefused(query::Refused{header.type, reason}));
    }
}

void QuerySocket::close(Client& c) {
    if (c.fd >= 0) ::close(c.fd);
    c.fd = -1;
    c.dead = true;
}

}  // namespace primechain::next::validator
