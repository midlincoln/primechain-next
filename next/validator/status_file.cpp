#include "status_file.hpp"

#include "primechain_next/keyfile.hpp"

#include <algorithm>
#include <sstream>
#include <vector>

namespace primechain::next::validator {
namespace {

constexpr std::uint64_t kDay = 86400, kHour = 3600;

std::string js(const std::string& s) {  // addresses, network IDs, build strings: no control bytes expected
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += static_cast<char>(c); }
        else if (c < 0x20 || c >= 0x7f) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += static_cast<char>(c);
    }
    return o + "\"";
}

}  // namespace

void StatusTracker::reset() { *this = StatusTracker{}; }

void StatusTracker::expire(std::uint64_t now) {
    while (!block_times_.empty() && block_times_.front() + kDay <= now) block_times_.pop_front();
    while (!earnings_.empty() && earnings_.front().time + kDay <= now) earnings_.pop_front();
}

bool StatusTracker::advance(const Index& index, std::uint64_t now, std::uint64_t run_start, std::uint64_t live_from,
                            std::size_t max_heights, std::string& error) {
    std::vector<query::Event> events;
    for (std::size_t n = 0; n < max_heights && scanned_ < index.height(); ++n) {
        const std::uint64_t h = scanned_ + 1;
        Index::BlockEntry entry;
        events.clear();
        if (!index.entry(h, entry, error) || !index.eventsAt(h, events, error)) return false;
        const std::uint64_t t = entry.summary.local_time;
        const bool synced = t >= run_start && h <= live_from;  // applied by this run's catch-up: its time is the sync's
        const bool recent = t && !synced && t + kDay > now;
        for (const auto& e : events) {
            // Main-chain issue only: range and prime rewards. Distributions move fees; ring awards are units of
            // ring assets owed to holders, validators and payees (not miners' main-chain units).
            const bool range = e.kind == query::EventKind::RangeReward, prime = e.kind == query::EventKind::PrimeReward;
            if (!range && !prime) continue;
            issued_ = *issued_.add(e.amount);
            if (recent) earnings_.push_back(Earning{t, e.address, e.amount, prime, range});
        }
        if (recent) block_times_.push_back(t);
        while (block_times_.size() > kMaxBlocks) block_times_.pop_front();
        while (earnings_.size() > kMaxEarnings) earnings_.pop_front();
        last_ = Last{h, t, entry.summary.prime, entry.summary.provider};
        scanned_ = h;
    }
    expire(now);
    return true;
}

std::string StatusTracker::json(const Engine& engine, const StatusInputs& in) const {
    std::size_t hour = 0, day = 0;
    for (const auto t : block_times_) {
        if (t + kDay > in.now) ++day;
        if (t + kHour > in.now) ++hour;
    }
    struct Miner {
        Amount rewards;
        std::uint64_t primes{0}, ranges{0};
    };
    std::map<Address, Miner> miners;
    for (const auto& e : earnings_) {
        if (e.time + kDay <= in.now) continue;
        auto& m = miners[e.who];
        m.rewards = *m.rewards.add(e.amount);
        m.primes += e.prime;
        m.ranges += e.range;
    }
    std::vector<std::pair<Address, Miner>> top(miners.begin(), miners.end());
    std::stable_sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return b.second.rewards < a.second.rewards; });
    if (top.size() > kTopMiners) top.resize(kTopMiners);

    // The fee pool, per asset (the largest 20) and in total.
    std::vector<std::pair<std::string, Amount>> pool;
    Amount pool_total;
    for (const auto& x : engine.assets().movedAssets())
        if (const Amount a = engine.assets().pool(x); a != Amount{}) {
            pool_total = *pool_total.add(a);
            pool.emplace_back(x.isMain() ? "p" + x.q.get_str() : x.str(), a);
        }
    std::stable_sort(pool.begin(), pool.end(), [](const auto& a, const auto& b) { return b.second < a.second; });
    const std::size_t pool_assets = pool.size();
    if (pool.size() > 20) pool.resize(20);

    std::ostringstream o;
    o << "{\"network\":" << js(in.network_id) << ",\"height\":" << in.status.height << ",\"tip\":\"" << hex(in.status.tip) << "\""
      << ",\"time\":" << last_.time << ",\"written\":" << in.now << ",\"index_height\":" << scanned_
      << ",\"frontier\":\"" << in.status.chain_frontier.get_str() << "\",\"accepted_frontier\":\""
      << in.status.accepted_frontier.get_str() << "\"";
    o << ",\"last_prime\":{\"prime\":\"" << last_.prime.get_str() << "\",\"height\":" << last_.height
      << ",\"provider\":" << js(last_.provider) << "}";
    o << ",\"blocks_last_hour\":" << hour << ",\"blocks_last_day\":" << day;
    o << ",\"validators_active\":" << engine.validators().size() << ",\"validators_in_step\":" << in.block_peers_in_step
      << ",\"block_peers\":" << in.block_peers;
    o << ",\"fee_pool\":{";
    for (std::size_t i = 0; i < pool.size(); ++i) o << (i ? "," : "") << js(pool[i].first) << ":\"" << pool[i].second.str() << "\"";
    o << "},\"fee_pool_total\":\"" << pool_total.str() << "\",\"fee_pool_assets\":" << pool_assets;
    o << ",\"units_issued\":\"" << issued_.str() << "\"";
    o << ",\"top_miners_day\":[";
    for (std::size_t i = 0; i < top.size(); ++i)
        o << (i ? "," : "") << "{\"address\":" << js(top[i].first) << ",\"rewards\":\"" << top[i].second.rewards.str()
          << "\",\"primes\":" << top[i].second.primes << ",\"ranges\":" << top[i].second.ranges << "}";
    o << "]";
    if (!in.checkpoint_json.empty()) o << ",\"checkpoint\":" << in.checkpoint_json;
    o << ",\"syncing\":" << (in.syncing ? "true" : "false") << ",\"version\":" << js(in.status.build)
      << ",\"times\":\"local, approximate\"}\n";
    return o.str();
}

}  // namespace primechain::next::validator
