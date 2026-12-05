#pragma once
// T1b: the follower's status file for a launch page (docs/t1b-commands.md, "Status file for the launch
// page"). A follower with `index = true` and `status_json = PATH` rewrites PATH atomically (a temporary
// file, then rename) after new blocks, at most once every 5 seconds, and once a minute even without one
// (so "blocks in the last hour" falls when the chain stalls).
//
// Everything comes from the follower's own verified copy and its index. The day and hour windows use the
// follower's local apply times (blocks carry no time, D9): approximate, like every time in the index.
// The tracker reads the index height by height, a bounded number per turn: from the start after a
// (re)start, so the first file appears once it has caught up with the index.
#include "index.hpp"

#include "primechain_next/engine.hpp"
#include "primechain_next/wire.hpp"

#include <deque>
#include <map>
#include <string>

namespace primechain::next::validator {

struct StatusInputs {
    std::string network_id;
    wire::Status status;                 // as on the public port: height, tip, frontiers, build
    std::size_t block_peers{0};          // the follower's block peers (the validators it follows)
    std::size_t block_peers_in_step{0};  // of them, those within catchup_gap of the highest reported height
    std::uint64_t now{0};                // unix seconds (local clock)
};

class StatusTracker {
public:
    // Reads the heights after the last one read, up to the index's height, at most `max_heights`. False
    // (with `error`) if the index cannot be read; the tracker is then left as it was.
    bool advance(const Index& index, std::uint64_t now, std::size_t max_heights, std::string& error);
    bool caughtUp(const Index& index) const { return scanned_ >= index.height(); }
    std::uint64_t scanned() const { return scanned_; }
    // The index was cut back (a rollback of uncertified blocks): read it again from the start.
    void reset();
    // The file's contents (one JSON object).
    std::string json(const Engine& engine, const StatusInputs& in) const;

    static constexpr std::size_t kTopMiners = 5;

private:
    void expire(std::uint64_t now);

    std::uint64_t scanned_{0};
    Amount issued_;                         // range, prime and ring rewards so far (what was issued to holders)
    struct Last {
        std::uint64_t height{0}, time{0};
        Integer prime{0};
        Address provider;
    } last_;
    std::deque<std::uint64_t> block_times_;  // local times of the blocks of the last day
    struct Earning {
        std::uint64_t time{0};
        Address who;
        Amount amount;
        bool prime{false};                   // a prime reward (one per closing prime)
        bool range{false};                   // a range reward (one per accepted range)
    };
    std::deque<Earning> earnings_;           // rewards of the last day
};

}  // namespace primechain::next::validator
