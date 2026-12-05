#pragma once
// A3.2 N4: block files (docs/validator-program.md, "Block files and catch-up").
//
// The server side builds BLOCKS_CHUNK bodies from the canonical bytes of the Store (block, ring batch)
// and the seal file. The client side (Catchup) fetches certified blocks by height from the configured
// block peers, one peer at a time over a non-blocking connection driven by the validator's one event
// loop, and verifies each height fully before it is applied:
//
//   - the hash chain: every block names the previous one (the first one the local tip);
//   - the certificate: heights arrive in segments that end at the first height with a seal (the
//     server's recent window has a seal for every height, older history one every K blocks and at
//     each validator-set change, A3-3); the seal is checked against the validator set active at the
//     segment's start, taken from the local state, and must name it; through the hash chain it vouches
//     for the whole segment (A3-3);
//   - the mathematics: each height of a verified segment is then checked as in a replay (ring batch as
//     a certified batch, then every range, divisor, key, transfer and the state root) in a dry run, and
//     only then applied and persisted (Engine::applyFetchedHeight).
//
// Unverified heights wait in a staging file (chain/staging.dat), never in the Store; the Store is the
// progress kept on disk, so a restart resumes from its tip. A peer that serves a bad block (a broken
// hash chain, a seal that does not verify, a block whose contents do not match its certified header)
// is dropped and not used for `ban_ms`; a peer that times out or fails is retried with back-off. When
// the local chain conflicts with a peer's certified chain (F6), the highest common height is found and,
// once the peer's segment above it verifies, the local blocks above it are rolled back (Hooks::rollback).
#include "config.hpp"

#include "primechain_next/durable_file.hpp"
#include "primechain_next/wire.hpp"

#include <functional>
#include <optional>
#include <poll.h>
#include <set>
#include <string>
#include <vector>

namespace primechain::next::validator {

// The server side: heights from `from` (at most `count`), as many as fit `target_bytes` (at least one,
// if it fits the side's limit for BLOCKS_CHUNK), from the Store and, when given, the seal file. `items`
// is the number of heights in the body (0: nothing at or after `from`, or a single height too large
// for this side).
// `serve_seal` says which heights' seals are served: those whose certificates the node keeps (A3-3).
bool buildChunk(const Engine& engine, const consensus::SealFile* seals, const std::function<bool(std::uint64_t)>& serve_seal,
                std::uint64_t from, std::uint64_t count, std::size_t target_bytes, std::size_t limit_bytes, Bytes& body,
                std::uint64_t& items, std::string& error);

struct Anchor {  // the verified seal of the Store's tip: the validator set that signed it
    consensus::Certificate certificate;
    std::vector<Bytes> keys;
    Hash256 digest{};
};

struct CatchupSettings {
    std::string network_id;
    Hash256 genesis_hash{};
    std::vector<Endpoint> peers;
    std::string staging_path;
    std::uint64_t batch{256};        // heights asked per request
    std::uint64_t timeout_ms{15000};  // a session without progress this long fails
    std::uint64_t ban_ms{600000};    // a peer that served a bad block is not used this long
    std::uint64_t poll_ms{1000};     // the peers' heights are asked this often
    std::uint64_t apply_ms{50};      // verified heights applied per loop turn, for at most this long
};

class Catchup {
public:
    struct Hooks {
        std::function<Engine&()> engine;
        std::function<void(const std::string&)> log;
        // F6: the local chain is rebuilt up to `fork` (the blocks above it are rolled back); false = not now.
        std::function<bool(std::uint64_t fork, std::string& error)> rollback;
        // A verified segment was applied up to `height`, which has `seal`, signed by the set in `anchor`.
        std::function<void(std::uint64_t height, const consensus::Seal& seal, const Anchor& anchor)> anchored;
        // Block `height` was the last of its validator set (its successor is signed by the next set).
        std::function<void(std::uint64_t height)> set_change;
        // T1a: a height was applied (its block, and the ring batch applied before it, if any); a follower
        // with an index indexes it here, before the next height is applied.
        std::function<void(const Block& block, const std::optional<RingBatch>& batch)> applied;
        // F6: a description of a certificate this node holds for a local height in (fork, tip], if any
        // (a certified block is final, D15; it vouches for its ancestors through the hash chain).
        std::function<std::optional<std::string>(std::uint64_t fork, std::uint64_t tip)> certified_above;
        // Two certified chains conflict: the peer's sealed item and both descriptions. Catch-up halts.
        std::function<void(const std::string& summary, const wire::ChainItem& peer_item)> safety_fault;
    };
    Catchup(CatchupSettings settings, Hooks hooks);
    ~Catchup();
    Catchup(const Catchup&) = delete;
    Catchup& operator=(const Catchup&) = delete;

    // Fetching (catch-up, follow) or only watching the peers' heights (a validator in consensus).
    void setFetching(bool on, std::uint64_t now);
    bool fetching() const { return fetching_; }
    bool halted() const { return halted_; }  // a safety fault: nothing is fetched until the operator acts
    void poll(std::vector<pollfd>& fds, std::uint64_t now, std::uint64_t& wake);  // appends at most one fd
    void serve(const std::vector<pollfd>& fds, std::size_t from, std::size_t to, std::uint64_t now);
    void pollNow() { next_poll_ = 0; }  // ask a peer at the next turn (a new block is known elsewhere)

    std::uint64_t bestPeerHeight() const;  // the highest height a usable peer reported (0: none)
    // T1b status file: usable peers that reported a height within `gap` of the highest one.
    std::size_t peersInStep(std::uint64_t gap) const;
    std::size_t peerCount() const { return peers_.size(); }
    // Every usable peer answered (or failed) since the last applied height, and none is ahead.
    bool caughtUp() const;
    const std::optional<Anchor>& anchor() const { return anchor_; }
    void setAnchor(std::optional<Anchor> a) { anchor_ = std::move(a); }
    std::string statusText(std::uint64_t now) const;

    struct Stats {
        std::uint64_t applied{0}, sessions{0}, chunks{0}, bytes{0}, bad{0}, failures{0}, rollbacks{0}, seals{0};
        double apply_s{0};
    };
    const Stats& stats() const { return stats_; }

private:
    struct Peer {
        Endpoint at;
        std::uint64_t retry_at{0}, backoff{1000}, banned_until{0};
        std::uint64_t height{0};
        Hash256 tip{};
        bool known{false};
        std::uint64_t failures{0}, bad{0};
        std::string last_error;
    };
    struct Staged {
        std::uint64_t height{0};
        Hash256 hash{}, previous{};
        std::uint64_t offset{0}, length{0};
    };
    enum class Want { None, Status, Chunk };

    Engine& engine() { return hooks_.engine(); }
    void connect(std::uint64_t now);
    void closeSession();
    void fail(const std::string& why, std::uint64_t now);  // the peer is retried with back-off
    void ban(const std::string& why, std::uint64_t now);   // the peer served a bad block
    void send(const wire::Message& m, std::uint64_t now);
    void flushOut(std::uint64_t now);
    void readSession(std::uint64_t now);
    void onMessage(wire::Message& m, std::uint64_t now);
    void onStatus(const wire::Status& s, std::uint64_t now);
    void onChunk(wire::BlocksChunk& c, std::uint64_t now);
    void requestNext(std::uint64_t now);
    void endSession(std::uint64_t now, bool rotate);
    bool stage(const wire::ChainItem& item, std::string& error);
    bool verifySegment(const wire::ChainItem& last, std::uint64_t now);
    void processRest(std::uint64_t now);
    void applyStaged(std::uint64_t now);
    void discardStaging();
    void searchFork(const wire::BlocksChunk& c, std::uint64_t now);
    std::optional<Hash256> localHash(std::uint64_t height);
    void refreshContext();
    bool usable(const Peer& p, std::uint64_t now) const { return p.banned_until <= now; }
    void progress();  // a height was applied: every peer must answer again before caughtUp()

    CatchupSettings settings_;
    Hooks hooks_;
    std::vector<Peer> peers_;
    std::size_t cursor_{0};
    bool fetching_{false};
    std::uint64_t next_poll_{0};
    // the session (one peer at a time)
    int fd_{-1};
    std::size_t peer_{0};
    bool connecting_{false};
    Want want_{Want::None};
    std::uint64_t last_progress_{0};
    Bytes out_;
    std::size_t out_sent_{0};
    std::uint8_t head_[wire::kHeaderBytes]{};
    std::size_t head_got_{0};
    wire::Header header_;
    Bytes body_;
    std::size_t body_got_{0};
    wire::Context context_;
    std::uint64_t context_height_{UINT64_MAX};
    // staging: unverified heights of the current segment, on disk
    int staging_fd_{-1};
    std::vector<Staged> staged_;
    std::uint64_t staging_end_{0};
    std::uint64_t base_height_{0};
    Hash256 base_hash_{};
    bool applying_{false};
    std::size_t apply_next_{0};
    std::optional<consensus::Seal> segment_seal_;
    Anchor segment_anchor_;
    std::optional<std::uint64_t> rollback_to_;  // F6: roll back to this height before applying
    std::vector<wire::ChainItem> rest_;          // the rest of the chunk being processed
    std::size_t rest_pos_{0};
    // F6: the search for the highest height shared with the peer
    bool searching_{false};
    std::uint64_t search_top_{0};
    std::optional<Anchor> anchor_;
    bool halted_{false};
    bool fault(std::uint64_t fork, std::uint64_t tip, const wire::ChainItem& peer_item, std::uint64_t now);
    std::set<std::size_t> answered_;  // peers that answered (or failed) since the last applied height
    Stats stats_;
    std::uint64_t last_log_{0}, logged_applied_{0};
    double logged_apply_s_{0};
};

}  // namespace primechain::next::validator
