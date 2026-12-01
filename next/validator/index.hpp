#pragma once
// T1a (docs/t1-plan.md, docs/validator-program.md "Index and query socket"): a follower's index and the
// answers of its local query socket.
//
// Files under <data_dir>/index/. Each starts with a 16-byte header (8-byte magic, 8-byte little-endian
// version 1) and holds frames:
//
//   length (4 bytes, little-endian) | payload | check (the first 8 bytes of SHA3-256(magic || payload))
//
//   blocks.ix  PCNXIXBL  one frame per height: query::BlockSummary (local_time 0), then the [start, end) offsets
//                        of the height's entries in txs.ix, events.ix and ranges.ix
//   txs.ix     PCNXIXTX  one per included item: hash, height, kind (query::ItemKind), position
//   events.ix  PCNXIXEV  one per balance change: query::Event
//   ranges.ix  PCNXIXRG  one per accepted range: start, end, height, provider
//   times.ix   PCNXIXTM  not derived, local, approximate: 16-byte records at 16 + 16 (h - 1): the unix time at which this
//                        follower applied height h, and a check (all zero: unknown)
//
// A height is written in that order (txs, events, ranges, then its blocks.ix frame), so it is complete
// once its blocks.ix frame is. Opening cuts off an incomplete last frame and the entries written after
// the last complete height; anything else that does not check (a bad checksum, a gap) is damage: a plain
// open refuses it, and an open with `repair` cuts every file back to the highest height that is complete
// and checks in all four (blocks.ix frames, and the txs/events/ranges frames they point to). The heights
// above are then indexed again (alignIndex, extendIndex; the follower takes them from the replay its store
// does on opening when it can, see Daemon::prepareIndex). The four derived files are equal byte for byte
// to a rebuild (`validator reindex`); times.ix is kept by a rebuild and by a repair (a height indexed
// again keeps its local time; only truncate(), a rollback, drops the times above the cut).
#include "config.hpp"

#include "primechain_next/engine.hpp"
#include "primechain_next/query.hpp"

#include <array>
#include <functional>
#include <memory>
#include <optional>
#include <poll.h>
#include <string>
#include <unordered_map>
#include <vector>

namespace primechain::next::validator {

class IndexFile;  // a framed, append-only file (index.cpp)

class Index {
public:
    static constexpr std::uint64_t kBlockStride = 64;  // a blocks.ix offset is kept for every 64th height

    struct BlockEntry {  // a blocks.ix frame
        query::BlockSummary summary;
        std::uint64_t txs_start{0}, txs_end{0}, events_start{0}, events_end{0}, ranges_start{0}, ranges_end{0};
    };
    struct TxEntry {  // a txs.ix frame
        Hash256 hash{};
        std::uint64_t height{0};
        query::ItemKind kind{query::ItemKind::Transfer};
        std::uint64_t position{0};
    };
    struct RangeEntry {  // a ranges.ix frame
        Integer start{0}, end{0};
        std::uint64_t height{0};
        Address provider;
    };

    Index();
    ~Index();
    Index(const Index&) = delete;
    Index& operator=(const Index&) = delete;

    // Opens (or creates) the index in `dir`; false: damaged. With `repair`, damage is cut off instead (back to
    // the highest height complete and checking in every file; repaired() says what was found); false then
    // only for what no prefix can fix (a file of another version, an I/O error).
    bool open(const std::string& dir, std::string& error, bool repair = false);
    const std::string& repaired() const { return repaired_; }  // empty: nothing was cut for damage
    const std::string& dir() const { return dir_; }
    std::uint64_t height() const { return height_; }

    // Indexes `block` (height() + 1), which `engine` has just applied with Policy::report_changes (so
    // engine.height() is the block's height); `batch` is the ring batch applied before it, if any. Before
    // anything is written, the events of each (asset, address) must sum to the change of its balance in
    // the ledger; a mismatch is a bug: false, nothing written. `time`: the local apply time (unix seconds, this
    // follower's clock: local and approximate) for times.ix; 0 writes nothing (a record already there is kept).
    bool add(const Engine& engine, const Block& block, const std::optional<RingBatch>& batch, std::uint64_t time,
             std::string& error);
    // Cuts the index back to `height` (F6: the blocks above it were rolled back).
    bool truncate(std::uint64_t height, std::string& error);
    bool sync(std::string& error);

    // ---- reads
    bool entry(std::uint64_t height, BlockEntry& out, std::string& error) const;  // with the time from times.ix
    std::uint64_t timeOf(std::uint64_t height) const;                            // 0: unknown
    bool findBlock(const Hash256& hash, std::uint64_t& height, std::string& error) const;  // a scan of blocks.ix
    bool heightOfPrime(const Integer& p, std::uint64_t& height, std::string& error) const;  // the block closing with p
    bool items(const Hash256& hash, std::vector<TxEntry>& out, std::string& error) const;
    bool event(std::uint64_t offset, query::Event& out, std::string& error) const;
    bool eventsAt(std::uint64_t height, std::vector<query::Event>& out, std::string& error) const;
    const std::vector<std::uint64_t>* eventsOf(const Address& address) const;  // events.ix offsets, oldest first
    bool rangeContaining(const Integer& n, RangeEntry& out, bool& found, std::string& error) const;
    std::uint64_t bytes() const;        // the four derived files
    std::uint64_t memoryBytes() const;  // the offsets kept in memory (an estimate)
    std::uint64_t eventCount() const { return event_count_; }

private:
    bool readEntry(std::uint64_t offset, BlockEntry& out, std::uint64_t& next, std::string& error) const;
    bool locate(std::uint64_t height, std::uint64_t& offset, std::string& error) const;  // its blocks.ix frame
    void close();

    std::string dir_;
    std::string repaired_;
    std::unique_ptr<IndexFile> blocks_, txs_, events_, ranges_;
    int times_fd_{-1};
    std::uint64_t height_{0};
    std::vector<std::uint64_t> block_marks_;  // blocks.ix offset of heights 1, 65, 129, ...
    std::uint64_t txs_end_{0}, events_end_{0}, ranges_end_{0};
    std::unordered_multimap<std::uint64_t, std::uint64_t> items_;  // first 8 bytes of the hash -> txs.ix offset
    std::unordered_map<Address, std::vector<std::uint64_t>> by_address_;  // events.ix offsets per address
    std::vector<std::uint64_t> range_offsets_;  // ranges.ix offsets, in order of start
    std::uint64_t event_count_{0};
};

// Cuts `index` back to what `source`'s store holds: to source.height(), then to the highest height whose
// block hash is the store's (heights above a fork, left by a rollback interrupted before the index was cut,
// differ; a matching hash vouches for every height below it through the hash chain).
bool alignIndex(const Engine& source, Index& index, std::string& error);

// Indexes the heights of `source` above index.height() (index at most source.height(), aligned). An engine
// has no state of an earlier height to start from, so every height from genesis is replayed from source's
// Store (Engine::storedHeight) on a scratch engine in `scratch_dir` (created empty, removed afterwards); only
// the heights above index.height() are indexed (time 0: times.ix keeps what it has). `log` gets progress.
bool extendIndex(const Engine& source, const Genesis& genesis, Index& index, const std::string& scratch_dir,
                 const std::function<void(const std::string&)>& log, std::string& error);

// Rebuilds the index of the chain `source` holds into `dir`: extendIndex into an empty index in
// `scratch_dir` (created empty, removed afterwards). The four derived files are replaced; times.ix is kept
// (cut to the rebuilt height). `log` gets progress lines.
bool rebuildIndex(const Engine& source, const Genesis& genesis, const std::string& dir, const std::string& scratch_dir,
                  const std::function<void(const std::string&)>& log, std::string& error);

// `primechain-next-validator reindex --config FILE`: a follower's config with index = true; the follower
// must be stopped (the data directory's lock). Returns the exit code.
int reindexCommand(const Config& config);

// ---- the query socket (query_socket.cpp)

// What a query needs besides the index: the follower's verified engine, its STATUS message and why its
// indexing stopped (empty: it runs).
struct QueryEnv {
    const Index* index{nullptr};
    const Engine* engine{nullptr};
    std::function<wire::Status()> status;
    std::string stopped;
};
// Answers one request; false: refused (`reason`).
bool answerQuery(const QueryEnv& env, const query::Request& request, query::Answer& out, std::string& reason);

// <data_dir>/query.sock (mode 0660): up to query::kMaxClients local clients, N1 frames of types 53-64.
// Driven by the follower's one event loop: requests are read and answered between block applications,
// at most `max_per_turn` per loop turn.
class QuerySocket {
public:
    QuerySocket() = default;
    ~QuerySocket();
    QuerySocket(const QuerySocket&) = delete;
    QuerySocket& operator=(const QuerySocket&) = delete;

    bool open(const std::string& path, const std::string& network_id, std::string& error);
    void poll(std::vector<pollfd>& fds) const;  // appends the listener and each client
    // Serves the fds appended by poll() (from `first`); answers at most `max_per_turn` requests, and starts no
    // new answer once `budget_ms` of this turn is spent (at least one answer per turn). Clients take turns
    // going first, so one busy client cannot hold the others back.
    void serve(const std::vector<pollfd>& fds, std::size_t first, const QueryEnv& env, std::size_t max_per_turn,
               double budget_ms);
    std::size_t clients() const { return clients_.size(); }
    bool waiting() const;  // a whole request waits for its answer (the loop should not sleep)
    struct Stats {
        std::uint64_t connections{0}, refused_connections{0}, requests{0}, answers{0}, refused{0}, bad_frames{0}, bytes_out{0};
        std::uint64_t over_budget_turns{0};  // turns that stopped early on the time budget
        double answer_ms{0}, max_answer_ms{0};  // time spent answering, in all and for the slowest single answer
    };
    const Stats& stats() const { return stats_; }

private:
    struct Client {
        int fd{-1};
        Bytes in;  // received, not yet answered (at most kInCap)
        Bytes out;
        std::size_t out_sent{0};
        bool dead{false};
    };
    static constexpr std::size_t kInCap = 64u << 10;
    void accept();
    void read(Client& c);
    void flush(Client& c);
    bool complete(const Client& c) const;  // a whole frame (or a header to refuse) waits in c.in
    void answerNext(Client& c, const QueryEnv& env);
    void reply(Client& c, wire::Type type, const Bytes& body);
    void close(Client& c);

    std::string path_;
    std::string network_id_;
    wire::Context context_;
    int fd_{-1};
    std::vector<std::unique_ptr<Client>> clients_;
    std::size_t turn_{0};  // which client goes first this turn (round robin)
    Stats stats_;
};

}  // namespace primechain::next::validator
