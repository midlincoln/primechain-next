// A3.2 N2: the validator node process. See daemon.hpp and docs/validator-program.md.
//
// One thread. Every event (a frame from a peer, a deadline, a dev-miner tick) is handed to the
// consensus Node; the Node's durable state is then written and flushed (DurableFile::save) before any
// message it produced is queued for a peer (rule 4). The Node also saves from its before-decide hook,
// so the Store never runs ahead of the saved state.
//
// A3.2 N3: the public port (miners, wallets). Public connections have their own accept, read and
// check budgets and their own queues (F13): each loop turn serves consensus deadlines and validator
// links first, then reads at most `public_read_bytes` from public connections and checks at most
// `public_checks_per_turn` queued submissions for at most `public_check_ms`, stopping early when a
// consensus deadline is due. Per-client limits (a client is an IPv4 address) are parameters 15 and
// 74-79.
//
// A3.2 N4: the block-file port (certified blocks by height, blocks.hpp) and catch-up. A validator is in
// one of two modes: consensus (it has a Node) or catching up (only an Engine on its Store: it fetches
// and verifies blocks from its block peers, then joins consensus, Node::join). A follower (`follow`) is
// always in the third mode: no consensus key, it follows the chain by block files, serves its public
// port from its verified copy and forwards submissions to an upstream validator.
//
// T1a: a follower with `index = true` keeps an index (index.hpp) of every height it applies, and answers
// its local query socket (<data_dir>/query.sock) between block applications.
#include "daemon.hpp"

#include "blocks.hpp"
#include "index.hpp"
#include "status_file.hpp"

#include "primechain_next/checkpoint.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/keys.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/durable_file.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/mining.hpp"
#include "primechain_next/stark_plonky3.hpp"
#include "primechain_next/wire.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <ctime>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sstream>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <openssl/crypto.h>
#include <unistd.h>

#ifndef PRIMECHAIN_NEXT_BUILD
#define PRIMECHAIN_NEXT_BUILD "unknown"
#endif

namespace primechain::next::validator {

const char* buildCommit() { return PRIMECHAIN_NEXT_BUILD; }

namespace {

namespace fs = std::filesystem;
using consensus::Durable;
using consensus::Node;
using consensus::Outgoing;

constexpr std::uint32_t kLocalSource = 0xfffffff0u;   // the dev miner, as a Node::receive source
constexpr std::uint64_t kHandshakeTimeoutMs = 10000;
constexpr std::uint64_t kSendStallMs = 30000;
constexpr std::uint64_t kBackoffMinMs = 250;
constexpr std::uint64_t kBackoffMaxMs = 10000;
constexpr std::size_t kMaxUnauthenticated = 16;      // inbound links still in their handshake
constexpr std::size_t kReadChunk = 1u << 16;
constexpr std::size_t kReadPerWake = 4u << 20;       // per link per loop turn, for fairness
constexpr std::size_t kQueriesPerTurn = 8;           // T1a: query answers per loop turn, at most
constexpr double kQueryBudgetMs = 20.0;              // T1a: and no new answer after 20 ms of the turn

volatile std::sig_atomic_t g_signal = 0;
void onSignal(int) { g_signal = 1; }

std::uint64_t nowMs() {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<std::uint64_t>(ts.tv_sec) * 1000 + static_cast<std::uint64_t>(ts.tv_nsec) / 1000000;
}

void logLine(const std::string& text) {
    timespec ts{};
    ::clock_gettime(CLOCK_REALTIME, &ts);
    std::tm tm{};
    ::gmtime_r(&ts.tv_sec, &tm);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%S", &tm);
    char ms[24];
    std::snprintf(ms, sizeof ms, ".%03ldZ", ts.tv_nsec / 1000000);
    std::cerr << stamp << ms << " " << text << std::endl;
}

// State store design section 10. The start check is constant time (the state root from the stored tree tops
// against the tip block); the whole store is checked by the background scrub, and by `verify` on demand
// (or at every start with verify_on_start). A scrub that found damage leaves a marker in the state
// directory, so a restart refuses until the state is rebuilt.
std::string damageMarker(const std::string& chain) { return chain + "/state/damaged"; }
constexpr const char* kRebuild = " (stop, delete the chain's state directory, and start again: it is rebuilt from the block file)";

bool verifyAtStart(const Engine& e, const std::string& chain, bool full, std::string& error) {
    const std::uint64_t t0 = nowMs();
    if (std::ifstream marker(damageMarker(chain)); marker) {
        std::string what;
        std::getline(marker, what);
        error = "the background scrub found damage in the state store: " + what + kRebuild;
        return false;
    }
    bool ok = false;
    try {
        ok = full ? e.verifyState(error) : e.verifyTip(error);
    } catch (const std::exception& ex) {  // a damaged record throws while it is read
        error = ex.what();
    }
    if (!ok) {
        error = "state store check failed at height " + std::to_string(e.height()) + ": " + error + kRebuild;
        return false;
    }
    logLine(std::string("state store ") + (full ? "verified in full" : "start check passed") + " at height " +
            std::to_string(e.height()) + " in " + std::to_string(nowMs() - t0) + " ms");
    return true;
}

std::uint64_t rssKb(const char* field = "VmRSS:") {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line))
        if (line.rfind(field, 0) == 0) return std::strtoull(line.c_str() + std::strlen(field), nullptr, 10);
    return 0;
}

bool setNonBlocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

const char* kindName(const consensus::Value& v) {
    switch (v.kind) {
    case consensus::Value::Kind::Range: return "range";
    case consensus::Value::Kind::Prime: return "prime";
    case consensus::Value::Kind::RingBatch: return "ring-batch";
    }
    return "?";
}

// ---------------------------------------------------------------- message conversion

std::optional<consensus::Message> toConsensus(const wire::Message& m) {
    return std::visit(
        [](const auto& x) -> std::optional<consensus::Message> {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_constructible_v<consensus::Message, T> && !std::is_same_v<T, wire::Hello> &&
                          !std::is_same_v<T, wire::Auth> && !std::is_same_v<T, wire::AccountRequest> && !std::is_same_v<T, wire::AccountPageRequest> &&
                          !std::is_same_v<T, wire::Account> && !std::is_same_v<T, wire::PuzzleRequest> &&
                          !std::is_same_v<T, wire::PuzzlePage> && !std::is_same_v<T, wire::CashRequest> &&
                          !std::is_same_v<T, wire::CashPage>)
                return consensus::Message(x);
            else
                return std::nullopt;
        },
        m);
}

wire::Message toWire(const consensus::Message& m) {
    return std::visit([](const auto& x) { return wire::Message(x); }, m);
}

// ---------------------------------------------------------------- links

struct Link {
    enum class State { Connecting, Handshake, Ready };
    int fd{-1};
    State state{State::Connecting};
    int dial{-1};                // index of the configured peer this link was dialed for, or -1 (inbound)
    std::string remote;
    std::uint64_t opened{0};
    // receive: the 14 header bytes, then the body, allocated only once the header is accepted
    std::uint8_t head[wire::kHeaderBytes]{};
    std::size_t head_got{0};
    wire::Header header;
    Bytes body;
    std::size_t body_got{0};
    // send queue (bounded: Config::queue_bytes and queue_frames)
    std::deque<Bytes> queue;
    std::size_t queued_bytes{0};
    std::size_t front_sent{0};
    std::uint64_t stall_since{0};
    // handshake
    wire::Hello mine, theirs;
    bool got_hello{false};
    Bytes key;
    std::string key_id;
    bool dead{false};
    std::uint64_t frames_in{0}, frames_out{0};
    std::string label() const { return remote + (key_id.empty() ? "" : " (" + key_id + ")"); }
};

struct Dial {
    PeerConfig peer;
    std::uint64_t next_attempt{0};
    std::uint64_t backoff{kBackoffMinMs};
    bool active{false};
    std::uint64_t failures{0};
};

struct ControlClient {
    int fd{-1};
    std::string in;
    std::uint64_t opened{0};
};

// ---------------------------------------------------------------- the public port (A3.2 N3)

constexpr std::size_t kPublicAcceptPerTurn = 32;
constexpr std::size_t kPublicLogPerSecond = 20;  // public log lines, at most (a flood must not fill the log)
constexpr std::size_t kRelayRemembered = 100000;

struct PublicConn {
    std::uint64_t id{0};
    int fd{-1};
    std::uint32_t ip{0};
    std::string remote;
    std::uint64_t opened{0}, last_read{0};
    std::uint8_t head[wire::kHeaderBytes]{};
    std::size_t head_got{0};
    wire::Header header;
    Bytes body;
    std::size_t body_got{0};
    std::size_t skip{0};  // body bytes of a refused frame still to discard (its length was sane)
    std::deque<Bytes> queue;  // replies (bounded: Config::public_send_bytes)
    std::size_t queued_bytes{0}, front_sent{0};
    bool dead{false};
    std::uint64_t frames_in{0};
};

// A client is its IPv4 address (A3.2 N3): every connection from one address shares its buckets, its
// pending submissions and its violations. Miner keys could refine this later.
struct Client {
    double frames{0}, bytes{0};  // token buckets: [74] frames and [75] bytes per second, 2 s of burst
    std::uint64_t refilled{0};
    std::size_t connections{0};
    std::size_t queued{0};       // submissions waiting for their check
    std::set<Hash256> pending;   // accepted and still in the mempool ([15]: queued + pending, at most)
    std::uint64_t violations{0}, last_violation{0}, backoff_until{0};
};

struct Queued {
    std::uint64_t conn{0};
    std::uint32_t ip{0};
    wire::Header header;
    Bytes body;  // kept encoded: decoded objects can be ~40 times larger (wire-format.md, Memory)
    Hash256 hash{};
    bool submission{true};  // false: an ACCOUNT_REQUEST (queued too: it scans the ledger)
};

struct PublicStats {
    std::uint64_t connections{0}, refused_total{0}, refused_per_ip{0}, refused_backoff{0}, closed{0};
    std::uint64_t frames{0}, refused_frames{0}, rate_limited{0}, pending_limited{0}, busy{0};
    std::uint64_t violations{0}, backoffs{0};
    std::uint64_t checked{0}, accepted{0}, duplicates{0}, refused{0}, stale{0}, dropped_gone{0};
    std::uint64_t relayed{0}, relay_skipped{0}, results{0}, statuses{0}, accounts{0};
    std::uint64_t turns_cut_count{0}, turns_cut_time{0}, turns_deferred{0}, turns_yielded{0}, released{0};
};

// ---------------------------------------------------------------- the block-file port (A3.2 N4)

struct BlockConn {
    std::uint64_t id{0};
    int fd{-1};
    std::uint32_t ip{0};
    std::string remote;
    std::uint64_t opened{0}, last_read{0};
    std::uint8_t head[wire::kHeaderBytes]{};
    std::size_t head_got{0};
    wire::Header header;
    Bytes body;
    std::size_t body_got{0};
    std::optional<wire::BlocksRequest> request;  // one at a time: the next is read once this one is sent
    Bytes out;
    std::size_t out_sent{0};
    bool dead{false};
};

struct BlockStats {
    std::uint64_t connections{0}, refused{0}, closed{0}, requests{0}, statuses{0}, chunks{0}, heights{0}, bytes{0};
    std::uint64_t violations{0}, backoffs{0}, link_chunks{0};
};

// A follower's connection to the public port of its upstream validator: submissions are forwarded there,
// and its STATUS tells the follower the open block's accepted frontier (not certified data: advice for
// the miner, which every validator checks anyway).
struct Upstream {
    int fd{-1};
    bool connecting{false};
    Bytes out;
    std::size_t out_sent{0};
    std::uint8_t head[wire::kHeaderBytes]{};
    std::size_t head_got{0};
    wire::Header header;
    Bytes body;
    std::size_t body_got{0};
    std::uint64_t next_attempt{0}, backoff{250}, last_status_ask{0}, failures{0};
    bool status_pending{false};
};

std::string ipText(std::uint32_t ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 255) + "." + std::to_string((ip >> 8) & 255) + "." +
           std::to_string(ip & 255);
}

class Daemon {
public:
    explicit Daemon(Config c) : config_(std::move(c)) {}
    int run();
    ~Daemon();

private:
    bool startup(std::string& error);
    bool openListen(std::string& error);
    bool openControl(std::string& error);
    void loop();
    void afterEvent(std::vector<Outgoing>& out);
    void saveState();
    // DIR/last-signed, outside chain/ (founder, 2026-12-28): the last height this validator may have signed in, and
    // the height it signs nothing up to since it lost its votes. Written before anything signed in a height leaves.
    std::string guard_path_;
    std::uint64_t guard_signed_{0}, guard_hold_{0};
    bool readGuard(std::string& error);
    void writeGuard();
    void holdSigning();  // a node without its earlier votes: silent in every height it may have signed in
    bool resumeVotes(std::uint64_t now);
    void enterConsensus(std::uint64_t now, const std::string& how);
    void refreshContext();
    void logDecisions();
    void dispatch(const std::vector<Outgoing>& out);
    void enqueue(Link& link, const Bytes& frame);
    void flush(Link& link, std::uint64_t now);
    void closeLink(Link& link, const std::string& why);
    void startDial(std::size_t index, std::uint64_t now);
    void accept(std::uint64_t now);
    void readLink(Link& link, std::uint64_t now);
    bool onFrame(Link& link, const wire::Message& message, std::uint64_t now);
    bool onHello(Link& link, const wire::Hello& hello);
    bool onAuth(Link& link, const wire::Auth& auth);
    void sendHello(Link& link);
    void mine(std::uint64_t now);
    void serveControl(ControlClient& client);
    // A3.2 N3: the public port.
    bool openPublic(std::string& error);
    std::uint64_t param(Param p) const { return static_cast<std::uint64_t>(engine().parameter(p)); }
    void refill(Client& c, std::uint64_t now);
    void acceptPublic(std::uint64_t now);
    void readPublic(PublicConn& pc, std::uint64_t now, std::size_t& budget);
    void onPublicFrame(PublicConn& pc, Client& c, std::uint64_t now);
    void processPublic();
    void replyPublic(PublicConn& pc, const wire::Message& m);
    void result(PublicConn& pc, const Hash256& h, wire::ResultCode code, std::string reason);
    void flushPublic(PublicConn& pc);
    void closePublic(PublicConn& pc, const std::string& why);
    void violation(std::uint32_t ip, const std::string& why, std::uint64_t now);
    bool stale(const consensus::Message& m, const std::string& error) const;
    void relay(const consensus::Message& m, const Hash256& h, std::vector<Outgoing>& out);
    void releasePending();
    bool linksWaiting() const;
    void publicLog(const std::string& text);
    wire::Status statusMessage() const;
    wire::Account accountOf(const Address& address, const std::optional<wire::AccountCursor>& after_cursor) const;
    wire::PuzzlePage puzzleOf(const Hash256& after) const;
    wire::CashPage cashOf(const wire::CashRequest& q) const;
    std::string statusText() const;
    std::optional<std::uint32_t> validatorIndex(const Bytes& key) const;
    Link* readyLink(std::uint32_t index);
    // A3.2 N4: block files, catch-up and follower mode.
    Engine& engine() { return node_ ? node_->engine() : *engine_; }
    const Engine& engine() const { return node_ ? node_->engine() : *engine_; }
    bool openBlocks(std::string& error);
    void acceptBlocks(std::uint64_t now);
    void readBlocks(BlockConn& bc, std::uint64_t now);
    void onBlocksFrame(BlockConn& bc, std::uint64_t now);
    void serveBlocks(std::uint64_t now);
    void flushBlocks(BlockConn& bc);
    void closeBlocks(BlockConn& bc, const std::string& why);
    void blocksViolation(std::uint32_t ip, const std::string& why, std::uint64_t now);
    void serveLinkBlocks(Link& link, const wire::BlocksRequest& r);
    std::function<bool(std::uint64_t)> servedSeal() const;
    void writeSeal(const consensus::Decision& d);
    void watchPeers(std::uint64_t now);
    void enterCatchup(const std::string& why, std::uint64_t now);
    void tryJoin(std::uint64_t now);
    bool rollback(std::uint64_t fork, std::string& error);
    void onAnchored(std::uint64_t height, const consensus::Seal& seal, const Anchor& anchor);
    std::optional<std::string> certifiedAbove(std::uint64_t fork, std::uint64_t tip);
    void safetyFault(const std::string& summary, const wire::ChainItem& peer_item);
    std::optional<Anchor> tipAnchor();
    void upstreamTick(std::uint64_t now);
    void readUpstream(std::uint64_t now);
    void flushUpstream(std::uint64_t now);
    void closeUpstream(const std::string& why, std::uint64_t now);
    void forward(PublicConn& pc, const Queued& q);
    void expireForwarded(std::uint64_t now);
    const char* modeName() const;
    // T1a: the index and the query socket (followers with index = true).
    bool prepareIndex(std::string& error);  // before the store opens: the index files, repaired if damaged
    bool indexReplayed(const Engine& engine, const Block& block, const std::optional<RingBatch>& batch);
    bool finishIndex(std::string& error);   // after: aligned with the store, the missing heights indexed
    void onApplied(const Block& block, const std::optional<RingBatch>& batch);
    void stopIndexing(const std::string& why);
    QueryEnv queryEnv() const;
    void statusFileTick(std::uint64_t now);  // T1b: the status file (status_json)
    bool openObserver(std::string& error);    // T1b: the observer key and checkpoints.log
    void checkpoint(const Block& block);      // T1b: signs every checkpoint_every-th height

    Config config_;
    GenesisFile genesis_;
    Policy policy_;
    Hash256 genesis_hash_{};
    KeyPair key_, miner_;
    std::string key_id_;
    consensus::Crypto crypto_ = consensus::mldsa();
    std::optional<Node> node_;
    consensus::DurableFile durable_;
    wire::Context context_;
    std::uint64_t context_height_{UINT64_MAX};
    std::vector<std::unique_ptr<Link>> links_;
    std::vector<Dial> dials_;
    std::vector<ControlClient> control_clients_;
    int listen_fd_{-1}, control_fd_{-1}, lock_fd_{-1};
    std::string control_path_;
    bool stop_{false};
    // State store design section 10: the background scrub, in slices between the loop's other work.
    void scrubTick(std::uint64_t now);
    std::uint64_t scrub_next_{0};
    std::uint64_t scrub_pass_started_{0};   // ms (monotonic)
    std::uint64_t scrub_last_pass_ms_{0};   // how long the last full pass took
    std::uint64_t scrub_last_pass_height_{0};
    std::uint64_t scrub_work_ms_{0};        // time spent scrubbing since start
    std::optional<consensus::InstanceId> logged_;
    std::uint64_t decided_{0}, refused_frames_{0}, refused_handshakes_{0}, links_up_{0};
    std::uint64_t started_{0};
    // dev miner
    std::uint64_t next_mine_{0};
    std::pair<Hash256, std::string> mine_key_{};
    std::optional<consensus::Message> submission_;
    // public port (A3.2 N3)
    int public_fd_{-1};
    wire::Context public_context_;
    std::map<std::uint64_t, std::unique_ptr<PublicConn>> public_;
    std::uint64_t next_conn_{1}, read_cursor_{0};
    std::map<std::uint32_t, Client> clients_;
    std::map<std::uint32_t, std::deque<Queued>> public_queue_;  // per address, served round-robin
    std::uint32_t rr_cursor_{0};
    std::size_t public_queue_bytes_{0}, public_queue_items_{0};
    std::set<Hash256> relayed_;
    std::uint64_t relayed_height_{0};
    PublicStats ps_;
    std::uint64_t log_second_{0}, log_count_{0};
    // A3.2 N4
    enum class Mode { Consensus, CatchUp, Follow };
    Mode mode_{Mode::Consensus};
    std::optional<Engine> engine_;  // the engine while there is no Node (catching up, following)
    consensus::SealFile seals_;
    std::unique_ptr<Catchup> catchup_;
    consensus::CatchupMarker marker_;
    bool has_marker_{false};
    std::set<std::uint64_t> set_changes_;
    std::uint64_t behind_since_{0}, join_wait_logged_{0}, catchups_{0}, joins_{0}, seal_writes_{0};
    std::string chain_dir_;
    std::string safety_fault_;  // F6: two certified chains conflict (empty: none)
    int blocks_fd_{-1};
    wire::Context blocks_context_;
    std::map<std::uint64_t, std::unique_ptr<BlockConn>> blocks_;
    std::map<std::uint32_t, Client> block_clients_;
    std::uint64_t blocks_cursor_{0};
    BlockStats bs_;
    Upstream up_;
    std::optional<wire::Status> upstream_status_;
    std::uint64_t upstream_status_at_{0};
    struct Forwarded {
        std::uint64_t conn{0};
        std::uint64_t at{0};
    };
    std::map<Hash256, std::vector<Forwarded>> forwarded_;
    std::uint64_t forwarded_total_{0}, forward_results_{0}, forward_busy_{0};
    // T1a
    std::unique_ptr<Index> index_;
    std::string index_stopped_;  // why indexing stopped (empty: it runs)
    double index_s_{0};          // time spent indexing (measurement: the catch-up slowdown)
    std::uint64_t index_rebuilds_{0};  // scratch replays (a gap below the store's snapshot, or a rebuild)
    std::uint64_t index_replayed_{0};  // heights indexed from the store's own replay on opening
    bool index_replay_checked_{false}; // the first such height follows the index's last hash
    bool index_replay_off_{false};     // it did not: the gap is left to finishIndex
    QuerySocket query_;
    // T1b: the status file
    std::unique_ptr<StatusTracker> status_;
    std::uint64_t status_written_ms_{0}, status_written_height_{UINT64_MAX};
    std::uint64_t status_run_start_{0};              // unix seconds when this run started
    std::uint64_t status_live_from_{UINT64_MAX};     // the height at which this run first caught up
    std::string status_error_;  // the last error written to the log (logged once)
    // T1b: observer checkpoints
    std::optional<KeyPair> observer_;
    std::uint64_t checkpoint_last_{0};   // the highest height in checkpoints.log
    std::string checkpoint_json_;        // the latest one, for the status file
    std::uint64_t checkpoints_signed_{0};
};

Daemon::~Daemon() {
    for (auto& l : links_)
        if (l->fd >= 0) ::close(l->fd);
    for (auto& c : control_clients_)
        if (c.fd >= 0) ::close(c.fd);
    if (listen_fd_ >= 0) ::close(listen_fd_);
    if (public_fd_ >= 0) ::close(public_fd_);
    for (auto& [id, pc] : public_)
        if (pc->fd >= 0) ::close(pc->fd);
    if (control_fd_ >= 0) {
        ::close(control_fd_);
        ::unlink(control_path_.c_str());
    }
    if (lock_fd_ >= 0) ::close(lock_fd_);
    if (blocks_fd_ >= 0) ::close(blocks_fd_);
    for (auto& [id, bc] : blocks_)
        if (bc->fd >= 0) ::close(bc->fd);
    if (up_.fd >= 0) ::close(up_.fd);
}

std::optional<std::uint32_t> Daemon::validatorIndex(const Bytes& key) const {
    const auto& set = engine().validators();
    for (std::uint32_t i = 0; i < set.size(); ++i)
        if (set[i].consensus_key == key) return i;
    return std::nullopt;
}

Link* Daemon::readyLink(std::uint32_t index) {
    for (auto& l : links_)
        if (!l->dead && l->state == Link::State::Ready && validatorIndex(l->key) == index) return l.get();
    return nullptr;
}

// ---------------------------------------------------------------- startup

bool Daemon::openListen(std::string& error) {
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) { error = std::string("socket: ") + std::strerror(errno); return false; }
    const int one = 1;
    // SO_REUSEADDR lets a restarted validator bind while old connections are in TIME_WAIT; on Linux it
    // does not allow binding a port another socket is listening on (no SO_REUSEPORT).
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.listen.port);
    ::inet_pton(AF_INET, config_.listen.host.c_str(), &addr.sin_addr);
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || ::listen(listen_fd_, 64) != 0) {
        error = "cannot listen on " + config_.listen.text() + ": " + std::strerror(errno) +
                " (the port is not changed and nothing else is touched)";
        return false;
    }
    return setNonBlocking(listen_fd_);
}

bool Daemon::openPublic(std::string& error) {
    if (!config_.public_listen) return true;
    public_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (public_fd_ < 0) { error = std::string("socket: ") + std::strerror(errno); return false; }
    const int one = 1;
    ::setsockopt(public_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.public_listen->port);
    ::inet_pton(AF_INET, config_.public_listen->host.c_str(), &addr.sin_addr);
    if (::bind(public_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || ::listen(public_fd_, 128) != 0) {
        error = "cannot listen on the public port " + config_.public_listen->text() + ": " + std::strerror(errno) +
                " (the port is not changed and nothing else is touched)";
        return false;
    }
    return setNonBlocking(public_fd_);
}

bool Daemon::openControl(std::string& error) {
    control_path_ = config_.data_dir + "/control.sock";
    sockaddr_un addr{};
    if (control_path_.size() >= sizeof addr.sun_path) { error = "data directory path too long for the operator socket"; return false; }
    // We hold the data directory's lock, so no other validator uses this socket: an existing file is
    // left over from a process that was killed, and is replaced.
    ::unlink(control_path_.c_str());
    control_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (control_fd_ < 0) { error = std::string("socket: ") + std::strerror(errno); return false; }
    addr.sun_family = AF_UNIX;
    std::strcpy(addr.sun_path, control_path_.c_str());
    const mode_t old = ::umask(0177);  // the socket is created 0600: the validator's user only (rule 7)
    const int rc = ::bind(control_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    ::umask(old);
    if (rc != 0 || ::chmod(control_path_.c_str(), 0600) != 0 || ::listen(control_fd_, 8) != 0) {
        error = "cannot open the operator socket " + control_path_ + ": " + std::strerror(errno);
        return false;
    }
    return setNonBlocking(control_fd_);
}

bool Daemon::startup(std::string& error) {
    // The data directory: keys, lock, operator socket, chain/ (the engine's Store and consensus state).
    lock_fd_ = ::open((config_.data_dir + "/LOCK").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd_ < 0) { error = "cannot open " + config_.data_dir + "/LOCK: " + std::strerror(errno); return false; }
    if (::flock(lock_fd_, LOCK_EX | LOCK_NB) != 0) {
        error = "another validator process is using " + config_.data_dir;
        return false;
    }
    if (!readGenesisFile(config_.genesis_path, genesis_, error)) return false;
    if (genesis_.network_id != config_.network_id) {
        error = "the genesis file is for network '" + genesis_.network_id + "', the config for '" + config_.network_id + "'";
        return false;
    }
    policy_ = policyFor(genesis_);
    policy_.report_changes = config_.follow && config_.index;  // T1a: local; not in the policy digest
    try {
        genesis_hash_ = genesisHash(policy_, genesis_.genesis);
    } catch (const std::exception& e) {
        error = std::string("invalid genesis: ") + e.what();
        return false;
    }
    if (!config_.follow) {
        if (!readKeyFile(config_.data_dir + "/consensus.key", key_, error)) return false;
        key_id_ = keyId(key_.public_key);
        if (config_.dev_miner && !readKeyFile(config_.data_dir + "/miner.key", miner_, error)) return false;
        for (const auto& p : config_.peers) dials_.push_back({p});
    } else {
        key_id_ = "follower";
    }

    // Ports before the (possibly long) restore: a taken port fails at once.
    if ((!config_.follow && !openListen(error)) || !openPublic(error) || !openBlocks(error) || !openControl(error)) return false;

    chain_dir_ = config_.data_dir + "/chain";
    const std::string& chain = chain_dir_;
    std::error_code ec;
    const bool had_chain = fs::exists(chain + "/blocks.dat", ec);
    if (!fs::exists(chain, ec) && !fs::create_directory(chain, ec)) { error = "cannot create " + chain; return false; }

    // A3.2 N4: the catch-up client (block peers). Unverified heights wait in staging.dat, outside chain/;
    // what a previous run left there is discarded (only the Store counts as progress).
    const std::string staging = config_.data_dir + "/staging.dat";
    if (fs::exists(staging, ec) && fs::file_size(staging, ec) > 0)
        logLine("catch-up: discarding " + std::to_string(fs::file_size(staging, ec)) +
                " bytes of unverified heights staged before the restart (the store is the progress kept)");
    CatchupSettings cs;
    cs.network_id = config_.network_id;
    cs.genesis_hash = genesis_hash_;
    cs.peers = config_.block_peers;
    cs.staging_path = staging;
    cs.batch = config_.catchup_batch;
    cs.timeout_ms = config_.catchup_timeout_ms;
    cs.ban_ms = config_.catchup_ban_s * 1000;
    cs.poll_ms = config_.catchup_poll_ms;
    cs.apply_ms = config_.catchup_apply_ms;
    Catchup::Hooks hooks;
    hooks.engine = [this]() -> Engine& { return engine(); };
    hooks.log = [](const std::string& text) { logLine(text); };
    hooks.rollback = [this](std::uint64_t fork, std::string& why) { return rollback(fork, why); };
    hooks.anchored = [this](std::uint64_t h, const consensus::Seal& seal, const Anchor& a) { onAnchored(h, seal, a); };
    hooks.set_change = [this](std::uint64_t h) { set_changes_.insert(h); };
    hooks.certified_above = [this](std::uint64_t fork, std::uint64_t tip) { return certifiedAbove(fork, tip); };
    hooks.safety_fault = [this](const std::string& summary, const wire::ChainItem& item) { safetyFault(summary, item); };
    hooks.applied = [this](const Block& block, const std::optional<RingBatch>& batch) { onApplied(block, batch); };
    catchup_ = std::make_unique<Catchup>(cs, hooks);

    if (!seals_.open(chain, error)) return false;  // validators and followers: the seals of certified heights
    if (config_.follow) {
        // T1a: the index files first, so the heights the store replays on opening (those after its latest
        // snapshot) are indexed from that replay when the index lacks them; finishIndex does the rest.
        Engine::ReplayObserver replayed;
        if (config_.index) {
            if (!prepareIndex(error)) return false;
            replayed = [this](const Engine& e, const Block& b, const std::optional<RingBatch>& batch, std::string&) {
                return indexReplayed(e, b, batch);
            };
        }
        std::optional<Engine> engine;
        try {
            engine = Engine::open(chain, policy_, genesis_.genesis, error, replayed);
        } catch (const std::exception& ex) {  // a damaged state store record
            error = std::string(ex.what()) + " (stop, delete the chain's state directory, and start again: it is rebuilt from the block file)";
        }
        if (!engine) { error = "cannot open the chain store: " + error; return false; }
        if (!verifyAtStart(*engine, chain, config_.verify_on_start, error)) return false;
        engine_.emplace(std::move(*engine));
        mode_ = Mode::Follow;
        if (config_.index && !finishIndex(error)) return false;
        if (!config_.observer_key.empty() && !openObserver(error)) return false;
        if (config_.index && !config_.status_json.empty()) {  // T1b
            status_ = std::make_unique<StatusTracker>();
            status_run_start_ = static_cast<std::uint64_t>(std::time(nullptr));
        }
        refreshContext();
        catchup_->setFetching(true, nowMs());
        logLine(std::string("start follow build=") + buildCommit() + " network=" + config_.network_id + " genesis=" + hex(genesis_hash_) +
                " public=" + (config_.public_listen ? config_.public_listen->text() : std::string("off")) +
                " block_peers=" + std::to_string(config_.block_peers.size()) +
                " upstream=" + (config_.upstream ? config_.upstream->text() : std::string("none")) +
                " height=" + std::to_string(engine_->height()) +
                (index_ ? " index=" + std::to_string(index_->height()) : std::string()));
        return true;
    }

    bool found = false;
    if (!readGuard(error)) return false;
    if (!durable_.open(chain, config_.network_id, found, error)) return false;
    if (!consensus::readCatchupMarker(chain, marker_, has_marker_, error)) return false;
    if (found && !had_chain) {
        error = "consensus state in " + chain + " but no block file (blocks.dat): refusing to start";
        return false;
    }
    std::optional<Engine> engine;
    try {
        engine = Engine::open(chain, policy_, genesis_.genesis, error);
    } catch (const std::exception& ex) {  // a damaged state store record
        error = std::string(ex.what()) + " (stop, delete the chain's state directory, and start again: it is rebuilt from the block file)";
    }
    if (!engine) { error = "cannot open the chain store: " + error; return false; }
    if (!verifyAtStart(*engine, chain, config_.verify_on_start, error)) return false;
    if (has_marker_) {
        // A3.2 N4: a catch-up was under way. The Store is ahead of the consensus state, which is kept (valid
        // up to the marker's fork height): catch up first, then join consensus.
        engine_.emplace(std::move(*engine));
        mode_ = Mode::CatchUp;
        set_changes_ = marker_.set_change_heights;
        catchup_->setAnchor(tipAnchor());
        refreshContext();
        catchup_->setFetching(true, nowMs());
        logLine(std::string("start build=") + buildCommit() + " network=" + config_.network_id + " genesis=" + hex(genesis_hash_) +
                " key=" + key_id_ + " listen=" + config_.listen.text() +
                " public=" + (config_.public_listen ? config_.public_listen->text() : std::string("off")) +
                " blocks=" + (config_.blocks_listen ? config_.blocks_listen->text() : std::string("off")) +
                " height=" + std::to_string(engine_->height()) + " catching-up (resumed from the store)");
        return true;
    }
    // A store past genesis without consensus state is refused (never recreated silently). At genesis it
    // is a first start that stopped before its first save: nothing was signed or sent yet.
    if (had_chain && !found && engine->height() > 2) {
        error = "the chain store in " + chain + " (height " + std::to_string(engine->height()) +
                ") has no consensus state (consensus.dat, certs.dat): refusing to start";
        return false;
    }
    try {
        if (found) {
            Durable d;
            if (!durable_.load(d, error)) return false;
            node_.emplace(Node::restore(key_.public_key, key_.secret_key, std::move(*engine), d, crypto_));
            node_->setSignAfter(guard_hold_);
        } else {
            node_.emplace(key_.public_key, key_.secret_key, std::move(*engine), crypto_);
            holdSigning();
        }
    } catch (const std::exception& e) {
        error = std::string("cannot restore the consensus state: ") + e.what();
        return false;
    }
    if (!node_->selfIndex()) {
        error = "this validator's consensus key (" + key_id_ + ") is not in the active validator set";
        return false;
    }
    node_->setBeforeDecide([this](const Durable& d) {
        std::string why;
        if (!durable_.save(d, why)) throw std::runtime_error("cannot save the consensus state: " + why);
    });
    if (!found) saveState();  // a new node: both state files exist from now on
    logged_ = node_->decisions().empty() ? std::nullopt : std::optional(node_->decisions().rbegin()->first);
    refreshContext();
    catchup_->setFetching(false, nowMs());
    logLine(std::string("start build=") + buildCommit() + " network=" + config_.network_id + " genesis=" + hex(genesis_hash_) +
            " key=" + key_id_ + " index=" + std::to_string(*node_->selfIndex()) + " listen=" + config_.listen.text() +
            " public=" + (config_.public_listen ? config_.public_listen->text() : std::string("off")) +
            " blocks=" + (config_.blocks_listen ? config_.blocks_listen->text() : std::string("off")) +
            " height=" + std::to_string(node_->engine().height()) + " instance=(" + std::to_string(node_->instance().h) + "," +
            std::to_string(node_->instance().k) + ")" + (found ? " restored" : " new"));
    return true;
}

// ---------------------------------------------------------------- A3.2 N4: modes, catch-up, rollback

const char* Daemon::modeName() const {
    switch (mode_) {
    case Mode::Consensus: return "consensus";
    case Mode::CatchUp: return "catching-up";
    case Mode::Follow: return "follow";
    }
    return "?";
}

// The anchor of the Store's tip, from the seal file and the catch-up marker's validator set, when the tip
// block names that set.
std::optional<Anchor> Daemon::tipAnchor() {
    const Engine& e = engine();
    const std::uint64_t h = e.height();
    if (h <= 2 || !seals_.has(h) || marker_.keys.empty() || e.blocks().empty() || e.blocks().back().header.height != h ||
        e.blocks().back().header.validator_epoch_digest != marker_.digest)
        return std::nullopt;
    consensus::Seal seal;
    std::string error;
    if (!seals_.read(h, seal, error)) return std::nullopt;
    return Anchor{seal.certificate, marker_.keys, marker_.digest};
}

// In consensus, a block peer ahead by catchup_gap or more for kBehindMs (at once after a start, before
// anything was decided) means the decision window may not reach: catch up by block files.
void Daemon::watchPeers(std::uint64_t now) {
    if (config_.block_peers.empty()) return;
    constexpr std::uint64_t kBehindMs = 5000;
    const std::uint64_t mine = engine().height(), best = catchup_->bestPeerHeight();
    if (best < mine + config_.catchup_gap) {
        behind_since_ = 0;
        return;
    }
    if (behind_since_ == 0) behind_since_ = now;
    if (decided_ == 0 || now - behind_since_ >= kBehindMs)
        enterCatchup("a block peer is at height " + std::to_string(best) + ", this validator at " + std::to_string(mine), now);
}

void Daemon::enterCatchup(const std::string& why, std::uint64_t now) {
    logLine("catch-up: " + why + "; leaving consensus to catch up by block files");
    saveState();
    std::string error;
    const std::uint64_t h = engine().height();
    marker_ = {};
    marker_.fork = h;
    marker_.tip = h;
    marker_.set_change_heights = node_->setChangeHeights();
    marker_.set_change_heights.insert(set_changes_.begin(), set_changes_.end());
    set_changes_ = marker_.set_change_heights;
    const Engine& e = engine();
    if (!e.blocks().empty() && e.blocks().back().header.height == h && e.blocks().back().header.validator_epoch_digest == e.validatorSetDigest()) {
        for (const auto& v : e.validators()) marker_.keys.push_back(v.consensus_key);
        marker_.digest = e.validatorSetDigest();
    }
    if (!consensus::writeCatchupMarker(chain_dir_, marker_, error)) throw std::runtime_error("cannot write the catch-up marker: " + error);
    has_marker_ = true;
    node_.reset();  // the open block's decisions are in consensus.dat; the Store holds the sealed blocks
    auto reopened = Engine::open(chain_dir_, policy_, genesis_.genesis, error);
    if (!reopened) throw std::runtime_error("cannot reopen the chain store: " + error);
    engine_.emplace(std::move(*reopened));
    mode_ = Mode::CatchUp;
    ++catchups_;
    behind_since_ = 0;
    logged_.reset();
    submission_.reset();
    for (auto& [ip, c] : clients_) c.pending.clear();
    context_height_ = UINT64_MAX;
    refreshContext();
    catchup_->setAnchor(tipAnchor());
    catchup_->setFetching(true, now);
}

// Once every block peer has answered since the last height applied and none is ahead, the validator joins
// consensus at its tip (Node::join), with the tip's verified seal.
void Daemon::tryJoin(std::uint64_t now) {
    if (!safety_fault_.empty() || !catchup_->caughtUp()) return;  // a safety fault: never joins on its own
    Engine& e = engine();
    const std::uint64_t h = e.height();
    const std::optional<Anchor> anchor = catchup_->anchor();
    auto wait = [&](const std::string& why) {
        if (join_wait_logged_ == 0 || now - join_wait_logged_ > 10000) {
            join_wait_logged_ = now;
            logLine("catch-up: at height " + std::to_string(h) + ", " + why);
        }
    };
    if (validatorIndex(key_.public_key) && resumeVotes(now)) return;
    if (h > 2 && (!anchor || anchor->certificate.id.h != h)) {
        wait("waiting for a sealed block before joining consensus (the tip's seal is not known here)");
        return;
    }
    if (e.lastRingBatchHeight() > h) {
        wait("waiting for the next block before joining (the store holds a ring batch of the open block)");
        return;
    }
    if (!validatorIndex(key_.public_key)) {
        logLine("fatal: this validator's consensus key (" + key_id_ + ") is not in the active validator set at height " +
                std::to_string(h) + "; it cannot join consensus");
        stop_ = true;
        return;
    }
    consensus::Node::Joined j;
    if (h > 2) {
        j.tip = anchor->certificate;
        j.tip_keys = anchor->keys;
        j.tip_digest = anchor->digest;
    }
    std::string error;
    if (marker_.fork > 2) {  // certificates of the consensus state up to the fork stay valid
        Durable old;
        std::string ignored;
        if (durable_.load(old, ignored))
            for (const auto& [id, c] : old.certificates)
                if (id.h <= marker_.fork) j.certificates.emplace(id, c);
    }
    for (const auto height : seals_.heights()) {
        consensus::Seal seal;
        if (!seals_.read(height, seal, error)) throw std::runtime_error("cannot read the seal file: " + error);
        j.certificates[seal.certificate.id] = seal.certificate;
    }
    j.set_change_heights = marker_.set_change_heights;
    j.set_change_heights.insert(set_changes_.begin(), set_changes_.end());
    node_.emplace(Node::join(key_.public_key, key_.secret_key, std::move(*engine_), j, crypto_));
    engine_.reset();
    holdSigning();
    if (!durable_.reset(node_->durable(), error)) throw std::runtime_error("cannot write the consensus state: " + error);
    enterConsensus(now, "joined consensus");
}

// The rest of a join, with node_ ready and its state on disk.
void Daemon::enterConsensus(std::uint64_t now, const std::string& how) {
    std::string error;
    node_->setBeforeDecide([this](const Durable& d) {
        std::string why;
        if (!durable_.save(d, why)) throw std::runtime_error("cannot save the consensus state: " + why);
    });
    if (!consensus::removeCatchupMarker(chain_dir_, error)) throw std::runtime_error("cannot remove the catch-up marker: " + error);
    has_marker_ = false;
    mode_ = Mode::Consensus;
    ++joins_;
    join_wait_logged_ = 0;
    decided_ = 0;
    logged_.reset();
    catchup_->setFetching(false, now);
    context_height_ = UINT64_MAX;
    refreshContext();
    logLine("catch-up: " + how + " at height " + std::to_string(node_->engine().height()) + " instance=(" + std::to_string(node_->instance().h) + ",0)" +
            " tip=" + hex(node_->engine().tip()).substr(0, 16) + " applied=" + std::to_string(catchup_->stats().applied) +
            " peak_rss_kb=" + std::to_string(rssKb("VmHWM:")));
    std::vector<Outgoing> out;
    node_->start(now, out);
    afterEvent(out);
}

// F6: the local blocks above `fork` conflict with a peer's certified chain. chain/ is kept, renamed
// chain.rolledback-<time>, for the operator; a new chain/ is rebuilt up to `fork` from it, every height
// checked again as it is applied; the seals up to `fork` are carried over. Nothing is deleted.
bool Daemon::rollback(std::uint64_t fork, std::string& error) {
    if (node_) { error = "a node in consensus is not rolled back"; return false; }
    timespec ts{};
    ::clock_gettime(CLOCK_REALTIME, &ts);
    std::string archive = chain_dir_ + ".rolledback-" + std::to_string(ts.tv_sec);
    std::error_code ec;
    for (int i = 1; fs::exists(archive, ec); ++i) archive = chain_dir_ + ".rolledback-" + std::to_string(ts.tv_sec) + "-" + std::to_string(i);
    const std::uint64_t old_height = engine().height();
    logLine("rollback: the local blocks " + std::to_string(fork + 1) + ".." + std::to_string(old_height) +
            " conflict with the certified chain; keeping them in " + archive + " and rebuilding the store up to height " +
            std::to_string(fork));
    engine_.reset();
    fs::rename(chain_dir_, archive, ec);
    if (ec) { error = "rename " + chain_dir_ + ": " + ec.message(); return false; }
    if (!fs::create_directory(chain_dir_, ec)) { error = "cannot create " + chain_dir_ + ": " + ec.message(); return false; }
    if (!seals_.open(chain_dir_, error)) return false;
    if (mode_ == Mode::CatchUp) {
        // The consensus state went with the old chain directory: the node joins without it.
        marker_.fork = 0;
        marker_.tip = 0;
        marker_.keys.clear();
        marker_.digest = {};
        marker_.set_change_heights = set_changes_;
        if (!consensus::writeCatchupMarker(chain_dir_, marker_, error)) return false;
        bool found = false;
        if (!durable_.open(chain_dir_, config_.network_id, found, error)) return false;
    }
    auto fresh = Engine::open(chain_dir_, policy_, genesis_.genesis, error);
    if (!fresh) { error = "cannot create the new chain store: " + error; return false; }
    engine_.emplace(std::move(*fresh));
    Store old;
    if (!old.open(archive, error)) { error = "cannot open the old store " + archive + ": " + error; return false; }
    consensus::SealFile old_seals;
    const bool keep_seals = old_seals.open(archive, error);
    const double t0 = static_cast<double>(nowMs());
    for (std::uint64_t h = 3; h <= fork; ++h) {
        Bytes raw;
        Block block;
        std::optional<RingBatch> batch;
        std::string inner;
        if (!old.read(h - 1, raw, error) || !decode(raw, block, Limits{}, inner)) {
            error = "the old store at height " + std::to_string(h) + ": " + error + inner;
            return false;
        }
        if (const auto i = old.rings().find(h)) {
            Bytes b;
            RingBatch rb;
            if (!old.rings().read(*i, b, error) || !decode(b, rb, Limits{}.max_text, inner)) {
                error = "the old rings file at height " + std::to_string(h) + ": " + error + inner;
                return false;
            }
            batch = std::move(rb);
        }
        const Hash256 digest = engine_->validatorSetDigest();
        if (!engine_->applyFetchedHeight(batch, block, error)) {
            error = "height " + std::to_string(h) + " of the old store: " + error;
            return false;
        }
        if (engine_->validatorSetDigest() != digest) set_changes_.insert(h);
        if (keep_seals && old_seals.has(h)) {
            consensus::Seal seal;
            if (old_seals.read(h, seal, error) && !seals_.append(h, seal, error)) return false;
        }
    }
    logLine("rollback: the store is rebuilt up to height " + std::to_string(engine_->height()) + " in " +
            std::to_string(static_cast<std::uint64_t>(static_cast<double>(nowMs()) - t0)) + " ms; tip " + hex(engine_->tip()).substr(0, 16));
    if (index_ && index_stopped_.empty()) {  // T1a: the indexed heights above the fork go with their blocks
        std::string why;
        if (!index_->truncate(engine_->height(), why)) stopIndexing("cannot cut the index back to the fork: " + why);
        else logLine("index: cut back to height " + std::to_string(index_->height()));
        if (status_) status_->reset();
    }
    context_height_ = UINT64_MAX;
    refreshContext();
    return true;
}

// A verified segment was applied: its seal is kept (as the validator's own seals are), and the catch-up
// marker names the validator set that signed it when that set changed.
void Daemon::onAnchored(std::uint64_t height, const consensus::Seal& seal, const Anchor& anchor) {
    if (mode_ == Mode::Consensus) return;
    std::string error;
    if (!seals_.last() || height > *seals_.last()) {
        if (!seals_.append(height, seal, error)) throw std::runtime_error("cannot write the seal file: " + error);
        ++seal_writes_;
    }
    if (mode_ == Mode::Follow) {
        // A follower keeps the seals that tell its certified heights from any other (F6): the last one,
        // the checkpoints and the set changes.
        const std::uint64_t k = std::max<std::uint64_t>(1, static_cast<std::uint64_t>(engine().parameter(Param::CheckpointInterval)));
        const auto last = seals_.last();
        if (!seals_.compact([&](std::uint64_t h) { return h == last || h % k == 0 || set_changes_.count(h) || set_changes_.count(h - 1); },
                            error))
            throw std::runtime_error("cannot compact the seal file: " + error);
        return;
    }
    if (marker_.digest != anchor.digest || marker_.keys != anchor.keys || marker_.set_change_heights != set_changes_) {
        marker_.tip = height;
        marker_.keys = anchor.keys;
        marker_.digest = anchor.digest;
        marker_.set_change_heights = set_changes_;
        if (!consensus::writeCatchupMarker(chain_dir_, marker_, error)) throw std::runtime_error("cannot write the catch-up marker: " + error);
    }
}

// F6: a certificate this node holds for a local height in (fork, tip]: a seal (its own decisions, or a
// verified catch-up segment, whose blocks below it are vouched for by the hash chain) or a certificate in
// the consensus state. Such blocks are final (D15) and never rolled back.
std::optional<std::string> Daemon::certifiedAbove(std::uint64_t fork, std::uint64_t tip) {
    std::string error;
    for (const auto h : seals_.heights()) {
        if (h <= fork || h > tip) continue;
        consensus::Seal seal;
        if (!seals_.read(h, seal, error)) return "an unreadable seal at height " + std::to_string(h);
        const auto& c = seal.certificate;
        return "height " + std::to_string(h) + " is sealed here by certificate (h=" + std::to_string(c.id.h) + ", k=" +
               std::to_string(c.id.k) + ", round " + std::to_string(c.round) + ", value " + hex(c.value).substr(0, 16) + ", " +
               std::to_string(c.signatures.size()) + " signatures)";
    }
    if (mode_ != Mode::Follow) {
        Durable d;
        std::string ignored;
        if (durable_.load(d, ignored))
            for (const auto& [id, c] : d.certificates)
                if (id.h > fork && id.h <= tip)
                    return "instance (h=" + std::to_string(id.h) + ", k=" + std::to_string(id.k) + ") is certified here (round " +
                           std::to_string(c.round) + ", value " + hex(c.value).substr(0, 16) + ", " +
                           std::to_string(c.signatures.size()) + " signatures)";
    }
    return std::nullopt;
}

// Two certified chains conflict: nothing is rolled back and nothing is switched. The node stops fetching
// and (a validator) does not join consensus; the evidence of both chains is written next to chain/ and the
// node keeps serving status until the operator acts.
void Daemon::safetyFault(const std::string& summary, const wire::ChainItem& peer_item) {
    timespec ts{};
    ::clock_gettime(CLOCK_REALTIME, &ts);
    const std::string path = config_.data_dir + "/safety-fault-" + std::to_string(ts.tv_sec) + ".txt";
    std::ostringstream o;
    o << "# PrimeChain Next: two certified chains conflict (F6). Nothing was rolled back. Operator action required.\n"
      << "summary " << summary << "\n"
      << "local_height " << engine().height() << "\nlocal_tip " << hex(engine().tip()) << "\n"
      << "peer_block " << hex(encode(peer_item.block)) << "\n";
    if (peer_item.ring_batch) o << "peer_ring_batch " << hex(encode(*peer_item.ring_batch)) << "\n";
    if (peer_item.seal) o << "peer_seal " << hex(consensus::encode(*peer_item.seal)) << "\n";
    std::string error;
    const std::uint64_t h = peer_item.block.header.height;
    if (h <= engine().height()) {
        Bytes block;
        std::optional<Bytes> batch;
        if (engine().storedHeight(h, block, batch, error)) o << "local_block " << hex(block) << "\n";
    }
    for (const auto s : seals_.heights()) {
        if (s < h) continue;
        Bytes raw;
        if (seals_.readRaw(s, raw, error)) o << "local_seal " << s << " " << hex(raw) << "\n";
        break;
    }
    std::ofstream out(path, std::ios::trunc);
    out << o.str();
    out.close();
    safety_fault_ = summary + " (evidence: " + path + ")";
    logLine("SAFETY FAULT: " + summary + "; nothing rolled back, catch-up halted, evidence in " + path +
            "; operator action required");
}

// ---------------------------------------------------------------- A3.2 N4: the block-file port

bool Daemon::openBlocks(std::string& error) {
    if (!config_.blocks_listen) return true;
    blocks_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (blocks_fd_ < 0) { error = std::string("socket: ") + std::strerror(errno); return false; }
    const int one = 1;
    ::setsockopt(blocks_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.blocks_listen->port);
    ::inet_pton(AF_INET, config_.blocks_listen->host.c_str(), &addr.sin_addr);
    if (::bind(blocks_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || ::listen(blocks_fd_, 64) != 0) {
        error = "cannot listen on the block-file port " + config_.blocks_listen->text() + ": " + std::strerror(errno) +
                " (the port is not changed and nothing else is touched)";
        return false;
    }
    return setNonBlocking(blocks_fd_);
}

void Daemon::blocksViolation(std::uint32_t ip, const std::string& why, std::uint64_t now) {
    ++bs_.violations;
    Client& c = block_clients_[ip];
    if (c.backoff_until > now) return;
    c.last_violation = now;
    if (++c.violations < param(Param::PublicViolations)) return;
    c.violations = 0;
    c.backoff_until = now + 1000 * param(Param::PublicBackoffSeconds);
    ++bs_.backoffs;
    logLine("block-file client " + ipText(ip) + " backed off for " + std::to_string(param(Param::PublicBackoffSeconds)) +
            " s (last: " + why + ")");
    for (auto& [id, bc] : blocks_)
        if (!bc->dead && bc->ip == ip) closeBlocks(*bc, "backed off: " + why);
}

void Daemon::closeBlocks(BlockConn& bc, const std::string& why) {
    if (bc.dead) return;
    bc.dead = true;
    if (bc.fd >= 0) ::close(bc.fd);
    bc.fd = -1;
    bc.out.clear();
    bc.body.clear();
    bc.request.reset();
    if (const auto it = block_clients_.find(bc.ip); it != block_clients_.end() && it->second.connections > 0) --it->second.connections;
    ++bs_.closed;
    if (why != "closed by the client" && why != "idle") publicLog("block-file connection " + bc.remote + " closed: " + why);
}

void Daemon::acceptBlocks(std::uint64_t now) {
    for (std::size_t i = 0; i < kPublicAcceptPerTurn; ++i) {
        sockaddr_in addr{};
        socklen_t len = sizeof addr;
        const int fd = ::accept4(blocks_fd_, reinterpret_cast<sockaddr*>(&addr), &len, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) return;
        const std::uint32_t ip = ntohl(addr.sin_addr.s_addr);
        Client& c = block_clients_[ip];
        std::size_t open = 0;
        for (const auto& [id, bc] : blocks_) open += bc->dead ? 0 : 1;
        // The public port's caps apply here too (parameters 76, 77, 79): block files are public data.
        if (c.backoff_until > now || open >= param(Param::PublicConnections) || c.connections >= param(Param::PublicConnectionsPerIp)) {
            ++bs_.refused;
            ::close(fd);
            continue;
        }
        const int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        auto bc = std::make_unique<BlockConn>();
        bc->id = next_conn_++;
        bc->fd = fd;
        bc->ip = ip;
        bc->remote = ipText(ip) + ":" + std::to_string(ntohs(addr.sin_port));
        bc->opened = bc->last_read = now;
        ++c.connections;
        ++bs_.connections;
        blocks_.emplace(bc->id, std::move(bc));
    }
}

void Daemon::flushBlocks(BlockConn& bc) {
    while (!bc.dead && bc.out_sent < bc.out.size()) {
        const ssize_t n = ::send(bc.fd, bc.out.data() + bc.out_sent, bc.out.size() - bc.out_sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            closeBlocks(bc, std::string("send: ") + std::strerror(errno));
            return;
        }
        bc.out_sent += static_cast<std::size_t>(n);
    }
    if (bc.out_sent == bc.out.size()) {
        bc.out.clear();
        bc.out.shrink_to_fit();
        bc.out_sent = 0;
    }
}

// Only BLOCKS_REQUEST and STATUS_REQUEST are read from a client, one at a time (the next is read once the
// reply is sent, so a client cannot queue work); anything else is refused from its header and closes.
void Daemon::readBlocks(BlockConn& bc, std::uint64_t now) {
    Client& c = block_clients_[bc.ip];
    refill(c, now);
    std::uint8_t buffer[256];
    while (!bc.dead && !bc.request && bc.out.empty()) {
        const std::size_t want = bc.head_got < wire::kHeaderBytes ? wire::kHeaderBytes - bc.head_got : bc.body.size() - bc.body_got;
        const ssize_t n = ::recv(bc.fd, buffer, std::min(want, sizeof buffer), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            closeBlocks(bc, std::string("receive: ") + std::strerror(errno));
            return;
        }
        if (n == 0) { closeBlocks(bc, "closed by the client"); return; }
        bc.last_read = now;
        if (bc.head_got < wire::kHeaderBytes) {
            std::memcpy(bc.head + bc.head_got, buffer, static_cast<std::size_t>(n));
            bc.head_got += static_cast<std::size_t>(n);
            std::uint32_t length = 0;
            wire::Refusal r = wire::Refusal::None;
            if (bc.head_got >= wire::kLengthBytes) r = wire::checkLength(bc.head, blocks_context_, length);
            if (r == wire::Refusal::None && bc.head_got == wire::kHeaderBytes) r = wire::checkHeader(bc.head, blocks_context_, bc.header);
            const auto type = static_cast<wire::Type>(bc.header.type);
            if (r == wire::Refusal::None && bc.head_got == wire::kHeaderBytes && type != wire::Type::BlocksRequest &&
                type != wire::Type::StatusRequest)
                r = wire::Refusal::WrongSide;
            if (r != wire::Refusal::None) {
                blocksViolation(bc.ip, std::string("refused frame: ") + wire::refusalName(r), now);
                closeBlocks(bc, std::string("refused frame: ") + wire::refusalName(r));
                return;
            }
            if (bc.head_got < wire::kHeaderBytes) continue;
            if (c.frames < 1) {  // [74]: requests per second per client
                closeBlocks(bc, "rate limit (parameter 74)");
                blocksViolation(bc.ip, "rate limit", now);
                return;
            }
            c.frames -= 1;
            bc.body.assign(bc.header.body_bytes, 0);
            bc.body_got = 0;
        } else {
            std::memcpy(bc.body.data() + bc.body_got, buffer, static_cast<std::size_t>(n));
            bc.body_got += static_cast<std::size_t>(n);
        }
        if (bc.head_got == wire::kHeaderBytes && bc.body_got == bc.body.size()) onBlocksFrame(bc, now);
    }
}

void Daemon::onBlocksFrame(BlockConn& bc, std::uint64_t now) {
    wire::Message m;
    std::string error;
    const wire::Refusal r = wire::decodeBody(bc.header, bc.body, blocks_context_, m, error);
    bc.head_got = 0;
    bc.body.clear();
    bc.body_got = 0;
    if (r != wire::Refusal::None) {
        blocksViolation(bc.ip, std::string("refused frame: ") + wire::refusalName(r), now);
        closeBlocks(bc, std::string("refused frame: ") + wire::refusalName(r) + " " + error);
        return;
    }
    if (std::holds_alternative<wire::StatusRequest>(m)) {
        ++bs_.statuses;
        std::string why;
        if (!wire::encodeFrame(statusMessage(), blocks_context_, bc.out, why)) closeBlocks(bc, "status: " + why);
        else flushBlocks(bc);
        return;
    }
    ++bs_.requests;
    bc.request = std::get<wire::BlocksRequest>(m);
}

// Chunks are built from the Store's canonical bytes, round-robin over the waiting clients, at most
// blocks_serve_bytes per turn, never past a due consensus deadline and yielding to validator links.
void Daemon::serveBlocks(std::uint64_t now) {
    std::size_t budget = config_.blocks_serve_bytes;
    std::vector<BlockConn*> waiting;
    for (auto& [id, bc] : blocks_)
        if (!bc->dead && bc->request && bc->out.empty()) waiting.push_back(bc.get());
    if (waiting.empty()) return;
    std::size_t start = 0;
    for (std::size_t i = 0; i < waiting.size(); ++i)
        if (waiting[i]->id > blocks_cursor_) { start = i; break; }
    for (std::size_t k = 0; k < waiting.size() && budget > 0; ++k) {
        if (node_)
            if (const auto d = node_->nextDeadline(); d && *d <= nowMs()) break;
        if (k > 0 && linksWaiting()) break;
        BlockConn& bc = *waiting[(start + k) % waiting.size()];
        blocks_cursor_ = bc.id;
        const wire::BlocksRequest r = *bc.request;
        bc.request.reset();
        Bytes body;
        std::uint64_t items = 0;
        std::string error;
        const std::size_t limit = blocks_context_.limits.body[static_cast<std::uint8_t>(wire::Type::BlocksChunk)];
        if (!buildChunk(engine(), mode_ == Mode::Follow ? nullptr : &seals_, servedSeal(), r.from_height,
                        std::min<std::uint64_t>(r.max_count, 1000),
                        std::min(config_.blocks_chunk_bytes, limit), limit, body, items, error) ||
            !wire::frameBody(wire::Type::BlocksChunk, body, blocks_context_, bc.out, error)) {
            closeBlocks(bc, "cannot serve heights from " + std::to_string(r.from_height) + ": " + error);
            continue;
        }
        ++bs_.chunks;
        bs_.heights += items;
        bs_.bytes += bc.out.size();
        budget -= std::min(budget, bc.out.size());
        flushBlocks(bc);
    }
    (void)now;
}

// A3-3: a seal is served for the heights whose certificates the node keeps (the seal file is compacted
// lazily, so it may hold more). While catching up there is no node: every seal kept is served.
std::function<bool(std::uint64_t)> Daemon::servedSeal() const {
    if (!node_) return [](std::uint64_t) { return true; };
    return [this](std::uint64_t h) {
        const auto& certs = node_->certificates();
        const auto it = certs.lower_bound({h, 0});
        return it != certs.end() && it->first.h == h;
    };
}

// On a validator link a chunk keeps the validator message limit [72] (the link's queue is bounded); a
// height larger than that is served only on the block-file port.
void Daemon::serveLinkBlocks(Link& link, const wire::BlocksRequest& r) {
    Bytes body, frame;
    std::uint64_t items = 0;
    std::string error;
    const std::size_t limit = context_.limits.body[static_cast<std::uint8_t>(wire::Type::BlocksChunk)];
    if (!buildChunk(engine(), &seals_, servedSeal(), r.from_height, std::min<std::uint64_t>(r.max_count, 1000),
                    std::min(config_.blocks_chunk_bytes, limit),
                    limit, body, items, error) ||
        !wire::frameBody(wire::Type::BlocksChunk, body, context_, frame, error)) {
        logLine("blocks on link " + link.label() + " not sent: " + error);
        return;
    }
    if (items == 0 && r.from_height <= engine().height())
        logLine("blocks on link " + link.label() + ": height " + std::to_string(r.from_height) +
                " does not fit a validator message; it is served on the block-file port");
    ++bs_.link_chunks;
    enqueue(link, frame);
}

// ---------------------------------------------------------------- A3.2 N4: the follower's upstream

void Daemon::closeUpstream(const std::string& why, std::uint64_t now) {
    if (up_.fd >= 0) {
        ::close(up_.fd);
        if (up_.failures++ % 20 == 0) logLine("upstream " + config_.upstream->text() + ": " + why);
    }
    up_.fd = -1;
    up_.connecting = false;
    up_.out.clear();
    up_.out_sent = 0;
    up_.head_got = 0;
    up_.body.clear();
    up_.body_got = 0;
    up_.status_pending = false;
    up_.next_attempt = now + up_.backoff;
    up_.backoff = std::min<std::uint64_t>(up_.backoff * 2, 10000);
    // Submissions waiting for the upstream's answer: told to try again.
    for (auto& [h, waiting] : forwarded_)
        for (const auto& w : waiting)
            if (const auto it = public_.find(w.conn); it != public_.end() && !it->second->dead) {
                ++forward_busy_;
                result(*it->second, h, wire::ResultCode::Busy, "busy: the upstream validator is not reachable");
            }
    forwarded_.clear();
}

void Daemon::flushUpstream(std::uint64_t now) {
    while (up_.fd >= 0 && !up_.connecting && up_.out_sent < up_.out.size()) {
        const ssize_t n = ::send(up_.fd, up_.out.data() + up_.out_sent, up_.out.size() - up_.out_sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            closeUpstream(std::string("send: ") + std::strerror(errno), now);
            return;
        }
        up_.out_sent += static_cast<std::size_t>(n);
    }
    if (up_.out_sent == up_.out.size()) {
        up_.out.clear();
        up_.out_sent = 0;
    }
}

void Daemon::upstreamTick(std::uint64_t now) {
    if (!config_.upstream) return;
    if (up_.fd < 0) {
        if (now < up_.next_attempt) return;
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) return;
        const int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(config_.upstream->port);
        ::inet_pton(AF_INET, config_.upstream->host.c_str(), &addr.sin_addr);
        up_.fd = fd;
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0) up_.connecting = false;
        else if (errno == EINPROGRESS) up_.connecting = true;
        else { closeUpstream(std::string("connect: ") + std::strerror(errno), now); return; }
    }
    if (!up_.connecting && !up_.status_pending && now - up_.last_status_ask >= 250) {
        Bytes frame;
        std::string error;
        if (wire::encodeFrame(wire::StatusRequest{}, public_context_, frame, error)) {
            up_.out.insert(up_.out.end(), frame.begin(), frame.end());
            up_.status_pending = true;
            up_.last_status_ask = now;
            flushUpstream(now);
        }
    }
    if (up_.status_pending && now - up_.last_status_ask > 10000) closeUpstream("no answer for 10 s", now);
}

void Daemon::readUpstream(std::uint64_t now) {
    std::uint8_t buffer[kReadChunk];
    for (;;) {
        if (up_.fd < 0) return;
        const ssize_t n = ::recv(up_.fd, buffer, sizeof buffer, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            closeUpstream(std::string("receive: ") + std::strerror(errno), now);
            return;
        }
        if (n == 0) { closeUpstream("closed by the upstream", now); return; }
        up_.backoff = 250;
        std::size_t at = 0;
        while (at < static_cast<std::size_t>(n) && up_.fd >= 0) {
            if (up_.head_got < wire::kHeaderBytes) {
                const std::size_t take = std::min(wire::kHeaderBytes - up_.head_got, static_cast<std::size_t>(n) - at);
                std::memcpy(up_.head + up_.head_got, buffer + at, take);
                up_.head_got += take;
                at += take;
                std::uint32_t length = 0;
                wire::Refusal r = wire::Refusal::None;
                if (up_.head_got >= wire::kLengthBytes) r = wire::checkLength(up_.head, public_context_, length);
                if (r == wire::Refusal::None && up_.head_got == wire::kHeaderBytes) r = wire::checkHeader(up_.head, public_context_, up_.header);
                if (r != wire::Refusal::None) { closeUpstream(std::string("refused frame: ") + wire::refusalName(r), now); return; }
                if (up_.head_got < wire::kHeaderBytes) continue;
                up_.body.assign(up_.header.body_bytes, 0);
                up_.body_got = 0;
            }
            if (up_.body_got < up_.body.size()) {
                const std::size_t take = std::min(up_.body.size() - up_.body_got, static_cast<std::size_t>(n) - at);
                std::memcpy(up_.body.data() + up_.body_got, buffer + at, take);
                up_.body_got += take;
                at += take;
            }
            if (up_.body_got < up_.body.size()) continue;
            wire::Message m;
            std::string error;
            const wire::Refusal r = wire::decodeBody(up_.header, up_.body, public_context_, m, error);
            up_.head_got = 0;
            up_.body.clear();
            up_.body_got = 0;
            if (r != wire::Refusal::None) { closeUpstream(std::string("refused frame: ") + wire::refusalName(r), now); return; }
            if (auto* st = std::get_if<wire::Status>(&m)) {
                up_.status_pending = false;
                if (st->genesis != genesis_hash_) { closeUpstream("the upstream has another genesis", now); return; }
                if (st->height > engine().height()) catchup_->pollNow();  // a new block: fetch it now
                upstream_status_ = std::move(*st);
                upstream_status_at_ = now;
            } else if (auto* res = std::get_if<wire::SubmissionResult>(&m)) {
                const auto it = forwarded_.find(res->submission);
                if (it == forwarded_.end()) continue;
                for (const auto& w : it->second)
                    if (const auto pit = public_.find(w.conn); pit != public_.end() && !pit->second->dead) {
                        ++forward_results_;
                        result(*pit->second, res->submission, res->code, res->reason);
                    }
                forwarded_.erase(it);
            }
        }
    }
}

void Daemon::forward(PublicConn& pc, const Queued& q) {
    if (!config_.upstream || up_.fd < 0 || up_.connecting) {
        ++forward_busy_;
        result(pc, q.hash, wire::ResultCode::Busy, "busy: the upstream validator is not reachable");
        return;
    }
    if (up_.out.size() > (4u << 20)) {
        ++forward_busy_;
        result(pc, q.hash, wire::ResultCode::Busy, "busy: the upstream validator is not reading");
        return;
    }
    Bytes frame;
    std::string error;
    if (!wire::frameBody(static_cast<wire::Type>(q.header.type), q.body, public_context_, frame, error)) {
        result(pc, q.hash, wire::ResultCode::Refused, "refused: " + error);
        return;
    }
    auto& waiting = forwarded_[q.hash];
    if (waiting.empty()) {  // the same submission twice is forwarded once
        up_.out.insert(up_.out.end(), frame.begin(), frame.end());
        ++forwarded_total_;
    }
    waiting.push_back({pc.id, nowMs()});
    flushUpstream(nowMs());
}

void Daemon::expireForwarded(std::uint64_t now) {
    for (auto it = forwarded_.begin(); it != forwarded_.end();) {
        if (it->second.empty() || now - it->second.front().at < 30000) { ++it; continue; }
        for (const auto& w : it->second)
            if (const auto pit = public_.find(w.conn); pit != public_.end() && !pit->second->dead) {
                ++forward_busy_;
                result(*pit->second, it->first, wire::ResultCode::Busy, "busy: no answer from the upstream validator");
            }
        it = forwarded_.erase(it);
    }
}

// ---------------------------------------------------------------- state, decisions, context

bool Daemon::readGuard(std::string& error) {
    guard_path_ = config_.data_dir + "/last-signed";
    std::ifstream in(guard_path_);
    if (!in) return true;  // a first start, or removed by the operator
    std::string network;
    std::uint64_t last = 0, hold = 0;
    if (!(in >> network >> last >> hold)) { error = "damaged file " + guard_path_ + ": refusing to start"; return false; }
    if (network == config_.network_id) guard_signed_ = last, guard_hold_ = hold;
    return true;
}

void Daemon::writeGuard() {
    std::string error;
    if (!replaceFile(guard_path_, config_.network_id + " " + std::to_string(guard_signed_) + " " + std::to_string(guard_hold_) + "\n", 0600, error))
        throw std::runtime_error("cannot write " + guard_path_ + ": " + error);
}

void Daemon::holdSigning() {
    node_->setSignAfter(guard_signed_);
    if (guard_hold_ != guard_signed_) {
        guard_hold_ = guard_signed_;
        writeGuard();
    }
    if (node_->instance().h <= guard_signed_)
        logLine("this validator may have signed up to height " + std::to_string(guard_signed_) +
                " and no longer has those votes: it signs nothing until that block is closed (a second, different vote would remove it)");
}

// The catch-up ended where this validator left consensus: it goes on with the votes it signed there.
bool Daemon::resumeVotes(std::uint64_t now) {
    Durable d;
    std::string ignored;
    if (marker_.fork == 0 || !durable_.load(d, ignored) || d.id.h != engine_->height() + 1) return false;
    std::string error;
    auto reopened = [&] {
        engine_.reset();
        auto e = Engine::open(chain_dir_, policy_, genesis_.genesis, error);
        if (!e) throw std::runtime_error("cannot reopen the chain store: " + error);
        return e;
    };
    try {
        node_.emplace(Node::restore(key_.public_key, key_.secret_key, std::move(*reopened()), d, crypto_));
    } catch (const std::exception& ex) {
        logLine(std::string("catch-up: the consensus state from before does not fit the store: ") + ex.what());
        node_.reset();
        engine_.emplace(std::move(*reopened()));
        return false;
    }
    node_->setSignAfter(guard_hold_);
    enterConsensus(now, "resumed with the votes of before");
    return true;
}

void Daemon::saveState() {
    std::string error;
    if (const std::uint64_t h = node_->instance().h; h > guard_signed_ && h > node_->signAfter()) {
        guard_signed_ = h;
        writeGuard();
    }
    if (!durable_.save(node_->durable(), error)) throw std::runtime_error("cannot save the consensus state: " + error);
}

void Daemon::refreshContext() {
    const std::uint64_t next = engine().height() + 1;
    if (next == context_height_) return;
    context_ = wire::makeContext(config_.network_id, wire::kValidatorLink, engine().parameters(), next);
    public_context_ = wire::makeContext(config_.network_id, wire::kPublicPort, engine().parameters(), next);
    blocks_context_ = wire::makeContext(config_.network_id, wire::kBlockFiles, engine().parameters(), next);
    context_height_ = next;
}

void Daemon::logDecisions() {
    const auto& d = node_->decisions();
    for (auto it = logged_ ? d.upper_bound(*logged_) : d.begin(); it != d.end(); ++it) {
        ++decided_;
        logLine("decided h=" + std::to_string(it->first.h) + " k=" + std::to_string(it->first.k) + " kind=" +
                kindName(it->second.value) + " round=" + std::to_string(it->second.certificate.round) +
                " value=" + hex(it->second.certificate.value).substr(0, 16) + " height=" + std::to_string(node_->engine().height()) +
                " tip=" + hex(node_->engine().tip()).substr(0, 16));
        logged_ = it->first;
        if (it->second.value.kind == consensus::Value::Kind::Prime) writeSeal(it->second);
    }
}

// A3.2 N4: the seal of every sealed block (its prime decision's certificate, the signed closing prime and
// the certificate the value embedded), so this validator can serve the block to a node catching up. Kept
// for the heights whose certificates the node keeps (A3-3).
void Daemon::writeSeal(const consensus::Decision& d) {
    if (const auto last = seals_.last(); last && d.id.h <= *last) return;
    consensus::Seal seal{d.certificate, d.value.prime, d.value.previous, d.value.tip};
    std::string error;
    if (!seals_.append(d.id.h, seal, error)) throw std::runtime_error("cannot write the seal file: " + error);
    ++seal_writes_;
    const auto& certs = node_->certificates();
    auto kept = [&](std::uint64_t h) {
        const auto it = certs.lower_bound({h, 0});
        return it != certs.end() && it->first.h == h;
    };
    if (!seals_.compact(kept, error)) throw std::runtime_error("cannot compact the seal file: " + error);
}

// Rule 4: the state is on disk before anything the event produced leaves.
void Daemon::afterEvent(std::vector<Outgoing>& out) {
    saveState();
    const std::uint64_t decided_before = decided_;
    logDecisions();
    if (decided_ != decided_before) releasePending();  // F9: the engine revalidated its mempool
    refreshContext();
    dispatch(out);
    out.clear();
}

void Daemon::dispatch(const std::vector<Outgoing>& out) {
    for (const auto& o : out) {
        Bytes frame;
        std::string error;
        if (!wire::encodeFrame(toWire(o.message), context_, frame, error)) {
            logLine("not sent: " + error);
            continue;
        }
        if (o.to) {
            if (Link* l = readyLink(*o.to)) enqueue(*l, frame);
            continue;
        }
        for (auto& l : links_)
            if (!l->dead && l->state == Link::State::Ready) enqueue(*l, frame);
    }
}

// ---------------------------------------------------------------- sending

// Queue policy (docs/validator-program.md): a frame that would take the queue above its bounds closes
// the link instead of dropping the frame silently; the peer reconnects and catches up (votes are
// re-sent on the retransmission timer, decisions are served on request).
void Daemon::enqueue(Link& link, const Bytes& frame) {
    if (link.dead) return;
    if (link.queue.size() >= config_.queue_frames || link.queued_bytes + frame.size() > config_.queue_bytes) {
        closeLink(link, "send queue full (" + std::to_string(link.queue.size()) + " frames, " +
                            std::to_string(link.queued_bytes) + " bytes)");
        return;
    }
    if (link.queue.empty()) link.stall_since = nowMs();
    link.queue.push_back(frame);
    link.queued_bytes += frame.size();
    ++link.frames_out;
    flush(link, nowMs());
}

void Daemon::flush(Link& link, std::uint64_t now) {
    while (!link.dead && link.state != Link::State::Connecting && !link.queue.empty()) {
        const Bytes& f = link.queue.front();
        const ssize_t n = ::send(link.fd, f.data() + link.front_sent, f.size() - link.front_sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            closeLink(link, std::string("send: ") + std::strerror(errno));
            return;
        }
        link.stall_since = now;
        link.front_sent += static_cast<std::size_t>(n);
        if (link.front_sent == f.size()) {
            link.queued_bytes -= f.size();
            link.queue.pop_front();
            link.front_sent = 0;
        }
    }
}

void Daemon::closeLink(Link& link, const std::string& why) {
    if (link.dead) return;
    logLine("link closed " + link.label() + ": " + why);
    link.dead = true;
    if (link.fd >= 0) ::close(link.fd);
    link.fd = -1;
    link.queue.clear();
    link.queued_bytes = 0;
    if (link.dial >= 0) {
        Dial& d = dials_[static_cast<std::size_t>(link.dial)];
        d.active = false;
        d.next_attempt = nowMs() + d.backoff;
        d.backoff = std::min(d.backoff * 2, kBackoffMaxMs);
    }
}

// ---------------------------------------------------------------- connecting

void Daemon::sendHello(Link& link) {
    link.mine.protocol_version = wire::kWireVersion;
    link.mine.network_id = config_.network_id;
    link.mine.genesis = genesis_hash_;
    link.mine.build = std::string(buildCommit()).substr(0, 64);
    link.mine.consensus_key = key_.public_key;
    if (!randomBytes(link.mine.challenge.data(), link.mine.challenge.size())) {
        closeLink(link, "no randomness for the challenge");
        return;
    }
    Bytes frame;
    std::string error;
    if (!wire::encodeFrame(link.mine, context_, frame, error)) {
        closeLink(link, "hello: " + error);
        return;
    }
    enqueue(link, frame);
}

void Daemon::startDial(std::size_t index, std::uint64_t now) {
    Dial& d = dials_[index];
    d.next_attempt = now + d.backoff;
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return;
    const int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(d.peer.address.port);
    ::inet_pton(AF_INET, d.peer.address.host.c_str(), &addr.sin_addr);
    auto link = std::make_unique<Link>();
    link->fd = fd;
    link->dial = static_cast<int>(index);
    link->remote = d.peer.address.text();
    link->opened = now;
    d.active = true;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0) {
        link->state = Link::State::Handshake;
        links_.push_back(std::move(link));
        sendHello(*links_.back());
    } else if (errno == EINPROGRESS) {
        link->state = Link::State::Connecting;
        links_.push_back(std::move(link));
    } else {
        const std::string why = std::strerror(errno);
        ::close(fd);
        d.active = false;
        d.next_attempt = now + d.backoff;
        d.backoff = std::min(d.backoff * 2, kBackoffMaxMs);
        if (d.failures++ % 20 == 0) logLine("connect " + link->remote + ": " + why);
    }
}

void Daemon::accept(std::uint64_t now) {
    for (;;) {
        sockaddr_in addr{};
        socklen_t len = sizeof addr;
        const int fd = ::accept4(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) return;
        char host[INET_ADDRSTRLEN] = "?";
        ::inet_ntop(AF_INET, &addr.sin_addr, host, sizeof host);
        const std::string remote = std::string(host) + ":" + std::to_string(ntohs(addr.sin_port));
        std::size_t pending = 0;
        for (const auto& l : links_)
            if (!l->dead && l->state != Link::State::Ready && l->dial < 0) ++pending;
        if (pending >= kMaxUnauthenticated) {
            logLine("refused connection from " + remote + ": too many links in their handshake");
            ::close(fd);
            continue;
        }
        const int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        auto link = std::make_unique<Link>();
        link->fd = fd;
        link->remote = remote;
        link->opened = now;
        link->state = Link::State::Handshake;
        links_.push_back(std::move(link));
        sendHello(*links_.back());
    }
}

// ---------------------------------------------------------------- receiving

void Daemon::readLink(Link& link, std::uint64_t now) {
    std::uint8_t buffer[kReadChunk];
    std::size_t total = 0;
    while (!link.dead && total < kReadPerWake) {
        const ssize_t n = ::recv(link.fd, buffer, sizeof buffer, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            closeLink(link, std::string("receive: ") + std::strerror(errno));
            return;
        }
        if (n == 0) {
            closeLink(link, "closed by the peer");
            return;
        }
        total += static_cast<std::size_t>(n);
        std::size_t at = 0;
        while (at < static_cast<std::size_t>(n) && !link.dead) {
            if (link.head_got < wire::kHeaderBytes) {
                const std::size_t take = std::min(wire::kHeaderBytes - link.head_got, static_cast<std::size_t>(n) - at);
                std::memcpy(link.head + link.head_got, buffer + at, take);
                link.head_got += take;
                at += take;
                std::uint32_t length = 0;
                wire::Refusal r = wire::Refusal::None;
                if (link.head_got >= wire::kLengthBytes) r = wire::checkLength(link.head, context_, length);
                if (r == wire::Refusal::None && link.head_got == wire::kHeaderBytes) r = wire::checkHeader(link.head, context_, link.header);
                if (r != wire::Refusal::None) {
                    ++refused_frames_;
                    if (link.state != Link::State::Ready) ++refused_handshakes_;
                    closeLink(link, std::string(link.state == Link::State::Ready ? "refused frame: " : "handshake refused: ") +
                                        wire::refusalName(r));
                    return;
                }
                if (link.head_got < wire::kHeaderBytes) continue;
                // Before the handshake completes only HELLO, then AUTH, are read (refused from the header,
                // before the body is allocated); after it, neither.
                const auto type = static_cast<wire::Type>(link.header.type);
                const bool handshake_type = type == wire::Type::Hello || type == wire::Type::Auth;
                const wire::Type expected = link.got_hello ? wire::Type::Auth : wire::Type::Hello;
                if ((link.state != Link::State::Ready && type != expected) || (link.state == Link::State::Ready && handshake_type)) {
                    ++refused_frames_;
                    if (link.state != Link::State::Ready) ++refused_handshakes_;
                    closeLink(link, std::string(link.state == Link::State::Ready ? "refused frame: " : "handshake refused: ") +
                                        "unexpected " + wire::typeInfo(link.header.type)->name);
                    return;
                }
                link.body.assign(link.header.body_bytes, 0);
                link.body_got = 0;
            }
            if (link.body_got < link.body.size()) {
                const std::size_t take = std::min(link.body.size() - link.body_got, static_cast<std::size_t>(n) - at);
                std::memcpy(link.body.data() + link.body_got, buffer + at, take);
                link.body_got += take;
                at += take;
            }
            if (link.body_got == link.body.size()) {
                wire::Message message;
                std::string error;
                const wire::Refusal r = wire::decodeBody(link.header, link.body, context_, message, error);
                link.head_got = 0;
                link.body.clear();
                link.body.shrink_to_fit();
                link.body_got = 0;
                if (r != wire::Refusal::None) {
                    ++refused_frames_;
                    if (link.state != Link::State::Ready) ++refused_handshakes_;
                    closeLink(link, std::string(link.state == Link::State::Ready ? "refused frame: " : "handshake refused: ") +
                                        wire::refusalName(r) + " " + error);
                    return;
                }
                ++link.frames_in;
                if (!onFrame(link, message, now)) return;
            }
        }
    }
}

bool Daemon::onHello(Link& link, const wire::Hello& h) {
    std::string why;
    if (h.protocol_version != wire::kWireVersion) why = "protocol version " + std::to_string(h.protocol_version);
    else if (h.network_id != config_.network_id) why = "wrong network '" + h.network_id + "'";
    else if (h.genesis != genesis_hash_) why = "wrong genesis " + hex(h.genesis).substr(0, 16);
    else if (h.consensus_key == key_.public_key) why = "our own key";
    else if (!validatorIndex(h.consensus_key)) why = "key " + keyId(h.consensus_key) + " is not in the active validator set";
    else if (link.dial >= 0 && keyId(h.consensus_key) != dials_[static_cast<std::size_t>(link.dial)].peer.key_id)
        why = "key " + keyId(h.consensus_key) + " at this address, configured " + dials_[static_cast<std::size_t>(link.dial)].peer.key_id;
    if (!why.empty()) {
        ++refused_handshakes_;
        closeLink(link, "handshake refused: " + why + " (build " + h.build + ")");
        return false;
    }
    link.theirs = h;
    link.got_hello = true;
    link.key = h.consensus_key;
    link.key_id = keyId(h.consensus_key);
    wire::Auth auth{crypto_.sign(key_.secret_key, wire::linkAuthPayload(config_.network_id, genesis_hash_, link.mine, link.theirs))};
    Bytes frame;
    std::string error;
    if (!wire::encodeFrame(auth, context_, frame, error)) {
        closeLink(link, "auth: " + error);
        return false;
    }
    enqueue(link, frame);
    return !link.dead;
}

bool Daemon::onAuth(Link& link, const wire::Auth& a) {
    if (!crypto_.verify(link.key, wire::linkAuthPayload(config_.network_id, genesis_hash_, link.theirs, link.mine), a.signature)) {
        ++refused_handshakes_;
        closeLink(link, "handshake refused: the key proof does not verify");
        return false;
    }
    // A newer authenticated link to the same validator replaces the older one (it may be half-dead
    // after the peer restarted).
    for (auto& other : links_)
        if (other.get() != &link && !other->dead && other->state == Link::State::Ready && other->key == link.key)
            closeLink(*other, "replaced by a newer link");
    link.state = Link::State::Ready;
    ++links_up_;
    if (link.dial >= 0) {
        dials_[static_cast<std::size_t>(link.dial)].backoff = kBackoffMinMs;
        dials_[static_cast<std::size_t>(link.dial)].failures = 0;
    }
    logLine("link up " + link.label() + " validator=" + std::to_string(*validatorIndex(link.key)) + " build=" + link.theirs.build +
            (link.dial >= 0 ? " outbound" : " inbound"));
    return true;
}

bool Daemon::onFrame(Link& link, const wire::Message& message, std::uint64_t now) {
    if (link.state != Link::State::Ready) {
        if (const auto* h = std::get_if<wire::Hello>(&message)) return onHello(link, *h);
        if (const auto* a = std::get_if<wire::Auth>(&message)) return onAuth(link, *a);
        return false;  // refused from the header already
    }
    const auto index = validatorIndex(link.key);
    if (!index) {
        closeLink(link, "the peer's key is no longer in the active validator set");
        return false;
    }
    if (std::holds_alternative<wire::StatusRequest>(message)) {
        Bytes frame;
        std::string error;
        if (wire::encodeFrame(statusMessage(), context_, frame, error)) enqueue(link, frame);
        return !link.dead;
    }
    if (const auto* r = std::get_if<wire::BlocksRequest>(&message)) {  // A3.2 N4: block files on links too
        serveLinkBlocks(link, *r);
        return !link.dead;
    }
    if (!node_) return true;  // catching up by block files: consensus traffic waits until the node joins
    const auto m = toConsensus(message);
    if (!m) return true;  // BLOCKS_CHUNK (this node fetches on the block-file port), STATUS, results
    std::vector<Outgoing> out;
    node_->receive(*m, *index, now, out);
    afterEvent(out);
    return !link.dead;
}

// ---------------------------------------------------------------- dev miner (test networks only)

void Daemon::mine(std::uint64_t now) {
    next_mine_ = now + config_.dev_miner_period_ms;
    const Engine& e = node_->engine();
    const std::pair<Hash256, std::string> key{e.tip(), e.acceptedFrontier().get_str()};
    if (key != mine_key_ || !submission_) {
        mine_key_ = key;
        // The same small-number mining as the reference miner (shared library, mining.hpp).
        // Curve work with the built-in finder only (fields up to 62 bits): an external finder takes seconds
        // and would hold up the event loop, so above that the dev miner leaves primes to external miners.
        const mining::ChainView view{config_.network_id, e.tip(), e.chainFrontier(), e.acceptedFrontier(),
                                     static_cast<std::uint64_t>(e.parameter(Param::CurveWorkBits)),
                                     static_cast<std::uint64_t>(e.parameter(Param::CurveWorkItems))};
        std::string error;
        const auto work = mining::nextWork(view, miner_.public_key, miner_.secret_key, config_.dev_miner_chunk, error);
        if (!work) { logLine("dev miner: " + error); return; }
        submission_ = std::visit([](const auto& x) { return consensus::Message(x); }, *work);
    }
    std::vector<Outgoing> out;
    node_->receive(*submission_, kLocalSource, now, out);
    out.push_back({std::nullopt, *submission_});  // relayed to the other validators (submissions are V and P)
    afterEvent(out);
}

// ---------------------------------------------------------------- the public port (A3.2 N3)

void Daemon::publicLog(const std::string& text) {
    const std::uint64_t second = nowMs() / 1000;
    if (second != log_second_) {
        log_second_ = second;
        log_count_ = 0;
    }
    if (++log_count_ <= kPublicLogPerSecond) logLine(text);
}

wire::Status Daemon::statusMessage() const {
    const Engine& e = engine();
    wire::Status s;
    s.genesis = genesis_hash_;
    s.height = e.height();
    s.tip = e.tip();
    s.instance = node_ ? node_->instance() : consensus::InstanceId{e.height() + 1, 0};
    s.round = node_ ? node_->round() : 0;
    s.build = std::string(buildCommit()).substr(0, 64);
    s.chain_frontier = e.chainFrontier();
    s.accepted_frontier = e.acceptedFrontier();
    s.curve_bits = static_cast<std::uint64_t>(e.parameter(Param::CurveWorkBits));
    s.curve_items = static_cast<std::uint64_t>(e.parameter(Param::CurveWorkItems));
    // A3.2 N4: a follower knows the open block only from its upstream validator. Its accepted frontier is
    // reported when the upstream is at the follower's own verified tip (advice for the miner: ranges are
    // checked by the validators whatever it says).
    if (mode_ == Mode::Follow && upstream_status_ && nowMs() - upstream_status_at_ < 5000 && upstream_status_->tip == e.tip() &&
        upstream_status_->height == e.height()) {
        s.instance = upstream_status_->instance;
        s.round = upstream_status_->round;
        if (upstream_status_->accepted_frontier > s.accepted_frontier) s.accepted_frontier = upstream_status_->accepted_frontier;
    }
    return s;
}

// Unproven (A4 brings proof-carrying answers): the owned amount of every asset that has a history,
// in asset order, at most wire::kMaxHoldings.
wire::Account Daemon::accountOf(const Address& address, const std::optional<wire::AccountCursor>& after_cursor) const {
    const Engine& e = engine();
    std::optional<AssetId> after;
    if (after_cursor) after = AssetId{after_cursor->ring, after_cursor->asset, after_cursor->index};
    wire::Account a;
    a.address = address;
    a.height = e.height();
    a.tip = e.tip();
    a.nonce = e.nonce(address);
    a.key_registered = e.hasKey(address);
    a.piece_fee = e.minFee();
    // Its holdings in asset order, from the cursor on, and no further than one page: the assets it has balance
    // entries for (Holdings) and the ring primes rows paid it (Awards, docs/wallet-ring-holdings.md), merged.
    // Each list gives at most one page past the cursor; the first page of their union is in those.
    const std::size_t want = wire::kMaxHoldings + 1;
    std::map<AssetId, Amount> found;
    auto take = [&](std::size_t& n) {
        return [&](const AssetId& x) {
            if (after && !(*after < x)) return true;
            if (found.count(x)) return ++n < want;
            const Amount owned = e.assets().owned(x, address);
            if (owned == Amount{}) return true;
            found.emplace(x, owned);
            return ++n < want;
        };
    };
    std::size_t held = 0, awarded = 0;
    e.assets().scanHeld(address, after, take(held));
    e.assets().scanAwards(address, after, take(awarded));
    for (const auto& [x, owned] : found) {
        if (a.holdings.size() >= wire::kMaxHoldings) {
            a.truncated = true;
            break;
        }
        a.holdings.push_back({x.ring, x.q, x.i, owned});
    }
    return a;
}

// Light mode (docs/light-mode.md): the first protocol puzzle after `after` (zero: the first), one per answer.
wire::PuzzlePage Daemon::puzzleOf(const Hash256& after) const {
    const Engine& e = engine();
    wire::PuzzlePage p;
    p.height = e.height();
    p.tip = e.tip();
    const auto& table = e.puzzles();
    auto it = after == Hash256{} ? table.begin() : table.upper_bound(after);
    if (it != table.end()) {
        p.found = true;
        p.id = it->first;
        p.puzzle = it->second;
        p.vault = e.mainBalance(puzzleVaultAddress(it->first));
        p.more = std::next(it) != table.end();
    }
    return p;
}

// Cash step 3: the cash state for wallets (wire.hpp, CashRequest).
wire::CashPage Daemon::cashOf(const wire::CashRequest& q) const {
    const Engine& e = engine();
    wire::CashPage p;
    p.height = e.height();
    p.tip = e.tip();
    p.what = q.what;
    if (q.what == wire::CashQuery::Kinds) {
        const auto& kinds = e.cashKinds();
        auto it = q.series == 0 && q.denomination == 0 ? kinds.begin() : kinds.upper_bound({q.series, q.denomination});
        for (; it != kinds.end() && p.kinds.size() < wire::kCashPageKinds; ++it) {
            wire::CashKindInfo k;
            k.series = it->first.first;
            k.denomination = it->first.second;
            k.role = it->second.role;
            k.leaves = it->second.tree.size;
            k.spent = it->second.spent;
            k.frozen = it->second.frozen;
            k.vault = e.mainBalance(cashVaultAddress(k.series, k.denomination));
            k.roots = it->second.roots;
            p.kinds.push_back(std::move(k));
        }
        p.more = it != kinds.end();
    } else if (q.what == wire::CashQuery::Leaves) {
        p.leaves = e.cashLeaves({q.series, q.denomination}, q.from, wire::kCashPageLeaves);
        const auto k = e.cashKinds().find({q.series, q.denomination});
        p.more = k != e.cashKinds().end() && q.from + p.leaves.size() < k->second.tree.size;
    } else if (q.what == wire::CashQuery::Claim) {
        const auto k = e.cashKinds().find({q.series, q.denomination});
        if (k != e.cashKinds().end() && k->second.closing) {
            const auto& c = *k->second.closing;
            p.claim = {true, c.claim_end, c.late_end, c.claims, c.paid, c.rated, c.done, c.rate, c.left, false, false, {}};
            if (const auto held = e.cashClaim(k->first, q.from)) {
                p.claim.claimed = true;
                p.claim.settled = held->paid;
                p.claim.payee = held->payee;
            }
        }
    } else {
        p.spent = e.cashNullifierSpent(q.nullifier);
    }
    return p;
}

// Token buckets: [74] frames and [75] bytes per second, holding 2 s of each (and at least one frame of
// the largest size the port accepts, so every legal frame can be sent).
void Daemon::refill(Client& c, std::uint64_t now) {
    const double fps = static_cast<double>(param(Param::PublicMessagesPerSecond));
    const double bps = static_cast<double>(param(Param::PublicBytesPerSecond));
    const double frames_cap = std::max(2 * fps, 1.0);
    const double bytes_cap = std::max(2 * bps, static_cast<double>(public_context_.limits.max_body + wire::kHeaderBytes));
    if (c.refilled == 0) {
        c.frames = frames_cap;
        c.bytes = bytes_cap;
    } else if (now > c.refilled) {
        const double dt = static_cast<double>(now - c.refilled) / 1000.0;
        c.frames = std::min(frames_cap, c.frames + dt * fps);
        c.bytes = std::min(bytes_cap, c.bytes + dt * bps);
    }
    c.refilled = now;
}

void Daemon::violation(std::uint32_t ip, const std::string& why, std::uint64_t now) {
    ++ps_.violations;
    Client& c = clients_[ip];
    if (c.backoff_until > now) return;
    c.last_violation = now;
    if (++c.violations < param(Param::PublicViolations)) return;
    // [78] violations: every connection of the address is closed and it is refused for [79] seconds.
    c.violations = 0;
    const std::uint64_t seconds = param(Param::PublicBackoffSeconds);
    c.backoff_until = now + 1000 * seconds;
    ++ps_.backoffs;
    logLine("public client " + ipText(ip) + " backed off for " + std::to_string(seconds) + " s after " +
            std::to_string(param(Param::PublicViolations)) + " violations (last: " + why + ")");
    for (auto& [id, pc] : public_)
        if (!pc->dead && pc->ip == ip) closePublic(*pc, "backed off: " + why);
}

void Daemon::closePublic(PublicConn& pc, const std::string& why) {
    if (pc.dead) return;
    pc.dead = true;
    if (pc.fd >= 0) ::close(pc.fd);
    pc.fd = -1;
    pc.queue.clear();
    pc.queued_bytes = 0;
    pc.body.clear();
    pc.body.shrink_to_fit();
    if (const auto it = clients_.find(pc.ip); it != clients_.end() && it->second.connections > 0) --it->second.connections;
    ++ps_.closed;
    publicLog("public closed " + pc.remote + ": " + why);
}

void Daemon::flushPublic(PublicConn& pc) {
    while (!pc.dead && !pc.queue.empty()) {
        const Bytes& f = pc.queue.front();
        const ssize_t n = ::send(pc.fd, f.data() + pc.front_sent, f.size() - pc.front_sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            closePublic(pc, std::string("send: ") + std::strerror(errno));
            return;
        }
        pc.front_sent += static_cast<std::size_t>(n);
        if (pc.front_sent == f.size()) {
            pc.queued_bytes -= f.size();
            pc.queue.pop_front();
            pc.front_sent = 0;
        }
    }
}

void Daemon::replyPublic(PublicConn& pc, const wire::Message& m) {
    if (pc.dead) return;
    Bytes frame;
    std::string error;
    if (!wire::encodeFrame(m, public_context_, frame, error)) {
        publicLog("public reply not sent: " + error);
        return;
    }
    // A client that does not read its replies is closed rather than buffered for (F13: bounded queues).
    if (pc.queued_bytes + frame.size() > config_.public_send_bytes) {
        closePublic(pc, "replies not read (" + std::to_string(pc.queued_bytes) + " bytes waiting)");
        return;
    }
    pc.queued_bytes += frame.size();
    pc.queue.push_back(std::move(frame));
    flushPublic(pc);
}

void Daemon::result(PublicConn& pc, const Hash256& h, wire::ResultCode code, std::string reason) {
    if (reason.size() > 256) reason.resize(256);
    ++ps_.results;
    replyPublic(pc, wire::SubmissionResult{h, code, std::move(reason)});
}

void Daemon::acceptPublic(std::uint64_t now) {
    for (std::size_t i = 0; i < kPublicAcceptPerTurn; ++i) {
        sockaddr_in addr{};
        socklen_t len = sizeof addr;
        const int fd = ::accept4(public_fd_, reinterpret_cast<sockaddr*>(&addr), &len, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) return;
        const std::uint32_t ip = ntohl(addr.sin_addr.s_addr);
        const std::string remote = ipText(ip) + ":" + std::to_string(ntohs(addr.sin_port));
        Client& c = clients_[ip];
        std::string refuse;
        if (c.backoff_until > now) {
            refuse = "backed off for repeated violations (" + std::to_string((c.backoff_until - now + 999) / 1000) + " s left)";
            ++ps_.refused_backoff;
        } else if (public_.size() >= param(Param::PublicConnections)) {
            refuse = "too many public connections (parameter 76)";
            ++ps_.refused_total;
        } else if (c.connections >= param(Param::PublicConnectionsPerIp)) {
            refuse = "too many connections from this address (parameter 77)";
            ++ps_.refused_per_ip;
        }
        if (!refuse.empty()) {
            // One best-effort reply, so the client knows why; then the connection is closed.
            Bytes frame;
            std::string error;
            if (wire::encodeFrame(wire::SubmissionResult{Hash256{}, wire::ResultCode::Busy, refuse}, public_context_, frame, error))
                (void)!::send(fd, frame.data(), frame.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
            ::close(fd);
            publicLog("public connection from " + remote + " refused: " + refuse);
            continue;
        }
        const int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        auto pc = std::make_unique<PublicConn>();
        pc->id = next_conn_++;
        pc->fd = fd;
        pc->ip = ip;
        pc->remote = remote;
        pc->opened = pc->last_read = now;
        ++c.connections;
        ++ps_.connections;
        public_.emplace(pc->id, std::move(pc));
    }
}

// Reads what the client's byte bucket and this turn's budget allow: a client over [75] is simply not
// read (TCP pushes back on it). Frames are checked from their header as on validator links, against
// the public side (rule 7): a validator-side type is refused from its header.
void Daemon::readPublic(PublicConn& pc, std::uint64_t now, std::size_t& budget) {
    Client& c = clients_[pc.ip];
    refill(c, now);
    std::uint8_t buffer[kReadChunk];
    const std::size_t per_connection = public_context_.limits.max_body + wire::kHeaderBytes;  // one largest frame
    std::size_t total = 0;
    while (!pc.dead && budget > 0 && total < per_connection) {
        const std::size_t allowed = std::min({sizeof buffer, budget, per_connection - total, static_cast<std::size_t>(c.bytes)});
        if (allowed == 0) return;  // throttled
        const ssize_t n = ::recv(pc.fd, buffer, allowed, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            closePublic(pc, std::string("receive: ") + std::strerror(errno));
            return;
        }
        if (n == 0) {
            closePublic(pc, "closed by the client");
            return;
        }
        const std::size_t got = static_cast<std::size_t>(n);
        total += got;
        budget -= std::min(budget, got);
        c.bytes -= static_cast<double>(got);
        pc.last_read = now;
        std::size_t at = 0;
        while (at < got && !pc.dead) {
            if (pc.skip > 0) {  // the body of a refused frame
                const std::size_t take = std::min(pc.skip, got - at);
                pc.skip -= take;
                at += take;
                continue;
            }
            if (pc.head_got < wire::kHeaderBytes) {
                const std::size_t take = std::min(wire::kHeaderBytes - pc.head_got, got - at);
                std::memcpy(pc.head + pc.head_got, buffer + at, take);
                pc.head_got += take;
                at += take;
                std::uint32_t length = 0;
                wire::Refusal r = wire::Refusal::None;
                if (pc.head_got >= wire::kLengthBytes) r = wire::checkLength(pc.head, public_context_, length);
                if (r == wire::Refusal::None && pc.head_got == wire::kHeaderBytes) r = wire::checkHeader(pc.head, public_context_, pc.header);
                // A length below the header or above every public limit, another version or another
                // network: the stream cannot be trusted further, so the connection is closed.
                if (r == wire::Refusal::BadLength || r == wire::Refusal::BadVersion || r == wire::Refusal::WrongNetwork ||
                    (r == wire::Refusal::Oversized && length - wire::kHeaderTail > public_context_.limits.max_body)) {
                    ++ps_.refused_frames;
                    result(pc, Hash256{}, wire::ResultCode::Refused, std::string("refused frame: ") + wire::refusalName(r));
                    violation(pc.ip, std::string("refused frame: ") + wire::refusalName(r), now);
                    closePublic(pc, std::string("refused frame: ") + wire::refusalName(r));
                    return;
                }
                if (pc.head_got < wire::kHeaderBytes) continue;
                ++pc.frames_in;
                ++ps_.frames;
                std::string refuse;
                wire::ResultCode code = wire::ResultCode::Refused;
                if (r != wire::Refusal::None) {
                    // Unknown type, a type not accepted here (validator-side), or over its type's limit:
                    // the length is sane, so the body is skipped unread and the stream goes on.
                    const wire::TypeInfo* info = wire::typeInfo(pc.header.type);
                    refuse = std::string("refused frame: ") + wire::refusalName(r) + " (" +
                             (info ? info->name : "type " + std::to_string(pc.header.type)) +
                             (r == wire::Refusal::WrongSide ? " is not accepted on the public port" : "") + ")";
                    ++ps_.refused_frames;
                } else if (c.frames < 1) {
                    refuse = "rate limit: at most " + std::to_string(param(Param::PublicMessagesPerSecond)) +
                             " frames per second per client (parameter 74)";
                    code = wire::ResultCode::Busy;
                    ++ps_.rate_limited;
                } else {
                    c.frames -= 1;
                }
                if (!refuse.empty()) {
                    result(pc, Hash256{}, code, refuse);
                    violation(pc.ip, refuse, now);
                    if (pc.dead) return;
                    pc.head_got = 0;
                    pc.skip = pc.header.body_bytes;
                    continue;
                }
                pc.body.assign(pc.header.body_bytes, 0);
                pc.body_got = 0;
            }
            if (pc.body_got < pc.body.size()) {
                const std::size_t take = std::min(pc.body.size() - pc.body_got, got - at);
                std::memcpy(pc.body.data() + pc.body_got, buffer + at, take);
                pc.body_got += take;
                at += take;
            }
            if (pc.body_got == pc.body.size()) {
                onPublicFrame(pc, c, now);
                pc.head_got = 0;
                pc.body.clear();
                pc.body_got = 0;
            }
        }
    }
}

void Daemon::onPublicFrame(PublicConn& pc, Client& c, std::uint64_t now) {
    wire::Message m;
    std::string error;
    const Hash256 h = sha3(pc.body);
    const wire::Refusal r = wire::decodeBody(pc.header, pc.body, public_context_, m, error);
    if (r != wire::Refusal::None) {
        ++ps_.refused_frames;
        result(pc, h, wire::ResultCode::Refused, std::string("refused frame: ") + wire::refusalName(r) + " " + error);
        violation(pc.ip, std::string("refused frame: ") + wire::refusalName(r), now);
        return;
    }
    const auto type = static_cast<wire::Type>(pc.header.type);
    if (type == wire::Type::StatusRequest) {
        ++ps_.statuses;
        replyPublic(pc, statusMessage());
        return;
    }
    // Queries answered from state (ACCOUNT, and PUZZLE_PAGE for light mode): through the same queue and budget.
    const bool account = type == wire::Type::AccountRequest || type == wire::Type::AccountPageRequest ||
                         type == wire::Type::PuzzleRequest || type == wire::Type::CashRequest;
    if (!account && !toConsensus(m)) {  // STATUS, SUBMISSION_RESULT, ACCOUNT: replies, not requests
        ++ps_.refused_frames;
        result(pc, h, wire::ResultCode::Refused, std::string(wire::typeInfo(pc.header.type)->name) + " is a reply, not a request");
        violation(pc.ip, "a reply sent as a request", now);
        return;
    }
    // [15]: pending submissions per client, waiting for their check or accepted and still in the mempool.
    if (!account && c.queued + c.pending.size() >= param(Param::PendingPerClient)) {
        ++ps_.pending_limited;
        result(pc, h, wire::ResultCode::Busy,
               "pending submissions per client (parameter 15) reached: " + std::to_string(param(Param::PendingPerClient)));
        violation(pc.ip, "pending submissions over parameter 15", now);
        return;
    }
    if (public_queue_bytes_ + pc.body.size() > config_.public_queue_bytes) {
        ++ps_.busy;
        result(pc, h, wire::ResultCode::Busy, "the validator's public queue is full; try again later");
        return;
    }
    public_queue_bytes_ += pc.body.size();
    ++public_queue_items_;
    if (!account) ++c.queued;
    public_queue_[pc.ip].push_back(Queued{pc.id, pc.ip, pc.header, std::move(pc.body), h, !account});
}

// A refusal an honest client can run into (it raced a decision, or the mempool is full): no violation.
bool Daemon::stale(const consensus::Message& m, const std::string& error) const {
    if (error.rfind("busy", 0) == 0) return true;
    const Engine& e = engine();
    return std::visit(
        [&](const auto& x) -> bool {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_same_v<T, RangeSubmission>)
                return x.anchor != e.tip() || x.end <= e.acceptedFrontier() || x.start > e.acceptedFrontier() + 1 ||
                       error.find("parameter 73") != std::string::npos;
            else if constexpr (std::is_same_v<T, PrimeSubmission>)
                return x.anchor != e.tip() || x.prime <= e.chainFrontier() || x.prime > e.acceptedFrontier() + 1;
            else if constexpr (std::is_same_v<T, Transfer>)
                return x.nonce <= e.nonce(x.sender);
            else if constexpr (std::is_same_v<T, NoteTx> || std::is_same_v<T, BankTx>)
                return x.nonce <= e.nonce(x.signer);
            else if constexpr (std::is_same_v<T, PuzzleTx>)
                return x.kind == PuzzleKind::Commit && x.nonce <= e.nonce(x.solver);
            else if constexpr (std::is_same_v<T, CashSubmission>) {
                if (cashSigned(x.tx.kind) && x.tx.nonce <= e.nonce(x.tx.buyer)) return true;
                // The chain moved on, or the same spend came before: an honest wallet meets these.
                for (const char* why : {"the kind is frozen", "among the last 100", "a note already spent", "already waiting", "the bank is not active",
                                        "the claim is not sealed", "after its seal", "already claimed", "nothing is left", "claims on this kind",
                                        "no cash kind takes claims", "the kind is not closed"})
                    if (error.find(why) != std::string::npos) return true;
                return false;
            }
            else
                return false;
        },
        m);
}

// Accepted submissions go to the other validators once (N1 proposal 3): each validator relays only what
// it accepted from its own public port, never what a peer relayed to it, so with every pair linked one
// hop reaches all. The set of relayed hashes is cleared at every new block.
void Daemon::relay(const consensus::Message& m, const Hash256& h, std::vector<Outgoing>& out) {
    if (engine().height() != relayed_height_ || relayed_.size() >= kRelayRemembered) {
        relayed_.clear();
        relayed_height_ = engine().height();
    }
    if (!relayed_.insert(h).second) {
        ++ps_.relay_skipped;
        return;
    }
    ++ps_.relayed;
    out.push_back({std::nullopt, m});
}

// F9: after every decision the engine has revalidated its mempool; a client's pending submissions are
// those still in it.
void Daemon::releasePending() {
    bool any = false;
    for (const auto& [ip, c] : clients_) any = any || !c.pending.empty();
    if (!any) return;
    const std::set<Hash256> live = engine().mempoolHashes();
    for (auto& [ip, c] : clients_)
        ps_.released += std::erase_if(c.pending, [&](const Hash256& h) { return live.count(h) == 0; });
}

// F13: true when a validator link has bytes waiting (a zero-timeout poll): public work then yields to
// the next loop turn, which serves the links first.
bool Daemon::linksWaiting() const {
    pollfd fds[32];
    nfds_t n = 0;
    for (const auto& l : links_)
        if (!l->dead && l->state == Link::State::Ready && n < 32) fds[n++] = {l->fd, POLLIN, 0};
    return n > 0 && ::poll(fds, n, 0) > 0;
}

// Bounded per turn (F13): at most public_checks_per_turn submissions, for at most public_check_ms,
// never past a due consensus deadline, and never while a validator link has bytes waiting. Addresses
// are served round-robin, so one client's backlog does not delay another's.
void Daemon::processPublic() {
    if (public_queue_items_ == 0) return;
    const std::uint64_t start = nowMs();
    std::vector<Outgoing> out;
    std::size_t checked = 0;
    while (public_queue_items_ > 0) {
        const std::uint64_t now = nowMs();
        if (checked >= config_.public_checks_per_turn) { ++ps_.turns_cut_count; break; }
        if (now - start >= config_.public_check_ms) { ++ps_.turns_cut_time; break; }
        if (const auto d = node_ ? node_->nextDeadline() : std::nullopt; d && *d <= now) { ++ps_.turns_deferred; break; }
        if (checked > 0 && linksWaiting()) { ++ps_.turns_yielded; break; }
        auto it = public_queue_.upper_bound(rr_cursor_);
        if (it == public_queue_.end()) it = public_queue_.begin();
        rr_cursor_ = it->first;
        Queued q = std::move(it->second.front());
        it->second.pop_front();
        if (it->second.empty()) public_queue_.erase(it);
        --public_queue_items_;
        public_queue_bytes_ -= q.body.size();
        const auto cit = clients_.find(q.ip);
        if (q.submission && cit != clients_.end() && cit->second.queued > 0) --cit->second.queued;
        const auto pit = public_.find(q.conn);
        if (pit == public_.end() || pit->second->dead) {  // the client left: its submission is not checked
            ++ps_.dropped_gone;
            continue;
        }
        PublicConn& pc = *pit->second;
        ++checked;
        ++ps_.checked;
        wire::Message m;
        std::string error;
        if (wire::decodeBody(q.header, q.body, public_context_, m, error) != wire::Refusal::None) {  // a limit changed by vote
            result(pc, q.hash, wire::ResultCode::Refused, "refused: " + error);
            continue;
        }
        if (!q.submission) {
            ++ps_.accounts;  // account and puzzle queries
            if (const auto* pq = std::get_if<wire::PuzzleRequest>(&m))
                replyPublic(pc, puzzleOf(pq->after));
            else if (const auto* cq = std::get_if<wire::CashRequest>(&m))
                replyPublic(pc, cashOf(*cq));
            else if (const auto* page = std::get_if<wire::AccountPageRequest>(&m))
                replyPublic(pc, accountOf(page->address, page->after));
            else
                replyPublic(pc, accountOf(std::get<wire::AccountRequest>(m).address, std::nullopt));
            continue;
        }
        if (mode_ == Mode::Follow) {  // A3.2 N4: a follower forwards submissions to its upstream validator
            forward(pc, q);
            continue;
        }
        if (!node_) {
            ++ps_.busy;
            result(pc, q.hash, wire::ResultCode::Busy, "busy: this validator is catching up by block files");
            continue;
        }
        const consensus::Message cm = *toConsensus(m);
        switch (node_->submit(cm, now, out, error)) {
        case Node::Submitted::Accepted:
            ++ps_.accepted;
            if (cit != clients_.end()) {
                // Cash waits without its proof, so mempoolHashes() names it by the transaction alone.
                const auto* cash = std::get_if<CashSubmission>(&cm);
                cit->second.pending.insert(cash ? sha3(primechain::next::encode(cash->tx)) : q.hash);
            }
            relay(cm, q.hash, out);
            result(pc, q.hash, wire::ResultCode::Accepted, "");
            break;
        case Node::Submitted::Duplicate:
            ++ps_.duplicates;
            result(pc, q.hash, wire::ResultCode::Accepted, "already in this validator's mempool");
            break;
        case Node::Submitted::Refused:
            if (stale(cm, error)) {
                ++ps_.stale;
                result(pc, q.hash, error.rfind("busy", 0) == 0 ? wire::ResultCode::Busy : wire::ResultCode::Refused, error);
            } else {
                ++ps_.refused;
                result(pc, q.hash, wire::ResultCode::Refused, error);
                violation(q.ip, "invalid submission: " + error, now);
            }
            break;
        }
    }
    if (checked > 0 && node_) afterEvent(out);  // rule 4: a proposal the checks produced is saved before it leaves
}

// ---------------------------------------------------------------- operator socket

std::string Daemon::statusText() const {
    std::ostringstream s;
    const Engine& e = engine();
    const consensus::InstanceId instance = node_ ? node_->instance() : consensus::InstanceId{e.height() + 1, 0};
    s << "network: " << config_.network_id << "\n"
      << "build: " << buildCommit() << "\n"
      << "genesis: " << hex(genesis_hash_) << "\n"
      << "mode: " << modeName() << "\n"
      << "safety_fault: " << (safety_fault_.empty() ? std::string("none") : safety_fault_) << "\n"
      << "key_id: " << key_id_ << "\n"
      << "validator_index: " << (node_ && node_->selfIndex() ? std::to_string(*node_->selfIndex()) : "none") << "\n"
      << "height: " << e.height() << "\n"
      << "tip: " << hex(e.tip()) << "\n"
      << "state_root: " << hex(e.stateRoot()) << "\n"  // live: with the open block's decided ranges
      << "tip_state_root: " << (e.blocks().empty() ? std::string("?") : hex(e.blocks().back().header.state_root)) << "\n"
      << "cash_verifiers: " << (primechain_next::stark::havePlonky3() ? 2 : 1)
      << " ours_accepted_plonky3_refused=" << e.cashVerifierDisagreements()
      << " plonky3_failed=" << e.cashPlonky3Failures() << "\n"
      << "accepted_frontier: " << e.acceptedFrontier().get_str() << "\n"
      << "validators: " << e.validators().size() << "\n"
      << "instance: " << instance.h << " " << instance.k << "\n"
      << "round: " << (node_ ? node_->round() : 0) << "\n"
      << "decided_since_start: " << decided_ << "\n"
      << "state_writes: " << durable_.writes() << "\n"
      << "state_bytes: " << durable_.stateBytes() << "\n"
      << "refused_frames: " << refused_frames_ << "\n"
      << "refused_handshakes: " << refused_handshakes_ << "\n"
      << "links_up_total: " << links_up_ << "\n"
      << "rss_kb: " << rssKb() << "\n"
      << "rss_anon_kb: " << rssKb("RssAnon:") << "\n"   // the program's own memory
      << "rss_file_kb: " << rssKb("RssFile:") << "\n"   // mapped files (the state store's pages): given back under pressure
      << "peak_rss_kb: " << rssKb("VmHWM:") << "\n"
      << "uptime_ms: " << nowMs() - started_ << "\n"
      << "scrub: " << (config_.scrub_budget_percent ? std::to_string(config_.scrub_budget_percent) + "%" : std::string("off"))
      << " passes=" << e.scrubPosition().passes << " phase=" << int(e.scrubPosition().phase)
      << " last_pass_ms=" << scrub_last_pass_ms_ << " last_pass_height=" << scrub_last_pass_height_
      << " work_ms=" << scrub_work_ms_ << "\n";
    std::size_t ready = 0;
    for (const auto& l : links_) {
        if (l->dead) continue;
        if (l->state == Link::State::Ready) ++ready;
        const char* st = l->state == Link::State::Ready ? "ready" : l->state == Link::State::Handshake ? "handshake" : "connecting";
        s << "link: " << (l->key_id.empty() ? "-" : l->key_id) << " " << l->remote << " " << st
          << (l->dial >= 0 ? " outbound" : " inbound") << " queue=" << l->queue.size() << "/" << l->queued_bytes
          << " in=" << l->frames_in << " out=" << l->frames_out << "\n";
    }
    s << "links_ready: " << ready << "\n";
    // A3.2 N4: catch-up, block files, seals, follower.
    s << catchup_->statusText(nowMs())
      << "catchups: " << catchups_ << "\n"
      << "joins: " << joins_ << "\n"
      << "seals: " << seals_.count() << "\n"
      << "seal_writes: " << seal_writes_ << "\n"
      << "blocks: " << (config_.blocks_listen ? config_.blocks_listen->text() : std::string("off")) << "\n"
      << "blocks_connections_total: " << bs_.connections << "\n"
      << "blocks_refused: " << bs_.refused << "\n"
      << "blocks_requests: " << bs_.requests << "\n"
      << "blocks_statuses: " << bs_.statuses << "\n"
      << "blocks_chunks: " << bs_.chunks << "\n"
      << "blocks_heights: " << bs_.heights << "\n"
      << "blocks_bytes: " << bs_.bytes << "\n"
      << "blocks_violations: " << bs_.violations << "\n"
      << "blocks_backoffs: " << bs_.backoffs << "\n"
      << "blocks_link_chunks: " << bs_.link_chunks << "\n";
    if (mode_ == Mode::Follow)
      s << "upstream: " << (config_.upstream ? config_.upstream->text() : std::string("none")) << " "
        << (up_.fd >= 0 && !up_.connecting ? "connected" : "down") << "\n"
        << "upstream_height: " << (upstream_status_ ? std::to_string(upstream_status_->height) : std::string("?")) << "\n"
        << "forwarded: " << forwarded_total_ << "\n"
        << "forward_results: " << forward_results_ << "\n"
        << "forward_busy: " << forward_busy_ << "\n"
        << "forward_waiting: " << forwarded_.size() << "\n";
    // A3.2 N3: the mempool (F9) and the public port.
    const auto& drops = e.mempoolDrops();
    s << "mempool: " << e.mempoolCount() << "\n"
      << "mempool_dropped: " << drops.total() << "\n"
      << "mempool_dropped_detail: ranges=" << drops.ranges << " primes=" << drops.primes << " transfers=" << drops.transfers
      << " governance=" << drops.governance << " ring_commits=" << drops.ring_commits << " ring_payees=" << drops.ring_payees
      << " ring_reveals=" << drops.ring_reveals << " ring_works=" << drops.ring_works << " notes=" << drops.notes << " banks=" << drops.banks << "\n"
      << "public: " << (config_.public_listen ? config_.public_listen->text() : std::string("off")) << "\n";
    if (config_.public_listen) {
        std::size_t open = 0, pending = 0, backed_off = 0;
        const std::uint64_t now = nowMs();
        for (const auto& [id, pc] : public_) open += pc->dead ? 0 : 1;
        for (const auto& [ip, c] : clients_) {
            pending += c.pending.size();
            backed_off += c.backoff_until > now ? 1 : 0;
        }
        s << "public_connections: " << open << "\n"
          << "public_clients: " << clients_.size() << "\n"
          << "public_backed_off: " << backed_off << "\n"
          << "public_queue: " << public_queue_items_ << "\n"
          << "public_queue_bytes: " << public_queue_bytes_ << "\n"
          << "public_pending: " << pending << "\n"
          << "public_connections_total: " << ps_.connections << "\n"
          << "public_refused_connections: " << ps_.refused_total << "\n"
          << "public_refused_per_ip: " << ps_.refused_per_ip << "\n"
          << "public_refused_backoff: " << ps_.refused_backoff << "\n"
          << "public_closed: " << ps_.closed << "\n"
          << "public_frames: " << ps_.frames << "\n"
          << "public_refused_frames: " << ps_.refused_frames << "\n"
          << "public_rate_limited: " << ps_.rate_limited << "\n"
          << "public_pending_limited: " << ps_.pending_limited << "\n"
          << "public_busy: " << ps_.busy << "\n"
          << "public_violations: " << ps_.violations << "\n"
          << "public_backoffs: " << ps_.backoffs << "\n"
          << "public_checked: " << ps_.checked << "\n"
          << "public_accepted: " << ps_.accepted << "\n"
          << "public_duplicates: " << ps_.duplicates << "\n"
          << "public_refused: " << ps_.refused << "\n"
          << "public_stale: " << ps_.stale << "\n"
          << "public_dropped_gone: " << ps_.dropped_gone << "\n"
          << "public_relayed: " << ps_.relayed << "\n"
          << "public_relay_skipped: " << ps_.relay_skipped << "\n"
          << "public_results: " << ps_.results << "\n"
          << "public_statuses: " << ps_.statuses << "\n"
          << "public_accounts: " << ps_.accounts << "\n"
          << "public_released: " << ps_.released << "\n"
          << "public_turns_cut_count: " << ps_.turns_cut_count << "\n"
          << "public_turns_cut_time: " << ps_.turns_cut_time << "\n"
          << "public_turns_deferred: " << ps_.turns_deferred << "\n"
          << "public_turns_yielded: " << ps_.turns_yielded << "\n";
    }
    if (index_) {  // T1a
        const auto& q = query_.stats();
        s << "index_height: " << index_->height() << "\n"
          << "index_bytes: " << index_->bytes() << "\n"
          << "index_events: " << index_->eventCount() << "\n"
          << "index_memory_bytes: " << index_->memoryBytes() << "\n"
          << "index_ms: " << static_cast<std::uint64_t>(index_s_ * 1000) << "\n"
          << "index_rebuilds: " << index_rebuilds_ << "\n"
          << "index_replayed: " << index_replayed_ << "\n"
          << "index_stopped: " << (index_stopped_.empty() ? std::string("no") : index_stopped_) << "\n"
          << "query_clients: " << query_.clients() << "\n"
          << "query_connections_total: " << q.connections << "\n"
          << "query_refused_connections: " << q.refused_connections << "\n"
          << "query_requests: " << q.requests << "\n"
          << "query_answers: " << q.answers << "\n"
          << "query_refused: " << q.refused << "\n"
          << "query_bad_frames: " << q.bad_frames << "\n"
          << "query_bytes_out: " << q.bytes_out << "\n"
          << "query_answer_ms: " << static_cast<std::uint64_t>(q.answer_ms) << "\n"
          << "query_max_answer_ms: " << static_cast<std::uint64_t>(q.max_answer_ms) << "\n"
          << "query_over_budget_turns: " << q.over_budget_turns << "\n";
    }
    return s.str();
}

// ---------------------------------------------------------------- T1a: the index and the query socket

// Opens the index files before the store. A damaged index is cut back to its last height that is complete
// and checks in every file (Index::open with repair); one that not even that opens is started again empty.
// No height is lost for good: finishIndex indexes whatever is missing.
bool Daemon::prepareIndex(std::string& error) {
    const std::string dir = config_.data_dir + "/index";
    index_ = std::make_unique<Index>();
    std::string why;
    if (index_->open(dir, why)) return true;
    if (why.find("not an index file of version") != std::string::npos) {  // history labels: an older layout
        logLine("index: written in an older layout (" + why + "); building it again from the store");
        std::error_code ec;
        for (const char* name : {"blocks.ix", "txs.ix", "events.ix", "ranges.ix"}) fs::remove(dir + "/" + name, ec);
        if (index_->open(dir, error)) return true;
        error = "index: " + error;
        return false;
    }
    logLine("index: damaged (" + why + "); cutting it back to its last complete height");
    if (index_->open(dir, why, /*repair=*/true)) {
        logLine("index: repaired: " + index_->repaired());
        return true;
    }
    logLine("index: cannot be repaired (" + why + "); starting it again");
    std::error_code ec;
    for (const char* name : {"blocks.ix", "txs.ix", "events.ix", "ranges.ix"}) fs::remove(dir + "/" + name, ec);
    if (!index_->open(dir, error)) {
        error = "index: " + error;
        return false;
    }
    return true;
}

// Engine::open replays the heights after the store's latest snapshot; each one the index lacks next is indexed
// here, from that replay (no extra work but the index's own). Time 0: a height indexed again keeps the local
// time times.ix has for it. Never fails the opening: indexing problems stop indexing only.
bool Daemon::indexReplayed(const Engine& e, const Block& b, const std::optional<RingBatch>& batch) {
    if (!index_ || !index_stopped_.empty() || index_replay_off_) return true;
    const std::uint64_t h = b.header.height;
    std::string why;
    if (index_->height() == 0 && h == 3) {  // a new index on a store without a snapshot: the seeds first
        for (const auto& seed : e.blocks())
            if (seed.header.height <= 2 && seed.header.height == index_->height() + 1 &&
                !index_->add(e, seed, std::nullopt, 0, why)) {
                stopIndexing(why);
                return true;
            }
        index_replay_checked_ = true;  // the seeds are the genesis: nothing to compare
    }
    if (index_->height() + 1 != h) return true;  // held already (finishIndex checks it), or a gap below the snapshot
    if (!index_replay_checked_) {
        // The first height added here must follow the index's last one (an index left from another chain
        // above a fork would otherwise get new heights on top of old ones).
        Index::BlockEntry last;
        if (!index_->entry(index_->height(), last, why) || last.summary.hash != b.header.previous_hash) {
            index_replay_off_ = true;
            return true;
        }
        index_replay_checked_ = true;
    }
    if (!index_->add(e, b, batch, 0, why)) stopIndexing(why);
    else ++index_replayed_;
    return true;
}

// After the store opened: the index is cut back to what the store holds (alignIndex), and the heights it
// still lacks (a gap below the store's snapshot, a new index) are indexed by a scratch replay from genesis
// (extendIndex: the engine keeps no state of earlier heights). A failure there stops indexing, not the
// follower. Then the query socket opens.
bool Daemon::finishIndex(std::string& error) {
    if (index_replayed_ > 0)
        logLine("index: " + std::to_string(index_replayed_) + " heights indexed from the store's replay on opening");
    if (index_stopped_.empty()) {
        std::string why;
        const std::uint64_t before = index_->height();
        if (!alignIndex(*engine_, *index_, why)) {
            logLine("index: cannot check it against the store (" + why + "); indexing it again from height 0");
            if (!index_->truncate(0, why)) stopIndexing("cannot cut the index back: " + why);
        } else if (index_->height() != before) {
            logLine("index: cut back from height " + std::to_string(before) + " to " + std::to_string(index_->height()) +
                    " (the store is lower, or holds other blocks above it)");
        }
    }
    if (index_stopped_.empty() && index_->height() < engine_->height()) {
        logLine("index: at height " + std::to_string(index_->height()) + ", the store at " + std::to_string(engine_->height()) +
                "; indexing the missing heights (a replay from genesis on a scratch engine)");
        const double t0 = static_cast<double>(nowMs());
        std::string why;
        ++index_rebuilds_;
        if (!extendIndex(*engine_, genesis_.genesis, *index_, config_.data_dir + "/index.rebuild",
                         [](const std::string& t) { logLine(t); }, why))
            stopIndexing("cannot index the missing heights: " + why);
        else
            logLine("index: at height " + std::to_string(index_->height()) + " in " +
                    std::to_string(static_cast<std::uint64_t>(static_cast<double>(nowMs()) - t0)) + " ms");
    }
    if (!query_.open(config_.data_dir + "/query.sock", config_.network_id, error)) return false;
    return true;
}

// A height was applied (catch-up, follow): it is indexed before the next one is applied.
// T1b: the observer key (a plain key file: the observer runs unattended, like a validator's consensus key)
// and the last height already in checkpoints.log, so a restart never signs a height twice.
bool Daemon::openObserver(std::string& error) {
    KeyPair key;
    if (!readKeyFile(config_.observer_key, key, error)) {
        error = "observer_key " + config_.observer_key + ": " + error;
        return false;
    }
    if (isRetiredHybridKey(key.public_key)) { error = "observer_key " + config_.observer_key + ": " + kRetiredKeyText; return false; }
    observer_ = key;
    OPENSSL_cleanse(key.secret_key.data(), key.secret_key.size());
    // The last complete line gives the last height signed. A torn last line (a crash between write and
    // fsync) is cut off; a bad line before it is damage the operator must look at.
    const std::string path = config_.data_dir + "/checkpoints.log";
    std::string text;
    if (std::ifstream in(path, std::ios::binary); in) text.assign(std::istreambuf_iterator<char>(in), {});
    std::size_t at = 0, good_end = 0;
    while (at < text.size()) {
        const std::size_t nl = text.find('\n', at);
        const std::string line = text.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
        Checkpoint c;
        std::string why;
        if (!line.empty()) {
            if (nl == std::string::npos || !parseCheckpointLine(line, c, why)) {
                if (nl != std::string::npos && nl + 1 < text.size()) {
                    error = path + ": a line before the last does not parse (" + why + "); move the file aside";
                    return false;
                }
                logLine("checkpoints.log: cutting off a torn last line (" + (why.empty() ? std::string("no newline") : why) + ")");
                if (::truncate(path.c_str(), static_cast<off_t>(good_end)) != 0) {
                    error = path + ": cannot cut off the torn last line: " + std::strerror(errno);
                    return false;
                }
                break;
            }
            checkpoint_last_ = c.height;
            checkpoint_json_ = "{\"height\":" + std::to_string(c.height) + ",\"block_hash\":\"" + hex(c.block_hash) +
                               "\",\"state_root\":\"" + hex(c.state_root) + "\",\"observer\":\"" + checkpointObserver(c) +
                               "\",\"time\":" + std::to_string(c.time) + ",\"log\":\"checkpoints.log\"}";
        }
        if (nl == std::string::npos) break;
        at = nl + 1;
        good_end = at;
    }
    logLine("observer " + addressOfKey(key.public_key) + " checkpoint_every=" + std::to_string(config_.checkpoint_every) +
            " last_checkpoint=" + std::to_string(checkpoint_last_));
    return true;
}

// Every checkpoint_every-th height applied by this follower (verified: catch-up checks each block and its
// seal before applying it) is signed and appended to checkpoints.log (0644: observers publish it).
void Daemon::checkpoint(const Block& block) {
    const std::uint64_t h = block.header.height;
    if (!observer_ || h % config_.checkpoint_every != 0 || h <= checkpoint_last_) return;
    Checkpoint c;
    c.network_id = config_.network_id;
    c.height = h;
    c.block_hash = blockHash(block.header);
    c.state_root = block.header.state_root;
    c.time = static_cast<std::uint64_t>(std::time(nullptr));
    c.public_key = observer_->public_key;
    std::string error;
    auto sig = signWithKey(observer_->secret_key, checkpointSigningPayload(c), error);
    if (!sig) {
        logLine("checkpoint: cannot sign height " + std::to_string(h) + ": " + error);
        return;
    }
    c.signature = *sig;
    const std::string line = checkpointLine(c) + "\n";
    const std::string path = config_.data_dir + "/checkpoints.log";
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    const bool ok = fd >= 0 && ::write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size()) && ::fsync(fd) == 0;
    if (fd >= 0) ::close(fd);
    if (!ok) {
        logLine("checkpoint: cannot write " + path + ": " + std::strerror(errno));
        return;
    }
    checkpoint_last_ = h;
    ++checkpoints_signed_;
    checkpoint_json_ = "{\"height\":" + std::to_string(h) + ",\"block_hash\":\"" + hex(c.block_hash) + "\",\"state_root\":\"" +
                       hex(c.state_root) + "\",\"observer\":\"" + checkpointObserver(c) + "\",\"time\":" + std::to_string(c.time) +
                       ",\"log\":\"checkpoints.log\"}";
}

void Daemon::onApplied(const Block& block, const std::optional<RingBatch>& batch) {
    if (observer_) checkpoint(block);
    if (!index_ || !index_stopped_.empty()) return;
    timespec t0{}, t1{};
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    timespec wall{};
    ::clock_gettime(CLOCK_REALTIME, &wall);
    std::string error;
    if (!index_->add(engine(), block, batch, static_cast<std::uint64_t>(wall.tv_sec), error)) stopIndexing(error);
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    index_s_ += static_cast<double>(t1.tv_sec - t0.tv_sec) + static_cast<double>(t1.tv_nsec - t0.tv_nsec) / 1e9;
}

// A mismatch between the events and the ledger is a bug: indexing stops, loudly, and the follower goes on
// following (its verified copy is not affected); queries are still answered, from the index as it is.
void Daemon::stopIndexing(const std::string& why) {
    index_stopped_ = why;
    logLine("INDEX STOPPED at height " + std::to_string(index_ ? index_->height() : 0) + ": " + why +
            " (a bug: the follower keeps following; `primechain-next-validator reindex` rebuilds the index once fixed)");
}

// T1b: reads a bounded number of indexed heights per turn (2,000: a few ms), then rewrites the file when
// caught up: after new heights at most every 5 s, and every 60 s regardless (the hour and day windows move).
void Daemon::statusFileTick(std::uint64_t now) {
    if (!index_ || !index_stopped_.empty()) return;
    const std::uint64_t wall = static_cast<std::uint64_t>(std::time(nullptr));
    std::string error;
    const std::uint64_t best = catchup_->bestPeerHeight();
    const bool live = catchup_->caughtUp() && best > 0 && engine().height() + config_.catchup_gap >= best;
    if (live && status_live_from_ == UINT64_MAX) status_live_from_ = engine().height();
    if (!status_->advance(*index_, wall, status_run_start_, status_live_from_, 2000, error)) {
        if (error != status_error_) logLine("status file: cannot read the index: " + error);
        status_error_ = error;
        return;
    }
    if (!status_->caughtUp(*index_)) return;
    const bool fresh = status_written_height_ != index_->height();
    if (now - status_written_ms_ < (fresh ? 5000u : 60000u) && status_written_ms_ != 0) return;
    StatusInputs in;
    in.network_id = config_.network_id;
    in.status = statusMessage();
    in.block_peers = catchup_->peerCount();
    in.block_peers_in_step = catchup_->peersInStep(std::max<std::uint64_t>(1, config_.catchup_gap));
    in.now = wall;
    in.syncing = !live;
    in.checkpoint_json = checkpoint_json_;
    if (!replaceFile(config_.status_json, status_->json(engine(), in), 0644, error)) {
        if (error != status_error_) logLine("status file: " + error);
        status_error_ = error;
        status_written_ms_ = now;  // retried in 60 s (the height is not marked written)
        return;
    }
    status_error_.clear();
    status_written_ms_ = now;
    status_written_height_ = index_->height();
}

QueryEnv Daemon::queryEnv() const {
    QueryEnv env;
    env.index = index_.get();
    env.engine = &engine();
    env.status = [this]() { return statusMessage(); };
    env.stopped = index_stopped_;
    return env;
}

void Daemon::serveControl(ControlClient& c) {
    char buffer[512];
    for (;;) {
        const ssize_t n = ::recv(c.fd, buffer, sizeof buffer, 0);
        if (n > 0) {
            c.in.append(buffer, static_cast<std::size_t>(n));
            if (c.in.size() > 4096) break;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && c.in.find('\n') == std::string::npos) return;
        break;
    }
    const std::string command = c.in.substr(0, c.in.find('\n'));
    std::string reply;
    if (command == "status") reply = statusText();
    else if (command == "stop") {
        reply = "stopping\n";
        stop_ = true;
        logLine("stop requested on the operator socket");
    } else reply = "error: unknown command '" + command + "' (status, stop)\n";
    // Replies are small; the client is local and waiting. A short blocking write is fine here.
    const int flags = ::fcntl(c.fd, F_GETFL, 0);
    ::fcntl(c.fd, F_SETFL, flags & ~O_NONBLOCK);
    timeval tv{1, 0};
    ::setsockopt(c.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    std::size_t done = 0;
    while (done < reply.size()) {
        const ssize_t n = ::send(c.fd, reply.data() + done, reply.size() - done, MSG_NOSIGNAL);
        if (n <= 0) break;
        done += static_cast<std::size_t>(n);
    }
    ::close(c.fd);
    c.fd = -1;
}

// ---------------------------------------------------------------- the background scrub

// State store design section 10: one slice of at most 10 ms, then a pause so the scrub uses at most
// scrub_budget_percent of one core. Not when a consensus deadline is less than 200 ms away (a slice on a
// cold disk can take longer than its budget: up to 181 ms measured on the 1M-block data). Damage stops
// the validator (fail-stop, as D19): a marker in the state directory keeps it from starting on that state.
void Daemon::scrubTick(std::uint64_t now) {
    if (node_)
        if (const auto d = node_->nextDeadline(); d && *d <= now + 200) {
            scrub_next_ = *d + 1;  // after the deadline is served
            return;
        }
    constexpr std::uint64_t kSliceMs = 10;
    Engine& e = engine();
    if (scrub_pass_started_ == 0) scrub_pass_started_ = now;
    bool pass_done = false;
    std::string error;
    const bool ok = e.scrubStep(kSliceMs, pass_done, error);
    const std::uint64_t used = nowMs() - now;
    scrub_work_ms_ += used;
    if (!ok) {
        const std::string what = "phase " + std::to_string(e.scrubPosition().phase) + ": " + error;
        std::ofstream(damageMarker(chain_dir_)) << what << "\n";
        throw std::runtime_error("state store scrub found damage at height " + std::to_string(e.height()) + ": " + what + kRebuild);
    }
    if (pass_done) {
        scrub_last_pass_ms_ = now - scrub_pass_started_;
        scrub_last_pass_height_ = e.height();
        scrub_pass_started_ = 0;
        // A young chain is checked in seconds: log a pass only when it was long, or every 1,000th.
        if (scrub_last_pass_ms_ >= 600000 || e.scrubPosition().passes % 1000 == 0)
        logLine("state store scrub pass " + std::to_string(e.scrubPosition().passes) + " done at height " +
                std::to_string(e.height()) + " in " + std::to_string(scrub_last_pass_ms_ / 1000) + " s (" +
                std::to_string(scrub_work_ms_) + " ms of work since start)");
    }
    const std::uint64_t pct = config_.scrub_budget_percent;
    scrub_next_ = nowMs() + std::max<std::uint64_t>(used, 1) * (100 - pct) / pct;
}

// ---------------------------------------------------------------- the loop

void Daemon::loop() {
    std::vector<pollfd> fds;
    std::vector<Link*> polled;
    while (!stop_ && !g_signal) {
        std::uint64_t now = nowMs();
        if (node_) {
            if (const auto d = node_->nextDeadline(); d && *d <= now) {
                std::vector<Outgoing> out;
                node_->tick(now, out);
                afterEvent(out);
            }
            if (config_.dev_miner && now >= next_mine_) mine(now);
        }
        if (config_.scrub_budget_percent > 0 && now >= scrub_next_) scrubTick(now);
        // A3.2 N4: a validator in consensus watches its block peers' heights; one catching up joins once
        // nobody is ahead; a follower keeps its upstream connection.
        if (mode_ == Mode::Consensus) watchPeers(now);
        else if (mode_ == Mode::CatchUp) tryJoin(now);
        if (stop_) break;
        if (mode_ == Mode::Follow) {
            upstreamTick(now);
            expireForwarded(now);
            if (status_) statusFileTick(now);
        }
        for (std::size_t i = 0; i < dials_.size(); ++i)
            // One link per pair of validators: the one with the smaller key ID dials (the other accepts).
            if (!dials_[i].active && now >= dials_[i].next_attempt && key_id_ < dials_[i].peer.key_id) startDial(i, now);
        for (auto& l : links_) {
            if (l->dead) continue;
            if (l->state != Link::State::Ready && now - l->opened > kHandshakeTimeoutMs) closeLink(*l, "handshake timed out");
            else if (!l->queue.empty() && now - l->stall_since > kSendStallMs) closeLink(*l, "send stalled");
        }
        std::erase_if(links_, [](const auto& l) { return l->dead; });
        // A3.2 N3: public connections that stay silent are closed; idle clients are forgotten once any
        // back-off and the memory of their violations ([79] seconds) are over.
        for (auto& [id, pc] : public_)
            if (!pc->dead && now > pc->last_read && now - pc->last_read > config_.public_idle_ms) closePublic(*pc, "idle");
        std::erase_if(public_, [](const auto& entry) { return entry.second->dead; });
        for (auto& [id, bc] : blocks_)
            if (!bc->dead && !bc->request && bc->out.empty() && now > bc->last_read && now - bc->last_read > config_.blocks_idle_ms)
                closeBlocks(*bc, "idle");
        std::erase_if(blocks_, [](const auto& entry) { return entry.second->dead; });
        {
            const std::uint64_t memory = 1000 * param(Param::PublicBackoffSeconds);
            auto forget = [&](const auto& entry) {
                const Client& c = entry.second;
                return c.connections == 0 && c.queued == 0 && c.pending.empty() && c.backoff_until <= now &&
                       now >= c.last_violation && now - c.last_violation > memory;
            };
            if (config_.public_listen) std::erase_if(clients_, forget);
            std::erase_if(block_clients_, forget);
        }
        std::erase_if(control_clients_, [&](const ControlClient& c) {
            if (c.fd >= 0 && now - c.opened > 2000) ::close(c.fd);
            return c.fd < 0 || now - c.opened > 2000;
        });

        std::uint64_t wake = now + 500;
        if (node_)
            if (const auto d = node_->nextDeadline()) wake = std::min(wake, *d);
        if (public_queue_items_ > 0) wake = now;  // submissions wait for their check
        if (config_.dev_miner && node_) wake = std::min(wake, next_mine_);
        if (config_.scrub_budget_percent > 0) wake = std::min(wake, std::max(scrub_next_, now));
        for (const auto& d : dials_)
            if (!d.active && key_id_ < d.peer.key_id) wake = std::min(wake, d.next_attempt);
        for (const auto& [id, bc] : blocks_)
            if (!bc->dead && bc->request && bc->out.empty()) wake = now;  // requests wait to be served
        if (mode_ == Mode::Follow && config_.upstream) wake = std::min(wake, up_.fd < 0 ? up_.next_attempt : now + 250);
        if (index_ && query_.waiting()) wake = now;  // T1a: requests wait for their answer
        fds.clear();
        polled.clear();
        fds.push_back({listen_fd_, POLLIN, 0});  // -1 for a follower: poll ignores it
        fds.push_back({control_fd_, POLLIN, 0});
        for (const auto& c : control_clients_) fds.push_back({c.fd, POLLIN, 0});
        const std::size_t first_link = fds.size();
        for (auto& l : links_) {
            short events = POLLIN;
            if (l->state == Link::State::Connecting || !l->queue.empty()) events |= POLLOUT;
            fds.push_back({l->fd, events, 0});
            polled.push_back(l.get());
        }
        // A3.2 N4: the catch-up session, the follower's upstream, the block-file port.
        const std::size_t first_catchup = fds.size();
        catchup_->poll(fds, now, wake);
        const std::size_t end_catchup = fds.size();
        const std::size_t up_index = fds.size();
        if (up_.fd >= 0) fds.push_back({up_.fd, static_cast<short>(POLLIN | (up_.connecting || !up_.out.empty() ? POLLOUT : 0)), 0});
        const std::size_t first_blocks = fds.size();
        std::vector<BlockConn*> blocks_polled;
        if (blocks_fd_ >= 0) {
            fds.push_back({blocks_fd_, POLLIN, 0});
            for (auto& [id, bc] : blocks_) {
                short events = 0;
                if (!bc->request && bc->out.empty()) events |= POLLIN;
                if (!bc->out.empty()) events |= POLLOUT;
                fds.push_back({bc->fd, events, 0});
                blocks_polled.push_back(bc.get());
            }
        }
        // T1a: the query socket (local; answered after catch-up has applied this turn's heights).
        const std::size_t first_query = fds.size();
        if (index_) query_.poll(fds);
        // The public port after everything else (F13): its listener, then its connections. A client
        // whose byte bucket is empty is not polled for input until it refills.
        const std::size_t first_public = fds.size();
        std::vector<PublicConn*> public_polled;
        if (public_fd_ >= 0) {
            fds.push_back({public_fd_, POLLIN, 0});
            for (auto& [id, pc] : public_) {
                Client& c = clients_[pc->ip];
                refill(c, now);
                short events = 0;
                if (c.bytes >= 1) events |= POLLIN;
                else wake = std::min(wake, now + 20);
                if (!pc->queue.empty()) events |= POLLOUT;
                fds.push_back({pc->fd, events, 0});
                public_polled.push_back(pc.get());
            }
        }
        const int timeout = wake > now ? static_cast<int>(wake - now) : 0;
        const int rc = ::poll(fds.data(), fds.size(), timeout);
        if (rc < 0 && errno != EINTR) throw std::runtime_error(std::string("poll: ") + std::strerror(errno));
        now = nowMs();
        if (rc > 0) {
            if (fds[0].revents & POLLIN) accept(now);
            if (fds[1].revents & POLLIN) {
                for (;;) {
                    const int fd = ::accept4(control_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (fd < 0) break;
                    control_clients_.push_back({fd, "", now});
                }
            }
            for (std::size_t i = 2; i < first_link; ++i)
                if (fds[i].revents)
                    for (auto& c : control_clients_)
                        if (c.fd == fds[i].fd) serveControl(c);
            for (std::size_t i = 0; i < polled.size(); ++i) {
                Link& l = *polled[i];
                const short re = fds[first_link + i].revents;
                if (l.dead || !re) continue;
                if (l.state == Link::State::Connecting) {
                    if (!(re & (POLLOUT | POLLERR | POLLHUP))) continue;
                    int err = 0;
                    socklen_t len = sizeof err;
                    ::getsockopt(l.fd, SOL_SOCKET, SO_ERROR, &err, &len);
                    if (err != 0) {
                        Dial& d = dials_[static_cast<std::size_t>(l.dial)];
                        if (d.failures++ % 20 == 0) logLine("connect " + l.remote + ": " + std::strerror(err));
                        l.dead = true;
                        ::close(l.fd);
                        l.fd = -1;
                        d.active = false;
                        d.next_attempt = now + d.backoff;
                        d.backoff = std::min(d.backoff * 2, kBackoffMaxMs);
                        continue;
                    }
                    l.state = Link::State::Handshake;
                    l.opened = now;
                    sendHello(l);
                    continue;
                }
                if (re & (POLLIN | POLLHUP | POLLERR)) readLink(l, now);
                if (!l.dead && (re & POLLOUT)) flush(l, now);
            }
        }
        if (stop_) break;
        // A3.2 N4: catch-up (verified heights are applied here, at most catchup_apply_ms per turn).
        catchup_->serve(fds, first_catchup, end_catchup, now);
        if (rc > 0 && up_.fd >= 0 && up_index < first_blocks && fds[up_index].fd == up_.fd) {
            const short re = fds[up_index].revents;
            if (up_.connecting && (re & (POLLOUT | POLLERR | POLLHUP))) {
                int err = 0;
                socklen_t len = sizeof err;
                ::getsockopt(up_.fd, SOL_SOCKET, SO_ERROR, &err, &len);
                if (err != 0) closeUpstream(std::string("connect: ") + std::strerror(err), now);
                else {
                    up_.connecting = false;
                    logLine("upstream " + config_.upstream->text() + " connected");
                }
            } else {
                if (re & POLLOUT) flushUpstream(now);
                if (up_.fd >= 0 && (re & (POLLIN | POLLHUP | POLLERR))) readUpstream(now);
            }
        }
        if (index_) query_.serve(fds, first_query, queryEnv(), kQueriesPerTurn, kQueryBudgetMs);
        if (blocks_fd_ >= 0) {
            if (rc > 0) {
                for (std::size_t i = 0; i < blocks_polled.size(); ++i) {
                    BlockConn& bc = *blocks_polled[i];
                    const short re = fds[first_blocks + 1 + i].revents;
                    if (bc.dead || !re) continue;
                    if (re & POLLOUT) flushBlocks(bc);
                    if (!bc.dead && (re & (POLLIN | POLLHUP | POLLERR))) readBlocks(bc, now);
                }
                if (fds[first_blocks].revents & POLLIN) acceptBlocks(now);
            }
            serveBlocks(now);
        }
        if (public_fd_ < 0) continue;
        if (rc <= 0) {
            if (public_queue_items_ > 0) processPublic();  // it stops at a due consensus deadline itself
            continue;
        }
        // Public traffic only once validator links are served, and not at all in a turn where a consensus
        // deadline is already due (it is handled first in the next turn).
        now = nowMs();
        if (node_)
            if (const auto d = node_->nextDeadline(); d && *d <= now) continue;
        for (std::size_t i = 0; i < public_polled.size(); ++i) {
            PublicConn& pc = *public_polled[i];
            if (!pc.dead && (fds[first_public + 1 + i].revents & POLLOUT)) flushPublic(pc);
        }
        // Reads within this turn's budget, starting after the connection served first last time.
        std::size_t budget = config_.public_read_bytes;
        const std::size_t count = public_polled.size();
        std::size_t start = 0;
        for (std::size_t i = 0; i < count; ++i)
            if (public_polled[i]->id > read_cursor_) { start = i; break; }
        for (std::size_t k = 0; k < count && budget > 0; ++k) {
            const std::size_t i = (start + k) % count;
            PublicConn& pc = *public_polled[i];
            if (pc.dead || !(fds[first_public + 1 + i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            if (k > 0 && linksWaiting()) { ++ps_.turns_yielded; break; }  // validator traffic first
            read_cursor_ = pc.id;
            readPublic(pc, now, budget);
        }
        if (fds[first_public].revents & POLLIN) acceptPublic(now);
        processPublic();
    }
}

int Daemon::run() {
    started_ = nowMs();
    std::string error;
    if (!startup(error)) {
        logLine("startup failed: " + error);
        return 1;
    }
    try {
        std::vector<Outgoing> out;
        if (node_) {
            node_->start(nowMs(), out);
            afterEvent(out);
        }
        loop();
        if (node_) saveState();
        if (index_) {
            std::string why;
            if (!index_->sync(why)) logLine("index: " + why);
        }
    } catch (const std::exception& e) {
        logLine(std::string("fatal: ") + e.what());
        return 2;
    }
    logLine("stopped height=" + std::to_string(engine().height()) + " mode=" + modeName() +
            " peak_rss_kb=" + std::to_string(rssKb("VmHWM:")));
    return 0;
}

}  // namespace

int runValidator(const Config& config) {
    std::signal(SIGPIPE, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = onSignal;
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGINT, &sa, nullptr);
    Daemon d(config);
    return d.run();
}

int controlCommand(const Config& config, const std::string& command) {
    const std::string path = config.data_dir + "/control.sock";
    sockaddr_un addr{};
    if (path.size() >= sizeof addr.sun_path) {
        std::cerr << "data directory path too long\n";
        return 1;
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    addr.sun_family = AF_UNIX;
    std::strcpy(addr.sun_path, path.c_str());
    if (fd < 0 || ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        std::cerr << "cannot reach the validator at " << path << ": " << std::strerror(errno) << "\n";
        if (fd >= 0) ::close(fd);
        return 1;
    }
    timeval tv{5, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    const std::string line = command + "\n";
    if (::send(fd, line.data(), line.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(line.size())) {
        std::cerr << "send: " << std::strerror(errno) << "\n";
        ::close(fd);
        return 1;
    }
    ::shutdown(fd, SHUT_WR);
    std::string reply;
    char buffer[4096];
    for (;;) {
        const ssize_t n = ::recv(fd, buffer, sizeof buffer, 0);
        if (n <= 0) break;
        reply.append(buffer, static_cast<std::size_t>(n));
    }
    ::close(fd);
    std::cout << reply;
    return reply.rfind("error:", 0) == 0 || reply.empty() ? 1 : 0;
}

}  // namespace primechain::next::validator
