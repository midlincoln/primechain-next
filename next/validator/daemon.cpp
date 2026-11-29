// A3.2 N2: the validator node process. See daemon.hpp and docs/validator-program.md.
//
// One thread. Every event (a frame from a peer, a deadline, a dev-miner tick) is handed to the
// consensus Node; the Node's durable state is then written and flushed (DurableFile::save) before any
// message it produced is queued for a peer (rule 4). The Node also saves from its before-decide hook,
// so the Store never runs ahead of the saved state.
#include "daemon.hpp"

#include "primechain/crypto/signature.hpp"
#include "primechain_next/durable_file.hpp"
#include "primechain_next/merkle.hpp"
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
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sstream>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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

// ---------------------------------------------------------------- the dev miner's arithmetic (small numbers)

std::uint64_t smallestFactor(std::uint64_t n) {
    for (std::uint64_t d = 2; d * d <= n; ++d)
        if (n % d == 0) return d;
    return n;
}
bool isPrime(std::uint64_t n) { return n >= 2 && smallestFactor(n) == n; }
std::uint64_t nextPrime(std::uint64_t n) {
    do ++n;
    while (!isPrime(n));
    return n;
}
std::uint64_t primitiveRoot(std::uint64_t p) {
    std::vector<std::uint64_t> qs;
    for (std::uint64_t m = p - 1, d = 2; m > 1; ++d)
        if (m % d == 0) {
            qs.push_back(d);
            while (m % d == 0) m /= d;
        }
    for (std::uint64_t a = 2;; ++a) {
        bool ok = true;
        for (auto q : qs) {
            Integer r;
            mpz_powm_ui(r.get_mpz_t(), Integer(a).get_mpz_t(), (p - 1) / q, Integer(p).get_mpz_t());
            if (r == 1) { ok = false; break; }
        }
        if (ok) return a;
    }
}

// ---------------------------------------------------------------- message conversion

std::optional<consensus::Message> toConsensus(const wire::Message& m) {
    return std::visit(
        [](const auto& x) -> std::optional<consensus::Message> {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_constructible_v<consensus::Message, T> &&
                          !std::is_same_v<T, wire::Hello> && !std::is_same_v<T, wire::Auth>)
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
    std::string statusText() const;
    std::optional<std::uint32_t> validatorIndex(const Bytes& key) const;
    Link* readyLink(std::uint32_t index);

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
    std::optional<consensus::InstanceId> logged_;
    std::uint64_t decided_{0}, refused_frames_{0}, refused_handshakes_{0}, links_up_{0};
    std::uint64_t started_{0};
    // dev miner
    std::uint64_t next_mine_{0};
    std::pair<Hash256, std::string> mine_key_{};
    std::optional<consensus::Message> submission_;
};

Daemon::~Daemon() {
    for (auto& l : links_)
        if (l->fd >= 0) ::close(l->fd);
    for (auto& c : control_clients_)
        if (c.fd >= 0) ::close(c.fd);
    if (listen_fd_ >= 0) ::close(listen_fd_);
    if (control_fd_ >= 0) {
        ::close(control_fd_);
        ::unlink(control_path_.c_str());
    }
    if (lock_fd_ >= 0) ::close(lock_fd_);
}

std::optional<std::uint32_t> Daemon::validatorIndex(const Bytes& key) const {
    const auto& set = node_->engine().validators();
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
    try {
        genesis_hash_ = genesisHash(policy_, genesis_.genesis);
    } catch (const std::exception& e) {
        error = std::string("invalid genesis: ") + e.what();
        return false;
    }
    if (!readKeyFile(config_.data_dir + "/consensus.key", key_, error)) return false;
    key_id_ = keyId(key_.public_key);
    if (config_.dev_miner && !readKeyFile(config_.data_dir + "/miner.key", miner_, error)) return false;
    for (const auto& p : config_.peers) dials_.push_back({p});

    // Ports before the (possibly long) restore: a taken port fails at once.
    if (!openListen(error) || !openControl(error)) return false;

    const std::string chain = config_.data_dir + "/chain";
    std::error_code ec;
    const bool had_chain = fs::exists(chain + "/blocks.dat", ec);
    bool found = false;
    if (!fs::exists(chain, ec) && !fs::create_directory(chain, ec)) { error = "cannot create " + chain; return false; }
    if (!durable_.open(chain, config_.network_id, found, error)) return false;
    if (found && !had_chain) {
        error = "consensus state in " + chain + " but no block file (blocks.dat): refusing to start";
        return false;
    }
    auto engine = Engine::open(chain, policy_, genesis_.genesis, error);
    if (!engine) { error = "cannot open the chain store: " + error; return false; }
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
        } else {
            node_.emplace(key_.public_key, key_.secret_key, std::move(*engine), crypto_);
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
    logLine(std::string("start build=") + buildCommit() + " network=" + config_.network_id + " genesis=" + hex(genesis_hash_) +
            " key=" + key_id_ + " index=" + std::to_string(*node_->selfIndex()) + " listen=" + config_.listen.text() +
            " height=" + std::to_string(node_->engine().height()) + " instance=(" + std::to_string(node_->instance().h) + "," +
            std::to_string(node_->instance().k) + ")" + (found ? " restored" : " new"));
    return true;
}

// ---------------------------------------------------------------- state, decisions, context

void Daemon::saveState() {
    std::string error;
    if (!durable_.save(node_->durable(), error)) throw std::runtime_error("cannot save the consensus state: " + error);
}

void Daemon::refreshContext() {
    const std::uint64_t next = node_->engine().height() + 1;
    if (next == context_height_) return;
    context_ = wire::makeContext(config_.network_id, wire::kValidatorLink, node_->engine().parameters(), next);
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
    }
}

// Rule 4: the state is on disk before anything the event produced leaves.
void Daemon::afterEvent(std::vector<Outgoing>& out) {
    saveState();
    logDecisions();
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
        wire::Status s;
        s.genesis = genesis_hash_;
        s.height = node_->engine().height();
        s.tip = node_->engine().tip();
        s.instance = node_->instance();
        s.round = node_->round();
        s.build = std::string(buildCommit()).substr(0, 64);
        Bytes frame;
        std::string error;
        if (wire::encodeFrame(s, context_, frame, error)) enqueue(link, frame);
        return !link.dead;
    }
    const auto m = toConsensus(message);
    if (!m) return true;  // BLOCKS_REQUEST / BLOCKS_CHUNK (N4), STATUS, results: not handled on links yet
    std::vector<Outgoing> out;
    node_->receive(*m, *index, now, out);
    afterEvent(out);
    return !link.dead;
}

// ---------------------------------------------------------------- dev miner (test networks only)

void Daemon::mine(std::uint64_t now) {
    next_mine_ = now + config_.dev_miner_period_ms;
    const Engine& e = node_->engine();
    const std::uint64_t accepted = e.acceptedFrontier().get_ui();
    const std::pair<Hash256, std::string> key{e.tip(), e.acceptedFrontier().get_str()};
    if (key != mine_key_ || !submission_) {
        mine_key_ = key;
        const std::uint64_t p = nextPrime(e.chainFrontier().get_ui());
        const Address provider = primechain::crypto::addressFromProtocolPublicKey(miner_.public_key);
        std::string error;
        if (accepted + 1 == p) {
            PrimeSubmission s;
            s.network_id = config_.network_id;
            s.anchor = e.tip();
            s.prime = p;
            s.witness = primitiveRoot(p);
            s.provider = provider;
            s.public_key = miner_.public_key;
            auto sig = primechain::crypto::signProtocolMessage(miner_.secret_key, primeSigningPayload(s), error);
            if (!sig) { logLine("dev miner: " + error); return; }
            s.signature = *sig;
            submission_ = s;
        } else {
            RangeSubmission r;
            r.network_id = config_.network_id;
            r.anchor = e.tip();
            r.start = accepted + 1;
            r.end = std::min(p - 1, accepted + config_.dev_miner_chunk);
            for (std::uint64_t n = accepted + 1; n <= r.end.get_ui(); ++n) r.divisors.emplace_back(smallestFactor(n));
            r.provider = provider;
            r.public_key = miner_.public_key;
            auto sig = primechain::crypto::signProtocolMessage(miner_.secret_key, rangeSigningPayload(r), error);
            if (!sig) { logLine("dev miner: " + error); return; }
            r.signature = *sig;
            submission_ = r;
        }
    }
    std::vector<Outgoing> out;
    node_->receive(*submission_, kLocalSource, now, out);
    out.push_back({std::nullopt, *submission_});  // relayed to the other validators (submissions are V and P)
    afterEvent(out);
}

// ---------------------------------------------------------------- operator socket

std::string Daemon::statusText() const {
    std::ostringstream s;
    const Engine& e = node_->engine();
    s << "network: " << config_.network_id << "\n"
      << "build: " << buildCommit() << "\n"
      << "genesis: " << hex(genesis_hash_) << "\n"
      << "key_id: " << key_id_ << "\n"
      << "validator_index: " << (node_->selfIndex() ? std::to_string(*node_->selfIndex()) : "none") << "\n"
      << "height: " << e.height() << "\n"
      << "tip: " << hex(e.tip()) << "\n"
      << "accepted_frontier: " << e.acceptedFrontier().get_str() << "\n"
      << "instance: " << node_->instance().h << " " << node_->instance().k << "\n"
      << "round: " << node_->round() << "\n"
      << "decided_since_start: " << decided_ << "\n"
      << "state_writes: " << durable_.writes() << "\n"
      << "state_bytes: " << durable_.stateBytes() << "\n"
      << "refused_frames: " << refused_frames_ << "\n"
      << "refused_handshakes: " << refused_handshakes_ << "\n"
      << "links_up_total: " << links_up_ << "\n"
      << "rss_kb: " << rssKb() << "\n"
      << "peak_rss_kb: " << rssKb("VmHWM:") << "\n"
      << "uptime_ms: " << nowMs() - started_ << "\n";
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
    return s.str();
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

// ---------------------------------------------------------------- the loop

void Daemon::loop() {
    std::vector<pollfd> fds;
    std::vector<Link*> polled;
    while (!stop_ && !g_signal) {
        std::uint64_t now = nowMs();
        if (const auto d = node_->nextDeadline(); d && *d <= now) {
            std::vector<Outgoing> out;
            node_->tick(now, out);
            afterEvent(out);
        }
        if (config_.dev_miner && now >= next_mine_) mine(now);
        for (std::size_t i = 0; i < dials_.size(); ++i)
            // One link per pair of validators: the one with the smaller key ID dials (the other accepts).
            if (!dials_[i].active && now >= dials_[i].next_attempt && key_id_ < dials_[i].peer.key_id) startDial(i, now);
        for (auto& l : links_) {
            if (l->dead) continue;
            if (l->state != Link::State::Ready && now - l->opened > kHandshakeTimeoutMs) closeLink(*l, "handshake timed out");
            else if (!l->queue.empty() && now - l->stall_since > kSendStallMs) closeLink(*l, "send stalled");
        }
        std::erase_if(links_, [](const auto& l) { return l->dead; });
        std::erase_if(control_clients_, [&](const ControlClient& c) {
            if (c.fd >= 0 && now - c.opened > 2000) ::close(c.fd);
            return c.fd < 0 || now - c.opened > 2000;
        });

        std::uint64_t wake = now + 500;
        if (const auto d = node_->nextDeadline()) wake = std::min(wake, *d);
        if (config_.dev_miner) wake = std::min(wake, next_mine_);
        for (const auto& d : dials_)
            if (!d.active && key_id_ < d.peer.key_id) wake = std::min(wake, d.next_attempt);
        fds.clear();
        polled.clear();
        fds.push_back({listen_fd_, POLLIN, 0});
        fds.push_back({control_fd_, POLLIN, 0});
        for (const auto& c : control_clients_) fds.push_back({c.fd, POLLIN, 0});
        const std::size_t first_link = fds.size();
        for (auto& l : links_) {
            short events = POLLIN;
            if (l->state == Link::State::Connecting || !l->queue.empty()) events |= POLLOUT;
            fds.push_back({l->fd, events, 0});
            polled.push_back(l.get());
        }
        const int timeout = wake > now ? static_cast<int>(wake - now) : 0;
        const int rc = ::poll(fds.data(), fds.size(), timeout);
        if (rc < 0 && errno != EINTR) throw std::runtime_error(std::string("poll: ") + std::strerror(errno));
        if (rc <= 0) continue;
        now = nowMs();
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
        node_->start(nowMs(), out);
        afterEvent(out);
        loop();
        saveState();
    } catch (const std::exception& e) {
        logLine(std::string("fatal: ") + e.what());
        return 2;
    }
    logLine("stopped height=" + std::to_string(node_->engine().height()) + " peak_rss_kb=" + std::to_string(rssKb("VmHWM:")));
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
