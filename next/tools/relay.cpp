// A3.2 N5: primechain-next-relay, the local testnet's fault relay (docs/local-testnet.md).
//
// It sits between validators on one machine: every validator's `peer` (and `block_peer`) address points
// at one of the relay's routes, and the relay forwards to the real port. Per directed pair of nodes it
// can drop, delay, duplicate and reorder frames, and it can split the nodes into groups (a partition),
// all changed at runtime over a local control socket. It does not decode anything: on "frame" routes
// (validator links) it only reads the 4-byte length of each frame (wire-format.md) so that it can act
// on whole frames, and the type byte so that it never drops or duplicates the handshake (HELLO, AUTH);
// "stream" routes (block files) forward bytes and can only be cut.
//
// Test tool only: it binds 127.0.0.1, refuses v1's ports (8339-8341) and Next's real ports (9339-9341).
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
std::int64_t nowMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count(); }

void logLine(const std::string& text) {
    const std::time_t t = std::time(nullptr);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
    std::cerr << stamp << " " << text << std::endl;
}

volatile std::sig_atomic_t g_stop = 0;
void onSignal(int) { g_stop = 1; }

bool forbiddenPort(int port) { return (port >= 8339 && port <= 8341) || (port >= 9339 && port <= 9341); }

constexpr std::size_t kHeader = 14;                 // length (4), version (1), network tag (8), type (1)
constexpr std::uint32_t kMaxFrame = 128u << 20;     // a frame route refuses anything larger (closes)
constexpr std::size_t kBackpressure = 16u << 20;    // stop reading a side while this much waits to go out
constexpr std::int64_t kReorderHoldMs = 500;        // a held frame goes out after this even without a next one
constexpr std::uint8_t kHello = 5, kAuth = 6;

struct Rule {
    double drop{0}, dup{0}, reorder{0};
    std::int64_t delay{0}, jitter{0};
    std::string text() const {
        std::ostringstream o;
        o << "drop=" << drop << " delay=" << delay << " jitter=" << jitter << " dup=" << dup << " reorder=" << reorder;
        return o.str();
    }
    bool empty() const { return drop == 0 && dup == 0 && reorder == 0 && delay == 0 && jitter == 0; }
};

struct RouteStats {
    std::uint64_t connections{0}, open{0}, refused{0}, cut{0}, frames{0}, bytes{0}, dropped{0}, duplicated{0},
        reordered{0}, blackholed{0}, delayed{0};
};

struct Route {
    int port{0};
    std::string target_host;
    int target_port{0};
    std::string from, to;  // node labels: the side that connects, the side connected to
    bool frames{true};     // "frame" or "stream"
    int listen_fd{-1};
    RouteStats stats;
};

struct Pending {
    std::int64_t release;
    std::string bytes;
};

struct Direction {
    std::string a, b;      // from label, to label
    std::string in;        // bytes read, not yet a whole frame
    std::deque<Pending> scheduled;
    std::optional<Pending> held;  // a frame held back to be reordered after the next one
    std::int64_t last_release{0};
    std::string out;
    std::size_t out_at{0};
    bool eof{false};
    std::size_t waiting() const {
        std::size_t n = out.size() - out_at;
        for (const auto& p : scheduled) n += p.bytes.size();
        if (held) n += held->bytes.size();
        return n;
    }
};

struct Conn {
    std::size_t route;
    int client{-1}, server{-1};
    bool connecting{true};
    Direction up;    // client -> server (from -> to)
    Direction down;  // server -> client (to -> from)
    bool dead{false};
    std::string why;
};

class Relay {
public:
    std::vector<Route> routes;
    std::string control_path;
    std::uint64_t seed{1};

    bool start(std::string& error) {
        rng_.seed(seed);
        for (auto& r : routes) {
            r.listen_fd = listenTcp(r.port, error);
            if (r.listen_fd < 0) return false;
        }
        control_fd_ = listenUnix(control_path, error);
        if (control_fd_ < 0) return false;
        std::ostringstream o;
        o << "relay start routes=" << routes.size() << " control=" << control_path << " seed=" << seed << " pid=" << ::getpid();
        logLine(o.str());
        return true;
    }

    void loop() {
        while (!g_stop) {
            std::vector<pollfd> fds;
            std::vector<std::pair<int, std::size_t>> what;  // kind (0 listen, 1 control, 2 client, 3 server), index
            for (std::size_t i = 0; i < routes.size(); ++i) {
                fds.push_back({routes[i].listen_fd, POLLIN, 0});
                what.push_back({0, i});
            }
            fds.push_back({control_fd_, POLLIN, 0});
            what.push_back({1, 0});
            for (std::size_t i = 0; i < conns_.size(); ++i) {
                Conn& c = *conns_[i];
                short ce = 0, se = 0;
                if (!c.connecting) {
                    if (c.up.waiting() < kBackpressure && !c.up.eof) ce |= POLLIN;
                    if (c.down.waiting() < kBackpressure && !c.down.eof) se |= POLLIN;
                    if (c.down.out.size() > c.down.out_at) ce |= POLLOUT;
                    if (c.up.out.size() > c.up.out_at) se |= POLLOUT;
                } else {
                    se |= POLLOUT;
                }
                fds.push_back({c.client, ce, 0});
                what.push_back({2, i});
                fds.push_back({c.server, se, 0});
                what.push_back({3, i});
            }
            const std::int64_t now = nowMs();
            std::int64_t wake = now + 1000;
            for (const auto& c : conns_)
                for (const Direction* d : {&c->up, &c->down}) {
                    if (!d->scheduled.empty()) wake = std::min(wake, d->scheduled.front().release);
                    if (d->held) wake = std::min(wake, d->held->release);
                }
            const int timeout = static_cast<int>(std::max<std::int64_t>(0, wake - now));
            const int n = ::poll(fds.data(), fds.size(), timeout);
            if (n < 0 && errno != EINTR) {
                logLine(std::string("poll failed: ") + std::strerror(errno));
                return;
            }
            for (std::size_t k = 0; n > 0 && k < fds.size(); ++k) {
                if (!fds[k].revents) continue;
                const auto [kind, i] = what[k];
                if (kind == 0) acceptOn(i);
                else if (kind == 1) control();
                else if (i < conns_.size()) {
                    Conn& c = *conns_[i];
                    if (c.dead) continue;
                    if (kind == 3 && c.connecting) finishConnect(c, fds[k].revents);
                    else if (kind == 2) service(c, fds[k].revents, c.client, c.up, c.down);
                    else service(c, fds[k].revents, c.server, c.down, c.up);
                }
            }
            release();
            reap();
        }
        logLine("relay stopped");
    }

private:
    int control_fd_{-1};
    std::vector<std::unique_ptr<Conn>> conns_;
    std::map<std::pair<std::string, std::string>, Rule> rules_;
    std::vector<std::set<std::string>> groups_;
    bool blackhole_{false};
    std::mt19937_64 rng_;

    static void nonblocking(int fd) { ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK); }

    static int listenTcp(int port, std::string& error) {
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(static_cast<std::uint16_t>(port));
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(fd, 64) != 0) {
            error = "cannot listen on 127.0.0.1:" + std::to_string(port) + ": " + std::strerror(errno);
            ::close(fd);
            return -1;
        }
        nonblocking(fd);
        return fd;
    }

    static int listenUnix(const std::string& path, std::string& error) {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        if (path.size() >= sizeof a.sun_path) {
            error = "control socket path too long";
            return -1;
        }
        std::strncpy(a.sun_path, path.c_str(), sizeof a.sun_path - 1);
        ::unlink(path.c_str());
        const mode_t old = ::umask(0177);
        const bool ok = ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 && ::listen(fd, 8) == 0;
        ::umask(old);
        if (!ok) {
            error = "cannot listen on " + path + ": " + std::strerror(errno);
            ::close(fd);
            return -1;
        }
        nonblocking(fd);
        return fd;
    }

    bool blocked(const std::string& a, const std::string& b) const {
        int ga = -1, gb = -1;
        for (std::size_t g = 0; g < groups_.size(); ++g) {
            if (groups_[g].count(a)) ga = static_cast<int>(g);
            if (groups_[g].count(b)) gb = static_cast<int>(g);
        }
        return ga >= 0 && gb >= 0 && ga != gb;
    }

    Rule ruleFor(const std::string& a, const std::string& b) const {
        for (const auto& key : {std::make_pair(a, b), std::make_pair(a, std::string("*")), std::make_pair(std::string("*"), b),
                                std::make_pair(std::string("*"), std::string("*"))}) {
            const auto it = rules_.find(key);
            if (it != rules_.end()) return it->second;
        }
        return {};
    }

    double uniform() { return std::uniform_real_distribution<double>(0.0, 1.0)(rng_); }

    void acceptOn(std::size_t ri) {
        Route& r = routes[ri];
        for (int i = 0; i < 16; ++i) {
            const int fd = ::accept4(r.listen_fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (fd < 0) return;
            // A cut partition refuses new connections (as if the peer were unreachable); a blackhole lets
            // them open on frame routes and swallows their frames. Stream routes can only be cut.
            if (blocked(r.from, r.to) && (!blackhole_ || !r.frames)) {
                ++r.stats.refused;
                ::close(fd);
                continue;
            }
            const int s = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_port = htons(static_cast<std::uint16_t>(r.target_port));
            ::inet_pton(AF_INET, r.target_host.c_str(), &a.sin_addr);
            const int rc = ::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a);
            if (rc != 0 && errno != EINPROGRESS) {
                ::close(fd);
                ::close(s);
                ++r.stats.refused;
                continue;
            }
            int one = 1;
            ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            auto c = std::make_unique<Conn>();
            c->route = ri;
            c->client = fd;
            c->server = s;
            c->connecting = rc != 0;
            c->up.a = r.from;
            c->up.b = r.to;
            c->down.a = r.to;
            c->down.b = r.from;
            ++r.stats.connections;
            ++r.stats.open;
            conns_.push_back(std::move(c));
        }
    }

    void finishConnect(Conn& c, short revents) {
        int err = 0;
        socklen_t len = sizeof err;
        ::getsockopt(c.server, SOL_SOCKET, SO_ERROR, &err, &len);
        if (err != 0 || (revents & (POLLERR | POLLHUP))) {
            kill(c, std::string("connect to target failed: ") + std::strerror(err ? err : ECONNREFUSED));
            return;
        }
        c.connecting = false;
    }

    // `fd` became readable/writable; `in` is the direction whose source is fd, `out` the one whose
    // destination is fd.
    void service(Conn& c, short revents, int fd, Direction& in, Direction& out) {
        if (revents & POLLOUT) {
            while (out.out.size() > out.out_at) {
                const ssize_t w = ::send(fd, out.out.data() + out.out_at, out.out.size() - out.out_at, MSG_NOSIGNAL);
                if (w < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    kill(c, "write failed");
                    return;
                }
                out.out_at += static_cast<std::size_t>(w);
            }
            if (out.out_at == out.out.size()) {
                out.out.clear();
                out.out_at = 0;
            }
        }
        if (revents & (POLLIN | POLLHUP | POLLERR)) {
            char buffer[65536];
            for (int i = 0; i < 64; ++i) {
                const ssize_t r = ::recv(fd, buffer, sizeof buffer, 0);
                if (r == 0) {
                    kill(c, "closed by " + in.a);
                    return;
                }
                if (r < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    kill(c, "read failed from " + in.a);
                    return;
                }
                in.in.append(buffer, static_cast<std::size_t>(r));
                if (!take(c, in)) return;
                if (in.waiting() >= kBackpressure) break;
            }
        }
    }

    // Moves whole frames (or, on stream routes, all bytes) from `d.in` to its schedule.
    bool take(Conn& c, Direction& d) {
        Route& r = routes[c.route];
        const std::int64_t now = nowMs();
        if (!r.frames) {
            r.stats.bytes += d.in.size();
            schedule(d, std::move(d.in), now, 0, 0);
            d.in.clear();
            return true;
        }
        std::size_t at = 0;
        while (d.in.size() - at >= 4) {
            const auto* p = reinterpret_cast<const unsigned char*>(d.in.data() + at);
            const std::uint32_t length = (std::uint32_t{p[0]} << 24) | (std::uint32_t{p[1]} << 16) | (std::uint32_t{p[2]} << 8) | p[3];
            if (length > kMaxFrame) {
                kill(c, "frame too large for the relay (" + std::to_string(length) + " bytes)");
                return false;
            }
            if (d.in.size() - at < 4 + std::size_t{length}) break;
            std::string frame = d.in.substr(at, 4 + length);
            at += 4 + length;
            const std::uint8_t type = frame.size() >= kHeader ? static_cast<std::uint8_t>(frame[kHeader - 1]) : 0;
            const bool handshake = type == kHello || type == kAuth;
            ++r.stats.frames;
            r.stats.bytes += frame.size();
            if (blocked(d.a, d.b)) {  // a blackhole partition (a cut one has closed the connection)
                ++r.stats.blackholed;
                continue;
            }
            const Rule rule = ruleFor(d.a, d.b);
            if (!handshake && rule.drop > 0 && uniform() < rule.drop) {
                ++r.stats.dropped;
                continue;
            }
            if (rule.delay > 0 || rule.jitter > 0) ++r.stats.delayed;
            const bool twice = !handshake && rule.dup > 0 && uniform() < rule.dup;
            if (!handshake && !d.held && rule.reorder > 0 && uniform() < rule.reorder) {
                // Held back; it goes out after the next frame (or after kReorderHoldMs).
                ++r.stats.reordered;
                d.held = Pending{now + rule.delay + kReorderHoldMs, frame};
                if (twice) {
                    ++r.stats.duplicated;
                    schedule(d, frame, now, rule.delay, rule.jitter);
                }
                continue;
            }
            schedule(d, frame, now, rule.delay, rule.jitter);
            if (twice) {
                ++r.stats.duplicated;
                schedule(d, frame, now, rule.delay, rule.jitter);
            }
            if (d.held) {
                schedule(d, std::move(d.held->bytes), now, rule.delay, rule.jitter);
                d.held.reset();
            }
        }
        d.in.erase(0, at);
        return true;
    }

    void schedule(Direction& d, std::string bytes, std::int64_t now, std::int64_t delay, std::int64_t jitter) {
        std::int64_t at = now + delay;
        if (jitter > 0) at += static_cast<std::int64_t>(uniform() * static_cast<double>(jitter));
        at = std::max(at, d.last_release);  // the link stays in order (TCP); only `reorder` changes it
        d.last_release = at;
        d.scheduled.push_back({at, std::move(bytes)});
    }

    void release() {
        const std::int64_t now = nowMs();
        for (auto& c : conns_) {
            if (c->dead) continue;
            for (Direction* d : {&c->up, &c->down}) {
                if (d->held && d->held->release <= now) {
                    d->scheduled.push_back({now, std::move(d->held->bytes)});
                    d->held.reset();
                }
                while (!d->scheduled.empty() && d->scheduled.front().release <= now) {
                    d->out += d->scheduled.front().bytes;
                    d->scheduled.pop_front();
                }
            }
        }
    }

    void kill(Conn& c, const std::string& why) {
        if (c.dead) return;
        c.dead = true;
        c.why = why;
    }

    void reap() {
        for (auto it = conns_.begin(); it != conns_.end();) {
            Conn& c = **it;
            if (!c.dead) {
                ++it;
                continue;
            }
            Route& r = routes[c.route];
            ::close(c.client);
            ::close(c.server);
            --r.stats.open;
            logLine("closed " + r.from + "->" + r.to + " :" + std::to_string(r.port) + ": " + c.why);
            it = conns_.erase(it);
        }
    }

    // ---------------------------------------------------------------- control socket

    void control() {
        const int fd = ::accept4(control_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) return;
        timeval tv{2, 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        std::string line;
        char ch;
        while (line.size() < 4096 && ::recv(fd, &ch, 1, 0) == 1 && ch != '\n') line += ch;
        const std::string reply = command(line);
        std::size_t at = 0;
        while (at < reply.size()) {
            const ssize_t w = ::send(fd, reply.data() + at, reply.size() - at, MSG_NOSIGNAL);
            if (w <= 0) break;
            at += static_cast<std::size_t>(w);
        }
        ::close(fd);
    }

    static std::vector<std::string> words(const std::string& line) {
        std::istringstream in(line);
        std::vector<std::string> w;
        std::string s;
        while (in >> s) w.push_back(s);
        return w;
    }

    static bool parseRule(const std::vector<std::string>& w, std::size_t from, Rule& rule, std::string& error) {
        for (std::size_t i = from; i < w.size(); ++i) {
            const auto eq = w[i].find('=');
            if (eq == std::string::npos) {
                error = "expected key=value: " + w[i];
                return false;
            }
            const std::string k = w[i].substr(0, eq), v = w[i].substr(eq + 1);
            char* end = nullptr;
            const double x = std::strtod(v.c_str(), &end);
            if (v.empty() || *end != 0 || x < 0) {
                error = "bad value: " + w[i];
                return false;
            }
            if (k == "drop" || k == "dup" || k == "reorder") {
                if (x > 1) {
                    error = k + " is a probability (0 to 1)";
                    return false;
                }
                (k == "drop" ? rule.drop : k == "dup" ? rule.dup : rule.reorder) = x;
            } else if (k == "delay") {
                rule.delay = static_cast<std::int64_t>(x);
            } else if (k == "jitter") {
                rule.jitter = static_cast<std::int64_t>(x);
            } else {
                error = "unknown key: " + k;
                return false;
            }
        }
        return true;
    }

    std::string command(const std::string& line) {
        const auto w = words(line);
        if (w.empty()) return "error: empty command\n";
        const std::string& cmd = w[0];
        std::string error;
        if (cmd == "set" || cmd == "both") {
            // set A B key=value...: frames from A to B (A or B may be *); both: the two directions.
            if (w.size() < 3) return "error: usage: " + cmd + " A B key=value...\n";
            Rule rule;
            if (!parseRule(w, 3, rule, error)) return "error: " + error + "\n";
            rules_[{w[1], w[2]}] = rule;
            if (cmd == "both") rules_[{w[2], w[1]}] = rule;
            logLine(line);
            return "ok\n";
        }
        if (cmd == "partition") {
            // partition v0,v1|v2 [cut|blackhole]
            if (w.size() < 2) return "error: usage: partition A,B|C [cut|blackhole]\n";
            std::vector<std::set<std::string>> groups;
            std::string spec = w[1];
            std::size_t start = 0;
            while (start <= spec.size()) {
                const auto bar = spec.find('|', start);
                const std::string part = spec.substr(start, bar == std::string::npos ? std::string::npos : bar - start);
                std::set<std::string> g;
                std::size_t s2 = 0;
                while (s2 <= part.size()) {
                    const auto comma = part.find(',', s2);
                    const std::string name = part.substr(s2, comma == std::string::npos ? std::string::npos : comma - s2);
                    if (!name.empty()) g.insert(name);
                    if (comma == std::string::npos) break;
                    s2 = comma + 1;
                }
                if (g.empty()) return "error: an empty group\n";
                groups.push_back(g);
                if (bar == std::string::npos) break;
                start = bar + 1;
            }
            if (groups.size() < 2) return "error: a partition needs at least two groups\n";
            const std::string mode = w.size() > 2 ? w[2] : "cut";
            if (mode != "cut" && mode != "blackhole") return "error: mode is cut or blackhole\n";
            groups_ = groups;
            blackhole_ = mode == "blackhole";
            std::size_t closed = 0;
            for (auto& c : conns_) {
                Route& r = routes[c->route];
                if (blocked(r.from, r.to) && (!blackhole_ || !r.frames)) {
                    ++r.stats.cut;
                    kill(*c, "partition");
                    ++closed;
                }
            }
            logLine(line + " (closed " + std::to_string(closed) + ")");
            return "ok closed=" + std::to_string(closed) + "\n";
        }
        if (cmd == "heal") {
            groups_.clear();
            blackhole_ = false;
            logLine("heal");
            return "ok\n";
        }
        if (cmd == "clear") {
            groups_.clear();
            blackhole_ = false;
            rules_.clear();
            logLine("clear");
            return "ok\n";
        }
        if (cmd == "cut") {
            // cut A: closes every open connection to or from A once (it may reconnect).
            if (w.size() != 2) return "error: usage: cut A\n";
            std::size_t closed = 0;
            for (auto& c : conns_) {
                Route& r = routes[c->route];
                if (r.from == w[1] || r.to == w[1] || w[1] == "*") {
                    ++r.stats.cut;
                    kill(*c, "cut");
                    ++closed;
                }
            }
            logLine(line);
            return "ok closed=" + std::to_string(closed) + "\n";
        }
        if (cmd == "stats" || cmd == "status") {
            std::ostringstream o;
            o << "pid: " << ::getpid() << "\n";
            o << "partition: ";
            if (groups_.empty()) o << "none";
            for (std::size_t g = 0; g < groups_.size(); ++g) {
                if (g) o << "|";
                bool first = true;
                for (const auto& n : groups_[g]) {
                    o << (first ? "" : ",") << n;
                    first = false;
                }
            }
            o << (groups_.empty() ? "" : blackhole_ ? " blackhole" : " cut") << "\n";
            for (const auto& [k, rule] : rules_) o << "rule: " << k.first << " " << k.second << " " << rule.text() << "\n";
            for (const auto& r : routes) {
                const auto& s = r.stats;
                o << "route: " << r.port << " " << r.from << "->" << r.to << " " << (r.frames ? "frame" : "stream")
                  << " connections=" << s.connections << " open=" << s.open << " refused=" << s.refused << " cut=" << s.cut
                  << " frames=" << s.frames << " bytes=" << s.bytes << " dropped=" << s.dropped << " duplicated=" << s.duplicated
                  << " reordered=" << s.reordered << " blackholed=" << s.blackholed << " delayed=" << s.delayed << "\n";
            }
            return o.str();
        }
        if (cmd == "stop") {
            g_stop = 1;
            return "ok\n";
        }
        return "error: unknown command " + cmd + "\n";
    }
};

int usage() {
    std::cerr << "usage: primechain-next-relay --config FILE\n"
                 "config lines:\n"
                 "  control = PATH                         the control socket (Unix, mode 0600)\n"
                 "  seed = N                               random seed (default 1)\n"
                 "  route = PORT HOST:PORT FROM TO frame|stream\n"
                 "                                         listen on 127.0.0.1:PORT, forward to HOST:PORT; FROM is the\n"
                 "                                         node that connects, TO the node connected to\n"
                 "control commands (one line per connection):\n"
                 "  set A B drop=P delay=MS jitter=MS dup=P reorder=P   frames from A to B (A, B may be *)\n"
                 "  both A B ...                           the same for both directions\n"
                 "  partition A,B|C [cut|blackhole]        split the nodes into groups; heal; clear (also rules)\n"
                 "  cut A                                  close A's connections once; stats; stop\n";
    return 64;
}

bool readConfig(const std::string& path, Relay& relay, std::string& error) {
    std::ifstream in(path);
    if (!in) {
        error = "cannot read " + path;
        return false;
    }
    std::string line;
    int n = 0;
    while (std::getline(in, line)) {
        ++n;
        const auto hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);
        const auto eq = line.find('=');
        if (line.find_first_not_of(" \t\r") == std::string::npos) continue;
        if (eq == std::string::npos) {
            error = path + ":" + std::to_string(n) + ": expected key = value";
            return false;
        }
        auto trim = [](std::string s) {
            const auto a = s.find_first_not_of(" \t\r"), b = s.find_last_not_of(" \t\r");
            return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
        };
        const std::string key = trim(line.substr(0, eq)), value = trim(line.substr(eq + 1));
        if (key == "control") relay.control_path = value;
        else if (key == "seed") relay.seed = std::strtoull(value.c_str(), nullptr, 10);
        else if (key == "route") {
            std::istringstream w(value);
            Route r;
            std::string target, kind;
            if (!(w >> r.port >> target >> r.from >> r.to >> kind) || (kind != "frame" && kind != "stream")) {
                error = path + ":" + std::to_string(n) + ": route = PORT HOST:PORT FROM TO frame|stream";
                return false;
            }
            const auto colon = target.rfind(':');
            if (colon == std::string::npos) {
                error = path + ":" + std::to_string(n) + ": target HOST:PORT";
                return false;
            }
            r.target_host = target.substr(0, colon);
            r.target_port = std::atoi(target.c_str() + colon + 1);
            r.frames = kind == "frame";
            in_addr probe{};
            if (r.port <= 0 || r.port > 65535 || r.target_port <= 0 || r.target_port > 65535 ||
                ::inet_pton(AF_INET, r.target_host.c_str(), &probe) != 1) {
                error = path + ":" + std::to_string(n) + ": bad port or address";
                return false;
            }
            if (forbiddenPort(r.port) || forbiddenPort(r.target_port)) {
                error = path + ":" + std::to_string(n) + ": ports 8339-8341 and 9339-9341 are refused";
                return false;
            }
            relay.routes.push_back(r);
        } else {
            error = path + ":" + std::to_string(n) + ": unknown key " + key;
            return false;
        }
    }
    if (relay.control_path.empty() || relay.routes.empty()) {
        error = path + ": needs control and at least one route";
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3 || std::string(argv[1]) != "--config") return usage();
    Relay relay;
    std::string error;
    if (!readConfig(argv[2], relay, error)) {
        logLine("config: " + error);
        return 1;
    }
    std::signal(SIGTERM, onSignal);
    std::signal(SIGINT, onSignal);
    std::signal(SIGPIPE, SIG_IGN);
    if (!relay.start(error)) {
        logLine("startup failed: " + error);
        return 1;
    }
    relay.loop();
    return 0;
}
