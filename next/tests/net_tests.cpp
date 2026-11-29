// Tests for PrimeChain Next A3.2 N2: the validator program and its links (docs/validator-program.md).
// Usage: primechain-next-net-tests state
//        primechain-next-net-tests three|restart|handshake|corrupt <validator binary> <first port>
//
// `state` runs in process (the durable state file, the deciding record). The other modes start real
// validator processes on 127.0.0.1, ports <first port> .. +7 (CTest uses 19340 and up; never v1's
// 8339-8341, never 9339-9341). Each process runs in its own systemd scope with MemoryMax=150M (when
// `systemd-run --user` works; PCNEXT_NET_NO_SCOPE=1 turns that off). Processes are stopped by the PID
// this program started, never by name.
#include "config.hpp"

#include "primechain/crypto/signature.hpp"
#include "primechain_next/durable_file.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/wire.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <set>
#include <sys/stat.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

using namespace primechain::next;
using namespace primechain::next::validator;
namespace fs = std::filesystem;
namespace crypto = primechain::crypto;

namespace {

std::size_t checks = 0;
void require(bool condition, const std::string& message) {
    ++checks;
    if (!condition) throw std::runtime_error("FAILED: " + message);
}

void sleepMs(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }
double seconds() {
    using namespace std::chrono;
    return duration<double>(steady_clock::now().time_since_epoch()).count();
}

std::string slurp(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}
void spit(const std::string& path, const std::string& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << data;
}

std::string tempRoot() {
    std::string tmpl = (fs::temp_directory_path() / "pcnext-net-XXXXXX").string();
    require(::mkdtemp(tmpl.data()) != nullptr, "temp dir");
    return tmpl;
}

// ---------------------------------------------------------------- process control

struct Proc {
    pid_t pid{-1};
    std::string log;
    bool running() const { return pid > 0; }
};

bool useScope() {
    static int ok = -1;
    if (ok >= 0) return ok == 1;
    ok = 0;
    if (std::getenv("PCNEXT_NET_NO_SCOPE")) return false;
    if (!std::getenv("XDG_RUNTIME_DIR")) ::setenv("XDG_RUNTIME_DIR", ("/run/user/" + std::to_string(::getuid())).c_str(), 0);
    const int rc = std::system("systemd-run --user --scope -q -p MemoryMax=150M -p MemorySwapMax=0 true >/dev/null 2>&1");
    ok = rc == 0 ? 1 : 0;
    std::cout << (ok ? "each validator runs in its own scope, MemoryMax=150M, no swap\n"
                     : "note: systemd-run --user unavailable; validators run without a memory cap\n");
    return ok == 1;
}

// Starts `binary args...`, appending stdout and stderr to `log`. With the scope, systemd-run execs the
// validator in place, so the PID is the validator's.
Proc spawn(const std::string& binary, const std::vector<std::string>& args, const std::string& log) {
    const bool scope = useScope();
    std::vector<std::string> argv;
    if (scope) argv = {"systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=150M", "-p", "MemorySwapMax=0"};
    argv.push_back(binary);
    argv.insert(argv.end(), args.begin(), args.end());
    const pid_t pid = ::fork();
    require(pid >= 0, "fork");
    if (pid == 0) {
        const int fd = ::open(log.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            ::dup2(fd, 1);
            ::dup2(fd, 2);
            ::close(fd);
        }
        std::vector<char*> c;
        for (auto& a : argv) c.push_back(a.data());
        c.push_back(nullptr);
        ::execvp(c[0], c.data());
        ::_exit(127);
    }
    return {pid, log};
}

// The exit status if the process has exited (reaped), else nullopt.
std::optional<int> exited(Proc& p) {
    if (p.pid <= 0) return 0;
    int status = 0;
    const pid_t r = ::waitpid(p.pid, &status, WNOHANG);
    if (r == p.pid) {
        p.pid = -1;
        return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    }
    return std::nullopt;
}

int waitExit(Proc& p, double timeout_s) {
    const double until = seconds() + timeout_s;
    while (seconds() < until) {
        if (const auto rc = exited(p)) return *rc;
        sleepMs(50);
    }
    return -1;
}

struct Usage {
    std::uint64_t peak_kb{0}, rss_kb{0};
    double cpu_s{0};
};
Usage usageOf(pid_t pid) {
    Usage u;
    std::ifstream status("/proc/" + std::to_string(pid) + "/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("VmHWM:", 0) == 0) u.peak_kb = std::strtoull(line.c_str() + 6, nullptr, 10);
        if (line.rfind("VmRSS:", 0) == 0) u.rss_kb = std::strtoull(line.c_str() + 6, nullptr, 10);
    }
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string all((std::istreambuf_iterator<char>(stat)), std::istreambuf_iterator<char>());
    const auto close = all.rfind(')');
    if (close != std::string::npos) {
        std::istringstream rest(all.substr(close + 2));
        std::string f;
        std::vector<std::string> fields;
        while (rest >> f) fields.push_back(f);
        if (fields.size() > 13) u.cpu_s = (std::stod(fields[11]) + std::stod(fields[12])) / static_cast<double>(::sysconf(_SC_CLK_TCK));
    }
    return u;
}

void killHard(Proc& p) {  // SIGKILL by the PID we started
    if (p.pid <= 0) return;
    ::kill(p.pid, SIGKILL);
    waitExit(p, 10);
}

// ---------------------------------------------------------------- operator socket

std::map<std::string, std::string> control(const std::string& data_dir, const std::string& command, std::string* raw = nullptr) {
    std::map<std::string, std::string> out;
    const std::string path = data_dir + "/control.sock";
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path.c_str(), sizeof addr.sun_path - 1);
    if (fd < 0 || ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        if (fd >= 0) ::close(fd);
        return out;
    }
    timeval tv{5, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    const std::string line = command + "\n";
    if (::send(fd, line.data(), line.size(), MSG_NOSIGNAL) < 0) {
        ::close(fd);
        return out;
    }
    std::string reply;
    char buffer[4096];
    for (;;) {
        const ssize_t n = ::recv(fd, buffer, sizeof buffer, 0);
        if (n <= 0) break;
        reply.append(buffer, static_cast<std::size_t>(n));
    }
    ::close(fd);
    if (raw) *raw = reply;
    std::istringstream in(reply);
    std::string l;
    while (std::getline(in, l)) {
        const auto colon = l.find(": ");
        if (colon == std::string::npos) continue;
        const std::string key = l.substr(0, colon);
        if (key == "link") out["link." + std::to_string(out.size())] = l.substr(colon + 2);
        else out[key] = l.substr(colon + 2);
    }
    return out;
}

std::uint64_t num(const std::map<std::string, std::string>& s, const std::string& key) {
    const auto it = s.find(key);
    return it == s.end() ? 0 : std::strtoull(it->second.c_str(), nullptr, 10);
}

// ---------------------------------------------------------------- a network of validator processes

struct Net {
    std::string binary, root, network;
    std::uint16_t base{0};
    std::size_t n{3};
    std::vector<std::string> dirs, configs, ids;
    std::vector<Proc> procs;
    std::vector<Usage> last_usage;
    std::string genesis;

    Net(std::string bin, std::uint16_t first_port, std::string net = "test-n2", std::size_t count = 3)
        : binary(std::move(bin)), root(tempRoot()), network(std::move(net)), base(first_port), n(count) {
        for (std::size_t i = 0; i < n; ++i) {
            dirs.push_back(root + "/v" + std::to_string(i));
            const std::string out = root + "/init" + std::to_string(i) + ".txt";
            Proc p = spawnPlain({"init", "--data-dir", dirs[i], "--network", network}, out);
            require(waitExit(p, 60) == 0, "init validator " + std::to_string(i));
            const std::string text = slurp(out);
            const auto at = text.find("key_id: ");
            require(at != std::string::npos, "init prints the key id");
            ids.push_back(text.substr(at + 8, 16));
        }
        genesis = root + "/genesis.txt";
        std::vector<std::string> args{"genesis", "--network", network, "--out", genesis};
        for (const auto& d : dirs) args.push_back(d + "/record.txt");
        Proc g = spawnPlain(args, root + "/genesis-out.txt");
        require(waitExit(g, 60) == 0, "genesis file");
        for (std::size_t i = 0; i < n; ++i) {
            configs.push_back(root + "/v" + std::to_string(i) + ".conf");
            writeConfig(i);
        }
        procs.resize(n);
        last_usage.resize(n);
    }
    ~Net() {
        for (auto& p : procs) killHard(p);
        if (!std::getenv("PCNEXT_NET_KEEP")) fs::remove_all(root);
        else std::cout << "kept " << root << "\n";
    }
    Proc spawnPlain(const std::vector<std::string>& args, const std::string& log) {
        // init and genesis are short; no scope
        const pid_t pid = ::fork();
        require(pid >= 0, "fork");
        if (pid == 0) {
            const int fd = ::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) { ::dup2(fd, 1); ::dup2(fd, 2); ::close(fd); }
            std::vector<std::string> argv{binary};
            argv.insert(argv.end(), args.begin(), args.end());
            std::vector<char*> c;
            for (auto& a : argv) c.push_back(a.data());
            c.push_back(nullptr);
            ::execv(c[0], c.data());
            ::_exit(127);
        }
        return {pid, log};
    }
    std::uint16_t port(std::size_t i) const { return static_cast<std::uint16_t>(base + i); }
    void writeConfig(std::size_t i, const std::string& extra = "") {
        std::ostringstream c;
        c << "network = " << network << "\n"
          << "data_dir = " << dirs[i] << "\n"
          << "genesis = " << genesis << "\n"
          << "listen = 127.0.0.1:" << port(i) << "\n"
          << "dev_miner = on\n"
          << "dev_miner_period_ms = 200\n";
        for (std::size_t j = 0; j < n; ++j)
            if (j != i) c << "peer = 127.0.0.1:" << port(j) << " " << ids[j] << "\n";
        c << extra;
        spit(configs[i], c.str());
    }
    std::string log(std::size_t i) const { return root + "/v" + std::to_string(i) + ".log"; }
    void start(std::size_t i) {
        procs[i] = spawn(binary, {"run", "--config", configs[i]}, log(i));
        // Ready once the operator socket answers.
        const double until = seconds() + 60;
        while (seconds() < until) {
            if (const auto rc = exited(procs[i])) throw std::runtime_error("validator " + std::to_string(i) + " exited at startup (" +
                                                                            std::to_string(*rc) + "):\n" + slurp(log(i)));
            if (!control(dirs[i], "status").empty()) return;
            sleepMs(50);
        }
        throw std::runtime_error("validator " + std::to_string(i) + " did not start");
    }
    std::map<std::string, std::string> status(std::size_t i) { return control(dirs[i], "status"); }
    void sample(std::size_t i) {
        if (procs[i].running()) last_usage[i] = usageOf(procs[i].pid);
    }
    void stop(std::size_t i) {
        sample(i);
        control(dirs[i], "stop");
        require(waitExit(procs[i], 30) == 0, "validator " + std::to_string(i) + " stops cleanly on 'stop'");
    }
    void kill(std::size_t i) {
        sample(i);
        killHard(procs[i]);
    }
    // Every running validator at height >= h.
    bool waitHeight(std::uint64_t h, double timeout_s, const std::vector<std::size_t>& who) {
        const double until = seconds() + timeout_s;
        while (seconds() < until) {
            bool all = true;
            for (auto i : who) {
                if (exited(procs[i])) throw std::runtime_error("validator " + std::to_string(i) + " died:\n" + slurp(log(i)));
                if (num(status(i), "height") < h) all = false;
            }
            if (all) return true;
            sleepMs(100);
        }
        return false;
    }
    // Safety on every poll (two validators at one height have one tip), and agreement: all at one
    // height with one tip, seen at least once within the timeout.
    bool agree(const std::vector<std::size_t>& who, double timeout_s, std::uint64_t& height) {
        const double until = seconds() + timeout_s;
        std::map<std::uint64_t, std::string> tips;
        while (seconds() < until) {
            std::set<std::pair<std::uint64_t, std::string>> seen;
            for (auto i : who) {
                const auto s = status(i);
                const std::uint64_t h = num(s, "height");
                const std::string tip = s.count("tip") ? s.at("tip") : "";
                if (h == 0 || tip.empty()) { seen.insert({0, std::to_string(i)}); continue; }
                const auto [it, fresh] = tips.emplace(h, tip);
                require(fresh || it->second == tip, "safety: one tip at height " + std::to_string(h));
                seen.insert({h, tip});
            }
            if (seen.size() == 1 && seen.begin()->first > 0) {
                height = seen.begin()->first;
                return true;
            }
            sleepMs(20);
        }
        return false;
    }
    std::string usageReport() const {
        std::ostringstream o;
        for (std::size_t i = 0; i < n; ++i)
            o << "  validator " << i << ": peak RSS " << last_usage[i].peak_kb / 1024.0 << " MB, CPU " << last_usage[i].cpu_s << " s\n";
        return o.str();
    }
};

std::vector<std::size_t> allOf(const Net& net) {
    std::vector<std::size_t> v;
    for (std::size_t i = 0; i < net.n; ++i) v.push_back(i);
    return v;
}

// ---------------------------------------------------------------- three: three processes decide blocks

void threeTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    require(net.waitHeight(15, 120, allOf(net)), "three validators decide blocks (height 15)");
    std::uint64_t h = 0;
    require(net.agree(allOf(net), 30, h), "the three agree on the tip");
    for (std::size_t i = 0; i < 3; ++i) {
        const auto s = net.status(i);
        require(num(s, "links_ready") == 2, "validator " + std::to_string(i) + " has two links");
        require(s.at("build").size() > 0 && s.at("genesis").size() == 64, "status reports build and genesis");
    }
    // The CLI path of `status` (the operator socket, mode 0600).
    {
        Proc p = net.spawnPlain({"status", "--config", net.configs[0]}, net.root + "/status-cli.txt");
        require(waitExit(p, 30) == 0 && slurp(net.root + "/status-cli.txt").find("height: ") != std::string::npos,
                "`status` over the operator socket");
        struct stat st{};
        require(::stat((net.dirs[0] + "/control.sock").c_str(), &st) == 0 && (st.st_mode & 0777) == 0600,
                "the operator socket is mode 0600");
    }
    const std::uint64_t decided = num(net.status(0), "decided_since_start");
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    // Every log names the build at startup (F12) and the decisions.
    for (std::size_t i = 0; i < 3; ++i) {
        const std::string log = slurp(net.log(i));
        require(log.find(" start build=") != std::string::npos && log.find(" decided h=") != std::string::npos,
                "validator " + std::to_string(i) + " logs its build and its decisions");
    }
    std::cout << "net three: PASS (" << checks << " checks; agreed at height " << h << ", " << decided << " decisions by validator 0, "
              << seconds() - t0 << " s)\n"
              << net.usageReport();
}

// ---------------------------------------------------------------- restart: SIGKILL each, rejoin

void restartTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    require(net.waitHeight(8, 120, allOf(net)), "the network runs (height 8)");
    for (std::size_t victim = 0; victim < 3; ++victim) {
        std::vector<std::size_t> others;
        for (std::size_t i = 0; i < 3; ++i)
            if (i != victim) others.push_back(i);
        const std::uint64_t before = num(net.status(victim), "height");
        net.kill(victim);
        // The two others still have a quorum (2 of 3) and go on.
        std::uint64_t h_others = 0;
        for (auto i : others) h_others = std::max(h_others, num(net.status(i), "height"));
        require(net.waitHeight(h_others + 3, 120, others), "two validators go on while one is down");
        net.start(victim);
        const auto s = net.status(victim);
        require(num(s, "height") >= before, "a restarted validator keeps its chain");
        std::uint64_t target = 0;
        for (auto i : others) target = std::max(target, num(net.status(i), "height"));
        require(net.waitHeight(target + 2, 120, allOf(net)), "validator " + std::to_string(victim) + " rejoins and decides again");
        std::uint64_t h = 0;
        require(net.agree(allOf(net), 30, h), "the three agree on the tip after validator " + std::to_string(victim) + " restarts");
        std::cout << "  validator " << victim << " killed at height " << before << ", restarted, agreed at " << h << "\n";
        require(slurp(net.log(victim)).find(" restored") != std::string::npos, "the restart restored the saved state");
    }
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net restart: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- handshake: refusals

int connectTo(std::uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    require(fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0, "connect to a validator");
    return fd;
}

void sendAll(int fd, const Bytes& data) {
    std::size_t done = 0;
    while (done < data.size()) {
        const ssize_t n = ::send(fd, data.data() + done, data.size() - done, MSG_NOSIGNAL);
        if (n <= 0) return;  // the validator may close first
        done += static_cast<std::size_t>(n);
    }
}

// Reads frames until the validator closes the connection (true) or the timeout passes (false).
bool readUntilClosed(int fd, double timeout_s, const wire::Context& context, std::vector<wire::Message>* frames = nullptr,
                     std::size_t stop_after = SIZE_MAX) {
    Bytes buffer;
    const double until = seconds() + timeout_s;
    while (seconds() < until) {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 100) <= 0) continue;
        std::uint8_t chunk[65536];
        const ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
        if (n <= 0) return true;
        buffer.insert(buffer.end(), chunk, chunk + n);
        while (buffer.size() >= wire::kHeaderBytes) {
            const std::uint32_t length = (std::uint32_t(buffer[0]) << 24) | (std::uint32_t(buffer[1]) << 16) |
                                         (std::uint32_t(buffer[2]) << 8) | buffer[3];
            if (buffer.size() < 4 + length) break;
            const Bytes frame(buffer.begin(), buffer.begin() + 4 + length);
            buffer.erase(buffer.begin(), buffer.begin() + 4 + length);
            wire::Message m;
            std::string error;
            if (frames && wire::decodeFrame(frame, context, m, error) == wire::Refusal::None) frames->push_back(m);
            if (frames && frames->size() >= stop_after) return false;
        }
    }
    return false;
}

Bytes frameOf(const wire::Message& m, const wire::Context& c) {
    Bytes out;
    std::string error;
    require(wire::encodeFrame(m, c, out, error), "frame: " + error);
    return out;
}

bool logHas(const Net& net, std::size_t i, const std::string& text) { return slurp(net.log(i)).find(text) != std::string::npos; }

void handshakeTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base);
    net.start(0);
    net.start(1);
    require(net.waitHeight(4, 120, {0, 1}), "two validators decide (a quorum of 2 of 3)");
    GenesisFile g;
    std::string error;
    require(readGenesisFile(net.genesis, g, error), "genesis: " + error);
    const Hash256 genesis = genesisHash(policyFor(g), g.genesis);
    const wire::Context ctx = wire::makeContext(net.network, wire::kValidatorLink, defaultParameters());
    KeyPair v2;
    require(readKeyFile(net.dirs[2] + "/consensus.key", v2, error), "validator 2's key: " + error);
    auto stranger = newKey(error);
    require(stranger.has_value(), "a key outside the set");
    auto hello = [&](const KeyPair& k, const std::string& network, const Hash256& gen) {
        wire::Hello h;
        h.network_id = network;
        h.genesis = gen;
        h.build = "net-test";
        h.consensus_key = k.public_key;
        randomBytes(h.challenge.data(), h.challenge.size());
        return h;
    };
    auto signAuth = [&](const KeyPair& k, const wire::Hello& mine, const wire::Hello& theirs) {
        auto s = crypto::signProtocolMessage(k.secret_key, wire::linkAuthPayload(net.network, genesis, mine, theirs), error);
        require(s.has_value(), "sign: " + error);
        return wire::Auth{*s};
    };
    // Each attempt: connect to validator 0, take its HELLO, answer, and expect it to close the link
    // and log the reason.
    auto attempt = [&](const std::string& what, const std::function<void(int, const wire::Hello&)>& act, const std::string& logged) {
        auto occurrences = [&] {
            const std::string text = slurp(net.log(0));
            std::size_t c = 0;
            for (auto at = text.find(logged); at != std::string::npos; at = text.find(logged, at + 1)) ++c;
            return c;
        };
        const std::size_t before = occurrences();
        const int fd = connectTo(net.port(0));
        std::vector<wire::Message> got;
        readUntilClosed(fd, 5, ctx, &got, 1);
        require(!got.empty() && std::holds_alternative<wire::Hello>(got[0]), what + ": the validator sends HELLO first");
        const auto& theirs = std::get<wire::Hello>(got[0]);
        require(theirs.genesis == genesis && theirs.network_id == net.network && !theirs.build.empty(),
                what + ": its HELLO names network, genesis and build");
        act(fd, theirs);
        require(readUntilClosed(fd, 10, ctx), what + ": the validator closes the link");
        ::close(fd);
        sleepMs(100);
        require(occurrences() == before + 1, what + ": logged '" + logged + "'");
        std::cout << "  refused: " << what << "\n";
    };
    attempt("a key not in the active set", [&](int fd, const wire::Hello&) { sendAll(fd, frameOf(hello(*stranger, net.network, genesis), ctx)); },
            "is not in the active validator set");
    attempt("a wrong genesis", [&](int fd, const wire::Hello&) {
        Hash256 other = genesis;
        other[0] ^= 1;
        sendAll(fd, frameOf(hello(v2, net.network, other), ctx));
    }, "wrong genesis");
    attempt("a wrong network", [&](int fd, const wire::Hello&) {
        const wire::Context other = wire::makeContext("test-other", wire::kValidatorLink, defaultParameters());
        sendAll(fd, frameOf(hello(v2, "test-other", genesis), other));
    }, "handshake refused: wrong network");
    attempt("a wrong protocol version", [&](int fd, const wire::Hello&) {
        auto h = hello(v2, net.network, genesis);
        h.protocol_version = 2;
        sendAll(fd, frameOf(h, ctx));
    }, "protocol version 2");
    attempt("a key proof that does not verify", [&](int fd, const wire::Hello& theirs) {
        const auto mine = hello(v2, net.network, genesis);
        sendAll(fd, frameOf(mine, ctx));
        auto auth = signAuth(v2, mine, theirs);
        auth.signature[10] ^= 1;
        sendAll(fd, frameOf(auth, ctx));
    }, "the key proof does not verify");
    attempt("a proof signed by another key", [&](int fd, const wire::Hello& theirs) {
        const auto mine = hello(v2, net.network, genesis);
        sendAll(fd, frameOf(mine, ctx));
        KeyPair other{stranger->public_key, stranger->secret_key};
        sendAll(fd, frameOf(signAuth(other, mine, theirs), ctx));
    }, "the key proof does not verify");
    attempt("a vote before the handshake", [&](int fd, const wire::Hello&) {
        consensus::Vote v;
        v.signature = Bytes(100, 1);
        sendAll(fd, frameOf(v, ctx));
    }, "unexpected VOTE");
    // A correct handshake with validator 2's key: validator 0 answers with its AUTH, which verifies.
    {
        const int fd = connectTo(net.port(0));
        std::vector<wire::Message> got;
        readUntilClosed(fd, 5, ctx, &got, 1);
        require(!got.empty() && std::holds_alternative<wire::Hello>(got[0]), "HELLO first");
        const auto theirs = std::get<wire::Hello>(got[0]);
        const auto mine = hello(v2, net.network, genesis);
        sendAll(fd, frameOf(mine, ctx));
        sendAll(fd, frameOf(signAuth(v2, mine, theirs), ctx));
        readUntilClosed(fd, 5, ctx, &got, 2);
        require(got.size() >= 2 && std::holds_alternative<wire::Auth>(got[1]), "the validator proves its key back");
        require(crypto::verifyProtocolMessageSignature(theirs.consensus_key,
                                                       wire::linkAuthPayload(net.network, genesis, theirs, mine),
                                                       std::get<wire::Auth>(got[1]).signature, error),
                "its proof verifies");
        sleepMs(200);
        require(logHas(net, 0, "link up 127.0.0.1:") && logHas(net, 0, "build=net-test inbound"), "the link is up");
        ::close(fd);
    }
    // A validator process with another genesis (another validator set): refused both ways, logged.
    {
        GenesisFile other = g;  // the same validators, another starting parameter: another genesis hash
        other.parameters[static_cast<std::uint32_t>(Param::MinFee)] = 2;
        const std::string path = net.root + "/genesis-other.txt";
        require(writeGenesisFile(path, other, error), "other genesis: " + error);
        const std::string conf = slurp(net.configs[2]);
        spit(net.configs[2], conf.substr(0, conf.find("genesis = ")) + "genesis = " + path + "\n" +
                                 conf.substr(conf.find('\n', conf.find("genesis = ")) + 1));
        net.procs[2] = spawn(binary, {"run", "--config", net.configs[2]}, net.log(2));
        const double until = seconds() + 30;
        while (seconds() < until && !(logHas(net, 0, "wrong genesis") && logHas(net, 2, "wrong genesis"))) sleepMs(200);
        const std::string l0 = slurp(net.log(0)), l2 = slurp(net.log(2));
        auto count = [](const std::string& s, const std::string& what) {
            std::size_t c = 0;
            for (auto at = s.find(what); at != std::string::npos; at = s.find(what, at + 1)) ++c;
            return c;
        };
        require(count(l0, "wrong genesis") >= 2 && count(l2, "wrong genesis") >= 1,
                "a validator with another genesis is refused, and refuses (logged on both sides)");
        net.kill(2);
        std::cout << "  refused: a validator process with another genesis\n";
    }
    // The two good validators were not disturbed.
    std::uint64_t h0 = num(net.status(0), "height");
    require(net.waitHeight(h0 + 2, 60, {0, 1}), "the network goes on");
    net.stop(0);
    net.stop(1);
    std::cout << "net handshake: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- corrupt: startup refusals

void corruptTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    require(net.waitHeight(5, 120, allOf(net)), "the network runs (height 5)");
    // While validator 0 runs: a second process on its data directory, and one on its port, are refused.
    {
        Proc p = spawn(binary, {"run", "--config", net.configs[0]}, net.root + "/second.log");
        require(waitExit(p, 30) == 1 && slurp(net.root + "/second.log").find("another validator process is using") != std::string::npos,
                "a second process on one data directory is refused");
        const std::string fresh = net.root + "/fresh";
        Proc init = net.spawnPlain({"init", "--data-dir", fresh, "--network", net.network}, net.root + "/fresh-init.txt");
        require(waitExit(init, 60) == 0, "init a fresh data directory");
        std::string text = slurp(net.configs[1]);
        const auto at = text.find("data_dir = ");
        text.replace(at, text.find('\n', at) - at, "data_dir = " + fresh);
        const auto listen = text.find("listen = ");
        text.replace(listen, text.find('\n', listen) - listen, "listen = 127.0.0.1:" + std::to_string(net.port(0)));
        const std::string conf = net.root + "/port.conf";
        spit(conf, text);
        Proc r = spawn(binary, {"run", "--config", conf}, net.root + "/port.log");
        require(waitExit(r, 30) == 1 && slurp(net.root + "/port.log").find("cannot listen on 127.0.0.1:" + std::to_string(net.port(0))) !=
                                          std::string::npos,
                "a port in use fails startup with a clear message");
        require(net.status(0).size() > 0, "the running validator is untouched");
        std::cout << "  refused: a second process on a data directory; a port in use\n";
    }
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    const std::string chain = net.dirs[0] + "/chain";
    const std::string state = slurp(chain + "/consensus.dat"), certs = slurp(chain + "/certs.dat");
    require(state.size() > 100 && certs.size() > 100, "state files written");
    auto refused = [&](const std::string& what, const std::string& expect) {
        const std::string log = net.root + "/refused.log";
        fs::remove(log);
        Proc p = spawn(binary, {"run", "--config", net.configs[0]}, log);
        const int rc = waitExit(p, 60);
        const std::string text = slurp(log);
        require(rc == 1 && text.find(expect) != std::string::npos, what + ": startup fails with '" + expect + "' (rc " +
                                                                       std::to_string(rc) + "): " + text);
        std::cout << "  refused: " << what << "\n";
    };
    // A flipped byte in the state file's body, in its checksum, a truncated file.
    {
        std::string bad = state;
        bad[40] ^= 0x20;
        spit(chain + "/consensus.dat", bad);
        refused("a corrupt state file", "corrupt consensus state");
        bad = state;
        bad.back() ^= 1;
        spit(chain + "/consensus.dat", bad);
        refused("a state file with a bad checksum", "checksum mismatch");
        spit(chain + "/consensus.dat", state.substr(0, state.size() - 5));
        refused("a truncated state file", "bad length");
        spit(chain + "/consensus.dat", state);
    }
    // A flipped byte inside a certificate frame.
    {
        std::string bad = certs;
        bad[certs.size() / 2] ^= 0x01;
        spit(chain + "/certs.dat", bad);
        refused("a corrupt certificate log", "corrupt certificate log");
        spit(chain + "/certs.dat", certs);
    }
    // A missing state file next to a chain past genesis: never recreated silently.
    {
        fs::remove(chain + "/consensus.dat");
        refused("a missing state file", "consensus state incomplete");
        fs::remove(chain + "/certs.dat");
        refused("missing state files next to a chain", "has no consensus state");
        spit(chain + "/consensus.dat", state);
        spit(chain + "/certs.dat", certs);
    }
    // A corrupt block in the engine's store (D19) refuses too.
    {
        const std::string blocks = slurp(chain + "/blocks.dat");
        std::string bad = blocks;
        bad[blocks.size() - 40] ^= 0x01;
        spit(chain + "/blocks.dat", bad);
        refused("a corrupt block file", "cannot open the chain store");
        spit(chain + "/blocks.dat", blocks);
    }
    // Restored, the files open again and the validator rejoins.
    net.start(0);
    net.start(1);
    net.start(2);
    std::uint64_t h = num(net.status(1), "height");
    require(net.waitHeight(h + 2, 120, allOf(net)), "with the files restored the validator runs again");
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net corrupt: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- state: in process

void stateTest() {
    using namespace consensus;
    std::string error;
    const std::string root = tempRoot();
    // A single-validator chain on a Store, so the node decides alone (quorum 1 of 1).
    auto key = newKey(error);
    auto payout = newKey(error);
    auto miner = newKey(error);
    require(key && payout && miner, "keys");
    ValidatorRecord rec;
    rec.consensus_key = key->public_key;
    rec.payout_key = payout->public_key;
    rec.payout_address = crypto::addressFromProtocolPublicKey(payout->public_key);
    Policy policy;
    policy.network_id = "test-state";
    const Bytes payload = validatorBindingPayload(policy.network_id, rec);
    rec.consensus_signature = *crypto::signProtocolMessage(key->secret_key, payload, error);
    rec.payout_signature = *crypto::signProtocolMessage(payout->secret_key, payload, error);
    Genesis genesis{{rec}};
    const Address provider = crypto::addressFromProtocolPublicKey(miner->public_key);
    auto smallest = [](std::uint64_t n) { std::uint64_t d = 2; while (d * d <= n && n % d) ++d; return d * d <= n ? d : n; };
    auto nextP = [&](std::uint64_t n) { do ++n; while (smallest(n) != n); return n; };
    auto submission = [&](const Engine& e) -> Message {
        const std::uint64_t acc = e.acceptedFrontier().get_ui(), p = nextP(e.chainFrontier().get_ui());
        if (acc + 1 == p) {
            PrimeSubmission s;
            s.network_id = policy.network_id;
            s.anchor = e.tip();
            s.prime = p;
            for (std::uint64_t a = 2;; ++a) {  // a primitive root by brute force (p is small)
                std::set<std::uint64_t> seen;
                std::uint64_t x = 1;
                for (std::uint64_t i = 1; i < p; ++i) seen.insert(x = x * a % p);
                if (seen.size() == p - 1) { s.witness = a; break; }
            }
            s.provider = provider;
            s.public_key = miner->public_key;
            s.signature = *crypto::signProtocolMessage(miner->secret_key, primeSigningPayload(s), error);
            return s;
        }
        RangeSubmission r;
        r.network_id = policy.network_id;
        r.anchor = e.tip();
        r.start = acc + 1;
        r.end = p - 1;
        for (std::uint64_t n = acc + 1; n < p; ++n) r.divisors.emplace_back(smallest(n));
        r.provider = provider;
        r.public_key = miner->public_key;
        r.signature = *crypto::signProtocolMessage(miner->secret_key, rangeSigningPayload(r), error);
        return r;
    };
    const std::string chain = root + "/chain";
    std::optional<Durable> deciding_prime, deciding_range;
    {
        auto e = Engine::open(chain, policy, genesis, error);
        require(e.has_value(), "open: " + error);
        Node node(key->public_key, key->secret_key, std::move(*e), mldsa());
        DurableFile file;
        bool found = true;
        require(file.open(chain, policy.network_id, found, error) && !found, "a new state directory");
        node.setBeforeDecide([&](const Durable& d) {
            require(d.deciding.has_value(), "the hook carries the deciding record");
            require(file.save(d, error), "save from the hook: " + error);
            (d.deciding->decision.value.kind == Value::Kind::Prime ? deciding_prime : deciding_range) = d;
        });
        std::uint64_t now = 1000;
        std::vector<Outgoing> out;
        node.start(now, out);
        require(file.save(node.durable(), error), "save: " + error);
        while (node.engine().height() < 12) {
            out.clear();
            node.receive(submission(node.engine()), 99, now += 10, out);
            require(file.save(node.durable(), error), "save: " + error);
        }
        // Round trip of the state file: what is loaded encodes to the same bytes.
        DurableFile again;
        require(again.open(chain, policy.network_id, found, error) && found, "reopen: " + error);
        Durable loaded;
        require(again.load(loaded, error), "load: " + error);
        auto certBytes = [](const Durable& d) {
            Bytes all;
            for (const auto& [id, c] : d.certificates) {
                const Bytes b = encode(c);
                all.insert(all.end(), b.begin(), b.end());
            }
            return all;
        };
        require(encodeDurable(loaded) == encodeDurable(node.durable()) && certBytes(loaded) == certBytes(node.durable()),
                "the saved state loads back exactly");
        require(deciding_prime && deciding_range, "the hook saw a prime and a range");
    }
    // A wrong network inside the state refuses to decode.
    {
        Durable d;
        require(!decodeDurable(encodeDurable(*deciding_range), d, "test-other", error) && error.find("network") != std::string::npos,
                "a state of another network is refused: " + error);
    }
    // Restart from a deciding record whose prime the Store already holds (the crash fell after the
    // block was sealed, before the state after it was saved): the decision is finished, not applied twice.
    {
        auto e = Engine::open(chain, policy, genesis, error);
        require(e.has_value(), "reopen engine: " + error);
        const std::uint64_t h = e->height();
        // deciding_prime is the last prime decided: its block is the store's last one.
        require(deciding_prime->deciding->decision.id.h == h, "the last deciding prime sealed the store's last block");
        Node n = Node::restore(key->public_key, key->secret_key, std::move(*e), *deciding_prime, mldsa());
        require(n.engine().height() == h && n.instance() == InstanceId{h + 1, 0}, "restored into the next instance");
        require(n.decisions().count(deciding_prime->deciding->decision.id) == 1, "the decision is logged");
        std::vector<Outgoing> out;
        n.start(5000, out);
        n.receive(submission(n.engine()), 99, 5010, out);
        n.receive(submission(n.engine()), 99, 5020, out);
        require(n.engine().height() == h + 1, "the restored node decides the next block");
    }
    // Restart from a deciding record of a range (never in the Store: ranges are in memory until the
    // block is sealed): restore applies it.
    {
        const std::string chain2 = root + "/chain2";
        auto e = Engine::open(chain2, policy, genesis, error);
        Node node(key->public_key, key->secret_key, std::move(*e), mldsa());
        std::optional<Durable> captured;
        bool crashed = false;
        node.setBeforeDecide([&](const Durable& d) {
            if (!crashed && d.deciding->decision.value.kind == Value::Kind::Range && d.id.h == 5) {
                captured = d;
                crashed = true;
            }
        });
        std::vector<Outgoing> out;
        std::uint64_t now = 1000;
        node.start(now, out);
        while (!crashed) {
            out.clear();
            node.receive(submission(node.engine()), 99, now += 10, out);
        }
        const auto frontier = node.engine().acceptedFrontier();
        std::optional<Engine> reopened;
        {
            Node gone = std::move(node);  // the process dies here
        }
        reopened = Engine::open(chain2, policy, genesis, error);
        require(reopened && reopened->height() == 4, "the store holds the sealed blocks only");
        Node n = Node::restore(key->public_key, key->secret_key, std::move(*reopened), *captured, mldsa());
        require(n.engine().acceptedFrontier() == frontier && n.instance() == InstanceId{5, captured->id.k + 1},
                "the deciding range is applied on restore");
    }
    // Corruption of either file refuses to open; an interrupted certificate append is cut away.
    {
        const std::string state = slurp(chain + "/consensus.dat"), certs = slurp(chain + "/certs.dat");
        DurableFile f;
        bool found = false;
        std::string bad = state;
        bad[30] ^= 4;
        spit(chain + "/consensus.dat", bad);
        require(!f.open(chain, policy.network_id, found, error) && error.find("checksum") != std::string::npos, "state corruption: " + error);
        spit(chain + "/consensus.dat", state);
        bad = certs;
        bad[20] ^= 4;
        spit(chain + "/certs.dat", bad);
        require(!f.open(chain, policy.network_id, found, error) && error.find("certificate log") != std::string::npos, "cert corruption: " + error);
        // An interrupted append: a frame's header and part of its body (here a copy of the first frame's).
        spit(chain + "/certs.dat", certs + certs.substr(0, 40));
        error.clear();
        require(f.open(chain, policy.network_id, found, error) && slurp(chain + "/certs.dat") == certs,
                "a partial last certificate frame is truncated away: " + error + " size " +
                    std::to_string(slurp(chain + "/certs.dat").size()) + " vs " + std::to_string(certs.size()));
        // Garbage after the last frame is not a partial frame: its length check fails.
        spit(chain + "/certs.dat", certs + std::string(50, '\x07'));
        error.clear();
        require(!f.open(chain, policy.network_id, found, error) && error.find("bad frame length") != std::string::npos,
                "garbage after the last frame is refused: " + error);
        spit(chain + "/certs.dat", certs);
        fs::remove(chain + "/certs.dat");
        require(!f.open(chain, policy.network_id, found, error) && error.find("missing") != std::string::npos, "a missing log: " + error);
    }
    fs::remove_all(root);
    std::cout << "net state: PASS (" << checks << " checks)\n";
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "";
        if (mode == "state") {
            stateTest();
            return 0;
        }
        if (argc < 4) throw std::runtime_error("usage: primechain-next-net-tests state | three|restart|handshake|corrupt <validator> <port>");
        const std::string binary = argv[2];
        const auto port = static_cast<std::uint16_t>(std::stoul(argv[3]));
        if ((port <= 8341 && port + 8 >= 8339) || (port <= 9341 && port + 8 >= 9339))
            throw std::runtime_error("refusing ports near 8339-8341 (v1) and 9339-9341");
        if (mode == "three") threeTest(binary, port);
        else if (mode == "restart") restartTest(binary, port);
        else if (mode == "handshake") handshakeTest(binary, port);
        else if (mode == "corrupt") corruptTest(binary, port);
        else throw std::runtime_error("unknown mode " + mode);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "net test failed: " << e.what() << '\n';
        return 1;
    }
}
