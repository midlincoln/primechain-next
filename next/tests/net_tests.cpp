// Tests for PrimeChain Next A3.2 N2: the validator program and its links (docs/validator-program.md).
// A3.2 N3: the public port, the reference miner and the wallet (docs/miner-and-wallet.md).
// Usage: primechain-next-net-tests state | mempool
//        primechain-next-net-tests handshake|corrupt <validator binary> <first port>
//        primechain-next-net-tests three|restart|public|flood|limits|conncaps|backoff|wallet
//                                  <validator> <miner> <wallet> <first port>
//
// `state` runs in process (the durable state file, the deciding record). The other modes start real
// validator processes on 127.0.0.1, ports <first port> .. +7 (CTest uses 19340 and up; never v1's
// 8339-8341, never 9339-9341). Each process runs in its own systemd scope with MemoryMax=150M (when
// `systemd-run --user` works; PCNEXT_NET_NO_SCOPE=1 turns that off). Processes are stopped by the PID
// this program started, never by name.
#include "cash_wallet.hpp"
#include "client.hpp"
#include "config.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/pratt.hpp"
#include "primechain_next/checkpoint.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/mining.hpp"
#include "primechain_next/durable_file.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/query.hpp"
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
#include <algorithm>
#include <deque>
#include <atomic>
#include <random>
#include <thread>
#include <unistd.h>

using namespace primechain::next;
using namespace primechain::next::validator;
namespace fs = std::filesystem;
namespace crypto = primechain::crypto;

namespace {

std::size_t checks = 0;
std::string g_miner, g_wallet;  // A3.2 N3: the reference miner and wallet binaries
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

// A3.2 N3: how a test network is set up.
struct NetOptions {
    bool dev_miner{true};
    bool public_port{false};
    std::map<Param, std::uint64_t> parameters;  // genesis starting values
    std::string extra;                          // more config lines, for every validator
    // A3.2 N4: the public ports `public_offset` above the validator links (60 before N4), and with `blocks`
    // block-file ports `blocks_offset` away, every validator naming the others as block peers.
    int public_offset{60};
    bool blocks{false};
    int blocks_offset{-100};
};

struct Net {
    NetOptions options;
    std::string binary, root, network;
    std::uint16_t base{0};
    std::size_t n{3};
    std::vector<std::string> dirs, configs, ids;
    std::vector<Proc> procs;
    std::vector<Usage> last_usage;
    std::string genesis;

    Net(std::string bin, std::uint16_t first_port, std::string net = "test-n2", std::size_t count = 3, NetOptions o = {})
        : options(std::move(o)), binary(std::move(bin)), root(tempRoot()), network(std::move(net)), base(first_port), n(count) {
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
        if (!options.parameters.empty()) {  // starting values (D20), the same for every validator
            std::ofstream out(genesis, std::ios::app);
            for (const auto& [id, value] : options.parameters)
                out << "parameter " << static_cast<std::uint32_t>(id) << " " << value << "\n";
        }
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
    // A3.2 N3: public ports 60 above the validator links (19400 and up in CTest).
    std::uint16_t publicPort(std::size_t i) const { return static_cast<std::uint16_t>(base + options.public_offset + static_cast<int>(i)); }
    std::uint16_t blocksPort(std::size_t i) const { return static_cast<std::uint16_t>(base + options.blocks_offset + static_cast<int>(i)); }
    client::Endpoint publicEndpoint(std::size_t i) const { return {"127.0.0.1", publicPort(i)}; }
    void writeConfig(std::size_t i, const std::string& extra = "") {
        std::ostringstream c;
        c << "network = " << network << "\n"
          << "data_dir = " << dirs[i] << "\n"
          << "genesis = " << genesis << "\n"
          << "listen = 127.0.0.1:" << port(i) << "\n";
        if (options.dev_miner) c << "dev_miner = on\n"
                                 << "dev_miner_period_ms = 200\n";
        if (options.public_port) c << "public_listen = 127.0.0.1:" << publicPort(i) << "\n";
        if (options.blocks) {
            c << "blocks_listen = 127.0.0.1:" << blocksPort(i) << "\n";
            for (std::size_t j = 0; j < n; ++j)
                if (j != i) c << "block_peer = 127.0.0.1:" << blocksPort(j) << "\n";
        }
        c << options.extra;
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


// ---------------------------------------------------------------- A3.2 N3: miner and wallet processes

// The public-port options most tests use: no dev miner, the public port on.
NetOptions publicNet(std::map<Param, std::uint64_t> parameters = {}) {
    NetOptions o;
    o.dev_miner = false;
    o.public_port = true;
    o.parameters = std::move(parameters);
    return o;
}

// Runs a short tool (keygen, balance, transfer) to completion; its output goes to `out`.
int runTool(const std::string& binary, const std::vector<std::string>& args, const std::string& out, double timeout_s = 60) {
    const pid_t pid = ::fork();
    require(pid >= 0, "fork");
    if (pid == 0) {
        const int fd = ::open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) { ::dup2(fd, 1); ::dup2(fd, 2); ::close(fd); }
        std::vector<std::string> argv{binary};
        argv.insert(argv.end(), args.begin(), args.end());
        std::vector<char*> c;
        for (auto& a : argv) c.push_back(a.data());
        c.push_back(nullptr);
        ::execv(c[0], c.data());
        ::_exit(127);
    }
    Proc p{pid, out};
    const int rc = waitExit(p, timeout_s);
    if (rc < 0) killHard(p);
    return rc;
}

std::string newMinerKey(const Net& net, const std::string& name) {
    const std::string key = net.root + "/" + name + ".key";
    require(runTool(g_miner, {"keygen", "--key", key}, net.root + "/" + name + "-keygen.txt") == 0, "miner keygen " + name);
    return key;
}

std::string addressOf(const Net& net, const std::string& key) {
    const std::string out = net.root + "/address.txt";
    require(runTool(g_wallet, {"address", "--key", key}, out) == 0, "address of " + key);
    std::string a = slurp(out);
    while (!a.empty() && (a.back() == '\n' || a.back() == '\r')) a.pop_back();
    return a;
}

// The reference miner, connected from `bind` to the public ports of `to` (the first one first).
Proc startMiner(const Net& net, const std::string& key, const std::string& name, const std::vector<std::size_t>& to,
                const std::string& bind, const std::vector<std::string>& extra = {}) {
    std::vector<std::string> args{"mine", "--network", net.network, "--key", key, "--bind", bind, "--period-ms", "100"};
    for (auto i : to) {
        args.push_back("--connect");
        args.push_back("127.0.0.1:" + std::to_string(net.publicPort(i)));
    }
    args.insert(args.end(), extra.begin(), extra.end());
    return spawn(g_miner, args, net.root + "/" + name + ".log");
}

void stopProc(Proc& p) {  // SIGTERM by the PID we started, then SIGKILL
    if (p.pid <= 0) return;
    ::kill(p.pid, SIGTERM);
    if (waitExit(p, 10) < 0) killHard(p);
}

std::size_t occurrences(const std::string& text, const std::string& what) {
    std::size_t c = 0;
    for (auto at = text.find(what); at != std::string::npos; at = text.find(what, at + 1)) ++c;
    return c;
}

// Decision times (UTC seconds, from the log's timestamps) in [from, to).
double wallSeconds() {
    timespec ts{};
    ::clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) / 1e9;
}
std::vector<double> decisionTimes(const std::string& log, double from, double to) {
    std::vector<double> out;
    std::istringstream in(log);
    std::string line;
    while (std::getline(in, line)) {
        if (line.find(" decided h=") == std::string::npos || line.size() < 24) continue;
        std::tm tm{};
        if (!::strptime(line.substr(0, 19).c_str(), "%Y-%m-%dT%H:%M:%S", &tm)) continue;
        const double t = static_cast<double>(::timegm(&tm)) + std::atof(line.substr(19, 4).c_str());
        if (t >= from && t < to) out.push_back(t);
    }
    return out;
}
struct Intervals {
    std::size_t decisions{0};
    double median{0}, mean{0}, p90{0}, max{0};
    std::string text() const {
        std::ostringstream o;
        o << decisions << " decisions, interval median " << median * 1000 << " ms, mean " << mean * 1000 << " ms, p90 "
          << p90 * 1000 << " ms, max " << max * 1000 << " ms";
        return o.str();
    }
};
// How long after the first of the others validator `i` decided each instance (its lag), in [from, to).
std::vector<double> decisionLags(const Net& net, std::size_t i, double from, double to) {
    std::vector<std::map<std::string, double>> at(net.n);
    for (std::size_t v = 0; v < net.n; ++v) {
        std::istringstream in(slurp(net.log(v)));
        std::string line;
        while (std::getline(in, line)) {
            const auto d = line.find(" decided h=");
            if (d == std::string::npos || line.size() < 24) continue;
            std::tm tm{};
            if (!::strptime(line.substr(0, 19).c_str(), "%Y-%m-%dT%H:%M:%S", &tm)) continue;
            const auto kind = line.find(" kind=", d);
            at[v][line.substr(d, kind - d)] = static_cast<double>(::timegm(&tm)) + std::atof(line.substr(19, 4).c_str());
        }
    }
    std::vector<double> lags;
    for (const auto& [id, t] : at[i]) {
        if (t < from || t >= to) continue;
        double first = t;
        for (std::size_t v = 0; v < net.n; ++v)
            if (v != i && at[v].count(id)) first = std::min(first, at[v].at(id));
        lags.push_back(t - first);
    }
    std::sort(lags.begin(), lags.end());
    return lags;
}
std::string lagText(const std::vector<double>& lags) {
    if (lags.empty()) return "none";
    std::ostringstream o;
    o << "median " << lags[lags.size() / 2] * 1000 << " ms, p90 " << lags[std::min(lags.size() - 1, lags.size() * 9 / 10)] * 1000
      << " ms, max " << lags.back() * 1000 << " ms";
    return o.str();
}

Intervals intervals(const std::vector<double>& t) {
    Intervals r;
    r.decisions = t.size();
    std::vector<double> d;
    for (std::size_t i = 1; i < t.size(); ++i) d.push_back(t[i] - t[i - 1]);
    if (d.empty()) return r;
    std::vector<double> s = d;
    std::sort(s.begin(), s.end());
    r.median = s[s.size() / 2];
    r.p90 = s[std::min(s.size() - 1, s.size() * 9 / 10)];
    r.max = s.back();
    for (double x : d) r.mean += x;
    r.mean /= static_cast<double>(d.size());
    return r;
}

// A frame with any header: for refusals the validator must make from the header alone.
Bytes rawFrame(const std::string& network, std::uint8_t type, const Bytes& body, std::optional<std::uint32_t> length = std::nullopt) {
    const std::uint32_t len = length ? *length : static_cast<std::uint32_t>(wire::kHeaderTail + body.size());
    Bytes f;
    for (int shift = 24; shift >= 0; shift -= 8) f.push_back(static_cast<std::uint8_t>(len >> shift));
    f.push_back(wire::kWireVersion);
    const auto tag = wire::networkTag(network);
    f.insert(f.end(), tag.begin(), tag.end());
    f.push_back(type);
    f.insert(f.end(), body.begin(), body.end());
    return f;
}

wire::Context publicContext(const Net& net) { return wire::makeContext(net.network, wire::kPublicPort, defaultParameters()); }

// Reads replies for `timeout_s`, or until `want` arrived; false if the validator closed the connection.
bool replies(client::Connection& c, double timeout_s, std::vector<wire::Message>& got, std::size_t want = SIZE_MAX) {
    const double until = seconds() + timeout_s;
    while (got.size() < want) {
        const double left = until - seconds();
        if (left <= 0) return true;
        wire::Message m;
        std::string error;
        if (c.receive(m, left, error)) { got.push_back(std::move(m)); continue; }
        if (!c.connected()) return false;
    }
    return true;
}

std::size_t countResults(const std::vector<wire::Message>& got, wire::ResultCode code, const std::string& reason = "") {
    std::size_t n = 0;
    for (const auto& m : got)
        if (const auto* r = std::get_if<wire::SubmissionResult>(&m); r && r->code == code && r->reason.find(reason) != std::string::npos) ++n;
    return n;
}
std::size_t countStatus(const std::vector<wire::Message>& got) {
    std::size_t n = 0;
    for (const auto& m : got) n += std::holds_alternative<wire::Status>(m) ? 1 : 0;
    return n;
}

// ---------------------------------------------------------------- three: three processes decide blocks

void threeTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    // A3.2 N3: the blocks are mined by the reference miner over the public port (no dev miner).
    Net net(binary, base, "test-n2", 3, publicNet());
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    Proc miner = startMiner(net, newMinerKey(net, "miner"), "miner", {0, 1, 2}, "127.0.0.2");
    require(net.waitHeight(15, 180, allOf(net)), "three validators decide blocks (height 15) mined over the public port");
    stopProc(miner);
    require(slurp(net.root + "/miner.log").find(": accepted") != std::string::npos, "the miner's submissions were accepted");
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
    // A3.2 N3: the reference miner, connected to all three public ports, moves on when its validator dies.
    Net net(binary, base, "test-n2", 3, publicNet());
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    Proc miner = startMiner(net, newMinerKey(net, "miner"), "miner", {0, 1, 2}, "127.0.0.2");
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
    stopProc(miner);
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
    // A test network's shorter ring mortgage periods in the genesis file: read back, in the policy, and another
    // genesis hash; without the lines the protocol's values and the same file as before.
    {
        GenesisFile quick = g, back;
        quick.lien_min_grace = 1200;
        quick.auction_blocks = 600;
        const std::string path = net.root + "/genesis-quick.txt";
        require(writeGenesisFile(path, quick, error) && readGenesisFile(path, back, error), "short periods: " + error);
        require(policyFor(back).lien_min_grace == 1200 && policyFor(back).auction_blocks == 600, "the periods reach the policy");
        require(genesisHash(policyFor(back), back.genesis) == genesisHash(policyFor(quick), quick.genesis) &&
                    genesisHash(policyFor(back), back.genesis) != genesis,
                "the periods are part of the genesis hash");
        require(policyFor(g).lien_min_grace == kLienMinGrace && policyFor(g).auction_blocks == kAuctionBlocks &&
                    slurp(net.genesis).find("auction_blocks") == std::string::npos,
                "by default the protocol's periods");
        const std::string text = slurp(path);
        spit(path, text.substr(0, text.find("auction_blocks")) + "auction_blocks 1\n");
        require(!readGenesisFile(path, back, error), "an auction of one block is refused");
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
        auto count = [](const std::string& s, const std::string& what) {
            std::size_t c = 0;
            for (auto at = s.find(what); at != std::string::npos; at = s.find(what, at + 1)) ++c;
            return c;
        };
        // Validator 0's log already has one "wrong genesis" (the hand-made handshake above): wait for a second,
        // from the new process (validator 0 redials it after its back-off, up to 16 s).
        const double until = seconds() + 60;
        while (seconds() < until && !(count(slurp(net.log(0)), "wrong genesis") >= 2 && logHas(net, 2, "wrong genesis"))) sleepMs(200);
        const std::string l0 = slurp(net.log(0)), l2 = slurp(net.log(2));
        require(count(l0, "wrong genesis") >= 2 && count(l2, "wrong genesis") >= 1,
                "a validator with another genesis is refused, and refuses (logged on both sides)\n--- log 0 (tail):\n" +
                    l0.substr(l0.size() > 3000 ? l0.size() - 3000 : 0) + "\n--- log 2:\n" + l2.substr(0, 3000));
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
            pratt::certify(s);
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


// ---------------------------------------------------------------- A3.2 N3: public: the miner over the public port

// Three validators and the reference miner, which talks only to validator 0's public port: validator 0
// relays what it accepts, so every proposer has the work and nearly every decision is in round 0.
void publicTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n3", 3, publicNet());
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    Proc miner = startMiner(net, newMinerKey(net, "miner"), "miner", {0}, "127.0.0.2");
    require(net.waitHeight(12, 180, allOf(net)), "three validators decide blocks mined over validator 0's public port (height 12)");
    std::uint64_t h = 0;
    require(net.agree(allOf(net), 30, h), "the three agree on the tip");
    stopProc(miner);
    const auto s0 = net.status(0), s1 = net.status(1), s2 = net.status(2);
    require(num(s0, "public_accepted") > 0 && num(s0, "public_relayed") == num(s0, "public_accepted"),
            "validator 0 accepted the miner's submissions and relayed each once");
    require(num(s1, "public_accepted") == 0 && num(s2, "public_accepted") == 0 && num(s1, "public_relayed") == 0,
            "validators 1 and 2 got the work only by relay (and relay nothing further)");
    require(num(s0, "public_statuses") > 0, "the miner read STATUS");
    require(num(s0, "public_violations") == 0, "an honest miner causes no violation");
    // Relay: proposers other than validator 0 had the work, so decisions are in round 0.
    const std::string log1 = slurp(net.log(1));
    const std::size_t decided = occurrences(log1, " decided h="), round0 = occurrences(log1, " round=0 ");
    require(decided >= 10 && round0 * 10 >= decided * 8, "at least 80% of decisions in round 0 (" + std::to_string(round0) + " of " +
                                                              std::to_string(decided) + ")");
    // STATUS carries the frontiers a miner needs (the miner's `status` command).
    {
        const std::string out = net.root + "/miner-status.txt";
        require(runTool(g_miner, {"status", "--network", net.network, "--connect", "127.0.0.1:" + std::to_string(net.publicPort(1)),
                                  "--bind", "127.0.0.2"},
                        out) == 0,
                "miner status");
        const std::string text = slurp(out);
        require(text.find("chain_frontier: ") != std::string::npos && text.find("accepted_frontier: ") != std::string::npos,
                "STATUS carries the chain and accepted frontiers");
    }
    // Pending submissions are released after their decisions (F9): none is left pending.
    require(num(net.status(0), "public_pending") <= 1, "pending submissions released after decisions");
    const std::string mlog = slurp(net.root + "/miner.log");
    std::cout << "  miner: " << occurrences(mlog, ": accepted") << " accepted, " << occurrences(mlog, ": refused") << " refused (stale), "
              << occurrences(mlog, ": busy") << " busy; validator 1: " << round0 << " of " << decided << " decisions in round 0\n";
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net public: PASS (" << checks << " checks; height " << h << ", " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- A3.2 N3: flood

// One machine, one core: the flooder sleeps between bursts (about a third of the CPU at most) and runs
// for a fixed time, so the test stays bounded. Its network has rate limits and back-off raised so high
// that they never stop the flood: only the event loop's separation (F13) protects consensus.
struct Flood {
    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> frames{0}, bytes{0}, connects{0}, closed{0};
};

void floodLoop(const Net& net, Flood& f, const std::string& bind, std::uint32_t seed) {
    std::mt19937_64 rng(seed);
    const wire::Context ctx = publicContext(net);
    std::string error;
    auto junkKey = newKey(error);
    if (!junkKey) return;
    // A correctly built range, anchored to the current tip, whose signature is then broken: the most
    // expensive junk (divisors checked, then one ML-DSA verification) for a validator to refuse.
    auto badRange = [&](const wire::Status& s) {
        mining::ChainView v{net.network, s.tip, s.chain_frontier, s.accepted_frontier};
        auto w = mining::nextWork(v, junkKey->public_key, junkKey->secret_key, 200, error);
        if (!w) return Bytes{};
        wire::Message m = std::visit([](const auto& x) { return wire::Message(x); }, *w);
        std::visit([](auto& x) {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_same_v<T, RangeSubmission> || std::is_same_v<T, PrimeSubmission>) x.signature[7] ^= 0x40;
        }, m);
        Bytes out;
        wire::encodeFrame(m, ctx, out, error);
        return out;
    };
    // The junk is made once (the flooder's CPU goes into sending it, not into making it).
    std::vector<Bytes> bursts(6);
    for (int i = 0; i < 50; ++i) {  // 1: validator-side types, votes and proposals with junk bodies
        Bytes body(200 + rng() % 2000);
        for (auto& b : body) b = static_cast<std::uint8_t>(rng());
        const auto f2 = rawFrame(net.network, i % 2 ? 1 : 2, body);
        bursts[1].insert(bursts[1].end(), f2.begin(), f2.end());
    }
    for (int i = 0; i < 20; ++i) {  // 2: undecodable submissions of legal size
        Bytes body(1000 + rng() % 60000);
        for (auto& b : body) b = static_cast<std::uint8_t>(rng());
        const auto f2 = rawFrame(net.network, static_cast<std::uint8_t>(32 + rng() % 8), body);
        bursts[2].insert(bursts[2].end(), f2.begin(), f2.end());
    }
    {
        const Bytes req = frameOf(wire::StatusRequest{}, ctx);  // 3: status requests at full speed
        for (int i = 0; i < 500; ++i) bursts[3].insert(bursts[3].end(), req.begin(), req.end());
    }
    bursts[4] = rawFrame(net.network, 34, Bytes(1000, 0x11), 64u << 20);  // 4: oversized (closed from 4 bytes)
    bursts[5].resize(65536);                                               // 5 (and 0 without a range): junk bytes
    for (auto& b : bursts[5]) b = static_cast<std::uint8_t>(rng());
    bursts[0] = bursts[5];
    while (!f.stop) {
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in local{}, addr{};
        local.sin_family = addr.sin_family = AF_INET;
        ::inet_pton(AF_INET, bind.c_str(), &local.sin_addr);
        addr.sin_port = htons(net.publicPort(0));
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof local) != 0 ||
            ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
            if (fd >= 0) ::close(fd);
            sleepMs(20);
            continue;
        }
        ++f.connects;
        // A fresh anchor for the expensive junk: ask for STATUS on this connection.
        Bytes range;
        {
            Bytes req = frameOf(wire::StatusRequest{}, ctx);
            (void)!::send(fd, req.data(), req.size(), MSG_NOSIGNAL);
            Bytes buf;
            const double until = seconds() + 1;
            while (seconds() < until && range.empty()) {
                pollfd p{fd, POLLIN, 0};
                if (::poll(&p, 1, 50) <= 0) continue;
                std::uint8_t chunk[4096];
                const ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
                if (n <= 0) break;
                buf.insert(buf.end(), chunk, chunk + n);
                while (buf.size() >= 4) {
                    const std::uint32_t len = (std::uint32_t(buf[0]) << 24) | (std::uint32_t(buf[1]) << 16) | (std::uint32_t(buf[2]) << 8) | buf[3];
                    if (buf.size() < 4 + len) break;
                    wire::Message m;
                    if (wire::decodeFrame(Bytes(buf.begin(), buf.begin() + 4 + len), ctx, m, error) == wire::Refusal::None)
                        if (const auto* s = std::get_if<wire::Status>(&m)) range = badRange(*s);
                    buf.erase(buf.begin(), buf.begin() + 4 + len);
                }
            }
        }
        // Bursts until the validator closes the connection or the flood ends.
        Bytes many;  // too many submissions: 100 copies of the broken range (each a fresh frame)
        for (int i = 0; i < 100 && !range.empty(); ++i) many.insert(many.end(), range.begin(), range.end());
        bool open = true;
        for (int burst = 0; open && !f.stop; ++burst) {
            const std::size_t kind = rng() % 6;
            const Bytes& out = kind == 0 && !many.empty() ? many : bursts[kind];
            std::size_t done = 0;
            const double until = seconds() + 0.05;
            while (done < out.size() && seconds() < until) {
                const ssize_t n = ::send(fd, out.data() + done, out.size() - done, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n > 0) {
                    done += static_cast<std::size_t>(n);
                    f.bytes += static_cast<std::uint64_t>(n);
                    continue;
                }
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { sleepMs(1); continue; }
                open = false;
                break;
            }
            f.frames += 1;
            // Drain replies without reading them carefully (a flooder may not read at all; the validator
            // then closes it for not reading its replies).
            std::uint8_t sink[65536];
            while (::recv(fd, sink, sizeof sink, MSG_DONTWAIT) > 0) {}
            sleepMs(15);  // CPU bound: a burst, then a pause
        }
        ++f.closed;
        ::close(fd);
    }
}

void floodTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    // Limits that never stop the flood (rate, bytes, back-off): what protects consensus is the loop.
    Net net(binary, base, "test-n3-flood", 3,
            publicNet({{Param::PublicMessagesPerSecond, 1000000}, {Param::PublicBytesPerSecond, 1u << 30},
                       {Param::PublicViolations, 1000000}, {Param::PublicConnectionsPerIp, 64}}));
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    // Two honest miners: "pace" on validator 1 (not flooded) keeps consensus fed whatever happens to
    // validator 0's public port, so the decision interval measures consensus (validator 0 still proposes
    // in its rounds and votes in every one); "honest" is the second client on validator 0, next to the
    // flood, whose valid submissions must still get in.
    Proc pace = startMiner(net, newMinerKey(net, "pace"), "pace", {1}, "127.0.0.2");
    Proc miner = startMiner(net, newMinerKey(net, "honest"), "honest", {0}, "127.0.0.7", {"--period-ms", "150"});
    require(net.waitHeight(5, 180, allOf(net)), "the network runs (height 5)");
    const double window = std::getenv("PCNEXT_FLOOD_SECONDS") ? std::atof(std::getenv("PCNEXT_FLOOD_SECONDS")) : 30;
    // 1. Baseline: no flood.
    for (std::size_t i = 0; i < 3; ++i) net.sample(i);
    std::vector<Usage> u0 = net.last_usage;
    const std::string honest_log = net.root + "/honest.log";
    const double b0 = wallSeconds();
    sleepMs(static_cast<int>(window * 1000));
    const double b1 = wallSeconds();
    for (std::size_t i = 0; i < 3; ++i) net.sample(i);
    std::vector<Usage> u1 = net.last_usage;
    const std::size_t honest_before = occurrences(slurp(honest_log), ": accepted");
    const std::size_t honest_offset = slurp(honest_log).size();
    const Usage tester0 = usageOf(::getpid()), miner0 = usageOf(miner.pid);
    // 2. The flood: four addresses, each reconnecting as soon as it is closed.
    Flood flood;
    std::vector<std::thread> threads;
    const double f0 = wallSeconds();
    for (int i = 0; i < 2; ++i)
        threads.emplace_back([&, i] {
            const std::string a = "127.0.0." + std::to_string(3 + i);
            floodLoop(net, flood, a, 1234u + static_cast<std::uint32_t>(i));
        });
    std::uint64_t peak_kb = 0;
    const double until = seconds() + window;
    while (seconds() < until) {
        sleepMs(1000);
        if (net.procs[0].running()) peak_kb = std::max(peak_kb, usageOf(net.procs[0].pid).rss_kb);
        for (std::size_t i = 0; i < 3; ++i)
            if (exited(net.procs[i])) throw std::runtime_error("validator " + std::to_string(i) + " died under the flood:\n" + slurp(net.log(i)));
    }
    flood.stop = true;
    for (auto& t : threads) t.join();
    const double f1 = wallSeconds();
    for (std::size_t i = 0; i < 3; ++i) net.sample(i);
    std::vector<Usage> u2 = net.last_usage;
    const std::size_t honest_during = occurrences(slurp(honest_log), ": accepted") - honest_before;
    const Usage tester1 = usageOf(::getpid()), miner1 = usageOf(miner.pid);
    // The honest miner's round trip (submission to its SUBMISSION_RESULT), before and during the flood.
    auto roundTrips = [&](const std::string& text) {
        std::vector<double> v;
        for (auto at = text.find(" ms\n"); at != std::string::npos; at = text.find(" ms\n", at + 1)) {
            const auto in = text.rfind(" in ", at);
            if (in != std::string::npos) v.push_back(std::atof(text.substr(in + 4, at - in - 4).c_str()) / 1000.0);
        }
        std::sort(v.begin(), v.end());
        return v;
    };
    const std::string hl = slurp(honest_log);
    const auto rtt_before = roundTrips(hl.substr(0, honest_offset)), rtt_during = roundTrips(hl.substr(honest_offset));
    sleepMs(2000);
    stopProc(miner);
    stopProc(pace);
    const auto s0 = net.status(0);
    const Intervals base_iv = intervals(decisionTimes(slurp(net.log(0)), b0, b1));
    const Intervals flood_iv = intervals(decisionTimes(slurp(net.log(0)), f0, f1));
    const auto base_lag = decisionLags(net, 0, b0, b1), flood_lag = decisionLags(net, 0, f0, f1);
    std::cout << "  without flood: " << base_iv.text() << "\n  with flood:    " << flood_iv.text() << "\n"
              << "  validator 0's decision lag behind the first of the others: without flood " << lagText(base_lag)
              << "; with flood " << lagText(flood_lag) << "\n"
              << "  flood: " << flood.connects << " connections, " << flood.frames << " bursts, " << flood.bytes / 1048576.0
              << " MB sent in " << f1 - f0 << " s\n"
              << "  validator 0: frames " << num(s0, "public_frames") << ", refused frames " << num(s0, "public_refused_frames")
              << ", checked " << num(s0, "public_checked") << ", refused submissions " << num(s0, "public_refused")
              << ", pending-limited " << num(s0, "public_pending_limited") << ", busy " << num(s0, "public_busy") << ", closed "
              << num(s0, "public_closed") << ", turns cut by count/time/deadline " << num(s0, "public_turns_cut_count") << "/"
              << num(s0, "public_turns_cut_time") << "/" << num(s0, "public_turns_deferred") << ", yielded to validator links "
              << num(s0, "public_turns_yielded") << "\n"
              << "  honest miner: " << honest_before << " accepted before the flood, " << honest_during << " during it; "
              << "submission round trip before: " << lagText(rtt_before) << "; during: " << lagText(rtt_during) << "\n"
              << "  CPU during the flood: the flooder (test process) " << (tester1.cpu_s - tester0.cpu_s) / (f1 - f0) * 100
              << "%, the honest miner " << (miner1.cpu_s - miner0.cpu_s) / (f1 - f0) * 100 << "%\n";
    for (std::size_t i = 0; i < 3; ++i)
        std::cout << "  validator " << i << ": CPU " << (u1[i].cpu_s - u0[i].cpu_s) / (b1 - b0) * 100 << "% without, "
                  << (u2[i].cpu_s - u1[i].cpu_s) / (f1 - f0) * 100 << "% with the flood; RSS " << u2[i].rss_kb / 1024.0
                  << " MB, peak " << u2[i].peak_kb / 1024.0 << " MB\n";
    require(flood.connects > 10 && num(s0, "public_refused_frames") > 100, "the flood reached validator 0");
    require(base_iv.decisions >= 5 && flood_iv.decisions >= 5, "decisions with and without the flood");
    // Consensus keeps its pace: the median interval (in the flooded validator's own log) at most 1.5 times
    // (plus 100 ms) the baseline.
    require(flood_iv.median <= base_iv.median * 1.5 + 0.1,
            "the decision interval under the flood stays near the baseline (" + std::to_string(flood_iv.median) + " s vs " +
                std::to_string(base_iv.median) + " s)");
    require(honest_during > 0, "the honest client's valid submissions still get in during the flood");
    // The flooded validator itself keeps up: it decides within 250 ms of the others (median).
    require(!flood_lag.empty() && flood_lag[flood_lag.size() / 2] <= 0.25, "validator 0 keeps up with the others under the flood");
    std::uint64_t h = 0;
    require(net.agree(allOf(net), 30, h), "the three agree after the flood");
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net flood: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- A3.2 N3: per-client limits

void limitsTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    // One validator (it decides alone), small limits, and no back-off within the test.
    Net net(binary, base, "test-n3-limits", 1,
            publicNet({{Param::PendingPerClient, 4}, {Param::PublicMessagesPerSecond, 5},
                       {Param::PublicBytesPerSecond, 128u << 10}, {Param::PublicViolations, 1000000}}));
    net.start(0);
    const wire::Context ctx = publicContext(net);
    std::string error;
    // 1. Message size [15]: a RANGE body over 256 KB but within the largest public frame (a reveal) is
    //    refused from its header, its body skipped, and the connection goes on; a length above every
    //    public limit closes the connection.
    {
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.2", 5, error), "connect: " + error);
        require(c.sendRaw(rawFrame(net.network, 32, Bytes((256u << 10) + 100, 7)), error), "send: " + error);
        std::vector<wire::Message> got;
        replies(c, 5, got, 1);
        require(countResults(got, wire::ResultCode::Refused, "oversized") == 1, "a RANGE over parameter 15 is refused (oversized)");
        require(c.status(5, error).has_value(), "the connection goes on after a refused frame: " + error);
        require(c.sendRaw(rawFrame(net.network, 34, Bytes(16, 7), 300u << 10), error), "send");
        got.clear();
        require(!replies(c, 5, got) && countResults(got, wire::ResultCode::Refused, "oversized") == 1,
                "a length above every public limit is refused and the connection closed");
        std::cout << "  message size: refused (and skipped), or refused and closed\n";
    }
    // 2. Validator-side types (rule 7): refused from the header, the connection goes on.
    {
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.7", 5, error), "connect");
        std::size_t sent = 0;
        for (std::uint8_t t : {1, 2, 3, 4, 5, 6, 16, 17}) {
            require(c.sendRaw(rawFrame(net.network, t, Bytes(100, 1)), error), "send");
            ++sent;
        }
        std::vector<wire::Message> got;
        replies(c, 5, got, sent);
        require(countResults(got, wire::ResultCode::Refused, "is not accepted on the public port") == sent,
                "PROPOSAL, VOTE, DECISION, SYNC_REQUEST, HELLO, AUTH, BLOCKS_* are refused on the public port");
        require(c.status(5, error).has_value(), "and the connection goes on: " + error);
        std::cout << "  validator-side types: " << sent << " refused from the header\n";
    }
    sleepMs(2500);  // the frame bucket refills
    // 3. Pending submissions per client [15] = 4. Alice mines a few blocks (the reference miner), then
    //    sends ten valid transfers with nonces 2..11 in one write: they wait in the mempool (nonce 1 is
    //    missing), so four are accepted and stay pending, and the other six are refused as busy.
    {
        const std::string key_path = newMinerKey(net, "alice");
        Proc miner = startMiner(net, key_path, "alice-miner", {0}, "127.0.0.8", {"--period-ms", "400", "--height", "5"});
        require(waitExit(miner, 120) == 0, "Alice mines to height 5");
        KeyPair alice;
        require(readKeyFile(key_path, alice, error), "key: " + error);
        const Address a = crypto::addressFromProtocolPublicKey(alice.public_key);
        client::Connection probe(net.network);  // queries from another address: this one's frames are counted
        require(probe.open(net.publicEndpoint(0), "127.0.0.6", 5, error), "connect");
        const auto account = probe.account(a, 5, error);
        require(account && !account->holdings.empty() && account->nonce == 0, "Alice's account: " + error);
        const auto& h = account->holdings.front();
        Bytes all;
        for (std::uint64_t nonce = 2; nonce <= 11; ++nonce) {
            Transfer t;
            t.network_id = net.network;
            t.sender = a;
            t.inputs.push_back({h.asset, Amount(11)});
            t.outputs.push_back({h.asset, Amount(1), "PCsomeone"});
            t.fee_asset = h.asset;
            t.fee = Amount(10);
            t.nonce = nonce;
            t.signature = *crypto::signProtocolMessage(alice.secret_key, transferSigningPayload(t), error);
            const auto f = frameOf(t, ctx);
            all.insert(all.end(), f.begin(), f.end());
        }
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.3", 5, error), "connect");
        require(c.sendRaw(all, error), "send");
        std::vector<wire::Message> got;
        replies(c, 10, got, 10);
        const std::size_t busy = countResults(got, wire::ResultCode::Busy, "parameter 15");
        const std::size_t accepted = countResults(got, wire::ResultCode::Accepted);
        require(accepted == 4 && busy == 6, "pending per client: " + std::to_string(accepted) + " accepted, " + std::to_string(busy) +
                                                " busy");
        require(num(net.status(0), "public_pending") == 4, "four pending in the status");
        std::cout << "  pending submissions per client (4): 4 accepted and pending, 6 refused as busy\n";
    }
    sleepMs(2500);
    // 4. Frames per second [74] = 5 (10 of burst): 30 STATUS_REQUESTs at once, 10 answered, 20 refused.
    {
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.4", 5, error), "connect");
        Bytes all;
        const Bytes req = frameOf(wire::StatusRequest{}, ctx);
        for (int i = 0; i < 30; ++i) all.insert(all.end(), req.begin(), req.end());
        require(c.sendRaw(all, error), "send");
        std::vector<wire::Message> got;
        replies(c, 5, got, 30);
        const std::size_t statuses = countStatus(got), limited = countResults(got, wire::ResultCode::Busy, "parameter 74");
        require(statuses >= 10 && statuses <= 12 && statuses + limited == 30,
                "frames per second per client: " + std::to_string(statuses) + " answered, " + std::to_string(limited) + " rate-limited");
        std::cout << "  frames per second: " << statuses << " answered, " << limited << " refused (rate limit)\n";
    }
    // 5. Bytes per second [75] = 128 KB/s: 1 MB of frames is read no faster (TCP backpressure), and every
    //    frame is still answered.
    {
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.5", 5, error), "connect");
        Bytes all;
        for (int i = 0; i < 4; ++i) {
            const auto f = rawFrame(net.network, 39, Bytes(250u << 10, static_cast<std::uint8_t>(i)));  // undecodable RING_WORKs
            all.insert(all.end(), f.begin(), f.end());
        }
        const double start = seconds();
        std::thread writer([&] { std::string e; c.sendRaw(all, e); });
        std::vector<wire::Message> got;
        replies(c, 30, got, 4);
        writer.join();
        const double took = seconds() - start;
        require(countResults(got, wire::ResultCode::Refused, "bad body") == 4, "the four frames are answered");
        require(took >= 4.0, "1 MB at 128 KB/s (256.5 KB of burst) takes at least 4 s (" + std::to_string(took) + " s)");
        std::cout << "  bytes per second: 1 MB read in " << took << " s at 128 KB/s\n";
    }
    const auto s = net.status(0);
    require(num(s, "public_backoffs") == 0, "no back-off with parameter 78 this high");
    net.stop(0);
    std::cout << "net limits: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- A3.2 N3: connection caps

void connCapsTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n3-caps", 1, publicNet({{Param::PublicConnections, 6}, {Param::PublicConnectionsPerIp, 3}}));
    net.start(0);
    std::string error;
    std::vector<std::unique_ptr<client::Connection>> open;
    auto connect = [&](const std::string& from) {
        auto c = std::make_unique<client::Connection>(net.network);
        require(c->open(net.publicEndpoint(0), from, 5, error), "connect from " + from + ": " + error);
        return c;
    };
    // A refused connection gets one SUBMISSION_RESULT naming the parameter, then is closed.
    auto refused = [&](const std::string& from, const std::string& why) {
        auto c = connect(from);
        std::vector<wire::Message> got;
        const bool still_open = replies(*c, 5, got);
        return !still_open && countResults(got, wire::ResultCode::Busy, why) == 1;
    };
    for (int i = 0; i < 3; ++i) {
        open.push_back(connect("127.0.0.2"));
        require(open.back()->status(5, error).has_value(), "connection " + std::to_string(i) + " from 127.0.0.2 is served");
    }
    require(refused("127.0.0.2", "parameter 77"), "a fourth connection from one address is refused (parameter 77)");
    for (int i = 0; i < 3; ++i) {
        open.push_back(connect("127.0.0.3"));
        require(open.back()->status(5, error).has_value(), "connections from 127.0.0.3 are served");
    }
    require(refused("127.0.0.4", "parameter 76"), "a seventh connection in all is refused (parameter 76)");
    open.erase(open.begin());  // one closes
    sleepMs(300);
    open.push_back(connect("127.0.0.4"));
    require(open.back()->status(5, error).has_value(), "after one closes, a new address is served");
    const auto s = net.status(0);
    require(num(s, "public_refused_per_ip") == 1 && num(s, "public_refused_connections") == 1 && num(s, "public_connections") == 6,
            "the refusals are counted, six connections open");
    open.clear();
    net.stop(0);
    std::cout << "net conncaps: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- A3.2 N3: back-off

void backoffTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n3-backoff", 1, publicNet({{Param::PublicViolations, 3}, {Param::PublicBackoffSeconds, 3}}));
    net.start(0);
    std::string error;
    // Three violations (validator-side frames): the connection is closed and the address backed off.
    {
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.2", 5, error), "connect");
        require(c.status(5, error).has_value(), "served before its violations");
        for (int i = 0; i < 3; ++i) require(c.sendRaw(rawFrame(net.network, 2, Bytes(50, 1)), error), "send");
        std::vector<wire::Message> got;
        require(!replies(c, 5, got), "after 3 violations the connection is closed");
        require(countResults(got, wire::ResultCode::Refused, "is not accepted on the public port") == 3, "each violation was answered");
    }
    const double backed = seconds();
    {
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.2", 5, error), "connect");
        std::vector<wire::Message> got;
        require(!replies(c, 3, got) && countResults(got, wire::ResultCode::Busy, "backed off") == 1,
                "a backed-off address is refused at once, with the reason");
    }
    {
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.3", 5, error) && c.status(5, error).has_value(),
                "another address is served meanwhile");
    }
    while (seconds() < backed + 3.5) sleepMs(100);
    {
        client::Connection c(net.network);
        require(c.open(net.publicEndpoint(0), "127.0.0.2", 5, error) && c.status(5, error).has_value(),
                "after parameter 79 (3 s) the address is served again");
    }
    require(logHas(net, 0, "public client 127.0.0.2 backed off for 3 s"), "the back-off is logged");
    require(num(net.status(0), "public_backoffs") == 1 && num(net.status(0), "public_refused_backoff") == 1, "and counted");
    net.stop(0);
    std::cout << "net backoff: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- A3.2 N3: a wallet transfer end to end

void walletTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n3-wallet", 3, publicNet());
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    const std::string key = newMinerKey(net, "alice");  // the miner's key is also Alice's wallet key
    Proc miner = startMiner(net, key, "miner", {0, 1, 2}, "127.0.0.2");
    require(net.waitHeight(6, 180, allOf(net)), "the miner earns rewards (height 6)");
    const std::string pub = "127.0.0.1:" + std::to_string(net.publicPort(1));
    auto wallet = [&](std::vector<std::string> args, const std::string& name) {
        args.insert(args.end(), {"--network", net.network, "--connect", pub, "--bind", "127.0.0.3"});
        const std::string out = net.root + "/" + name + ".txt";
        const int rc = runTool(g_wallet, args, out, 120);
        return std::make_pair(rc, slurp(out));
    };
    const auto [rc0, before] = wallet({"balance", "--key", key}, "alice-before");
    require(rc0 == 0 && before.find("holding: prime ") != std::string::npos && before.find("nonce: 0") != std::string::npos,
            "Alice's balance shows main-chain primes and nonce 0:\n" + before);
    // T1b: Bob's key is hybrid, from 24 words, locked with a passphrase; restore and lock round trip.
    const std::string pass = net.root + "/bob.pass", bad_pass = net.root + "/bad.pass";
    {
        std::ofstream(pass) << "correct horse\n";
        std::ofstream(bad_pass) << "wrong horse\n";
        ::chmod(pass.c_str(), 0600);
        ::chmod(bad_pass.c_str(), 0600);
    }
    const std::string bob_key = net.root + "/bob.key", bob2_key = net.root + "/bob2.key";
    require(runTool(g_wallet, {"keygen", "--key", bob_key, "--passphrase-file", pass}, net.root + "/bob-keygen.txt") == 0,
            "wallet keygen");
    const std::string bob = addressOf(net, bob_key);
    require(bob.rfind("pchy2_", 0) == 0 && slurp(bob_key).rfind("PCNXKEY2", 0) == 0, "Bob's key is hybrid and locked: " + bob);
    {
        std::istringstream in(slurp(net.root + "/bob-keygen.txt"));
        std::string tok, words;
        std::size_t n = 0;
        while (in >> tok) {
            if (tok.size() > 1 && tok.back() == '.' && std::isdigit(static_cast<unsigned char>(tok[0])) && in >> tok) {
                words += tok + " ";
                ++n;
            }
        }
        require(n == 24, "keygen shows 24 words");
        std::ofstream(net.root + "/bob.words") << words << "\n";
    }
    require(runTool(g_wallet, {"restore", "--key", bob2_key, "--plain", "--words-file", net.root + "/bob.words"},
                    net.root + "/bob-restore.txt") == 0 && addressOf(net, bob2_key) == bob,
            "the words restore the same address:\n" + slurp(net.root + "/bob-restore.txt"));
    require(runTool(g_wallet, {"lock", "--key", bob2_key, "--passphrase-file", pass}, net.root + "/bob-lock.txt") == 0 &&
                slurp(bob2_key).rfind("PCNXKEY2", 0) == 0 && addressOf(net, bob2_key) == bob,
            "lock adds a passphrase and keeps the address:\n" + slurp(net.root + "/bob-lock.txt"));
    const std::string alice = addressOf(net, key);
    const auto [rc1, sent] = wallet({"transfer", "--yes", "--key", key, "--to", bob, "--amount", "1000u", "--memo",
                                     "invoice 42", "--wait", "90"},
                                    "transfer");
    require(rc1 == 0 && sent.find(": accepted") != std::string::npos && sent.find("included by height") != std::string::npos,
            "the transfer is accepted and included:\n" + sent);
    require(sent.find("the memo is public and permanent") != std::string::npos, "the wallet warns about the memo (T1-0)");
    {   // T1-0: a memo above parameter 80 (64) is refused by the validator, with the reason
        const auto [rc, out] = wallet({"transfer", "--yes", "--key", key, "--to", bob, "--amount", "1u", "--memo", std::string(65, 'x')},
                                      "transfer-long-memo");
        require(rc == 1 && out.find("parameter 80") != std::string::npos, "a 65-byte memo is refused:\n" + out);
    }
    const auto at = sent.find(" P from p");  // the plan: "nonce 1: 1 outputs, 0.001000 P from p<prime> (...)"
    require(at != std::string::npos, "the plan names the prime:\n" + sent);
    const std::string prime = sent.substr(at + 9, sent.find(' ', at + 9) - at - 9);
    {   // T1b: Bob pays 100 back with his locked hybrid key; a wrong passphrase is refused first.
        const auto [rcw, wrong] = wallet({"transfer", "--yes", "--key", bob2_key, "--passphrase-file", bad_pass, "--to", alice,
                                          "--amount", "100u"},
                                         "bob-wrong-pass");
        require(rcw == 1 && wrong.find("wrong passphrase") != std::string::npos, "a wrong passphrase is refused:\n" + wrong);
        const auto [rcb, back] = wallet({"transfer", "--yes", "--key", bob2_key, "--passphrase-file", pass, "--to", alice, "--amount",
                                         "100u", "--asset", prime, "--wait", "90"},
                                        "bob-pays-back");
        require(rcb == 0 && back.find(": accepted") != std::string::npos && back.find("included by height") != std::string::npos,
                "Bob's hybrid transfer is accepted and included:\n" + back);
    }
    stopProc(miner);
    // Every validator agrees on Bob's balance (asked on each public port in turn).
    for (std::size_t i = 0; i < 3; ++i) {
        const std::string out = net.root + "/bob-" + std::to_string(i) + ".txt";
        require(runTool(g_wallet, {"balance", "--address", bob, "--network", net.network, "--connect",
                                   "127.0.0.1:" + std::to_string(net.publicPort(i)), "--bind", "127.0.0.3"},
                        out) == 0,
                "Bob's balance");
        require(slurp(out).find("holding: prime " + prime + " 890") != std::string::npos,
                "validator " + std::to_string(i) + " shows Bob 890 of prime " + prime + " (1000 - 100 - fee 10):\n" + slurp(out));
    }
    const auto [rc2, after] = wallet({"balance", "--key", key}, "alice-after");
    require(rc2 == 0 && after.find("nonce: 1") != std::string::npos && after.find("key_registered: yes") != std::string::npos,
            "Alice's nonce is 1 after the transfer");
    std::cout << "  Alice sent 1000 micro-units of prime " << prime << " to Bob (fee 10); Bob (hybrid key, locked) sent 100 back;"
                 " every validator shows it\n";
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net wallet: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// A relay that behaves like the founder's line (2026-12-26): it passes the wallet's requests on but, when told,
// holds back the validator's answers, without closing the connection. Several connections at once.
class StallRelay {
public:
    enum class Mode { Pass, EveryOther, Always, FirstBigSend };
    StallRelay(std::uint16_t port, std::uint16_t target) : target_(target) {
        listen_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        const int one = 1;
        ::setsockopt(listen_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        require(::bind(listen_, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 && ::listen(listen_, 16) == 0, "the relay listens");
        accepter_ = std::thread([this] { acceptLoop(); });
    }
    ~StallRelay() {
        stop_ = true;
        accepter_.join();
        for (auto& t : pipes_) t.join();
        ::close(listen_);
    }
    void mode(Mode m) { mode_ = m; first_big_done_ = false; }
    int connections() const { return connections_; }
    int stalled() const { return stalled_; }

private:
    void acceptLoop() {
        while (!stop_) {
            pollfd p{listen_, POLLIN, 0};
            if (::poll(&p, 1, 100) <= 0) continue;
            const int c = ::accept4(listen_, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0) continue;
            const int n = ++connections_;
            pipes_.emplace_back([this, c, n] { pipe(c, n); });
        }
    }
    void pipe(int client, int number) {
        const int server = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(target_);
        ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (::connect(server, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) { ::close(client); ::close(server); return; }
        bool hold = mode_ == Mode::Always || (mode_ == Mode::EveryOther && number % 2 == 1);
        if (hold) ++stalled_;
        std::size_t sent = 0;
        while (!stop_) {
            pollfd p[2] = {{client, POLLIN, 0}, {server, POLLIN, 0}};
            if (::poll(p, 2, 100) <= 0) continue;
            std::uint8_t buf[65536];
            if (p[0].revents) {
                const ssize_t n = ::recv(client, buf, sizeof buf, 0);
                if (n <= 0) break;
                sendAll(server, Bytes(buf, buf + n));
                sent += static_cast<std::size_t>(n);
                if (mode_ == Mode::FirstBigSend && !hold && sent > 1000 && !first_big_done_.exchange(true)) {
                    hold = true;
                    ++stalled_;
                }
            }
            if (p[1].revents) {
                const ssize_t n = ::recv(server, buf, sizeof buf, 0);
                if (n <= 0) break;
                if (!hold) sendAll(client, Bytes(buf, buf + n));  // held: read and dropped, the client gets nothing
            }
        }
        ::close(client);
        ::close(server);
    }
    std::uint16_t target_;
    int listen_{-1};
    std::atomic<bool> stop_{false}, first_big_done_{false};
    std::atomic<Mode> mode_{Mode::Pass};
    std::atomic<int> connections_{0}, stalled_{0};
    std::thread accepter_;
    std::vector<std::thread> pipes_;
};

// The wallet on a line that stalls: every command gets its answer on a fresh connection, a balance never comes
// with pages missing, and a transfer whose answer was lost is sent again without paying twice.
void stallTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-stall", 3, publicNet());
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    const std::string key = newMinerKey(net, "alice");
    Proc miner = startMiner(net, key, "miner", {0, 1, 2}, "127.0.0.2");
    require(net.waitHeight(6, 180, allOf(net)), "the miner earns rewards (height 6)");
    const std::uint16_t relay_port = static_cast<std::uint16_t>(base + 9);
    StallRelay relay(relay_port, net.publicPort(1));
    const std::string via = "127.0.0.1:" + std::to_string(relay_port);
    const std::string direct = "127.0.0.1:" + std::to_string(net.publicPort(2));
    auto wallet = [&](std::vector<std::string> args, const std::string& connect, const std::string& name) {
        args.insert(args.end(), {"--network", net.network, "--connect", connect});
        const std::string out = net.root + "/" + name + ".txt";
        const double start = seconds();
        const int rc = runTool(g_wallet, args, out, 120);
        return std::make_tuple(rc, slurp(out), seconds() - start);
    };
    const std::string alice = addressOf(net, key);
    // Every other connection gets no answers; the relay is the only validator listed.
    relay.mode(StallRelay::Mode::EveryOther);
    {
        const auto [rc, out, took] = wallet({"balance", "--address", alice}, via, "stall-balance");
        require(rc == 0 && out.find("holding: prime ") != std::string::npos && out.find("asking again on a fresh connection") != std::string::npos,
                "the balance comes on a fresh connection:\n" + out);
        require(took < 20, "and soon (" + std::to_string(took) + " s)");
        std::cout << "  balance over a stalling line: " << took << " s, " << relay.stalled() << " connection(s) held\n";
    }
    {   // The relay first and it never answers; a direct validator second answers after the stall.
        relay.mode(StallRelay::Mode::Always);
        const auto [rc, out, took] = wallet({"balance", "--address", alice}, via + "," + direct, "stall-next");
        require(rc == 0 && out.find("holding: prime ") != std::string::npos && out.find("from " + via) != std::string::npos,
                "after the stall the next validator answers:\n" + out);
        std::cout << "  the next validator after a stall: " << took << " s\n";
    }
    // The answer to a transfer is lost: the wallet sends the same bytes again and is told it is waiting.
    relay.mode(StallRelay::Mode::FirstBigSend);
    const std::string bob = addressOf(net, newMinerKey(net, "bob"));
    {
        const auto [rc, out, took] = wallet({"transfer", "--yes", "--key", key, "--to", bob, "--amount", "1000u", "--wait", "90"},
                                            via, "stall-transfer");
        require(rc == 0 && out.find("asking again on a fresh connection") != std::string::npos && out.find("included by height") != std::string::npos,
                "a transfer whose answer stalled is sent again and included:\n" + out);
        std::cout << "  transfer whose answer was lost: " << took << " s\n";
    }
    {   // 2026-12-22 fix list: pipeline-mine on a line that never answers connects again, it does not wait forever.
        relay.mode(StallRelay::Mode::Always);
        const std::string out = net.root + "/stall-pipeline.txt";
        const double start = seconds();
        const int rc = runTool(g_miner, {"pipeline-mine", "--network", net.network, "--key", key, "--connect", via, "--seconds", "22"}, out, 60);
        const std::string log = slurp(out);
        require(rc == 0 && log.find("no answer from " + via + " for 15 s; connecting again") != std::string::npos,
                "pipeline-mine connects again after 15 s of silence:\n" + log);
        std::cout << "  pipeline-mine on a silent line: reconnected, ended after " << seconds() - start << " s\n";
    }
    relay.mode(StallRelay::Mode::Pass);
    stopProc(miner);
    const auto [rcb, bal, tb] = wallet({"balance", "--address", bob}, direct, "stall-bob");
    (void)tb;
    std::size_t n = 0;
    for (std::size_t at = bal.find("holding: prime "); at != std::string::npos; at = bal.find("holding: prime ", at + 1)) ++n;
    require(rcb == 0 && n == 1 && bal.find(" 1000\n") != std::string::npos, "Bob was paid once, not twice:\n" + bal);
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net stall: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

struct KillOnExit {  // a miner started by a test is stopped by its PID when the test fails
    Proc& proc;
    ~KillOnExit() { killHard(proc); }
};

// ---------------------------------------------------------------- two miners with curve work (2027-01-02)

// pipeline-mine goes on listening while it searches curves: when the other miner closes the block it drops
// its work and starts on the next one, so hardly any of its primes come too late. Both miners earn.
// With `pari` the curves are above the built-in finder's 62 bits and the miners run PARI's gp for them
// (PCNEXT_CURVE_BITS, _ITEMS and _HEIGHT: a trial at other sizes). Returns false if gp is not installed.
bool minersTest(const std::string& binary, std::uint16_t base, bool pari) {
    if (pari && std::system("gp --version-short >/dev/null 2>&1") != 0) {
        std::cout << "net miners (PARI): SKIP, gp is not installed\n";
        return false;
    }
    auto env = [](const char* name, std::uint64_t fallback) { const char* v = std::getenv(name); return v ? std::strtoull(v, nullptr, 10) : fallback; };
    const std::uint64_t bits = pari ? env("PCNEXT_CURVE_BITS", 128) : 48, items = pari ? env("PCNEXT_CURVE_ITEMS", 6) : 12;
    const std::uint64_t target = pari ? env("PCNEXT_CURVE_HEIGHT", 15) : 25;
    const double t0 = seconds();
    Net net(binary, base, "test-miners", 3, publicNet({{Param::CurveWorkBits, bits}, {Param::CurveWorkItems, items}}));
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    std::vector<std::string> miner{"pipeline-mine", "--network", net.network};
    for (std::size_t i = 0; i < 3; ++i) miner.insert(miner.end(), {"--connect", "127.0.0.1:" + std::to_string(net.publicPort(i))});
    auto start = [&](const std::string& name, const std::string& cores) {
        auto args = miner;
        args.insert(args.end(), {"--key", newMinerKey(net, name), "--cores", cores});
        return spawn(g_miner, args, net.root + "/" + name + ".log");
    };
    Proc a = start("ann", "1"), b = start("ben", "2");
    KillOnExit guard_a{a}, guard_b{b};
    require(net.waitHeight(target, 400, allOf(net)), "two miners close " + std::to_string(target) + " blocks");
    std::size_t late = 0, dropped = 0;
    for (auto* p : {&a, &b}) {
        const std::string log_path = net.root + (p == &a ? "/ann.log" : "/ben.log");
        const double stop_at = seconds();
        ::kill(p->pid, SIGTERM);
        require(waitExit(*p, 5) == 0 && seconds() - stop_at < 3, "a miner told to end drops its search and ends");
        const std::string log = slurp(log_path);
        std::size_t wins = 0, mine_late = 0;
        std::istringstream lines(log);
        for (std::string line; std::getline(lines, line);) {
            if (line.rfind("submitted prime ", 0) != 0) continue;
            wins += line.find(": accepted") != std::string::npos;
            mine_late += line.find("not anchored to the current tip") != std::string::npos;
        }
        const auto at = log.find(" dropped=");
        const std::size_t mine_dropped = at == std::string::npos ? 0 : std::strtoull(log.c_str() + at + 9, nullptr, 10);
        require(log.find("submitted range ") != std::string::npos, "it sends ranges:\n" + log);
        if (!pari) require(wins > 0, "each miner has primes accepted:\n" + log);
        require(!pari || log.find("pipeline-mine: ") == std::string::npos, "PARI gives no trouble:\n" + log);
        std::cout << "  " << (p == &a ? "ann" : "ben") << ": " << wins << " primes accepted, " << mine_late << " too late, "
                  << mine_dropped << " searches dropped\n";
        late += mine_late;
        dropped += mine_dropped;
    }
    // Some primes are late all the same: both miners finished before either heard of the other's.
    require(dropped > 0, "stale searches are dropped (" + std::to_string(dropped) + " dropped, " + std::to_string(late) + " primes late)");
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net miners (" << items << " curves at " << bits << " bits, height " << target << "): PASS (" << checks << " checks, "
              << seconds() - t0 << " s)\n" << net.usageReport();
    return true;
}

// ---------------------------------------------------------------- cash step 5: cash in the wallet, end to end

// A bank buys notes a customer asked for; the customer pays a shop's request, hands the shop a note offline,
// and the shop redeems; then the refusals that keep people from losing money, and recovery from the key.
void cashWalletTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    std::string error;
    {   // The texts: a round trip, and any one changed character refused. The notes come from the key alone.
        namespace cw = cashwallet;
        const cw::Kind kind{1, 1000};
        const auto seed = cw::noteSeed(Bytes(64, 7), "test-a");
        const auto s0 = cw::noteSecret(seed, kind, 0), s1 = cw::noteSecret(seed, kind, 1);
        require(s0 == cw::noteSecret(cw::noteSeed(Bytes(64, 7), "test-a"), kind, 0), "the same key gives the same note");
        require(!(s0 == s1) && !(s0 == cw::noteSecret(seed, {1, 10000}, 0)) && !(s0 == cw::noteSecret(cw::noteSeed(Bytes(64, 7), "test-b"), kind, 0)),
                "another index, kind or network gives another note");
        const cw::Request r{5, kind, {cw::commitmentOf(s0, kind, 5), cw::commitmentOf(s1, kind, 5)}};
        const cw::NoteText n{5, kind, s0};
        cw::Request r2;
        cw::NoteText n2;
        require(cw::decodeRequest(cw::encodeRequest(r), r2, error) && r2 == r, "request round trip: " + error);
        require(cw::decodeNote(cw::encodeNote(n), n2, error) && n2 == n, "note round trip: " + error);
        const cw::SealText c{5, {sha3(Bytes{1}), sha3(Bytes{2})}};
        cw::SealText c2;
        require(cw::decodeSeals(cw::encodeSeals(c), c2, error) && c2 == c, "sealed claims round trip: " + error);
        for (const std::string& t : {cw::encodeRequest(r), cw::encodeNote(n)})
            for (std::size_t i = 0; i < t.size(); ++i) {
                std::string bad = t;
                bad[i] = bad[i] == '3' ? '4' : '3';
                if (cw::decodeRequest(bad, r2, error) || cw::decodeNote(bad, n2, error)) throw std::runtime_error("a changed text was read, at " + std::to_string(i));
                if (cw::decodeRequest(t.substr(0, i), r2, error) || cw::decodeNote(t.substr(0, i), n2, error)) throw std::runtime_error("a cut text was read");
            }
        // The prover's process cannot open a connection.
        const pid_t pid = ::fork();
        if (pid == 0) {
            const int before = ::socket(AF_INET, SOCK_STREAM, 0);
            const bool blocked = cw::blockNetwork();
            ::_exit(before >= 0 && blocked && ::socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM && ::socket(AF_UNIX, SOCK_STREAM, 0) < 0 ? 0 : 1);
        }
        int status = 0;
        ::waitpid(pid, &status, 0);
        require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "the network is blocked for the prover");
    }
    NetOptions options = publicNet({{Param::BankMinCapital, 3000}, {Param::BankWaiting, 1}, {Param::GovernanceNotice, 3},
                                    {Param::CashKindLimit, 1000000}, {Param::CashTotalLimit, 1000000}});
    Net net(binary, base, "test-cash-wallet", 3, options);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    std::map<std::string, KeyPair> keys;
    auto path = [&](const std::string& who) { return net.root + "/" + who + ".key"; };
    for (const char* who : {"founder", "deposit", "operations", "ann", "shop"}) {
        require(runTool(g_wallet, {"keygen", "--plain", "--key", path(who)}, net.root + "/keygen-" + who + ".txt") == 0, "keygen");
        require(readKeyFile(path(who), keys[who], error), "read key: " + error);
    }
    auto address = [&](const std::string& who) { return addressOfKey(keys.at(who).public_key); };
    Proc miner = startMiner(net, path("founder"), "miner", {0, 1, 2}, "127.0.0.2");
    struct Stop {  // a failed check must not leave the miner running
        Proc& p;
        ~Stop() { if (p.pid > 0) { ::kill(p.pid, SIGKILL); ::waitpid(p.pid, nullptr, 0); } }
    } stop_miner{miner};
    client::Connection conn(net.network);
    require(conn.open(net.publicEndpoint(1), "127.0.0.4", 5, error), "connect: " + error);
    auto until = [&](const std::string& what, double s, auto done) {
        for (const double end = seconds() + s; seconds() < end; sleepMs(300))
            if (done()) return;
        throw std::runtime_error("not in time: " + what);
    };
    auto submit = [&](const wire::Message& m, const std::string& what) {
        const auto r = conn.submit(m, 15, error);
        require(r && r->code == wire::ResultCode::Accepted, what + ": " + (r ? r->reason : error));
    };
    auto account = [&](const std::string& who) {
        const auto a = conn.account(address(who), 10, error);
        require(a.has_value(), "account: " + error);
        return *a;
    };
    auto total = [&](const Address& who) {
        const auto a = conn.account(who, 10, error);
        require(a.has_value(), "account: " + error);
        Amount t;
        for (const auto& h : a->holdings) if (h.ring == 0) t = *t.add(h.amount);
        return t;
    };
    int runs = 0;
    auto wallet = [&](const std::string& who, std::vector<std::string> args) {
        args.insert(args.end(), {"--key", path(who), "--yes", "--network", net.network, "--connect",
                                 "127.0.0.1:" + std::to_string(net.publicPort(1)), "--bind", "127.0.0.3"});
        const std::string out = net.root + "/cash-" + std::to_string(++runs) + ".txt";
        const int rc = runTool(g_wallet, args, out, 900);
        return std::make_pair(rc, slurp(out));
    };
    auto text = [&](const std::string& out, const std::string& prefix) {
        const auto at = out.find(prefix);
        require(at != std::string::npos, "no " + prefix + " in:\n" + out);
        return out.substr(at, out.find_first_of(" \n", at) - at);
    };
    auto ok = [&](const std::pair<int, std::string>& r, const std::string& what, const std::string& says = "") {
        require(r.first == 0 && r.second.find(says) != std::string::npos, what + ":\n" + r.second);
        return r.second;
    };
    auto refused = [&](const std::pair<int, std::string>& r, const std::string& what, const std::string& says) {
        require(r.first != 0 && r.second.find(says) != std::string::npos, what + ":\n" + r.second);
    };

    // The bank, and by vote the notes of 1,000 (series 1) and the stamps of 10 (series 2).
    until("the miner earns the bank's money", 300, [&] { return !(total(address("founder")) < Amount(12000)); });
    ok(wallet("founder", {"transfer", "--to", address("operations"), "--amount", "8000u", "--wait", "180"}), "operations paid", "included");
    {
        const auto f = account("founder");
        BankTx b;
        b.network_id = net.network;
        b.kind = BankKind::Found;
        b.signer = address("founder");
        for (const auto& h : f.holdings) if (h.ring == 0 && h.amount != Amount(0)) { b.fee_asset = h.asset; break; }
        b.fee = Amount(20);
        b.nonce = f.nonce + 1;
        b.name = "Cash Wallet Bank";
        b.founders = {{address("founder"), Amount(3000)}};
        b.roles = {{BankRole::Deposit, address("deposit")}, {BankRole::Operations, address("operations")}};
        for (const auto& who : bankFoundCosigners(b)) {
            BankSignature s;
            s.address = who;
            for (const char* k : {"founder", "deposit", "operations"})
                if (address(k) == who && !account(k).key_registered) s.key = keys.at(k).public_key;
            b.cosigners.push_back(s);
        }
        const Bytes payload = bankSigningPayload(b);
        b.signature = *signWithKey(keys.at("founder").secret_key, payload, error);
        for (auto& s : b.cosigners)
            for (const char* k : {"founder", "deposit", "operations"})
                if (address(k) == s.address) s.signature = *signWithKey(keys.at(k).secret_key, payload, error);
        submit(b, "the bank is founded");
        until("the founding is in a block", 180, [&] { return account("founder").nonce >= b.nonce; });
    }
    auto kinds = [&] {
        const auto p = conn.cashPage({}, 10, error);
        require(p.has_value(), "cash kinds: " + error);
        return p->kinds;
    };
    std::uint64_t sequence = 0;
    auto vote = [&](GovernanceProposal p) {
        p.network_id = net.network;
        p.expiry_height = conn.status(5, error)->height + 200;
        p.sequence = ++sequence;
        std::vector<ValidatorRecord> set;
        GenesisFile g;
        require(readGenesisFile(net.genesis, g, error), "genesis: " + error);
        p.validator_set_digest = Engine(policyFor(g), g.genesis).validatorSetDigest();
        for (std::size_t v = 0; v < 2; ++v) {
            KeyPair k;
            require(readKeyFile(net.dirs[v] + "/consensus.key", k, error), "key: " + error);
            GovernanceTx t;
            t.kind = GovernanceTxKind::Vote;
            t.proposal = p;
            t.signer_key = k.public_key;
            t.signature = *crypto::signProtocolMessage(k.secret_key, governanceSigningPayload(t), error);
            submit(t, "a vote");
        }
    };
    for (const CashSeriesSpec& spec : {CashSeriesSpec{1, CashRole::Value, {1000}}, CashSeriesSpec{2, CashRole::Stamp, {10}}}) {
        GovernanceProposal p;
        p.kind = GovernanceKind::CashSeriesOpen;
        p.cash_series = spec;
        vote(p);
        until("the series opens", 240, [&] { return kinds().size() == spec.series; });
    }

    // Ann asks for 4 notes and 4 stamps, the shop for 3 stamps; the bank buys them.
    auto buy = [&](const std::string& who, std::vector<std::string> args) {
        args.insert(args.begin(), "cash-request");
        const std::string request = text(ok(wallet(who, args), "a request"), "pccashreq1-");
        ok(wallet("operations", {"cash-buy", "--request", request}), "the bank buys", "in the tree");
        return request;
    };
    const std::string first = buy("ann", {"--amount", "1000u", "--count", "4"});
    buy("ann", {"--stamp", "--count", "4"});
    buy("shop", {"--stamp", "--count", "3"});
    refused(wallet("operations", {"cash-buy", "--request", first}), "a request is not paid twice", "already paid");
    ok(wallet("ann", {"cash"}), "Ann sees her cash", "cash: 0.004000 P");
    refused(wallet("founder", {"cash-buy", "--request", text(ok(wallet("shop", {"cash-request", "--amount", "1000u"}), "a request"), "pccashreq1-")}),
            "only a bank buys notes", "operations address");

    // Online: Ann pays straight into the shop's request, without learning anything of the shop's note.
    const std::string bill = text(ok(wallet("shop", {"cash-request", "--amount", "1000u"}), "the shop's request"), "pccashreq1-");
    {
        std::string damaged = bill;
        damaged[40] = damaged[40] == '0' ? '1' : '0';
        refused(wallet("ann", {"cash-pay", "--request", damaged}), "a mistyped request is refused", "check digits");
    }
    ok(wallet("ann", {"cash-pay", "--request", bill}), "Ann pays the shop", "paid 1 of 1");
    ok(wallet("ann", {"cash-pay", "--request", bill}), "a repeated payment pays nothing", "already paid");
    ok(wallet("ann", {"cash"}), "Ann has three left", "cash: 0.003000 P");
    ok(wallet("shop", {"cash"}), "the shop has one", "cash: 0.001000 P");

    // Offline: the note itself changes hands; the shop makes it its own, and Ann can no longer spend it.
    const std::string note = text(ok(wallet("ann", {"cash-give", "--amount", "1000u"}), "Ann hands over a note"), "pccashnote1-");
    ok(wallet("shop", {"cash-take", "--note", note}), "the shop takes it", "it is yours now");
    ok(wallet("shop", {"cash-take", "--note", note}), "taking twice changes nothing", "already took");
    refused(wallet("ann", {"cash-take", "--note", note}), "Ann cannot take it back", "already spent");
    ok(wallet("shop", {"cash"}), "the shop has two", "cash: 0.002000 P");
    // With a stamp for a receiver who has none.
    {
        const std::string both = ok(wallet("ann", {"cash-give", "--amount", "1000u", "--with-stamp"}), "a note and a stamp");
        const std::string n = text(both, "pccashnote1-"), s = text(both.substr(both.find(n) + n.size()), "pccashnote1-");
        refused(wallet("deposit", {"cash-take", "--note", n}), "no stamp, no refresh", "you have no stamp");
        ok(wallet("deposit", {"cash-take", "--note", n, "--stamp-note", s}), "the stamp came with the note", "it is yours now");
    }

    // The shop turns one note into primes at an address of its choice.
    const Address payee = address("ann");
    const Amount before = total(payee);
    ok(wallet("shop", {"cash-redeem", "--amount", "1000u", "--to", payee}), "the shop redeems", "redeemed 1 of 1");
    require(total(payee) == *before.add(Amount(1000)), "the payee has the 1,000");
    refused(wallet("shop", {"cash-redeem", "--amount", "1000u", "--to", "pcnowhere"}), "a bad payee is refused", "must be a pchy2_ address");

    // The computer is lost, the key is not: the notes and what was spent of them come back.
    fs::copy_file(path("ann"), path("ann2"));
    refused(wallet("ann2", {"cash"}), "a restored key asks for a recovery", "--recover");
    ok(wallet("ann2", {"cash", "--recover"}), "the notes are found from the key", "cash: 0.001000 P");
    ok(wallet("ann2", {"cash-redeem", "--amount", "1000u"}), "and can be spent", "redeemed 1 of 1");
    refused(wallet("ann", {"cash-redeem", "--amount", "1000u"}), "the old computer's copy is spent", "");

    std::uint64_t leaves = 0, spent = 0;
    for (const auto& k : kinds()) {
        if (k.role != CashRole::Value) continue;
        leaves = k.leaves;
        spent = k.spent;
        require(k.vault == Amount((leaves - spent) * 1000), "the vault holds exactly the notes outstanding");
    }
    require(leaves == 7 && spent == 5, "4 bought, 3 refreshed; 5 spent: " + std::to_string(leaves) + ", " + std::to_string(spent));

    // The kind is frozen, then closed for good. Four notes are out: the shop's, the deposit owner's, and two new
    // ones of Ann's, one of them handed over offline and never taken.
    buy("ann", {"--amount", "1000u", "--count", "2"});
    const std::string loose = text(ok(wallet("ann", {"cash-give", "--amount", "1000u"}), "a note never taken"), "pccashnote1-");
    GovernanceProposal stop;
    stop.kind = GovernanceKind::CashFreeze;
    stop.cash_kind_series = 1;
    stop.cash_kind_denomination = 1000;
    stop.evidence = sha3(Bytes{'r'});
    vote(stop);
    until("the freeze", 120, [&] { return kinds().front().frozen; });
    ok(wallet("shop", {"cash-claim"}), "frozen is not closed", "nothing to claim yet");
    refused(wallet("deposit", {"cash-take", "--note", loose}), "a frozen note is not taken", "are frozen");
    stop.kind = GovernanceKind::CashClose;
    stop.cash_claim_blocks = 100;
    stop.cash_late_blocks = 1000;
    vote(stop);
    auto closing = [&](std::uint64_t leaf) {
        wire::CashRequest q;
        q.what = wire::CashQuery::Claim;
        q.series = 1;
        q.denomination = 1000;
        q.from = leaf;
        const auto p = conn.cashPage(q, 10, error);
        require(p.has_value(), "claims: " + error);
        return p->claim;
    };
    until("the kind closes", 120, [&] { return closing(0).closed; });
    // The shop holds no primes: the bank sends its sealed claim.
    require(total(address("shop")) == Amount(0), "the shop has no primes");
    const std::string sealed = text(ok(wallet("shop", {"cash-claim", "--text"}), "the shop's sealed claim"), "pccashseal1-");
    {
        std::string damaged = sealed;
        damaged[40] = damaged[40] == '0' ? '1' : '0';
        refused(wallet("operations", {"cash-seal", "--claims", damaged}), "a mistyped text is refused", "check digits");
    }
    ok(wallet("operations", {"cash-seal", "--claims", sealed}), "the bank sends it", "sealed:");
    ok(wallet("shop", {"cash-claim"}), "the shop claims", "claimed 1 note(s)");
    const std::string hers = ok(wallet("ann", {"cash-claim"}), "Ann claims", "claimed 1 note(s)");
    require(hers.find("you handed over 3 of 0.001000 P (series 1); those not taken") != std::string::npos, "the notes she gave away are left to their receivers:\n" + hers);
    ok(wallet("ann", {"cash-claim", "--note", loose, "--to", address("deposit")}), "the loose note is claimed for its receiver", "claimed 1 note(s)");
    ok(wallet("ann", {"cash-claim"}), "a repeated command claims nothing", "nothing more to claim");
    const Amount held = total(address("deposit"));
    until("everyone is paid", 600, [&] { return closing(0).paid == 3; });
    require(closing(0).rate == Amount(1000) && total(address("shop")) == Amount(1000) && total(address("deposit")) == *held.add(Amount(1000)),
            "each claim got the note's value");
    ok(wallet("shop", {"cash-claim"}), "the shop sees it paid", "already paid");
    ok(wallet("shop", {"cash"}), "the list says so", "CLOSED for good: 3 claimed; each note gets 0.001000 P");
    stopProc(miner);
    for (std::size_t i = 0; i < 3; ++i) {
        require(net.status(i).count("cash_verifiers") && net.status(i).at("cash_verifiers").find("ours_accepted_plonky3_refused=0 plonky3_failed=0") != std::string::npos, "both verifiers agree");
        net.stop(i);
    }
    std::cout << "net cash: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- A3.2 N3: mempool revalidation (in process)

void mempoolTest() {
    using namespace consensus;
    std::string error;
    auto key = newKey(error), payout = newKey(error), alice = newKey(error), bob = newKey(error);
    require(key && payout && alice && bob, "keys");
    ValidatorRecord rec;
    rec.consensus_key = key->public_key;
    rec.payout_key = payout->public_key;
    rec.payout_address = crypto::addressFromProtocolPublicKey(payout->public_key);
    Policy policy;
    policy.network_id = "test-mempool";
    policy.min_fee_micro_units = 1;
    policy.epoch_length = 1000;
    const Bytes payload = validatorBindingPayload(policy.network_id, rec);
    rec.consensus_signature = *crypto::signProtocolMessage(key->secret_key, payload, error);
    rec.payout_signature = *crypto::signProtocolMessage(payout->secret_key, payload, error);
    Genesis genesis{{rec}};
    const Address a = crypto::addressFromProtocolPublicKey(alice->public_key);
    const Address b = crypto::addressFromProtocolPublicKey(bob->public_key);
    auto work = [&](const Engine& e, std::uint64_t chunk) {
        const mining::ChainView v{policy.network_id, e.tip(), e.chainFrontier(), e.acceptedFrontier()};
        auto w = mining::nextWork(v, alice->public_key, alice->secret_key, chunk, error);
        require(w.has_value(), "work: " + error);
        return std::visit([](const auto& x) { return Message(x); }, *w);
    };
    auto transfer = [&](const Engine& e, std::uint64_t nonce, std::uint64_t fee, const Integer& asset) {
        Transfer t;
        t.network_id = policy.network_id;
        t.sender = a;
        t.inputs.push_back({asset, Amount(10 + fee)});
        t.outputs.push_back({asset, Amount(10), b});
        t.fee_asset = asset;
        t.fee = Amount(fee);
        t.nonce = nonce;
        if (!e.hasKey(a)) t.public_key = alice->public_key;
        t.signature = *crypto::signProtocolMessage(alice->secret_key, transferSigningPayload(t), error);
        return t;
    };
    // A single validator decides alone, so each accepted submission is decided at once.
    Node node(key->public_key, key->secret_key, Engine(policy, genesis), mldsa());
    std::uint64_t now = 1000;
    std::vector<Outgoing> out;
    node.start(now, out);
    while (node.engine().height() < 6) {
        out.clear();
        require(node.submit(work(node.engine(), 1000), now += 10, out, error) == Node::Submitted::Accepted, "mine: " + error);
    }
    const Engine& e = node.engine();
    Integer asset;
    for (const auto& x : e.assets().assets())
        if (x.isMain() && !(e.assets().owned(x, a) < Amount(100))) asset = x.q;
    require(asset > 0, "Alice holds a main-chain prime");
    // 1. Node::submit outcomes: accepted, duplicate, refused.
    const Transfer t1 = transfer(e, 1, 1, asset), t1b = transfer(e, 1, 2, asset), t3 = transfer(e, 3, 1, asset);
    require(node.submit(t1, now += 10, out, error) == Node::Submitted::Accepted, "a transfer is accepted: " + error);
    require(node.submit(t1, now += 10, out, error) == Node::Submitted::Duplicate, "the same transfer again is a duplicate");
    Transfer broken = transfer(e, 2, 1, asset);
    broken.signature[5] ^= 1;
    require(node.submit(broken, now += 10, out, error) == Node::Submitted::Refused, "a broken signature is refused: " + error);
    require(node.submit(t1b, now += 10, out, error) == Node::Submitted::Accepted, "a second transfer with nonce 1 waits too");
    require(node.submit(t3, now += 10, out, error) == Node::Submitted::Accepted, "a transfer with nonce 3 waits");
    const auto hashes = e.mempoolHashes();
    require(hashes.count(sha3(encode(t1))) && hashes.count(sha3(encode(t1b))) && hashes.count(sha3(encode(t3))) && e.mempoolCount() == 3,
            "the mempool names its three transfers by the hash SUBMISSION_RESULT uses");
    // 2. The block: t1b is included, since it pays more; t1's nonce is now used, so it is dropped and counted (F9); t3 waits.
    const auto drops_before = e.mempoolDrops();
    const std::uint64_t h = e.height();
    while (node.engine().height() == h) {
        out.clear();
        require(node.submit(work(node.engine(), 1000), now += 10, out, error) == Node::Submitted::Accepted, "mine: " + error);
    }
    require(e.blocks().back().transfers.size() == 1 && sha3(encode(e.blocks().back().transfers[0])) == sha3(encode(t1b)),
            "the block includes t1b, the higher fee for nonce 1");
    require(e.mempoolDrops().transfers == drops_before.transfers + 1, "t1 (nonce already used) is dropped and counted");
    require(e.pendingTransferCount() == 1 && e.mempoolHashes().count(sha3(encode(t3))), "t3 (nonce 3) still waits");
    // 3. Ranges: two queued ranges, the longer decided; the shorter no longer applies (dropped, counted).
    //    4. Primes: two miners' submissions of the same prime; one closes the block, the other is dropped.
    Engine x(policy, genesis);
    bool ranges_done = false, primes_done = false;
    for (int i = 0; i < 400 && !(ranges_done && primes_done); ++i) {
        const Message shortm = work(x, 1), longm = work(x, 1000);
        const auto* sr = std::get_if<RangeSubmission>(&shortm);
        const auto* lr = std::get_if<RangeSubmission>(&longm);
        if (sr && lr && lr->end > sr->end && !ranges_done) {
            require(x.submitRange(*sr, error) && x.submitRange(*lr, error), "two ranges queued: " + error);
            const auto before = x.mempoolDrops().ranges;
            require(x.applyDecidedRange(*lr, error), "the longer is decided: " + error);
            require(x.mempoolDrops().ranges == before + 1 && x.pendingCount() == 0, "the shorter is dropped and counted");
            ranges_done = true;
            continue;
        }
        if (lr) {
            require(x.applyDecidedRange(*lr, error), "range: " + error);
            continue;
        }
        const auto& p = std::get<PrimeSubmission>(longm);
        const auto before = x.mempoolDrops().primes;
        if (!primes_done) {
            PrimeSubmission other = p;  // the same prime from Bob
            other.provider = b;
            other.public_key = bob->public_key;
            other.signature = *crypto::signProtocolMessage(bob->secret_key, primeSigningPayload(other), error);
            require(x.submitPrime(p, error) && x.submitPrime(other, error), "two primes queued: " + error);
        }
        const auto c = x.buildPrimeContents(p, error);
        require(c && x.applyDecidedPrime(p, *c, error).has_value(), "prime: " + error);
        if (!primes_done) {
            require(x.mempoolDrops().primes == before + 1 && x.mempoolCount() == 0, "the other prime is dropped and counted");
            primes_done = true;
        }
    }
    require(ranges_done && primes_done, "both cases met");
    std::cout << "  drops: transfers " << e.mempoolDrops().transfers << " (node), ranges " << x.mempoolDrops().ranges << ", primes "
              << x.mempoolDrops().primes << " (engine)\n";
    std::cout << "net mempool: PASS (" << checks << " checks)\n";
}

// ================================================================ A3.2 N4: catch-up from block files, follower mode

// Ports of an N4 test with base b (CTest: b = 19700, 19710, ...): validator links b..b+3, public ports
// b+100.., block-file ports b-100.. (19600 and up); extra processes (a follower, a proxy) use offsets 5-9
// within the same blocks of ten.
NetOptions catchupNet(std::map<Param, std::uint64_t> parameters = {}, const std::string& extra = "") {
    NetOptions o;
    o.dev_miner = false;
    o.public_port = true;
    o.blocks = true;
    o.public_offset = 100;
    o.blocks_offset = -100;
    o.parameters = std::move(parameters);
    o.extra = extra;
    return o;
}

struct Follower {
    std::string name, dir, config, log;
    Proc proc;
    ~Follower() { killHard(proc); }  // also when a test fails: by the PID it started
};

Follower makeFollower(const Net& net, const std::string& name, std::uint16_t public_port, const std::vector<std::uint16_t>& block_ports,
                      std::optional<std::uint16_t> upstream, const std::string& extra = "") {
    Follower f;
    f.name = name;
    f.dir = net.root + "/" + name;
    f.config = net.root + "/" + name + ".conf";
    f.log = net.root + "/" + name + ".log";
    fs::create_directories(f.dir);
    std::ostringstream c;
    c << "network = " << net.network << "\n"
      << "data_dir = " << f.dir << "\n"
      << "genesis = " << net.genesis << "\n"
      << "public_listen = 127.0.0.1:" << public_port << "\n"
      << "catchup_poll_ms = 200\n";
    for (auto p : block_ports) c << "block_peer = 127.0.0.1:" << p << "\n";
    if (upstream) c << "upstream = 127.0.0.1:" << *upstream << "\n";
    c << extra;
    spit(f.config, c.str());
    return f;
}

void startFollower(const Net& net, Follower& f) {
    f.proc = spawn(net.binary, {"follow", "--config", f.config}, f.log);
    const double until = seconds() + 60;
    while (seconds() < until) {
        if (const auto rc = exited(f.proc)) throw std::runtime_error(f.name + " exited at startup (" + std::to_string(*rc) + "):\n" + slurp(f.log));
        if (!control(f.dir, "status").empty()) return;
        sleepMs(50);
    }
    throw std::runtime_error(f.name + " did not start");
}

void stopFollower(Follower& f) {
    control(f.dir, "stop");
    require(waitExit(f.proc, 30) == 0, f.name + " stops cleanly on 'stop'");
}

// Polls a data directory's status until `pred` holds.
bool waitStatus(const std::string& dir, Proc& p, double timeout_s, const std::function<bool(const std::map<std::string, std::string>&)>& pred,
                const std::string& log) {
    const double until = seconds() + timeout_s;
    while (seconds() < until) {
        if (exited(p)) throw std::runtime_error(dir + " died:\n" + slurp(log));
        const auto s = control(dir, "status");
        if (!s.empty() && pred(s)) return true;
        sleepMs(50);
    }
    return false;
}

std::string field(const std::map<std::string, std::string>& s, const std::string& key) {
    const auto it = s.find(key);
    return it == s.end() ? "" : it->second;
}

// ---------------------------------------------------------------- a chain built in process

// Builds a chain of `height` blocks for all of a network's validators at once, in this process: one Node
// per validator data directory on its own Store, messages handed between them, the same files the
// validator program writes (store, consensus.dat, certs.dat, seals.dat). Much faster than mining through
// processes; the validators then start on these directories (restore) as after a clean stop.
// `inject`, when given, is called once the chain reaches `inject_at`; what it returns is submitted to every
// node (governance votes, for example).
// `dirs`, when given, replaces the network's data directories (they hold the same keys).
void buildChain(const Net& net, std::uint64_t height, std::size_t chunk = 1000,
                const std::function<std::vector<consensus::Message>(const Engine&)>& inject = {}, std::uint64_t inject_at = 0,
                const std::vector<std::string>& dirs = {}) {
    const std::vector<std::string>& where = dirs.empty() ? net.dirs : dirs;
    using namespace consensus;
    const double t0 = seconds();
    std::string error;
    GenesisFile g;
    require(readGenesisFile(net.genesis, g, error), "genesis: " + error);
    const Policy policy = policyFor(g);
    auto miner = newKey(error);
    require(miner.has_value(), "miner key");
    const std::size_t n = net.n;
    std::vector<std::unique_ptr<Node>> nodes;
    std::vector<DurableFile> files(n);
    std::vector<SealFile> seals(n);
    std::vector<std::optional<InstanceId>> sealed(n);
    for (std::size_t i = 0; i < n; ++i) {
        KeyPair key;
        require(readKeyFile(where[i] + "/consensus.key", key, error), "key: " + error);
        const std::string chain = where[i] + "/chain";
        fs::create_directories(chain);
        auto e = Engine::open(chain, policy, g.genesis, error);
        require(e.has_value(), "open: " + error);
        nodes.push_back(std::make_unique<Node>(key.public_key, key.secret_key, std::move(*e), mldsa()));
        bool found = true;
        require(files[i].open(chain, policy.network_id, found, error) && !found, "a new chain directory: " + error);
        require(seals[i].open(chain, error), "seals: " + error);
    }
    struct Item {
        std::uint32_t to, from;
        Message m;
    };
    std::deque<Item> q;
    auto push = [&](std::uint32_t from, std::vector<Outgoing>& out) {
        for (auto& o : out) {
            if (o.to) q.push_back({*o.to, from, o.message});
            else
                for (std::uint32_t j = 0; j < n; ++j)
                    if (j != from) q.push_back({j, from, o.message});
        }
        out.clear();
    };
    auto writeSeals = [&](std::size_t i) {
        const auto& d = nodes[i]->decisions();
        for (auto it = sealed[i] ? d.upper_bound(*sealed[i]) : d.begin(); it != d.end(); ++it) {
            sealed[i] = it->first;
            if (it->second.value.kind != Value::Kind::Prime) continue;
            if (seals[i].last() && it->first.h <= *seals[i].last()) continue;
            require(seals[i].append(it->first.h, Seal{it->second.certificate, it->second.value.prime, it->second.value.previous, it->second.value.tip}, error),
                    "seal: " + error);
        }
    };
    std::uint64_t now = 1000;
    std::vector<Outgoing> out;
    for (std::uint32_t i = 0; i < n; ++i) {
        nodes[i]->start(now, out);
        push(i, out);
    }
    std::pair<Hash256, std::string> mined{};
    auto lowest = [&] {
        std::uint64_t h = UINT64_MAX;
        for (const auto& node : nodes) h = std::min(h, node->engine().height());
        return h;
    };
    std::uint64_t idle = 0;
    bool injected = !inject;
    while (lowest() < height) {
        if (!injected && lowest() >= inject_at) {
            injected = true;
            for (const auto& m : inject(nodes[0]->engine()))
                for (std::uint32_t i = 0; i < n; ++i) {
                    nodes[i]->submit(m, now, out, error);
                    push(i, out);
                }
        }
        if (q.empty()) {
            const Engine& e = nodes[0]->engine();
            const std::pair<Hash256, std::string> key{e.tip(), e.acceptedFrontier().get_str()};
            if (key != mined) {
                mined = key;
                const mining::ChainView view{net.network, e.tip(), e.chainFrontier(), e.acceptedFrontier()};
                const auto work = mining::nextWork(view, miner->public_key, miner->secret_key, chunk, error);
                require(work.has_value(), "mining: " + error);
                const Message m = std::visit([](const auto& x) { return Message(x); }, *work);
                for (std::uint32_t i = 0; i < n; ++i) {
                    nodes[i]->submit(m, now, out, error);
                    push(i, out);
                }
                continue;
            }
            std::optional<std::uint64_t> due;
            for (const auto& node : nodes)
                if (const auto d = node->nextDeadline(); d && (!due || *d < *due)) due = *d;
            now = std::max(now + 1, due.value_or(now + 100));
            for (std::uint32_t i = 0; i < n; ++i) {
                nodes[i]->tick(now, out);
                push(i, out);
            }
            require(++idle < 1000000, "the in-process chain makes progress");
            continue;
        }
        Item it = std::move(q.front());
        q.pop_front();
        nodes[it.to]->receive(it.m, it.from, now, out);
        push(it.to, out);
        writeSeals(it.to);
    }
    for (std::size_t i = 0; i < n; ++i) {
        writeSeals(i);
        const auto& certs = nodes[i]->certificates();
        require(seals[i].compact([&](std::uint64_t h) {
            const auto c = certs.lower_bound({h, 0});
            return c != certs.end() && c->first.h == h;
        }, error), "compact: " + error);
        require(files[i].save(nodes[i]->durable(), error), "save: " + error);
    }
    std::cout << "  built a chain of " << lowest() << " blocks for " << n << " validators in process in " << seconds() - t0 << " s\n";
}

// ---------------------------------------------------------------- catchup: a fresh node from genesis (F18)

void catchupGenesisTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n4", 3, catchupNet());
    buildChain(net, 300);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    // The network goes on, mined over the public ports, while a fresh follower syncs from genesis.
    Proc miner = startMiner(net, newMinerKey(net, "miner"), "miner", {0, 1, 2}, "127.0.0.2");
    KillOnExit miner_guard{miner};
    require(net.waitHeight(305, 180, allOf(net)), "the three validators go on from the chain built in process");
    Follower f = makeFollower(net, "fresh", static_cast<std::uint16_t>(base + 105),
                              {net.blocksPort(0), net.blocksPort(1), net.blocksPort(2)}, std::nullopt);
    const double s0 = seconds();
    startFollower(net, f);
    require(waitStatus(f.dir, f.proc, 180, [&](const auto& s) { return num(s, "height") >= 305; }, f.log),
            "a fresh node syncs from genesis from three running validators (F18)");
    const double synced = seconds() - s0;
    stopProc(miner);
    // Once the chain stops, every one is at the same height with the same tip and state root.
    std::uint64_t h = 0;
    require(net.agree(allOf(net), 60, h), "the validators agree");
    require(waitStatus(f.dir, f.proc, 60, [&](const auto& s) { return num(s, "height") == h; }, f.log), "the fresh node reaches the tip");
    const auto fs_ = control(f.dir, "status");
    for (std::size_t i = 0; i < 3; ++i) {
        const auto s = net.status(i);
        require(num(s, "height") == h && field(s, "tip") == field(fs_, "tip") && field(s, "tip_state_root") == field(fs_, "state_root"),
                "the fresh node's state root equals validator " + std::to_string(i) + "'s");
        require(num(s, "blocks_chunks") + num(s, "blocks_statuses") > 0 || i > 0, "validator 0 served block files");
    }
    require(num(fs_, "catchup_bad_peers") == 0 && num(fs_, "catchup_applied") >= h - 2, "every height applied, no bad peer");
    const Usage u = usageOf(f.proc.pid);
    std::cout << "  fresh node: " << h << " heights in " << synced << " s (with the network running), peak RSS " << u.peak_kb / 1024.0
              << " MB, seals verified " << num(fs_, "catchup_seals_verified") << ", state root " << field(fs_, "state_root").substr(0, 16) << "\n";
    stopFollower(f);
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net catchup (from genesis): PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- catchup_behind: far behind the window, then consensus

// K = 10, W = 20 (parameters 14): a validator that missed 100 blocks is far outside the decision window.
std::map<Param, std::uint64_t> smallRetention() { return {{Param::CheckpointInterval, 10}, {Param::CertificateWindow, 20}}; }

void catchupBehindTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n4", 3, catchupNet(smallRetention()));
    buildChain(net, 120);
    // Validator 2 lost its chain: it starts again from genesis with its keys (a fresh node in the set).
    fs::remove_all(net.dirs[2] + "/chain");
    net.start(0);
    net.start(1);
    Proc miner = startMiner(net, newMinerKey(net, "miner"), "miner", {0, 1, 2}, "127.0.0.2");
    KillOnExit miner_guard{miner};
    require(net.waitHeight(124, 120, {0, 1}), "validators 0 and 1 go on (quorum 2 of 3)");
    net.start(2);
    require(waitStatus(net.dirs[2], net.procs[2], 180, [](const auto& s) { return field(s, "mode") == "consensus" && num(s, "joins") >= 1; },
                       net.log(2)),
            "validator 2 catches up from far behind the decision window and joins consensus");
    const std::string log2 = slurp(net.log(2));
    require(log2.find("leaving consensus to catch up by block files") != std::string::npos, "it caught up by block files");
    require(log2.find("joined consensus at height") != std::string::npos, "it logs joining");
    std::uint64_t h = 0;
    require(net.waitHeight(num(net.status(0), "height") + 3, 120, allOf(net)), "all three decide blocks again");
    // It takes part: with validator 0 stopped, 1 and 2 (a quorum only together) still decide blocks.
    net.stop(0);
    const std::uint64_t at = std::max(num(net.status(1), "height"), num(net.status(2), "height"));
    require(net.waitHeight(at + 5, 180, {1, 2}), "validators 1 and 2 decide without validator 0: validator 2 votes");
    {   // What it may have signed is on disk outside chain/ (2026-12-28).
        std::ifstream in(net.dirs[2] + "/last-signed");
        std::string network;
        std::uint64_t last = 0, silent = 0;
        require(in >> network >> last >> silent && last >= at + 5 && silent > 2 && silent < last, "last-signed names the height, and the one it was silent up to");
    }
    stopProc(miner);
    require(net.agree({1, 2}, 60, h), "validators 1 and 2 agree on the tip");
    const auto s1 = net.status(1), s2 = net.status(2);
    require(field(s1, "tip_state_root") == field(s2, "tip_state_root"), "and on the state root");
    // K = 10: outside the window only every tenth height has a seal; the others were vouched for by the
    // hash chain to the next seal.
    require(num(s2, "catchup_seals_verified") * 3 < num(s2, "catchup_applied"), "most heights were verified through the hash chain");
    std::cout << "  validator 2: from genesis to height " << at << " by block files, joined, decided with validator 1 alone up to " << h
              << " (applied " << num(s2, "catchup_applied") << ", seals verified " << num(s2, "catchup_seals_verified") << ")\n";
    net.stop(1);
    net.stop(2);
    std::cout << "net catchup (far behind, then consensus): PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- catchup_resume: killed mid-sync

void catchupResumeTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n4", 3, catchupNet(smallRetention()));
    buildChain(net, 600);
    fs::remove_all(net.dirs[2] + "/chain");
    // Small requests, so the sync takes long enough to be interrupted.
    net.writeConfig(2, "catchup_batch = 4\ncatchup_apply_ms = 1\n");
    net.start(0);
    net.start(1);
    net.start(2);
    std::uint64_t killed_at = 0;
    const double until = seconds() + 120;
    while (seconds() < until) {
        const auto s = net.status(2);
        const std::uint64_t h = num(s, "height");
        if (h >= 100 && h < 550) {
            net.kill(2);
            killed_at = h;
            break;
        }
        sleepMs(5);
    }
    require(killed_at > 0, "validator 2 was killed in the middle of its sync (height " + std::to_string(killed_at) + ")");
    net.start(2);
    const auto s = net.status(2);
    require(num(s, "height") >= killed_at, "after the restart the store keeps the heights applied before the kill");
    require(slurp(net.log(2)).find("catching-up (resumed from the store)") != std::string::npos, "it resumes the catch-up from its store");
    require(waitStatus(net.dirs[2], net.procs[2], 180, [](const auto& st) { return field(st, "mode") == "consensus"; }, net.log(2)),
            "it completes the sync and joins consensus");
    const auto s2 = net.status(2), s0 = net.status(0);
    require(num(s2, "catchup_applied") <= 600 - killed_at + 5, "the restart did not apply the heights before the kill again (" +
                                                                   std::to_string(num(s2, "catchup_applied")) + " applied)");
    require(num(s2, "height") == num(s0, "height") && field(s2, "tip") == field(s0, "tip") &&
                field(s2, "tip_state_root") == field(s0, "tip_state_root"),
            "same tip and state root");
    std::cout << "  killed at height " << killed_at << ", resumed, applied " << num(s2, "catchup_applied") << " more\n";
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net catchup (resume after a kill): PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- catchup_badpeer: a proxy that corrupts chunks

// Relays a block-file connection to a real validator and corrupts the BLOCKS_CHUNKs it passes on: "hash"
// changes a block header (the hash chain or the seal breaks), "cert" a seal's signature, "math" a divisor
// of a range (the header and seal are intact; the block no longer matches them).
struct Proxy {
    std::string mode, network;
    std::uint16_t port{0}, upstream{0};
    std::atomic<bool> stop{false};
    std::atomic<int> corrupted{0}, connections{0};
    std::thread thread;
    int listen_fd{-1};

    void start() {
        listen_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        const int one = 1;
        ::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        require(::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0 && ::listen(listen_fd, 8) == 0, "proxy listens");
        thread = std::thread([this] { run(); });
    }
    ~Proxy() {
        stop = true;
        if (thread.joinable()) thread.join();
        if (listen_fd >= 0) ::close(listen_fd);
    }
    bool mutate(wire::BlocksChunk& c) {
        for (auto& item : c.items) {
            if (mode == "hash") {
                item.block.header.state_root[0] ^= 1;
                return true;
            }
            if (mode == "cert" && item.seal && !item.seal->certificate.signatures.empty()) {
                item.seal->certificate.signatures[0][10] ^= 1;
                return true;
            }
            if (mode == "math")
                for (auto& r : item.block.ranges)
                    if (!r.divisors.empty()) {
                        r.divisors[0] += 1;
                        return true;
                    }
        }
        return false;
    }
    void relay(int client) {
        const int server = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(upstream);
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (::connect(server, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) { ::close(server); return; }
        const wire::Context context = wire::makeContext(network, wire::kBlockFiles, defaultParameters());
        Bytes from_server;
        std::uint8_t buffer[1 << 16];
        while (!stop) {
            pollfd p[2] = {{client, POLLIN, 0}, {server, POLLIN, 0}};
            if (::poll(p, 2, 100) <= 0) continue;
            if (p[0].revents) {
                const ssize_t n = ::recv(client, buffer, sizeof buffer, 0);
                if (n <= 0) break;
                sendAll(server, Bytes(buffer, buffer + n));
            }
            if (p[1].revents) {
                const ssize_t n = ::recv(server, buffer, sizeof buffer, 0);
                if (n <= 0) break;
                from_server.insert(from_server.end(), buffer, buffer + n);
                while (from_server.size() >= 4) {
                    const std::uint32_t len = (std::uint32_t(from_server[0]) << 24) | (std::uint32_t(from_server[1]) << 16) |
                                              (std::uint32_t(from_server[2]) << 8) | from_server[3];
                    if (from_server.size() < 4 + len) break;
                    Bytes frame(from_server.begin(), from_server.begin() + 4 + len);
                    from_server.erase(from_server.begin(), from_server.begin() + 4 + len);
                    wire::Message m;
                    std::string error;
                    if (wire::decodeFrame(frame, context, m, error) == wire::Refusal::None)
                        if (auto* c = std::get_if<wire::BlocksChunk>(&m); c && mutate(*c)) {
                            ++corrupted;
                            Bytes again;
                            if (wire::encodeFrame(m, context, again, error)) frame = std::move(again);
                        }
                    sendAll(client, frame);
                }
            }
        }
        ::close(server);
    }
    void run() {
        while (!stop) {
            pollfd p{listen_fd, POLLIN, 0};
            if (::poll(&p, 1, 100) <= 0) continue;
            const int client = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (client < 0) continue;
            ++connections;
            relay(client);
            ::close(client);
        }
    }
};

void catchupBadPeerTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n4", 3, catchupNet(smallRetention()));
    buildChain(net, 80);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    int k = 0;
    for (const std::string mode : {"hash", "cert", "math"}) {
        Proxy proxy;
        proxy.mode = mode;
        proxy.network = net.network;
        proxy.port = static_cast<std::uint16_t>(base - 100 + 6 + k);
        proxy.upstream = net.blocksPort(0);
        proxy.start();
        // The proxy is the first block peer, so it is asked first.
        Follower f = makeFollower(net, "bad-" + mode, static_cast<std::uint16_t>(base + 105 + k),
                                  {proxy.port, net.blocksPort(0), net.blocksPort(1), net.blocksPort(2)}, std::nullopt);
        ++k;
        startFollower(net, f);
        require(waitStatus(f.dir, f.proc, 120, [&](const auto& s) { return num(s, "height") >= 80; }, f.log),
                "sync completes despite a peer serving bad blocks (" + mode + ")");
        const auto s = control(f.dir, "status"), v = net.status(0);
        const std::string log = slurp(f.log);
        require(proxy.corrupted > 0, "the proxy corrupted chunks (" + mode + ")");
        require(num(s, "catchup_bad_peers") >= 1 && log.find("dropped peer 127.0.0.1:" + std::to_string(proxy.port)) != std::string::npos,
                "the peer serving a bad block is dropped (" + mode + ")");
        require(num(s, "height") == num(v, "height") && field(s, "state_root") == field(v, "tip_state_root"),
                "and the chain from the other peers is the validators' (" + mode + ")");
        const auto at = log.find("served a bad block: ");
        std::cout << "  " << mode << ": " << proxy.corrupted << " chunks corrupted; " << log.substr(at, log.find('\n', at) - at) << "\n";
        stopFollower(f);
    }
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net catchup (bad peers dropped): PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- catchup_rollback: a local uncertified, conflicting block (F6)

void catchupRollbackTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n4", 3, catchupNet());
    buildChain(net, 30);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    Follower f = makeFollower(net, "forked", static_cast<std::uint16_t>(base + 105), {net.blocksPort(0), net.blocksPort(1), net.blocksPort(2)},
                              std::nullopt);
    startFollower(net, f);
    require(waitStatus(f.dir, f.proc, 60, [](const auto& s) { return num(s, "height") >= 30; }, f.log), "the follower syncs");
    stopFollower(f);
    // Two blocks sealed locally, by nobody's certificate, on top of the follower's chain.
    std::uint64_t local_height = 0;
    std::string local_tip;
    {
        std::string error;
        GenesisFile g;
        require(readGenesisFile(net.genesis, g, error), "genesis");
        auto e = Engine::open(f.dir + "/chain", policyFor(g), g.genesis, error);
        require(e.has_value(), "open the follower's store: " + error);
        auto key = newKey(error);
        const std::uint64_t start = e->height();
        while (e->height() < start + 2) {
            const mining::ChainView view{net.network, e->tip(), e->chainFrontier(), e->acceptedFrontier()};
            const auto work = mining::nextWork(view, key->public_key, key->secret_key, 1000, error);
            require(work.has_value(), "local mining: " + error);
            if (const auto* r = std::get_if<RangeSubmission>(&*work)) {
                require(e->submitRange(*r, error) && e->decideNextRange().has_value(), "a local range: " + error);
            } else {
                require(e->closeBlock(std::get<PrimeSubmission>(*work), error).has_value(), "a local block: " + error);
            }
        }
        local_height = e->height();
        local_tip = hex(e->tip());
    }
    // Meanwhile the validators go on, mined by the reference miner.
    Proc miner = startMiner(net, newMinerKey(net, "miner"), "miner", {0, 1, 2}, "127.0.0.2");
    KillOnExit miner_guard{miner};
    require(net.waitHeight(local_height + 4, 120, allOf(net)), "the validators go past the local blocks");
    stopProc(miner);
    std::uint64_t h = 0;
    require(net.agree(allOf(net), 60, h), "the validators agree");
    startFollower(net, f);
    require(waitStatus(f.dir, f.proc, 120, [&](const auto& s) { return num(s, "height") == h && num(s, "catchup_rollbacks") >= 1; }, f.log),
            "the local blocks are rolled back and the certified chain is followed (F6)");
    const auto s = control(f.dir, "status"), v = net.status(0);
    require(field(s, "tip") == field(v, "tip") && field(s, "state_root") == field(v, "tip_state_root"),
            "the follower's chain is the validators' (tip " + field(s, "tip") + " / " + field(v, "tip") + ", state root " +
                field(s, "state_root") + " / " + field(v, "tip_state_root") + ")");
    const std::string log = slurp(f.log);
    require(log.find("rollback: the local blocks") != std::string::npos, "the rollback is logged");
    bool archived = false;
    for (const auto& entry : fs::directory_iterator(f.dir))
        archived |= entry.path().filename().string().rfind("chain.rolledback-", 0) == 0;
    require(archived, "the rolled-back store is kept for the operator (chain.rolledback-*)");
    std::cout << "  local uncertified blocks up to " << local_height << " (tip " << local_tip.substr(0, 16) << ") rolled back; follower at "
              << h << " with the validators' tip\n";
    stopFollower(f);
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net catchup (rollback of conflicting local blocks): PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- catchup_fault: conflicting certified chains (F6)

// The same validator keys certify two different chains (equivocation, or leaked keys, A3-3): a follower
// that holds one meets the other. Certified blocks are final (D15): nothing is rolled back; the node
// reports a safety fault, keeps the evidence of both chains and halts its catch-up.
void catchupFaultTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n4", 3, catchupNet());
    // A second chain from genesis, certified by the same three keys (other miner, other blocks).
    std::vector<std::string> fork_dirs;
    for (std::size_t i = 0; i < 3; ++i) {
        fork_dirs.push_back(net.root + "/fork" + std::to_string(i));
        fs::create_directories(fork_dirs[i]);
        fs::copy_file(net.dirs[i] + "/consensus.key", fork_dirs[i] + "/consensus.key");
    }
    buildChain(net, 32, 1000, {}, 0, fork_dirs);
    buildChain(net, 30);
    // The follower holds the other certified chain (its store and seals, as a follower would keep them).
    Follower f = makeFollower(net, "equivocated", static_cast<std::uint16_t>(base + 105),
                              {net.blocksPort(0), net.blocksPort(1), net.blocksPort(2)}, std::nullopt);
    fs::create_directories(f.dir + "/chain");
    for (const auto& e : fs::directory_iterator(fork_dirs[0] + "/chain"))
        if (e.path().filename() != "consensus.dat" && e.path().filename() != "certs.dat")
            fs::copy(e.path(), f.dir + "/chain/" + e.path().filename().string(), fs::copy_options::recursive);  // files and the state store
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    Proc miner = startMiner(net, newMinerKey(net, "miner"), "miner", {0, 1, 2}, "127.0.0.2");
    KillOnExit miner_guard{miner};
    require(net.waitHeight(36, 120, allOf(net)), "the validators go on past the other chain's height");
    stopProc(miner);
    startFollower(net, f);
    const auto before = control(f.dir, "status");
    require(num(before, "height") == 32, "the follower starts on its own certified chain (height 32)");
    require(waitStatus(f.dir, f.proc, 60, [](const auto& s) { return field(s, "safety_fault") != "none" && !field(s, "safety_fault").empty(); },
                       f.log),
            "conflicting certified chains: a safety fault is reported in status");
    sleepMs(1500);  // nothing changes afterwards
    const auto s = control(f.dir, "status");
    require(num(s, "height") == 32 && field(s, "tip") == field(before, "tip") && num(s, "catchup_rollbacks") == 0,
            "the certified local chain is not rolled back or switched");
    require(field(s, "catchup").rfind("halted", 0) == 0, "catch-up halts");
    const std::string log = slurp(f.log);
    require(log.find("SAFETY FAULT: two certified chains conflict") != std::string::npos, "the fault is logged");
    std::string evidence;
    bool archived = false;
    for (const auto& e : fs::directory_iterator(f.dir)) {
        const std::string name = e.path().filename().string();
        if (name.rfind("safety-fault-", 0) == 0) evidence = slurp(e.path().string());
        archived |= name.rfind("chain.rolledback-", 0) == 0;
    }
    require(!archived, "no rollback directory");
    require(evidence.find("peer_block ") != std::string::npos && evidence.find("peer_seal ") != std::string::npos &&
                evidence.find("local_block ") != std::string::npos && evidence.find("local_seal ") != std::string::npos,
            "the evidence of both chains is kept (blocks and seals)");
    const auto at = log.find("SAFETY FAULT");
    std::cout << "  " << log.substr(at, std::min<std::size_t>(log.find('\n', at) - at, 400)) << "\n";
    stopFollower(f);
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net catchup (conflicting certified chains: safety fault, no rollback): PASS (" << checks << " checks, "
              << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- catchup_maximal: a block of 1,000 ranges in one frame

void catchupMaximalTest() {
    const double t0 = seconds();
    using namespace consensus;
    const ParameterValues values = defaultParameters();
    const std::string network = "test-n4-maximal";
    // 1,000 ranges ([73]) of 1,024 composites ([3]) each, every divisor 32 bytes (the largest smallest
    // prime factor of a 64-byte integer): about 34 MB, twice [72].
    Block b;
    b.header.network_id = network;
    b.header.height = 3;
    Integer big = 1;
    big <<= 255;
    big += 12345;
    for (int i = 0; i < 1000; ++i) {
        AcceptedRange r;
        r.provider = "pcn1maximal";
        r.accepted_start = big;
        r.end = big + 1023;
        r.divisors.assign(1024, big);
        b.ranges.push_back(std::move(r));
    }
    AcceptedPrime prime;
    prime.prime = 5;
    prime.witness = 2;
    prime.factors = {2};
    prime.provider = "pcn1maximal";
    b.prime = prime;
    wire::BlocksChunk chunk;
    chunk.from_height = 3;
    chunk.items.push_back({std::move(b), std::nullopt, std::nullopt});
    const Bytes body = wire::encodeBody(chunk);
    const std::uint64_t limit = wire::maxHeightBytes(values);
    const auto v72 = static_cast<std::uint64_t>(values.at(static_cast<std::uint32_t>(Param::ValidatorMessageBytes)));
    std::cout << "  maximal height: " << body.size() << " bytes; [72] = " << v72 << "; block-file chunk limit = " << limit << "\n";
    require(body.size() > v72, "a block of 1,000 ranges exceeds the validator message limit [72]");
    require(body.size() <= limit, "and fits the block-file chunk limit derived from the parameters");
    const wire::Context b_side = wire::makeContext(network, wire::kBlockFiles, values);
    const wire::Context v_side = wire::makeContext(network, wire::kValidatorLink, values);
    Bytes frame, refused;
    std::string error;
    require(!wire::frameBody(wire::Type::BlocksChunk, body, v_side, refused, error), "a validator link refuses it ([72])");
    require(wire::frameBody(wire::Type::BlocksChunk, body, b_side, frame, error), "the block-file side frames it: " + error);
    // Through a socket, read as the catch-up client reads: 4 bytes, the header, then the body.
    int sv[2];
    require(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
    std::thread writer([&] { sendAll(sv[0], frame); ::close(sv[0]); });
    auto readExactly = [&](std::uint8_t* out, std::size_t n) {
        std::size_t got = 0;
        while (got < n) {
            const ssize_t r = ::recv(sv[1], out + got, n - got, 0);
            if (r <= 0) return false;
            got += static_cast<std::size_t>(r);
        }
        return true;
    };
    std::uint8_t head[wire::kHeaderBytes];
    std::uint32_t length = 0;
    wire::Header header;
    require(readExactly(head, 4) && wire::checkLength(head, b_side, length) == wire::Refusal::None, "length accepted");
    require(readExactly(head + 4, wire::kHeaderTail) && wire::checkHeader(head, b_side, header) == wire::Refusal::None, "header accepted");
    Bytes received(header.body_bytes);
    require(readExactly(received.data(), received.size()), "body received");
    writer.join();
    ::close(sv[1]);
    wire::Message m;
    require(wire::decodeBody(header, received, b_side, m, error) == wire::Refusal::None, "the maximal chunk decodes: " + error);
    const auto& got = std::get<wire::BlocksChunk>(m);
    require(got.items.size() == 1 && got.items[0].block.ranges.size() == 1000 && encode(got.items[0].block) == encode(chunk.items[0].block),
            "the maximal block arrives intact");
    std::cout << "net catchup (maximal block): PASS (" << checks << " checks, " << seconds() - t0 << " s, frame " << frame.size() << " bytes)\n";
}

// ---------------------------------------------------------------- follow: a follower serving the reference miner

void followTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    Net net(binary, base, "test-n4", 3, catchupNet());
    buildChain(net, 20);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    const auto follower_port = static_cast<std::uint16_t>(base + 105);
    Follower f = makeFollower(net, "follower", follower_port, {net.blocksPort(0), net.blocksPort(1), net.blocksPort(2)}, net.publicPort(1));
    startFollower(net, f);
    require(waitStatus(f.dir, f.proc, 60, [](const auto& s) { return num(s, "height") >= 20; }, f.log), "the follower syncs");
    // The reference miner talks only to the follower's local public port.
    std::vector<std::string> args{"mine", "--network", net.network, "--key", newMinerKey(net, "miner"), "--bind", "127.0.0.2",
                                  "--period-ms", "100", "--connect", "127.0.0.1:" + std::to_string(follower_port)};
    Proc miner = spawn(g_miner, args, net.root + "/miner.log");
    KillOnExit miner_guard{miner};
    require(net.waitHeight(32, 240, allOf(net)), "blocks mined through the follower are decided by the validators");
    require(waitStatus(f.dir, f.proc, 60, [&](const auto& s) { return num(s, "height") >= 32; }, f.log), "the follower follows new blocks");
    stopProc(miner);
    std::uint64_t h = 0;
    require(net.agree(allOf(net), 60, h), "the validators agree");
    require(waitStatus(f.dir, f.proc, 60, [&](const auto& s) { return num(s, "height") == h; }, f.log), "the follower reaches the tip");
    const auto s = control(f.dir, "status"), v = net.status(1);
    require(field(s, "state_root") == field(v, "tip_state_root") && field(s, "tip") == field(v, "tip"), "the follower's verified copy is the chain");
    require(field(s, "mode") == "follow" && num(s, "forwarded") > 0 && num(s, "forward_results") > 0, "submissions were forwarded upstream");
    const std::string mlog = slurp(net.root + "/miner.log");
    require(mlog.find(": accepted") != std::string::npos, "the miner's submissions were accepted");
    // Nothing reached validator 1 except through its public port; the miner never talked to a validator.
    require(num(net.status(1), "public_accepted") > 0, "the upstream validator accepted the forwarded submissions");
    const Usage u = usageOf(f.proc.pid);
    std::cout << "  follower: height " << h << ", forwarded " << num(s, "forwarded") << " submissions, results " << num(s, "forward_results")
              << ", peak RSS " << u.peak_kb / 1024.0 << " MB\n";
    stopFollower(f);
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net follow: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- T1a: index: the follower's index and query socket

// One request over <dir>/query.sock: true with the answer, false with the refusal's reason.
bool askQuery(const std::string& dir, const std::string& network, const query::Request& r, query::Answer& out, std::string& refusal) {
    const std::string path = dir + "/query.sock";
    sockaddr_un addr{};
    require(path.size() < sizeof addr.sun_path, "query socket path length");
    addr.sun_family = AF_UNIX;
    std::strcpy(addr.sun_path, path.c_str());
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    require(fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0, "connect to the query socket");
    Bytes frame;
    std::string error;
    require(query::frame(query::typeOf(r), query::encodeRequest(r), network, frame, error), "frame a query: " + error);
    sendAll(fd, frame);
    Bytes in;
    const double until = seconds() + 30;
    while (seconds() < until) {
        if (in.size() >= wire::kHeaderBytes) {
            const std::uint32_t length = (std::uint32_t(in[0]) << 24) | (std::uint32_t(in[1]) << 16) | (std::uint32_t(in[2]) << 8) | in[3];
            if (in.size() >= 4 + static_cast<std::size_t>(length)) break;
        }
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 100) <= 0) continue;
        std::uint8_t chunk[65536];
        const ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
        if (n <= 0) break;
        in.insert(in.end(), chunk, chunk + n);
    }
    ::close(fd);
    wire::Header h;
    require(in.size() >= wire::kHeaderBytes && wire::checkHeader(in.data(), query::queryContext(network), h) == wire::Refusal::None &&
                in.size() == wire::kHeaderBytes + h.body_bytes,
            "one whole reply frame from the query socket");
    const Bytes body(in.begin() + static_cast<std::ptrdiff_t>(wire::kHeaderBytes), in.end());
    if (h.type == static_cast<std::uint8_t>(wire::Type::QueryRefused)) {
        query::Refused rf;
        require(query::decodeRefused(body, rf, error), "decode a refusal: " + error);
        refusal = rf.reason;
        return false;
    }
    require(h.type == static_cast<std::uint8_t>(wire::Type::QueryAnswer) && query::decodeAnswer(body, out, error), "decode an answer: " + error);
    return true;
}

template <typename A>
A askOk(const Follower& f, const std::string& network, const query::Request& r, const std::string& what) {
    query::Answer a;
    std::string refusal;
    require(askQuery(f.dir, network, r, a, refusal), what + ": " + refusal);
    require(std::holds_alternative<A>(a), what + ": the answer's type");
    return std::get<A>(a);
}

// Tests 1, 3 and 5 at the process level: a follower with index = true indexes the chain as it follows and
// answers its query socket; query types are refused on the public port and on validator links (a violation,
// N3); killed while following, it comes back with its index at its store's height; stopped, `reindex`
// rebuilds the same bytes. A validator refuses index = true.
void indexTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    // M3: short bank parameters for the end-to-end bank section (2,000u capital, 3 blocks of waiting, 30 to pay).
    Net net(binary, base, "test-n4", 3,
            catchupNet({{Param::BankMinCapital, 2000}, {Param::BankWaiting, 3}, {Param::RedeemDeadline, 30}}));
    buildChain(net, 40);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    {
        spit(net.root + "/validator-index.conf", slurp(net.configs[0]) + "index = true\n");
        Config c;
        std::string error;
        require(!readConfig(net.root + "/validator-index.conf", c, error) && error.find("followers only") != std::string::npos,
                "a validator refuses index = true: " + error);        // T1b: the status file is built from the index.
        const std::string fconf = net.root + "/follower-noindex.conf";
        spit(fconf, "network = " + net.network + "\ndata_dir = " + net.root + "/x\ngenesis = " + net.root + "/genesis.txt\n" +
                        "block_peer = 127.0.0.1:" + std::to_string(net.blocksPort(0)) + "\nstatus_json = " + net.root + "/s.json\n");
        Config c2;
        require(!readConfig(fconf, c2, error, true) && error.find("status_json needs index = true") != std::string::npos,
                "status_json without index is refused: " + error);
        spit(net.root + "/validator-observer.conf", slurp(net.configs[0]) + "observer_key = " + net.root + "/x.key\n");
        Config c3;
        require(!readConfig(net.root + "/validator-observer.conf", c3, error) && error.find("observer_key is for followers only") != std::string::npos,
                "a validator refuses observer_key: " + error);
    }
    // T1b: the follower is also an observer, with its own key.
    {
        const std::string out = net.root + "/observer-key.txt";
        require(runTool(binary, {"observer-key", "--key", net.root + "/observer.key"}, out, 60) == 0 &&
                    slurp(out).find("observer pchy2_") != std::string::npos,
                "observer-key makes a hybrid observer key:\n" + slurp(out));
    }
    const auto follower_port = static_cast<std::uint16_t>(base + 105);
    Follower f = makeFollower(net, "follower", follower_port, {net.blocksPort(0), net.blocksPort(1), net.blocksPort(2)},
                              net.publicPort(1),
                              "index = true\nstatus_json = " + net.root + "/status.json\nobserver_key = " + net.root +
                                  "/observer.key\ncheckpoint_every = 10\n");
    startFollower(net, f);
    require(waitStatus(f.dir, f.proc, 120, [](const auto& s) { return num(s, "index_height") >= 40; }, f.log), "the follower indexes the chain");
    require(((fs::status(f.dir + "/query.sock").permissions() & fs::perms::all) == (fs::perms::owner_read | fs::perms::owner_write |
                                                                                    fs::perms::group_read | fs::perms::group_write)),
            "query.sock is 0660");
    const std::string key = newMinerKey(net, "miner");
    auto startMining = [&](const std::string& name) {
        return spawn(g_miner, {"mine", "--network", net.network, "--key", key, "--bind", "127.0.0.2", "--period-ms", "100", "--connect",
                               "127.0.0.1:" + std::to_string(net.publicPort(0))},
                     net.root + "/" + name + ".log");
    };
    Proc miner = startMining("miner");
    KillOnExit miner_guard{miner};
    require(net.waitHeight(60, 240, allOf(net)), "blocks are mined");
    require(waitStatus(f.dir, f.proc, 60, [](const auto& s) { return num(s, "index_height") >= 60; }, f.log),
            "the follower indexes new blocks as it follows them");
    // Queries.
    {
        const auto latest = askOk<query::LatestAnswer>(f, net.network, query::LatestRequest{3}, "latest");
        require(latest.blocks.size() == 3 && latest.blocks[0].height + 1 == latest.blocks[1].height + 2 &&
                    latest.blocks[0].local_time > 0,
                "the latest blocks, newest first, with the local time they were applied");
        const auto status = askOk<query::StatusAnswer>(f, net.network, query::StatusRequest{}, "status");
        require(status.index_height >= 60 && status.stopped.empty() && status.index_bytes > 0, "the index status");
        const auto factor = askOk<query::FactorAnswer>(f, net.network, query::FactorRequest{Integer(91)}, "factor 91");
        require(factor.factors.size() == 2 && factor.factors[0].first == 7 && factor.factors[1].first == 13, "91 = 7 * 13 from chain records");
        const auto pratt = askOk<query::PrattAnswer>(f, net.network, query::PrattRequest{latest.blocks[0].prime}, "pratt");
        std::string why;
        require(query::verifyPratt(pratt, why), "the Pratt certificate of the latest prime checks: " + why);
        query::Answer a;
        std::string refusal;
        require(!askQuery(f.dir, net.network, query::LatestRequest{5000}, a, refusal) && refusal.find("1000") != std::string::npos,
                "a page above 1,000 is refused: " + refusal);
    }
    // T1b: the wallet reads its history from the follower and pays a list (send-many) without paying twice.
    {
        const std::string qs = f.dir + "/query.sock", pub = "127.0.0.1:" + std::to_string(net.publicPort(0));
        auto w = [&](std::vector<std::string> args, const std::string& name) {
            const std::string out = net.root + "/w-" + name + ".txt";
            const int rc = runTool(g_wallet, args, out, 120);
            return std::make_pair(rc, slurp(out));
        };
        const auto [rh, hist] = w({"history", "--key", key, "--query", qs, "--network", net.network}, "history");
        require(rh == 0 && (hist.find("range-reward") != std::string::npos || hist.find("prime-reward") != std::string::npos) &&
                    hist.find(" bal ") != std::string::npos,
                "history shows the miner's rewards with a running balance:\n" + hist);
        const auto [rr, rew] = w({"rewards", "--key", key, "--query", qs, "--network", net.network}, "rewards");
        require(rr == 0 && rew.find("total") != std::string::npos, "rewards shows totals:\n" + rew);
        std::vector<std::string> to;
        for (int i = 0; i < 3; ++i) {
            const std::string k = net.root + "/payee" + std::to_string(i) + ".key";
            require(runTool(g_wallet, {"keygen", "--key", k, "--plain"}, k + ".txt") == 0, "payee keygen");
            to.push_back(addressOf(net, k));
        }
        const std::string csv = net.root + "/payouts.csv";
        spit(csv, "# T1b payout run\n" + to[0] + ",5u\n" + to[1] + ",6u\n\n" + to[2] + ",0.000007\n");
        const auto [rd, dry] = w({"send-many", "--key", key, "--file", csv, "--network", net.network, "--connect", pub, "--bind",
                                  "127.0.0.3", "--dry-run"},
                                 "dry");
        require(rd == 0 && dry.find("0 already sent, 3 to send in 1 transfer(s)") != std::string::npos &&
                    dry.find("dry run") != std::string::npos,
                "a dry run plans one transfer and sends nothing:\n" + dry);
        const auto [rs, sent] = w({"send-many", "--key", key, "--file", csv, "--network", net.network, "--connect", pub, "--bind",
                                   "127.0.0.3", "--query", qs, "--yes"},
                                  "send-many");
        require(rs == 0 && sent.find(": accepted") != std::string::npos, "send-many sends:\n" + sent);
        const auto hp = sent.find("nonce ", sent.find("transfer(s)"));
        const std::string line = sent.substr(sent.find("\nnonce ", hp) + 1);
        const std::string hash = line.substr(line.find(' ', 6) + 1, 64);
        bool included = false;
        for (int i = 0; i < 240 && !included; ++i) {
            const auto [rt, txo] = w({"tx", hash, "--query", qs, "--network", net.network}, "tx");
            included = rt == 0 && txo.find("included: height") != std::string::npos;
            if (!included) sleepMs(500);
        }
        require(included, "tx shows the send-many transfer included (hash " + hash + ")");
        const auto [rp, pend] = w({"pending", "--key", key, "--query", qs, "--network", net.network}, "pending");
        require(rp == 0 && pend.find("no pending transfers") != std::string::npos, "nothing pending once included:\n" + pend);
        const auto [r2, again] = w({"send-many", "--key", key, "--file", csv, "--network", net.network, "--connect", pub, "--bind",
                                    "127.0.0.3", "--query", qs, "--yes"},
                                   "send-many-again");
        require(r2 == 0 && again.find("3 already sent, 0 to send") != std::string::npos && slurp(csv + ".report").find("paid h ") != std::string::npos,
                "a rerun pays no one twice and the report shows the lines paid:\n" + again + slurp(csv + ".report"));
        // Review fix: forgetting an included transfer is refused, and a line whose transfer was forgotten
        // (written into sent.log by hand here) is still seen as paid: any included transfer counts.
        const auto [rf, forget] = w({"pending", "--key", key, "--query", qs, "--network", net.network, "--forget", hash}, "forget");
        require(rf == 1 && forget.find("nothing to forget") != std::string::npos, "an included transfer cannot be forgotten:\n" + forget);
        spit(key + ".sent.log", slurp(key + ".sent.log") + "forget " + hash + "\n");
        const auto [r4, again2] = w({"send-many", "--key", key, "--file", csv, "--network", net.network, "--connect", pub, "--bind",
                                     "127.0.0.3", "--query", qs, "--yes"},
                                    "send-many-forgotten");
        require(r4 == 0 && again2.find("3 already sent, 0 to send") != std::string::npos,
                "a forgotten but included transfer is never paid again:\n" + again2);
        const auto [rz, zero] = w({"transfer", "--yes", "--key", key, "--to", to[0], "--amount", "1u", "--fee", "0u", "--network",
                                   net.network, "--connect", pub, "--bind", "127.0.0.3"},
                                  "fee0");
        require(rz == 64 && zero.find("at least 1u") != std::string::npos, "a zero fee is refused by the wallet:\n" + zero);
        spit(csv, slurp(csv) + to[0] + ",1u\n");
        const auto [r3, changed] = w({"send-many", "--key", key, "--file", csv, "--network", net.network, "--connect", pub, "--bind",
                                      "127.0.0.3", "--yes"},
                                     "send-many-changed");
        require(r3 == 1 && changed.find("--new-batch") != std::string::npos, "a changed file is refused without --new-batch:\n" + changed);
        const auto [rb, bulk] = w({"bulk-send", "--key", key, "--to", to[1], "--amount", "0.00002", "--network", net.network, "--connect",
                                   pub, "--bind", "127.0.0.3"},
                                  "bulk");
        require(rb == 0 && bulk.find("plan only") != std::string::npos && bulk.find(" P from p") != std::string::npos,
                "bulk-send shows the plan and sends nothing without --execute:\n" + bulk);
        // A payment larger than any one holding (rewards are 1 P per block) is paid from several primes in one transfer.
        const auto [rx, bx] = w({"bulk-send", "--key", key, "--to", to[2], "--amount", "1.5", "--network", net.network, "--connect", pub,
                                 "--bind", "127.0.0.3", "--execute"},
                                "bulk-execute");
        const auto plan_line = bx.substr(bx.find("  nonce "));
        require(rx == 0 && bx.find(": accepted") != std::string::npos &&
                    std::count(plan_line.begin(), plan_line.begin() + static_cast<std::ptrdiff_t>(plan_line.find('\n')), '(') >= 2,
                "bulk-send pays 1.5 P from at least two primes in one transfer:\n" + bx);
        bool done = false;
        for (int i = 0; i < 240 && !done; ++i) {
            const auto [rp2, p2] = w({"pending", "--key", key, "--query", qs, "--network", net.network}, "pending2");
            done = rp2 == 0 && p2.find("no pending transfers") != std::string::npos;
            if (!done) sleepMs(500);
        }
        require(done, "the multi-prime transfer is included");
        const auto [rb2, b2] = w({"balance", "--address", to[2], "--network", net.network, "--connect", pub, "--bind", "127.0.0.3"}, "payee2");
        Amount got;
        {
            std::istringstream in(b2);
            std::string l;
            while (std::getline(in, l))
                if (l.rfind("holding: prime ", 0) == 0) got = *got.add(Amount(std::stoull(l.substr(l.rfind(' ') + 1))));
        }
        require(rb2 == 0 && got == Amount(1500007), "the receiver holds 1.5 P plus the 7u of the payout run:\n" + b2);
        // Watch-only addresses (in a wallet.conf of the test's own), balance --all, and a send-many memo.
        const std::string conf = net.root + "/wallet.conf";
        ::setenv("PRIMECHAIN_NEXT_WALLET_CONF", conf.c_str(), 1);
        const auto [rw, wa] = w({"watch", "--address", to[2]}, "watch");
        const auto [rw2, wl] = w({"watch"}, "watch-list");
        require(rw == 0 && rw2 == 0 && wl.find(to[2]) != std::string::npos && slurp(conf).find("watch = " + to[2]) != std::string::npos,
                "watch keeps the address in wallet.conf:\n" + wa + wl);
        const auto [rall, all] = w({"balance", "--all", "--key", key, "--network", net.network, "--connect", pub, "--bind", "127.0.0.3"}, "all");
        require(rall == 0 && all.find("total: 1.500007 P in") != std::string::npos && all.find("(watched)") != std::string::npos &&
                    all.find("all 2 addresses: ") != std::string::npos,
                "balance --all shows the key's and the watched address's totals:\n" + all);
        const auto [rr2, wr] = w({"watch", "--remove", to[2]}, "unwatch");
        require(rr2 == 0 && slurp(conf).find(to[2]) == std::string::npos, "watch --remove:\n" + wr);
        ::unsetenv("PRIMECHAIN_NEXT_WALLET_CONF");
        const std::string csv2 = net.root + "/memo.csv";
        spit(csv2, to[1] + ",3u\n");
        const auto [rmm, mm] = w({"send-many", "--key", key, "--file", csv2, "--memo", "payout Dec", "--network", net.network, "--connect", pub,
                                  "--bind", "127.0.0.3", "--yes"},
                                 "send-many-memo");
        require(rmm == 0 && mm.find(": accepted") != std::string::npos, "send-many with a memo:\n" + mm);
        const std::string mline = mm.substr(mm.find("\nnonce ", mm.find("transfer(s)")) + 1);
        const std::string mhash = mline.substr(mline.find(' ', 6) + 1, 64);
        bool memo_seen = false;
        for (int i = 0; i < 240 && !memo_seen; ++i) {
            const auto [rt, txo] = w({"tx", mhash, "--query", qs, "--network", net.network}, "tx-memo");
            memo_seen = rt == 0 && txo.find("memo: \"payout Dec\"") != std::string::npos;
            if (!memo_seen) sleepMs(500);
        }
        require(memo_seen, "the send-many memo is on chain (tx " + mhash + ")");
        std::cout << "  wallet: history, rewards, send-many (once only, report, memo), tx, pending, bulk-send, a 1.5 P multi-prime "
                     "payment, watch, balance --all\n";
    }
    // T1b: the explorer (next to the wallet binary) answers from the same follower.
    {
        std::string ex = g_wallet;
        ex.replace(ex.rfind("wallet"), 6, "explorer");
        const std::string qs = f.dir + "/query.sock";
        auto e = [&](std::vector<std::string> args, const std::string& name) {
            args.insert(args.end(), {"--query", qs, "--network", net.network});
            const std::string out = net.root + "/e-" + name + ".txt";
            const int rc = runTool(ex, args, out, 120);
            if (std::getenv("PCNEXT_SHOW_EXPLORER")) std::cout << "--- explorer " << name << " (rc " << rc << ")\n" << slurp(out);
            return std::make_pair(rc, slurp(out));
        };
        const auto [rs, st] = e({"status"}, "status");
        require(rs == 0 && st.find("last prime") != std::string::npos && st.find("validators   3 active") != std::string::npos,
                "explorer status:\n" + st);
        const auto [rl, lat] = e({"latest", "5", "--json"}, "latest");
        require(rl == 0 && std::count(lat.begin(), lat.end(), '\n') == 5 && lat.find("\"prime\":") != std::string::npos, "explorer latest:\n" + lat);
        const auto [rb, blk] = e({"block", "3", "--full"}, "block");
        require(rb == 0 && blk.find("height     3") != std::string::npos && blk.find("witness") != std::string::npos, "explorer block:\n" + blk);
        const auto [rf, fac] = e({"factor", "91"}, "factor");
        require(rf == 0 && fac.find("91 = 7 · 13") != std::string::npos, "explorer factor:\n" + fac);
        const auto lp = lat.find("\"prime\":\"") + 9;
        const std::string p = lat.substr(lp, lat.find('"', lp) - lp);
        const auto [rp, pr] = e({"pratt", p}, "pratt");
        require(rp == 0 && pr.find("certificate checked") != std::string::npos && pr.find(p + " is prime") != std::string::npos,
                "explorer pratt " + p + ":\n" + pr);
        const auto [rq, pq] = e({"prime", p}, "prime");
        require(rq == 0 && pq.find("provider") != std::string::npos, "explorer prime:\n" + pq);
        const auto [ra, ad] = e({"address", addressOf(net, key)}, "address");
        require(ra == 0 && ad.find("holds") != std::string::npos && ad.find("range-reward") != std::string::npos, "explorer address:\n" + ad);
        const auto [rv, va] = e({"validators"}, "validators");
        require(rv == 0 && va.find("payout") != std::string::npos, "explorer validators:\n" + va);
        const auto [ro, po] = e({"pool"}, "pool");
        require(ro == 0 && po.find("fee pool") != std::string::npos, "explorer pool:\n" + po);
        const auto [rm, mi] = e({"miners", "--blocks", "50"}, "miners");
        require(rm == 0 && mi.find("ranges (") != std::string::npos && mi.find("rewards") != std::string::npos, "explorer miners:\n" + mi);
        const auto [rx, xp] = e({"export", "--from", "1", "--to", "4"}, "export");
        require(rx == 0 && std::count(xp.begin(), xp.end(), '\n') == 4 && xp.find("\"range_list\"") != std::string::npos, "explorer export:\n" + xp);
        // Review fix: a memo that is not UTF-8 still gives valid JSON (as memo_hex).
        {
            const std::string out = net.root + "/w-binmemo.txt";
            const int rt = runTool(g_wallet, {"transfer", "--yes", "--key", key, "--to", addressOf(net, key), "--amount", "1u", "--memo",
                                              std::string("\xff\xfe"), "--network", net.network, "--connect",
                                              "127.0.0.1:" + std::to_string(net.publicPort(0)), "--bind", "127.0.0.3", "--wait", "90"},
                                   out, 150);
            const std::string sent = slurp(out);
            require(rt == 0 && sent.find("included by height") != std::string::npos, "a transfer with a binary memo:\n" + sent);
            const auto hl = sent.find("nonce ", sent.find(" P from p"));
            const std::string th = sent.substr(sent.find(' ', sent.find("nonce ", hl) + 6) + 1, 64);
            std::string height;
            for (int i = 0; i < 240 && height.empty(); ++i) {
                const std::string o2 = net.root + "/w-binmemo-tx.txt";
                if (runTool(g_wallet, {"tx", th, "--json", "--query", qs, "--network", net.network}, o2, 60) == 0) {
                    const std::string j = slurp(o2);
                    const auto k = j.find("\"height\":");
                    if (k != std::string::npos) height = j.substr(k + 9, j.find(',', k) - k - 9);
                }
                if (height.empty()) sleepMs(500);
            }
            require(!height.empty(), "the binary-memo transfer is indexed");
            const auto [rj, bj] = e({"block", height, "--json"}, "binmemo-block");
            require(rj == 0 && bj.find("\"memo_hex\":\"fffe\"") != std::string::npos && bj.find('\xff') == std::string::npos,
                    "block --json shows a non-UTF-8 memo as hex:\n" + bj);
        }
        const auto [rn, nf] = e({"pratt", "91"}, "not-prime");
        require(rn == 1, "explorer pratt of a composite is refused:\n" + nf);
        std::cout << "  explorer: status, latest, block, factor, pratt, prime, address, validators, pool, miners, export\n";
    }
    // T1b: the status file for a launch page.
    {
        const std::string path = net.root + "/status.json";
        std::string st;
        for (int i = 0; i < 60; ++i) {
            st = slurp(path);
            if (st.find("\"top_miners_day\":[{") != std::string::npos && st.find("\"validators_in_step\":3") != std::string::npos) break;
            sleepMs(500);
        }
        require(st.find("\"network\":\"" + net.network + "\"") != std::string::npos && st.find("\"top_miners_day\":[{") != std::string::npos &&
                    st.find("\"validators_active\":3") != std::string::npos && st.find("\"validators_in_step\":3") != std::string::npos &&
                    st.find("\"units_issued\":\"0\"") == std::string::npos && st.find("\"last_prime\":{\"prime\":") != std::string::npos &&
                    st.find("\"blocks_last_hour\":0") == std::string::npos && st.back() == '\n',
                "the status file has the network, last prime, blocks per hour, validators, units issued and top miners:\n" + st);
        require(((fs::status(path).permissions() & fs::perms::all) == (fs::perms::owner_read | fs::perms::owner_write |
                                                                       fs::perms::group_read | fs::perms::others_read)),
                "status.json is 0644 (a public page reads it)");
        if (std::getenv("PCNEXT_SHOW_EXPLORER")) std::cout << "--- status.json\n" << st;
        std::cout << "  status file: written atomically, with every launch-page field\n";
    }
    // T1b: signed observer checkpoints, checked by the explorer against the follower's own chain.
    {
        std::string ex = g_wallet;
        ex.replace(ex.rfind("wallet"), 6, "explorer");
        const std::string log = f.dir + "/checkpoints.log", qs = f.dir + "/query.sock";
        std::string text;
        for (int i = 0; i < 60; ++i) {
            text = slurp(log);
            if (std::count(text.begin(), text.end(), '\n') >= 5) break;
            sleepMs(500);
        }
        require(std::count(text.begin(), text.end(), '\n') >= 5 && text.rfind("checkpoint v1 " + net.network + " 10 ", 0) == 0,
                "the observer signs every 10th height into checkpoints.log:\n" + text.substr(0, 400));
        for (int i = 0; i < 30 && slurp(net.root + "/status.json").find("\"checkpoint\":{") == std::string::npos; ++i) sleepMs(500);
        require(slurp(net.root + "/status.json").find("\"checkpoint\":{\"height\":") != std::string::npos,
                "status.json carries the latest checkpoint");
        auto run = [&](std::vector<std::string> a, const std::string& name) {
            a.insert(a.end(), {"--query", qs, "--network", net.network});
            const std::string out = net.root + "/cp-" + name + ".txt";
            const int rc = runTool(ex, a, out, 120);
            if (std::getenv("PCNEXT_SHOW_EXPLORER")) std::cout << "--- checkpoint " << name << " (rc " << rc << ")\n" << slurp(out);
            return std::make_pair(rc, slurp(out));
        };
        const auto [rc, good] = run({"checkpoint", log}, "good");
        require(rc == 0 && good.find("\nclean") != std::string::npos && good.find(" 0 differ, 0 conflict(s)") != std::string::npos,
                "the explorer verifies the observer's checkpoints against its own follower:\n" + good);
        // A forged line (another block hash under the observer's signature) is caught.
        const std::string first = text.substr(0, text.find('\n'));
        Checkpoint c;
        std::string why;
        require(parseCheckpointLine(first, c, why), "parse: " + why);
        Checkpoint forged = c;
        forged.block_hash[0] ^= 1;
        spit(net.root + "/forged.log", checkpointLine(forged) + "\n");
        const auto [rf, bad] = run({"checkpoint", net.root + "/forged.log"}, "forged");
        require(rf == 1 && bad.find("does NOT verify") != std::string::npos && bad.find("NOT CLEAN") != std::string::npos,
                "a forged checkpoint is caught:\n" + bad);
        // A second observer that signed a different block at the first height: a conflict, a difference with
        // the asker's chain, and no height agreed on before it.
        KeyPair other;
        {
            const std::string k2 = net.root + "/observer2.key", o2 = net.root + "/observer2.txt";
            require(runTool(binary, {"observer-key", "--key", k2}, o2, 60) == 0 && readKeyFile(k2, other, why), "observer 2 key: " + why);
        }
        Checkpoint lie = c;
        lie.block_hash[0] ^= 1;
        lie.public_key = other.public_key;
        auto sig = signWithKey(other.secret_key, checkpointSigningPayload(lie), why);
        require(sig.has_value(), "sign: " + why);
        lie.signature = *sig;
        spit(net.root + "/other.log", checkpointLine(lie) + "\n");
        const auto [ro, dis] = run({"checkpoint", log, net.root + "/other.log"}, "disagree");
        require(ro == 1 && dis.find("1 conflict(s)") != std::string::npos && dis.find("1 differ") != std::string::npos &&
                    dis.find("last height before any disagreement (with your follower): 0") != std::string::npos,
                "two observers that disagree are reported, with the height they last agreed on:\n" + dis);
        std::cout << "  observer: checkpoints every 10 blocks, verified by the explorer; a forgery and a disagreement caught\n";
    }
    // M2: promissory notes end to end, with the wallet and the explorer. Alice funds Carol; Alice issues Carol a
    // note for a price (Carol co-signs and pays); Carol endorses it to Dave with recourse; Alice pays part, then
    // the rest, and the chain pays Dave, the holder; the paid note leaves the table.
    {
        const std::string qs = f.dir + "/query.sock", pub = "127.0.0.1:" + std::to_string(net.publicPort(0));
        std::string ex = g_wallet;
        ex.replace(ex.rfind("wallet"), 6, "explorer");
        auto run = [&](const std::string& tool, std::vector<std::string> args, const std::string& name) {
            const std::string out = net.root + "/n-" + name + ".txt";
            const int rc = runTool(tool, args, out, 120);
            if (std::getenv("PCNEXT_SHOW_EXPLORER")) std::cout << "--- " << name << " (rc " << rc << ")\n" << slurp(out);
            return std::make_pair(rc, slurp(out));
        };
        auto send = [&](std::vector<std::string> args, const std::string& name) {
            args.insert(args.end(), {"--network", net.network, "--connect", pub, "--bind", "127.0.0.3", "--yes"});
            return run(g_wallet, args, name);
        };
        auto notesOf = [&](const std::string& who, const std::string& name) {
            return run(g_wallet, {"notes", "--address", who, "--json", "--query", qs, "--network", net.network}, name);
        };
        auto waitFor = [&](const std::function<bool()>& ok) {
            for (int i = 0; i < 240; ++i) {
                if (ok()) return true;
                sleepMs(500);
            }
            return false;
        };
        std::string keys[2], who[2];
        for (int i = 0; i < 2; ++i) {
            keys[i] = net.root + (i ? "/dave.key" : "/carol.key");
            require(runTool(g_wallet, {"keygen", "--key", keys[i], "--plain"}, keys[i] + ".txt") == 0, "keygen");
            who[i] = addressOf(net, keys[i]);
        }
        const std::string &carol = who[0], &dave = who[1];
        const std::string alice = addressOf(net, key);
        const auto [rt, fund] = send({"transfer", "--key", key, "--to", carol, "--amount", "3000u", "--wait", "60"}, "fund-carol");
        require(rt == 0 && fund.find("included") != std::string::npos, "Alice funds Carol:\n" + fund);
        // A priced issue: Alice signs and writes the file; Carol co-signs it (she pays the price) and sends it.
        const std::string file = net.root + "/note-issue.hex";
        const auto [ri, iss] = send({"note-issue", "--key", key, "--to", carol, "--pay", "+60:2000u", "--price", "1500u", "--out", file},
                                    "note-issue");
        const std::string tag = "the note ID will be ";
        require(ri == 0 && iss.find(tag) != std::string::npos && iss.find("note-cosign") != std::string::npos,
                "Alice signs a note for Carol, priced 1,500u:\n" + iss);
        const std::string id = iss.substr(iss.find(tag) + tag.size(), 64);
        const auto [rw, wrong] = send({"note-cosign", "--key", keys[1], "--file", file}, "cosign-wrong");
        require(rw != 0 && wrong.find("not a priced note for") != std::string::npos, "Dave cannot co-sign Carol's note:\n" + wrong);
        const auto [rc, co] = send({"note-cosign", "--key", keys[0], "--file", file, "--query", qs}, "cosign");
        require(rc == 0 && co.find(": accepted") != std::string::npos && co.find(id) != std::string::npos, "Carol co-signs:\n" + co);
        std::string listed;
        require(waitFor([&] { listed = notesOf(carol, "carol-notes").second; return listed.find(id) != std::string::npos; }),
                "the note appears for Carol:\n" + listed);
        require(listed.find("\"issuer\":\"" + alice + "\"") != std::string::npos && listed.find("\"total\":\"2000\"") != std::string::npos &&
                    listed.find("\"paid\":\"0\"") != std::string::npos,
                "Alice owes Carol 2,000u:\n" + listed);
        // Carol endorses it to Dave with recourse.
        const auto [re, en] = send({"note-endorse", "--key", keys[0], "--note", id, "--to", dave, "--recourse", "--query", qs}, "endorse");
        require(re == 0 && en.find(": accepted") != std::string::npos, "Carol endorses to Dave:\n" + en);
        require(waitFor([&] { listed = notesOf(dave, "dave-notes").second; return listed.find("\"holder\":\"" + dave + "\"") != std::string::npos; }),
                "Dave holds it, Carol answers with recourse:\n" + listed);
        require(listed.find("\"recourse\":[\"" + carol + "\"]") != std::string::npos, "Carol listed with recourse:\n" + listed);
        // Alice pays 500u, then the rest; Dave is paid.
        const auto [rp, paid] = send({"note-pay", "--key", key, "--note", id, "--amount", "500u"}, "pay-part");
        require(rp == 0 && paid.find(": accepted") != std::string::npos, "Alice pays 500u:\n" + paid);
        require(waitFor([&] { listed = notesOf(dave, "dave-notes2").second; return listed.find("\"paid\":\"500\"") != std::string::npos; }),
                "500u paid:\n" + listed);
        const auto [rx, shown] = run(ex, {"note", id, "--query", qs, "--network", net.network}, "explorer-note");
        require(rx == 0 && shown.find("holder     " + dave) != std::string::npos && shown.find("paid       0.000500 P") != std::string::npos &&
                    shown.find("endorser with recourse " + carol) != std::string::npos,
                "the explorer shows the note:\n" + shown);
        const auto [rp2, rest] = send({"note-pay", "--key", key, "--note", id, "--amount", "1500u"}, "pay-rest");
        require(rp2 == 0 && rest.find(": accepted") != std::string::npos, "Alice pays the rest:\n" + rest);
        require(waitFor([&] { listed = notesOf(dave, "dave-notes3").second; return listed.find(id) == std::string::npos; }),
                "paid in full: the note leaves the table:\n" + listed);
        const auto [rb, bal] = run(g_wallet, {"balance", "--address", dave, "--network", net.network, "--connect", pub, "--bind", "127.0.0.3"},
                                   "dave-balance");
        std::uint64_t held = 0;
        for (std::size_t at = bal.find("holding: prime "); at != std::string::npos; at = bal.find("holding: prime ", at + 1)) {
            const std::size_t eol = bal.find('\n', at), sp = bal.rfind(' ', eol);
            held += std::stoull(bal.substr(sp + 1, eol - sp - 1));
        }
        require(rb == 0 && held == 2000, "Dave received 2,000u in all:\n" + bal);
        const auto [rg, gone] = run(ex, {"note", id, "--query", qs, "--network", net.network}, "explorer-gone");
        require(rg != 0, "the explorer no longer finds a paid note:\n" + gone);
        std::cout << "  notes: a priced issue co-signed by the holder, an endorsement with recourse, partial and full payment to "
                     "the holder, via the wallet and the explorer\n";

        // Two loans at once (2026-12-13 drill): Alice signs two priced notes for Carol before either is
        // included, so both prices are planned from the same coins of Carol's public balance. Carol's wallet
        // holds the coins of the first once she co-signs it and refuses the second; signed again after the
        // first is included, a smaller second goes through. (Carol holds about 1,499u: 800u twice does not fit;
        // she keeps about 650u for the bank below.)
        {
        const std::string loan1 = net.root + "/loan1.hex", loan2 = net.root + "/loan2.hex", loan3 = net.root + "/loan3.hex";
        const auto [l1, o1] = send({"note-issue", "--key", key, "--to", carol, "--pay", "+80:900u", "--price", "800u", "--out", loan1}, "loan1");
        const auto [l2, o2] = send({"note-issue", "--key", key, "--to", carol, "--pay", "+80:900u", "--price", "800u", "--out", loan2}, "loan2");
        require(l1 == 0 && l2 == 0, "Alice signs two priced notes for Carol:\n" + o1 + o2);
        const auto [c1, k1] = send({"note-cosign", "--key", keys[0], "--file", loan1}, "loan1-cosign");
        require(c1 == 0 && k1.find(": accepted") != std::string::npos, "Carol co-signs the first:\n" + k1);
        const std::string idtag = "note ID ", first = k1.substr(k1.find(idtag) + idtag.size(), 64);
        const auto [c2, k2] = send({"note-cosign", "--key", keys[0], "--file", loan2}, "loan2-cosign");
        require(c2 != 0 && k2.find("not signing") != std::string::npos, "Carol's wallet refuses the second (coins held):\n" + k2);
        const std::string ftag = "pending --forget ", second = k2.substr(k2.find(ftag) + ftag.size(), 64);
        require(k2.find(ftag) != std::string::npos, "the refusal names the transaction to forget:\n" + k2);
        std::string seen;
        require(waitFor([&] { seen = notesOf(carol, "loan1-notes").second; return seen.find(first) != std::string::npos; }),
                "the first loan is included:\n" + seen);
        // Alice forgets the refused one, so its nonce is used again (else her next transactions would wait for it).
        const auto [rf2, fo2] = run(g_wallet, {"pending", "--forget", second, "--key", key, "--query", qs, "--network", net.network},
                                    "loan2-forget");
        require(rf2 == 0 && fo2.find("forgotten") != std::string::npos, "Alice forgets the refused note:\n" + fo2);
        const auto [l3, o3] = send({"note-issue", "--key", key, "--to", carol, "--pay", "+80:60u", "--price", "50u", "--out", loan3}, "loan3");
        require(l3 == 0, "Alice signs the second again:\n" + o3);
        const auto [c3, k3] = send({"note-cosign", "--key", keys[0], "--file", loan3}, "loan3-cosign");
        require(c3 == 0 && k3.find(": accepted") != std::string::npos, "Carol co-signs it now:\n" + k3);
        const std::string third = k3.substr(k3.find(idtag) + idtag.size(), 64);
        require(waitFor([&] { seen = notesOf(carol, "loan3-notes").second; return seen.find(third) != std::string::npos; }),
                "the second loan is included (its nonce reused):\n" + seen);
        std::cout << "  notes: two loans at once: the holder's wallet holds the first price's coins and refuses a second "
                     "planned on them; the issuer forgets it, signs again with the same nonce, and it is included\n";
        }

        // M3: a bank end to end. Alice founds it with 2,000u; Frank's key takes deposits, Erin's operates; both
        // co-sign the founding file and Erin, the last, sends it. Carol deposits 500u, redeems 200u to Dave, and
        // the bank (Erin) settles.
        std::string erin, frank;
        const std::string erin_key = net.root + "/erin.key", frank_key = net.root + "/frank.key";
        for (const auto& [k, out] : {std::make_pair(erin_key, &erin), std::make_pair(frank_key, &frank)}) {
            require(runTool(g_wallet, {"keygen", "--key", k, "--plain"}, k + ".txt") == 0, "keygen");
            *out = addressOf(net, k);
        }
        auto banksOf = [&](const std::string& who, const std::string& name) {
            std::vector<std::string> a{"banks", "--json", "--query", qs, "--network", net.network};
            if (!who.empty()) a.insert(a.end(), {"--address", who});
            return run(g_wallet, a, name);
        };
        // The capital is paid in first, by an ordinary transfer to the operations address (bank drill 2026-12-15).
        const auto [rpay, payin] = send({"transfer", "--key", key, "--to", erin, "--amount", "2000u", "--wait", "60"}, "pay-in");
        require(rpay == 0, "Alice pays the capital in:\n" + payin);
        const std::string found_file = net.root + "/bank-found.hex";
        const auto [rf, fo] = send({"bank-found", "--key", key, "--founders", alice + ":2000u", "--deposit", frank, "--operations", erin,
                                    "--name", "Test Bank", "--out", found_file},
                                   "bank-found");
        const std::string btag = "the bank ID will be ";
        require(rf == 0 && fo.find(btag) != std::string::npos, "Alice signs a founding:\n" + fo);
        const std::string bank = fo.substr(fo.find(btag) + btag.size(), 64);
        const auto [rc1, c1] = send({"bank-cosign", "--key", frank_key, "--file", found_file}, "bank-cosign-frank");
        require(rc1 == 0 && c1.find("1 co-signature(s) still missing") != std::string::npos, "Frank co-signs:\n" + c1);
        const auto [rc2, c2] = send({"bank-cosign", "--key", erin_key, "--file", found_file}, "bank-cosign-erin");
        require(rc2 == 0 && c2.find(": accepted") != std::string::npos && c2.find(bank) != std::string::npos, "Erin co-signs and sends:\n" + c2);
        std::string bl;
        require(waitFor([&] { bl = banksOf("", "banks").second; return bl.find("\"active\":true") != std::string::npos; }),
                "the bank is registered and active after its waiting period:\n" + bl);
        require(bl.find(bank) != std::string::npos && bl.find("\"capital\":\"0.002000\"") != std::string::npos, "capital 2,000u:\n" + bl);
        const auto [rd, dep] = send({"transfer", "--key", keys[0], "--to", frank, "--amount", "500u", "--wait", "60"}, "deposit");
        require(rd == 0 && dep.find("included") != std::string::npos, "Carol deposits 500u:\n" + dep);
        require(waitFor([&] { bl = banksOf(carol, "banks-carol").second; return bl.find("\"your_deposit\":\"0.000500\"") != std::string::npos; }),
                "Carol holds 500u of deposits:\n" + bl);
        const auto [rr, red] = send({"bank-redeem", "--key", keys[0], "--bank", bank, "--amount", "200u", "--to", dave}, "bank-redeem");
        const std::string rtag = "redemption ID ";
        require(rr == 0 && red.find(": accepted") != std::string::npos && red.find(rtag) != std::string::npos, "Carol redeems 200u to Dave:\n" + red);
        const std::string rid = red.substr(red.find(rtag) + rtag.size(), 64);
        require(waitFor([&] { bl = banksOf(dave, "banks-dave").second; return bl.find(rid) != std::string::npos; }),
                "the redemption is pending, payable to Dave:\n" + bl);
        const auto [rs, set] = send({"bank-settle", "--key", erin_key, "--bank", bank, "--redemption", rid, "--query", qs}, "bank-settle");
        require(rs == 0 && set.find(": accepted") != std::string::npos, "the bank settles:\n" + set);
        require(waitFor([&] { bl = banksOf("", "banks-after").second; return bl.find(rid) == std::string::npos; }),
                "settled: no redemption pending:\n" + bl);
        const auto [rx2, shown2] = run(ex, {"bank", bank, "--query", qs, "--network", net.network}, "explorer-bank");
        require(rx2 == 0 && shown2.find("deposits   0.000300 P from 1 customer(s)") != std::string::npos &&
                    shown2.find("name       Test Bank") != std::string::npos,
                "the explorer shows the bank:\n" + shown2);
        // Part 2: Erin sets a 2.5% deposit rate (applies at once), then announces a cut to 1% (after
        // parameter 61); Carol, who holds deposits, sees the notice. 10% of Carol's 500u went to the reserve
        // at once; Erin moves 100u more into it and releases 50u (300u of deposits: 30u must stay).
        const auto [rrate, set_rate] = send({"bank-rate", "--key", erin_key, "--bank", bank, "--rate", "2.5"}, "bank-rate");
        require(rrate == 0 && set_rate.find(": accepted") != std::string::npos, "Erin sets 2.5%:\n" + set_rate);
        require(waitFor([&] { bl = banksOf("", "banks-rate").second; return bl.find("\"rate_bp\":250") != std::string::npos; }),
                "a rise applies at once:\n" + bl);
        const auto [rcut, cut] = send({"bank-rate", "--key", erin_key, "--bank", bank, "--rate", "1%"}, "bank-cut");
        require(rcut == 0 && cut.find(": accepted") != std::string::npos, "Erin announces 1%:\n" + cut);
        require(waitFor([&] { bl = banksOf("", "banks-cut").second; return bl.find("\"next_rate_bp\":100") != std::string::npos; }),
                "a cut is announced, not applied:\n" + bl);
        require(bl.find("\"rate_bp\":250") != std::string::npos, "the old rate holds until the cut:\n" + bl);
        const auto [rn, notice] = run(g_wallet, {"banks", "--query", qs, "--network", net.network, "--address", carol}, "banks-notice");
        require(rn == 0 && notice.find("NOTE: this bank lowers its rate from 2.50% to 1.00%") != std::string::npos,
                "Carol is warned of the cut:\n" + notice);
        const auto [rv, rsv] = send({"bank-reserve", "--key", erin_key, "--bank", bank, "--amount", "100u"}, "bank-reserve");
        require(rv == 0 && rsv.find(": accepted") != std::string::npos, "Erin moves 100u into the reserve:\n" + rsv);
        const std::string rtag2 = "\"reserve_account\":\"";
        require(bl.find(rtag2) != std::string::npos, "the reserve account is listed:\n" + bl);
        const std::size_t rat = bl.find(rtag2) + rtag2.size();
        const std::string reserve_account = bl.substr(rat, bl.find('"', rat) - rat);
        auto reserveHeld = [&](const std::string& name) {
            const auto [r, out] = run(g_wallet, {"balance", "--address", reserve_account, "--network", net.network, "--connect", pub, "--bind", "127.0.0.3"}, name);
            std::uint64_t held = 0;
            for (std::size_t at = out.find("holding: prime "); at != std::string::npos; at = out.find("holding: prime ", at + 1)) {
                const std::size_t eol = out.find('\n', at), sp = out.rfind(' ', eol);
                held += std::stoull(out.substr(sp + 1, eol - sp - 1));
            }
            return held;
        };
        require(waitFor([&] { return reserveHeld("reserve-in") == 150; }), "50u from the deposit and 100u moved: 150u in the reserve");
        const auto [rl, rel] = send({"bank-release", "--key", erin_key, "--bank", bank, "--amount", "50u"}, "bank-release");
        require(rl == 0 && rel.find(": accepted") != std::string::npos, "Erin releases 50u:\n" + rel);
        require(waitFor([&] { return reserveHeld("reserve-out") == 100; }), "100u stay in the reserve");
        std::cout << "  banks: a founding co-signed by its role addresses, waiting, a deposit, a redemption settled by the bank, "
                     "a deposit rate and an announced cut with the customer's notice, a reserve move and release, via the wallet "
                     "and the explorer\n";
    }
    // Test 5: query types on the public port and on a validator link are refused from the header.
    {
        const std::uint64_t before = num(net.status(1), "public_violations");
        const int fd = connectTo(net.publicPort(1));
        sendAll(fd, rawFrame(net.network, static_cast<std::uint8_t>(wire::Type::LatestRequest), query::encodeRequest(query::LatestRequest{1})));
        std::vector<wire::Message> got;
        readUntilClosed(fd, 3, publicContext(net), &got, 1);
        ::close(fd);
        require(countResults(got, wire::ResultCode::Refused, "wrong side") == 1, "the public port refuses a query type");
        require(num(net.status(1), "public_violations") == before + 1, "and counts it as a violation (N3)");
    }
    {
        const std::uint64_t before = num(net.status(1), "refused_frames");
        const int fd = connectTo(net.port(1));
        sendAll(fd, rawFrame(net.network, static_cast<std::uint8_t>(wire::Type::HistoryRequest),
                             query::encodeRequest(query::HistoryRequest{"someone", std::nullopt, 0, 0, 0})));
        require(readUntilClosed(fd, 10, publicContext(net)), "a validator link closes on a query type");
        ::close(fd);
        require(num(net.status(1), "refused_frames") == before + 1, "a refused frame on a validator link");
    }
    // Test 3: killed while it follows (blocks keep coming), restarted: its index is at its store's height.
    sleepMs(1500);
    killHard(f.proc);
    startFollower(net, f);
    require(waitStatus(f.dir, f.proc, 120, [](const auto& s) { return num(s, "index_height") == num(s, "height") && num(s, "height") >= 70; },
                       f.log),
            "after a kill, the index comes back at the store's height");
    stopProc(miner);
    std::uint64_t h = 0;
    require(net.agree(allOf(net), 60, h), "the validators agree");
    require(waitStatus(f.dir, f.proc, 60, [&](const auto& s) { return num(s, "height") == h && num(s, "index_height") == h; }, f.log),
            "the follower and its index reach the tip");
    const auto s = control(f.dir, "status");
    require(field(s, "index_stopped") == "no", "indexing never stopped");
    // Test 1: stopped, the index is rebuilt by `reindex`; the rebuild equals the incremental index byte for byte.
    stopFollower(f);
    const std::string kept = net.root + "/index-incremental";
    fs::create_directories(kept);
    for (const char* name : {"blocks.ix", "txs.ix", "events.ix", "ranges.ix"}) fs::copy_file(f.dir + "/index/" + name, kept + "/" + name);
    require(runTool(binary, {"reindex", "--config", f.config}, net.root + "/reindex.txt", 600) == 0,
            "reindex: " + slurp(net.root + "/reindex.txt"));
    for (const char* name : {"blocks.ix", "txs.ix", "events.ix", "ranges.ix"})
        require(slurp(kept + "/" + name) == slurp(f.dir + "/index/" + name), std::string("rebuilt ") + name + " equals the incremental one");
    std::cout << "  follower: height " << h << ", index " << num(s, "index_bytes") << " bytes, " << num(s, "index_events") << " events, "
              << num(s, "index_memory_bytes") << " bytes in memory, indexing " << num(s, "index_ms") << " ms\n";
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net index: PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

// ---------------------------------------------------------------- catchup_setchange: across a validator-set change

void catchupSetChangeTest(const std::string& binary, std::uint16_t base) {
    const double t0 = seconds();
    auto parameters = smallRetention();
    parameters[Param::GovernanceNotice] = 5;
    Net net(binary, base, "test-n4", 3, catchupNet(parameters));
    std::vector<KeyPair> keys(3);
    std::string error;
    for (std::size_t i = 0; i < 3; ++i) require(readKeyFile(net.dirs[i] + "/consensus.key", keys[i], error), "key: " + error);
    // At height 40 validators 0 and 1 vote to remove validator 2 (A3-2): from then on {0, 1} sign.
    std::uint64_t voted_at = 0;
    auto inject = [&](const Engine& e) {
        voted_at = e.height();
        GovernanceProposal p;
        p.network_id = net.network;
        p.kind = GovernanceKind::ValidatorRemove;
        p.remove_key_hash = sha3(keys[2].public_key);
        p.effective_height = e.height() + 10;
        p.expiry_height = e.height() + 60;
        p.sequence = 1;
        p.validator_set_digest = e.validatorSetDigest();
        std::vector<consensus::Message> votes;
        for (std::size_t v = 0; v < 2; ++v) {
            GovernanceTx t;
            t.kind = GovernanceTxKind::Vote;
            t.proposal = p;
            t.signer_key = keys[v].public_key;
            std::string why;
            t.signature = *crypto::signProtocolMessage(keys[v].secret_key, governanceSigningPayload(t), why);
            votes.push_back(t);
        }
        return votes;
    };
    buildChain(net, 120, 1000, inject, 40);
    // Validator 2 is no longer in the set (it would refuse to start); 0 and 1 serve block files.
    net.start(0);
    net.start(1);
    require(num(net.status(0), "validators") == 2, "the set changed to two validators");
    Follower f = makeFollower(net, "across", static_cast<std::uint16_t>(base + 105), {net.blocksPort(0), net.blocksPort(1)}, std::nullopt);
    startFollower(net, f);
    require(waitStatus(f.dir, f.proc, 120, [](const auto& s) { return num(s, "height") >= 120; }, f.log),
            "a fresh node syncs across the validator-set change");
    const auto s = control(f.dir, "status"), v = net.status(0);
    require(num(s, "validators") == 2 && field(s, "tip") == field(v, "tip") && field(s, "state_root") == field(v, "tip_state_root"),
            "it followed the change: the new set, the validators' tip and state root");
    require(slurp(f.log).find("cannot verify") == std::string::npos && num(s, "catchup_bad_peers") == 0,
            "every seal verified against the set active at its height");
    std::cout << "  votes at height " << voted_at << ", the set changed to {0, 1}; follower synced 120 heights across it ("
              << num(s, "catchup_seals_verified") << " seals verified)\n";
    stopFollower(f);
    net.stop(0);
    net.stop(1);
    std::cout << "net catchup (across a set change): PASS (" << checks << " checks, " << seconds() - t0 << " s)\n";
}

// ---------------------------------------------------------------- catchup_speed: a few thousand blocks

void catchupSpeedTest(const std::string& binary, std::uint16_t base, std::uint64_t height) {
    const double t0 = seconds();
    Net net(binary, base, "test-n4", 3, catchupNet());
    buildChain(net, height);
    for (std::size_t i = 0; i < 3; ++i) net.start(i);
    std::uint64_t store_bytes = 0;
    for (const auto& e : fs::recursive_directory_iterator(net.dirs[0] + "/chain"))  // with the state store
        if (e.is_regular_file()) store_bytes += e.file_size();
    // A follower from genesis.
    Follower f = makeFollower(net, "speed", static_cast<std::uint16_t>(base + 105), {net.blocksPort(0), net.blocksPort(1), net.blocksPort(2)},
                              std::nullopt);
    const double s0 = seconds();
    startFollower(net, f);
    require(waitStatus(f.dir, f.proc, 1200, [&](const auto& s) { return num(s, "height") >= height; }, f.log), "the follower syncs");
    const double follow_s = seconds() - s0;
    const auto fstat = control(f.dir, "status");
    const Usage fu = usageOf(f.proc.pid);
    stopFollower(f);
    // A validator from genesis (its chain removed, its keys kept): catch-up, then it joins.
    net.stop(2);
    fs::remove_all(net.dirs[2] + "/chain");
    const double v0 = seconds();
    net.start(2);
    require(waitStatus(net.dirs[2], net.procs[2], 1200, [](const auto& s) { return field(s, "mode") == "consensus" && num(s, "joins") >= 1; },
                       net.log(2)),
            "the validator syncs and joins");
    const double validator_s = seconds() - v0;
    const auto vstat = net.status(2);
    const Usage vu = usageOf(net.procs[2].pid);
    std::cout << "  chain: " << height << " blocks, " << store_bytes / 1024 << " KB in validator 0's chain directory\n"
              << "  follower from genesis: " << follow_s << " s, " << static_cast<double>(height) / follow_s << " heights/s (apply "
              << fstat.at("catchup_apply_s") << " s), " << num(fstat, "catchup_chunks") << " chunks, " << num(fstat, "catchup_bytes") / 1024
              << " KB, seals verified " << num(fstat, "catchup_seals_verified") << ", peak RSS " << fu.peak_kb / 1024.0 << " MB\n"
              << "  validator from genesis: " << validator_s << " s to join, " << static_cast<double>(height) / validator_s
              << " heights/s (apply " << vstat.at("catchup_apply_s") << " s), seals verified " << num(vstat, "catchup_seals_verified")
              << ", peak RSS " << vu.peak_kb / 1024.0 << " MB\n";
    for (std::size_t i = 0; i < 3; ++i) net.stop(i);
    std::cout << "net catchup (speed): PASS (" << checks << " checks, " << seconds() - t0 << " s)\n" << net.usageReport();
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "";
        if (mode == "state") {
            stateTest();
            return 0;
        }
        if (mode == "mempool") {
            mempoolTest();
            return 0;
        }
        if (mode == "catchup_maximal") {
            catchupMaximalTest();
            return 0;
        }
        if (argc != 4 && argc != 6)
            throw std::runtime_error("usage: primechain-next-net-tests state | mempool | handshake|corrupt <validator> <port> | "
                                     "three|restart|public|flood|limits|conncaps|backoff|wallet <validator> <miner> <wallet> <port>");
        const std::string binary = argv[2];
        if (argc == 6) {
            g_miner = argv[3];
            g_wallet = argv[4];
        }
        const auto port = static_cast<std::uint16_t>(std::stoul(argv[argc - 1]));
        const bool needs_clients = mode != "handshake" && mode != "corrupt";
        if (needs_clients && g_miner.empty()) throw std::runtime_error(mode + " needs the miner and wallet binaries");
        if ((port <= 8341 && port + 8 >= 8339) || (port <= 9341 && port + 8 >= 9339) ||
            (port + 60 <= 9341 && port + 68 >= 9339) || (port + 60 <= 8341 && port + 68 >= 8339))
            throw std::runtime_error("refusing ports near 8339-8341 (v1) and 9339-9341");
        if (mode == "three") threeTest(binary, port);
        else if (mode == "restart") restartTest(binary, port);
        else if (mode == "handshake") handshakeTest(binary, port);
        else if (mode == "corrupt") corruptTest(binary, port);
        else if (mode == "public") publicTest(binary, port);
        else if (mode == "flood") floodTest(binary, port);
        else if (mode == "limits") limitsTest(binary, port);
        else if (mode == "conncaps") connCapsTest(binary, port);
        else if (mode == "backoff") backoffTest(binary, port);
        else if (mode == "wallet") walletTest(binary, port);
        else if (mode == "cash") cashWalletTest(binary, port);
        else if (mode == "stall") stallTest(binary, port);
        else if (mode == "miners") minersTest(binary, port, false);
        else if (mode == "miners_pari") return minersTest(binary, port, true) ? 0 : 77;
        // A3.2 N4
        else if (mode == "catchup") catchupGenesisTest(binary, port);
        else if (mode == "catchup_behind") catchupBehindTest(binary, port);
        else if (mode == "catchup_resume") catchupResumeTest(binary, port);
        else if (mode == "catchup_badpeer") catchupBadPeerTest(binary, port);
        else if (mode == "catchup_rollback") catchupRollbackTest(binary, port);
        else if (mode == "catchup_fault") catchupFaultTest(binary, port);
        else if (mode == "catchup_setchange") catchupSetChangeTest(binary, port);
        else if (mode == "follow") followTest(binary, port);
        else if (mode == "index") indexTest(binary, port);
        else if (mode == "catchup_speed")
            catchupSpeedTest(binary, port, std::getenv("PCNEXT_SPEED_HEIGHT") ? std::strtoull(std::getenv("PCNEXT_SPEED_HEIGHT"), nullptr, 10) : 3000);
        else throw std::runtime_error("unknown mode " + mode);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "net test failed: " << e.what() << '\n';
        return 1;
    }
}
