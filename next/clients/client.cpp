// A3.2 N3: a public-port connection for the reference miner and wallet. See client.hpp.
#include "client.hpp"

#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <csignal>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

namespace primechain::next::client {

namespace {
// Restores terminal echo if the user presses Ctrl-C at the passphrase prompt.
termios g_saved{};
volatile sig_atomic_t g_echo_off = 0;
extern "C" void restoreEcho(int sig) {
    if (g_echo_off) ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_saved);
    ::signal(sig, SIG_DFL);
    ::raise(sig);
}

std::optional<std::string> prompt(const char* text) {
    if (!::isatty(STDIN_FILENO)) return std::nullopt;
    std::cerr << text << std::flush;
    termios old{};
    const bool tty = ::tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) {
        termios quiet = old;
        quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        g_saved = old;
        g_echo_off = 1;
        ::signal(SIGINT, restoreEcho);
        ::signal(SIGTERM, restoreEcho);
        ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }
    std::string line;
    const bool got = static_cast<bool>(std::getline(std::cin, line));
    if (tty) {
        ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        g_echo_off = 0;
        ::signal(SIGINT, SIG_DFL);
        ::signal(SIGTERM, SIG_DFL);
    }
    std::cerr << "\n";
    if (!got) return std::nullopt;
    return line;
}
}  // namespace

std::optional<std::string> passphrase(const std::string& passphrase_file, bool confirm, std::string& error) {
    if (!passphrase_file.empty()) {
        struct stat st{};
        if (::stat(passphrase_file.c_str(), &st) != 0) { error = "cannot read " + passphrase_file; return std::nullopt; }
        if ((st.st_mode & 077) != 0) {
            error = "passphrase file " + passphrase_file + " is readable by others (mode must be 0600)";
            return std::nullopt;
        }
        std::string text;
        if (!readTextFile(passphrase_file, text, error)) return std::nullopt;
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
        if (text.empty()) { error = "passphrase file " + passphrase_file + " is empty"; return std::nullopt; }
        return text;
    }
    if (const char* env = std::getenv(kPassphraseEnv); env && *env) return std::string(env);
    auto first = prompt("passphrase: ");
    if (!first) {
        error = std::string("a passphrase is needed: give --passphrase-file FILE or set ") + kPassphraseEnv;
        return std::nullopt;
    }
    if (first->empty()) { error = "an empty passphrase"; return std::nullopt; }
    if (confirm) {
        auto again = prompt("passphrase again: ");
        if (!again || *again != *first) { error = "the passphrases differ"; return std::nullopt; }
    }
    return first;
}

bool loadKey(const std::string& path, const std::string& passphrase_file, KeyPair& key, std::string& error, bool quiet) {
    if (path.empty()) { error = "no key file (--key FILE)"; return false; }
    if (!isLockedKeyFile(path)) {
        if (!readKeyFile(path, key, error)) return false;
        if (isRetiredHybridKey(key.public_key)) { error = path + ": " + kRetiredKeyText; return false; }
        if (!quiet)
            std::cerr << "warning: " << path << " is not locked; anyone who copies it can spend. Lock it with: "
                         "primechain-next-wallet lock --key " << path << "\n";
        return true;
    }
    if (Bytes pub; !readPublicKey(path, pub, error)) return false;  // a retired key: say so before asking for a passphrase
    const auto pass = passphrase(passphrase_file, false, error);
    return pass && readAnyKeyFile(path, key, &*pass, error);
}

std::optional<query::Answer> ask(const std::string& socket_path, const std::string& network_id, const query::Request& request,
                                 std::string& error, bool& refused, double timeout_s) {
    refused = false;
    sockaddr_un addr{};
    if (socket_path.size() >= sizeof addr.sun_path) { error = "query socket path too long"; return std::nullopt; }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, socket_path.c_str(), socket_path.size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        error = "cannot reach the follower's query socket " + socket_path + ": " + std::strerror(errno);
        if (fd >= 0) ::close(fd);
        return std::nullopt;
    }
    Bytes frame;
    if (!query::frame(query::typeOf(request), query::encodeRequest(request), network_id, frame, error)) {
        ::close(fd);
        return std::nullopt;
    }
    std::size_t sent = 0;
    while (sent < frame.size()) {
        const ssize_t n = ::send(fd, frame.data() + sent, frame.size() - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { error = "query socket: send failed"; ::close(fd); return std::nullopt; }
        sent += static_cast<std::size_t>(n);
    }
    Bytes in;
    const double until = seconds() + timeout_s;
    std::size_t want = 0;
    while (seconds() < until) {
        if (in.size() >= wire::kHeaderBytes && !want) {
            const std::uint32_t length = (std::uint32_t(in[0]) << 24) | (std::uint32_t(in[1]) << 16) | (std::uint32_t(in[2]) << 8) | in[3];
            if (length > query::kMaxAnswerBytes + wire::kHeaderBytes) {
                ::close(fd);
                error = "the follower's answer is too large (" + std::to_string(length) + " bytes)";
                return std::nullopt;
            }
            want = 4 + static_cast<std::size_t>(length);
        }
        if (want && in.size() >= want) break;
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 200) <= 0) continue;
        std::uint8_t chunk[65536];
        const ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        in.insert(in.end(), chunk, chunk + n);
    }
    ::close(fd);
    wire::Header h;
    if (in.size() < wire::kHeaderBytes || wire::checkHeader(in.data(), query::queryContext(network_id), h) != wire::Refusal::None ||
        in.size() != wire::kHeaderBytes + h.body_bytes) {
        error = "no whole answer from the query socket (wrong --network, or a timeout)";
        return std::nullopt;
    }
    const Bytes body(in.begin() + static_cast<std::ptrdiff_t>(wire::kHeaderBytes), in.end());
    if (h.type == static_cast<std::uint8_t>(wire::Type::QueryRefused)) {
        query::Refused rf;
        if (!query::decodeRefused(body, rf, error)) return std::nullopt;
        refused = true;
        error = rf.reason;
        return std::nullopt;
    }
    query::Answer a;
    if (h.type != static_cast<std::uint8_t>(wire::Type::QueryAnswer) || !query::decodeAnswer(body, a, error)) {
        if (error.empty()) error = "an unexpected answer from the query socket";
        return std::nullopt;
    }
    return a;
}

bool parseAmount(const std::string& text, Amount& out, std::string& error) {
    if (text.empty()) { error = "no amount"; return false; }
    auto digits = [](const std::string& s) { return !s.empty() && s.find_first_not_of("0123456789") == std::string::npos; };
    if (text.back() == 'u') {
        const std::string n = text.substr(0, text.size() - 1);
        if (!digits(n) || n.size() > 19) { error = "not a whole number of micro-units: " + text; return false; }
        out = Amount(std::stoull(n));
        return true;
    }
    const auto dot = text.find('.');
    const std::string whole = text.substr(0, dot), frac = dot == std::string::npos ? "" : text.substr(dot + 1);
    if (!digits(whole) || (dot != std::string::npos && !digits(frac)) || frac.size() > 6 || whole.size() > 12) {
        error = "not an amount (prime with at most 6 decimals, or micro-units with a u suffix): " + text;
        return false;
    }
    std::string f = frac;
    f.resize(6, '0');
    out = Amount(std::stoull(whole) * 1000000ull + std::stoull(f));
    return true;
}

std::string primeText(const Amount& micro) {
    const u128 v = micro.raw();
    std::string frac = std::to_string(static_cast<std::uint64_t>(v % 1000000));
    frac.insert(0, 6 - frac.size(), '0');
    return Amount::fromRaw(v / 1000000).str() + "." + frac;
}

std::string walletConfPath() {
    if (const char* p = std::getenv("PRIMECHAIN_NEXT_WALLET_CONF"); p && *p) return p;
    const char* home = std::getenv("HOME");
    return home ? std::string(home) + "/.primechain-next/wallet.conf" : std::string();
}

std::map<std::string, std::string> walletConf(std::string& error) {
    std::map<std::string, std::string> out;
    const std::string path = walletConfPath();
    if (path.empty()) return out;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        const auto hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        const auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        auto trim = [](std::string v) {
            const auto a = v.find_first_not_of(" \t"), b = v.find_last_not_of(" \t\r");
            return a == std::string::npos ? std::string() : v.substr(a, b - a + 1);
        };
        const std::string k = trim(line.substr(0, eq)), v = trim(line.substr(eq + 1));
        if (k == "query" || k == "network" || k == "connect" || k == "key" || k == "passphrase-file") out[k] = v;
        else if (k == "watch") continue;  // watch-only addresses: watchedAddresses()
        else error = "wallet.conf: unknown key " + k;
    }
    return out;
}

double seconds() {
    using namespace std::chrono;
    return duration<double>(steady_clock::now().time_since_epoch()).count();
}

const char* resultName(wire::ResultCode code) {
    switch (code) {
    case wire::ResultCode::Accepted: return "accepted";
    case wire::ResultCode::Refused: return "refused";
    case wire::ResultCode::Busy: return "busy";
    }
    return "?";
}

bool parseEndpoint(const std::string& text, Endpoint& out, std::string& error) {
    const auto colon = text.rfind(':');
    in_addr addr{};
    unsigned long port = 0;
    if (colon != std::string::npos) {
        const std::string p = text.substr(colon + 1);
        char* end = nullptr;
        port = std::strtoul(p.c_str(), &end, 10);
        if (p.empty() || *end != '\0') port = 0;
    }
    if (colon == std::string::npos || port == 0 || port > 65535 || ::inet_pton(AF_INET, text.substr(0, colon).c_str(), &addr) != 1) {
        error = "bad address '" + text + "' (expected a numeric IPv4 address and a port, as 127.0.0.1:9339)";
        return false;
    }
    if (port >= 8339 && port <= 8341) {
        error = "ports 8339-8341 belong to v1";
        return false;
    }
    out.host = text.substr(0, colon);
    out.port = static_cast<std::uint16_t>(port);
    return true;
}

Connection::Connection(const std::string& network_id)
    : context_(wire::makeContext(network_id, wire::kPublicPort, defaultParameters())) {}

Connection::~Connection() { close(); }

void Connection::close() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
    buffer_.clear();
}

bool Connection::openAny(const std::vector<Endpoint>& to, const std::string& bind_host, double timeout_s, std::string& error) {
    if (to.empty()) { error = "no validator to connect to (--connect)"; return false; }
    std::string first_error;
    for (std::size_t i = 0; i < to.size(); ++i) {
        if (open(to[i], bind_host, timeout_s, error)) {
            endpoints_ = to;
            current_ = i;
            return true;
        }
        if (first_error.empty()) first_error = error;
    }
    endpoints_ = to;
    error = to.size() == 1 ? first_error : first_error + " (and no other listed validator answered)";
    return false;
}

bool Connection::reconnect(std::string& error) {
    close();
    if (endpoints_.empty()) endpoints_ = {endpoint_};
    std::string first_error;
    for (std::size_t i = 1; i <= endpoints_.size(); ++i) {
        const std::size_t at = (current_ + i) % endpoints_.size();
        const auto keep = endpoints_;
        if (open(keep[at], bind_, open_timeout_, error)) {
            endpoints_ = keep;
            current_ = at;
            return true;
        }
        endpoints_ = keep;
        if (first_error.empty()) first_error = error;
    }
    error = first_error;
    return false;
}

template <class Answer>
std::optional<wire::Message> Connection::request(const wire::Message& message, Answer answer, double timeout_s, std::string& error,
                                                 int* attempts) {
    for (int attempt = 0; attempt < kTries; ++attempt) {
        if (attempts) *attempts = attempt + 1;
        if (attempt > 0) {
            ++retries_;
            if (!quiet) std::cerr << "(" << error << " from " << endpoint_.text() << "; asking again on a fresh connection)\n";
            if (!reconnect(error)) continue;
        } else if (fd_ < 0 && !reconnect(error)) {
            continue;
        }
        if (!send(message, error)) continue;
        stall_limit_ = stall_s;
        const double until = seconds() + timeout_s;
        wire::Message m;
        bool busy = false;
        while (receive(m, std::max(0.0, until - seconds()), error)) {
            if (const auto* r = std::get_if<wire::SubmissionResult>(&m);
                r && r->code == wire::ResultCode::Busy && r->submission == Hash256{}) {
                busy = true;
                error = "busy: " + r->reason;
                break;
            }
            if (answer(m)) {
                stall_limit_ = 0;
                return m;
            }
        }
        stall_limit_ = 0;
        if (busy) ::usleep(1000 * 1000);
        if (error.empty() || error == "timed out")
            error = "no answer within " + std::to_string(static_cast<int>(timeout_s)) + " s";
        close();  // the next attempt starts on a fresh connection
    }
    return std::nullopt;
}

bool Connection::open(const Endpoint& to, const std::string& bind_host, double timeout_s, std::string& error) {
    close();
    endpoint_ = to;
    endpoints_ = {to};
    current_ = 0;
    bind_ = bind_host;
    open_timeout_ = timeout_s;
    fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd_ < 0) { error = std::string("socket: ") + std::strerror(errno); return false; }
    if (!bind_host.empty()) {
        sockaddr_in local{};
        local.sin_family = AF_INET;
        if (::inet_pton(AF_INET, bind_host.c_str(), &local.sin_addr) != 1 ||
            ::bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof local) != 0) {
            error = "cannot bind to " + bind_host + ": " + std::strerror(errno);
            close();
            return false;
        }
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(to.port);
    ::inet_pton(AF_INET, to.host.c_str(), &addr.sin_addr);
    timeval tv{static_cast<time_t>(timeout_s), static_cast<suseconds_t>((timeout_s - static_cast<double>(static_cast<time_t>(timeout_s))) * 1e6)};
    ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        error = "cannot connect to " + to.text() + ": " + std::strerror(errno);
        close();
        return false;
    }
    const int one = 1;
    ::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return true;
}

bool Connection::sendRaw(const Bytes& bytes, std::string& error) {
    if (fd_ < 0) { error = "not connected"; return false; }
    std::size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t n = ::send(fd_, bytes.data() + done, bytes.size() - done, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = std::string("send: ") + (n < 0 ? std::strerror(errno) : "closed");
            close();
            return false;
        }
        done += static_cast<std::size_t>(n);
    }
    return true;
}

bool Connection::send(const wire::Message& message, std::string& error) {
    Bytes frame;
    if (!wire::encodeFrame(message, context_, frame, error)) return false;
    return sendRaw(frame, error);
}

bool Connection::receive(wire::Message& out, double timeout_s, std::string& error) {
    const double until = seconds() + timeout_s;
    double last_data = seconds();
    for (;;) {
        if (buffer_.size() >= wire::kLengthBytes) {
            std::uint32_t length = 0;
            if (const auto r = wire::checkLength(buffer_.data(), context_, length); r != wire::Refusal::None) {
                error = std::string("refused frame from the validator: ") + wire::refusalName(r);
                close();
                return false;
            }
            if (buffer_.size() >= wire::kLengthBytes + length) {
                const Bytes frame(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(wire::kLengthBytes + length));
                buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(wire::kLengthBytes + length));
                const auto r = wire::decodeFrame(frame, context_, out, error);
                if (r != wire::Refusal::None) {
                    error = std::string("refused frame from the validator: ") + wire::refusalName(r) + " " + error;
                    close();
                    return false;
                }
                return true;
            }
        }
        if (fd_ < 0) { error = "not connected"; return false; }
        double left = until - seconds();
        if (left <= 0) { error = "timed out"; return false; }
        if (stall_limit_ > 0) {
            const double quiet_for = seconds() - last_data;
            if (quiet_for >= stall_limit_) {
                error = "stalled: no data for " + std::to_string(static_cast<int>(stall_limit_)) + " s";
                return false;
            }
            left = std::min(left, stall_limit_ - quiet_for);
        }
        pollfd p{fd_, POLLIN, 0};
        const int rc = ::poll(&p, 1, static_cast<int>(left * 1000) + 1);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) continue;
        std::uint8_t chunk[65536];
        const ssize_t n = ::recv(fd_, chunk, sizeof chunk, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = "the validator closed the connection";
            close();
            return false;
        }
        buffer_.insert(buffer_.end(), chunk, chunk + n);
        last_data = seconds();
    }
}

namespace {
// A validator's refusal of a query (a SUBMISSION_RESULT with no submission hash) is the answer too.
const wire::SubmissionResult* queryRefusal(const wire::Message& m) {
    const auto* r = std::get_if<wire::SubmissionResult>(&m);
    return r && r->submission == Hash256{} ? r : nullptr;
}
}  // namespace

std::optional<wire::Status> Connection::status(double timeout_s, std::string& error) {
    const auto m = request(wire::StatusRequest{}, [](const wire::Message& x) {
        return std::holds_alternative<wire::Status>(x) || queryRefusal(x) != nullptr;
    }, timeout_s, error);
    if (!m) return std::nullopt;
    if (const auto* r = queryRefusal(*m)) {
        error = std::string("the validator answered ") + resultName(r->code) + ": " + r->reason;
        return std::nullopt;
    }
    return std::get<wire::Status>(*m);
}

std::optional<wire::SubmissionResult> Connection::submit(const wire::Message& submission, double timeout_s, std::string& error) {
    const Hash256 h = sha3(wire::encodeBody(submission));
    // A validator may forward a submission and wait for the answer: allow it longer than a query.
    const double keep = stall_s;
    stall_s = std::max(stall_s, 10.0);
    int attempts = 0;
    const auto m = request(submission, [&](const wire::Message& x) {
        const auto* r = std::get_if<wire::SubmissionResult>(&x);
        return r && (r->submission == h || r->submission == Hash256{});
    }, timeout_s, error, &attempts);
    stall_s = keep;
    if (!m) return std::nullopt;
    auto r = std::get<wire::SubmissionResult>(*m);
    if (attempts > 1 && r.code == wire::ResultCode::Refused) {
        if (r.reason.find("already waiting") != std::string::npos) {
            r.code = wire::ResultCode::Accepted;
            r.reason = "the first send arrived before the line stalled; it is waiting for a block";
        } else if (r.reason == "nonce already used") {
            // Our nonce, signed once by this wallet: the first send was included before its answer came. (Two
            // copies of one key signing different transactions with one nonce is the one case this misreads;
            // the wallet's wait for inclusion and the balance show which one counted.)
            r.code = wire::ResultCode::Accepted;
            r.reason = "the first send arrived before the line stalled and is already in a block";
        } else if (r.reason.find("already spent") != std::string::npos || r.reason.find("seen") != std::string::npos) {
            r.reason += " (sent again after a stall: the first send has probably arrived and been included; check the balance)";
        }
    }
    return r;
}

// One ACCOUNT answer: the holdings after the cursor, at most wire::kMaxHoldings.
std::optional<wire::Account> Connection::accountPage(const Address& address, const std::optional<wire::AccountCursor>& after,
                                                     double timeout_s, std::string& error) {
    const wire::Message ask = after ? wire::Message{wire::AccountPageRequest{address, *after}} : wire::Message{wire::AccountRequest{address}};
    const auto m = request(ask, [&](const wire::Message& x) {
        const auto* a = std::get_if<wire::Account>(&x);
        return (a && a->address == address) || queryRefusal(x) != nullptr;
    }, timeout_s, error);
    if (!m) return std::nullopt;
    if (const auto* r = queryRefusal(*m)) {
        error = std::string("the validator answered ") + resultName(r->code) + ": " + r->reason;
        return std::nullopt;
    }
    return std::get<wire::Account>(*m);
}

std::optional<wire::PuzzlePage> Connection::puzzlePage(const Hash256& after, double timeout_s, std::string& error) {
    const auto m = request(wire::PuzzleRequest{after}, [](const wire::Message& x) {
        const auto* r = std::get_if<wire::SubmissionResult>(&x);
        return std::holds_alternative<wire::PuzzlePage>(x) || queryRefusal(x) != nullptr || (r && r->code == wire::ResultCode::Refused);
    }, timeout_s, error);
    if (!m) return std::nullopt;
    if (const auto* r = queryRefusal(*m)) {
        error = std::string("the validator answered ") + resultName(r->code) + ": " + r->reason;
        return std::nullopt;
    }
    if (const auto* r = std::get_if<wire::SubmissionResult>(&*m)) {
        error = "the validator refused the request: " + r->reason + " (an older build without light-mode puzzles?)";
        return std::nullopt;
    }
    return std::get<wire::PuzzlePage>(*m);
}

std::optional<wire::CashPage> Connection::cashPage(const wire::CashRequest& cash_request, double timeout_s, std::string& error) {
    error.clear();
    const auto m = request(cash_request, [&](const wire::Message& x) {
        const auto* p = std::get_if<wire::CashPage>(&x);
        const auto* r = std::get_if<wire::SubmissionResult>(&x);
        return (p && p->what == cash_request.what) || (r && (r->submission == Hash256{} || r->code == wire::ResultCode::Refused));
    }, timeout_s, error);
    if (!m) return std::nullopt;
    if (const auto* r = std::get_if<wire::SubmissionResult>(&*m)) {
        error = std::string("the validator answered ") + resultName(r->code) + ": " + r->reason;
        return std::nullopt;
    }
    return std::get<wire::CashPage>(*m);
}

// The whole account: asks again from the last holding while the answer is truncated. The pages are
// read at whatever tip the validator has at the time (blocks keep coming), so a holding that moves
// between two pages may be missed or out of date; the height, tip and nonce are the last page's.
// A validator without cursors refuses the second request: the first page is returned, still marked
// truncated, as before.
std::optional<wire::Account> Connection::account(const Address& address, double timeout_s, std::string& error) {
    constexpr std::size_t kMaxPages = 200;  // 200,000 holdings
    auto all = accountPage(address, std::nullopt, timeout_s, error);
    if (!all) return std::nullopt;
    for (std::size_t page = 1; all->truncated && !all->holdings.empty() && page < kMaxPages; ++page) {
        const auto& last = all->holdings.back();
        std::string page_error;
        const auto next = accountPage(address, wire::AccountCursor{last.ring, last.asset, last.index}, timeout_s, page_error);
        if (!next) {
            // A validator without cursors refuses the request: keep the first page, marked truncated, as before.
            if (page_error.rfind("the validator answered", 0) == 0) break;
            error = "page " + std::to_string(page + 1) + " of the account did not come: " + page_error;
            return std::nullopt;
        }
        all->height = next->height;
        all->tip = next->tip;
        all->nonce = next->nonce;
        all->key_registered = next->key_registered;
        all->truncated = next->truncated;
        all->piece_fee = next->piece_fee;
        all->holdings.insert(all->holdings.end(), next->holdings.begin(), next->holdings.end());
    }
    return all;
}

std::vector<std::string> watchedAddresses() {
    std::vector<std::string> out;
    std::ifstream in(walletConfPath());
    std::string line;
    while (std::getline(in, line)) {
        const auto hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        const auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq), v = line.substr(eq + 1);
        k.erase(std::remove_if(k.begin(), k.end(), [](unsigned char c) { return std::isspace(c); }), k.end());
        v.erase(std::remove_if(v.begin(), v.end(), [](unsigned char c) { return std::isspace(c); }), v.end());
        if (k == "watch" && !v.empty() && std::find(out.begin(), out.end(), v) == out.end()) out.push_back(v);
    }
    return out;
}

bool validUtf8(const std::string& s) {
    std::size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) { ++i; continue; }
        std::size_t n = 0;
        unsigned char lo = 0x80, hi = 0xbf;  // the allowed range of the second byte (RFC 3629)
        if (c >= 0xc2 && c <= 0xdf) n = 1;
        else if (c >= 0xe0 && c <= 0xef) { n = 2; if (c == 0xe0) lo = 0xa0; if (c == 0xed) hi = 0x9f; }
        else if (c >= 0xf0 && c <= 0xf4) { n = 3; if (c == 0xf0) lo = 0x90; if (c == 0xf4) hi = 0x8f; }
        else return false;
        if (i + n >= s.size()) return false;
        for (std::size_t k = 1; k <= n; ++k) {
            const unsigned char d = static_cast<unsigned char>(s[i + k]);
            if (k == 1 ? (d < lo || d > hi) : (d >> 6) != 2) return false;
        }
        i += n + 1;
    }
    return true;
}

std::string jsonString(const std::string& s) {
    const bool utf8 = validUtf8(s);
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += static_cast<char>(c); }
        else if (c < 0x20 || c == 0x7f || (c >= 0x80 && !utf8)) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += static_cast<char>(c);
    }
    return o + "\"";
}

}  // namespace primechain::next::client
