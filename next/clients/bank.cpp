// primechain-next-bank: the reference bank service's protocol server (docs/reference-bank.md, decision 5).
// It answers wallets on the bank's endpoint (bank protocol, phase 1: bank_protocol.hpp) and signs every answer
// with the service key in the bank's record. It decides nothing about money: prices, quotes, orders and
// statuses come from the bank's desk (Python, next/bank-desk/) over a local socket, one JSON line each way.
//
//   primechain-next-bank run --config FILE
//
// Config (key = value): network, bank (hex ID), listen (host:port), service_key (key file),
// service_passphrase_file (optional), desk (the desk's socket), query (the follower's query.sock),
// connections (most at once, 64), per_address (8).
#include "client.hpp"

#include "primechain_next/bank_protocol.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

using namespace primechain::next;
using namespace primechain::next::client;
namespace bp = primechain::next::bankproto;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void onSignal(int) { g_stop = 1; }

// ---------------------------------------------------------------- flat JSON (string values only) for the desk

std::string jsonEscape(const std::string& s) {
    std::string out;
    for (const char c : s) {
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if (static_cast<unsigned char>(c) < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); out += b; }
        else out += c;
    }
    return out;
}
std::string toJson(const std::map<std::string, std::string>& m) {
    std::string out = "{";
    for (const auto& [k, v] : m) out += (out.size() > 1 ? "," : "") + std::string("\"") + jsonEscape(k) + "\":\"" + jsonEscape(v) + "\"";
    return out + "}";
}
// {"k":"v",...} with string values only; anything else fails.
bool fromJson(const std::string& s, std::map<std::string, std::string>& out) {
    std::size_t i = 0;
    auto ws = [&] { while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i; };
    auto str = [&](std::string& v) {
        ws();
        if (i >= s.size() || s[i] != '"') return false;
        ++i;
        v.clear();
        while (i < s.size() && s[i] != '"') {
            if (s[i] == '\\') {
                if (++i >= s.size()) return false;
                const char e = s[i];
                if (e == 'n') v += '\n';
                else if (e == 't') v += '\t';
                else if (e == 'u') {
                    if (i + 4 >= s.size()) return false;
                    v += static_cast<char>(std::stoi(s.substr(i + 1, 4), nullptr, 16) & 0x7f);
                    i += 4;
                } else v += e;
            } else v += s[i];
            ++i;
        }
        if (i >= s.size()) return false;
        ++i;
        return true;
    };
    ws();
    if (i >= s.size() || s[i++] != '{') return false;
    ws();
    if (i < s.size() && s[i] == '}') return true;
    for (;;) {
        std::string k, v;
        if (!str(k)) return false;
        ws();
        if (i >= s.size() || s[i++] != ':') return false;
        if (!str(v)) return false;
        out[k] = v;
        ws();
        if (i < s.size() && s[i] == ',') { ++i; continue; }
        return i < s.size() && s[i] == '}';
    }
}

// ---------------------------------------------------------------- config

struct Config {
    std::string network, listen, service_key, passphrase_file, desk, query;
    Hash256 bank{};
    std::size_t connections{64}, per_address{8};
};

bool readConfig(const std::string& path, Config& c, std::string& error) {
    std::ifstream f(path);
    if (!f) { error = "cannot read " + path; return false; }
    std::string line;
    while (std::getline(f, line)) {
        if (const auto h = line.find('#'); h != std::string::npos) line.resize(h);
        const auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        auto trim = [](std::string s) {
            s.erase(0, s.find_first_not_of(" \t"));
            s.erase(s.find_last_not_of(" \t\r") + 1);
            return s;
        };
        const std::string k = trim(line.substr(0, eq)), v = trim(line.substr(eq + 1));
        if (k == "network") c.network = v;
        else if (k == "listen") c.listen = v;
        else if (k == "service_key") c.service_key = v;
        else if (k == "service_passphrase_file") c.passphrase_file = v;
        else if (k == "desk") c.desk = v;
        else if (k == "query") c.query = v;
        else if (k == "connections") c.connections = std::stoul(v);
        else if (k == "per_address") c.per_address = std::stoul(v);
        else if (k == "bank") {
            Bytes b;
            if (!unhex(v, b) || b.size() != 32) { error = "bank must be a 64-hex-digit bank ID"; return false; }
            std::copy(b.begin(), b.end(), c.bank.begin());
        } else if (!k.empty()) { error = "unknown setting: " + k; return false; }
    }
    if (c.network.empty() || c.listen.empty() || c.service_key.empty() || c.desk.empty() || c.query.empty() || c.bank == Hash256{}) {
        error = "the config needs network, bank, listen, service_key, desk and query";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- the server

struct Server {
    Config cfg;
    KeyPair key;
    Address service_address;
    std::uint64_t height{0};
    std::chrono::steady_clock::time_point height_at{};

    // The bank's record and the chain's height from the follower.
    std::optional<query::BankEntry> bankRecord(std::string& error) {
        query::BanksRequest q;
        q.bank = cfg.bank;
        bool refused = false;
        const auto ans = ask(cfg.query, cfg.network, q, error, refused, 10);
        const auto* a = ans ? std::get_if<query::BanksAnswer>(&*ans) : nullptr;
        if (!a) { if (error.empty()) error = "no answer from the follower"; return std::nullopt; }
        if (a->banks.empty()) { error = "the follower knows no bank " + hex(cfg.bank); return std::nullopt; }
        height = a->height;
        height_at = std::chrono::steady_clock::now();
        return a->banks.front();
    }
    std::uint64_t currentHeight() {
        if (std::chrono::steady_clock::now() - height_at > std::chrono::seconds(2)) {
            std::string ignored;
            bankRecord(ignored);
        }
        return height;
    }

    // One request to the desk; false (with the desk's reason or why it could not be reached) unless ok = "1".
    bool desk(const std::map<std::string, std::string>& request, std::map<std::string, std::string>& answer, std::string& error) {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        if (fd < 0 || cfg.desk.size() >= sizeof a.sun_path) { error = "the desk is not reachable"; if (fd >= 0) ::close(fd); return false; }
        std::strcpy(a.sun_path, cfg.desk.c_str());
        timeval tv{5, 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) { ::close(fd); error = "the desk is not running"; return false; }
        const std::string line = toJson(request) + "\n";
        bool ok = ::send(fd, line.data(), line.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(line.size());
        std::string reply;
        char buf[4096];
        while (ok && reply.find('\n') == std::string::npos && reply.size() < (1u << 16)) {
            const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
            if (n <= 0) break;
            reply.append(buf, static_cast<std::size_t>(n));
        }
        ::close(fd);
        if (reply.find('\n') == std::string::npos || !fromJson(reply.substr(0, reply.find('\n')), answer)) {
            error = "the desk did not answer";
            return false;
        }
        if (answer["ok"] != "1") { error = answer.count("reason") ? answer["reason"] : "refused by the desk"; return false; }
        return true;
    }

    template <typename T>
    void sign(T& m) {
        std::string error;
        auto s = signWithKey(key.secret_key, bp::signingPayload(m), error);
        if (!s) throw std::runtime_error("cannot sign: " + error);
        m.signature = *s;
    }

    static bool rawAmount(const std::string& text, Amount& out) {
        if (text.empty() || text.size() > 38 || text.find_first_not_of("0123456789") != std::string::npos) return false;
        u128 v = 0;
        for (const char c : text) v = v * 10 + static_cast<unsigned>(c - '0');
        out = Amount::fromRaw(v);
        return (v >> 100) == 0;
    }
    static bool number(const std::string& text, std::uint64_t& out) {
        if (text.empty() || text.size() > 18 || text.find_first_not_of("0123456789") != std::string::npos) return false;
        out = std::stoull(text);
        return true;
    }

    // The answer to one request (a Refused with the reason when it cannot be answered).
    bp::Message answer(const bp::Message& request) {
        const auto refuse = [&](const std::string& why) {
            return bp::Message(bp::Refused{static_cast<std::uint8_t>(bp::typeOf(request)), why.substr(0, bp::kMaxReason)});
        };
        std::string error;
        std::map<std::string, std::string> d;
        if (const auto* r = std::get_if<bp::HelloRequest>(&request)) {
            bp::Hello h;
            h.network = cfg.network;
            h.bank = cfg.bank;
            h.service_key = key.public_key;
            h.features = {"prices", "quote", "fx-order", "order-status"};
            h.height = currentHeight();
            h.challenge = r->challenge;
            sign(h);
            return h;
        }
        if (std::holds_alternative<bp::PricesRequest>(request)) {
            if (!desk({{"op", "prices"}}, d, error)) return refuse(error);
            bp::Prices p;
            p.network = cfg.network;
            p.bank = cfg.bank;
            p.height = currentHeight();
            std::uint64_t n = 0, valid = 0;
            if (!number(d["lines"], n) || n > bp::kMaxPriceLines || !number(d["valid_blocks"], valid)) return refuse("the desk's prices are malformed");
            p.until = p.height + valid;
            for (std::uint64_t i = 0; i < n; ++i) {
                const std::string s = std::to_string(i);
                bp::PriceLine l;
                if (!number(d["currency" + s], l.currency) || !fxCurrencyKnown(l.currency) || !rawAmount(d["bank_buys" + s], l.bank_buys) ||
                    !rawAmount(d["bank_sells" + s], l.bank_sells) || !rawAmount(d["max_buy" + s], l.max_buy) || !rawAmount(d["max_sell" + s], l.max_sell))
                    return refuse("the desk's prices are malformed");
                p.lines.push_back(l);
            }
            sign(p);
            return p;
        }
        if (const auto* r = std::get_if<bp::QuoteRequest>(&request)) {
            if (!fxCurrencyKnown(r->currency) || (r->side != kFxCustomerBuys && r->side != kFxCustomerSells))
                return refuse("unknown currency or side");
            if ((r->primes == Amount{}) == (r->other == Amount{})) return refuse("name either the primes or the other amount");
            if (!desk({{"op", "quote"}, {"currency", std::to_string(r->currency)}, {"side", r->side == kFxCustomerBuys ? "buy" : "sell"},
                       {"primes", r->primes.str()}, {"other", r->other.str()}},
                      d, error))
                return refuse(error);
            bp::QuoteAnswer a;
            auto& q = a.quote;
            q.network = cfg.network;
            q.bank = cfg.bank;
            q.currency = r->currency;
            q.side = r->side;
            std::uint64_t valid = 0;
            if (!rawAmount(d["primes"], q.primes) || !rawAmount(d["other"], q.other) || q.primes == Amount{} || q.other == Amount{} ||
                !number(d["valid_blocks"], valid) || valid == 0)
                return refuse("the desk's quote is malformed");
            q.until = currentHeight() + valid;
            q.signer = service_address;
            q.key = key.public_key;
            auto s = signWithKey(key.secret_key, bp::quotePayload(q), error);
            if (!s) return refuse("cannot sign");
            q.signature = *s;
            std::map<std::string, std::string> ignored;  // the desk keeps every quote it gave
            desk({{"op", "quoted"}, {"id", hex(bp::quoteId(q))}, {"quote", hex(bp::encodeQuote(q))}, {"currency", std::to_string(q.currency)},
                  {"side", q.side == kFxCustomerBuys ? "buy" : "sell"}, {"primes", q.primes.str()}, {"other", q.other.str()},
                  {"until", std::to_string(q.until)}},
                 ignored, error);
            return a;
        }
        if (const auto* r = std::get_if<bp::FxOrder>(&request)) {
            bp::FxQuote q;
            if (!bp::decodeQuote(r->quote, q, error)) return refuse(error);
            if (q.network != cfg.network || q.bank != cfg.bank || q.signer != service_address) return refuse("not a quote of this bank's service");
            if (q.until < currentHeight()) return refuse("the quote expired at height " + std::to_string(q.until));
            if (r->customer.empty() || r->other_address.empty() || r->other_address.size() > bp::kMaxOtherAddress)
                return refuse("an order names the customer's addresses");
            if (!desk({{"op", "order"}, {"quote_id", hex(bp::quoteId(q))}, {"customer", r->customer}, {"other_address", r->other_address},
                       {"height", std::to_string(currentHeight())}},
                      d, error))
                return refuse(error);
            bp::OrderAck ack;
            ack.network = cfg.network;
            ack.bank = cfg.bank;
            ack.quote = bp::quoteId(q);
            ack.customer = r->customer;
            ack.other_address = r->other_address;
            Bytes order;
            if (!unhex(d["order"], order) || order.size() != 32 || !rawAmount(d["amount"], ack.amount) || !number(d["until"], ack.until) ||
                d["deposit"].size() > bp::kMaxOtherAddress)
                return refuse("the desk's order is malformed");
            std::copy(order.begin(), order.end(), ack.order.begin());
            ack.deposit = d["deposit"];
            sign(ack);
            return ack;
        }
        if (const auto* r = std::get_if<bp::OrderStatusRequest>(&request)) {
            if (!desk({{"op", "status"}, {"order", hex(r->order)}}, d, error)) return refuse(error);
            bp::OrderStatus s;
            s.network = cfg.network;
            s.bank = cfg.bank;
            s.order = r->order;
            s.state = d["state"].substr(0, bp::kMaxState);
            s.other_tx = d["other_tx"].substr(0, bp::kMaxOtherAddress);
            Bytes tx;
            if (!d["prime_tx"].empty() && (!unhex(d["prime_tx"], tx) || tx.size() != 32)) return refuse("the desk's status is malformed");
            if (!tx.empty()) std::copy(tx.begin(), tx.end(), s.prime_tx.begin());
            s.height = currentHeight();
            sign(s);
            return s;
        }
        return refuse("not a request");
    }
};

// A client connection: bytes in until a whole frame, answered in turn.
struct Client {
    int fd{-1};
    std::string address;
    Bytes in;
    std::chrono::steady_clock::time_point last{};
};

int listenOn(const std::string& endpoint, std::string& error) {
    const auto colon = endpoint.rfind(':');
    if (colon == std::string::npos) { error = "listen must be host:port"; return -1; }
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<std::uint16_t>(std::stoul(endpoint.substr(colon + 1))));
    if (::inet_pton(AF_INET, endpoint.substr(0, colon).c_str(), &a.sin_addr) != 1) { error = "listen needs a numeric IPv4 address"; return -1; }
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    const int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(fd, 64) != 0) {
        error = "cannot listen on " + endpoint + ": " + std::strerror(errno);
        if (fd >= 0) ::close(fd);
        return -1;
    }
    return fd;
}

int run(const std::string& config_path) {
    Server s;
    std::string error;
    if (!readConfig(config_path, s.cfg, error)) { std::cerr << "bank: " << error << "\n"; return 64; }
    if (!loadKey(s.cfg.service_key, s.cfg.passphrase_file, s.key, error, true)) { std::cerr << "bank: " << error << "\n"; return 1; }
    s.service_address = addressOfKey(s.key.public_key);
    // Refuse to answer for a bank whose record names another key: clients would refuse every answer anyway.
    const auto record = s.bankRecord(error);
    if (!record) { std::cerr << "bank: " << error << "\n"; return 2; }
    if (record->service_key != s.key.public_key) {
        std::cerr << "bank: the bank record " << (record->endpoint.empty() ? "has no service yet" : "names another service key")
                  << "; set it with: primechain-next-wallet bank-service --bank " << hex(s.cfg.bank) << " --endpoint HOST:PORT --service-key "
                  << s.cfg.service_key << "\n";
        return 1;
    }
    const int lfd = listenOn(s.cfg.listen, error);
    if (lfd < 0) { std::cerr << "bank: " << error << "\n"; return 1; }
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);
    std::signal(SIGPIPE, SIG_IGN);
    std::cout << "bank: " << hex(s.cfg.bank).substr(0, 16) << " answers on " << s.cfg.listen << " (record: " << record->endpoint
              << "), service key " << hex(sha3(s.key.public_key)).substr(0, 16) << ", height " << s.height << std::endl;
    std::vector<Client> clients;
    const wire::Context ctx = bp::context(s.cfg.network);
    while (!g_stop) {
        std::vector<pollfd> fds{{lfd, POLLIN, 0}};
        for (const auto& c : clients) fds.push_back({c.fd, POLLIN, 0});
        if (::poll(fds.data(), fds.size(), 1000) < 0 && errno != EINTR) break;
        const auto now = std::chrono::steady_clock::now();
        if (fds[0].revents & POLLIN) {
            sockaddr_in from{};
            socklen_t len = sizeof from;
            const int fd = ::accept4(lfd, reinterpret_cast<sockaddr*>(&from), &len, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (fd >= 0) {
                char ip[INET_ADDRSTRLEN] = {};
                ::inet_ntop(AF_INET, &from.sin_addr, ip, sizeof ip);
                const std::size_t same = static_cast<std::size_t>(
                    std::count_if(clients.begin(), clients.end(), [&](const Client& c) { return c.address == ip; }));
                if (clients.size() >= s.cfg.connections || same >= s.cfg.per_address) ::close(fd);
                else clients.push_back({fd, ip, {}, now});
            }
        }
        for (std::size_t i = 0; i < clients.size(); ++i) {
            Client& c = clients[i];
            bool drop = now - c.last > std::chrono::seconds(60);  // idle
            if (!drop && (fds[i + 1].revents & (POLLIN | POLLHUP | POLLERR))) {
                std::uint8_t buf[8192];
                const ssize_t n = ::recv(c.fd, buf, sizeof buf, 0);
                if (n <= 0) drop = n == 0 || (errno != EAGAIN && errno != EINTR);
                else {
                    c.in.insert(c.in.end(), buf, buf + n);
                    c.last = now;
                }
            }
            while (!drop && c.in.size() >= wire::kHeaderBytes) {
                wire::Header h;
                if (wire::checkHeader(c.in.data(), ctx, h) != wire::Refusal::None) { drop = true; break; }
                if (c.in.size() < wire::kHeaderBytes + h.body_bytes) break;
                const Bytes body(c.in.begin() + wire::kHeaderBytes, c.in.begin() + wire::kHeaderBytes + h.body_bytes);
                c.in.erase(c.in.begin(), c.in.begin() + wire::kHeaderBytes + h.body_bytes);
                bp::Message request, reply;
                std::string why;
                if (!bp::decodeBody(static_cast<wire::Type>(h.type), body, request, why)) {
                    reply = bp::Refused{h.type, "bad request: " + why};
                } else {
                    try {
                        reply = s.answer(request);
                    } catch (const std::exception& e) {
                        reply = bp::Refused{h.type, e.what()};
                    }
                }
                if (!bp::sendMessage(c.fd, reply, s.cfg.network, why)) drop = true;
            }
            if (drop) {
                ::close(c.fd);
                clients.erase(clients.begin() + static_cast<std::ptrdiff_t>(i));
                --i;
            }
        }
    }
    for (const auto& c : clients) ::close(c.fd);
    ::close(lfd);
    std::cout << "bank: stopped" << std::endl;
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 4 && std::string(argv[1]) == "run" && std::string(argv[2]) == "--config") return run(argv[3]);
    std::cerr << "usage: primechain-next-bank run --config FILE\n"
                 "  the reference bank service's protocol server (docs/reference-bank.md): answers wallets on the bank's\n"
                 "  endpoint, signing with its service key; prices, quotes and orders come from the bank's desk\n";
    return 64;
}
