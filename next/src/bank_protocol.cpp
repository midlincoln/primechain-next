// The bank protocol, phase 1 (bank_protocol.hpp).
#include "primechain_next/bank_protocol.hpp"

#include "primechain_next/keys.hpp"
#include "primechain_next/merkle.hpp"

#include <cerrno>
#include <chrono>
#include <poll.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

namespace primechain::next::bankproto {

namespace {

constexpr std::size_t kMaxText = 256, kMaxKey = 1 << 14, kMaxSignature = 1 << 14;

void writeQuotePayload(Writer& w, const FxQuote& q) {
    w.text("primechain-next/fx-quote");
    w.text(q.network);
    w.hash(q.bank);
    w.varint(q.currency);
    w.varint(q.side);
    w.amount(q.primes);
    w.amount(q.other);
    w.varint(q.until);
    w.text(q.signer);
}

bool readQuote(Reader& r, FxQuote& q) {
    std::string tag;
    return r.text(tag, 64) && tag == "primechain-next/fx-quote" && r.text(q.network, kMaxText) && r.hash(q.bank) &&
           r.varint(q.currency) && r.varint(q.side) && r.amount(q.primes) && r.amount(q.other) && r.varint(q.until) &&
           r.text(q.signer, kMaxText) && r.bytes(q.key, kMaxKey) && r.bytes(q.signature, kMaxSignature);
}

void writeHelloFields(Writer& w, const Hello& m) {
    w.text(m.network);
    w.hash(m.bank);
    w.bytes(m.service_key);
    w.varint(m.version);
    w.varint(m.features.size());
    for (const auto& f : m.features) w.text(f);
    w.varint(m.height);
    w.hash(m.challenge);
}

void writePricesFields(Writer& w, const Prices& m) {
    w.text(m.network);
    w.hash(m.bank);
    w.varint(m.height);
    w.varint(m.until);
    w.varint(m.lines.size());
    for (const auto& l : m.lines) {
        w.varint(l.currency);
        w.amount(l.bank_buys);
        w.amount(l.bank_sells);
        w.amount(l.max_buy);
        w.amount(l.max_sell);
    }
}

void writeAckFields(Writer& w, const OrderAck& m) {
    w.text(m.network);
    w.hash(m.bank);
    w.hash(m.order);
    w.hash(m.quote);
    w.text(m.customer);
    w.text(m.other_address);
    w.text(m.deposit);
    w.amount(m.amount);
    w.varint(m.until);
}

void writeStatusFields(Writer& w, const OrderStatus& m) {
    w.text(m.network);
    w.hash(m.bank);
    w.hash(m.order);
    w.text(m.state);
    w.text(m.other_tx);
    w.hash(m.prime_tx);
    w.varint(m.height);
}

Bytes signed_(const char* domain, const Bytes& fields) {
    Writer w;
    w.text(domain);
    w.raw(fields);
    return w.data();
}

template <typename T>
bool strict(const Bytes& body, T& out, std::string& error, bool (*read)(Reader&, T&)) {
    Reader r(body, 64);
    if (!read(r, out) || !r.done()) {
        error = r.error().empty() ? (r.done() ? "invalid message" : "trailing bytes") : r.error();
        return false;
    }
    return true;
}

bool readHello(Reader& r, Hello& m) {
    std::uint64_t n = 0;
    if (!r.text(m.network, kMaxText) || !r.hash(m.bank) || !r.bytes(m.service_key, kMaxServiceKey) || !r.varint(m.version) ||
        !r.varint(n) || n > kMaxFeatures)
        return false;
    m.features.resize(n);
    for (auto& f : m.features)
        if (!r.text(f, 64)) return false;
    return r.varint(m.height) && r.hash(m.challenge) && r.bytes(m.signature, kMaxSignature);
}

bool readPrices(Reader& r, Prices& m) {
    std::uint64_t n = 0;
    if (!r.text(m.network, kMaxText) || !r.hash(m.bank) || !r.varint(m.height) || !r.varint(m.until) || !r.varint(n) ||
        n > kMaxPriceLines)
        return false;
    m.lines.resize(n);
    for (auto& l : m.lines)
        if (!r.varint(l.currency) || !r.amount(l.bank_buys) || !r.amount(l.bank_sells) || !r.amount(l.max_buy) || !r.amount(l.max_sell))
            return false;
    return r.bytes(m.signature, kMaxSignature);
}

bool readAck(Reader& r, OrderAck& m) {
    return r.text(m.network, kMaxText) && r.hash(m.bank) && r.hash(m.order) && r.hash(m.quote) && r.text(m.customer, kMaxText) &&
           r.text(m.other_address, kMaxOtherAddress) && r.text(m.deposit, kMaxOtherAddress) &&
           r.amount(m.amount) && r.varint(m.until) && r.bytes(m.signature, kMaxSignature);
}

bool readStatus(Reader& r, OrderStatus& m) {
    return r.text(m.network, kMaxText) && r.hash(m.bank) && r.hash(m.order) && r.text(m.state, kMaxState) &&
           r.text(m.other_tx, kMaxOtherAddress) && r.hash(m.prime_tx) && r.varint(m.height) && r.bytes(m.signature, kMaxSignature);
}

}  // namespace

Bytes quotePayload(const FxQuote& q) {
    Writer w;
    writeQuotePayload(w, q);
    return w.data();
}

Bytes encodeQuote(const FxQuote& q) {
    Writer w;
    writeQuotePayload(w, q);
    w.bytes(q.key);
    w.bytes(q.signature);
    return w.data();
}

bool decodeQuote(const Bytes& data, FxQuote& out, std::string& error) {
    if (!strict<FxQuote>(data, out, error, readQuote)) { error = "not a quote: " + error; return false; }
    if (!fxCurrencyKnown(out.currency) || (out.side != kFxCustomerBuys && out.side != kFxCustomerSells)) {
        error = "a quote with an unknown currency or side";
        return false;
    }
    if (addressOfKey(out.key) != out.signer || !verifyWithKey(out.key, quotePayload(out), out.signature)) {
        error = "the quote's signature does not verify";
        return false;
    }
    return true;
}

Hash256 quoteId(const FxQuote& q) { return sha3(encodeQuote(q)); }

Bytes signingPayload(const Hello& m) { Writer w; writeHelloFields(w, m); return signed_("primechain-next/bank-hello", w.data()); }
Bytes signingPayload(const Prices& m) { Writer w; writePricesFields(w, m); return signed_("primechain-next/bank-prices", w.data()); }
Bytes signingPayload(const OrderAck& m) { Writer w; writeAckFields(w, m); return signed_("primechain-next/bank-order-ack", w.data()); }
Bytes signingPayload(const OrderStatus& m) { Writer w; writeStatusFields(w, m); return signed_("primechain-next/bank-order-status", w.data()); }

wire::Type typeOf(const Message& m) {
    static constexpr wire::Type kTypes[] = {wire::Type::BankHelloRequest, wire::Type::BankHello, wire::Type::BankPricesRequest,
                                            wire::Type::BankPrices, wire::Type::BankQuoteRequest, wire::Type::BankQuote,
                                            wire::Type::BankFxOrder, wire::Type::BankOrderAck, wire::Type::BankOrderStatusRequest,
                                            wire::Type::BankOrderStatus, wire::Type::BankRefused};
    return kTypes[m.index()];
}

Bytes encodeBody(const Message& m) {
    Writer w;
    std::visit(
        [&](const auto& x) {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_same_v<T, HelloRequest>) w.hash(x.challenge);
            else if constexpr (std::is_same_v<T, Hello>) { writeHelloFields(w, x); w.bytes(x.signature); }
            else if constexpr (std::is_same_v<T, PricesRequest>) {}
            else if constexpr (std::is_same_v<T, Prices>) { writePricesFields(w, x); w.bytes(x.signature); }
            else if constexpr (std::is_same_v<T, QuoteRequest>) { w.varint(x.currency); w.varint(x.side); w.amount(x.primes); w.amount(x.other); }
            else if constexpr (std::is_same_v<T, QuoteAnswer>) w.raw(encodeQuote(x.quote));
            else if constexpr (std::is_same_v<T, FxOrder>) { w.bytes(x.quote); w.text(x.customer); w.text(x.other_address); }
            else if constexpr (std::is_same_v<T, OrderAck>) { writeAckFields(w, x); w.bytes(x.signature); }
            else if constexpr (std::is_same_v<T, OrderStatusRequest>) w.hash(x.order);
            else if constexpr (std::is_same_v<T, OrderStatus>) { writeStatusFields(w, x); w.bytes(x.signature); }
            else { w.u8(x.request); w.text(x.reason); }
        },
        m);
    return w.data();
}

bool decodeBody(wire::Type type, const Bytes& body, Message& out, std::string& error) {
    error.clear();
    auto as = [&](auto value, auto read) {
        using T = decltype(value);
        if (!strict<T>(body, value, error, read)) return false;
        out = std::move(value);
        return true;
    };
    switch (type) {
    case wire::Type::BankHelloRequest:
        return as(HelloRequest{}, +[](Reader& r, HelloRequest& m) { return r.hash(m.challenge); });
    case wire::Type::BankHello: return as(Hello{}, +[](Reader& r, Hello& m) { return readHello(r, m); });
    case wire::Type::BankPricesRequest: return as(PricesRequest{}, +[](Reader&, PricesRequest&) { return true; });
    case wire::Type::BankPrices: return as(Prices{}, +[](Reader& r, Prices& m) { return readPrices(r, m); });
    case wire::Type::BankQuoteRequest:
        return as(QuoteRequest{}, +[](Reader& r, QuoteRequest& m) {
            return r.varint(m.currency) && r.varint(m.side) && r.amount(m.primes) && r.amount(m.other);
        });
    case wire::Type::BankQuote: {
        QuoteAnswer a;
        if (!decodeQuote(body, a.quote, error)) return false;  // checks the signature too
        out = std::move(a);
        return true;
    }
    case wire::Type::BankFxOrder:
        return as(FxOrder{}, +[](Reader& r, FxOrder& m) {
            return r.bytes(m.quote, 1 << 15) && r.text(m.customer, kMaxText) && r.text(m.other_address, kMaxOtherAddress);
        });
    case wire::Type::BankOrderAck: return as(OrderAck{}, +[](Reader& r, OrderAck& m) { return readAck(r, m); });
    case wire::Type::BankOrderStatusRequest:
        return as(OrderStatusRequest{}, +[](Reader& r, OrderStatusRequest& m) { return r.hash(m.order); });
    case wire::Type::BankOrderStatus: return as(OrderStatus{}, +[](Reader& r, OrderStatus& m) { return readStatus(r, m); });
    case wire::Type::BankRefused:
        return as(Refused{}, +[](Reader& r, Refused& m) { return r.u8(m.request) && r.text(m.reason, kMaxReason); });
    default: error = "not a bank protocol message"; return false;
    }
}

wire::Context context(const std::string& network_id) { return wire::makeContext(network_id, wire::kBankService, defaultParameters()); }

bool frame(const Message& m, const std::string& network_id, Bytes& out, std::string& error) {
    return wire::frameBody(typeOf(m), encodeBody(m), context(network_id), out, error);
}

namespace {
// Waits until fd is readable (or writable) or the deadline passes.
bool waitFor(int fd, short events, std::chrono::steady_clock::time_point deadline) {
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) return false;
        pollfd p{fd, events, 0};
        const int n = ::poll(&p, 1, static_cast<int>(std::min<long long>(left, 1000)));
        if (n > 0) return true;
        if (n < 0 && errno != EINTR) return false;
    }
}
bool readExactly(int fd, std::uint8_t* to, std::size_t n, std::chrono::steady_clock::time_point deadline) {
    while (n > 0) {
        if (!waitFor(fd, POLLIN, deadline)) return false;
        const ssize_t got = ::recv(fd, to, n, 0);
        if (got <= 0) {
            if (got < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            return false;
        }
        to += got;
        n -= static_cast<std::size_t>(got);
    }
    return true;
}
}  // namespace

bool sendMessage(int fd, const Message& m, const std::string& network_id, std::string& error) {
    Bytes f;
    if (!frame(m, network_id, f, error)) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    std::size_t at = 0;
    while (at < f.size()) {
        if (!waitFor(fd, POLLOUT, deadline)) { error = "send timed out"; return false; }
        const ssize_t n = ::send(fd, f.data() + at, f.size() - at, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            error = "connection closed";
            return false;
        }
        at += static_cast<std::size_t>(n);
    }
    return true;
}

bool receiveMessage(int fd, const std::string& network_id, double timeout_s, Message& out, std::string& error) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(static_cast<long long>(timeout_s * 1000));
    std::uint8_t head[wire::kHeaderBytes];
    if (!readExactly(fd, head, sizeof head, deadline)) { error = "no answer (timeout or closed)"; return false; }
    const wire::Context c = context(network_id);
    wire::Header h;
    if (const auto r = wire::checkHeader(head, c, h); r != wire::Refusal::None) { error = "refused frame header"; return false; }
    Bytes body(h.body_bytes);
    if (!body.empty() && !readExactly(fd, body.data(), body.size(), deadline)) { error = "truncated frame"; return false; }
    return decodeBody(static_cast<wire::Type>(h.type), body, out, error);
}

int connectTo(const std::string& endpoint, double timeout_s, std::string& error) {
    const auto colon = endpoint.rfind(':');
    if (colon == std::string::npos || colon == 0) { error = "the endpoint is not host:port: " + endpoint; return -1; }
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* found = nullptr;
    if (::getaddrinfo(endpoint.substr(0, colon).c_str(), endpoint.substr(colon + 1).c_str(), &hints, &found) != 0 || !found) {
        error = "cannot resolve " + endpoint;
        return -1;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(static_cast<long long>(timeout_s * 1000));
    int fd = -1;
    for (addrinfo* a = found; a && fd < 0; a = a->ai_next) {
        fd = ::socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
        if (fd < 0) continue;
        const int flags = ::fcntl(fd, F_GETFL, 0);
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        if (::connect(fd, a->ai_addr, a->ai_addrlen) != 0 && errno != EINPROGRESS) { ::close(fd); fd = -1; continue; }
        int so = 0;
        socklen_t len = sizeof so;
        if (!waitFor(fd, POLLOUT, deadline) || ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so, &len) != 0 || so != 0) { ::close(fd); fd = -1; }
    }
    ::freeaddrinfo(found);
    if (fd < 0) error = "cannot connect to " + endpoint;
    return fd;
}

}  // namespace primechain::next::bankproto
