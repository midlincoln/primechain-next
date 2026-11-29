// A3.2 N3: a public-port connection for the reference miner and wallet. See client.hpp.
#include "client.hpp"

#include "primechain_next/merkle.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace primechain::next::client {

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

bool Connection::open(const Endpoint& to, const std::string& bind_host, double timeout_s, std::string& error) {
    close();
    endpoint_ = to;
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
        const double left = until - seconds();
        if (left <= 0) { error = "timed out"; return false; }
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
    }
}

std::optional<wire::Status> Connection::status(double timeout_s, std::string& error) {
    if (!send(wire::StatusRequest{}, error)) return std::nullopt;
    const double until = seconds() + timeout_s;
    wire::Message m;
    while (receive(m, std::max(0.0, until - seconds()), error)) {
        if (const auto* s = std::get_if<wire::Status>(&m)) return *s;
        if (const auto* r = std::get_if<wire::SubmissionResult>(&m); r && r->submission == Hash256{}) {
            error = std::string("the validator answered ") + resultName(r->code) + ": " + r->reason;
            return std::nullopt;
        }
    }
    return std::nullopt;
}

std::optional<wire::SubmissionResult> Connection::submit(const wire::Message& submission, double timeout_s, std::string& error) {
    const Hash256 h = sha3(wire::encodeBody(submission));
    if (!send(submission, error)) return std::nullopt;
    const double until = seconds() + timeout_s;
    wire::Message m;
    while (receive(m, std::max(0.0, until - seconds()), error)) {
        if (const auto* r = std::get_if<wire::SubmissionResult>(&m); r && (r->submission == h || r->submission == Hash256{})) return *r;
    }
    return std::nullopt;
}

std::optional<wire::Account> Connection::account(const Address& address, double timeout_s, std::string& error) {
    if (!send(wire::AccountRequest{address}, error)) return std::nullopt;
    const double until = seconds() + timeout_s;
    wire::Message m;
    while (receive(m, std::max(0.0, until - seconds()), error)) {
        if (const auto* a = std::get_if<wire::Account>(&m); a && a->address == address) return *a;
        if (const auto* r = std::get_if<wire::SubmissionResult>(&m); r && r->submission == Hash256{}) {
            error = std::string("the validator answered ") + resultName(r->code) + ": " + r->reason;
            return std::nullopt;
        }
    }
    return std::nullopt;
}

}  // namespace primechain::next::client
