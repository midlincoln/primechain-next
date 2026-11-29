#pragma once
// A3.2 N3: a public-port connection for the reference miner and wallet (rule 3: they link only the
// shared library and this file, never validator code). One blocking TCP connection with timeouts;
// frames are the wire format of docs/wire-format.md on the public side.
#include "primechain_next/wire.hpp"

#include <optional>
#include <string>

namespace primechain::next::client {

struct Endpoint {
    std::string host;  // numeric IPv4 address
    std::uint16_t port{0};
    std::string text() const { return host + ":" + std::to_string(port); }
};
bool parseEndpoint(const std::string& text, Endpoint& out, std::string& error);

class Connection {
public:
    explicit Connection(const std::string& network_id);
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    // `bind_host` (optional): the local source address, e.g. 127.0.0.2 (a client is its address, so
    // tests on one machine use several loopback addresses).
    bool open(const Endpoint& to, const std::string& bind_host, double timeout_s, std::string& error);
    void close();
    bool connected() const { return fd_ >= 0; }
    const Endpoint& endpoint() const { return endpoint_; }

    bool send(const wire::Message& message, std::string& error);
    bool sendRaw(const Bytes& bytes, std::string& error);  // tests: frames as they are
    // The next frame within the timeout; false on a timeout, a closed connection or a refused frame.
    bool receive(wire::Message& out, double timeout_s, std::string& error);

    // Request and reply. submit() waits for the SUBMISSION_RESULT naming this submission (sha3 of its
    // body); results for other submissions that arrive meanwhile are skipped.
    std::optional<wire::Status> status(double timeout_s, std::string& error);
    std::optional<wire::SubmissionResult> submit(const wire::Message& submission, double timeout_s, std::string& error);
    std::optional<wire::Account> account(const Address& address, double timeout_s, std::string& error);

private:
    int fd_{-1};
    Endpoint endpoint_;
    wire::Context context_;
    Bytes buffer_;
};

const char* resultName(wire::ResultCode code);
double seconds();  // monotonic

}  // namespace primechain::next::client
