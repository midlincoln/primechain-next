#pragma once
// A3.2 N3: a public-port connection for the reference miner and wallet (rule 3: they link only the
// shared library and this file, never validator code). One blocking TCP connection with timeouts;
// frames are the wire format of docs/wire-format.md on the public side.
#include "primechain_next/keyfile.hpp"
#include "primechain_next/query.hpp"
#include "primechain_next/wire.hpp"

#include <map>
#include <optional>
#include <string>
#include <vector>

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
    // Several validators: connects to the first that answers. On a bad line (the founder's, 2026-12-26:
    // connections stall for seconds with no data and no close) every request below waits at most
    // `stall_s` for data; then it opens a fresh connection, to the next validator in the list, and asks
    // again, at most kTries times. A request that is not safe to repeat is not repeated (see submit).
    bool openAny(const std::vector<Endpoint>& to, const std::string& bind_host, double timeout_s, std::string& error);
    static constexpr int kTries = 3;
    double stall_s = 5;   // no data for this long while an answer is due: the connection stalled
    bool quiet = false;   // no note on stderr when a request is asked again
    int retries() const { return retries_; }  // fresh connections made after a stall, in all
    void close();
    bool connected() const { return fd_ >= 0; }
    int fd() const { return fd_; }  // for poll() over several connections (pipeline-mine)
    const Endpoint& endpoint() const { return endpoint_; }

    bool send(const wire::Message& message, std::string& error);
    bool sendRaw(const Bytes& bytes, std::string& error);  // tests: frames as they are
    // The next frame within the timeout; false on a timeout, a closed connection or a refused frame.
    bool receive(wire::Message& out, double timeout_s, std::string& error);

    // Request and reply. submit() waits for the SUBMISSION_RESULT naming this submission (sha3 of its
    // body); results for other submissions that arrive meanwhile are skipped. After a stall it sends the
    // same signed bytes again: a copy is the same transaction, so it cannot pay twice. If the resend finds
    // the first copy waiting, the result is Accepted, with a reason that says so.
    std::optional<wire::Status> status(double timeout_s, std::string& error);
    std::optional<wire::SubmissionResult> submit(const wire::Message& submission, double timeout_s, std::string& error);
    // The whole account, page by page (ACCOUNT answers hold at most wire::kMaxHoldings). A page that
    // cannot be had fails the whole answer: a balance is never shown with pages missing.
    std::optional<wire::Account> account(const Address& address, double timeout_s, std::string& error);
    std::optional<wire::Account> accountPage(const Address& address, const std::optional<wire::AccountCursor>& after,
                                             double timeout_s, std::string& error);
    // Light mode: one protocol puzzle after `after` (zero: the first), from the validator's state.
    std::optional<wire::PuzzlePage> puzzlePage(const Hash256& after, double timeout_s, std::string& error);
    // One page of the cash state (kinds, leaves of a kind, or whether a nullifier is spent).
    std::optional<wire::CashPage> cashPage(const wire::CashRequest& request, double timeout_s, std::string& error);

private:
    // One request with the retries above. `answer` says whether a message is the answer; the caller
    // reads it. Busy answers are asked again after a second.
    template <class Answer>
    std::optional<wire::Message> request(const wire::Message& message, Answer answer, double timeout_s, std::string& error,
                                         int* attempts = nullptr);
    bool reconnect(std::string& error);  // the next validator of the list, after a stall
    int fd_{-1};
    std::vector<Endpoint> endpoints_;
    std::size_t current_{0};
    std::string bind_;
    double open_timeout_{5};
    int retries_{0};
    double stall_limit_{0};  // set by request(): receive() gives up after this long with no data
    Endpoint endpoint_;
    wire::Context context_;
    Bytes buffer_;
};

const char* resultName(wire::ResultCode code);

// T1b: passphrases and key files for the wallet and the miner (t1b-commands.md, "Keys and safety").
// The passphrase comes from --passphrase-file FILE (mode 0600; one line), else the environment
// variable PRIMECHAIN_NEXT_WALLET_PASSPHRASE, else a prompt on the terminal (no echo; asked twice
// when `confirm`). Unattended programs without any of these fail with a clear message.
constexpr const char* kPassphraseEnv = "PRIMECHAIN_NEXT_WALLET_PASSPHRASE";
std::optional<std::string> passphrase(const std::string& passphrase_file, bool confirm, std::string& error);
// Reads a plain or a locked key file; asks for the passphrase only if the file is locked. A plain
// file gives a warning on stderr (unless `quiet`).
bool loadKey(const std::string& path, const std::string& passphrase_file, KeyPair& key, std::string& error,
             bool quiet = false);
double seconds();  // monotonic

// T1b: one request to a follower's query socket (T1a, `DIR/query.sock`). Returns the answer; on a
// refusal returns nothing with `refused` set and the reason in `error`; on any other failure (no
// socket, a broken reply) returns nothing with `refused` false.
std::optional<query::Answer> ask(const std::string& socket_path, const std::string& network_id, const query::Request& request,
                                 std::string& error, bool& refused, double timeout_s = 30);

// T1b amounts (t1b-commands.md, "Common rules"): "2.5" or "2" is prime (6 decimals at most), "2500000u"
// is micro-units. Shown as "1.000000".
bool parseAmount(const std::string& text, Amount& out, std::string& error);
std::string primeText(const Amount& micro);

// T1b: defaults from ~/.primechain-next/wallet.conf ("key = value" lines: query, network, connect, key,
// passphrase-file; # comments). Options on the command line win.
// The file is PRIMECHAIN_NEXT_WALLET_CONF if set (several wallets on one machine, tests).
std::string walletConfPath();
std::map<std::string, std::string> walletConf(std::string& error);
// `watch = ADDRESS` lines of wallet.conf (t1b-commands.md, "Watch-only"), in file order, once each.
std::vector<std::string> watchedAddresses();

// T1b JSON output: a JSON string for any bytes. Text that is not valid UTF-8 (a memo may hold any
// bytes: the engine checks only its length) has its bytes from 0x80 written as \u00XX, so a line is
// always valid JSON; callers that need the exact bytes print them as hex.
bool validUtf8(const std::string& s);
std::string jsonString(const std::string& s);

}  // namespace primechain::next::client
