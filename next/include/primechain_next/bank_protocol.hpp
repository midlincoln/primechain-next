#pragma once
// The bank protocol, phase 1 (docs/monetary-layer.md, "The bank protocol, phase 1"; docs/reference-bank.md).
// A bank's own service answers wallets on the endpoint in its bank record (bank transaction Service). Frames are
// N1 frames (wire.hpp) of types 80-90 on their own side, wire::kBankService: no validator accepts them. Every
// answer is signed by the bank's service key, which the client checks against the bank record on chain.
// Public information only: no encryption in phase 1.
#include "primechain_next/codec.hpp"
#include "primechain_next/model.hpp"
#include "primechain_next/wire.hpp"

#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace primechain::next::bankproto {

constexpr std::uint64_t kProtocolVersion = 1;
constexpr std::size_t kMaxFeatures = 16, kMaxPriceLines = 16, kMaxReason = 256, kMaxOtherAddress = 128, kMaxState = 32;

// A bank's quote (off chain; an FX trade names its hash). Signed by the bank's service key, or by an operations
// key (the hand-made quotes of the drills): `signer` is the address of `key`.
struct FxQuote {
    std::string network;
    Hash256 bank{};
    std::uint64_t currency{0};
    std::uint64_t side{0};  // kFxCustomerBuys or kFxCustomerSells
    Amount primes;
    Amount other;           // in the currency's smallest unit
    std::uint64_t until{0}; // the last height at which the customer may act on it
    Address signer;
    Bytes key;
    Bytes signature;
    bool operator==(const FxQuote&) const = default;
};
Bytes quotePayload(const FxQuote& q);  // what the signer signs
Bytes encodeQuote(const FxQuote& q);
bool decodeQuote(const Bytes& data, FxQuote& out, std::string& error);  // form and signature
Hash256 quoteId(const FxQuote& q);     // sha3 of the encoding: the quote ID an FX trade names

// Requests and answers.
struct HelloRequest { Hash256 challenge{}; bool operator==(const HelloRequest&) const = default; };
struct Hello {  // signed: proves the service holds the key in the bank record, fresh for this challenge
    std::string network;
    Hash256 bank{};
    Bytes service_key;
    std::uint64_t version{kProtocolVersion};
    std::vector<std::string> features;
    std::uint64_t height{0};
    Hash256 challenge{};
    Bytes signature;
    bool operator==(const Hello&) const = default;
};
struct PricesRequest { bool operator==(const PricesRequest&) const = default; };
struct PriceLine {
    std::uint64_t currency{0};
    Amount bank_buys;   // primes (micro-units) the bank pays per whole coin; 0: not buying
    Amount bank_sells;  // primes the bank asks per whole coin; 0: not selling
    Amount max_buy;     // the most the bank buys in one trade, in the currency's smallest unit
    Amount max_sell;
    bool operator==(const PriceLine&) const = default;
};
struct Prices {
    std::string network;
    Hash256 bank{};
    std::uint64_t height{0};
    std::uint64_t until{0};  // indicative until this height; a quote is what binds
    std::vector<PriceLine> lines;
    Bytes signature;
    bool operator==(const Prices&) const = default;
};
struct QuoteRequest {  // exactly one of primes and other is nonzero
    std::uint64_t currency{0};
    std::uint64_t side{0};
    Amount primes;
    Amount other;
    bool operator==(const QuoteRequest&) const = default;
};
struct QuoteAnswer { FxQuote quote; bool operator==(const QuoteAnswer&) const = default; };
struct FxOrder {
    Bytes quote;                // the encoded quote
    Address customer;           // the customer's prime address
    std::string other_address;  // the customer's Bitcoin or Tron address (where the bank pays, or refunds)
    bool operator==(const FxOrder&) const = default;
};
struct OrderAck {
    std::string network;
    Hash256 bank{};
    Hash256 order{};
    Hash256 quote{};
    Address customer;           // the customer's prime address (sells: paid there; buys: the lock's signer)
    std::string other_address;  // the customer's address on the other chain (buys: the bank sends there; sells: refunds)
    std::string deposit;        // customer sells: where to pay on the other chain; buys: empty
    Amount amount;              // sells: the exact amount to pay there; buys: what the bank sends; in the smallest unit
    std::uint64_t until{0};     // sells: pay by this height; buys: the lock must be in a block by this height
    Bytes signature;
    bool operator==(const OrderAck&) const = default;
};
struct OrderStatusRequest { Hash256 order{}; bool operator==(const OrderStatusRequest&) const = default; };
struct OrderStatus {
    std::string network;
    Hash256 bank{};
    Hash256 order{};
    std::string state;          // waiting, received, paid, refunded, expired
    std::string other_tx;       // the other chain's transaction, as that chain writes it
    Hash256 prime_tx{};         // our chain's transaction
    std::uint64_t height{0};
    Bytes signature;
    bool operator==(const OrderStatus&) const = default;
};
struct Refused {
    std::uint8_t request{0};
    std::string reason;
    bool operator==(const Refused&) const = default;
};

using Message = std::variant<HelloRequest, Hello, PricesRequest, Prices, QuoteRequest, QuoteAnswer, FxOrder, OrderAck,
                             OrderStatusRequest, OrderStatus, Refused>;
wire::Type typeOf(const Message& m);
Bytes encodeBody(const Message& m);
bool decodeBody(wire::Type type, const Bytes& body, Message& out, std::string& error);

// What the service key signs for each signed answer.
Bytes signingPayload(const Hello& m);
Bytes signingPayload(const Prices& m);
Bytes signingPayload(const OrderAck& m);
Bytes signingPayload(const OrderStatus& m);

// The context of a bank connection (side wire::kBankService), a whole frame, and blocking frame I/O on a socket.
wire::Context context(const std::string& network_id);
bool frame(const Message& m, const std::string& network_id, Bytes& out, std::string& error);
bool sendMessage(int fd, const Message& m, const std::string& network_id, std::string& error);
// The next frame within the timeout (seconds); false on a timeout, a closed connection or a refused frame.
bool receiveMessage(int fd, const std::string& network_id, double timeout_s, Message& out, std::string& error);
// A TCP connection to host:port (a name or an address, as the bank record lists it); -1 with the reason on failure.
int connectTo(const std::string& endpoint, double timeout_s, std::string& error);

}  // namespace primechain::next::bankproto
