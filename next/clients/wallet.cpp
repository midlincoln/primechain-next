// A3.2 N3: primechain-next-wallet, the minimal reference wallet (rule 3): keys, balance, transfer. It
// links only the shared library and the public-port client, never validator code. See
// docs/miner-and-wallet.md.
//
// Balances come from ACCOUNT (types 51/52, proposed in N3): the validator's answer, not a proof (the
// proof-carrying query API is A4), so a careful wallet asks more than one validator. Transfers spend
// main-chain primes only (transfer version 1); ring primes need version 2 and come later.
#include "client.hpp"

#include "primechain/crypto/signature.hpp"
#include "primechain_next/keyfile.hpp"

#include <iostream>
#include <map>
#include <thread>

using namespace primechain::next;
using namespace primechain::next::client;

namespace {

int usage() {
    std::cerr << "usage: primechain-next-wallet <command> [options]\n"
                 "  keygen --key FILE                     a new ML-DSA key (mode 0600)\n"
                 "  address --key FILE                    the address of a key\n"
                 "  balance --network ID --connect HOST:PORT (--key FILE | --address ADDR)\n"
                 "  transfer --network ID --connect HOST:PORT --key FILE --to ADDR --amount N\n"
                 "           [--asset P] [--fee F (1)] [--memo TEXT] [--wait SECONDS]\n"
                 "                                        send N micro-units of main-chain prime P (default: the\n"
                 "                                        largest holding that covers N + F); a memo is public and\n"
                 "                                        permanent (at most parameter 80 bytes, 64 at the start)\n"
                 "  options: --bind ADDR (the local address to connect from)\n";
    return 64;
}

std::map<std::string, std::string> g;

std::string opt(const std::string& k) { return g.count(k) ? g.at(k) : ""; }

bool connect(Connection& conn, std::string& error) {
    Endpoint e;
    if (!parseEndpoint(opt("connect"), e, error)) return false;
    return conn.open(e, opt("bind"), 5, error);
}

void print(const wire::Account& a) {
    std::cout << "address: " << a.address << "\nheight: " << a.height << "\nnonce: " << a.nonce
              << "\nkey_registered: " << (a.key_registered ? "yes" : "no") << "\n";
    for (const auto& h : a.holdings)
        std::cout << "holding: " << (h.ring == 0 ? "prime " + h.asset.get_str()
                                                 : "ring " + std::to_string(h.ring) + " prime " + h.asset.get_str() + "/" +
                                                       std::to_string(h.index))
                  << " " << h.amount.str() << "\n";
    if (a.truncated) std::cout << "truncated: yes (more holdings than one answer carries)\n";
    std::cout << "(the validator's answer at its tip, not a proof)\n";
}

int balance() {
    std::string error;
    Address address = opt("address");
    if (address.empty()) {
        KeyPair k;
        if (!readKeyFile(opt("key"), k, error)) { std::cerr << "balance: " << error << "\n"; return 1; }
        address = primechain::crypto::addressFromProtocolPublicKey(k.public_key);
    }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "balance: " << error << "\n"; return 1; }
    const auto a = conn.account(address, 10, error);
    if (!a) { std::cerr << "balance: " << error << "\n"; return 1; }
    print(*a);
    return 0;
}

int transfer() {
    std::string error;
    KeyPair k;
    if (!readKeyFile(opt("key"), k, error)) { std::cerr << "transfer: " << error << "\n"; return 1; }
    const Address me = primechain::crypto::addressFromProtocolPublicKey(k.public_key);
    const std::string to = opt("to");
    const std::uint64_t amount = std::strtoull(opt("amount").c_str(), nullptr, 10);
    const std::uint64_t fee = opt("fee").empty() ? 1 : std::strtoull(opt("fee").c_str(), nullptr, 10);
    if (to.empty() || amount == 0) return usage();
    // T1-0: the memo is signed with the transfer and stored in the block for anyone to read. The
    // validator checks its length against parameter 80 in force; here only the decoders' bound.
    const std::string memo = opt("memo");
    if (memo.size() > kMaxMemoBytes) {
        std::cerr << "transfer: the memo is " << memo.size() << " bytes; at most " << kMaxMemoBytes
                  << " (and parameter 80, 64 at the start)\n";
        return 1;
    }
    if (!memo.empty())
        std::cerr << "transfer: warning: the memo is public and permanent; anyone can read it in the chain\n";
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "transfer: " << error << "\n"; return 1; }
    const auto a = conn.account(me, 10, error);
    if (!a) { std::cerr << "transfer: " << error << "\n"; return 1; }
    const Amount need = *Amount(amount).add(Amount(fee));
    std::optional<wire::AccountHolding> from;
    for (const auto& h : a->holdings) {
        if (h.ring != 0 || h.amount < need) continue;  // main-chain primes only (transfer version 1)
        if (!opt("asset").empty() && h.asset.get_str() != opt("asset")) continue;
        if (!from || from->amount < h.amount) from = h;
    }
    if (!from) {
        std::cerr << "transfer: no main-chain holding covers " << need.str() << " micro-units\n";
        return 1;
    }
    Transfer t;
    t.network_id = opt("network");
    t.sender = me;
    t.inputs.push_back({from->asset, need});
    t.outputs.push_back({from->asset, Amount(amount), to});
    t.fee_asset = from->asset;
    t.fee = Amount(fee);
    t.nonce = a->nonce + 1;
    t.memo.assign(memo.begin(), memo.end());
    if (!a->key_registered) t.public_key = k.public_key;
    auto sig = primechain::crypto::signProtocolMessage(k.secret_key, transferSigningPayload(t), error);
    if (!sig) { std::cerr << "transfer: " << error << "\n"; return 1; }
    t.signature = *sig;
    const auto r = conn.submit(t, 10, error);
    if (!r) { std::cerr << "transfer: " << error << "\n"; return 1; }
    std::cout << "transfer of " << amount << " of prime " << from->asset.get_str() << " to " << to << " (nonce " << t.nonce
              << "): " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")") << std::endl;
    if (r->code != wire::ResultCode::Accepted) return 1;
    if (opt("wait").empty()) return 0;
    const double until = seconds() + std::strtod(opt("wait").c_str(), nullptr);
    while (seconds() < until) {
        const auto now = conn.account(me, 10, error);
        if (!now) { std::cerr << "transfer: " << error << "\n"; return 1; }
        if (now->nonce >= t.nonce) {
            std::cout << "included by height " << now->height << std::endl;
            return 0;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    std::cerr << "transfer: not included within --wait\n";
    return 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a.rfind("--", 0) != 0 || i + 1 >= argc) return usage();
        g[a.substr(2)] = argv[++i];
    }
    const std::string command = argv[1];
    try {
        if (command == "keygen" && !opt("key").empty()) {
            std::string error;
            const auto key = newKey(error);
            if (!key || !writeKeyFile(opt("key"), *key, error)) { std::cerr << "keygen: " << error << "\n"; return 1; }
            std::cout << "address: " << primechain::crypto::addressFromProtocolPublicKey(key->public_key) << "\n";
            return 0;
        }
        if (command == "address" && !opt("key").empty()) {
            KeyPair k;
            std::string error;
            if (!readKeyFile(opt("key"), k, error)) { std::cerr << error << "\n"; return 1; }
            std::cout << primechain::crypto::addressFromProtocolPublicKey(k.public_key) << "\n";
            return 0;
        }
        if (opt("network").empty() || opt("connect").empty()) return usage();
        if (command == "balance") return balance();
        if (command == "transfer") return transfer();
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    return usage();
}
