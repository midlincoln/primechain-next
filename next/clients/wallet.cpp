// A3.2 N3: primechain-next-wallet, the minimal reference wallet (rule 3): keys, balance, transfer.
// T1b: hybrid keys from 24 words, locked key files, restore, lock and upgrade (t1b-commands.md). It
// links only the shared library and the public-port client, never validator code. See
// docs/miner-and-wallet.md.
//
// Balances come from ACCOUNT (types 51/52, proposed in N3): the validator's answer, not a proof (the
// proof-carrying query API is A4), so a careful wallet asks more than one validator. Transfers spend
// main-chain primes only (transfer version 1); ring primes need version 2 and come later.
#include "client.hpp"

#include "primechain/crypto/signature.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/keyfile.hpp"

#include <algorithm>
#include <iostream>
#include <sstream>
#include <unistd.h>
#include <map>
#include <thread>

using namespace primechain::next;
using namespace primechain::next::client;

namespace {

int usage() {
    std::cerr << "usage: primechain-next-wallet <command> [options]\n"
                 "  keygen --key FILE [--plain]           a new hybrid key (ML-DSA-65 + Ed25519) from 24 backup words,\n"
                 "                                        shown once; the file is locked with a passphrase\n"
                 "                                        (--plain: unlocked, for tests only)\n"
                 "  restore --key FILE [--words-file F]   rebuild the key file from the 24 words (read from the\n"
                 "                                        terminal, standard input or F), with a new passphrase\n"
                 "  lock --key FILE                       add a passphrase to a plain key file\n"
                 "  address --key FILE                    the address of a key (no passphrase needed)\n"
                 "  balance --network ID --connect HOST:PORT (--key FILE | --address ADDR)\n"
                 "  transfer --network ID --connect HOST:PORT --key FILE --to ADDR --amount N\n"
                 "           [--asset P] [--fee F (1)] [--memo TEXT] [--wait SECONDS]\n"
                 "                                        send N micro-units of main-chain prime P (default: the\n"
                 "                                        largest holding that covers N + F); a memo is public and\n"
                 "                                        permanent (at most parameter 80 bytes, 64 at the start)\n"
                 "  upgrade --network ID --connect HOST:PORT --key OLD --to ADDR [--fee F (1)] [--yes]\n"
                 "                                        move every main-chain holding of an old (ML-DSA only)\n"
                 "                                        key to a hybrid address; shows the plan, sends with --yes\n"
                 "  options: --passphrase-file FILE (mode 0600), else PRIMECHAIN_NEXT_WALLET_PASSPHRASE, else a\n"
                 "           prompt; --bind ADDR (the local address to connect from)\n";
    return 64;
}

std::map<std::string, std::string> g;

std::string opt(const std::string& k) { return g.count(k) ? g.at(k) : ""; }
// A whole number option; exits with usage on anything else (so "--fee abc" is not silently 0).
std::uint64_t number(const std::string& k, std::uint64_t fallback) {
    const std::string v = opt(k);
    if (v.empty()) return fallback;
    if (v.find_first_not_of("0123456789") != std::string::npos || v.size() > 19) {
        std::cerr << "--" << k << " must be a whole number of micro-units: " << v << "\n";
        std::exit(64);
    }
    return std::stoull(v);
}
bool flag(const std::string& k) { return g.count(k) != 0; }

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
        Bytes pub;
        if (!readPublicKey(opt("key"), pub, error)) { std::cerr << "balance: " << error << "\n"; return 1; }
        address = addressOfKey(pub);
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
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "transfer: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    const std::string to = opt("to");
    const std::uint64_t amount = number("amount", 0);
    const std::uint64_t fee = number("fee", 1);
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
    auto sig = signWithKey(k.secret_key, transferSigningPayload(t), error);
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


// T1b: shows the words once and writes the key file (locked unless --plain).
bool writeKey(const std::string& path, const Seed& seed, bool plain, std::string& error) {
    const auto key = hybridKeyFromSeed(seed, error);
    if (!key) return false;
    const KeyPair k{key->public_key, key->secret_key};
    if (plain) {
        std::cerr << "warning: --plain writes an unlocked key file; for tests only\n";
        return writeKeyFile(path, k, error);
    }
    const auto pass = passphrase(opt("passphrase-file"), true, error);
    return pass && writeLockedKeyFile(path, k, *pass, error);
}

int keygen() {
    std::string error;
    Seed seed{};
    if (!randomSeed(seed)) { std::cerr << "keygen: no secure random bytes\n"; return 1; }
    const auto words = seedToWords(seed);
    if (!writeKey(opt("key"), seed, flag("plain"), error)) { std::cerr << "keygen: " << error << "\n"; return 1; }
    Bytes pub;
    readPublicKey(opt("key"), pub, error);
    std::cout << "Write down these 24 words, in order, and keep them offline. They are shown only once.\n"
                 "Anyone with them can spend; with them you can rebuild the key (restore).\n\n";
    for (std::size_t i = 0; i < words.size(); ++i)
        std::cout << (i + 1 < 10 ? " " : "") << i + 1 << ". " << words[i] << ((i + 1) % 6 == 0 ? "\n" : "   ");
    std::cout << "\naddress: " << addressOfKey(pub) << "\n";
    return 0;
}

int restore() {
    std::string error;
    std::vector<std::string> words;
    std::string w;
    if (!opt("words-file").empty()) {  // for scripts and tests; keep such a file offline
        std::string text;
        if (!readTextFile(opt("words-file"), text, error)) { std::cerr << "restore: " << error << "\n"; return 1; }
        std::istringstream in(text);
        while (in >> w) words.push_back(w);
    } else {
        if (::isatty(STDIN_FILENO)) std::cerr << "the 24 words, separated by spaces or new lines:\n";
        while (words.size() < 24 && std::cin >> w) words.push_back(w);
    }
    Seed seed{};
    if (!wordsToSeed(words, seed, error)) { std::cerr << "restore: " << error << "\n"; return 1; }
    if (!writeKey(opt("key"), seed, flag("plain"), error)) { std::cerr << "restore: " << error << "\n"; return 1; }
    Bytes pub;
    readPublicKey(opt("key"), pub, error);
    std::cout << "address: " << addressOfKey(pub) << "\n";
    return 0;
}

int lock() {
    std::string error;
    const std::string path = opt("key");
    if (isLockedKeyFile(path)) { std::cerr << "lock: " << path << " is already locked\n"; return 1; }
    KeyPair k;
    if (!readKeyFile(path, k, error)) { std::cerr << "lock: " << error << "\n"; return 1; }
    const auto pass = passphrase(opt("passphrase-file"), true, error);
    const std::string tmp = path + ".locking";
    ::unlink(tmp.c_str());
    if (!pass || !writeLockedKeyFile(tmp, k, *pass, error)) { std::cerr << "lock: " << error << "\n"; return 1; }
    KeyPair check;
    if (!readAnyKeyFile(tmp, check, &*pass, error) || check.secret_key != k.secret_key ||
        ::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        std::cerr << "lock: " << (error.empty() ? "could not replace " + path : error) << "\n";
        return 1;
    }
    std::cout << "locked: " << path << " (" << addressOfKey(k.public_key) << ")\n";
    return 0;
}

// Moves every main-chain holding to a hybrid address, a few assets per transfer (one fee each),
// with consecutive nonces. The plan is shown first; nothing is sent without --yes.
int upgrade() {
    std::string error;
    const Address to = opt("to");
    if (to.rfind("pchy1_", 0) != 0 || !isUserAddress(to)) {
        std::cerr << "upgrade: --to must be a hybrid (pchy1_) address; make one with keygen\n";
        return 1;
    }
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error, true)) { std::cerr << "upgrade: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    if (me == to) { std::cerr << "upgrade: the key already is that address\n"; return 1; }
    const std::uint64_t fee = number("fee", 1);
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "upgrade: " << error << "\n"; return 1; }
    const auto a = conn.account(me, 10, error);
    if (!a) { std::cerr << "upgrade: " << error << "\n"; return 1; }
    std::vector<wire::AccountHolding> hs;
    for (const auto& h : a->holdings)
        if (h.ring == 0 && h.amount != Amount(0)) hs.push_back(h);
    std::sort(hs.begin(), hs.end(), [](const auto& x, const auto& y) { return x.asset < y.asset; });
    if (hs.empty()) { std::cout << "upgrade: " << me << " holds no main-chain primes\n"; return 0; }
    if (a->truncated)
        std::cout << "upgrade: the answer lists only part of the holdings; run upgrade again after these are included\n";
    constexpr std::size_t kPerTransfer = 8;
    // At most this many transfers per run (the mempool holds about one block's worth per sender);
    // run upgrade again for the rest once these are included.
    constexpr std::size_t kMaxTransfersPerRun = 8;
    std::vector<Transfer> plan;
    std::size_t moved = 0, dust = 0;
    for (std::size_t i = 0; i < hs.size(); i += kPerTransfer) {
        Transfer t;
        t.network_id = opt("network");
        t.sender = me;
        const std::size_t end = std::min(hs.size(), i + kPerTransfer);
        // The fee comes from the largest holding in this group.
        std::size_t payer = i;
        for (std::size_t j = i; j < end; ++j)
            if (hs[payer].amount < hs[j].amount) payer = j;
        if (hs[payer].amount < *Amount(fee).add(Amount(1))) { dust += end - i; continue; }  // cannot pay a fee
        moved += end - i;
        for (std::size_t j = i; j < end; ++j) {
            const Amount out = j == payer ? *hs[j].amount.sub(Amount(fee)) : hs[j].amount;
            t.inputs.push_back({hs[j].asset, hs[j].amount});
            t.outputs.push_back({hs[j].asset, out, to});
        }
        t.fee_asset = hs[payer].asset;
        t.fee = Amount(fee);
        t.nonce = a->nonce + plan.size() + 1;
        // Every transfer carries the key until it is registered: the engine looks keys up in
        // finalized state, so a second transfer in the same block would otherwise be refused.
        if (!a->key_registered) t.public_key = k.public_key;
        plan.push_back(std::move(t));
        if (plan.size() == kMaxTransfersPerRun) break;
    }
    std::cout << "upgrade " << me << " -> " << to << ": " << moved << " of " << hs.size() << " holdings in " << plan.size()
              << " transfers, fee " << fee << " each\n";
    if (dust) std::cout << "  " << dust << " holdings too small to pay a fee are left\n";
    if (moved + dust < hs.size()) std::cout << "  the rest: run upgrade again once these are included\n";
    for (const auto& t : plan) {
        std::cout << "  nonce " << t.nonce << ":";
        for (const auto& o : t.outputs) std::cout << " " << o.amount.str() << "@p" << o.asset.get_str();
        std::cout << "\n";
    }
    if (!flag("yes")) { std::cout << "(nothing sent; add --yes to send)\n"; return 0; }
    for (auto& t : plan) {
        auto sig = signWithKey(k.secret_key, transferSigningPayload(t), error);
        if (!sig) { std::cerr << "upgrade: " << error << "\n"; return 1; }
        t.signature = *sig;
        const auto r = conn.submit(t, 10, error);
        if (!r) { std::cerr << "upgrade: " << error << "\n"; return 1; }
        std::cout << "nonce " << t.nonce << ": " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")") << "\n";
        if (r->code != wire::ResultCode::Accepted) return 1;
    }
    return 0;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a.rfind("--", 0) != 0) return usage();
        const std::string name = a.substr(2);
        if (name == "plain" || name == "yes") { g[name] = "1"; continue; }  // flags without a value
        if (i + 1 >= argc) return usage();
        g[name] = argv[++i];
    }
    const std::string command = argv[1];
    try {
        if (command == "keygen" && !opt("key").empty()) return keygen();
        if (command == "restore" && !opt("key").empty()) return restore();
        if (command == "lock" && !opt("key").empty()) return lock();
        if (command == "address" && !opt("key").empty()) {
            Bytes pub;
            std::string error;
            if (!readPublicKey(opt("key"), pub, error)) { std::cerr << error << "\n"; return 1; }
            std::cout << addressOfKey(pub) << "\n";
            return 0;
        }
        if (opt("network").empty() || opt("connect").empty()) return usage();
        if (command == "balance") return balance();
        if (command == "transfer") return transfer();
        if (command == "upgrade") return upgrade();
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    return usage();
}
