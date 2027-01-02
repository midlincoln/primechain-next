// A3.2 N3: primechain-next-wallet, the minimal reference wallet (rule 3): keys, balance, transfer.
// T1b: hybrid keys from 24 words, locked key files, restore, lock and upgrade (t1b-commands.md). It
// links only the shared library and the public-port client, never validator code. See
// docs/miner-and-wallet.md.
//
// Balances come from ACCOUNT (types 51/52, proposed in N3): the validator's answer, not a proof (the
// proof-carrying query API is A4), so a careful wallet asks more than one validator. Transfers spend
// main-chain primes first, ring coins (transfer version 2) when those run out or with --ring N.
#include "client.hpp"
#include "cash_wallet.hpp"

#include "primechain_next/ec.hpp"
#include "primechain_next/bank_protocol.hpp"

#include "primechain_next/crypto.hpp"
#include "primechain_next/codec.hpp"
#include "primechain_next/keys.hpp"
#include "primechain_next/payment_plan.hpp"
#include "primechain_next/keyfile.hpp"
#include "primechain_next/merkle.hpp"
#include "primechain_next/rings.hpp"
#include "primechain_next/rings_cubic.hpp"
#include "../bench/quadratic_fields.hpp"

#include <openssl/crypto.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <random>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <unistd.h>
#include <map>
#include <thread>

using namespace primechain::next;
using namespace primechain::next::client;

namespace {

int usage() {
    std::cerr << "usage: primechain-next-wallet <command> [options]\n"
                 "  keygen --key FILE [--plain]           a new hybrid key (ML-DSA-87 + Ed448) from 24 backup words,\n"
                 "                                        shown once; the file is locked with a passphrase\n"
                 "                                        (--plain: unlocked, for tests only)\n"
                 "  restore --key FILE [--words-file F]   rebuild the key file from the 24 words (read from the\n"
                 "                                        terminal, standard input or F), with a new passphrase\n"
                 "  lock --key FILE                       add a passphrase to a plain key file\n"
                 "  renew-key --key OLD --out NEW [--plain]\n"
                 "                                        from a key of the retired kind (pchy2_) to the new one: the\n"
                 "                                        same 24 words, a new address; OLD is left as it is\n"
                 "  address --key FILE                    the address of a key (no passphrase needed)\n"
                 "  balance --network ID --connect HOST:PORT (--key FILE | --address ADDR) [--all]\n"
                 "                                        --all: also every watched address, with totals\n"
                 "  watch [--address A | --remove A]      watch-only addresses in wallet.conf (no key needed)\n"
                 "  transfer --network ID --connect HOST:PORT --key FILE --to ADDR --amount X\n"
                 "           [--asset P] [--ring N] [--fee X (for each piece)] [--memo TEXT] [--wait SECONDS] [--yes]\n"
                 "                                        pay X from any mix of primes (or only p P): main-chain\n"
                 "                                        coins first, ring coins when those run out; --ring N\n"
                 "                                        spends only ring N's coins (--ring 0: no ring coins);\n"
                 "                                        shows the plan, asks (or --yes); a memo is public and\n"
                 "                                        permanent (at most parameter 80 bytes, 64 at the start)\n"
                 "  send-many --network ID --connect HOST:PORT --key FILE --file CSV [--fee X] [--asset P] [--ring N] [--memo TEXT]\n"
                 "           [--query PATH] [--dry-run] [--new-batch] [--yes] [--max-outputs N (100)]\n"
                 "                                        one address,amount per line (# comments); a rerun sends\n"
                 "                                        only lines not yet sent; writes CSV.report\n"
                 "  bulk-send --network ID --connect HOST:PORT --key FILE --to ADDR --amount X [--ring N] [--execute]\n"
                 "                                        v1's name: pay one receiver from any mix of primes\n"
                 "  history --query PATH --network ID (--key FILE | --address A) [--asset P] [--since DATE]\n"
                 "           [--page N] [--before CURSOR] [--json]\n"
                 "  tx HASH --query PATH --network ID [--key FILE] [--json]\n"
                 "  pending --query PATH --network ID --key FILE [--forget HASH]\n"
                 "  rewards --query PATH --network ID (--key FILE | --address A) [--since DATE] [--by day|kind] [--json]\n"
                 "  amounts: 2.5 is prime (6 decimals), 2500000u is micro-units; dates YYYY-MM-DD (UTC)\n"
                 "  defaults: ~/.primechain-next/wallet.conf (query, network, connect, key, passphrase-file, watch;\n"
                 "           PRIMECHAIN_NEXT_WALLET_CONF names another file)\n"
                 "  upgrade --network ID --connect HOST:PORT --key OLD --to ADDR [--fee X] [--yes]\n"
                 "                                        move every main-chain holding of an old (ML-DSA only)\n"
                 "                                        key to a hybrid address; shows the plan, sends with --yes\n"
                 "  notes (M2, promissory notes; HEIGHT may be +N, blocks from now):\n"
                 "  note-issue --network ID --connect HOST:PORT --key FILE --to HOLDER --pay HEIGHT:X[,HEIGHT:X...]\n"
                 "           [--price X --out FILE] [--lien-ring N [--lien-grace G]] [--account-lien] [--fee X] [--yes]\n"
                 "                                        promise HOLDER the payments; with a price the holder pays\n"
                 "                                        it and must co-sign: written to FILE for note-cosign;\n"
                 "           [--lien-ring N [--lien-grace BLOCKS (100)]]  secure it with ring N (you are its payee)\n"
                 "  note-endorse --network ID --connect HOST:PORT --query PATH --key FILE --note ID --to NEW [--recourse]\n"
                 "           [--price X --out FILE] [--fee X] [--yes]   pass a note you hold to NEW\n"
                 "  note-pay --network ID --connect HOST:PORT --key FILE --note ID --amount X [--fee X] [--yes]\n"
                 "                                        pay towards a note; the chain pays whoever holds it\n"
                 "  note-claim --network ID --connect HOST:PORT --key FILE --note ID --ring N [--query PATH] [--fee X] [--yes]\n"                 "  note-bid --network ID --connect HOST:PORT --key FILE --note ID --ring N --amount X [--fee X] [--yes]\n"
                 "                                        bid X at the auction of a mortgaged ring (the primes are locked\n"
                 "                                        until outbid, then returned; the lender's bid counts its debt)\n"
                 "                                        as the holder of an overdue secured note: take the ring's\n"
                 "                                        income; past the grace, take the ring (the note is settled)\n"
                 "  note-cosign --network ID --connect HOST:PORT --key FILE --file FILE [--yes]\n"
                 "                                        sign a priced issue or endorsement as the holder, and send\n"
                 "  notes --query PATH --network ID [--key FILE | --address A | --note ID] [--after ID] [--json]\n"
                 "                                        open notes you issued, hold or answer for, with what is due\n"
                 "  rings (T4):\n"
                 "  rings --query PATH --network ID          the open rings: number, D, payee, mined up to\n"
                 "  ring-open --network ID --connect HOST:PORT --query PATH --key FILE --d D --vectors FILE\n"
                 "           [--deposit X (0.1)] [--yes]   commit to the ring of discriminant D (certificate from\n"
                 "                                        the vectors file), then reveal it once the commit is in a\n"
                 "                                        block; waits until the ring opens (rerun to resume)\n"
                 "  ring-open ... --cubic FILE              the same for a cubic ring, its certificate in hex in FILE\n"
                 "  ring-find [--query PATH --network ID | --frontier F] [--d D | --from A --to B [--smallest]]\n"
                 "           [--count N (50)] [--gp PATH] [--out FILE] [--open --connect HOST:PORT --key FILE ...]\n"
                 "                                        find an unopened quadratic PID (random D in 5..10^5 by default),\n"
                 "                                        make its certificate with PARI/GP (apt install pari-gp), check it\n"
                 "                                        with the chain's verifier and write it; --open then runs ring-open\n"
                 "  ring-payee --network ID --connect HOST:PORT --key FILE --ring N --to ADDR [--fee X] [--yes]\n"
                 "  puzzles --network ID (--query PATH | --connect HOST:PORT[,HOST:PORT]) [--json]\n"
                 "                                        the protocol puzzles: p, g, h, prize, status, winner; with\n"
                 "                                        --connect, from the validators (two compared), not checked here\n"
                 "  cash --network ID --connect HOST:PORT --key FILE [--recover]   your cash notes and stamps\n"
                 "                                        (--recover: after restoring a key, find them again)\n"
                 "  cash-request ... --amount D [--count N] | --stamp [--count N]   a text asking for N new notes of\n"
                 "                                        value D, or stamps, for a payer or your bank; one use\n"
                 "  cash-buy ... --request TEXT           a bank (its operations key) buys the notes asked for\n"
                 "  cash-pay ... --request TEXT           pay a request with your notes, one stamp for each\n"
                 "  cash-give ... --amount D [--with-stamp]   hand over a note as a text (offline payment)\n"
                 "  cash-take ... --note TEXT [--stamp-note TEXT]   make a note you were handed your own\n"
                 "  cash-redeem ... --amount D [--count N] [--to ADDR]   turn notes back into primes\n"
                 "  cash-claim ... [--to ADDR] [--note TEXT] [--text]   claim your notes of a kind closed for good\n"
                 "  cash-seal ... --claims TEXT   send someone else's sealed claims for them (you pay the fee)\n"
                 "  puzzle-solve --network ID --connect HOST:PORT[,HOST:PORT] [--query PATH] --key FILE --puzzle ID --answer X\n"
                 "                                        commit to x (with the puzzle's deposit), then reveal it;\n"
                 "                                        the earliest commit with a valid reveal wins [--yes]\n"
                 "                                        as the ring's payee, name the next payee\n"
                 "  banks (M3; a deposit is a send to the bank's deposit address):\n"
                 "  bank-found --network ID --connect HOST:PORT --key FILE --founders YOU:X[,ADDR:X...]\n"
                 "           --deposit ADDR[,ADDR] --operations ADDR[,ADDR] [--name N] --out FILE [--fee X] [--yes]\n"
                 "                                        found a bank; X is a founder's share, the capital is sent to the\n"
                 "                                        operations address first; every founder and role address co-signs FILE\n"
                 "  bank-cosign --network ID --connect HOST:PORT --key FILE --file FILE [--yes]\n"
                 "                                        sign a founding; the last co-signer sends it\n"
                 "  bank-redeem --network ID --connect HOST:PORT --key FILE --bank ID --amount X [--to PAYEE] [--yes]\n"
                 "                                        turn in deposits; the bank pays PAYEE (default you) in primes\n"
                 "  bank-settle --network ID --connect HOST:PORT --query PATH --key OPS --bank ID --redemption ID [--yes]\n"
                 "  bank-reserve --network ID --connect HOST:PORT --key OPS --bank ID --amount X [--yes]\n"
                 "  bank-release --network ID --connect HOST:PORT --key OPS --bank ID --amount X [--asset P] [--yes]\n"
                 "                                        take primes out of the reserve, down to parameter 62 of deposits\n"
                 "  bank-service --network ID --connect HOST:PORT --key OPS --bank ID (--endpoint HOST:PORT --service-key FILE | --none) [--yes]\n"
                 "                                        where the bank's service answers, and the key that signs its answers\n"
                 "  bank-rate --network ID --connect HOST:PORT --key OPS --bank ID --rate PCT [--yes]\n"
                 "                                        set the yearly deposit rate; a cut applies after parameter 61 blocks\n"
                 "  fed-borrow --network ID --connect HOST:PORT --key OPS --bank ID --notes ID[,ID] --amount X [--yes]\n"
                 "                                        borrow from the Fed fund against notes you hold (the discount window)\n"
                 "  fed-repay --network ID --connect HOST:PORT --query PATH --key OPS --bank ID --loan ID [--yes]\n"
                 "  FX desk (BTC, USDT on Tron; --side is the customer's: buy or sell the currency):\n"
                 "  bank-hello --network ID --query PATH --bank ID      check the bank's service against its record\n"
                 "  bank-prices --network ID --query PATH --bank ID     the bank's signed buy and sell prices\n"
                 "  fx-request --network ID --query PATH --bank ID --currency BTC|USDT --side buy|sell (--primes X | --amount N)\n"
                 "           --out FILE                    a signed quote from the bank's service, kept in FILE\n"
                 "  fx-order --network ID --query PATH --quote FILE (--to ADDR | --key FILE) --refund-address ADDR [--out FILE]\n"
                 "                                        sell to the bank: where and how much to pay, and by when\n"
                 "  fx-status --network ID --query PATH --bank ID --order ID   the order's state, signed by the bank\n"
                 "  fx-quote --network ID --key OPS --bank ID --currency BTC|USDT --side buy|sell --primes X --amount N\n"
                 "           --until HEIGHT --out FILE        (the bank) sign a quote; --amount in whole coins (0.0002 = 20,000 sat)\n"
                 "  fx-buy --network ID --connect HOST:PORT --query PATH --key FILE --quote FILE [--receive-address ADDR] [--out FILE] [--yes]\n"
                 "                                        (customer) lock the quoted primes; the bank pays the currency\n"
                 "  fx-pay --network ID --connect HOST:PORT --key OPS --quote FILE --to ADDR --other-tx TXID [--order ID] [--yes]\n"
                 "                                        (the bank) pay primes for currency the customer sent (TXID); the\n"
                 "                                        chain takes them from the operations addresses; --order: the\n"
                 "                                        desk's order, whose deadline held the price\n"
                 "  fx-fill --network ID --connect HOST:PORT --key OPS --bank ID --trade ID --other-tx TXID [--yes]\n"
                 "  fx-refund --network ID --connect HOST:PORT --key OPS --bank ID --trade ID [--yes]\n"
                 "  fx-dispute --network ID --connect HOST:PORT --key FILE --quote FILE [--trade ID | --other-tx TXID] [--yes]\n"
                 "  fx-orders --query PATH --network ID --bank ID [--json]\n"
                 "                                        a bank's open FX trades, its positions and the valuation prices\n"
                 "  banks --query PATH --network ID [--bank ID] [--key FILE | --address A] [--after ID] [--json]\n"
                 "                                        banks, your deposits, pending redemptions\n"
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

// --connect takes one validator, or several separated by commas (light mode asks two and compares);
// submissions go to the first.
std::vector<std::string> connectList() {
    std::vector<std::string> out;
    std::string item;
    for (const char ch : opt("connect") + ",") {
        if (ch != ',') { item += ch; continue; }
        if (!item.empty()) out.push_back(item);
        item.clear();
    }
    return out;
}

bool connectTo(const std::string& where, Connection& conn, std::string& error) {
    Endpoint e;
    if (!parseEndpoint(where, e, error)) return false;
    return conn.open(e, opt("bind"), 5, error);
}

// Every validator listed (--connect A,B,C, or `connect` in wallet.conf): the first that answers, and the
// next ones after a stall (Connection::openAny).
bool connect(Connection& conn, std::string& error) {
    std::vector<Endpoint> list;
    for (const auto& where : connectList()) {
        Endpoint e;
        if (!parseEndpoint(where, e, error)) return false;
        list.push_back(e);
    }
    if (list.empty()) return connectTo(std::string(), conn, error);
    return conn.openAny(list, opt("bind"), 5, error);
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

// The main-chain total and the number of assets of an account (ring holdings counted apart).
Amount mainTotal(const wire::Account& a, std::size_t& assets) {
    Amount t;
    assets = 0;
    for (const auto& h : a.holdings)
        if (h.ring == 0 && h.amount != Amount(0)) {
            t = *t.add(h.amount);
            ++assets;
        }
    return t;
}

// balance: one address (--address, else the key's); with --all also every watched address of
// wallet.conf, each with its total, then the total of all of them.
int balance() {
    std::string error;
    std::vector<Address> who;
    if (!opt("address").empty()) who.push_back(opt("address"));
    else if (!opt("key").empty()) {
        Bytes pub;
        if (!readPublicKey(opt("key"), pub, error)) { std::cerr << "balance: " << error << "\n"; return 1; }
        who.push_back(addressOfKey(pub));
    }
    if (flag("all"))
        for (const auto& w : watchedAddresses())
            if (std::find(who.begin(), who.end(), w) == who.end()) who.push_back(w);
    if (who.empty()) return usage();
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "balance: " << error << "\n"; return 2; }
    Amount grand;
    for (std::size_t i = 0; i < who.size(); ++i) {
        const auto a = conn.account(who[i], 10, error);
        if (!a) { std::cerr << "balance: " << error << "\n"; return 2; }
        if (i) std::cout << "\n";
        print(*a);
        std::size_t n = 0;
        const Amount t = mainTotal(*a, n);
        std::cout << "total: " << primeText(t) << " P in " << n << " prime(s)" << (i ? " (watched)" : "") << "\n";
        // Ring primes are in the same unit (rings design R11): one line per ring, then everything together.
        std::map<std::uint64_t, std::pair<Amount, std::size_t>> rings;
        for (const auto& h : a->holdings)
            if (h.ring != 0 && h.amount != Amount(0)) {
                auto& [sum, count] = rings[h.ring];
                sum = *sum.add(h.amount);
                ++count;
            }
        Amount all = t;
        for (const auto& [ring, v] : rings) {
            std::cout << "ring " << ring << ": " << primeText(v.first) << " P in " << v.second << " ring prime(s)\n";
            all = *all.add(v.first);
        }
        if (!rings.empty()) std::cout << "total with rings: " << primeText(all) << " P\n";
        grand = *grand.add(all);
    }
    if (flag("all") && who.size() > 1) std::cout << "\nall " << who.size() << " addresses: " << primeText(grand) << " P\n";
    return 0;
}

// watch: keep watch-only addresses in wallet.conf (`watch = A` lines). They need no key on the machine:
// balance --all, history, rewards and tx take them with --address; transfers need the key, so they refuse.
int watch() {
    std::string error;
    const std::string path = walletConfPath();
    if (path.empty()) { std::cerr << "watch: no HOME and no PRIMECHAIN_NEXT_WALLET_CONF\n"; return 64; }
    std::string text;
    readTextFile(path, text, error);  // a missing file is an empty one
    error.clear();
    const std::string add = opt("address"), remove = opt("remove");
    if (add.empty() && remove.empty()) {
        const auto list = watchedAddresses();
        if (list.empty()) std::cout << "no watched addresses (" << path << ")\n";
        for (const auto& a : list) std::cout << a << "\n";
        return 0;
    }
    const std::string target = add.empty() ? remove : add;
    if (!isUserAddress(target)) { std::cerr << "watch: not an address: " << target << "\n"; return 64; }
    const auto list = watchedAddresses();
    const bool present = std::find(list.begin(), list.end(), target) != list.end();
    if (!add.empty()) {
        if (present) { std::cout << "already watched: " << target << "\n"; return 0; }
        if (!text.empty() && text.back() != '\n') text += "\n";
        text += "watch = " + target + "\n";
    } else {
        if (!present) { std::cerr << "watch: not watched: " << target << "\n"; return 1; }
        std::istringstream in(text);
        std::string line, kept;
        while (std::getline(in, line)) {
            std::string bare = line;
            bare.erase(std::remove_if(bare.begin(), bare.end(), [](unsigned char c) { return std::isspace(c); }), bare.end());
            if (bare == "watch=" + target) continue;
            kept += line + "\n";
        }
        text = kept;
    }
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
    if (!replaceFile(path, text, 0600, error)) { std::cerr << "watch: " << error << "\n"; return 1; }
    std::cout << (add.empty() ? "no longer watched: " : "watching: ") << target << "\n";
    return 0;
}

// ---------------------------------------------------------------- T1b: paying from a mix of primes

// The planner moved to the shared library on 2027-01-01 so the phone plans a payment the same way
// (primechain_next/payment_plan.hpp, docs/phone-app.md). The wallet keeps its own short names for
// it, so everything below reads as it did.
using Line = PaymentLine;
using Planned = PlannedTransfer;

// A coin as the wallet writes it: p61 on the main chain, r1/61/0 (ring, prime, index) in a ring.
std::string coinText(const AssetId& x) {
    return x.isMain() ? "p" + x.q.get_str() : "r" + std::to_string(x.ring) + "/" + x.q.get_str() + "/" + std::to_string(x.i);
}

// The coins a payment may spend: --ring N, or else main-chain coins first and then ring coins. --asset P
// alone still means the main-chain prime P, as it always did.
CoinChoice coinChoice() {
    if (!opt("ring").empty()) return CoinChoice{number("ring", 0)};
    return opt("asset").empty() ? CoinChoice::mainThenRings() : CoinChoice{};
}

void printPlan(const std::vector<Planned>& p, std::ostream& os) {
    for (const auto& x : p) {
        Amount total;
        std::map<Integer, Amount> by;
        std::map<std::uint64_t, std::pair<Amount, std::set<AssetId>>> rings;  // ring coins are small and many: counted
        for (const auto& o : x.t.outputs) {
            total = *total.add(o.amount);
            if (o.ring == 0) {
                by[o.asset] = *by[o.asset].add(o.amount);
                continue;
            }
            auto& [sum, which] = rings[o.ring];
            sum = *sum.add(o.amount);
            which.insert(AssetId{o.ring, o.asset, o.index});
        }
        os << "  nonce " << x.t.nonce << ": " << x.t.outputs.size() << " outputs, " << primeText(total) << " P from";
        for (const auto& [asset, amount] : by) os << " p" << asset.get_str() << " (" << primeText(amount) << ")";
        for (const auto& [ring, v] : rings)
            os << " " << v.second.size() << " ring " << ring << " coin" << (v.second.size() == 1 ? "" : "s") << " (" << primeText(v.first) << ")";
        os << ", fee " << x.t.fee.str() << "u from " << coinText(AssetId{x.t.fee_ring, x.t.fee_asset, x.t.fee_index}) << "\n";
    }
}

// The wallet's record of what it sent (t1b-commands.md, "sent.log"): next to the key, mode 0600, one
// line per transfer: "tx HASH NONCE TIME TO AMOUNT ASSET", and for send-many "line BATCH N HASH". One log per
// network (bank drill 2026-12-15: a nonce held by an older testnet's log left a gap): KEY.NETWORK.sent.log.
std::string sentLogPath() { return opt("network").empty() ? opt("key") + ".sent.log" : opt("key") + "." + opt("network") + ".sent.log"; }

struct SentLog {
    struct Tx { std::string hash; std::uint64_t nonce{0}; bool forgotten{false}; };
    // "spend HASH SIGNER NONCE ASSET:AMOUNTu ...": the coins a sent transaction takes from this wallet's
    // holdings. ASSET is the prime, or RING/PRIME/INDEX for a ring coin. SIGNER's nonce orders it: the coins are held until SIGNER's chain nonce reaches NONCE
    // (included, or the nonce used by another transaction) or the hash is forgotten.
    struct Spend { std::string hash; Address signer; std::uint64_t nonce{0}; std::map<AssetId, Amount> coins; };
    std::vector<Tx> txs;
    std::vector<Spend> spends;
    std::set<std::string> forgotten;
    std::map<std::pair<std::string, std::size_t>, std::vector<std::string>> lines;  // (batch, line) -> every tx that carried it
    std::map<std::string, std::string> files;                          // file path -> batch
};

// "61" or "1/61/0", as spendLine writes them.
bool coinFromLog(const std::string& text, AssetId& out) {
    const auto digits = [](const std::string& s, std::size_t most) {
        return !s.empty() && s.size() <= most && s.find_first_not_of("0123456789") == std::string::npos;
    };
    const auto a = text.find('/'), b = a == std::string::npos ? a : text.find('/', a + 1);
    if (a == std::string::npos) {
        if (!digits(text, text.size())) return false;
        out = AssetId::main(Integer(text));
        return true;
    }
    if (b == std::string::npos) return false;
    const std::string ring = text.substr(0, a), q = text.substr(a + 1, b - a - 1), i = text.substr(b + 1);
    if (!digits(ring, 18) || !digits(q, q.size()) || !digits(i, 9)) return false;
    out = AssetId{std::stoull(ring), Integer(q), static_cast<std::uint32_t>(std::stoul(i))};
    return true;
}

SentLog readSentLog() {
    SentLog log;
    std::ifstream in(sentLogPath());
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream ls(line);
        std::string kind;
        ls >> kind;
        if (kind == "tx") {
            SentLog::Tx t;
            ls >> t.hash >> t.nonce;
            log.txs.push_back(t);
        } else if (kind == "line") {
            std::string batch, hash;
            std::size_t n = 0;
            ls >> batch >> n >> hash;
            log.lines[{batch, n}].push_back(hash);
        } else if (kind == "file") {
            std::string batch, path;
            ls >> batch;
            std::getline(ls >> std::ws, path);
            log.files[path] = batch;
        } else if (kind == "spend") {
            SentLog::Spend sp;
            ls >> sp.hash >> sp.signer >> sp.nonce;
            std::string coin;
            while (ls >> coin) {
                const auto colon = coin.find(':');
                Amount x;
                std::string ignored;
                if (colon == std::string::npos || !parseAmount(coin.substr(colon + 1), x, ignored)) continue;
                AssetId asset;
                if (!coinFromLog(coin.substr(0, colon), asset)) continue;
                sp.coins[asset] = *sp.coins[asset].add(x);
            }
            log.spends.push_back(std::move(sp));
        } else if (kind == "forget") {
            std::string hash;
            ls >> hash;
            log.forgotten.insert(hash);
            for (auto& t : log.txs)
                if (t.hash == hash) t.forgotten = true;
        }
    }
    return log;
}

bool appendSentLog(const std::string& text, std::string& error) {
    const std::string path = sentLogPath();
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) { error = "cannot write " + path + ": " + std::strerror(errno); return false; }
    const bool ok = ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()) && ::fsync(fd) == 0;
    ::close(fd);
    if (!ok) error = "cannot write " + path;
    return ok;
}

// The fee option, for each piece (2026-12-27): --fee X, or else 0 here and the chain's least fee (rateOf).
bool feeArg(Amount& rate, std::string& error) {
    rate = Amount(0);
    if (opt("fee").empty()) return true;
    if (!parseAmount(opt("fee"), rate, error)) return false;
    if (rate == Amount(0)) { error = "the fee must be at least 1u"; return false; }
    return true;
}
// What to pay for each piece: the option, or the least fee in force (parameter 5), which comes with the account.
Amount rateOf(const Amount& option, const wire::Account& a) {
    return option != Amount(0) ? option : Amount(std::max<std::uint64_t>(1, a.piece_fee));
}

std::string txHash(const Transfer& t) { return hex(sha3(encode(t))); }

// Included (its height), pending, or an error, from the follower's index. `refusal`: set to the reason when
// it was included as refused (bank drill fix 1: it paid its fee and used its nonce, nothing else).
enum class Seen { Included, Unknown, NoFollower };
Seen lookup(const std::string& hash, std::uint64_t& height, std::string& error, std::optional<std::string>* refusal = nullptr) {
    Hash256 h{};
    Bytes raw;
    if (!unhex(hash, raw) || raw.size() != 32) { error = "not a transaction hash: " + hash; return Seen::NoFollower; }
    std::copy(raw.begin(), raw.end(), h.begin());
    bool refused = false;
    const auto a = ask(opt("query"), opt("network"), query::ItemRequest{h}, error, refused);
    if (a && std::holds_alternative<query::ItemAnswer>(*a)) {
        const auto& it = std::get<query::ItemAnswer>(*a);
        height = it.height;
        if (refusal) *refusal = it.refused ? std::optional<std::string>(it.reason) : std::nullopt;
        return Seen::Included;
    }
    if (a) {
        error = "the follower answered with the wrong type";
        return Seen::NoFollower;
    }
    return refused ? Seen::Unknown : Seen::NoFollower;
}

// The nonces for the next `count` transfers: the lowest above the chain's nonce that no transfer of this
// wallet still waiting holds. A forgotten transfer's nonce is reused first, so a forgotten transfer and
// its replacement can never both land (t1b-commands.md, `pending --forget`).
std::vector<std::uint64_t> freeNonces(const wire::Account& a, const SentLog& log, std::size_t count) {
    std::set<std::uint64_t> held;
    for (const auto& t : log.txs)
        if (!t.forgotten && t.nonce > a.nonce) held.insert(t.nonce);
    std::vector<std::uint64_t> out;
    for (std::uint64_t n = a.nonce + 1; out.size() < count; ++n)
        if (!held.count(n)) out.push_back(n);
    return out;
}

// The sent-log line that holds `coins` for a transaction signed by `signer` with `nonce`.
std::string spendLine(const std::string& hash, const Address& signer, std::uint64_t nonce, const std::map<AssetId, Amount>& coins) {
    std::ostringstream os;
    os << "spend " << hash << " " << signer << " " << nonce;
    for (const auto& [asset, x] : coins)
        if (x != Amount(0)) {
            os << " ";
            if (asset.isMain()) os << asset.q.get_str();
            else os << asset.ring << "/" << asset.q.get_str() << "/" << asset.i;
            os << ":" << x.str() << "u";
        }
    os << "\n";
    return os.str();
}

std::map<AssetId, Amount> coinsOf(const std::vector<NoteMoney>& money, const Integer& fee_asset, const Amount& fee) {
    std::map<AssetId, Amount> c;  // notes, banks and cash move main-chain coins only
    auto add = [&](const Integer& q, const Amount& x) { Amount& sum = c[AssetId::main(q)]; sum = *sum.add(x); };
    for (const auto& m : money) add(m.asset, m.amount);
    if (fee != Amount(0)) add(fee_asset, fee);
    return c;
}

// The spends of this wallet still waiting: not forgotten, and their signer's chain nonce below theirs.
// The wallet's own nonce comes from `me`; another signer's (a co-signed note) is asked for, and if the
// answer does not come the coins stay held.
std::vector<SentLog::Spend> waitingSpends(const SentLog& log, const wire::Account& me, Connection& conn) {
    std::map<Address, std::uint64_t> nonces{{me.address, me.nonce}};
    std::vector<SentLog::Spend> out;
    for (const auto& sp : log.spends) {
        if (log.forgotten.count(sp.hash)) continue;
        auto it = nonces.find(sp.signer);
        if (it == nonces.end()) {
            std::string error;
            const auto a = conn.account(sp.signer, 10, error);
            it = nonces.emplace(sp.signer, a ? a->nonce : 0).first;
        }
        if (it->second < sp.nonce) out.push_back(sp);
    }
    return out;
}

// Your account with the coins of waiting transactions taken out of its holdings, so that two
// transactions sent before either is included never plan the same coins (2026-12-13 drill).
std::optional<wire::Account> spendableAccount(Connection& conn, const Address& me, std::string& error) {
    auto a = conn.account(me, 10, error);
    if (!a) return a;
    std::map<AssetId, Amount> held;
    std::size_t n = 0;
    for (const auto& sp : waitingSpends(readSentLog(), *a, conn)) {
        ++n;
        for (const auto& [asset, x] : sp.coins) held[asset] = *held[asset].add(x);
    }
    Amount total;
    for (auto& h : a->holdings) {
        const auto it = held.find(AssetId{h.ring, h.asset, h.index});
        if (it == held.end()) continue;
        const Amount take = h.amount < it->second ? h.amount : it->second;
        h.amount = *h.amount.sub(take);
        total = *total.add(take);
    }
    if (total != Amount(0))
        std::cerr << primeText(total) << " P held for " << n << " transaction(s) not yet included (see `pending`)\n";
    return a;
}

bool confirm(const std::string& what) {
    if (flag("yes")) return true;
    if (!::isatty(STDIN_FILENO)) {
        std::cerr << what << ": nothing sent; add --yes to send without asking\n";
        return false;
    }
    std::cerr << "send? [y/N] " << std::flush;
    std::string answer;
    std::getline(std::cin, answer);
    return answer == "y" || answer == "Y" || answer == "yes";
}

// Signs, submits and records each planned transfer; stops at the first refusal.
int sendPlan(std::vector<Planned>& plan, const KeyPair& k, bool key_registered, Connection& conn, const std::string& batch,
             const std::string& what, std::map<std::size_t, std::string>* status = nullptr) {
    auto mark = [&](const Planned& p, const std::string& st) {
        if (status)
            for (auto n : p.lines) (*status)[n] = st;
    };
    std::string error;
    for (auto& p : plan) {
        if (!key_registered) p.t.public_key = k.public_key;
        auto sig = signWithKey(k.secret_key, transferSigningPayload(p.t), error);
        if (!sig) { std::cerr << what << ": " << error << "\n"; return 1; }
        p.t.signature = *sig;
        const std::string hash = txHash(p.t);
        // Recorded before it is sent, so a crash cannot lose a transfer that went out.
        std::ostringstream rec;
        Amount total;
        for (const auto& o : p.t.outputs) total = *total.add(o.amount);
        rec << "tx " << hash << " " << p.t.nonce << " " << static_cast<std::uint64_t>(std::time(nullptr)) << " "
            << (p.t.outputs.size() == 1 ? p.t.outputs[0].receiver : std::to_string(p.t.outputs.size()) + "-outputs") << " "
            << total.str() << " " << p.t.fee_asset.get_str() << "\n";
        for (auto n : p.lines)
            if (n) rec << "line " << batch << " " << n << " " << hash << "\n";
        std::map<AssetId, Amount> coins;
        for (const auto& in : p.t.inputs) coins[AssetId{in.ring, in.asset, in.index}] = in.amount;  // one input per coin
        rec << spendLine(hash, p.t.sender, p.t.nonce, coins);
        if (!appendSentLog(rec.str(), error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        const auto r = conn.submit(p.t, 10, error);
        if (!r) {  // it may or may not have reached the validator: kept as pending (see `pending`)
            mark(p, "pending " + hash + " (no answer from the validator)");
            std::cerr << what << ": " << error << "\n";
            return 1;
        }
        std::cout << "nonce " << p.t.nonce << " " << hash << ": " << resultName(r->code)
                  << (r->reason.empty() ? "" : " (" + r->reason + ")") << std::endl;
        if (r->code != wire::ResultCode::Accepted) {
            appendSentLog("forget " + hash + "\n", error);  // refused: never on chain, its nonce is free again
            mark(p, std::string("refused (") + resultName(r->code) + (r->reason.empty() ? "" : ": " + r->reason) + ")");
            return 1;
        }
        mark(p, "pending " + hash);
    }
    return 0;
}

int transfer() {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "transfer: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    const std::string to = opt("to");
    Amount amount, fee;
    if (to.empty() || !parseAmount(opt("amount"), amount, error) || amount == Amount(0) ||
        !feeArg(fee, error)) {
        if (!error.empty()) std::cerr << "transfer: " << error << "\n";
        return usage();
    }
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
    if (!connect(conn, error)) { std::cerr << "transfer: " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << "transfer: " << error << "\n"; return 2; }
    const SentLog log = readSentLog();
    auto p = planPayment(a->holdings, {Line{to, amount, 0}}, rateOf(fee, *a), 1000, number("max-inputs", 256), freeNonces(*a, log, 1), me, opt("asset"),
                  opt("network"), error, 0, coinChoice());
    if (p.empty()) { std::cerr << "transfer: " << error << "\n"; return 1; }
    for (auto& x : p) x.t.memo.assign(memo.begin(), memo.end());
    std::cout << "transfer " << primeText(amount) << " P to " << to << ":\n";
    printPlan(p, std::cout);
    if (!confirm("transfer")) return 1;
    if (sendPlan(p, k, a->key_registered, conn, "", "transfer") != 0) return 1;
    if (opt("wait").empty()) return 0;
    const std::uint64_t last = p.back().t.nonce;
    const double until = seconds() + std::strtod(opt("wait").c_str(), nullptr);
    while (seconds() < until) {
        const auto now = conn.account(me, 10, error);
        if (!now) { std::cerr << "transfer: " << error << "\n"; return 2; }
        if (now->nonce >= last) {
            std::cout << "included by height " << now->height << std::endl;
            return 0;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    std::cerr << "transfer: not included within --wait\n";
    return 1;
}

// bulk-send (v1's name): pay one receiver from any mix of primes; shows the plan, sends with --execute.
int bulkSend() {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "bulk-send: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    Amount amount, fee;
    if (opt("to").empty() || !parseAmount(opt("amount"), amount, error) ||
        !feeArg(fee, error)) {
        if (!error.empty()) std::cerr << "bulk-send: " << error << "\n";
        return usage();
    }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "bulk-send: " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << "bulk-send: " << error << "\n"; return 2; }
    auto p = planPayment(a->holdings, {Line{opt("to"), amount, 0}}, rateOf(fee, *a), 1000, number("max-inputs", 256), freeNonces(*a, readSentLog(), 1), me,
                  "", opt("network"), error, 0, coinChoice());
    if (p.empty()) { std::cerr << "bulk-send: " << error << "\n"; return 1; }
    std::cout << "bulk-send " << primeText(amount) << " P to " << opt("to") << " in " << p.size() << " transfer(s):\n";
    printPlan(p, std::cout);
    if (!flag("execute")) { std::cout << "(plan only; add --execute to send)\n"; return 0; }
    return sendPlan(p, k, a->key_registered, conn, "", "bulk-send");
}

// send-many: one address,amount per line (# comments); a batch ID per file content; lines already sent
// (included or waiting) are skipped on a rerun; a report is written next to the file.
int sendMany() {
    std::string error;
    const std::string file = opt("file");
    std::string text;
    if (file.empty() || !readTextFile(file, text, error)) { std::cerr << "send-many: " << (error.empty() ? "no --file" : error) << "\n"; return 64; }
    const std::string batch = hex(sha3(Bytes(text.begin(), text.end()))).substr(0, 16);
    std::vector<Line> lines;
    std::set<std::string> seen;
    Amount total;
    {
        std::istringstream in(text);
        std::string raw;
        std::size_t n = 0;
        while (std::getline(in, raw)) {
            ++n;
            const auto hash = raw.find('#');
            if (hash != std::string::npos) raw.resize(hash);
            raw.erase(std::remove_if(raw.begin(), raw.end(), [](unsigned char c) { return std::isspace(c); }), raw.end());
            if (raw.empty()) continue;
            const auto comma = raw.find(',');
            Line l;
            l.number = n;
            if (comma == std::string::npos || !isUserAddress(l.to = raw.substr(0, comma)) ||
                !parseAmount(raw.substr(comma + 1), l.amount, error) || l.amount == Amount(0)) {
                std::cerr << "send-many: line " << n << ": " << (error.empty() ? "expected address,amount with a valid address" : error) << "\n";
                return 1;
            }
            if (!seen.insert(raw).second) { std::cerr << "send-many: line " << n << " repeats an earlier line\n"; return 1; }
            total = *total.add(l.amount);
            lines.push_back(l);
        }
    }
    if (lines.empty()) { std::cerr << "send-many: no payments in " << file << "\n"; return 1; }
    if (opt("memo").size() > kMaxMemoBytes) {
        std::cerr << "send-many: the memo is " << opt("memo").size() << " bytes; at most " << kMaxMemoBytes << " (and parameter 80)\n";
        return 1;
    }
    if (!opt("memo").empty()) std::cerr << "send-many: warning: the memo is public and permanent; anyone can read it in the chain\n";
    SentLog log = readSentLog();
    const std::string abs = std::filesystem::absolute(file).string();
    if (log.files.count(abs) && log.files.at(abs) != batch && !flag("new-batch")) {
        std::cerr << "send-many: " << file << " changed since batch " << log.files.at(abs)
                  << " was sent from it; check it, then rerun with --new-batch\n";
        return 1;
    }
    // A line is paid if any transfer that carried it is included; skipped while one is still waiting;
    // sent again only if every transfer that carried it was forgotten and none is included. That last
    // check needs the follower, caught up with the validator (below), so a forgotten transfer that did
    // land is never paid again.
    std::vector<Line> todo;
    std::map<std::size_t, std::string> status;
    bool resend = false;
    for (const auto& l : lines) {
        const auto it = log.lines.find({batch, l.number});
        if (it == log.lines.end()) { todo.push_back(l); continue; }
        std::string waiting, paid;
        bool all_forgotten = true;
        for (const auto& hash : it->second) {
            const bool forgotten = std::any_of(log.txs.begin(), log.txs.end(), [&](const auto& t) { return t.hash == hash && t.forgotten; });
            if (!forgotten) { all_forgotten = false; waiting = hash; }
            if (opt("query").empty()) continue;
            std::uint64_t height = 0;
            const Seen seen = lookup(hash, height, error);
            if (seen == Seen::NoFollower) { std::cerr << "send-many: " << error << "\n"; return 2; }
            if (seen == Seen::Included) paid = "paid h " + std::to_string(height) + " " + hash;
        }
        if (!paid.empty()) status[l.number] = paid;
        else if (!all_forgotten) status[l.number] = "pending " + waiting;
        else {
            if (opt("query").empty()) {
                std::cerr << "send-many: line " << l.number << " was sent in a transfer since forgotten; --query PATH is needed to"
                          << " check the chain before sending it again\n";
                return 64;
            }
            resend = true;
            todo.push_back(l);
        }
    }
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "send-many: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    Amount fee;
    if (!feeArg(fee, error)) { std::cerr << "send-many: " << error << "\n"; return 64; }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "send-many: " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << "send-many: " << error << "\n"; return 2; }
    if (resend) {  // the follower must have indexed every block the validator's nonce counts
        bool refused = false;
        const auto st = ask(opt("query"), opt("network"), query::StatusRequest{}, error, refused);
        const auto* sa = st ? std::get_if<query::StatusAnswer>(&*st) : nullptr;
        if (!sa || sa->index_height < a->height) {
            std::cerr << "send-many: the follower's index (height " << (sa ? std::to_string(sa->index_height) : "?")
                      << ") is behind the validator (" << a->height << "); wait for it before sending forgotten lines again\n";
            return 2;
        }
    }
    std::vector<Planned> p;
    int rc = 0;
    if (!todo.empty()) {
        p = planPayment(a->holdings, todo, rateOf(fee, *a), number("max-outputs", 100), number("max-inputs", 256), freeNonces(*a, log, todo.size()), me, opt("asset"),
                 opt("network"), error, 0, coinChoice());
        if (p.empty()) { std::cerr << "send-many: " << error << "\n"; return 1; }
        const std::string memo = opt("memo");  // the same memo on every transfer of the run
        for (auto& x : p) x.t.memo.assign(memo.begin(), memo.end());
    }
    std::cout << "send-many " << file << " (batch " << batch << "): " << lines.size() << " lines, " << primeText(total) << " P; "
              << status.size() << " already sent, " << todo.size() << " to send in " << p.size() << " transfer(s)\n";
    for (const auto& [n, st] : status) std::cout << "  skip line " << n << ": " << st << "\n";
    printPlan(p, std::cout);
    if (flag("dry-run") || p.empty()) {
        if (flag("dry-run")) std::cout << "(dry run: nothing sent)\n";
    } else {
        if (!confirm("send-many")) return 1;
        if (!log.files.count(abs) || log.files.at(abs) != batch) appendSentLog("file " + batch + " " + abs + "\n", error);
        rc = sendPlan(p, k, a->key_registered, conn, batch, "send-many", &status);
    }
    // The report: every line, paid (height, hash), pending or not sent.
    std::ostringstream rep;
    rep << "# batch " << batch << " of " << file << "\n";
    for (const auto& l : lines)
        rep << l.number << " " << l.to << " " << primeText(l.amount) << " "
            << (status.count(l.number) ? status.at(l.number) : std::string("not-sent")) << "\n";
    if (!replaceFile(file + ".report", rep.str(), 0600, error)) std::cerr << "send-many: " << error << "\n";
    return rc;
}

// ---------------------------------------------------------------- T1b: reading history from the follower

std::string isoDay(std::uint64_t unix) {
    if (!unix) return "(no local time)     ";
    const std::time_t t = static_cast<std::time_t>(unix);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return b;
}

std::uint64_t parseDate(const std::string& d) {  // YYYY-MM-DD, UTC
    std::tm tm{};
    if (d.empty() || !strptime(d.c_str(), "%Y-%m-%d", &tm)) return 0;
    return static_cast<std::uint64_t>(timegm(&tm));
}

Address addressArg(std::string& error) {
    if (!opt("address").empty()) return opt("address");
    Bytes pub;
    if (!readPublicKey(opt("key"), pub, error)) return {};
    return addressOfKey(pub);
}

std::string jsonText(const std::string& s) { return jsonString(s); }

// History labels (2026-12-26): "sent", or "sent (fx-trade)" when the follower names a cause.
std::string eventText(const query::Event& e) {
    const std::string kind = query::eventKindName(e.kind);
    return e.cause == MoneyCause::None ? kind : kind + " (" + moneyCauseName(e.cause) + ")";
}

int history() {
    std::string error;
    const Address who = addressArg(error);
    if (who.empty()) { std::cerr << "history: " << error << "\n"; return 64; }
    query::HistoryRequest r;
    r.address = who;
    if (!opt("asset").empty()) r.asset = query::Asset{0, Integer(opt("asset")), 0};
    r.page = number("page", 0);
    r.before = number("before", 0);
    bool refused = false;
    const auto a = ask(opt("query"), opt("network"), r, error, refused);
    if (!a || !std::holds_alternative<query::HistoryAnswer>(*a)) {
        std::cerr << "history: " << (a ? "the follower answered with the wrong type" : error) << "\n";
        return refused ? 1 : 2;
    }
    const auto& h = std::get<query::HistoryAnswer>(*a);
    std::map<std::uint64_t, std::uint64_t> times;  // height -> local time, from the follower's block summaries
    const std::uint64_t since = parseDate(opt("since"));
    for (const auto& e : h.entries) {
        if (times.count(e.event.height)) continue;
        query::BlockRequest b;
        b.height = e.event.height;
        const auto ba = ask(opt("query"), opt("network"), b, error, refused);
        const auto* bs = ba ? std::get_if<query::BlockAnswer>(&*ba) : nullptr;
        times[e.event.height] = bs ? bs->summary.local_time : 0;
    }
    for (const auto& e : h.entries) {
        const std::uint64_t t = times[e.event.height];
        if (since && t && t < since) continue;
        const std::string sign = e.event.negative ? "-" : "+";
        if (flag("json")) {
            std::cout << "{\"height\":" << e.event.height << ",\"local_time\":" << t << ",\"kind\":"
                      << jsonText(query::eventKindName(e.event.kind))
                      << (e.event.cause == MoneyCause::None ? "" : ",\"cause\":" + jsonText(moneyCauseName(e.event.cause)))
                      << ",\"asset\":" << jsonText(query::assetText(e.event.asset))
                      << ",\"amount\":\"" << sign << e.event.amount.str() << "\",\"balance\":\"" << e.balance.str() << "\""
                      << (e.event.ref == query::RefKind::Item ? ",\"item\":\"" + hex(e.event.item) + "\"" : "")
                      << (e.memo.empty() ? "" : ",\"memo\":" + jsonText(std::string(e.memo.begin(), e.memo.end()))) << "}\n";
            continue;
        }
        std::cout << isoDay(t) << "  h " << e.event.height << "  " << eventText(e.event) << "  " << sign
                  << primeText(e.event.amount) << " " << query::assetText(e.event.asset);
        if (!e.memo.empty()) std::cout << "  memo \"" << std::string(e.memo.begin(), e.memo.end()) << "\"";
        std::cout << "  bal " << primeText(e.balance) << "\n";
    }
    if (h.more && !flag("json"))
        std::cout << "(older entries: --before " << h.next_before << ")\n";
    if (!flag("json")) std::cout << "(times are the follower's local clock when it applied each block: approximate)\n";
    return 0;
}

int tx() {
    std::string error;
    const std::string hash = opt("hash");
    std::uint64_t height = 0;
    const Seen s = lookup(hash, height, error);
    if (s == Seen::Included) {
        Hash256 h{};
        Bytes raw;
        unhex(hash, raw);
        std::copy(raw.begin(), raw.end(), h.begin());
        bool refused = false;
        const auto a = ask(opt("query"), opt("network"), query::ItemRequest{h}, error, refused);
        if (!a || !std::holds_alternative<query::ItemAnswer>(*a)) {
            std::cerr << "tx: " << (a ? "the follower answered with the wrong type" : error) << "\n";
            return 2;
        }
        const auto& it = std::get<query::ItemAnswer>(*a);
        if (flag("json")) {
            std::cout << "{\"hash\":\"" << hash << "\",\"state\":\"" << (it.refused ? "refused" : "included") << "\",\"height\":" << it.height
                      << ",\"position\":" << it.position << ",\"kind\":" << jsonText(query::itemKindName(it.kind))
                      << (it.refused ? ",\"reason\":" + jsonText(it.reason) : "")
                      << (it.memo.empty() ? "" : ",\"memo\":" + jsonText(std::string(it.memo.begin(), it.memo.end()))) << "}\n";
            return 0;
        }
        if (it.refused)  // bank drill fix 1
            std::cout << "refused at height " << it.height << ": " << it.reason << "\n(the fee was paid and the nonce used; nothing else happened)\n";
        else
            std::cout << "included: height " << it.height << ", position " << it.position << ", " << query::itemKindName(it.kind) << "\n";
        if (!it.memo.empty()) std::cout << "memo: \"" << std::string(it.memo.begin(), it.memo.end()) << "\"\n";
        for (const auto& e : it.events)
            std::cout << "  " << e.address << "  " << eventText(e) << "  " << (e.negative ? "-" : "+")
                      << primeText(e.amount) << " " << query::assetText(e.asset) << "\n";
        return 0;
    }
    if (s == Seen::NoFollower) { std::cerr << "tx: " << error << "\n"; return 2; }
    if (!opt("key").empty()) {
        const SentLog log = readSentLog();
        for (const auto& t : log.txs)
            if (t.hash == hash && !t.forgotten) {
                std::cout << (flag("json") ? "{\"hash\":\"" + hash + "\",\"state\":\"pending\"}\n" : "pending in this wallet (nonce " + std::to_string(t.nonce) + ")\n");
                return 0;
            }
    }
    std::cout << (flag("json") ? "{\"hash\":\"" + hash + "\",\"state\":\"unknown\"}\n" : "unknown\n");
    return 1;
}

int pending() {
    std::string error;
    if (!opt("forget").empty()) {
        // Safe at any time: a transfer already included is refused here; the next transfer reuses a
        // forgotten nonce the chain has not reached (only one of the two can land), and send-many sends a
        // forgotten line again only after the follower, caught up, shows none of its transfers included.
        std::uint64_t height = 0;
        if (lookup(opt("forget"), height, error) == Seen::Included) {
            std::cerr << "pending: " << opt("forget") << " is included at height " << height << "; nothing to forget\n";
            return 1;
        }
        if (!appendSentLog("forget " + opt("forget") + "\n", error)) { std::cerr << "pending: " << error << "\n"; return 1; }
        std::cout << "forgotten: " << opt("forget") << "\n";
        return 0;
    }
    const SentLog log = readSentLog();
    std::size_t waiting = 0;
    for (std::size_t i = 0; i < log.txs.size(); ++i) {
        const auto& t = log.txs[i];
        if (t.forgotten) continue;
        std::uint64_t height = 0;
        std::optional<std::string> refusal;
        const Seen s = lookup(t.hash, height, error, &refusal);
        if (s == Seen::NoFollower) { std::cerr << "pending: " << error << "\n"; return 2; }
        // Bank drill fix 1: the last 20 transactions of the log that were refused are shown with the reason.
        if (s == Seen::Included && refusal && i + 20 >= log.txs.size())
            std::cout << "nonce " << t.nonce << "  " << t.hash << "  refused at height " << height << ": " << *refusal << "\n";
        if (s == Seen::Included) continue;
        ++waiting;
        std::cout << "nonce " << t.nonce << "  " << t.hash << "  pending\n";
    }
    std::set<std::string> mine;
    for (const auto& t : log.txs) mine.insert(t.hash);
    for (const auto& sp : log.spends) {  // co-signed notes: your coins, another signer's transaction
        if (mine.count(sp.hash) || log.forgotten.count(sp.hash)) continue;
        std::uint64_t height = 0;
        const Seen s = lookup(sp.hash, height, error);
        if (s == Seen::NoFollower) { std::cerr << "pending: " << error << "\n"; return 2; }
        if (s == Seen::Included) continue;
        ++waiting;
        std::cout << "co-signed (" << sp.signer << " nonce " << sp.nonce << ")  " << sp.hash << "  pending\n";
    }
    if (!waiting) std::cout << "no pending transfers\n";
    return 0;
}

int rewards() {
    std::string error;
    const Address who = addressArg(error);
    if (who.empty()) { std::cerr << "rewards: " << error << "\n"; return 64; }
    query::RewardsRequest r;
    r.address = who;
    r.from_local_time = parseDate(opt("since"));
    bool refused = false;
    const auto a = ask(opt("query"), opt("network"), r, error, refused);
    if (!a || !std::holds_alternative<query::RewardsAnswer>(*a)) {
        std::cerr << "rewards: " << (a ? "the follower answered with the wrong type" : error) << "\n";
        return refused ? 1 : 2;
    }
    const auto& ra = std::get<query::RewardsAnswer>(*a);
    const bool by_day = opt("by") == "day";
    const auto& rows = by_day ? ra.days : ra.totals;
    Amount sum;
    for (const auto& l : rows) {
        sum = *sum.add(l.total);
        if (flag("json")) {
            std::cout << "{" << (by_day ? "\"local_day\":\"" + isoDay(l.local_day * 86400).substr(0, 10) + "\"," : "") << "\"kind\":"
                      << jsonText(query::eventKindName(l.kind)) << ",\"total\":\"" << l.total.str() << "\",\"count\":" << l.count << "}\n";
            continue;
        }
        std::cout << (by_day ? isoDay(l.local_day * 86400).substr(0, 10) + "  " : "") << query::eventKindName(l.kind) << "  "
                  << primeText(l.total) << " P  (" << l.count << ")\n";
    }
    if (!flag("json")) std::cout << "total  " << primeText(sum) << " P\n(days are the follower's local clock: approximate)\n";
    return 0;
}

// T1b: shows the words once and writes the key file (locked unless --plain), with `known` if the passphrase
// is known already.
bool writeKey(const std::string& path, const Seed& seed, bool plain, std::string& error, const std::string* known = nullptr) {
    const auto key = hybridKeyFromSeed(seed, error);
    if (!key) return false;
    const KeyPair k{key->public_key, key->secret_key};
    if (plain) {
        std::cerr << "warning: --plain writes an unlocked key file; for tests only\n";
        return writeKeyFile(path, k, error);
    }
    const auto pass = known ? std::optional<std::string>(*known) : passphrase(opt("passphrase-file"), true, error);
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

// A key file of the retired kind holds the seed, and the seed is what the 24 words stand for: this writes the
// key it has now to a new file, locked with the same passphrase. The old file is only read.
int renewKey() {
    std::string error;
    const auto fail = [&] { std::cerr << "renew-key: " << error << "\n"; return 1; };
    KeyPair old;
    std::optional<std::string> pass;
    if (isLockedKeyFile(opt("key")) && !(pass = passphrase(opt("passphrase-file"), false, error))) return fail();
    if (!readAnyKeyFile(opt("key"), old, pass ? &*pass : nullptr, error)) return fail();
    Seed seed{};
    const bool retired = isRetiredHybridKey(old.secret_key);
    if (retired) std::copy(old.secret_key.begin() + 1, old.secret_key.end(), seed.begin());
    OPENSSL_cleanse(old.secret_key.data(), old.secret_key.size());
    if (!retired) { error = opt("key") + " is not a key of the retired kind (pchy2_)"; return fail(); }
    const bool written = writeKey(opt("out"), seed, flag("plain"), error, pass ? &*pass : nullptr);
    OPENSSL_cleanse(seed.data(), seed.size());
    Bytes pub;
    if (!written || !readPublicKey(opt("out"), pub, error)) return fail();
    std::cout << "address: " << addressOfKey(pub) << "\nThe 24 words stay the same. The old address is not valid on this network.\n";
    return 0;
}

int lock() {
    std::string error;
    const std::string path = opt("key");
    if (isLockedKeyFile(path)) { std::cerr << "lock: " << path << " is already locked\n"; return 1; }
    KeyPair k;
    if (!readKeyFile(path, k, error)) { std::cerr << "lock: " << error << "\n"; return 1; }
    if (isRetiredHybridKey(k.public_key)) { std::cerr << "lock: " << path << ": " << kRetiredKeyText << "\n"; return 1; }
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
    if (!isHybridAddress(to)) {
        std::cerr << "upgrade: --to must be a hybrid (" << kHybridAddressPrefix << ") address; make one with keygen\n";
        return 1;
    }
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error, true)) { std::cerr << "upgrade: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    if (me == to) { std::cerr << "upgrade: the key already is that address\n"; return 1; }
    Amount rate, fees;
    if (!feeArg(rate, error)) { std::cerr << "upgrade: " << error << "\n"; return 64; }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "upgrade: " << error << "\n"; return 1; }
    const auto a = spendableAccount(conn, me, error);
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
        const Amount fee = *rateOf(rate, *a).mul(end - i);  // one piece for each prime
        if (hs[payer].amount < *fee.add(Amount(1))) { dust += end - i; continue; }  // cannot pay a fee
        moved += end - i;
        for (std::size_t j = i; j < end; ++j) {
            const Amount out = j == payer ? *hs[j].amount.sub(fee) : hs[j].amount;
            t.inputs.push_back({hs[j].asset, hs[j].amount});
            t.outputs.push_back({hs[j].asset, out, to});
        }
        t.fee_asset = hs[payer].asset;
        t.fee = fee;
        fees = *fees.add(fee);
        t.nonce = a->nonce + plan.size() + 1;
        // Every transfer carries the key until it is registered: the engine looks keys up in
        // finalized state, so a second transfer in the same block would otherwise be refused.
        if (!a->key_registered) t.public_key = k.public_key;
        plan.push_back(std::move(t));
        if (plan.size() == kMaxTransfersPerRun) break;
    }
    std::cout << "upgrade " << me << " -> " << to << ": " << moved << " of " << hs.size() << " holdings in " << plan.size()
              << " transfers, fees " << fees.str() << "u\n";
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


// ---------------------------------------------------------------- notes (M2)

const char* noteKindName(NoteKind k) {
    return k == NoteKind::Issue ? "issue" : k == NoteKind::Endorse ? "endorse" : k == NoteKind::Pay ? "pay" : k == NoteKind::Claim ? "claim" : "bid";
}

// Money of `amount` from main-chain holdings (largest first), as note money (increasing asset order), and the
// fee: `rate` for each piece, which is each prime listed and 2 more, from one holding. With amount 0 only a fee,
// for `listed` primes that someone else pays. Empty with `error` if the holdings are short.
bool planMoney(const wire::Account& a, const Amount& amount, const Amount& rate, std::vector<NoteMoney>& money, Integer& fee_asset,
               Amount& fee, std::string& error, std::size_t listed = 0) {
    money.clear();
    if (amount == Amount(0)) {  // only a fee: the largest holding that covers it
        fee = *rate.mul(2 + listed);
        const wire::AccountHolding* best = nullptr;
        for (const auto& h : a.holdings)
            if (h.ring == 0 && !(h.amount < fee) && (!best || best->amount < h.amount)) best = &h;
        if (!best) { error = "no single holding covers the fee"; return false; }
        fee_asset = best->asset;
        return true;
    }
    auto p = planPayment(a.holdings, {Line{"-", amount, 0}}, rate, kMaxNoteMoney, kMaxNoteMoney + 1, {1}, a.address, opt("asset"), opt("network"), error, 2);
    if (p.size() != 1) {
        if (error.empty()) error = "the holdings do not cover " + primeText(amount) + " P";
        return false;
    }
    std::map<Integer, Amount> by;
    for (const auto& o : p[0].t.outputs) by[o.asset] = *by[o.asset].add(o.amount);
    for (const auto& [asset, x] : by) money.push_back({asset, x});
    fee_asset = p[0].t.fee_asset;
    fee = p[0].t.fee;
    return true;
}

// `amount` from a reserve account's main-chain holdings (largest first; with --asset, that prime only), in
// lists of at most kMaxNoteMoney primes: one release each. Empty with `error` if the holdings are short.
std::vector<std::vector<NoteMoney>> releaseParts(const wire::Account& reserve, const Amount& amount, std::string& error) {
    std::vector<NoteMoney> pool;
    for (const auto& h : reserve.holdings)
        if (h.ring == 0 && h.amount != Amount(0) && (opt("asset").empty() || h.asset == Integer(opt("asset")))) pool.push_back({h.asset, h.amount});
    std::stable_sort(pool.begin(), pool.end(), [](const NoteMoney& x, const NoteMoney& y) { return y.amount < x.amount; });
    std::vector<std::vector<NoteMoney>> out;
    Amount left = amount;
    for (const auto& m : pool) {
        if (left == Amount(0)) break;
        if (out.empty() || out.back().size() == kMaxNoteMoney) out.emplace_back();
        const Amount take = m.amount < left ? m.amount : left;
        out.back().push_back({m.asset, take});
        left = *left.sub(take);
    }
    if (left != Amount(0)) {
        error = "the holdings" + std::string(reserve.truncated ? " listed" : "") + " do not cover " + primeText(amount) + " P";
        return {};
    }
    for (auto& part : out)
        std::sort(part.begin(), part.end(), [](const NoteMoney& x, const NoteMoney& y) { return x.asset < y.asset; });
    return out;
}

Amount moneyTotal(const std::vector<NoteMoney>& money) {
    Amount t;
    for (const auto& m : money) t = *t.add(m.amount);
    return t;
}

void printNoteTx(const NoteTx& n, std::ostream& os) {
    os << "  " << noteKindName(n.kind) << " by " << n.signer << " (nonce " << n.nonce << ", fee " << primeText(n.fee) << " P in p"
       << n.fee_asset.get_str() << ")\n";
    if (n.kind != NoteKind::Issue) os << "  note " << hex(n.note) << "\n";
    if (n.lien_ring != 0)
        os << "  " << (n.kind == NoteKind::Claim ? "claims ring " : n.kind == NoteKind::Bid ? "bids for ring " : "secured by ring ") << n.lien_ring
           << (n.lien_grace ? ", grace " + std::to_string(n.lien_grace) + " blocks" : std::string()) << "\n";
    if (n.account_lien)
        os << "  account lien: while a payment is overdue your address is arrested; it can only pay its overdue\n"
              "  account-lien notes, and its coins, incoming coins and ring income go to the holder until it is current\n";
    for (const auto& p : n.schedule) os << "  pays " << primeText(p.amount) << " P at height " << p.height << "\n";
    if (!n.holder.empty()) os << "  " << (n.kind == NoteKind::Issue ? "to holder " : "to new holder ") << n.holder
                              << (n.recourse ? " (with recourse: you answer if the issuer does not pay)" : "") << "\n";
    if (!n.money.empty())
        os << "  " << (n.kind == NoteKind::Pay ? "payment " : n.kind == NoteKind::Bid ? "bid (locked until outbid or the end) " : "price, paid by the holder, ") << primeText(moneyTotal(n.money)) << " P from "
           << n.money.size() << " asset(s)\n";
}

// Signs as the signer (and records it in the sent log), then sends; a priced issue or endorsement is
// written to --out for the holder's note-cosign instead.
int finishNote(NoteTx& n, const KeyPair& k, bool key_registered, Connection& conn, const std::string& what) {
    std::string error;
    if (!key_registered) n.public_key = k.public_key;
    auto sig = signWithKey(k.secret_key, noteSigningPayload(n), error);
    if (!sig) { std::cerr << what << ": " << error << "\n"; return 1; }
    n.signature = *sig;
    const bool cosign = !n.money.empty() && n.kind != NoteKind::Pay && n.kind != NoteKind::Bid;
    if (cosign) {
        const std::string out = opt("out");
        if (out.empty()) { std::cerr << what << ": a price needs --out FILE (the holder co-signs it with note-cosign)\n"; return 64; }
        std::ofstream f(out, std::ios::trunc);
        f << hex(encode(n)) << "\n";
        if (!f.flush()) { std::cerr << what << ": cannot write " << out << "\n"; return 1; }
        std::cout << "signed; give " << out << " to the holder " << n.holder << " for note-cosign"
                  << (n.kind == NoteKind::Issue ? "; the note ID will be " + hex(noteId(n)) : std::string()) << "\n"
                  << "transaction " << hex(sha3(encode(n))) << " (nonce " << n.nonce << "); if the holder does not send it, "
                  << "free the nonce with: pending --forget " << hex(sha3(encode(n))) << "\n";
    }
    const std::string hash = hex(sha3(encode(n)));
    std::ostringstream rec;
    rec << "tx " << hash << " " << n.nonce << " " << static_cast<std::uint64_t>(std::time(nullptr)) << " note-" << noteKindName(n.kind)
        << " " << moneyTotal(n.money).str() << " " << n.fee_asset.get_str() << "\n";
    // A price is the holder's money (held by note-cosign in the holder's wallet); the signer pays the fee.
    rec << spendLine(hash, n.signer, n.nonce, coinsOf(n.kind == NoteKind::Pay || n.kind == NoteKind::Bid ? n.money : std::vector<NoteMoney>{}, n.fee_asset, n.fee));
    if (!appendSentLog(rec.str(), error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    if (cosign) return 0;  // sent by the holder
    const auto r = conn.submit(n, 10, error);
    if (!r) { std::cerr << what << ": " << error << " (kept as pending)\n"; return 1; }
    std::cout << "nonce " << n.nonce << " " << hash << ": " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")")
              << (n.kind == NoteKind::Issue ? "\nnote ID " + hex(noteId(n)) : std::string()) << std::endl;
    if (r->code != wire::ResultCode::Accepted) {
        appendSentLog("forget " + hash + "\n", error);
        return 1;
    }
    return 0;
}

// One open note from the follower (--query); nullopt with `error` if there is none or no follower.
std::optional<query::NoteEntry> askNote(const Hash256& id, std::uint64_t* height, std::string& error) {
    if (opt("query").empty()) { error = "needs --query PATH (the follower's query.sock) to read the note"; return std::nullopt; }
    bool refused = false;
    query::NotesRequest q;
    q.note = id;
    const auto ans = ask(opt("query"), opt("network"), q, error, refused);
    const auto* a = ans ? std::get_if<query::NotesAnswer>(&*ans) : nullptr;
    if (!a || a->notes.empty()) {
        if (error.empty()) error = "no open note " + hex(id);
        return std::nullopt;
    }
    if (height) *height = a->height;
    return a->notes[0];
}

void printNoteState(const query::NoteEntry& e, std::uint64_t height, std::ostream& os) {
    const auto& n = e.note;
    const auto total = noteTotal(n.schedule);
    os << "  the note now: issuer " << n.issuer << ", " << primeText(noteOutstanding(n)) << " P of "
       << primeText(total ? *total : Amount{}) << " P still owed";
    if (const Amount od = noteOverdueAmount(n, height); od != Amount{}) os << ", OVERDUE " << primeText(od) << " P";
    os << "\n";
}

bool hashArg(const std::string& name, Hash256& out, std::string& error) {
    Bytes raw;
    if (!unhex(opt(name), raw) || raw.size() != 32) { error = "--" + name + " must be 64 hex digits"; return false; }
    std::copy(raw.begin(), raw.end(), out.begin());
    return true;
}

// HEIGHT:X[,HEIGHT:X...]; HEIGHT may be +N (blocks after `now`).
bool scheduleArg(std::uint64_t now, std::vector<NotePayment>& out, std::string& error) {
    std::stringstream in(opt("pay"));
    std::string part;
    while (std::getline(in, part, ',')) {
        const auto colon = part.find(':');
        if (colon == std::string::npos || colon == 0) { error = "--pay: HEIGHT:AMOUNT, got " + part; return false; }
        const std::string h = part.substr(0, colon);
        const bool rel = h[0] == '+';
        const std::string digits = rel ? h.substr(1) : h;
        if (digits.empty() || digits.size() > 18 || digits.find_first_not_of("0123456789") != std::string::npos) {
            error = "--pay: bad height " + h;
            return false;
        }
        NotePayment p;
        p.height = std::stoull(digits) + (rel ? now + 1 : 0);  // +N: N blocks after the next one (which may issue it)
        if (!parseAmount(part.substr(colon + 1), p.amount, error) || p.amount == Amount(0)) {
            if (error.empty()) error = "--pay: a payment of zero";
            return false;
        }
        out.push_back(p);
    }
    if (out.empty()) { error = "--pay: no payments"; return false; }
    return true;
}

std::optional<query::RingsAnswer> askRings(std::uint64_t after, std::string& error);

// note-claim with --query: the note must be held by `me`, overdue, and pledged by `ring`, before a fee is
// spent on a claim the validators would refuse.
bool claimPossible(const Hash256& note, std::uint64_t ring, const Address& me, std::string& error) {
    std::uint64_t h = 0;
    const auto e = askNote(note, &h, error);
    if (!e) return false;
    printNoteState(*e, h, std::cout);
    if (e->note.holder != me) { error = "you do not hold this note (" + e->note.holder + " does)"; return false; }
    if (noteOverdueAmount(e->note, h) == Amount{}) { error = "nothing is overdue on this note yet"; return false; }
    const auto a = askRings(ring - 1, error);
    if (!a) return false;
    if (a->rings.empty() || a->rings[0].number != ring) { error = "no ring " + std::to_string(ring); return false; }
    if (a->rings[0].lien_note != note) {
        error = "ring " + std::to_string(ring) + " is not pledged to this note" +
                (a->rings[0].lien_note == Hash256{} ? std::string(" (it is not pledged at all)") : " (it secures note " + hex(a->rings[0].lien_note) + ")") +
                "; an unsecured note gives no claim on a ring";
        return false;
    }
    return true;
}

int noteCommand(NoteKind kind) {
    const std::string what = std::string("note-") + noteKindName(kind);
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    Amount fee, amount;
    if (!feeArg(fee, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << what << ": " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << what << ": " << error << "\n"; return 2; }
    NoteTx n;
    n.network_id = opt("network");
    n.kind = kind;
    n.signer = me;
    n.nonce = freeNonces(*a, readSentLog(), 1).at(0);
    if (kind != NoteKind::Issue && !hashArg("note", n.note, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
    if (kind == NoteKind::Issue && !scheduleArg(a->height, n.schedule, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
    if (kind == NoteKind::Endorse) {  // the paid amount is signed: a payment cannot slip in before the sale
        std::uint64_t h = 0;
        const auto e = askNote(n.note, &h, error);
        if (!e) { std::cerr << what << ": " << error << "\n"; return 2; }
        if (e->note.holder != me) { std::cerr << what << ": you do not hold this note (" << e->note.holder << " does)\n"; return 1; }
        n.paid = e->note.paid;
        printNoteState(*e, h, std::cout);
    }
    if (kind == NoteKind::Pay && !opt("query").empty()) {
        std::uint64_t h = 0;
        const auto e = askNote(n.note, &h, error);
        if (!e) { std::cerr << what << ": " << error << "\n"; return 2; }
        printNoteState(*e, h, std::cout);
    }
    if (kind == NoteKind::Issue && flag("account-lien")) {  // account lien (note version 3)
        n.version = 3;
        n.account_lien = true;
    }
    if (kind == NoteKind::Issue && !opt("lien-ring").empty()) {  // ring mortgage (note version 2)
        n.version = 3;  // part 2: a grace of at least 30 days, an auction at a claim past it
        n.lien_ring = std::stoull(opt("lien-ring"));
        n.lien_grace = opt("lien-grace").empty() ? kLienMinGrace : std::stoull(opt("lien-grace"));
    }
    if (kind == NoteKind::Bid) {  // a bid at a ring auction (note version 3)
        if (opt("ring").empty()) { std::cerr << what << ": --ring N is needed\n"; return 64; }
        n.version = 3;
        n.lien_ring = std::stoull(opt("ring"));
    }
    if (kind == NoteKind::Claim) {
        if (opt("ring").empty()) { std::cerr << what << ": --ring N is needed\n"; return 64; }
        n.version = 2;
        n.lien_ring = std::stoull(opt("ring"));
        if (n.lien_ring == 0) { std::cerr << what << ": rings are numbered from 1\n"; return 64; }
        if (!opt("query").empty() && !claimPossible(n.note, n.lien_ring, me, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    }
    if (kind != NoteKind::Pay && kind != NoteKind::Claim && kind != NoteKind::Bid) {
        n.holder = opt("to");
        n.recourse = kind == NoteKind::Endorse && flag("recourse");
        if (n.holder.empty()) { std::cerr << what << ": --to HOLDER is needed\n"; return 64; }
    }
    Amount price;
    if (kind == NoteKind::Pay || kind == NoteKind::Bid) {
        if (!parseAmount(opt("amount"), amount, error) || amount == Amount(0)) { std::cerr << what << ": --amount X is needed\n"; return 64; }
        if (!planMoney(*a, amount, rateOf(fee, *a), n.money, n.fee_asset, n.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    } else {
        Integer ignored;
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), n.money, n.fee_asset, n.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        if (!opt("price").empty()) {  // paid from the holder's holdings (public balances)
            if (!parseAmount(opt("price"), price, error) || price == Amount(0)) { std::cerr << what << ": bad --price\n"; return 64; }
            const auto ha = conn.account(n.holder, 10, error);
            if (!ha) { std::cerr << what << ": " << error << "\n"; return 2; }
            Amount none_paid;  // the holder pays the price, the signer the fee, which counts the primes of the price
            std::vector<NoteMoney> none;
            if (!planMoney(*ha, price, Amount(0), n.money, ignored, none_paid, error)) { std::cerr << what << ": the holder: " << error << "\n"; return 1; }
            if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, n.fee_asset, n.fee, error, n.money.size())) { std::cerr << what << ": " << error << "\n"; return 1; }
        }
    }
    std::cout << what << ":\n";
    printNoteTx(n, std::cout);
    if (!confirm(what)) return 1;
    return finishNote(n, k, a->key_registered, conn, what);
}

int noteCosign() {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "note-cosign: " << error << "\n"; return 1; }
    std::ifstream f(opt("file"));
    std::string text;
    std::getline(f, text);
    Bytes raw;
    NoteTx n;
    if (!unhex(text, raw) || !decode(raw, n, Limits{}, error)) { std::cerr << "note-cosign: " << opt("file") << ": " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    if (n.holder != me || n.money.empty() || n.kind == NoteKind::Pay) {
        std::cerr << "note-cosign: this is not a priced note for " << me << " to co-sign\n";
        return 1;
    }
    if (!n.public_key.empty() && !verifyWithKey(n.public_key, noteSigningPayload(n), n.signature)) {
        std::cerr << "note-cosign: the signer's signature does not verify\n";
        return 1;
    }  // without the signer's key in the file (a registered signer), the validators check the signature
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "note-cosign: " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << "note-cosign: " << error << "\n"; return 2; }
    std::cout << "note-cosign: you pay " << primeText(moneyTotal(n.money)) << " P and receive the note:\n";
    printNoteTx(n, std::cout);
    if (n.kind == NoteKind::Endorse) {  // what is still owed, from your own follower
        std::uint64_t h = 0;
        const auto e = askNote(n.note, &h, error);
        if (!e) { std::cerr << "note-cosign: " << error << "\n"; return 2; }
        printNoteState(*e, h, std::cout);
        if (e->note.paid != n.paid || e->note.holder != n.signer) {
            std::cerr << "note-cosign: the note changed since it was signed (paid or holder); not signing\n";
            return 1;
        }
    }
    // The price was planned by the signer from your public balance, which does not show what your
    // waiting transactions will spend: refuse a price that needs coins already held for one of them.
    for (const auto& m : n.money) {
        Amount have;
        for (const auto& h : a->holdings)
            if (h.ring == 0 && h.asset == m.asset) have = *have.add(h.amount);
        if (have < m.amount) {
            std::cerr << "note-cosign: the price takes " << primeText(m.amount) << " P of p" << m.asset.get_str() << ", but only "
                      << primeText(have) << " P of it is not held for your transactions still waiting:\n";
            for (const auto& sp : waitingSpends(readSentLog(), *a, conn))
                if (sp.coins.count(AssetId::main(m.asset))) std::cerr << "  " << sp.hash << "\n";
            std::cerr << "note-cosign: not signing; once those are included (or forgotten with `pending --forget`), ask "
                      << n.signer << " to forget this one (pending --forget " << hex(sha3(encode(n)))
                      << ", which frees its nonce " << n.nonce << ") and sign again; the price is then planned from your balance\n";
            return 1;
        }
    }
    if (!confirm("note-cosign")) return 1;
    if (!a->key_registered) n.holder_key = k.public_key;
    auto sig = signWithKey(k.secret_key, noteSigningPayload(n), error);
    if (!sig) { std::cerr << "note-cosign: " << error << "\n"; return 1; }
    n.holder_signature = *sig;
    const std::string hash = hex(sha3(encode(n)));
    // Held before it is sent (a crash cannot lose it); ordered by the signer's nonce, not yours.
    if (!appendSentLog(spendLine(hash, n.signer, n.nonce, coinsOf(n.money, n.fee_asset, Amount(0))), error)) {
        std::cerr << "note-cosign: " << error << "\n";
        return 1;
    }
    const auto r = conn.submit(n, 10, error);
    if (!r) { std::cerr << "note-cosign: " << error << " (its coins stay held until it is included or forgotten)\n"; return 1; }
    std::cout << hash << ": " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")")
              << (n.kind == NoteKind::Issue ? "\nnote ID " + hex(noteId(n)) : std::string()) << std::endl;
    if (r->code != wire::ResultCode::Accepted) {
        appendSentLog("forget " + hash + "\n", error);
        return 1;
    }
    return 0;
}

int notesList() {
    std::string error;
    query::NotesRequest q;
    if (!opt("note").empty()) {
        if (!hashArg("note", q.note, error)) { std::cerr << "notes: " << error << "\n"; return 64; }
    } else {
        q.address = addressArg(error);
        if (q.address.empty()) { std::cerr << "notes: " << error << "\n"; return 64; }
        if (!opt("after").empty() && !hashArg("after", q.after, error)) { std::cerr << "notes: " << error << "\n"; return 64; }
    }
    bool refused = false;
    const auto ans = ask(opt("query"), opt("network"), q, error, refused);
    const auto* a = ans ? std::get_if<query::NotesAnswer>(&*ans) : nullptr;
    if (!a) { std::cerr << "notes: " << (error.empty() ? "unexpected answer" : error) << "\n"; return 2; }
    const bool json = flag("json");
    if (json) std::cout << "{\"height\":" << a->height << ",\"notes\":[";
    else std::cout << a->notes.size() << " open note(s) at height " << a->height << (a->more ? " (more not shown)" : "") << "\n";
    for (std::size_t i = 0; i < a->notes.size(); ++i) {
        const auto& [id, n, account_lien] = a->notes[i];
        const auto total = noteTotal(n.schedule);
        const auto next = noteNextPayment(n);
        const Amount overdue = noteOverdueAmount(n, a->height);
        const std::string role = n.issuer == q.address ? "you owe" : n.holder == q.address ? "owed to you" : q.address.empty() ? "" : "you answer (recourse)";
        if (json) {
            std::cout << (i ? "," : "") << "{\"id\":\"" << hex(id) << "\",\"issuer\":" << jsonString(n.issuer) << ",\"holder\":"
                      << jsonString(n.holder) << ",\"total\":\"" << (total ? total->str() : "0") << "\",\"paid\":\"" << n.paid.str()
                      << "\",\"overdue\":\"" << overdue.str() << "\",\"next_height\":" << (next ? next->height : 0) << ",\"next_amount\":\""
                      << (next ? next->amount.str() : "0") << "\",\"issued\":" << n.issued
                      << ",\"account_lien\":" << (account_lien ? "true" : "false") << ",\"recourse\":[";
            for (std::size_t j = 0; j < n.recourse.size(); ++j) std::cout << (j ? "," : "") << jsonString(n.recourse[j]);
            std::cout << "]}";
        } else {
            std::cout << hex(id) << (role.empty() ? "" : "  " + role) << "\n  issuer " << n.issuer << "\n  holder " << n.holder << "\n  "
                      << primeText(total ? *total : Amount{}) << " P in " << n.schedule.size() << " payment(s), paid "
                      << primeText(n.paid) << " P";
            if (next) std::cout << "; next " << primeText(next->amount) << " P at height " << next->height;
            if (overdue != Amount(0)) std::cout << "; OVERDUE " << primeText(overdue) << " P";
            std::cout << "\n";
            if (account_lien)
                std::cout << "  account lien" << (overdue != Amount(0) && n.holder != n.issuer
                                                     ? ": the issuer's address is ARRESTED; its incoming coins and ring income go to the holder"
                                                     : " (the issuer's address is arrested while a payment is overdue)")
                          << "\n";
            for (const auto& r : n.recourse) std::cout << "  endorser with recourse " << r << "\n";
        }
    }
    if (json) std::cout << "],\"more\":" << (a->more ? "true" : "false") << "}\n";
    else if (a->more) std::cout << "more: notes --after " << hex(a->notes.back().id) << "\n";
    return 0;
}

// ---------------------------------------------------------------- banks (M3, part 1)

const char* bankKindName(BankKind k) {
    switch (k) {
    case BankKind::Found: return "found";
    case BankKind::Redeem: return "redeem";
    case BankKind::Settle: return "settle";
    case BankKind::Reserve: return "reserve";
    case BankKind::Release: return "release";
    case BankKind::Rate: return "rate";
    case BankKind::Borrow: return "fed-borrow";
    case BankKind::Repay: return "fed-repay";
    case BankKind::FxTrade: return "fx-trade";
    case BankKind::FxFill: return "fx-fill";
    case BankKind::FxDispute: return "fx-dispute";
    case BankKind::Service: return "service";
    }
    return "?";
}

// ---------------------------------------------------------------- the FX desk

// An amount of a currency in its smallest unit, as a decimal: 150000000 -> "1.5" (BTC).
std::string coinText(const Amount& x, std::uint64_t currency) {
    const std::uint64_t dec = fxDecimals(currency);
    u128 scale = 1;
    for (std::uint64_t i = 0; i < dec; ++i) scale *= 10;
    std::string whole = Amount::fromRaw(x.raw() / scale).str(), part = Amount::fromRaw(x.raw() % scale + scale).str().substr(1);
    while (!part.empty() && part.back() == '0') part.pop_back();
    return part.empty() ? whole : whole + "." + part;
}

bool parseCoin(const std::string& text, std::uint64_t currency, Amount& out) {
    const std::uint64_t dec = fxDecimals(currency);
    const auto dot = text.find('.');
    const std::string whole = text.substr(0, dot), part = dot == std::string::npos ? "" : text.substr(dot + 1);
    if (whole.empty() || whole.size() > 12 || part.size() > dec) return false;
    for (char c : whole + part)
        if (c < '0' || c > '9') return false;
    u128 v = 0;
    for (char c : whole + part + std::string(dec - part.size(), '0')) v = v * 10 + static_cast<unsigned>(c - '0');
    out = Amount::fromRaw(v);
    return v != 0;
}

bool parseCurrency(const std::string& text, std::uint64_t& c) {
    if (text == "BTC" || text == "btc") c = kFxBtc;
    else if (text == "USDT" || text == "usdt" || text == "USDT-TRON") c = kFxUsdtTron;
    else return false;
    return true;
}

// A bank's quote (off chain; the trade names its hash): bank_protocol.hpp, shared with the bank's service.
using bankproto::FxQuote;
using bankproto::quotePayload;
using bankproto::encodeQuote;
using bankproto::quoteId;

bool readQuote(const std::string& file, FxQuote& q, std::string& error) {
    if (file.empty()) { error = "needs --quote FILE (the file fx-request wrote)"; return false; }
    std::ifstream f(file);
    if (!f) { error = file + ": cannot read the quote file"; return false; }
    std::string text;
    std::getline(f, text);
    Bytes raw;
    if (!unhex(text, raw)) { error = file + ": not a quote file"; return false; }
    if (!bankproto::decodeQuote(raw, q, error)) { error = file + ": " + error; return false; }
    if (q.network != opt("network")) { error = file + ": a quote for another network"; return false; }
    return true;
}

// Basis points as a percentage: 250 -> "2.50%".
std::string rateText(std::uint64_t bp) {
    std::ostringstream o;
    o << bp / 100 << "." << (bp % 100 < 10 ? "0" : "") << bp % 100 << "%";
    return o.str();
}

// The interbank rate with its sample count (bank drill fix 2): "no samples yet" apart from 0.00%. A
// validator from before the count sends none, so a nonzero rate there shows without one.
std::string interbankText(std::uint64_t bp, std::uint64_t samples) {
    if (samples == 0) return bp ? rateText(bp) : std::string("no samples yet");
    return rateText(bp) + " (median of " + std::to_string(samples) + (samples == 1 ? " sample)" : " samples)");
}

// PCT[%] with up to two decimals -> basis points.
bool parseRate(std::string text, std::uint64_t& bp) {
    if (!text.empty() && text.back() == '%') text.pop_back();
    const auto dot = text.find('.');
    const std::string whole = text.substr(0, dot), part = dot == std::string::npos ? "" : text.substr(dot + 1);
    if (whole.empty() || whole.size() > 3 || part.size() > 2) return false;
    for (char c : whole + part)
        if (c < '0' || c > '9') return false;
    bp = std::stoull(whole) * 100 + (part.empty() ? 0 : std::stoull(part) * (part.size() == 1 ? 10 : 1));
    return bp <= kMaxBankRate;
}

void printBankTx(const BankTx& b, std::ostream& os) {
    os << "  bank-" << bankKindName(b.kind) << " by " << b.signer << " (nonce " << b.nonce << ", fee " << primeText(b.fee) << " P in p"
       << b.fee_asset.get_str() << ")\n";
    if (b.kind == BankKind::Found) {
        if (!b.name.empty()) os << "  name: " << b.name << "\n";
        for (const auto& f : b.founders)
            os << "  founder " << f.address << " holds a share of " << primeText(f.share) << " P (paid in beforehand)\n";
        for (const auto& r : b.roles)
            os << "  " << (r.role == BankRole::Deposit ? "deposit address " : "operations address ") << r.address << "\n";
        os << "  bank ID will be " << hex(bankId(b)) << "\n";
        return;
    }
    os << "  bank " << hex(b.bank) << "\n";
    if (b.kind == BankKind::Redeem) os << "  redeem " << primeText(b.amount) << " P of deposits, paid to " << b.payee << "\n";
    if (b.kind == BankKind::Settle) os << "  pay redemption " << hex(b.redemption) << " from the bank's operations addresses\n";
    if (b.kind == BankKind::Reserve) os << "  move " << primeText(moneyTotal(b.money)) << " P into the reserve account\n";
    if (b.kind == BankKind::Release) os << "  take " << primeText(moneyTotal(b.money)) << " P out of the reserve account\n";
    if (b.kind == BankKind::Service) {
        if (b.name.empty()) os << "  withdraw the bank's service (no endpoint, no service key)\n";
        else os << "  the bank's service answers at " << b.name << ", signing with service key " << hex(sha3(b.evidence)).substr(0, 16) << "\n";
    }
    if (b.kind == BankKind::Rate) os << "  set the deposit rate to " << rateText(b.rate) << " a year (a cut applies after parameter 61 blocks)\n";
    if (b.kind == BankKind::Borrow) {
        os << "  borrow " << primeText(b.amount) << " P from the Fed fund, pledging:\n";
        for (const auto& n : b.notes) os << "    note " << hex(n) << "\n";
        os << "  loan ID will be " << hex(fedLoanId(b)) << "\n";
    }
    if (b.kind == BankKind::Repay) os << "  repay Fed loan " << hex(b.loan) << " from the bank's operations addresses\n";
    if (b.kind == BankKind::FxTrade) {
        if (b.side == kFxCustomerBuys)
            os << "  buy " << coinText(b.other_amount, b.currency) << " " << fxCurrencyName(b.currency) << " for "
               << primeText(moneyTotal(b.money)) << " P, locked until the bank pays (trade ID " << hex(fxTradeId(b)) << ")\n";
        else
            os << "  pay " << primeText(b.money.empty() ? b.amount : moneyTotal(b.money)) << " P to " << b.payee << " for " << coinText(b.other_amount, b.currency) << " "
               << fxCurrencyName(b.currency) << " received in " << hex(b.other_tx) << "\n";
        os << "  quote " << hex(b.quote) << "\n";
    }
    if (b.kind == BankKind::FxFill) {
        if (b.other_tx == Hash256{}) os << "  refund FX trade " << hex(b.trade) << ": the customer's primes go back\n";
        else os << "  fill FX trade " << hex(b.trade) << ": paid in " << hex(b.other_tx) << "\n";
    }
    if (b.kind == BankKind::FxDispute) {
        if (b.trade != Hash256{}) os << "  dispute FX trade " << hex(b.trade) << " (its primes stay locked)\n";
        else os << "  dispute quote " << hex(b.quote) << ": paid " << fxCurrencyName(b.currency) << " in " << hex(b.other_tx) << ", not honoured\n";
        os << "  evidence: " << b.evidence.size() << " bytes\n";
    }
}

std::optional<query::BanksAnswer> askBanks(const query::BanksRequest& q, std::string& error) {
    if (opt("query").empty()) { error = "needs --query PATH (the follower's query.sock)"; return std::nullopt; }
    bool refused = false;
    const auto ans = ask(opt("query"), opt("network"), q, error, refused);
    const auto* a = ans ? std::get_if<query::BanksAnswer>(&*ans) : nullptr;
    if (!a) {
        if (error.empty()) error = "no answer";
        return std::nullopt;
    }
    return *a;
}

// ADDR[,ADDR...]
std::vector<Address> addressList(const std::string& text) {
    std::vector<Address> out;
    std::stringstream in(text);
    std::string part;
    while (std::getline(in, part, ','))
        if (!part.empty()) out.push_back(part);
    return out;
}

// Signs as the signer, records it in the sent log, then sends; a founding goes to --out for the co-signers.
int finishBank(BankTx& b, const KeyPair& k, bool key_registered, Connection& conn, const std::string& what) {
    std::string error;
    if (!key_registered) b.public_key = k.public_key;
    auto sig = signWithKey(k.secret_key, bankSigningPayload(b), error);
    if (!sig) { std::cerr << what << ": " << error << "\n"; return 1; }
    b.signature = *sig;
    std::ostringstream rec;
    rec << "tx " << hex(sha3(encode(b))) << " " << b.nonce << " " << static_cast<std::uint64_t>(std::time(nullptr)) << " bank-"
        << bankKindName(b.kind) << " " << moneyTotal(b.money).str() << " " << b.fee_asset.get_str() << "\n";
    {   // the signer's coins: the fee and the money it pays (not a release, which comes out of the reserve
        // account)
        const std::vector<NoteMoney> mine = b.kind == BankKind::Release ? std::vector<NoteMoney>{} : b.money;
        rec << spendLine(hex(sha3(encode(b))), b.signer, b.nonce, coinsOf(mine, b.fee_asset, b.fee));
    }
    if (b.kind == BankKind::Found && !b.cosigners.empty()) {
        const std::string out = opt("out");
        if (out.empty()) { std::cerr << what << ": a founding needs --out FILE (every founder and role address co-signs it)\n"; return 64; }
        std::ofstream f(out, std::ios::trunc);
        f << hex(encode(b)) << "\n";
        if (!f.flush()) { std::cerr << what << ": cannot write " << out << "\n"; return 1; }
        if (!appendSentLog(rec.str(), error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        std::cout << "signed; " << out << " goes to each co-signer in turn for bank-cosign:\n";
        for (const auto& c : b.cosigners) std::cout << "  " << c.address << "\n";
        std::cout << "the last one sends it; the bank ID will be " << hex(bankId(b)) << "\n";
        return 0;
    }
    if (!appendSentLog(rec.str(), error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    const std::string hash = hex(sha3(encode(b)));
    const auto r = conn.submit(b, 10, error);
    if (!r) { std::cerr << what << ": " << error << " (kept as pending)\n"; return 1; }
    std::cout << "nonce " << b.nonce << " " << hash << ": " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")");
    if (b.kind == BankKind::Found) std::cout << "\nbank ID " << hex(bankId(b));
    if (b.kind == BankKind::Redeem) std::cout << "\nredemption ID " << hex(redemptionId(b));
    if (b.kind == BankKind::Borrow) std::cout << "\nloan ID " << hex(fedLoanId(b));
    if (b.kind == BankKind::FxTrade && b.side == kFxCustomerBuys) std::cout << "\ntrade ID " << hex(fxTradeId(b));
    std::cout << std::endl;
    if (r->code != wire::ResultCode::Accepted) {
        appendSentLog("forget " + hash + "\n", error);
        return 1;
    }
    return 0;
}

int bankCommand(BankKind kind) {
    const std::string what = (kind == BankKind::Borrow || kind == BankKind::Repay ? std::string() : std::string("bank-")) + bankKindName(kind);
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    Amount fee;
    if (!feeArg(fee, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << what << ": " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << what << ": " << error << "\n"; return 2; }
    BankTx b;
    b.network_id = opt("network");
    b.kind = kind;
    b.signer = me;
    b.nonce = freeNonces(*a, readSentLog(), 1).at(0);
    if (kind != BankKind::Found && !hashArg("bank", b.bank, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
    Integer ignored;
    switch (kind) {
    case BankKind::Found: {
        // --founders ADDR:X[,ADDR:X...]: the first is you; X is each founder's share. The capital is paid in
        // beforehand to the operations addresses (bank drill 2026-12-15); checked here so a founding is not
        // refused at inclusion for it.
        b.name = opt("name");
        std::stringstream in(opt("founders"));
        std::string part;
        while (std::getline(in, part, ',')) {
            const auto colon = part.rfind(':');
            BankFounder f;
            Amount x;
            if (colon == std::string::npos || !parseAmount(part.substr(colon + 1), x, error) || x == Amount(0)) {
                std::cerr << what << ": --founders ADDR:X[,ADDR:X...], got " << part << "\n";
                return 64;
            }
            f.address = part.substr(0, colon);
            f.share = x;
            b.founders.push_back(std::move(f));
        }
        if (b.founders.empty() || b.founders.front().address != me) {
            std::cerr << what << ": --founders must start with you (" << me << ")\n";
            return 64;
        }
        for (const auto& d : addressList(opt("deposit"))) b.roles.push_back({BankRole::Deposit, d});
        for (const auto& o : addressList(opt("operations"))) b.roles.push_back({BankRole::Operations, o});
        {
            std::vector<NoteMoney> none;
            if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
            Amount capital, held;
            bool partial = false;  // an answer carries at most 1,000 holdings: then the chain decides
            for (const auto& f : b.founders) capital = *capital.add(f.share);
            for (const auto& r : b.roles) {
                if (r.role != BankRole::Operations) continue;
                const auto oa = conn.account(r.address, 10, error);
                if (!oa) { std::cerr << what << ": " << error << "\n"; return 2; }
                std::size_t n = 0;
                held = *held.add(mainTotal(*oa, n));
                partial |= oa->truncated;
            }
            if (held < capital && !partial) {
                std::cerr << what << ": the operations addresses hold " << primeText(held) << " P, the shares declare " << primeText(capital)
                          << " P: pay the capital in first (send-many to the operations address)\n";
                return 1;
            }
        }
        for (const auto& c : bankFoundCosigners(b)) {  // keys of co-signers not yet registered are added as they sign
            BankSignature sg;
            sg.address = c;
            b.cosigners.push_back(sg);
        }
        break;
    }
    case BankKind::Redeem:
        if (!parseAmount(opt("amount"), b.amount, error) || b.amount == Amount(0)) { std::cerr << what << ": --amount X is needed\n"; return 64; }
        b.payee = opt("to").empty() ? me : opt("to");
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), b.money, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    case BankKind::Settle: {
        if (!hashArg("redemption", b.redemption, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
        query::BanksRequest q;
        q.bank = b.bank;
        q.redemption = b.redemption;
        const auto ans = askBanks(q, error);
        if (!ans) { std::cerr << what << ": " << error << "\n"; return 2; }
        const query::RedemptionEntry* r = nullptr;
        for (const auto& e : ans->redemptions)
            if (e.id == b.redemption) r = &e;
        if (!r) { std::cerr << what << ": no pending redemption " << hex(b.redemption) << " at this bank\n"; return 1; }
        std::cout << "  owed to " << r->redemption.payee << ": " << primeText(r->redemption.amount) << " P, due by height "
                  << r->redemption.due << "\n";
        // Bank drill fix 5: the chain pays it from the bank's operations addresses; this wallet pays the fee.
        std::vector<NoteMoney> none;
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    case BankKind::Reserve: {
        Amount x;
        if (!parseAmount(opt("amount"), x, error) || x == Amount(0)) { std::cerr << what << ": --amount X is needed\n"; return 64; }
        if (!planMoney(*a, x, rateOf(fee, *a), b.money, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    case BankKind::Release: {
        // The money comes out of the reserve account: planned from its holdings; the fee from yours.
        Amount x;
        if (!parseAmount(opt("amount"), x, error) || x == Amount(0)) { std::cerr << what << ": --amount X is needed\n"; return 64; }
        const auto ra = conn.account(reserveAddress(b.bank), 10, error);
        if (!ra) { std::cerr << what << ": " << error << "\n"; return 2; }
        // One release lists at most 256 primes, and a reserve holds small pieces (10% of each coin deposited):
        // a larger amount goes out in several releases (bank drill 2026-12-16, finding 1).
        const auto parts = releaseParts(*ra, x, error);
        if (parts.empty()) { std::cerr << what << ": reserve account: " << error << "\n"; return 1; }
        const auto nonces = freeNonces(*a, readSentLog(), parts.size());
        std::vector<NoteMoney> none;
        Amount fees;  // of all the releases, from one holding
        const Amount rate = rateOf(fee, *a);
        std::size_t pieces = 0;
        for (const auto& part : parts) pieces += 2 + part.size();
        if (!planMoney(*a, Amount(0), rate, none, b.fee_asset, fees, error, pieces - 2)) { std::cerr << what << ": " << error << "\n"; return 1; }
        if (parts.size() > 1)
            std::cout << what << ": " << primeText(x) << " P in " << parts.size() << " releases (each lists at most " << kMaxNoteMoney
                      << " primes); the chain checks the reserve rule at each\n";
        for (std::size_t i = 0; i < parts.size(); ++i) {
            b.money = parts[i];
            b.fee = *rate.mul(2 + parts[i].size());
            b.nonce = nonces.at(i);
            std::cout << what << ":\n";
            printBankTx(b, std::cout);
        }
        if (!confirm(what)) return 1;
        Amount sent;
        for (std::size_t i = 0; i < parts.size(); ++i) {
            b.money = parts[i];
            b.fee = *rate.mul(2 + parts[i].size());
            b.nonce = nonces.at(i);
            b.public_key.clear();
            if (const int rc = finishBank(b, k, a->key_registered, conn, what); rc != 0) {
                if (parts.size() > 1) std::cerr << what << ": stopped; " << primeText(sent) << " of " << primeText(x) << " P sent\n";
                return rc;
            }
            sent = *sent.add(moneyTotal(b.money));
        }
        return 0;
    }
    case BankKind::Borrow: {
        if (!parseAmount(opt("amount"), b.amount, error) || b.amount == Amount(0)) { std::cerr << what << ": --amount X is needed\n"; return 64; }
        std::stringstream in(opt("notes"));
        std::string part;
        while (std::getline(in, part, ',')) {
            Bytes raw;
            Hash256 id{};
            if (!unhex(part, raw) || raw.size() != 32) { std::cerr << what << ": --notes ID[,ID...] (64 hex digits each)\n"; return 64; }
            std::copy(raw.begin(), raw.end(), id.begin());
            b.notes.push_back(id);
        }
        if (b.notes.empty()) { std::cerr << what << ": --notes ID[,ID...] is needed\n"; return 64; }
        std::vector<NoteMoney> none;
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    case BankKind::Repay: {
        if (!hashArg("loan", b.loan, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
        query::BanksRequest q;
        q.bank = b.bank;
        const auto ans = askBanks(q, error);
        if (!ans) { std::cerr << what << ": " << error << "\n"; return 2; }
        const query::LoanEntry* l = nullptr;
        for (const auto& e : ans->loans)
            if (e.id == b.loan) l = &e;
        if (!l) { std::cerr << what << ": no open Fed loan " << hex(b.loan) << " of this bank\n"; return 1; }
        std::cout << "  owed to the Fed: " << primeText(fedLoanOwed(l->loan, ans->height + 1)) << " P in the next block ("
                  << rateText(l->loan.rate) << " a year for the blocks used), due by height " << l->loan.due << "\n";
        std::vector<NoteMoney> none;  // fix 5: as a settlement
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    case BankKind::Service: {
        // reference-bank.md: --endpoint HOST:PORT --service-key FILE (only its public key goes on chain), or --none.
        if (flag("none")) {
            if (!opt("endpoint").empty() || !opt("service-key").empty()) { std::cerr << what << ": --none takes no endpoint or key\n"; return 64; }
        } else {
            KeyPair s;
            if (opt("endpoint").empty() || !loadKey(opt("service-key"), opt("service-passphrase-file"), s, error, true)) {
                std::cerr << what << ": --endpoint HOST:PORT and --service-key FILE are needed (or --none)" << (error.empty() ? "" : ": " + error) << "\n";
                return 64;
            }
            b.name = opt("endpoint");
            b.evidence = s.public_key;
        }
        std::vector<NoteMoney> none;
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    case BankKind::Rate: {
        if (!parseRate(opt("rate"), b.rate)) { std::cerr << what << ": --rate PCT is needed (0 to 100, two decimals at most)\n"; return 64; }
        std::vector<NoteMoney> none;
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        break;
    }
    }
    std::cout << what << ":\n";
    printBankTx(b, std::cout);
    if (!confirm(what)) return 1;
    return finishBank(b, k, a->key_registered, conn, what);
}

// A co-signer of a founding signs the file; the last one sends it.

// ---------------------------------------------------------------- rings (T4)

std::optional<query::RingsAnswer> askRings(std::uint64_t after, std::string& error) {
    if (opt("query").empty()) { error = "needs --query PATH (the follower's query.sock)"; return std::nullopt; }
    bool refused = false;
    query::RingsRequest q;
    q.after = after;
    const auto ans = ask(opt("query"), opt("network"), q, error, refused);
    const auto* a = ans ? std::get_if<query::RingsAnswer>(&*ans) : nullptr;
    if (!a) {
        if (error.empty()) error = "unexpected answer";
        return std::nullopt;
    }
    return *a;
}

std::vector<query::RingInfo> allRings(std::uint64_t& height, std::string& error) {
    std::vector<query::RingInfo> out;
    for (std::uint64_t after = 0;;) {
        const auto a = askRings(after, error);
        if (!a) return {};
        height = a->height;
        out.insert(out.end(), a->rings.begin(), a->rings.end());
        if (!a->more || a->rings.empty()) return out;
        after = a->rings.back().number;
    }
}

int ringsList() {
    std::string error;
    std::uint64_t height = 0;
    const auto rings = allRings(height, error);
    if (!error.empty()) { std::cerr << "rings: " << error << "\n"; return 2; }
    std::cout << "height " << height << ": " << rings.size() << " ring(s)\n";
    for (const auto& r : rings)
        std::cout << "ring " << r.number << "  D=" << r.d.get_str() << "  opened " << r.opened << "  mined up to "
                  << (r.frontier == 0 ? std::string("-") : r.frontier.get_str()) << (r.paused ? "  PAUSED" : "") << "\n  payee "
                  << r.payee << (r.payee == r.founder ? " (founder)" : "  founder " + r.founder) << "\n  id " << hex(r.ring_id) << "\n"
                  << (r.lien_note == Hash256{} ? std::string()
                                               : "  pledged: note " + hex(r.lien_note) + ", owner " + r.lien_owner + ", grace " +
                                                     std::to_string(r.lien_grace) + " blocks\n")
                  << (r.auction_end == 0 ? std::string()
                                         : "  AT AUCTION until height " + std::to_string(r.auction_end) + ": best bid " +
                                               primeText(r.auction_amount) + " P by " + r.auction_best + "\n")
                  << (r.diverted_note == Hash256{} ? std::string()
                                                   : "  income to a creditor (account lien): note " + hex(r.diverted_note) +
                                                         ", owner " + r.diverted_owner + " (arrested)\n");
    return 0;
}

// State of an opening in progress, so a rerun resumes it: ~/.primechain-next/ring-open-<network>-<D>.
std::string ringOpenPath(const std::string& d) {
    const char* home = std::getenv("HOME");
    return std::string(home ? home : ".") + "/.primechain-next/ring-open-" + opt("network") + "-" + d;
}

int ringOpen() {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "ring-open: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    // The certificate: quadratic from the vectors file by --d, or cubic (type 2) from --cubic, in hex.
    struct Opening {
        Bytes certificate;
        Hash256 id{};
        std::uint64_t type{kQuadraticCertificateType};
        std::string d;  // the discriminant, as text
    };
    std::optional<Opening> field;
    if (!opt("cubic").empty()) {
        if (opt("query").empty()) { std::cerr << "ring-open: needs --cubic FILE and --query PATH\n"; return 64; }
        std::ifstream in(opt("cubic"));
        std::string line;
        Bytes raw;
        CubicCertificate cc;
        if (!std::getline(in, line) || !unhex(line, raw) || !decode(raw, cc, CertificateLimits{64u << 20, 1u << 20, 8}, error)) {
            std::cerr << "ring-open: no cubic certificate in " << opt("cubic") << (error.empty() ? "" : ": " + error) << "\n";
            return 1;
        }
        field = Opening{raw, cubicRingId(cc.form), kCubicCertificateType, cubicDiscriminant(cc.form).get_str()};
    } else {
        if (opt("d").empty() || opt("vectors").empty() || opt("query").empty()) {
            std::cerr << "ring-open: needs --d D, --vectors FILE and --query PATH (or --cubic FILE)\n";
            return 64;
        }
        try {
            for (auto& f : bench::loadFields(opt("vectors"), 1u << 20))
                if (f.D == Integer(opt("d"))) field = Opening{f.certificate, f.id, kQuadraticCertificateType, opt("d")};
        } catch (const std::exception& ex) {
            std::cerr << "ring-open: " << ex.what() << "\n";
            return 1;
        }
        if (!field) { std::cerr << "ring-open: no certificate for D = " << opt("d") << " in " << opt("vectors") << "\n"; return 1; }
    }
    std::uint64_t height = 0;
    for (const auto& r : allRings(height, error))
        if (r.ring_id == field->id) {
            std::cout << "ring-open: D = " << field->d << " is already ring " << r.number << " (payee " << r.payee << ")\n";
            return r.founder == me ? 0 : 1;
        }
    if (!error.empty()) { std::cerr << "ring-open: " << error << "\n"; return 2; }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "ring-open: " << error << "\n"; return 2; }
    // Resume: the salt and the commit already sent, if any.
    const std::string state_path = ringOpenPath(field->d);
    Bytes salt;
    Hash256 commit_hash{};
    RingCommit c;
    {
        std::ifstream in(state_path);
        std::string salt_hex, commit_hex;
        if (in >> salt_hex >> commit_hex) {
            Bytes raw;
            if (unhex(salt_hex, salt) && unhex(commit_hex, raw) && decode(raw, c, Limits{}, error)) commit_hash = sha3(raw);
            else salt.clear();
        }
    }
    if (salt.empty()) {
        Amount deposit = Amount::fromRaw(100000), fee;
        if (!opt("deposit").empty() && !parseAmount(opt("deposit"), deposit, error)) { std::cerr << "ring-open: bad --deposit\n"; return 64; }
        if (!feeArg(fee, error)) { std::cerr << "ring-open: " << error << "\n"; return 64; }
        const auto a = spendableAccount(conn, me, error);
        if (!a) { std::cerr << "ring-open: " << error << "\n"; return 2; }
        const Amount need = *deposit.add(*rateOf(fee, *a).mul(2));  // a commit is 2 pieces
        const wire::AccountHolding* best = nullptr;
        for (const auto& h : a->holdings)
            if (h.ring == 0 && !(h.amount < need) && (!best || best->amount < h.amount)) best = &h;
        if (!best) { std::cerr << "ring-open: no main-chain prime holding covers the deposit and fee (" << primeText(need) << " P)\n"; return 1; }
        salt.assign(kRingSaltBytes, 0);
        if (::getrandom(salt.data(), salt.size(), 0) != static_cast<ssize_t>(salt.size())) { std::cerr << "ring-open: no randomness\n"; return 1; }
        c.network_id = opt("network");
        c.discoverer = me;
        c.commitment = ringCommitment(c.network_id, me, salt, certificateHash(field->type, kVersion1, field->certificate));
        c.deposit_asset = best->asset;
        c.deposit = deposit;
        c.nonce = freeNonces(*a, readSentLog(), 1).at(0);
        if (!a->key_registered) c.public_key = k.public_key;
        auto sig = signWithKey(k.secret_key, ringCommitSigningPayload(c), error);
        if (!sig) { std::cerr << "ring-open: " << error << "\n"; return 1; }
        c.signature = *sig;
        std::cout << "ring-open: commit to D = " << field->d << (field->type == kCubicCertificateType ? " (cubic)" : "") << " (certificate " << field->certificate.size() << " bytes), deposit "
                  << primeText(deposit) << " P of p" << best->asset.get_str() << ", refunded when the reveal is valid\n";
        if (!confirm("ring-open")) return 1;
        std::filesystem::create_directories(std::filesystem::path(state_path).parent_path());
        {
            std::ofstream out(state_path, std::ios::trunc);
            out << hex(salt) << " " << hex(encode(c)) << "\n";
            if (!out.flush()) { std::cerr << "ring-open: cannot write " << state_path << "\n"; return 1; }
        }
        commit_hash = sha3(encode(c));
        appendSentLog("tx " + hex(commit_hash) + " " + std::to_string(c.nonce) + " " + std::to_string(std::time(nullptr)) + " ring-commit 0 " +
                          c.deposit_asset.get_str() + "\n", error);
        const auto r = conn.submit(c, 10, error);
        if (!r || r->code != wire::ResultCode::Accepted) {
            std::cerr << "ring-open: commit " << (r ? std::string(resultName(r->code)) + " " + r->reason : error) << "\n";
            std::filesystem::remove(state_path);
            return 1;
        }
        std::cout << "commit sent: " << hex(commit_hash) << "\n";
    } else {
        std::cout << "ring-open: resuming the commit " << hex(commit_hash) << "\n";
    }
    // Wait for the commit to be in a block, then reveal it.
    query::ItemAnswer item;
    for (int i = 0;; ++i) {
        bool refused = false;
        std::string why;
        query::ItemRequest q;
        q.hash = commit_hash;
        const auto ans = ask(opt("query"), opt("network"), q, why, refused);
        if (const auto* a = ans ? std::get_if<query::ItemAnswer>(&*ans) : nullptr) {
            item = *a;
            break;
        }
        if (i > 200) { std::cerr << "ring-open: the commit is not in a block after 10 minutes; rerun to keep waiting\n"; return 1; }
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }
    if (item.refused) {  // bank drill fix 1: the deposit was not taken; only the fee was paid
        std::cerr << "ring-open: the commit was refused in block " << item.height << ": " << item.reason << "\n";
        std::filesystem::remove(state_path);
        return 1;
    }
    std::cout << "commit in block " << item.height << " (position " << item.position << ")\n";
    RingReveal v;
    v.commit_height = item.height;
    v.commit_index = item.position;
    v.salt = salt;
    v.certificate_type = field->type;
    v.certificate = field->certificate;
    const auto r = conn.submit(v, 10, error);
    if (!r) { std::cerr << "ring-open: reveal: " << error << "\n"; return 2; }
    std::cout << "reveal: " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")") << "\n";
    if (r->code != wire::ResultCode::Accepted && r->reason.find("already") == std::string::npos) return 1;
    for (int i = 0; i < 200; ++i) {
        std::this_thread::sleep_for(std::chrono::seconds(3));
        for (const auto& ring : allRings(height, error))
            if (ring.ring_id == field->id) {
                std::cout << "ring " << ring.number << " opened in block " << ring.opened << ": D = " << ring.d.get_str() << ", payee "
                          << ring.payee << (ring.founder == me ? " (you)" : " (another discoverer came first)") << "\n";
                std::filesystem::remove(state_path);
                return ring.founder == me ? 0 : 1;
            }
    }
    std::cerr << "ring-open: revealed but not open yet (earlier commits may still be waiting); rerun to check\n";
    return 1;
}

// ring-find (docs/ring-find-design.md, 2026-12-15): pick a quadratic field nobody has opened, have PARI/GP
// make its PID certificate (gp runs as a separate program; PARI only finds), check the certificate with
// the chain's own verifier, write it as one FIELD line in the vectors format, and with --open hand it to
// ring-open. PARI's class group may assume GRH; the certificate itself is checked unconditionally.
namespace ringfind {

// The v2 generator (experiments/extensions/gen_quadratic_vectors_v2.gp) for one field, same output line.
const char* kScript = R"GP(
omegapol(D) = if(D % 4 == 1 || D % 4 == -3, x^2 - x + (1 - D)/4, x^2 - D/4);
mk(D) = if(D > 0, sqrt(D)/2, 2/Pi*sqrt(-D));
roots(f, q) = vecsort(apply(t -> lift(t), polrootsmod(f, q)));
co(nf, a) = my(v = lift(nfbasistoalg(nf, a))); [polcoef(v, 0), polcoef(v, 1)];
ht(nf, a) = my(c = co(nf, a)); c[1]^2 + c[2]^2;
unit(nf, bnf) = if(nf.r1 == 2, nfalgtobasis(nf, bnf.fu[1]), 0);
red(nf, g, u) = {
  if(u === 0, return(g));
  my(ui = nfeltpow(nf, u, -1), t);
  while(ht(nf, t = nfeltmul(nf, g, u)) < ht(nf, g), g = t);
  while(ht(nf, t = nfeltmul(nf, g, ui)) < ht(nf, g), g = t);
  g;
}
gen(bnf, nf, q, r, u) = {
  my(I = idealhnf(nf, q, x - r), g = bnfisprincipal(bnf, I, 3));
  if(g[1] != 0, return(0));
  co(nf, red(nf, nfalgtobasis(nf, g[2]), u));
}
fstr(fa) = my(s = ""); for(i = 1, #fa~, s = Str(s, if(i > 1, "*", ""), fa[i, 1], "^", fa[i, 2])); s;
emit(D) = {
  if(!isfundamental(D), print("NOTFUNDAMENTAL D=", D); return);
  my(f = omegapol(D), nf = nfinit(f), bnf = bnfinit(f, 1), gens = "", ok = 1, u);
  if(bnf.no > 1, print("NOCERT D=", D, " H=", bnf.no); return);
  u = unit(nf, bnf);
  forprime(q = 2, floor(mk(D)),
    my(rs = roots(f, q));
    if(#rs == 0, next);
    my(g = gen(bnf, nf, q, rs[1], u));
    if(g === 0, ok = 0; break);
    gens = Str(gens, if(gens == "", "", ","), q, ":", rs[1], ":", g[1], ":", g[2]));
  if(!ok, print("NOGEN D=", D); return);
  my(us = if(u === 0, "", my(c = co(nf, u)); Str(" UNIT=", c[1], ":", c[2])));
  print("FIELD D=", D, " FACTORS=", fstr(factor(abs(D))), " GENS=", gens, us);
}
)GP";

// Squarefree by trial division (|D| up to about 10^14 in practice).
bool squarefree(unsigned long long n) {
    for (unsigned long long p = 2; p * p <= n; ++p) {
        if (n % (p * p) == 0) return false;
        while (n % p == 0) n /= p;
    }
    return true;
}
bool fundamental(long long d) {
    if (d == 0 || d == 1) return false;
    const long long r = ((d % 4) + 4) % 4;
    const unsigned long long a = static_cast<unsigned long long>(d < 0 ? -d : d);
    if (r == 1) return squarefree(a);
    if (r != 0) return false;
    const long long m = d / 4, rm = ((m % 4) + 4) % 4;
    return (rm == 2 || rm == 3) && squarefree(a / 4);
}

// Run gp on one D; its stdout is the one result line. No shell: gp's path and arguments go to execvp.
bool runGp(const std::string& gp, long long d, std::string& line, std::string& error) {
    char path[] = "/tmp/ring-find-XXXXXX";
    const int fd = ::mkstemp(path);
    if (fd < 0) { error = "cannot make a temporary file"; return false; }
    const std::string body = std::string(kScript) + "emit(" + std::to_string(d) + ");\nquit;\n";
    const bool wrote = ::write(fd, body.data(), body.size()) == static_cast<ssize_t>(body.size());
    ::close(fd);
    if (!wrote) { ::unlink(path); error = "cannot write the gp script"; return false; }
    int out[2];
    if (::pipe(out) != 0) { ::unlink(path); error = "pipe failed"; return false; }
    const pid_t pid = ::fork();
    if (pid < 0) { ::unlink(path); error = "fork failed"; return false; }
    if (pid == 0) {
        ::dup2(out[1], 1);
        ::close(out[0]);
        ::close(out[1]);
        const char* argv[] = {gp.c_str(), "-q", "-f", "-D", "parisizemax=1G", path, nullptr};
        ::execvp(gp.c_str(), const_cast<char* const*>(argv));
        _exit(127);
    }
    ::close(out[1]);
    std::string text;
    char buf[1 << 16];
    for (ssize_t n; (n = ::read(out[0], buf, sizeof buf)) != 0;) {
        if (n < 0) { if (errno == EINTR) continue; break; }
        text.append(buf, static_cast<std::size_t>(n));
    }
    ::close(out[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    ::unlink(path);
    if (!WIFEXITED(status) || WEXITSTATUS(status) == 127) { error = "cannot run " + gp + " (install PARI/GP, or give --gp PATH)"; return false; }
    std::istringstream s(text);
    for (std::string l; std::getline(s, l);)
        if (l.rfind("FIELD ", 0) == 0 || l.rfind("NOCERT ", 0) == 0 || l.rfind("NOGEN ", 0) == 0 || l.rfind("NOTFUNDAMENTAL ", 0) == 0) {
            line = l;
            return true;
        }
    error = "gp gave no result line for D = " + std::to_string(d);
    return false;
}

// The chain's check, run locally before any money moves.
// too_big: refused only for the size limits (the caller tries another field); any other refusal is an error.
bool checkLine(const std::string& line, const Integer& frontier, bench::Field& field, bool& too_big, std::string& error) {
    too_big = false;
    char path[] = "/tmp/ring-find-XXXXXX";
    const int fd = ::mkstemp(path);
    if (fd < 0) { error = "cannot make a temporary file"; return false; }
    const std::string body = line + "\n";
    const bool wrote = ::write(fd, body.data(), body.size()) == static_cast<ssize_t>(body.size());
    ::close(fd);
    std::vector<bench::Field> fields;
    try {
        if (wrote) fields = bench::loadFields(path, std::size_t(1) << 30);
    } catch (const std::exception& ex) {
        error = ex.what();
    }
    ::unlink(path);
    if (fields.size() != 1) { if (error.empty()) error = "unreadable certificate line"; return false; }
    field = std::move(fields[0]);
    const CertificateLimits limits;
    QuadCertificate cert;
    if (field.certificate.size() > limits.certificate_bytes) {
        too_big = true;
        error = std::to_string(field.certificate.size()) + " bytes, above the " + std::to_string(limits.certificate_bytes) + "-byte certificate limit";
        return false;
    }
    if (!decode(field.certificate, cert, limits, error)) {
        too_big = error.find("size limit") != std::string::npos;
        error = "certificate encoding: " + error;
        return false;
    }
    if (frontier != 0 && !eligible(cert.d, frontier, limits.eligibility_exponent)) { error = "not eligible at the frontier " + frontier.get_str(); return false; }
    std::vector<Integer> primes;
    for (Integer q = 2;; mpz_nextprime(q.get_mpz_t(), q.get_mpz_t())) {
        primes.push_back(q);
        if (minkowskiBelow(cert.d, q)) break;  // as the engine: up to the first prime above M_K
    }
    const PrimeOracle oracle = [](const Integer& n) { return mpz_probab_prime_p(n.get_mpz_t(), 30) > 0; };
    const Integer f = frontier != 0 ? frontier : primes.back();
    if (!verifyCertificate(cert, f, primes, oracle, limits, error)) { error = "certificate: " + error; return false; }
    return true;
}

}  // namespace ringfind

std::optional<Integer> chainFrontier(std::string& error) {
    bool refused = false;
    const auto st = ask(opt("query"), opt("network"), query::StatusRequest{}, error, refused);
    const auto* sa = st ? std::get_if<query::StatusAnswer>(&*st) : nullptr;
    if (!sa || sa->status.empty()) { if (error.empty()) error = "no status from the follower"; return std::nullopt; }
    wire::Header h;
    h.type = static_cast<std::uint8_t>(wire::Type::Status);
    h.body_bytes = static_cast<std::uint32_t>(sa->status.size());
    wire::Message m;
    const auto ctx = wire::makeContext(opt("network"), wire::kPublicPort, defaultParameters());
    if (wire::decodeBody(h, sa->status, ctx, m, error) != wire::Refusal::None) return std::nullopt;
    const auto* x = std::get_if<wire::Status>(&m);
    if (!x) { error = "unexpected status"; return std::nullopt; }
    return x->chain_frontier;
}

int ringFind() {
    std::string error;
    // Offline (no --query): --frontier F stands in for the chain, and open rings are not known.
    Integer frontier = 0;
    std::set<Integer> open;
    if (!opt("query").empty()) {
        const auto f = chainFrontier(error);
        if (!f) { std::cerr << "ring-find: " << error << "\n"; return 2; }
        frontier = *f;
        std::uint64_t height = 0;
        for (const auto& r : allRings(height, error)) open.insert(r.d);
        if (!error.empty()) { std::cerr << "ring-find: " << error << "\n"; return 2; }
        std::cout << "ring-find: frontier " << frontier.get_str() << ", " << open.size() << " open ring(s)\n";
    } else if (!opt("frontier").empty()) {
        frontier = Integer(opt("frontier"));
    } else if (flag("open")) {
        std::cerr << "ring-find: --open needs --query PATH\n";
        return 64;
    }
    const std::string gp = opt("gp").empty() ? "gp" : opt("gp");
    const CertificateLimits limits;
    auto usable = [&](long long d) {
        if (!ringfind::fundamental(d) || open.count(Integer(static_cast<long>(d)))) return false;
        return frontier == 0 || eligible(Integer(static_cast<long>(d)), frontier, limits.eligibility_exponent);
    };
    // Candidates: --d D alone; otherwise random free real fields in [--from, --to] (default 5 to 10^5,
    // where units stay small), or upward from --from with --smallest.
    std::vector<long long> tried;
    long long from = 5, to = 100000;
    try {
        if (!opt("from").empty()) from = std::stoll(opt("from"));
        if (!opt("to").empty()) to = std::stoll(opt("to"));
    } catch (const std::exception&) { std::cerr << "ring-find: bad --from or --to\n"; return 64; }
    if (from > to) { std::cerr << "ring-find: --from is above --to\n"; return 64; }
    const std::uint64_t tries = number("count", 50);
    std::mt19937_64 rng(std::random_device{}());
    long long next_up = from;
    std::string line;
    bench::Field field;
    for (std::uint64_t attempt = 0; attempt < tries; ++attempt) {
        long long d = 0;
        if (!opt("d").empty()) {
            if (attempt > 0) break;
            try { d = std::stoll(opt("d")); } catch (const std::exception&) { std::cerr << "ring-find: bad --d\n"; return 64; }
            if (!ringfind::fundamental(d)) { std::cerr << "ring-find: D = " << d << " is not a fundamental discriminant\n"; return 1; }
            if (open.count(Integer(static_cast<long>(d)))) { std::cerr << "ring-find: D = " << d << " is already an open ring\n"; return 1; }
            if (frontier != 0 && !eligible(Integer(static_cast<long>(d)), frontier, limits.eligibility_exponent)) {
                std::cerr << "ring-find: D = " << d << " is not eligible yet (|D| <= F^2, F = " << frontier.get_str() << ")\n";
                return 1;
            }
        } else if (flag("smallest")) {
            while (next_up <= to && !usable(next_up)) ++next_up;
            if (next_up > to) break;
            d = next_up++;
        } else {
            std::uniform_int_distribution<long long> pick(from, to);
            for (int k = 0; k < 100000 && d == 0; ++k) {
                const long long c = pick(rng);
                if (usable(c) && std::find(tried.begin(), tried.end(), c) == tried.end()) d = c;
            }
            if (d == 0) break;
        }
        tried.push_back(d);
        if (!ringfind::runGp(gp, d, line, error)) { std::cerr << "ring-find: " << error << "\n"; return 1; }
        if (line.rfind("FIELD ", 0) != 0) {
            std::cout << "  D = " << d << ": " << line.substr(0, line.find(' ')) << (line.rfind("NOCERT", 0) == 0 ? " (class number above 1)" : "") << "\n";
            line.clear();
            continue;
        }
        bool too_big = false;
        if (!ringfind::checkLine(line, frontier, field, too_big, error)) {
            if (too_big) {
                std::cout << "  D = " << d << ": too large (" << error << ")\n";
                line.clear();
                continue;
            }
            std::cerr << "ring-find: D = " << d << ": the local check refused the certificate: " << error << "\n";
            return 1;
        }
        break;
    }
    if (line.empty()) { std::cerr << "ring-find: no certificate within the limits in " << tried.size() << " field(s) tried\n"; return 1; }
    const std::string d = field.D.get_str();
    std::string out = opt("out");
    if (out.empty()) {
        const char* home = std::getenv("HOME");
        out = std::string(home ? home : ".") + "/.primechain-next/ring-cert-" + (opt("network").empty() ? "offline" : opt("network")) + "-" + d + ".txt";
        std::filesystem::create_directories(std::filesystem::path(out).parent_path());
    }
    {
        std::ofstream f(out, std::ios::trunc);
        f << line << "\n";
        if (!f.flush()) { std::cerr << "ring-find: cannot write " << out << "\n"; return 1; }
    }
    std::cout << "ring-find: D = " << d << " is a PID; certificate " << field.certificate.size() << " bytes, unit "
              << field.unit_digits << " digits, checked; written to " << out << "\n";
    if (!flag("open")) return 0;
    g["d"] = d;
    g["vectors"] = out;
    return ringOpen();
}

int ringPayee() {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "ring-payee: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    if (opt("ring").empty() || opt("to").empty()) { std::cerr << "ring-payee: needs --ring N and --to ADDR\n"; return 64; }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "ring-payee: " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << "ring-payee: " << error << "\n"; return 2; }
    RingPayee p;
    p.network_id = opt("network");
    p.ring = std::stoull(opt("ring"));
    p.payee = opt("to");
    p.nonce = freeNonces(*a, readSentLog(), 1).at(0);
    if (!a->key_registered) p.public_key = k.public_key;
    auto sig = signWithKey(k.secret_key, ringPayeeSigningPayload(p), error);
    if (!sig) { std::cerr << "ring-payee: " << error << "\n"; return 1; }
    p.signature = *sig;
    std::cout << "ring-payee: ring " << p.ring << " pays " << p.payee << " from the next block\n";
    if (!confirm("ring-payee")) return 1;
    const auto r = conn.submit(p, 10, error);
    if (!r) { std::cerr << "ring-payee: " << error << "\n"; return 2; }
    std::cout << hex(sha3(encode(p))) << ": " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")") << "\n";
    return r->code == wire::ResultCode::Accepted ? 0 : 1;
}

// Puzzles part 1 (monetary-layer.md, "Puzzles, part 1"): list the protocol puzzles; solve one by commit and reveal.
// Light mode (docs/light-mode.md): every puzzle from one validator, one per answer. Each request gets a
// time limit; a stalled or closed connection is replaced by a fresh one (a bad line can freeze a
// connection without closing it), up to 3 tries.
std::optional<std::vector<query::PuzzleInfo>> puzzlesFrom(const std::string& where, std::uint64_t& height, std::string& error) {
    std::vector<query::PuzzleInfo> out;
    Hash256 after{};
    int failures = 0;
    std::optional<Connection> conn;
    for (std::size_t pages = 0; pages < 4 * kMaxOpenPuzzles + 1024; ++pages) {
        if (!conn) {
            conn.emplace(opt("network"));
            if (!connectTo(where, *conn, error)) {
                conn.reset();
                if (++failures >= 3) return std::nullopt;
                std::this_thread::sleep_for(std::chrono::seconds(1));
                continue;
            }
        }
        error.clear();
        const auto page = conn->puzzlePage(after, 5, error);
        if (!page) {
            conn.reset();
            if (++failures >= 3) return std::nullopt;
            continue;
        }
        height = page->height;
        if (!page->found) return out;
        out.push_back(query::PuzzleInfo{page->id, page->puzzle, page->vault});
        if (!page->more) return out;
        after = page->id;
    }
    error = "too many puzzle pages";
    return std::nullopt;
}

bool g_light_compared = false;  // light mode: two validators gave the same puzzles

std::vector<query::PuzzleInfo> allPuzzles(std::uint64_t& height, std::string& error) {
    std::vector<query::PuzzleInfo> out;
    if (opt("query").empty()) {  // light mode: ask the validators, two of them if given, and compare
        const auto list = connectList();
        if (list.empty()) { error = "needs --query PATH (a follower's query.sock) or --connect HOST:PORT[,HOST:PORT]"; return out; }
        for (int round = 0; round < 3; ++round) {
            std::vector<std::pair<std::uint64_t, std::vector<query::PuzzleInfo>>> got;
            std::string last_error;
            for (const auto& where : list) {
                std::uint64_t h = 0;
                std::string e;
                if (auto r = puzzlesFrom(where, h, e)) got.emplace_back(h, std::move(*r));
                else last_error = where + ": " + e;
                if (got.size() == 2) break;
            }
            if (got.empty()) { error = "no validator answered (" + last_error + ")"; return {}; }
            if (got.size() == 1) {
                if (list.size() > 1) std::cerr << "note: only one validator answered (" << last_error << "); not compared\n";
                height = got[0].first;
                return got[0].second;
            }
            if (got[0].second == got[1].second) {
                g_light_compared = true;
                height = std::min(got[0].first, got[1].first);
                return got[0].second;
            }
            if (got[0].first == got[1].first) {
                error = "the validators disagree about the puzzles at the same height " + std::to_string(got[0].first);
                return {};
            }
            std::this_thread::sleep_for(std::chrono::seconds(2));  // different heights: ask again
        }
        error = "the validators' answers kept differing (still at different heights after 3 tries)";
        return {};
    }
    query::PuzzlesRequest q;
    for (;;) {
        bool refused = false;
        const auto ans = ask(opt("query"), opt("network"), q, error, refused);
        const auto* a = ans ? std::get_if<query::PuzzlesAnswer>(&*ans) : nullptr;
        if (!a) {
            if (error.empty()) error = "no answer";
            return {};
        }
        height = a->height;
        out.insert(out.end(), a->puzzles.begin(), a->puzzles.end());
        if (!a->more || a->puzzles.empty()) return out;
        q.after = a->puzzles.back().id;
    }
}

const char* puzzleStatusName(Puzzle::Status s) {
    switch (s) {
    case Puzzle::Status::Opening: return "opening";
    case Puzzle::Status::Open: return "open";
    case Puzzle::Status::Solved: return "solved";
    case Puzzle::Status::Closing: return "closing";
    case Puzzle::Status::Closed: return "closed";
    }
    return "?";
}

int puzzlesList() {
    std::string error;
    std::uint64_t height = 0;
    const auto list = allPuzzles(height, error);
    if (!error.empty()) { std::cerr << "puzzles: " << error << "\n"; return 2; }
    if (flag("json")) {  // one object; numbers that can exceed 2^53 are strings, amounts are P text
        std::cout << "{\"network\":" << jsonString(opt("network")) << ",\"height\":" << height << ",\"source\":\""
                  << (opt("query").empty() ? (g_light_compared ? "two-validators" : "one-validator") : "follower")
                  << "\",\"puzzles\":[";
        for (std::size_t i = 0; i < list.size(); ++i) {
            const Puzzle& z = list[i].puzzle;
            const bool curve = z.spec.check == kPuzzleEcLog;
            std::cout << (i ? "," : "") << "{\"id\":\"" << hex(list[i].id) << "\",\"status\":\"" << puzzleStatusName(z.status)
                      << "\",\"check\":\"" << (curve ? "ec-discrete-log" : "discrete-log") << "\",\"p\":\"" << z.spec.p.get_str()
                      << "\",\"bits\":" << mpz_sizeinbase((curve ? z.spec.n : z.spec.p).get_mpz_t(), 2);
            if (curve)  // kind 2: the curve, G, its order n and P (bits is the size of n)
                std::cout << ",\"a\":\"" << z.spec.a.get_str() << "\",\"b\":\"" << z.spec.b.get_str() << "\",\"gx\":\""
                          << z.spec.gx.get_str() << "\",\"gy\":\"" << z.spec.gy.get_str() << "\",\"n\":\"" << z.spec.n.get_str()
                          << "\",\"px\":\"" << z.target.get_str() << "\",\"py\":\"" << z.target_y.get_str() << "\"";
            else
                std::cout << ",\"g\":\"" << z.spec.witness.get_str() << "\",\"h\":\"" << z.target.get_str() << "\"";
            std::cout << ",\"prize\":\"" << primeText(z.spec.prize) << "\",\"vault\":\""
                      << primeText(list[i].vault) << "\",\"deposit\":\"" << primeText(z.spec.deposit)
                      << "\",\"reveal_window\":" << z.spec.reveal_window << ",\"opened\":" << z.opened
                      << ",\"open_commits\":" << z.commits.size() << ",\"first_valid\":" << z.first_valid
                      << ",\"settled\":" << z.settled << ",\"winner\":" << jsonString(z.winner) << ",\"answer\":\""
                      << (z.status == Puzzle::Status::Solved ? z.answer.get_str() : std::string()) << "\",\"explanation\":\""
                      << hex(z.spec.explanation) << "\"}";
        }
        std::cout << "]}\n";
        return 0;
    }
    std::cout << "height " << height << ": " << list.size() << " puzzle(s)"
              << (opt("query").empty() ? (g_light_compared ? " (from two validators, the same; not checked here)"
                                                           : " (from one validator; not checked here)")
                                       : "")
              << "\n";
    for (const auto& x : list) {
        const Puzzle& z = x.puzzle;
        std::cout << "puzzle " << hex(x.id) << "  " << puzzleStatusName(z.status) << "\n";
        if (z.status == Puzzle::Status::Opening)
            std::cout << "  the prize is still arriving; the numbers to solve are drawn when it is complete\n";
        if (z.spec.check == kPuzzleEcLog)
            std::cout << "  elliptic-curve discrete log: find k with k G = P on y^2 = x^3 + a x + b mod p\n"
                      << "  p = " << z.spec.p.get_str() << " (" << mpz_sizeinbase(z.spec.p.get_mpz_t(), 2) << " bits)\n"
                      << "  a = " << z.spec.a.get_str() << "\n  b = " << z.spec.b.get_str() << "\n"
                      << "  G = (" << z.spec.gx.get_str() << ", " << z.spec.gy.get_str() << ")\n"
                      << "  n = " << z.spec.n.get_str() << " (the prime order of G, " << mpz_sizeinbase(z.spec.n.get_mpz_t(), 2) << " bits)\n"
                      << "  P = (" << z.target.get_str() << ", " << z.target_y.get_str() << ")\n";
        else
            std::cout << "  discrete log in F_p: find x with g^x = h mod p\n"
                      << "  p = " << z.spec.p.get_str() << " (" << mpz_sizeinbase(z.spec.p.get_mpz_t(), 2) << " bits)\n"
                      << "  g = " << z.spec.witness.get_str() << "\n"
                      << "  h = " << z.target.get_str() << "\n";
        std::cout << "  prize " << primeText(z.spec.prize) << " P (vault holds " << primeText(x.vault) << " P), deposit "
                  << primeText(z.spec.deposit) << " P, reveal window " << z.spec.reveal_window << " blocks\n"
                  << "  opened at height " << z.opened << ", " << z.commits.size() << " open commit(s)"
                  << (z.first_valid ? ", first valid reveal at height " + std::to_string(z.first_valid) : std::string()) << "\n"
                  << "  explanation " << hex(z.spec.explanation) << "\n";
        if (z.status == Puzzle::Status::Solved)
            std::cout << "  SOLVED at height " << z.settled << " by " << z.winner << (z.spec.check == kPuzzleEcLog ? ": k = " : ": x = ") << z.answer.get_str() << "\n";
    }
    return 0;
}

// State of a solve in progress, so a rerun resumes it: ~/.primechain-next/puzzle-<network>-<ID>.
std::string puzzleSolvePath(const std::string& id) {
    const char* home = std::getenv("HOME");
    return std::string(home ? home : ".") + "/.primechain-next/puzzle-" + opt("network") + "-" + id;
}

int puzzleSolve() {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "puzzle-solve: " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    if (opt("puzzle").empty() || opt("answer").empty() || opt("connect").empty()) {
        std::cerr << "puzzle-solve: needs --puzzle ID, --answer X and --connect HOST:PORT[,HOST:PORT] (and --query PATH\n"
                     "              to read the puzzles from a follower instead of the validators)\n";
        return 64;
    }
    Bytes raw_id;
    Hash256 id{};
    if (!unhex(opt("puzzle"), raw_id) || raw_id.size() != id.size()) { std::cerr << "puzzle-solve: bad --puzzle\n"; return 64; }
    std::copy(raw_id.begin(), raw_id.end(), id.begin());
    Integer answer;
    if (answer.set_str(opt("answer"), 10) != 0 || answer < 0) { std::cerr << "puzzle-solve: bad --answer\n"; return 64; }
    auto find = [&](std::uint64_t& height) -> std::optional<query::PuzzleInfo> {
        for (const auto& x : allPuzzles(height, error))
            if (x.id == id) return x;
        return std::nullopt;
    };
    std::uint64_t height = 0;
    auto info = find(height);
    if (!info) { std::cerr << "puzzle-solve: " << (error.empty() ? "no such puzzle" : error) << "\n"; return 1; }
    {  // check the answer locally first: a wrong one would only lose the deposit
        std::string why;
        if (!puzzleAnswerValid(info->puzzle, answer, why)) {
            std::cerr << "puzzle-solve: not a solution (" << why << ")\n";
            return 1;
        }
    }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "puzzle-solve: " << error << "\n"; return 2; }
    const std::string state_path = puzzleSolvePath(opt("puzzle"));
    Bytes salt;
    {
        std::ifstream in(state_path);
        std::string salt_hex;
        if (in >> salt_hex && !(unhex(salt_hex, salt) && salt.size() == kPuzzleSaltBytes)) salt.clear();
    }
    const Hash256 commitment = [&] {
        if (salt.empty()) return Hash256{};
        return puzzleCommitment(opt("network"), id, me, salt, answer);
    }();
    const bool committed = !salt.empty() && std::any_of(info->puzzle.commits.begin(), info->puzzle.commits.end(),
                                                         [&](const PuzzleCommitRecord& c) { return c.commitment == commitment; });
    if (salt.empty()) {
        if (info->puzzle.status != Puzzle::Status::Open || info->puzzle.first_valid != 0) {
            std::cerr << "puzzle-solve: the puzzle is " << puzzleStatusName(info->puzzle.status)
                      << (info->puzzle.first_valid ? " and already has a valid reveal: commits are closed" : "") << "\n";
            return 1;
        }
        const Amount deposit = info->puzzle.spec.deposit;
        Amount fee;
        if (!feeArg(fee, error)) { std::cerr << "puzzle-solve: " << error << "\n"; return 64; }
        const auto a = spendableAccount(conn, me, error);
        if (!a) { std::cerr << "puzzle-solve: " << error << "\n"; return 2; }
        const Amount need = *deposit.add(*rateOf(fee, *a).mul(2));  // a commit is 2 pieces
        const wire::AccountHolding* best = nullptr;
        for (const auto& h : a->holdings)
            if (h.ring == 0 && !(h.amount < need) && (!best || best->amount < h.amount)) best = &h;
        if (!best) { std::cerr << "puzzle-solve: no main-chain prime holding covers the deposit and fee (" << primeText(need) << " P)\n"; return 1; }
        salt.assign(kPuzzleSaltBytes, 0);
        if (::getrandom(salt.data(), salt.size(), 0) != static_cast<ssize_t>(salt.size())) { std::cerr << "puzzle-solve: no randomness\n"; return 1; }
        PuzzleTx c;
        c.network_id = opt("network");
        c.kind = PuzzleKind::Commit;
        c.puzzle = id;
        c.solver = me;
        c.commitment = puzzleCommitment(c.network_id, id, me, salt, answer);
        c.deposit_asset = best->asset;
        c.deposit = deposit;
        c.nonce = freeNonces(*a, readSentLog(), 1).at(0);
        if (!a->key_registered) c.public_key = k.public_key;
        auto sig = signWithKey(k.secret_key, puzzleSigningPayload(c), error);
        if (!sig) { std::cerr << "puzzle-solve: " << error << "\n"; return 1; }
        c.signature = *sig;
        std::cout << "puzzle-solve: commit to your answer (hidden until the reveal), deposit " << primeText(deposit) << " P of p"
                  << best->asset.get_str() << ", returned with a valid reveal\n";
        if (!confirm("puzzle-solve")) return 1;
        std::filesystem::create_directories(std::filesystem::path(state_path).parent_path());
        {
            std::ofstream out(state_path, std::ios::trunc);
            out << hex(salt) << "\n";
            if (!out.flush()) { std::cerr << "puzzle-solve: cannot write " << state_path << "\n"; return 1; }
        }
        const Hash256 h = sha3(encode(c));
        appendSentLog("tx " + hex(h) + " " + std::to_string(c.nonce) + " " + std::to_string(std::time(nullptr)) + " puzzle-commit 0 " +
                          c.deposit_asset.get_str() + "\n", error);
        const auto r = conn.submit(c, 10, error);
        if (!r || r->code != wire::ResultCode::Accepted) {
            std::cerr << "puzzle-solve: commit " << (r ? std::string(resultName(r->code)) + " " + r->reason : error) << "\n";
            std::filesystem::remove(state_path);
            return 1;
        }
        std::cout << "commit sent: " << hex(h) << "\n";
    } else {
        std::cout << "puzzle-solve: resuming (salt in " << state_path << ")\n";
    }
    // Wait until the commit is in a block, then reveal in a later block.
    const Hash256 mine = puzzleCommitment(opt("network"), id, me, salt, answer);
    std::uint64_t committed_at = 0;
    for (int i = 0; !committed && committed_at == 0; ++i) {
        info = find(height);
        if (!info) { std::cerr << "puzzle-solve: the puzzle is gone: " << error << "\n"; return 1; }
        for (const auto& c : info->puzzle.commits)
            if (c.commitment == mine) committed_at = c.height;
        if (committed_at) break;
        if (info->puzzle.status != Puzzle::Status::Open) { std::cerr << "puzzle-solve: the puzzle is " << puzzleStatusName(info->puzzle.status) << "\n"; return 1; }
        if (i > 200) { std::cerr << "puzzle-solve: the commit is not in a block after 10 minutes; rerun to keep waiting\n"; return 1; }
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }
    for (int i = 0; height <= committed_at && i < 200; ++i) {  // the reveal goes in a block after the commit's
        std::this_thread::sleep_for(std::chrono::seconds(3));
        info = find(height);
    }
    PuzzleTx v;
    v.network_id = opt("network");
    v.kind = PuzzleKind::Reveal;
    v.puzzle = id;
    v.solver = me;
    v.salt = salt;
    v.answer = answer;
    const auto r = conn.submit(v, 10, error);
    if (!r) { std::cerr << "puzzle-solve: reveal: " << error << "\n"; return 2; }
    std::cout << "reveal: " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")") << "\n";
    if (r->code != wire::ResultCode::Accepted && r->reason.find("already") == std::string::npos) return 1;
    for (int i = 0; i < 300; ++i) {
        std::this_thread::sleep_for(std::chrono::seconds(3));
        info = find(height);
        if (!info || info->puzzle.status != Puzzle::Status::Open) break;
    }
    if (!info) { std::cerr << "puzzle-solve: " << error << "\n"; return 2; }
    if (info->puzzle.status == Puzzle::Status::Solved) {
        std::filesystem::remove(state_path);
        if (info->puzzle.winner == me) {
            std::cout << "puzzle-solve: you won " << primeText(info->puzzle.spec.prize) << " P at height " << info->puzzle.settled << "\n";
            return 0;
        }
        std::cout << "puzzle-solve: an earlier commit won (" << info->puzzle.winner << "); your deposit is returned\n";
        return 1;
    }
    std::cout << "puzzle-solve: still open; rerun to keep watching\n";
    return 1;
}

int bankCosign() {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "bank-cosign: " << error << "\n"; return 1; }
    const std::string file = opt("file");
    std::ifstream f(file);
    std::string text;
    std::getline(f, text);
    Bytes raw;
    BankTx b;
    if (!unhex(text, raw) || !decode(raw, b, Limits{}, error)) { std::cerr << "bank-cosign: " << file << ": " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    BankSignature* slot = nullptr;
    for (auto& c : b.cosigners)
        if (c.address == me) slot = &c;
    if (b.kind != BankKind::Found || !slot) { std::cerr << "bank-cosign: " << me << " is not a co-signer of this founding\n"; return 1; }
    if (!slot->signature.empty()) { std::cerr << "bank-cosign: already signed by " << me << "\n"; return 1; }
    const Bytes payload = bankSigningPayload(b);
    if (!b.public_key.empty() && !verifyWithKey(b.public_key, payload, b.signature)) {
        std::cerr << "bank-cosign: the first founder's signature does not verify\n";
        return 1;
    }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << "bank-cosign: " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << "bank-cosign: " << error << "\n"; return 2; }
    std::cout << "bank-cosign: you sign this founding";
    for (const auto& fd : b.founders)
        if (fd.address == me) std::cout << " with a share of " << primeText(fd.share) << " P";
    std::cout << ":\n";
    printBankTx(b, std::cout);
    if (!confirm("bank-cosign")) return 1;
    if (!a->key_registered) slot->key = k.public_key;
    auto sig = signWithKey(k.secret_key, payload, error);
    if (!sig) { std::cerr << "bank-cosign: " << error << "\n"; return 1; }
    slot->signature = *sig;
    std::size_t missing = 0;
    for (const auto& c : b.cosigners) missing += c.signature.empty() ? 1 : 0;
    if (missing > 0) {
        std::ofstream o(file, std::ios::trunc);
        o << hex(encode(b)) << "\n";
        if (!o.flush()) { std::cerr << "bank-cosign: cannot write " << file << "\n"; return 1; }
        std::cout << "signed; " << missing << " co-signature(s) still missing:\n";
        for (const auto& c : b.cosigners)
            if (c.signature.empty()) std::cout << "  " << c.address << "\n";
        return 0;
    }
    const auto r = conn.submit(b, 10, error);
    if (!r) { std::cerr << "bank-cosign: " << error << "\n"; return 1; }
    std::cout << hex(sha3(encode(b))) << ": " << resultName(r->code) << (r->reason.empty() ? "" : " (" + r->reason + ")") << "\nbank ID "
              << hex(bankId(b)) << std::endl;
    return r->code == wire::ResultCode::Accepted ? 0 : 1;
}

// fx-quote: the bank signs a quote (no connection needed; the customer checks the signer is an operations address).
// ---------------------------------------------------------------- the bank protocol (customer side)

// A connection to a bank's service, checked against the chain: the endpoint and service key come from the bank
// record (via the follower), and the service proves it holds that key by signing a fresh challenge.
struct BankSession {
    int fd{-1};
    Hash256 bank{};
    Bytes service_key;
    bankproto::Hello hello;
    ~BankSession() { if (fd >= 0) ::close(fd); }
};

bool openBank(BankSession& s, std::string& error) {
    if (!hashArg("bank", s.bank, error)) return false;
    query::BanksRequest bq;
    bq.bank = s.bank;
    const auto ans = askBanks(bq, error);
    if (!ans) return false;
    if (ans->banks.empty()) { error = "no such bank"; return false; }
    const auto& b = ans->banks.front();
    if (b.endpoint.empty()) { error = "this bank has no service in its record (bank-service)"; return false; }
    s.service_key = b.service_key;
    s.fd = bankproto::connectTo(b.endpoint, 10, error);
    if (s.fd < 0) return false;
    bankproto::HelloRequest r;
    if (!randomBytes(r.challenge.data(), r.challenge.size())) { error = "no randomness"; return false; }
    bankproto::Message m;
    if (!bankproto::sendMessage(s.fd, r, opt("network"), error) || !bankproto::receiveMessage(s.fd, opt("network"), 15, m, error)) return false;
    const auto* h = std::get_if<bankproto::Hello>(&m);
    if (!h) { error = "the service did not say hello"; return false; }
    if (h->network != opt("network") || h->bank != s.bank || h->challenge != r.challenge || h->service_key != s.service_key ||
        !verifyWithKey(s.service_key, bankproto::signingPayload(*h), h->signature)) {
        error = "the service at " + b.endpoint + " does not prove it is this bank (its key or signature does not match the record)";
        return false;
    }
    s.hello = *h;
    return true;
}

// One signed request and its answer (a refusal comes back as the error).
bool bankAsk(BankSession& s, const bankproto::Message& request, bankproto::Message& answer, std::string& error) {
    if (!bankproto::sendMessage(s.fd, request, opt("network"), error) || !bankproto::receiveMessage(s.fd, opt("network"), 30, answer, error))
        return false;
    if (const auto* r = std::get_if<bankproto::Refused>(&answer)) { error = "the bank refused: " + r->reason; return false; }
    return true;
}

int bankHello() {
    std::string error;
    BankSession s;
    if (!openBank(s, error)) { std::cerr << "bank-hello: " << error << "\n"; return 2; }
    std::cout << "bank " << hex(s.bank) << ": its service proved the key in its record (" << hex(sha3(s.service_key)).substr(0, 16)
              << "); protocol " << s.hello.version << ", height " << s.hello.height << "\n  offers:";
    for (const auto& f : s.hello.features) std::cout << " " << f;
    std::cout << "\n";
    return 0;
}

int bankPrices() {
    std::string error;
    BankSession s;
    if (!openBank(s, error)) { std::cerr << "bank-prices: " << error << "\n"; return 2; }
    bankproto::Message m;
    if (!bankAsk(s, bankproto::PricesRequest{}, m, error)) { std::cerr << "bank-prices: " << error << "\n"; return 1; }
    const auto* p = std::get_if<bankproto::Prices>(&m);
    if (!p || p->bank != s.bank || p->network != opt("network") || !verifyWithKey(s.service_key, bankproto::signingPayload(*p), p->signature)) {
        std::cerr << "bank-prices: the answer is not signed by this bank's service\n";
        return 1;
    }
    std::cout << "prices of bank " << hex(s.bank).substr(0, 16) << " at height " << p->height << " (indicative to " << p->until
              << "; a quote is what binds), in P per whole coin:\n";
    for (const auto& l : p->lines)
        std::cout << "  " << fxCurrencyName(l.currency) << ": the bank buys at " << (l.bank_buys == Amount{} ? std::string("-") : primeText(l.bank_buys))
                  << " (up to " << coinText(l.max_buy, l.currency) << "), sells at "
                  << (l.bank_sells == Amount{} ? std::string("-") : primeText(l.bank_sells)) << " (up to " << coinText(l.max_sell, l.currency) << ")\n";
    return 0;
}

// fx-request: ask the bank's service for a signed quote and keep it in a file (for fx-buy, fx-order, fx-dispute).
int fxRequest() {
    std::string error;
    bankproto::QuoteRequest r;
    const std::string side = opt("side");
    r.side = side == "buy" ? kFxCustomerBuys : side == "sell" ? kFxCustomerSells : 0;
    const bool by_primes = !opt("primes").empty();
    if (!parseCurrency(opt("currency"), r.currency) || r.side == 0 || opt("out").empty() || by_primes == !opt("amount").empty() ||
        (by_primes ? !parseAmount(opt("primes"), r.primes, error) : !parseCoin(opt("amount"), r.currency, r.other))) {
        std::cerr << "fx-request: needs --bank ID --currency BTC|USDT --side buy|sell, --primes X or --amount N, and --out FILE\n";
        return 64;
    }
    BankSession s;
    if (!openBank(s, error)) { std::cerr << "fx-request: " << error << "\n"; return 2; }
    bankproto::Message m;
    if (!bankAsk(s, r, m, error)) { std::cerr << "fx-request: " << error << "\n"; return 1; }
    const auto* a = std::get_if<bankproto::QuoteAnswer>(&m);
    const FxQuote* q = a ? &a->quote : nullptr;
    if (!q || q->bank != s.bank || q->network != opt("network") || q->key != s.service_key || q->currency != r.currency || q->side != r.side ||
        (by_primes ? q->primes != r.primes : q->other != r.other)) {
        std::cerr << "fx-request: the answer is not this bank's quote for what was asked\n";
        return 1;
    }
    std::ofstream f(opt("out"), std::ios::trunc);
    f << hex(encodeQuote(*q)) << "\n";
    if (!f.flush()) { std::cerr << "fx-request: cannot write " << opt("out") << "\n"; return 1; }
    std::cout << "quote " << hex(quoteId(*q)) << ": you " << (q->side == kFxCustomerBuys ? "buy " : "sell ") << coinText(q->other, q->currency)
              << " " << fxCurrencyName(q->currency) << " for " << primeText(q->primes) << " P, valid to height " << q->until << "\n"
              << (q->side == kFxCustomerBuys ? "  to accept: fx-buy --quote " + opt("out") + " --receive-address YOUR_ADDRESS (the bank sends there; your primes stay locked until it does)\n"
                                             : std::string("  to accept: fx-order (the bank gives you an address to pay)\n"));
    return 0;
}

// fx-order: sell currency to a bank. Sends the quote with the customer's prime address and a refund address;
// the bank's signed answer says where to pay, exactly how much, and by which height.
int fxOrder() {
    std::string error;
    FxQuote q;
    if (!readQuote(opt("quote"), q, error)) { std::cerr << "fx-order: " << error << "\n"; return 64; }
    if (q.side != kFxCustomerSells) { std::cerr << "fx-order: this quote is for buying; lock the primes with fx-buy\n"; return 64; }
    Address to = opt("to");
    if (to.empty() && !opt("key").empty()) {
        Bytes pub;
        if (!readPublicKey(opt("key"), pub, error)) { std::cerr << "fx-order: " << error << "\n"; return 1; }
        to = addressOfKey(pub);
    }
    if (to.empty() || opt("refund-address").empty()) {
        std::cerr << "fx-order: needs --quote FILE, --to ADDR (or --key FILE) for the primes, and --refund-address ADDR on the other chain\n";
        return 64;
    }
    BankSession s;
    std::string bank_hex = hex(q.bank);
    g["bank"] = bank_hex;
    if (!openBank(s, error)) { std::cerr << "fx-order: " << error << "\n"; return 2; }
    if (q.key != s.service_key) { std::cerr << "fx-order: the quote is not signed by this bank's service key\n"; return 1; }
    bankproto::Message m;
    if (!bankAsk(s, bankproto::FxOrder{encodeQuote(q), to, opt("refund-address")}, m, error)) { std::cerr << "fx-order: " << error << "\n"; return 1; }
    const auto* a = std::get_if<bankproto::OrderAck>(&m);
    if (!a || a->bank != s.bank || a->network != opt("network") || a->quote != quoteId(q) || a->customer != to ||
        a->other_address != opt("refund-address") || !verifyWithKey(s.service_key, bankproto::signingPayload(*a), a->signature)) {
        std::cerr << "fx-order: the answer is not this bank's signed acknowledgement of the order\n";
        return 1;
    }
    if (!opt("out").empty()) {  // the signed acknowledgement: the customer's evidence if the bank does not pay
        std::ofstream f(opt("out"), std::ios::trunc);
        f << hex(bankproto::encodeBody(*a)) << "\n";
    }
    std::cout << "order " << hex(a->order) << "\n  pay exactly " << coinText(a->amount, q.currency) << " " << fxCurrencyName(q.currency)
              << " to " << a->deposit << "\n  before height " << a->until << " (the price holds if the payment is seen by then)\n"
              << "  you receive " << primeText(q.primes) << " P at " << to << " once the payment is final\n"
              << "  follow it: fx-status --bank " << bank_hex << " --order " << hex(a->order) << "\n";
    if (q.currency == kFxUsdtTron && a->amount != q.other)
        std::cout << "  (the exact amount, a fraction of a cent below the quote, is how the bank tells this payment apart)\n";
    return 0;
}

int fxStatus() {
    std::string error;
    bankproto::OrderStatusRequest r;
    if (!hashArg("order", r.order, error)) { std::cerr << "fx-status: needs --bank ID --order ID\n"; return 64; }
    BankSession s;
    if (!openBank(s, error)) { std::cerr << "fx-status: " << error << "\n"; return 2; }
    bankproto::Message m;
    if (!bankAsk(s, r, m, error)) { std::cerr << "fx-status: " << error << "\n"; return 1; }
    const auto* st = std::get_if<bankproto::OrderStatus>(&m);
    if (!st || st->order != r.order || st->bank != s.bank || !verifyWithKey(s.service_key, bankproto::signingPayload(*st), st->signature)) {
        std::cerr << "fx-status: the answer is not signed by this bank's service\n";
        return 1;
    }
    std::cout << "order " << hex(st->order) << ": " << st->state << " (height " << st->height << ")\n";
    if (!st->other_tx.empty()) std::cout << "  on the other chain: " << st->other_tx << "\n";
    if (st->prime_tx != Hash256{}) std::cout << "  on our chain: " << hex(st->prime_tx) << "\n";
    return 0;
}

int fxQuote() {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << "fx-quote: " << error << "\n"; return 1; }
    FxQuote q;
    q.network = opt("network");
    q.signer = addressOfKey(k.public_key);
    q.key = k.public_key;
    const std::string side = opt("side");
    q.side = side == "buy" ? kFxCustomerBuys : side == "sell" ? kFxCustomerSells : 0;
    if (!hashArg("bank", q.bank, error) || !parseCurrency(opt("currency"), q.currency) || q.side == 0 ||
        !parseAmount(opt("primes"), q.primes, error) || q.primes == Amount(0) || !parseCoin(opt("amount"), q.currency, q.other) ||
        opt("until").empty() || opt("until").find_first_not_of("0123456789") != std::string::npos || opt("until").size() > 18 ||
        opt("out").empty()) {
        std::cerr << "fx-quote: needs --bank ID --currency BTC|USDT --side buy|sell --primes X --amount N --until HEIGHT --out FILE\n";
        return 64;
    }
    q.until = std::stoull(opt("until"));
    auto sig = signWithKey(k.secret_key, quotePayload(q), error);
    if (!sig) { std::cerr << "fx-quote: " << error << "\n"; return 1; }
    q.signature = *sig;
    std::ofstream f(opt("out"), std::ios::trunc);
    f << hex(encodeQuote(q)) << "\n";
    if (!f.flush()) { std::cerr << "fx-quote: cannot write " << opt("out") << "\n"; return 1; }
    std::cout << "quote " << hex(quoteId(q)) << ": the customer " << (q.side == kFxCustomerBuys ? "buys " : "sells ") << coinText(q.other, q.currency)
              << " " << fxCurrencyName(q.currency) << " for " << primeText(q.primes) << " P, valid to height " << q.until << "\n";
    return 0;
}

// fx-buy, fx-pay, fx-fill, fx-refund, fx-dispute: FX transactions.
int fxCommand(const std::string& what) {
    std::string error;
    KeyPair k;
    if (!loadKey(opt("key"), opt("passphrase-file"), k, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    const Address me = addressOfKey(k.public_key);
    Amount fee;
    if (!feeArg(fee, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
    FxQuote q;
    const bool with_quote = what == "fx-buy" || what == "fx-pay" || what == "fx-dispute";
    if (with_quote && !readQuote(opt("quote"), q, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
    Connection conn(opt("network"));
    if (!connect(conn, error)) { std::cerr << what << ": " << error << "\n"; return 2; }
    const auto a = spendableAccount(conn, me, error);
    if (!a) { std::cerr << what << ": " << error << "\n"; return 2; }
    BankTx b;
    b.network_id = opt("network");
    b.signer = me;
    b.nonce = freeNonces(*a, readSentLog(), 1).at(0);
    std::vector<NoteMoney> none;
    if (what == "fx-buy" || what == "fx-pay") {
        if (what == "fx-buy" && q.side != kFxCustomerBuys) { std::cerr << what << ": this quote is for the customer selling\n"; return 64; }
        if (what == "fx-pay" && q.side != kFxCustomerSells) { std::cerr << what << ": this quote is for the customer buying\n"; return 64; }
        if (what == "fx-buy" && a->height > q.until) { std::cerr << what << ": the quote expired at height " << q.until << "\n"; return 1; }
        // Reference bank step 3: the bank's desk names its order, whose payment deadline (not the quote's
        // few blocks) held the price; the desk's records decide.
        if (what == "fx-pay" && a->height > q.until && opt("order").empty()) {
            std::cerr << what << ": the quote expired at height " << q.until << " (the customer chooses a refund or a new quote)\n";
            return 1;
        }
        if (what == "fx-buy") {  // the quote must come from an operations address of the bank
            query::BanksRequest bq;
            bq.bank = q.bank;
            const auto ans = askBanks(bq, error);
            if (!ans || ans->banks.empty()) { std::cerr << what << ": cannot look up the bank: " << error << "\n"; return 2; }
            // Signed by the bank's service key (its record, reference-bank.md) or by an operations address.
            bool ops = !ans->banks.front().service_key.empty() && addressOfKey(ans->banks.front().service_key) == q.signer;
            for (const auto& r : ans->banks.front().roles) ops |= r.role == BankRole::Operations && r.address == q.signer;
            if (!ops) { std::cerr << what << ": the quote is not signed by this bank's service key or an operations address\n"; return 1; }
            // Reference bank step 4 (agreed 2026-12-18): a quote of the bank's service is ordered first. The order
            // names where the bank sends the coins; its signed receipt is the customer's evidence. Then the lock.
            const Bytes& service_key = ans->banks.front().service_key;
            if (!service_key.empty() && addressOfKey(service_key) == q.signer) {
                const std::string receive = opt("receive-address");
                if (receive.empty()) {
                    std::cerr << what << ": needs --receive-address ADDR: your " << fxCurrencyName(q.currency)
                              << " address, where the bank sends the coins\n";
                    return 64;
                }
                BankSession s;
                g["bank"] = hex(q.bank);
                if (!openBank(s, error)) { std::cerr << what << ": " << error << "\n"; return 2; }
                bankproto::Message m;
                if (!bankAsk(s, bankproto::FxOrder{encodeQuote(q), me, receive}, m, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
                const auto* ack = std::get_if<bankproto::OrderAck>(&m);
                if (!ack || ack->bank != s.bank || ack->network != opt("network") || ack->quote != quoteId(q) || ack->customer != me ||
                    ack->other_address != receive || ack->amount != q.other ||
                    !verifyWithKey(s.service_key, bankproto::signingPayload(*ack), ack->signature)) {
                    std::cerr << what << ": the answer is not this bank's signed acknowledgement of the order\n";
                    return 1;
                }
                if (!opt("out").empty()) {  // the signed receipt: the customer's evidence if the bank does not send
                    std::ofstream f(opt("out"), std::ios::trunc);
                    f << hex(bankproto::encodeBody(*ack)) << "\n";
                }
                std::cout << "order " << hex(ack->order) << ": the bank sends " << coinText(ack->amount, q.currency) << " "
                          << fxCurrencyName(q.currency) << " to " << receive << " once your primes are locked (by height "
                          << ack->until << ")\n  follow it: fx-status --bank " << hex(q.bank) << " --order " << hex(ack->order) << "\n";
            }
        }
        b.kind = BankKind::FxTrade;
        b.bank = q.bank;
        b.currency = q.currency;
        b.side = q.side;
        b.other_amount = q.other;
        b.quote = quoteId(q);
        if (what == "fx-pay") {
            b.payee = opt("to");
            if (b.payee.empty() || !hashArg("other-tx", b.other_tx, error)) { std::cerr << what << ": needs --to ADDR --other-tx TXID\n"; return 64; }
        }
        if (what == "fx-pay") {  // step 3 (agreed 2026-12-17): the amount; the chain pays from the operations addresses
            b.amount = q.primes;
            if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
        } else if (!planMoney(*a, q.primes, rateOf(fee, *a), b.money, b.fee_asset, b.fee, error)) {
            std::cerr << what << ": " << error << "\n";
            return 1;
        }
    } else if (what == "fx-fill" || what == "fx-refund") {
        b.kind = BankKind::FxFill;
        if (!hashArg("bank", b.bank, error) || !hashArg("trade", b.trade, error)) { std::cerr << what << ": needs --bank ID --trade ID\n"; return 64; }
        if (what == "fx-fill" && !hashArg("other-tx", b.other_tx, error)) { std::cerr << what << ": needs --other-tx TXID\n"; return 64; }
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    } else {  // fx-dispute: the quote is the evidence
        b.kind = BankKind::FxDispute;
        b.bank = q.bank;
        b.evidence = encodeQuote(q);
        if (!opt("trade").empty()) {
            if (!hashArg("trade", b.trade, error)) { std::cerr << what << ": " << error << "\n"; return 64; }
        } else {
            b.currency = q.currency;
            b.quote = quoteId(q);
            if (!hashArg("other-tx", b.other_tx, error)) { std::cerr << what << ": needs --trade ID, or --other-tx TXID (your payment)\n"; return 64; }
        }
        if (!planMoney(*a, Amount(0), rateOf(fee, *a), none, b.fee_asset, b.fee, error)) { std::cerr << what << ": " << error << "\n"; return 1; }
    }
    // The public key is part of a first transaction (and so of the trade ID): show the ID it will have.
    if (!a->key_registered) b.public_key = k.public_key;
    std::cout << what << ":\n";
    printBankTx(b, std::cout);
    if (!confirm(what)) return 1;
    return finishBank(b, k, a->key_registered, conn, what);
}

// fx-orders: a bank's open FX trades, its positions and the valuation prices (the desk's order list).
int fxOrders() {
    std::string error;
    query::BanksRequest q;
    if (!hashArg("bank", q.bank, error)) { std::cerr << "fx-orders: " << error << "\n"; return 64; }
    const auto a = askBanks(q, error);
    if (!a) { std::cerr << "fx-orders: " << error << "\n"; return 2; }
    if (a->banks.empty()) { std::cerr << "fx-orders: no such bank\n"; return 1; }
    const auto& b = a->banks.front();
    auto stage = [&](const FxLock& l) -> std::string {
        if (l.disputed) return "disputed";
        if (l.filled_at == 0) return "to fill";
        return "filled";
    };
    if (flag("json")) {
        std::cout << "{\"height\":" << a->height << ",\"bank\":\"" << hex(b.id) << "\",\"disputes\":" << b.fx_disputes << ",\"unverified_claims\":" << b.fx_claims << ",\"positions\":[";
        for (std::size_t i = 0; i < b.fx.size(); ++i) {
            const auto& [c, p] = b.fx[i];
            std::cout << (i ? "," : "") << "{\"currency\":\"" << fxCurrencyName(c) << "\",\"bought\":\"" << coinText(p.bought, c)
                      << "\",\"sold\":\"" << coinText(p.sold, c) << "\"}";
        }
        std::cout << "],\"prices\":[";
        for (std::size_t i = 0; i < a->fx_prices.size(); ++i)
            std::cout << (i ? "," : "") << "{\"currency\":\"" << fxCurrencyName(a->fx_prices[i].first) << "\",\"primes_per_coin\":\""
                      << primeText(a->fx_prices[i].second) << "\"}";
        std::cout << "],\"trades\":[";
        for (std::size_t i = 0; i < a->fx_locks.size(); ++i) {
            const auto& [id, l] = a->fx_locks[i];
            std::cout << (i ? "," : "") << "{\"id\":\"" << hex(id) << "\",\"customer\":\"" << l.customer << "\",\"currency\":\""
                      << fxCurrencyName(l.currency) << "\",\"amount\":\"" << coinText(l.other_amount, l.currency) << "\",\"primes\":\""
                      << primeText(moneyTotal(l.money)) << "\",\"stage\":\"" << stage(l) << "\",\"due\":" << l.due
                      << ",\"deadline\":" << l.deadline << ",\"quote\":\"" << hex(l.quote) << "\"}";
        }
        std::cout << "]}\n";
        return 0;
    }
    std::cout << "height " << a->height << ": bank " << hex(b.id) << ", " << b.fx_disputes << " FX dispute(s) of filled trades, "
              << b.fx_claims << " unverified claim(s)\n";
    for (const auto& [c, p] : b.fx) {
        const bool lg = !(p.bought < p.sold);
        const Amount net = lg ? *p.bought.sub(p.sold) : *p.sold.sub(p.bought);
        std::cout << "  " << fxCurrencyName(c) << ": bought " << coinText(p.bought, c) << ", sold " << coinText(p.sold, c) << ", "
                  << (net == Amount(0) ? std::string("flat") : (lg ? "long " : "short ") + coinText(net, c)) << "\n";
    }
    for (const auto& [c, price] : a->fx_prices)
        std::cout << "  valuation price " << fxCurrencyName(c) << ": " << primeText(price) << " P per coin (median of recent trades)\n";
    for (const auto& [id, l] : a->fx_locks) {
        std::cout << "trade " << hex(id) << ": " << l.customer << " buys " << coinText(l.other_amount, l.currency) << " "
                  << fxCurrencyName(l.currency) << " for " << primeText(moneyTotal(l.money)) << " P; " << stage(l);
        if (l.disputed) std::cout << " (held until the bank refunds)";
        else if (l.filled_at == 0) std::cout << " by height " << l.due << ", else the primes go back";
        else std::cout << " in " << hex(l.other_tx) << "; the primes go to the bank after height " << l.due;
        std::cout << "\n";
    }
    return 0;
}

int banksList() {
    std::string error;
    query::BanksRequest q;
    if (!opt("bank").empty() && !hashArg("bank", q.bank, error)) { std::cerr << "banks: " << error << "\n"; return 64; }
    if (!opt("key").empty() || !opt("address").empty()) {
        q.address = addressArg(error);
        if (q.address.empty()) { std::cerr << "banks: " << error << "\n"; return 64; }
    }
    if (!opt("after").empty() && !hashArg("after", q.after, error)) { std::cerr << "banks: " << error << "\n"; return 64; }
    const auto a = askBanks(q, error);
    if (!a) { std::cerr << "banks: " << error << "\n"; return 2; }
    const auto arriving = [&](const Hash256& loan) {  // what the Fed still pays out on it
        for (const auto& [id, left] : a->arriving)
            if (id == loan) return left;
        return Amount{};
    };
    const bool json = flag("json");
    if (json) std::cout << "{\"height\":" << a->height << ",\"banks\":[";
    else std::cout << "height " << a->height << ": " << a->banks.size() << " bank(s)\n";
    bool first = true;
    for (const auto& b : a->banks) {
        Amount capital;
        for (const auto& [o, x] : b.owners) capital = *capital.add(x);
        if (json) {
            std::cout << (first ? "" : ",") << "{\"id\":\"" << hex(b.id) << "\",\"name\":" << jsonText(b.name) << ",\"registered\":"
                      << b.registered << ",\"active\":" << (b.active ? "true" : "false") << ",\"frozen\":" << (b.frozen ? "true" : "false")
                      << ",\"capital\":\"" << primeText(capital) << "\",\"deposits\":\"" << primeText(b.deposits)
                      << "\",\"customers\":" << b.customers << ",\"reserve_account\":\"" << b.reserve << "\",\"rate_bp\":" << b.rate;
            if (b.next_rate_at != 0) std::cout << ",\"next_rate_bp\":" << b.next_rate << ",\"next_rate_at\":" << b.next_rate_at;
            std::cout << ",\"fed_shares\":\"" << primeText(b.fed_shares) << "\",\"reserve_short\":" << (b.reserve_short ? "true" : "false");
            if (!q.address.empty()) std::cout << ",\"your_deposit\":\"" << primeText(b.deposit) << "\"";
            std::cout << ",\"roles\":[";
            for (std::size_t i = 0; i < b.roles.size(); ++i)
                std::cout << (i ? "," : "") << "{\"role\":\"" << (b.roles[i].role == BankRole::Deposit ? "deposit" : "operations")
                          << "\",\"address\":\"" << b.roles[i].address << "\"}";
            std::cout << "]}";
        } else {
            std::cout << "bank " << hex(b.id) << (b.name.empty() ? "" : " \"" + b.name + "\"") << "\n"
                      << "  " << (b.frozen ? "FROZEN since height " + std::to_string(b.frozen_at) : b.active ? std::string("active") : std::string("waiting (parameter 84)"))
                      << ", registered at height " << b.registered << "\n"
                      << "  capital " << primeText(capital) << " P from " << b.owners.size() << " owner(s); deposits "
                      << primeText(b.deposits) << " P from " << b.customers << " customer(s)\n";
            for (const auto& r : b.roles)
                std::cout << "  " << (r.role == BankRole::Deposit ? "deposit to: " : "operations: ") << r.address << "\n";
            std::cout << "  reserve account: " << b.reserve << "\n";
            if (!b.endpoint.empty())
                std::cout << "  service: " << b.endpoint << ", key " << hex(sha3(b.service_key)).substr(0, 16) << "\n";
            std::cout << "  Fed shares paid in: " << primeText(b.fed_shares) << " P" << (b.reserve_short ? "; SHORT of its reserve: takes no deposits until filled" : "") << "\n";
            std::cout << "  deposit rate: " << rateText(b.rate) << " a year";
            if (b.next_rate_at != 0) std::cout << ", lowered to " << rateText(b.next_rate) << " at height " << b.next_rate_at;
            std::cout << "\n";
            if (!q.address.empty()) std::cout << "  your deposits: " << primeText(b.deposit) << " P\n";
            for (const auto& [c, p] : b.fx)
                std::cout << "  FX " << fxCurrencyName(c) << ": bought " << coinText(p.bought, c) << ", sold " << coinText(p.sold, c) << "\n";
            if (b.fx_disputes != 0 || b.fx_claims != 0)
                std::cout << "  FX disputes of filled trades: " << b.fx_disputes << "; unverified claims: " << b.fx_claims << "\n";
            // The notice before a cut is the customer's time to leave (the founder, 2026-12-07).
            if (b.next_rate_at != 0 && b.deposit != Amount(0))
                std::cout << "  NOTE: this bank lowers its rate from " << rateText(b.rate) << " to " << rateText(b.next_rate) << " at height "
                          << b.next_rate_at << " (in " << (b.next_rate_at > a->height ? b.next_rate_at - a->height : 0)
                          << " blocks); you can redeem before then\n";
        }
        first = false;
    }
    if (json) {
        std::cout << "],\"redemptions\":[";
        for (std::size_t i = 0; i < a->redemptions.size(); ++i) {
            const auto& e = a->redemptions[i];
            std::cout << (i ? "," : "") << "{\"id\":\"" << hex(e.id) << "\",\"bank\":\"" << hex(e.redemption.bank) << "\",\"customer\":\""
                      << e.redemption.customer << "\",\"payee\":\"" << e.redemption.payee << "\",\"amount\":\""
                      << primeText(e.redemption.amount) << "\",\"due\":" << e.redemption.due
                      << ",\"overdue\":" << (e.redemption.due <= a->height ? "true" : "false") << "}";
        }
        std::cout << "],\"discount_rate_bp\":" << a->discount_rate << ",\"interbank_rate_bp\":" << a->interbank_rate
                  << ",\"interbank_samples\":" << a->interbank_samples << ",\"loans\":[";
        for (std::size_t i = 0; i < a->loans.size(); ++i) {
            const auto& e = a->loans[i];
            std::cout << (i ? "," : "") << "{\"id\":\"" << hex(e.id) << "\",\"bank\":\"" << hex(e.loan.bank) << "\",\"borrower\":\""
                      << e.loan.borrower << "\",\"owed\":\"" << primeText(fedLoanOwed(e.loan, a->height + 1)) << "\",\"rate_bp\":" << e.loan.rate << ",\"due\":" << e.loan.due
                      << ",\"notes\":" << e.loan.notes.size() << ",\"arriving\":\"" << primeText(arriving(e.id)) << "\"}";
        }
        std::cout << "],\"more\":" << (a->more ? "true" : "false") << "}\n";
        return 0;
    }
    std::cout << "discount rate (a Fed loan now): " << rateText(a->discount_rate) << " a year; interbank rate: "
              << interbankText(a->interbank_rate, a->interbank_samples) << "\n";
    for (const auto& e : a->loans)
        std::cout << "Fed loan " << hex(e.id) << ": " << primeText(fedLoanOwed(e.loan, a->height + 1)) << " P owed now (" << rateText(e.loan.rate) << " a year) by " << e.loan.borrower << ", due by height "
                  << e.loan.due << (e.loan.due < a->height ? " (OVERDUE)" : "") << ", " << e.loan.notes.size() << " note(s) pledged"
                  << (arriving(e.id) != Amount{} ? "; the Fed still pays out " + primeText(arriving(e.id)) + " P of it over the next blocks" : std::string()) << "\n";
    for (const auto& e : a->redemptions)
        std::cout << "redemption " << hex(e.id) << ": " << primeText(e.redemption.amount) << " P to " << e.redemption.payee
                  << ", due by height " << e.redemption.due << (e.redemption.due <= a->height ? " (OVERDUE: paid from the reserve)" : "")
                  << "\n";
    if (a->more) {
        if (q.bank != Hash256{} && !a->redemptions.empty())
            std::cout << "more: banks --bank " << hex(q.bank) << " --after " << hex(a->redemptions.back().id) << "\n";
        else if (!a->banks.empty())
            std::cout << "more: banks --after " << hex(a->banks.back().id) << "\n";
    }
    return 0;
}

// ---------------------------------------------------------------- cash (cash_wallet.hpp)
// Cash step 5 (the founder's 8 points, 2026-12-25; docs/monetary-layer.md). The wallet fetches every leaf of a
// kind and finds its own among them: it never asks a validator about its own notes, except whether a note it
// has already tried to spend is spent (its nullifier is then known anyway) and with --recover.

namespace cw = cashwallet;
constexpr std::uint64_t kCashGap = 100;        // indexes looked at past the last known one
constexpr std::uint64_t kCashRecoverSkip = 50; // indexes left unused after a recovery (requests not yet paid)
constexpr std::uint64_t kCashFewNotes = 50;    // fewer notes than this hide little

std::string cashPath(const std::string& tail) { return opt("key") + "." + opt("network") + ".cash" + tail; }
std::string kindText(const cw::Kind& k) { return primeText(Amount(k.second)) + " P (series " + std::to_string(k.first) + ")"; }

struct Cash {
    struct Own {
        std::uint64_t index{0}, leaf{0};
    };
    struct KindState {
        wire::CashKindInfo info;
        std::vector<cash::Digest> leaves;
        std::vector<Own> own;  // our notes in the tree, by index, used or not
        std::set<cash::Digest> known;
    };
    Connection conn{opt("network")};
    cash::Felt network{cash::networkNumber(opt("network"))};
    KeyPair key;
    Address me;
    Hash256 seed{};
    cw::Record record;
    std::map<cw::Kind, KindState> kinds;

    // The key, the record and the connection. `notes`: this command uses this wallet's notes.
    bool start(bool notes, std::string& error) {
        if (!loadKey(opt("key"), opt("passphrase-file"), key, error)) return false;
        me = addressOfKey(key.public_key);
        if (notes) {
            seed = cw::noteSeed(key.secret_key, opt("network"));
            if (!record.open(cashPath(""), error)) return false;
        }
        return connect(conn, error) && loadKinds(error);
    }
    bool loadKinds(std::string& error) {
        wire::CashRequest q;
        for (;;) {
            const auto p = conn.cashPage(q, 15, error);
            if (!p) return false;
            for (const auto& k : p->kinds) kinds[{k.series, k.denomination}].info = k;
            if (!p->more || p->kinds.empty()) return true;
            q.series = p->kinds.back().series;
            q.denomination = p->kinds.back().denomination;
        }
    }
    // All leaves of a kind up to the count of its latest root, kept in a file beside the key and checked
    // against that root.
    bool loadLeaves(const cw::Kind& id, std::string& error) {
        auto& k = kinds.at(id);
        const std::string path = cashPath("-" + std::to_string(id.first) + "-" + std::to_string(id.second) + ".leaves");
        for (int attempt = 0; attempt < 2; ++attempt) {
            Bytes raw;
            if (attempt == 0) {
                std::ifstream in(path, std::ios::binary);
                raw.assign(std::istreambuf_iterator<char>(in), {});
            }
            std::vector<cash::Digest> leaves;
            for (std::size_t at = 0; at + 32 <= raw.size() && leaves.size() < k.info.leaves; at += 32) {
                cash::Digest d{};
                if (!cash::readDigest(raw.data() + at, d)) break;
                leaves.push_back(d);
            }
            const std::size_t cached = leaves.size();
            while (leaves.size() < k.info.leaves) {
                wire::CashRequest q;
                q.what = wire::CashQuery::Leaves;
                q.series = id.first;
                q.denomination = id.second;
                q.from = leaves.size();
                const auto p = conn.cashPage(q, 30, error);
                if (!p) return false;
                if (p->leaves.empty()) { error = "the validator stopped short of the notes it counts"; return false; }
                leaves.insert(leaves.end(), p->leaves.begin(), p->leaves.end());
            }
            leaves.resize(k.info.leaves);
            cash::Tree t;
            for (const auto& l : leaves) t.append(l);
            if (!k.info.roots.empty() ? t.root() != k.info.roots.back() : !leaves.empty()) {
                if (cached == 0) { error = "the validator's list of notes does not match its own root; try another one"; return false; }
                continue;  // the file is of an older testnet, perhaps: fetch everything again
            }
            if (leaves.size() != cached || raw.size() != 32 * cached) {
                Bytes all;
                for (const auto& l : leaves) cash::appendDigest(all, l);
                std::string ignored;
                replaceFile(path, std::string(all.begin(), all.end()), 0600, ignored);  // only a cache
            }
            k.leaves = std::move(leaves);
            k.known = std::set<cash::Digest>(k.leaves.begin(), k.leaves.end());
            return true;
        }
        error = "the list of notes does not match its root";
        return false;
    }
    void findOwn(const cw::Kind& id) {
        auto& k = kinds.at(id);
        std::map<cash::Digest, std::uint64_t> first;
        for (std::uint64_t i = 0; i < k.leaves.size(); ++i) first.emplace(k.leaves[i], i);
        k.own.clear();
        std::uint64_t end = record.next[id] + kCashGap;
        for (std::uint64_t i = 0; i < end; ++i) {
            const auto it = first.find(cw::commitmentOf(cw::noteSecret(seed, id, i), id, network));
            if (it == first.end()) continue;
            k.own.push_back({i, it->second});
            end = std::max(end, i + 1 + kCashGap);
        }
    }
    bool nullifierSpent(const cash::Digest& n, bool& spent, std::string& error) {
        wire::CashRequest q;
        q.what = wire::CashQuery::Nullifier;
        q.nullifier = n;
        const auto p = conn.cashPage(q, 15, error);
        if (p) spent = p->spent;
        return p.has_value();
    }
    cash::Digest nullifier(const cw::Kind& id, std::uint64_t index) { return cw::nullifierOf(cw::noteSecret(seed, id, index), id, network); }
    static std::string line(const char* what, const cw::Kind& id, std::uint64_t n, const std::string& more = "") {
        return std::string(what) + " " + std::to_string(id.first) + " " + std::to_string(id.second) + " " + std::to_string(n) + (more.empty() ? "" : " " + more);
    }
    // Everything this wallet holds: leaves, own notes, and how spends sent earlier ended.
    bool loadOwn(std::string& error) {
        bool found = false;
        for (auto& [id, k] : kinds) {
            if (!loadLeaves(id, error)) return false;
            findOwn(id);
            found |= !k.own.empty();
        }
        if (flag("recover")) {
            if (!record.append("recovered", error)) return false;
            std::cerr << "recovering: this asks the validator about each of your notes, so it can tell they belong together\n"
                         "(with your own follower as --connect, nobody else learns it)\n";
            for (auto& [id, k] : kinds) {
                for (const auto& o : k.own) {
                    bool spent = false;
                    if (!nullifierSpent(nullifier(id, o.index), spent, error)) return false;
                    if (spent && !record.append(line("spent", id, o.index), error)) return false;
                }
                if (!k.own.empty() && k.own.back().index >= record.next[id] &&
                    !record.append(line("next", id, k.own.back().index + 1 + kCashRecoverSkip), error)) return false;
            }
        } else if (found && !record.existed()) {
            error = "the chain has notes of this key, but this computer has no record of them (a restored key?): run `cash --recover` first";
            return false;
        }
        for (const auto& [at, use] : std::map(record.uses)) {
            if (use.state != cw::Record::State::Sending) continue;
            bool spent = false;
            if (!nullifierSpent(nullifier(at.first, at.second), spent, error)) return false;
            if (spent && !record.append(line("spent", at.first, at.second), error)) return false;
        }
        return true;
    }
    // A free note of the kind; one sent earlier for the same target first, so that a repeated command cannot
    // pay twice.
    const Own* pick(const cw::Kind& id, const std::string& target) {
        const Own* free = nullptr;
        for (const auto& o : kinds.at(id).own) {
            const auto u = record.uses.find({id, o.index});
            if (u == record.uses.end()) { if (!free) free = &o; }
            else if (u->second.state == cw::Record::State::Sending && u->second.target == target) return &o;
        }
        return free;
    }
    std::uint64_t freeNotes(const cw::Kind& id) {
        std::uint64_t n = 0;
        for (const auto& o : kinds.at(id).own) n += !record.uses.count({id, o.index});
        return n;
    }
    std::optional<cw::Kind> stampKind(const std::string& target) {
        for (const auto& [id, k] : kinds)  // one used for the same target first
            for (const auto& [at, use] : record.uses)
                if (at.first == id && k.info.role == CashRole::Stamp && use.state == cw::Record::State::Sending && use.target == target) return id;
        for (const auto& [id, k] : kinds)
            if (k.info.role == CashRole::Stamp && !k.info.frozen && freeNotes(id) > 0) return id;
        return std::nullopt;
    }
    // --amount D (and --series S): the newest open kind of the role with that denomination.
    std::optional<cw::Kind> kindArg(CashRole role, std::string& error) {
        Amount d;
        const bool any = role == CashRole::Stamp && opt("amount").empty();
        if (!any && (!parseAmount(opt("amount"), d, error) || d == Amount(0))) { error = "--amount X is needed: the value of one note"; return std::nullopt; }
        std::optional<cw::Kind> best;
        std::string have;
        for (const auto& [id, k] : kinds) {
            if (k.info.role != role || k.info.frozen) continue;
            if (!opt("series").empty() && opt("series") != std::to_string(id.first)) continue;
            have += (have.empty() ? "" : ", ") + primeText(Amount(id.second));
            if (any || Amount(id.second) == d) best = id;
        }
        if (!best) error = have.empty() ? "this network has no open cash of that kind" : "there is no such note; the values are " + have + " P";
        return best;
    }
    std::uint64_t fresh(const cw::Kind& id, std::string& error) {  // a new index, on record before it is used
        const std::uint64_t n = std::max(record.next[id], kinds.at(id).own.empty() ? 0 : kinds.at(id).own.back().index + 1);
        return record.append(line("next", id, n + 1), error) ? n : UINT64_MAX;
    }

    // One spend, proved, sent, and waited for. 0 when it is in a block.
    struct Side { cw::Kind kind; cw::Secret secret; std::uint64_t leaf{0}; std::optional<std::uint64_t> index; };
    int spend(const std::string& what, bool redeem, const Side& value, const Side& stamp, const cash::Digest& out) {
        std::string error;
        const std::string target = cw::digestHex(out);
        auto fail = [&](int rc) { std::cerr << what << ": " << error << "\n"; return rc; };
        const std::string program = opt("prover").empty() ? cw::defaultProver() : opt("prover");
        const double until = seconds() + static_cast<double>(number("wait", 900));
        bool sent = false;
        if (value.index) {  // sent by an earlier run of the same command
            const auto u = record.uses.find({value.kind, *value.index});
            sent = u != record.uses.end() && u->second.state == cw::Record::State::Sending && u->second.target == target;
        }
        for (int attempt = 0; attempt < 5; ++attempt) {
            if (attempt > 0) {  // the roots moved on: the same notes, the same nullifiers, a new proof
                if (!loadKinds(error) || !loadLeaves(value.kind, error) || !loadLeaves(stamp.kind, error)) return fail(2);
            }
            auto note = [&](const Side& s) { return cw::SpendNote{s.kind, s.secret, s.leaf, cash::pathOf(kinds.at(s.kind).leaves, s.leaf)}; };
            CashSubmission s;
            s.tx.network_id = opt("network");
            s.tx.kind = redeem ? CashTxKind::Redeem : CashTxKind::Refresh;
            if (!cw::prove(program, redeem, network, note(value), note(stamp), out, s.tx.public_values, s.proof, error)) return fail(1);
            s.tx.proof_hash = sha3(s.proof);
            for (const Side* x : {&value, &stamp})  // on record before it is sent
                if (x->index && !record.append(line("sending", x->kind, *x->index, target), error)) return fail(1);
            std::optional<wire::SubmissionResult> r;
            for (;;) {
                r = conn.submit(s, 30, error);
                if (!r || r->code != wire::ResultCode::Busy || seconds() > until) break;
                std::this_thread::sleep_for(std::chrono::seconds(3));
            }
            const bool accepted = r && r->code == wire::ResultCode::Accepted;
            const bool waiting = r && r->reason.find("already waiting") != std::string::npos;
            const bool spent = r && r->reason.find("already spent") != std::string::npos;
            const bool stale = r && r->reason.find("not among the last") != std::string::npos;
            if (r && !accepted && !waiting && !spent && !stale) {
                error = std::string(resultName(r->code)) + ": " + r->reason;
                if (!sent)
                    for (const Side* x : {&value, &stamp}) {
                        std::string ignored;
                        if (x->index) record.append(line("free", x->kind, *x->index), ignored);
                    }
                return fail(1);
            }
            if (spent && !sent) {  // never sent from here: spent with the same key elsewhere, or by whoever had the note
                for (const Side* x : {&value, &stamp}) {
                    bool gone = false;
                    if (!nullifierSpent(cw::nullifierOf(x->secret, x->kind, network), gone, error)) return fail(2);
                    if (x->index && !record.append(line(gone ? "spent" : "free", x->kind, *x->index), error)) return fail(1);
                }
                error = "the note or the stamp was already spent elsewhere; nothing was paid (run the command again to use another)";
                return fail(1);
            }
            if (!r) std::cerr << what << ": " << error << "; looking whether it arrived\n";
            sent = true;
            if (stale) continue;
            // In a block when the notes are recorded as spent.
            const double again = seconds() + 180;
            while (seconds() < until && seconds() < again) {
                bool value_spent = false, stamp_spent = false;
                if (!conn.connected() && !connect(conn, error)) { std::this_thread::sleep_for(std::chrono::seconds(5)); continue; }
                if (!nullifierSpent(cw::nullifierOf(value.secret, value.kind, network), value_spent, error) ||
                    !nullifierSpent(cw::nullifierOf(stamp.secret, stamp.kind, network), stamp_spent, error)) {
                    conn.close();
                    std::this_thread::sleep_for(std::chrono::seconds(5));
                    continue;
                }
                for (const auto& [x, done] : {std::pair{&value, value_spent}, std::pair{&stamp, stamp_spent}})
                    if (done && x->index && !record.append(line("spent", x->kind, *x->index), error)) return fail(1);
                if (value_spent) return finished(what, redeem, value, out);
                if (stamp_spent) { error = "the stamp was already used; run the command again for another stamp"; return fail(1); }
                std::this_thread::sleep_for(std::chrono::milliseconds(1500));
            }
            if (seconds() >= until) break;
        }
        std::cerr << what << ": not in a block yet; run the same command again to go on with the same note\n";
        return 1;
    }
    // The value note is spent: by this spend, or by someone else who had the note.
    int finished(const std::string& what, bool redeem, const Side& value, const cash::Digest& out) {
        if (redeem) return 0;
        std::string error;
        if (!loadKinds(error) || !loadLeaves(value.kind, error)) { std::cerr << what << ": " << error << "\n"; return 2; }
        if (kinds.at(value.kind).known.count(out)) return 0;
        std::cerr << what << ": the note was already spent elsewhere\n";
        return 1;
    }
    Side own(const cw::Kind& id, const Own& o) { return {id, cw::noteSecret(seed, id, o.index), o.leaf, o.index}; }
    void warnFew(const cw::Kind& id) {
        const auto n = kinds.at(id).info.leaves;
        if (n < kCashFewNotes)
            std::cerr << "note: only " << n << " notes of " << kindText(id) << " were ever made, so this spend hides among few\n";
    }
};

int cashList() {
    std::string error;
    Cash c;
    if (!c.start(true, error) || !c.loadOwn(error)) { std::cerr << "cash: " << error << "\n"; return 2; }
    if (c.kinds.empty()) { std::cout << "this network has no cash yet\n"; return 0; }
    Amount total;
    for (auto& [id, k] : c.kinds) {
        std::uint64_t free = 0, sending = 0, given = 0;
        for (const auto& o : k.own) {
            const auto u = c.record.uses.find({id, o.index});
            if (u == c.record.uses.end()) ++free;
            else if (u->second.state == cw::Record::State::Sending) ++sending;
            else if (u->second.state == cw::Record::State::Given) ++given;
        }
        const bool stamp = k.info.role == CashRole::Stamp;
        if (!stamp) total = *total.add(*Amount(free).mul(id.second));
        std::cout << (stamp ? "stamps of " : "notes of ") << kindText(id) << ": " << free;
        if (sending) std::cout << ", " << sending << " being spent";
        if (given) std::cout << ", " << given << " handed over";
        std::cout << (k.info.frozen ? "; FROZEN: cannot move" : "") << "; " << k.info.leaves << " ever made\n";
        if (!k.info.frozen) continue;
        wire::CashRequest q;
        q.what = wire::CashQuery::Claim;
        q.series = id.first;
        q.denomination = id.second;
        const auto p = c.conn.cashPage(q, 15, error);
        if (!p || !p->claim.closed) continue;  // an older validator does not know the question
        const auto& cl = p->claim;
        std::cout << "  CLOSED for good: " << cl.claims << " claimed; ";
        if (cl.done) std::cout << "all paid out, each note got " << primeText(cl.rate) << " P\n";
        else if (cl.rated) std::cout << "each note gets " << primeText(cl.rate) << " P; late claims until block " << cl.late_end << "\n";
        else std::cout << "claim with cash-claim until block " << cl.claim_end << " (now " << p->height << ")\n";
    }
    std::cout << "cash: " << primeText(total) << " P\n";
    return 0;
}

int cashRequest() {
    std::string error;
    Cash c;
    if (!c.start(true, error) || !c.loadOwn(error)) { std::cerr << "cash-request: " << error << "\n"; return 2; }
    const auto id = c.kindArg(flag("stamp") ? CashRole::Stamp : CashRole::Value, error);
    if (!id) { std::cerr << "cash-request: " << error << "\n"; return 64; }
    const std::uint64_t n = number("count", 1);
    if (n < 1 || n > kMaxCashLeavesPerBlock) { std::cerr << "cash-request: --count is 1 to 8\n"; return 64; }
    cw::Request r{c.network, *id, {}};
    for (std::uint64_t i = 0; i < n; ++i) {
        const auto index = c.fresh(*id, error);
        if (index == UINT64_MAX) { std::cerr << "cash-request: " << error << "\n"; return 1; }
        r.leaves.push_back(cw::commitmentOf(cw::noteSecret(c.seed, *id, index), *id, c.network));
    }
    std::cerr << "a request for " << n << (flag("stamp") ? " stamp(s) of " : " note(s) of ") << kindText(*id)
              << "; give it to one payer or bank only, it can be paid once:\n";
    std::cout << cw::encodeRequest(r) << "\n";
    return 0;
}

bool requestArg(Cash& c, cw::Request& r, std::string& error) {
    if (!cw::decodeRequest(opt("request"), r, error)) return false;
    if (r.network != c.network) { error = "the request is for another network"; return false; }
    if (!c.kinds.count(r.kind)) { error = "the request is for a note this network does not have"; return false; }
    if (c.kinds.at(r.kind).info.frozen) { error = "notes of " + kindText(r.kind) + " are frozen"; return false; }
    return c.loadLeaves(r.kind, error);
}

int cashBuy() {
    std::string error;
    Cash c;
    cw::Request r;
    if (!c.start(false, error) || !requestArg(c, r, error)) { std::cerr << "cash-buy: " << error << "\n"; return 1; }
    for (const auto& l : r.leaves)
        if (c.kinds.at(r.kind).known.count(l)) {
            std::cerr << "cash-buy: this request is already paid; a second note in the same place would be lost\n";
            return 1;
        }
    Amount fee;
    if (!feeArg(fee, error)) { std::cerr << "cash-buy: " << error << "\n"; return 64; }
    const auto a = spendableAccount(c.conn, c.me, error);
    if (!a) { std::cerr << "cash-buy: " << error << "\n"; return 2; }
    const Amount due = *Amount(r.leaves.size()).mul(r.kind.second);
    CashSubmission s;
    CashTx& t = s.tx;
    t.network_id = opt("network");
    t.kind = CashTxKind::Buy;
    t.buyer = c.me;
    t.series = r.kind.first;
    t.denomination = r.kind.second;
    t.leaves = r.leaves;
    t.nonce = freeNonces(*a, readSentLog(), 1).at(0);
    if (!planMoney(*a, due, rateOf(fee, *a), t.money, t.fee_asset, t.fee, error)) { std::cerr << "cash-buy: " << error << "\n"; return 1; }
    if (!a->key_registered) t.public_key = c.key.public_key;
    std::cout << "cash-buy: " << r.leaves.size() << " x " << kindText(r.kind) << " for " << primeText(due) << " P, fee " << primeText(t.fee) << " P\n";
    if (!confirm("cash-buy")) return 1;
    const auto sig = signWithKey(c.key.secret_key, cashSigningPayload(t), error);
    if (!sig) { std::cerr << "cash-buy: " << error << "\n"; return 1; }
    t.signature = *sig;
    const std::string hash = hex(cashTxId(t));
    if (!appendSentLog("tx " + hash + " " + std::to_string(t.nonce) + " " + std::to_string(std::time(nullptr)) + " cash-buy " + due.str() + " " +
                           t.fee_asset.get_str() + "\n" + spendLine(hash, c.me, t.nonce, coinsOf(t.money, t.fee_asset, t.fee)), error)) {
        std::cerr << "cash-buy: " << error << "\n";
        return 1;
    }
    const auto res = c.conn.submit(s, 15, error);
    if (!res) { std::cerr << "cash-buy: " << error << " (kept as pending)\n"; return 1; }
    if (res->code != wire::ResultCode::Accepted) {
        std::cerr << "cash-buy: " << resultName(res->code) << ": " << res->reason << "\n";
        appendSentLog("forget " + hash + "\n", error);
        return 1;
    }
    const double until = seconds() + static_cast<double>(number("wait", 900));
    while (seconds() < until) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        if (!c.loadKinds(error) || !c.loadLeaves(r.kind, error)) { std::cerr << "cash-buy: " << error << "\n"; return 2; }
        if (c.kinds.at(r.kind).known.count(r.leaves.front())) { std::cout << "bought: the notes are in the tree\n"; return 0; }
    }
    std::cerr << "cash-buy: sent, not in a block yet\n";
    return 1;
}

// Spends one own note (and a stamp) with the given out values.
int cashSpendOwn(Cash& c, const std::string& what, bool redeem, const cw::Kind& id, const cash::Digest& out, const std::string& target_note) {
    const std::string target = cw::digestHex(out);
    const auto* v = c.pick(id, target);
    if (!v) { std::cerr << what << ": you have no free note of " << kindText(id) << target_note << "\n"; return 1; }
    const auto sid = c.stampKind(target);
    if (!sid) { std::cerr << what << ": you have no stamp; ask your bank with cash-request --stamp\n"; return 1; }
    const auto value = c.own(id, *v);
    const auto stamp = c.own(*sid, *c.pick(*sid, target));
    return c.spend(what, redeem, value, stamp, out);
}

int cashPay() {
    std::string error;
    Cash c;
    cw::Request r;
    if (!c.start(true, error) || !requestArg(c, r, error) || !c.loadOwn(error)) { std::cerr << "cash-pay: " << error << "\n"; return 1; }
    if (c.kinds.at(r.kind).info.role != CashRole::Value) { std::cerr << "cash-pay: stamps are bought from a bank, not paid with notes\n"; return 1; }
    std::vector<cash::Digest> left;
    for (const auto& l : r.leaves)
        if (!c.kinds.at(r.kind).known.count(l)) left.push_back(l);
    if (left.empty()) { std::cout << "cash-pay: this request is already paid\n"; return 0; }
    std::cout << "cash-pay: " << left.size() << " x " << kindText(r.kind) << (left.size() < r.leaves.size() ? " (the rest is already paid)" : "")
              << ", one stamp each\n";
    c.warnFew(r.kind);
    if (!confirm("cash-pay")) return 1;
    for (std::size_t i = 0; i < left.size(); ++i) {
        if (const int rc = cashSpendOwn(c, "cash-pay", false, r.kind, left[i], ""); rc != 0) return rc;
        std::cout << "paid " << i + 1 << " of " << left.size() << std::endl;
        if (i + 1 < left.size() && !c.loadOwn(error)) { std::cerr << "cash-pay: " << error << "\n"; return 2; }
    }
    return 0;
}

int cashGive() {
    std::string error;
    Cash c;
    if (!c.start(true, error) || !c.loadOwn(error)) { std::cerr << "cash-give: " << error << "\n"; return 2; }
    const auto id = c.kindArg(CashRole::Value, error);
    if (!id) { std::cerr << "cash-give: " << error << "\n"; return 64; }
    const auto* v = c.pick(*id, "");
    if (!v) { std::cerr << "cash-give: you have no free note of " << kindText(*id) << "\n"; return 1; }
    std::optional<cw::Kind> sid;
    if (flag("with-stamp") && !(sid = c.stampKind(""))) { std::cerr << "cash-give: you have no stamp\n"; return 1; }
    std::cerr << "cash-give: hands over the note itself; whoever reads the text can spend it\n";
    if (!confirm("cash-give")) return 1;
    auto give = [&](const cw::Kind& k, std::uint64_t index) {
        if (!c.record.append(Cash::line("given", k, index), error)) return false;
        std::cout << cw::encodeNote({c.network, k, cw::noteSecret(c.seed, k, index)}) << std::endl;
        return true;
    };
    if (!give(*id, v->index) || (sid && !give(*sid, c.pick(*sid, "")->index))) { std::cerr << "cash-give: " << error << "\n"; return 1; }
    std::cerr << "the receiver runs cash-take with it; until then you could still take it back the same way\n";
    return 0;
}

int cashTake() {
    std::string error;
    Cash c;
    cw::NoteText n, s;
    if (!cw::decodeNote(opt("note"), n, error) || (!opt("stamp-note").empty() && !cw::decodeNote(opt("stamp-note"), s, error))) {
        std::cerr << "cash-take: " << error << "\n";
        return 1;
    }
    if (!c.start(true, error) || !c.loadOwn(error)) { std::cerr << "cash-take: " << error << "\n"; return 2; }
    auto side = [&](const cw::NoteText& t, CashRole role, Cash::Side& out) {
        if (t.network != c.network) { error = "the note is of another network"; return false; }
        const auto k = c.kinds.find(t.kind);
        if (k == c.kinds.end() || k->second.info.role != role) { error = role == CashRole::Value ? "not a value note" : "not a stamp"; return false; }
        if (k->second.info.frozen) { error = "notes of " + kindText(t.kind) + " are frozen"; return false; }
        const auto& l = k->second.leaves;
        const auto it = std::find(l.begin(), l.end(), cw::commitmentOf(t.secret, t.kind, c.network));
        if (it == l.end()) { error = "the note is not on the chain (yet): it is worth nothing now"; return false; }
        out = {t.kind, t.secret, static_cast<std::uint64_t>(it - l.begin()), std::nullopt};
        return true;
    };
    Cash::Side value, stamp;
    if (!side(n, CashRole::Value, value)) { std::cerr << "cash-take: " << error << "\n"; return 1; }
    // Our new note for it; the same one if the command is repeated.
    const auto nullifier = cw::nullifierOf(n.secret, n.kind, c.network);
    const std::string mark = cw::digestHex(nullifier);
    if (!c.record.taken.count(mark)) {
        bool spent = false;
        if (!c.nullifierSpent(nullifier, spent, error)) { std::cerr << "cash-take: " << error << "\n"; return 2; }
        if (spent) { std::cerr << "cash-take: this note is already spent: it is worth nothing\n"; return 1; }
        const auto index = c.fresh(n.kind, error);
        if (index == UINT64_MAX || !c.record.append("took " + mark + " " + std::to_string(index), error)) { std::cerr << "cash-take: " << error << "\n"; return 1; }
    }
    const auto out = cw::commitmentOf(cw::noteSecret(c.seed, n.kind, c.record.taken.at(mark)), n.kind, c.network);
    if (c.kinds.at(n.kind).known.count(out)) { std::cout << "cash-take: you already took this note\n"; return 0; }
    if (!opt("stamp-note").empty()) {
        if (!side(s, CashRole::Stamp, stamp)) { std::cerr << "cash-take: stamp: " << error << "\n"; return 1; }
    } else {
        const auto sid = c.stampKind(cw::digestHex(out));
        if (!sid) { std::cerr << "cash-take: you have no stamp (cash-request --stamp, or --stamp-note TEXT from the giver)\n"; return 1; }
        stamp = c.own(*sid, *c.pick(*sid, cw::digestHex(out)));
    }
    std::cout << "cash-take: " << kindText(n.kind) << std::endl;
    const int rc = c.spend("cash-take", false, value, stamp, out);
    if (rc == 0) std::cout << "it is yours now\n";
    return rc;
}

// ---- claims on a closed kind (docs/monetary-layer.md, "Claims on a closed kind")

// Sends sealed claims, ours or someone else's, from this key's address, and waits until they are in a block.
int sendSeals(Cash& c, const std::string& what, const std::vector<Hash256>& seals) {
    std::string error;
    auto fail = [&](int rc) { std::cerr << what << ": " << error << "\n"; return rc; };
    Amount fee;
    if (!feeArg(fee, error)) return fail(64);
    for (std::size_t from = 0; from < seals.size(); from += kMaxCashSealsPerTx) {
        const auto a = spendableAccount(c.conn, c.me, error);
        if (!a) return fail(2);
        CashSubmission s;
        CashTx& t = s.tx;
        t.network_id = opt("network");
        t.kind = CashTxKind::Seal;
        t.buyer = c.me;
        t.seals.assign(seals.begin() + from, seals.begin() + std::min(seals.size(), from + kMaxCashSealsPerTx));
        t.nonce = freeNonces(*a, readSentLog(), 1).at(0);
        std::vector<NoteMoney> none;
        if (!planMoney(*a, Amount{}, rateOf(fee, *a), none, t.fee_asset, t.fee, error)) return fail(1);
        if (!a->key_registered) t.public_key = c.key.public_key;
        const auto sig = signWithKey(c.key.secret_key, cashSigningPayload(t), error);
        if (!sig) return fail(1);
        t.signature = *sig;
        const std::string hash = hex(cashTxId(t));
        if (!appendSentLog("tx " + hash + " " + std::to_string(t.nonce) + " " + std::to_string(std::time(nullptr)) + " cash-seal 0 " +
                               t.fee_asset.get_str() + "\n" + spendLine(hash, c.me, t.nonce, coinsOf({}, t.fee_asset, t.fee)), error))
            return fail(1);
        const auto res = c.conn.submit(s, 15, error);
        if (!res) { error += " (kept as pending)"; return fail(1); }
        if (res->code != wire::ResultCode::Accepted) {
            std::string ignored;
            appendSentLog("forget " + hash + "\n", ignored);
            error = std::string(resultName(res->code)) + ": " + res->reason;
            return fail(1);
        }
        const double until = seconds() + static_cast<double>(number("wait", 900));
        for (;;) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1500));
            const auto now = c.conn.account(c.me, 15, error);
            if (!now) return fail(2);
            if (now->nonce >= t.nonce) break;
            if (seconds() > until) { error = "sent, not in a block yet; run the same command again"; return fail(1); }
        }
    }
    return 0;
}

// For someone who holds cash but no primes: a bank, or anyone, sends their sealed claims and pays the fee.
int cashSeal() {
    std::string error;
    Cash c;
    cw::SealText s;
    if (!cw::decodeSeals(opt("claims"), s, error) || !c.start(false, error)) { std::cerr << "cash-seal: " << error << "\n"; return 1; }
    if (s.network != c.network) { std::cerr << "cash-seal: the claims are for another network\n"; return 1; }
    std::cout << "cash-seal: " << s.seals.size() << " sealed claim(s); you pay the fee, and nothing in them can pay you\n";
    if (!confirm("cash-seal")) return 1;
    const int rc = sendSeals(c, "cash-seal", s.seals);
    if (rc == 0) std::cout << "sealed: the holder now runs cash-claim again, within " << kCashSealBlocks << " blocks\n";
    return rc;
}

int cashClaim() {
    std::string error;
    Cash c;
    if (!c.start(true, error) || !c.loadOwn(error)) { std::cerr << "cash-claim: " << error << "\n"; return 2; }
    auto fail = [&](int rc) { std::cerr << "cash-claim: " << error << "\n"; return rc; };
    const Address to = opt("to").empty() ? c.me : opt("to");
    if (!isUserAddress(to)) { error = "--to must be a pchy3_ or pcpq1_ address"; return fail(64); }
    auto ask = [&](const cw::Kind& id, std::uint64_t leaf) {
        wire::CashRequest q;
        q.what = wire::CashQuery::Claim;
        q.series = id.first;
        q.denomination = id.second;
        q.from = leaf;
        const auto p = c.conn.cashPage(q, 15, error);
        return p ? std::optional<wire::CashClaimInfo>(p->claim) : std::nullopt;
    };
    std::vector<CashTx> mine;
    auto add = [&](const cw::Kind& id, const cw::Secret& secret, std::uint64_t leaf) {
        CashTx t;
        t.network_id = opt("network");
        t.kind = CashTxKind::Claim;
        t.series = id.first;
        t.denomination = id.second;
        t.note_key = secret.key;
        t.note_randomness = secret.randomness;
        t.leaf = leaf;
        t.payee = to;
        t.salt = cw::claimSalt(c.seed, secret, to);
        mine.push_back(std::move(t));
    };
    if (!opt("note").empty()) {  // a note handed over offline and never taken
        cw::NoteText n;
        if (!cw::decodeNote(opt("note"), n, error)) return fail(1);
        const auto k = c.kinds.find(n.kind);
        if (n.network != c.network || k == c.kinds.end()) { error = "the note is of another network"; return fail(1); }
        const auto info = ask(n.kind, 0);
        if (!info) return fail(2);
        if (!info->closed) { error = "notes of " + kindText(n.kind) + " are not closed: use cash-take"; return fail(1); }
        const auto& l = k->second.leaves;
        const auto it = std::find(l.begin(), l.end(), cw::commitmentOf(n.secret, n.kind, c.network));
        if (it == l.end()) { error = "the note is not on the chain: it is worth nothing"; return fail(1); }
        add(n.kind, n.secret, static_cast<std::uint64_t>(it - l.begin()));
    } else {
        for (auto& [id, k] : c.kinds) {
            if (!k.info.frozen || k.own.empty()) continue;
            const auto info = ask(id, 0);
            if (!info) return fail(2);
            if (!info->closed) { std::cout << "notes of " << kindText(id) << " are frozen, not closed: nothing to claim yet\n"; continue; }
            std::uint64_t given = 0;
            for (const auto& o : k.own) {
                const auto u = c.record.uses.find({id, o.index});
                if (u != c.record.uses.end() && u->second.state == cw::Record::State::Spent) continue;
                if (u != c.record.uses.end() && u->second.state == cw::Record::State::Given) { ++given; continue; }
                add(id, cw::noteSecret(c.seed, id, o.index), o.leaf);
            }
            // Not asked which of them were taken since: that would tell the validator they came from here.
            if (given) std::cout << "you handed over " << given << " of " << kindText(id)
                                 << "; those not taken since belong to their receivers, who claim them with --note TEXT\n";
        }
    }
    // How each stands on the chain.
    struct Count { std::uint64_t todo{0}, waiting{0}, paid{0}, other{0}, spent{0}; } n;
    std::vector<CashTx> todo;
    for (const auto& t : mine) {
        const cw::Kind id{t.series, t.denomination};
        bool spent = false;
        if (!c.nullifierSpent(cw::nullifierOf({t.note_key, t.note_randomness}, id, c.network), spent, error)) return fail(2);
        if (spent) { ++n.spent; continue; }
        const auto info = ask(id, t.leaf);
        if (!info) return fail(2);
        if (info->claimed && info->payee == to) ++(info->settled ? n.paid : n.waiting);
        else if (info->settled) ++n.other;
        else { todo.push_back(t); ++n.todo; }
    }
    if (n.paid) std::cout << n.paid << " claim(s) already paid to " << to << "\n";
    if (n.waiting) std::cout << n.waiting << " claim(s) on the chain, waiting to be paid to " << to << "\n";
    if (n.other) std::cout << n.other << " note(s) were claimed and paid to someone else\n";
    if (n.spent) std::cout << n.spent << " note(s) were spent already\n";
    if (todo.empty()) { std::cout << "cash-claim: nothing more to claim\n"; return 0; }
    std::cout << "cash-claim: " << todo.size() << " note(s), to be paid to " << to
              << "\na claim shows everyone which notes were yours, and this address\n";
    if (!confirm("cash-claim")) return 1;
    // Opens every claim that is sealed; the others are returned.
    auto open = [&](std::vector<CashTx> list, bool& ok) {
        std::vector<CashTx> unsealed;
        const double until = seconds() + 120;
        for (const auto& t : list) {
            CashSubmission s;
            s.tx = t;
            std::optional<wire::SubmissionResult> r;
            for (;;) {
                r = c.conn.submit(s, 30, error);
                if (!r || r->code != wire::ResultCode::Busy || seconds() > until) break;
                std::this_thread::sleep_for(std::chrono::seconds(2));
            }
            if (!r) { ok = false; return unsealed; }
            if (r->code == wire::ResultCode::Accepted || r->reason.find("already waiting") != std::string::npos) continue;
            if (r->reason.find("the claim is not sealed") != std::string::npos) { unsealed.push_back(t); continue; }
            error = std::string(resultName(r->code)) + ": " + r->reason;
            ok = false;
            return unsealed;
        }
        return unsealed;
    };
    bool ok = true;
    auto left = open(todo, ok);
    if (!ok) return fail(1);
    if (!left.empty()) {
        std::vector<Hash256> seals;
        for (const auto& t : left) seals.push_back(cashClaimSeal(t));
        if (flag("text")) {
            std::cerr << "give this to your bank, or to anyone with primes: they run cash-seal --claims TEXT, then you run this command again\n";
            for (std::size_t from = 0; from < seals.size(); from += kMaxCashSealsPerTx)
                std::cout << cw::encodeSeals({c.network, {seals.begin() + from, seals.begin() + std::min(seals.size(), from + kMaxCashSealsPerTx)}}) << "\n";
            return 0;
        }
        if (const int rc = sendSeals(c, "cash-claim", seals); rc != 0) return rc;
        left = open(left, ok);
        if (!ok) return fail(1);
        if (!left.empty()) { error = "a sealed claim is not on the chain; run the same command again"; return fail(1); }
    }
    const double until = seconds() + static_cast<double>(number("wait", 900));
    for (const auto& t : todo)
        for (;;) {
            const auto info = ask({t.series, t.denomination}, t.leaf);
            if (!info) return fail(2);
            if (info->claimed && info->payee == to) break;
            if (info->claimed && info->settled) { error = "a note was claimed by someone else who had it, before you"; return fail(1); }
            if (seconds() > until) { error = "sent, not in a block yet; run the same command again"; return fail(1); }
            std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        }
    std::cout << "claimed " << todo.size() << " note(s)\n";
    return 0;
}

int cashRedeem() {
    std::string error;
    Cash c;
    if (!c.start(true, error) || !c.loadOwn(error)) { std::cerr << "cash-redeem: " << error << "\n"; return 2; }
    const auto id = c.kindArg(CashRole::Value, error);
    if (!id) { std::cerr << "cash-redeem: " << error << "\n"; return 64; }
    const Address to = opt("to").empty() ? c.me : opt("to");
    const auto out = cashPayeeValues(to);
    if (out == cash::Digest{}) { std::cerr << "cash-redeem: --to must be a pchy3_ address (yours is " << c.me << ")\n"; return 64; }
    const std::uint64_t n = number("count", 1);
    if (n < 1 || n > c.freeNotes(*id) + c.record.uses.size()) { std::cerr << "cash-redeem: bad --count\n"; return 64; }
    std::cout << "cash-redeem: " << n << " x " << kindText(*id) << " to " << to << ", one stamp each; the address is public\n";
    c.warnFew(*id);
    if (!confirm("cash-redeem")) return 1;
    for (std::uint64_t i = 0; i < n; ++i) {
        if (const int rc = cashSpendOwn(c, "cash-redeem", true, *id, out, ""); rc != 0) return rc;
        std::cout << "redeemed " << i + 1 << " of " << n << std::endl;
        if (i + 1 < n && !c.loadOwn(error)) { std::cerr << "cash-redeem: " << error << "\n"; return 2; }
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a.rfind("--", 0) != 0) {
            if (i == 2 && std::string(argv[1]) == "tx") { g["hash"] = a; continue; }  // tx HASH
            return usage();
        }
        const std::string name = a.substr(2);
        if (name == "plain" || name == "yes" || name == "execute" || name == "dry-run" || name == "new-batch" || name == "json" ||
            name == "all" || name == "recourse" || name == "account-lien" || name == "smallest" ||
            name == "open" || name == "stamp" || name == "with-stamp" || name == "recover" || name == "text") {
            g[name] = "1";
            continue;
        }  // flags without a value
        if (i + 1 >= argc) return usage();
        g[name] = argv[++i];
    }
    const std::string command = argv[1];
    {   // T1b: defaults from ~/.primechain-next/wallet.conf; the command line wins.
        std::string error;
        for (const auto& [k, v] : walletConf(error))
            if (!g.count(k)) g[k] = v;
        if (!error.empty()) std::cerr << "warning: " << error << "\n";
    }
    try {
        if (command == "keygen" && !opt("key").empty()) return keygen();
        if (command == "restore" && !opt("key").empty()) return restore();
        if (command == "lock" && !opt("key").empty()) return lock();
        if (command == "renew-key" && !opt("key").empty() && !opt("out").empty()) return renewKey();
        if (command == "watch") return watch();
        if (command == "address" && !opt("key").empty()) {
            Bytes pub;
            std::string error;
            if (!readPublicKey(opt("key"), pub, error)) { std::cerr << error << "\n"; return 1; }
            std::cout << addressOfKey(pub) << "\n";
            return 0;
        }
        if (command == "banks") return banksList();
        if (command == "rings") return ringsList();
        if (command == "puzzles") return puzzlesList();
        if (command == "ring-find" && !flag("open")) return ringFind();  // --open needs --network and --connect (below)
        // Bank drill 2026-12-15: neither connects to a validator (a quote is only signed; orders come from the follower).
        if (command == "fx-quote") return fxQuote();
        // The bank protocol (reference-bank.md): the endpoint comes from the bank record, via the follower.
        if (command == "bank-hello" || command == "bank-prices" || command == "fx-request") {
            if (opt("query").empty() || opt("network").empty()) {
                std::cerr << command << ": needs --query PATH (the follower's query.sock) and --network ID\n";
                return 64;
            }
            return command == "bank-hello" ? bankHello() : command == "bank-prices" ? bankPrices() : fxRequest();
        }
        if (command == "fx-order" || command == "fx-status") {
            if (opt("query").empty() || opt("network").empty()) {
                std::cerr << command << ": needs --query PATH (the follower's query.sock) and --network ID\n";
                return 64;
            }
            return command == "fx-order" ? fxOrder() : fxStatus();
        }
        if (command == "fx-orders") return fxOrders();
        if (command == "notes") {
            if (opt("query").empty() || opt("network").empty()) {
                std::cerr << "notes: needs --query PATH (the follower's query.sock) and --network ID\n";
                return 64;
            }
            return notesList();
        }
        if (command == "history" || command == "tx" || command == "rewards" || (command == "pending" && !opt("key").empty())) {
            if (opt("query").empty() || opt("network").empty()) {
                std::cerr << command << ": needs --query PATH (the follower's query.sock) and --network ID\n";
                return 64;
            }
            if (command == "history") return history();
            if (command == "tx") return tx();
            if (command == "rewards") return rewards();
            return pending();
        }
        if (command == "send-many" && flag("dry-run") && opt("connect").empty()) return usage();
        if (opt("network").empty() || opt("connect").empty()) {
            // 2026-12-22 fix list: say what is missing instead of the whole usage text.
            static const std::set<std::string> kNeedsValidator{"balance", "bank-cosign", "bank-found", "bank-rate", "bank-redeem", "bank-release", "bank-reserve", "bank-service", "bank-settle", "bulk-send", "cash", "cash-buy", "cash-claim", "cash-give", "cash-pay", "cash-redeem", "cash-request", "cash-seal", "cash-take", "fed-borrow", "fed-repay", "fx-buy", "fx-dispute", "fx-fill", "fx-pay", "fx-refund", "note-bid", "note-claim", "note-cosign", "note-endorse", "note-issue", "note-pay", "puzzle-solve", "ring-find", "ring-open", "ring-payee", "send-many", "transfer", "upgrade"};
            if (!kNeedsValidator.count(command)) return usage();
            std::cerr << command << ": needs " << (opt("network").empty() ? "--network ID" : "")
                      << (opt("network").empty() && opt("connect").empty() ? " and " : "")
                      << (opt("connect").empty() ? "--connect HOST:PORT[,HOST:PORT]" : "")
                      << ", or the same as `network = ...` and `connect = ...` lines in ~/.primechain-next/wallet.conf"
                         " (docs/miner-and-wallet.md)\n";
            return 64;
        }
        if (command == "balance") return balance();
        if (command == "transfer") return transfer();
        if (command == "upgrade") return upgrade();
        if (command == "send-many") return sendMany();
        if (command == "bulk-send") return bulkSend();
        if (command == "note-issue") return noteCommand(NoteKind::Issue);
        if (command == "note-endorse") return noteCommand(NoteKind::Endorse);
        if (command == "note-pay") return noteCommand(NoteKind::Pay);
        if (command == "note-claim") return noteCommand(NoteKind::Claim);
        if (command == "note-bid") return noteCommand(NoteKind::Bid);
        if (command == "note-cosign") return noteCosign();
        if (command == "bank-found") return bankCommand(BankKind::Found);
        if (command == "bank-redeem") return bankCommand(BankKind::Redeem);
        if (command == "bank-settle") return bankCommand(BankKind::Settle);
        if (command == "bank-reserve") return bankCommand(BankKind::Reserve);
        if (command == "bank-release") return bankCommand(BankKind::Release);
        if (command == "bank-rate") return bankCommand(BankKind::Rate);
        if (command == "bank-service") return bankCommand(BankKind::Service);
        if (command == "fed-borrow") return bankCommand(BankKind::Borrow);
        if (command == "fed-repay") return bankCommand(BankKind::Repay);
        if (command == "fx-buy" || command == "fx-pay" || command == "fx-fill" || command == "fx-refund" || command == "fx-dispute")
            return fxCommand(command);
        if (command == "bank-cosign") return bankCosign();
        if (command == "ring-open") return ringOpen();
        if (command == "ring-find") return ringFind();
        if (command == "ring-payee") return ringPayee();
        if (command == "puzzle-solve") return puzzleSolve();
        if (command.rfind("cash", 0) == 0 && opt("key").empty()) return usage();
        if (command == "cash") return cashList();
        if (command == "cash-request") return cashRequest();
        if (command == "cash-buy") return cashBuy();
        if (command == "cash-pay") return cashPay();
        if (command == "cash-give") return cashGive();
        if (command == "cash-take") return cashTake();
        if (command == "cash-redeem") return cashRedeem();
        if (command == "cash-claim") return cashClaim();
        if (command == "cash-seal") return cashSeal();
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
    return usage();
}
